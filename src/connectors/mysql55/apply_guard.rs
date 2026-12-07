//! Session context for a single fenced MySQL write. The caller owns the transaction.

use mysql_async::{Conn, Params, Row, Value, prelude::Queryable};
use sha2::{Digest, Sha256};

use crate::core::conflict::{GuardedAbsentObservation, PeerImageEvidence};
use crate::core::errors::{SyncError, SyncResult, TransactionKind};
use crate::core::metadata::{MappingFingerprint, TableSchema};
use crate::core::models::{BidirectionalApplyContext, OpType, OutboxEvent, PkPayload, RowVersion};
use crate::core::row_payload::RowPayloadLimits;
use crate::core::traits::DdlDialect;

use super::{
    dialect::{MySql55Dialect, PIPELINE_STATE_TABLE},
    mysql_error,
    reader::row_key_predicate,
};

const SELECT_CONTEXT: &str = "SELECT @bifrost_applying, @bifrost_origin_node, @bifrost_apply_table, \
    @bifrost_apply_op, @bifrost_apply_old_pk, @bifrost_apply_new_pk, @bifrost_peer_baseline, @bifrost_peer_row_payload";
const SET_CONTEXT: &str = "SET @bifrost_applying = ?, @bifrost_origin_node = ?, @bifrost_apply_table = ?, \
    @bifrost_apply_op = ?, @bifrost_apply_old_pk = ?, @bifrost_apply_new_pk = ?, @bifrost_peer_baseline = ?, @bifrost_peer_row_payload = ?";

/// Confirmed peer image and exact keys of the business statement that incorporates it.
pub struct ApplyStatement<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub op: OpType,
    pub old_key: Option<&'a PkPayload>,
    pub new_key: Option<&'a PkPayload>,
    pub origin: &'a str,
    pub peer_version: RowVersion,
    pub peer_image: &'a PeerImageEvidence,
}

/// Fault-injection points for verifying fail-closed connection eviction in tests.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardFault {
    FailReadBefore,
    FailSetContext,
    FailRestoreReset,
    CorruptRestoreVerify,
    UncertainCommit,
}

/// Restore the previous context even when the DML fails. Uncertain setup or restore consumes
/// the connection, so the caller abandons the transaction and cannot ACK its event.
pub async fn execute_guarded_statement(
    conn: Conn,
    statement: &ApplyStatement<'_>,
    sql: &str,
    params: Params,
) -> SyncResult<(Conn, SyncResult<u64>)> {
    execute_guarded_statement_with_fault(conn, statement, sql, params, None).await
}

/// Fault-injectable variant of [`execute_guarded_statement`] used to verify pool eviction.
#[doc(hidden)]
pub async fn execute_guarded_statement_with_fault(
    mut conn: Conn,
    statement: &ApplyStatement<'_>,
    sql: &str,
    params: Params,
    fault: Option<GuardFault>,
) -> SyncResult<(Conn, SyncResult<u64>)> {
    let context = statement.parameters()?;
    if fault == Some(GuardFault::FailReadBefore) {
        let _ = conn.disconnect().await;
        return Err(SyncError::LoopGuardViolation(
            "injected failure reading MySQL statement guard".into(),
        ));
    }
    let previous = match read_context(&mut conn).await {
        Ok(previous) => previous,
        Err(error) => {
            let _ = conn.disconnect().await;
            return Err(error);
        }
    };
    if has_active_applying(&previous) {
        let _ = conn.disconnect().await;
        return Err(SyncError::LoopGuardViolation(
            "MySQL connection entered guarded statement with active @bifrost_applying state".into(),
        ));
    }
    if fault == Some(GuardFault::FailSetContext) {
        let _ = conn.disconnect().await;
        return Err(SyncError::LoopGuardViolation(
            "injected failure setting MySQL statement guard".into(),
        ));
    }
    if let Err(error) = conn
        .exec_drop(SET_CONTEXT, Params::Positional(context))
        .await
    {
        let _ = conn.disconnect().await;
        return Err(mysql_error("set MySQL statement guard", error));
    }
    let write = conn.exec_drop(sql, params).await;
    let affected_rows = conn.affected_rows();
    if fault == Some(GuardFault::FailRestoreReset) {
        let _ = conn.disconnect().await;
        return Err(SyncError::LoopGuardViolation(
            "injected failure restoring MySQL statement guard".into(),
        ));
    }
    if let Err(error) = conn
        .exec_drop(SET_CONTEXT, Params::Positional(previous.clone()))
        .await
    {
        let _ = conn.disconnect().await;
        return Err(mysql_error("restore MySQL statement guard", error));
    }
    let verified = match read_context(&mut conn).await {
        Ok(current) if fault != Some(GuardFault::CorruptRestoreVerify) => current == previous,
        _ => false,
    };
    if !verified {
        let _ = conn.disconnect().await;
        return Err(SyncError::LoopGuardViolation(
            "MySQL could not verify the restored statement guard".into(),
        ));
    }
    Ok((
        conn,
        write
            .map(|()| affected_rows)
            .map_err(|error| mysql_error("execute guarded MySQL write", error)),
    ))
}

/// Runs a single guarded statement inside its own transaction and evicts the connection on any
/// reset, rollback, or uncertain commit failure.
pub async fn execute_guarded_transaction(
    conn: Conn,
    statement: &ApplyStatement<'_>,
    sql: &str,
    params: Params,
) -> SyncResult<(Conn, SyncResult<u64>)> {
    execute_guarded_transaction_with_fault(conn, statement, sql, params, None).await
}

/// Fault-injectable variant of [`execute_guarded_transaction`] used to verify rollback and
/// uncertain commit eviction.
#[doc(hidden)]
pub async fn execute_guarded_transaction_with_fault(
    mut conn: Conn,
    statement: &ApplyStatement<'_>,
    sql: &str,
    params: Params,
    fault: Option<GuardFault>,
) -> SyncResult<(Conn, SyncResult<u64>)> {
    if let Err(error) = conn.query_drop("START TRANSACTION").await {
        let _ = conn.disconnect().await;
        return Err(mysql_error("start MySQL guarded transaction", error));
    }
    let stmt_fault = match fault {
        Some(GuardFault::UncertainCommit) => None,
        other => other,
    };
    let (mut conn, write) = match execute_guarded_statement_with_fault(
        conn, statement, sql, params, stmt_fault,
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(error) => {
            // `execute_guarded_statement_with_fault` already disconnected `conn` on error.
            return Err(error);
        }
    };
    match write {
        Ok(affected) => {
            if let Err(error) = conn.query_drop("COMMIT").await {
                let _ = conn.disconnect().await;
                return Err(mysql_error("commit MySQL guarded transaction", error));
            }
            if fault == Some(GuardFault::UncertainCommit) {
                // Inject connection/result loss AFTER COMMIT was sent and executed on MySQL,
                // modeling uncertain commit outcome where caller cannot trust or ACK and must
                // evict the connection from the pool.
                let _ = conn.disconnect().await;
                return Err(SyncError::TransactionError {
                    kind: TransactionKind::Other,
                    message: "MySQL guarded commit outcome is uncertain after COMMIT dispatch; connection evicted"
                        .into(),
                });
            }
            Ok((conn, Ok(affected)))
        }
        Err(dml_error) => {
            if let Err(error) = conn.query_drop("ROLLBACK").await {
                let _ = conn.disconnect().await;
                return Err(mysql_error("rollback MySQL guarded transaction", error));
            }
            Ok((conn, Err(dml_error)))
        }
    }
}

impl ApplyStatement<'_> {
    fn parameters(&self) -> SyncResult<Vec<Value>> {
        MySql55Dialect.quote_identifier(self.schema)?;
        MySql55Dialect.quote_identifier(self.table)?;
        if self.origin.trim().is_empty()
            || self.peer_version.generation == 0
            || !matches!(
                (self.op, self.old_key, self.new_key),
                (OpType::Insert, None, Some(_))
                    | (OpType::Update, Some(_), Some(_))
                    | (OpType::Delete, Some(_), None)
            )
        {
            return Err(SyncError::InvalidEventOrigin(
                "invalid MySQL guarded statement scope or peer evidence".into(),
            ));
        }
        let op = match self.op {
            OpType::Insert => "I",
            OpType::Update => "U",
            OpType::Delete => "D",
        };
        let encode_key = |key: Option<&PkPayload>| -> SyncResult<Value> {
            Ok(key.map(PkPayload::encode).transpose()?.into())
        };
        let bytes = match (&self.peer_image.row, self.op) {
            (None, OpType::Delete) => None,
            (None, _) => {
                return Err(SyncError::PayloadVerificationFailed(
                    "guarded MySQL write is missing its confirmed peer row".into(),
                ));
            }
            (Some(_row), OpType::Delete) => {
                return Err(SyncError::PayloadVerificationFailed(
                    "guarded MySQL delete must not carry a peer row".into(),
                ));
            }
            (Some(row), _) => {
                if row.mapping_fingerprint() != self.peer_image.mapping_fingerprint {
                    return Err(SyncError::SchemaMismatch(
                        "peer row does not match the guarded mapping".into(),
                    ));
                }
                // Provenance is authoritative: a decoded image carries its exact captured wire
                // bytes and must match the confirmed digest. A mismatch fails closed rather than
                // silently re-encoding.
                let bytes = match row.wire_bytes() {
                    Some(wire) => {
                        let digest: [u8; 32] = Sha256::digest(wire).into();
                        if digest != self.peer_image.image_digest {
                            return Err(SyncError::PayloadVerificationFailed(
                                "peer row wire bytes do not match the confirmed digest".into(),
                            ));
                        }
                        wire.to_vec()
                    }
                    None => {
                        let encoded = row.encode(RowPayloadLimits::UNBOUNDED)?;
                        let digest: [u8; 32] = Sha256::digest(&encoded).into();
                        if digest != self.peer_image.image_digest {
                            return Err(SyncError::PayloadVerificationFailed(
                                "peer row encoding does not match the confirmed digest".into(),
                            ));
                        }
                        encoded
                    }
                };
                Some(bytes)
            }
        };
        let digest = bytes
            .as_ref()
            .map_or_else(PeerImageEvidence::tombstone_digest, |bytes| {
                Sha256::digest(bytes).into()
            });
        if digest != self.peer_image.image_digest {
            return Err(SyncError::PayloadVerificationFailed(
                "guarded MySQL write has inconsistent peer row evidence".into(),
            ));
        }
        let mut peer = Vec::with_capacity(80);
        peer.extend(self.peer_version.generation.to_be_bytes());
        peer.extend(self.peer_version.version.to_be_bytes());
        peer.extend(self.peer_image.mapping_fingerprint.0);
        peer.extend(self.peer_image.image_digest);
        Ok(vec![
            Value::UInt(1),
            self.origin.into(),
            format!("{}.{}", self.schema, self.table).into(),
            op.into(),
            encode_key(self.old_key)?,
            encode_key(self.new_key)?,
            Value::Bytes(peer),
            bytes.into(),
        ])
    }
}

/// Locks `sync_pipeline_state` for `pipeline_id` (`SELECT ... FOR UPDATE`), verifies its live
/// `(source_generation, lease_epoch)` against `context`, and returns `(source_generation, lease_epoch, fence_seq)`.
async fn lock_and_read_pipeline_fence(
    conn: &mut Conn,
    pipeline_schema: &str,
    context: &BidirectionalApplyContext,
) -> SyncResult<(u64, u64, u64)> {
    let Some(expected_gen) = context.target_generation() else {
        return Err(SyncError::ConflictPending(
            "target apply context lacks configured target generation for fence verification".into(),
        ));
    };
    let expected_epoch = context.apply_context().lease_epoch.0;
    let state_table = MySql55Dialect.qualified_name(pipeline_schema, PIPELINE_STATE_TABLE)?;
    let row: Option<(u64, u64, u64)> = conn
        .exec_first(
            format!(
                "SELECT `source_generation`, `lease_epoch`, `fence_seq` FROM {state_table} \
                 WHERE BINARY `pipeline_id` = BINARY ? FOR UPDATE"
            ),
            (&context.apply_context().scope.pipeline_id,),
        )
        .await
        .map_err(|e| mysql_error("lock MySQL pipeline fence state", e))?;
    let Some((live_gen, live_epoch, fence_seq)) = row else {
        return Err(SyncError::LeaseLost(format!(
            "missing sync_pipeline_state fence row for pipeline {:?}",
            context.apply_context().scope.pipeline_id
        )));
    };
    if live_gen != expected_gen || live_epoch != expected_epoch || fence_seq == 0 {
        return Err(SyncError::LeaseLost(format!(
            "target pipeline fence mismatch: live=({live_gen}, {live_epoch}, {fence_seq}), expected=({expected_gen}, {expected_epoch})"
        )));
    }
    Ok((live_gen, live_epoch, fence_seq))
}

/// Locks both `sync_pipeline_state` and the target primary key row/gap inside the caller's open
/// transaction (`START TRANSACTION`), proves zero matching rows exist on `target_table`, and
/// attaches an internal HMAC-signed `ConfirmedAbsentProof` bound to `event.event_id`,
/// `(live_gen, live_epoch, live_fence_seq)`, and target PK.
pub async fn observe_absent_peer_in_tx(
    conn: &mut Conn,
    pipeline_schema: &str,
    target_schema: &str,
    target_table: &TableSchema,
    context: &BidirectionalApplyContext,
    mapping_fingerprint: MappingFingerprint,
    event: &mut OutboxEvent,
) -> SyncResult<()> {
    let Some(proof_key) = context.absent_proof_key() else {
        return Err(SyncError::ConflictPending(
            "cannot observe target peer absence without configured HMAC proof key".into(),
        ));
    };
    let (live_gen, live_epoch, fence_seq) =
        lock_and_read_pipeline_fence(conn, pipeline_schema, context).await?;
    let tx_conn_id: u64 = conn
        .query_first("SELECT CONNECTION_ID()")
        .await
        .map_err(|e| mysql_error("read target guard connection id", e))?
        .ok_or_else(|| {
            SyncError::LoopGuardViolation("missing target guard connection id".into())
        })?;
    let fence_token =
        format!("mysql-tx:{tx_conn_id}:gen:{live_gen}:ep:{live_epoch}:seq:{fence_seq}");

    let keys_to_confirm: Vec<PkPayload> = event
        .causality
        .as_ref()
        .map(|causality| {
            causality
                .keys
                .iter()
                .filter(|entry| {
                    entry.peer_image.is_none()
                        || !entry.baseline.contains_key(context.target_node_id())
                })
                .map(|entry| entry.key.clone())
                .collect()
        })
        .unwrap_or_default();

    for key in keys_to_confirm {
        let (qualified_target, predicate, params) =
            row_key_predicate(target_schema, target_table, &key)?;
        let count: Option<u64> = conn
            .exec_first(
                format!("SELECT COUNT(*) FROM {qualified_target} WHERE {predicate} FOR UPDATE"),
                Params::Positional(params),
            )
            .await
            .map_err(|e| mysql_error("lock and check target primary key absence", e))?;
        let observed = count.ok_or_else(|| {
            SyncError::SchemaMismatch("target primary key absence query returned no count".into())
        })?;
        let obs =
            GuardedAbsentObservation::new(live_gen, live_epoch, fence_seq, &fence_token, observed)?;
        let proof = PeerImageEvidence::confirmed_absent(
            proof_key,
            context.target_node_id(),
            event.event_id,
            &event.table_name,
            &key,
            mapping_fingerprint,
            obs,
        )?;
        context.confirm_absent_peer(event, &key, proof)?;
    }
    Ok(())
}

/// Re-reads and locks `sync_pipeline_state` inside the active target apply transaction and checks
/// every `(0, 0)` absent proof on `event` against the live DB `(source_generation, lease_epoch,
/// fence_seq)` and `event.event_id`.
pub async fn verify_event_absent_fences_in_tx(
    conn: &mut Conn,
    pipeline_schema: &str,
    context: &BidirectionalApplyContext,
    event: &OutboxEvent,
) -> SyncResult<()> {
    let (live_gen, live_epoch, fence_seq) =
        lock_and_read_pipeline_fence(conn, pipeline_schema, context).await?;
    context.verify_absent_proofs_against_fence(event, live_gen, live_epoch, fence_seq)
}

fn has_active_applying(previous: &[Value]) -> bool {
    match previous.first() {
        None | Some(Value::NULL) | Some(Value::Int(0)) | Some(Value::UInt(0)) => false,
        Some(Value::Bytes(bytes)) if bytes == b"0" => false,
        _ => true,
    }
}

async fn read_context(conn: &mut Conn) -> SyncResult<Vec<Value>> {
    let row: Row = conn
        .exec_first(SELECT_CONTEXT, ())
        .await
        .map_err(|error| mysql_error("read MySQL statement guard", error))?
        .ok_or_else(|| {
            SyncError::LoopGuardViolation("MySQL did not return its statement guard".into())
        })?;
    Ok(row.unwrap())
}
