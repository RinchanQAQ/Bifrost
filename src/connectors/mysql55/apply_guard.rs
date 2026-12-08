//! Loop-guarded MySQL target writes and the fenced target transaction that binds absent-peer
//! proofs to the transaction that observed them.

use std::collections::{BTreeMap, BTreeSet};
use std::marker::PhantomData;

use mysql_async::{Conn, Params, Row, Value, prelude::Queryable};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

use crate::core::conflict::{
    AbsentProofExpectation, AuditKey, GuardedTxnIdentity, PeerImageEvidence, TargetFence,
};
use crate::core::errors::{SyncError, SyncResult, TransactionKind};
use crate::core::metadata::{MappingFingerprint, TableSchema};
use crate::core::models::{
    BidirectionalApplyContext, GuardedAbsentAuthority, GuardedCommitReceipt, GuardedVerifiedEvent,
    OpType, OutboxEvent, PkPayload, RowVersion,
};
use crate::core::row_payload::RowPayloadLimits;
use crate::core::traits::DdlDialect;

use super::{
    dialect::{MySql55Dialect, PIPELINE_STATE_TABLE},
    metadata::MySql55MetadataInspector,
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
    match guarded_statement_on(&mut conn, statement, sql, params, fault).await {
        Ok(write) => Ok((conn, write.map(|counted| counted.affected))),
        Err(error) => {
            let _ = conn.disconnect().await;
            Err(error)
        }
    }
}

/// Sets, uses, restores, and verifies the loop guard on `conn`. The outer error means the guard
/// state is uncertain and the connection must be discarded; the inner result is the DML outcome.
async fn guarded_statement_on(
    conn: &mut Conn,
    statement: &ApplyStatement<'_>,
    sql: &str,
    params: Params,
    fault: Option<GuardFault>,
) -> SyncResult<SyncResult<DmlCount>> {
    let context = statement.parameters()?;
    if fault == Some(GuardFault::FailReadBefore) {
        return Err(SyncError::LoopGuardViolation(
            "injected failure reading MySQL statement guard".into(),
        ));
    }
    let previous = read_context(conn).await?;
    if has_active_applying(&previous) {
        return Err(SyncError::LoopGuardViolation(
            "MySQL connection entered guarded statement with active @bifrost_applying state".into(),
        ));
    }
    if fault == Some(GuardFault::FailSetContext) {
        return Err(SyncError::LoopGuardViolation(
            "injected failure setting MySQL statement guard".into(),
        ));
    }
    conn.exec_drop(SET_CONTEXT, Params::Positional(context))
        .await
        .map_err(|error| mysql_error("set MySQL statement guard", error))?;
    let write = conn.exec_drop(sql, params).await;
    let counted = DmlCount {
        affected: conn.affected_rows(),
        matched: rows_matched(&conn.info()),
    };
    if fault == Some(GuardFault::FailRestoreReset) {
        return Err(SyncError::LoopGuardViolation(
            "injected failure restoring MySQL statement guard".into(),
        ));
    }
    conn.exec_drop(SET_CONTEXT, Params::Positional(previous.clone()))
        .await
        .map_err(|error| mysql_error("restore MySQL statement guard", error))?;
    let verified = match read_context(conn).await {
        Ok(current) if fault != Some(GuardFault::CorruptRestoreVerify) => current == previous,
        _ => false,
    };
    if !verified {
        return Err(SyncError::LoopGuardViolation(
            "MySQL could not verify the restored statement guard".into(),
        ));
    }
    Ok(write
        .map(|()| counted)
        .map_err(|error| mysql_error("execute guarded MySQL write", error)))
}

/// Row counts reported by MySQL for one DML statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DmlCount {
    affected: u64,
    /// `Rows matched` from the UPDATE info string (counts unchanged rows too).
    matched: Option<u64>,
}

fn rows_matched(info: &str) -> Option<u64> {
    let rest = info.split("Rows matched:").nth(1)?.trim_start();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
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

/// Locks `sync_pipeline_state` for the context pipeline (`SELECT ... FOR UPDATE`) and verifies its
/// live `(source_generation, lease_epoch)` against `context`.
async fn lock_and_read_pipeline_fence(
    conn: &mut Conn,
    pipeline_schema: &str,
    context: &BidirectionalApplyContext,
) -> SyncResult<TargetFence> {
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
    let Some((generation, lease_epoch, fence_seq)) = row else {
        return Err(SyncError::LeaseLost(format!(
            "missing sync_pipeline_state fence row for pipeline {:?}",
            context.apply_context().scope.pipeline_id
        )));
    };
    if generation != expected_gen || lease_epoch != expected_epoch || fence_seq == 0 {
        return Err(SyncError::LeaseLost(format!(
            "target pipeline fence mismatch: live=({generation}, {lease_epoch}, {fence_seq}), expected=({expected_gen}, {expected_epoch})"
        )));
    }
    Ok(TargetFence {
        generation,
        lease_epoch,
        fence_seq,
    })
}

/// Verified mapping from one source table to an InnoDB target table, read from the live target
/// database. The guarded transaction derives every target table, primary key, and mapping
/// fingerprint from these mappings and the event; callers never pass them per call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedTargetMapping {
    source_table: String,
    target: TableSchema,
    qualified_target: String,
    fingerprint: MappingFingerprint,
}

impl GuardedTargetMapping {
    /// Inspects `target_schema.target_table` on the live target and binds it to `source_table`
    /// and the shared mapping fingerprint.
    pub async fn inspect(
        inspector: &MySql55MetadataInspector,
        source_table: &str,
        target_schema: &str,
        target_table: &str,
        fingerprint: MappingFingerprint,
    ) -> SyncResult<Self> {
        MySql55Dialect.quote_identifier(source_table)?;
        let target = inspector
            .preflight_table(target_schema, target_table)
            .await?;
        if !target
            .storage_engine
            .as_deref()
            .is_some_and(|engine| engine.eq_ignore_ascii_case("InnoDB"))
            || target.primary_key.is_empty()
        {
            return Err(SyncError::SchemaMismatch(format!(
                "guarded target `{target_schema}`.`{target_table}` must be an InnoDB table with a primary key"
            )));
        }
        Ok(Self {
            source_table: source_table.to_owned(),
            qualified_target: format!("{}.{}", target.schema_name, target.table_name),
            target,
            fingerprint,
        })
    }

    pub fn source_table(&self) -> &str {
        &self.source_table
    }

    pub fn target(&self) -> &TableSchema {
        &self.target
    }

    pub fn fingerprint(&self) -> MappingFingerprint {
        self.fingerprint
    }
}

/// Absent proofs observed for one event inside one guarded transaction. Not constructible,
/// cloneable, or storable outside the borrow of the transaction that produced it.
pub struct AbsentProofs<'t> {
    event_id: u64,
    source_table: String,
    txn: GuardedTxnIdentity,
    proofs: Vec<(PkPayload, PeerImageEvidence)>,
    _txn: PhantomData<&'t GuardedApplyTxn>,
}

impl AbsentProofs<'_> {
    pub fn len(&self) -> usize {
        self.proofs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.proofs.is_empty()
    }
}

impl std::fmt::Debug for AbsentProofs<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AbsentProofs")
            .field("event_id", &self.event_id)
            .field("source_table", &self.source_table)
            .field("keys", &self.proofs.len())
            .finish_non_exhaustive()
    }
}

/// An event whose causal evidence, including every absent proof, was verified inside the
/// borrowing guarded transaction against its live fence and identity.
pub struct GuardedEvent<'t> {
    event: OutboxEvent,
    txn: GuardedTxnIdentity,
    _txn: PhantomData<&'t GuardedApplyTxn>,
}

impl GuardedEvent<'_> {
    pub fn event(&self) -> &OutboxEvent {
        &self.event
    }
}

impl std::fmt::Debug for GuardedEvent<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardedEvent")
            .field("event_id", &self.event.event_id)
            .finish_non_exhaustive()
    }
}

/// One business-row write of a verified event. The target table and primary key are never
/// supplied: `Delete` targets the event's old key and `Insert`/`Update` its new key, on the
/// table of the event's verified mapping. Columns are non-key target columns only.
#[derive(Debug, Clone, Copy)]
pub enum GuardedWrite<'a> {
    /// `INSERT` the new key; exactly one row must be inserted.
    Insert { columns: &'a [(&'a str, Value)] },
    /// `UPDATE` the row at the new key; exactly one row must match.
    Update { columns: &'a [(&'a str, Value)] },
    /// `DELETE` the old key; exactly one row must be deleted.
    Delete,
}

/// Writes an event needs before its transaction may produce a receipt.
#[derive(Debug, Clone, Copy)]
struct RequiredWrites {
    delete_old: bool,
    write_new: bool,
}

impl RequiredWrites {
    fn of(event: &OutboxEvent) -> Self {
        match event.op_type {
            OpType::Insert => Self {
                delete_old: false,
                write_new: true,
            },
            OpType::Update => Self {
                delete_old: event.old_pk != event.new_pk,
                write_new: true,
            },
            OpType::Delete => Self {
                delete_old: true,
                write_new: false,
            },
        }
    }
}

/// Connection and write ledger of one guarded transaction, guarded together.
struct TxnState {
    conn: Option<Conn>,
    writes: Vec<EventWrites>,
}

#[derive(Debug, Clone)]
struct EventWrites {
    verified: GuardedVerifiedEvent,
    deleted_old: bool,
    wrote_new: bool,
}

impl EventWrites {
    fn is_complete(&self) -> bool {
        let needs = RequiredWrites::of(&self.verified.event);
        (!needs.delete_old || self.deleted_old) && (!needs.write_new || self.wrote_new)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RowExpectation {
    Affected,
    Matched,
}

/// Builds the DML for `write` on the mapped target table and derived key.
fn guarded_dml(
    target: &TableSchema,
    key: &PkPayload,
    write: &GuardedWrite<'_>,
) -> SyncResult<(String, Params, RowExpectation)> {
    let (qualified, predicate, key_params) = row_key_predicate(&target.schema_name, target, key)?;
    let columns: &[(&str, Value)] = match write {
        GuardedWrite::Insert { columns } | GuardedWrite::Update { columns } => columns,
        GuardedWrite::Delete => &[],
    };
    let mut seen = BTreeSet::new();
    let mut quoted = Vec::with_capacity(columns.len());
    for (name, _) in columns {
        if !target.columns.iter().any(|column| &column.name == name)
            || target.primary_key.iter().any(|pk| pk == name)
            || !seen.insert(*name)
        {
            return Err(SyncError::SchemaMismatch(format!(
                "column {name:?} is not a distinct non-key column of the mapped target table"
            )));
        }
        quoted.push(MySql55Dialect.quote_identifier(name)?);
    }
    let values = columns.iter().map(|(_, value)| value.clone());
    Ok(match write {
        GuardedWrite::Delete => (
            format!("DELETE FROM {qualified} WHERE {predicate}"),
            Params::Positional(key_params),
            RowExpectation::Affected,
        ),
        GuardedWrite::Insert { .. } => {
            let mut names = target
                .primary_key
                .iter()
                .map(|pk| MySql55Dialect.quote_identifier(pk))
                .collect::<SyncResult<Vec<_>>>()?;
            names.extend(quoted);
            let placeholders = vec!["?"; names.len()].join(", ");
            let mut params = key_params;
            params.extend(values);
            (
                format!(
                    "INSERT INTO {qualified} ({}) VALUES ({placeholders})",
                    names.join(", ")
                ),
                Params::Positional(params),
                RowExpectation::Affected,
            )
        }
        GuardedWrite::Update { .. } => {
            let assignments = if quoted.is_empty() {
                let pk = MySql55Dialect.quote_identifier(&target.primary_key[0])?;
                format!("{pk} = {pk}")
            } else {
                quoted
                    .iter()
                    .map(|name| format!("{name} = ?"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let mut params: Vec<Value> = values.collect();
            params.extend(key_params);
            (
                format!("UPDATE {qualified} SET {assignments} WHERE {predicate}"),
                Params::Positional(params),
                RowExpectation::Matched,
            )
        }
    })
}

/// One fenced target InnoDB transaction (SPEC §3.8.1, §7.5, §7.6). It owns the connection, holds
/// the `sync_pipeline_state` row lock from `begin` until `commit`/`rollback`, and is the only
/// way to observe absence, verify, and write: every step runs on the same session inside the
/// same REPEATABLE READ transaction, so the primary-key gap locks taken while observing absence
/// still protect the key when the business row is written.
///
/// Any database error, uncertain guard state, or drop without commit discards the connection,
/// which rolls the transaction back on the server.
pub struct GuardedApplyTxn {
    /// The connection and the write ledger live under ONE lock: every write and its ledger
    /// update happen atomically, and commit inspects the same state with exclusive ownership.
    inner: Mutex<TxnState>,
    context: BidirectionalApplyContext,
    proof_key: AuditKey,
    pipeline_schema: String,
    mappings: BTreeMap<String, GuardedTargetMapping>,
    fence: TargetFence,
    identity: GuardedTxnIdentity,
}

impl std::fmt::Debug for GuardedApplyTxn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardedApplyTxn")
            .field("pipeline_schema", &self.pipeline_schema)
            .field("fence", &self.fence)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

impl GuardedApplyTxn {
    /// Starts a REPEATABLE READ transaction on `conn`, locks the pipeline fence row, and draws
    /// the transaction nonce. The connection is discarded on failure.
    pub async fn begin(
        mut conn: Conn,
        pipeline_schema: &str,
        context: &BidirectionalApplyContext,
        mappings: impl IntoIterator<Item = GuardedTargetMapping>,
    ) -> SyncResult<Self> {
        match Self::begin_on(&mut conn, pipeline_schema, context, mappings).await {
            Ok((proof_key, mappings, fence, identity)) => Ok(Self {
                inner: Mutex::new(TxnState {
                    conn: Some(conn),
                    writes: Vec::new(),
                }),
                context: context.clone(),
                proof_key,
                pipeline_schema: pipeline_schema.to_owned(),
                mappings,
                fence,
                identity,
            }),
            Err(error) => {
                let _ = conn.disconnect().await;
                Err(error)
            }
        }
    }

    async fn begin_on(
        conn: &mut Conn,
        pipeline_schema: &str,
        context: &BidirectionalApplyContext,
        mappings: impl IntoIterator<Item = GuardedTargetMapping>,
    ) -> SyncResult<(
        AuditKey,
        BTreeMap<String, GuardedTargetMapping>,
        TargetFence,
        GuardedTxnIdentity,
    )> {
        let (Some(proof_key), Some(_)) = (context.absent_proof_key(), context.target_generation())
        else {
            return Err(SyncError::ConflictPending(
                "guarded target transaction requires target generation and HMAC proof key".into(),
            ));
        };
        MySql55Dialect.quote_identifier(pipeline_schema)?;
        let mut by_source = BTreeMap::new();
        for mapping in mappings {
            if by_source
                .insert(mapping.source_table.clone(), mapping)
                .is_some()
            {
                return Err(SyncError::ConfigurationError(
                    "guarded target transaction has duplicate source table mappings".into(),
                ));
            }
        }
        if by_source.is_empty() {
            return Err(SyncError::ConfigurationError(
                "guarded target transaction requires at least one verified table mapping".into(),
            ));
        }
        let previous = read_context(conn).await?;
        if has_active_applying(&previous) {
            return Err(SyncError::LoopGuardViolation(
                "guarded target transaction started on a connection with active @bifrost_applying"
                    .into(),
            ));
        }
        let (connection_id, unsafe_gaps): (u64, u64) = conn
            .query_first("SELECT CONNECTION_ID(), @@GLOBAL.innodb_locks_unsafe_for_binlog")
            .await
            .map_err(|e| mysql_error("read guarded transaction session", e))?
            .ok_or_else(|| {
                SyncError::LoopGuardViolation("missing guarded transaction session".into())
            })?;
        if unsafe_gaps != 0 {
            return Err(SyncError::ConfigurationError(
                "innodb_locks_unsafe_for_binlog disables the gap locks that keep observed absence stable"
                    .into(),
            ));
        }
        conn.query_drop("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ")
            .await
            .map_err(|e| mysql_error("select guarded transaction isolation", e))?;
        conn.query_drop("START TRANSACTION")
            .await
            .map_err(|e| mysql_error("start guarded target transaction", e))?;
        let fence = lock_and_read_pipeline_fence(conn, pipeline_schema, context).await?;
        let mut nonce = [0_u8; 32];
        SystemRandom::new().fill(&mut nonce).map_err(|_| {
            SyncError::LoopGuardViolation("could not draw guarded transaction nonce".into())
        })?;
        Ok((
            proof_key.clone(),
            by_source,
            fence,
            GuardedTxnIdentity::new(connection_id, nonce),
        ))
    }

    pub fn fence(&self) -> TargetFence {
        self.fence
    }

    pub fn identity(&self) -> &GuardedTxnIdentity {
        &self.identity
    }

    /// Locks each event key whose peer baseline is unknown on its derived target table
    /// (`SELECT COUNT(*) ... FOR UPDATE`) and signs an absent proof bound to this transaction.
    /// A present row fails with `ConflictPending` and leaves the transaction usable.
    pub async fn observe_absent(&self, event: &OutboxEvent) -> SyncResult<AbsentProofs<'_>> {
        let mapping = self.mapping_for(event)?;
        let keys = self.keys_needing_absence(event)?;
        let mut proofs = Vec::with_capacity(keys.len());
        let mut guard = self.inner.lock().await;
        let guard = &mut guard.conn;
        for key in keys {
            let (qualified, predicate, params) =
                row_key_predicate(&mapping.target.schema_name, &mapping.target, &key)?;
            let conn = live_conn(guard)?;
            let count: Option<u64> = match conn
                .exec_first(
                    format!("SELECT COUNT(*) FROM {qualified} WHERE {predicate} FOR UPDATE"),
                    Params::Positional(params),
                )
                .await
            {
                Ok(count) => count,
                Err(error) => {
                    discard(guard).await;
                    return Err(mysql_error(
                        "lock and check target primary key absence",
                        error,
                    ));
                }
            };
            let observed = count.ok_or_else(|| {
                SyncError::SchemaMismatch(
                    "target primary key absence query returned no count".into(),
                )
            })?;
            let proof = PeerImageEvidence::confirmed_absent(
                &self.proof_key,
                &AbsentProofExpectation {
                    target_node_id: self.context.target_node_id(),
                    event_id: event.event_id,
                    source_table: &event.table_name,
                    target_table: &mapping.qualified_target,
                    key: &key,
                    mapping_fingerprint: mapping.fingerprint,
                    fence: self.fence,
                    txn: &self.identity,
                },
                observed,
            )?;
            proofs.push((key, proof));
        }
        Ok(AbsentProofs {
            event_id: event.event_id,
            source_table: event.table_name.clone(),
            txn: self.identity.clone(),
            proofs,
            _txn: PhantomData,
        })
    }

    /// Re-locks the fence row, checks the session, attaches `proofs`, and validates the complete
    /// event with this transaction as the mandatory absent-proof authority. Missing, extra,
    /// foreign, or replayed proofs fail closed.
    pub async fn verify(
        &self,
        event: &OutboxEvent,
        proofs: AbsentProofs<'_>,
    ) -> SyncResult<GuardedEvent<'_>> {
        if proofs.txn != self.identity {
            return Err(SyncError::PayloadVerificationFailed(
                "absent proofs were observed in a different guarded target transaction".into(),
            ));
        }
        if proofs.event_id != event.event_id || proofs.source_table != event.table_name {
            return Err(SyncError::PayloadVerificationFailed(
                "absent proofs belong to another event".into(),
            ));
        }
        let mapping = self.mapping_for(event)?;
        let needed: BTreeSet<Vec<u8>> = self
            .keys_needing_absence(event)?
            .iter()
            .map(PkPayload::encode)
            .collect::<Result<_, _>>()?;
        let supplied: BTreeSet<Vec<u8>> = proofs
            .proofs
            .iter()
            .map(|(key, _)| key.encode())
            .collect::<Result<_, _>>()?;
        if supplied.len() != proofs.proofs.len() || supplied != needed {
            return Err(SyncError::ConflictPending(
                "every unknown peer baseline requires exactly one absent proof from this transaction"
                    .into(),
            ));
        }
        self.recheck_fence().await?;
        let mut completed = event.clone();
        for (key, proof) in proofs.proofs {
            self.context
                .attach_absent_peer(&mut completed, &key, proof)?;
        }
        self.context.validate_event_in_guarded_txn(
            &completed,
            &GuardedAbsentAuthority {
                target_table: &mapping.qualified_target,
                mapping_fingerprint: mapping.fingerprint,
                fence: self.fence,
                txn: &self.identity,
            },
        )?;
        Ok(GuardedEvent {
            event: completed,
            txn: self.identity.clone(),
            _txn: PhantomData,
        })
    }

    /// Writes one business row for `event` under the loop guard. The target table and primary key
    /// come only from the verified event and its [`GuardedTargetMapping`]: `Delete` removes the
    /// event's old key, `Insert`/`Update` write its new key. The caller supplies only non-key
    /// column values. INSERT and DELETE must affect exactly one row and UPDATE must match exactly
    /// one row; anything else (and any database error) discards the transaction, so no receipt
    /// is produced.
    pub async fn execute(
        &self,
        event: &GuardedEvent<'_>,
        write: GuardedWrite<'_>,
    ) -> SyncResult<()> {
        self.execute_with_fault(event, write, None).await
    }

    #[doc(hidden)]
    pub async fn execute_with_fault(
        &self,
        event: &GuardedEvent<'_>,
        write: GuardedWrite<'_>,
        fault: Option<GuardFault>,
    ) -> SyncResult<()> {
        if event.txn != self.identity {
            return Err(SyncError::PayloadVerificationFailed(
                "event was verified in a different guarded target transaction".into(),
            ));
        }
        let verified = &event.event;
        let mapping = self.mapping_for(verified)?;
        let needs = RequiredWrites::of(verified);
        let (key, deletes) = match write {
            GuardedWrite::Delete if needs.delete_old => (verified.old_pk.as_ref(), true),
            GuardedWrite::Insert { .. } | GuardedWrite::Update { .. } if needs.write_new => {
                (verified.new_pk.as_ref(), false)
            }
            _ => {
                return Err(SyncError::UnsupportedOperation(format!(
                    "{write:?} is not part of the {:?} event {}",
                    verified.op_type, verified.event_id
                )));
            }
        };
        let key = key.ok_or_else(|| {
            SyncError::ConflictPending("guarded write lacks its primary key".into())
        })?;
        let (sql, params, expectation) = guarded_dml(&mapping.target, key, &write)?;
        // The loop-guard scope follows the event (a PK move runs both writes under its UPDATE
        // scope with the new row image), exactly as captured.
        let scope_key = match verified.op_type {
            OpType::Delete => verified.old_pk.as_ref(),
            OpType::Insert | OpType::Update => verified.new_pk.as_ref(),
        };
        let peer_image = if verified.op_type == OpType::Delete {
            PeerImageEvidence {
                mapping_fingerprint: mapping.fingerprint,
                image_digest: PeerImageEvidence::tombstone_digest(),
                row: None,
                absent_proof: None,
            }
        } else {
            let row = verified.new_row_payload.clone().ok_or_else(|| {
                SyncError::PayloadVerificationFailed("guarded write lacks its new row".into())
            })?;
            let image_digest = match row.wire_bytes() {
                Some(wire) => Sha256::digest(wire).into(),
                None => row.digest(RowPayloadLimits::UNBOUNDED)?,
            };
            PeerImageEvidence {
                mapping_fingerprint: mapping.fingerprint,
                image_digest,
                row: Some(row),
                absent_proof: None,
            }
        };
        let version = verified
            .causality
            .as_ref()
            .and_then(|causality| causality.keys.iter().find(|e| Some(&e.key) == scope_key))
            .map(|evidence| evidence.new_version)
            .ok_or_else(|| {
                SyncError::ConflictPending("guarded write lacks causal evidence for its key".into())
            })?;
        let statement = ApplyStatement {
            schema: &mapping.target.schema_name,
            table: &mapping.target.table_name,
            op: verified.op_type,
            old_key: verified.old_pk.as_ref(),
            new_key: verified.new_pk.as_ref(),
            origin: self.context.origin_node_id(),
            peer_version: RowVersion {
                generation: verified.source_generation,
                version,
            },
            peer_image: &peer_image,
        };
        // Ledger check, DML, and ledger update all happen under the single state lock.
        let mut state = self.inner.lock().await;
        let state = &mut *state;
        let index = match state
            .writes
            .iter()
            .position(|entry| entry.verified.event == *verified)
        {
            Some(index) => index,
            None => {
                state.writes.push(EventWrites {
                    verified: GuardedVerifiedEvent {
                        previously_applied: false,
                        event: verified.clone(),
                        target_table: mapping.qualified_target.clone(),
                        mapping_fingerprint: mapping.fingerprint,
                    },
                    deleted_old: false,
                    wrote_new: false,
                });
                state.writes.len() - 1
            }
        };
        let entry = &state.writes[index];
        if (deletes && entry.deleted_old) || (!deletes && entry.wrote_new) {
            return Err(SyncError::UnsupportedOperation(format!(
                "event {} already has its {} write in this transaction",
                verified.event_id,
                if deletes { "old-key" } else { "new-key" }
            )));
        }
        let conn = live_conn(&mut state.conn)?;
        let outcome = guarded_statement_on(conn, &statement, &sql, params, fault).await;
        let counted = match outcome {
            Ok(Ok(counted)) => counted,
            Ok(Err(error)) | Err(error) => {
                discard(&mut state.conn).await;
                return Err(error);
            }
        };
        let observed = match expectation {
            RowExpectation::Affected => Some(counted.affected),
            RowExpectation::Matched => counted.matched,
        };
        if observed != Some(1) {
            discard(&mut state.conn).await;
            return Err(SyncError::ConflictPending(format!(
                "guarded {expectation:?} count for event {} on {} was {observed:?}, expected exactly 1; transaction discarded",
                verified.event_id, mapping.qualified_target
            )));
        }
        let entry = &mut state.writes[index];
        if deletes {
            entry.deleted_old = true;
        } else {
            entry.wrote_new = true;
        }
        Ok(())
    }

    /// Commits and returns the connection plus the receipt naming every event fully written here.
    /// An event with a missing required write rolls the transaction back instead. A failed or
    /// uncertain commit discards the connection and returns an error (no ACK).
    pub async fn commit(self) -> SyncResult<(Conn, GuardedCommitReceipt)> {
        self.commit_with_fault(None).await
    }

    #[doc(hidden)]
    pub async fn commit_with_fault(
        mut self,
        fault: Option<GuardFault>,
    ) -> SyncResult<(Conn, GuardedCommitReceipt)> {
        // Exclusive ownership: no write can be in flight, and the ledger checked here is the
        // exact state the connection's transaction reflects.
        let state = self.inner.get_mut();
        let mut conn = state.conn.take().ok_or_else(discarded_error)?;
        let writes = std::mem::take(&mut state.writes);
        if let Some(incomplete) = writes.iter().find(|entry| !entry.is_complete()) {
            let event_id = incomplete.verified.event.event_id;
            let _ = conn.disconnect().await;
            return Err(SyncError::ConflictPending(format!(
                "event {event_id} is missing a required target write; guarded transaction rolled back"
            )));
        }
        if let Err(error) = conn.query_drop("COMMIT").await {
            let _ = conn.disconnect().await;
            return Err(SyncError::TransactionError {
                kind: TransactionKind::Other,
                message: format!("guarded target COMMIT outcome is uncertain: {error}"),
            });
        }
        if fault == Some(GuardFault::UncertainCommit) {
            let _ = conn.disconnect().await;
            return Err(SyncError::TransactionError {
                kind: TransactionKind::Other,
                message: "injected uncertain guarded target COMMIT; connection evicted".into(),
            });
        }
        let events = writes.into_iter().map(|entry| entry.verified).collect();
        Ok((
            conn,
            GuardedCommitReceipt::new(self.identity.clone(), self.fence, events),
        ))
    }

    /// Rolls back and returns the connection; a failed rollback discards it.
    pub async fn rollback(mut self) -> SyncResult<Conn> {
        let mut conn = self
            .inner
            .get_mut()
            .conn
            .take()
            .ok_or_else(discarded_error)?;
        if let Err(error) = conn.query_drop("ROLLBACK").await {
            let _ = conn.disconnect().await;
            return Err(mysql_error("roll back guarded target transaction", error));
        }
        Ok(conn)
    }

    fn mapping_for(&self, event: &OutboxEvent) -> SyncResult<&GuardedTargetMapping> {
        let mapping = self.mappings.get(&event.table_name).ok_or_else(|| {
            SyncError::SchemaMismatch(format!(
                "source table `{}` has no verified guarded target mapping",
                event.table_name
            ))
        })?;
        let image = event
            .new_row_payload
            .as_ref()
            .or(event.old_row_payload.as_ref())
            .ok_or_else(|| {
                SyncError::PayloadVerificationFailed("guarded event lacks a row image".into())
            })?;
        if image.mapping_fingerprint() != mapping.fingerprint {
            return Err(SyncError::SchemaMismatch(
                "event row image does not match the verified target mapping fingerprint".into(),
            ));
        }
        Ok(mapping)
    }

    fn keys_needing_absence(&self, event: &OutboxEvent) -> SyncResult<Vec<PkPayload>> {
        let causality = event
            .causality
            .as_ref()
            .ok_or_else(|| SyncError::ConflictPending("event lacks causal evidence".into()))?;
        let target = self.context.target_node_id();
        let mut keys = Vec::new();
        for entry in &causality.keys {
            match (
                entry.peer_image.is_none(),
                entry.baseline.contains_key(target),
            ) {
                (true, false) => keys.push(entry.key.clone()),
                (false, true) => {}
                _ => {
                    return Err(SyncError::ConflictPending(
                        "peer baseline and peer image evidence are inconsistent".into(),
                    ));
                }
            }
        }
        Ok(keys)
    }

    async fn recheck_fence(&self) -> SyncResult<()> {
        let mut state = self.inner.lock().await;
        let guard = &mut state.conn;
        let conn = live_conn(guard)?;
        let checked: SyncResult<()> = async {
            let session: Option<u64> = conn
                .query_first("SELECT CONNECTION_ID()")
                .await
                .map_err(|e| mysql_error("re-read guarded transaction session", e))?;
            if session != Some(self.identity.connection_id()) {
                return Err(SyncError::LoopGuardViolation(
                    "guarded target transaction session changed".into(),
                ));
            }
            let live =
                lock_and_read_pipeline_fence(conn, &self.pipeline_schema, &self.context).await?;
            if live != self.fence {
                return Err(SyncError::LeaseLost(format!(
                    "target fence changed inside guarded transaction: {live:?} != {:?}",
                    self.fence
                )));
            }
            Ok(())
        }
        .await;
        if checked.is_err() {
            discard(guard).await;
        }
        checked
    }
}

impl Drop for GuardedApplyTxn {
    fn drop(&mut self) {
        // An abandoned transaction must not return to a pool with its locks and loop guard.
        if let Some(conn) = self.inner.get_mut().conn.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            handle.spawn(async move {
                let _ = conn.disconnect().await;
            });
        }
    }
}

fn discarded_error() -> SyncError {
    SyncError::TransactionError {
        kind: TransactionKind::Other,
        message: "guarded target transaction connection was discarded after a failure".into(),
    }
}

fn live_conn(guard: &mut Option<Conn>) -> SyncResult<&mut Conn> {
    guard.as_mut().ok_or_else(discarded_error)
}

async fn discard(guard: &mut Option<Conn>) {
    if let Some(conn) = guard.take() {
        let _ = conn.disconnect().await;
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::metadata::ColumnSchema;
    use crate::core::models::PkComponent;

    fn target() -> TableSchema {
        let column = |name: &str| ColumnSchema {
            name: name.into(),
            data_type: "bigint".into(),
            nullable: name != "id",
            unsigned: false,
            max_length: None,
            precision: None,
            scale: None,
            character_set: None,
            collation: None,
            default_expression: None,
        };
        TableSchema {
            schema_name: "tgt".into(),
            table_name: "peer_items".into(),
            storage_engine: Some("InnoDB".into()),
            columns: vec![column("id"), column("qty")],
            primary_key: vec!["id".into()],
            unique_constraints: vec![],
            foreign_keys: vec![],
        }
    }

    #[test]
    fn guarded_dml_targets_only_the_mapped_table_and_derived_key() {
        let key = PkPayload::new(vec![PkComponent::I64(7)]);
        let qty = [("qty", Value::Int(3))];
        let (sql, params, expect) =
            guarded_dml(&target(), &key, &GuardedWrite::Insert { columns: &qty }).unwrap();
        assert_eq!(
            sql,
            "INSERT INTO `tgt`.`peer_items` (`id`, `qty`) VALUES (?, ?)"
        );
        assert_eq!(
            params,
            Params::Positional(vec![Value::Int(7), Value::Int(3)])
        );
        assert_eq!(expect, RowExpectation::Affected);
        let (sql, params, expect) =
            guarded_dml(&target(), &key, &GuardedWrite::Update { columns: &qty }).unwrap();
        assert_eq!(
            sql,
            "UPDATE `tgt`.`peer_items` SET `qty` = ? WHERE `id` = ?"
        );
        assert_eq!(
            params,
            Params::Positional(vec![Value::Int(3), Value::Int(7)])
        );
        assert_eq!(expect, RowExpectation::Matched);
        let (sql, _, expect) = guarded_dml(&target(), &key, &GuardedWrite::Delete).unwrap();
        assert_eq!(sql, "DELETE FROM `tgt`.`peer_items` WHERE `id` = ?");
        assert_eq!(expect, RowExpectation::Affected);
        // Key columns, unknown columns, and duplicates cannot be written by the caller.
        for columns in [
            &[("id", Value::Int(8))][..],
            &[("other", Value::Int(1))][..],
            &[("qty", Value::Int(1)), ("qty", Value::Int(2))][..],
        ] {
            assert!(matches!(
                guarded_dml(&target(), &key, &GuardedWrite::Update { columns }),
                Err(SyncError::SchemaMismatch(_))
            ));
        }
    }

    #[test]
    fn primary_key_moves_need_both_writes_before_a_receipt() {
        let event = OutboxEvent {
            event_id: 9,
            source_generation: 1,
            origin_node_id: Some("pg".into()),
            table_name: "items".into(),
            op_type: OpType::Update,
            old_pk: Some(PkPayload::new(vec![PkComponent::I64(1)])),
            new_pk: Some(PkPayload::new(vec![PkComponent::I64(2)])),
            old_row_payload: None,
            new_row_payload: None,
            causality: None,
            created_at: chrono::DateTime::UNIX_EPOCH,
        };
        let entry = |deleted_old, wrote_new| EventWrites {
            verified: GuardedVerifiedEvent {
                previously_applied: false,
                event: event.clone(),
                target_table: "tgt.peer_items".into(),
                mapping_fingerprint: MappingFingerprint([0; 32]),
            },
            deleted_old,
            wrote_new,
        };
        assert!(!entry(false, true).is_complete());
        assert!(!entry(true, false).is_complete());
        assert!(entry(true, true).is_complete());
        let same_key = OutboxEvent {
            new_pk: event.old_pk.clone(),
            ..event.clone()
        };
        assert!(!RequiredWrites::of(&same_key).delete_old);
    }

    #[test]
    fn update_row_counts_use_rows_matched() {
        assert_eq!(
            rows_matched("Rows matched: 1  Changed: 0  Warnings: 0"),
            Some(1)
        );
        assert_eq!(
            rows_matched("Rows matched: 0  Changed: 0  Warnings: 0"),
            Some(0)
        );
        assert_eq!(rows_matched(""), None);
    }
}
