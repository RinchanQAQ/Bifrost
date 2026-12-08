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
    validate_link_node_ids, validate_node_id,
};

pub(crate) const SELECT_CONTEXT: &str = "SELECT @bifrost_applying, @bifrost_origin_node, @bifrost_apply_table, \
    @bifrost_apply_op, @bifrost_apply_old_pk, @bifrost_apply_new_pk, @bifrost_peer_baseline, @bifrost_peer_row_payload";
pub(crate) const SET_CONTEXT: &str = "SET @bifrost_applying = ?, @bifrost_origin_node = ?, @bifrost_apply_table = ?, \
    @bifrost_apply_op = ?, @bifrost_apply_old_pk = CAST(? AS BINARY), @bifrost_apply_new_pk = CAST(? AS BINARY), @bifrost_peer_baseline = CAST(? AS BINARY), @bifrost_peer_row_payload = CAST(? AS BINARY)";

/// SPEC §20 N-4 (D-5): Frozen V1 80-byte `peer_baseline` wire layout:
/// `peer_generation(8B BE) || peer_version(8B BE) || mapping_fingerprint(32B) || peer_image_digest(32B)`.
/// V1 implicitly derives the peer node identity from the active link scope; V2 migrates to
/// multi-peer version vectors on generation switch.
pub const PEER_BASELINE_WIRE_BYTES: usize = 80;

/// Encodes a `peer_baseline` value using the frozen SPEC §20 N-4 (D-5) 80-byte layout.
pub fn encode_peer_baseline(
    peer_version: RowVersion,
    mapping_fingerprint: MappingFingerprint,
    peer_image_digest: [u8; 32],
) -> [u8; PEER_BASELINE_WIRE_BYTES] {
    let mut out = [0_u8; PEER_BASELINE_WIRE_BYTES];
    out[0..8].copy_from_slice(&peer_version.generation.to_be_bytes());
    out[8..16].copy_from_slice(&peer_version.version.to_be_bytes());
    out[16..48].copy_from_slice(&mapping_fingerprint.0);
    out[48..80].copy_from_slice(&peer_image_digest);
    out
}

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
pub(crate) async fn guarded_statement_on(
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
    Ok(write.map(|()| counted).map_err(|error| match &error {
        mysql_async::Error::Server(server) if server.code == 1644 => {
            match server.message.as_str() {
                "Missing or invalid Bifrost writer origin"
                | "Bifrost writer scope mismatch"
                | "Invalid Bifrost applying flag for scoped write"
                | "Missing or invalid Bifrost peer baseline" => {
                    SyncError::LoopGuardViolation(server.message.clone())
                }
                _ => mysql_error("execute guarded MySQL write", error),
            }
        }
        _ => mysql_error("execute guarded MySQL write", error),
    }))
}

/// Row counts reported by MySQL for one DML statement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DmlCount {
    pub(crate) affected: u64,
    /// `Rows matched` from the UPDATE info string (counts unchanged rows too).
    pub(crate) matched: Option<u64>,
}

pub(crate) fn rows_matched(info: &str) -> Option<u64> {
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
        validate_node_id(self.origin, "origin_node_id", SyncError::InvalidEventOrigin)?;
        if self.peer_version.generation == 0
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
        // SPEC §20 N-4 (D-5): encode frozen 80-byte peer_baseline layout.
        let peer = encode_peer_baseline(
            self.peer_version,
            self.peer_image.mapping_fingerprint,
            self.peer_image.image_digest,
        )
        .to_vec();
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

/// Locks `sync_pipeline_state` for the `(pipeline_id, source_node_id)` link (`SELECT ... FOR UPDATE`)
/// and verifies its live `(source_node_id, target_node_id, source_generation, lease_epoch, fence_seq)`
/// against `context` (N-3, SPEC §4.2, §7.6, §8.1).
async fn lock_and_read_pipeline_fence(
    conn: &mut Conn,
    pipeline_schema: &str,
    context: &BidirectionalApplyContext,
) -> SyncResult<TargetFence> {
    let Some(target_gen) = context.target_generation() else {
        return Err(SyncError::ConflictPending(
            "target apply context lacks configured target generation for fence verification".into(),
        ));
    };
    let apply_ctx = context.apply_context();
    let expected_pipeline = apply_ctx.scope.pipeline_id.as_str();
    let expected_source = apply_ctx.scope.source_node_id.as_str();
    let expected_target = context.target_node_id();
    validate_node_id(expected_pipeline, "pipeline_id", SyncError::LeaseLost)?;
    validate_link_node_ids(expected_source, expected_target, SyncError::LeaseLost)?;

    let expected_source_gen = apply_ctx.scope.source_generation;
    let expected_epoch = apply_ctx.lease_epoch.0;
    let state_table = MySql55Dialect.qualified_name(pipeline_schema, PIPELINE_STATE_TABLE)?;
    let row: Option<(String, String, String, u64, u64, u64)> = conn
        .exec_first(
            format!(
                "SELECT `pipeline_id`, `source_node_id`, `target_node_id`, \
                        `source_generation`, `lease_epoch`, `fence_seq` \
                 FROM {state_table} \
                 WHERE BINARY `pipeline_id` = BINARY ? AND BINARY `source_node_id` = BINARY ? \
                 FOR UPDATE"
            ),
            (expected_pipeline, expected_source),
        )
        .await
        .map_err(|e| mysql_error("lock MySQL pipeline fence state", e))?;
    let Some((live_pipeline, live_source, live_target, source_generation, lease_epoch, fence_seq)) =
        row
    else {
        return Err(SyncError::LeaseLost(format!(
            "missing sync_pipeline_state fence row for ({expected_pipeline:?}, {expected_source:?})"
        )));
    };
    validate_node_id(
        &live_pipeline,
        "sync_pipeline_state.pipeline_id",
        SyncError::LeaseLost,
    )?;
    validate_link_node_ids(&live_source, &live_target, SyncError::LeaseLost)?;
    if live_pipeline != expected_pipeline
        || live_source != expected_source
        || live_target != expected_target
        || source_generation != expected_source_gen
        || lease_epoch != expected_epoch
        || fence_seq == 0
    {
        return Err(SyncError::LeaseLost(format!(
            "target pipeline fence mismatch: live=(pipe={live_pipeline:?}, src={live_source:?}, tgt={live_target:?}, gen={source_generation}, epoch={lease_epoch}, seq={fence_seq}), expected=(pipe={expected_pipeline:?}, src={expected_source:?}, tgt={expected_target:?}, gen={expected_source_gen}, epoch={expected_epoch})"
        )));
    }
    Ok(TargetFence {
        generation: target_gen,
        lease_epoch,
        fence_seq,
    })
}

/// Derives a deterministic [`MappingFingerprint`] bound to `source_table`, `target`, and the exact
/// ordered list of mapped target columns (including column names, positions, wire type tags,
/// nullability, and primary-key membership). Swapping even two identically typed columns produces
/// a different fingerprint (review M3).
pub fn compute_ordered_mapping_fingerprint(
    source_table: &str,
    target: &TableSchema,
    ordered_columns: &[String],
) -> SyncResult<MappingFingerprint> {
    MySql55Dialect.quote_identifier(source_table)?;
    if ordered_columns.is_empty() {
        return Err(SyncError::ConfigurationError(format!(
            "ordered_columns cannot be empty for source table `{source_table}`"
        )));
    }
    let mut seen = BTreeSet::new();
    let pk_set: BTreeSet<&str> = target.primary_key.iter().map(String::as_str).collect();
    let mut hasher = Sha256::new();
    hasher.update(b"bifrost/mysql-target-mapping/v1");
    hasher.update((source_table.len() as u32).to_be_bytes());
    hasher.update(source_table.as_bytes());
    hasher.update((target.table_name.len() as u32).to_be_bytes());
    hasher.update(target.table_name.as_bytes());
    hasher.update((ordered_columns.len() as u32).to_be_bytes());
    for (ordinal, name) in ordered_columns.iter().enumerate() {
        if !seen.insert(name.as_str()) {
            return Err(SyncError::ConfigurationError(format!(
                "duplicate column {name:?} in ordered mapping for `{source_table}`"
            )));
        }
        let col = target
            .columns
            .iter()
            .find(|c| &c.name == name)
            .ok_or_else(|| {
                SyncError::SchemaMismatch(format!(
                    "mapped column {name:?} does not exist on target `{}`.`{}`",
                    target.schema_name, target.table_name
                ))
            })?;
        let tag = target_column_wire_tag(col)?;
        hasher.update((ordinal as u32).to_be_bytes());
        hasher.update((col.name.len() as u32).to_be_bytes());
        hasher.update(col.name.as_bytes());
        hasher.update([
            tag as u8,
            u8::from(col.nullable),
            u8::from(pk_set.contains(name.as_str())),
        ]);
    }
    for pk in &target.primary_key {
        if !seen.contains(pk.as_str()) {
            return Err(SyncError::ConfigurationError(format!(
                "primary key column {pk:?} is missing from ordered mapping of `{source_table}`"
            )));
        }
    }
    Ok(MappingFingerprint(hasher.finalize().into()))
}

pub(crate) fn target_column_wire_tag(
    col: &crate::core::metadata::ColumnSchema,
) -> SyncResult<crate::core::row_payload::RowTypeTag> {
    use crate::core::row_payload::RowTypeTag;
    Ok(match col.data_type.to_ascii_lowercase().as_str() {
        "tinyint(1)" => RowTypeTag::Bool,
        "tinyint" | "smallint" | "mediumint" | "int" | "integer" | "bigint" => {
            if col.unsigned {
                RowTypeTag::U64
            } else {
                RowTypeTag::I64
            }
        }
        "char" | "varchar" | "tinytext" | "text" | "mediumtext" | "longtext" | "enum" | "set"
        | "time" | "year" => RowTypeTag::Text,
        "binary" | "varbinary" | "tinyblob" | "blob" | "mediumblob" | "longblob" | "bit" => {
            RowTypeTag::Bytes
        }
        "date" => RowTypeTag::Date,
        "datetime" => RowTypeTag::DateTime,
        "timestamp" => RowTypeTag::Timestamp,
        "decimal" | "numeric" => RowTypeTag::Decimal,
        "float" | "double" => RowTypeTag::F64,
        other => {
            return Err(SyncError::UnsupportedOperation(format!(
                "unsupported MySQL target column type {other:?} on `{}`",
                col.name
            )));
        }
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

    /// Inspects `target_schema.target_table` on the live target and derives both the verified
    /// [`GuardedTargetMapping`] and its ordered-column [`MappingFingerprint`] from the same
    /// verified column order so column order and fingerprint cannot diverge (review M3).
    pub async fn inspect_ordered(
        inspector: &MySql55MetadataInspector,
        source_table: &str,
        target_schema: &str,
        target_table: &str,
        ordered_columns: Vec<String>,
    ) -> SyncResult<(Self, Vec<String>)> {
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
        let fingerprint =
            compute_ordered_mapping_fingerprint(source_table, &target, &ordered_columns)?;
        Ok((
            Self {
                source_table: source_table.to_owned(),
                qualified_target: format!("{}.{}", target.schema_name, target.table_name),
                target,
                fingerprint,
            },
            ordered_columns,
        ))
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
pub(crate) enum RowExpectation {
    Affected,
    Matched,
}

/// Owned non-key column bindings ready to be borrowed by [`GuardedWrite::Insert`] or
/// [`GuardedWrite::Update`]. Built exclusively from verified schemas and typed row/change payloads.
#[derive(Debug, Clone, PartialEq)]
pub struct GuardedColumnBindings {
    entries: Vec<(String, Value)>,
}

impl GuardedColumnBindings {
    pub fn new(entries: Vec<(String, Value)>) -> Self {
        Self { entries }
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn as_borrowed(&self) -> Vec<(&str, Value)> {
        self.entries
            .iter()
            .map(|(name, value)| (name.as_str(), value.clone()))
            .collect()
    }

    pub fn entries(&self) -> &[(String, Value)] {
        &self.entries
    }
}

/// Verified external-column byte buffers keyed by zero-based column ordinal in a `RowPayload`.
/// Before binding to MySQL, every buffer is re-checked against both `byte_len` and `sha256` from
/// the `RowColumnValue::ExternalDigest` entry as well as the active `max_allowed_packet` budget.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedExternalColumns {
    by_ordinal: BTreeMap<u16, Vec<u8>>,
}

impl ResolvedExternalColumns {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, column_ordinal: u16, bytes: Vec<u8>) {
        self.by_ordinal.insert(column_ordinal, bytes);
    }

    pub fn get(&self, column_ordinal: u16) -> Option<&[u8]> {
        self.by_ordinal.get(&column_ordinal).map(Vec::as_slice)
    }

    pub fn is_empty(&self) -> bool {
        self.by_ordinal.is_empty()
    }
}

/// Packet headroom reserved for MySQL protocol framing, statement SQL text, and primary-key params.
const TARGET_PACKET_FRAMING_OVERHEAD_BYTES: u64 = 16 * 1024;

/// Builds complete parameterized non-key business column bindings from a verified [`RowPayload`],
/// covering all MySQL 5.5 supported column types, `NULL`, binary (including `0x00` and non-UTF-8),
/// and verified external-digest large columns (M2.5 carry-over item a).
pub fn build_non_key_columns_from_row_payload(
    target: &TableSchema,
    mapped_columns: &[String],
    payload: &crate::core::row_payload::RowPayload,
    external_values: &ResolvedExternalColumns,
    max_allowed_packet: Option<u64>,
) -> SyncResult<GuardedColumnBindings> {
    if mapped_columns.len() != payload.columns().len() {
        return Err(SyncError::SchemaMismatch(format!(
            "row payload has {} columns, expected {} mapped columns for `{}`.`{}`",
            payload.columns().len(),
            mapped_columns.len(),
            target.schema_name,
            target.table_name
        )));
    }
    let pk_set: BTreeSet<&str> = target.primary_key.iter().map(String::as_str).collect();
    let mut seen = BTreeSet::new();
    let mut entries = Vec::with_capacity(mapped_columns.len());
    let mut total_param_bytes: u64 = 0;

    for (idx, (col_name, row_col)) in mapped_columns.iter().zip(payload.columns()).enumerate() {
        if !seen.insert(col_name.as_str()) {
            return Err(SyncError::SchemaMismatch(format!(
                "duplicate mapped column {col_name:?} for `{}`.`{}`",
                target.schema_name, target.table_name
            )));
        }
        let col_schema = target
            .columns
            .iter()
            .find(|c| &c.name == col_name)
            .ok_or_else(|| {
                SyncError::SchemaMismatch(format!(
                    "mapped column {col_name:?} does not exist on target `{}`.`{}`",
                    target.schema_name, target.table_name
                ))
            })?;
        if pk_set.contains(col_name.as_str()) {
            continue;
        }
        let ordinal = u16::try_from(idx).map_err(|_| {
            SyncError::PayloadLimitExceeded("column ordinal exceeds u16::MAX".into())
        })?;
        let (mysql_val, approx_bytes) =
            row_column_to_mysql_value(col_schema, row_col, ordinal, external_values)?;
        total_param_bytes = total_param_bytes.saturating_add(approx_bytes);
        if let Some(limit) = max_allowed_packet
            && total_param_bytes.saturating_add(TARGET_PACKET_FRAMING_OVERHEAD_BYTES) > limit
        {
            return Err(SyncError::PayloadLimitExceeded(format!(
                "parameterized target write ({total_param_bytes} bytes + overhead) exceeds MySQL max_allowed_packet ({limit} bytes)"
            )));
        }
        entries.push((col_name.clone(), mysql_val));
    }

    Ok(GuardedColumnBindings::new(entries))
}

/// Builds complete parameterized non-key business column bindings from a [`ChangeRow`]'s typed
/// [`SyncValue`] map (`IndexMap<String, SyncValue>`), validating column existence, nullability,
/// numeric/temporal ranges, and packet size budget.
pub fn build_non_key_columns_from_sync_values(
    target: &TableSchema,
    values: &indexmap::IndexMap<String, crate::core::models::SyncValue>,
    max_allowed_packet: Option<u64>,
) -> SyncResult<GuardedColumnBindings> {
    let pk_set: BTreeSet<&str> = target.primary_key.iter().map(String::as_str).collect();
    let mut entries = Vec::with_capacity(values.len());
    let mut total_param_bytes: u64 = 0;

    for (col_name, sync_val) in values {
        let col_schema = target
            .columns
            .iter()
            .find(|c| &c.name == col_name)
            .ok_or_else(|| {
                SyncError::SchemaMismatch(format!(
                    "change column {col_name:?} does not exist on target `{}`.`{}`",
                    target.schema_name, target.table_name
                ))
            })?;
        if pk_set.contains(col_name.as_str()) {
            continue;
        }
        let (mysql_val, approx_bytes) = sync_value_to_mysql_value(col_schema, sync_val)?;
        total_param_bytes = total_param_bytes.saturating_add(approx_bytes);
        if let Some(limit) = max_allowed_packet
            && total_param_bytes.saturating_add(TARGET_PACKET_FRAMING_OVERHEAD_BYTES) > limit
        {
            return Err(SyncError::PayloadLimitExceeded(format!(
                "parameterized target write ({total_param_bytes} bytes + overhead) exceeds MySQL max_allowed_packet ({limit} bytes)"
            )));
        }
        entries.push((col_name.clone(), mysql_val));
    }

    Ok(GuardedColumnBindings::new(entries))
}

fn row_column_to_mysql_value(
    col: &crate::core::metadata::ColumnSchema,
    row_col: &crate::core::row_payload::RowColumn,
    ordinal: u16,
    external_values: &ResolvedExternalColumns,
) -> SyncResult<(Value, u64)> {
    use crate::core::row_payload::{RowColumnValue, RowTypeTag};

    let raw_bytes: &[u8] = match &row_col.value {
        RowColumnValue::Null => {
            if !col.nullable {
                return Err(SyncError::DataConversionError(format!(
                    "NULL value supplied for NOT NULL target column `{}`",
                    col.name
                )));
            }
            return Ok((Value::NULL, 1));
        }
        RowColumnValue::Inline(bytes) => bytes.as_slice(),
        RowColumnValue::ExternalDigest { byte_len, sha256 } => {
            let Some(resolved) = external_values.get(ordinal) else {
                return Err(SyncError::PayloadVerificationFailed(format!(
                    "external column `{}` (ordinal {ordinal}) was not resolved prior to target write",
                    col.name
                )));
            };
            if resolved.len() as u64 != *byte_len {
                return Err(SyncError::PayloadVerificationFailed(format!(
                    "external column `{}` resolved length {} does not match expected {byte_len}",
                    col.name,
                    resolved.len()
                )));
            }
            let actual_digest: [u8; 32] = Sha256::digest(resolved).into();
            if &actual_digest != sha256 {
                return Err(SyncError::PayloadVerificationFailed(format!(
                    "external column `{}` SHA-256 digest mismatch",
                    col.name
                )));
            }
            resolved
        }
    };

    let dt = col.data_type.to_ascii_lowercase();
    match row_col.type_tag {
        RowTypeTag::I64 => {
            let text = std::str::from_utf8(raw_bytes).map_err(|_| {
                SyncError::DataConversionError(format!(
                    "non-UTF8 integer wire bytes for column `{}`",
                    col.name
                ))
            })?;
            let n: i64 = text.parse().map_err(|_| {
                SyncError::DataConversionError(format!(
                    "invalid signed integer {text:?} for column `{}`",
                    col.name
                ))
            })?;
            validate_mysql_signed_int_bounds(col, n)?;
            Ok((Value::Int(n), 8))
        }
        RowTypeTag::U64 => {
            let text = std::str::from_utf8(raw_bytes).map_err(|_| {
                SyncError::DataConversionError(format!(
                    "non-UTF8 unsigned integer wire bytes for column `{}`",
                    col.name
                ))
            })?;
            let n: u64 = text.parse().map_err(|_| {
                SyncError::DataConversionError(format!(
                    "invalid unsigned integer {text:?} for column `{}`",
                    col.name
                ))
            })?;
            validate_mysql_unsigned_int_bounds(col, n)?;
            Ok((Value::UInt(n), 8))
        }
        RowTypeTag::Bool => {
            let b = match raw_bytes {
                b"0" | b"f" | b"false" | b"FALSE" => 0_i64,
                b"1" | b"t" | b"true" | b"TRUE" => 1_i64,
                _ => {
                    return Err(SyncError::DataConversionError(format!(
                        "invalid boolean wire value for column `{}`",
                        col.name
                    )));
                }
            };
            Ok((Value::Int(b), 1))
        }
        RowTypeTag::F64 => {
            let text = std::str::from_utf8(raw_bytes).map_err(|_| {
                SyncError::DataConversionError(format!(
                    "non-UTF8 float wire bytes for column `{}`",
                    col.name
                ))
            })?;
            let f: f64 = text.parse().map_err(|_| {
                SyncError::DataConversionError(format!(
                    "invalid float {text:?} for column `{}`",
                    col.name
                ))
            })?;
            if !f.is_finite() {
                return Err(SyncError::DataConversionError(format!(
                    "non-finite float value for column `{}`",
                    col.name
                )));
            }
            if dt == "float" && (f > f64::from(f32::MAX) || f < f64::from(f32::MIN)) {
                return Err(SyncError::DataConversionError(format!(
                    "float overflow for column `{}`",
                    col.name
                )));
            }
            Ok((Value::Double(f), 8))
        }
        RowTypeTag::Decimal => {
            let text = std::str::from_utf8(raw_bytes).map_err(|_| {
                SyncError::DataConversionError(format!(
                    "non-UTF8 decimal wire bytes for column `{}`",
                    col.name
                ))
            })?;
            let dec: rust_decimal::Decimal = text.parse().map_err(|_| {
                SyncError::DataConversionError(format!(
                    "invalid DECIMAL value {text:?} for column `{}`",
                    col.name
                ))
            })?;
            validate_mysql_decimal(col, &dec, text)?;
            Ok((Value::Bytes(raw_bytes.to_vec()), raw_bytes.len() as u64))
        }
        RowTypeTag::Text => {
            let text = std::str::from_utf8(raw_bytes).map_err(|_| {
                SyncError::DataConversionError(format!(
                    "invalid UTF-8 text payload for column `{}`",
                    col.name
                ))
            })?;
            validate_mysql_text_bounds(col, text)?;
            Ok((Value::Bytes(raw_bytes.to_vec()), raw_bytes.len() as u64))
        }
        RowTypeTag::Bytes => {
            validate_mysql_bytes_bounds(col, raw_bytes)?;
            Ok((Value::Bytes(raw_bytes.to_vec()), raw_bytes.len() as u64))
        }
        RowTypeTag::Date => {
            let text = std::str::from_utf8(raw_bytes).map_err(|_| {
                SyncError::DataConversionError(format!(
                    "invalid UTF-8 date payload for column `{}`",
                    col.name
                ))
            })?;
            validate_mysql_date_text(col, text)?;
            Ok((Value::Bytes(raw_bytes.to_vec()), raw_bytes.len() as u64))
        }
        RowTypeTag::DateTime => {
            let text = std::str::from_utf8(raw_bytes).map_err(|_| {
                SyncError::DataConversionError(format!(
                    "invalid UTF-8 datetime payload for column `{}`",
                    col.name
                ))
            })?;
            validate_mysql_datetime_text(col, text)?;
            Ok((Value::Bytes(raw_bytes.to_vec()), raw_bytes.len() as u64))
        }
        RowTypeTag::Timestamp => {
            let text = std::str::from_utf8(raw_bytes).map_err(|_| {
                SyncError::DataConversionError(format!(
                    "invalid UTF-8 timestamp payload for column `{}`",
                    col.name
                ))
            })?;
            let secs: i64 = text.parse().map_err(|_| {
                SyncError::DataConversionError(format!(
                    "invalid epoch seconds timestamp {text:?} for column `{}`",
                    col.name
                ))
            })?;
            format_mysql_timestamp_param(col, secs)
        }
    }
}

fn sync_value_to_mysql_value(
    col: &crate::core::metadata::ColumnSchema,
    val: &crate::core::models::SyncValue,
) -> SyncResult<(Value, u64)> {
    use crate::core::models::SyncValue;

    let dt = col.data_type.to_ascii_lowercase();
    match val {
        SyncValue::Null => {
            if !col.nullable {
                return Err(SyncError::DataConversionError(format!(
                    "NULL value supplied for NOT NULL target column `{}`",
                    col.name
                )));
            }
            Ok((Value::NULL, 1))
        }
        SyncValue::Bool(b) => Ok((Value::Int(i64::from(*b)), 1)),
        SyncValue::I64(n) => {
            if col.unsigned {
                let u = u64::try_from(*n).map_err(|_| {
                    SyncError::DataConversionError(format!(
                        "negative value {n} for unsigned target column `{}`",
                        col.name
                    ))
                })?;
                validate_mysql_unsigned_int_bounds(col, u)?;
                Ok((Value::UInt(u), 8))
            } else {
                validate_mysql_signed_int_bounds(col, *n)?;
                Ok((Value::Int(*n), 8))
            }
        }
        SyncValue::U64(n) => {
            if col.unsigned {
                validate_mysql_unsigned_int_bounds(col, *n)?;
                Ok((Value::UInt(*n), 8))
            } else {
                let s = i64::try_from(*n).map_err(|_| {
                    SyncError::DataConversionError(format!(
                        "unsigned value {n} overflows signed target column `{}`",
                        col.name
                    ))
                })?;
                validate_mysql_signed_int_bounds(col, s)?;
                Ok((Value::Int(s), 8))
            }
        }
        SyncValue::F64(f) => {
            if !f.is_finite() {
                return Err(SyncError::DataConversionError(format!(
                    "non-finite float value for column `{}`",
                    col.name
                )));
            }
            if dt == "float" && (*f > f64::from(f32::MAX) || *f < f64::from(f32::MIN)) {
                return Err(SyncError::DataConversionError(format!(
                    "float overflow for column `{}`",
                    col.name
                )));
            }
            Ok((Value::Double(*f), 8))
        }
        SyncValue::Decimal(dec) => {
            let text = dec.to_string();
            validate_mysql_decimal(col, dec, &text)?;
            let bytes = text.into_bytes();
            let len = bytes.len() as u64;
            Ok((Value::Bytes(bytes), len))
        }
        SyncValue::String(s) => {
            validate_mysql_text_bounds(col, s)?;
            let bytes = s.as_bytes().to_vec();
            let len = bytes.len() as u64;
            Ok((Value::Bytes(bytes), len))
        }
        SyncValue::Bytes(bytes) => {
            validate_mysql_bytes_bounds(col, bytes)?;
            Ok((Value::Bytes(bytes.clone()), bytes.len() as u64))
        }
        SyncValue::NaiveDate(d) => {
            let text = d.format("%Y-%m-%d").to_string();
            validate_mysql_date_text(col, &text)?;
            let bytes = text.into_bytes();
            let len = bytes.len() as u64;
            Ok((Value::Bytes(bytes), len))
        }
        SyncValue::NaiveDateTime(dt_val) => {
            if dt_val.and_utc().timestamp_subsec_nanos() != 0 {
                return Err(SyncError::DataConversionError(format!(
                    "sub-second DATETIME rejected for MySQL 5.5 column `{}`",
                    col.name
                )));
            }
            let text = dt_val.format("%Y-%m-%d %H:%M:%S").to_string();
            validate_mysql_datetime_text(col, &text)?;
            let bytes = text.into_bytes();
            let len = bytes.len() as u64;
            Ok((Value::Bytes(bytes), len))
        }
        SyncValue::DateTime(ts) => {
            if ts.timestamp_subsec_nanos() != 0 {
                return Err(SyncError::DataConversionError(format!(
                    "sub-second TIMESTAMP rejected for MySQL 5.5 column `{}`",
                    col.name
                )));
            }
            format_mysql_timestamp_param(col, ts.timestamp())
        }
    }
}

fn validate_mysql_signed_int_bounds(
    col: &crate::core::metadata::ColumnSchema,
    value: i64,
) -> SyncResult<()> {
    if col.unsigned {
        let u = u64::try_from(value).map_err(|_| {
            SyncError::DataConversionError(format!(
                "negative integer {value} for unsigned column `{}`",
                col.name
            ))
        })?;
        return validate_mysql_unsigned_int_bounds(col, u);
    }
    let (min, max) = match col.data_type.to_ascii_lowercase().as_str() {
        "tinyint" => (i64::from(i8::MIN), i64::from(i8::MAX)),
        "smallint" => (i64::from(i16::MIN), i64::from(i16::MAX)),
        "mediumint" => (-8_388_608, 8_388_607),
        "int" | "integer" => (i64::from(i32::MIN), i64::from(i32::MAX)),
        "bigint" => (i64::MIN, i64::MAX),
        _ => return Ok(()),
    };
    if value < min || value > max {
        return Err(SyncError::DataConversionError(format!(
            "integer {value} out of range [{min}, {max}] for column `{}` ({})",
            col.name, col.data_type
        )));
    }
    Ok(())
}

fn validate_mysql_unsigned_int_bounds(
    col: &crate::core::metadata::ColumnSchema,
    value: u64,
) -> SyncResult<()> {
    if !col.unsigned {
        let s = i64::try_from(value).map_err(|_| {
            SyncError::DataConversionError(format!(
                "unsigned integer {value} overflows signed column `{}`",
                col.name
            ))
        })?;
        return validate_mysql_signed_int_bounds(col, s);
    }
    let max = match col.data_type.to_ascii_lowercase().as_str() {
        "tinyint" => u64::from(u8::MAX),
        "smallint" => u64::from(u16::MAX),
        "mediumint" => 16_777_215,
        "int" | "integer" => u64::from(u32::MAX),
        "bigint" => u64::MAX,
        _ => return Ok(()),
    };
    if value > max {
        return Err(SyncError::DataConversionError(format!(
            "unsigned integer {value} exceeds max {max} for column `{}` ({} UNSIGNED)",
            col.name, col.data_type
        )));
    }
    Ok(())
}

fn validate_mysql_decimal(
    col: &crate::core::metadata::ColumnSchema,
    dec: &rust_decimal::Decimal,
    text: &str,
) -> SyncResult<()> {
    if let Some(precision) = col.precision {
        if precision > 28 {
            return Err(SyncError::UnsupportedOperation(format!(
                "DECIMAL precision {precision} > 28 is unsupported for column `{}`",
                col.name
            )));
        }
        let raw_scale = col.scale.unwrap_or(0);
        let scale = u32::try_from(raw_scale).map_err(|_| {
            SyncError::DataConversionError(format!(
                "negative DECIMAL scale {raw_scale} is unsupported on column `{}`",
                col.name
            ))
        })?;
        if scale > precision {
            return Err(SyncError::DataConversionError(format!(
                "DECIMAL scale {scale} exceeds precision {precision} on column `{}`",
                col.name
            )));
        }
        if dec.scale() > scale {
            return Err(SyncError::DataConversionError(format!(
                "DECIMAL value {text} has scale {} exceeding column `{}` scale {scale}",
                dec.scale(),
                col.name
            )));
        }
        let max_int_digits = precision.saturating_sub(scale);
        let unsigned_text = text.strip_prefix('-').unwrap_or(text);
        let int_part = unsigned_text.split('.').next().unwrap_or("");
        let trimmed_int = int_part.trim_start_matches('0');
        if trimmed_int.len() as u32 > max_int_digits {
            return Err(SyncError::DataConversionError(format!(
                "DECIMAL value {text} overflows DECIMAL({precision},{scale}) on column `{}`",
                col.name
            )));
        }
    }
    Ok(())
}

fn validate_mysql_text_bounds(
    col: &crate::core::metadata::ColumnSchema,
    text: &str,
) -> SyncResult<()> {
    if let Some(max_chars) = col.max_length
        && matches!(
            col.data_type.to_ascii_lowercase().as_str(),
            "char" | "varchar"
        )
        && text.chars().count() as u64 > max_chars
    {
        return Err(SyncError::DataConversionError(format!(
            "string length {} exceeds max_length {max_chars} for column `{}`",
            text.chars().count(),
            col.name
        )));
    }
    Ok(())
}

fn validate_mysql_bytes_bounds(
    col: &crate::core::metadata::ColumnSchema,
    bytes: &[u8],
) -> SyncResult<()> {
    if let Some(max_len) = col.max_length
        && bytes.len() as u64 > max_len
    {
        return Err(SyncError::DataConversionError(format!(
            "binary length {} exceeds max_length {max_len} for column `{}`",
            bytes.len(),
            col.name
        )));
    }
    Ok(())
}

fn validate_mysql_date_text(
    col: &crate::core::metadata::ColumnSchema,
    text: &str,
) -> SyncResult<()> {
    let parsed = chrono::NaiveDate::parse_from_str(text, "%Y-%m-%d").map_err(|_| {
        SyncError::DataConversionError(format!(
            "invalid MySQL DATE {text:?} for column `{}`",
            col.name
        ))
    })?;
    let year = chrono::Datelike::year(&parsed);
    if !(1000..=9999).contains(&year) {
        return Err(SyncError::DataConversionError(format!(
            "DATE {text:?} outside MySQL valid range 1000-01-01..=9999-12-31 for column `{}`",
            col.name
        )));
    }
    Ok(())
}

fn validate_mysql_datetime_text(
    col: &crate::core::metadata::ColumnSchema,
    text: &str,
) -> SyncResult<()> {
    if text.contains('.') {
        return Err(SyncError::DataConversionError(format!(
            "sub-second DATETIME {text:?} rejected for MySQL 5.5 column `{}`",
            col.name
        )));
    }
    let parsed =
        chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S").map_err(|_| {
            SyncError::DataConversionError(format!(
                "invalid MySQL DATETIME {text:?} for column `{}`",
                col.name
            ))
        })?;
    let year = chrono::Datelike::year(&parsed.date());
    if !(1000..=9999).contains(&year) {
        return Err(SyncError::DataConversionError(format!(
            "DATETIME {text:?} outside MySQL valid range for column `{}`",
            col.name
        )));
    }
    Ok(())
}

fn format_mysql_timestamp_param(
    col: &crate::core::metadata::ColumnSchema,
    epoch_secs: i64,
) -> SyncResult<(Value, u64)> {
    const MYSQL55_TS_MAX: i64 = 2_147_483_647; // 2038-01-19 03:14:07 UTC
    let dt = col.data_type.to_ascii_lowercase();
    if dt == "timestamp" {
        // Epoch 0 is the MySQL 5.5 zero timestamp (`0000-00-00 00:00:00`); non-zero epochs
        // 1..=2_147_483_647 are bound as UInt and wrapped with `FROM_UNIXTIME(?)` in `guarded_dml`
        // so writes are completely independent of the MySQL session time_zone (review M2).
        if epoch_secs == 0 {
            return Ok((Value::Bytes(b"0000-00-00 00:00:00".to_vec()), 19));
        }
        if !(1..=MYSQL55_TS_MAX).contains(&epoch_secs) {
            return Err(SyncError::DataConversionError(format!(
                "TIMESTAMP epoch {epoch_secs} outside MySQL 5.5 range (0 or 1..={MYSQL55_TS_MAX}) for column `{}`",
                col.name
            )));
        }
        return Ok((Value::UInt(epoch_secs as u64), 8));
    }
    let utc = chrono::DateTime::<chrono::Utc>::from_timestamp(epoch_secs, 0).ok_or_else(|| {
        SyncError::DataConversionError(format!(
            "invalid UTC epoch timestamp {epoch_secs} for column `{}`",
            col.name
        ))
    })?;
    let formatted = utc.format("%Y-%m-%d %H:%M:%S").to_string();
    let bytes = formatted.into_bytes();
    let len = bytes.len() as u64;
    Ok((Value::Bytes(bytes), len))
}

fn value_placeholder_for_column(
    col: &crate::core::metadata::ColumnSchema,
    value: &Value,
) -> &'static str {
    if col.data_type.eq_ignore_ascii_case("timestamp")
        && matches!(value, Value::UInt(epoch) if *epoch > 0)
    {
        "FROM_UNIXTIME(?)"
    } else {
        "?"
    }
}

/// Builds the DML for `write` on the mapped target table and derived key.
pub(crate) fn guarded_dml(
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
    let mut col_schemas = Vec::with_capacity(columns.len());
    for (name, _) in columns {
        let Some(col_schema) = target.columns.iter().find(|column| &column.name == name) else {
            return Err(SyncError::SchemaMismatch(format!(
                "column {name:?} is not a distinct non-key column of the mapped target table"
            )));
        };
        if target.primary_key.iter().any(|pk| pk == name) || !seen.insert(*name) {
            return Err(SyncError::SchemaMismatch(format!(
                "column {name:?} is not a distinct non-key column of the mapped target table"
            )));
        }
        quoted.push(MySql55Dialect.quote_identifier(name)?);
        col_schemas.push(col_schema);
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
            // Match `row_key_predicate` representation for PK components (especially
            // `PkComponent::Timestamp(epoch > 0)` -> `FROM_UNIXTIME(?)`, review M2).
            let mut placeholders: Vec<&'static str> = Vec::with_capacity(names.len());
            for (pk_name, param) in target.primary_key.iter().zip(&key_params) {
                let pk_col = target
                    .columns
                    .iter()
                    .find(|c| &c.name == pk_name)
                    .ok_or_else(|| {
                        SyncError::SchemaMismatch(format!("missing primary key column {pk_name:?}"))
                    })?;
                placeholders.push(value_placeholder_for_column(pk_col, param));
            }
            for (col_schema, (_, val)) in col_schemas.iter().zip(columns.iter()) {
                placeholders.push(value_placeholder_for_column(col_schema, val));
            }
            let mut params = key_params;
            params.extend(values);
            (
                format!(
                    "INSERT INTO {qualified} ({}) VALUES ({})",
                    names.join(", "),
                    placeholders.join(", ")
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
                    .zip(col_schemas.iter().zip(columns.iter()))
                    .map(|(name, (col_schema, (_, val)))| {
                        let ph = value_placeholder_for_column(col_schema, val);
                        format!("{name} = {ph}")
                    })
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
        // Bind the loop-guard scope to the PHYSICAL DML statement (review B1):
        // AFTER DELETE triggers expect ('D', old_pk, NULL, tombstone),
        // AFTER INSERT triggers expect ('I', NULL, new_pk, new_row),
        // AFTER UPDATE triggers expect ('U', key, key, new_row).
        let (physical_op, stmt_old_key, stmt_new_key) = match write {
            GuardedWrite::Delete => (OpType::Delete, Some(key), None),
            GuardedWrite::Insert { .. } => (OpType::Insert, None, Some(key)),
            GuardedWrite::Update { .. } => (OpType::Update, Some(key), Some(key)),
        };
        let peer_image = if physical_op == OpType::Delete {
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
            .and_then(|causality| causality.keys.iter().find(|e| &e.key == key))
            .map(|evidence| evidence.new_version)
            .ok_or_else(|| {
                SyncError::ConflictPending("guarded write lacks causal evidence for its key".into())
            })?;
        let statement = ApplyStatement {
            schema: &mapping.target.schema_name,
            table: &mapping.target.table_name,
            op: physical_op,
            old_key: stmt_old_key,
            new_key: stmt_new_key,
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

pub(crate) fn has_active_applying(previous: &[Value]) -> bool {
    match previous.first() {
        None | Some(Value::NULL) | Some(Value::Int(0)) | Some(Value::UInt(0)) => false,
        Some(Value::Bytes(bytes)) if bytes == b"0" => false,
        _ => true,
    }
}

pub(crate) async fn read_context(conn: &mut Conn) -> SyncResult<Vec<Value>> {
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

    #[test]
    fn peer_baseline_wire_layout_is_frozen_80_bytes_n4() {
        let generation = 0x0102_0304_0506_0708_u64;
        let version = 0x1112_1314_1516_1718_u64;
        let fp = MappingFingerprint([0xAA; 32]);
        let row = RowPayload::new(
            fp,
            vec![crate::core::row_payload::RowColumn {
                type_tag: crate::core::row_payload::RowTypeTag::I64,
                value: crate::core::row_payload::RowColumnValue::Inline(b"7".to_vec()),
            }],
        );
        let row_bytes = row.encode(RowPayloadLimits::UNBOUNDED).unwrap();
        let digest: [u8; 32] = Sha256::digest(&row_bytes).into();

        let encoded = encode_peer_baseline(
            RowVersion {
                generation,
                version,
            },
            fp,
            digest,
        );
        assert_eq!(encoded.len(), PEER_BASELINE_WIRE_BYTES);
        assert_eq!(&encoded[0..8], &generation.to_be_bytes());
        assert_eq!(&encoded[8..16], &version.to_be_bytes());
        assert_eq!(&encoded[16..48], &fp.0);
        assert_eq!(&encoded[48..80], &digest);

        let key = PkPayload::new(vec![PkComponent::I64(7)]);
        let stmt = ApplyStatement {
            schema: "tgt",
            table: "peer_items",
            op: OpType::Insert,
            old_key: None,
            new_key: Some(&key),
            origin: "pg",
            peer_version: RowVersion {
                generation,
                version,
            },
            peer_image: &PeerImageEvidence {
                mapping_fingerprint: fp,
                image_digest: digest,
                row: Some(row),
                absent_proof: None,
            },
        };
        let params = stmt.parameters().unwrap();
        assert_eq!(params[6], Value::Bytes(encoded.to_vec()));
        assert_eq!(params[7], Value::Bytes(row_bytes));
    }
}
