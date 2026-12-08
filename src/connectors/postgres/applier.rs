//! PostgreSQL 18.7 idempotent target applier, transaction-local loop suppression,
//! FK-topological coalesced DML, bidirectional conflict detection/resolution/audit,
//! and `sync_pg_row_state` maintenance (`PLAN.md` §3.3, `SPEC.md` §§3.8, 8.1, 8.5).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use indexmap::IndexMap;
use ring::rand::{SecureRandom, SystemRandom};
use rust_decimal::Decimal;
use sha2::{Digest, Sha256};
use tokio_postgres::Transaction;
use tokio_postgres::types::{IsNull, ToSql, Type, to_sql_checked};

use crate::core::conflict::{
    AbsentProofExpectation, AuditKey, ClockEvidence, ConflictAuditRecord, ConflictAuditState,
    ConflictDetectType, ConflictPolicy, ConflictResolution, ConflictType, GuardedTxnIdentity,
    PeerImageEvidence, RowVersion, TargetFence,
};
use crate::core::errors::{SyncError, SyncResult, TransactionKind};
use crate::core::metadata::MappingFingerprint;
use crate::core::models::{
    AckedEvents, ApplyBatch, ApplyContext, ApplyStats, BidirectionalApplyBatch,
    BidirectionalApplyContext, ChangeRow, CleanedEvents, CommittedEvents, EventChangeMapping,
    EventScope, GuardedAbsentAuthority, GuardedCommitReceipt, GuardedVerifiedEvent, LeaseEpoch,
    OpType, OutboxEvent, PkPayload, SourceGeneration, SyncValue, TargetWatermark,
};
use crate::core::row_payload::{RowColumnValue, RowPayload, RowPayloadLimits, RowTypeTag};
use crate::core::traits::TargetApplier;

use super::cleanup::{
    PgCoordinatedCleanup, PgEndpointIdentity, PgSourceAckProof, PgTargetCleanupReceipt,
};
use super::metadata::PgTableMetadata;
use super::pool::{PgPoolManager, run_pg};
use super::schema::{
    APPLIED_EVENTS_TABLE, CONFLICT_AUDIT_TABLE, DEAD_LETTER_TABLE, OUTBOX_META_TABLE, OUTBOX_TABLE,
    PIPELINE_STATE_TABLE, parse_u64_numeric, quote_pg_identifier, quote_qualified_pg_table,
};

/// Table maintaining per-key local version, content digest, and peer baseline evidence in PostgreSQL.
/// Schema & CHECK constraints match B-track `trigger.rs` identically.
pub const ROW_STATE_TABLE: &str = "sync_pg_row_state";

/// Table persisting bidirectional conflict candidates and dual-end repair completion progress.
pub const CONFLICT_CANDIDATES_TABLE: &str = "sync_pg_conflict_candidates";

/// Expected fixed length in bytes of `sync_pg_row_state.peer_baseline`.
pub const PEER_BASELINE_BYTES: usize = 80;

/// Encodes canonical `PkPayload v1` bytes as lowercase hexadecimal for row-level GUC matching.
pub fn encode_pk_hex(encoded_pk: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(encoded_pk.len() * 2);
    for b in encoded_pk {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Returns the canonical DDL for `{schema}.sync_pg_row_state` aligned byte-for-byte with B-track `trigger.rs`.
pub fn sync_pg_row_state_ddl(schema_name: &str) -> SyncResult<String> {
    let state_q = quote_qualified_pg_table(schema_name, ROW_STATE_TABLE)?;
    Ok(format!(
        "CREATE TABLE IF NOT EXISTS {state_q} (
            \"pipeline_id\" text NOT NULL,
            \"table_name\" text NOT NULL,
            \"key_payload\" bytea NOT NULL,
            \"source_generation\" numeric(20,0) NOT NULL,
            \"local_version\" bigint,
            \"current_digest\" bytea,
            \"peer_baseline\" bytea NOT NULL,
            \"peer_row_payload\" bytea,
            PRIMARY KEY (\"pipeline_id\", \"table_name\", \"key_payload\"),
            CHECK (octet_length(\"peer_baseline\") = 80),
            CHECK (\"current_digest\" IS NULL OR octet_length(\"current_digest\") = 32)
        );"
    ))
}

/// Returns DDL for `{schema}.sync_pg_conflict_candidates` storing persistent conflict candidates
/// and two-phase conditional commit progress across both endpoints.
pub fn sync_pg_conflict_candidates_ddl(schema_name: &str) -> SyncResult<String> {
    let cand_q = quote_qualified_pg_table(schema_name, CONFLICT_CANDIDATES_TABLE)?;
    Ok(format!(
        "CREATE TABLE IF NOT EXISTS {cand_q} (
            \"pipeline_id\" text NOT NULL,
            \"resolution_id\" bytea NOT NULL,
            \"table_name\" text NOT NULL,
            \"key_payload\" bytea NOT NULL,
            \"source_node_id\" text NOT NULL,
            \"source_generation\" numeric(20,0) NOT NULL,
            \"source_event_id\" numeric(20,0) NOT NULL,
            \"source_version\" numeric(20,0) NOT NULL,
            \"target_node_id\" text NOT NULL,
            \"target_generation\" numeric(20,0) NOT NULL,
            \"target_version\" numeric(20,0) NOT NULL,
            \"policy_version\" numeric(20,0) NOT NULL,
            \"winner_node_id\" text,
            \"resolution_outcome\" text NOT NULL,
            \"source_committed\" boolean NOT NULL DEFAULT false,
            \"target_committed\" boolean NOT NULL DEFAULT false,
            \"winning_peer_baseline\" bytea NOT NULL,
            \"winning_row_payload\" bytea,
            \"winning_is_tombstone\" boolean NOT NULL DEFAULT false,
            \"audit_state\" text NOT NULL CHECK (\"audit_state\" IN ('Pending', 'Repairing', 'Converged', 'Superseded')),
            \"updated_at\" timestamptz NOT NULL DEFAULT NOW(),
            PRIMARY KEY (\"pipeline_id\", \"resolution_id\")
        );
        CREATE INDEX IF NOT EXISTS \"idx_pg_conflict_candidates_open\"
            ON {cand_q} (\"pipeline_id\", \"source_node_id\", \"source_generation\", \"source_event_id\")
            WHERE \"audit_state\" IN ('Pending', 'Repairing');"
    ))
}

/// Returns DDL for all auxiliary PostgreSQL target applier ledger tables installed during bootstrap.
pub fn ensure_applier_tables_ddl(schema_name: &str) -> SyncResult<String> {
    Ok(format!(
        "{}\n{}",
        sync_pg_row_state_ddl(schema_name)?,
        sync_pg_conflict_candidates_ddl(schema_name)?
    ))
}

/// Persisted bidirectional conflict candidate & conditional repair progress record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgConflictCandidate {
    pub pipeline_id: String,
    pub resolution_id: [u8; 32],
    pub table_name: String,
    pub key_payload: Vec<u8>,
    pub source_node_id: String,
    pub source_generation: u64,
    pub source_event_id: u64,
    pub source_version: u64,
    pub target_node_id: String,
    pub target_generation: u64,
    pub target_version: u64,
    pub policy_version: u64,
    pub winner_node_id: Option<String>,
    pub resolution_outcome: String,
    pub source_committed: bool,
    pub target_committed: bool,
    pub winning_row_payload: Option<Vec<u8>>,
    pub winning_is_tombstone: bool,
    pub audit_state: ConflictAuditState,
}

/// Encodes the 80-byte `sync_pg_row_state.peer_baseline` payload expected by PG capture triggers:
/// `peer_generation (8B BE) || peer_version (8B BE) || mapping_fingerprint (32B) || peer_image_digest (32B)`.
pub fn encode_peer_baseline(
    peer_generation: u64,
    peer_version: u64,
    mapping_fingerprint: MappingFingerprint,
    peer_image_digest: [u8; 32],
) -> [u8; PEER_BASELINE_BYTES] {
    let mut out = [0_u8; PEER_BASELINE_BYTES];
    out[..8].copy_from_slice(&peer_generation.to_be_bytes());
    out[8..16].copy_from_slice(&peer_version.to_be_bytes());
    out[16..48].copy_from_slice(&mapping_fingerprint.0);
    out[48..80].copy_from_slice(&peer_image_digest);
    out
}

/// Decodes an 80-byte `peer_baseline` back into `(peer_gen, peer_version, mapping_fingerprint, peer_digest)`.
pub fn decode_peer_baseline(bytes: &[u8]) -> SyncResult<(u64, u64, MappingFingerprint, [u8; 32])> {
    if bytes.len() != PEER_BASELINE_BYTES {
        return Err(SyncError::PayloadVerificationFailed(format!(
            "invalid sync_pg_row_state.peer_baseline length {} (expected {PEER_BASELINE_BYTES})",
            bytes.len()
        )));
    }
    let peer_gen = u64::from_be_bytes(bytes[..8].try_into().expect("8B slice"));
    let peer_ver = u64::from_be_bytes(bytes[8..16].try_into().expect("8B slice"));
    let fp = MappingFingerprint(bytes[16..48].try_into().expect("32B slice"));
    let digest: [u8; 32] = bytes[48..80].try_into().expect("32B slice");
    Ok((peer_gen, peer_ver, fp, digest))
}

/// Column definition used by [`PgTargetApplier`] for strictly typed SQL parameterization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgApplierColumnSpec {
    pub name: String,
    pub udt_name: String,
    pub type_tag: RowTypeTag,
}

/// Target PostgreSQL table metadata & topological dependencies bound to [`PgTargetApplier`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgApplierTableSpec {
    pub source_table: String,
    pub target_schema: String,
    pub target_table: String,
    pub primary_key: Vec<String>,
    pub columns: Vec<PgApplierColumnSpec>,
    pub mapping_fingerprint: MappingFingerprint,
    pub depends_on: Vec<String>,
    /// Validated deferrable secondary unique constraint names (`INITIALLY IMMEDIATE` or `DEFERRED`)
    /// deferred cleanly via `SET CONSTRAINTS ... DEFERRED` at transaction start (GAP-07).
    pub deferrable_unique_constraints: Vec<String>,
}

impl PgApplierTableSpec {
    /// Builds a validated table spec directly from inspected [`PgTableMetadata`].
    pub fn from_pg_metadata(
        source_table: impl Into<String>,
        meta: &PgTableMetadata,
        type_tags: &HashMap<String, RowTypeTag>,
        mapping_fingerprint: MappingFingerprint,
        depends_on: Vec<String>,
    ) -> SyncResult<Self> {
        let source_table = source_table.into();
        if source_table.trim().is_empty() || meta.schema.primary_key.is_empty() {
            return Err(SyncError::ConfigurationError(
                "PG applier table spec requires non-empty source table and primary key".into(),
            ));
        }
        quote_pg_identifier(&meta.schema.schema_name)?;
        quote_pg_identifier(&meta.schema.table_name)?;

        let mut columns = Vec::with_capacity(meta.column_details.len());
        for detail in &meta.column_details {
            quote_pg_identifier(&detail.column.name)?;
            let tag = type_tags
                .get(&detail.column.name)
                .copied()
                .unwrap_or_else(|| default_row_tag_for_udt(&detail.udt_name));
            columns.push(PgApplierColumnSpec {
                name: detail.column.name.clone(),
                udt_name: detail.udt_name.clone(),
                type_tag: tag,
            });
        }
        for pk in &meta.schema.primary_key {
            if !columns.iter().any(|c| &c.name == pk) {
                return Err(SyncError::SchemaMismatch(format!(
                    "PG primary key column {pk:?} missing on {}.{}",
                    meta.schema.schema_name, meta.schema.table_name
                )));
            }
        }
        let mut deferrable_unique_constraints = Vec::new();
        for uq in &meta.unique_details {
            if uq.deferrable {
                quote_pg_identifier(&uq.name)?;
                deferrable_unique_constraints.push(uq.name.clone());
            }
        }
        Ok(Self {
            source_table,
            target_schema: meta.schema.schema_name.clone(),
            target_table: meta.schema.table_name.clone(),
            primary_key: meta.schema.primary_key.clone(),
            columns,
            mapping_fingerprint,
            depends_on,
            deferrable_unique_constraints,
        })
    }

    fn pk_column_specs(&self) -> SyncResult<Vec<&PgApplierColumnSpec>> {
        self.primary_key
            .iter()
            .map(|pk| {
                self.columns.iter().find(|c| &c.name == pk).ok_or_else(|| {
                    SyncError::SchemaMismatch(format!(
                        "PG table {}.{} PK column {pk:?} missing in column specs",
                        self.target_schema, self.target_table
                    ))
                })
            })
            .collect()
    }
}

/// Computes deterministic parent-before-child topological table ordering from `depends_on`
/// plus foreign-key dependencies between managed target tables. Rejects cycles.
pub fn compute_topological_order(tables: &[PgApplierTableSpec]) -> SyncResult<Vec<String>> {
    let known: BTreeSet<&str> = tables.iter().map(|t| t.source_table.as_str()).collect();
    let mut adj: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
    for t in tables {
        adj.entry(t.source_table.as_str()).or_default();
        indegree.entry(t.source_table.as_str()).or_insert(0);
    }
    for t in tables {
        let child = t.source_table.as_str();
        for dep in &t.depends_on {
            let dep_str = dep.as_str();
            if dep_str == child {
                // Self-referencing FK: valid in SQL as long as row insertion respects order; ignore self-edge.
                continue;
            }
            if !known.contains(dep_str) {
                return Err(SyncError::ConfigurationError(format!(
                    "applier table {child:?} depends_on unknown table {dep_str:?}"
                )));
            }
            if adj.get_mut(dep_str).expect("parent known").insert(child) {
                *indegree.get_mut(child).expect("child known") += 1;
            }
        }
    }

    let mut ready: BTreeSet<&str> = indegree
        .iter()
        .filter_map(|(&node, &deg)| (deg == 0).then_some(node))
        .collect();
    let mut order = Vec::with_capacity(tables.len());
    while let Some(node) = ready.pop_first() {
        order.push(node.to_owned());
        if let Some(children) = adj.get(node) {
            for &child in children {
                let deg = indegree.get_mut(child).expect("child exists");
                *deg -= 1;
                if *deg == 0 {
                    ready.insert(child);
                }
            }
        }
    }
    if order.len() != tables.len() {
        return Err(SyncError::ConfigurationError(
            "cyclic foreign-key / depends_on dependency detected in PG target applier topology"
                .into(),
        ));
    }
    Ok(order)
}

/// Unforgeable receipt returned strictly after a confirmed committed [`PgTargetApplier`] transaction.
///
/// Only events that committed cleanly AND have no remaining unresolved conflicts (`Pending` / `Repairing`)
/// appear in `ackable_event_ids()`. Failed transactions roll back atomically without producing a receipt.
#[derive(Debug, Clone)]
pub struct PgApplyReceipt {
    context: ApplyContext,
    target_endpoint: PgEndpointIdentity,
    fence_seq: i64,
    high_watermark: u64,
    ackable_event_ids: Vec<u64>,
    held_conflict_event_ids: Vec<u64>,
    stats: ApplyStats,
    committed: Option<CommittedEvents>,
    guarded_receipt: Option<GuardedCommitReceipt>,
}

impl PgApplyReceipt {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_committed_tx(
        context: ApplyContext,
        target_endpoint: PgEndpointIdentity,
        fence_seq: i64,
        high_watermark: u64,
        ackable_event_ids: Vec<u64>,
        held_conflict_event_ids: Vec<u64>,
        stats: ApplyStats,
        committed: Option<CommittedEvents>,
        guarded_receipt: Option<GuardedCommitReceipt>,
    ) -> SyncResult<Self> {
        if fence_seq <= 0 {
            return Err(SyncError::LeaseLost(
                "PG apply receipt requires positive committed fence_seq".into(),
            ));
        }
        Ok(Self {
            context,
            target_endpoint,
            fence_seq,
            high_watermark,
            ackable_event_ids,
            held_conflict_event_ids,
            stats,
            committed,
            guarded_receipt,
        })
    }

    pub fn guarded_commit_receipt(&self) -> Option<&GuardedCommitReceipt> {
        self.guarded_receipt.as_ref()
    }

    pub fn context(&self) -> &ApplyContext {
        &self.context
    }

    pub fn target_endpoint(&self) -> &PgEndpointIdentity {
        &self.target_endpoint
    }

    pub fn fence_seq(&self) -> i64 {
        self.fence_seq
    }

    pub fn high_watermark(&self) -> u64 {
        self.high_watermark
    }

    pub fn ackable_event_ids(&self) -> &[u64] {
        &self.ackable_event_ids
    }

    pub fn held_conflict_event_ids(&self) -> &[u64] {
        &self.held_conflict_event_ids
    }

    pub fn stats(&self) -> ApplyStats {
        self.stats
    }

    /// Returns `Some(&CommittedEvents)` when every batch event is ACKable (no held conflicts).
    pub fn committed_events(&self) -> Option<&CommittedEvents> {
        self.committed.as_ref()
    }
}

/// Fenced, idempotent PostgreSQL 18.7 Target Applier implementing [`TargetApplier`].
#[derive(Clone)]
pub struct PgTargetApplier {
    pool: PgPoolManager,
    target_node_id: String,
    holder_id: String,
    audit_key: Option<AuditKey>,
    tables_by_source: BTreeMap<String, PgApplierTableSpec>,
    tables_by_target: BTreeMap<String, String>,
    topo_order: Vec<String>,
}

impl PgTargetApplier {
    /// Builds a PG Target Applier and precomputes the FK topological order (`parent -> child`).
    pub fn new(
        pool: PgPoolManager,
        target_node_id: impl Into<String>,
        holder_id: impl Into<String>,
        tables: Vec<PgApplierTableSpec>,
    ) -> SyncResult<Self> {
        let target_node_id = target_node_id.into();
        let holder_id = holder_id.into();
        if target_node_id.trim().is_empty() || holder_id.trim().is_empty() {
            return Err(SyncError::ConfigurationError(
                "PgTargetApplier requires non-empty target_node_id and holder_id".into(),
            ));
        }
        let topo_order = compute_topological_order(&tables)?;
        let mut tables_by_source = BTreeMap::new();
        let mut tables_by_target = BTreeMap::new();
        for spec in tables {
            if tables_by_source.contains_key(&spec.source_table) {
                return Err(SyncError::ConfigurationError(format!(
                    "duplicate PG applier source table mapping {:?}",
                    spec.source_table
                )));
            }
            tables_by_target.insert(spec.target_table.clone(), spec.source_table.clone());
            tables_by_source.insert(spec.source_table.clone(), spec);
        }
        Ok(Self {
            pool,
            target_node_id,
            holder_id,
            audit_key: None,
            tables_by_source,
            tables_by_target,
            topo_order,
        })
    }

    pub fn with_audit_key(mut self, audit_key: AuditKey) -> Self {
        self.audit_key = Some(audit_key);
        self
    }

    pub fn topo_order(&self) -> &[String] {
        &self.topo_order
    }

    /// Ensures `{managed_schema}.sync_pg_row_state` and `{managed_schema}.sync_pg_conflict_candidates`
    /// exist before any bidirectional apply transaction runs (avoiding runtime DDL during apply).
    pub async fn ensure_applier_tables(&self) -> SyncResult<()> {
        let ddl = ensure_applier_tables_ddl(self.pool.managed_schema())?;
        let client = self.pool.get_client_with_reconnect().await?;
        run_pg(
            self.pool.query_timeout(),
            "ensure PostgreSQL target applier ledger tables",
            client.batch_execute(&ddl),
        )
        .await
    }

    /// Backwards-compatible alias for [`Self::ensure_applier_tables`].
    pub async fn ensure_row_state_table(&self) -> SyncResult<()> {
        self.ensure_applier_tables().await
    }

    fn require_audit_key(&self, pipeline_id: &str) -> SyncResult<&AuditKey> {
        let key = self.audit_key.as_ref().ok_or_else(|| {
            SyncError::ConfigurationError(
                "PgTargetApplier bidirectional/audit operations require a configured AuditKey (no unkeyed fallback)"
                    .into(),
            )
        })?;
        if key.pipeline() != pipeline_id {
            return Err(SyncError::ConfigurationError(format!(
                "PgTargetApplier AuditKey pipeline {:?} does not match apply pipeline {pipeline_id:?}",
                key.pipeline()
            )));
        }
        Ok(key)
    }

    /// Inspects open (`Pending` or `Repairing`) conflict candidates persisted for `pipeline_id`.
    pub async fn inspect_pending_repairs(
        &self,
        pipeline_id: &str,
    ) -> SyncResult<Vec<PgConflictCandidate>> {
        let schema = self.pool.managed_schema();
        let cand_table = quote_qualified_pg_table(schema, CONFLICT_CANDIDATES_TABLE)?;
        let deadline = self.pool.query_timeout();
        let client = self.pool.get_client_with_reconnect().await?;
        let rows = run_pg(
            deadline,
            "query open PG conflict repair candidates",
            client.query(
                &format!(
                    "SELECT \"pipeline_id\", \"resolution_id\", \"table_name\", \"key_payload\",
                            \"source_node_id\", \"source_generation\"::text, \"source_event_id\"::text, \"source_version\"::text,
                            \"target_node_id\", \"target_generation\"::text, \"target_version\"::text,
                            \"policy_version\"::text, \"winner_node_id\", \"resolution_outcome\",
                            \"source_committed\", \"target_committed\",
                            \"winning_row_payload\", \"winning_is_tombstone\", \"audit_state\"
                     FROM {cand_table}
                     WHERE \"pipeline_id\" = $1 AND \"audit_state\" IN ('Pending', 'Repairing')
                     ORDER BY \"source_event_id\" ASC, \"table_name\" ASC"
                ),
                &[&pipeline_id],
            ),
        )
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let res_bytes: Vec<u8> = r.get(1);
            let res_id: [u8; 32] = res_bytes.try_into().map_err(|_| {
                SyncError::PayloadVerificationFailed(
                    "invalid 32-byte resolution_id in sync_pg_conflict_candidates".into(),
                )
            })?;
            let state_str: String = r.get(18);
            let winner_node_id: Option<String> = r.get(12);
            let audit_state = match state_str.as_str() {
                "Pending" => ConflictAuditState::Pending,
                "Repairing" => ConflictAuditState::Repairing {
                    repaired_node: winner_node_id.clone(),
                },
                "Converged" => ConflictAuditState::Converged,
                "Superseded" => ConflictAuditState::Superseded,
                other => {
                    return Err(SyncError::PayloadVerificationFailed(format!(
                        "unexpected audit_state {other:?} in sync_pg_conflict_candidates"
                    )));
                }
            };
            out.push(PgConflictCandidate {
                pipeline_id: r.get(0),
                resolution_id: res_id,
                table_name: r.get(2),
                key_payload: r.get(3),
                source_node_id: r.get(4),
                source_generation: parse_u64_numeric(
                    r.get::<_, String>(5).as_str(),
                    "candidate.source_generation",
                )?,
                source_event_id: parse_u64_numeric(
                    r.get::<_, String>(6).as_str(),
                    "candidate.source_event_id",
                )?,
                source_version: parse_u64_numeric(
                    r.get::<_, String>(7).as_str(),
                    "candidate.source_version",
                )?,
                target_node_id: r.get(8),
                target_generation: parse_u64_numeric(
                    r.get::<_, String>(9).as_str(),
                    "candidate.target_generation",
                )?,
                target_version: parse_u64_numeric(
                    r.get::<_, String>(10).as_str(),
                    "candidate.target_version",
                )?,
                policy_version: parse_u64_numeric(
                    r.get::<_, String>(11).as_str(),
                    "candidate.policy_version",
                )?,
                winner_node_id,
                resolution_outcome: r.get(13),
                source_committed: r.get(14),
                target_committed: r.get(15),
                winning_row_payload: r.get(16),
                winning_is_tombstone: r.get(17),
                audit_state,
            });
        }
        Ok(out)
    }

    /// Completes a persisted `Pending`/`Repairing` conflict candidate and monotonically promotes the
    /// unified audit row to `Converged` strictly after verifying:
    /// 1. Both PG `sync_pipeline_state` and `sync_outbox_meta` match the active fence/generation;
    /// 2. Live `sync_pg_row_state` still matches the candidate's target version (or marks `Superseded`);
    /// 3. The supplied committed [`GuardedCommitReceipt`] from MySQL proves conditional incorporation
    ///    for `(mysql_source_table, mysql_key)` matching the candidate's endpoints & versions.
    pub async fn complete_repair_with_mysql_receipt(
        &self,
        context: &BidirectionalApplyContext,
        resolution_id: [u8; 32],
        mysql_receipt: &GuardedCommitReceipt,
        mysql_source_table: &str,
        mysql_key: &PkPayload,
    ) -> SyncResult<()> {
        let apply_ctx = context.apply_context();
        let _ = self.require_audit_key(&apply_ctx.scope.pipeline_id)?;
        if context.target_node_id() != self.target_node_id {
            return Err(SyncError::LeaseLost(
                "complete_repair context target_node_id mismatch".into(),
            ));
        }
        let expected_target_gen = context.target_generation().ok_or_else(|| {
            SyncError::ConfigurationError(
                "complete_repair requires target_generation in BidirectionalApplyContext".into(),
            )
        })?;
        let receipt_fence = mysql_receipt.fence();
        if receipt_fence.generation == 0
            || receipt_fence.lease_epoch != apply_ctx.lease_epoch.0
            || receipt_fence.fence_seq == 0
        {
            return Err(SyncError::LeaseLost(
                "MySQL GuardedCommitReceipt fence is inactive or lease_epoch diverges".into(),
            ));
        }

        let schema = self.pool.managed_schema();
        let deadline = self.pool.query_timeout();
        let cand_table = quote_qualified_pg_table(schema, CONFLICT_CANDIDATES_TABLE)?;
        let audit_table = quote_qualified_pg_table(schema, CONFLICT_AUDIT_TABLE)?;
        let row_state_table = quote_qualified_pg_table(schema, ROW_STATE_TABLE)?;

        let mut client = self.pool.get_client_with_reconnect().await?;
        let tx = run_pg(
            deadline,
            "begin PG conflict repair convergence transaction",
            client.transaction(),
        )
        .await?;

        let (_ep, _fence_seq, _hwm) = lock_and_verify_target_fence_in_tx(
            &tx,
            deadline,
            schema,
            &self.pool.node_config().database,
            apply_ctx,
            &self.target_node_id,
            &self.holder_id,
        )
        .await?;
        let live_target_gen =
            lock_and_verify_pg_local_generation_in_tx(&tx, deadline, schema, expected_target_gen)
                .await?;

        let cand_row = run_pg(
            deadline,
            "lock sync_pg_conflict_candidates FOR UPDATE",
            tx.query_opt(
                &format!(
                    "SELECT \"table_name\", \"key_payload\", \"source_node_id\", \"source_generation\"::text,
                            \"source_event_id\"::text, \"source_version\"::text,
                            \"target_node_id\", \"target_generation\"::text, \"target_version\"::text,
                            \"target_committed\", \"winning_peer_baseline\", \"winning_row_payload\", \"audit_state\",
                            \"winner_node_id\", \"winning_is_tombstone\"
                     FROM {cand_table}
                     WHERE \"pipeline_id\" = $1 AND \"resolution_id\" = $2
                     FOR UPDATE"
                ),
                &[&apply_ctx.scope.pipeline_id, &resolution_id.as_slice()],
            ),
        )
        .await?
        .ok_or_else(|| {
            SyncError::ConflictPending("unknown conflict candidate resolution_id".into())
        })?;

        let tbl: String = cand_row.get(0);
        let key_payload: Vec<u8> = cand_row.get(1);
        let src_node: String = cand_row.get(2);
        let src_gen = parse_u64_numeric(cand_row.get::<_, String>(3).as_str(), "cand.src_gen")?;
        let tgt_node: String = cand_row.get(6);
        let tgt_gen = parse_u64_numeric(cand_row.get::<_, String>(7).as_str(), "cand.tgt_gen")?;
        let tgt_ver = parse_u64_numeric(cand_row.get::<_, String>(8).as_str(), "cand.tgt_ver")?;
        let target_committed: bool = cand_row.get(9);
        let winning_baseline: Vec<u8> = cand_row.get(10);
        let winning_row_payload: Option<Vec<u8>> = cand_row.get(11);
        let state_str: String = cand_row.get(12);
        let winner_node: Option<String> = cand_row.get(13);
        let winning_is_tombstone: bool = cand_row.get(14);

        if src_node != context.origin_node_id()
            || src_gen != apply_ctx.scope.source_generation
            || tgt_node != self.target_node_id
            || tgt_gen != live_target_gen
        {
            return Err(SyncError::LeaseLost(
                "conflict candidate endpoint or generation does not match active fence".into(),
            ));
        }
        if state_str == "Converged" {
            run_pg(deadline, "commit idempotent converged repair", tx.commit()).await?;
            return Ok(());
        }
        if state_str == "Superseded" || !target_committed {
            return Err(SyncError::ConflictPending(format!(
                "conflict candidate cannot converge from state={state_str:?} (target_committed={target_committed})"
            )));
        }

        // Verify live PG row state has not diverged locally after candidate issuance.
        let rs_row = run_pg(
            deadline,
            "lock sync_pg_row_state FOR UPDATE during repair convergence",
            tx.query_opt(
                &format!(
                    "SELECT \"source_generation\"::text, \"local_version\"
                     FROM {row_state_table}
                     WHERE \"pipeline_id\" = $1 AND \"table_name\" = $2 AND \"key_payload\" = $3
                     FOR UPDATE"
                ),
                &[&apply_ctx.scope.pipeline_id, &tbl, &key_payload.as_slice()],
            ),
        )
        .await?;
        let live_local_ver = rs_row
            .as_ref()
            .and_then(|r| r.get::<_, Option<i64>>(1))
            .map(|v| u64::try_from(v.max(0)).unwrap_or(0))
            .unwrap_or(0);
        let live_rs_gen = rs_row
            .as_ref()
            .map(|r| parse_u64_numeric(r.get::<_, String>(0).as_str(), "rs.source_generation"))
            .transpose()?;
        if live_rs_gen.is_some_and(|g| g != live_target_gen) || live_local_ver != tgt_ver {
            mark_candidate_superseded_in_tx(
                &tx,
                deadline,
                &cand_table,
                &audit_table,
                &apply_ctx.scope.pipeline_id,
                &resolution_id,
            )
            .await?;
            run_pg(
                deadline,
                "commit superseded conflict transition",
                tx.commit(),
            )
            .await?;
            return Err(SyncError::ConflictPending(format!(
                "conflict candidate superseded by concurrent local PG write (expected ver={tgt_ver}, live={live_local_ver})"
            )));
        }

        // The committed MySQL GuardedCommitReceipt must cover this exact table/key with an event that
        // ORIGINATED on this PG node in the candidate's PG generation at (or after) the PG conflict
        // version, i.e. MySQL has durably incorporated PG's conflicting version. When PG won, the image
        // MySQL wrote for that event must be exactly the persisted winning image (or its tombstone).
        if mysql_source_table != tbl || mysql_key.encode()? != key_payload {
            return Err(SyncError::PayloadVerificationFailed(
                "MySQL repair table/key does not match the persisted conflict candidate".into(),
            ));
        }
        let (_, _, _, winning_digest) = decode_peer_baseline(&winning_baseline)?;
        let pg_won = winner_node.as_deref() == Some(self.target_node_id.as_str());
        let mut proven = false;
        for ev in mysql_receipt.events() {
            if ev.table_name != mysql_source_table
                || ev.origin_node_id.as_deref() != Some(self.target_node_id.as_str())
                || ev.source_generation != tgt_gen
                || !ev
                    .affected_keys()
                    .is_ok_and(|mut keys| keys.any(|k| k == mysql_key))
            {
                continue;
            }
            let Some(ev_key) = ev
                .causality
                .as_ref()
                .and_then(|c| c.keys.iter().find(|k| &k.key == mysql_key))
            else {
                continue;
            };
            if ev_key.new_version < tgt_ver {
                continue;
            }
            if pg_won {
                let written_digest = if winning_is_tombstone {
                    (ev.op_type == OpType::Delete).then(PeerImageEvidence::tombstone_digest)
                } else {
                    ev.new_row_payload
                        .as_ref()
                        .map(|rp| rp.digest(RowPayloadLimits::UNBOUNDED))
                        .transpose()?
                };
                if written_digest != Some(winning_digest) {
                    continue;
                }
            }
            proven = true;
            break;
        }
        if !proven {
            return Err(SyncError::PayloadVerificationFailed(format!(
                "MySQL GuardedCommitReceipt does not prove incorporation of PG conflict version {tgt_ver} (generation {tgt_gen}){}",
                if pg_won {
                    " with the persisted PG winning image"
                } else {
                    ""
                }
            )));
        }

        // Update sync_pg_row_state to converged peer baseline (current_digest = NULL, preserve local_version).
        upsert_pg_row_state_in_tx(
            &tx,
            deadline,
            &row_state_table,
            &RowStateWrite {
                pipeline_id: apply_ctx.scope.pipeline_id.clone(),
                table_name: tbl,
                key_payload,
                source_generation: live_target_gen,
                peer_baseline: winning_baseline,
                peer_row_payload: winning_row_payload,
            },
        )
        .await?;

        run_pg(
            deadline,
            "promote PG conflict candidate to Converged",
            tx.execute(
                &format!(
                    "UPDATE {cand_table}
                     SET \"source_committed\" = true,
                         \"audit_state\" = 'Converged',
                         \"updated_at\" = NOW()
                     WHERE \"pipeline_id\" = $1 AND \"resolution_id\" = $2
                       AND \"audit_state\" IN ('Pending', 'Repairing')"
                ),
                &[&apply_ctx.scope.pipeline_id, &resolution_id.as_slice()],
            ),
        )
        .await?;
        run_pg(
            deadline,
            "promote unified sync_conflict_audit row to Converged",
            tx.execute(
                &format!(
                    "UPDATE {audit_table}
                     SET \"audit_state\" = 'Converged',
                         \"updated_at\" = NOW()
                     WHERE \"pipeline_id\" = $1 AND \"resolution_id\" = $2
                       AND \"audit_state\" IN ('Pending', 'Repairing')"
                ),
                &[&apply_ctx.scope.pipeline_id, &resolution_id.as_slice()],
            ),
        )
        .await?;

        run_pg(
            deadline,
            "commit PG conflict convergence transaction",
            tx.commit(),
        )
        .await?;
        Ok(())
    }

    /// Executes an atomic fenced one-way apply batch (`PLAN.md` §3.3 steps 1–3, 5–6) and returns
    /// an unforgeable [`PgApplyReceipt`].
    pub async fn apply_one_way_fenced(
        &self,
        context: &ApplyContext,
        batch: &ApplyBatch,
    ) -> SyncResult<PgApplyReceipt> {
        batch.validate_context(context)?;
        if self.target_node_id == context.scope.source_node_id {
            return Err(SyncError::LoopGuardViolation(
                "one-way apply target_node_id cannot equal source_node_id".into(),
            ));
        }

        let schema = self.pool.managed_schema();
        let deadline = self.pool.query_timeout();
        let mut client = self.pool.get_client_with_reconnect().await?;
        let tx = run_pg(
            deadline,
            "begin PG one-way target apply transaction",
            client.transaction(),
        )
        .await?;

        // 1. Lock and verify sync_pipeline_state (GAP-02).
        let (target_endpoint, fence_seq, prev_hwm) = lock_and_verify_target_fence_in_tx(
            &tx,
            deadline,
            schema,
            &self.pool.node_config().database,
            context,
            &self.target_node_id,
            &self.holder_id,
        )
        .await?;

        // Defer all validated deferrable secondary unique constraints (GAP-07 INITIALLY IMMEDIATE support).
        self.defer_unique_constraints_in_tx(&tx, deadline).await?;

        // 2. Assign txid and set transaction-local loop suppression context (`SET LOCAL`).
        set_and_verify_apply_guards_in_tx(
            &tx,
            deadline,
            &context.scope.source_node_id,
            context.scope.source_generation,
            context.lease_epoch.0,
            &self.holder_id,
        )
        .await?;

        // 3. Deduplicate via sync_applied_events & compute E_new (GAP-03).
        let newly_applied =
            deduplicate_events_in_tx(&tx, deadline, schema, &context.scope, batch.events()).await?;

        let mut stats = ApplyStats {
            applied_events: newly_applied.len() as u64,
            deduplicated_events: (batch.events().len() - newly_applied.len()) as u64,
            upserted_rows: 0,
            deleted_rows: 0,
        };

        // Coalesced affected mappings whose event intersection with E_new is non-empty.
        if !newly_applied.is_empty() {
            let active_mappings: Vec<&EventChangeMapping> = batch
                .changes()
                .iter()
                .filter(|m| m.has_new_event(&newly_applied))
                .collect();
            let (upserts, deletes) = self
                .execute_topological_dml_in_tx(&tx, deadline, &active_mappings)
                .await?;
            stats.upserted_rows = upserts;
            stats.deleted_rows = deletes;
        }

        // 6. Monotonically advance event_id_high_watermark and commit.
        let batch_max_eid = batch.events().iter().map(|e| e.event_id).max().unwrap_or(0);
        let new_hwm = advance_high_watermark_in_tx(
            &tx,
            deadline,
            schema,
            &context.scope.pipeline_id,
            &context.scope.source_node_id,
            prev_hwm,
            batch_max_eid,
        )
        .await?;

        run_pg(
            deadline,
            "commit PG one-way target apply transaction",
            tx.commit(),
        )
        .await?;

        let ackable: Vec<u64> = batch.events().iter().map(|e| e.event_id).collect();
        let committed = CommittedEvents::from_committed_batch(context, batch, stats)?;
        PgApplyReceipt::from_committed_tx(
            context.clone(),
            target_endpoint,
            fence_seq,
            new_hwm,
            ackable,
            Vec::new(),
            stats,
            Some(committed),
            None,
        )
    }

    /// Executes an atomic fenced bidirectional apply batch (`PLAN.md` §3.3 steps 1–6) where
    /// baselines are already present or replicated tombstones (or returns `ConflictPending` if any
    /// key lacks target baseline), issuing a [`GuardedCommitReceipt`]-backed [`CommittedEvents`].
    pub async fn apply_bidirectional_fenced(
        &self,
        context: &BidirectionalApplyContext,
        batch: &BidirectionalApplyBatch,
        clock: Option<ClockEvidence>,
    ) -> SyncResult<PgApplyReceipt> {
        batch.validate_context(context)?;
        self.apply_bidirectional_core(context, batch, clock, false)
            .await
    }

    /// Executes an atomic fenced bidirectional apply batch inside a `SERIALIZABLE` PG transaction,
    /// verifying live target generation from `sync_outbox_meta`, locking missing target keys via
    /// `SELECT COUNT(*) ... FOR UPDATE`, signing PG-bound `(0, 0)` `ConfirmedAbsentProof`s in the
    /// exact same transaction, and producing a real [`GuardedCommitReceipt`].
    pub async fn apply_bidirectional_with_live_observation(
        &self,
        context: &BidirectionalApplyContext,
        batch: &BidirectionalApplyBatch,
        clock: Option<ClockEvidence>,
    ) -> SyncResult<PgApplyReceipt> {
        let apply_ctx = context.apply_context();
        if batch.batch.scope() != &apply_ctx.scope || apply_ctx.lease_epoch.0 == 0 {
            return Err(SyncError::ConfigurationError(
                "apply context must match the batch scope and contain an active lease epoch".into(),
            ));
        }
        for event in batch.batch.events() {
            let preferred = batch
                .policies
                .get(&event.table_name)
                .map(|p| p.node_priority.preferred_node.as_str());
            if preferred != Some(context.origin_node_id())
                && preferred != Some(context.target_node_id())
            {
                return Err(SyncError::ConfigurationError(
                    "bidirectional batch requires a valid shared conflict policy for each event table".into(),
                ));
            }
        }
        self.apply_bidirectional_core(context, batch, clock, true)
            .await
    }

    async fn apply_bidirectional_core(
        &self,
        context: &BidirectionalApplyContext,
        batch: &BidirectionalApplyBatch,
        clock: Option<ClockEvidence>,
        observe_absent_live: bool,
    ) -> SyncResult<PgApplyReceipt> {
        let apply_ctx = context.apply_context();
        let audit_key = self.require_audit_key(&apply_ctx.scope.pipeline_id)?;
        if context.target_node_id() != self.target_node_id {
            return Err(SyncError::LeaseLost(format!(
                "bidirectional apply context target {:?} does not match applier target {:?}",
                context.target_node_id(),
                self.target_node_id
            )));
        }
        let expected_target_gen = context.target_generation().ok_or_else(|| {
            SyncError::ConfigurationError(
                "bidirectional PG target apply requires local target_generation in BidirectionalApplyContext"
                    .into(),
            )
        })?;
        let proof_key = context.absent_proof_key().ok_or_else(|| {
            SyncError::ConfigurationError(
                "bidirectional PG target apply requires HMAC absent_proof_key in BidirectionalApplyContext"
                    .into(),
            )
        })?;
        if proof_key.pipeline() != audit_key.pipeline() {
            return Err(SyncError::ConfigurationError(
                "BidirectionalApplyContext absent_proof_key pipeline differs from applier AuditKey"
                    .into(),
            ));
        }

        let schema = self.pool.managed_schema();
        let deadline = self.pool.query_timeout();
        let row_state_table = quote_qualified_pg_table(schema, ROW_STATE_TABLE)?;
        let audit_table = quote_qualified_pg_table(schema, CONFLICT_AUDIT_TABLE)?;
        let cand_table = quote_qualified_pg_table(schema, CONFLICT_CANDIDATES_TABLE)?;
        let outbox_table = quote_qualified_pg_table(schema, OUTBOX_TABLE)?;

        let mut client = self.pool.get_client_with_reconnect().await?;
        let tx = run_pg(
            deadline,
            "begin PG bidirectional target apply transaction",
            client
                .build_transaction()
                .isolation_level(tokio_postgres::IsolationLevel::Serializable)
                .start(),
        )
        .await?;

        // 1. Lock and verify sync_pipeline_state (GAP-02) AND PG live target generation in sync_outbox_meta.
        // No runtime DDL executes here (tables are verified/bootstrapped at setup).
        let (target_endpoint, fence_seq, prev_hwm) = lock_and_verify_target_fence_in_tx(
            &tx,
            deadline,
            schema,
            &self.pool.node_config().database,
            apply_ctx,
            &self.target_node_id,
            &self.holder_id,
        )
        .await?;
        let live_target_gen =
            lock_and_verify_pg_local_generation_in_tx(&tx, deadline, schema, expected_target_gen)
                .await?;
        verify_applier_tables_present_in_tx(&tx, deadline, schema).await?;
        self.defer_unique_constraints_in_tx(&tx, deadline).await?;

        let fence_seq_u64 = u64::try_from(fence_seq).map_err(|_| {
            SyncError::LeaseLost("negative fence_seq in sync_pipeline_state".into())
        })?;
        let pid_row: i32 = run_pg(
            deadline,
            "read PG backend pid for guarded txn identity",
            tx.query_one("SELECT pg_backend_pid()", &[]),
        )
        .await?
        .get(0);
        let mut nonce = [0_u8; 32];
        SystemRandom::new().fill(&mut nonce).map_err(|_| {
            SyncError::LoopGuardViolation("failed drawing guarded PG apply txn nonce".into())
        })?;
        let txn_identity = GuardedTxnIdentity::new(u64::try_from(pid_row).unwrap_or(0), nonce);
        let live_fence = TargetFence {
            generation: live_target_gen,
            lease_epoch: apply_ctx.lease_epoch.0,
            fence_seq: fence_seq_u64,
        };

        // 2. Build private verified batch copy, signing (0,0) absent proofs inside this exact txn if needed,
        //    and validate every event against GuardedAbsentAuthority, then set SET LOCAL apply guards.
        let mut verified_batch = batch.clone();
        let mut verified_events_for_receipt: Vec<GuardedVerifiedEvent> =
            Vec::with_capacity(batch.batch.events().len());
        let batch_events_vec = verified_batch.batch.events().to_vec();
        let mut updated_events = Vec::with_capacity(batch_events_vec.len());

        for mut ev in batch_events_vec {
            let spec = self.tables_by_source.get(&ev.table_name).ok_or_else(|| {
                SyncError::ConfigurationError(format!(
                    "unknown source table {:?} in PG target applier",
                    ev.table_name
                ))
            })?;
            let qualified_target = format!("{}.{}", spec.target_schema, spec.target_table);
            if observe_absent_live {
                let mut needing_absence = Vec::new();
                if let Some(causality) = ev.causality.as_ref() {
                    for entry in &causality.keys {
                        if !entry.baseline.contains_key(self.target_node_id.as_str())
                            && entry.peer_image.is_none()
                        {
                            needing_absence.push(entry.key.clone());
                        }
                    }
                }
                for key in needing_absence {
                    let pk_values = pk_payload_to_sync_values(spec, &key)?;
                    let exists_count =
                        count_pg_row_for_update(&tx, deadline, spec, &pk_values).await?;
                    let proof = PeerImageEvidence::confirmed_absent(
                        proof_key,
                        &AbsentProofExpectation {
                            target_node_id: &self.target_node_id,
                            event_id: ev.event_id,
                            source_table: &ev.table_name,
                            target_table: &qualified_target,
                            key: &key,
                            mapping_fingerprint: spec.mapping_fingerprint,
                            fence: live_fence,
                            txn: &txn_identity,
                        },
                        exists_count,
                    )?;
                    context.attach_absent_peer(&mut ev, &key, proof)?;
                }
            }
            context.validate_event_in_guarded_txn(
                &ev,
                &GuardedAbsentAuthority {
                    target_table: &qualified_target,
                    mapping_fingerprint: spec.mapping_fingerprint,
                    fence: live_fence,
                    txn: &txn_identity,
                },
            )?;
            verified_events_for_receipt.push(GuardedVerifiedEvent {
                event: ev.clone(),
                target_table: qualified_target,
                mapping_fingerprint: spec.mapping_fingerprint,
            });
            updated_events.push(ev);
        }
        verified_batch.batch = ApplyBatch::new(
            apply_ctx.scope.clone(),
            updated_events,
            batch.batch.changes().to_vec(),
        )?;

        set_and_verify_apply_guards_in_tx(
            &tx,
            deadline,
            context.origin_node_id(),
            apply_ctx.scope.source_generation,
            apply_ctx.lease_epoch.0,
            &self.holder_id,
        )
        .await?;

        // 3. Deduplicate via sync_applied_events & compute E_new (GAP-03).
        let newly_applied = deduplicate_events_in_tx(
            &tx,
            deadline,
            schema,
            &apply_ctx.scope,
            verified_batch.batch.events(),
        )
        .await?;

        let mut stats = ApplyStats {
            applied_events: newly_applied.len() as u64,
            deduplicated_events: (verified_batch.batch.events().len() - newly_applied.len()) as u64,
            upserted_rows: 0,
            deleted_rows: 0,
        };

        let mut held_events: BTreeSet<u64> = BTreeSet::new();
        let mut events_by_id: HashMap<u64, &OutboxEvent> = HashMap::new();
        for ev in verified_batch.batch.events() {
            events_by_id.insert(ev.event_id, ev);
        }

        // 4. Always evaluate active mappings (when E_new non-empty) grouped into atomic event units
        //    so a PK move (old_pk DELETE + new_pk INSERT) succeeds or holds atomically as one unit!
        if !newly_applied.is_empty() {
            let mut active_mappings: Vec<&EventChangeMapping> = verified_batch
                .batch
                .changes()
                .iter()
                .filter(|m| m.has_new_event(&newly_applied))
                .collect();
            active_mappings.sort_by_key(|m| {
                (
                    m.source_key.table_name.clone(),
                    m.source_key.pk.encode().unwrap_or_default(),
                )
            });

            // Group mappings into connected event units (e.g., both legs of a PK migration).
            let units = group_mappings_into_atomic_units(&active_mappings);
            let mut resolved_writes: Vec<ResolvedWrite> = Vec::new();
            let mut row_state_updates: Vec<RowStateWrite> = Vec::new();
            let now = Utc::now();

            for unit_indices in units {
                let is_multi_key_unit = unit_indices.len() > 1;
                if is_multi_key_unit {
                    // Every leg of a multi-key unit (e.g. both keys of a PK move) is locked, verified and
                    // decided under one savepoint so a blocked leg can discard the other legs' partial
                    // audit/candidate writes and re-record the unit as a single held decision.
                    run_pg(
                        deadline,
                        "open atomic decision unit savepoint",
                        tx.batch_execute("SAVEPOINT bifrost_apply_unit"),
                    )
                    .await?;
                }
                let mut unit_decisions: Vec<(
                    KeyDecision,
                    &EventChangeMapping,
                    &PgApplierTableSpec,
                )> = Vec::with_capacity(unit_indices.len());
                for idx in unit_indices {
                    let mapping = active_mappings[idx];
                    let spec =
                        self.lookup_table_spec(&mapping.source_key.table_name, &mapping.change)?;
                    let policy =
                        verified_batch
                            .policies
                            .get(&spec.source_table)
                            .ok_or_else(|| {
                                SyncError::ConfigurationError(format!(
                                    "bidirectional batch missing conflict policy for table {:?}",
                                    spec.source_table
                                ))
                            })?;

                    let decision = self
                        .evaluate_bidirectional_key_in_tx(
                            &tx,
                            deadline,
                            audit_key,
                            &row_state_table,
                            &audit_table,
                            &cand_table,
                            &outbox_table,
                            apply_ctx,
                            live_target_gen,
                            context.origin_node_id(),
                            &self.target_node_id,
                            spec,
                            policy,
                            verified_batch.policy_version,
                            mapping,
                            &events_by_id,
                            clock,
                            now,
                        )
                        .await?;
                    unit_decisions.push((decision, mapping, spec));
                }

                // PK-move atomicity: if ANY leg must hold without a write-ready resolution, NO leg of the
                // unit may write. Roll back every leg's audit/candidate rows (which may claim
                // `target_committed` for DML that will now never run) and re-record ALL legs as one held
                // `PrimaryKeyChange` decision with `target_committed = false`.
                let any_blocked_leg = unit_decisions
                    .iter()
                    .any(|(d, _, _)| d.blocks_unit_writes(is_multi_key_unit));
                if any_blocked_leg {
                    run_pg(
                        deadline,
                        "roll back partially decided atomic unit",
                        tx.batch_execute("ROLLBACK TO SAVEPOINT bifrost_apply_unit"),
                    )
                    .await?;
                    for (decision, mapping, spec) in &unit_decisions {
                        held_events.extend(&mapping.source_event_ids);
                        let info = decision.unit_info.clone().ok_or_else(|| {
                            SyncError::ConflictPending(
                                "blocked atomic unit leg lacks decision identity".into(),
                            )
                        })?;
                        let policy = verified_batch.policies.get(&spec.source_table).ok_or_else(
                            || {
                                SyncError::ConfigurationError(format!(
                                    "bidirectional batch missing conflict policy for table {:?}",
                                    spec.source_table
                                ))
                            },
                        )?;
                        record_pending_manual_decision(
                            &tx,
                            deadline,
                            &audit_table,
                            &cand_table,
                            apply_ctx,
                            spec,
                            &info.encoded_pk,
                            info.redacted_pk_id,
                            info.resolution_id,
                            info.candidates,
                            policy,
                            verified_batch.policy_version,
                            ConflictType::PrimaryKeyChange,
                            context.origin_node_id(),
                            info.latest_ev_id,
                            info.origin_ver,
                            &self.target_node_id,
                            live_target_gen,
                            info.live_local_ver,
                            &info.next_peer_baseline,
                            now,
                        )
                        .await?;
                    }
                }
                if is_multi_key_unit {
                    run_pg(
                        deadline,
                        "release atomic decision unit savepoint",
                        tx.batch_execute("RELEASE SAVEPOINT bifrost_apply_unit"),
                    )
                    .await?;
                }
                if any_blocked_leg {
                    continue;
                }

                for (decision, mapping, _) in unit_decisions {
                    if decision.hold_for_repair_or_manual {
                        held_events.extend(&mapping.source_event_ids);
                    }
                    if let Some(write) = decision.dml_write {
                        resolved_writes.push(write);
                    }
                    if let Some(rs_write) = decision.row_state_write {
                        row_state_updates.push(rs_write);
                    }
                }
            }

            // 5. Execute resolved writes in strict FK topological order (reverse DELETE, forward INSERT/UPDATE).
            let (upserts, deletes) = self
                .execute_resolved_writes_in_tx(&tx, deadline, &resolved_writes)
                .await?;
            stats.upserted_rows = upserts;
            stats.deleted_rows = deletes;

            // 6a. Upsert sync_pg_row_state AFTER business DML (preserving local_version, setting current_digest = NULL).
            for rs in row_state_updates {
                upsert_pg_row_state_in_tx(&tx, deadline, &row_state_table, &rs).await?;
            }
        }

        // 6b. Unconditionally query persisted unresolved conflicts (`Pending` / `Repairing`) scoped strictly
        //     to `(pipeline_id, source_node_id, source_generation)` across ALL batches (fresh, mixed, or replay)
        //     so previously held conflicts STILL block mixed replay ACK and prevent HWM skipping!
        let src_gen_dec = Decimal::from(apply_ctx.scope.source_generation);
        let unresolved_rows = run_pg(
            deadline,
            "query unresolved PG conflict audit rows for pipeline/source/generation",
            tx.query(
                &format!(
                    "SELECT \"source_event_id\"::text, \"table_name\", \"redacted_pk_id\"
                     FROM {audit_table}
                     WHERE \"pipeline_id\" = $1
                       AND \"source_node_id\" = $2
                       AND \"source_generation\" = $3
                       AND \"audit_state\" IN ('Pending', 'Repairing')"
                ),
                &[
                    &apply_ctx.scope.pipeline_id,
                    &apply_ctx.scope.source_node_id,
                    &src_gen_dec,
                ],
            ),
        )
        .await?;

        let mut min_unresolved_eid: Option<u64> = None;
        let mut unresolved_eids: HashSet<u64> = HashSet::new();
        let mut unresolved_keys: HashSet<(String, Vec<u8>)> = HashSet::new();
        for row in unresolved_rows {
            let eid = parse_u64_numeric(row.get::<_, String>(0).as_str(), "audit.source_event_id")?;
            let tbl: String = row.get(1);
            let redacted: Vec<u8> = row.get(2);
            unresolved_eids.insert(eid);
            unresolved_keys.insert((tbl, redacted));
            min_unresolved_eid = Some(min_unresolved_eid.map_or(eid, |m| m.min(eid)));
        }
        for mapping in verified_batch.batch.changes() {
            let pk_bytes = mapping.source_key.pk.encode()?;
            let redacted = audit_key.redact(&mapping.source_key.table_name, &pk_bytes);
            if unresolved_keys.contains(&(
                mapping.source_key.table_name.clone(),
                redacted.as_bytes().to_vec(),
            )) || mapping
                .source_event_ids
                .iter()
                .any(|eid| unresolved_eids.contains(eid))
            {
                held_events.extend(&mapping.source_event_ids);
            }
        }
        for ev in verified_batch.batch.events() {
            if unresolved_eids.contains(&ev.event_id) {
                held_events.insert(ev.event_id);
            }
        }
        if let Some(local_min) = held_events.iter().next().copied() {
            min_unresolved_eid = Some(min_unresolved_eid.map_or(local_min, |m| m.min(local_min)));
        }

        // Advance HWM monotonically, strictly capped below ANY unresolved conflict event in this generation!
        let ackable_prefix_max = verified_batch
            .batch
            .events()
            .iter()
            .map(|e| e.event_id)
            .filter(|eid| !held_events.contains(eid))
            .filter(|eid| min_unresolved_eid.is_none_or(|h| *eid < h))
            .max()
            .unwrap_or(0);
        let new_hwm = advance_high_watermark_in_tx(
            &tx,
            deadline,
            schema,
            &apply_ctx.scope.pipeline_id,
            &apply_ctx.scope.source_node_id,
            prev_hwm,
            ackable_prefix_max,
        )
        .await?;

        run_pg(
            deadline,
            "commit PG bidirectional target apply transaction",
            tx.commit(),
        )
        .await?;

        let mut ackable = Vec::new();
        let mut held = Vec::new();
        for ev in verified_batch.batch.events() {
            if held_events.contains(&ev.event_id) {
                held.push(ev.event_id);
            } else {
                ackable.push(ev.event_id);
            }
        }
        let (committed, guarded_receipt) = if held.is_empty() {
            let guarded_receipt =
                GuardedCommitReceipt::new(txn_identity, live_fence, verified_events_for_receipt);
            let committed = CommittedEvents::from_guarded_commit(
                context,
                &verified_batch,
                &guarded_receipt,
                stats,
            )?;
            (Some(committed), Some(guarded_receipt))
        } else {
            (None, None)
        };
        PgApplyReceipt::from_committed_tx(
            apply_ctx.clone(),
            target_endpoint,
            fence_seq,
            new_hwm,
            ackable,
            held,
            stats,
            committed,
            guarded_receipt,
        )
    }

    async fn defer_unique_constraints_in_tx(
        &self,
        tx: &Transaction<'_>,
        deadline: std::time::Duration,
    ) -> SyncResult<()> {
        let mut constraint_refs = Vec::new();
        for spec in self.tables_by_source.values() {
            let schema_q = quote_pg_identifier(&spec.target_schema)?;
            for uq in &spec.deferrable_unique_constraints {
                let uq_q = quote_pg_identifier(uq)?;
                constraint_refs.push(format!("{schema_q}.{uq_q}"));
            }
        }
        if !constraint_refs.is_empty() {
            let sql = format!("SET CONSTRAINTS {} DEFERRED", constraint_refs.join(", "));
            run_pg(
                deadline,
                "defer validated GAP-07 secondary unique constraints",
                tx.batch_execute(&sql),
            )
            .await?;
        }
        Ok(())
    }

    /// Executes endpoint-bound GAP-04 target deduplication cleanup strictly using an unforgeable
    /// [`PgSourceAckProof`] from PostgreSQL source candidate selection.
    pub async fn purge_applied_with_proof(
        &self,
        context: &ApplyContext,
        ack_proof: &PgSourceAckProof,
    ) -> SyncResult<PgTargetCleanupReceipt> {
        PgCoordinatedCleanup::new(self.pool.clone())
            .purge_applied_events(context, &self.target_node_id, &self.holder_id, ack_proof)
            .await
    }

    fn lookup_table_spec(
        &self,
        source_table: &str,
        change: &ChangeRow,
    ) -> SyncResult<&PgApplierTableSpec> {
        let spec = self.tables_by_source.get(source_table).ok_or_else(|| {
            SyncError::ConfigurationError(format!(
                "unknown source table {source_table:?} in PG target applier"
            ))
        })?;
        if spec.target_table != change.table_name {
            return Err(SyncError::SchemaMismatch(format!(
                "change target table {:?} does not match configured PG target {:?}",
                change.table_name, spec.target_table
            )));
        }
        Ok(spec)
    }

    async fn execute_topological_dml_in_tx(
        &self,
        tx: &Transaction<'_>,
        deadline: std::time::Duration,
        mappings: &[&EventChangeMapping],
    ) -> SyncResult<(u64, u64)> {
        let mut writes = Vec::with_capacity(mappings.len());
        for mapping in mappings {
            let spec = self.lookup_table_spec(&mapping.source_key.table_name, &mapping.change)?;
            let encoded_pk = mapping.source_key.pk.encode()?;
            writes.push(ResolvedWrite {
                source_table: spec.source_table.clone(),
                encoded_pk,
                change: mapping.change.clone(),
            });
        }
        self.execute_resolved_writes_in_tx(tx, deadline, &writes)
            .await
    }

    async fn execute_resolved_writes_in_tx(
        &self,
        tx: &Transaction<'_>,
        deadline: std::time::Duration,
        writes: &[ResolvedWrite],
    ) -> SyncResult<(u64, u64)> {
        // Coalesce identical `(source_table, pk)` target operations deterministically.
        let mut by_table_deletes: HashMap<&str, BTreeMap<Vec<u8>, &ChangeRow>> = HashMap::new();
        let mut by_table_upserts: HashMap<&str, BTreeMap<Vec<u8>, &ChangeRow>> = HashMap::new();
        for w in writes {
            match w.change.op_type {
                OpType::Delete => {
                    by_table_upserts
                        .get_mut(w.source_table.as_str())
                        .map(|m| m.remove(&w.encoded_pk));
                    by_table_deletes
                        .entry(w.source_table.as_str())
                        .or_default()
                        .insert(w.encoded_pk.clone(), &w.change);
                }
                OpType::Insert | OpType::Update => {
                    by_table_deletes
                        .get_mut(w.source_table.as_str())
                        .map(|m| m.remove(&w.encoded_pk));
                    by_table_upserts
                        .entry(w.source_table.as_str())
                        .or_default()
                        .insert(w.encoded_pk.clone(), &w.change);
                }
            }
        }

        let mut deleted_rows: u64 = 0;
        let mut upserted_rows: u64 = 0;
        let mut oid_cache: HashMap<(String, String), String> = HashMap::new();

        // Pass A: DELETEs in reverse topological order (children before parents).
        for src_tbl in self.topo_order.iter().rev() {
            let Some(deletes) = by_table_deletes.get(src_tbl.as_str()) else {
                continue;
            };
            let spec = &self.tables_by_source[src_tbl];
            let relation_oid = lookup_pg_relation_oid_cached_in_tx(
                tx,
                deadline,
                &mut oid_cache,
                &spec.target_schema,
                &spec.target_table,
            )
            .await?;
            let exists_sql = build_pg_exists_for_update_sql(spec)?;
            let sql = build_pg_delete_sql(spec)?;
            let pk_cols = spec.pk_column_specs()?;
            for change in deletes.values() {
                if change.pk_values.len() != pk_cols.len() {
                    return Err(SyncError::DataConversionError(format!(
                        "DELETE for {}.{} PK cardinality mismatch",
                        spec.target_schema, spec.target_table
                    )));
                }
                let pk_v1 = encode_target_pk_v1(spec, &change.pk_values)?;
                let old_pk_hex = encode_pk_hex(&pk_v1);
                let params: Vec<PgParamValue> = change
                    .pk_values
                    .iter()
                    .zip(pk_cols.iter())
                    .map(|(v, col)| sync_value_to_pg_param(v, &col.udt_name))
                    .collect::<SyncResult<Vec<_>>>()?;
                let refs: Vec<&(dyn ToSql + Sync)> =
                    params.iter().map(|p| p as &(dyn ToSql + Sync)).collect();

                // Lock target row FOR UPDATE before setting row-level GUC scope and executing DELETE.
                let row_exists = run_pg(
                    deadline,
                    "lock target business row FOR UPDATE before DELETE",
                    tx.query_opt(&exists_sql, &refs),
                )
                .await?
                .is_some();

                if row_exists {
                    set_row_dml_guards_in_tx(
                        tx,
                        deadline,
                        &relation_oid,
                        "DELETE",
                        &old_pk_hex,
                        "",
                    )
                    .await?;
                    let exec_res = run_pg(
                        deadline,
                        "execute PG parameterized DELETE",
                        tx.execute(&sql, &refs),
                    )
                    .await;
                    let clear_res = clear_row_dml_guards_in_tx(tx, deadline).await;
                    let count = exec_res?;
                    clear_res?;
                    if count != 1 {
                        return Err(SyncError::TransactionError {
                            kind: TransactionKind::Other,
                            message: format!(
                                "PG DELETE for {}.{} affected {count} rows (expected 1; BEFORE trigger suppression or missing row)",
                                spec.target_schema, spec.target_table
                            ),
                        });
                    }
                    deleted_rows = deleted_rows.saturating_add(count);
                }
            }
        }

        // Pass B: INSERT or UPDATE in forward topological order (parents before children).
        // Each row checks live existence under `FOR UPDATE` so `bifrost.apply_op` / `apply_old_pk` /
        // `apply_new_pk` match `TG_OP` (`'INSERT'` vs `'UPDATE'`) without ambiguous conflict triggers.
        for src_tbl in &self.topo_order {
            let Some(upserts) = by_table_upserts.get(src_tbl.as_str()) else {
                continue;
            };
            let spec = &self.tables_by_source[src_tbl];
            let relation_oid = lookup_pg_relation_oid_cached_in_tx(
                tx,
                deadline,
                &mut oid_cache,
                &spec.target_schema,
                &spec.target_table,
            )
            .await?;
            let exists_sql = build_pg_exists_for_update_sql(spec)?;
            let insert_sql = build_pg_insert_sql(spec)?;
            let update_sql_opt = build_pg_update_sql(spec)?;
            let pk_cols = spec.pk_column_specs()?;
            for change in upserts.values() {
                if change.pk_values.len() != pk_cols.len() {
                    return Err(SyncError::DataConversionError(format!(
                        "UPSERT for {}.{} PK cardinality mismatch",
                        spec.target_schema, spec.target_table
                    )));
                }
                let pk_v1 = encode_target_pk_v1(spec, &change.pk_values)?;
                let new_pk_hex = encode_pk_hex(&pk_v1);
                let pk_params: Vec<PgParamValue> = change
                    .pk_values
                    .iter()
                    .zip(pk_cols.iter())
                    .map(|(v, col)| sync_value_to_pg_param(v, &col.udt_name))
                    .collect::<SyncResult<Vec<_>>>()?;
                let pk_refs: Vec<&(dyn ToSql + Sync)> =
                    pk_params.iter().map(|p| p as &(dyn ToSql + Sync)).collect();
                let row_exists = run_pg(
                    deadline,
                    "lock target business row FOR UPDATE before INSERT/UPDATE",
                    tx.query_opt(&exists_sql, &pk_refs),
                )
                .await?
                .is_some();

                if row_exists {
                    let Some(ref update_sql) = update_sql_opt else {
                        upserted_rows = upserted_rows.saturating_add(1);
                        continue;
                    };
                    let params = build_update_params(spec, change)?;
                    let refs: Vec<&(dyn ToSql + Sync)> =
                        params.iter().map(|p| p as &(dyn ToSql + Sync)).collect();
                    set_row_dml_guards_in_tx(
                        tx,
                        deadline,
                        &relation_oid,
                        "UPDATE",
                        &new_pk_hex,
                        &new_pk_hex,
                    )
                    .await?;
                    let exec_res = run_pg(
                        deadline,
                        "execute PG parameterized UPDATE",
                        tx.execute(update_sql, &refs),
                    )
                    .await;
                    let clear_res = clear_row_dml_guards_in_tx(tx, deadline).await;
                    let count = exec_res?;
                    clear_res?;
                    if count != 1 {
                        return Err(SyncError::TransactionError {
                            kind: TransactionKind::Other,
                            message: format!(
                                "PG UPDATE for {}.{} affected {count} rows (expected 1; BEFORE trigger suppression)",
                                spec.target_schema, spec.target_table
                            ),
                        });
                    }
                    upserted_rows = upserted_rows.saturating_add(count);
                } else {
                    let params = build_upsert_params(spec, change)?;
                    let refs: Vec<&(dyn ToSql + Sync)> =
                        params.iter().map(|p| p as &(dyn ToSql + Sync)).collect();
                    set_row_dml_guards_in_tx(
                        tx,
                        deadline,
                        &relation_oid,
                        "INSERT",
                        "",
                        &new_pk_hex,
                    )
                    .await?;
                    let exec_res = run_pg(
                        deadline,
                        "execute PG parameterized INSERT",
                        tx.execute(&insert_sql, &refs),
                    )
                    .await;
                    let clear_res = clear_row_dml_guards_in_tx(tx, deadline).await;
                    let count = exec_res?;
                    clear_res?;
                    if count != 1 {
                        return Err(SyncError::TransactionError {
                            kind: TransactionKind::Other,
                            message: format!(
                                "PG INSERT for {}.{} affected {count} rows (expected 1; BEFORE trigger suppression)",
                                spec.target_schema, spec.target_table
                            ),
                        });
                    }
                    upserted_rows = upserted_rows.saturating_add(count);
                }
            }
        }

        Ok((upserted_rows, deleted_rows))
    }

    #[allow(clippy::too_many_arguments)]
    async fn evaluate_bidirectional_key_in_tx(
        &self,
        tx: &Transaction<'_>,
        deadline: std::time::Duration,
        audit_key: &AuditKey,
        row_state_table: &str,
        audit_table: &str,
        cand_table: &str,
        outbox_table: &str,
        apply_ctx: &ApplyContext,
        target_gen: SourceGeneration,
        origin_node_id: &str,
        target_node_id: &str,
        spec: &PgApplierTableSpec,
        policy: &ConflictPolicy,
        policy_version: u64,
        mapping: &EventChangeMapping,
        events_by_id: &HashMap<u64, &OutboxEvent>,
        clock: Option<ClockEvidence>,
        now: DateTime<Utc>,
    ) -> SyncResult<KeyDecision> {
        // Verify ChangeRow column names & target PK alignment against validated table spec (MAJOR 3).
        verify_mapping_spec_alignment(spec, mapping)?;
        let encoded_pk = encode_target_pk_v1(spec, &mapping.change.pk_values)?;
        let source_pk_bytes = mapping.source_key.pk.encode()?;
        if encoded_pk != source_pk_bytes {
            return Err(SyncError::SchemaMismatch(format!(
                "mapped target PK payload disagrees with source_key.pk on {}.{}",
                spec.target_schema, spec.target_table
            )));
        }

        // Lock existing sync_pg_row_state row (if any) FOR UPDATE.
        let state_row = run_pg(
            deadline,
            "lock sync_pg_row_state FOR UPDATE",
            tx.query_opt(
                &format!(
                    "SELECT \"source_generation\"::text, \"local_version\", \"current_digest\", \"peer_baseline\", \"peer_row_payload\"
                     FROM {row_state_table}
                     WHERE \"pipeline_id\" = $1 AND \"table_name\" = $2 AND \"key_payload\" = $3
                     FOR UPDATE"
                ),
                &[
                    &apply_ctx.scope.pipeline_id,
                    &spec.source_table,
                    &encoded_pk.as_slice(),
                ],
            ),
        )
        .await?;

        // Lock live target business row FOR UPDATE (if present).
        let live_row =
            read_pg_row_for_update(tx, deadline, spec, &mapping.change.pk_values).await?;

        // Sort ALL contributing events for this key in ascending event_id order and validate full chain (BLOCKER 5).
        let mut contributing_ids = mapping.source_event_ids.clone();
        contributing_ids.sort_unstable();
        contributing_ids.dedup();
        if contributing_ids.is_empty() {
            return Err(SyncError::ConflictPending(
                "mapping has no contributing event id".into(),
            ));
        }

        let mut chain_events: Vec<&OutboxEvent> = Vec::with_capacity(contributing_ids.len());
        let mut chain_evidences: Vec<&crate::core::conflict::KeyVersionEvidence> =
            Vec::with_capacity(contributing_ids.len());
        let mut all_changed_columns: BTreeSet<u16> = BTreeSet::new();

        for eid in &contributing_ids {
            let ev = events_by_id.get(eid).copied().ok_or_else(|| {
                SyncError::ConflictPending("missing OutboxEvent for bidirectional mapping".into())
            })?;
            validate_event_row_payloads_against_spec(spec, ev)?;
            let causality = ev.causality.as_ref().ok_or_else(|| {
                SyncError::ConflictPending("bidirectional event lacks causality metadata".into())
            })?;
            let key_ev = causality
                .keys
                .iter()
                .find(|k| k.key == mapping.source_key.pk)
                .ok_or_else(|| {
                    SyncError::ConflictPending(
                        "bidirectional event lacks KeyVersionEvidence for affected key".into(),
                    )
                })?;
            all_changed_columns.extend(&causality.changed_columns);
            chain_events.push(ev);
            chain_evidences.push(key_ev);
        }
        let changed_cols_vec: Vec<u16> = all_changed_columns.into_iter().collect();

        let first_ev = chain_events[0];
        let first_evidence = chain_evidences[0];
        let latest_ev = *chain_events.last().expect("non-empty chain");
        let latest_ev_id = latest_ev.event_id;
        let latest_evidence = *chain_evidences.last().expect("non-empty chain");

        let peer_base_ver = first_evidence
            .baseline
            .get(target_node_id)
            .copied()
            .ok_or_else(|| {
                SyncError::ConflictPending("event baseline lacks local target version".into())
            })?;
        let first_src_base = first_evidence
            .baseline
            .get(origin_node_id)
            .copied()
            .ok_or_else(|| {
                SyncError::ConflictPending("event baseline lacks origin baseline version".into())
            })?;
        let peer_img = first_evidence
            .peer_image
            .as_ref()
            .ok_or_else(|| SyncError::ConflictPending("event lacks peer_image evidence".into()))?;
        if peer_img.mapping_fingerprint != spec.mapping_fingerprint {
            return Err(SyncError::SchemaMismatch(format!(
                "event peer_image mapping fingerprint differs from configured spec for {}",
                spec.source_table
            )));
        }

        // Determine incoming target peer_baseline + peer_row_payload from latest event.
        let (peer_image_digest, next_peer_row_bytes): ([u8; 32], Option<Vec<u8>>) =
            match mapping.change.op_type {
                OpType::Delete => (PeerImageEvidence::tombstone_digest(), None),
                OpType::Insert | OpType::Update => {
                    let row_payload = latest_ev.new_row_payload.as_ref().ok_or_else(|| {
                        SyncError::PayloadVerificationFailed(
                            "UPSERT event missing new_row_payload".into(),
                        )
                    })?;
                    let wire = match row_payload.wire_bytes() {
                        Some(w) => w.to_vec(),
                        None => row_payload.encode(RowPayloadLimits::UNBOUNDED)?,
                    };
                    (row_payload.digest(RowPayloadLimits::UNBOUNDED)?, Some(wire))
                }
            };
        let next_peer_baseline = encode_peer_baseline(
            apply_ctx.scope.source_generation,
            latest_evidence.new_version,
            spec.mapping_fingerprint,
            peer_image_digest,
        );

        let local_version_opt: Option<i64> =
            state_row.as_ref().and_then(|r| r.get::<_, Option<i64>>(1));
        let local_gen_opt: Option<u64> = state_row
            .as_ref()
            .map(|r| {
                parse_u64_numeric(
                    r.get::<_, String>(0).as_str(),
                    "sync_pg_row_state.source_generation",
                )
            })
            .transpose()?;
        let persisted_peer_baseline_opt = state_row
            .as_ref()
            .map(|r| decode_peer_baseline(r.get::<_, Vec<u8>>(3).as_slice()))
            .transpose()?;
        let live_local_version_u64 = local_version_opt
            .map(|v| u64::try_from(v.max(0)).unwrap_or(0))
            .unwrap_or(0);

        // Verify persisted peer baseline fingerprint & strict predecessor causal chaining (BLOCKER 5).
        let mut predecessor_chain_broken = false;
        if let Some((p_gen, p_ver, p_fp, _p_digest)) = persisted_peer_baseline_opt {
            if p_fp != spec.mapping_fingerprint {
                return Err(SyncError::SchemaMismatch(format!(
                    "persisted sync_pg_row_state mapping fingerprint mismatch on {}",
                    spec.source_table
                )));
            }
            if p_gen != 0 && p_gen != apply_ctx.scope.source_generation {
                // Generation switched across persisted peer state vs active stream -> cannot assume
                // causal predecessor compatibility without explicit reconciliation!
                predecessor_chain_broken = true;
            } else if first_src_base.generation != apply_ctx.scope.source_generation
                || first_src_base.version != p_ver
                || latest_evidence.new_version <= p_ver
            {
                // Either missing predecessor (first_src_base.version > p_ver) or out-of-order stale ancestor!
                predecessor_chain_broken = true;
            }
        } else if first_src_base.generation != apply_ctx.scope.source_generation
            || first_src_base.version != 0
        {
            // No persisted row_state yet -> event MUST begin cleanly from origin baseline version 0
            // (e.g., an Update 1->2 arriving before Insert 0->1 has missing predecessor!).
            predecessor_chain_broken = true;
        }
        // Check intra-batch consecutive chaining across multiple coalesced events on the same key.
        for pair in chain_evidences.windows(2) {
            let prev = pair[0];
            let curr = pair[1];
            let curr_src_base = curr
                .baseline
                .get(origin_node_id)
                .copied()
                .map(|v| (v.generation, v.version));
            if curr_src_base != Some((apply_ctx.scope.source_generation, prev.new_version))
                || curr.new_version <= prev.new_version
            {
                predecessor_chain_broken = true;
                break;
            }
        }

        let (redacted_pk_id, resolution_id) = derive_conflict_identifiers(
            audit_key,
            &spec.source_table,
            &encoded_pk,
            origin_node_id,
            apply_ctx.scope.source_generation,
            latest_evidence.new_version,
            target_node_id,
            target_gen,
            live_local_version_u64,
            policy_version,
        );
        let mut candidates = BTreeMap::new();
        candidates.insert(
            origin_node_id.to_owned(),
            RowVersion {
                generation: apply_ctx.scope.source_generation,
                version: latest_evidence.new_version,
            },
        );
        candidates.insert(
            target_node_id.to_owned(),
            RowVersion {
                generation: target_gen,
                version: live_local_version_u64,
            },
        );
        let unit_info = UnitLegInfo {
            encoded_pk: encoded_pk.clone(),
            redacted_pk_id,
            resolution_id,
            candidates: candidates.clone(),
            latest_ev_id,
            origin_ver: latest_evidence.new_version,
            live_local_ver: live_local_version_u64,
            next_peer_baseline,
        };

        if predecessor_chain_broken {
            let record = ConflictAuditRecord {
                resolution_id,
                pipeline_id: apply_ctx.scope.pipeline_id.clone(),
                table_name: spec.source_table.clone(),
                keys: vec![crate::core::conflict::ConflictAuditKey {
                    redacted_key_id: redacted_pk_id,
                    candidates,
                }],
                policy_version,
                policy: policy.clone(),
                conflict_type: ConflictType::MissingEvidence,
                resolution: ConflictResolution::PendingManual,
                state: ConflictAuditState::Pending,
                operator: None,
                recorded_at: now,
                updated_at: now,
            };
            upsert_conflict_audit_in_tx(
                tx,
                deadline,
                audit_table,
                &record,
                origin_node_id,
                latest_ev_id,
                latest_evidence.new_version,
                target_node_id,
                target_gen,
                live_local_version_u64,
            )
            .await?;
            upsert_conflict_candidate_in_tx(
                tx,
                deadline,
                cand_table,
                &apply_ctx.scope.pipeline_id,
                &resolution_id,
                &spec.source_table,
                &encoded_pk,
                origin_node_id,
                apply_ctx.scope.source_generation,
                latest_ev_id,
                latest_evidence.new_version,
                target_node_id,
                target_gen,
                live_local_version_u64,
                policy_version,
                None,
                "PendingManual",
                false,
                false,
                &next_peer_baseline,
                None,
                false,
                "Pending",
            )
            .await?;
            return Ok(KeyDecision {
                dml_write: None,
                row_state_write: None,
                hold_for_repair_or_manual: true,
                unit_info: Some(unit_info),
            });
        }

        // Detect concurrent local PG divergence per version + detect_type (MAJOR 5):
        let version_diverged = if peer_base_ver.generation == 0 {
            live_row.is_some() || live_local_version_u64 > 0
        } else {
            match local_gen_opt {
                Some(lg) if lg != peer_base_ver.generation => live_local_version_u64 > 0,
                Some(_) => live_local_version_u64 > peer_base_ver.version,
                None => live_row.is_some(),
            }
        };

        let pg_ts = if local_gen_opt == Some(target_gen) && live_local_version_u64 > 0 {
            lookup_pg_outbox_created_at_in_tx(
                tx,
                deadline,
                outbox_table,
                target_gen,
                live_local_version_u64,
            )
            .await?
        } else {
            None
        };

        let old_data_diverged = if policy.detect_type == ConflictDetectType::UseOldData {
            match (&first_ev.old_row_payload, &live_row) {
                (None, None) => false,
                (Some(old_rp), Some(live_vals)) => {
                    !live_row_matches_row_payload(spec, live_vals, old_rp)?
                }
                _ => true,
            }
        } else {
            false
        };
        let timestamp_diverged = if policy.detect_type == ConflictDetectType::UseTimestamp {
            match (pg_ts, live_row.is_some()) {
                (Some(pt), _) => {
                    pt.timestamp() > latest_ev.created_at.timestamp() || version_diverged
                }
                (None, true) if live_local_version_u64 > 0 => true,
                _ => false,
            }
        } else {
            false
        };

        let diverged = version_diverged || old_data_diverged || timestamp_diverged;

        if !diverged {
            return Ok(KeyDecision {
                dml_write: Some(ResolvedWrite {
                    source_table: spec.source_table.clone(),
                    encoded_pk,
                    change: mapping.change.clone(),
                }),
                row_state_write: Some(RowStateWrite {
                    pipeline_id: apply_ctx.scope.pipeline_id.clone(),
                    table_name: spec.source_table.clone(),
                    key_payload: encoded_pk_from_spec_bytes(spec, &mapping.change.pk_values)?,
                    source_generation: target_gen,
                    peer_baseline: next_peer_baseline.to_vec(),
                    peer_row_payload: next_peer_row_bytes,
                }),
                hold_for_repair_or_manual: false,
                unit_info: Some(unit_info),
            });
        }

        // Concurrent divergence detected -> classify & resolve per SPEC §3.8.
        let same_result = match (&mapping.change.op_type, &live_row) {
            (OpType::Delete, None) => true,
            (OpType::Insert | OpType::Update, Some(live_vals)) => {
                live_row_matches_change(spec, live_vals, &mapping.change)
            }
            _ => false,
        };

        let is_pk_move = chain_events
            .iter()
            .any(|e| e.op_type == OpType::Update && e.old_pk != e.new_pk);
        let local_op = if live_row.is_none() {
            OpType::Delete
        } else if peer_base_ver.generation == 0 {
            OpType::Insert
        } else {
            OpType::Update
        };

        let conflict_type = if is_pk_move {
            ConflictType::PrimaryKeyChange
        } else if let Some(ct) =
            ConflictType::for_concurrent_operations(mapping.change.op_type, local_op, same_result)
        {
            ct
        } else {
            ConflictType::ConcurrentUpdate
        };

        // Truncate capture timestamps to shared lower second precision per SPEC §3.8.2 for NewerWins/UseTimestamp.
        let origin_ts_trunc = DateTime::<Utc>::from_timestamp(latest_ev.created_at.timestamp(), 0);
        let pg_ts_trunc = pg_ts.and_then(|t| DateTime::<Utc>::from_timestamp(t.timestamp(), 0));

        // Equal convergent result without DeleteModify / PK-move converges immediately on both sides!
        if same_result && conflict_type != ConflictType::DeleteModify && !is_pk_move {
            let record = ConflictAuditRecord {
                resolution_id,
                pipeline_id: apply_ctx.scope.pipeline_id.clone(),
                table_name: spec.source_table.clone(),
                keys: vec![crate::core::conflict::ConflictAuditKey {
                    redacted_key_id: redacted_pk_id,
                    candidates,
                }],
                policy_version,
                policy: policy.clone(),
                conflict_type,
                resolution: ConflictResolution::Merge,
                state: ConflictAuditState::Converged,
                operator: None,
                recorded_at: now,
                updated_at: now,
            };
            upsert_conflict_audit_in_tx(
                tx,
                deadline,
                audit_table,
                &record,
                origin_node_id,
                latest_ev_id,
                latest_evidence.new_version,
                target_node_id,
                target_gen,
                live_local_version_u64,
            )
            .await?;
            upsert_conflict_candidate_in_tx(
                tx,
                deadline,
                cand_table,
                &apply_ctx.scope.pipeline_id,
                &resolution_id,
                &spec.source_table,
                &encoded_pk,
                origin_node_id,
                apply_ctx.scope.source_generation,
                latest_ev_id,
                latest_evidence.new_version,
                target_node_id,
                target_gen,
                live_local_version_u64,
                policy_version,
                None,
                "Merge",
                true,
                true,
                &next_peer_baseline,
                next_peer_row_bytes.as_deref(),
                mapping.change.op_type == OpType::Delete,
                "Converged",
            )
            .await?;
            // IMPORTANT (MAJOR 3): even on mutual DELETE where business DML is a no-op, update
            // sync_pg_row_state with peer's tombstone & new version while preserving local_version!
            return Ok(KeyDecision {
                dml_write: None,
                row_state_write: Some(RowStateWrite {
                    pipeline_id: apply_ctx.scope.pipeline_id.clone(),
                    table_name: spec.source_table.clone(),
                    key_payload: encoded_pk,
                    source_generation: target_gen,
                    peer_baseline: next_peer_baseline.to_vec(),
                    peer_row_payload: next_peer_row_bytes,
                }),
                hold_for_repair_or_manual: false,
                unit_info: Some(unit_info),
            });
        }

        // Handle UseChangedData per-column conflict detection & resolution when ConcurrentUpdate on live row!
        if policy.detect_type == ConflictDetectType::UseChangedData
            && conflict_type == ConflictType::ConcurrentUpdate
            && let Some(ref live_vals) = live_row
            && let Some(ref peer_baseline_row) = peer_img.row
        {
            let outcome = resolve_use_changed_data_per_column(
                spec,
                policy,
                &changed_cols_vec,
                peer_baseline_row,
                live_vals,
                &mapping.change,
                origin_node_id,
                target_node_id,
                origin_ts_trunc,
                pg_ts_trunc,
                clock,
            )?;
            match outcome {
                PerColumnOutcome::ManualRequired => {
                    return record_pending_manual_decision(
                        tx,
                        deadline,
                        audit_table,
                        cand_table,
                        apply_ctx,
                        spec,
                        &encoded_pk,
                        redacted_pk_id,
                        resolution_id,
                        candidates,
                        policy,
                        policy_version,
                        conflict_type,
                        origin_node_id,
                        latest_ev_id,
                        latest_evidence.new_version,
                        target_node_id,
                        target_gen,
                        live_local_version_u64,
                        &next_peer_baseline,
                        now,
                    )
                    .await
                    .map(|d| d.with_unit_info(unit_info));
                }
                PerColumnOutcome::Resolved {
                    merged_change,
                    resolution,
                    winner_node_id,
                    pg_needs_write,
                    peer_needs_repair,
                    winning_payload_bytes,
                } => {
                    let final_digest = <[u8; 32]>::from(Sha256::digest(&winning_payload_bytes));
                    let cand_peer_baseline = encode_peer_baseline(
                        apply_ctx.scope.source_generation,
                        latest_evidence.new_version,
                        spec.mapping_fingerprint,
                        final_digest,
                    );
                    let audit_state = if peer_needs_repair {
                        ConflictAuditState::Repairing {
                            repaired_node: winner_node_id.clone(),
                        }
                    } else {
                        ConflictAuditState::Converged
                    };
                    let state_str = if peer_needs_repair {
                        "Repairing"
                    } else {
                        "Converged"
                    };
                    let outcome_str = match &resolution {
                        ConflictResolution::Merge => "Merge",
                        ConflictResolution::NodeWins { .. } => "NodeWins",
                        ConflictResolution::PendingManual => "PendingManual",
                    };
                    let record = ConflictAuditRecord {
                        resolution_id,
                        pipeline_id: apply_ctx.scope.pipeline_id.clone(),
                        table_name: spec.source_table.clone(),
                        keys: vec![crate::core::conflict::ConflictAuditKey {
                            redacted_key_id: redacted_pk_id,
                            candidates,
                        }],
                        policy_version,
                        policy: policy.clone(),
                        conflict_type,
                        resolution,
                        state: audit_state,
                        operator: None,
                        recorded_at: now,
                        updated_at: now,
                    };
                    upsert_conflict_audit_in_tx(
                        tx,
                        deadline,
                        audit_table,
                        &record,
                        origin_node_id,
                        latest_ev_id,
                        latest_evidence.new_version,
                        target_node_id,
                        target_gen,
                        live_local_version_u64,
                    )
                    .await?;
                    upsert_conflict_candidate_in_tx(
                        tx,
                        deadline,
                        cand_table,
                        &apply_ctx.scope.pipeline_id,
                        &resolution_id,
                        &spec.source_table,
                        &encoded_pk,
                        origin_node_id,
                        apply_ctx.scope.source_generation,
                        latest_ev_id,
                        latest_evidence.new_version,
                        target_node_id,
                        target_gen,
                        live_local_version_u64,
                        policy_version,
                        winner_node_id.as_deref(),
                        outcome_str,
                        !peer_needs_repair,
                        true,
                        &cand_peer_baseline,
                        Some(&winning_payload_bytes),
                        false,
                        state_str,
                    )
                    .await?;
                    let dml_write = pg_needs_write.then(|| ResolvedWrite {
                        source_table: spec.source_table.clone(),
                        encoded_pk: encoded_pk.clone(),
                        change: *merged_change,
                    });
                    let row_state_write =
                        (!peer_needs_repair || pg_needs_write).then(|| RowStateWrite {
                            pipeline_id: apply_ctx.scope.pipeline_id.clone(),
                            table_name: spec.source_table.clone(),
                            key_payload: encoded_pk,
                            source_generation: target_gen,
                            peer_baseline: cand_peer_baseline.to_vec(),
                            peer_row_payload: Some(winning_payload_bytes),
                        });
                    return Ok(KeyDecision {
                        dml_write,
                        row_state_write,
                        hold_for_repair_or_manual: peer_needs_repair,
                        unit_info: Some(unit_info),
                    });
                }
            }
        }

        // Row-level resolution (DeleteModify, ConcurrentInsert, PrimaryKeyChange, or UseVersion/UsePkData/UseOldData/UseTimestamp).
        // Under UseTimestamp, missing timestamps on either side fail safe to PendingManual.
        let resolution = if policy.detect_type == ConflictDetectType::UseTimestamp
            && (origin_ts_trunc.is_none() || pg_ts_trunc.is_none())
        {
            ConflictResolution::PendingManual
        } else {
            policy.resolve(
                [
                    (origin_node_id, origin_ts_trunc),
                    (target_node_id, pg_ts_trunc),
                ],
                clock,
            )
        };

        match &resolution {
            ConflictResolution::Merge | ConflictResolution::PendingManual => {
                // Concurrent Insert/DeleteModify/PrimaryKeyChange cannot use partial column merge.
                record_pending_manual_decision(
                    tx,
                    deadline,
                    audit_table,
                    cand_table,
                    apply_ctx,
                    spec,
                    &encoded_pk,
                    redacted_pk_id,
                    resolution_id,
                    candidates,
                    policy,
                    policy_version,
                    conflict_type,
                    origin_node_id,
                    latest_ev_id,
                    latest_evidence.new_version,
                    target_node_id,
                    target_gen,
                    live_local_version_u64,
                    &next_peer_baseline,
                    now,
                )
                .await
                .map(|d| d.with_unit_info(unit_info))
            }
            ConflictResolution::NodeWins { node_id } if node_id == origin_node_id => {
                // Origin wins: update PG target row + row_state, BUT keep audit in `Repairing`
                // and hold ACK until MySQL commits proof incorporating PG's conflict version (BLOCKER 3)!
                let record = ConflictAuditRecord {
                    resolution_id,
                    pipeline_id: apply_ctx.scope.pipeline_id.clone(),
                    table_name: spec.source_table.clone(),
                    keys: vec![crate::core::conflict::ConflictAuditKey {
                        redacted_key_id: redacted_pk_id,
                        candidates,
                    }],
                    policy_version,
                    policy: policy.clone(),
                    conflict_type,
                    resolution: resolution.clone(),
                    state: ConflictAuditState::Repairing {
                        repaired_node: Some(origin_node_id.to_owned()),
                    },
                    operator: None,
                    recorded_at: now,
                    updated_at: now,
                };
                upsert_conflict_audit_in_tx(
                    tx,
                    deadline,
                    audit_table,
                    &record,
                    origin_node_id,
                    latest_ev_id,
                    latest_evidence.new_version,
                    target_node_id,
                    target_gen,
                    live_local_version_u64,
                )
                .await?;
                upsert_conflict_candidate_in_tx(
                    tx,
                    deadline,
                    cand_table,
                    &apply_ctx.scope.pipeline_id,
                    &resolution_id,
                    &spec.source_table,
                    &encoded_pk,
                    origin_node_id,
                    apply_ctx.scope.source_generation,
                    latest_ev_id,
                    latest_evidence.new_version,
                    target_node_id,
                    target_gen,
                    live_local_version_u64,
                    policy_version,
                    Some(origin_node_id),
                    "NodeWins",
                    false,
                    true,
                    &next_peer_baseline,
                    next_peer_row_bytes.as_deref(),
                    mapping.change.op_type == OpType::Delete,
                    "Repairing",
                )
                .await?;
                Ok(KeyDecision {
                    dml_write: Some(ResolvedWrite {
                        source_table: spec.source_table.clone(),
                        encoded_pk: encoded_pk.clone(),
                        change: mapping.change.clone(),
                    }),
                    row_state_write: Some(RowStateWrite {
                        pipeline_id: apply_ctx.scope.pipeline_id.clone(),
                        table_name: spec.source_table.clone(),
                        key_payload: encoded_pk,
                        source_generation: target_gen,
                        peer_baseline: next_peer_baseline.to_vec(),
                        peer_row_payload: next_peer_row_bytes,
                    }),
                    hold_for_repair_or_manual: true,
                    unit_info: Some(unit_info),
                })
            }
            ConflictResolution::NodeWins { node_id } => {
                // Local target (PG) wins: preserve PG live row, persist PG winning candidate in
                // `sync_pg_conflict_candidates`, record `Repairing`, and hold ACK until MySQL repairs!
                let (winning_payload_bytes, winning_tombstone) = match &live_row {
                    Some(live_vals) => (Some(encode_live_row_wire(spec, live_vals)?), false),
                    None => (None, true),
                };
                let winning_digest = match winning_payload_bytes.as_deref() {
                    Some(w) => <[u8; 32]>::from(Sha256::digest(w)),
                    None => PeerImageEvidence::tombstone_digest(),
                };
                let cand_baseline = encode_peer_baseline(
                    target_gen,
                    live_local_version_u64,
                    spec.mapping_fingerprint,
                    winning_digest,
                );
                let record = ConflictAuditRecord {
                    resolution_id,
                    pipeline_id: apply_ctx.scope.pipeline_id.clone(),
                    table_name: spec.source_table.clone(),
                    keys: vec![crate::core::conflict::ConflictAuditKey {
                        redacted_key_id: redacted_pk_id,
                        candidates,
                    }],
                    policy_version,
                    policy: policy.clone(),
                    conflict_type,
                    resolution: ConflictResolution::NodeWins {
                        node_id: node_id.clone(),
                    },
                    state: ConflictAuditState::Repairing {
                        repaired_node: Some(target_node_id.to_owned()),
                    },
                    operator: None,
                    recorded_at: now,
                    updated_at: now,
                };
                upsert_conflict_audit_in_tx(
                    tx,
                    deadline,
                    audit_table,
                    &record,
                    origin_node_id,
                    latest_ev_id,
                    latest_evidence.new_version,
                    target_node_id,
                    target_gen,
                    live_local_version_u64,
                )
                .await?;
                upsert_conflict_candidate_in_tx(
                    tx,
                    deadline,
                    cand_table,
                    &apply_ctx.scope.pipeline_id,
                    &resolution_id,
                    &spec.source_table,
                    &encoded_pk,
                    origin_node_id,
                    apply_ctx.scope.source_generation,
                    latest_ev_id,
                    latest_evidence.new_version,
                    target_node_id,
                    target_gen,
                    live_local_version_u64,
                    policy_version,
                    Some(node_id.as_str()),
                    "NodeWins",
                    false,
                    true,
                    &cand_baseline,
                    winning_payload_bytes.as_deref(),
                    winning_tombstone,
                    "Repairing",
                )
                .await?;
                Ok(KeyDecision {
                    dml_write: None,
                    row_state_write: None,
                    hold_for_repair_or_manual: true,
                    unit_info: Some(unit_info),
                })
            }
        }
    }
}

#[async_trait]
impl TargetApplier for PgTargetApplier {
    async fn event_watermark(&self, pipeline_id: &str) -> SyncResult<Option<TargetWatermark>> {
        let schema = self.pool.managed_schema();
        let state_table = quote_qualified_pg_table(schema, PIPELINE_STATE_TABLE)?;
        let client = self.pool.get_client_with_reconnect().await?;
        let deadline = self.pool.query_timeout();
        let row = run_pg(
            deadline,
            "read PostgreSQL target event watermark",
            client.query_opt(
                &format!(
                    "SELECT \"source_node_id\", \"source_generation\"::text, \"event_id_high_watermark\"::text
                     FROM {state_table}
                     WHERE \"pipeline_id\" = $1 AND \"target_node_id\" = $2
                     ORDER BY \"updated_at\" DESC
                     LIMIT 1"
                ),
                &[&pipeline_id, &self.target_node_id],
            ),
        )
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let source_node_id: String = row.get(0);
        let gen_txt: String = row.get(1);
        let hwm_txt: String = row.get(2);
        let source_generation = parse_u64_numeric(&gen_txt, "source_generation")?;
        let event_id_high_watermark = parse_u64_numeric(&hwm_txt, "event_id_high_watermark")?;
        Ok(Some(TargetWatermark {
            scope: EventScope {
                pipeline_id: pipeline_id.to_owned(),
                source_node_id,
                source_generation,
            },
            event_id_high_watermark,
        }))
    }

    async fn advance_lease_epoch(
        &self,
        scope: &EventScope,
        holder_id: &str,
    ) -> SyncResult<LeaseEpoch> {
        if scope.pipeline_id.trim().is_empty()
            || scope.source_node_id.trim().is_empty()
            || holder_id.trim().is_empty()
        {
            return Err(SyncError::LeaseLost(
                "advance_lease_epoch requires non-empty pipeline, source_node_id, and holder_id"
                    .into(),
            ));
        }
        let schema = self.pool.managed_schema();
        let state_table = quote_qualified_pg_table(schema, PIPELINE_STATE_TABLE)?;
        let deadline = self.pool.query_timeout();
        let mut client = self.pool.get_client_with_reconnect().await?;
        let tx = run_pg(
            deadline,
            "begin advance PG lease epoch",
            client.transaction(),
        )
        .await?;
        let gen_dec = Decimal::from(scope.source_generation);
        let row = run_pg(
            deadline,
            "lock and advance PG lease_epoch",
            tx.query_one(
                &format!(
                    "INSERT INTO {state_table}
                        (\"pipeline_id\", \"source_node_id\", \"target_node_id\", \"source_generation\", \"lease_epoch\", \"holder_id\", \"fence_seq\")
                     VALUES ($1, $2, $3, $4, 1, $5, 1)
                     ON CONFLICT (\"pipeline_id\", \"source_node_id\") DO UPDATE SET
                        \"target_node_id\" = EXCLUDED.\"target_node_id\",
                        \"source_generation\" = GREATEST({state_table}.\"source_generation\", EXCLUDED.\"source_generation\"),
                        \"lease_epoch\" = {state_table}.\"lease_epoch\" + 1,
                        \"holder_id\" = EXCLUDED.\"holder_id\",
                        \"fence_seq\" = {state_table}.\"fence_seq\" + 1,
                        \"updated_at\" = NOW()
                     RETURNING \"lease_epoch\""
                ),
                &[
                    &scope.pipeline_id,
                    &scope.source_node_id,
                    &self.target_node_id,
                    &gen_dec,
                    &holder_id,
                ],
            ),
        )
        .await?;
        let epoch_i64: i64 = row.get(0);
        let epoch_u64 = u64::try_from(epoch_i64)
            .map_err(|_| SyncError::LeaseLost("negative PostgreSQL lease_epoch".into()))?;
        run_pg(deadline, "commit advance PG lease epoch", tx.commit()).await?;
        Ok(LeaseEpoch(epoch_u64))
    }

    async fn apply_batch(
        &self,
        context: &ApplyContext,
        batch: &ApplyBatch,
    ) -> SyncResult<CommittedEvents> {
        let receipt = self.apply_one_way_fenced(context, batch).await?;
        receipt.committed.ok_or_else(|| {
            SyncError::ConflictPending("one-way PG apply receipt did not complete".into())
        })
    }

    async fn apply_bidirectional_batch(
        &self,
        context: &BidirectionalApplyContext,
        batch: &BidirectionalApplyBatch,
    ) -> SyncResult<CommittedEvents> {
        let receipt = self
            .apply_bidirectional_fenced(context, batch, None)
            .await?;
        receipt.committed.ok_or_else(|| {
            SyncError::ConflictPending(format!(
                "bidirectional PG batch left {} unresolved conflict event(s) held out of ACK",
                receipt.held_conflict_event_ids.len()
            ))
        })
    }

    async fn write_conflict_audit(
        &self,
        context: &BidirectionalApplyContext,
        record: &ConflictAuditRecord,
    ) -> SyncResult<()> {
        let apply_ctx = context.apply_context();
        let _audit_key = self.require_audit_key(&apply_ctx.scope.pipeline_id)?;
        if record.pipeline_id != apply_ctx.scope.pipeline_id {
            return Err(SyncError::ConfigurationError(
                "ConflictAuditRecord pipeline_id does not match apply context".into(),
            ));
        }
        // Only dual-end repair completion (within verified target + source commit flows)
        // may promote an audit record to Converged or Superseded.
        if matches!(
            record.state,
            ConflictAuditState::Converged | ConflictAuditState::Superseded
        ) {
            return Err(SyncError::UnsupportedOperation(
                "direct write_conflict_audit cannot self-assert Converged or Superseded without verified repair completion"
                    .into(),
            ));
        }
        let schema = self.pool.managed_schema();
        let audit_table = quote_qualified_pg_table(schema, CONFLICT_AUDIT_TABLE)?;
        let deadline = self.pool.query_timeout();
        let mut client = self.pool.get_client_with_reconnect().await?;
        let tx = run_pg(deadline, "begin write conflict audit", client.transaction()).await?;
        let (_ep, _fence_seq, _hwm) = lock_and_verify_target_fence_in_tx(
            &tx,
            deadline,
            schema,
            &self.pool.node_config().database,
            apply_ctx,
            &self.target_node_id,
            &self.holder_id,
        )
        .await?;
        let first_key = record.keys.first().ok_or_else(|| {
            SyncError::ConfigurationError("ConflictAuditRecord must carry at least one key".into())
        })?;
        let src_ver = first_key
            .candidates
            .get(context.origin_node_id())
            .copied()
            .unwrap_or(RowVersion {
                generation: apply_ctx.scope.source_generation,
                version: 0,
            });
        let peer_ver = first_key
            .candidates
            .get(context.target_node_id())
            .copied()
            .unwrap_or(RowVersion {
                generation: context.target_generation().unwrap_or(0),
                version: 0,
            });
        let event_id = src_ver.version.max(1);
        upsert_conflict_audit_in_tx(
            &tx,
            deadline,
            &audit_table,
            record,
            context.origin_node_id(),
            event_id,
            src_ver.version,
            context.target_node_id(),
            peer_ver.generation,
            peer_ver.version,
        )
        .await?;
        run_pg(deadline, "commit conflict audit write", tx.commit()).await?;
        Ok(())
    }

    async fn purge_applied(
        &self,
        _context: &ApplyContext,
        _acked: &AckedEvents,
    ) -> SyncResult<CleanedEvents> {
        // GAP-04: Never delete sync_applied_events from an unverified public `AckedEvents`!
        // Callers must pass an endpoint-bound `PgSourceAckProof` via `purge_applied_with_proof`
        // or `PgCoordinatedCleanup::purge_applied_events`.
        Err(SyncError::UnsupportedOperation(
            "TargetApplier::purge_applied requires endpoint-bound PgSourceAckProof; call purge_applied_with_proof instead"
                .into(),
        ))
    }

    async fn write_dead_letter(
        &self,
        context: &ApplyContext,
        event: &OutboxEvent,
        error: &SyncError,
    ) -> SyncResult<()> {
        if event.source_generation != context.scope.source_generation {
            return Err(SyncError::LeaseLost(
                "dead-letter event generation does not match active context".into(),
            ));
        }
        let schema = self.pool.managed_schema();
        let dlq_table = quote_qualified_pg_table(schema, DEAD_LETTER_TABLE)?;
        let deadline = self.pool.query_timeout();
        let mut client = self.pool.get_client_with_reconnect().await?;
        let tx = run_pg(deadline, "begin PG dead-letter write", client.transaction()).await?;
        let (_ep, _fence_seq, _hwm) = lock_and_verify_target_fence_in_tx(
            &tx,
            deadline,
            schema,
            &self.pool.node_config().database,
            context,
            &self.target_node_id,
            &self.holder_id,
        )
        .await?;

        let gen_dec = Decimal::from(event.source_generation);
        let eid_dec = Decimal::from(event.event_id);
        let op_str = match event.op_type {
            OpType::Insert => "I",
            OpType::Update => "U",
            OpType::Delete => "D",
        };
        let old_pk_bytes = event.old_pk.as_ref().map(|p| p.encode()).transpose()?;
        let new_pk_bytes = event.new_pk.as_ref().map(|p| p.encode()).transpose()?;
        let old_row_bytes = event
            .old_row_payload
            .as_ref()
            .map(|r| r.encode(RowPayloadLimits::UNBOUNDED))
            .transpose()?;
        let new_row_bytes = event
            .new_row_payload
            .as_ref()
            .map(|r| r.encode(RowPayloadLimits::UNBOUNDED))
            .transpose()?;
        let mapped_table = self
            .tables_by_target
            .get(&event.table_name)
            .map(|_| event.table_name.as_str())
            .unwrap_or(event.table_name.as_str());
        let err_class = error_class_label(error);
        let err_msg = error.to_string();

        run_pg(
            deadline,
            "upsert sync_dead_letter row",
            tx.execute(
                &format!(
                    "INSERT INTO {dlq_table} (
                        \"pipeline_id\", \"source_node_id\", \"source_generation\", \"event_id\",
                        \"origin_node_id\", \"table_name\", \"op_type\",
                        \"old_pk_payload\", \"new_pk_payload\", \"old_row_payload\", \"new_row_payload\",
                        \"error_class\", \"error_message\", \"attempts\"
                     ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, 1)
                     ON CONFLICT (\"pipeline_id\", \"source_node_id\", \"source_generation\", \"event_id\")
                     DO UPDATE SET
                        \"error_class\" = EXCLUDED.\"error_class\",
                        \"error_message\" = EXCLUDED.\"error_message\",
                        \"attempts\" = {dlq_table}.\"attempts\" + 1,
                        \"failed_at\" = NOW()"
                ),
                &[
                    &context.scope.pipeline_id,
                    &context.scope.source_node_id,
                    &gen_dec,
                    &eid_dec,
                    &event.origin_node_id,
                    &mapped_table,
                    &op_str,
                    &old_pk_bytes,
                    &new_pk_bytes,
                    &old_row_bytes,
                    &new_row_bytes,
                    &err_class,
                    &err_msg,
                ],
            ),
        )
        .await?;
        run_pg(deadline, "commit PG dead-letter write", tx.commit()).await?;
        Ok(())
    }
}

struct ResolvedWrite {
    source_table: String,
    encoded_pk: Vec<u8>,
    change: ChangeRow,
}

struct RowStateWrite {
    pipeline_id: String,
    table_name: String,
    key_payload: Vec<u8>,
    source_generation: SourceGeneration,
    peer_baseline: Vec<u8>,
    peer_row_payload: Option<Vec<u8>>,
}

struct KeyDecision {
    dml_write: Option<ResolvedWrite>,
    row_state_write: Option<RowStateWrite>,
    hold_for_repair_or_manual: bool,
    /// Direction-independent decision identity of this leg, used to re-record the whole atomic unit
    /// (e.g. both legs of a PK move) as `Pending` when another leg cannot be written.
    unit_info: Option<UnitLegInfo>,
}

/// Decision identity captured for one key leg so a blocked multi-key unit can be re-recorded
/// atomically after its partial audit/candidate writes are rolled back to the unit savepoint.
#[derive(Clone)]
struct UnitLegInfo {
    encoded_pk: Vec<u8>,
    redacted_pk_id: crate::core::conflict::AuditKeyId,
    resolution_id: [u8; 32],
    candidates: BTreeMap<String, RowVersion>,
    latest_ev_id: u64,
    origin_ver: u64,
    live_local_ver: u64,
    next_peer_baseline: [u8; PEER_BASELINE_BYTES],
}

impl KeyDecision {
    /// A leg blocks its multi-key unit when it must hold the event AND has no write-ready resolution
    /// (Pending manual, missing evidence, or the local PG side won and keeps its row). Holding legs that
    /// still carry the winning DML (origin wins, held only for peer proof) do not block the unit.
    fn blocks_unit_writes(&self, is_multi_key_unit: bool) -> bool {
        is_multi_key_unit && self.hold_for_repair_or_manual && self.dml_write.is_none()
    }

    fn with_unit_info(mut self, info: UnitLegInfo) -> Self {
        self.unit_info = Some(info);
        self
    }
}

async fn lock_and_verify_pg_local_generation_in_tx(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    schema: &str,
    expected_target_gen: SourceGeneration,
) -> SyncResult<SourceGeneration> {
    let meta_table = quote_qualified_pg_table(schema, OUTBOX_META_TABLE)?;
    let row = run_pg(
        deadline,
        "lock PG sync_outbox_meta FOR SHARE to verify live target generation",
        tx.query_opt(
            &format!(
                "SELECT \"source_generation\"::text FROM {meta_table} WHERE \"id\" = 1 FOR SHARE"
            ),
            &[],
        ),
    )
    .await?
    .ok_or_else(|| {
        SyncError::LeaseLost(format!(
            "missing PG sync_outbox_meta row (id=1) in schema {schema:?}; cannot bind live target generation"
        ))
    })?;
    let live_gen = parse_u64_numeric(
        row.get::<_, String>(0).as_str(),
        "sync_outbox_meta.source_generation",
    )?;
    if live_gen == 0 || live_gen != expected_target_gen {
        return Err(SyncError::LeaseLost(format!(
            "PG live target capture generation {live_gen} diverges from expected {expected_target_gen}"
        )));
    }
    Ok(live_gen)
}

async fn verify_applier_tables_present_in_tx(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    schema: &str,
) -> SyncResult<()> {
    for tbl in [ROW_STATE_TABLE, CONFLICT_CANDIDATES_TABLE] {
        let present: bool = run_pg(
            deadline,
            "verify bootstrap-installed applier ledger tables exist",
            tx.query_one(
                "SELECT EXISTS (
                    SELECT 1 FROM pg_catalog.pg_class c
                    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = $1 AND c.relname = $2 AND c.relkind IN ('r', 'p')
                )",
                &[&schema, &tbl],
            ),
        )
        .await?
        .get(0);
        if !present {
            return Err(SyncError::SchemaMismatch(format!(
                "missing required PG applier table {schema}.{tbl}; run ensure_applier_tables() during setup/bootstrap"
            )));
        }
    }
    Ok(())
}

fn group_mappings_into_atomic_units(mappings: &[&EventChangeMapping]) -> Vec<Vec<usize>> {
    let n = mappings.len();
    let mut parent: Vec<usize> = (0..n).collect();
    fn find(p: &mut [usize], mut x: usize) -> usize {
        while p[x] != x {
            p[x] = p[p[x]];
            x = p[x];
        }
        x
    }
    fn unite(p: &mut [usize], a: usize, b: usize) {
        let ra = find(p, a);
        let rb = find(p, b);
        if ra != rb {
            p[rb] = ra;
        }
    }
    let mut by_event: HashMap<u64, usize> = HashMap::new();
    for (idx, m) in mappings.iter().enumerate() {
        for &eid in &m.source_event_ids {
            if let Some(&first_idx) = by_event.get(&eid) {
                unite(&mut parent, first_idx, idx);
            } else {
                by_event.insert(eid, idx);
            }
        }
    }
    let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for idx in 0..n {
        let root = find(&mut parent, idx);
        groups.entry(root).or_default().push(idx);
    }
    groups.into_values().collect()
}

fn pk_payload_to_sync_values(
    spec: &PgApplierTableSpec,
    pk: &PkPayload,
) -> SyncResult<Vec<SyncValue>> {
    use crate::core::models::PkComponent;
    let pk_cols = spec.pk_column_specs()?;
    if pk.components.len() != pk_cols.len() {
        return Err(SyncError::SchemaMismatch(format!(
            "PK component count mismatch for {}.{}: expected {}, got {}",
            spec.target_schema,
            spec.target_table,
            pk_cols.len(),
            pk.components.len()
        )));
    }
    let mut out = Vec::with_capacity(pk_cols.len());
    for (comp, col) in pk.components.iter().zip(pk_cols.iter()) {
        let val = match (comp, col.type_tag) {
            (PkComponent::I64(v), RowTypeTag::I64) => SyncValue::I64(*v),
            (PkComponent::U64(v), RowTypeTag::U64) => SyncValue::U64(*v),
            (PkComponent::Utf8String(s), RowTypeTag::Text) => SyncValue::String(s.clone()),
            (PkComponent::Bytes(b), RowTypeTag::Bytes) => SyncValue::Bytes(b.clone()),
            (PkComponent::Date(s), RowTypeTag::Date) => SyncValue::String(s.clone()),
            (PkComponent::DateTime(s), RowTypeTag::DateTime) => SyncValue::String(s.clone()),
            (PkComponent::Timestamp(v), RowTypeTag::Timestamp) => SyncValue::U64(*v),
            (PkComponent::Decimal(s), RowTypeTag::Decimal) => SyncValue::String(s.clone()),
            _ => {
                return Err(SyncError::SchemaMismatch(format!(
                    "PK component {comp:?} mismatches target column {:?} ({:?})",
                    col.name, col.type_tag
                )));
            }
        };
        out.push(val);
    }
    Ok(out)
}

async fn count_pg_row_for_update(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    spec: &PgApplierTableSpec,
    pk_values: &[SyncValue],
) -> SyncResult<u64> {
    let table_q = quote_qualified_pg_table(&spec.target_schema, &spec.target_table)?;
    let pk_cols = spec.pk_column_specs()?;
    let where_clauses: Vec<String> = spec
        .primary_key
        .iter()
        .enumerate()
        .map(|(i, pk)| Ok(format!("{} = ${}", quote_pg_identifier(pk)?, i + 1)))
        .collect::<SyncResult<Vec<_>>>()?;
    let sql = format!(
        "SELECT 1 FROM {table_q} WHERE {} FOR UPDATE",
        where_clauses.join(" AND ")
    );
    let params: Vec<PgParamValue> = pk_values
        .iter()
        .zip(pk_cols.iter())
        .map(|(v, col)| sync_value_to_pg_param(v, &col.udt_name))
        .collect::<SyncResult<Vec<_>>>()?;
    let refs: Vec<&(dyn ToSql + Sync)> = params.iter().map(|p| p as &(dyn ToSql + Sync)).collect();
    let rows = run_pg(
        deadline,
        "count and lock target row FOR UPDATE for absent proof observation",
        tx.query(&sql, &refs),
    )
    .await?;
    Ok(rows.len() as u64)
}

async fn lock_and_verify_target_fence_in_tx(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    schema: &str,
    configured_db: &str,
    context: &ApplyContext,
    expected_target_node_id: &str,
    expected_holder_id: &str,
) -> SyncResult<(PgEndpointIdentity, i64, u64)> {
    if context.scope.pipeline_id.trim().is_empty()
        || context.scope.source_node_id.trim().is_empty()
        || context.scope.source_generation == 0
        || context.lease_epoch.0 == 0
        || expected_holder_id.trim().is_empty()
    {
        return Err(SyncError::LeaseLost(
            "target apply requires active generation (> 0), lease epoch (> 0), and holder_id"
                .into(),
        ));
    }

    let id_row = run_pg(
        deadline,
        "read live PG endpoint identity in apply tx",
        tx.query_one(
            "SELECT s.system_identifier, current_database() FROM pg_control_system() AS s",
            &[],
        ),
    )
    .await?;
    let system_id: i64 = id_row.get(0);
    let live_db: String = id_row.get(1);
    if live_db != configured_db {
        return Err(SyncError::LeaseLost(format!(
            "live PG database {live_db:?} diverges from configured database {configured_db:?}"
        )));
    }
    let endpoint = PgEndpointIdentity::from_live_tx(
        system_id,
        live_db,
        schema.to_owned(),
        expected_target_node_id.to_owned(),
    )?;

    let state_table = quote_qualified_pg_table(schema, PIPELINE_STATE_TABLE)?;
    let row = run_pg(
        deadline,
        "lock PG sync_pipeline_state FOR UPDATE",
        tx.query_opt(
            &format!(
                "SELECT \"target_node_id\", \"source_generation\"::text, \"lease_epoch\", \"holder_id\",
                        \"event_id_high_watermark\"::text, \"fence_seq\"
                 FROM {state_table}
                 WHERE \"pipeline_id\" = $1 AND \"source_node_id\" = $2
                 FOR UPDATE"
            ),
            &[&context.scope.pipeline_id, &context.scope.source_node_id],
        ),
    )
    .await?
    .ok_or_else(|| {
        SyncError::LeaseLost(format!(
            "missing sync_pipeline_state row for pipeline {:?} source {:?}",
            context.scope.pipeline_id, context.scope.source_node_id
        ))
    })?;

    let live_target: String = row.get(0);
    let live_gen = parse_u64_numeric(row.get::<_, String>(1).as_str(), "source_generation")?;
    let live_epoch_i64: i64 = row.get(2);
    let live_holder: String = row.get(3);
    let live_hwm = parse_u64_numeric(row.get::<_, String>(4).as_str(), "event_id_high_watermark")?;
    let fence_seq: i64 = row.get(5);
    let live_epoch = u64::try_from(live_epoch_i64)
        .map_err(|_| SyncError::LeaseLost("negative lease_epoch".into()))?;

    if live_target != expected_target_node_id
        || live_gen != context.scope.source_generation
        || live_epoch != context.lease_epoch.0
        || live_holder != expected_holder_id
        || fence_seq <= 0
    {
        return Err(SyncError::LeaseLost(format!(
            "sync_pipeline_state fence mismatch (expected gen={}, epoch={}, holder={expected_holder_id:?}, target={expected_target_node_id:?}; observed gen={live_gen}, epoch={live_epoch}, holder={live_holder:?}, target={live_target:?}, fence_seq={fence_seq})",
            context.scope.source_generation, context.lease_epoch.0
        )));
    }
    Ok((endpoint, fence_seq, live_hwm))
}

async fn set_and_verify_apply_guards_in_tx(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    origin_node_id: &str,
    apply_generation: SourceGeneration,
    apply_epoch: u64,
    apply_holder_id: &str,
) -> SyncResult<()> {
    let txid: String = run_pg(
        deadline,
        "assign PG transaction xact_id for apply guards",
        tx.query_one("SELECT pg_current_xact_id()::text", &[]),
    )
    .await?
    .get(0);
    let gen_str = apply_generation.to_string();
    let epoch_str = apply_epoch.to_string();

    for (key, val) in [
        ("bifrost.applying", "on"),
        ("bifrost.origin_node_id", origin_node_id),
        ("bifrost.apply_txid", txid.as_str()),
        ("bifrost.apply_generation", gen_str.as_str()),
        ("bifrost.apply_epoch", epoch_str.as_str()),
        ("bifrost.apply_holder_id", apply_holder_id),
        ("bifrost.apply_relation_oid", ""),
        ("bifrost.apply_op", ""),
        ("bifrost.apply_old_pk", ""),
        ("bifrost.apply_new_pk", ""),
    ] {
        run_pg(
            deadline,
            "set transaction-local bifrost apply guard",
            tx.execute("SELECT set_config($1, $2, true)", &[&key, &val]),
        )
        .await?;
    }

    let check = run_pg(
        deadline,
        "verify transaction-local bifrost apply guards",
        tx.query_one(
            "SELECT
                current_setting('bifrost.applying', true),
                current_setting('bifrost.origin_node_id', true),
                current_setting('bifrost.apply_txid', true),
                pg_current_xact_id_if_assigned()::text,
                current_setting('bifrost.apply_generation', true),
                current_setting('bifrost.apply_epoch', true),
                current_setting('bifrost.apply_holder_id', true)",
            &[],
        ),
    )
    .await?;

    let applying: Option<String> = check.get(0);
    let origin: Option<String> = check.get(1);
    let apply_txid: Option<String> = check.get(2);
    let current_xid: Option<String> = check.get(3);
    let gen_read: Option<String> = check.get(4);
    let epoch_read: Option<String> = check.get(5);
    let holder_read: Option<String> = check.get(6);

    if applying.as_deref() != Some("on")
        || origin.as_deref() != Some(origin_node_id)
        || current_xid.is_none()
        || apply_txid != current_xid
        || gen_read.as_deref() != Some(gen_str.as_str())
        || epoch_read.as_deref() != Some(epoch_str.as_str())
        || holder_read.as_deref() != Some(apply_holder_id)
    {
        return Err(SyncError::LoopGuardViolation(
            "transaction-local bifrost apply suppression guards failed verification".into(),
        ));
    }
    Ok(())
}

async fn lookup_pg_relation_oid_cached_in_tx(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    cache: &mut HashMap<(String, String), String>,
    schema_name: &str,
    table_name: &str,
) -> SyncResult<String> {
    if let Some(oid) = cache.get(&(schema_name.to_owned(), table_name.to_owned())) {
        return Ok(oid.clone());
    }
    let row = run_pg(
        deadline,
        "lookup target relation pg_class.oid in apply tx",
        tx.query_opt(
            "SELECT c.oid::bigint::text
             FROM pg_catalog.pg_class c
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = $1 AND c.relname = $2",
            &[&schema_name, &table_name],
        ),
    )
    .await?
    .ok_or_else(|| {
        SyncError::SchemaMismatch(format!(
            "target relation {schema_name:?}.{table_name:?} not found in pg_class"
        ))
    })?;
    let oid: String = row.get(0);
    cache.insert((schema_name.to_owned(), table_name.to_owned()), oid.clone());
    Ok(oid)
}

async fn set_row_dml_guards_in_tx(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    relation_oid: &str,
    op: &str,
    old_pk_hex: &str,
    new_pk_hex: &str,
) -> SyncResult<()> {
    run_pg(
        deadline,
        "set per-DML bifrost row apply guards",
        tx.execute(
            "SELECT set_config('bifrost.apply_relation_oid', $1, true),
                    set_config('bifrost.apply_op', $2, true),
                    set_config('bifrost.apply_old_pk', $3, true),
                    set_config('bifrost.apply_new_pk', $4, true)",
            &[&relation_oid, &op, &old_pk_hex, &new_pk_hex],
        ),
    )
    .await?;
    Ok(())
}

async fn clear_row_dml_guards_in_tx(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
) -> SyncResult<()> {
    set_row_dml_guards_in_tx(tx, deadline, "", "", "", "").await
}

fn encode_target_pk_v1(spec: &PgApplierTableSpec, pk_values: &[SyncValue]) -> SyncResult<Vec<u8>> {
    use crate::core::models::{PkComponent, PkPayload};

    let pk_cols = spec.pk_column_specs()?;
    if pk_values.len() != pk_cols.len() {
        return Err(SyncError::DataConversionError(format!(
            "PK cardinality mismatch for {}.{}: expected {}, got {}",
            spec.target_schema,
            spec.target_table,
            pk_cols.len(),
            pk_values.len()
        )));
    }
    let mut components = Vec::with_capacity(pk_cols.len());
    for (val, col) in pk_values.iter().zip(pk_cols.iter()) {
        let comp = match col.type_tag {
            RowTypeTag::I64 => match val {
                SyncValue::I64(v) => PkComponent::I64(*v),
                SyncValue::U64(v) => PkComponent::I64(i64::try_from(*v).map_err(|_| {
                    SyncError::DataConversionError(format!(
                        "PK column {:?} U64({v}) overflows signed PG bigint",
                        col.name
                    ))
                })?),
                other => {
                    return Err(SyncError::DataConversionError(format!(
                        "PK column {:?} expects I64, got {other:?}",
                        col.name
                    )));
                }
            },
            RowTypeTag::U64 => match val {
                SyncValue::U64(v) => PkComponent::U64(*v),
                SyncValue::I64(v) if *v >= 0 => PkComponent::U64(*v as u64),
                other => {
                    return Err(SyncError::DataConversionError(format!(
                        "PK column {:?} expects U64, got {other:?}",
                        col.name
                    )));
                }
            },
            RowTypeTag::Text => match val {
                SyncValue::String(s) => PkComponent::Utf8String(s.clone()),
                other => {
                    return Err(SyncError::DataConversionError(format!(
                        "PK column {:?} expects Text, got {other:?}",
                        col.name
                    )));
                }
            },
            RowTypeTag::Bytes => match val {
                SyncValue::Bytes(b) => PkComponent::Bytes(b.clone()),
                other => {
                    return Err(SyncError::DataConversionError(format!(
                        "PK column {:?} expects Bytes, got {other:?}",
                        col.name
                    )));
                }
            },
            RowTypeTag::Date => match val {
                SyncValue::NaiveDate(d) => PkComponent::Date(d.format("%Y-%m-%d").to_string()),
                SyncValue::String(s) => PkComponent::Date(s.clone()),
                other => {
                    return Err(SyncError::DataConversionError(format!(
                        "PK column {:?} expects Date, got {other:?}",
                        col.name
                    )));
                }
            },
            RowTypeTag::DateTime => match val {
                SyncValue::NaiveDateTime(dt) => {
                    PkComponent::DateTime(dt.format("%Y-%m-%d %H:%M:%S%.f").to_string())
                }
                SyncValue::String(s) => PkComponent::DateTime(s.clone()),
                other => {
                    return Err(SyncError::DataConversionError(format!(
                        "PK column {:?} expects DateTime, got {other:?}",
                        col.name
                    )));
                }
            },
            RowTypeTag::Timestamp => match val {
                SyncValue::DateTime(dt) => {
                    let secs = u64::try_from(dt.timestamp()).map_err(|_| {
                        SyncError::DataConversionError(format!(
                            "PK timestamp column {:?} cannot represent negative Unix seconds {}",
                            col.name,
                            dt.timestamp()
                        ))
                    })?;
                    PkComponent::Timestamp(secs)
                }
                SyncValue::U64(v) => PkComponent::Timestamp(*v),
                SyncValue::I64(v) if *v >= 0 => PkComponent::Timestamp(*v as u64),
                other => {
                    return Err(SyncError::DataConversionError(format!(
                        "PK column {:?} expects Timestamp, got {other:?}",
                        col.name
                    )));
                }
            },
            RowTypeTag::Decimal => match val {
                SyncValue::Decimal(d) => PkComponent::Decimal(d.normalize().to_string()),
                SyncValue::String(s) => PkComponent::Decimal(s.clone()),
                other => {
                    return Err(SyncError::DataConversionError(format!(
                        "PK column {:?} expects Decimal, got {other:?}",
                        col.name
                    )));
                }
            },
            RowTypeTag::Bool | RowTypeTag::F64 => {
                return Err(SyncError::UnsupportedOperation(format!(
                    "primary key column {:?} uses non-PK wire tag {:?}",
                    col.name, col.type_tag
                )));
            }
        };
        components.push(comp);
    }
    Ok(PkPayload::new(components).encode()?)
}

async fn deduplicate_events_in_tx(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    schema: &str,
    scope: &EventScope,
    events: &[OutboxEvent],
) -> SyncResult<HashSet<u64>> {
    let applied_table = quote_qualified_pg_table(schema, APPLIED_EVENTS_TABLE)?;
    let gen_dec = Decimal::from(scope.source_generation);
    let mut newly_applied = HashSet::new();
    let sql = format!(
        "INSERT INTO {applied_table}
            (\"pipeline_id\", \"source_node_id\", \"source_generation\", \"event_id\", \"table_name\")
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (\"pipeline_id\", \"source_node_id\", \"source_generation\", \"event_id\")
         DO NOTHING"
    );
    for ev in events {
        let eid_dec = Decimal::from(ev.event_id);
        let inserted = run_pg(
            deadline,
            "insert sync_applied_events dedup record",
            tx.execute(
                &sql,
                &[
                    &scope.pipeline_id,
                    &scope.source_node_id,
                    &gen_dec,
                    &eid_dec,
                    &ev.table_name,
                ],
            ),
        )
        .await?;
        if inserted == 1 {
            newly_applied.insert(ev.event_id);
        }
    }
    Ok(newly_applied)
}

async fn advance_high_watermark_in_tx(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    schema: &str,
    pipeline_id: &str,
    source_node_id: &str,
    prev_hwm: u64,
    batch_max_eid: u64,
) -> SyncResult<u64> {
    let new_hwm = prev_hwm.max(batch_max_eid);
    let state_table = quote_qualified_pg_table(schema, PIPELINE_STATE_TABLE)?;
    let hwm_dec = Decimal::from(new_hwm);
    run_pg(
        deadline,
        "advance PG event_id_high_watermark monotonically",
        tx.execute(
            &format!(
                "UPDATE {state_table}
                 SET \"event_id_high_watermark\" = GREATEST(\"event_id_high_watermark\", $1),
                     \"updated_at\" = NOW()
                 WHERE \"pipeline_id\" = $2 AND \"source_node_id\" = $3"
            ),
            &[&hwm_dec, &pipeline_id, &source_node_id],
        ),
    )
    .await?;
    Ok(new_hwm)
}

async fn upsert_pg_row_state_in_tx(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    row_state_table: &str,
    rs: &RowStateWrite,
) -> SyncResult<()> {
    let gen_dec = Decimal::from(rs.source_generation);
    let sql = format!(
        "INSERT INTO {row_state_table} (
            \"pipeline_id\", \"table_name\", \"key_payload\", \"source_generation\",
            \"current_digest\", \"peer_baseline\", \"peer_row_payload\"
         ) VALUES ($1, $2, $3, $4, NULL, $5, $6)
         ON CONFLICT (\"pipeline_id\", \"table_name\", \"key_payload\") DO UPDATE SET
            \"source_generation\" = EXCLUDED.\"source_generation\",
            \"current_digest\" = NULL,
            \"peer_baseline\" = EXCLUDED.\"peer_baseline\",
            \"peer_row_payload\" = EXCLUDED.\"peer_row_payload\""
    );
    run_pg(
        deadline,
        "upsert PG sync_pg_row_state",
        tx.execute(
            &sql,
            &[
                &rs.pipeline_id,
                &rs.table_name,
                &rs.key_payload.as_slice(),
                &gen_dec,
                &rs.peer_baseline.as_slice(),
                &rs.peer_row_payload,
            ],
        ),
    )
    .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn upsert_conflict_audit_in_tx(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    audit_table: &str,
    record: &ConflictAuditRecord,
    source_node_id: &str,
    source_event_id: u64,
    source_version: u64,
    peer_node_id: &str,
    peer_generation: u64,
    peer_version: u64,
) -> SyncResult<()> {
    let first_key = record
        .keys
        .first()
        .ok_or_else(|| SyncError::ConfigurationError("conflict audit record missing key".into()))?;
    let src_gen = first_key
        .candidates
        .get(source_node_id)
        .map(|v| v.generation)
        .unwrap_or(1);
    let src_gen_dec = Decimal::from(src_gen.max(1));
    let src_eid_dec = Decimal::from(source_event_id.max(1));
    let src_ver_dec = Decimal::from(source_version);
    let peer_gen_dec = Decimal::from(peer_generation);
    let peer_ver_dec = Decimal::from(peer_version);
    let detect_str = format!("{:?}", record.policy.detect_type);
    let resolve_str = format!("{:?}", record.policy.resolve_type);
    let conflict_str = format!("{:?}", record.conflict_type);
    let (outcome_str, winner_node) = match &record.resolution {
        ConflictResolution::NodeWins { node_id } => ("NodeWins", Some(node_id.as_str())),
        ConflictResolution::Merge => ("Merge", None),
        ConflictResolution::PendingManual => ("PendingManual", None),
    };
    let (state_str, repaired_node): (&str, Option<&str>) = match &record.state {
        ConflictAuditState::Pending => ("Pending", None),
        ConflictAuditState::Repairing { repaired_node } => ("Repairing", repaired_node.as_deref()),
        ConflictAuditState::Converged => ("Converged", None),
        ConflictAuditState::Superseded => ("Superseded", None),
    };

    let sql = format!(
        "INSERT INTO {audit_table} (
            \"pipeline_id\", \"resolution_id\", \"table_name\", \"redacted_pk_id\",
            \"source_node_id\", \"source_generation\", \"source_event_id\", \"source_version\",
            \"peer_node_id\", \"peer_generation\", \"peer_version\",
            \"detect_type\", \"resolve_type\", \"conflict_type\", \"resolution_outcome\",
            \"winner_node_id\", \"audit_state\", \"repaired_node\", \"operator_id\"
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19)
         ON CONFLICT (\"pipeline_id\", \"resolution_id\") DO UPDATE SET
            \"audit_state\" = CASE
                WHEN {audit_table}.\"audit_state\" IN ('Converged', 'Superseded')
                    THEN {audit_table}.\"audit_state\"
                WHEN {audit_table}.\"audit_state\" = 'Repairing' AND EXCLUDED.\"audit_state\" = 'Pending'
                    THEN {audit_table}.\"audit_state\"
                ELSE EXCLUDED.\"audit_state\"
            END,
            \"repaired_node\" = COALESCE(EXCLUDED.\"repaired_node\", {audit_table}.\"repaired_node\"),
            \"operator_id\" = COALESCE(EXCLUDED.\"operator_id\", {audit_table}.\"operator_id\"),
            \"updated_at\" = NOW()"
    );
    run_pg(
        deadline,
        "upsert PG sync_conflict_audit",
        tx.execute(
            &sql,
            &[
                &record.pipeline_id,
                &record.resolution_id.as_slice(),
                &record.table_name,
                &first_key.redacted_key_id.as_bytes().as_slice(),
                &source_node_id,
                &src_gen_dec,
                &src_eid_dec,
                &src_ver_dec,
                &peer_node_id,
                &peer_gen_dec,
                &peer_ver_dec,
                &detect_str,
                &resolve_str,
                &conflict_str,
                &outcome_str,
                &winner_node,
                &state_str,
                &repaired_node,
                &record.operator,
            ],
        ),
    )
    .await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn upsert_conflict_candidate_in_tx(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    cand_table: &str,
    pipeline_id: &str,
    resolution_id: &[u8; 32],
    table_name: &str,
    key_payload: &[u8],
    source_node_id: &str,
    source_generation: u64,
    source_event_id: u64,
    source_version: u64,
    target_node_id: &str,
    target_generation: u64,
    target_version: u64,
    policy_version: u64,
    winner_node_id: Option<&str>,
    resolution_outcome: &str,
    source_committed: bool,
    target_committed: bool,
    winning_peer_baseline: &[u8],
    winning_row_payload: Option<&[u8]>,
    winning_is_tombstone: bool,
    audit_state: &str,
) -> SyncResult<()> {
    let src_gen_dec = Decimal::from(source_generation.max(1));
    let src_eid_dec = Decimal::from(source_event_id.max(1));
    let src_ver_dec = Decimal::from(source_version);
    let tgt_gen_dec = Decimal::from(target_generation);
    let tgt_ver_dec = Decimal::from(target_version);
    let pol_ver_dec = Decimal::from(policy_version);

    let sql = format!(
        "INSERT INTO {cand_table} (
            \"pipeline_id\", \"resolution_id\", \"table_name\", \"key_payload\",
            \"source_node_id\", \"source_generation\", \"source_event_id\", \"source_version\",
            \"target_node_id\", \"target_generation\", \"target_version\", \"policy_version\",
            \"winner_node_id\", \"resolution_outcome\", \"source_committed\", \"target_committed\",
            \"winning_peer_baseline\", \"winning_row_payload\", \"winning_is_tombstone\", \"audit_state\"
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)
         ON CONFLICT (\"pipeline_id\", \"resolution_id\") DO UPDATE SET
            \"source_committed\" = {cand_table}.\"source_committed\" OR EXCLUDED.\"source_committed\",
            \"target_committed\" = {cand_table}.\"target_committed\" OR EXCLUDED.\"target_committed\",
            \"audit_state\" = CASE
                WHEN {cand_table}.\"audit_state\" IN ('Converged', 'Superseded')
                    THEN {cand_table}.\"audit_state\"
                WHEN ({cand_table}.\"source_committed\" OR EXCLUDED.\"source_committed\")
                     AND ({cand_table}.\"target_committed\" OR EXCLUDED.\"target_committed\")
                    THEN 'Converged'
                WHEN {cand_table}.\"audit_state\" = 'Repairing' AND EXCLUDED.\"audit_state\" = 'Pending'
                    THEN {cand_table}.\"audit_state\"
                ELSE EXCLUDED.\"audit_state\"
            END,
            \"updated_at\" = NOW()"
    );
    run_pg(
        deadline,
        "upsert PG sync_pg_conflict_candidates row",
        tx.execute(
            &sql,
            &[
                &pipeline_id,
                &resolution_id.as_slice(),
                &table_name,
                &key_payload,
                &source_node_id,
                &src_gen_dec,
                &src_eid_dec,
                &src_ver_dec,
                &target_node_id,
                &tgt_gen_dec,
                &tgt_ver_dec,
                &pol_ver_dec,
                &winner_node_id,
                &resolution_outcome,
                &source_committed,
                &target_committed,
                &winning_peer_baseline,
                &winning_row_payload,
                &winning_is_tombstone,
                &audit_state,
            ],
        ),
    )
    .await?;
    Ok(())
}

async fn mark_candidate_superseded_in_tx(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    cand_table: &str,
    audit_table: &str,
    pipeline_id: &str,
    resolution_id: &[u8; 32],
) -> SyncResult<()> {
    run_pg(
        deadline,
        "mark superseded PG conflict candidate",
        tx.execute(
            &format!(
                "UPDATE {cand_table} SET \"audit_state\" = 'Superseded', \"updated_at\" = NOW()
                 WHERE \"pipeline_id\" = $1 AND \"resolution_id\" = $2
                   AND \"audit_state\" IN ('Pending', 'Repairing')"
            ),
            &[&pipeline_id, &resolution_id.as_slice()],
        ),
    )
    .await?;
    run_pg(
        deadline,
        "mark superseded PG conflict audit row",
        tx.execute(
            &format!(
                "UPDATE {audit_table} SET \"audit_state\" = 'Superseded', \"updated_at\" = NOW()
                 WHERE \"pipeline_id\" = $1 AND \"resolution_id\" = $2
                   AND \"audit_state\" IN ('Pending', 'Repairing')"
            ),
            &[&pipeline_id, &resolution_id.as_slice()],
        ),
    )
    .await?;
    Ok(())
}

async fn lookup_pg_outbox_created_at_in_tx(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    outbox_table: &str,
    capture_generation: SourceGeneration,
    outbox_id: u64,
) -> SyncResult<Option<DateTime<Utc>>> {
    let Ok(id_i64) = i64::try_from(outbox_id) else {
        return Ok(None);
    };
    let gen_dec = Decimal::from(capture_generation);
    let row = run_pg(
        deadline,
        "lookup PG sync_outbox created_at timestamp for NewerWins / UseTimestamp",
        tx.query_opt(
            &format!(
                "SELECT \"created_at\" FROM {outbox_table} WHERE \"id\" = $1 AND \"capture_generation\" = $2"
            ),
            &[&id_i64, &gen_dec],
        ),
    )
    .await?;
    Ok(row.map(|r| r.get::<_, DateTime<Utc>>(0)))
}

#[allow(clippy::too_many_arguments)]
fn derive_conflict_identifiers(
    audit_key: &AuditKey,
    table_name: &str,
    encoded_pk: &[u8],
    node_a: &str,
    gen_a: u64,
    ver_a: u64,
    node_b: &str,
    gen_b: u64,
    ver_b: u64,
    policy_version: u64,
) -> (crate::core::conflict::AuditKeyId, [u8; 32]) {
    // Direction-independent symmetric ordering by node_id so PG->MySQL and MySQL->PG
    // derive the exact same `resolution_id` for unified audit correlation!
    let ((low_node, low_gen, low_ver), (high_node, high_gen, high_ver)) = if node_a <= node_b {
        ((node_a, gen_a, ver_a), (node_b, gen_b, ver_b))
    } else {
        ((node_b, gen_b, ver_b), (node_a, gen_a, ver_a))
    };
    let mut canonical_decision = Vec::new();
    canonical_decision.extend_from_slice(&(table_name.len() as u64).to_be_bytes());
    canonical_decision.extend_from_slice(table_name.as_bytes());
    canonical_decision.extend_from_slice(&(encoded_pk.len() as u64).to_be_bytes());
    canonical_decision.extend_from_slice(encoded_pk);
    canonical_decision.extend_from_slice(&(low_node.len() as u64).to_be_bytes());
    canonical_decision.extend_from_slice(low_node.as_bytes());
    canonical_decision.extend_from_slice(&low_gen.to_be_bytes());
    canonical_decision.extend_from_slice(&low_ver.to_be_bytes());
    canonical_decision.extend_from_slice(&(high_node.len() as u64).to_be_bytes());
    canonical_decision.extend_from_slice(high_node.as_bytes());
    canonical_decision.extend_from_slice(&high_gen.to_be_bytes());
    canonical_decision.extend_from_slice(&high_ver.to_be_bytes());
    canonical_decision.extend_from_slice(&policy_version.to_be_bytes());

    (
        audit_key.redact(table_name, encoded_pk),
        audit_key.resolution_id(&canonical_decision),
    )
}

fn encoded_pk_from_spec_bytes(
    spec: &PgApplierTableSpec,
    pk_values: &[SyncValue],
) -> SyncResult<Vec<u8>> {
    encode_target_pk_v1(spec, pk_values)
}

fn verify_mapping_spec_alignment(
    spec: &PgApplierTableSpec,
    mapping: &EventChangeMapping,
) -> SyncResult<()> {
    let known_cols: HashSet<&str> = spec.columns.iter().map(|c| c.name.as_str()).collect();
    if mapping.change.pk_values.len() != spec.primary_key.len() {
        return Err(SyncError::SchemaMismatch(format!(
            "PK cardinality mismatch on {}.{}",
            spec.target_schema, spec.target_table
        )));
    }
    for col_name in mapping.change.values.keys() {
        if !known_cols.contains(col_name.as_str()) {
            return Err(SyncError::SchemaMismatch(format!(
                "ChangeRow column {col_name:?} not found in validated PG spec for {}.{}",
                spec.target_schema, spec.target_table
            )));
        }
    }
    Ok(())
}

fn validate_event_row_payloads_against_spec(
    spec: &PgApplierTableSpec,
    ev: &OutboxEvent,
) -> SyncResult<()> {
    for rp in [ev.old_row_payload.as_ref(), ev.new_row_payload.as_ref()]
        .into_iter()
        .flatten()
    {
        if rp.mapping_fingerprint() != spec.mapping_fingerprint {
            return Err(SyncError::SchemaMismatch(format!(
                "RowPayload mapping fingerprint mismatch on event {} for {}.{}",
                ev.event_id, spec.target_schema, spec.target_table
            )));
        }
        if rp.columns().len() != spec.columns.len() {
            return Err(SyncError::SchemaMismatch(format!(
                "RowPayload column count {} does not match PG spec ({}) on {}.{}",
                rp.columns().len(),
                spec.columns.len(),
                spec.target_schema,
                spec.target_table
            )));
        }
        for (col_val, col_spec) in rp.columns().iter().zip(spec.columns.iter()) {
            if col_val.type_tag != col_spec.type_tag {
                return Err(SyncError::SchemaMismatch(format!(
                    "RowPayload column {:?} tag {:?} mismatches PG spec tag {:?}",
                    col_spec.name, col_val.type_tag, col_spec.type_tag
                )));
            }
        }
    }
    Ok(())
}

fn live_row_matches_row_payload(
    spec: &PgApplierTableSpec,
    live_vals: &IndexMap<String, SyncValue>,
    rp: &RowPayload,
) -> SyncResult<bool> {
    if rp.mapping_fingerprint() != spec.mapping_fingerprint
        || rp.columns().len() != spec.columns.len()
    {
        return Ok(false);
    }
    for (idx, col_spec) in spec.columns.iter().enumerate() {
        let live_v = live_vals.get(&col_spec.name).unwrap_or(&SyncValue::Null);
        if !row_column_equals_sync_value(&rp.columns()[idx], col_spec, live_v)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn encode_live_row_wire(
    spec: &PgApplierTableSpec,
    vals: &IndexMap<String, SyncValue>,
) -> SyncResult<Vec<u8>> {
    use crate::core::row_payload::RowColumn;
    let mut cols = Vec::with_capacity(spec.columns.len());
    for col_spec in &spec.columns {
        let v = vals.get(&col_spec.name).unwrap_or(&SyncValue::Null);
        let value = match v {
            SyncValue::Null => RowColumnValue::Null,
            other => RowColumnValue::Inline(sync_value_to_wire_bytes(other, &col_spec.udt_name)?),
        };
        cols.push(RowColumn {
            type_tag: col_spec.type_tag,
            value,
        });
    }
    RowPayload::new(spec.mapping_fingerprint, cols).encode(RowPayloadLimits::UNBOUNDED)
}

enum PerColumnOutcome {
    ManualRequired,
    Resolved {
        merged_change: Box<ChangeRow>,
        resolution: ConflictResolution,
        winner_node_id: Option<String>,
        pg_needs_write: bool,
        peer_needs_repair: bool,
        winning_payload_bytes: Vec<u8>,
    },
}

#[allow(clippy::too_many_arguments)]
fn resolve_use_changed_data_per_column(
    spec: &PgApplierTableSpec,
    policy: &ConflictPolicy,
    changed_cols: &[u16],
    peer_baseline: &RowPayload,
    live_vals: &IndexMap<String, SyncValue>,
    source_change: &ChangeRow,
    origin_node_id: &str,
    target_node_id: &str,
    origin_ts: Option<DateTime<Utc>>,
    pg_ts: Option<DateTime<Utc>>,
    clock: Option<ClockEvidence>,
) -> SyncResult<PerColumnOutcome> {
    if peer_baseline.mapping_fingerprint() != spec.mapping_fingerprint
        || peer_baseline.columns().len() != spec.columns.len()
    {
        return Ok(PerColumnOutcome::ManualRequired);
    }
    let pk_set: HashSet<&str> = spec.primary_key.iter().map(String::as_str).collect();
    let changed_set: HashSet<u16> = changed_cols.iter().copied().collect();

    let mut merged = IndexMap::new();
    let mut pg_needs_write = false;
    let mut peer_needs_repair = false;
    let mut conflicting_winner: Option<String> = None;

    for (idx, col_spec) in spec.columns.iter().enumerate() {
        let live_v = live_vals.get(&col_spec.name).unwrap_or(&SyncValue::Null);
        let src_v = source_change
            .values
            .get(&col_spec.name)
            .unwrap_or(&SyncValue::Null);
        if pk_set.contains(col_spec.name.as_str()) {
            merged.insert(col_spec.name.clone(), live_v.clone());
            continue;
        }
        let idx_u16 = u16::try_from(idx).unwrap_or(u16::MAX);
        let src_changed = changed_set.contains(&idx_u16);
        let baseline_matches_live =
            row_column_equals_sync_value(&peer_baseline.columns()[idx], col_spec, live_v)?;
        let pg_changed = !baseline_matches_live;

        let chosen = if !src_changed && !pg_changed {
            live_v.clone()
        } else if src_changed && !pg_changed {
            if src_v != live_v {
                pg_needs_write = true;
            }
            src_v.clone()
        } else if !src_changed && pg_changed {
            // PG modified this independent column: keep PG value, peer needs repair to converge!
            if live_v != src_v {
                peer_needs_repair = true;
            }
            live_v.clone()
        } else if src_v == live_v {
            // Convergent identical change on both sides.
            live_v.clone()
        } else {
            // Conflicting column modified concurrently on both sides with different values!
            match policy.resolve(
                [(origin_node_id, origin_ts), (target_node_id, pg_ts)],
                clock,
            ) {
                ConflictResolution::PendingManual | ConflictResolution::Merge => {
                    return Ok(PerColumnOutcome::ManualRequired);
                }
                ConflictResolution::NodeWins { node_id } => {
                    conflicting_winner = Some(node_id.clone());
                    // Whenever a conflicting column exists and one side wins, BOTH sides must have
                    // the converged winner before Marking Converged (BLOCKER 3).
                    peer_needs_repair = true;
                    if node_id == origin_node_id {
                        pg_needs_write = true;
                        src_v.clone()
                    } else {
                        live_v.clone()
                    }
                }
            }
        };
        merged.insert(col_spec.name.clone(), chosen);
    }

    let winning_payload_bytes = encode_live_row_wire(spec, &merged)?;
    let (resolution, winner_node_id) = match conflicting_winner {
        Some(winner) => (
            ConflictResolution::NodeWins {
                node_id: winner.clone(),
            },
            Some(winner),
        ),
        None => (ConflictResolution::Merge, None),
    };
    let merged_change = ChangeRow {
        table_name: source_change.table_name.clone(),
        op_type: OpType::Update,
        pk_values: source_change.pk_values.clone(),
        values: merged,
    };
    Ok(PerColumnOutcome::Resolved {
        merged_change: Box::new(merged_change),
        resolution,
        winner_node_id,
        pg_needs_write,
        peer_needs_repair,
        winning_payload_bytes,
    })
}

#[allow(clippy::too_many_arguments)]
async fn record_pending_manual_decision(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    audit_table: &str,
    cand_table: &str,
    apply_ctx: &ApplyContext,
    spec: &PgApplierTableSpec,
    encoded_pk: &[u8],
    redacted_pk_id: crate::core::conflict::AuditKeyId,
    resolution_id: [u8; 32],
    candidates: BTreeMap<String, RowVersion>,
    policy: &ConflictPolicy,
    policy_version: u64,
    conflict_type: ConflictType,
    origin_node_id: &str,
    latest_ev_id: u64,
    origin_ver: u64,
    target_node_id: &str,
    target_gen: u64,
    live_local_ver: u64,
    next_peer_baseline: &[u8],
    now: DateTime<Utc>,
) -> SyncResult<KeyDecision> {
    let record = ConflictAuditRecord {
        resolution_id,
        pipeline_id: apply_ctx.scope.pipeline_id.clone(),
        table_name: spec.source_table.clone(),
        keys: vec![crate::core::conflict::ConflictAuditKey {
            redacted_key_id: redacted_pk_id,
            candidates,
        }],
        policy_version,
        policy: policy.clone(),
        conflict_type,
        resolution: ConflictResolution::PendingManual,
        state: ConflictAuditState::Pending,
        operator: None,
        recorded_at: now,
        updated_at: now,
    };
    upsert_conflict_audit_in_tx(
        tx,
        deadline,
        audit_table,
        &record,
        origin_node_id,
        latest_ev_id,
        origin_ver,
        target_node_id,
        target_gen,
        live_local_ver,
    )
    .await?;
    upsert_conflict_candidate_in_tx(
        tx,
        deadline,
        cand_table,
        &apply_ctx.scope.pipeline_id,
        &resolution_id,
        &spec.source_table,
        encoded_pk,
        origin_node_id,
        apply_ctx.scope.source_generation,
        latest_ev_id,
        origin_ver,
        target_node_id,
        target_gen,
        live_local_ver,
        policy_version,
        None,
        "PendingManual",
        false,
        false,
        next_peer_baseline,
        None,
        false,
        "Pending",
    )
    .await?;
    Ok(KeyDecision {
        dml_write: None,
        row_state_write: None,
        hold_for_repair_or_manual: true,
        unit_info: None,
    })
}

fn live_row_matches_change(
    spec: &PgApplierTableSpec,
    live_vals: &IndexMap<String, SyncValue>,
    change: &ChangeRow,
) -> bool {
    for col in &spec.columns {
        let live_v = live_vals.get(&col.name).unwrap_or(&SyncValue::Null);
        let chg_v = change.values.get(&col.name).unwrap_or(&SyncValue::Null);
        if live_v != chg_v {
            return false;
        }
    }
    true
}

fn row_column_equals_sync_value(
    col: &crate::core::row_payload::RowColumn,
    spec: &PgApplierColumnSpec,
    live_v: &SyncValue,
) -> SyncResult<bool> {
    match (&col.value, live_v) {
        (RowColumnValue::Null, SyncValue::Null) => Ok(true),
        (RowColumnValue::Null, _) | (_, SyncValue::Null) => Ok(false),
        (RowColumnValue::ExternalDigest { byte_len, sha256 }, val) => {
            let encoded = sync_value_to_wire_bytes(val, &spec.udt_name)?;
            Ok(encoded.len() as u64 == *byte_len
                && <[u8; 32]>::from(Sha256::digest(&encoded)) == *sha256)
        }
        (RowColumnValue::Inline(bytes), val) => {
            let encoded = sync_value_to_wire_bytes(val, &spec.udt_name)?;
            Ok(bytes.as_slice() == encoded.as_slice())
        }
    }
}

fn sync_value_to_wire_bytes(val: &SyncValue, udt_name: &str) -> SyncResult<Vec<u8>> {
    Ok(match val {
        SyncValue::Null => Vec::new(),
        SyncValue::Bool(b) => vec![u8::from(*b)],
        SyncValue::I64(v) => v.to_string().into_bytes(),
        SyncValue::U64(v) => v.to_string().into_bytes(),
        SyncValue::F64(v) => v.to_string().into_bytes(),
        SyncValue::Decimal(d) => d.to_string().into_bytes(),
        SyncValue::String(s) => s.as_bytes().to_vec(),
        SyncValue::Bytes(b) => b.clone(),
        SyncValue::NaiveDate(d) => d.format("%Y-%m-%d").to_string().into_bytes(),
        SyncValue::NaiveDateTime(dt) => dt.format("%Y-%m-%d %H:%M:%S%.f").to_string().into_bytes(),
        SyncValue::DateTime(dt) => {
            if udt_name == "timestamptz" {
                dt.to_rfc3339().into_bytes()
            } else {
                dt.format("%Y-%m-%d %H:%M:%S%.f").to_string().into_bytes()
            }
        }
    })
}

fn build_pg_delete_sql(spec: &PgApplierTableSpec) -> SyncResult<String> {
    let table_q = quote_qualified_pg_table(&spec.target_schema, &spec.target_table)?;
    let where_clauses: Vec<String> = spec
        .primary_key
        .iter()
        .enumerate()
        .map(|(i, pk)| Ok(format!("{} = ${}", quote_pg_identifier(pk)?, i + 1)))
        .collect::<SyncResult<Vec<_>>>()?;
    Ok(format!(
        "DELETE FROM {table_q} WHERE {}",
        where_clauses.join(" AND ")
    ))
}

fn build_pg_exists_for_update_sql(spec: &PgApplierTableSpec) -> SyncResult<String> {
    let table_q = quote_qualified_pg_table(&spec.target_schema, &spec.target_table)?;
    let where_clauses: Vec<String> = spec
        .primary_key
        .iter()
        .enumerate()
        .map(|(i, pk)| Ok(format!("{} = ${}", quote_pg_identifier(pk)?, i + 1)))
        .collect::<SyncResult<Vec<_>>>()?;
    Ok(format!(
        "SELECT 1 FROM {table_q} WHERE {} FOR UPDATE",
        where_clauses.join(" AND ")
    ))
}

fn build_pg_insert_sql(spec: &PgApplierTableSpec) -> SyncResult<String> {
    let table_q = quote_qualified_pg_table(&spec.target_schema, &spec.target_table)?;
    let col_names: Vec<String> = spec
        .columns
        .iter()
        .map(|c| quote_pg_identifier(&c.name))
        .collect::<SyncResult<Vec<_>>>()?;
    let placeholders: Vec<String> = (1..=spec.columns.len()).map(|i| format!("${i}")).collect();
    Ok(format!(
        "INSERT INTO {table_q} ({}) VALUES ({})",
        col_names.join(", "),
        placeholders.join(", "),
    ))
}

fn build_pg_update_sql(spec: &PgApplierTableSpec) -> SyncResult<Option<String>> {
    let table_q = quote_qualified_pg_table(&spec.target_schema, &spec.target_table)?;
    let pk_set: HashSet<&str> = spec.primary_key.iter().map(String::as_str).collect();
    let non_pk_cols: Vec<&PgApplierColumnSpec> = spec
        .columns
        .iter()
        .filter(|c| !pk_set.contains(c.name.as_str()))
        .collect();
    if non_pk_cols.is_empty() {
        return Ok(None);
    }
    let set_clauses: Vec<String> = non_pk_cols
        .iter()
        .enumerate()
        .map(|(i, c)| Ok(format!("{} = ${}", quote_pg_identifier(&c.name)?, i + 1)))
        .collect::<SyncResult<Vec<_>>>()?;
    let where_offset = non_pk_cols.len();
    let where_clauses: Vec<String> = spec
        .primary_key
        .iter()
        .enumerate()
        .map(|(i, pk)| {
            Ok(format!(
                "{} = ${}",
                quote_pg_identifier(pk)?,
                where_offset + i + 1
            ))
        })
        .collect::<SyncResult<Vec<_>>>()?;
    Ok(Some(format!(
        "UPDATE {table_q} SET {} WHERE {}",
        set_clauses.join(", "),
        where_clauses.join(" AND ")
    )))
}

#[cfg(test)]
fn build_pg_upsert_sql(spec: &PgApplierTableSpec) -> SyncResult<String> {
    let table_q = quote_qualified_pg_table(&spec.target_schema, &spec.target_table)?;
    let col_names: Vec<String> = spec
        .columns
        .iter()
        .map(|c| quote_pg_identifier(&c.name))
        .collect::<SyncResult<Vec<_>>>()?;
    let placeholders: Vec<String> = (1..=spec.columns.len()).map(|i| format!("${i}")).collect();
    let pk_names: Vec<String> = spec
        .primary_key
        .iter()
        .map(|pk| quote_pg_identifier(pk))
        .collect::<SyncResult<Vec<_>>>()?;
    let pk_set: HashSet<&str> = spec.primary_key.iter().map(String::as_str).collect();
    let update_clauses: Vec<String> = spec
        .columns
        .iter()
        .filter(|c| !pk_set.contains(c.name.as_str()))
        .map(|c| {
            let q = quote_pg_identifier(&c.name)?;
            Ok(format!("{q} = EXCLUDED.{q}"))
        })
        .collect::<SyncResult<Vec<_>>>()?;

    let conflict_action = if update_clauses.is_empty() {
        "DO NOTHING".to_owned()
    } else {
        format!("DO UPDATE SET {}", update_clauses.join(", "))
    };
    Ok(format!(
        "INSERT INTO {table_q} ({}) VALUES ({}) ON CONFLICT ({}) {conflict_action}",
        col_names.join(", "),
        placeholders.join(", "),
        pk_names.join(", "),
    ))
}

fn build_pg_select_row_for_update_sql(spec: &PgApplierTableSpec) -> SyncResult<String> {
    let table_q = quote_qualified_pg_table(&spec.target_schema, &spec.target_table)?;
    let col_names: Vec<String> = spec
        .columns
        .iter()
        .map(|c| quote_pg_identifier(&c.name))
        .collect::<SyncResult<Vec<_>>>()?;
    let where_clauses: Vec<String> = spec
        .primary_key
        .iter()
        .enumerate()
        .map(|(i, pk)| Ok(format!("{} = ${}", quote_pg_identifier(pk)?, i + 1)))
        .collect::<SyncResult<Vec<_>>>()?;
    Ok(format!(
        "SELECT {} FROM {table_q} WHERE {} FOR UPDATE",
        col_names.join(", "),
        where_clauses.join(" AND ")
    ))
}

async fn read_pg_row_for_update(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    spec: &PgApplierTableSpec,
    pk_values: &[SyncValue],
) -> SyncResult<Option<IndexMap<String, SyncValue>>> {
    let sql = build_pg_select_row_for_update_sql(spec)?;
    let pk_cols = spec.pk_column_specs()?;
    if pk_values.len() != pk_cols.len() {
        return Err(SyncError::DataConversionError(format!(
            "SELECT FOR UPDATE PK cardinality mismatch for {}.{}",
            spec.target_schema, spec.target_table
        )));
    }
    let params: Vec<PgParamValue> = pk_values
        .iter()
        .zip(pk_cols.iter())
        .map(|(v, col)| sync_value_to_pg_param(v, &col.udt_name))
        .collect::<SyncResult<Vec<_>>>()?;
    let refs: Vec<&(dyn ToSql + Sync)> = params.iter().map(|p| p as &(dyn ToSql + Sync)).collect();
    let row = run_pg(
        deadline,
        "lock target business row FOR UPDATE",
        tx.query_opt(&sql, &refs),
    )
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let mut out = IndexMap::with_capacity(spec.columns.len());
    for (idx, col) in spec.columns.iter().enumerate() {
        let val = decode_pg_cell(&row, idx, &col.udt_name)?;
        out.insert(col.name.clone(), val);
    }
    Ok(Some(out))
}

fn decode_pg_cell(row: &tokio_postgres::Row, idx: usize, udt_name: &str) -> SyncResult<SyncValue> {
    let map_err = |err: tokio_postgres::Error| {
        SyncError::DataConversionError(format!("decode PG column {idx} ({udt_name}): {err}"))
    };
    Ok(match udt_name {
        "bool" => row
            .try_get::<_, Option<bool>>(idx)
            .map_err(map_err)?
            .map(SyncValue::Bool)
            .unwrap_or(SyncValue::Null),
        "int2" => row
            .try_get::<_, Option<i16>>(idx)
            .map_err(map_err)?
            .map(|v| SyncValue::I64(i64::from(v)))
            .unwrap_or(SyncValue::Null),
        "int4" => row
            .try_get::<_, Option<i32>>(idx)
            .map_err(map_err)?
            .map(|v| SyncValue::I64(i64::from(v)))
            .unwrap_or(SyncValue::Null),
        "int8" => row
            .try_get::<_, Option<i64>>(idx)
            .map_err(map_err)?
            .map(SyncValue::I64)
            .unwrap_or(SyncValue::Null),
        "numeric" => row
            .try_get::<_, Option<Decimal>>(idx)
            .map_err(map_err)?
            .map(SyncValue::Decimal)
            .unwrap_or(SyncValue::Null),
        "float4" => row
            .try_get::<_, Option<f32>>(idx)
            .map_err(map_err)?
            .map(|v| SyncValue::F64(f64::from(v)))
            .unwrap_or(SyncValue::Null),
        "float8" => row
            .try_get::<_, Option<f64>>(idx)
            .map_err(map_err)?
            .map(SyncValue::F64)
            .unwrap_or(SyncValue::Null),
        "bytea" => row
            .try_get::<_, Option<Vec<u8>>>(idx)
            .map_err(map_err)?
            .map(SyncValue::Bytes)
            .unwrap_or(SyncValue::Null),
        "date" => row
            .try_get::<_, Option<NaiveDate>>(idx)
            .map_err(map_err)?
            .map(SyncValue::NaiveDate)
            .unwrap_or(SyncValue::Null),
        "timestamp" => row
            .try_get::<_, Option<NaiveDateTime>>(idx)
            .map_err(map_err)?
            .map(SyncValue::NaiveDateTime)
            .unwrap_or(SyncValue::Null),
        "timestamptz" => row
            .try_get::<_, Option<DateTime<Utc>>>(idx)
            .map_err(map_err)?
            .map(SyncValue::DateTime)
            .unwrap_or(SyncValue::Null),
        _ => row
            .try_get::<_, Option<String>>(idx)
            .map_err(map_err)?
            .map(SyncValue::String)
            .unwrap_or(SyncValue::Null),
    })
}

fn build_update_params(
    spec: &PgApplierTableSpec,
    change: &ChangeRow,
) -> SyncResult<Vec<PgParamValue>> {
    let pk_set: HashSet<&str> = spec.primary_key.iter().map(String::as_str).collect();
    let pk_cols = spec.pk_column_specs()?;
    let mut params = Vec::with_capacity(spec.columns.len());
    for col in &spec.columns {
        if pk_set.contains(col.name.as_str()) {
            continue;
        }
        let val = change.values.get(&col.name).unwrap_or(&SyncValue::Null);
        params.push(sync_value_to_pg_param(val, &col.udt_name)?);
    }
    for (v, col) in change.pk_values.iter().zip(pk_cols.iter()) {
        params.push(sync_value_to_pg_param(v, &col.udt_name)?);
    }
    Ok(params)
}

fn build_upsert_params(
    spec: &PgApplierTableSpec,
    change: &ChangeRow,
) -> SyncResult<Vec<PgParamValue>> {
    let pk_index: HashMap<&str, &SyncValue> = spec
        .primary_key
        .iter()
        .zip(change.pk_values.iter())
        .map(|(k, v)| (k.as_str(), v))
        .collect();
    let mut params = Vec::with_capacity(spec.columns.len());
    for col in &spec.columns {
        let val = change
            .values
            .get(&col.name)
            .or_else(|| pk_index.get(col.name.as_str()).copied())
            .unwrap_or(&SyncValue::Null);
        params.push(sync_value_to_pg_param(val, &col.udt_name)?);
    }
    Ok(params)
}

#[derive(Debug, Clone)]
enum PgParamValue {
    Bool(Option<bool>),
    I16(Option<i16>),
    I32(Option<i32>),
    I64(Option<i64>),
    F32(Option<f32>),
    F64(Option<f64>),
    Numeric(Option<Decimal>),
    Text(Option<String>),
    Bytes(Option<Vec<u8>>),
    Date(Option<NaiveDate>),
    Timestamp(Option<NaiveDateTime>),
    Timestamptz(Option<DateTime<Utc>>),
}

impl ToSql for PgParamValue {
    fn to_sql(
        &self,
        ty: &Type,
        out: &mut tokio_postgres::types::private::BytesMut,
    ) -> Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
        match self {
            Self::Bool(v) => v.to_sql(ty, out),
            Self::I16(v) => v.to_sql(ty, out),
            Self::I32(v) => v.to_sql(ty, out),
            Self::I64(v) => v.to_sql(ty, out),
            Self::F32(v) => v.to_sql(ty, out),
            Self::F64(v) => v.to_sql(ty, out),
            Self::Numeric(v) => v.to_sql(ty, out),
            Self::Text(v) => v.to_sql(ty, out),
            Self::Bytes(v) => v.to_sql(ty, out),
            Self::Date(v) => v.to_sql(ty, out),
            Self::Timestamp(v) => v.to_sql(ty, out),
            Self::Timestamptz(v) => v.to_sql(ty, out),
        }
    }

    fn accepts(ty: &Type) -> bool {
        matches!(
            *ty,
            Type::BOOL
                | Type::INT2
                | Type::INT4
                | Type::INT8
                | Type::FLOAT4
                | Type::FLOAT8
                | Type::NUMERIC
                | Type::TEXT
                | Type::VARCHAR
                | Type::BPCHAR
                | Type::BYTEA
                | Type::DATE
                | Type::TIMESTAMP
                | Type::TIMESTAMPTZ
        ) || ty.name() == "citext"
    }

    to_sql_checked!();
}

fn sync_value_to_pg_param(val: &SyncValue, udt_name: &str) -> SyncResult<PgParamValue> {
    let err = |msg: String| SyncError::DataConversionError(msg);
    Ok(match (udt_name, val) {
        ("bool", SyncValue::Null) => PgParamValue::Bool(None),
        ("bool", SyncValue::Bool(b)) => PgParamValue::Bool(Some(*b)),
        ("bool", SyncValue::I64(v)) => PgParamValue::Bool(Some(*v != 0)),
        ("bool", SyncValue::U64(v)) => PgParamValue::Bool(Some(*v != 0)),

        ("int2", SyncValue::Null) => PgParamValue::I16(None),
        ("int2", SyncValue::I64(v)) => PgParamValue::I16(Some(
            i16::try_from(*v).map_err(|_| err(format!("{v} out of SMALLINT range")))?,
        )),
        ("int2", SyncValue::U64(v)) => PgParamValue::I16(Some(
            i16::try_from(*v).map_err(|_| err(format!("{v} out of SMALLINT range")))?,
        )),

        ("int4", SyncValue::Null) => PgParamValue::I32(None),
        ("int4", SyncValue::I64(v)) => PgParamValue::I32(Some(
            i32::try_from(*v).map_err(|_| err(format!("{v} out of INTEGER range")))?,
        )),
        ("int4", SyncValue::U64(v)) => PgParamValue::I32(Some(
            i32::try_from(*v).map_err(|_| err(format!("{v} out of INTEGER range")))?,
        )),

        ("int8", SyncValue::Null) => PgParamValue::I64(None),
        ("int8", SyncValue::I64(v)) => PgParamValue::I64(Some(*v)),
        ("int8", SyncValue::U64(v)) => PgParamValue::I64(Some(
            i64::try_from(*v).map_err(|_| err(format!("{v} out of BIGINT range")))?,
        )),

        ("numeric", SyncValue::Null) => PgParamValue::Numeric(None),
        ("numeric", SyncValue::Decimal(d)) => PgParamValue::Numeric(Some(*d)),
        ("numeric", SyncValue::U64(v)) => PgParamValue::Numeric(Some(Decimal::from(*v))),
        ("numeric", SyncValue::I64(v)) => PgParamValue::Numeric(Some(Decimal::from(*v))),
        ("numeric", SyncValue::String(s)) => PgParamValue::Numeric(Some(
            s.parse::<Decimal>()
                .map_err(|e| err(format!("invalid DECIMAL {s:?}: {e}")))?,
        )),

        ("float4", SyncValue::Null) => PgParamValue::F32(None),
        ("float4", SyncValue::F64(f)) => PgParamValue::F32(Some(*f as f32)),

        ("float8", SyncValue::Null) => PgParamValue::F64(None),
        ("float8", SyncValue::F64(f)) => PgParamValue::F64(Some(*f)),

        ("bytea", SyncValue::Null) => PgParamValue::Bytes(None),
        ("bytea", SyncValue::Bytes(b)) => PgParamValue::Bytes(Some(b.clone())),
        ("bytea", SyncValue::String(s)) => PgParamValue::Bytes(Some(s.as_bytes().to_vec())),

        ("date", SyncValue::Null) => PgParamValue::Date(None),
        ("date", SyncValue::NaiveDate(d)) => PgParamValue::Date(Some(*d)),
        ("date", SyncValue::NaiveDateTime(dt)) => PgParamValue::Date(Some(dt.date())),

        ("timestamp", SyncValue::Null) => PgParamValue::Timestamp(None),
        ("timestamp", SyncValue::NaiveDateTime(dt)) => PgParamValue::Timestamp(Some(*dt)),
        ("timestamp", SyncValue::DateTime(dt)) => PgParamValue::Timestamp(Some(dt.naive_utc())),

        ("timestamptz", SyncValue::Null) => PgParamValue::Timestamptz(None),
        ("timestamptz", SyncValue::DateTime(dt)) => PgParamValue::Timestamptz(Some(*dt)),
        ("timestamptz", SyncValue::NaiveDateTime(dt)) => {
            PgParamValue::Timestamptz(Some(dt.and_utc()))
        }

        (_, SyncValue::Null) => PgParamValue::Text(None),
        (_, SyncValue::String(s)) => PgParamValue::Text(Some(s.clone())),
        (_, SyncValue::I64(v)) => PgParamValue::Text(Some(v.to_string())),
        (_, SyncValue::U64(v)) => PgParamValue::Text(Some(v.to_string())),
        (_, SyncValue::Decimal(d)) => PgParamValue::Text(Some(d.to_string())),
        (_, SyncValue::Bool(b)) => PgParamValue::Text(Some(b.to_string())),
        (_, other) => {
            return Err(err(format!(
                "unsupported SyncValue {other:?} for PostgreSQL column type {udt_name:?}"
            )));
        }
    })
}

fn default_row_tag_for_udt(udt: &str) -> RowTypeTag {
    match udt {
        "bool" => RowTypeTag::Bool,
        "int2" | "int4" | "int8" => RowTypeTag::I64,
        "numeric" => RowTypeTag::Decimal,
        "float4" | "float8" => RowTypeTag::F64,
        "bytea" => RowTypeTag::Bytes,
        "date" => RowTypeTag::Date,
        "timestamp" => RowTypeTag::DateTime,
        "timestamptz" => RowTypeTag::Timestamp,
        _ => RowTypeTag::Text,
    }
}

fn error_class_label(error: &SyncError) -> &'static str {
    match error {
        SyncError::ConfigurationError(_) => "ConfigurationError",
        SyncError::ConnectionError(_) => "ConnectionError",
        SyncError::AuthenticationError(_) => "AuthenticationError",
        SyncError::SchemaMismatch(_) => "SchemaMismatch",
        SyncError::DataConversionError(_) => "DataConversionError",
        SyncError::ConstraintViolation { .. } => "ConstraintViolation",
        SyncError::TransactionError { .. } => "TransactionError",
        SyncError::PayloadLimitExceeded(_) => "PayloadLimitExceeded",
        SyncError::PayloadVerificationFailed(_) => "PayloadVerificationFailed",
        SyncError::UnsupportedOperation(_) => "UnsupportedOperation",
        SyncError::LoopGuardViolation(_) => "LoopGuardViolation",
        SyncError::InvalidEventOrigin(_) => "InvalidEventOrigin",
        SyncError::ConflictDetected(_) => "ConflictDetected",
        SyncError::ConflictPending(_) => "ConflictPending",
        SyncError::LeaseLost(_) => "LeaseLost",
        SyncError::SerializationError(_) => "SerializationError",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::models::PkComponent;

    fn sample_spec(name: &str, deps: Vec<&str>) -> PgApplierTableSpec {
        PgApplierTableSpec {
            source_table: name.into(),
            target_schema: "mirror".into(),
            target_table: name.into(),
            primary_key: vec!["id".into()],
            columns: vec![
                PgApplierColumnSpec {
                    name: "id".into(),
                    udt_name: "int8".into(),
                    type_tag: RowTypeTag::I64,
                },
                PgApplierColumnSpec {
                    name: "label".into(),
                    udt_name: "text".into(),
                    type_tag: RowTypeTag::Text,
                },
            ],
            mapping_fingerprint: MappingFingerprint([0x11; 32]),
            depends_on: deps.into_iter().map(str::to_owned).collect(),
            deferrable_unique_constraints: vec![],
        }
    }

    #[test]
    fn peer_baseline_80b_roundtrip_and_ddl_contract() {
        let fp = MappingFingerprint([0xAB; 32]);
        let digest = [0xCD; 32];
        let encoded = encode_peer_baseline(4, 99, fp, digest);
        assert_eq!(encoded.len(), PEER_BASELINE_BYTES);
        let (g, v, dfp, dd) = decode_peer_baseline(&encoded).unwrap();
        assert_eq!((g, v, dfp, dd), (4, 99, fp, digest));
        assert!(decode_peer_baseline(&[0_u8; 79]).is_err());

        let ddl = sync_pg_row_state_ddl("mirror").unwrap();
        assert!(ddl.contains("octet_length(\"peer_baseline\") = 80"));
        assert!(
            ddl.contains("\"current_digest\" IS NULL OR octet_length(\"current_digest\") = 32")
        );
        assert!(ddl.contains("PRIMARY KEY (\"pipeline_id\", \"table_name\", \"key_payload\")"));
    }

    #[test]
    fn topological_sort_orders_parents_first_and_rejects_cycles() {
        let specs = vec![
            sample_spec("order_items", vec!["orders"]),
            sample_spec("orders", vec!["users"]),
            sample_spec("users", vec![]),
        ];
        assert_eq!(
            compute_topological_order(&specs).unwrap(),
            vec!["users", "orders", "order_items"]
        );

        let cyclic = vec![sample_spec("a", vec!["b"]), sample_spec("b", vec!["a"])];
        assert!(matches!(
            compute_topological_order(&cyclic),
            Err(SyncError::ConfigurationError(_))
        ));
    }

    #[test]
    fn parameterized_sql_builders_never_interpolate_user_values() {
        let spec = sample_spec("orders", vec![]);
        let upsert = build_pg_upsert_sql(&spec).unwrap();
        assert_eq!(
            upsert,
            "INSERT INTO \"mirror\".\"orders\" (\"id\", \"label\") VALUES ($1, $2) ON CONFLICT (\"id\") DO UPDATE SET \"label\" = EXCLUDED.\"label\""
        );
        let ins = build_pg_insert_sql(&spec).unwrap();
        assert_eq!(
            ins,
            "INSERT INTO \"mirror\".\"orders\" (\"id\", \"label\") VALUES ($1, $2)"
        );
        let upd = build_pg_update_sql(&spec).unwrap().unwrap();
        assert_eq!(
            upd,
            "UPDATE \"mirror\".\"orders\" SET \"label\" = $1 WHERE \"id\" = $2"
        );
        let del = build_pg_delete_sql(&spec).unwrap();
        assert_eq!(del, "DELETE FROM \"mirror\".\"orders\" WHERE \"id\" = $1");
        let pk_bytes = encode_target_pk_v1(&spec, &[SyncValue::I64(42)]).unwrap();
        assert_eq!(
            encode_pk_hex(&pk_bytes),
            encode_pk_hex(
                &crate::core::models::PkPayload::new(vec![PkComponent::I64(42)])
                    .encode()
                    .unwrap()
            )
        );

        let key = AuditKey::for_pipeline(&[0x55; 32], "pipe").unwrap();
        let (r1_pk, r1_id) =
            derive_conflict_identifiers(&key, "orders", &pk_bytes, "mysql", 5, 2, "pg", 9, 4, 1);
        let (r2_pk, r2_id) =
            derive_conflict_identifiers(&key, "orders", &pk_bytes, "pg", 9, 4, "mysql", 5, 2, 1);
        assert_eq!(r1_pk, r2_pk);
        assert_eq!(
            r1_id, r2_id,
            "conflict resolution_id must be direction-independent"
        );
    }
}
