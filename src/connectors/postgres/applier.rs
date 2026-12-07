//! PostgreSQL 18.7 idempotent target applier, transaction-local loop suppression,
//! FK-topological coalesced DML, bidirectional conflict detection/resolution/audit,
//! and `sync_pg_row_state` maintenance (`PLAN.md` §3.3, `SPEC.md` §§3.8, 8.1, 8.5).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use indexmap::IndexMap;
use rust_decimal::Decimal;
use sha2::{Digest, Sha256};
use tokio_postgres::Transaction;
use tokio_postgres::types::{IsNull, ToSql, Type, to_sql_checked};

use crate::core::conflict::{
    AuditKey, ClockEvidence, ConflictAuditRecord, ConflictAuditState, ConflictDetectType,
    ConflictPolicy, ConflictResolution, ConflictType, PeerImageEvidence, RowVersion,
};
use crate::core::errors::{SyncError, SyncResult};
use crate::core::metadata::MappingFingerprint;
use crate::core::models::{
    AckedEvents, ApplyBatch, ApplyContext, ApplyStats, BidirectionalApplyBatch,
    BidirectionalApplyContext, ChangeRow, CleanedEvents, CommittedEvents, EventChangeMapping,
    EventScope, LeaseEpoch, OpType, OutboxEvent, SourceGeneration, SyncValue, TargetWatermark,
};
use crate::core::row_payload::{RowColumnValue, RowPayload, RowPayloadLimits, RowTypeTag};
use crate::core::traits::TargetApplier;

use super::cleanup::PgEndpointIdentity;
use super::metadata::PgTableMetadata;
use super::pool::{PgPoolManager, run_pg};
use super::schema::{
    APPLIED_EVENTS_TABLE, CONFLICT_AUDIT_TABLE, DEAD_LETTER_TABLE, PIPELINE_STATE_TABLE,
    parse_u64_numeric, quote_pg_identifier, quote_qualified_pg_table,
};

/// Table maintaining per-key local version, content digest, and peer baseline evidence in PostgreSQL.
/// Schema & CHECK constraints match B-track `trigger.rs` identically.
pub const ROW_STATE_TABLE: &str = "sync_pg_row_state";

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
        )"
    ))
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
        Ok(Self {
            source_table,
            target_schema: meta.schema.schema_name.clone(),
            target_table: meta.schema.table_name.clone(),
            primary_key: meta.schema.primary_key.clone(),
            columns,
            mapping_fingerprint,
            depends_on,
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgApplyReceipt {
    context: ApplyContext,
    target_endpoint: PgEndpointIdentity,
    fence_seq: i64,
    high_watermark: u64,
    ackable_event_ids: Vec<u64>,
    held_conflict_event_ids: Vec<u64>,
    stats: ApplyStats,
    committed: Option<CommittedEvents>,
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
        })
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

    /// Ensures `{managed_schema}.sync_pg_row_state` exists before/alongside bidirectional writes.
    pub async fn ensure_row_state_table(&self) -> SyncResult<()> {
        let ddl = sync_pg_row_state_ddl(self.pool.managed_schema())?;
        let client = self.pool.get_client_with_reconnect().await?;
        run_pg(
            self.pool.query_timeout(),
            "ensure PostgreSQL sync_pg_row_state table",
            client.batch_execute(&ddl),
        )
        .await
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
        )
    }

    /// Executes an atomic fenced bidirectional apply batch (`PLAN.md` §3.3 steps 1–6) with
    /// causal evidence verification, `SPEC.md §3.8` conflict detection/resolution/audit,
    /// `sync_pg_row_state` baseline persistence, and loop suppression.
    pub async fn apply_bidirectional_fenced(
        &self,
        context: &BidirectionalApplyContext,
        batch: &BidirectionalApplyBatch,
        clock: Option<ClockEvidence>,
    ) -> SyncResult<PgApplyReceipt> {
        batch.validate_context(context)?;
        let apply_ctx = context.apply_context();
        if context.target_node_id() != self.target_node_id {
            return Err(SyncError::LeaseLost(format!(
                "bidirectional apply context target {:?} does not match applier target {:?}",
                context.target_node_id(),
                self.target_node_id
            )));
        }
        let target_gen = context.target_generation().ok_or_else(|| {
            SyncError::ConfigurationError(
                "bidirectional PG target apply requires local target_generation in BidirectionalApplyContext"
                    .into(),
            )
        })?;

        let schema = self.pool.managed_schema();
        let deadline = self.pool.query_timeout();
        let row_state_ddl = sync_pg_row_state_ddl(schema)?;
        let row_state_table = quote_qualified_pg_table(schema, ROW_STATE_TABLE)?;
        let audit_table = quote_qualified_pg_table(schema, CONFLICT_AUDIT_TABLE)?;

        let mut client = self.pool.get_client_with_reconnect().await?;
        let tx = run_pg(
            deadline,
            "begin PG bidirectional target apply transaction",
            client.transaction(),
        )
        .await?;

        // Ensure sync_pg_row_state exists cleanly.
        run_pg(
            deadline,
            "ensure PG sync_pg_row_state inside apply tx",
            tx.batch_execute(&row_state_ddl),
        )
        .await?;

        // 1. Lock and verify sync_pipeline_state (GAP-02).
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

        // 2. Re-verify every HMAC confirmed-absent proof against live transaction fence + assign xact ID + SET LOCAL.
        let fence_seq_u64 = u64::try_from(fence_seq).map_err(|_| {
            SyncError::LeaseLost("negative fence_seq in sync_pipeline_state".into())
        })?;
        for event in batch.batch.events() {
            context.verify_absent_proofs_against_fence(
                event,
                target_gen,
                apply_ctx.lease_epoch.0,
                fence_seq_u64,
            )?;
        }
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
            batch.batch.events(),
        )
        .await?;

        let mut stats = ApplyStats {
            applied_events: newly_applied.len() as u64,
            deduplicated_events: (batch.batch.events().len() - newly_applied.len()) as u64,
            upserted_rows: 0,
            deleted_rows: 0,
        };

        // Track events held out of ACK due to unresolved Pending / Repairing conflicts.
        let mut held_events: BTreeSet<u64> = BTreeSet::new();

        // Group contributing events per mapping key to run §3.8 evaluation deterministically.
        let mut events_by_id: HashMap<u64, &OutboxEvent> = HashMap::new();
        for ev in batch.batch.events() {
            events_by_id.insert(ev.event_id, ev);
        }

        // For duplicate batches (E_new is empty), check persisted audit records for non-converged states
        // so already-applied keys with Pending/Repairing conflicts STILL stay held out of ACK!
        if newly_applied.is_empty() {
            for mapping in batch.batch.changes() {
                let Some(audit_key) = self.audit_key.as_ref() else {
                    continue;
                };
                let encoded_pk = mapping.source_key.pk.encode()?;
                let redacted = audit_key.redact(&mapping.source_key.table_name, &encoded_pk);
                let pending_count: i64 = run_pg(
                    deadline,
                    "check unresolved audit records for deduplicated keys",
                    tx.query_one(
                        &format!(
                            "SELECT COUNT(*) FROM {audit_table}
                             WHERE \"pipeline_id\" = $1
                               AND \"table_name\" = $2
                               AND \"redacted_pk_id\" = $3
                               AND \"audit_state\" IN ('Pending', 'Repairing')"
                        ),
                        &[
                            &apply_ctx.scope.pipeline_id,
                            &mapping.source_key.table_name,
                            &redacted.as_bytes().as_slice(),
                        ],
                    ),
                )
                .await?
                .get(0);
                if pending_count > 0 {
                    held_events.extend(&mapping.source_event_ids);
                }
            }
        } else {
            let mut active_mappings: Vec<&EventChangeMapping> = batch
                .batch
                .changes()
                .iter()
                .filter(|m| m.has_new_event(&newly_applied))
                .collect();
            // Sort affected mappings deterministically by (table_name, encoded PK) before acquiring row locks.
            active_mappings.sort_by_key(|m| {
                (
                    m.source_key.table_name.clone(),
                    m.source_key.pk.encode().unwrap_or_default(),
                )
            });

            let mut resolved_writes: Vec<ResolvedWrite> = Vec::new();
            let mut row_state_updates: Vec<RowStateWrite> = Vec::new();
            let now = Utc::now();

            for mapping in active_mappings {
                let spec =
                    self.lookup_table_spec(&mapping.source_key.table_name, &mapping.change)?;
                let policy = batch.policies.get(&spec.source_table).ok_or_else(|| {
                    SyncError::ConfigurationError(format!(
                        "bidirectional batch missing conflict policy for table {:?}",
                        spec.source_table
                    ))
                })?;

                let decision = self
                    .evaluate_bidirectional_key_in_tx(
                        &tx,
                        deadline,
                        &row_state_table,
                        &audit_table,
                        apply_ctx,
                        target_gen,
                        context.origin_node_id(),
                        &self.target_node_id,
                        spec,
                        policy,
                        batch.policy_version,
                        mapping,
                        &events_by_id,
                        clock,
                        now,
                    )
                    .await?;

                if let Some(write) = decision.dml_write {
                    resolved_writes.push(write);
                }
                if let Some(rs_write) = decision.row_state_write {
                    row_state_updates.push(rs_write);
                }
                if decision.hold_for_repair_or_manual {
                    held_events.extend(&mapping.source_event_ids);
                }
            }

            // 5. Execute resolved writes in strict FK topological order (reverse DELETE, forward UPSERT).
            let (upserts, deletes) = self
                .execute_resolved_writes_in_tx(&tx, deadline, &resolved_writes)
                .await?;
            stats.upserted_rows = upserts;
            stats.deleted_rows = deletes;

            // 6a. Upsert sync_pg_row_state (sets current_digest = NULL, preserves local_version, updates peer_baseline + peer_row_payload).
            for rs in row_state_updates {
                upsert_pg_row_state_in_tx(&tx, deadline, &row_state_table, &rs).await?;
            }
        }

        // 6b. Advance event_id_high_watermark monotonically, NEVER advancing across a held
        // Pending / Repairing conflict event (so downstream watermark ACK remains safe).
        let min_held_eid = held_events.iter().next().copied();
        let ackable_prefix_max = batch
            .batch
            .events()
            .iter()
            .map(|e| e.event_id)
            .filter(|eid| !held_events.contains(eid))
            .filter(|eid| min_held_eid.is_none_or(|h| *eid < h))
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
        for ev in batch.batch.events() {
            if held_events.contains(&ev.event_id) {
                held.push(ev.event_id);
            } else {
                ackable.push(ev.event_id);
            }
        }
        let committed = if held.is_empty() {
            Some(CommittedEvents::from_committed_bidirectional_batch(
                context, batch, stats,
            )?)
        } else {
            None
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
        )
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
                let _ = run_pg(
                    deadline,
                    "lock target business row FOR UPDATE before DELETE",
                    tx.query_opt(&exists_sql, &refs),
                )
                .await?;

                set_row_dml_guards_in_tx(tx, deadline, &relation_oid, "DELETE", &old_pk_hex, "")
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
                deleted_rows = deleted_rows.saturating_add(count);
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
        row_state_table: &str,
        audit_table: &str,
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
        let encoded_pk = mapping.source_key.pk.encode()?;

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

        // Find latest contributing event carrying causal evidence for this exact key.
        let latest_ev_id = *mapping.source_event_ids.iter().max().ok_or_else(|| {
            SyncError::ConflictPending("mapping has no contributing event id".into())
        })?;
        let latest_ev = events_by_id.get(&latest_ev_id).copied().ok_or_else(|| {
            SyncError::ConflictPending("missing OutboxEvent for bidirectional mapping".into())
        })?;
        let causality = latest_ev.causality.as_ref().ok_or_else(|| {
            SyncError::ConflictPending("bidirectional event lacks causality metadata".into())
        })?;
        let key_evidence = causality
            .keys
            .iter()
            .find(|k| k.key == mapping.source_key.pk)
            .ok_or_else(|| {
                SyncError::ConflictPending(
                    "bidirectional event lacks KeyVersionEvidence for affected key".into(),
                )
            })?;
        let peer_base_ver = key_evidence
            .baseline
            .get(target_node_id)
            .copied()
            .ok_or_else(|| {
                SyncError::ConflictPending("event baseline lacks local target version".into())
            })?;
        let peer_img = key_evidence
            .peer_image
            .as_ref()
            .ok_or_else(|| SyncError::ConflictPending("event lacks peer_image evidence".into()))?;

        // Determine incoming target peer_baseline + peer_row_payload to store if applied.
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
            key_evidence.new_version,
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
        let live_local_version_u64 = local_version_opt
            .map(|v| u64::try_from(v.max(0)).unwrap_or(0))
            .unwrap_or(0);

        // Detect concurrent local PG divergence:
        // Case A: event carried (0, 0) confirmed-absent baseline, yet PG live row DOES exist (local insert)!
        // Case B: sync_pg_row_state has local_version > event's peer_base_ver.version under same target_gen!
        // Case C: sync_pg_row_state has local_gen != peer_base_ver.generation (when local_version > 0).
        let diverged = if peer_base_ver.generation == 0 {
            live_row.is_some() || live_local_version_u64 > 0
        } else {
            match local_gen_opt {
                Some(lg) if lg != peer_base_ver.generation => live_local_version_u64 > 0,
                Some(_) => live_local_version_u64 > peer_base_ver.version,
                None => live_row.is_some(),
            }
        };

        if !diverged {
            return Ok(KeyDecision {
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
                hold_for_repair_or_manual: false,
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

        let is_pk_move = mapping.source_event_ids.iter().any(|eid| {
            events_by_id
                .get(eid)
                .is_some_and(|e| e.op_type == OpType::Update && e.old_pk != e.new_pk)
        });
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

        // Check `UseChangedData` disjoint-column merge or identical convergence!
        let mut resolution = None;
        if same_result && conflict_type != ConflictType::DeleteModify && !is_pk_move {
            resolution = Some(ConflictResolution::Merge);
        } else if policy.detect_type == ConflictDetectType::UseChangedData
            && conflict_type == ConflictType::ConcurrentUpdate
            && let Some(ref live_vals) = live_row
            && let Some(ref peer_baseline_row) = peer_img.row
        {
            let disjoint = can_merge_disjoint_changed_columns(
                spec,
                &causality.changed_columns,
                peer_baseline_row,
                live_vals,
                &mapping.change,
            )?;
            if disjoint {
                resolution = Some(ConflictResolution::Merge);
            }
        }

        let resolution = match resolution {
            Some(res) => res,
            None => policy.resolve(
                [
                    (origin_node_id, Some(latest_ev.created_at)),
                    (target_node_id, None),
                ],
                clock,
            ),
        };

        let (redacted_pk_id, resolution_id) = derive_conflict_identifiers(
            self.audit_key.as_ref(),
            &apply_ctx.scope.pipeline_id,
            &spec.source_table,
            &encoded_pk,
            apply_ctx.scope.source_generation,
            key_evidence.new_version,
            target_gen,
            live_local_version_u64,
            policy_version,
        );

        let mut candidates = BTreeMap::new();
        candidates.insert(
            origin_node_id.to_owned(),
            RowVersion {
                generation: apply_ctx.scope.source_generation,
                version: key_evidence.new_version,
            },
        );
        candidates.insert(
            target_node_id.to_owned(),
            RowVersion {
                generation: target_gen,
                version: live_local_version_u64,
            },
        );

        match &resolution {
            ConflictResolution::Merge => {
                let merged_change = match (&mapping.change.op_type, &live_row) {
                    (OpType::Delete, None) => None,
                    (OpType::Insert | OpType::Update, Some(live_vals))
                        if policy.detect_type == ConflictDetectType::UseChangedData
                            && !same_result =>
                    {
                        Some(build_merged_change_row(
                            spec,
                            &causality.changed_columns,
                            live_vals,
                            &mapping.change,
                        ))
                    }
                    _ => Some(mapping.change.clone()),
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
                    resolution: resolution.clone(),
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
                    key_evidence.new_version,
                    target_node_id,
                    target_gen,
                    live_local_version_u64,
                )
                .await?;

                let row_state_write = merged_change.as_ref().map(|_| RowStateWrite {
                    pipeline_id: apply_ctx.scope.pipeline_id.clone(),
                    table_name: spec.source_table.clone(),
                    key_payload: encoded_pk.clone(),
                    source_generation: target_gen,
                    peer_baseline: next_peer_baseline.to_vec(),
                    peer_row_payload: next_peer_row_bytes.clone(),
                });
                Ok(KeyDecision {
                    dml_write: merged_change.map(|change| ResolvedWrite {
                        source_table: spec.source_table.clone(),
                        encoded_pk,
                        change,
                    }),
                    row_state_write,
                    hold_for_repair_or_manual: false,
                })
            }
            ConflictResolution::NodeWins { node_id } if node_id == origin_node_id => {
                // Winning node is inbound source -> overwrite PG target and advance baseline to source winner.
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
                    key_evidence.new_version,
                    target_node_id,
                    target_gen,
                    live_local_version_u64,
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
                    hold_for_repair_or_manual: false,
                })
            }
            ConflictResolution::NodeWins { node_id } => {
                // Winning node is local target (`PG`): preserve PG live row (do not overwrite!),
                // record `Repairing` in unified `sync_conflict_audit`, and hold ACK until peer is repaired.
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
                    key_evidence.new_version,
                    target_node_id,
                    target_gen,
                    live_local_version_u64,
                )
                .await?;
                Ok(KeyDecision {
                    dml_write: None,
                    row_state_write: None,
                    hold_for_repair_or_manual: true,
                })
            }
            ConflictResolution::PendingManual => {
                // Unresolved manual decision: persist `Pending` in unified audit, leave business table untouched,
                // and hold source events OUT of ACKable receipts.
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
                    key_evidence.new_version,
                    target_node_id,
                    target_gen,
                    live_local_version_u64,
                )
                .await?;
                Ok(KeyDecision {
                    dml_write: None,
                    row_state_write: None,
                    hold_for_repair_or_manual: true,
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
        context: &ApplyContext,
        acked: &AckedEvents,
    ) -> SyncResult<CleanedEvents> {
        if acked.context() != context {
            return Err(SyncError::LeaseLost(
                "acked events scope/epoch does not match PG target purge context".into(),
            ));
        }
        let schema = self.pool.managed_schema();
        let applied_table = quote_qualified_pg_table(schema, APPLIED_EVENTS_TABLE)?;
        let deadline = self.pool.query_timeout();
        let mut client = self.pool.get_client_with_reconnect().await?;
        let tx = run_pg(deadline, "begin PG purge_applied", client.transaction()).await?;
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
        if !acked.event_ids().is_empty() {
            let gen_dec = Decimal::from(context.scope.source_generation);
            let ids: Vec<Decimal> = acked
                .event_ids()
                .iter()
                .copied()
                .map(Decimal::from)
                .collect();
            run_pg(
                deadline,
                "delete ACKed events from sync_applied_events",
                tx.execute(
                    &format!(
                        "DELETE FROM {applied_table}
                         WHERE \"pipeline_id\" = $1
                           AND \"source_node_id\" = $2
                           AND \"source_generation\" = $3
                           AND \"event_id\" = ANY($4)"
                    ),
                    &[
                        &context.scope.pipeline_id,
                        &context.scope.source_node_id,
                        &gen_dec,
                        &ids,
                    ],
                ),
            )
            .await?;
        }
        run_pg(deadline, "commit PG purge_applied", tx.commit()).await?;
        Ok(CleanedEvents::from_committed_cleanup(acked))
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
            \"audit_state\" = EXCLUDED.\"audit_state\",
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
fn derive_conflict_identifiers(
    audit_key: Option<&AuditKey>,
    pipeline_id: &str,
    table_name: &str,
    encoded_pk: &[u8],
    src_gen: u64,
    src_ver: u64,
    target_gen: u64,
    target_ver: u64,
    policy_version: u64,
) -> (crate::core::conflict::AuditKeyId, [u8; 32]) {
    let mut canonical_decision = Vec::new();
    canonical_decision.extend_from_slice(&(table_name.len() as u64).to_be_bytes());
    canonical_decision.extend_from_slice(table_name.as_bytes());
    canonical_decision.extend_from_slice(&(encoded_pk.len() as u64).to_be_bytes());
    canonical_decision.extend_from_slice(encoded_pk);
    canonical_decision.extend_from_slice(&src_gen.to_be_bytes());
    canonical_decision.extend_from_slice(&src_ver.to_be_bytes());
    canonical_decision.extend_from_slice(&target_gen.to_be_bytes());
    canonical_decision.extend_from_slice(&target_ver.to_be_bytes());
    canonical_decision.extend_from_slice(&policy_version.to_be_bytes());

    if let Some(key) = audit_key {
        (
            key.redact(table_name, encoded_pk),
            key.resolution_id(&canonical_decision),
        )
    } else {
        let mut h_pk = Sha256::new();
        h_pk.update(b"bifrost/fallback-redacted-pk/v1");
        h_pk.update(pipeline_id.as_bytes());
        h_pk.update(table_name.as_bytes());
        h_pk.update(encoded_pk);
        let pk_hash: [u8; 32] = h_pk.finalize().into();

        let fallback_key = AuditKey::for_pipeline(&pk_hash, pipeline_id)
            .expect("pipeline_id is validated non-empty");
        let redacted = fallback_key.redact(table_name, encoded_pk);
        let res_id = fallback_key.resolution_id(&canonical_decision);
        (redacted, res_id)
    }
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

fn can_merge_disjoint_changed_columns(
    spec: &PgApplierTableSpec,
    changed_cols: &[u16],
    peer_baseline: &RowPayload,
    live_vals: &IndexMap<String, SyncValue>,
    change: &ChangeRow,
) -> SyncResult<bool> {
    if peer_baseline.columns().len() != spec.columns.len() {
        return Ok(false);
    }
    let changed_set: HashSet<u16> = changed_cols.iter().copied().collect();
    for (idx, col_spec) in spec.columns.iter().enumerate() {
        let idx_u16 = u16::try_from(idx).unwrap_or(u16::MAX);
        if !changed_set.contains(&idx_u16) {
            continue;
        }
        // Source modified column `idx`: merge cleanly ONLY if either:
        //  a) live PG value matches `change.values` (convergent identical write), OR
        //  b) live PG value STILL equals the baseline column bytes (PG did NOT concurrently modify this column!).
        let live_v = live_vals.get(&col_spec.name).unwrap_or(&SyncValue::Null);
        let src_new_v = change
            .values
            .get(&col_spec.name)
            .unwrap_or(&SyncValue::Null);
        if live_v == src_new_v {
            continue;
        }
        let baseline_col = &peer_baseline.columns()[idx];
        let baseline_matches_live = row_column_equals_sync_value(baseline_col, col_spec, live_v)?;
        if !baseline_matches_live {
            return Ok(false);
        }
    }
    Ok(true)
}

fn build_merged_change_row(
    spec: &PgApplierTableSpec,
    changed_cols: &[u16],
    live_vals: &IndexMap<String, SyncValue>,
    source_change: &ChangeRow,
) -> ChangeRow {
    let changed_set: HashSet<u16> = changed_cols.iter().copied().collect();
    let mut merged = IndexMap::new();
    for (idx, col_spec) in spec.columns.iter().enumerate() {
        let idx_u16 = u16::try_from(idx).unwrap_or(u16::MAX);
        let val = if changed_set.contains(&idx_u16) {
            source_change
                .values
                .get(&col_spec.name)
                .cloned()
                .unwrap_or(SyncValue::Null)
        } else {
            live_vals
                .get(&col_spec.name)
                .cloned()
                .unwrap_or(SyncValue::Null)
        };
        merged.insert(col_spec.name.clone(), val);
    }
    ChangeRow {
        table_name: source_change.table_name.clone(),
        op_type: OpType::Update,
        pk_values: source_change.pk_values.clone(),
        values: merged,
    }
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
    }
}
