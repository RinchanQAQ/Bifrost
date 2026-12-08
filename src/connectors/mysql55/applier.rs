//! MySQL 5.5 bidirectional & one-way target applier (PLAN §3.5, SPEC §3.4, §3.7, §3.8, §7.6, §8.1.1, §11).
//!
//! Responsibilities:
//! - Single InnoDB transaction fenced by `SELECT ... FOR UPDATE` on `sync_pipeline_state` (GAP-02);
//! - Origin verification + `@bifrost_applying = 1` & trusted origin context per business DML,
//!   followed by explicit reset (`@bifrost_applying = 0` + clear context) and verification,
//!   evicting the connection on any reset/rollback/commit uncertainty;
//! - Exact event deduplication via `sync_applied_events` with GAP-03 intersection filtering
//!   (no `INSERT IGNORE`, no `REPLACE`, no secondary-unique `ON DUPLICATE KEY UPDATE`);
//! - Conflict detection, symmetric resolution, and durable handoff progress (`ack_ready = 0`
//!   until both-side repair and unified PG `sync_conflict_audit` complete);
//! - Foreign-key topological ordering (reverse-order DELETEs before forward-order UPDATE/INSERT)
//!   with exact primary-key locking and `Rows matched == 1` / `affected_rows == 1` checks;
//! - Monotonic `event_id_high_watermark` advancement;
//! - Unforgeable `pub(crate)` receipts for `ack_ready = 1` completion (aligned with B-track `PgAcker`)
//!   and GAP-04 fenced cleanup (aligned with A-track `ff18477` `cleanup.rs`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use mysql_async::{Conn, Params, Row, Value, prelude::Queryable};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};

use crate::core::conflict::{
    AbsentProofExpectation, AuditKey, ClockEvidence, ConflictAuditRecord, ConflictAuditState,
    ConflictDetectType, ConflictPolicy, ConflictResolution, ConflictResolveType, ConflictType,
    GuardedTxnIdentity, PeerImageEvidence, RowVersion, TargetFence,
};
use crate::core::errors::{ConstraintKind, SyncError, SyncResult, TransactionKind};
use crate::core::metadata::{ReferentialAction, TableSchema};
use crate::core::models::{
    AckedEvents, ApplyBatch, ApplyContext, ApplyStats, BidirectionalApplyBatch,
    BidirectionalApplyContext, ChangeRow, CleanedEvents, CommittedEvents, EventChangeMapping,
    EventScope, LeaseEpoch, OpType, OutboxEvent, PkPayload, TargetWatermark,
};
use crate::core::row_payload::{RowColumn, RowPayload, RowPayloadLimits};
use crate::core::traits::{DdlDialect, TargetApplier};

use super::apply_guard::{
    ApplyStatement, GuardFault, GuardedTargetMapping, GuardedWrite, ResolvedExternalColumns,
    RowExpectation, SET_CONTEXT, build_non_key_columns_from_row_payload,
    build_non_key_columns_from_sync_values, guarded_dml, guarded_statement_on, has_active_applying,
    read_context,
};
use super::dialect::MySql55Dialect;
use super::reader::row_key_predicate;
use super::target_schema::{
    APPLIED_EVENTS_TABLE, CONFLICT_HANDOFF_TABLE, ConflictHandoffRecord, DEAD_LETTER_TABLE,
    MySql55TargetSchemaManager, MySqlPipelineStateRow, TARGET_PIPELINE_STATE_TABLE,
    TARGET_ROW_VERSIONS_TABLE, TargetRowVersionRecord, read_pipeline_state_on_conn,
    take_bool_tinyint, take_bytes, take_bytes32, take_i64, take_opt_bytes, take_opt_string,
    take_string, take_u64, verify_innodb_table_on_conn,
};
use super::{MySql55Connector, run};

const HANDOFF_STATE_PENDING_MANUAL: &str = "PENDING_MANUAL";
const HANDOFF_STATE_REPAIRING: &str = "REPAIRING";
const HANDOFF_STATE_AWAITING_AUDIT: &str = "AWAITING_AUDIT";
const HANDOFF_STATE_CONVERGED: &str = "CONVERGED";

/// Fault-injection hooks for fail-closed applier verification in tests.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplierFault {
    FailBeforeReset,
    CorruptResetVerify,
    UncertainCommit,
    FailAfterBusinessDmlBeforeCommit,
}

/// Verified mapping specification for one target table handled by [`MySql55TargetApplier`].
#[derive(Debug, Clone)]
pub struct MySqlTargetTableSpec {
    pub source_table: String,
    pub mapping: GuardedTargetMapping,
    /// Target column names in the exact column order of `RowPayload` (must cover all PK columns).
    pub mapped_columns: Vec<String>,
    /// Source table names that this table references via foreign keys (parent tables).
    pub parent_source_tables: Vec<String>,
}

impl MySqlTargetTableSpec {
    pub fn new(
        mapping: GuardedTargetMapping,
        mapped_columns: Vec<String>,
        parent_source_tables: Vec<String>,
    ) -> SyncResult<Self> {
        let target = mapping.target();
        // Reject forbidden cascading FK actions (SPEC §7.4, §11).
        for fk in &target.foreign_keys {
            for action in [fk.on_delete, fk.on_update] {
                if !matches!(
                    action,
                    ReferentialAction::Restrict | ReferentialAction::NoAction
                ) {
                    return Err(SyncError::UnsupportedOperation(format!(
                        "target table `{}`.`{}` has forbidden foreign key action {action:?} on constraint `{}`",
                        target.schema_name, target.table_name, fk.name
                    )));
                }
            }
        }
        if mapped_columns.is_empty() {
            return Err(SyncError::ConfigurationError(format!(
                "mapped_columns cannot be empty for source table `{}`",
                mapping.source_table()
            )));
        }
        let mut seen = BTreeSet::new();
        for col in &mapped_columns {
            if !seen.insert(col.as_str()) {
                return Err(SyncError::ConfigurationError(format!(
                    "duplicate mapped column {col:?} in table spec `{}`",
                    mapping.source_table()
                )));
            }
            if !target.columns.iter().any(|c| &c.name == col) {
                return Err(SyncError::SchemaMismatch(format!(
                    "mapped column {col:?} missing from target `{}`.`{}`",
                    target.schema_name, target.table_name
                )));
            }
        }
        for pk in &target.primary_key {
            if !seen.contains(pk.as_str()) {
                return Err(SyncError::ConfigurationError(format!(
                    "primary key column {pk:?} missing from mapped_columns of `{}`",
                    mapping.source_table()
                )));
            }
        }
        Ok(Self {
            source_table: mapping.source_table().to_owned(),
            mapping,
            mapped_columns,
            parent_source_tables,
        })
    }
}

/// Computes deterministic parent-before-child topological order across configured tables.
/// Cyclic dependencies fail closed because MySQL 5.5 does not support deferred constraints (SPEC §11).
pub fn compute_topological_order(tables: &[MySqlTargetTableSpec]) -> SyncResult<Vec<String>> {
    let known: BTreeSet<&str> = tables.iter().map(|t| t.source_table.as_str()).collect();
    if known.len() != tables.len() {
        return Err(SyncError::ConfigurationError(
            "duplicate source_table in MySql55TargetApplier table specifications".into(),
        ));
    }
    let mut adj: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
    for t in tables {
        adj.entry(t.source_table.as_str()).or_default();
        indegree.entry(t.source_table.as_str()).or_insert(0);
    }
    for t in tables {
        let child = t.source_table.as_str();
        for parent in &t.parent_source_tables {
            let parent = parent.as_str();
            if parent == child {
                return Err(SyncError::UnsupportedOperation(format!(
                    "self-referential foreign key cycle on `{child}` is unsupported on MySQL 5.5 target"
                )));
            }
            if !known.contains(parent) {
                return Err(SyncError::ConfigurationError(format!(
                    "table `{child}` declares unknown parent table `{parent}`"
                )));
            }
            if adj.entry(parent).or_default().insert(child) {
                *indegree.entry(child).or_insert(0) += 1;
            }
        }
    }
    let mut ready: BTreeSet<&str> = indegree
        .iter()
        .filter_map(|(&node, &deg)| (deg == 0).then_some(node))
        .collect();
    let mut order = Vec::with_capacity(tables.len());
    while let Some(&node) = ready.iter().next() {
        ready.remove(node);
        order.push(node.to_owned());
        if let Some(children) = adj.get(node) {
            for &child in children {
                let deg = indegree.get_mut(child).expect("child in indegree");
                *deg -= 1;
                if *deg == 0 {
                    ready.insert(child);
                }
            }
        }
    }
    if order.len() != tables.len() {
        return Err(SyncError::UnsupportedOperation(
            "foreign-key cycle detected across MySQL 5.5 target tables".into(),
        ));
    }
    Ok(order)
}

/// Unforgeable receipt proving that every listed event is durably committed in MySQL 5.5 with
/// `sync_applied_events.ack_ready = 1` under the active `sync_pipeline_state` InnoDB fence.
///
/// Aligned with B-track `PgAcker::ack_events` which verifies `ack_ready = 1` under the same fence.
#[derive(Debug, Clone)]
pub struct MySqlAckReadyReceipt {
    context: ApplyContext,
    target_node_id: String,
    holder_id: String,
    fence: TargetFence,
    txn: GuardedTxnIdentity,
    ack_ready_event_ids: Vec<u64>,
    committed: CommittedEvents,
}

impl MySqlAckReadyReceipt {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_committed_tx(
        context: ApplyContext,
        target_node_id: String,
        holder_id: String,
        fence: TargetFence,
        txn: GuardedTxnIdentity,
        ack_ready_event_ids: Vec<u64>,
        stats: ApplyStats,
    ) -> SyncResult<Self> {
        if target_node_id.trim().is_empty()
            || holder_id.trim().is_empty()
            || fence.generation == 0
            || fence.lease_epoch == 0
            || fence.fence_seq == 0
            || ack_ready_event_ids.is_empty()
        {
            return Err(SyncError::LeaseLost(
                "MySQL ack-ready receipt requires active fence and non-empty ack_ready events"
                    .into(),
            ));
        }
        let committed = CommittedEvents::from_verified_ack_ready(
            context.clone(),
            ack_ready_event_ids.clone(),
            stats,
            Some(txn.clone()),
        )?;
        Ok(Self {
            context,
            target_node_id,
            holder_id,
            fence,
            txn,
            ack_ready_event_ids,
            committed,
        })
    }

    pub fn context(&self) -> &ApplyContext {
        &self.context
    }

    pub fn target_node_id(&self) -> &str {
        &self.target_node_id
    }

    pub fn holder_id(&self) -> &str {
        &self.holder_id
    }

    pub fn fence(&self) -> TargetFence {
        self.fence
    }

    pub fn txn(&self) -> &GuardedTxnIdentity {
        &self.txn
    }

    pub fn ack_ready_event_ids(&self) -> &[u64] {
        &self.ack_ready_event_ids
    }

    pub fn committed_events(&self) -> &CommittedEvents {
        &self.committed
    }
}

/// Complete outcome of one fenced MySQL target batch application.
#[derive(Debug, Clone)]
pub struct MySqlApplyOutcome {
    /// Present only when at least one event in the batch reached `ack_ready = 1`.
    pub ack_ready_receipt: Option<MySqlAckReadyReceipt>,
    /// Events whose `ack_ready` remains `0` pending peer repair, manual decision, or PG audit.
    pub pending_handoffs: Vec<ConflictHandoffRecord>,
    /// Event IDs newly inserted into `sync_applied_events` in this transaction (`E_new`).
    pub newly_applied_event_ids: Vec<u64>,
    /// Event IDs that already existed in `sync_applied_events` prior to this transaction.
    pub deduplicated_event_ids: Vec<u64>,
    pub stats: ApplyStats,
}

/// Unforgeable receipt returned by [`MySql55TargetApplier::purge_applied_events`] strictly after
/// committing a fenced InnoDB cleanup transaction (GAP-04).
///
/// Its fields are isomorphic with A-track `ff18477` `MySqlEndpointIdentity` and
/// `PgTargetCleanupReceipt::from_committed_mysql_target_tx`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MySqlTargetCleanupReceipt {
    context: ApplyContext,
    server_id: u64,
    host: String,
    port: u16,
    database_name: String,
    managed_schema: String,
    node_id: String,
    target_fence_seq: i64,
    deleted_applied_rows: u64,
    cleaned_event_ids: Vec<u64>,
    cleaned: CleanedEvents,
}

impl MySqlTargetCleanupReceipt {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_committed_tx(
        acked: &AckedEvents,
        server_id: u64,
        host: String,
        port: u16,
        database_name: String,
        managed_schema: String,
        node_id: String,
        target_fence_seq: i64,
        deleted_applied_rows: u64,
    ) -> SyncResult<Self> {
        if host.trim().is_empty()
            || port == 0
            || database_name.trim().is_empty()
            || managed_schema.trim().is_empty()
            || node_id.trim().is_empty()
            || target_fence_seq <= 0
        {
            return Err(SyncError::LeaseLost(
                "invalid MySQL endpoint identity or fence_seq for cleanup receipt".into(),
            ));
        }
        Ok(Self {
            context: acked.context().clone(),
            server_id,
            host,
            port,
            database_name,
            managed_schema,
            node_id,
            target_fence_seq,
            deleted_applied_rows,
            cleaned_event_ids: acked.event_ids().to_vec(),
            cleaned: CleanedEvents::from_committed_cleanup(acked),
        })
    }

    pub fn context(&self) -> &ApplyContext {
        &self.context
    }

    pub fn server_id(&self) -> u64 {
        self.server_id
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn database_name(&self) -> &str {
        &self.database_name
    }

    pub fn managed_schema(&self) -> &str {
        &self.managed_schema
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    pub fn target_fence_seq(&self) -> i64 {
        self.target_fence_seq
    }

    pub fn deleted_applied_rows(&self) -> u64 {
        self.deleted_applied_rows
    }

    pub fn cleaned_event_ids(&self) -> &[u64] {
        &self.cleaned_event_ids
    }

    pub fn cleaned(&self) -> &CleanedEvents {
        &self.cleaned
    }
}

/// Optional per-batch inputs for bidirectional target application.
#[derive(Debug, Clone, Default)]
pub struct BidirectionalApplyOptions {
    /// Pre-verified external column byte buffers keyed by `event_id`.
    pub external_columns: BTreeMap<u64, ResolvedExternalColumns>,
    /// Verified cross-node clock evidence for `newer_wins` / `use_timestamp` policies.
    pub clock_evidence: Option<ClockEvidence>,
    /// Optional explicit MySQL packet ceiling override (defaults to live session/global limit).
    pub max_allowed_packet_override: Option<u64>,
}

/// MySQL 5.5 target applier for both bidirectional (`PG -> MySQL`) and one-way paths.
#[derive(Debug, Clone)]
pub struct MySql55TargetApplier {
    connector: MySql55Connector,
    managed_schema: String,
    target_node_id: String,
    holder_id: String,
    tables: BTreeMap<String, MySqlTargetTableSpec>,
    topo_order: Vec<String>,
    topo_rank: BTreeMap<String, usize>,
}

impl MySql55TargetApplier {
    pub fn new(
        connector: MySql55Connector,
        managed_schema: impl Into<String>,
        target_node_id: impl Into<String>,
        holder_id: impl Into<String>,
        table_specs: Vec<MySqlTargetTableSpec>,
    ) -> SyncResult<Self> {
        let managed_schema = managed_schema.into();
        let target_node_id = target_node_id.into();
        let holder_id = holder_id.into();
        MySql55Dialect.quote_identifier(&managed_schema)?;
        if target_node_id.trim().is_empty() || holder_id.trim().is_empty() {
            return Err(SyncError::ConfigurationError(
                "MySql55TargetApplier requires non-empty target_node_id and holder_id".into(),
            ));
        }
        if table_specs.is_empty() {
            return Err(SyncError::ConfigurationError(
                "MySql55TargetApplier requires at least one verified table mapping".into(),
            ));
        }
        let topo_order = compute_topological_order(&table_specs)?;
        let topo_rank = topo_order
            .iter()
            .enumerate()
            .map(|(i, name)| (name.clone(), i))
            .collect();
        let mut tables = BTreeMap::new();
        for spec in table_specs {
            tables.insert(spec.source_table.clone(), spec);
        }
        Ok(Self {
            connector,
            managed_schema,
            target_node_id,
            holder_id,
            tables,
            topo_order,
            topo_rank,
        })
    }

    pub fn managed_schema(&self) -> &str {
        &self.managed_schema
    }

    pub fn target_node_id(&self) -> &str {
        &self.target_node_id
    }

    pub fn holder_id(&self) -> &str {
        &self.holder_id
    }

    pub fn topological_order(&self) -> &[String] {
        &self.topo_order
    }

    pub fn schema_manager(&self) -> SyncResult<MySql55TargetSchemaManager> {
        MySql55TargetSchemaManager::new(self.connector.clone(), self.managed_schema.clone())
    }

    /// Applies one bidirectional batch inside a single fenced InnoDB transaction, returning the
    /// detailed outcome (unforgeable `ack_ready = 1` receipt + any `ack_ready = 0` pending handoffs).
    pub async fn apply_bidirectional_batch_detailed(
        &self,
        context: &BidirectionalApplyContext,
        batch: &BidirectionalApplyBatch,
        options: &BidirectionalApplyOptions,
    ) -> SyncResult<MySqlApplyOutcome> {
        self.apply_bidirectional_batch_inner(context, batch, options, None)
            .await
    }

    #[doc(hidden)]
    pub async fn apply_bidirectional_batch_with_fault(
        &self,
        context: &BidirectionalApplyContext,
        batch: &BidirectionalApplyBatch,
        options: &BidirectionalApplyOptions,
        fault: Option<ApplierFault>,
    ) -> SyncResult<MySqlApplyOutcome> {
        self.apply_bidirectional_batch_inner(context, batch, options, fault)
            .await
    }

    async fn apply_bidirectional_batch_inner(
        &self,
        context: &BidirectionalApplyContext,
        batch: &BidirectionalApplyBatch,
        options: &BidirectionalApplyOptions,
        fault: Option<ApplierFault>,
    ) -> SyncResult<MySqlApplyOutcome> {
        // 0. Pre-transaction contract & origin validation (fail closed before opening tx).
        if context.target_node_id() != self.target_node_id {
            return Err(SyncError::ConfigurationError(format!(
                "context target_node_id {:?} does not match applier target_node_id {:?}",
                context.target_node_id(),
                self.target_node_id
            )));
        }
        let Some(proof_key) = context.absent_proof_key() else {
            return Err(SyncError::ConflictPending(
                "bidirectional MySQL apply requires configured pipeline AuditKey".into(),
            ));
        };
        let Some(target_generation) = context.target_generation() else {
            return Err(SyncError::ConflictPending(
                "bidirectional MySQL apply requires configured target_generation".into(),
            ));
        };
        let apply_ctx = context.apply_context();
        if batch.batch.scope() != &apply_ctx.scope || apply_ctx.lease_epoch.0 == 0 {
            return Err(SyncError::ConfigurationError(
                "apply context must match batch scope and carry an active lease_epoch".into(),
            ));
        }
        for event in batch.batch.events() {
            validate_event_origin_and_policy(context, batch, event)?;
            let spec = self.table_spec(&event.table_name)?;
            let img = event
                .new_row_payload
                .as_ref()
                .or(event.old_row_payload.as_ref())
                .ok_or_else(|| {
                    SyncError::PayloadVerificationFailed(format!(
                        "event {} lacks a row payload image",
                        event.event_id
                    ))
                })?;
            if img.mapping_fingerprint() != spec.mapping.fingerprint() {
                return Err(SyncError::SchemaMismatch(format!(
                    "event {} mapping fingerprint mismatches verified MySQL target mapping for `{}`",
                    event.event_id, event.table_name
                )));
            }
        }

        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;

        // Check connection hygiene & server settings before starting transaction.
        let session_info =
            match prepare_clean_target_conn(&mut conn, deadline, &self.connector).await {
                Ok(info) => info,
                Err(err) => {
                    let _ = conn.disconnect().await;
                    return Err(err);
                }
            };
        let effective_packet_limit = options
            .max_allowed_packet_override
            .map_or(session_info.max_allowed_packet, |ovr| {
                ovr.min(session_info.max_allowed_packet)
            });

        // Draw unique transaction identity.
        let mut nonce = [0_u8; 32];
        if SystemRandom::new().fill(&mut nonce).is_err() {
            let _ = conn.disconnect().await;
            return Err(SyncError::LoopGuardViolation(
                "failed to draw MySQL target transaction nonce".into(),
            ));
        }
        let txn_identity = GuardedTxnIdentity::new(session_info.connection_id, nonce);

        // Start REPEATABLE READ InnoDB transaction (keeps gap locks for absent proofs & PK locks).
        if let Err(err) = async {
            run(
                deadline,
                "set REPEATABLE READ for MySQL target apply",
                conn.query_drop("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"),
            )
            .await?;
            run(
                deadline,
                "start MySQL target apply transaction",
                conn.query_drop("START TRANSACTION"),
            )
            .await
        }
        .await
        {
            let _ = conn.disconnect().await;
            return Err(err);
        }

        let tx_res = self
            .execute_bidirectional_tx(
                &mut conn,
                deadline,
                context,
                batch,
                options,
                proof_key,
                target_generation,
                &txn_identity,
                effective_packet_limit,
                fault,
            )
            .await;

        match tx_res {
            Ok((outcome_draft, fence)) => {
                if fault == Some(ApplierFault::FailAfterBusinessDmlBeforeCommit) {
                    rollback_and_reset_or_evict(conn, deadline, fault).await?;
                    return Err(SyncError::TransactionError {
                        kind: TransactionKind::Other,
                        message: "injected failure before MySQL target COMMIT; rolled back".into(),
                    });
                }
                if let Err(err) = run(
                    deadline,
                    "commit MySQL target apply transaction",
                    conn.query_drop("COMMIT"),
                )
                .await
                {
                    let _ = conn.disconnect().await;
                    return Err(SyncError::TransactionError {
                        kind: TransactionKind::Other,
                        message: format!(
                            "MySQL target COMMIT failed or outcome is uncertain (connection evicted): {err}"
                        ),
                    });
                }
                if fault == Some(ApplierFault::UncertainCommit) {
                    let _ = conn.disconnect().await;
                    return Err(SyncError::TransactionError {
                        kind: TransactionKind::Other,
                        message:
                            "injected uncertain MySQL target COMMIT outcome; connection evicted"
                                .into(),
                    });
                }
                // Post-commit loop-guard session reset & verification; evict on any anomaly.
                reset_and_verify_session_or_evict(conn, deadline, fault).await?;

                let ack_ready_receipt = if outcome_draft.ack_ready_ids.is_empty() {
                    None
                } else {
                    Some(MySqlAckReadyReceipt::from_committed_tx(
                        apply_ctx.clone(),
                        self.target_node_id.clone(),
                        self.holder_id.clone(),
                        fence,
                        txn_identity,
                        outcome_draft.ack_ready_ids,
                        outcome_draft.stats,
                    )?)
                };

                Ok(MySqlApplyOutcome {
                    ack_ready_receipt,
                    pending_handoffs: outcome_draft.pending_handoffs,
                    newly_applied_event_ids: outcome_draft.newly_applied_ids,
                    deduplicated_event_ids: outcome_draft.deduplicated_ids,
                    stats: outcome_draft.stats,
                })
            }
            Err(err) => {
                // Rollback + explicit session reset; any failure evicts connection.
                let _ = rollback_and_reset_or_evict(conn, deadline, fault).await;
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_bidirectional_tx(
        &self,
        conn: &mut Conn,
        deadline: Duration,
        context: &BidirectionalApplyContext,
        batch: &BidirectionalApplyBatch,
        options: &BidirectionalApplyOptions,
        proof_key: &AuditKey,
        target_generation: u64,
        txn_identity: &GuardedTxnIdentity,
        effective_packet_limit: u64,
        fault: Option<ApplierFault>,
    ) -> SyncResult<(BidirectionalTxDraft, TargetFence)> {
        let apply_ctx = context.apply_context();

        // Step ①: Verify InnoDB engines & lock sync_pipeline_state fence row (GAP-02).
        verify_innodb_table_on_conn(
            conn,
            deadline,
            &self.managed_schema,
            TARGET_PIPELINE_STATE_TABLE,
        )
        .await?;
        verify_innodb_table_on_conn(conn, deadline, &self.managed_schema, APPLIED_EVENTS_TABLE)
            .await?;
        let fence_row = self
            .lock_and_verify_fence(conn, deadline, apply_ctx)
            .await?;
        let target_fence = TargetFence {
            generation: target_generation,
            lease_epoch: fence_row.lease_epoch,
            fence_seq: fence_row.fence_seq,
        };

        // Step ③ (dedup): Insert into sync_applied_events with ack_ready = 0 and compute E_new (GAP-03).
        let applied_table =
            MySql55Dialect.qualified_name(&self.managed_schema, APPLIED_EVENTS_TABLE)?;
        let mut newly_applied_set: HashSet<u64> = HashSet::new();
        let mut newly_applied_ids: Vec<u64> = Vec::new();
        let mut deduplicated_ids: Vec<u64> = Vec::new();
        let mut ack_ready_ids: Vec<u64> = Vec::new();
        let mut pending_handoffs: Vec<ConflictHandoffRecord> = Vec::new();
        let mut max_event_id: u64 = 0;

        for event in batch.batch.events() {
            max_event_id = max_event_id.max(event.event_id);
            let raw_insert = tokio::time::timeout(
                deadline,
                conn.exec_drop(
                    format!(
                        "INSERT INTO {applied_table} \
                         (`pipeline_id`, `source_node_id`, `source_generation`, `event_id`, \
                          `table_name`, `ack_ready`, `resolution_id`, `applied_at`) \
                         VALUES (?, ?, ?, ?, ?, 0, NULL, UTC_TIMESTAMP())"
                    ),
                    (
                        apply_ctx.scope.pipeline_id.as_str(),
                        apply_ctx.scope.source_node_id.as_str(),
                        apply_ctx.scope.source_generation,
                        event.event_id,
                        event.table_name.as_str(),
                    ),
                ),
            )
            .await;

            match raw_insert {
                Ok(Ok(())) => {
                    newly_applied_set.insert(event.event_id);
                    newly_applied_ids.push(event.event_id);
                }
                Ok(Err(mysql_async::Error::Server(se))) if se.code == 1062 => {
                    // Only treat exact full-event-key duplicate as already applied (SPEC §7.6).
                    let existing: Option<(u8, Option<Vec<u8>>)> = run(
                        deadline,
                        "confirm exact sync_applied_events primary key duplicate",
                        conn.exec_first(
                            format!(
                                "SELECT `ack_ready`, `resolution_id` FROM {applied_table} \
                                 WHERE BINARY `pipeline_id` = BINARY ? \
                                   AND BINARY `source_node_id` = BINARY ? \
                                   AND `source_generation` = ? \
                                   AND `event_id` = ? \
                                 FOR UPDATE"
                            ),
                            (
                                apply_ctx.scope.pipeline_id.as_str(),
                                apply_ctx.scope.source_node_id.as_str(),
                                apply_ctx.scope.source_generation,
                                event.event_id,
                            ),
                        ),
                    )
                    .await?;
                    let Some((ack_ready_flag, _res_id)) = existing else {
                        return Err(SyncError::ConstraintViolation {
                            kind: ConstraintKind::Other,
                            message: format!(
                                "unexpected 1062 error during sync_applied_events insert for event {} (full event key not found)",
                                event.event_id
                            ),
                        });
                    };
                    deduplicated_ids.push(event.event_id);
                    if ack_ready_flag == 1 {
                        ack_ready_ids.push(event.event_id);
                    } else if let Some(handoff) = load_single_handoff_on_conn(
                        conn,
                        deadline,
                        &self.managed_schema,
                        &apply_ctx.scope,
                        event.event_id,
                        true,
                    )
                    .await?
                    {
                        pending_handoffs.push(handoff);
                    } else {
                        return Err(SyncError::ConflictPending(format!(
                            "deduplicated event {} has ack_ready = 0 but lacks durable handoff progress",
                            event.event_id
                        )));
                    }
                }
                Ok(Err(other)) => {
                    return Err(super::mysql_error(
                        "insert MySQL sync_applied_events dedup record",
                        other,
                    ));
                }
                Err(_) => {
                    return Err(SyncError::ConnectionError(
                        "insert MySQL sync_applied_events dedup record timed out".into(),
                    ));
                }
            }
        }

        let mut stats = ApplyStats {
            applied_events: newly_applied_ids.len() as u64,
            deduplicated_events: deduplicated_ids.len() as u64,
            upserted_rows: 0,
            deleted_rows: 0,
        };

        // GAP-03: All-duplicate batch performs ZERO business DML!
        if !newly_applied_set.is_empty() {
            // Map each affected key -> contributing event IDs (from batch.batch.changes()) for GAP-03.
            let mut key_has_new: HashSet<(&str, Vec<u8>)> = HashSet::new();
            for mapping in batch.batch.changes() {
                if mapping.has_new_event(&newly_applied_set) {
                    key_has_new.insert((
                        mapping.source_key.table_name.as_str(),
                        mapping.source_key.pk.encode()?,
                    ));
                }
            }

            // Collect new events in batch order and plan per-event conflict decisions + DMLs.
            let mut planned_deletes: Vec<PlannedDml> = Vec::new();
            let mut planned_upserts: Vec<PlannedDml> = Vec::new();
            let mut version_updates: Vec<TargetRowVersionRecord> = Vec::new();
            let mut new_ack_ready_ids: Vec<u64> = Vec::new();

            for event in batch.batch.events() {
                if !newly_applied_set.contains(&event.event_id) {
                    continue;
                }
                let spec = self.table_spec(&event.table_name)?;
                let policy = batch.policies.get(&event.table_name).ok_or_else(|| {
                    SyncError::ConfigurationError(format!(
                        "missing conflict policy for table `{}`",
                        event.table_name
                    ))
                })?;

                // Verify GAP-03 intersection covers at least one affected key of this new event.
                let mut affected_pks = Vec::new();
                for pk in event.affected_keys()? {
                    let enc = pk.encode()?;
                    if key_has_new.contains(&(event.table_name.as_str(), enc)) {
                        affected_pks.push(pk.clone());
                    }
                }
                if affected_pks.is_empty() {
                    return Err(SyncError::DataConversionError(format!(
                        "new event {} has no affected key intersecting E_new",
                        event.event_id
                    )));
                }

                // Step ④: Verify causal evidence (including absent proof signed in THIS locked txn)
                // and perform SPEC §3.8 conflict detection & resolution.
                let verified_event = verify_and_attach_absent_proofs(
                    conn,
                    deadline,
                    context,
                    spec,
                    event,
                    proof_key,
                    target_fence,
                    txn_identity,
                )
                .await?;

                let ext_cols = options
                    .external_columns
                    .get(&event.event_id)
                    .cloned()
                    .unwrap_or_default();

                let decision = evaluate_event_conflict_and_plan(
                    conn,
                    deadline,
                    &self.managed_schema,
                    context,
                    spec,
                    &verified_event,
                    batch.policy_version,
                    policy,
                    proof_key,
                    target_generation,
                    options.clock_evidence,
                    &ext_cols,
                    effective_packet_limit,
                )
                .await?;

                match decision {
                    EventDecision::CleanApply {
                        deletes,
                        upserts,
                        row_versions,
                    } => {
                        planned_deletes.extend(deletes);
                        planned_upserts.extend(upserts);
                        version_updates.extend(row_versions);
                        new_ack_ready_ids.push(event.event_id);
                    }
                    EventDecision::ConflictHandoff {
                        deletes,
                        upserts,
                        row_versions,
                        handoff,
                    } => {
                        planned_deletes.extend(deletes);
                        planned_upserts.extend(upserts);
                        version_updates.extend(row_versions);
                        persist_conflict_handoff_on_conn(
                            conn,
                            deadline,
                            &self.managed_schema,
                            &handoff,
                        )
                        .await?;
                        // Link resolution_id onto sync_applied_events while keeping ack_ready = 0!
                        run(
                            deadline,
                            "link resolution_id on sync_applied_events",
                            conn.exec_drop(
                                format!(
                                    "UPDATE {applied_table} SET `resolution_id` = ? \
                                     WHERE BINARY `pipeline_id` = BINARY ? \
                                       AND BINARY `source_node_id` = BINARY ? \
                                       AND `source_generation` = ? \
                                       AND `event_id` = ?"
                                ),
                                (
                                    handoff.resolution_id.as_slice(),
                                    apply_ctx.scope.pipeline_id.as_str(),
                                    apply_ctx.scope.source_node_id.as_str(),
                                    apply_ctx.scope.source_generation,
                                    event.event_id,
                                ),
                            ),
                        )
                        .await?;
                        pending_handoffs.push(*handoff);
                    }
                }
            }

            // Step ⑤: Execute business DML in strict FK topological order:
            //   1) All DELETEs in REVERSE topological order (children before parents, old PK before new PK)
            //   2) All UPDATEs / INSERTs in FORWARD topological order (parents before children)
            planned_deletes.sort_by(|a, b| {
                let ra = self.topo_rank.get(&a.source_table).copied().unwrap_or(0);
                let rb = self.topo_rank.get(&b.source_table).copied().unwrap_or(0);
                rb.cmp(&ra).then_with(|| a.event_id.cmp(&b.event_id))
            });
            planned_upserts.sort_by(|a, b| {
                let ra = self.topo_rank.get(&a.source_table).copied().unwrap_or(0);
                let rb = self.topo_rank.get(&b.source_table).copied().unwrap_or(0);
                ra.cmp(&rb).then_with(|| a.event_id.cmp(&b.event_id))
            });

            let stmt_fault = match fault {
                Some(ApplierFault::FailBeforeReset) => Some(GuardFault::FailRestoreReset),
                Some(ApplierFault::CorruptResetVerify) => Some(GuardFault::CorruptRestoreVerify),
                _ => None,
            };

            for dml in planned_deletes {
                let spec = self.table_spec(&dml.source_table)?;
                execute_planned_dml(conn, deadline, spec, &dml, stmt_fault).await?;
                stats.deleted_rows += 1;
            }
            for dml in planned_upserts {
                let spec = self.table_spec(&dml.source_table)?;
                execute_planned_dml(conn, deadline, spec, &dml, stmt_fault).await?;
                stats.upserted_rows += 1;
            }

            // Persist target row version & tombstone records in the same InnoDB transaction.
            for rv in version_updates {
                upsert_target_row_version_on_conn(conn, deadline, &self.managed_schema, &rv)
                    .await?;
            }

            // Mark clean (non-conflict) newly applied events as ack_ready = 1 inside the same fenced tx.
            if !new_ack_ready_ids.is_empty() {
                mark_applied_events_ack_ready_on_conn(
                    conn,
                    deadline,
                    &self.managed_schema,
                    &apply_ctx.scope,
                    &new_ack_ready_ids,
                )
                .await?;
                ack_ready_ids.extend(new_ack_ready_ids);
            }
        }

        // Verify ack_ready = 1 events with the exact B-track PgAcker SQL before committing!
        ack_ready_ids.sort_unstable();
        ack_ready_ids.dedup();
        if !ack_ready_ids.is_empty() {
            verify_ack_ready_rows_b_track_contract(
                conn,
                deadline,
                &self.managed_schema,
                &apply_ctx.scope,
                &ack_ready_ids,
            )
            .await?;
        }

        // Step ⑥: Monotonically advance event_id_high_watermark under the locked fence.
        advance_high_watermark_on_conn(
            conn,
            deadline,
            &self.managed_schema,
            apply_ctx,
            &self.target_node_id,
            &self.holder_id,
            max_event_id,
        )
        .await?;

        Ok((
            BidirectionalTxDraft {
                ack_ready_ids,
                pending_handoffs,
                newly_applied_ids,
                deduplicated_ids,
                stats,
            },
            target_fence,
        ))
    }

    /// Loads all pending (`ack_ready = 0`) conflict handoffs solely from durable MySQL tables
    /// (`sync_conflict_handoff` JOIN `sync_applied_events`). Uses zero in-memory state (M4 recovery).
    pub async fn load_pending_conflict_handoffs(
        &self,
        context: &ApplyContext,
    ) -> SyncResult<Vec<ConflictHandoffRecord>> {
        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;
        let handoff_table =
            MySql55Dialect.qualified_name(&self.managed_schema, CONFLICT_HANDOFF_TABLE)?;
        let applied_table =
            MySql55Dialect.qualified_name(&self.managed_schema, APPLIED_EVENTS_TABLE)?;
        let sql = format!(
            "SELECT h.`pipeline_id`, h.`source_node_id`, h.`source_generation`, h.`event_id`, \
                    h.`resolution_id`, h.`table_name`, h.`redacted_key_id`, h.`policy_version`, \
                    h.`detect_type`, h.`resolve_type`, h.`preferred_node`, h.`conflict_type`, \
                    h.`resolution_outcome`, h.`winner_node_id`, h.`local_generation`, \
                    h.`local_version`, h.`peer_generation`, h.`peer_version`, \
                    h.`mysql_applied`, h.`peer_repair_required`, h.`peer_repaired`, \
                    h.`pg_audit_synced`, h.`handoff_state`, h.`operator_id`, h.`repair_payload` \
             FROM {handoff_table} AS h \
             INNER JOIN {applied_table} AS a \
               ON BINARY a.`pipeline_id` = BINARY h.`pipeline_id` \
              AND BINARY a.`source_node_id` = BINARY h.`source_node_id` \
              AND a.`source_generation` = h.`source_generation` \
              AND a.`event_id` = h.`event_id` \
             WHERE BINARY h.`pipeline_id` = BINARY ? \
               AND BINARY h.`source_node_id` = BINARY ? \
               AND h.`source_generation` = ? \
               AND a.`ack_ready` = 0 \
             ORDER BY h.`event_id`"
        );
        let rows: Vec<Row> = run(
            deadline,
            "load pending MySQL conflict handoffs",
            conn.exec(
                sql,
                (
                    context.scope.pipeline_id.as_str(),
                    context.scope.source_node_id.as_str(),
                    context.scope.source_generation,
                ),
            ),
        )
        .await?;
        rows.into_iter().map(decode_handoff_row).collect()
    }

    /// Marks the peer-side (PostgreSQL) repair step completed for one conflict handoff under the
    /// active `sync_pipeline_state` InnoDB fence. `ack_ready` remains `0` until unified PG audit
    /// completion is also proven via [`Self::complete_handoff_and_mark_ack_ready`].
    pub async fn record_peer_repair_completed(
        &self,
        context: &ApplyContext,
        event_id: u64,
        resolution_id: [u8; 32],
    ) -> SyncResult<()> {
        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;
        run(
            deadline,
            "start tx for peer repair completion",
            conn.query_drop("START TRANSACTION"),
        )
        .await?;
        let res = async {
            self.lock_and_verify_fence(&mut conn, deadline, context)
                .await?;
            let handoff_table =
                MySql55Dialect.qualified_name(&self.managed_schema, CONFLICT_HANDOFF_TABLE)?;
            let existing = load_single_handoff_on_conn(
                &mut conn,
                deadline,
                &self.managed_schema,
                &context.scope,
                event_id,
                true,
            )
            .await?
            .ok_or_else(|| {
                SyncError::ConflictPending(format!(
                    "missing sync_conflict_handoff row for event {event_id}"
                ))
            })?;
            if existing.resolution_id != resolution_id {
                return Err(SyncError::PayloadVerificationFailed(format!(
                    "resolution_id mismatch while recording peer repair for event {event_id}"
                )));
            }
            if !existing.mysql_applied {
                return Err(SyncError::ConflictPending(format!(
                    "cannot record peer repair for event {event_id} before MySQL side is applied"
                )));
            }
            let next_state = if existing.pg_audit_synced {
                HANDOFF_STATE_CONVERGED
            } else {
                HANDOFF_STATE_AWAITING_AUDIT
            };
            run(
                deadline,
                "update sync_conflict_handoff peer_repaired",
                conn.exec_drop(
                    format!(
                        "UPDATE {handoff_table} \
                         SET `peer_repaired` = 1, `handoff_state` = ?, `updated_at` = UTC_TIMESTAMP() \
                         WHERE BINARY `pipeline_id` = BINARY ? \
                           AND BINARY `source_node_id` = BINARY ? \
                           AND `source_generation` = ? \
                           AND `event_id` = ? \
                           AND `resolution_id` = ?"
                    ),
                    (
                        next_state,
                        context.scope.pipeline_id.as_str(),
                        context.scope.source_node_id.as_str(),
                        context.scope.source_generation,
                        event_id,
                        resolution_id.as_slice(),
                    ),
                ),
            )
            .await
        }
        .await;
        match res {
            Ok(()) => {
                run(
                    deadline,
                    "commit peer repair completion",
                    conn.query_drop("COMMIT"),
                )
                .await
            }
            Err(err) => {
                let _ = run(
                    deadline,
                    "rollback peer repair completion",
                    conn.query_drop("ROLLBACK"),
                )
                .await;
                Err(err)
            }
        }
    }

    /// Finalizes conflict handoffs after both-side repair and unified PG `sync_conflict_audit`
    /// persistence have completed.
    ///
    /// Inside one fenced InnoDB transaction locking `sync_pipeline_state`:
    /// 1. Locks and validates the fence (`source_generation`, `lease_epoch`, `holder_id`, `target_node_id`);
    /// 2. Locks each `sync_conflict_handoff` row, confirming `mysql_applied = 1`,
    ///    `(!peer_repair_required || peer_repaired == 1)`, and exact match against a `Converged`
    ///    [`ConflictAuditRecord`] persisted in PG;
    /// 3. Sets `pg_audit_synced = 1`, `handoff_state = 'CONVERGED'`, and `sync_applied_events.ack_ready = 1`;
    /// 4. Re-verifies all event IDs with the exact B-track `PgAcker` `ack_ready = 1 ... FOR UPDATE` query
    ///    and `ENGINE = 'InnoDB'`, then commits and issues an unforgeable [`MySqlAckReadyReceipt`].
    pub async fn complete_handoff_and_mark_ack_ready(
        &self,
        context: &ApplyContext,
        target_generation: u64,
        event_ids: &[u64],
        audit_records: &[ConflictAuditRecord],
    ) -> SyncResult<MySqlAckReadyReceipt> {
        if event_ids.is_empty() || target_generation == 0 {
            return Err(SyncError::ConfigurationError(
                "complete_handoff_and_mark_ack_ready requires non-empty event_ids and active target_generation".into(),
            ));
        }
        let mut sorted_ids = event_ids.to_vec();
        sorted_ids.sort_unstable();
        sorted_ids.dedup();
        if sorted_ids.len() != event_ids.len() || sorted_ids.contains(&0) {
            return Err(SyncError::DataConversionError(
                "complete_handoff_and_mark_ack_ready received duplicate or zero event_id".into(),
            ));
        }

        let audit_by_resolution: HashMap<[u8; 32], &ConflictAuditRecord> =
            audit_records.iter().map(|r| (r.resolution_id, r)).collect();

        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;
        let session_info =
            match prepare_clean_target_conn(&mut conn, deadline, &self.connector).await {
                Ok(info) => info,
                Err(err) => {
                    let _ = conn.disconnect().await;
                    return Err(err);
                }
            };
        let mut nonce = [0_u8; 32];
        if SystemRandom::new().fill(&mut nonce).is_err() {
            let _ = conn.disconnect().await;
            return Err(SyncError::LoopGuardViolation(
                "failed to draw handoff completion nonce".into(),
            ));
        }
        let txn_identity = GuardedTxnIdentity::new(session_info.connection_id, nonce);

        run(
            deadline,
            "start fenced tx to complete handoffs and set ack_ready = 1",
            conn.query_drop("START TRANSACTION"),
        )
        .await?;

        let tx_res = async {
            verify_innodb_table_on_conn(
                &mut conn,
                deadline,
                &self.managed_schema,
                TARGET_PIPELINE_STATE_TABLE,
            )
            .await?;
            verify_innodb_table_on_conn(
                &mut conn,
                deadline,
                &self.managed_schema,
                APPLIED_EVENTS_TABLE,
            )
            .await?;
            let fence_row = self
                .lock_and_verify_fence(&mut conn, deadline, context)
                .await?;
            let handoff_table =
                MySql55Dialect.qualified_name(&self.managed_schema, CONFLICT_HANDOFF_TABLE)?;

            for &event_id in &sorted_ids {
                let handoff = load_single_handoff_on_conn(
                    &mut conn,
                    deadline,
                    &self.managed_schema,
                    &context.scope,
                    event_id,
                    true,
                )
                .await?
                .ok_or_else(|| {
                    SyncError::ConflictPending(format!(
                        "missing sync_conflict_handoff row for event {event_id}"
                    ))
                })?;

                if handoff.handoff_state == HANDOFF_STATE_PENDING_MANUAL {
                    return Err(SyncError::ConflictPending(format!(
                        "event {event_id} is still PENDING_MANUAL; cannot mark ack_ready = 1"
                    )));
                }
                if !handoff.mysql_applied {
                    return Err(SyncError::ConflictPending(format!(
                        "event {event_id} has not completed MySQL-side application"
                    )));
                }
                if handoff.peer_repair_required && !handoff.peer_repaired {
                    return Err(SyncError::ConflictPending(format!(
                        "event {event_id} still requires peer-side repair before ack_ready = 1"
                    )));
                }

                let Some(audit) = audit_by_resolution.get(&handoff.resolution_id) else {
                    return Err(SyncError::ConflictPending(format!(
                        "missing unified PG sync_conflict_audit proof for event {event_id}"
                    )));
                };
                if audit.pipeline_id != context.scope.pipeline_id
                    || audit.table_name != handoff.table_name
                    || audit.policy_version != handoff.policy_version
                    || audit.state != ConflictAuditState::Converged
                {
                    return Err(SyncError::ConflictPending(format!(
                        "PG conflict audit record for event {event_id} is not Converged or mismatches handoff metadata"
                    )));
                }

                run(
                    deadline,
                    "mark sync_conflict_handoff converged",
                    conn.exec_drop(
                        format!(
                            "UPDATE {handoff_table} \
                             SET `pg_audit_synced` = 1, `handoff_state` = ?, `operator_id` = COALESCE(?, `operator_id`), \
                                 `updated_at` = UTC_TIMESTAMP() \
                             WHERE BINARY `pipeline_id` = BINARY ? \
                               AND BINARY `source_node_id` = BINARY ? \
                               AND `source_generation` = ? \
                               AND `event_id` = ?"
                        ),
                        (
                            HANDOFF_STATE_CONVERGED,
                            audit.operator.as_deref(),
                            context.scope.pipeline_id.as_str(),
                            context.scope.source_node_id.as_str(),
                            context.scope.source_generation,
                            event_id,
                        ),
                    ),
                )
                .await?;
            }

            mark_applied_events_ack_ready_on_conn(
                &mut conn,
                deadline,
                &self.managed_schema,
                &context.scope,
                &sorted_ids,
            )
            .await?;

            // Exact B-track verification query inside the same fenced InnoDB transaction.
            verify_ack_ready_rows_b_track_contract(
                &mut conn,
                deadline,
                &self.managed_schema,
                &context.scope,
                &sorted_ids,
            )
            .await?;

            Ok(TargetFence {
                generation: target_generation,
                lease_epoch: fence_row.lease_epoch,
                fence_seq: fence_row.fence_seq,
            })
        }
        .await;

        match tx_res {
            Ok(fence) => {
                if let Err(err) = run(
                    deadline,
                    "commit handoff ack_ready completion",
                    conn.query_drop("COMMIT"),
                )
                .await
                {
                    let _ = conn.disconnect().await;
                    return Err(err);
                }
                MySqlAckReadyReceipt::from_committed_tx(
                    context.clone(),
                    self.target_node_id.clone(),
                    self.holder_id.clone(),
                    fence,
                    txn_identity,
                    sorted_ids.clone(),
                    ApplyStats {
                        applied_events: 0,
                        deduplicated_events: sorted_ids.len() as u64,
                        upserted_rows: 0,
                        deleted_rows: 0,
                    },
                )
            }
            Err(err) => {
                let _ = run(
                    deadline,
                    "rollback handoff ack_ready completion",
                    conn.query_drop("ROLLBACK"),
                )
                .await;
                Err(err)
            }
        }
    }

    /// GAP-04 MySQL target fenced cleanup (aligned with A-track `ff18477` `cleanup.rs`).
    ///
    /// Inside one InnoDB transaction:
    /// 1. Queries `SELECT DATABASE(), CAST(@@GLOBAL.server_id AS UNSIGNED)` and verifies live
    ///    `DATABASE()` matches the configured connector database (fail-closed);
    /// 2. Locks and verifies the `sync_pipeline_state` fence row (`source_generation`,
    ///    `lease_epoch`, `holder_id`, `target_node_id`, `fence_seq > 0`) and InnoDB engines;
    /// 3. Rejects cleanup if any proven event ID still has `ack_ready = 0`; deletes only exact
    ///    proven `ack_ready = 1` rows from `sync_applied_events`, never lowering
    ///    `event_id_high_watermark`;
    /// 4. Commits and returns an unforgeable [`MySqlTargetCleanupReceipt`].
    pub async fn purge_applied_events(
        &self,
        context: &ApplyContext,
        acked: &AckedEvents,
    ) -> SyncResult<MySqlTargetCleanupReceipt> {
        if acked.context() != context
            || context.lease_epoch.0 == 0
            || context.scope.source_generation == 0
        {
            return Err(SyncError::LeaseLost(
                "purge_applied_events requires matching active ApplyContext and AckedEvents".into(),
            ));
        }

        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;

        run(
            deadline,
            "start MySQL fenced cleanup transaction",
            conn.query_drop("START TRANSACTION"),
        )
        .await?;

        let tx_res = async {
            // ① Verify live DATABASE() and read @@GLOBAL.server_id inside the transaction.
            let live_identity: Option<(Option<String>, u64)> = run(
                deadline,
                "verify live MySQL database and server_id",
                conn.query_first("SELECT DATABASE(), CAST(@@GLOBAL.server_id AS UNSIGNED)"),
            )
            .await?;
            let (live_db_opt, server_id) = live_identity.ok_or_else(|| {
                SyncError::LeaseLost("MySQL cleanup failed to read live endpoint identity".into())
            })?;
            let live_db = live_db_opt.ok_or_else(|| {
                SyncError::LeaseLost("MySQL cleanup connection has no active DATABASE()".into())
            })?;
            let configured_db = &self.connector.config().database;
            if &live_db != configured_db {
                return Err(SyncError::LeaseLost(format!(
                    "MySQL live DATABASE() {live_db:?} does not match configured database {configured_db:?}"
                )));
            }

            verify_innodb_table_on_conn(
                &mut conn,
                deadline,
                &self.managed_schema,
                TARGET_PIPELINE_STATE_TABLE,
            )
            .await?;
            verify_innodb_table_on_conn(
                &mut conn,
                deadline,
                &self.managed_schema,
                APPLIED_EVENTS_TABLE,
            )
            .await?;

            // ② Lock and verify sync_pipeline_state fence.
            let fence_row = self
                .lock_and_verify_fence(&mut conn, deadline, context)
                .await?;
            let target_fence_seq = i64::try_from(fence_row.fence_seq)
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| {
                    SyncError::LeaseLost("invalid MySQL target fence_seq for cleanup".into())
                })?;

            // ③ Delete only exact proven ack_ready = 1 rows; fail closed if any requested ID is ack_ready = 0.
            let mut deleted_rows = 0_u64;
            if !acked.event_ids().is_empty() {
                let applied_table =
                    MySql55Dialect.qualified_name(&self.managed_schema, APPLIED_EVENTS_TABLE)?;
                let placeholders = vec!["?"; acked.event_ids().len()].join(", ");

                // Check for any unready (ack_ready = 0) row in the candidate set.
                let mut check_params = vec![
                    Value::from(context.scope.pipeline_id.as_str()),
                    Value::from(context.scope.source_node_id.as_str()),
                    Value::UInt(context.scope.source_generation),
                ];
                check_params.extend(acked.event_ids().iter().map(|&id| Value::UInt(id)));
                let unready: Option<u64> = run(
                    deadline,
                    "verify no unready sync_applied_events in purge set",
                    conn.exec_first(
                        format!(
                            "SELECT `event_id` FROM {applied_table} \
                             WHERE BINARY `pipeline_id` = BINARY ? \
                               AND BINARY `source_node_id` = BINARY ? \
                               AND `source_generation` = ? \
                               AND `ack_ready` = 0 \
                               AND `event_id` IN ({placeholders}) \
                             LIMIT 1 FOR UPDATE"
                        ),
                        Params::Positional(check_params.clone()),
                    ),
                )
                .await?;
                if let Some(unready_id) = unready {
                    return Err(SyncError::ConflictPending(format!(
                        "cannot purge event {unready_id}: sync_applied_events.ack_ready is still 0"
                    )));
                }

                run(
                    deadline,
                    "delete exact proven ack_ready=1 sync_applied_events rows",
                    conn.exec_drop(
                        format!(
                            "DELETE FROM {applied_table} \
                             WHERE BINARY `pipeline_id` = BINARY ? \
                               AND BINARY `source_node_id` = BINARY ? \
                               AND `source_generation` = ? \
                               AND `ack_ready` = 1 \
                               AND `event_id` IN ({placeholders})"
                        ),
                        Params::Positional(check_params),
                    ),
                )
                .await?;
                deleted_rows = conn.affected_rows();
            }

            Ok((live_db, server_id, target_fence_seq, deleted_rows))
        }
        .await;

        match tx_res {
            Ok((live_db, server_id, target_fence_seq, deleted_rows)) => {
                if let Err(err) = run(
                    deadline,
                    "commit MySQL fenced cleanup transaction",
                    conn.query_drop("COMMIT"),
                )
                .await
                {
                    let _ = conn.disconnect().await;
                    return Err(err);
                }
                let cfg = self.connector.config();
                MySqlTargetCleanupReceipt::from_committed_tx(
                    acked,
                    server_id,
                    cfg.host.clone(),
                    cfg.port,
                    live_db,
                    self.managed_schema.clone(),
                    self.target_node_id.clone(),
                    target_fence_seq,
                    deleted_rows,
                )
            }
            Err(err) => {
                let _ = run(
                    deadline,
                    "rollback MySQL fenced cleanup transaction",
                    conn.query_drop("ROLLBACK"),
                )
                .await;
                Err(err)
            }
        }
    }

    async fn lock_and_verify_fence(
        &self,
        conn: &mut Conn,
        deadline: Duration,
        context: &ApplyContext,
    ) -> SyncResult<MySqlPipelineStateRow> {
        let Some(row) = read_pipeline_state_on_conn(
            conn,
            deadline,
            &self.managed_schema,
            &context.scope.pipeline_id,
            &context.scope.source_node_id,
            true,
        )
        .await?
        else {
            return Err(SyncError::LeaseLost(format!(
                "missing MySQL sync_pipeline_state fence row for ({:?}, {:?})",
                context.scope.pipeline_id, context.scope.source_node_id
            )));
        };
        if row.source_generation != context.scope.source_generation
            || row.lease_epoch != context.lease_epoch.0
            || row.holder_id != self.holder_id
            || row.target_node_id != self.target_node_id
            || row.fence_seq == 0
        {
            return Err(SyncError::LeaseLost(format!(
                "MySQL sync_pipeline_state fence mismatch: live=(gen={}, epoch={}, holder={:?}, target={:?}, seq={}) expected=(gen={}, epoch={}, holder={:?}, target={:?})",
                row.source_generation,
                row.lease_epoch,
                row.holder_id,
                row.target_node_id,
                row.fence_seq,
                context.scope.source_generation,
                context.lease_epoch.0,
                self.holder_id,
                self.target_node_id
            )));
        }
        Ok(row)
    }

    fn table_spec(&self, source_table: &str) -> SyncResult<&MySqlTargetTableSpec> {
        self.tables.get(source_table).ok_or_else(|| {
            SyncError::SchemaMismatch(format!(
                "source table `{source_table}` is not registered in MySql55TargetApplier"
            ))
        })
    }
}

#[async_trait]
impl TargetApplier for MySql55TargetApplier {
    async fn event_watermark(&self, pipeline_id: &str) -> SyncResult<Option<TargetWatermark>> {
        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;
        let state_table =
            MySql55Dialect.qualified_name(&self.managed_schema, TARGET_PIPELINE_STATE_TABLE)?;
        let row: Option<Row> = run(
            deadline,
            "read MySQL target event watermark",
            conn.exec_first(
                format!(
                    "SELECT `pipeline_id`, `source_node_id`, `source_generation`, `event_id_high_watermark` \
                     FROM {state_table} \
                     WHERE BINARY `pipeline_id` = BINARY ? \
                       AND BINARY `target_node_id` = BINARY ? \
                     ORDER BY `source_node_id` LIMIT 1"
                ),
                (pipeline_id, self.target_node_id.as_str()),
            ),
        )
        .await?;
        let Some(mut row) = row else {
            return Ok(None);
        };
        Ok(Some(TargetWatermark {
            scope: EventScope {
                pipeline_id: take_string(&mut row, 0, "pipeline_id")?,
                source_node_id: take_string(&mut row, 1, "source_node_id")?,
                source_generation: take_u64(&mut row, 2, "source_generation")?,
            },
            event_id_high_watermark: take_u64(&mut row, 3, "event_id_high_watermark")?,
        }))
    }

    async fn advance_lease_epoch(
        &self,
        scope: &EventScope,
        holder_id: &str,
    ) -> SyncResult<LeaseEpoch> {
        if scope.pipeline_id.trim().is_empty()
            || scope.source_node_id.trim().is_empty()
            || scope.source_generation == 0
            || holder_id.trim().is_empty()
        {
            return Err(SyncError::ConfigurationError(
                "advance_lease_epoch requires active EventScope and non-empty holder_id".into(),
            ));
        }
        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;
        run(
            deadline,
            "start tx to advance MySQL lease_epoch",
            conn.query_drop("START TRANSACTION"),
        )
        .await?;
        let tx_res = async {
            verify_innodb_table_on_conn(
                &mut conn,
                deadline,
                &self.managed_schema,
                TARGET_PIPELINE_STATE_TABLE,
            )
            .await?;
            let existing = read_pipeline_state_on_conn(
                &mut conn,
                deadline,
                &self.managed_schema,
                &scope.pipeline_id,
                &scope.source_node_id,
                true,
            )
            .await?
            .ok_or_else(|| {
                SyncError::LeaseLost(format!(
                    "missing sync_pipeline_state row for ({:?}, {:?})",
                    scope.pipeline_id, scope.source_node_id
                ))
            })?;
            if existing.source_generation != scope.source_generation
                || existing.target_node_id != self.target_node_id
            {
                return Err(SyncError::LeaseLost(
                    "MySQL sync_pipeline_state generation or target_node_id mismatch".into(),
                ));
            }
            let next_epoch = existing
                .lease_epoch
                .checked_add(1)
                .ok_or_else(|| SyncError::LeaseLost("MySQL lease_epoch overflow".into()))?;
            let next_fence_seq = existing
                .fence_seq
                .checked_add(1)
                .ok_or_else(|| SyncError::LeaseLost("MySQL fence_seq overflow".into()))?;
            let state_table =
                MySql55Dialect.qualified_name(&self.managed_schema, TARGET_PIPELINE_STATE_TABLE)?;
            run(
                deadline,
                "advance MySQL lease_epoch and fence_seq",
                conn.exec_drop(
                    format!(
                        "UPDATE {state_table} \
                         SET `lease_epoch` = ?, `holder_id` = ?, `fence_seq` = ?, `updated_at` = UTC_TIMESTAMP() \
                         WHERE BINARY `pipeline_id` = BINARY ? \
                           AND BINARY `source_node_id` = BINARY ? \
                           AND BINARY `target_node_id` = BINARY ? \
                           AND `source_generation` = ? \
                           AND `lease_epoch` = ?"
                    ),
                    (
                        next_epoch,
                        holder_id,
                        next_fence_seq,
                        scope.pipeline_id.as_str(),
                        scope.source_node_id.as_str(),
                        self.target_node_id.as_str(),
                        scope.source_generation,
                        existing.lease_epoch,
                    ),
                ),
            )
            .await?;
            if conn.affected_rows() != 1 {
                return Err(SyncError::LeaseLost(
                    "failed to atomically advance MySQL sync_pipeline_state lease_epoch".into(),
                ));
            }
            Ok(LeaseEpoch(next_epoch))
        }
        .await;
        match tx_res {
            Ok(epoch) => {
                run(
                    deadline,
                    "commit MySQL lease_epoch advance",
                    conn.query_drop("COMMIT"),
                )
                .await?;
                Ok(epoch)
            }
            Err(err) => {
                let _ = run(
                    deadline,
                    "rollback MySQL lease_epoch advance",
                    conn.query_drop("ROLLBACK"),
                )
                .await;
                Err(err)
            }
        }
    }

    async fn apply_batch(
        &self,
        context: &ApplyContext,
        batch: &ApplyBatch,
    ) -> SyncResult<CommittedEvents> {
        batch.validate_context(context)?;
        for mapping in batch.changes() {
            self.table_spec(&mapping.source_key.table_name)?;
        }
        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;
        let session_info =
            match prepare_clean_target_conn(&mut conn, deadline, &self.connector).await {
                Ok(info) => info,
                Err(err) => {
                    let _ = conn.disconnect().await;
                    return Err(err);
                }
            };
        if let Err(err) = async {
            run(
                deadline,
                "set REPEATABLE READ for one-way MySQL apply",
                conn.query_drop("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"),
            )
            .await?;
            run(
                deadline,
                "start one-way MySQL apply transaction",
                conn.query_drop("START TRANSACTION"),
            )
            .await
        }
        .await
        {
            let _ = conn.disconnect().await;
            return Err(err);
        }

        let tx_res = async {
            verify_innodb_table_on_conn(
                &mut conn,
                deadline,
                &self.managed_schema,
                TARGET_PIPELINE_STATE_TABLE,
            )
            .await?;
            verify_innodb_table_on_conn(
                &mut conn,
                deadline,
                &self.managed_schema,
                APPLIED_EVENTS_TABLE,
            )
            .await?;
            self.lock_and_verify_fence(&mut conn, deadline, context)
                .await?;
            let applied_table =
                MySql55Dialect.qualified_name(&self.managed_schema, APPLIED_EVENTS_TABLE)?;
            let mut newly_applied = HashSet::new();
            let mut dedup_count = 0_u64;
            let mut max_event_id = 0_u64;
            for event in batch.events() {
                max_event_id = max_event_id.max(event.event_id);
                let raw_res = tokio::time::timeout(
                    deadline,
                    conn.exec_drop(
                        format!(
                            "INSERT INTO {applied_table} \
                             (`pipeline_id`, `source_node_id`, `source_generation`, `event_id`, \
                              `table_name`, `ack_ready`, `resolution_id`, `applied_at`) \
                             VALUES (?, ?, ?, ?, ?, 1, NULL, UTC_TIMESTAMP())"
                        ),
                        (
                            context.scope.pipeline_id.as_str(),
                            context.scope.source_node_id.as_str(),
                            context.scope.source_generation,
                            event.event_id,
                            event.table_name.as_str(),
                        ),
                    ),
                )
                .await;
                match raw_res {
                    Ok(Ok(())) => {
                        newly_applied.insert(event.event_id);
                    }
                    Ok(Err(mysql_async::Error::Server(se))) if se.code == 1062 => {
                        let exists: Option<u8> = run(
                            deadline,
                            "verify exact dedup primary key",
                            conn.exec_first(
                                format!(
                                    "SELECT `ack_ready` FROM {applied_table} \
                                     WHERE BINARY `pipeline_id` = BINARY ? \
                                       AND BINARY `source_node_id` = BINARY ? \
                                       AND `source_generation` = ? \
                                       AND `event_id` = ? \
                                     FOR UPDATE"
                                ),
                                (
                                    context.scope.pipeline_id.as_str(),
                                    context.scope.source_node_id.as_str(),
                                    context.scope.source_generation,
                                    event.event_id,
                                ),
                            ),
                        )
                        .await?;
                        if exists != Some(1) {
                            return Err(SyncError::ConflictPending(format!(
                                "duplicate event {} is not ack_ready = 1",
                                event.event_id
                            )));
                        }
                        dedup_count += 1;
                    }
                    Ok(Err(other)) => {
                        return Err(super::mysql_error(
                            "insert MySQL sync_applied_events",
                            other,
                        ));
                    }
                    Err(_) => {
                        return Err(SyncError::ConnectionError(
                            "insert MySQL sync_applied_events timed out".into(),
                        ));
                    }
                }
            }

            let mut upserted_rows = 0_u64;
            let mut deleted_rows = 0_u64;
            if !newly_applied.is_empty() {
                let mut deletes: Vec<&EventChangeMapping> = Vec::new();
                let mut upserts: Vec<&EventChangeMapping> = Vec::new();
                for change in batch.changes() {
                    if !change.has_new_event(&newly_applied) {
                        continue;
                    }
                    match change.change.op_type {
                        OpType::Delete => deletes.push(change),
                        OpType::Insert | OpType::Update => upserts.push(change),
                    }
                }
                deletes.sort_by(|a, b| {
                    let ra = self
                        .topo_rank
                        .get(&a.source_key.table_name)
                        .copied()
                        .unwrap_or(0);
                    let rb = self
                        .topo_rank
                        .get(&b.source_key.table_name)
                        .copied()
                        .unwrap_or(0);
                    rb.cmp(&ra)
                });
                upserts.sort_by(|a, b| {
                    let ra = self
                        .topo_rank
                        .get(&a.source_key.table_name)
                        .copied()
                        .unwrap_or(0);
                    let rb = self
                        .topo_rank
                        .get(&b.source_key.table_name)
                        .copied()
                        .unwrap_or(0);
                    ra.cmp(&rb)
                });

                for del in deletes {
                    let spec = self.table_spec(&del.source_key.table_name)?;
                    let removed = apply_one_way_change(
                        &mut conn,
                        deadline,
                        spec.mapping.target(),
                        &del.source_key.pk,
                        &del.change,
                        session_info.max_allowed_packet,
                    )
                    .await?;
                    deleted_rows += removed;
                }
                for up in upserts {
                    let spec = self.table_spec(&up.source_key.table_name)?;
                    let written = apply_one_way_change(
                        &mut conn,
                        deadline,
                        spec.mapping.target(),
                        &up.source_key.pk,
                        &up.change,
                        session_info.max_allowed_packet,
                    )
                    .await?;
                    upserted_rows += written;
                }
            }

            advance_high_watermark_on_conn(
                &mut conn,
                deadline,
                &self.managed_schema,
                context,
                &self.target_node_id,
                &self.holder_id,
                max_event_id,
            )
            .await?;

            Ok(ApplyStats {
                applied_events: newly_applied.len() as u64,
                deduplicated_events: dedup_count,
                upserted_rows,
                deleted_rows,
            })
        }
        .await;

        match tx_res {
            Ok(stats) => {
                if let Err(err) = run(
                    deadline,
                    "commit one-way MySQL apply transaction",
                    conn.query_drop("COMMIT"),
                )
                .await
                {
                    let _ = conn.disconnect().await;
                    return Err(err);
                }
                reset_and_verify_session_or_evict(conn, deadline, None).await?;
                CommittedEvents::from_committed_batch(context, batch, stats)
            }
            Err(err) => {
                let _ = rollback_and_reset_or_evict(conn, deadline, None).await;
                Err(err)
            }
        }
    }

    async fn apply_bidirectional_batch(
        &self,
        context: &BidirectionalApplyContext,
        batch: &BidirectionalApplyBatch,
    ) -> SyncResult<CommittedEvents> {
        let outcome = self
            .apply_bidirectional_batch_detailed(
                context,
                batch,
                &BidirectionalApplyOptions::default(),
            )
            .await?;
        if !outcome.pending_handoffs.is_empty() {
            return Err(SyncError::ConflictPending(format!(
                "{} event(s) require conflict repair or unified PG audit before ACK",
                outcome.pending_handoffs.len()
            )));
        }
        let receipt = outcome.ack_ready_receipt.ok_or_else(|| {
            SyncError::ConflictPending("no ack-ready events were committed in this batch".into())
        })?;
        Ok(receipt.committed_events().clone())
    }

    async fn purge_applied(
        &self,
        context: &ApplyContext,
        acked: &AckedEvents,
    ) -> SyncResult<CleanedEvents> {
        let receipt = self.purge_applied_events(context, acked).await?;
        Ok(receipt.cleaned().clone())
    }

    async fn write_dead_letter(
        &self,
        context: &ApplyContext,
        event: &OutboxEvent,
        error: &SyncError,
    ) -> SyncResult<()> {
        if event.source_generation != context.scope.source_generation || event.event_id == 0 {
            return Err(SyncError::LeaseLost(
                "dead-letter event does not match active source_generation".into(),
            ));
        }
        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;
        let dlq_table = MySql55Dialect.qualified_name(&self.managed_schema, DEAD_LETTER_TABLE)?;
        let old_pk_bytes = event.old_pk.as_ref().map(PkPayload::encode).transpose()?;
        let new_pk_bytes = event.new_pk.as_ref().map(PkPayload::encode).transpose()?;
        let old_row_bytes = encode_optional_row(event.old_row_payload.as_ref())?;
        let new_row_bytes = encode_optional_row(event.new_row_payload.as_ref())?;
        let op = match event.op_type {
            OpType::Insert => "I",
            OpType::Update => "U",
            OpType::Delete => "D",
        };
        let err_class = error_class_name(error);
        let err_msg = error.to_string();

        run(
            deadline,
            "start fenced tx to write MySQL dead letter",
            conn.query_drop("START TRANSACTION"),
        )
        .await?;
        let tx_res = async {
            self.lock_and_verify_fence(&mut conn, deadline, context)
                .await?;
            let existing: Option<u32> = run(
                deadline,
                "lock existing MySQL dead-letter row",
                conn.exec_first(
                    format!(
                        "SELECT `attempts` FROM {dlq_table} \
                         WHERE BINARY `pipeline_id` = BINARY ? \
                           AND BINARY `source_node_id` = BINARY ? \
                           AND `source_generation` = ? \
                           AND `event_id` = ? \
                         FOR UPDATE"
                    ),
                    (
                        context.scope.pipeline_id.as_str(),
                        context.scope.source_node_id.as_str(),
                        context.scope.source_generation,
                        event.event_id,
                    ),
                ),
            )
            .await?;
            if let Some(attempts) = existing {
                run(
                    deadline,
                    "update MySQL dead-letter row",
                    conn.exec_drop(
                        format!(
                            "UPDATE {dlq_table} \
                             SET `error_class` = ?, `error_message` = ?, `attempts` = ?, `failed_at` = UTC_TIMESTAMP() \
                             WHERE BINARY `pipeline_id` = BINARY ? \
                               AND BINARY `source_node_id` = BINARY ? \
                               AND `source_generation` = ? \
                               AND `event_id` = ?"
                        ),
                        (
                            err_class,
                            err_msg.as_str(),
                            attempts.saturating_add(1),
                            context.scope.pipeline_id.as_str(),
                            context.scope.source_node_id.as_str(),
                            context.scope.source_generation,
                            event.event_id,
                        ),
                    ),
                )
                .await
            } else {
                run(
                    deadline,
                    "insert MySQL dead-letter row",
                    conn.exec_drop(
                        format!(
                            "INSERT INTO {dlq_table} \
                             (`pipeline_id`, `source_node_id`, `source_generation`, `event_id`, \
                              `origin_node_id`, `table_name`, `op_type`, \
                              `old_pk_payload`, `new_pk_payload`, `old_row_payload`, `new_row_payload`, \
                              `error_class`, `error_message`, `attempts`, `failed_at`) \
                             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, UTC_TIMESTAMP())"
                        ),
                        Params::Positional(vec![
                            Value::from(context.scope.pipeline_id.as_str()),
                            Value::from(context.scope.source_node_id.as_str()),
                            Value::UInt(context.scope.source_generation),
                            Value::UInt(event.event_id),
                            event
                                .origin_node_id
                                .as_deref()
                                .map_or(Value::NULL, Value::from),
                            Value::from(event.table_name.as_str()),
                            Value::from(op),
                            old_pk_bytes.map_or(Value::NULL, Value::Bytes),
                            new_pk_bytes.map_or(Value::NULL, Value::Bytes),
                            old_row_bytes.map_or(Value::NULL, Value::Bytes),
                            new_row_bytes.map_or(Value::NULL, Value::Bytes),
                            Value::from(err_class),
                            Value::from(err_msg.as_str()),
                        ]),
                    ),
                )
                .await
            }
        }
        .await;
        match tx_res {
            Ok(()) => {
                run(
                    deadline,
                    "commit MySQL dead-letter write",
                    conn.query_drop("COMMIT"),
                )
                .await
            }
            Err(err) => {
                let _ = run(
                    deadline,
                    "rollback MySQL dead-letter write",
                    conn.query_drop("ROLLBACK"),
                )
                .await;
                Err(err)
            }
        }
    }
}

struct SessionHygieneInfo {
    connection_id: u64,
    max_allowed_packet: u64,
}

async fn prepare_clean_target_conn(
    conn: &mut Conn,
    deadline: Duration,
    connector: &MySql55Connector,
) -> SyncResult<SessionHygieneInfo> {
    let previous = read_context(conn).await?;
    if has_active_applying(&previous) {
        return Err(SyncError::LoopGuardViolation(
            "MySQL connection entered target applier with active @bifrost_applying = 1; evicting"
                .into(),
        ));
    }
    let row: Option<(u64, u64, Option<String>, u64, u64)> = run(
        deadline,
        "verify MySQL target connection hygiene",
        conn.query_first(
            "SELECT CONNECTION_ID(), @@GLOBAL.innodb_locks_unsafe_for_binlog, DATABASE(), \
                    CAST(@@SESSION.max_allowed_packet AS UNSIGNED), \
                    CAST(@@GLOBAL.max_allowed_packet AS UNSIGNED)",
        ),
    )
    .await?;
    let Some((connection_id, unsafe_gaps, live_db, session_pkt, global_pkt)) = row else {
        return Err(SyncError::LoopGuardViolation(
            "missing MySQL target session metadata".into(),
        ));
    };
    if unsafe_gaps != 0 {
        return Err(SyncError::ConfigurationError(
            "innodb_locks_unsafe_for_binlog must be 0 to preserve InnoDB gap locks".into(),
        ));
    }
    let configured_db = &connector.config().database;
    if live_db.as_deref() != Some(configured_db.as_str()) {
        return Err(SyncError::LeaseLost(format!(
            "MySQL target connection DATABASE() {:?} does not match configured database {:?}",
            live_db, configured_db
        )));
    }
    Ok(SessionHygieneInfo {
        connection_id,
        max_allowed_packet: session_info_packet(session_pkt, global_pkt),
    })
}

fn session_info_packet(session_pkt: u64, global_pkt: u64) -> u64 {
    session_pkt.min(global_pkt)
}

fn cleared_guard_context() -> Vec<Value> {
    vec![
        Value::UInt(0),
        Value::NULL,
        Value::NULL,
        Value::NULL,
        Value::NULL,
        Value::NULL,
        Value::NULL,
        Value::NULL,
    ]
}

async fn reset_and_verify_session_or_evict(
    mut conn: Conn,
    deadline: Duration,
    fault: Option<ApplierFault>,
) -> SyncResult<()> {
    let res = reset_and_verify_on_conn(&mut conn, deadline, fault).await;
    if res.is_err() {
        let _ = conn.disconnect().await;
    }
    res
}

async fn rollback_and_reset_or_evict(
    mut conn: Conn,
    deadline: Duration,
    fault: Option<ApplierFault>,
) -> SyncResult<()> {
    let rb = run(
        deadline,
        "rollback MySQL target transaction",
        conn.query_drop("ROLLBACK"),
    )
    .await;
    let reset = reset_and_verify_on_conn(&mut conn, deadline, fault).await;
    if rb.is_err() || reset.is_err() {
        let _ = conn.disconnect().await;
        return rb.and(reset);
    }
    Ok(())
}

async fn reset_and_verify_on_conn(
    conn: &mut Conn,
    deadline: Duration,
    fault: Option<ApplierFault>,
) -> SyncResult<()> {
    if fault == Some(ApplierFault::FailBeforeReset) {
        return Err(SyncError::LoopGuardViolation(
            "injected failure resetting MySQL @bifrost_applying after transaction".into(),
        ));
    }
    let cleared = cleared_guard_context();
    run(
        deadline,
        "reset MySQL @bifrost_applying and origin context",
        conn.exec_drop(SET_CONTEXT, Params::Positional(cleared)),
    )
    .await?;
    let current = read_context(conn).await?;
    let clean = fault != Some(ApplierFault::CorruptResetVerify)
        && !has_active_applying(&current)
        && current.iter().skip(1).all(|v| matches!(v, Value::NULL));
    if !clean {
        return Err(SyncError::LoopGuardViolation(
            "MySQL @bifrost_applying or origin context failed post-transaction reset verification; connection evicted".into(),
        ));
    }
    Ok(())
}

fn validate_event_origin_and_policy(
    context: &BidirectionalApplyContext,
    batch: &BidirectionalApplyBatch,
    event: &OutboxEvent,
) -> SyncResult<()> {
    match event.origin_node_id.as_deref() {
        Some(origin) if origin == context.target_node_id() => {
            return Err(SyncError::LoopGuardViolation(format!(
                "loopback rejected: event {} originated at target node {:?}",
                event.event_id,
                context.target_node_id()
            )));
        }
        Some(origin) if origin == context.origin_node_id() => {}
        other => {
            return Err(SyncError::InvalidEventOrigin(format!(
                "event {} has invalid origin {:?}, expected {:?}",
                event.event_id,
                other,
                context.origin_node_id()
            )));
        }
    }
    if event.source_generation != context.apply_context().scope.source_generation {
        return Err(SyncError::LeaseLost(format!(
            "event {} generation {} does not match active source_generation {}",
            event.event_id,
            event.source_generation,
            context.apply_context().scope.source_generation
        )));
    }
    let preferred = batch
        .policies
        .get(&event.table_name)
        .map(|p| p.node_priority.preferred_node.as_str());
    if preferred != Some(context.origin_node_id()) && preferred != Some(context.target_node_id()) {
        return Err(SyncError::ConfigurationError(format!(
            "event {} table `{}` lacks a valid shared conflict policy referencing the two nodes",
            event.event_id, event.table_name
        )));
    }
    Ok(())
}

/// Observes absent target keys (`SELECT COUNT(*) ... FOR UPDATE`), signs HMAC absent proofs
/// bound to this exact guarded transaction & fence, and runs full `validate_event_in_guarded_txn`.
#[allow(clippy::too_many_arguments)]
async fn verify_and_attach_absent_proofs(
    conn: &mut Conn,
    deadline: Duration,
    context: &BidirectionalApplyContext,
    spec: &MySqlTargetTableSpec,
    event: &OutboxEvent,
    proof_key: &AuditKey,
    fence: TargetFence,
    txn: &GuardedTxnIdentity,
) -> SyncResult<OutboxEvent> {
    let target = spec.mapping.target();
    let qualified_target = format!("{}.{}", target.schema_name, target.table_name);
    let causality = event
        .causality
        .as_ref()
        .ok_or_else(|| SyncError::ConflictPending("event lacks causal evidence".into()))?;
    let target_node = context.target_node_id();
    let mut completed = event.clone();

    let mut need_absence = Vec::new();
    for entry in &causality.keys {
        match (
            entry.peer_image.is_none(),
            entry.baseline.contains_key(target_node),
        ) {
            (true, false) => need_absence.push(entry.key.clone()),
            (false, true) => {}
            _ => {
                return Err(SyncError::ConflictPending(format!(
                    "event {} has inconsistent peer baseline and peer_image evidence",
                    event.event_id
                )));
            }
        }
    }

    for key in need_absence {
        let (qualified, predicate, params) = row_key_predicate(&target.schema_name, target, &key)?;
        let count: Option<u64> = run(
            deadline,
            "lock and observe target key absence",
            conn.exec_first(
                format!("SELECT COUNT(*) FROM {qualified} WHERE {predicate} FOR UPDATE"),
                Params::Positional(params),
            ),
        )
        .await?;
        let observed = count.ok_or_else(|| {
            SyncError::SchemaMismatch("target absence lock query returned no row".into())
        })?;
        // Only attach confirmed-absent proof when target truly has 0 rows; if a row already exists
        // on target while source thought peer was absent, we treat it as a concurrent conflict
        // below (or fail closed if baseline cannot be established).
        if observed == 0 {
            let proof = PeerImageEvidence::confirmed_absent(
                proof_key,
                &AbsentProofExpectation {
                    target_node_id: target_node,
                    event_id: event.event_id,
                    source_table: &event.table_name,
                    target_table: &qualified_target,
                    key: &key,
                    mapping_fingerprint: spec.mapping.fingerprint(),
                    fence,
                    txn,
                },
                0,
            )?;
            context.attach_absent_peer(&mut completed, &key, proof)?;
        } else {
            // Concurrent row exists on target while source had no peer baseline -> leave peer_image
            // populated with a conflict marker handled by conflict detection (not absent proof).
            return Ok(completed);
        }
    }

    context.validate_event_in_guarded_txn(
        &completed,
        &crate::core::models::GuardedAbsentAuthority {
            target_table: &qualified_target,
            mapping_fingerprint: spec.mapping.fingerprint(),
            fence,
            txn,
        },
    )?;
    Ok(completed)
}

#[derive(Debug, Clone)]
struct PlannedDml {
    event_id: u64,
    source_table: String,
    op: OpType,
    old_key: Option<PkPayload>,
    new_key: Option<PkPayload>,
    target_key: PkPayload,
    write_kind: PlannedWriteKind,
    origin_node_id: String,
    peer_version: RowVersion,
    peer_image: PeerImageEvidence,
}

#[derive(Debug, Clone)]
enum PlannedWriteKind {
    Delete,
    /// Exact PK lock-then-UPDATE-or-INSERT (SPEC §7.6: never REPLACE, never INSERT IGNORE, never ODKU).
    UpsertExact {
        columns: Vec<(String, Value)>,
    },
}

struct BidirectionalTxDraft {
    ack_ready_ids: Vec<u64>,
    pending_handoffs: Vec<ConflictHandoffRecord>,
    newly_applied_ids: Vec<u64>,
    deduplicated_ids: Vec<u64>,
    stats: ApplyStats,
}

enum EventDecision {
    CleanApply {
        deletes: Vec<PlannedDml>,
        upserts: Vec<PlannedDml>,
        row_versions: Vec<TargetRowVersionRecord>,
    },
    ConflictHandoff {
        deletes: Vec<PlannedDml>,
        upserts: Vec<PlannedDml>,
        row_versions: Vec<TargetRowVersionRecord>,
        handoff: Box<ConflictHandoffRecord>,
    },
}

#[allow(clippy::too_many_arguments)]
async fn evaluate_event_conflict_and_plan(
    conn: &mut Conn,
    deadline: Duration,
    managed_schema: &str,
    context: &BidirectionalApplyContext,
    spec: &MySqlTargetTableSpec,
    event: &OutboxEvent,
    policy_version: u64,
    policy: &ConflictPolicy,
    audit_key: &AuditKey,
    target_generation: u64,
    clock: Option<ClockEvidence>,
    ext_cols: &ResolvedExternalColumns,
    effective_packet_limit: u64,
) -> SyncResult<EventDecision> {
    let apply_ctx = context.apply_context();
    let target_node = context.target_node_id();
    let source_node = context.origin_node_id();
    let target_schema = spec.mapping.target();
    let fingerprint = spec.mapping.fingerprint();
    let causality = event
        .causality
        .as_ref()
        .ok_or_else(|| SyncError::ConflictPending("event lacks causal evidence".into()))?;

    let is_pk_move = event.op_type == OpType::Update && event.old_pk != event.new_pk;
    let primary_key = match event.op_type {
        OpType::Delete => event.old_pk.as_ref(),
        OpType::Insert | OpType::Update => event.new_pk.as_ref(),
    }
    .ok_or_else(|| SyncError::ConflictPending("event missing primary key".into()))?;

    // Lock sync_target_row_versions for every affected key of this event.
    let mut locked_versions: BTreeMap<Vec<u8>, Option<TargetRowVersionRecord>> = BTreeMap::new();
    for pk in event.affected_keys()? {
        let pk_bytes = pk.encode()?;
        let digest: [u8; 32] = Sha256::digest(&pk_bytes).into();
        let rec = load_target_row_version_on_conn(
            conn,
            deadline,
            managed_schema,
            &apply_ctx.scope.pipeline_id,
            &event.table_name,
            &digest,
            true,
        )
        .await?;
        locked_versions.insert(pk_bytes, rec);
    }

    let primary_pk_bytes = primary_key.encode()?;
    let primary_evidence = causality
        .keys
        .iter()
        .find(|e| &e.key == primary_key)
        .ok_or_else(|| {
            SyncError::ConflictPending("missing causal key evidence for primary key".into())
        })?;
    let expected_target_baseline = primary_evidence.baseline.get(target_node).copied();
    let current_target_ver = locked_versions
        .get(&primary_pk_bytes)
        .and_then(|opt| opt.as_ref());

    // Check live existence on target business table (locking the PK row with FOR UPDATE).
    let target_row_exists =
        lock_target_pk_exists(conn, deadline, target_schema, primary_key).await?;

    // Determine whether a concurrent target-side change occurred relative to event's peer baseline.
    let mut has_conflict = false;
    let mut generation_mismatch = false;

    if let Some(cur) = current_target_ver {
        match expected_target_baseline {
            None => {
                // Source believed target had no baseline, yet target has versioned history.
                has_conflict = true;
            }
            Some(base) => {
                if base.generation != 0 && cur.local_generation != base.generation {
                    generation_mismatch = true;
                    has_conflict = true;
                } else if cur.local_version > base.version
                    || (base.generation == 0 && cur.local_version > 0)
                {
                    has_conflict = true;
                }
            }
        }
    } else if target_row_exists {
        // Target business row exists without a version ledger row (e.g., concurrent local write
        // not yet reflected in baseline).
        if expected_target_baseline.is_none_or(|b| b.generation == 0 && b.version == 0) {
            has_conflict = true;
        }
    }

    // For PK moves, also inspect old_pk for concurrent target modifications.
    if is_pk_move && let Some(old_pk) = event.old_pk.as_ref() {
        let old_bytes = old_pk.encode()?;
        let old_ev = causality.keys.iter().find(|e| &e.key == old_pk);
        let old_base = old_ev.and_then(|e| e.baseline.get(target_node).copied());
        if let Some(Some(cur_old)) = locked_versions.get(&old_bytes) {
            match old_base {
                None => has_conflict = true,
                Some(b) if b.generation != 0 && cur_old.local_generation != b.generation => {
                    generation_mismatch = true;
                    has_conflict = true;
                }
                Some(b) if cur_old.local_version > b.version => has_conflict = true,
                _ => {}
            }
        }
    }

    if !has_conflict {
        // Clean, non-conflicting causal application.
        let (deletes, upserts, row_versions) = build_clean_apply_plan(
            context,
            spec,
            event,
            primary_evidence.new_version,
            target_generation,
            current_target_ver,
            ext_cols,
            effective_packet_limit,
        )?;
        return Ok(EventDecision::CleanApply {
            deletes,
            upserts,
            row_versions,
        });
    }

    // Conflict path (SPEC §3.8): build deterministic resolution_id & redacted key ID.
    let redacted_key = audit_key.redact(&event.table_name, &primary_pk_bytes);
    let local_gen = current_target_ver.map_or(target_generation, |v| v.local_generation);
    let local_ver = current_target_ver.map_or(0, |v| v.local_version);
    let peer_gen = event.source_generation;
    let peer_ver = primary_evidence.new_version;

    let resolution_id = compute_resolution_id(
        audit_key,
        &event.table_name,
        &primary_pk_bytes,
        policy_version,
        source_node,
        RowVersion {
            generation: peer_gen,
            version: peer_ver,
        },
        target_node,
        RowVersion {
            generation: local_gen,
            version: local_ver,
        },
    );

    // Cross-generation versions are non-comparable (SPEC §3.8.1) -> pause for manual resolution.
    if generation_mismatch {
        return Ok(EventDecision::ConflictHandoff {
            deletes: Vec::new(),
            upserts: Vec::new(),
            row_versions: Vec::new(),
            handoff: build_handoff_record(
                &apply_ctx.scope,
                event,
                resolution_id,
                *redacted_key.as_bytes(),
                policy_version,
                policy,
                ConflictType::MissingEvidence,
                &ConflictResolution::PendingManual,
                local_gen,
                local_ver,
                peer_gen,
                peer_ver,
                false,
                false,
                HANDOFF_STATE_PENDING_MANUAL,
                None,
            ),
        });
    }

    // Infer target's concurrent op & payload from target version ledger.
    let target_is_tombstone = current_target_ver.map_or(!target_row_exists, |v| v.is_tombstone);
    let target_op = if target_is_tombstone {
        OpType::Delete
    } else if expected_target_baseline.is_none_or(|b| b.generation == 0 && b.version == 0) {
        OpType::Insert
    } else {
        OpType::Update
    };
    let target_payload = current_target_ver
        .and_then(|v| v.row_payload.as_deref())
        .map(|bytes| RowPayload::decode(bytes, &fingerprint, RowPayloadLimits::UNBOUNDED))
        .transpose()?;
    let target_time = current_target_ver
        .filter(|v| v.last_event_timestamp_ms > 0)
        .and_then(|v| DateTime::from_timestamp_millis(v.last_event_timestamp_ms));

    // Concurrent DELETE vs DELETE -> merge to a single tombstone (SPEC §3.8.1).
    if event.op_type == OpType::Delete && target_is_tombstone {
        let rv = TargetRowVersionRecord {
            pipeline_id: apply_ctx.scope.pipeline_id.clone(),
            table_name: event.table_name.clone(),
            key_digest: Sha256::digest(&primary_pk_bytes).into(),
            key_payload: primary_pk_bytes,
            local_generation: local_gen,
            local_version: local_ver,
            peer_generation: peer_gen,
            peer_version: peer_ver,
            is_tombstone: true,
            mapping_fingerprint: fingerprint.0,
            row_digest: PeerImageEvidence::tombstone_digest(),
            row_payload: None,
            last_origin_node_id: source_node.to_owned(),
            last_event_timestamp_ms: event.created_at.timestamp_millis(),
        };
        return Ok(EventDecision::ConflictHandoff {
            deletes: Vec::new(),
            upserts: Vec::new(),
            row_versions: vec![rv],
            handoff: build_handoff_record(
                &apply_ctx.scope,
                event,
                resolution_id,
                *redacted_key.as_bytes(),
                policy_version,
                policy,
                ConflictType::DeleteModify,
                &ConflictResolution::Merge,
                local_gen,
                local_ver,
                peer_gen,
                peer_ver,
                true,
                false,
                HANDOFF_STATE_AWAITING_AUDIT,
                None,
            ),
        });
    }

    // UseTimestamp requires non-equal trusted timestamps; equal timestamps cannot prove causality.
    if policy.detect_type == ConflictDetectType::UseTimestamp
        && (target_time.is_none() || clock.is_none() || target_time == Some(event.created_at))
    {
        return Ok(EventDecision::ConflictHandoff {
            deletes: Vec::new(),
            upserts: Vec::new(),
            row_versions: Vec::new(),
            handoff: build_handoff_record(
                &apply_ctx.scope,
                event,
                resolution_id,
                *redacted_key.as_bytes(),
                policy_version,
                policy,
                ConflictType::MissingEvidence,
                &ConflictResolution::PendingManual,
                local_gen,
                local_ver,
                peer_gen,
                peer_ver,
                false,
                false,
                HANDOFF_STATE_PENDING_MANUAL,
                None,
            ),
        });
    }

    // Check field-level merge for `UseChangedData` on non-PK-move concurrent UPDATE vs UPDATE.
    if policy.detect_type == ConflictDetectType::UseChangedData
        && !is_pk_move
        && event.op_type == OpType::Update
        && target_op == OpType::Update
        && let (Some(base_row), Some(src_new), Some(tgt_cur)) = (
            event.old_row_payload.as_ref(),
            event.new_row_payload.as_ref(),
            target_payload.as_ref(),
        )
        && base_row.columns().len() == src_new.columns().len()
        && base_row.columns().len() == tgt_cur.columns().len()
    {
        return resolve_changed_data_update_conflict(
            context,
            spec,
            event,
            policy_version,
            policy,
            clock,
            target_time,
            base_row,
            src_new,
            tgt_cur,
            resolution_id,
            *redacted_key.as_bytes(),
            local_gen,
            local_ver,
            peer_gen,
            peer_ver,
            ext_cols,
            effective_packet_limit,
        );
    }

    // Mandatory row-level conflict classification (DeleteModify, ConcurrentInsert, PrimaryKeyChange, ConcurrentUpdate).
    let same_result = match (&event.new_row_payload, &target_payload) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    };
    let conflict_type = if is_pk_move {
        ConflictType::PrimaryKeyChange
    } else if let Some(ct) =
        ConflictType::for_concurrent_operations(event.op_type, target_op, same_result)
    {
        ct
    } else if same_result {
        // Identical result on concurrent INSERT or UPDATE -> merge with audit.
        let rv = TargetRowVersionRecord {
            pipeline_id: apply_ctx.scope.pipeline_id.clone(),
            table_name: event.table_name.clone(),
            key_digest: Sha256::digest(&primary_pk_bytes).into(),
            key_payload: primary_pk_bytes,
            local_generation: local_gen,
            local_version: local_ver,
            peer_generation: peer_gen,
            peer_version: peer_ver,
            is_tombstone: false,
            mapping_fingerprint: fingerprint.0,
            row_digest: current_target_ver
                .map(|v| v.row_digest)
                .unwrap_or_else(PeerImageEvidence::tombstone_digest),
            row_payload: current_target_ver.and_then(|v| v.row_payload.clone()),
            last_origin_node_id: source_node.to_owned(),
            last_event_timestamp_ms: event.created_at.timestamp_millis(),
        };
        return Ok(EventDecision::ConflictHandoff {
            deletes: Vec::new(),
            upserts: Vec::new(),
            row_versions: vec![rv],
            handoff: build_handoff_record(
                &apply_ctx.scope,
                event,
                resolution_id,
                *redacted_key.as_bytes(),
                policy_version,
                policy,
                ConflictType::ConcurrentUpdate,
                &ConflictResolution::Merge,
                local_gen,
                local_ver,
                peer_gen,
                peer_ver,
                true,
                false,
                HANDOFF_STATE_AWAITING_AUDIT,
                None,
            ),
        });
    } else {
        ConflictType::ConcurrentUpdate
    };

    let resolution = policy.resolve(
        [
            (source_node, Some(event.created_at)),
            (target_node, target_time),
        ],
        clock,
    );

    match &resolution {
        ConflictResolution::PendingManual => Ok(EventDecision::ConflictHandoff {
            deletes: Vec::new(),
            upserts: Vec::new(),
            row_versions: Vec::new(),
            handoff: build_handoff_record(
                &apply_ctx.scope,
                event,
                resolution_id,
                *redacted_key.as_bytes(),
                policy_version,
                policy,
                conflict_type,
                &resolution,
                local_gen,
                local_ver,
                peer_gen,
                peer_ver,
                false,
                false,
                HANDOFF_STATE_PENDING_MANUAL,
                None,
            ),
        }),
        ConflictResolution::NodeWins { node_id } if node_id == source_node => {
            // Source (PG) wins: apply source row/delete onto MySQL, wait for PG unified audit.
            let (deletes, upserts, row_versions) = build_clean_apply_plan(
                context,
                spec,
                event,
                peer_ver,
                local_gen,
                current_target_ver,
                ext_cols,
                effective_packet_limit,
            )?;
            Ok(EventDecision::ConflictHandoff {
                deletes,
                upserts,
                row_versions,
                handoff: build_handoff_record(
                    &apply_ctx.scope,
                    event,
                    resolution_id,
                    *redacted_key.as_bytes(),
                    policy_version,
                    policy,
                    conflict_type,
                    &resolution,
                    local_gen,
                    local_ver,
                    peer_gen,
                    peer_ver,
                    true,
                    false,
                    HANDOFF_STATE_AWAITING_AUDIT,
                    None,
                ),
            })
        }
        ConflictResolution::NodeWins { node_id } if node_id == target_node => {
            // Target (MySQL) wins: keep MySQL row/tombstone intact, record incorporated peer version,
            // persist repair_payload so peer (PG) is repaired before unified audit & ack_ready = 1.
            let repair_payload = current_target_ver.and_then(|v| v.row_payload.clone());
            let rv = TargetRowVersionRecord {
                pipeline_id: apply_ctx.scope.pipeline_id.clone(),
                table_name: event.table_name.clone(),
                key_digest: Sha256::digest(&primary_pk_bytes).into(),
                key_payload: primary_pk_bytes,
                local_generation: local_gen,
                local_version: local_ver,
                peer_generation: peer_gen,
                peer_version: peer_ver,
                is_tombstone: target_is_tombstone,
                mapping_fingerprint: fingerprint.0,
                row_digest: current_target_ver
                    .map(|v| v.row_digest)
                    .unwrap_or_else(PeerImageEvidence::tombstone_digest),
                row_payload: repair_payload.clone(),
                last_origin_node_id: target_node.to_owned(),
                last_event_timestamp_ms: current_target_ver
                    .map_or(0, |v| v.last_event_timestamp_ms),
            };
            Ok(EventDecision::ConflictHandoff {
                deletes: Vec::new(),
                upserts: Vec::new(),
                row_versions: vec![rv],
                handoff: build_handoff_record(
                    &apply_ctx.scope,
                    event,
                    resolution_id,
                    *redacted_key.as_bytes(),
                    policy_version,
                    policy,
                    conflict_type,
                    &resolution,
                    local_gen,
                    local_ver,
                    peer_gen,
                    peer_ver,
                    true,
                    true,
                    HANDOFF_STATE_REPAIRING,
                    repair_payload,
                ),
            })
        }
        _ => Ok(EventDecision::ConflictHandoff {
            deletes: Vec::new(),
            upserts: Vec::new(),
            row_versions: Vec::new(),
            handoff: build_handoff_record(
                &apply_ctx.scope,
                event,
                resolution_id,
                *redacted_key.as_bytes(),
                policy_version,
                policy,
                conflict_type,
                &ConflictResolution::PendingManual,
                local_gen,
                local_ver,
                peer_gen,
                peer_ver,
                false,
                false,
                HANDOFF_STATE_PENDING_MANUAL,
                None,
            ),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_changed_data_update_conflict(
    context: &BidirectionalApplyContext,
    spec: &MySqlTargetTableSpec,
    event: &OutboxEvent,
    policy_version: u64,
    policy: &ConflictPolicy,
    clock: Option<ClockEvidence>,
    target_time: Option<DateTime<Utc>>,
    base_row: &RowPayload,
    src_new: &RowPayload,
    tgt_cur: &RowPayload,
    resolution_id: [u8; 32],
    redacted_key_id: [u8; 32],
    local_gen: u64,
    local_ver: u64,
    peer_gen: u64,
    peer_ver: u64,
    ext_cols: &ResolvedExternalColumns,
    effective_packet_limit: u64,
) -> SyncResult<EventDecision> {
    let apply_ctx = context.apply_context();
    let source_node = context.origin_node_id();
    let target_node = context.target_node_id();
    let fingerprint = spec.mapping.fingerprint();
    let primary_key = event
        .new_pk
        .as_ref()
        .ok_or_else(|| SyncError::ConflictPending("UPDATE missing new_pk".into()))?;
    let primary_pk_bytes = primary_key.encode()?;

    let mut disputed_cols = Vec::new();
    let mut target_only_cols = false;
    let mut source_only_cols = false;
    for idx in 0..base_row.columns().len() {
        let base_c = &base_row.columns()[idx];
        let src_c = &src_new.columns()[idx];
        let tgt_c = &tgt_cur.columns()[idx];
        let src_changed = src_c != base_c;
        let tgt_changed = tgt_c != base_c;
        match (src_changed, tgt_changed) {
            (true, true) => {
                if src_c != tgt_c {
                    disputed_cols.push(idx);
                }
            }
            (true, false) => source_only_cols = true,
            (false, true) => target_only_cols = true,
            (false, false) => {}
        }
    }

    let (resolution, winner_is_source) = if disputed_cols.is_empty() {
        (ConflictResolution::Merge, true)
    } else {
        let res = policy.resolve(
            [
                (source_node, Some(event.created_at)),
                (target_node, target_time),
            ],
            clock,
        );
        match &res {
            ConflictResolution::PendingManual => {
                return Ok(EventDecision::ConflictHandoff {
                    deletes: Vec::new(),
                    upserts: Vec::new(),
                    row_versions: Vec::new(),
                    handoff: build_handoff_record(
                        &apply_ctx.scope,
                        event,
                        resolution_id,
                        redacted_key_id,
                        policy_version,
                        policy,
                        ConflictType::ConcurrentUpdate,
                        &res,
                        local_gen,
                        local_ver,
                        peer_gen,
                        peer_ver,
                        false,
                        false,
                        HANDOFF_STATE_PENDING_MANUAL,
                        None,
                    ),
                });
            }
            ConflictResolution::NodeWins { node_id } => (res.clone(), node_id == source_node),
            ConflictResolution::Merge => (res.clone(), true),
        }
    };

    // Compose the converged row preserving non-conflicting changes from BOTH sides (SPEC §3.8.2).
    let mut merged_cols: Vec<RowColumn> = Vec::with_capacity(base_row.columns().len());
    for idx in 0..base_row.columns().len() {
        let base_c = &base_row.columns()[idx];
        let src_c = &src_new.columns()[idx];
        let tgt_c = &tgt_cur.columns()[idx];
        let src_changed = src_c != base_c;
        let tgt_changed = tgt_c != base_c;
        let chosen = match (src_changed, tgt_changed) {
            (true, false) => src_c.clone(),
            (false, true) => tgt_c.clone(),
            (true, true) => {
                if src_c == tgt_c || winner_is_source {
                    src_c.clone()
                } else {
                    tgt_c.clone()
                }
            }
            (false, false) => tgt_c.clone(),
        };
        merged_cols.push(chosen);
    }
    let merged_row = RowPayload::new(fingerprint, merged_cols);
    let merged_bytes = merged_row.encode(RowPayloadLimits::UNBOUNDED)?;
    let merged_digest: [u8; 32] = Sha256::digest(&merged_bytes).into();

    let mysql_needs_write = &merged_row != tgt_cur;
    let peer_repair_required = &merged_row != src_new
        || target_only_cols
        || (!winner_is_source && !disputed_cols.is_empty());

    let mut upserts = Vec::new();
    if mysql_needs_write {
        let bindings = build_non_key_columns_from_row_payload(
            spec.mapping.target(),
            &spec.mapped_columns,
            &merged_row,
            ext_cols,
            Some(effective_packet_limit),
        )?;
        upserts.push(PlannedDml {
            event_id: event.event_id,
            source_table: event.table_name.clone(),
            op: OpType::Update,
            old_key: event.old_pk.clone(),
            new_key: event.new_pk.clone(),
            target_key: primary_key.clone(),
            write_kind: PlannedWriteKind::UpsertExact {
                columns: bindings.entries().to_vec(),
            },
            origin_node_id: source_node.to_owned(),
            peer_version: RowVersion {
                generation: peer_gen,
                version: peer_ver,
            },
            peer_image: PeerImageEvidence {
                mapping_fingerprint: fingerprint,
                image_digest: merged_digest,
                row: Some(merged_row),
                absent_proof: None,
            },
        });
    }

    let rv = TargetRowVersionRecord {
        pipeline_id: apply_ctx.scope.pipeline_id.clone(),
        table_name: event.table_name.clone(),
        key_digest: Sha256::digest(&primary_pk_bytes).into(),
        key_payload: primary_pk_bytes,
        local_generation: local_gen,
        local_version: local_ver,
        peer_generation: peer_gen,
        peer_version: peer_ver,
        is_tombstone: false,
        mapping_fingerprint: fingerprint.0,
        row_digest: merged_digest,
        row_payload: Some(merged_bytes.clone()),
        last_origin_node_id: if source_only_cols && !target_only_cols && winner_is_source {
            source_node.to_owned()
        } else {
            target_node.to_owned()
        },
        last_event_timestamp_ms: event.created_at.timestamp_millis(),
    };

    let handoff_state = if peer_repair_required {
        HANDOFF_STATE_REPAIRING
    } else {
        HANDOFF_STATE_AWAITING_AUDIT
    };
    let repair_payload = peer_repair_required.then_some(merged_bytes);

    Ok(EventDecision::ConflictHandoff {
        deletes: Vec::new(),
        upserts,
        row_versions: vec![rv],
        handoff: build_handoff_record(
            &apply_ctx.scope,
            event,
            resolution_id,
            redacted_key_id,
            policy_version,
            policy,
            ConflictType::ConcurrentUpdate,
            &resolution,
            local_gen,
            local_ver,
            peer_gen,
            peer_ver,
            true,
            peer_repair_required,
            handoff_state,
            repair_payload,
        ),
    })
}

#[allow(clippy::too_many_arguments)]
fn build_clean_apply_plan(
    context: &BidirectionalApplyContext,
    spec: &MySqlTargetTableSpec,
    event: &OutboxEvent,
    peer_version_num: u64,
    target_generation: u64,
    current_target_ver: Option<&TargetRowVersionRecord>,
    ext_cols: &ResolvedExternalColumns,
    effective_packet_limit: u64,
) -> SyncResult<(
    Vec<PlannedDml>,
    Vec<PlannedDml>,
    Vec<TargetRowVersionRecord>,
)> {
    let apply_ctx = context.apply_context();
    let source_node = context.origin_node_id();
    let fingerprint = spec.mapping.fingerprint();
    let peer_version = RowVersion {
        generation: event.source_generation,
        version: peer_version_num,
    };
    let local_gen = current_target_ver.map_or(target_generation, |v| v.local_generation);
    let local_ver = current_target_ver.map_or(0, |v| v.local_version);

    let mut deletes = Vec::new();
    let mut upserts = Vec::new();
    let mut row_versions = Vec::new();

    match event.op_type {
        OpType::Delete => {
            let old_pk = event
                .old_pk
                .as_ref()
                .ok_or_else(|| SyncError::ConflictPending("DELETE event lacks old_pk".into()))?;
            let old_pk_bytes = old_pk.encode()?;
            let tombstone_img = PeerImageEvidence {
                mapping_fingerprint: fingerprint,
                image_digest: PeerImageEvidence::tombstone_digest(),
                row: None,
                absent_proof: None,
            };
            deletes.push(PlannedDml {
                event_id: event.event_id,
                source_table: event.table_name.clone(),
                op: OpType::Delete,
                old_key: event.old_pk.clone(),
                new_key: None,
                target_key: old_pk.clone(),
                write_kind: PlannedWriteKind::Delete,
                origin_node_id: source_node.to_owned(),
                peer_version,
                peer_image: tombstone_img,
            });
            row_versions.push(TargetRowVersionRecord {
                pipeline_id: apply_ctx.scope.pipeline_id.clone(),
                table_name: event.table_name.clone(),
                key_digest: Sha256::digest(&old_pk_bytes).into(),
                key_payload: old_pk_bytes,
                local_generation: local_gen,
                local_version: local_ver,
                peer_generation: event.source_generation,
                peer_version: peer_version_num,
                is_tombstone: true,
                mapping_fingerprint: fingerprint.0,
                row_digest: PeerImageEvidence::tombstone_digest(),
                row_payload: None,
                last_origin_node_id: source_node.to_owned(),
                last_event_timestamp_ms: event.created_at.timestamp_millis(),
            });
        }
        OpType::Insert | OpType::Update => {
            let new_pk = event
                .new_pk
                .as_ref()
                .ok_or_else(|| SyncError::ConflictPending("INSERT/UPDATE lacks new_pk".into()))?;
            let new_row = event.new_row_payload.as_ref().ok_or_else(|| {
                SyncError::PayloadVerificationFailed("INSERT/UPDATE lacks new_row_payload".into())
            })?;
            let row_bytes = encode_row_preserving_wire(new_row)?;
            let row_digest: [u8; 32] = Sha256::digest(&row_bytes).into();
            let peer_image = PeerImageEvidence {
                mapping_fingerprint: fingerprint,
                image_digest: row_digest,
                row: Some(new_row.clone()),
                absent_proof: None,
            };
            let bindings = build_non_key_columns_from_row_payload(
                spec.mapping.target(),
                &spec.mapped_columns,
                new_row,
                ext_cols,
                Some(effective_packet_limit),
            )?;

            // PK move: delete old key first, then upsert new key.
            if event.op_type == OpType::Update && event.old_pk != event.new_pk {
                let old_pk = event.old_pk.as_ref().ok_or_else(|| {
                    SyncError::ConflictPending("PK-move UPDATE lacks old_pk".into())
                })?;
                let old_pk_bytes = old_pk.encode()?;
                deletes.push(PlannedDml {
                    event_id: event.event_id,
                    source_table: event.table_name.clone(),
                    op: OpType::Update,
                    old_key: event.old_pk.clone(),
                    new_key: event.new_pk.clone(),
                    target_key: old_pk.clone(),
                    write_kind: PlannedWriteKind::Delete,
                    origin_node_id: source_node.to_owned(),
                    peer_version,
                    peer_image: peer_image.clone(),
                });
                row_versions.push(TargetRowVersionRecord {
                    pipeline_id: apply_ctx.scope.pipeline_id.clone(),
                    table_name: event.table_name.clone(),
                    key_digest: Sha256::digest(&old_pk_bytes).into(),
                    key_payload: old_pk_bytes,
                    local_generation: local_gen,
                    local_version: local_ver,
                    peer_generation: event.source_generation,
                    peer_version: peer_version_num,
                    is_tombstone: true,
                    mapping_fingerprint: fingerprint.0,
                    row_digest: PeerImageEvidence::tombstone_digest(),
                    row_payload: None,
                    last_origin_node_id: source_node.to_owned(),
                    last_event_timestamp_ms: event.created_at.timestamp_millis(),
                });
            }

            let new_pk_bytes = new_pk.encode()?;
            upserts.push(PlannedDml {
                event_id: event.event_id,
                source_table: event.table_name.clone(),
                op: event.op_type,
                old_key: event.old_pk.clone(),
                new_key: event.new_pk.clone(),
                target_key: new_pk.clone(),
                write_kind: PlannedWriteKind::UpsertExact {
                    columns: bindings.entries().to_vec(),
                },
                origin_node_id: source_node.to_owned(),
                peer_version,
                peer_image,
            });
            row_versions.push(TargetRowVersionRecord {
                pipeline_id: apply_ctx.scope.pipeline_id.clone(),
                table_name: event.table_name.clone(),
                key_digest: Sha256::digest(&new_pk_bytes).into(),
                key_payload: new_pk_bytes,
                local_generation: local_gen,
                local_version: local_ver,
                peer_generation: event.source_generation,
                peer_version: peer_version_num,
                is_tombstone: false,
                mapping_fingerprint: fingerprint.0,
                row_digest,
                row_payload: Some(row_bytes),
                last_origin_node_id: source_node.to_owned(),
                last_event_timestamp_ms: event.created_at.timestamp_millis(),
            });
        }
    }

    Ok((deletes, upserts, row_versions))
}

async fn execute_planned_dml(
    conn: &mut Conn,
    deadline: Duration,
    spec: &MySqlTargetTableSpec,
    dml: &PlannedDml,
    fault: Option<GuardFault>,
) -> SyncResult<()> {
    let target = spec.mapping.target();
    let statement = ApplyStatement {
        schema: &target.schema_name,
        table: &target.table_name,
        op: dml.op,
        old_key: dml.old_key.as_ref(),
        new_key: dml.new_key.as_ref(),
        origin: &dml.origin_node_id,
        peer_version: dml.peer_version,
        peer_image: &dml.peer_image,
    };

    let (sql, params, expectation) = match &dml.write_kind {
        PlannedWriteKind::Delete => {
            // Lock exact PK before delete; SPEC §7.6 forbids blind delete/replace.
            let exists = lock_target_pk_exists(conn, deadline, target, &dml.target_key).await?;
            if !exists {
                return Err(SyncError::ConflictPending(format!(
                    "expected target row for DELETE on `{}`.`{}` (event {}) is missing",
                    target.schema_name, target.table_name, dml.event_id
                )));
            }
            guarded_dml(target, &dml.target_key, &GuardedWrite::Delete)?
        }
        PlannedWriteKind::UpsertExact { columns } => {
            // SPEC §7.6: Lock PK -> UPDATE if present, else INSERT. Never REPLACE / INSERT IGNORE / ODKU.
            let exists = lock_target_pk_exists(conn, deadline, target, &dml.target_key).await?;
            let borrowed: Vec<(&str, Value)> = columns
                .iter()
                .map(|(k, v)| (k.as_str(), v.clone()))
                .collect();
            let write = if exists {
                GuardedWrite::Update { columns: &borrowed }
            } else {
                GuardedWrite::Insert { columns: &borrowed }
            };
            guarded_dml(target, &dml.target_key, &write)?
        }
    };

    let outcome = guarded_statement_on(conn, &statement, &sql, params, fault).await?;
    let counted = match outcome {
        Ok(counted) => counted,
        Err(SyncError::DataConversionError(msg)) if msg.contains("MySQL error 1062") => {
            // Secondary unique key or concurrent PK collision on business table (SPEC §7.6):
            // NEVER treat as dedup hit; report ConstraintViolation and roll back the batch.
            return Err(SyncError::ConstraintViolation {
                kind: ConstraintKind::Other,
                message: format!(
                    "business table unique/key constraint violation on `{}`.`{}` for event {}: {msg}",
                    target.schema_name, target.table_name, dml.event_id
                ),
            });
        }
        Err(other) => return Err(other),
    };
    let observed = match expectation {
        RowExpectation::Affected => Some(counted.affected),
        RowExpectation::Matched => counted.matched,
    };
    if observed != Some(1) {
        return Err(SyncError::ConflictPending(format!(
            "guarded MySQL {:?} count for event {} on `{}`.`{}` was {:?}, expected exactly 1",
            expectation, dml.event_id, target.schema_name, target.table_name, observed
        )));
    }
    Ok(())
}

async fn apply_one_way_change(
    conn: &mut Conn,
    deadline: Duration,
    target: &TableSchema,
    pk: &PkPayload,
    change: &ChangeRow,
    max_allowed_packet: u64,
) -> SyncResult<u64> {
    let exists = lock_target_pk_exists(conn, deadline, target, pk).await?;
    match change.op_type {
        OpType::Delete => {
            if !exists {
                return Ok(0);
            }
            let (sql, params, _) = guarded_dml(target, pk, &GuardedWrite::Delete)?;
            run(
                deadline,
                "execute one-way MySQL DELETE",
                conn.exec_drop(sql, params),
            )
            .await?;
            Ok(conn.affected_rows())
        }
        OpType::Insert | OpType::Update => {
            let bindings = build_non_key_columns_from_sync_values(
                target,
                &change.values,
                Some(max_allowed_packet),
            )?;
            let borrowed = bindings.as_borrowed();
            let write = if exists {
                GuardedWrite::Update { columns: &borrowed }
            } else {
                GuardedWrite::Insert { columns: &borrowed }
            };
            let (sql, params, expectation) = guarded_dml(target, pk, &write)?;
            run(
                deadline,
                "execute one-way MySQL UPSERT",
                conn.exec_drop(sql, params),
            )
            .await?;
            let observed = match expectation {
                RowExpectation::Affected => Some(conn.affected_rows()),
                RowExpectation::Matched => super::apply_guard::rows_matched(&conn.info()),
            };
            if observed != Some(1) {
                return Err(SyncError::ConflictPending(format!(
                    "one-way MySQL {:?} count was {:?}, expected 1",
                    expectation, observed
                )));
            }
            Ok(1)
        }
    }
}

async fn lock_target_pk_exists(
    conn: &mut Conn,
    deadline: Duration,
    target: &TableSchema,
    pk: &PkPayload,
) -> SyncResult<bool> {
    let (qualified, predicate, params) = row_key_predicate(&target.schema_name, target, pk)?;
    let row: Option<u8> = run(
        deadline,
        "lock exact target primary key",
        conn.exec_first(
            format!("SELECT 1 FROM {qualified} WHERE {predicate} FOR UPDATE"),
            Params::Positional(params),
        ),
    )
    .await?;
    Ok(row.is_some())
}

/// Exact B-track `PgAcker` verification query (Cross-track Contract 1).
pub(crate) async fn verify_ack_ready_rows_b_track_contract(
    conn: &mut Conn,
    deadline: Duration,
    managed_schema: &str,
    scope: &EventScope,
    expected_sorted_ids: &[u64],
) -> SyncResult<()> {
    let applied_table = MySql55Dialect.qualified_name(managed_schema, APPLIED_EVENTS_TABLE)?;
    let placeholders = vec!["?"; expected_sorted_ids.len()].join(", ");
    let sql = format!(
        "SELECT event_id FROM {applied_table} \
         WHERE BINARY pipeline_id = BINARY ? AND BINARY source_node_id = BINARY ? \
           AND source_generation = ? AND ack_ready = 1 AND event_id IN ({placeholders}) \
         ORDER BY event_id FOR UPDATE"
    );
    let mut params = vec![
        Value::from(scope.pipeline_id.as_str()),
        Value::from(scope.source_node_id.as_str()),
        Value::UInt(scope.source_generation),
    ];
    params.extend(expected_sorted_ids.iter().map(|&id| Value::UInt(id)));
    let exact: Vec<u64> = run(
        deadline,
        "verify MySQL ack_ready = 1 event records",
        conn.exec(sql, Params::Positional(params)),
    )
    .await?;
    verify_innodb_table_on_conn(conn, deadline, managed_schema, APPLIED_EVENTS_TABLE).await?;
    if exact != expected_sorted_ids {
        return Err(SyncError::ConflictPending(format!(
            "target lacks exact committed MySQL ACK-ready rows: got {exact:?}, expected {expected_sorted_ids:?}"
        )));
    }
    Ok(())
}

async fn mark_applied_events_ack_ready_on_conn(
    conn: &mut Conn,
    deadline: Duration,
    managed_schema: &str,
    scope: &EventScope,
    event_ids: &[u64],
) -> SyncResult<()> {
    let applied_table = MySql55Dialect.qualified_name(managed_schema, APPLIED_EVENTS_TABLE)?;
    let placeholders = vec!["?"; event_ids.len()].join(", ");
    let mut params = vec![
        Value::from(scope.pipeline_id.as_str()),
        Value::from(scope.source_node_id.as_str()),
        Value::UInt(scope.source_generation),
    ];
    params.extend(event_ids.iter().map(|&id| Value::UInt(id)));
    run(
        deadline,
        "mark MySQL sync_applied_events ack_ready = 1",
        conn.exec_drop(
            format!(
                "UPDATE {applied_table} SET `ack_ready` = 1 \
                 WHERE BINARY `pipeline_id` = BINARY ? \
                   AND BINARY `source_node_id` = BINARY ? \
                   AND `source_generation` = ? \
                   AND `event_id` IN ({placeholders})"
            ),
            Params::Positional(params),
        ),
    )
    .await
}

async fn advance_high_watermark_on_conn(
    conn: &mut Conn,
    deadline: Duration,
    managed_schema: &str,
    context: &ApplyContext,
    target_node_id: &str,
    holder_id: &str,
    max_batch_event_id: u64,
) -> SyncResult<()> {
    let state_table = MySql55Dialect.qualified_name(managed_schema, TARGET_PIPELINE_STATE_TABLE)?;
    run(
        deadline,
        "advance MySQL sync_pipeline_state event_id_high_watermark",
        conn.exec_drop(
            format!(
                "UPDATE {state_table} \
                 SET `event_id_high_watermark` = GREATEST(`event_id_high_watermark`, ?), \
                     `updated_at` = UTC_TIMESTAMP() \
                 WHERE BINARY `pipeline_id` = BINARY ? \
                   AND BINARY `source_node_id` = BINARY ? \
                   AND BINARY `target_node_id` = BINARY ? \
                   AND `source_generation` = ? \
                   AND `lease_epoch` = ? \
                   AND BINARY `holder_id` = BINARY ?"
            ),
            (
                max_batch_event_id,
                context.scope.pipeline_id.as_str(),
                context.scope.source_node_id.as_str(),
                target_node_id,
                context.scope.source_generation,
                context.lease_epoch.0,
                holder_id,
            ),
        ),
    )
    .await?;
    let matched = super::apply_guard::rows_matched(&conn.info());
    if matched != Some(1) {
        return Err(SyncError::LeaseLost(format!(
            "failed to advance event_id_high_watermark under locked fence (matched={matched:?})"
        )));
    }
    Ok(())
}

async fn load_target_row_version_on_conn(
    conn: &mut Conn,
    deadline: Duration,
    managed_schema: &str,
    pipeline_id: &str,
    table_name: &str,
    key_digest: &[u8; 32],
    for_update: bool,
) -> SyncResult<Option<TargetRowVersionRecord>> {
    let table = MySql55Dialect.qualified_name(managed_schema, TARGET_ROW_VERSIONS_TABLE)?;
    let lock = if for_update { " FOR UPDATE" } else { "" };
    let row: Option<Row> = run(
        deadline,
        "read MySQL sync_target_row_versions row",
        conn.exec_first(
            format!(
                "SELECT `pipeline_id`, `table_name`, `key_digest`, `key_payload`, \
                        `local_generation`, `local_version`, `peer_generation`, `peer_version`, \
                        `is_tombstone`, `mapping_fingerprint`, `row_digest`, `row_payload`, \
                        `last_origin_node_id`, `last_event_timestamp_ms` \
                 FROM {table} \
                 WHERE BINARY `pipeline_id` = BINARY ? \
                   AND BINARY `table_name` = BINARY ? \
                   AND `key_digest` = ?{lock}"
            ),
            (pipeline_id, table_name, key_digest.as_slice()),
        ),
    )
    .await?;
    let Some(mut row) = row else {
        return Ok(None);
    };
    Ok(Some(TargetRowVersionRecord {
        pipeline_id: take_string(&mut row, 0, "pipeline_id")?,
        table_name: take_string(&mut row, 1, "table_name")?,
        key_digest: take_bytes32(&mut row, 2, "key_digest")?,
        key_payload: take_bytes(&mut row, 3, "key_payload")?,
        local_generation: take_u64(&mut row, 4, "local_generation")?,
        local_version: take_u64(&mut row, 5, "local_version")?,
        peer_generation: take_u64(&mut row, 6, "peer_generation")?,
        peer_version: take_u64(&mut row, 7, "peer_version")?,
        is_tombstone: take_bool_tinyint(&mut row, 8, "is_tombstone")?,
        mapping_fingerprint: take_bytes32(&mut row, 9, "mapping_fingerprint")?,
        row_digest: take_bytes32(&mut row, 10, "row_digest")?,
        row_payload: take_opt_bytes(&mut row, 11, "row_payload")?,
        last_origin_node_id: take_string(&mut row, 12, "last_origin_node_id")?,
        last_event_timestamp_ms: take_i64(&mut row, 13, "last_event_timestamp_ms")?,
    }))
}

async fn upsert_target_row_version_on_conn(
    conn: &mut Conn,
    deadline: Duration,
    managed_schema: &str,
    rec: &TargetRowVersionRecord,
) -> SyncResult<()> {
    let table = MySql55Dialect.qualified_name(managed_schema, TARGET_ROW_VERSIONS_TABLE)?;
    let exists: Option<u8> = run(
        deadline,
        "lock sync_target_row_versions for upsert",
        conn.exec_first(
            format!(
                "SELECT 1 FROM {table} \
                 WHERE BINARY `pipeline_id` = BINARY ? \
                   AND BINARY `table_name` = BINARY ? \
                   AND `key_digest` = ? FOR UPDATE"
            ),
            (
                rec.pipeline_id.as_str(),
                rec.table_name.as_str(),
                rec.key_digest.as_slice(),
            ),
        ),
    )
    .await?;
    let payload_val = rec.row_payload.clone().map_or(Value::NULL, Value::Bytes);
    if exists.is_some() {
        run(
            deadline,
            "update sync_target_row_versions",
            conn.exec_drop(
                format!(
                    "UPDATE {table} \
                     SET `key_payload` = ?, `local_generation` = ?, `local_version` = ?, \
                         `peer_generation` = ?, `peer_version` = ?, `is_tombstone` = ?, \
                         `mapping_fingerprint` = ?, `row_digest` = ?, `row_payload` = ?, \
                         `last_origin_node_id` = ?, `last_event_timestamp_ms` = ?, \
                         `updated_at` = UTC_TIMESTAMP() \
                     WHERE BINARY `pipeline_id` = BINARY ? \
                       AND BINARY `table_name` = BINARY ? \
                       AND `key_digest` = ?"
                ),
                Params::Positional(vec![
                    Value::Bytes(rec.key_payload.clone()),
                    Value::UInt(rec.local_generation),
                    Value::UInt(rec.local_version),
                    Value::UInt(rec.peer_generation),
                    Value::UInt(rec.peer_version),
                    Value::UInt(u64::from(rec.is_tombstone)),
                    Value::Bytes(rec.mapping_fingerprint.to_vec()),
                    Value::Bytes(rec.row_digest.to_vec()),
                    payload_val,
                    Value::from(rec.last_origin_node_id.as_str()),
                    Value::Int(rec.last_event_timestamp_ms),
                    Value::from(rec.pipeline_id.as_str()),
                    Value::from(rec.table_name.as_str()),
                    Value::Bytes(rec.key_digest.to_vec()),
                ]),
            ),
        )
        .await
    } else {
        run(
            deadline,
            "insert sync_target_row_versions",
            conn.exec_drop(
                format!(
                    "INSERT INTO {table} \
                     (`pipeline_id`, `table_name`, `key_digest`, `key_payload`, \
                      `local_generation`, `local_version`, `peer_generation`, `peer_version`, \
                      `is_tombstone`, `mapping_fingerprint`, `row_digest`, `row_payload`, \
                      `last_origin_node_id`, `last_event_timestamp_ms`, `updated_at`) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP())"
                ),
                Params::Positional(vec![
                    Value::from(rec.pipeline_id.as_str()),
                    Value::from(rec.table_name.as_str()),
                    Value::Bytes(rec.key_digest.to_vec()),
                    Value::Bytes(rec.key_payload.clone()),
                    Value::UInt(rec.local_generation),
                    Value::UInt(rec.local_version),
                    Value::UInt(rec.peer_generation),
                    Value::UInt(rec.peer_version),
                    Value::UInt(u64::from(rec.is_tombstone)),
                    Value::Bytes(rec.mapping_fingerprint.to_vec()),
                    Value::Bytes(rec.row_digest.to_vec()),
                    payload_val,
                    Value::from(rec.last_origin_node_id.as_str()),
                    Value::Int(rec.last_event_timestamp_ms),
                ]),
            ),
        )
        .await
    }
}

async fn load_single_handoff_on_conn(
    conn: &mut Conn,
    deadline: Duration,
    managed_schema: &str,
    scope: &EventScope,
    event_id: u64,
    for_update: bool,
) -> SyncResult<Option<ConflictHandoffRecord>> {
    let table = MySql55Dialect.qualified_name(managed_schema, CONFLICT_HANDOFF_TABLE)?;
    let lock = if for_update { " FOR UPDATE" } else { "" };
    let row: Option<Row> = run(
        deadline,
        "load single MySQL sync_conflict_handoff",
        conn.exec_first(
            format!(
                "SELECT `pipeline_id`, `source_node_id`, `source_generation`, `event_id`, \
                        `resolution_id`, `table_name`, `redacted_key_id`, `policy_version`, \
                        `detect_type`, `resolve_type`, `preferred_node`, `conflict_type`, \
                        `resolution_outcome`, `winner_node_id`, `local_generation`, \
                        `local_version`, `peer_generation`, `peer_version`, \
                        `mysql_applied`, `peer_repair_required`, `peer_repaired`, \
                        `pg_audit_synced`, `handoff_state`, `operator_id`, `repair_payload` \
                 FROM {table} \
                 WHERE BINARY `pipeline_id` = BINARY ? \
                   AND BINARY `source_node_id` = BINARY ? \
                   AND `source_generation` = ? \
                   AND `event_id` = ?{lock}"
            ),
            (
                scope.pipeline_id.as_str(),
                scope.source_node_id.as_str(),
                scope.source_generation,
                event_id,
            ),
        ),
    )
    .await?;
    row.map(decode_handoff_row).transpose()
}

async fn persist_conflict_handoff_on_conn(
    conn: &mut Conn,
    deadline: Duration,
    managed_schema: &str,
    rec: &ConflictHandoffRecord,
) -> SyncResult<()> {
    let table = MySql55Dialect.qualified_name(managed_schema, CONFLICT_HANDOFF_TABLE)?;
    let exists: Option<u8> = run(
        deadline,
        "lock sync_conflict_handoff before insert",
        conn.exec_first(
            format!(
                "SELECT 1 FROM {table} \
                 WHERE BINARY `pipeline_id` = BINARY ? \
                   AND BINARY `source_node_id` = BINARY ? \
                   AND `source_generation` = ? \
                   AND `event_id` = ? FOR UPDATE"
            ),
            (
                rec.pipeline_id.as_str(),
                rec.source_node_id.as_str(),
                rec.source_generation,
                rec.event_id,
            ),
        ),
    )
    .await?;
    if exists.is_some() {
        return Ok(());
    }
    run(
        deadline,
        "insert MySQL sync_conflict_handoff",
        conn.exec_drop(
            format!(
                "INSERT INTO {table} \
                 (`pipeline_id`, `source_node_id`, `source_generation`, `event_id`, \
                  `resolution_id`, `table_name`, `redacted_key_id`, `policy_version`, \
                  `detect_type`, `resolve_type`, `preferred_node`, `conflict_type`, \
                  `resolution_outcome`, `winner_node_id`, `local_generation`, `local_version`, \
                  `peer_generation`, `peer_version`, `mysql_applied`, `peer_repair_required`, \
                  `peer_repaired`, `pg_audit_synced`, `handoff_state`, `operator_id`, \
                  `repair_payload`, `created_at`, `updated_at`) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP(), UTC_TIMESTAMP())"
            ),
            Params::Positional(vec![
                Value::from(rec.pipeline_id.as_str()),
                Value::from(rec.source_node_id.as_str()),
                Value::UInt(rec.source_generation),
                Value::UInt(rec.event_id),
                Value::Bytes(rec.resolution_id.to_vec()),
                Value::from(rec.table_name.as_str()),
                Value::Bytes(rec.redacted_key_id.to_vec()),
                Value::UInt(rec.policy_version),
                Value::from(rec.detect_type.as_str()),
                Value::from(rec.resolve_type.as_str()),
                Value::from(rec.preferred_node.as_str()),
                Value::from(rec.conflict_type.as_str()),
                Value::from(rec.resolution_outcome.as_str()),
                rec.winner_node_id
                    .as_deref()
                    .map_or(Value::NULL, Value::from),
                Value::UInt(rec.local_generation),
                Value::UInt(rec.local_version),
                Value::UInt(rec.peer_generation),
                Value::UInt(rec.peer_version),
                Value::UInt(u64::from(rec.mysql_applied)),
                Value::UInt(u64::from(rec.peer_repair_required)),
                Value::UInt(u64::from(rec.peer_repaired)),
                Value::UInt(u64::from(rec.pg_audit_synced)),
                Value::from(rec.handoff_state.as_str()),
                rec.operator_id.as_deref().map_or(Value::NULL, Value::from),
                rec.repair_payload.clone().map_or(Value::NULL, Value::Bytes),
            ]),
        ),
    )
    .await
}

fn decode_handoff_row(mut row: Row) -> SyncResult<ConflictHandoffRecord> {
    Ok(ConflictHandoffRecord {
        pipeline_id: take_string(&mut row, 0, "pipeline_id")?,
        source_node_id: take_string(&mut row, 1, "source_node_id")?,
        source_generation: take_u64(&mut row, 2, "source_generation")?,
        event_id: take_u64(&mut row, 3, "event_id")?,
        resolution_id: take_bytes32(&mut row, 4, "resolution_id")?,
        table_name: take_string(&mut row, 5, "table_name")?,
        redacted_key_id: take_bytes32(&mut row, 6, "redacted_key_id")?,
        policy_version: take_u64(&mut row, 7, "policy_version")?,
        detect_type: take_string(&mut row, 8, "detect_type")?,
        resolve_type: take_string(&mut row, 9, "resolve_type")?,
        preferred_node: take_string(&mut row, 10, "preferred_node")?,
        conflict_type: take_string(&mut row, 11, "conflict_type")?,
        resolution_outcome: take_string(&mut row, 12, "resolution_outcome")?,
        winner_node_id: take_opt_string(&mut row, 13, "winner_node_id")?,
        local_generation: take_u64(&mut row, 14, "local_generation")?,
        local_version: take_u64(&mut row, 15, "local_version")?,
        peer_generation: take_u64(&mut row, 16, "peer_generation")?,
        peer_version: take_u64(&mut row, 17, "peer_version")?,
        mysql_applied: take_bool_tinyint(&mut row, 18, "mysql_applied")?,
        peer_repair_required: take_bool_tinyint(&mut row, 19, "peer_repair_required")?,
        peer_repaired: take_bool_tinyint(&mut row, 20, "peer_repaired")?,
        pg_audit_synced: take_bool_tinyint(&mut row, 21, "pg_audit_synced")?,
        handoff_state: take_string(&mut row, 22, "handoff_state")?,
        operator_id: take_opt_string(&mut row, 23, "operator_id")?,
        repair_payload: take_opt_bytes(&mut row, 24, "repair_payload")?,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_handoff_record(
    scope: &EventScope,
    event: &OutboxEvent,
    resolution_id: [u8; 32],
    redacted_key_id: [u8; 32],
    policy_version: u64,
    policy: &ConflictPolicy,
    conflict_type: ConflictType,
    resolution: &ConflictResolution,
    local_generation: u64,
    local_version: u64,
    peer_generation: u64,
    peer_version: u64,
    mysql_applied: bool,
    peer_repair_required: bool,
    handoff_state: &str,
    repair_payload: Option<Vec<u8>>,
) -> Box<ConflictHandoffRecord> {
    let (resolution_outcome, winner_node_id) = match resolution {
        ConflictResolution::NodeWins { node_id } => ("node_wins", Some(node_id.clone())),
        ConflictResolution::Merge => ("merge", None),
        ConflictResolution::PendingManual => ("pending_manual", None),
    };
    Box::new(ConflictHandoffRecord {
        pipeline_id: scope.pipeline_id.clone(),
        source_node_id: scope.source_node_id.clone(),
        source_generation: scope.source_generation,
        event_id: event.event_id,
        resolution_id,
        table_name: event.table_name.clone(),
        redacted_key_id,
        policy_version,
        detect_type: detect_type_name(policy.detect_type).to_owned(),
        resolve_type: resolve_type_name(policy.resolve_type).to_owned(),
        preferred_node: policy.node_priority.preferred_node.clone(),
        conflict_type: conflict_type_name(conflict_type).to_owned(),
        resolution_outcome: resolution_outcome.to_owned(),
        winner_node_id,
        local_generation,
        local_version,
        peer_generation,
        peer_version,
        mysql_applied,
        peer_repair_required,
        peer_repaired: false,
        pg_audit_synced: false,
        handoff_state: handoff_state.to_owned(),
        operator_id: None,
        repair_payload,
    })
}

/// Direction-independent deterministic `resolution_id` (SPEC §3.8.2): sorts both nodes by node_id
/// so MySQL -> PG and PG -> MySQL produce the identical 32-byte decision identity.
#[allow(clippy::too_many_arguments)]
pub fn compute_resolution_id(
    audit_key: &AuditKey,
    table_name: &str,
    canonical_pk_bytes: &[u8],
    policy_version: u64,
    node_a: &str,
    ver_a: RowVersion,
    node_b: &str,
    ver_b: RowVersion,
) -> [u8; 32] {
    let mut pairs = [(node_a, ver_a), (node_b, ver_b)];
    pairs.sort_by(|x, y| x.0.cmp(y.0));
    let mut canonical = Vec::new();
    canonical.extend_from_slice(&(table_name.len() as u32).to_be_bytes());
    canonical.extend_from_slice(table_name.as_bytes());
    canonical.extend_from_slice(&(canonical_pk_bytes.len() as u32).to_be_bytes());
    canonical.extend_from_slice(canonical_pk_bytes);
    canonical.extend_from_slice(&policy_version.to_be_bytes());
    for (node, ver) in pairs {
        canonical.extend_from_slice(&(node.len() as u32).to_be_bytes());
        canonical.extend_from_slice(node.as_bytes());
        canonical.extend_from_slice(&ver.generation.to_be_bytes());
        canonical.extend_from_slice(&ver.version.to_be_bytes());
    }
    audit_key.resolution_id(&canonical)
}

fn encode_row_preserving_wire(row: &RowPayload) -> SyncResult<Vec<u8>> {
    match row.wire_bytes() {
        Some(wire) => Ok(wire.to_vec()),
        None => row.encode(RowPayloadLimits::UNBOUNDED),
    }
}

fn encode_optional_row(row: Option<&RowPayload>) -> SyncResult<Option<Vec<u8>>> {
    row.map(encode_row_preserving_wire).transpose()
}

fn detect_type_name(dt: ConflictDetectType) -> &'static str {
    match dt {
        ConflictDetectType::UseChangedData => "use_changed_data",
        ConflictDetectType::UsePkData => "use_pk_data",
        ConflictDetectType::UseOldData => "use_old_data",
        ConflictDetectType::UseTimestamp => "use_timestamp",
        ConflictDetectType::UseVersion => "use_version",
    }
}

fn resolve_type_name(rt: ConflictResolveType) -> &'static str {
    match rt {
        ConflictResolveType::NodePriority => "node_priority",
        ConflictResolveType::NewerWins => "newer_wins",
        ConflictResolveType::Manual => "manual",
    }
}

fn conflict_type_name(ct: ConflictType) -> &'static str {
    match ct {
        ConflictType::ConcurrentInsert => "concurrent_insert",
        ConflictType::ConcurrentUpdate => "concurrent_update",
        ConflictType::DeleteModify => "delete_modify",
        ConflictType::PrimaryKeyChange => "primary_key_change",
        ConflictType::ReconcileDifference => "reconcile_difference",
        ConflictType::MissingEvidence => "missing_evidence",
    }
}

fn error_class_name(error: &SyncError) -> &'static str {
    match error {
        SyncError::ConnectionError(_) => "ConnectionError",
        SyncError::AuthenticationError(_) => "AuthenticationError",
        SyncError::SchemaMismatch(_) => "SchemaMismatch",
        SyncError::DataConversionError(_) => "DataConversionError",
        SyncError::ConstraintViolation { .. } => "ConstraintViolation",
        SyncError::TransactionError { .. } => "TransactionError",
        SyncError::SerializationError(_) => "SerializationError",
        SyncError::ConfigurationError(_) => "ConfigurationError",
        SyncError::UnsupportedOperation(_) => "UnsupportedOperation",
        SyncError::LeaseLost(_) => "LeaseLost",
        SyncError::InvalidEventOrigin(_) => "InvalidEventOrigin",
        SyncError::LoopGuardViolation(_) => "LoopGuardViolation",
        SyncError::PayloadLimitExceeded(_) => "PayloadLimitExceeded",
        SyncError::PayloadVerificationFailed(_) => "PayloadVerificationFailed",
        SyncError::ConflictDetected(_) => "ConflictDetected",
        SyncError::ConflictPending(_) => "ConflictPending",
    }
}

/// Helper to seed a `sync_target_row_versions` entry directly in tests or bootstrap.
pub async fn seed_target_row_version(
    connector: &MySql55Connector,
    managed_schema: &str,
    rec: &TargetRowVersionRecord,
) -> SyncResult<()> {
    let deadline = connector.query_timeout();
    let mut conn = connector.get_conn().await?;
    run(
        deadline,
        "start seed version tx",
        conn.query_drop("START TRANSACTION"),
    )
    .await?;
    let res = upsert_target_row_version_on_conn(&mut conn, deadline, managed_schema, rec).await;
    match res {
        Ok(()) => {
            run(
                deadline,
                "commit seed version tx",
                conn.query_drop("COMMIT"),
            )
            .await
        }
        Err(err) => {
            let _ = run(
                deadline,
                "rollback seed version tx",
                conn.query_drop("ROLLBACK"),
            )
            .await;
            Err(err)
        }
    }
}

/// Helper to inspect a persisted `sync_target_row_versions` row by primary key.
pub async fn read_target_row_version(
    connector: &MySql55Connector,
    managed_schema: &str,
    pipeline_id: &str,
    table_name: &str,
    pk: &PkPayload,
) -> SyncResult<Option<TargetRowVersionRecord>> {
    let deadline = connector.query_timeout();
    let mut conn = connector.get_conn().await?;
    let pk_bytes = pk.encode()?;
    let digest: [u8; 32] = Sha256::digest(&pk_bytes).into();
    load_target_row_version_on_conn(
        &mut conn,
        deadline,
        managed_schema,
        pipeline_id,
        table_name,
        &digest,
        false,
    )
    .await
}

// Keep unused imports clean (VecDeque is reserved if needed, remove if unused).
const _: fn() = || {
    let _: Option<VecDeque<u8>> = None;
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::metadata::{ColumnSchema, ForeignKeySchema, MappingFingerprint};
    use crate::core::models::{LeaseEpoch, PkComponent, SyncValue};
    use crate::core::row_payload::{RowColumnValue, RowTypeTag};

    fn sample_table(name: &str, fks: Vec<ForeignKeySchema>) -> TableSchema {
        let col = |cname: &str, dt: &str, unsigned: bool, nullable: bool| ColumnSchema {
            name: cname.into(),
            data_type: dt.into(),
            nullable,
            unsigned,
            max_length: None,
            precision: None,
            scale: None,
            character_set: None,
            collation: None,
            default_expression: None,
        };
        TableSchema {
            schema_name: "tgt".into(),
            table_name: name.into(),
            storage_engine: Some("InnoDB".into()),
            columns: vec![
                col("id", "bigint", false, false),
                col("u_big", "bigint", true, false),
                col("flag", "tinyint", false, false),
                col("price", "decimal", false, true),
                col("ratio", "double", false, true),
                col("title", "varchar", false, true),
                col("raw_bin", "blob", false, true),
                col("d_col", "date", false, true),
                col("dt_col", "datetime", false, true),
                col("ts_col", "timestamp", false, true),
            ],
            primary_key: vec!["id".into()],
            unique_constraints: vec![],
            foreign_keys: fks,
        }
    }

    #[test]
    fn resolution_id_is_direction_independent() {
        let key = AuditKey::for_pipeline(&[0x33; 32], "pipe-1").unwrap();
        let pk = PkPayload::new(vec![PkComponent::I64(42)]).encode().unwrap();
        let v_pg = RowVersion {
            generation: 2,
            version: 7,
        };
        let v_my = RowVersion {
            generation: 5,
            version: 9,
        };
        let r1 = compute_resolution_id(&key, "orders", &pk, 1, "pg", v_pg, "mysql", v_my);
        let r2 = compute_resolution_id(&key, "orders", &pk, 1, "mysql", v_my, "pg", v_pg);
        assert_eq!(r1, r2);
    }

    #[test]
    fn full_business_column_bindings_cover_all_types_null_binary_and_external() {
        let mut table = sample_table("items", vec![]);
        table.columns[3].precision = Some(28);
        table.columns[3].scale = Some(6);
        let fp = MappingFingerprint([0xaa; 32]);
        let large_bytes = vec![0x00, 0xff, 0x10, 0xfe, 0x00, b'A'];
        let large_sha: [u8; 32] = Sha256::digest(&large_bytes).into();
        let payload = RowPayload::new(
            fp,
            vec![
                RowColumn {
                    type_tag: RowTypeTag::I64,
                    value: RowColumnValue::Inline(b"101".to_vec()),
                },
                RowColumn {
                    type_tag: RowTypeTag::U64,
                    value: RowColumnValue::Inline(u64::MAX.to_string().into_bytes()),
                },
                RowColumn {
                    type_tag: RowTypeTag::Bool,
                    value: RowColumnValue::Inline(b"1".to_vec()),
                },
                RowColumn {
                    type_tag: RowTypeTag::Decimal,
                    value: RowColumnValue::Inline(b"1234567890123456789012.123456".to_vec()),
                },
                RowColumn {
                    type_tag: RowTypeTag::F64,
                    value: RowColumnValue::Null,
                },
                RowColumn {
                    type_tag: RowTypeTag::Text,
                    value: RowColumnValue::Inline(
                        "O'Brien 🚀; DROP TABLE x;--".as_bytes().to_vec(),
                    ),
                },
                RowColumn {
                    type_tag: RowTypeTag::Bytes,
                    value: RowColumnValue::ExternalDigest {
                        byte_len: large_bytes.len() as u64,
                        sha256: large_sha,
                    },
                },
                RowColumn {
                    type_tag: RowTypeTag::Date,
                    value: RowColumnValue::Inline(b"2026-12-07".to_vec()),
                },
                RowColumn {
                    type_tag: RowTypeTag::DateTime,
                    value: RowColumnValue::Inline(b"2026-12-07 18:00:00".to_vec()),
                },
                RowColumn {
                    type_tag: RowTypeTag::Timestamp,
                    value: RowColumnValue::Inline(b"1796637600".to_vec()),
                },
            ],
        );
        let mapped: Vec<String> = table.columns.iter().map(|c| c.name.clone()).collect();

        // Missing external resolution fails closed.
        assert!(matches!(
            build_non_key_columns_from_row_payload(
                &table,
                &mapped,
                &payload,
                &ResolvedExternalColumns::new(),
                Some(1_048_576),
            ),
            Err(SyncError::PayloadVerificationFailed(_))
        ));

        // Tampered external digest fails closed.
        let mut bad_ext = ResolvedExternalColumns::new();
        bad_ext.insert(6, vec![0x00, 0xee, 0x10, 0xfe, 0x00, b'A']);
        assert!(matches!(
            build_non_key_columns_from_row_payload(
                &table,
                &mapped,
                &payload,
                &bad_ext,
                Some(1_048_576),
            ),
            Err(SyncError::PayloadVerificationFailed(_))
        ));

        // Packet ceiling exceeded fails closed.
        let mut good_ext = ResolvedExternalColumns::new();
        good_ext.insert(6, large_bytes.clone());
        assert!(matches!(
            build_non_key_columns_from_row_payload(
                &table,
                &mapped,
                &payload,
                &good_ext,
                Some(1024),
            ),
            Err(SyncError::PayloadLimitExceeded(_))
        ));

        // Valid full conversion succeeds and omits primary key `id`.
        let bindings = build_non_key_columns_from_row_payload(
            &table,
            &mapped,
            &payload,
            &good_ext,
            Some(1_048_576),
        )
        .unwrap();
        assert_eq!(bindings.len(), 9);
        assert_eq!(
            bindings.entries()[0],
            ("u_big".into(), Value::UInt(u64::MAX))
        );
        assert_eq!(bindings.entries()[1], ("flag".into(), Value::Int(1)));
        assert_eq!(bindings.entries()[3], ("ratio".into(), Value::NULL));
        assert_eq!(
            bindings.entries()[5],
            ("raw_bin".into(), Value::Bytes(large_bytes))
        );
    }

    #[test]
    fn sync_values_reject_null_on_not_null_and_out_of_range_timestamp() {
        let table = sample_table("items", vec![]);
        let mut bad_null = indexmap::IndexMap::new();
        bad_null.insert("u_big".into(), SyncValue::Null);
        assert!(matches!(
            build_non_key_columns_from_sync_values(&table, &bad_null, None),
            Err(SyncError::DataConversionError(_))
        ));

        let mut bad_ts = indexmap::IndexMap::new();
        bad_ts.insert(
            "ts_col".into(),
            SyncValue::DateTime(DateTime::from_timestamp(2_200_000_000, 0).unwrap()),
        );
        assert!(matches!(
            build_non_key_columns_from_sync_values(&table, &bad_ts, None),
            Err(SyncError::DataConversionError(_))
        ));
    }

    #[test]
    fn cleanup_receipt_rejects_invalid_endpoint_or_zero_fence_seq() {
        let ctx = ApplyContext {
            scope: EventScope {
                pipeline_id: "p1".into(),
                source_node_id: "pg".into(),
                source_generation: 3,
            },
            lease_epoch: LeaseEpoch(2),
        };
        let acked = AckedEvents::new(ctx, 7, vec![10, 20]).unwrap();
        assert!(matches!(
            MySqlTargetCleanupReceipt::from_committed_tx(
                &acked,
                1,
                "127.0.0.1".into(),
                3306,
                "db".into(),
                "db".into(),
                "mysql".into(),
                0,
                2
            ),
            Err(SyncError::LeaseLost(_))
        ));
        let ok = MySqlTargetCleanupReceipt::from_committed_tx(
            &acked,
            42,
            "127.0.0.1".into(),
            3306,
            "db".into(),
            "db".into(),
            "mysql".into(),
            9,
            2,
        )
        .unwrap();
        assert_eq!(ok.server_id(), 42);
        assert_eq!(ok.target_fence_seq(), 9);
        assert_eq!(ok.deleted_applied_rows(), 2);
        assert_eq!(ok.cleaned_event_ids(), &[10, 20]);
    }
}
