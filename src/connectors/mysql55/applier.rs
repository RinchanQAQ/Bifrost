//! MySQL 5.5 bidirectional & one-way target applier (PLAN §3.5, SPEC §3.4, §3.7, §3.8, §7.6, §8.1.1, §11).
//!
//! Guarantees enforced in every target write transaction:
//! - B1: Physical DML loop-guard scope (`I`/`U`/`D`, exact old/new keys, row/tombstone digest)
//!   matches production `AFTER INSERT/UPDATE/DELETE` triggers, and the live MySQL `USER()` is
//!   verified against any installed production bidirectional trigger's dedicated `apply_username`;
//! - B2: Transaction-scoped shared MDL is acquired on every participating business table, system
//!   table, and production trigger side-effect table (`sync_capture_versions`, `sync_outbox`)
//!   BEFORE verifying `ENGINE = 'InnoDB'` and issuing the first write DML;
//! - B3: Conflict detection locks and reads BOTH the live target business row (all mapped columns)
//!   and the authoritative local capture version (`sync_capture_versions` merged with
//!   `sync_target_row_versions`), using the live row for field-level merge and `repair_payload`;
//! - B4: Per-`(table, pk)` causal coalescing across `E_new` eliminates intra-batch delete-before-write
//!   resurrection (`UPDATE -> DELETE`, `INSERT -> DELETE`) and chained PK moves (`A -> B -> C`)
//!   before FK topological scheduling;
//! - B5: Conflict completion (`ack_ready = 1`) requires a [`PgCommittedConflictProof`] verified
//!   against committed PostgreSQL `sync_conflict_audit` and (when needed) repaired PG business rows;
//! - M1/M2/M3/m1: Unconditional causal validation even when target row is present, timezone-safe
//!   `TIMESTAMP` reads/writes (`FROM_UNIXTIME(?)` / `UNIX_TIMESTAMP`), ordered mapping fingerprint
//!   binding, and `@@lower_case_table_names`-aware metadata resolution.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use mysql_async::{Conn, Params, Row, Value, prelude::Queryable};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};

use crate::connectors::postgres::cleanup::PgEndpointIdentity;
use crate::core::conflict::{
    AbsentProofExpectation, AuditKey, ClockEvidence, ConflictDetectType, ConflictPolicy,
    ConflictResolution, ConflictResolveType, ConflictType, GuardedTxnIdentity, PeerImageEvidence,
    RowVersion, TargetFence,
};
use crate::core::errors::{ConstraintKind, SyncError, SyncResult, TransactionKind};
use crate::core::metadata::{MappingFingerprint, ReferentialAction, TableSchema};
use crate::core::models::{
    AckedEvents, ApplyBatch, ApplyContext, ApplyStats, BidirectionalApplyBatch,
    BidirectionalApplyContext, ChangeRow, CleanedEvents, CommittedEvents, EventChangeMapping,
    EventScope, LeaseEpoch, OpType, OutboxEvent, PkComponent, PkPayload, TargetWatermark,
};
use crate::core::row_payload::{
    RowColumn, RowColumnValue, RowPayload, RowPayloadLimits, RowTypeTag,
};
use crate::core::traits::{DdlDialect, TargetApplier};

use super::apply_guard::{
    ApplyStatement, GuardFault, GuardedTargetMapping, GuardedWrite, ResolvedExternalColumns,
    RowExpectation, SET_CONTEXT, build_non_key_columns_from_row_payload,
    build_non_key_columns_from_sync_values, compute_ordered_mapping_fingerprint, guarded_dml,
    guarded_statement_on, has_active_applying, read_context, target_column_wire_tag,
};
use super::dialect::{CAPTURE_VERSIONS_TABLE, MySql55Dialect, OUTBOX_TABLE, canonical_row_bytes};
use super::metadata::ensure_table_trigger_privilege;
use super::reader::row_key_predicate;
use super::target_schema::{
    APPLIED_EVENTS_TABLE, CONFLICT_HANDOFF_TABLE, ConflictHandoffRecord, DEAD_LETTER_TABLE,
    MySql55TargetSchemaManager, MySqlPipelineStateRow, TARGET_PIPELINE_STATE_TABLE,
    TARGET_ROW_VERSIONS_TABLE, TargetRowVersionRecord, acquire_mdl_and_verify_innodb_tables,
    mysql_server_identifier_eq, read_pipeline_state_on_conn, take_bool_tinyint, take_bytes,
    take_bytes32, take_i64, take_opt_bytes, take_opt_string, take_string, take_u64,
    verify_innodb_table_on_conn, verify_live_database_and_server_id,
};
use super::trigger::{InstalledCapture, TriggerManager};
use super::{MySql55Connector, run, validate_link_node_ids, validate_node_id};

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
    PauseThenFailBeforeCommit,
}

/// Verified mapping specification for one target table handled by [`MySql55TargetApplier`].
///
/// Enforces M3: `mapped_columns` order and `mapping.fingerprint()` are strictly bound together so
/// swapping even two identically typed columns fails closed.
#[derive(Debug, Clone)]
pub struct MySqlTargetTableSpec {
    source_table: String,
    mapping: GuardedTargetMapping,
    /// Target column names in the exact column order of `RowPayload` (must cover all PK columns).
    mapped_columns: Vec<String>,
    /// Source table names that this table references via foreign keys (parent tables).
    parent_source_tables: Vec<String>,
    capture: Option<InstalledCapture>,
}

impl MySqlTargetTableSpec {
    /// Creates a verified target table spec and requires `mapping.fingerprint()` to match
    /// [`compute_ordered_mapping_fingerprint`] for the exact `mapped_columns` order (review M3).
    pub fn new(
        mapping: GuardedTargetMapping,
        mapped_columns: Vec<String>,
        parent_source_tables: Vec<String>,
    ) -> SyncResult<Self> {
        validate_fk_actions(mapping.target())?;
        let expected_fp = compute_ordered_mapping_fingerprint(
            mapping.source_table(),
            mapping.target(),
            &mapped_columns,
        )?;
        if mapping.fingerprint() != expected_fp {
            return Err(SyncError::SchemaMismatch(format!(
                "mapping fingerprint for `{}` does not match ordered target columns {:?} (possible column-order mismatch)",
                mapping.source_table(),
                mapped_columns
            )));
        }
        Ok(Self {
            source_table: mapping.source_table().to_owned(),
            mapping,
            mapped_columns,
            parent_source_tables,
            capture: None,
        })
    }

    /// Derives the bind order and writer identity from a verified production capture.
    pub fn from_installed_capture(
        mapping: GuardedTargetMapping,
        capture: InstalledCapture,
        parent_source_tables: Vec<String>,
    ) -> SyncResult<Self> {
        let layout = &capture.capture().layout;
        if mapping.target() != capture.table() {
            return Err(SyncError::SchemaMismatch(
                "capture is for a different MySQL target table".into(),
            ));
        }
        validate_fk_actions(mapping.target())?;
        let ordered_columns = layout
            .columns
            .iter()
            .map(|(column, _)| column.name.clone())
            .collect::<Vec<_>>();
        if mapping.fingerprint() != layout.fingerprint
            || mapping.fingerprint()
                != compute_ordered_mapping_fingerprint(
                    mapping.source_table(),
                    mapping.target(),
                    &ordered_columns,
                )?
        {
            return Err(SyncError::SchemaMismatch(format!(
                "mapping fingerprint for `{}` diverges from verified MySql55RowLayout fingerprint",
                mapping.source_table()
            )));
        }
        let target = mapping.target();
        let mut mapped_columns = Vec::with_capacity(layout.columns.len());
        let mut seen = BTreeSet::new();
        for (layout_col, expected_tag) in &layout.columns {
            if !seen.insert(layout_col.name.as_str()) {
                return Err(SyncError::ConfigurationError(format!(
                    "duplicate column {:?} in MySql55RowLayout",
                    layout_col.name
                )));
            }
            let target_col = target
                .columns
                .iter()
                .find(|c| c.name == layout_col.name)
                .ok_or_else(|| {
                    SyncError::SchemaMismatch(format!(
                        "layout column {:?} missing from target `{}`.`{}`",
                        layout_col.name, target.schema_name, target.table_name
                    ))
                })?;
            let actual_tag = target_column_wire_tag(target_col)?;
            if actual_tag != *expected_tag {
                return Err(SyncError::SchemaMismatch(format!(
                    "layout column {:?} wire type {:?} mismatches target {:?}",
                    layout_col.name, expected_tag, actual_tag
                )));
            }
            mapped_columns.push(layout_col.name.clone());
        }
        for pk in &target.primary_key {
            if !seen.contains(pk.as_str()) {
                return Err(SyncError::ConfigurationError(format!(
                    "primary key column {pk:?} missing from MySql55RowLayout"
                )));
            }
        }
        Ok(Self {
            source_table: mapping.source_table().to_owned(),
            mapping,
            mapped_columns,
            parent_source_tables,
            capture: Some(capture),
        })
    }
}

fn validate_fk_actions(target: &TableSchema) -> SyncResult<()> {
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
    Ok(())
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

/// Unforgeable proof that PostgreSQL durably committed both the unified `sync_conflict_audit`
/// row (with `audit_state = 'converged'`) AND any required PG-side business row repair (review B5).
///
/// Has private fields and can ONLY be constructed by querying committed state on a live
/// PostgreSQL connection via [`Self::inspect_committed_pg`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgCommittedConflictProof {
    pipeline_id: String,
    source_node_id: String,
    source_generation: u64,
    event_id: u64,
    resolution_id: [u8; 32],
    table_name: String,
    policy_version: u64,
    local_generation: u64,
    local_version: u64,
    peer_generation: u64,
    peer_version: u64,
    peer_repaired_verified: bool,
    operator_id: Option<String>,
    pg_endpoint: PgEndpointIdentity,
    pg_business_schema: Option<String>,
    mapping_fingerprint: MappingFingerprint,
    target_node: String,
    repair_payload: Option<Vec<u8>>,
}

/// Identifies the PostgreSQL row addressed by a durable handoff.
#[derive(Debug, Clone)]
pub struct PgRepairRowExpectation {
    pub pg_business_schema: String,
    pub key: PkPayload,
}

/// Committed MySQL row image or tombstone to apply back to PostgreSQL.
#[derive(Debug, Clone)]
pub struct PgRepairImage {
    pub key: PkPayload,
    pub row_payload: Option<Vec<u8>>,
}

const PK_MOVE_REPAIR_VERSION: u8 = 1;

/// Loads both repair images for a target-winning primary-key move in new-key, old-key order.
pub fn primary_key_move_repair_images(
    handoff: &ConflictHandoffRecord,
) -> SyncResult<[PgRepairImage; 2]> {
    let invalid = || SyncError::PayloadVerificationFailed("invalid primary-key move repair".into());
    if handoff.conflict_type != conflict_type_name(ConflictType::PrimaryKeyChange)
        || !handoff.peer_repair_required
    {
        return Err(invalid());
    }
    let Some((&PK_MOVE_REPAIR_VERSION, mut data)) = handoff
        .repair_payload
        .as_deref()
        .and_then(<[u8]>::split_first)
    else {
        return Err(invalid());
    };
    let mut take_field = || -> SyncResult<&[u8]> {
        let (length, rest) = data.split_at_checked(4).ok_or_else(invalid)?;
        let length = u32::from_be_bytes(length.try_into().expect("four-byte length"));
        let (field, rest) = rest.split_at_checked(length as usize).ok_or_else(invalid)?;
        data = rest;
        Ok(field)
    };
    let mut take_image = || -> SyncResult<PgRepairImage> {
        let key = PkPayload::decode(take_field()?)?;
        let row = take_field()?;
        Ok(PgRepairImage {
            key,
            row_payload: (!row.is_empty()).then(|| row.to_vec()),
        })
    };
    let images = [take_image()?, take_image()?];
    if !data.is_empty() || images[0].key == images[1].key {
        return Err(invalid());
    }
    Ok(images)
}

fn encode_primary_key_move_repair(keys: [&InBatchKeyState; 2]) -> SyncResult<Vec<u8>> {
    let mut payload = vec![PK_MOVE_REPAIR_VERSION];
    for state in keys {
        let key = state.pk.encode()?;
        let row = encode_optional_row(state.current_row.as_ref())?;
        for field in [key.as_slice(), row.as_deref().unwrap_or_default()] {
            let length = u32::try_from(field.len()).map_err(|_| {
                SyncError::PayloadLimitExceeded("primary-key move repair field exceeds u32".into())
            })?;
            payload.extend_from_slice(&length.to_be_bytes());
            payload.extend_from_slice(field);
        }
    }
    Ok(payload)
}

impl PgCommittedConflictProof {
    /// Verifies the production PG audit and the durable repair image in one committed snapshot.
    /// The source client and audit key are the pipeline's configured source connection and key.
    pub async fn inspect_committed_pg(
        pg_client: &mut tokio_postgres::Client,
        pg_schema: &str,
        handoff: &ConflictHandoffRecord,
        spec: &MySqlTargetTableSpec,
        audit_key: &AuditKey,
        repair_expectation: Option<&PgRepairRowExpectation>,
    ) -> SyncResult<Self> {
        validate_pg_ident(pg_schema)?;
        if handoff.handoff_state == HANDOFF_STATE_PENDING_MANUAL {
            return Err(SyncError::ConflictPending(format!(
                "event {} is still PENDING_MANUAL; cannot issue PG committed conflict proof",
                handoff.event_id
            )));
        }
        if !handoff.mysql_applied {
            return Err(SyncError::ConflictPending(format!(
                "event {} has not completed MySQL application",
                handoff.event_id
            )));
        }
        if handoff.peer_repair_required && repair_expectation.is_none() {
            return Err(SyncError::ConflictPending(format!(
                "event {} requires PG business-row repair verification before marking ack_ready = 1",
                handoff.event_id
            )));
        }

        let pg_client = pg_client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
            .read_only(true)
            .start()
            .await
            .map_err(pg_proof_error)?;

        // Verify PG endpoint identity & persistent audit table.
        let id_row = pg_client
            .query_one(
                "SELECT (SELECT system_identifier FROM pg_control_system()), current_database()",
                &[],
            )
            .await
            .map_err(|e| {
                SyncError::ConnectionError(format!(
                    "read PG endpoint identity for audit proof: {e}"
                ))
            })?;
        let pg_system_identifier: i64 = id_row.try_get(0).map_err(pg_proof_error)?;
        let pg_database_name: String = id_row.try_get(1).map_err(pg_proof_error)?;

        verify_pg_permanent_table(&pg_client, pg_schema, "sync_conflict_audit").await?;

        let audit_q = format!(
            "\"{}\".\"sync_conflict_audit\"",
            pg_schema.replace('"', "\"\"")
        );
        let audit_row = pg_client
            .query_opt(
                &format!(
                    "SELECT pipeline_id, source_node_id, source_generation::TEXT, source_event_id::TEXT, \
                            table_name, source_version::TEXT, peer_generation::TEXT, peer_version::TEXT, \
                            repaired_node, audit_state, operator_id, peer_node_id, redacted_pk_id, \
                            detect_type, resolve_type, conflict_type, resolution_outcome, winner_node_id, xmin::text \
                     FROM {audit_q} \
                     WHERE resolution_id = $1 AND pipeline_id = $2"
                ),
                &[&handoff.resolution_id.as_slice(), &handoff.pipeline_id],
            )
            .await
            .map_err(|e| {
                SyncError::TransactionError {
                    kind: TransactionKind::Other,
                    message: format!("query PG sync_conflict_audit failed: {e}"),
                }
            })?;
        let Some(row) = audit_row else {
            return Err(SyncError::ConflictPending(format!(
                "committed PG sync_conflict_audit row missing for event {} (uncommitted or rolled back)",
                handoff.event_id
            )));
        };

        let pg_pipeline_id: String = row.try_get(0).map_err(pg_proof_error)?;
        let pg_source_node: String = row.try_get(1).map_err(pg_proof_error)?;
        let pg_source_gen: u64 = parse_pg_u64_text(
            &row.try_get::<_, String>(2).map_err(pg_proof_error)?,
            "source_generation",
        )?;
        let pg_event_id: u64 = parse_pg_u64_text(
            &row.try_get::<_, String>(3).map_err(pg_proof_error)?,
            "event_id",
        )?;
        let pg_table: String = row.try_get(4).map_err(pg_proof_error)?;
        let pg_source_version = parse_pg_u64_text(
            &row.try_get::<_, String>(5).map_err(pg_proof_error)?,
            "source_version",
        )?;
        let pg_target_gen = parse_pg_u64_text(
            &row.try_get::<_, String>(6).map_err(pg_proof_error)?,
            "peer_generation",
        )?;
        let pg_target_ver = parse_pg_u64_text(
            &row.try_get::<_, String>(7).map_err(pg_proof_error)?,
            "peer_version",
        )?;
        let repaired_node: Option<String> = row.try_get(8).map_err(pg_proof_error)?;
        let pg_audit_state: String = row.try_get(9).map_err(pg_proof_error)?;
        let operator_id: Option<String> = row.try_get(10).map_err(pg_proof_error)?;
        let target_node: String = row.try_get(11).map_err(pg_proof_error)?;
        let redacted_pk: Vec<u8> = row.try_get(12).map_err(pg_proof_error)?;
        let detect_type: String = row.try_get(13).map_err(pg_proof_error)?;
        let resolve_type: String = row.try_get(14).map_err(pg_proof_error)?;
        let conflict_type: String = row.try_get(15).map_err(pg_proof_error)?;
        let resolution_outcome: String = row.try_get(16).map_err(pg_proof_error)?;
        let winner_node: Option<String> = row.try_get(17).map_err(pg_proof_error)?;
        validate_link_node_ids(&pg_source_node, &target_node, SyncError::ConflictPending)?;
        if let Some(winner) = winner_node.as_deref() {
            validate_node_id(
                winner,
                "sync_conflict_audit.winner_node_id",
                SyncError::ConflictPending,
            )?;
        }
        let pg_peer_repaired = repaired_node.as_deref() == Some(&handoff.source_node_id);

        if pg_pipeline_id != handoff.pipeline_id
            || pg_source_node != handoff.source_node_id
            || pg_source_gen != handoff.source_generation
            || pg_event_id != handoff.event_id
            || pg_table != handoff.table_name
            || pg_source_version != handoff.peer_version
            || pg_target_gen != handoff.local_generation
            || pg_target_ver != handoff.local_version
            || redacted_pk != handoff.redacted_key_id
            || detect_type != handoff.detect_type
            || resolve_type != handoff.resolve_type
            || conflict_type != handoff.conflict_type
            || resolution_outcome != handoff.resolution_outcome
            || winner_node != handoff.winner_node_id
            || pg_audit_state != "converged"
        {
            return Err(SyncError::ConflictPending(format!(
                "PG sync_conflict_audit row for event {} is not converged or mismatches handoff evidence",
                handoff.event_id
            )));
        }
        if handoff.peer_repair_required && !pg_peer_repaired {
            return Err(SyncError::ConflictPending(format!(
                "PG sync_conflict_audit row for event {} does not record repair of the source node",
                handoff.event_id
            )));
        }

        if spec.source_table != handoff.table_name {
            return Err(SyncError::ConflictPending(
                "PG proof mapping does not address the durable MySQL handoff".into(),
            ));
        }
        if handoff.peer_repair_required {
            let exp = repair_expectation.expect("checked above");
            if audit_key
                .redact(&handoff.table_name, &exp.key.encode()?)
                .as_bytes()
                != &handoff.redacted_key_id
            {
                return Err(SyncError::ConflictPending(
                    "PG repair key differs from the durable handoff".into(),
                ));
            }
            validate_pg_ident(&exp.pg_business_schema)?;
            validate_pg_ident(&handoff.table_name)?;
            verify_pg_permanent_table(&pg_client, &exp.pg_business_schema, &handoff.table_name)
                .await?;
            let table = format!("\"{}\".\"{}\"", exp.pg_business_schema, handoff.table_name);
            let verification = PgRepairVerification {
                client: &pg_client,
                managed_schema: pg_schema,
                table: &table,
                spec,
                handoff,
                audit_xid: row.try_get(18).map_err(pg_proof_error)?,
            };
            if handoff.conflict_type == conflict_type_name(ConflictType::PrimaryKeyChange) {
                let images = primary_key_move_repair_images(handoff)?;
                if images[0].key != exp.key {
                    return Err(SyncError::ConflictPending(
                        "PG repair new key differs from the durable handoff".into(),
                    ));
                }
                for image in &images {
                    verification
                        .verify(&image.key, image.row_payload.as_deref())
                        .await?;
                }
            } else {
                verification
                    .verify(&exp.key, handoff.repair_payload.as_deref())
                    .await?;
            }
        }

        let pg_endpoint = PgEndpointIdentity::from_live_tx(
            pg_system_identifier,
            pg_database_name,
            pg_schema.to_owned(),
            handoff.source_node_id.clone(),
        )?;

        pg_client.commit().await.map_err(pg_proof_error)?;
        Ok(Self {
            pipeline_id: handoff.pipeline_id.clone(),
            source_node_id: handoff.source_node_id.clone(),
            source_generation: handoff.source_generation,
            event_id: handoff.event_id,
            resolution_id: handoff.resolution_id,
            table_name: handoff.table_name.clone(),
            policy_version: handoff.policy_version,
            local_generation: handoff.local_generation,
            local_version: handoff.local_version,
            peer_generation: handoff.peer_generation,
            peer_version: handoff.peer_version,
            peer_repaired_verified: !handoff.peer_repair_required || pg_peer_repaired,
            operator_id,
            pg_endpoint,
            pg_business_schema: repair_expectation
                .filter(|_| handoff.peer_repair_required)
                .map(|exp| exp.pg_business_schema.clone()),
            mapping_fingerprint: spec.mapping.fingerprint(),
            target_node,
            repair_payload: handoff.repair_payload.clone(),
        })
    }

    pub fn event_id(&self) -> u64 {
        self.event_id
    }

    pub fn resolution_id(&self) -> [u8; 32] {
        self.resolution_id
    }

    pub fn pg_endpoint(&self) -> &PgEndpointIdentity {
        &self.pg_endpoint
    }

    pub fn pg_system_identifier(&self) -> i64 {
        self.pg_endpoint.system_identifier()
    }

    pub fn pg_database_name(&self) -> &str {
        self.pg_endpoint.database_name()
    }
}

/// Unforgeable receipt proving that every listed event is durably committed in MySQL 5.5 with
/// `sync_applied_events.ack_ready = 1` under the active `sync_pipeline_state` InnoDB fence.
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

#[derive(Debug, Clone)]
struct PgConflictSource {
    endpoint: PgEndpointIdentity,
    business_schemas: BTreeMap<String, String>,
}

/// MySQL 5.5 target applier for both bidirectional (`PG -> MySQL`) and one-way paths.
#[derive(Debug, Clone)]
pub struct MySql55TargetApplier {
    connector: MySql55Connector,
    managed_schema: String,
    target_node_id: String,
    holder_id: String,
    expected_writer_username: Option<String>,
    pg_conflict_source: Option<PgConflictSource>,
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
        validate_node_id(
            &target_node_id,
            "target_node_id",
            SyncError::ConfigurationError,
        )?;
        if holder_id.trim().is_empty() {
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
            expected_writer_username: None,
            pg_conflict_source: None,
            tables,
            topo_order,
            topo_rank,
        })
    }

    /// Pins the PostgreSQL source identity and per-table business schemas at pipeline setup.
    /// Derive the identity from the configured source connector, independently of any proof.
    pub fn with_pg_conflict_source(
        mut self,
        endpoint: PgEndpointIdentity,
        business_schemas: BTreeMap<String, String>,
    ) -> SyncResult<Self> {
        validate_link_node_ids(
            endpoint.node_id(),
            &self.target_node_id,
            SyncError::ConfigurationError,
        )?;
        if self.pg_conflict_source.is_some() || business_schemas.is_empty() {
            return Err(SyncError::ConfigurationError(
                "the MySQL applier requires one immutable PG conflict source with table mappings"
                    .into(),
            ));
        }
        for (table, schema) in &business_schemas {
            if !self.tables.contains_key(table) {
                return Err(SyncError::ConfigurationError(format!(
                    "PG conflict source maps unknown table {table:?}"
                )));
            }
            validate_pg_ident(schema)?;
        }
        self.pg_conflict_source = Some(PgConflictSource {
            endpoint,
            business_schemas,
        });
        Ok(self)
    }

    /// Explicitly binds the dedicated MySQL replication writer username (review B1).
    /// Even when unset, any installed production bidirectional trigger on target tables is still
    /// inspected and its configured `apply_username` enforced against live `USER()`.
    pub fn with_expected_writer_username(
        mut self,
        username: impl Into<String>,
    ) -> SyncResult<Self> {
        let username = username.into();
        if username.trim().is_empty() {
            return Err(SyncError::ConfigurationError(
                "expected writer username cannot be empty".into(),
            ));
        }
        self.expected_writer_username = Some(username);
        Ok(self)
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
        validate_node_id(
            &apply_ctx.scope.pipeline_id,
            "pipeline_id",
            SyncError::ConfigurationError,
        )?;
        validate_link_node_ids(
            &apply_ctx.scope.source_node_id,
            &self.target_node_id,
            SyncError::ConfigurationError,
        )?;
        if batch.batch.scope() != &apply_ctx.scope || apply_ctx.lease_epoch.0 == 0 {
            return Err(SyncError::ConfigurationError(
                "apply context must match batch scope and carry an active lease_epoch".into(),
            ));
        }

        // Pre-transaction validation of origin, policy, table registration, and M1 causal shape.
        let mut batch_tables: BTreeSet<&str> = BTreeSet::new();
        for event in batch.batch.events() {
            validate_event_origin_and_policy(context, batch, event)?;
            let spec = self.table_spec(&event.table_name)?;
            validate_event_causal_baseline_shape(context, spec, event)?;
            batch_tables.insert(event.table_name.as_str());
        }

        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;

        let session_info = match prepare_clean_target_conn(
            &mut conn,
            deadline,
            &self.connector,
            self.expected_writer_username.as_deref(),
        )
        .await
        {
            Ok(info) => info,
            Err(err) => {
                let _ = conn.disconnect().await;
                return Err(err);
            }
        };
        let capture_packet_limit = batch_tables
            .iter()
            .filter_map(|name| self.tables[*name].capture.as_ref())
            .map(|capture| {
                capture
                    .capture()
                    .layout
                    .verified_packet_budget()
                    .shared_max_allowed_packet()
            })
            .min()
            .unwrap_or(session_info.max_allowed_packet);
        let live_limit = session_info.max_allowed_packet.min(capture_packet_limit);
        let effective_packet_limit = options
            .max_allowed_packet_override
            .unwrap_or(live_limit)
            .min(live_limit);

        let mut nonce = [0_u8; 32];
        if SystemRandom::new().fill(&mut nonce).is_err() {
            let _ = conn.disconnect().await;
            return Err(SyncError::LoopGuardViolation(
                "failed to draw MySQL target transaction nonce".into(),
            ));
        }
        let txn_identity = GuardedTxnIdentity::new(session_info.connection_id, nonce);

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
                &session_info,
                &batch_tables,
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
                if fault == Some(ApplierFault::PauseThenFailBeforeCommit) {
                    let result: SyncResult<Option<i64>> = run(
                        deadline,
                        "pause after guarded DML for metadata lock validation",
                        conn.query_first("SELECT SLEEP(3) AS bifrost_mdl_probe"),
                    )
                    .await;
                    if let Err(error) = result {
                        rollback_and_reset_or_evict(conn, deadline, fault).await?;
                        return Err(error);
                    }
                }
                if matches!(
                    fault,
                    Some(
                        ApplierFault::FailAfterBusinessDmlBeforeCommit
                            | ApplierFault::PauseThenFailBeforeCommit
                    )
                ) {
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
        session_info: &SessionHygieneInfo,
        batch_tables: &BTreeSet<&str>,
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

        // Step ① (B1 + B2): Acquire transaction-scoped shared MDL on EVERY participating business
        // table, target system table, and production capture side-effect table FIRST, then verify
        // every one is an InnoDB BASE TABLE, and verify any installed production bidirectional
        // trigger's dedicated writer username matches live `USER()`!
        let mut mdl_tables: Vec<(String, String)> = vec![
            (
                self.managed_schema.clone(),
                TARGET_PIPELINE_STATE_TABLE.into(),
            ),
            (self.managed_schema.clone(), APPLIED_EVENTS_TABLE.into()),
            (
                self.managed_schema.clone(),
                TARGET_ROW_VERSIONS_TABLE.into(),
            ),
            (self.managed_schema.clone(), CONFLICT_HANDOFF_TABLE.into()),
        ];
        for &source_table in batch_tables {
            let target = self.table_spec(source_table)?.mapping.target();
            mdl_tables.push((target.schema_name.clone(), target.table_name.clone()));
        }
        let mdl_refs: Vec<(&str, &str)> = mdl_tables
            .iter()
            .map(|(schema, table)| (schema.as_str(), table.as_str()))
            .collect();
        acquire_mdl_and_verify_innodb_tables(conn, deadline, &mdl_refs).await?;

        let mut installation = self.connector.installation_conn().await?;
        let database = &self.connector.config().database;
        if verify_live_database_and_server_id(conn, deadline, database).await?
            != verify_live_database_and_server_id(&mut installation, deadline, database).await?
        {
            return Err(SyncError::LeaseLost(
                "MySQL installation and writer endpoints differ".into(),
            ));
        }
        let mut has_capture_versions = false;
        for &source_table in batch_tables {
            let spec = self.table_spec(source_table)?;
            let target = spec.mapping.target();
            if let Some(installed) = &spec.capture {
                let capture = installed.capture();
                let scope = installed.scope();
                if capture.pools.writer().instance_id != self.connector.instance_id
                    || capture.apply_username != session_info.session_user
                    || capture.peer_node_id != apply_ctx.scope.source_node_id
                    || scope.pipeline_id != apply_ctx.scope.pipeline_id
                    || scope.source_node_id != self.target_node_id
                    || scope.source_generation != target_generation
                {
                    return Err(SyncError::LoopGuardViolation(
                        "MySQL writer or direction differs from the verified capture".into(),
                    ));
                }
                TriggerManager::new(&self.managed_schema)?
                    .with_bidirectional_capture(capture.clone())
                    .verify_capture(target, scope)
                    .await
                    .map_err(|error| {
                        SyncError::SchemaMismatch(format!("verify MySQL capture: {error}"))
                    })?;
                has_capture_versions = true;
            } else {
                reject_unverified_target_triggers(
                    &mut installation,
                    deadline,
                    &self.managed_schema,
                    target,
                )
                .await?;
            }
        }
        installation
            .disconnect()
            .await
            .map_err(|error| SyncError::ConnectionError(error.to_string()))?;
        if has_capture_versions {
            acquire_mdl_and_verify_innodb_tables(
                conn,
                deadline,
                &[
                    (&self.managed_schema, CAPTURE_VERSIONS_TABLE),
                    (&self.managed_schema, OUTBOX_TABLE),
                ],
            )
            .await?;
        }

        // Lock sync_pipeline_state fence row (GAP-02).
        let fence_row = self
            .lock_and_verify_fence(conn, deadline, apply_ctx)
            .await?;
        let target_fence = TargetFence {
            generation: target_generation,
            lease_epoch: fence_row.lease_epoch,
            fence_seq: fence_row.fence_seq,
        };

        // Step ③: Exact deduplication into sync_applied_events (ack_ready = 0) and compute E_new.
        let applied_table =
            MySql55Dialect.qualified_name(&self.managed_schema, APPLIED_EVENTS_TABLE)?;
        let mut newly_applied_set: HashSet<u64> = HashSet::new();
        let mut newly_applied_ids: Vec<u64> = Vec::new();
        let mut deduplicated_ids: Vec<u64> = Vec::new();
        let mut ack_ready_ids: Vec<u64> = Vec::new();
        let mut pending_handoffs: Vec<ConflictHandoffRecord> = Vec::new();

        for event in batch.batch.events() {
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
                    let Some((ack_ready_flag, _)) = existing else {
                        return Err(SyncError::ConstraintViolation {
                            kind: ConstraintKind::Other,
                            message: format!(
                                "unexpected 1062 during sync_applied_events insert for event {} (full event key not found)",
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

        // Step ④ & ⑤ (B3 + B4 + M1): Per-key causal coalescing across E_new + live business row &
        // `sync_capture_versions` conflict detection, then FK topological physical DML execution.
        if !newly_applied_set.is_empty() {
            let mut key_has_new: HashSet<(&str, Vec<u8>)> = HashSet::new();
            for mapping in batch.batch.changes() {
                if mapping.has_new_event(&newly_applied_set) {
                    key_has_new.insert((
                        mapping.source_key.table_name.as_str(),
                        mapping.source_key.pk.encode()?,
                    ));
                }
            }

            // Per-(source_table, encoded_pk) in-batch overlay state (eliminates B4 resurrection &
            // chained PK-move deadlocks while preserving exact DB initial state!).
            let mut key_states: BTreeMap<(String, Vec<u8>), InBatchKeyState> = BTreeMap::new();
            let mut new_ack_ready_ids: Vec<u64> = Vec::new();

            for event in order_new_events(
                batch.batch.events(),
                &newly_applied_set,
                &apply_ctx.scope.source_node_id,
            )? {
                let spec = self.table_spec(&event.table_name)?;
                let policy = batch.policies.get(&event.table_name).ok_or_else(|| {
                    SyncError::ConfigurationError(format!(
                        "missing conflict policy for table `{}`",
                        event.table_name
                    ))
                })?;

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

                // Load & lock live state (business row + sync_capture_versions + sync_target_row_versions)
                // for every affected key not yet in `key_states`.
                for pk in &affected_pks {
                    let enc = pk.encode()?;
                    let map_key = (event.table_name.clone(), enc.clone());
                    if let std::collections::btree_map::Entry::Vacant(entry) =
                        key_states.entry(map_key)
                    {
                        let initial = load_live_key_state(
                            conn,
                            deadline,
                            &self.managed_schema,
                            has_capture_versions,
                            &apply_ctx.scope.pipeline_id,
                            spec,
                            pk,
                            &enc,
                            target_generation,
                        )
                        .await?;
                        entry.insert(initial);
                    }
                }

                // M1: Unconditionally validate complete event shape, source baselines, changed_columns,
                // all peer image digests, AND sign absent proofs for absent keys without early return!
                let (verified_event, present_without_baseline) =
                    verify_and_attach_absent_proofs_strict(
                        conn,
                        deadline,
                        context,
                        spec,
                        event,
                        proof_key,
                        target_fence,
                        txn_identity,
                        &key_states,
                    )
                    .await?;

                let ext_cols = options
                    .external_columns
                    .get(&event.event_id)
                    .cloned()
                    .unwrap_or_default();

                // Evaluate conflict & advance the per-key in-batch overlay (review B3 & B4).
                let step_outcome = apply_event_to_overlay(
                    context,
                    spec,
                    &verified_event,
                    &present_without_baseline,
                    batch.policy_version,
                    policy,
                    proof_key,
                    target_generation,
                    options.clock_evidence,
                    &ext_cols,
                    &mut key_states,
                )?;

                match step_outcome {
                    OverlayEventOutcome::Clean => {
                        new_ack_ready_ids.push(event.event_id);
                    }
                    OverlayEventOutcome::Handoff(handoff) => {
                        persist_conflict_handoff_on_conn(
                            conn,
                            deadline,
                            &self.managed_schema,
                            &handoff,
                        )
                        .await?;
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

            // Convert coalesced per-key net states into exact physical DMLs (review B1 & B4):
            // Each `(table, pk)` appears AT MOST ONCE, so DELETE and UPSERT never fight on the same key!
            let mut physical_deletes: Vec<PhysicalDml> = Vec::new();
            let mut physical_upserts: Vec<PhysicalDml> = Vec::new();
            let mut version_updates: Vec<TargetRowVersionRecord> = Vec::new();

            for ((src_table, pk_bytes), ks) in key_states {
                if !ks.dirty_version && !ks.dirty_dml {
                    continue;
                }
                let spec = self.table_spec(&src_table)?;
                if ks.dirty_dml {
                    match (ks.initial_exists_in_db, ks.current_row.as_ref()) {
                        (true, None) => {
                            // Net DELETE (e.g., DELETE, UPDATE->DELETE, old key of PK move).
                            physical_deletes.push(PhysicalDml {
                                event_id: ks.last_event_id,
                                source_table: src_table.clone(),
                                target_key: ks.pk.clone(),
                                physical_op: OpType::Delete,
                                columns: Vec::new(),
                                origin_node_id: context.origin_node_id().to_owned(),
                                peer_version: RowVersion {
                                    generation: ks.peer_generation,
                                    version: ks.peer_version,
                                },
                                peer_image: PeerImageEvidence {
                                    mapping_fingerprint: spec.mapping.fingerprint(),
                                    image_digest: PeerImageEvidence::tombstone_digest(),
                                    row: None,
                                    absent_proof: None,
                                },
                            });
                        }
                        (false, None) => {
                            // Net NO-OP (e.g., INSERT->DELETE or intermediate key B in A->B->C).
                        }
                        (initial_exists, Some(final_row)) => {
                            // Net physical INSERT (if absent initially) or physical UPDATE (if present).
                            let bindings = build_non_key_columns_from_row_payload(
                                spec.mapping.target(),
                                &spec.mapped_columns,
                                final_row,
                                &ks.last_external_columns,
                                Some(effective_packet_limit),
                            )?;
                            let row_bytes = encode_row_preserving_wire(final_row)?;
                            let row_digest: [u8; 32] = Sha256::digest(&row_bytes).into();
                            let physical_op = if initial_exists {
                                OpType::Update
                            } else {
                                OpType::Insert
                            };
                            physical_upserts.push(PhysicalDml {
                                event_id: ks.last_event_id,
                                source_table: src_table.clone(),
                                target_key: ks.pk.clone(),
                                physical_op,
                                columns: bindings.entries().to_vec(),
                                origin_node_id: context.origin_node_id().to_owned(),
                                peer_version: RowVersion {
                                    generation: ks.peer_generation,
                                    version: ks.peer_version,
                                },
                                peer_image: PeerImageEvidence {
                                    mapping_fingerprint: spec.mapping.fingerprint(),
                                    image_digest: row_digest,
                                    row: Some(final_row.clone()),
                                    absent_proof: None,
                                },
                            });
                        }
                    }
                }
                if ks.dirty_version {
                    let (row_digest, row_payload) = match ks.current_row.as_ref() {
                        Some(r) => {
                            let b = encode_row_preserving_wire(r)?;
                            let d: [u8; 32] = Sha256::digest(&b).into();
                            (d, Some(b))
                        }
                        None => (PeerImageEvidence::tombstone_digest(), None),
                    };
                    version_updates.push(TargetRowVersionRecord {
                        pipeline_id: apply_ctx.scope.pipeline_id.clone(),
                        table_name: src_table,
                        key_digest: Sha256::digest(&pk_bytes).into(),
                        key_payload: pk_bytes,
                        local_generation: ks.local_generation,
                        local_version: ks.local_version,
                        peer_generation: ks.peer_generation,
                        peer_version: ks.peer_version,
                        is_tombstone: ks.current_row.is_none(),
                        mapping_fingerprint: spec.mapping.fingerprint().0,
                        row_digest,
                        row_payload,
                        last_origin_node_id: ks.last_origin_node_id,
                        last_event_timestamp_ms: ks.last_event_timestamp_ms,
                    });
                }
            }

            // FK topological ordering across tables: reverse-order DELETEs, then forward-order INSERT/UPDATE.
            physical_deletes.sort_by(|a, b| {
                let ra = self.topo_rank.get(&a.source_table).copied().unwrap_or(0);
                let rb = self.topo_rank.get(&b.source_table).copied().unwrap_or(0);
                rb.cmp(&ra).then_with(|| a.event_id.cmp(&b.event_id))
            });
            physical_upserts.sort_by(|a, b| {
                let ra = self.topo_rank.get(&a.source_table).copied().unwrap_or(0);
                let rb = self.topo_rank.get(&b.source_table).copied().unwrap_or(0);
                ra.cmp(&rb).then_with(|| a.event_id.cmp(&b.event_id))
            });

            let stmt_fault = match fault {
                Some(ApplierFault::FailBeforeReset) => Some(GuardFault::FailRestoreReset),
                Some(ApplierFault::CorruptResetVerify) => Some(GuardFault::CorruptRestoreVerify),
                _ => None,
            };

            for dml in physical_deletes {
                let spec = self.table_spec(&dml.source_table)?;
                execute_physical_dml(conn, spec, &dml, stmt_fault).await?;
                stats.deleted_rows += 1;
            }
            for dml in physical_upserts {
                let spec = self.table_spec(&dml.source_table)?;
                execute_physical_dml(conn, spec, &dml, stmt_fault).await?;
                stats.upserted_rows += 1;
            }

            for rv in version_updates {
                upsert_target_row_version_on_conn(conn, deadline, &self.managed_schema, &rv)
                    .await?;
            }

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

        advance_high_watermark_on_conn(
            conn,
            deadline,
            &self.managed_schema,
            apply_ctx,
            &self.target_node_id,
            &self.holder_id,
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
        validate_node_id(
            &context.scope.pipeline_id,
            "pipeline_id",
            SyncError::LeaseLost,
        )?;
        validate_link_node_ids(
            &context.scope.source_node_id,
            &self.target_node_id,
            SyncError::LeaseLost,
        )?;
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

    /// Finalizes conflict handoffs and marks `sync_applied_events.ack_ready = 1` ONLY against
    /// unforgeable [`PgCommittedConflictProof`] instances verified from committed PostgreSQL state
    /// belonging to the expected [`PgEndpointIdentity`] (review B2 & B5, P1-4).
    pub async fn complete_handoff_and_mark_ack_ready(
        &self,
        context: &ApplyContext,
        target_generation: u64,
        pg_proofs: &[PgCommittedConflictProof],
    ) -> SyncResult<MySqlAckReadyReceipt> {
        validate_node_id(
            &context.scope.pipeline_id,
            "pipeline_id",
            SyncError::LeaseLost,
        )?;
        validate_link_node_ids(
            &context.scope.source_node_id,
            &self.target_node_id,
            SyncError::LeaseLost,
        )?;
        let pg_source = self.pg_conflict_source.as_ref().ok_or_else(|| {
            SyncError::LeaseLost(
                "configure the PG conflict source before completing MySQL handoffs".into(),
            )
        })?;
        if pg_source.endpoint.node_id() != context.scope.source_node_id {
            return Err(SyncError::LeaseLost(format!(
                "configured PG endpoint node_id {:?} does not match active source_node_id {:?}",
                pg_source.endpoint.node_id(),
                context.scope.source_node_id
            )));
        }
        if pg_proofs.is_empty() || target_generation == 0 {
            return Err(SyncError::ConfigurationError(
                "complete_handoff_and_mark_ack_ready requires non-empty PgCommittedConflictProof list and active target_generation".into(),
            ));
        }
        let mut proof_by_event: BTreeMap<u64, &PgCommittedConflictProof> = BTreeMap::new();
        for proof in pg_proofs {
            if proof.event_id == 0
                || proof.pipeline_id != context.scope.pipeline_id
                || proof.source_node_id != context.scope.source_node_id
                || proof.source_generation != context.scope.source_generation
            {
                return Err(SyncError::ConflictPending(format!(
                    "PG conflict proof for event {} does not match active ApplyContext scope",
                    proof.event_id
                )));
            }
            if proof_by_event.insert(proof.event_id, proof).is_some() {
                return Err(SyncError::DataConversionError(format!(
                    "duplicate PG conflict proof for event {}",
                    proof.event_id
                )));
            }
        }
        let sorted_ids: Vec<u64> = proof_by_event.keys().copied().collect();

        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;
        let session_info = match prepare_clean_target_conn(
            &mut conn,
            deadline,
            &self.connector,
            self.expected_writer_username.as_deref(),
        )
        .await
        {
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
            // B2: Acquire MDL & verify InnoDB on all participating system tables before any write.
            acquire_mdl_and_verify_innodb_tables(
                &mut conn,
                deadline,
                &[
                    (&self.managed_schema, TARGET_PIPELINE_STATE_TABLE),
                    (&self.managed_schema, APPLIED_EVENTS_TABLE),
                    (&self.managed_schema, CONFLICT_HANDOFF_TABLE),
                ],
            )
            .await?;
            let fence_row = self
                .lock_and_verify_fence(&mut conn, deadline, context)
                .await?;
            let handoff_table =
                MySql55Dialect.qualified_name(&self.managed_schema, CONFLICT_HANDOFF_TABLE)?;

            for (&event_id, proof) in &proof_by_event {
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
                let mapping = self.tables.get(&handoff.table_name).ok_or_else(|| {
                    SyncError::SchemaMismatch("durable handoff table is missing from the applier mappings".into())
                })?;
                let business_schema = pg_source.business_schemas.get(&handoff.table_name).ok_or_else(|| {
                    SyncError::SchemaMismatch("durable handoff table is missing from the PG source mappings".into())
                })?;
                if handoff.local_generation != target_generation
                    || proof.target_node != self.target_node_id
                    || proof.pg_endpoint != pg_source.endpoint
                    || proof.mapping_fingerprint != mapping.mapping.fingerprint()
                    || (handoff.peer_repair_required
                        && proof.pg_business_schema.as_deref() != Some(business_schema.as_str()))
                    || handoff.repair_payload != proof.repair_payload
                    || handoff.resolution_id != proof.resolution_id
                    || handoff.table_name != proof.table_name
                    || handoff.policy_version != proof.policy_version
                    || handoff.local_generation != proof.local_generation
                    || handoff.local_version != proof.local_version
                    || handoff.peer_generation != proof.peer_generation
                    || handoff.peer_version != proof.peer_version
                {
                    return Err(SyncError::ConflictPending(format!(
                        "PG committed conflict proof for event {event_id} mismatches durable MySQL handoff metadata"
                    )));
                }
                if handoff.peer_repair_required && !proof.peer_repaired_verified {
                    return Err(SyncError::ConflictPending(format!(
                        "event {event_id} still lacks verified PG-side repair commit"
                    )));
                }

                let peer_repaired_flag: u8 = u8::from(handoff.peer_repair_required);
                run(
                    deadline,
                    "mark sync_conflict_handoff converged",
                    conn.exec_drop(
                        format!(
                            "UPDATE {handoff_table} \
                             SET `peer_repaired` = GREATEST(`peer_repaired`, ?), \
                                 `pg_audit_synced` = 1, `handoff_state` = ?, \
                                 `operator_id` = COALESCE(?, `operator_id`), \
                                 `updated_at` = UTC_TIMESTAMP() \
                             WHERE BINARY `pipeline_id` = BINARY ? \
                               AND BINARY `source_node_id` = BINARY ? \
                               AND `source_generation` = ? \
                               AND `event_id` = ?"
                        ),
                        (
                            peer_repaired_flag,
                            HANDOFF_STATE_CONVERGED,
                            proof.operator_id.as_deref(),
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

            verify_ack_ready_rows_b_track_contract(
                &mut conn,
                deadline,
                &self.managed_schema,
                &context.scope,
                &sorted_ids,
            )
            .await?;

            advance_high_watermark_on_conn(
                &mut conn, deadline, &self.managed_schema, context, &self.target_node_id, &self.holder_id,
            ).await?;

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

    async fn lock_and_verify_fence(
        &self,
        conn: &mut Conn,
        deadline: Duration,
        context: &ApplyContext,
    ) -> SyncResult<MySqlPipelineStateRow> {
        validate_node_id(
            &context.scope.pipeline_id,
            "pipeline_id",
            SyncError::LeaseLost,
        )?;
        validate_link_node_ids(
            &context.scope.source_node_id,
            &self.target_node_id,
            SyncError::LeaseLost,
        )?;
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
        validate_node_id(pipeline_id, "pipeline_id", SyncError::ConfigurationError)?;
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
        let row_pipeline_id = take_string(&mut row, 0, "pipeline_id")?;
        let row_source_node_id = take_string(&mut row, 1, "source_node_id")?;
        validate_node_id(
            &row_pipeline_id,
            "sync_pipeline_state.pipeline_id",
            SyncError::LeaseLost,
        )?;
        validate_link_node_ids(
            &row_source_node_id,
            &self.target_node_id,
            SyncError::LeaseLost,
        )?;
        if row_pipeline_id != pipeline_id {
            return Err(SyncError::LeaseLost(format!(
                "sync_pipeline_state pipeline_id mismatch: expected {pipeline_id:?}, got {row_pipeline_id:?}"
            )));
        }
        Ok(Some(TargetWatermark {
            scope: EventScope {
                pipeline_id: row_pipeline_id,
                source_node_id: row_source_node_id,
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
        validate_node_id(
            &scope.pipeline_id,
            "pipeline_id",
            SyncError::ConfigurationError,
        )?;
        validate_link_node_ids(
            &scope.source_node_id,
            &self.target_node_id,
            SyncError::ConfigurationError,
        )?;
        if scope.source_generation == 0 || holder_id.trim().is_empty() {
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
            acquire_mdl_and_verify_innodb_tables(
                &mut conn,
                deadline,
                &[(&self.managed_schema, TARGET_PIPELINE_STATE_TABLE)],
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
        validate_node_id(
            &context.scope.pipeline_id,
            "pipeline_id",
            SyncError::LeaseLost,
        )?;
        validate_link_node_ids(
            &context.scope.source_node_id,
            &self.target_node_id,
            SyncError::LeaseLost,
        )?;
        for event in batch.events() {
            if let Some(origin) = event.origin_node_id.as_deref() {
                validate_node_id(
                    origin,
                    "event.origin_node_id",
                    SyncError::InvalidEventOrigin,
                )?;
                if origin == self.target_node_id {
                    return Err(SyncError::LoopGuardViolation(format!(
                        "loopback rejected: event {} originated at target node {:?}",
                        event.event_id, self.target_node_id
                    )));
                }
                if origin != context.scope.source_node_id {
                    return Err(SyncError::InvalidEventOrigin(format!(
                        "event {} has invalid origin {:?}, expected {:?}",
                        event.event_id, origin, context.scope.source_node_id
                    )));
                }
            }
        }
        batch.validate_context(context)?;
        let mut batch_tables: Vec<(String, String)> = vec![
            (
                self.managed_schema.clone(),
                TARGET_PIPELINE_STATE_TABLE.into(),
            ),
            (self.managed_schema.clone(), APPLIED_EVENTS_TABLE.into()),
        ];
        let mut business_tables = BTreeSet::new();
        for mapping in batch.changes() {
            let spec = self.table_spec(&mapping.source_key.table_name)?;
            let target = spec.mapping.target();
            if business_tables.insert(mapping.source_key.table_name.as_str()) {
                batch_tables.push((target.schema_name.clone(), target.table_name.clone()));
            }
        }
        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;
        let session_info = match prepare_clean_target_conn(
            &mut conn,
            deadline,
            &self.connector,
            self.expected_writer_username.as_deref(),
        )
        .await
        {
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
            // B2: Acquire MDL & verify InnoDB on all business and system tables before first write.
            let mdl_refs: Vec<(&str, &str)> = batch_tables
                .iter()
                .map(|(s, t)| (s.as_str(), t.as_str()))
                .collect();
            acquire_mdl_and_verify_innodb_tables(&mut conn, deadline, &mdl_refs).await?;
            let mut installation = self.connector.installation_conn().await?;
            let database = &self.connector.config().database;
            if verify_live_database_and_server_id(&mut conn, deadline, database).await?
                != verify_live_database_and_server_id(&mut installation, deadline, database).await?
            {
                return Err(SyncError::LeaseLost(
                    "MySQL installation and writer endpoints differ".into(),
                ));
            }
            for source_table in &business_tables {
                let target = self.table_spec(source_table)?.mapping.target();
                reject_unverified_target_triggers(
                    &mut installation,
                    deadline,
                    &self.managed_schema,
                    target,
                )
                .await?;
            }
            installation
                .disconnect()
                .await
                .map_err(|error| SyncError::ConnectionError(error.to_string()))?;
            self.lock_and_verify_fence(&mut conn, deadline, context)
                .await?;
            let applied_table =
                MySql55Dialect.qualified_name(&self.managed_schema, APPLIED_EVENTS_TABLE)?;
            let mut newly_applied = HashSet::new();
            let mut dedup_count = 0_u64;
            for event in batch.events() {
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

    /// PG-to-MySQL GAP-04 cleanup belongs to PgAcker's coordinated cleanup protocol.
    /// An exact ID set alone cannot authorize deletion.
    async fn purge_applied(
        &self,
        _context: &ApplyContext,
        _acked: &AckedEvents,
    ) -> SyncResult<CleanedEvents> {
        Err(SyncError::UnsupportedOperation(
            "Use the PostgreSQL source acker's fenced GAP-04 cleanup protocol".into(),
        ))
    }

    async fn write_dead_letter(
        &self,
        context: &ApplyContext,
        event: &OutboxEvent,
        error: &SyncError,
    ) -> SyncResult<()> {
        validate_node_id(
            &context.scope.pipeline_id,
            "pipeline_id",
            SyncError::LeaseLost,
        )?;
        validate_link_node_ids(
            &context.scope.source_node_id,
            &self.target_node_id,
            SyncError::LeaseLost,
        )?;
        if let Some(origin) = event.origin_node_id.as_deref() {
            validate_node_id(
                origin,
                "dead_letter.origin_node_id",
                SyncError::InvalidEventOrigin,
            )?;
        }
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
            acquire_mdl_and_verify_innodb_tables(
                &mut conn,
                deadline,
                &[
                    (&self.managed_schema, TARGET_PIPELINE_STATE_TABLE),
                    (&self.managed_schema, DEAD_LETTER_TABLE),
                ],
            )
            .await?;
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
    session_user: String,
}

async fn prepare_clean_target_conn(
    conn: &mut Conn,
    deadline: Duration,
    connector: &MySql55Connector,
    expected_writer: Option<&str>,
) -> SyncResult<SessionHygieneInfo> {
    let previous = read_context(conn).await?;
    if has_active_applying(&previous) {
        return Err(SyncError::LoopGuardViolation(
            "MySQL connection entered target applier with active @bifrost_applying = 1; evicting"
                .into(),
        ));
    }
    type SessionVariables = (u64, u64, Option<String>, u64, u64, u64, String);
    let row: Option<SessionVariables> = run(
        deadline,
        "verify MySQL target connection hygiene",
        conn.query_first(
            "SELECT CONNECTION_ID(), @@GLOBAL.innodb_locks_unsafe_for_binlog, DATABASE(), \
                    CAST(@@SESSION.max_allowed_packet AS UNSIGNED), \
                    CAST(@@GLOBAL.max_allowed_packet AS UNSIGNED), \
                    @@lower_case_table_names, USER()",
        ),
    )
    .await?;
    let Some((connection_id, unsafe_gaps, live_db, session_pkt, global_pkt, lctn, user_at_host)) =
        row
    else {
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
    let live_db = live_db.ok_or_else(|| {
        SyncError::LeaseLost("MySQL target connection has no active DATABASE()".into())
    })?;
    if !mysql_server_identifier_eq(conn, deadline, &live_db, configured_db, lctn).await? {
        return Err(SyncError::LeaseLost(format!(
            "MySQL target connection DATABASE() {live_db:?} does not match configured database {configured_db:?}"
        )));
    }
    let session_user = extract_mysql_username(&user_at_host).ok_or_else(|| {
        SyncError::AuthenticationError(format!(
            "cannot extract MySQL username from USER() = {user_at_host:?}"
        ))
    })?;
    if session_user.is_empty() {
        return Err(SyncError::AuthenticationError(
            "anonymous MySQL session cannot run target applier".into(),
        ));
    }
    if let Some(expected) = expected_writer
        && session_user != expected
    {
        return Err(SyncError::AuthenticationError(format!(
            "MySQL applier session user {session_user:?} does not match dedicated writer {expected:?}"
        )));
    }
    Ok(SessionHygieneInfo {
        connection_id,
        max_allowed_packet: session_pkt.min(global_pkt),
        session_user: session_user.to_owned(),
    })
}

fn extract_mysql_username(user_at_host: &str) -> Option<&str> {
    let idx = user_at_host.rfind('@')?;
    Some(&user_at_host[..idx])
}

async fn reject_unverified_target_triggers(
    connection: &mut Conn,
    deadline: Duration,
    managed_schema: &str,
    target: &TableSchema,
) -> SyncResult<()> {
    ensure_table_trigger_privilege(
        connection,
        deadline,
        &target.schema_name,
        &target.table_name,
    )
    .await?;
    let triggers = TriggerManager::new(managed_schema)?
        .inspect(connection, &target.schema_name, &target.table_name)
        .await
        .map_err(|error| SyncError::SchemaMismatch(format!("inspect MySQL triggers: {error}")))?;
    if !triggers.is_empty() {
        return Err(SyncError::LoopGuardViolation(
            "MySQL target triggers require a verified bidirectional capture mapping".into(),
        ));
    }
    Ok(())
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

/// Orders only newly claimed events. Each dependency names a source version of the same key.
fn order_new_events<'a>(
    events: &'a [OutboxEvent],
    new_ids: &HashSet<u64>,
    source_node: &str,
) -> SyncResult<Vec<&'a OutboxEvent>> {
    let events: Vec<_> = events
        .iter()
        .filter(|event| new_ids.contains(&event.event_id))
        .collect();
    let mut producers = HashMap::new();
    for (index, event) in events.iter().enumerate() {
        let causality = event.causality.as_ref().expect("validated causality");
        for evidence in &causality.keys {
            let version = (
                event.table_name.as_str(),
                &evidence.key,
                evidence.new_version,
            );
            if producers.insert(version, index).is_some() {
                return Err(SyncError::ConflictPending(
                    "multiple batch events claim the same source version of a key".into(),
                ));
            }
        }
    }

    let mut prerequisites = vec![0; events.len()];
    let mut successors = vec![Vec::new(); events.len()];
    for (index, event) in events.iter().enumerate() {
        for evidence in &event.causality.as_ref().expect("validated causality").keys {
            let baseline = evidence.baseline[source_node].version;
            if let Some(&previous) =
                producers.get(&(event.table_name.as_str(), &evidence.key, baseline))
            {
                prerequisites[index] += 1;
                successors[previous].push(index);
            }
        }
    }

    let mut queue: VecDeque<_> = prerequisites
        .iter()
        .enumerate()
        .filter_map(|(index, &count)| (count == 0).then_some(index))
        .collect();
    let mut ordered = Vec::with_capacity(events.len());
    while let Some(index) = queue.pop_front() {
        ordered.push(events[index]);
        for &next in &successors[index] {
            prerequisites[next] -= 1;
            if prerequisites[next] == 0 {
                queue.push_back(next);
            }
        }
    }
    if ordered.len() != events.len() {
        return Err(SyncError::ConflictPending(
            "batch source-version dependencies form a cycle".into(),
        ));
    }
    Ok(ordered)
}

fn validate_event_origin_and_policy(
    context: &BidirectionalApplyContext,
    batch: &BidirectionalApplyBatch,
    event: &OutboxEvent,
) -> SyncResult<()> {
    match event.origin_node_id.as_deref() {
        Some(origin) => {
            validate_node_id(
                origin,
                "event.origin_node_id",
                SyncError::InvalidEventOrigin,
            )?;
            if origin == context.target_node_id() {
                return Err(SyncError::LoopGuardViolation(format!(
                    "loopback rejected: event {} originated at target node {:?}",
                    event.event_id,
                    context.target_node_id()
                )));
            }
            if origin != context.origin_node_id() {
                return Err(SyncError::InvalidEventOrigin(format!(
                    "event {} has invalid origin {:?}, expected {:?}",
                    event.event_id,
                    origin,
                    context.origin_node_id()
                )));
            }
        }
        None => {
            return Err(SyncError::InvalidEventOrigin(format!(
                "event {} is missing origin_node_id, expected {:?}",
                event.event_id,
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

/// M1: Unconditional pre-validation of event images, mapping fingerprint, causal key coverage,
/// `changed_columns`, source baseline monotonicity, and every already-attached `peer_image` digest.
/// Never skipped even if a target row is found to already exist when peer baseline was omitted!
fn validate_event_causal_baseline_shape(
    context: &BidirectionalApplyContext,
    spec: &MySqlTargetTableSpec,
    event: &OutboxEvent,
) -> SyncResult<()> {
    // 1. Validate old/new row payload presence & shape.
    match (
        &event.op_type,
        &event.old_row_payload,
        &event.new_row_payload,
    ) {
        (OpType::Insert, None, Some(img)) | (OpType::Delete, Some(img), None) => {
            if img.mapping_fingerprint() != spec.mapping.fingerprint() {
                return Err(SyncError::SchemaMismatch(format!(
                    "event {} row image fingerprint mismatches verified mapping for `{}`",
                    event.event_id, event.table_name
                )));
            }
        }
        (OpType::Update, Some(old), Some(new)) => {
            if old.mapping_fingerprint() != spec.mapping.fingerprint()
                || new.mapping_fingerprint() != spec.mapping.fingerprint()
                || old.columns().len() != new.columns().len()
                || old
                    .columns()
                    .iter()
                    .zip(new.columns())
                    .any(|(o, n)| o.type_tag != n.type_tag)
            {
                return Err(SyncError::SchemaMismatch(format!(
                    "event {} old/new row payloads mismatch verified mapping or column layout",
                    event.event_id
                )));
            }
        }
        _ => {
            return Err(SyncError::DataConversionError(format!(
                "event {} has invalid old/new row images for {:?}",
                event.event_id, event.op_type
            )));
        }
    }

    let image = event
        .new_row_payload
        .as_ref()
        .or(event.old_row_payload.as_ref())
        .expect("checked above");
    let column_count = image.columns().len();
    if column_count != spec.mapped_columns.len() {
        return Err(SyncError::SchemaMismatch(format!(
            "event {} row image has {} columns, expected {}",
            event.event_id,
            column_count,
            spec.mapped_columns.len()
        )));
    }

    let Some(causality) = event.causality.as_ref() else {
        return Err(SyncError::ConflictPending(format!(
            "event {} lacks causal evidence",
            event.event_id
        )));
    };
    let affected: HashSet<_> = event.affected_keys()?.collect();
    let evidence_keys: HashSet<_> = causality.keys.iter().map(|e| &e.key).collect();
    if evidence_keys != affected || causality.keys.len() != affected.len() {
        return Err(SyncError::ConflictPending(format!(
            "event {} causal evidence must cover each affected key exactly once",
            event.event_id
        )));
    }
    if column_count == 0
        || causality
            .changed_columns
            .iter()
            .any(|&c| usize::from(c) >= column_count)
        || causality
            .changed_columns
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
    {
        return Err(SyncError::ConflictPending(format!(
            "event {} has invalid or unsorted changed_columns evidence",
            event.event_id
        )));
    }

    let source_node = context.origin_node_id();
    let target_node = context.target_node_id();
    for entry in &causality.keys {
        let Some(src_ver) = entry.baseline.get(source_node) else {
            return Err(SyncError::ConflictPending(format!(
                "event {} lacks source baseline version for key",
                event.event_id
            )));
        };
        if src_ver.generation != event.source_generation || src_ver.version >= entry.new_version {
            return Err(SyncError::ConflictPending(format!(
                "event {} has non-monotonic or wrong-generation source baseline version",
                event.event_id
            )));
        }
        // Only source_node (and optionally target_node) may appear in baseline.
        let allowed_nodes = entry
            .baseline
            .keys()
            .all(|k| k == source_node || k == target_node);
        if !allowed_nodes {
            return Err(SyncError::ConflictPending(format!(
                "event {} baseline contains unexpected node ID",
                event.event_id
            )));
        }
        match (entry.baseline.get(target_node), entry.peer_image.as_ref()) {
            (None, None) => {
                // Unknown peer baseline: will be observed inside the guarded transaction.
            }
            (Some(peer_ver), Some(peer_img)) => {
                if peer_img.mapping_fingerprint != spec.mapping.fingerprint() {
                    return Err(SyncError::SchemaMismatch(format!(
                        "event {} peer_image fingerprint mismatches target mapping",
                        event.event_id
                    )));
                }
                match &peer_img.row {
                    Some(row) => {
                        if peer_ver.generation == 0 || peer_img.absent_proof.is_some() {
                            return Err(SyncError::PayloadVerificationFailed(format!(
                                "event {} present peer row has invalid generation or absent_proof",
                                event.event_id
                            )));
                        }
                        if row.mapping_fingerprint() != peer_img.mapping_fingerprint {
                            return Err(SyncError::SchemaMismatch(
                                "peer row fingerprint mismatch".into(),
                            ));
                        }
                        if row.digest(RowPayloadLimits::UNBOUNDED)? != peer_img.image_digest {
                            return Err(SyncError::PayloadVerificationFailed(format!(
                                "event {} peer row digest does not match confirmed evidence",
                                event.event_id
                            )));
                        }
                    }
                    None => {
                        if peer_ver.generation == 0 {
                            return Err(SyncError::ConflictPending(format!(
                                "event {} cannot supply pre-fabricated (0,0) peer baseline outside guarded tx",
                                event.event_id
                            )));
                        }
                        if peer_img.absent_proof.is_some()
                            || peer_img.image_digest != PeerImageEvidence::tombstone_digest()
                        {
                            return Err(SyncError::PayloadVerificationFailed(format!(
                                "event {} missing peer row must carry tombstone digest without absent_proof",
                                event.event_id
                            )));
                        }
                    }
                }
            }
            _ => {
                return Err(SyncError::ConflictPending(format!(
                    "event {} has inconsistent peer baseline and peer_image presence",
                    event.event_id
                )));
            }
        }
    }
    Ok(())
}

/// M1: Observes absent target keys for all keys missing peer baseline, signs HMAC absent proofs
/// for truly absent keys, records `present_without_baseline` keys WITHOUT early return, and runs
/// complete verification across EVERY key of the event.
#[allow(clippy::too_many_arguments)]
async fn verify_and_attach_absent_proofs_strict(
    conn: &mut Conn,
    deadline: Duration,
    context: &BidirectionalApplyContext,
    spec: &MySqlTargetTableSpec,
    event: &OutboxEvent,
    proof_key: &AuditKey,
    fence: TargetFence,
    txn: &GuardedTxnIdentity,
    key_states: &BTreeMap<(String, Vec<u8>), InBatchKeyState>,
) -> SyncResult<(OutboxEvent, BTreeSet<Vec<u8>>)> {
    // Re-run unconditional shape/source/digest validation first (M1).
    validate_event_causal_baseline_shape(context, spec, event)?;

    let target = spec.mapping.target();
    let qualified_target = format!("{}.{}", target.schema_name, target.table_name);
    let target_node = context.target_node_id();
    let mut completed = event.clone();
    let mut present_without_baseline = BTreeSet::new();

    let need_absence: Vec<PkPayload> = event
        .causality
        .as_ref()
        .expect("validated")
        .keys
        .iter()
        .filter(|e| e.peer_image.is_none() && !e.baseline.contains_key(target_node))
        .map(|e| e.key.clone())
        .collect();

    for key in need_absence {
        let enc = key.encode()?;
        // Check live locked overlay state (which reflects prior in-batch ops + locked DB state)
        // AND confirm with `SELECT COUNT(*) ... FOR UPDATE` on DB when not created in-batch.
        let overlay_present = key_states
            .get(&(event.table_name.clone(), enc.clone()))
            .is_some_and(|ks| ks.current_row.is_some());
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
        let db_observed = count.ok_or_else(|| {
            SyncError::SchemaMismatch("target absence lock query returned no row".into())
        })?;
        // A key that is absent both in overlay and in DB receives a signed absent proof;
        // if a row exists in DB (or was written earlier in-batch), record it as a concurrent
        // presence without skipping validation of any other key!
        if !overlay_present && db_observed == 0 {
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
            present_without_baseline.insert(enc);
        }
    }

    // If all keys have baselines (either pre-existing or freshly signed absent proofs), run the
    // full crate-internal guarded validator; otherwise verify every key that DOES have a baseline.
    if present_without_baseline.is_empty() {
        context.validate_event_in_guarded_txn(
            &completed,
            &crate::core::models::GuardedAbsentAuthority {
                target_table: &qualified_target,
                mapping_fingerprint: spec.mapping.fingerprint(),
                fence,
                txn,
            },
        )?;
    } else {
        // Verify every absent proof that WAS attached for other keys of the same event (e.g.
        // 2-key PK move where one key is absent and the other key already exists).
        let authority = crate::core::models::GuardedAbsentAuthority {
            target_table: &qualified_target,
            mapping_fingerprint: spec.mapping.fingerprint(),
            fence,
            txn,
        };
        for entry in &completed.causality.as_ref().expect("validated").keys {
            let enc = entry.key.encode()?;
            if present_without_baseline.contains(&enc) {
                continue;
            }
            if let Some(peer) = entry.peer_image.as_ref()
                && entry
                    .baseline
                    .get(target_node)
                    .is_some_and(|v| v.generation == 0)
            {
                peer.verify_absent_proof(
                    proof_key,
                    &AbsentProofExpectation {
                        target_node_id: target_node,
                        event_id: completed.event_id,
                        source_table: &completed.table_name,
                        target_table: authority.target_table,
                        key: &entry.key,
                        mapping_fingerprint: authority.mapping_fingerprint,
                        fence: authority.fence,
                        txn: authority.txn,
                    },
                )?;
            }
        }
    }

    Ok((completed, present_without_baseline))
}

/// Live locked state of one `(source_table, pk)` inside the current target InnoDB transaction,
/// combining live business table columns + `sync_capture_versions` + `sync_target_row_versions`
/// and updated causally across intra-batch events (reviews B3 & B4).
#[derive(Debug, Clone)]
struct InBatchKeyState {
    pk: PkPayload,
    /// Whether this key physically existed in the MySQL business table BEFORE this transaction's DML.
    initial_exists_in_db: bool,
    /// Current logical row image (initialized from LIVE business table `SELECT ... FOR UPDATE`,
    /// updated after each CleanApply / resolved conflict in this batch).
    current_row: Option<RowPayload>,
    /// Authoritative local generation (from `sync_capture_versions` / `sync_target_row_versions`).
    local_generation: u64,
    /// Authoritative local version (max of `sync_capture_versions.local_version` and
    /// `sync_target_row_versions.local_version`).
    local_version: u64,
    /// Incorporated peer generation & version.
    peer_generation: u64,
    peer_version: u64,
    /// True if a `sync_capture_versions` or `sync_target_row_versions` record existed initially.
    had_version_history: bool,
    /// Timestamp (ms) of the last known target-side write, if tracked.
    last_event_timestamp_ms: i64,
    last_origin_node_id: String,
    last_event_id: u64,
    last_external_columns: ResolvedExternalColumns,
    /// Whether this key's business row needs physical DML at batch commit.
    dirty_dml: bool,
    /// Whether this key's version ledger row needs upsert at batch commit.
    dirty_version: bool,
    /// Whether an unresolved / handoff conflict occurred on this key in this batch.
    has_pending_conflict: bool,
}

#[allow(clippy::too_many_arguments)]
async fn load_live_key_state(
    conn: &mut Conn,
    deadline: Duration,
    managed_schema: &str,
    has_capture_versions: bool,
    pipeline_id: &str,
    spec: &MySqlTargetTableSpec,
    pk: &PkPayload,
    pk_bytes: &[u8],
    target_generation: u64,
) -> SyncResult<InBatchKeyState> {
    let key_digest: [u8; 32] = Sha256::digest(pk_bytes).into();

    // 1. Lock and read ALL mapped columns from the live MySQL business table (`FOR UPDATE`, B3).
    let live_row = lock_and_read_live_business_row(conn, deadline, spec, pk).await?;
    let initial_exists_in_db = live_row.is_some();

    // 2. Lock and read `sync_target_row_versions`.
    let target_ver = load_target_row_version_on_conn(
        conn,
        deadline,
        managed_schema,
        pipeline_id,
        &spec.source_table,
        &key_digest,
        true,
    )
    .await?;

    // 3. Lock and read production `sync_capture_versions` if installed (review B3!).
    let capture_ver = if has_capture_versions {
        load_capture_version_on_conn(
            conn,
            deadline,
            managed_schema,
            &spec.mapping.target().table_name,
            &key_digest,
            pk_bytes,
            target_generation,
        )
        .await?
    } else {
        None
    };

    // Merge authoritative local generation & version: production `sync_capture_versions` is
    // updated atomically by MySQL local business triggers!
    let mut local_generation = target_ver
        .as_ref()
        .map_or(target_generation, |v| v.local_generation);
    let mut local_version = target_ver.as_ref().map_or(0, |v| v.local_version);
    let mut peer_generation = target_ver.as_ref().map_or(0, |v| v.peer_generation);
    let mut peer_version = target_ver.as_ref().map_or(0, |v| v.peer_version);
    let mut had_version_history = target_ver.is_some();

    if let Some(cv) = capture_ver {
        had_version_history = true;
        local_version = if local_generation == cv.source_generation {
            local_version.max(cv.local_version)
        } else {
            cv.local_version
        };
        local_generation = cv.source_generation;
        if let Some((pb_gen, pb_ver)) = cv.peer_baseline_version
            && (pb_gen > peer_generation || (pb_gen == peer_generation && pb_ver > peer_version))
        {
            peer_generation = pb_gen;
            peer_version = pb_ver;
        }
    }

    Ok(InBatchKeyState {
        pk: pk.clone(),
        initial_exists_in_db,
        current_row: live_row,
        local_generation,
        local_version,
        peer_generation,
        peer_version,
        had_version_history,
        last_event_timestamp_ms: target_ver.as_ref().map_or(0, |v| v.last_event_timestamp_ms),
        last_origin_node_id: target_ver
            .as_ref()
            .map_or_else(String::new, |v| v.last_origin_node_id.clone()),
        last_event_id: 0,
        last_external_columns: ResolvedExternalColumns::new(),
        dirty_dml: false,
        dirty_version: false,
        has_pending_conflict: false,
    })
}

struct CaptureVersionRow {
    source_generation: u64,
    local_version: u64,
    peer_baseline_version: Option<(u64, u64)>,
}

async fn load_capture_version_on_conn(
    conn: &mut Conn,
    deadline: Duration,
    managed_schema: &str,
    target_table_name: &str,
    key_digest: &[u8; 32],
    pk_bytes: &[u8],
    target_generation: u64,
) -> SyncResult<Option<CaptureVersionRow>> {
    let table = MySql55Dialect.qualified_name(managed_schema, CAPTURE_VERSIONS_TABLE)?;
    let row: Option<Row> = run(
        deadline,
        "lock and read MySQL sync_capture_versions",
        conn.exec_first(
            format!(
                "SELECT `source_generation`, `local_version`, `peer_baseline` \
                 FROM {table} \
                 WHERE `table_name` = ? AND `key_digest` = ? AND `key_payload` = ? AND `source_generation` = ? \
                 FOR UPDATE"
            ),
            (
                target_table_name.as_bytes(),
                key_digest.as_slice(),
                pk_bytes,
                target_generation,
            ),
        ),
    )
    .await?;
    let Some(mut row) = row else {
        return Ok(None);
    };
    let source_generation = take_u64(&mut row, 0, "source_generation")?;
    let local_version = take_u64(&mut row, 1, "local_version")?;
    let peer_baseline_bytes = take_opt_bytes(&mut row, 2, "peer_baseline")?;
    let peer_baseline_version = peer_baseline_bytes.and_then(|b| {
        if b.len() >= 16 {
            let g = u64::from_be_bytes(b[0..8].try_into().ok()?);
            let v = u64::from_be_bytes(b[8..16].try_into().ok()?);
            Some((g, v))
        } else {
            None
        }
    });
    Ok(Some(CaptureVersionRow {
        source_generation,
        local_version,
        peer_baseline_version,
    }))
}

/// Locks the exact primary key row (`SELECT ... FOR UPDATE`) and encodes every mapped column
/// using the exact canonical wire representation matching `dialect::canonical_row_bytes` (B3, M2).
async fn lock_and_read_live_business_row(
    conn: &mut Conn,
    deadline: Duration,
    spec: &MySqlTargetTableSpec,
    pk: &PkPayload,
) -> SyncResult<Option<RowPayload>> {
    let target = spec.mapping.target();
    let (qualified, predicate, params) = row_key_predicate(&target.schema_name, target, pk)?;
    let mut select_exprs = Vec::with_capacity(spec.mapped_columns.len());
    let mut tags = Vec::with_capacity(spec.mapped_columns.len());
    for col_name in &spec.mapped_columns {
        let col_schema = target
            .columns
            .iter()
            .find(|c| &c.name == col_name)
            .ok_or_else(|| {
                SyncError::SchemaMismatch(format!(
                    "mapped column {col_name:?} missing from `{}`.`{}`",
                    target.schema_name, target.table_name
                ))
            })?;
        let tag = target_column_wire_tag(col_schema)?;
        let qcol = MySql55Dialect.quote_identifier(col_name)?;
        select_exprs.push(canonical_row_bytes(&qcol, tag));
        tags.push(tag);
    }
    let sql = format!(
        "SELECT {} FROM {qualified} WHERE {predicate} FOR UPDATE",
        select_exprs.join(", ")
    );
    let row: Option<Row> = run(
        deadline,
        "lock and read live target business row",
        conn.exec_first(sql, Params::Positional(params)),
    )
    .await?;
    let Some(mut row) = row else {
        return Ok(None);
    };
    let mut columns = Vec::with_capacity(tags.len());
    for (idx, tag) in tags.into_iter().enumerate() {
        let bytes = take_opt_bytes(&mut row, idx, &spec.mapped_columns[idx])?;
        let value = match bytes {
            None => RowColumnValue::Null,
            Some(b) => RowColumnValue::Inline(b),
        };
        columns.push(RowColumn {
            type_tag: tag,
            value,
        });
    }
    Ok(Some(RowPayload::new(spec.mapping.fingerprint(), columns)))
}

enum OverlayEventOutcome {
    Clean,
    Handoff(Box<ConflictHandoffRecord>),
}

/// Evaluates conflict detection against live locked state + intra-batch overlay, and updates the
/// overlay state in place (reviews B3 & B4).
#[allow(clippy::too_many_arguments)]
fn apply_event_to_overlay(
    context: &BidirectionalApplyContext,
    spec: &MySqlTargetTableSpec,
    event: &OutboxEvent,
    present_without_baseline: &BTreeSet<Vec<u8>>,
    policy_version: u64,
    policy: &ConflictPolicy,
    audit_key: &AuditKey,
    target_generation: u64,
    clock: Option<ClockEvidence>,
    ext_cols: &ResolvedExternalColumns,
    key_states: &mut BTreeMap<(String, Vec<u8>), InBatchKeyState>,
) -> SyncResult<OverlayEventOutcome> {
    let apply_ctx = context.apply_context();
    let target_node = context.target_node_id();
    let source_node = context.origin_node_id();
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
    let primary_pk_bytes = primary_key.encode()?;
    let primary_map_key = (event.table_name.clone(), primary_pk_bytes.clone());

    // If any affected key already hit an unresolved conflict earlier in this batch, fail closed so
    // subsequent dependent events never bypass the pending conflict.
    for pk in event.affected_keys()? {
        let enc = pk.encode()?;
        if key_states
            .get(&(event.table_name.clone(), enc))
            .is_some_and(|ks| ks.has_pending_conflict)
        {
            return Err(SyncError::ConflictPending(format!(
                "event {} depends on a key that already has an unresolved conflict in this batch",
                event.event_id
            )));
        }
    }

    for evidence in &causality.keys {
        let key = (event.table_name.clone(), evidence.key.encode()?);
        let state = &key_states[&key];
        let expected = evidence.baseline[source_node];
        let recorded = RowVersion {
            generation: state.peer_generation,
            version: state.peer_version,
        };
        if (recorded.generation != 0 && expected != recorded)
            || (recorded.generation == 0 && expected.version != 0)
        {
            return Err(SyncError::ConflictPending(format!(
                "event {} source predecessor does not match the locked target version",
                event.event_id,
            )));
        }
    }

    let primary_ev = causality
        .keys
        .iter()
        .find(|e| &e.key == primary_key)
        .ok_or_else(|| SyncError::ConflictPending("missing primary key causal evidence".into()))?;
    let expected_target_baseline = primary_ev.baseline.get(target_node).copied();

    let ks_snapshot = key_states
        .get(&primary_map_key)
        .expect("all affected keys loaded")
        .clone();

    let mut has_conflict = false;
    let mut generation_mismatch = false;

    // 1. Check authoritative local version (including `sync_capture_versions` from real local DML!).
    if present_without_baseline.contains(&primary_pk_bytes) {
        has_conflict = true;
    } else if ks_snapshot.had_version_history {
        match expected_target_baseline {
            None => has_conflict = true,
            Some(base) => {
                if base.generation != 0
                    && ks_snapshot.local_generation != 0
                    && ks_snapshot.local_generation != base.generation
                {
                    generation_mismatch = true;
                    has_conflict = true;
                } else if ks_snapshot.local_version > base.version
                    || (base.generation == 0 && ks_snapshot.local_version > 0)
                {
                    has_conflict = true;
                }
            }
        }
    } else if ks_snapshot.current_row.is_some()
        && expected_target_baseline.is_none_or(|b| b.generation == 0 && b.version == 0)
    {
        has_conflict = true;
    }

    // 2. B3 live business row content check: if target row exists (or is missing) and diverges
    // from event's old_row_payload (for UPDATE/DELETE), it MUST be detected as a conflict even if
    // version ledgers were stale or absent!
    if !has_conflict {
        match event.op_type {
            OpType::Insert => {
                if ks_snapshot.current_row.is_some() {
                    has_conflict = true;
                }
            }
            OpType::Update | OpType::Delete if !is_pk_move => {
                has_conflict = !matches!(
                    (ks_snapshot.current_row.as_ref(), event.old_row_payload.as_ref()),
                    (Some(live), Some(old)) if rows_equivalent_with_external(live, old)
                );
            }
            OpType::Update => {
                // PK move (`old_pk != new_pk`): verify BOTH new_pk is absent AND old_pk exists
                // with matching version + live row content (review B3!).
                if ks_snapshot.current_row.is_some() {
                    has_conflict = true;
                }
                if let Some(old_pk) = event.old_pk.as_ref() {
                    let old_bytes = old_pk.encode()?;
                    let old_ev = causality.keys.iter().find(|e| &e.key == old_pk);
                    let old_base = old_ev.and_then(|e| e.baseline.get(target_node).copied());
                    let old_ks = key_states
                        .get(&(event.table_name.clone(), old_bytes.clone()))
                        .expect("old_pk loaded");
                    if present_without_baseline.contains(&old_bytes) {
                        has_conflict = true;
                    } else if old_ks.had_version_history {
                        match old_base {
                            None => has_conflict = true,
                            Some(b)
                                if b.generation != 0
                                    && old_ks.local_generation != 0
                                    && old_ks.local_generation != b.generation =>
                            {
                                generation_mismatch = true;
                                has_conflict = true;
                            }
                            Some(b)
                                if old_ks.local_version > b.version
                                    || (b.generation == 0 && old_ks.local_version > 0) =>
                            {
                                has_conflict = true;
                            }
                            _ => {}
                        }
                    }
                    match (old_ks.current_row.as_ref(), event.old_row_payload.as_ref()) {
                        (None, _) => has_conflict = true,
                        (Some(live_old), Some(expected_old))
                            if !rows_equivalent_with_external(live_old, expected_old) =>
                        {
                            has_conflict = true;
                        }
                        _ => {}
                    }
                }
            }
            OpType::Delete => unreachable!("delete cannot be a primary-key move"),
        }
    }

    if !has_conflict {
        // Clean causal update of overlay (review B4: chained same-key ops coalesce cleanly!).
        if is_pk_move && let Some(old_pk) = event.old_pk.as_ref() {
            let old_bytes = old_pk.encode()?;
            let old_ks = key_states
                .get_mut(&(event.table_name.clone(), old_bytes))
                .expect("old_pk loaded");
            old_ks.current_row = None;
            old_ks.peer_generation = event.source_generation;
            old_ks.peer_version = primary_ev.new_version;
            old_ks.last_origin_node_id = source_node.to_owned();
            old_ks.last_event_id = event.event_id;
            old_ks.last_event_timestamp_ms = event.created_at.timestamp_millis();
            old_ks.dirty_dml = true;
            old_ks.dirty_version = true;
        }
        let ks = key_states
            .get_mut(&primary_map_key)
            .expect("primary key loaded");
        match event.op_type {
            OpType::Delete => {
                ks.current_row = None;
            }
            OpType::Insert | OpType::Update => {
                let new_row = event.new_row_payload.clone().ok_or_else(|| {
                    SyncError::PayloadVerificationFailed("missing new_row_payload".into())
                })?;
                ks.current_row = Some(new_row);
                ks.last_external_columns = ext_cols.clone();
            }
        }
        ks.peer_generation = event.source_generation;
        ks.peer_version = primary_ev.new_version;
        ks.last_origin_node_id = source_node.to_owned();
        ks.last_event_id = event.event_id;
        ks.last_event_timestamp_ms = event.created_at.timestamp_millis();
        ks.dirty_dml = true;
        ks.dirty_version = true;
        return Ok(OverlayEventOutcome::Clean);
    }

    // Conflict path (SPEC §3.8 + review B3: always based on LIVE target row!).
    let redacted_key = audit_key.redact(&event.table_name, &primary_pk_bytes);
    let local_gen = if ks_snapshot.local_generation != 0 {
        ks_snapshot.local_generation
    } else {
        target_generation
    };
    let local_ver = ks_snapshot.local_version;
    let peer_gen = event.source_generation;
    let peer_ver = primary_ev.new_version;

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

    if generation_mismatch {
        mark_conflict_pending(key_states, &event.table_name, event)?;
        return Ok(OverlayEventOutcome::Handoff(build_handoff_record(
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
        )));
    }

    let live_target_row = ks_snapshot.current_row.clone();
    let target_is_tombstone = live_target_row.is_none();
    let target_op = if target_is_tombstone {
        OpType::Delete
    } else if expected_target_baseline.is_none_or(|b| b.generation == 0 && b.version == 0) {
        OpType::Insert
    } else {
        OpType::Update
    };
    let target_time = (ks_snapshot.last_event_timestamp_ms > 0)
        .then(|| DateTime::from_timestamp_millis(ks_snapshot.last_event_timestamp_ms))
        .flatten();

    // Concurrent DELETE vs DELETE -> merge to a single tombstone (needs unified PG audit).
    if event.op_type == OpType::Delete && target_is_tombstone {
        let ks = key_states.get_mut(&primary_map_key).expect("loaded");
        ks.current_row = None;
        ks.peer_generation = peer_gen;
        ks.peer_version = peer_ver;
        ks.last_origin_node_id = source_node.to_owned();
        ks.last_event_id = event.event_id;
        ks.last_event_timestamp_ms = event.created_at.timestamp_millis();
        ks.dirty_version = true;
        ks.has_pending_conflict = true;
        return Ok(OverlayEventOutcome::Handoff(build_handoff_record(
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
        )));
    }

    if policy.detect_type == ConflictDetectType::UseTimestamp
        && (target_time.is_none() || clock.is_none() || target_time == Some(event.created_at))
    {
        mark_conflict_pending(key_states, &event.table_name, event)?;
        return Ok(OverlayEventOutcome::Handoff(build_handoff_record(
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
        )));
    }

    // Field-level merge for `UseChangedData` on non-PK-move concurrent UPDATE vs UPDATE,
    // strictly comparing against LIVE target business row (review B3!).
    if policy.detect_type == ConflictDetectType::UseChangedData
        && !is_pk_move
        && event.op_type == OpType::Update
        && target_op == OpType::Update
        && let (Some(base_row), Some(src_new), Some(tgt_cur)) = (
            event.old_row_payload.as_ref(),
            event.new_row_payload.as_ref(),
            live_target_row.as_ref(),
        )
        && base_row.columns().len() == src_new.columns().len()
        && base_row.columns().len() == tgt_cur.columns().len()
    {
        return resolve_changed_data_in_overlay(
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
            key_states,
        );
    }

    let same_result = match (&event.new_row_payload, &live_target_row) {
        (Some(a), Some(b)) => rows_equivalent_with_external(b, a),
        _ => false,
    };
    let conflict_type = if is_pk_move {
        ConflictType::PrimaryKeyChange
    } else if let Some(ct) =
        ConflictType::for_concurrent_operations(event.op_type, target_op, same_result)
    {
        ct
    } else if same_result {
        let ks = key_states.get_mut(&primary_map_key).expect("loaded");
        ks.peer_generation = peer_gen;
        ks.peer_version = peer_ver;
        ks.last_origin_node_id = source_node.to_owned();
        ks.last_event_id = event.event_id;
        ks.last_event_timestamp_ms = event.created_at.timestamp_millis();
        ks.dirty_version = true;
        ks.has_pending_conflict = true;
        return Ok(OverlayEventOutcome::Handoff(build_handoff_record(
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
        )));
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
        ConflictResolution::PendingManual => {
            mark_conflict_pending(key_states, &event.table_name, event)?;
            Ok(OverlayEventOutcome::Handoff(build_handoff_record(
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
            )))
        }
        ConflictResolution::NodeWins { node_id } if node_id == source_node => {
            // Source (PG) wins: apply source row/delete (including recovery INSERT if target was
            // tombstoned, or UPDATE if target already existed — B1 physical op handles both!).
            if is_pk_move && let Some(old_pk) = event.old_pk.as_ref() {
                let old_bytes = old_pk.encode()?;
                let old_ks = key_states
                    .get_mut(&(event.table_name.clone(), old_bytes))
                    .expect("old_pk loaded");
                old_ks.current_row = None;
                old_ks.peer_generation = peer_gen;
                old_ks.peer_version = peer_ver;
                old_ks.last_origin_node_id = source_node.to_owned();
                old_ks.last_event_id = event.event_id;
                old_ks.last_event_timestamp_ms = event.created_at.timestamp_millis();
                old_ks.dirty_dml = true;
                old_ks.dirty_version = true;
                old_ks.has_pending_conflict = true;
            }
            let ks = key_states.get_mut(&primary_map_key).expect("loaded");
            match event.op_type {
                OpType::Delete => {
                    ks.current_row = None;
                }
                OpType::Insert | OpType::Update => {
                    ks.current_row = event.new_row_payload.clone();
                    ks.last_external_columns = ext_cols.clone();
                }
            }
            ks.peer_generation = peer_gen;
            ks.peer_version = peer_ver;
            ks.last_origin_node_id = source_node.to_owned();
            ks.last_event_id = event.event_id;
            ks.last_event_timestamp_ms = event.created_at.timestamp_millis();
            ks.dirty_dml = true;
            ks.dirty_version = true;
            ks.has_pending_conflict = true;
            Ok(OverlayEventOutcome::Handoff(build_handoff_record(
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
            )))
        }
        ConflictResolution::NodeWins { node_id } if node_id == target_node => {
            let repair_payload = if is_pk_move {
                let old_pk = event.old_pk.as_ref().expect("validated PK move");
                let old_key = (event.table_name.clone(), old_pk.encode()?);
                let old_state = key_states.get_mut(&old_key).expect("old key loaded");
                let old_evidence = causality
                    .keys
                    .iter()
                    .find(|evidence| &evidence.key == old_pk)
                    .expect("validated old key evidence");
                old_state.peer_generation = peer_gen;
                old_state.peer_version = old_evidence.new_version;
                old_state.last_origin_node_id = target_node.to_owned();
                old_state.last_event_id = event.event_id;
                old_state.dirty_version = true;
                old_state.has_pending_conflict = true;
                Some(encode_primary_key_move_repair([&ks_snapshot, old_state])?)
            } else {
                encode_optional_row(live_target_row.as_ref())?
            };
            let ks = key_states.get_mut(&primary_map_key).expect("loaded");
            ks.peer_generation = peer_gen;
            ks.peer_version = peer_ver;
            ks.last_origin_node_id = target_node.to_owned();
            ks.last_event_id = event.event_id;
            ks.dirty_version = true;
            ks.has_pending_conflict = true;
            Ok(OverlayEventOutcome::Handoff(build_handoff_record(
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
            )))
        }
        _ => {
            mark_conflict_pending(key_states, &event.table_name, event)?;
            Ok(OverlayEventOutcome::Handoff(build_handoff_record(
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
            )))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_changed_data_in_overlay(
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
    key_states: &mut BTreeMap<(String, Vec<u8>), InBatchKeyState>,
) -> SyncResult<OverlayEventOutcome> {
    let apply_ctx = context.apply_context();
    let source_node = context.origin_node_id();
    let target_node = context.target_node_id();
    let fingerprint = spec.mapping.fingerprint();
    let primary_key = event
        .new_pk
        .as_ref()
        .ok_or_else(|| SyncError::ConflictPending("UPDATE missing new_pk".into()))?;
    let primary_pk_bytes = primary_key.encode()?;
    let primary_map_key = (event.table_name.clone(), primary_pk_bytes);

    let mut disputed_cols = Vec::new();
    let mut target_only_cols = false;
    let mut source_only_cols = false;
    for idx in 0..base_row.columns().len() {
        let base_c = &base_row.columns()[idx];
        let src_c = &src_new.columns()[idx];
        let tgt_c = &tgt_cur.columns()[idx];
        let src_changed = !column_equivalent(src_c, base_c);
        let tgt_changed = !column_equivalent(tgt_c, base_c);
        match (src_changed, tgt_changed) {
            (true, true) => {
                if !column_equivalent(tgt_c, src_c) {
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
                mark_conflict_pending(key_states, &event.table_name, event)?;
                return Ok(OverlayEventOutcome::Handoff(build_handoff_record(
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
                )));
            }
            ConflictResolution::NodeWins { node_id } => (res.clone(), node_id == source_node),
            ConflictResolution::Merge => (res.clone(), true),
        }
    };

    let mut merged_cols: Vec<RowColumn> = Vec::with_capacity(base_row.columns().len());
    for idx in 0..base_row.columns().len() {
        let base_c = &base_row.columns()[idx];
        let src_c = &src_new.columns()[idx];
        let tgt_c = &tgt_cur.columns()[idx];
        let src_changed = !column_equivalent(src_c, base_c);
        let tgt_changed = !column_equivalent(tgt_c, base_c);
        let chosen = match (src_changed, tgt_changed) {
            (true, false) => src_c.clone(),
            (false, true) => tgt_c.clone(),
            (true, true) => {
                if column_equivalent(tgt_c, src_c) || winner_is_source {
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

    let mysql_needs_write = !rows_equivalent_with_external(tgt_cur, &merged_row);
    let peer_repair_required = !rows_equivalent_with_external(&merged_row, src_new)
        || target_only_cols
        || (!winner_is_source && !disputed_cols.is_empty());

    let ks = key_states.get_mut(&primary_map_key).expect("loaded");
    ks.current_row = Some(merged_row);
    ks.peer_generation = peer_gen;
    ks.peer_version = peer_ver;
    ks.last_origin_node_id = if source_only_cols && !target_only_cols && winner_is_source {
        source_node.to_owned()
    } else {
        target_node.to_owned()
    };
    ks.last_event_id = event.event_id;
    ks.last_event_timestamp_ms = event.created_at.timestamp_millis();
    ks.last_external_columns = ext_cols.clone();
    ks.dirty_dml = ks.dirty_dml || mysql_needs_write;
    ks.dirty_version = true;
    ks.has_pending_conflict = true;

    let handoff_state = if peer_repair_required {
        HANDOFF_STATE_REPAIRING
    } else {
        HANDOFF_STATE_AWAITING_AUDIT
    };
    let repair_payload = peer_repair_required.then_some(merged_bytes);

    Ok(OverlayEventOutcome::Handoff(build_handoff_record(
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
    )))
}

fn mark_conflict_pending(
    key_states: &mut BTreeMap<(String, Vec<u8>), InBatchKeyState>,
    table_name: &str,
    event: &OutboxEvent,
) -> SyncResult<()> {
    for pk in event.affected_keys()? {
        let enc = pk.encode()?;
        if let Some(ks) = key_states.get_mut(&(table_name.to_owned(), enc)) {
            ks.has_pending_conflict = true;
        }
    }
    Ok(())
}

/// Compares a live (inline) MySQL row against a wire row payload that may contain `ExternalDigest`
/// columns (by comparing `(byte_len, sha256)` against inline bytes).
fn rows_equivalent_with_external(live: &RowPayload, wire: &RowPayload) -> bool {
    if live.columns().len() != wire.columns().len() {
        return false;
    }
    live.columns()
        .iter()
        .zip(wire.columns())
        .all(|(l, w)| column_equivalent(l, w))
}

fn column_equivalent(a: &RowColumn, b: &RowColumn) -> bool {
    if a == b {
        return true;
    }
    match (&a.value, &b.value) {
        (RowColumnValue::Inline(bytes), RowColumnValue::ExternalDigest { byte_len, sha256 })
        | (RowColumnValue::ExternalDigest { byte_len, sha256 }, RowColumnValue::Inline(bytes)) => {
            bytes.len() as u64 == *byte_len && {
                let d: [u8; 32] = Sha256::digest(bytes).into();
                &d == sha256
            }
        }
        (RowColumnValue::Inline(ba), RowColumnValue::Inline(bb)) => {
            // Normalize TINYINT(1) / Bool (`0`/`1` vs `false`/`true`) if needed.
            if matches!(a.type_tag, RowTypeTag::Bool) || matches!(b.type_tag, RowTypeTag::Bool) {
                parse_bool_wire(ba) == parse_bool_wire(bb) && parse_bool_wire(ba).is_some()
            } else {
                ba == bb
            }
        }
        _ => false,
    }
}

fn parse_bool_wire(bytes: &[u8]) -> Option<bool> {
    match bytes {
        b"0" | b"f" | b"false" | b"FALSE" => Some(false),
        b"1" | b"t" | b"true" | b"TRUE" => Some(true),
        _ => None,
    }
}

#[derive(Debug, Clone)]
struct PhysicalDml {
    event_id: u64,
    source_table: String,
    target_key: PkPayload,
    /// Exact physical MySQL DML operation (`Insert`, `Update`, or `Delete`), matching the
    /// production `AFTER INSERT / UPDATE / DELETE` trigger that will fire (review B1).
    physical_op: OpType,
    columns: Vec<(String, Value)>,
    origin_node_id: String,
    peer_version: RowVersion,
    peer_image: PeerImageEvidence,
}

struct BidirectionalTxDraft {
    ack_ready_ids: Vec<u64>,
    pending_handoffs: Vec<ConflictHandoffRecord>,
    newly_applied_ids: Vec<u64>,
    deduplicated_ids: Vec<u64>,
    stats: ApplyStats,
}

/// Executes one physical DML statement under exact physical loop-guard scope (review B1).
async fn execute_physical_dml(
    conn: &mut Conn,
    spec: &MySqlTargetTableSpec,
    dml: &PhysicalDml,
    fault: Option<GuardFault>,
) -> SyncResult<()> {
    let target = spec.mapping.target();
    let (old_key, new_key) = match dml.physical_op {
        OpType::Delete => (Some(&dml.target_key), None),
        OpType::Insert => (None, Some(&dml.target_key)),
        OpType::Update => (Some(&dml.target_key), Some(&dml.target_key)),
    };
    let statement = ApplyStatement {
        schema: &target.schema_name,
        table: &target.table_name,
        op: dml.physical_op,
        old_key,
        new_key,
        origin: &dml.origin_node_id,
        peer_version: dml.peer_version,
        peer_image: &dml.peer_image,
    };

    let borrowed: Vec<(&str, Value)> = dml
        .columns
        .iter()
        .map(|(k, v)| (k.as_str(), v.clone()))
        .collect();
    let write = match dml.physical_op {
        OpType::Delete => GuardedWrite::Delete,
        OpType::Insert => GuardedWrite::Insert { columns: &borrowed },
        OpType::Update => GuardedWrite::Update { columns: &borrowed },
    };
    let (sql, params, expectation) = guarded_dml(target, &dml.target_key, &write)?;

    let outcome = guarded_statement_on(conn, &statement, &sql, params, fault).await?;
    let counted = match outcome {
        Ok(counted) => counted,
        Err(SyncError::DataConversionError(msg)) if msg.contains("MySQL error 1062") => {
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
) -> SyncResult<()> {
    let ledger = MySql55Dialect.qualified_name(managed_schema, APPLIED_EVENTS_TABLE)?;
    let scope = &context.scope;
    let scope_filter = "pipeline_id = ? AND source_node_id = ? AND source_generation = ? \
                        AND BINARY pipeline_id = BINARY ? AND BINARY source_node_id = BINARY ?";
    let pipeline = &scope.pipeline_id;
    let source = &scope.source_node_id;
    // The fence serializes apply, conflict completion, and GAP-04 cleanup for this direction.
    let pending: Option<u64> = run(
        deadline,
        "find first unready event for the target high watermark",
        conn.exec_first(
            format!("SELECT event_id FROM {ledger} WHERE {scope_filter} AND ack_ready = 0 ORDER BY event_id LIMIT 1 FOR UPDATE"),
            (pipeline, source, scope.source_generation, pipeline, source),
        ),
    ).await?;
    let completed: Option<u64> = run(
        deadline,
        "find greatest ready event below the first unready event",
        conn.exec_first(
            format!(
                "SELECT event_id FROM {ledger} WHERE {scope_filter} AND ack_ready = 1 \
                 AND (? IS NULL OR event_id < ?) ORDER BY event_id DESC LIMIT 1 FOR UPDATE"
            ),
            (
                pipeline,
                source,
                scope.source_generation,
                pipeline,
                source,
                pending,
                pending,
            ),
        ),
    )
    .await?;
    let Some(completed) = completed else {
        return Ok(());
    };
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
                completed,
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
    let row_pipeline_id = take_string(&mut row, 0, "pipeline_id")?;
    let last_origin_node_id = take_string(&mut row, 12, "last_origin_node_id")?;
    validate_node_id(
        &row_pipeline_id,
        "sync_target_row_versions.pipeline_id",
        SyncError::SchemaMismatch,
    )?;
    validate_node_id(
        &last_origin_node_id,
        "sync_target_row_versions.last_origin_node_id",
        SyncError::InvalidEventOrigin,
    )?;
    Ok(Some(TargetRowVersionRecord {
        pipeline_id: row_pipeline_id,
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
        last_origin_node_id,
        last_event_timestamp_ms: take_i64(&mut row, 13, "last_event_timestamp_ms")?,
    }))
}

async fn upsert_target_row_version_on_conn(
    conn: &mut Conn,
    deadline: Duration,
    managed_schema: &str,
    rec: &TargetRowVersionRecord,
) -> SyncResult<()> {
    validate_node_id(
        &rec.pipeline_id,
        "sync_target_row_versions.pipeline_id",
        SyncError::ConfigurationError,
    )?;
    validate_node_id(
        &rec.last_origin_node_id,
        "sync_target_row_versions.last_origin_node_id",
        SyncError::InvalidEventOrigin,
    )?;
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
    validate_node_id(
        &rec.pipeline_id,
        "sync_conflict_handoff.pipeline_id",
        SyncError::ConfigurationError,
    )?;
    validate_node_id(
        &rec.source_node_id,
        "sync_conflict_handoff.source_node_id",
        SyncError::InvalidEventOrigin,
    )?;
    validate_node_id(
        &rec.preferred_node,
        "sync_conflict_handoff.preferred_node",
        SyncError::ConfigurationError,
    )?;
    if let Some(winner) = rec.winner_node_id.as_deref() {
        validate_node_id(
            winner,
            "sync_conflict_handoff.winner_node_id",
            SyncError::InvalidEventOrigin,
        )?;
    }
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
    let pipeline_id = take_string(&mut row, 0, "pipeline_id")?;
    let source_node_id = take_string(&mut row, 1, "source_node_id")?;
    let source_generation = take_u64(&mut row, 2, "source_generation")?;
    let event_id = take_u64(&mut row, 3, "event_id")?;
    let resolution_id = take_bytes32(&mut row, 4, "resolution_id")?;
    let table_name = take_string(&mut row, 5, "table_name")?;
    let redacted_key_id = take_bytes32(&mut row, 6, "redacted_key_id")?;
    let policy_version = take_u64(&mut row, 7, "policy_version")?;
    let detect_type = take_string(&mut row, 8, "detect_type")?;
    let resolve_type = take_string(&mut row, 9, "resolve_type")?;
    let preferred_node = take_string(&mut row, 10, "preferred_node")?;
    let conflict_type = take_string(&mut row, 11, "conflict_type")?;
    let resolution_outcome = take_string(&mut row, 12, "resolution_outcome")?;
    let winner_node_id = take_opt_string(&mut row, 13, "winner_node_id")?;
    validate_node_id(
        &pipeline_id,
        "sync_conflict_handoff.pipeline_id",
        SyncError::SchemaMismatch,
    )?;
    validate_node_id(
        &source_node_id,
        "sync_conflict_handoff.source_node_id",
        SyncError::InvalidEventOrigin,
    )?;
    validate_node_id(
        &preferred_node,
        "sync_conflict_handoff.preferred_node",
        SyncError::SchemaMismatch,
    )?;
    if let Some(winner) = winner_node_id.as_deref() {
        validate_node_id(
            winner,
            "sync_conflict_handoff.winner_node_id",
            SyncError::InvalidEventOrigin,
        )?;
    }
    Ok(ConflictHandoffRecord {
        pipeline_id,
        source_node_id,
        source_generation,
        event_id,
        resolution_id,
        table_name,
        redacted_key_id,
        policy_version,
        detect_type,
        resolve_type,
        preferred_node,
        conflict_type,
        resolution_outcome,
        winner_node_id,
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

struct PgRepairVerification<'a, 'client> {
    client: &'a tokio_postgres::Transaction<'client>,
    managed_schema: &'a str,
    table: &'a str,
    spec: &'a MySqlTargetTableSpec,
    handoff: &'a ConflictHandoffRecord,
    audit_xid: String,
}

impl PgRepairVerification<'_, '_> {
    async fn verify(&self, repair_key: &PkPayload, payload: Option<&[u8]>) -> SyncResult<()> {
        let table = self.table;
        let spec = self.spec;
        let pk_columns = &spec.mapping.target().primary_key;
        if pk_columns.len() != repair_key.components.len() {
            return Err(SyncError::SchemaMismatch(
                "PG repair key differs from the verified mapping".into(),
            ));
        }
        let mut key_values = Vec::with_capacity(pk_columns.len());
        let mut predicates = Vec::with_capacity(pk_columns.len());
        for (index, (column, key)) in pk_columns.iter().zip(&repair_key.components).enumerate() {
            let (tag, bytes) = match key {
                PkComponent::I64(v) => (RowTypeTag::I64, v.to_string().into_bytes()),
                PkComponent::U64(v) => (RowTypeTag::U64, v.to_string().into_bytes()),
                PkComponent::Utf8String(v) => (RowTypeTag::Text, v.as_bytes().to_vec()),
                PkComponent::Bytes(v) => (RowTypeTag::Bytes, v.clone()),
                PkComponent::Date(v) => (RowTypeTag::Date, v.as_bytes().to_vec()),
                PkComponent::DateTime(v) => (RowTypeTag::DateTime, v.as_bytes().to_vec()),
                PkComponent::Timestamp(v) => (RowTypeTag::Timestamp, v.to_string().into_bytes()),
                PkComponent::Decimal(v) => (RowTypeTag::Decimal, v.as_bytes().to_vec()),
            };
            predicates.push(format!(
                "{} = {}{}",
                pg_wire_projection(column, tag)?,
                '$',
                index + 1
            ));
            key_values.push(bytes);
        }
        let predicate = predicates.join(" AND ");
        let params: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = key_values
            .iter()
            .map(|value| value as &(dyn tokio_postgres::types::ToSql + Sync))
            .collect();
        if let Some(payload) = payload {
            let image = RowPayload::decode(
                payload,
                &spec.mapping.fingerprint(),
                RowPayloadLimits::UNBOUNDED,
            )?;
            if image.mapping_fingerprint() != spec.mapping.fingerprint()
                || image.columns().len() != spec.mapped_columns.len()
            {
                return Err(SyncError::SchemaMismatch(
                    "PG repair image differs from the verified mapping".into(),
                ));
            }
            let mut projection = Vec::with_capacity(spec.mapped_columns.len() + 1);
            projection.push("xmin::text".into());
            for (column, value) in spec.mapped_columns.iter().zip(image.columns()) {
                projection.push(pg_wire_projection(column, value.type_tag)?);
            }
            let repaired = self
                .client
                .query_opt(
                    &format!(
                        "SELECT {} FROM {table} WHERE {predicate}",
                        projection.join(", ")
                    ),
                    &params,
                )
                .await
                .map_err(pg_proof_error)?
                .ok_or_else(|| SyncError::ConflictPending("PG repaired row is missing".into()))?;
            if repaired.get::<_, String>(0) != self.audit_xid {
                return Err(SyncError::ConflictPending(
                    "PG repair and audit were not committed together".into(),
                ));
            }
            let actual = RowPayload::new(
                spec.mapping.fingerprint(),
                image
                    .columns()
                    .iter()
                    .enumerate()
                    .map(|(index, column)| RowColumn {
                        type_tag: column.type_tag,
                        value: repaired
                            .get::<_, Option<Vec<u8>>>(index + 1)
                            .map_or(RowColumnValue::Null, RowColumnValue::Inline),
                    })
                    .collect(),
            );
            if !rows_equivalent_with_external(&actual, &image) {
                return Err(SyncError::ConflictPending(
                    "PG repaired row differs from the durable handoff image".into(),
                ));
            }
        } else if self
            .client
            .query_opt(&format!("SELECT 1 FROM {table} WHERE {predicate}"), &params)
            .await
            .map_err(pg_proof_error)?
            .is_some()
        {
            return Err(SyncError::ConflictPending(
                "PG repair tombstone still has a business row".into(),
            ));
        } else {
            let generation = self.handoff.source_generation.to_string();
            let key = repair_key.encode()?;
            let managed = self.managed_schema;
            let state = self
                .client
                .query_opt(
                    &format!(
                        "SELECT 1 FROM \"{managed}\".sync_pg_row_state \
                     WHERE pipeline_id = $1 AND table_name = $2 AND key_payload = $3 \
                       AND source_generation = $4::text::numeric AND current_digest IS NULL \
                       AND xmin::text = $5"
                    ),
                    &[
                        &self.handoff.pipeline_id,
                        &self.handoff.table_name,
                        &key,
                        &generation,
                        &self.audit_xid,
                    ],
                )
                .await
                .map_err(pg_proof_error)?;
            if state.is_none() {
                return Err(SyncError::ConflictPending(
                    "PG repair tombstone and audit were not committed together".into(),
                ));
            }
        }
        Ok(())
    }
}

fn pg_wire_projection(column: &str, tag: RowTypeTag) -> SyncResult<String> {
    validate_pg_ident(column)?;
    let column = format!("\"{}\"", column.replace('"', "\"\""));
    let text = match tag {
        RowTypeTag::Bytes => return Ok(format!("{column}::bytea")),
        RowTypeTag::Timestamp => format!("EXTRACT(EPOCH FROM {column})::bigint::text"),
        RowTypeTag::Date => format!("to_char({column}::timestamp, 'YYYY-MM-DD')"),
        RowTypeTag::DateTime => format!("to_char({column}, 'YYYY-MM-DD HH24:MI:SS')"),
        _ => format!("{column}::text"),
    };
    Ok(format!("convert_to({text}, 'UTF8')"))
}

fn pg_proof_error(error: tokio_postgres::Error) -> SyncError {
    SyncError::TransactionError {
        kind: TransactionKind::Other,
        message: format!("verify PostgreSQL repair commit: {error}"),
    }
}

fn validate_pg_ident(ident: &str) -> SyncResult<()> {
    if ident.is_empty()
        || ident.len() > 63
        || ident.contains('\0')
        || !ident
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$' | b'-'))
    {
        return Err(SyncError::ConfigurationError(format!(
            "invalid PostgreSQL identifier: {ident:?}"
        )));
    }
    Ok(())
}

async fn verify_pg_permanent_table(
    client: &tokio_postgres::Transaction<'_>,
    schema: &str,
    table: &str,
) -> SyncResult<()> {
    let row = client
        .query_opt(
            "SELECT c.relpersistence::TEXT, c.relkind::TEXT \
             FROM pg_catalog.pg_class c \
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = $1 AND c.relname = $2",
            &[&schema, &table],
        )
        .await
        .map_err(|e| SyncError::TransactionError {
            kind: TransactionKind::Other,
            message: format!("inspect PG relation {schema}.{table}: {e}"),
        })?;
    match row {
        Some(r)
            if r.get::<_, String>(0) == "p"
                && matches!(r.get::<_, String>(1).as_str(), "r" | "p") =>
        {
            Ok(())
        }
        _ => Err(SyncError::SchemaMismatch(format!(
            "PG relation {schema}.{table} must be a permanent base table"
        ))),
    }
}

fn parse_pg_u64_text(text: &str, field: &str) -> SyncResult<u64> {
    text.trim().parse::<u64>().map_err(|_| {
        SyncError::DataConversionError(format!("invalid PG u64 `{field}` value {text:?}"))
    })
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
        SyncError::TableNotRouted(_) => "TableNotRouted",
    }
}

/// Helper to seed a `sync_target_row_versions` entry directly in bootstrap or tests.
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::metadata::{ColumnSchema, ForeignKeySchema};
    use crate::core::models::{PkComponent, SyncValue};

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
    fn ordered_mapping_fingerprint_rejects_swapped_identical_type_columns() {
        let col = |name: &str| ColumnSchema {
            name: name.into(),
            data_type: "varchar".into(),
            nullable: false,
            unsigned: false,
            max_length: Some(64),
            precision: None,
            scale: None,
            character_set: None,
            collation: None,
            default_expression: None,
        };
        let table = TableSchema {
            schema_name: "tgt".into(),
            table_name: "people".into(),
            storage_engine: Some("InnoDB".into()),
            columns: vec![
                ColumnSchema {
                    data_type: "bigint".into(),
                    ..col("id")
                },
                col("first_name"),
                col("last_name"),
            ],
            primary_key: vec!["id".into()],
            unique_constraints: vec![],
            foreign_keys: vec![],
        };
        let fp_normal = compute_ordered_mapping_fingerprint(
            "people",
            &table,
            &["id".into(), "first_name".into(), "last_name".into()],
        )
        .unwrap();
        let fp_swapped = compute_ordered_mapping_fingerprint(
            "people",
            &table,
            &["id".into(), "last_name".into(), "first_name".into()],
        )
        .unwrap();
        assert_ne!(
            fp_normal, fp_swapped,
            "swapping two identically typed columns must change the mapping fingerprint (M3)"
        );
    }

    #[test]
    fn timestamp_pk_and_column_use_from_unixtime_for_nonzero_epochs() {
        let col = |name: &str, dt: &str| ColumnSchema {
            name: name.into(),
            data_type: dt.into(),
            nullable: false,
            unsigned: false,
            max_length: None,
            precision: None,
            scale: None,
            character_set: None,
            collation: None,
            default_expression: None,
        };
        let table = TableSchema {
            schema_name: "tgt".into(),
            table_name: "ts_events".into(),
            storage_engine: Some("InnoDB".into()),
            columns: vec![col("ts_pk", "timestamp"), col("updated_ts", "timestamp")],
            primary_key: vec!["ts_pk".into()],
            unique_constraints: vec![],
            foreign_keys: vec![],
        };
        let key = PkPayload::new(vec![PkComponent::Timestamp(1_700_000_000)]);
        let cols = [("updated_ts", Value::UInt(2_147_483_647))];
        let (ins_sql, ins_params, _) =
            guarded_dml(&table, &key, &GuardedWrite::Insert { columns: &cols }).unwrap();
        assert_eq!(
            ins_sql,
            "INSERT INTO `tgt`.`ts_events` (`ts_pk`, `updated_ts`) VALUES (FROM_UNIXTIME(?), FROM_UNIXTIME(?))"
        );
        assert_eq!(
            ins_params,
            Params::Positional(vec![Value::UInt(1_700_000_000), Value::UInt(2_147_483_647)])
        );

        let (upd_sql, upd_params, _) =
            guarded_dml(&table, &key, &GuardedWrite::Update { columns: &cols }).unwrap();
        assert_eq!(
            upd_sql,
            "UPDATE `tgt`.`ts_events` SET `updated_ts` = FROM_UNIXTIME(?) WHERE `ts_pk` = FROM_UNIXTIME(?)"
        );
        assert_eq!(
            upd_params,
            Params::Positional(vec![Value::UInt(2_147_483_647), Value::UInt(1_700_000_000)])
        );
    }

    #[test]
    fn full_business_column_bindings_cover_all_types_null_binary_and_external() {
        let mut table = sample_table("items", vec![]);
        table.columns[3].precision = Some(28);
        table.columns[3].scale = Some(6);
        let mapped: Vec<String> = table.columns.iter().map(|c| c.name.clone()).collect();
        let fp = compute_ordered_mapping_fingerprint("items", &table, &mapped).unwrap();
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

        let mut good_ext = ResolvedExternalColumns::new();
        good_ext.insert(6, large_bytes.clone());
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
        assert_eq!(
            bindings.entries()[8],
            ("ts_col".into(), Value::UInt(1_796_637_600))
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
}
