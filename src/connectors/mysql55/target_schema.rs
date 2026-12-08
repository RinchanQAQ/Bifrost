//! MySQL 5.5 target-side system tables, idempotent DDL installation, and fail-closed structural
//! verification (PLAN §3.5, SPEC §3.4, §3.8, §4.1, §7.6).
//!
//! All tables use `ENGINE=InnoDB` and avoid JSON types or MySQL 5.6+ features such as
//! `DATETIME DEFAULT CURRENT_TIMESTAMP`.

use std::collections::BTreeMap;
use std::time::Duration;

use mysql_async::{Conn, Params, Row, Value, prelude::Queryable};

use crate::core::errors::{SyncError, SyncResult};
use crate::core::models::EventScope;
use crate::core::traits::DdlDialect;

use super::dialect::{MySql55Dialect, PIPELINE_STATE_TABLE};
use super::{MySql55Connector, run, validate_link_node_ids, validate_node_id};

pub const APPLIED_EVENTS_TABLE: &str = "sync_applied_events";
pub const TARGET_PIPELINE_STATE_TABLE: &str = PIPELINE_STATE_TABLE;
pub const DEAD_LETTER_TABLE: &str = "sync_dead_letter";
pub const BOOTSTRAP_STATE_TABLE: &str = "sync_bootstrap_state";
pub const TARGET_ROW_VERSIONS_TABLE: &str = "sync_target_row_versions";
pub const CONFLICT_HANDOFF_TABLE: &str = "sync_conflict_handoff";

/// All 6 MySQL 5.5 target-side InnoDB system tables managed by this module.
pub const ALL_MYSQL_TARGET_TABLES: &[&str] = &[
    APPLIED_EVENTS_TABLE,
    TARGET_PIPELINE_STATE_TABLE,
    DEAD_LETTER_TABLE,
    BOOTSTRAP_STATE_TABLE,
    TARGET_ROW_VERSIONS_TABLE,
    CONFLICT_HANDOFF_TABLE,
];

/// Persisted snapshot of one direction row in MySQL `sync_pipeline_state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MySqlPipelineStateRow {
    pub pipeline_id: String,
    pub source_node_id: String,
    pub target_node_id: String,
    pub source_generation: u64,
    pub event_id_high_watermark: u64,
    pub lease_epoch: u64,
    pub holder_id: String,
    pub fence_seq: u64,
}

const LEGACY_PIPELINE_STATE_NEW_TABLE: &str = "sync_pipeline_state__n3_new";
const LEGACY_PIPELINE_STATE_BACKUP_TABLE: &str = "sync_pipeline_state__n3_bak";

/// Explicit migration mapping for one legacy M2.5 4-column `sync_pipeline_state` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyPipelineStateMigration {
    pub pipeline_id: String,
    pub source_node_id: String,
    pub target_node_id: String,
    /// Verified active source generation from the inbound PostgreSQL endpoint.
    pub inbound_source_generation: u64,
}

/// Result of [`MySql55TargetSchemaManager::migrate_legacy_pipeline_state`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyPipelineStateMigrationReport {
    AlreadyCanonical,
    Migrated { rows_migrated: usize },
}

/// Durable conflict-handoff progress stored in MySQL `sync_conflict_handoff`.
///
/// Reconstructed solely from durable tables after a crash (M4 recovery), with zero reliance on
/// in-memory state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictHandoffRecord {
    pub pipeline_id: String,
    pub source_node_id: String,
    pub source_generation: u64,
    pub event_id: u64,
    pub resolution_id: [u8; 32],
    pub table_name: String,
    pub redacted_key_id: [u8; 32],
    pub policy_version: u64,
    pub detect_type: String,
    pub resolve_type: String,
    pub preferred_node: String,
    pub conflict_type: String,
    pub resolution_outcome: String,
    pub winner_node_id: Option<String>,
    pub local_generation: u64,
    pub local_version: u64,
    pub peer_generation: u64,
    pub peer_version: u64,
    pub mysql_applied: bool,
    pub peer_repair_required: bool,
    pub peer_repaired: bool,
    pub pg_audit_synced: bool,
    pub handoff_state: String,
    pub operator_id: Option<String>,
    pub repair_payload: Option<Vec<u8>>,
}

/// Persisted row-level sync version & tombstone state in `sync_target_row_versions`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetRowVersionRecord {
    pub pipeline_id: String,
    pub table_name: String,
    pub key_digest: [u8; 32],
    pub key_payload: Vec<u8>,
    pub local_generation: u64,
    pub local_version: u64,
    pub peer_generation: u64,
    pub peer_version: u64,
    pub is_tombstone: bool,
    pub mapping_fingerprint: [u8; 32],
    pub row_digest: [u8; 32],
    pub row_payload: Option<Vec<u8>>,
    pub last_origin_node_id: String,
    pub last_event_timestamp_ms: i64,
}

/// Persisted bootstrap progress row in `sync_bootstrap_state` (SPEC §4.2, §20 N-10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MySqlBootstrapStateRow {
    pub pipeline_id: String,
    pub source_node_id: String,
    pub target_node_id: String,
    pub source_generation: u64,
    pub table_name: String,
    pub strategy: String,
    pub phase: String,
    pub schema_fingerprint: Option<[u8; 32]>,
    pub last_table_name: Option<String>,
    pub last_pk_cursor: Option<Vec<u8>>,
    pub rows_processed: u64,
    pub last_error: Option<String>,
}

/// Canonical `sync_pipeline_state` DDL shared by both source bidirectional setup and target schema
/// management (N-3, SPEC §4.2, §7.6, §8.1).
pub(crate) fn pipeline_state_table_ddl(qualified_table: &str) -> String {
    format!(
        "CREATE TABLE IF NOT EXISTS {qualified_table} (
    `pipeline_id` VARCHAR(128) NOT NULL,
    `source_node_id` VARCHAR(128) NOT NULL,
    `target_node_id` VARCHAR(128) NOT NULL,
    `source_generation` BIGINT UNSIGNED NOT NULL,
    `event_id_high_watermark` BIGINT UNSIGNED NOT NULL DEFAULT 0,
    `lease_epoch` BIGINT UNSIGNED NOT NULL DEFAULT 0,
    `holder_id` VARCHAR(128) NOT NULL DEFAULT '',
    `fence_seq` BIGINT UNSIGNED NOT NULL DEFAULT 1,
    `updated_at` DATETIME NOT NULL,
    PRIMARY KEY (`pipeline_id`, `source_node_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
    )
}

/// Generates idempotent MySQL 5.5 DDL statements for all target-side system tables.
///
/// Every table is InnoDB, avoids JSON types, obeys MySQL 5.5 Antelope 767-byte single-column
/// index limits (`VARCHAR(128)` under `utf8mb4` is 512 bytes) and 3072-byte composite key limits,
/// and avoids MySQL 5.6+ `DATETIME DEFAULT CURRENT_TIMESTAMP`.
pub fn create_target_system_tables_sql(schema_name: &str) -> SyncResult<Vec<String>> {
    let dialect = MySql55Dialect;
    let applied = dialect.qualified_name(schema_name, APPLIED_EVENTS_TABLE)?;
    let pipeline_state = dialect.qualified_name(schema_name, TARGET_PIPELINE_STATE_TABLE)?;
    let dead_letter = dialect.qualified_name(schema_name, DEAD_LETTER_TABLE)?;
    let bootstrap_state = dialect.qualified_name(schema_name, BOOTSTRAP_STATE_TABLE)?;
    let row_versions = dialect.qualified_name(schema_name, TARGET_ROW_VERSIONS_TABLE)?;
    let conflict_handoff = dialect.qualified_name(schema_name, CONFLICT_HANDOFF_TABLE)?;

    Ok(vec![
        // 1. Exact event deduplication ledger with persistent ack_ready gate (aligned with B-track PgAcker).
        format!(
            "CREATE TABLE IF NOT EXISTS {applied} (
    `pipeline_id` VARCHAR(128) NOT NULL,
    `source_node_id` VARCHAR(128) NOT NULL,
    `source_generation` BIGINT UNSIGNED NOT NULL,
    `event_id` BIGINT UNSIGNED NOT NULL,
    `table_name` VARCHAR(128) NOT NULL,
    `ack_ready` TINYINT(1) NOT NULL DEFAULT 0,
    `resolution_id` BINARY(32) NULL,
    `applied_at` DATETIME NOT NULL,
    PRIMARY KEY (`pipeline_id`, `source_node_id`, `source_generation`, `event_id`),
    KEY `idx_applied_ack_ready` (`pipeline_id`, `source_node_id`, `source_generation`, `ack_ready`, `event_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
        ),
        // 2. Per-direction persistent watermark, lease_epoch fence, holder_id, and fence_seq.
        pipeline_state_table_ddl(&pipeline_state),
        // 3. Dead-letter persistence scoped by full EventIdentity.
        format!(
            "CREATE TABLE IF NOT EXISTS {dead_letter} (
    `pipeline_id` VARCHAR(128) NOT NULL,
    `source_node_id` VARCHAR(128) NOT NULL,
    `source_generation` BIGINT UNSIGNED NOT NULL,
    `event_id` BIGINT UNSIGNED NOT NULL,
    `origin_node_id` VARCHAR(128) NULL,
    `table_name` VARCHAR(128) NOT NULL,
    `op_type` CHAR(1) CHARACTER SET ascii NOT NULL,
    `old_pk_payload` MEDIUMBLOB NULL,
    `new_pk_payload` MEDIUMBLOB NULL,
    `old_row_payload` LONGBLOB NULL,
    `new_row_payload` LONGBLOB NULL,
    `error_class` VARCHAR(64) NOT NULL,
    `error_message` TEXT NOT NULL,
    `attempts` INT UNSIGNED NOT NULL DEFAULT 1,
    `failed_at` DATETIME NOT NULL,
    PRIMARY KEY (`pipeline_id`, `source_node_id`, `source_generation`, `event_id`),
    KEY `idx_dlq_table_failed` (`pipeline_id`, `table_name`, `failed_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
        ),
        // 4. Target-side bootstrap & recovery state (N-10: link + table key).
        format!(
            "CREATE TABLE IF NOT EXISTS {bootstrap_state} (
    `pipeline_id` VARCHAR(128) NOT NULL,
    `source_node_id` VARCHAR(128) NOT NULL,
    `target_node_id` VARCHAR(128) NOT NULL,
    `source_generation` BIGINT UNSIGNED NOT NULL,
    `table_name` VARCHAR(128) NOT NULL,
    `strategy` VARCHAR(64) NOT NULL,
    `phase` VARCHAR(64) NOT NULL,
    `schema_fingerprint` BINARY(32) NULL,
    `last_table_name` VARCHAR(128) NULL,
    `last_pk_cursor` VARBINARY(3154) NULL,
    `rows_processed` BIGINT UNSIGNED NOT NULL DEFAULT 0,
    `last_error` TEXT NULL,
    `updated_at` DATETIME NOT NULL,
    PRIMARY KEY (`pipeline_id`, `source_node_id`, `target_node_id`, `table_name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
        ),
        // 5. Row-level sync version, baseline digest, and deletion tombstone ledger (SPEC §3.8.1).
        format!(
            "CREATE TABLE IF NOT EXISTS {row_versions} (
    `pipeline_id` VARCHAR(128) NOT NULL,
    `table_name` VARCHAR(128) NOT NULL,
    `key_digest` BINARY(32) NOT NULL,
    `key_payload` VARBINARY(3154) NOT NULL,
    `local_generation` BIGINT UNSIGNED NOT NULL,
    `local_version` BIGINT UNSIGNED NOT NULL,
    `peer_generation` BIGINT UNSIGNED NOT NULL,
    `peer_version` BIGINT UNSIGNED NOT NULL,
    `is_tombstone` TINYINT(1) NOT NULL DEFAULT 0,
    `mapping_fingerprint` BINARY(32) NOT NULL,
    `row_digest` BINARY(32) NOT NULL,
    `row_payload` LONGBLOB NULL,
    `last_origin_node_id` VARCHAR(128) NOT NULL,
    `last_event_timestamp_ms` BIGINT NOT NULL DEFAULT 0,
    `updated_at` DATETIME NOT NULL,
    PRIMARY KEY (`pipeline_id`, `table_name`, `key_digest`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
        ),
        // 6. Durable conflict resolution & PG unified audit handoff progress (SPEC §3.8.2, §3.8.3, §4.1).
        format!(
            "CREATE TABLE IF NOT EXISTS {conflict_handoff} (
    `pipeline_id` VARCHAR(128) NOT NULL,
    `source_node_id` VARCHAR(128) NOT NULL,
    `source_generation` BIGINT UNSIGNED NOT NULL,
    `event_id` BIGINT UNSIGNED NOT NULL,
    `resolution_id` BINARY(32) NOT NULL,
    `table_name` VARCHAR(128) NOT NULL,
    `redacted_key_id` BINARY(32) NOT NULL,
    `policy_version` BIGINT UNSIGNED NOT NULL,
    `detect_type` VARCHAR(32) NOT NULL,
    `resolve_type` VARCHAR(32) NOT NULL,
    `preferred_node` VARCHAR(128) NOT NULL,
    `conflict_type` VARCHAR(32) NOT NULL,
    `resolution_outcome` VARCHAR(32) NOT NULL,
    `winner_node_id` VARCHAR(128) NULL,
    `local_generation` BIGINT UNSIGNED NOT NULL,
    `local_version` BIGINT UNSIGNED NOT NULL,
    `peer_generation` BIGINT UNSIGNED NOT NULL,
    `peer_version` BIGINT UNSIGNED NOT NULL,
    `mysql_applied` TINYINT(1) NOT NULL DEFAULT 0,
    `peer_repair_required` TINYINT(1) NOT NULL DEFAULT 0,
    `peer_repaired` TINYINT(1) NOT NULL DEFAULT 0,
    `pg_audit_synced` TINYINT(1) NOT NULL DEFAULT 0,
    `handoff_state` VARCHAR(32) NOT NULL,
    `operator_id` VARCHAR(128) NULL,
    `repair_payload` LONGBLOB NULL,
    `created_at` DATETIME NOT NULL,
    `updated_at` DATETIME NOT NULL,
    PRIMARY KEY (`pipeline_id`, `source_node_id`, `source_generation`, `event_id`),
    KEY `idx_handoff_resolution` (`pipeline_id`, `resolution_id`),
    KEY `idx_handoff_pending` (`pipeline_id`, `source_node_id`, `source_generation`, `handoff_state`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
        ),
    ])
}

#[derive(Debug, Clone, Copy)]
struct ExpectedColumn {
    name: &'static str,
    data_type: &'static str,
    must_be_unsigned: bool,
    nullable: bool,
}

struct ExpectedTableSpec {
    name: &'static str,
    primary_key: &'static [&'static str],
    columns: &'static [ExpectedColumn],
}

const fn col(
    name: &'static str,
    data_type: &'static str,
    must_be_unsigned: bool,
    nullable: bool,
) -> ExpectedColumn {
    ExpectedColumn {
        name,
        data_type,
        must_be_unsigned,
        nullable,
    }
}

const EXPECTED_TABLES: &[ExpectedTableSpec] = &[
    ExpectedTableSpec {
        name: APPLIED_EVENTS_TABLE,
        primary_key: &[
            "pipeline_id",
            "source_node_id",
            "source_generation",
            "event_id",
        ],
        columns: &[
            col("pipeline_id", "varchar", false, false),
            col("source_node_id", "varchar", false, false),
            col("source_generation", "bigint", true, false),
            col("event_id", "bigint", true, false),
            col("table_name", "varchar", false, false),
            col("ack_ready", "tinyint", false, false),
            col("resolution_id", "binary", false, true),
            col("applied_at", "datetime", false, false),
        ],
    },
    ExpectedTableSpec {
        name: TARGET_PIPELINE_STATE_TABLE,
        primary_key: &["pipeline_id", "source_node_id"],
        columns: &[
            col("pipeline_id", "varchar", false, false),
            col("source_node_id", "varchar", false, false),
            col("target_node_id", "varchar", false, false),
            col("source_generation", "bigint", true, false),
            col("event_id_high_watermark", "bigint", true, false),
            col("lease_epoch", "bigint", true, false),
            col("holder_id", "varchar", false, false),
            col("fence_seq", "bigint", true, false),
            col("updated_at", "datetime", false, false),
        ],
    },
    ExpectedTableSpec {
        name: DEAD_LETTER_TABLE,
        primary_key: &[
            "pipeline_id",
            "source_node_id",
            "source_generation",
            "event_id",
        ],
        columns: &[
            col("pipeline_id", "varchar", false, false),
            col("source_node_id", "varchar", false, false),
            col("source_generation", "bigint", true, false),
            col("event_id", "bigint", true, false),
            col("origin_node_id", "varchar", false, true),
            col("table_name", "varchar", false, false),
            col("op_type", "char", false, false),
            col("old_pk_payload", "mediumblob", false, true),
            col("new_pk_payload", "mediumblob", false, true),
            col("old_row_payload", "longblob", false, true),
            col("new_row_payload", "longblob", false, true),
            col("error_class", "varchar", false, false),
            col("error_message", "text", false, false),
            col("attempts", "int", true, false),
            col("failed_at", "datetime", false, false),
        ],
    },
    ExpectedTableSpec {
        name: BOOTSTRAP_STATE_TABLE,
        primary_key: &[
            "pipeline_id",
            "source_node_id",
            "target_node_id",
            "table_name",
        ],
        columns: &[
            col("pipeline_id", "varchar", false, false),
            col("source_node_id", "varchar", false, false),
            col("target_node_id", "varchar", false, false),
            col("source_generation", "bigint", true, false),
            col("table_name", "varchar", false, false),
            col("strategy", "varchar", false, false),
            col("phase", "varchar", false, false),
            col("schema_fingerprint", "binary", false, true),
            col("last_table_name", "varchar", false, true),
            col("last_pk_cursor", "varbinary", false, true),
            col("rows_processed", "bigint", true, false),
            col("last_error", "text", false, true),
            col("updated_at", "datetime", false, false),
        ],
    },
    ExpectedTableSpec {
        name: TARGET_ROW_VERSIONS_TABLE,
        primary_key: &["pipeline_id", "table_name", "key_digest"],
        columns: &[
            col("pipeline_id", "varchar", false, false),
            col("table_name", "varchar", false, false),
            col("key_digest", "binary", false, false),
            col("key_payload", "varbinary", false, false),
            col("local_generation", "bigint", true, false),
            col("local_version", "bigint", true, false),
            col("peer_generation", "bigint", true, false),
            col("peer_version", "bigint", true, false),
            col("is_tombstone", "tinyint", false, false),
            col("mapping_fingerprint", "binary", false, false),
            col("row_digest", "binary", false, false),
            col("row_payload", "longblob", false, true),
            col("last_origin_node_id", "varchar", false, false),
            col("last_event_timestamp_ms", "bigint", false, false),
            col("updated_at", "datetime", false, false),
        ],
    },
    ExpectedTableSpec {
        name: CONFLICT_HANDOFF_TABLE,
        primary_key: &[
            "pipeline_id",
            "source_node_id",
            "source_generation",
            "event_id",
        ],
        columns: &[
            col("pipeline_id", "varchar", false, false),
            col("source_node_id", "varchar", false, false),
            col("source_generation", "bigint", true, false),
            col("event_id", "bigint", true, false),
            col("resolution_id", "binary", false, false),
            col("table_name", "varchar", false, false),
            col("redacted_key_id", "binary", false, false),
            col("policy_version", "bigint", true, false),
            col("detect_type", "varchar", false, false),
            col("resolve_type", "varchar", false, false),
            col("preferred_node", "varchar", false, false),
            col("conflict_type", "varchar", false, false),
            col("resolution_outcome", "varchar", false, false),
            col("winner_node_id", "varchar", false, true),
            col("local_generation", "bigint", true, false),
            col("local_version", "bigint", true, false),
            col("peer_generation", "bigint", true, false),
            col("peer_version", "bigint", true, false),
            col("mysql_applied", "tinyint", false, false),
            col("peer_repair_required", "tinyint", false, false),
            col("peer_repaired", "tinyint", false, false),
            col("pg_audit_synced", "tinyint", false, false),
            col("handoff_state", "varchar", false, false),
            col("operator_id", "varchar", false, true),
            col("repair_payload", "longblob", false, true),
            col("created_at", "datetime", false, false),
            col("updated_at", "datetime", false, false),
        ],
    },
];

/// Manages installation, fail-closed verification, and state row helpers for MySQL 5.5 target
/// system tables.
#[derive(Debug, Clone)]
pub struct MySql55TargetSchemaManager {
    connector: MySql55Connector,
    managed_schema: String,
}

impl MySql55TargetSchemaManager {
    pub fn new(connector: MySql55Connector, managed_schema: impl Into<String>) -> SyncResult<Self> {
        let managed_schema = managed_schema.into();
        MySql55Dialect.quote_identifier(&managed_schema)?;
        Ok(Self {
            connector,
            managed_schema,
        })
    }

    pub fn managed_schema(&self) -> &str {
        &self.managed_schema
    }

    pub fn connector(&self) -> &MySql55Connector {
        &self.connector
    }

    /// Idempotently creates all target system tables and then runs fail-closed structural
    /// verification against `INFORMATION_SCHEMA`. Any pre-existing table with drifted columns,
    /// wrong storage engine (non-InnoDB), JSON column, or mismatched primary key fails closed.
    pub async fn ensure_system_tables(&self) -> SyncResult<()> {
        let statements = create_target_system_tables_sql(&self.managed_schema)?;
        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;
        for ddl in statements {
            run(
                deadline,
                "install MySQL target system table",
                conn.query_drop(ddl),
            )
            .await?;
        }
        verify_target_system_tables_on_conn(&mut conn, deadline, &self.managed_schema).await
    }

    /// Verifies that all 6 target system tables exist in `managed_schema` as InnoDB base tables
    /// with exact primary keys and compatible required column types (fail-closed).
    pub async fn verify_system_tables(&self) -> SyncResult<()> {
        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;
        verify_target_system_tables_on_conn(&mut conn, deadline, &self.managed_schema).await
    }

    /// Explicitly migrates an existing M2.5 4-column `sync_pipeline_state` table (`PRIMARY KEY
    /// (pipeline_id)`) to the canonical 9-column N-3 schema (`PRIMARY KEY (pipeline_id,
    /// source_node_id)`). Never silently alters drifted schemas and fails closed before any DDL
    /// if any validation or unmapped-row check fails. Quiesce all writers to the fence tables
    /// during the maintenance window. The old column was the local MySQL generation. Supply the
    /// independently verified inbound PostgreSQL generation for every legacy row.
    pub async fn migrate_legacy_pipeline_state(
        &self,
        migrations: &[LegacyPipelineStateMigration],
    ) -> SyncResult<LegacyPipelineStateMigrationReport> {
        let mut by_pipeline: BTreeMap<&str, &LegacyPipelineStateMigration> = BTreeMap::new();
        for spec in migrations {
            validate_node_id(
                &spec.pipeline_id,
                "pipeline_id",
                SyncError::ConfigurationError,
            )?;
            validate_link_node_ids(
                &spec.source_node_id,
                &spec.target_node_id,
                SyncError::ConfigurationError,
            )?;
            if spec.inbound_source_generation == 0 {
                return Err(SyncError::ConfigurationError(format!(
                    "inbound_source_generation for pipeline {:?} must be non-zero",
                    spec.pipeline_id
                )));
            }
            if by_pipeline
                .insert(spec.pipeline_id.as_str(), spec)
                .is_some()
            {
                return Err(SyncError::ConfigurationError(format!(
                    "duplicate pipeline_id {:?} in legacy pipeline state migration list",
                    spec.pipeline_id
                )));
            }
        }

        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;

        for staging_name in [
            LEGACY_PIPELINE_STATE_NEW_TABLE,
            LEGACY_PIPELINE_STATE_BACKUP_TABLE,
        ] {
            if lookup_table_with_lctn(&mut conn, deadline, &self.managed_schema, staging_name)
                .await?
                .is_some()
            {
                return Err(SyncError::SchemaMismatch(format!(
                    "cannot migrate `{}`.`{TARGET_PIPELINE_STATE_TABLE}` while staging/backup table `{staging_name}` exists",
                    self.managed_schema
                )));
            }
        }

        let (actual_cols, actual_pk) = inspect_innodb_table_structure_on_conn(
            &mut conn,
            deadline,
            &self.managed_schema,
            TARGET_PIPELINE_STATE_TABLE,
        )
        .await?;

        let canonical_spec = EXPECTED_TABLES
            .iter()
            .find(|spec| spec.name == TARGET_PIPELINE_STATE_TABLE)
            .expect("TARGET_PIPELINE_STATE_TABLE in EXPECTED_TABLES");

        let state_q =
            MySql55Dialect.qualified_name(&self.managed_schema, TARGET_PIPELINE_STATE_TABLE)?;

        if is_exact_canonical_pipeline_state(&actual_cols, &actual_pk, canonical_spec) {
            for spec in migrations {
                let rows: Vec<(String, String)> = run(
                    deadline,
                    "verify canonical sync_pipeline_state rows for migration specs",
                    conn.exec(
                        format!(
                            "SELECT `source_node_id`, `target_node_id` FROM {state_q} \
                             WHERE BINARY `pipeline_id` = BINARY ?"
                        ),
                        (spec.pipeline_id.as_str(),),
                    ),
                )
                .await?;
                for (existing_src, existing_tgt) in rows {
                    validate_link_node_ids(
                        &existing_src,
                        &existing_tgt,
                        SyncError::SchemaMismatch,
                    )?;
                    if existing_src != spec.source_node_id || existing_tgt != spec.target_node_id {
                        return Err(SyncError::SchemaMismatch(format!(
                            "canonical sync_pipeline_state row for pipeline {:?} has ({existing_src:?}, {existing_tgt:?}), conflicting with migration spec ({:?}, {:?})",
                            spec.pipeline_id, spec.source_node_id, spec.target_node_id
                        )));
                    }
                }
            }
            return Ok(LegacyPipelineStateMigrationReport::AlreadyCanonical);
        }

        if !is_exact_legacy_pipeline_state(&actual_cols, &actual_pk) {
            return Err(SyncError::SchemaMismatch(format!(
                "MySQL table `{}`.`{TARGET_PIPELINE_STATE_TABLE}` matches neither canonical N-3 nor legacy M2.5 4-column schema",
                self.managed_schema
            )));
        }

        let legacy_rows =
            read_legacy_pipeline_rows_on_conn(&mut conn, deadline, &state_q, false).await?;
        let mut expected_rows = Vec::with_capacity(legacy_rows.len());
        for row in &legacy_rows {
            validate_node_id(
                &row.pipeline_id,
                "legacy sync_pipeline_state.pipeline_id",
                SyncError::SchemaMismatch,
            )?;
            let Some(spec) = by_pipeline.get(row.pipeline_id.as_str()) else {
                return Err(SyncError::SchemaMismatch(format!(
                    "legacy sync_pipeline_state row for pipeline {:?} has no explicit migration mapping",
                    row.pipeline_id
                )));
            };
            let effective_gen = spec.inbound_source_generation;
            if row.fence_seq == 0 {
                return Err(SyncError::SchemaMismatch(format!(
                    "legacy sync_pipeline_state row for pipeline {:?} has invalid fence_seq={}",
                    row.pipeline_id, row.fence_seq
                )));
            }
            expected_rows.push(MySqlPipelineStateRow {
                pipeline_id: row.pipeline_id.clone(),
                source_node_id: spec.source_node_id.clone(),
                target_node_id: spec.target_node_id.clone(),
                source_generation: effective_gen,
                event_id_high_watermark: 0,
                lease_epoch: row.lease_epoch,
                holder_id: String::new(),
                fence_seq: row.fence_seq,
            });
        }

        let new_q =
            MySql55Dialect.qualified_name(&self.managed_schema, LEGACY_PIPELINE_STATE_NEW_TABLE)?;
        let bak_q = MySql55Dialect
            .qualified_name(&self.managed_schema, LEGACY_PIPELINE_STATE_BACKUP_TABLE)?;

        run(
            deadline,
            "create staging N-3 sync_pipeline_state table",
            conn.query_drop(pipeline_state_table_ddl(&new_q).replacen(
                "CREATE TABLE IF NOT EXISTS",
                "CREATE TABLE",
                1,
            )),
        )
        .await?;

        let copy_res = async {
            run(
                deadline,
                "start transaction to copy legacy sync_pipeline_state rows",
                conn.query_drop("START TRANSACTION"),
            )
            .await?;
            let tx_body = async {
                let locked_rows =
                    read_legacy_pipeline_rows_on_conn(&mut conn, deadline, &state_q, true).await?;
                if locked_rows != legacy_rows {
                    return Err(SyncError::SchemaMismatch(
                        "concurrent modification detected on legacy sync_pipeline_state during N-3 migration"
                            .into(),
                    ));
                }
                let insert_sql = format!(
                    "INSERT INTO {new_q} \
                     (`pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, \
                      `event_id_high_watermark`, `lease_epoch`, `holder_id`, `fence_seq`, `updated_at`) \
                     VALUES (?, ?, ?, ?, 0, ?, '', ?, UTC_TIMESTAMP())"
                );
                for row in &expected_rows {
                    run(
                        deadline,
                        "copy migrated row into N-3 staging table",
                        conn.exec_drop(
                            &insert_sql,
                            (
                                row.pipeline_id.as_str(),
                                row.source_node_id.as_str(),
                                row.target_node_id.as_str(),
                                row.source_generation,
                                row.lease_epoch,
                                row.fence_seq,
                            ),
                        ),
                    )
                    .await?;
                }
                Ok(())
            }
            .await;

            match tx_body {
                Ok(()) => {
                    run(
                        deadline,
                        "commit staging N-3 sync_pipeline_state copy",
                        conn.query_drop("COMMIT"),
                    )
                    .await
                }
                Err(err) => {
                    let _ = run(
                        deadline,
                        "rollback staging N-3 sync_pipeline_state copy",
                        conn.query_drop("ROLLBACK"),
                    )
                    .await;
                    Err(err)
                }
            }
        }
        .await;

        if let Err(err) = copy_res {
            let _ = run(
                deadline,
                "drop staging N-3 sync_pipeline_state table after failed copy",
                conn.query_drop(format!("DROP TABLE IF EXISTS {new_q}")),
            )
            .await;
            return Err(err);
        }

        let rename_res = run(
            deadline,
            "atomically swap N-3 sync_pipeline_state table",
            conn.query_drop(format!(
                "RENAME TABLE {state_q} TO {bak_q}, {new_q} TO {state_q}"
            )),
        )
        .await;
        if let Err(err) = rename_res {
            if lookup_table_with_lctn(
                &mut conn,
                deadline,
                &self.managed_schema,
                LEGACY_PIPELINE_STATE_BACKUP_TABLE,
            )
            .await
            .ok()
            .flatten()
            .is_none()
            {
                let _ = run(
                    deadline,
                    "drop staging N-3 sync_pipeline_state table after failed rename",
                    conn.query_drop(format!("DROP TABLE IF EXISTS {new_q}")),
                )
                .await;
            }
            return Err(err);
        }

        let (post_cols, post_pk) = inspect_innodb_table_structure_on_conn(
            &mut conn,
            deadline,
            &self.managed_schema,
            TARGET_PIPELINE_STATE_TABLE,
        )
        .await?;
        if !is_exact_canonical_pipeline_state(&post_cols, &post_pk, canonical_spec) {
            return Err(SyncError::SchemaMismatch(
                "migrated sync_pipeline_state failed canonical N-3 schema verification".into(),
            ));
        }

        let migrated_rows =
            read_all_canonical_pipeline_rows_on_conn(&mut conn, deadline, &state_q, false).await?;
        if migrated_rows != expected_rows {
            return Err(SyncError::SchemaMismatch(format!(
                "migrated sync_pipeline_state rows mismatch expected snapshot (expected {} rows, got {})",
                expected_rows.len(),
                migrated_rows.len()
            )));
        }

        run(
            deadline,
            "drop legacy sync_pipeline_state backup table",
            conn.query_drop(format!("DROP TABLE {bak_q}")),
        )
        .await?;

        Ok(LegacyPipelineStateMigrationReport::Migrated {
            rows_migrated: expected_rows.len(),
        })
    }

    /// Rolls N-3 back to the M2.5 fence layout in a stopped maintenance window.
    ///
    /// Supply the currently verified local MySQL generation for each pipeline. The canonical
    /// table stores the inbound PG generation, so it cannot provide the legacy value. The
    /// current lease epoch and fence sequence are retained. The original N-3 table remains
    /// available as sync_pipeline_state__n3_rollback for inspection and recovery.
    pub async fn rollback_legacy_pipeline_state(
        &self,
        mysql_local_generations: &BTreeMap<String, u64>,
    ) -> SyncResult<usize> {
        for (pipeline, generation) in mysql_local_generations {
            validate_node_id(pipeline, "pipeline_id", SyncError::ConfigurationError)?;
            if *generation == 0 {
                return Err(SyncError::ConfigurationError(
                    "rollback requires a non-zero verified local MySQL generation".into(),
                ));
            }
        }

        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;
        let dialect = MySql55Dialect;
        let schema = &self.managed_schema;
        let state = dialect.qualified_name(schema, TARGET_PIPELINE_STATE_TABLE)?;
        let staging_name = "sync_pipeline_state__m25_new";
        let archive_name = "sync_pipeline_state__n3_rollback";
        for name in [
            staging_name,
            archive_name,
            LEGACY_PIPELINE_STATE_NEW_TABLE,
            LEGACY_PIPELINE_STATE_BACKUP_TABLE,
        ] {
            if lookup_table_with_lctn(&mut conn, deadline, schema, name)
                .await?
                .is_some()
            {
                return Err(SyncError::SchemaMismatch(format!(
                    "resolve pending fence migration table {name:?} before rollback"
                )));
            }
        }
        let staging = dialect.qualified_name(schema, staging_name)?;
        let archive = dialect.qualified_name(schema, archive_name)?;
        let (columns, pk) = inspect_innodb_table_structure_on_conn(
            &mut conn,
            deadline,
            schema,
            TARGET_PIPELINE_STATE_TABLE,
        )
        .await?;
        let canonical = EXPECTED_TABLES
            .iter()
            .find(|s| s.name == TARGET_PIPELINE_STATE_TABLE)
            .expect("TARGET_PIPELINE_STATE_TABLE in EXPECTED_TABLES");
        if !is_exact_canonical_pipeline_state(&columns, &pk, canonical) {
            return Err(SyncError::SchemaMismatch(
                "rollback requires the canonical N-3 fence table".into(),
            ));
        }

        let current =
            read_all_canonical_pipeline_rows_on_conn(&mut conn, deadline, &state, false).await?;
        if current.len() != mysql_local_generations.len()
            || current
                .windows(2)
                .any(|rows| rows[0].pipeline_id == rows[1].pipeline_id)
            || current.iter().any(|row| {
                row.fence_seq == 0 || !mysql_local_generations.contains_key(&row.pipeline_id)
            })
        {
            return Err(SyncError::SchemaMismatch(
                "rollback requires exactly one N-3 fence and one verified local generation per pipeline".into(),
            ));
        }

        run(
            deadline,
            "create legacy rollback staging table",
            conn.query_drop(format!(
                "CREATE TABLE {staging} (
                pipeline_id VARCHAR(128) NOT NULL,
                source_generation BIGINT UNSIGNED NOT NULL,
                lease_epoch BIGINT UNSIGNED NOT NULL,
                fence_seq BIGINT UNSIGNED NOT NULL DEFAULT 1,
                PRIMARY KEY (pipeline_id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
            )),
        )
        .await?;
        run(
            deadline,
            "begin legacy rollback copy",
            conn.query_drop("START TRANSACTION"),
        )
        .await?;
        let copied = async {
            let locked = read_all_canonical_pipeline_rows_on_conn(&mut conn, deadline, &state, true).await?;
            if current != locked {
                return Err(SyncError::SchemaMismatch("N-3 fences changed during rollback".into()));
            }
            let sql = format!(
                "INSERT INTO {staging} (pipeline_id, source_generation, lease_epoch, fence_seq) VALUES (?, ?, ?, ?)"
            );
            for row in &locked {
                run(deadline, "copy latest fence into legacy rollback staging table", conn.exec_drop(
                    &sql,
                    (&row.pipeline_id, mysql_local_generations[&row.pipeline_id], row.lease_epoch, row.fence_seq),
                )).await?;
            }
            Ok(())
        }.await;
        if let Err(err) = copied {
            let _ = run(
                deadline,
                "rollback legacy fence copy",
                conn.query_drop("ROLLBACK"),
            )
            .await;
            let _ = run(
                deadline,
                "remove failed legacy rollback staging table",
                conn.query_drop(format!("DROP TABLE {staging}")),
            )
            .await;
            return Err(err);
        }
        run(
            deadline,
            "commit legacy rollback copy",
            conn.query_drop("COMMIT"),
        )
        .await?;
        run(
            deadline,
            "atomically restore legacy fence table",
            conn.query_drop(format!(
                "RENAME TABLE {state} TO {archive}, {staging} TO {state}"
            )),
        )
        .await?;
        Ok(current.len())
    }

    /// Idempotently inserts the initial direction state row into `sync_pipeline_state` if absent,
    /// without overwriting an existing active fence row.
    pub async fn ensure_pipeline_state_row(
        &self,
        scope: &EventScope,
        target_node_id: &str,
        initial_lease_epoch: u64,
        holder_id: &str,
    ) -> SyncResult<MySqlPipelineStateRow> {
        validate_node_id(
            &scope.pipeline_id,
            "pipeline_id",
            SyncError::ConfigurationError,
        )?;
        validate_link_node_ids(
            &scope.source_node_id,
            target_node_id,
            SyncError::ConfigurationError,
        )?;
        if scope.source_generation == 0 {
            return Err(SyncError::ConfigurationError(
                "invalid scope or target_node_id for MySQL sync_pipeline_state".into(),
            ));
        }
        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;
        verify_innodb_table_on_conn(
            &mut conn,
            deadline,
            &self.managed_schema,
            TARGET_PIPELINE_STATE_TABLE,
        )
        .await?;
        let state_table =
            MySql55Dialect.qualified_name(&self.managed_schema, TARGET_PIPELINE_STATE_TABLE)?;
        run(
            deadline,
            "start transaction to seed MySQL sync_pipeline_state",
            conn.query_drop("START TRANSACTION"),
        )
        .await?;
        let result = async {
            let existing = read_pipeline_state_on_conn(
                &mut conn,
                deadline,
                &self.managed_schema,
                &scope.pipeline_id,
                &scope.source_node_id,
                true,
            )
            .await?;
            if let Some(row) = existing {
                if row.target_node_id != target_node_id {
                    return Err(SyncError::SchemaMismatch(format!(
                        "existing sync_pipeline_state target_node_id {:?} conflicts with {:?}",
                        row.target_node_id, target_node_id
                    )));
                }
                return Ok(row);
            }
            let sql = format!(
                "INSERT INTO {state_table} \
                 (`pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, \
                  `event_id_high_watermark`, `lease_epoch`, `holder_id`, `fence_seq`, `updated_at`) \
                 VALUES (?, ?, ?, ?, 0, ?, ?, 1, UTC_TIMESTAMP())"
            );
            run(
                deadline,
                "insert initial MySQL sync_pipeline_state row",
                conn.exec_drop(
                    sql,
                    (
                        scope.pipeline_id.as_str(),
                        scope.source_node_id.as_str(),
                        target_node_id,
                        scope.source_generation,
                        initial_lease_epoch,
                        holder_id,
                    ),
                ),
            )
            .await?;
            read_pipeline_state_on_conn(
                &mut conn,
                deadline,
                &self.managed_schema,
                &scope.pipeline_id,
                &scope.source_node_id,
                false,
            )
            .await?
            .ok_or_else(|| {
                SyncError::SchemaMismatch(
                    "sync_pipeline_state row missing immediately after insert".into(),
                )
            })
        }
        .await;
        match result {
            Ok(row) => {
                run(
                    deadline,
                    "commit MySQL sync_pipeline_state seed",
                    conn.query_drop("COMMIT"),
                )
                .await?;
                Ok(row)
            }
            Err(err) => {
                let _ = run(
                    deadline,
                    "rollback MySQL sync_pipeline_state seed",
                    conn.query_drop("ROLLBACK"),
                )
                .await;
                Err(err)
            }
        }
    }

    /// Reads the persisted `sync_pipeline_state` row for `(pipeline_id, source_node_id)`.
    pub async fn read_pipeline_state(
        &self,
        pipeline_id: &str,
        source_node_id: &str,
    ) -> SyncResult<Option<MySqlPipelineStateRow>> {
        validate_node_id(pipeline_id, "pipeline_id", SyncError::ConfigurationError)?;
        validate_node_id(
            source_node_id,
            "source_node_id",
            SyncError::ConfigurationError,
        )?;
        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;
        read_pipeline_state_on_conn(
            &mut conn,
            deadline,
            &self.managed_schema,
            pipeline_id,
            source_node_id,
            false,
        )
        .await
    }

    /// Persists or updates one `(pipeline_id, source_node_id, target_node_id, table_name)` row in
    /// `sync_bootstrap_state` (N-10, SPEC §4.2).
    pub async fn upsert_bootstrap_state(&self, row: &MySqlBootstrapStateRow) -> SyncResult<()> {
        validate_node_id(
            &row.pipeline_id,
            "pipeline_id",
            SyncError::ConfigurationError,
        )?;
        validate_link_node_ids(
            &row.source_node_id,
            &row.target_node_id,
            SyncError::ConfigurationError,
        )?;
        validate_node_id(&row.table_name, "table_name", SyncError::ConfigurationError)?;
        if row.source_generation == 0
            || row.strategy.trim().is_empty()
            || row.phase.trim().is_empty()
        {
            return Err(SyncError::ConfigurationError(
                "invalid MySQL sync_bootstrap_state row".into(),
            ));
        }
        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;
        verify_innodb_table_on_conn(
            &mut conn,
            deadline,
            &self.managed_schema,
            BOOTSTRAP_STATE_TABLE,
        )
        .await?;
        let table = MySql55Dialect.qualified_name(&self.managed_schema, BOOTSTRAP_STATE_TABLE)?;
        let fp_val: Value = match &row.schema_fingerprint {
            Some(fp) => Value::Bytes(fp.to_vec()),
            None => Value::NULL,
        };
        let last_table_val: Value = match &row.last_table_name {
            Some(t) => Value::Bytes(t.as_bytes().to_vec()),
            None => Value::NULL,
        };
        let cursor_val: Value = match &row.last_pk_cursor {
            Some(c) => Value::Bytes(c.clone()),
            None => Value::NULL,
        };
        let err_val: Value = match &row.last_error {
            Some(e) => Value::Bytes(e.as_bytes().to_vec()),
            None => Value::NULL,
        };
        run(
            deadline,
            "start transaction to upsert MySQL sync_bootstrap_state",
            conn.query_drop("START TRANSACTION"),
        )
        .await?;
        let res = async {
            let exists: Option<u8> = run(
                deadline,
                "lock MySQL sync_bootstrap_state row",
                conn.exec_first(
                    format!(
                        "SELECT 1 FROM {table} \
                         WHERE BINARY `pipeline_id` = BINARY ? \
                           AND BINARY `source_node_id` = BINARY ? \
                           AND BINARY `target_node_id` = BINARY ? \
                           AND BINARY `table_name` = BINARY ? \
                         FOR UPDATE"
                    ),
                    (
                        row.pipeline_id.as_str(),
                        row.source_node_id.as_str(),
                        row.target_node_id.as_str(),
                        row.table_name.as_str(),
                    ),
                ),
            )
            .await?;
            if exists.is_some() {
                run(
                    deadline,
                    "update MySQL sync_bootstrap_state row",
                    conn.exec_drop(
                        format!(
                            "UPDATE {table} \
                             SET `source_generation` = ?, `strategy` = ?, `phase` = ?, \
                                 `schema_fingerprint` = ?, `last_table_name` = ?, \
                                 `last_pk_cursor` = ?, `rows_processed` = ?, `last_error` = ?, \
                                 `updated_at` = UTC_TIMESTAMP() \
                             WHERE BINARY `pipeline_id` = BINARY ? \
                               AND BINARY `source_node_id` = BINARY ? \
                               AND BINARY `target_node_id` = BINARY ? \
                               AND BINARY `table_name` = BINARY ?"
                        ),
                        Params::Positional(vec![
                            Value::UInt(row.source_generation),
                            Value::from(row.strategy.as_str()),
                            Value::from(row.phase.as_str()),
                            fp_val,
                            last_table_val,
                            cursor_val,
                            Value::UInt(row.rows_processed),
                            err_val,
                            Value::from(row.pipeline_id.as_str()),
                            Value::from(row.source_node_id.as_str()),
                            Value::from(row.target_node_id.as_str()),
                            Value::from(row.table_name.as_str()),
                        ]),
                    ),
                )
                .await
            } else {
                run(
                    deadline,
                    "insert MySQL sync_bootstrap_state row",
                    conn.exec_drop(
                        format!(
                            "INSERT INTO {table} \
                             (`pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, \
                              `table_name`, `strategy`, `phase`, `schema_fingerprint`, \
                              `last_table_name`, `last_pk_cursor`, `rows_processed`, `last_error`, \
                              `updated_at`) \
                             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, UTC_TIMESTAMP())"
                        ),
                        Params::Positional(vec![
                            Value::from(row.pipeline_id.as_str()),
                            Value::from(row.source_node_id.as_str()),
                            Value::from(row.target_node_id.as_str()),
                            Value::UInt(row.source_generation),
                            Value::from(row.table_name.as_str()),
                            Value::from(row.strategy.as_str()),
                            Value::from(row.phase.as_str()),
                            fp_val,
                            last_table_val,
                            cursor_val,
                            Value::UInt(row.rows_processed),
                            err_val,
                        ]),
                    ),
                )
                .await
            }
        }
        .await;
        match res {
            Ok(()) => {
                run(
                    deadline,
                    "commit MySQL sync_bootstrap_state upsert",
                    conn.query_drop("COMMIT"),
                )
                .await
            }
            Err(err) => {
                let _ = run(
                    deadline,
                    "rollback MySQL sync_bootstrap_state upsert",
                    conn.query_drop("ROLLBACK"),
                )
                .await;
                Err(err)
            }
        }
    }

    /// Reads one `(pipeline_id, source_node_id, target_node_id, table_name)` row from
    /// `sync_bootstrap_state`, validating non-empty node identifiers fail-closed.
    pub async fn read_bootstrap_state(
        &self,
        pipeline_id: &str,
        source_node_id: &str,
        target_node_id: &str,
        table_name: &str,
    ) -> SyncResult<Option<MySqlBootstrapStateRow>> {
        validate_node_id(pipeline_id, "pipeline_id", SyncError::ConfigurationError)?;
        validate_link_node_ids(
            source_node_id,
            target_node_id,
            SyncError::ConfigurationError,
        )?;
        validate_node_id(table_name, "table_name", SyncError::ConfigurationError)?;
        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;
        let table = MySql55Dialect.qualified_name(&self.managed_schema, BOOTSTRAP_STATE_TABLE)?;
        let row: Option<Row> = run(
            deadline,
            "read MySQL sync_bootstrap_state row",
            conn.exec_first(
                format!(
                    "SELECT `pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, \
                            `table_name`, `strategy`, `phase`, `schema_fingerprint`, \
                            `last_table_name`, `last_pk_cursor`, `rows_processed`, `last_error` \
                     FROM {table} \
                     WHERE BINARY `pipeline_id` = BINARY ? \
                       AND BINARY `source_node_id` = BINARY ? \
                       AND BINARY `target_node_id` = BINARY ? \
                       AND BINARY `table_name` = BINARY ?"
                ),
                (pipeline_id, source_node_id, target_node_id, table_name),
            ),
        )
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let decoded = decode_bootstrap_state_row(row)?;
        if decoded.pipeline_id != pipeline_id
            || decoded.source_node_id != source_node_id
            || decoded.target_node_id != target_node_id
            || decoded.table_name != table_name
        {
            return Err(SyncError::SchemaMismatch(
                "sync_bootstrap_state row key mismatch".into(),
            ));
        }
        Ok(Some(decoded))
    }

    /// Lists all `sync_bootstrap_state` table rows for a directed link, ordered by `table_name`.
    pub async fn list_bootstrap_states(
        &self,
        pipeline_id: &str,
        source_node_id: &str,
        target_node_id: &str,
    ) -> SyncResult<Vec<MySqlBootstrapStateRow>> {
        validate_node_id(pipeline_id, "pipeline_id", SyncError::ConfigurationError)?;
        validate_link_node_ids(
            source_node_id,
            target_node_id,
            SyncError::ConfigurationError,
        )?;
        let deadline = self.connector.query_timeout();
        let mut conn = self.connector.get_conn().await?;
        let table = MySql55Dialect.qualified_name(&self.managed_schema, BOOTSTRAP_STATE_TABLE)?;
        let rows: Vec<Row> = run(
            deadline,
            "list MySQL sync_bootstrap_state rows",
            conn.exec(
                format!(
                    "SELECT `pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, \
                            `table_name`, `strategy`, `phase`, `schema_fingerprint`, \
                            `last_table_name`, `last_pk_cursor`, `rows_processed`, `last_error` \
                     FROM {table} \
                     WHERE BINARY `pipeline_id` = BINARY ? \
                       AND BINARY `source_node_id` = BINARY ? \
                       AND BINARY `target_node_id` = BINARY ? \
                     ORDER BY `table_name`"
                ),
                (pipeline_id, source_node_id, target_node_id),
            ),
        )
        .await?;
        rows.into_iter().map(decode_bootstrap_state_row).collect()
    }
}

fn decode_bootstrap_state_row(mut row: Row) -> SyncResult<MySqlBootstrapStateRow> {
    let pipeline_id = take_string(&mut row, 0, "pipeline_id")?;
    let source_node_id = take_string(&mut row, 1, "source_node_id")?;
    let target_node_id = take_string(&mut row, 2, "target_node_id")?;
    let source_generation = take_u64(&mut row, 3, "source_generation")?;
    let table_name = take_string(&mut row, 4, "table_name")?;
    let strategy = take_string(&mut row, 5, "strategy")?;
    let phase = take_string(&mut row, 6, "phase")?;
    let schema_fingerprint = match take_opt_bytes(&mut row, 7, "schema_fingerprint")? {
        Some(bytes) => {
            let fp: [u8; 32] = bytes.try_into().map_err(|bad: Vec<u8>| {
                SyncError::DataConversionError(format!(
                    "column `schema_fingerprint` expected 32 bytes, got {}",
                    bad.len()
                ))
            })?;
            Some(fp)
        }
        None => None,
    };
    let last_table_name = take_opt_string(&mut row, 8, "last_table_name")?;
    let last_pk_cursor = take_opt_bytes(&mut row, 9, "last_pk_cursor")?;
    let rows_processed = take_u64(&mut row, 10, "rows_processed")?;
    let last_error = take_opt_string(&mut row, 11, "last_error")?;

    validate_node_id(&pipeline_id, "pipeline_id", SyncError::SchemaMismatch)?;
    validate_link_node_ids(&source_node_id, &target_node_id, SyncError::SchemaMismatch)?;
    validate_node_id(&table_name, "table_name", SyncError::SchemaMismatch)?;

    Ok(MySqlBootstrapStateRow {
        pipeline_id,
        source_node_id,
        target_node_id,
        source_generation,
        table_name,
        strategy,
        phase,
        schema_fingerprint,
        last_table_name,
        last_pk_cursor,
        rows_processed,
        last_error,
    })
}

/// Resolves `(schema, table_name)` from `INFORMATION_SCHEMA.TABLES` using the server's live
/// `@@lower_case_table_names` rule (review m1). Returns `Ok(None)` when no matching table exists,
/// or fails closed on ambiguous matches or unsupported `lower_case_table_names`.
pub(crate) async fn lookup_table_with_lctn(
    conn: &mut Conn,
    deadline: Duration,
    schema: &str,
    table_name: &str,
) -> SyncResult<Option<(String, String, Option<String>, String)>> {
    let lctn: u64 = run(
        deadline,
        "read MySQL lower_case_table_names",
        conn.query_first("SELECT @@lower_case_table_names"),
    )
    .await?
    .ok_or_else(|| {
        SyncError::SchemaMismatch("MySQL did not report @@lower_case_table_names".into())
    })?;
    validate_identifier_mode(lctn)?;
    let fold_schema = lctn != 0 && schema.is_ascii();
    let fold_table = lctn != 0 && table_name.is_ascii();
    let mut matched: Vec<(String, String, Option<String>, String)> = run(
        deadline,
        "resolve MySQL table in information_schema.TABLES",
        conn.exec(
            "SELECT TABLE_SCHEMA, TABLE_NAME, ENGINE, TABLE_TYPE \
             FROM information_schema.TABLES \
             WHERE IF(?, BINARY LOWER(TABLE_SCHEMA) = BINARY LOWER(?), BINARY TABLE_SCHEMA = BINARY ?) \
               AND IF(?, BINARY LOWER(TABLE_NAME) = BINARY LOWER(?), BINARY TABLE_NAME = BINARY ?)",
            (fold_schema, schema, schema, fold_table, table_name, table_name),
        ),
    )
    .await?;
    matched.retain(|(stored_schema, stored_table, _, _)| {
        (!fold_schema || stored_schema.is_ascii()) && (!fold_table || stored_table.is_ascii())
    });
    match matched.len() {
        0 => Ok(None),
        1 => Ok(matched.into_iter().next()),
        n => Err(SyncError::SchemaMismatch(format!(
            "ambiguous MySQL table `{schema}`.`{table_name}` under lower_case_table_names={lctn} ({n} matches)"
        ))),
    }
}

/// Verifies `SELECT DATABASE()` matches `configured_db` under `@@lower_case_table_names` and
/// returns `(live_database, server_id)` inside the active transaction (review B6 & m1).
pub(crate) async fn verify_live_database_and_server_id(
    conn: &mut Conn,
    deadline: Duration,
    configured_db: &str,
) -> SyncResult<(String, u64)> {
    let row: Option<(Option<String>, u64, u64)> = run(
        deadline,
        "verify live MySQL DATABASE(), server_id, and lower_case_table_names",
        conn.query_first(
            "SELECT DATABASE(), CAST(@@GLOBAL.server_id AS UNSIGNED), @@lower_case_table_names",
        ),
    )
    .await?;
    let (live_db_opt, server_id, lctn) = row.ok_or_else(|| {
        SyncError::LeaseLost("MySQL failed to report live database and server_id".into())
    })?;
    let live_db = live_db_opt
        .ok_or_else(|| SyncError::LeaseLost("MySQL connection has no active DATABASE()".into()))?;
    if !mysql_server_identifier_eq(conn, deadline, &live_db, configured_db, lctn).await? {
        return Err(SyncError::LeaseLost(format!(
            "MySQL live DATABASE() {live_db:?} does not match configured database {configured_db:?} (lower_case_table_names={lctn})"
        )));
    }
    Ok((live_db, server_id))
}

fn validate_identifier_mode(mode: u64) -> SyncResult<()> {
    if !matches!(mode, 0..=2) {
        return Err(SyncError::SchemaMismatch(format!(
            "unsupported lower_case_table_names={mode}; cannot resolve SQL identifiers"
        )));
    }
    Ok(())
}

pub(crate) async fn mysql_server_identifier_eq(
    conn: &mut Conn,
    deadline: Duration,
    live: &str,
    configured: &str,
    mode: u64,
) -> SyncResult<bool> {
    validate_identifier_mode(mode)?;
    if live == configured || mode == 0 || !live.is_ascii() || !configured.is_ascii() {
        return Ok(live == configured);
    }
    let equal: Option<bool> = run(
        deadline,
        "compare SQL identifiers using MySQL case folding",
        conn.exec_first(
            "SELECT BINARY LOWER(?) = BINARY LOWER(?)",
            (live, configured),
        ),
    )
    .await?;
    equal.ok_or_else(|| SyncError::SchemaMismatch("MySQL did not compare SQL identifiers".into()))
}

/// Acquires transaction-scoped shared metadata locks (MDL) on every participating table FIRST
/// via `SELECT 1 FROM {qualified} WHERE 1 = 0`, and ONLY THEN verifies every table is an InnoDB
/// `BASE TABLE` (review B2). Because the MDL is held until COMMIT/ROLLBACK on the same connection,
/// concurrent `ALTER TABLE ... ENGINE=MyISAM` is blocked for the transaction's lifetime, and any
/// prior engine drift fails closed before the first write DML.
pub(crate) async fn acquire_mdl_and_verify_innodb_tables(
    conn: &mut Conn,
    deadline: Duration,
    tables: &[(&str, &str)],
) -> SyncResult<()> {
    // Deduplicate while preserving deterministic order to avoid self-deadlock on MDL order.
    let mut ordered: std::collections::BTreeSet<(&str, &str)> = std::collections::BTreeSet::new();
    for &(schema, table) in tables {
        ordered.insert((schema, table));
    }
    // Phase 1: Acquire shared MDL on every table inside the active transaction.
    for &(schema, table) in &ordered {
        let qualified = MySql55Dialect.qualified_name(schema, table)?;
        let _: Option<u8> = run(
            deadline,
            "acquire transaction MDL on MySQL table",
            conn.query_first(format!("SELECT 1 FROM {qualified} WHERE 1 = 0")),
        )
        .await?;
    }
    // Phase 2: While holding MDL, verify every table is an InnoDB BASE TABLE.
    for &(schema, table) in &ordered {
        verify_innodb_table_on_conn(conn, deadline, schema, table).await?;
    }
    Ok(())
}

pub(crate) async fn verify_innodb_table_on_conn(
    conn: &mut Conn,
    deadline: Duration,
    schema: &str,
    table_name: &str,
) -> SyncResult<()> {
    match lookup_table_with_lctn(conn, deadline, schema, table_name).await? {
        Some((_, _, Some(engine), table_type))
            if engine.eq_ignore_ascii_case("InnoDB")
                && table_type.eq_ignore_ascii_case("BASE TABLE") =>
        {
            Ok(())
        }
        Some((_, _, engine, table_type)) => Err(SyncError::SchemaMismatch(format!(
            "MySQL table `{schema}`.`{table_name}` must be an InnoDB BASE TABLE, got engine={engine:?}, type={table_type:?}"
        ))),
        None => Err(SyncError::SchemaMismatch(format!(
            "missing MySQL table `{schema}`.`{table_name}`"
        ))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LegacyPipelineStateRow {
    pipeline_id: String,
    source_generation: u64,
    lease_epoch: u64,
    fence_seq: u64,
}

const LEGACY_PIPELINE_STATE_COLUMNS: &[ExpectedColumn] = &[
    col("pipeline_id", "varchar", false, false),
    col("source_generation", "bigint", true, false),
    col("lease_epoch", "bigint", true, false),
    col("fence_seq", "bigint", true, false),
];

fn column_matches_spec(
    actual_cols: &BTreeMap<String, (String, String, String)>,
    expected: &ExpectedColumn,
) -> SyncResult<()> {
    let Some((data_type, column_type, is_nullable)) = actual_cols.get(expected.name) else {
        return Err(SyncError::SchemaMismatch(format!(
            "missing required column `{}`",
            expected.name
        )));
    };
    if !data_type.eq_ignore_ascii_case(expected.data_type) {
        return Err(SyncError::SchemaMismatch(format!(
            "column `{}` has data_type {data_type:?}, expected {:?}",
            expected.name, expected.data_type
        )));
    }
    let lower_col_type = column_type.to_ascii_lowercase();
    if expected.must_be_unsigned && !lower_col_type.contains("unsigned") {
        return Err(SyncError::SchemaMismatch(format!(
            "column `{}` must be UNSIGNED, got {column_type:?}",
            expected.name
        )));
    }
    let actual_nullable = is_nullable.eq_ignore_ascii_case("YES");
    if actual_nullable != expected.nullable {
        return Err(SyncError::SchemaMismatch(format!(
            "column `{}` nullability is {actual_nullable}, expected {}",
            expected.name, expected.nullable
        )));
    }
    Ok(())
}

fn is_exact_legacy_pipeline_state(
    actual_cols: &BTreeMap<String, (String, String, String)>,
    actual_pk: &[String],
) -> bool {
    actual_cols.len() == LEGACY_PIPELINE_STATE_COLUMNS.len()
        && actual_pk.len() == 1
        && actual_pk[0] == "pipeline_id"
        && LEGACY_PIPELINE_STATE_COLUMNS
            .iter()
            .all(|expected| column_matches_spec(actual_cols, expected).is_ok())
}

fn is_exact_canonical_pipeline_state(
    actual_cols: &BTreeMap<String, (String, String, String)>,
    actual_pk: &[String],
    canonical_spec: &ExpectedTableSpec,
) -> bool {
    actual_cols.len() == canonical_spec.columns.len()
        && actual_pk.iter().map(String::as_str).collect::<Vec<_>>() == canonical_spec.primary_key
        && canonical_spec
            .columns
            .iter()
            .all(|expected| column_matches_spec(actual_cols, expected).is_ok())
}

async fn inspect_innodb_table_structure_on_conn(
    conn: &mut Conn,
    deadline: Duration,
    schema: &str,
    table_name: &str,
) -> SyncResult<(BTreeMap<String, (String, String, String)>, Vec<String>)> {
    let Some((stored_schema, stored_table, engine, table_type)) =
        lookup_table_with_lctn(conn, deadline, schema, table_name).await?
    else {
        return Err(SyncError::SchemaMismatch(format!(
            "missing MySQL target system table `{schema}`.`{table_name}`"
        )));
    };
    if !engine
        .as_deref()
        .is_some_and(|e| e.eq_ignore_ascii_case("InnoDB"))
        || !table_type.eq_ignore_ascii_case("BASE TABLE")
    {
        return Err(SyncError::SchemaMismatch(format!(
            "MySQL target system table `{schema}`.`{table_name}` must be an InnoDB BASE TABLE, got engine={engine:?}, type={table_type:?}"
        )));
    }

    let col_rows: Vec<(String, String, String, String)> = run(
        deadline,
        "inspect MySQL target system table columns",
        conn.exec(
            "SELECT COLUMN_NAME, DATA_TYPE, COLUMN_TYPE, IS_NULLABLE \
             FROM information_schema.COLUMNS \
             WHERE BINARY TABLE_SCHEMA = BINARY ? AND BINARY TABLE_NAME = BINARY ? \
             ORDER BY ORDINAL_POSITION",
            (&stored_schema, &stored_table),
        ),
    )
    .await?;

    let mut actual_cols = BTreeMap::new();
    for (name, data_type, column_type, is_nullable) in col_rows {
        if data_type.eq_ignore_ascii_case("json") {
            return Err(SyncError::SchemaMismatch(format!(
                "MySQL target system table `{schema}`.`{table_name}` contains forbidden JSON column `{name}`"
            )));
        }
        actual_cols.insert(name, (data_type, column_type, is_nullable));
    }

    let pk_rows: Vec<(u32, String)> = run(
        deadline,
        "inspect MySQL target system table primary key",
        conn.exec(
            "SELECT SEQ_IN_INDEX, COLUMN_NAME \
             FROM information_schema.STATISTICS \
             WHERE BINARY TABLE_SCHEMA = BINARY ? AND BINARY TABLE_NAME = BINARY ? \
               AND INDEX_NAME = 'PRIMARY' \
             ORDER BY SEQ_IN_INDEX",
            (&stored_schema, &stored_table),
        ),
    )
    .await?;
    let actual_pk: Vec<String> = pk_rows.into_iter().map(|(_, c)| c).collect();
    Ok((actual_cols, actual_pk))
}

async fn read_legacy_pipeline_rows_on_conn(
    conn: &mut Conn,
    deadline: Duration,
    qualified_table: &str,
    for_update: bool,
) -> SyncResult<Vec<LegacyPipelineStateRow>> {
    let lock_clause = if for_update { " FOR UPDATE" } else { "" };
    let rows: Vec<Row> = run(
        deadline,
        "read legacy MySQL sync_pipeline_state rows",
        conn.query(format!(
            "SELECT `pipeline_id`, `source_generation`, `lease_epoch`, `fence_seq` \
             FROM {qualified_table} ORDER BY `pipeline_id`{lock_clause}"
        )),
    )
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for mut row in rows {
        out.push(LegacyPipelineStateRow {
            pipeline_id: take_string(&mut row, 0, "pipeline_id")?,
            source_generation: take_u64(&mut row, 1, "source_generation")?,
            lease_epoch: take_u64(&mut row, 2, "lease_epoch")?,
            fence_seq: take_u64(&mut row, 3, "fence_seq")?,
        });
    }
    Ok(out)
}

async fn read_all_canonical_pipeline_rows_on_conn(
    conn: &mut Conn,
    deadline: Duration,
    qualified_table: &str,
    for_update: bool,
) -> SyncResult<Vec<MySqlPipelineStateRow>> {
    let lock = if for_update { " FOR UPDATE" } else { "" };
    let rows: Vec<Row> = run(
        deadline,
        "read migrated MySQL sync_pipeline_state rows",
        conn.query(format!(
            "SELECT `pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, \
                    `event_id_high_watermark`, `lease_epoch`, `holder_id`, `fence_seq` \
             FROM {qualified_table} ORDER BY `pipeline_id`, `source_node_id`{lock}"
        )),
    )
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for mut row in rows {
        out.push(MySqlPipelineStateRow {
            pipeline_id: take_string(&mut row, 0, "pipeline_id")?,
            source_node_id: take_string(&mut row, 1, "source_node_id")?,
            target_node_id: take_string(&mut row, 2, "target_node_id")?,
            source_generation: take_u64(&mut row, 3, "source_generation")?,
            event_id_high_watermark: take_u64(&mut row, 4, "event_id_high_watermark")?,
            lease_epoch: take_u64(&mut row, 5, "lease_epoch")?,
            holder_id: take_string(&mut row, 6, "holder_id")?,
            fence_seq: take_u64(&mut row, 7, "fence_seq")?,
        });
    }
    Ok(out)
}

/// Fail-closed structural verification of all 6 MySQL target system tables on an active connection.
pub(crate) async fn verify_target_system_tables_on_conn(
    conn: &mut Conn,
    deadline: Duration,
    schema: &str,
) -> SyncResult<()> {
    MySql55Dialect.quote_identifier(schema)?;

    for spec in EXPECTED_TABLES {
        let (actual_cols, actual_pk) =
            inspect_innodb_table_structure_on_conn(conn, deadline, schema, spec.name).await?;

        if spec.name == TARGET_PIPELINE_STATE_TABLE
            && is_exact_legacy_pipeline_state(&actual_cols, &actual_pk)
        {
            return Err(SyncError::SchemaMismatch(format!(
                "MySQL target system table `{schema}`.`{}` has legacy M2.5 4-column schema; run MySql55TargetSchemaManager::migrate_legacy_pipeline_state before continuing",
                spec.name
            )));
        }

        for expected in spec.columns {
            column_matches_spec(&actual_cols, expected).map_err(|err| {
                SyncError::SchemaMismatch(format!(
                    "MySQL target system table `{schema}`.`{}`: {err}",
                    spec.name
                ))
            })?;
        }

        let pk_refs: Vec<&str> = actual_pk.iter().map(String::as_str).collect();
        if pk_refs != spec.primary_key {
            return Err(SyncError::SchemaMismatch(format!(
                "MySQL target system table `{schema}`.`{}` has PRIMARY KEY {:?}, expected {:?}",
                spec.name, pk_refs, spec.primary_key
            )));
        }
    }

    Ok(())
}

pub(crate) async fn read_pipeline_state_on_conn(
    conn: &mut Conn,
    deadline: Duration,
    schema: &str,
    pipeline_id: &str,
    source_node_id: &str,
    for_update: bool,
) -> SyncResult<Option<MySqlPipelineStateRow>> {
    validate_node_id(pipeline_id, "pipeline_id", SyncError::LeaseLost)?;
    validate_node_id(source_node_id, "source_node_id", SyncError::LeaseLost)?;
    let table = MySql55Dialect.qualified_name(schema, TARGET_PIPELINE_STATE_TABLE)?;
    let lock_clause = if for_update { " FOR UPDATE" } else { "" };
    let sql = format!(
        "SELECT `pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, \
                `event_id_high_watermark`, `lease_epoch`, `holder_id`, `fence_seq` \
         FROM {table} \
         WHERE BINARY `pipeline_id` = BINARY ? AND BINARY `source_node_id` = BINARY ?{lock_clause}"
    );
    let row: Option<Row> = run(
        deadline,
        "read MySQL sync_pipeline_state row",
        conn.exec_first(sql, (pipeline_id, source_node_id)),
    )
    .await?;
    let Some(mut row) = row else {
        return Ok(None);
    };
    let row_pipeline_id = take_string(&mut row, 0, "pipeline_id")?;
    let row_source_node_id = take_string(&mut row, 1, "source_node_id")?;
    let row_target_node_id = take_string(&mut row, 2, "target_node_id")?;
    validate_node_id(
        &row_pipeline_id,
        "sync_pipeline_state.pipeline_id",
        SyncError::LeaseLost,
    )?;
    validate_link_node_ids(
        &row_source_node_id,
        &row_target_node_id,
        SyncError::LeaseLost,
    )?;
    if row_pipeline_id != pipeline_id || row_source_node_id != source_node_id {
        return Err(SyncError::LeaseLost(format!(
            "sync_pipeline_state key mismatch: expected ({pipeline_id:?}, {source_node_id:?}), got ({row_pipeline_id:?}, {row_source_node_id:?})"
        )));
    }
    Ok(Some(MySqlPipelineStateRow {
        pipeline_id: row_pipeline_id,
        source_node_id: row_source_node_id,
        target_node_id: row_target_node_id,
        source_generation: take_u64(&mut row, 3, "source_generation")?,
        event_id_high_watermark: take_u64(&mut row, 4, "event_id_high_watermark")?,
        lease_epoch: take_u64(&mut row, 5, "lease_epoch")?,
        holder_id: take_string(&mut row, 6, "holder_id")?,
        fence_seq: take_u64(&mut row, 7, "fence_seq")?,
    }))
}

pub(crate) fn take_string(row: &mut Row, idx: usize, field: &str) -> SyncResult<String> {
    row.take_opt::<String, _>(idx)
        .ok_or_else(|| SyncError::SchemaMismatch(format!("missing column `{field}`")))?
        .map_err(|err| {
            SyncError::DataConversionError(format!("invalid string column `{field}`: {err}"))
        })
}

pub(crate) fn take_opt_string(
    row: &mut Row,
    idx: usize,
    field: &str,
) -> SyncResult<Option<String>> {
    row.take_opt::<Option<String>, _>(idx)
        .ok_or_else(|| SyncError::SchemaMismatch(format!("missing column `{field}`")))?
        .map_err(|err| {
            SyncError::DataConversionError(format!("invalid nullable string `{field}`: {err}"))
        })
}

pub(crate) fn take_u64(row: &mut Row, idx: usize, field: &str) -> SyncResult<u64> {
    row.take_opt::<u64, _>(idx)
        .ok_or_else(|| SyncError::SchemaMismatch(format!("missing column `{field}`")))?
        .map_err(|err| {
            SyncError::DataConversionError(format!("invalid u64 column `{field}`: {err}"))
        })
}

pub(crate) fn take_i64(row: &mut Row, idx: usize, field: &str) -> SyncResult<i64> {
    row.take_opt::<i64, _>(idx)
        .ok_or_else(|| SyncError::SchemaMismatch(format!("missing column `{field}`")))?
        .map_err(|err| {
            SyncError::DataConversionError(format!("invalid i64 column `{field}`: {err}"))
        })
}

pub(crate) fn take_bool_tinyint(row: &mut Row, idx: usize, field: &str) -> SyncResult<bool> {
    let v: u8 = row
        .take_opt::<u8, _>(idx)
        .ok_or_else(|| SyncError::SchemaMismatch(format!("missing column `{field}`")))?
        .map_err(|err| {
            SyncError::DataConversionError(format!("invalid boolean tinyint `{field}`: {err}"))
        })?;
    match v {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(SyncError::DataConversionError(format!(
            "boolean column `{field}` must be 0 or 1, got {other}"
        ))),
    }
}

pub(crate) fn take_bytes32(row: &mut Row, idx: usize, field: &str) -> SyncResult<[u8; 32]> {
    let bytes: Vec<u8> = row
        .take_opt::<Vec<u8>, _>(idx)
        .ok_or_else(|| SyncError::SchemaMismatch(format!("missing column `{field}`")))?
        .map_err(|err| {
            SyncError::DataConversionError(format!("invalid binary(32) column `{field}`: {err}"))
        })?;
    bytes.try_into().map_err(|bad: Vec<u8>| {
        SyncError::DataConversionError(format!(
            "column `{field}` expected 32 bytes, got {}",
            bad.len()
        ))
    })
}

pub(crate) fn take_opt_bytes(
    row: &mut Row,
    idx: usize,
    field: &str,
) -> SyncResult<Option<Vec<u8>>> {
    row.take_opt::<Option<Vec<u8>>, _>(idx)
        .ok_or_else(|| SyncError::SchemaMismatch(format!("missing column `{field}`")))?
        .map_err(|err| {
            SyncError::DataConversionError(format!("invalid nullable bytes `{field}`: {err}"))
        })
}

pub(crate) fn take_bytes(row: &mut Row, idx: usize, field: &str) -> SyncResult<Vec<u8>> {
    row.take_opt::<Vec<u8>, _>(idx)
        .ok_or_else(|| SyncError::SchemaMismatch(format!("missing column `{field}`")))?
        .map_err(|err| {
            SyncError::DataConversionError(format!("invalid bytes column `{field}`: {err}"))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_system_tables_ddl_is_innodb_without_json_or_56_syntax() {
        let ddls = create_target_system_tables_sql("bifrost`tgt").unwrap();
        assert_eq!(ddls.len(), ALL_MYSQL_TARGET_TABLES.len());
        for (sql, name) in ddls.iter().zip(ALL_MYSQL_TARGET_TABLES) {
            assert!(
                sql.starts_with(&format!(
                    "CREATE TABLE IF NOT EXISTS `bifrost``tgt`.`{name}`"
                )),
                "unexpected DDL prefix for {name}: {sql}"
            );
            assert!(sql.contains("ENGINE=InnoDB"), "missing InnoDB on {name}");
            assert!(
                !sql.to_ascii_uppercase().contains("JSON"),
                "forbidden JSON keyword on {name}"
            );
            assert!(
                !sql.to_ascii_uppercase().contains("CURRENT_TIMESTAMP"),
                "forbidden MySQL 5.6 CURRENT_TIMESTAMP default on {name}"
            );
        }
        assert!(ddls[0].contains("`ack_ready` TINYINT(1) NOT NULL DEFAULT 0"));
        assert!(ddls[0].contains(
            "PRIMARY KEY (`pipeline_id`, `source_node_id`, `source_generation`, `event_id`)"
        ));
        assert!(ddls[1].contains("`event_id_high_watermark` BIGINT UNSIGNED NOT NULL DEFAULT 0"));
        assert!(ddls[1].contains("`lease_epoch` BIGINT UNSIGNED NOT NULL DEFAULT 0"));
        assert!(ddls[1].contains("`holder_id` VARCHAR(128) NOT NULL DEFAULT ''"));
        assert!(ddls[1].contains("`target_node_id` VARCHAR(128) NOT NULL"));
        assert!(ddls[1].contains("`fence_seq` BIGINT UNSIGNED NOT NULL DEFAULT 1"));
        assert!(ddls[1].contains("PRIMARY KEY (`pipeline_id`, `source_node_id`)"));
        assert!(ddls[3].contains("`table_name` VARCHAR(128) NOT NULL"));
        assert!(ddls[3].contains(
            "PRIMARY KEY (`pipeline_id`, `source_node_id`, `target_node_id`, `table_name`)"
        ));

        let bi_ddls = MySql55Dialect
            .create_bidirectional_system_tables_sql("bifrost`tgt")
            .unwrap();
        assert_eq!(bi_ddls.last().unwrap(), &ddls[1]);
    }

    #[test]
    fn rejects_invalid_schema_identifier() {
        assert!(create_target_system_tables_sql("").is_err());
        assert!(create_target_system_tables_sql("a;DROP TABLE x").is_err());
    }
}
