//! PostgreSQL 18.7 managed system-table DDL, idempotent initialization,
//! and strict structural verification on existing tables
//! (`SPEC.md` Sections 3.8.3, 8.1, 8.4, `PLAN.md` Milestone 3.2).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use tokio_postgres::Client;

use crate::core::errors::{SyncError, SyncResult};
use crate::core::traits::DdlDialect;

use super::pool::{PgPoolManager, run_pg};

pub const MAX_PG_IDENTIFIER_BYTES: usize = 63;
pub const MAX_NODE_ID_BYTES: usize = 128;
pub const U64_MAX_STR: &str = "18446744073709551615";

/// Returns `true` iff `node_id` is a valid SPEC §4.2 #3 node identifier:
/// non-empty, no leading/trailing whitespace, no NUL bytes, and at most 128 UTF-8 bytes.
pub(crate) fn is_valid_node_id(node_id: &str) -> bool {
    !node_id.is_empty()
        && node_id.trim() == node_id
        && node_id.len() <= MAX_NODE_ID_BYTES
        && !node_id.contains('\0')
}

pub(crate) fn validate_node_id_config(node_id: &str, field: &str) -> SyncResult<()> {
    if !is_valid_node_id(node_id) {
        return Err(SyncError::ConfigurationError(format!(
            "invalid {field}: node_id must be non-empty UTF-8 <= {MAX_NODE_ID_BYTES} bytes without NUL or surrounding whitespace (got {node_id:?})"
        )));
    }
    Ok(())
}

pub(crate) fn validate_node_id_schema(node_id: &str, field: &str) -> SyncResult<()> {
    if !is_valid_node_id(node_id) {
        return Err(SyncError::SchemaMismatch(format!(
            "invalid {field}: node_id must be non-empty UTF-8 <= {MAX_NODE_ID_BYTES} bytes without NUL or surrounding whitespace (got {node_id:?})"
        )));
    }
    Ok(())
}

pub(crate) fn validate_node_id_lease(node_id: &str, field: &str) -> SyncResult<()> {
    if !is_valid_node_id(node_id) {
        return Err(SyncError::LeaseLost(format!(
            "invalid {field}: node_id must be non-empty UTF-8 <= {MAX_NODE_ID_BYTES} bytes without NUL or surrounding whitespace (got {node_id:?})"
        )));
    }
    Ok(())
}

/// Validates a SPEC §4.2 / §20 N-1 scope identifier (`pipeline_id`, `source_node_id`, `target_node_id`):
/// non-empty trimmed UTF-8 <= 128 bytes without NUL bytes.
pub(crate) fn validate_scope_id_lease(id: &str, field: &str) -> SyncResult<()> {
    if !is_valid_node_id(id) {
        return Err(SyncError::LeaseLost(format!(
            "invalid {field}: identifier must be non-empty UTF-8 <= {MAX_NODE_ID_BYTES} bytes without NUL or surrounding whitespace (got {id:?})"
        )));
    }
    Ok(())
}

pub(crate) fn validate_scope_id_config(id: &str, field: &str) -> SyncResult<()> {
    if !is_valid_node_id(id) {
        return Err(SyncError::ConfigurationError(format!(
            "invalid {field}: identifier must be non-empty UTF-8 <= {MAX_NODE_ID_BYTES} bytes without NUL or surrounding whitespace (got {id:?})"
        )));
    }
    Ok(())
}

pub(crate) fn validate_node_id_origin(node_id: &str, field: &str) -> SyncResult<()> {
    if !is_valid_node_id(node_id) {
        return Err(SyncError::InvalidEventOrigin(format!(
            "invalid {field}: node_id must be non-empty UTF-8 <= {MAX_NODE_ID_BYTES} bytes without NUL or surrounding whitespace (got {node_id:?})"
        )));
    }
    Ok(())
}

pub const APPLIED_EVENTS_TABLE: &str = "sync_applied_events";
pub const PIPELINE_STATE_TABLE: &str = "sync_pipeline_state";
pub const DEAD_LETTER_TABLE: &str = "sync_dead_letter";
pub const BOOTSTRAP_STATE_TABLE: &str = "sync_bootstrap_state";
pub const OUTBOX_TABLE: &str = "sync_outbox";
pub const OUTBOX_META_TABLE: &str = "sync_outbox_meta";
pub const TRIGGER_REGISTRY_TABLE: &str = "sync_trigger_registry";
pub const CONFLICT_AUDIT_TABLE: &str = "sync_conflict_audit";

/// All 8 PostgreSQL managed system tables required across M3.2 (`PLAN.md` Section 3.2).
pub const ALL_PG_SYSTEM_TABLES: &[&str] = &[
    APPLIED_EVENTS_TABLE,
    PIPELINE_STATE_TABLE,
    DEAD_LETTER_TABLE,
    BOOTSTRAP_STATE_TABLE,
    OUTBOX_TABLE,
    OUTBOX_META_TABLE,
    TRIGGER_REGISTRY_TABLE,
    CONFLICT_AUDIT_TABLE,
];

/// Validates and double-quotes a PostgreSQL identifier (`NAMEDATALEN - 1 = 63` bytes).
pub fn quote_pg_identifier(identifier: &str) -> SyncResult<String> {
    if identifier.is_empty()
        || identifier.starts_with(' ')
        || identifier.ends_with(' ')
        || identifier.len() > MAX_PG_IDENTIFIER_BYTES
        || identifier.contains('\0')
        || !identifier
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '-'))
    {
        return Err(SyncError::ConfigurationError(format!(
            "invalid PostgreSQL identifier: {identifier:?}"
        )));
    }
    Ok(format!("\"{}\"", identifier.replace('"', "\"\"")))
}

/// Validates and qualifies `"schema"."table"` for PostgreSQL SQL generation.
pub fn quote_qualified_pg_table(schema_name: &str, table_name: &str) -> SyncResult<String> {
    Ok(format!(
        "{}.{}",
        quote_pg_identifier(schema_name)?,
        quote_pg_identifier(table_name)?
    ))
}

/// PostgreSQL 18.7 SQL dialect implementation for managed system tables and identifier quoting.
#[derive(Debug, Default, Clone, Copy)]
pub struct PostgresSystemSchema;

impl PostgresSystemSchema {
    /// Generates idempotent, re-entrant DDL statements for the managed PostgreSQL schema and all
    /// 8 required system tables (`PLAN.md` Section 3.2, `SPEC.md` Sections 3.8.3, 8.1, 8.4).
    pub fn all_system_tables_sql(&self, schema_name: &str) -> SyncResult<Vec<String>> {
        let schema_q = quote_pg_identifier(schema_name)?;
        let applied = quote_qualified_pg_table(schema_name, APPLIED_EVENTS_TABLE)?;
        let pipeline_state = quote_qualified_pg_table(schema_name, PIPELINE_STATE_TABLE)?;
        let dead_letter = quote_qualified_pg_table(schema_name, DEAD_LETTER_TABLE)?;
        let bootstrap_state = quote_qualified_pg_table(schema_name, BOOTSTRAP_STATE_TABLE)?;
        let outbox = quote_qualified_pg_table(schema_name, OUTBOX_TABLE)?;
        let outbox_meta = quote_qualified_pg_table(schema_name, OUTBOX_META_TABLE)?;
        let trigger_registry = quote_qualified_pg_table(schema_name, TRIGGER_REGISTRY_TABLE)?;
        let conflict_audit = quote_qualified_pg_table(schema_name, CONFLICT_AUDIT_TABLE)?;

        Ok(vec![
            format!("CREATE SCHEMA IF NOT EXISTS {schema_q}"),
            // 1. Target exact event deduplication (lossless bounded u64 via NUMERIC(20,0)).
            format!(
                "CREATE TABLE IF NOT EXISTS {applied} (
                    \"pipeline_id\" TEXT NOT NULL,
                    \"source_node_id\" TEXT NOT NULL,
                    \"source_generation\" NUMERIC(20, 0) NOT NULL CHECK (\"source_generation\" > 0 AND \"source_generation\" <= {U64_MAX_STR}),
                    \"event_id\" NUMERIC(20, 0) NOT NULL CHECK (\"event_id\" > 0 AND \"event_id\" <= {U64_MAX_STR}),
                    \"table_name\" TEXT NOT NULL,
                    \"applied_at\" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    \"ack_ready\" SMALLINT NOT NULL DEFAULT 0 CHECK (\"ack_ready\" IN (0, 1)),
                    \"resolution_id\" BYTEA NULL CHECK (\"resolution_id\" IS NULL OR octet_length(\"resolution_id\") = 32),
                    \"write_committed\" BOOLEAN NOT NULL DEFAULT FALSE,
                    CHECK (\"ack_ready\" = 0 OR \"write_committed\"),
                    PRIMARY KEY (\"pipeline_id\", \"source_node_id\", \"source_generation\", \"event_id\")
                )"
            ),
            // Cross-track ACK-readiness ledger index (`ack_ready = 0` holds cap the high watermark).
            format!(
                "CREATE INDEX IF NOT EXISTS \"idx_sync_applied_events_ack_ready\"
                    ON {applied} (\"pipeline_id\", \"source_node_id\", \"source_generation\", \"ack_ready\", \"event_id\")"
            ),
            // 2. Per-direction persistent watermark + monotonic lease_epoch / fence state.
            format!(
                "CREATE TABLE IF NOT EXISTS {pipeline_state} (
                    \"pipeline_id\" TEXT NOT NULL,
                    \"source_node_id\" TEXT NOT NULL,
                    \"target_node_id\" TEXT NOT NULL DEFAULT '',
                    \"source_generation\" NUMERIC(20, 0) NOT NULL DEFAULT 0 CHECK (\"source_generation\" >= 0 AND \"source_generation\" <= {U64_MAX_STR}),
                    \"event_id_high_watermark\" NUMERIC(20, 0) NOT NULL DEFAULT 0 CHECK (\"event_id_high_watermark\" >= 0 AND \"event_id_high_watermark\" <= {U64_MAX_STR}),
                    \"lease_epoch\" BIGINT NOT NULL DEFAULT 0 CHECK (\"lease_epoch\" >= 0),
                    \"holder_id\" TEXT NOT NULL DEFAULT '',
                    \"fence_seq\" BIGINT NOT NULL DEFAULT 1 CHECK (\"fence_seq\" > 0),
                    \"updated_at\" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    PRIMARY KEY (\"pipeline_id\", \"source_node_id\")
                )"
            ),
            // 3. Dead-letter persistence scoped by full EventIdentity.
            format!(
                "CREATE TABLE IF NOT EXISTS {dead_letter} (
                    \"pipeline_id\" TEXT NOT NULL,
                    \"source_node_id\" TEXT NOT NULL,
                    \"source_generation\" NUMERIC(20, 0) NOT NULL CHECK (\"source_generation\" > 0 AND \"source_generation\" <= {U64_MAX_STR}),
                    \"event_id\" NUMERIC(20, 0) NOT NULL CHECK (\"event_id\" > 0 AND \"event_id\" <= {U64_MAX_STR}),
                    \"origin_node_id\" TEXT NULL,
                    \"table_name\" TEXT NOT NULL,
                    \"op_type\" CHAR(1) NOT NULL CHECK (\"op_type\" IN ('I', 'U', 'D')),
                    \"old_pk_payload\" BYTEA NULL,
                    \"new_pk_payload\" BYTEA NULL,
                    \"old_row_payload\" BYTEA NULL,
                    \"new_row_payload\" BYTEA NULL,
                    \"error_class\" TEXT NOT NULL,
                    \"error_message\" TEXT NOT NULL,
                    \"attempts\" INTEGER NOT NULL DEFAULT 1 CHECK (\"attempts\" > 0),
                    \"failed_at\" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    PRIMARY KEY (\"pipeline_id\", \"source_node_id\", \"source_generation\", \"event_id\")
                )"
            ),
            // 4. Bootstrap snapshot & reconciliation progress per table.
            format!(
                "CREATE TABLE IF NOT EXISTS {bootstrap_state} (
                    \"pipeline_id\" TEXT NOT NULL,
                    \"source_node_id\" TEXT NOT NULL,
                    \"target_node_id\" TEXT NOT NULL,
                    \"source_generation\" NUMERIC(20, 0) NOT NULL DEFAULT 0 CHECK (\"source_generation\" >= 0 AND \"source_generation\" <= {U64_MAX_STR}),
                    \"table_name\" TEXT NOT NULL,
                    \"phase\" TEXT NOT NULL,
                    \"bootstrap_strategy\" TEXT NOT NULL,
                    \"reconcile_policy\" TEXT NULL,
                    \"snapshot_cursor\" BYTEA NULL,
                    \"rows_copied\" NUMERIC(20, 0) NOT NULL DEFAULT 0 CHECK (\"rows_copied\" >= 0 AND \"rows_copied\" <= {U64_MAX_STR}),
                    \"last_error\" TEXT NULL,
                    \"updated_at\" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    PRIMARY KEY (\"pipeline_id\", \"source_node_id\", \"target_node_id\", \"table_name\")
                )"
            ),
            // 5. PostgreSQL source capture outbox queue (GENERATED ALWAYS identity + bounded u64).
            format!(
                "CREATE TABLE IF NOT EXISTS {outbox} (
                    \"id\" BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY CHECK (\"id\" > 0),
                    \"table_name\" TEXT NOT NULL,
                    \"op_type\" CHAR(1) NOT NULL CHECK (\"op_type\" IN ('I', 'U', 'D')),
                    \"old_pk_payload\" BYTEA NULL,
                    \"new_pk_payload\" BYTEA NULL,
                    \"origin_node_id\" TEXT NOT NULL DEFAULT '',
                    \"peer_node_id\" TEXT NOT NULL DEFAULT '',
                    \"capture_generation\" NUMERIC(20, 0) NOT NULL DEFAULT 0 CHECK (\"capture_generation\" >= 0 AND \"capture_generation\" <= {U64_MAX_STR}),
                    \"old_row_payload\" BYTEA NULL,
                    \"new_row_payload\" BYTEA NULL,
                    \"old_base_version\" NUMERIC(20, 0) NULL CHECK (\"old_base_version\" IS NULL OR (\"old_base_version\" > 0 AND \"old_base_version\" <= {U64_MAX_STR})),
                    \"new_base_version\" NUMERIC(20, 0) NULL CHECK (\"new_base_version\" IS NULL OR (\"new_base_version\" > 0 AND \"new_base_version\" <= {U64_MAX_STR})),
                    \"old_peer_baseline\" BYTEA NULL,
                    \"new_peer_baseline\" BYTEA NULL,
                    \"old_peer_row_payload\" BYTEA NULL,
                    \"new_peer_row_payload\" BYTEA NULL,
                    \"status\" SMALLINT NOT NULL DEFAULT 0,
                    \"attempts\" INTEGER NOT NULL DEFAULT 0,
                    \"created_at\" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    \"next_attempt_at\" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    \"acked_at\" TIMESTAMPTZ NULL,
                    \"last_error\" TEXT NULL
                )"
            ),
            format!(
                "CREATE INDEX IF NOT EXISTS \"idx_sync_outbox_pending\" \
                 ON {outbox} (\"status\", \"next_attempt_at\", \"id\")"
            ),
            format!(
                "CREATE INDEX IF NOT EXISTS \"idx_sync_outbox_acked\" \
                 ON {outbox} (\"status\", \"acked_at\")"
            ),
            // 6. PostgreSQL outbox singleton generation, N-1 link binding, & high-water-mark metadata.
            format!(
                "CREATE TABLE IF NOT EXISTS {outbox_meta} (
                    \"id\" SMALLINT PRIMARY KEY CHECK (\"id\" = 1),
                    \"source_generation\" NUMERIC(20, 0) NOT NULL CHECK (\"source_generation\" > 0 AND \"source_generation\" <= {U64_MAX_STR}),
                    \"high_water_mark\" NUMERIC(20, 0) NOT NULL DEFAULT 0 CHECK (\"high_water_mark\" >= 0 AND \"high_water_mark\" <= {U64_MAX_STR}),
                    \"pipeline_id\" TEXT NOT NULL DEFAULT '',
                    \"source_node_id\" TEXT NOT NULL DEFAULT '',
                    \"target_node_id\" TEXT NOT NULL DEFAULT ''
                )"
            ),
            // Safe idempotent migration for pre-existing sync_outbox_meta tables missing N-1 binding columns.
            self.migrate_outbox_meta_columns_sql(schema_name)?,
            // 7. PostgreSQL trigger ownership fingerprint registry.
            format!(
                "CREATE TABLE IF NOT EXISTS {trigger_registry} (
                    \"trigger_schema\" TEXT NOT NULL,
                    \"table_schema\" TEXT NOT NULL,
                    \"table_name\" TEXT NOT NULL,
                    \"trigger_name\" TEXT NOT NULL,
                    \"function_schema\" TEXT NOT NULL,
                    \"function_name\" TEXT NOT NULL,
                    \"fingerprint\" BYTEA NOT NULL,
                    PRIMARY KEY (\"trigger_schema\", \"table_schema\", \"table_name\", \"trigger_name\")
                )"
            ),
            // 8. Unified bidirectional conflict audit ledger (SPEC §3.8.3; redacted keys only).
            format!(
                "CREATE TABLE IF NOT EXISTS {conflict_audit} (
                    \"pipeline_id\" TEXT NOT NULL,
                    \"resolution_id\" BYTEA NOT NULL,
                    \"table_name\" TEXT NOT NULL,
                    \"redacted_pk_id\" BYTEA NOT NULL,
                    \"source_node_id\" TEXT NOT NULL,
                    \"source_generation\" NUMERIC(20, 0) NOT NULL CHECK (\"source_generation\" > 0 AND \"source_generation\" <= {U64_MAX_STR}),
                    \"source_event_id\" NUMERIC(20, 0) NOT NULL CHECK (\"source_event_id\" > 0 AND \"source_event_id\" <= {U64_MAX_STR}),
                    \"source_version\" NUMERIC(20, 0) NOT NULL CHECK (\"source_version\" >= 0 AND \"source_version\" <= {U64_MAX_STR}),
                    \"peer_node_id\" TEXT NOT NULL,
                    \"peer_generation\" NUMERIC(20, 0) NOT NULL CHECK (\"peer_generation\" >= 0 AND \"peer_generation\" <= {U64_MAX_STR}),
                    \"peer_version\" NUMERIC(20, 0) NOT NULL CHECK (\"peer_version\" >= 0 AND \"peer_version\" <= {U64_MAX_STR}),
                    \"detect_type\" TEXT NOT NULL,
                    \"resolve_type\" TEXT NOT NULL,
                    \"conflict_type\" TEXT NOT NULL,
                    \"resolution_outcome\" TEXT NOT NULL,
                    \"winner_node_id\" TEXT NULL,
                    \"audit_state\" TEXT NOT NULL,
                    \"repaired_node\" TEXT NULL,
                    \"operator_id\" TEXT NULL,
                    \"created_at\" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    \"updated_at\" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    PRIMARY KEY (\"pipeline_id\", \"resolution_id\")
                )"
            ),
            format!(
                "CREATE INDEX IF NOT EXISTS \"idx_sync_conflict_audit_state\" \
                 ON {conflict_audit} (\"pipeline_id\", \"audit_state\", \"updated_at\")"
            ),
        ])
    }

    /// Generates safe idempotent `ALTER TABLE` SQL adding the SPEC §20 N-1 binding columns
    /// (`pipeline_id`, `source_node_id`, `target_node_id`) to a pre-existing `sync_outbox_meta` table.
    pub fn migrate_outbox_meta_columns_sql(&self, schema_name: &str) -> SyncResult<String> {
        let outbox_meta = quote_qualified_pg_table(schema_name, OUTBOX_META_TABLE)?;
        Ok(format!(
            "ALTER TABLE IF EXISTS {outbox_meta}
                ADD COLUMN IF NOT EXISTS \"pipeline_id\" TEXT NOT NULL DEFAULT '',
                ADD COLUMN IF NOT EXISTS \"source_node_id\" TEXT NOT NULL DEFAULT '',
                ADD COLUMN IF NOT EXISTS \"target_node_id\" TEXT NOT NULL DEFAULT ''"
        ))
    }

    /// Generates target-only base DDL statements (`sync_applied_events`, `sync_pipeline_state`,
    /// `sync_dead_letter`, `sync_bootstrap_state`) for `DdlDialect::create_system_tables_sql`.
    pub fn one_way_target_tables_sql(&self, schema_name: &str) -> SyncResult<Vec<String>> {
        let all = self.all_system_tables_sql(schema_name)?;
        Ok(all.into_iter().take(6).collect())
    }
}

impl DdlDialect for PostgresSystemSchema {
    fn quote_identifier(&self, identifier: &str) -> SyncResult<String> {
        quote_pg_identifier(identifier)
    }

    fn create_system_tables_sql(&self, schema_name: &str) -> SyncResult<Vec<String>> {
        self.one_way_target_tables_sql(schema_name)
    }

    fn create_bidirectional_system_tables_sql(&self, schema_name: &str) -> SyncResult<Vec<String>> {
        self.all_system_tables_sql(schema_name)
    }
}

struct ExpectedColumn {
    name: &'static str,
    pg_type: &'static str,
    not_null: bool,
    identity: Option<&'static str>,
}

enum ExpectedCheck {
    PositiveU64(&'static str),
    NonNegativeU64(&'static str),
    OptionalPositiveU64(&'static str),
    GreaterZero(&'static str),
    GreaterEqualZero(&'static str),
    SingletonId,
    OpType,
}

impl ExpectedCheck {
    fn column(&self) -> &'static str {
        match self {
            Self::PositiveU64(c)
            | Self::NonNegativeU64(c)
            | Self::OptionalPositiveU64(c)
            | Self::GreaterZero(c)
            | Self::GreaterEqualZero(c) => c,
            Self::SingletonId => "id",
            Self::OpType => "op_type",
        }
    }

    fn canonical_pg18_def(&self) -> String {
        match self {
            Self::PositiveU64(c) => {
                format!("CHECK ({c} > 0::numeric AND {c} <= '{U64_MAX_STR}'::numeric)")
            }
            Self::NonNegativeU64(c) => {
                format!("CHECK ({c} >= 0::numeric AND {c} <= '{U64_MAX_STR}'::numeric)")
            }
            Self::OptionalPositiveU64(c) => format!(
                "CHECK ({c} IS NULL OR {c} > 0::numeric AND {c} <= '{U64_MAX_STR}'::numeric)"
            ),
            Self::GreaterZero(c) => format!("CHECK ({c} > 0)"),
            Self::GreaterEqualZero(c) => format!("CHECK ({c} >= 0)"),
            Self::SingletonId => "CHECK (id = 1)".into(),
            Self::OpType => {
                "CHECK (op_type = ANY (ARRAY['I'::bpchar, 'U'::bpchar, 'D'::bpchar]))".into()
            }
        }
    }
}

struct ExpectedSystemTable {
    name: &'static str,
    columns: &'static [ExpectedColumn],
    primary_key: &'static [&'static str],
    required_checks: &'static [ExpectedCheck],
    required_indexes: &'static [&'static [&'static str]],
}

const fn col(name: &'static str, pg_type: &'static str, not_null: bool) -> ExpectedColumn {
    ExpectedColumn {
        name,
        pg_type,
        not_null,
        identity: None,
    }
}

const fn col_identity_always(name: &'static str, pg_type: &'static str) -> ExpectedColumn {
    ExpectedColumn {
        name,
        pg_type,
        not_null: true,
        identity: Some("a"),
    }
}

const EXPECTED_SYSTEM_TABLES: &[ExpectedSystemTable] = &[
    ExpectedSystemTable {
        name: APPLIED_EVENTS_TABLE,
        columns: &[
            col("pipeline_id", "text", true),
            col("source_node_id", "text", true),
            col("source_generation", "numeric(20,0)", true),
            col("event_id", "numeric(20,0)", true),
            col("table_name", "text", true),
            col("applied_at", "timestamp with time zone", true),
            col("ack_ready", "smallint", true),
            col("resolution_id", "bytea", false),
            col("write_committed", "boolean", true),
        ],
        primary_key: &[
            "pipeline_id",
            "source_node_id",
            "source_generation",
            "event_id",
        ],
        required_checks: &[
            ExpectedCheck::PositiveU64("source_generation"),
            ExpectedCheck::PositiveU64("event_id"),
        ],
        required_indexes: &[],
    },
    ExpectedSystemTable {
        name: PIPELINE_STATE_TABLE,
        columns: &[
            col("pipeline_id", "text", true),
            col("source_node_id", "text", true),
            col("target_node_id", "text", true),
            col("source_generation", "numeric(20,0)", true),
            col("event_id_high_watermark", "numeric(20,0)", true),
            col("lease_epoch", "bigint", true),
            col("holder_id", "text", true),
            col("fence_seq", "bigint", true),
            col("updated_at", "timestamp with time zone", true),
        ],
        primary_key: &["pipeline_id", "source_node_id"],
        required_checks: &[
            ExpectedCheck::NonNegativeU64("source_generation"),
            ExpectedCheck::NonNegativeU64("event_id_high_watermark"),
            ExpectedCheck::GreaterEqualZero("lease_epoch"),
            ExpectedCheck::GreaterZero("fence_seq"),
        ],
        required_indexes: &[],
    },
    ExpectedSystemTable {
        name: DEAD_LETTER_TABLE,
        columns: &[
            col("pipeline_id", "text", true),
            col("source_node_id", "text", true),
            col("source_generation", "numeric(20,0)", true),
            col("event_id", "numeric(20,0)", true),
            col("origin_node_id", "text", false),
            col("table_name", "text", true),
            col("op_type", "character(1)", true),
            col("old_pk_payload", "bytea", false),
            col("new_pk_payload", "bytea", false),
            col("old_row_payload", "bytea", false),
            col("new_row_payload", "bytea", false),
            col("error_class", "text", true),
            col("error_message", "text", true),
            col("attempts", "integer", true),
            col("failed_at", "timestamp with time zone", true),
        ],
        primary_key: &[
            "pipeline_id",
            "source_node_id",
            "source_generation",
            "event_id",
        ],
        required_checks: &[
            ExpectedCheck::PositiveU64("source_generation"),
            ExpectedCheck::PositiveU64("event_id"),
            ExpectedCheck::OpType,
            ExpectedCheck::GreaterZero("attempts"),
        ],
        required_indexes: &[],
    },
    ExpectedSystemTable {
        name: BOOTSTRAP_STATE_TABLE,
        columns: &[
            col("pipeline_id", "text", true),
            col("source_node_id", "text", true),
            col("target_node_id", "text", true),
            col("source_generation", "numeric(20,0)", true),
            col("table_name", "text", true),
            col("phase", "text", true),
            col("bootstrap_strategy", "text", true),
            col("reconcile_policy", "text", false),
            col("snapshot_cursor", "bytea", false),
            col("rows_copied", "numeric(20,0)", true),
            col("last_error", "text", false),
            col("updated_at", "timestamp with time zone", true),
        ],
        primary_key: &[
            "pipeline_id",
            "source_node_id",
            "target_node_id",
            "table_name",
        ],
        required_checks: &[
            ExpectedCheck::NonNegativeU64("source_generation"),
            ExpectedCheck::NonNegativeU64("rows_copied"),
        ],
        required_indexes: &[],
    },
    ExpectedSystemTable {
        name: OUTBOX_TABLE,
        columns: &[
            col_identity_always("id", "bigint"),
            col("table_name", "text", true),
            col("op_type", "character(1)", true),
            col("old_pk_payload", "bytea", false),
            col("new_pk_payload", "bytea", false),
            col("origin_node_id", "text", true),
            col("peer_node_id", "text", true),
            col("capture_generation", "numeric(20,0)", true),
            col("old_row_payload", "bytea", false),
            col("new_row_payload", "bytea", false),
            col("old_base_version", "numeric(20,0)", false),
            col("new_base_version", "numeric(20,0)", false),
            col("old_peer_baseline", "bytea", false),
            col("new_peer_baseline", "bytea", false),
            col("old_peer_row_payload", "bytea", false),
            col("new_peer_row_payload", "bytea", false),
            col("status", "smallint", true),
            col("attempts", "integer", true),
            col("created_at", "timestamp with time zone", true),
            col("next_attempt_at", "timestamp with time zone", true),
            col("acked_at", "timestamp with time zone", false),
            col("last_error", "text", false),
        ],
        primary_key: &["id"],
        required_checks: &[
            ExpectedCheck::GreaterZero("id"),
            ExpectedCheck::OpType,
            ExpectedCheck::NonNegativeU64("capture_generation"),
            ExpectedCheck::OptionalPositiveU64("old_base_version"),
            ExpectedCheck::OptionalPositiveU64("new_base_version"),
        ],
        required_indexes: &[
            &["status", "next_attempt_at", "id"],
            &["status", "acked_at"],
        ],
    },
    ExpectedSystemTable {
        name: OUTBOX_META_TABLE,
        columns: &[
            col("id", "smallint", true),
            col("source_generation", "numeric(20,0)", true),
            col("high_water_mark", "numeric(20,0)", true),
            col("pipeline_id", "text", true),
            col("source_node_id", "text", true),
            col("target_node_id", "text", true),
        ],
        primary_key: &["id"],
        required_checks: &[
            ExpectedCheck::SingletonId,
            ExpectedCheck::PositiveU64("source_generation"),
            ExpectedCheck::NonNegativeU64("high_water_mark"),
        ],
        required_indexes: &[],
    },
    ExpectedSystemTable {
        name: TRIGGER_REGISTRY_TABLE,
        columns: &[
            col("trigger_schema", "text", true),
            col("table_schema", "text", true),
            col("table_name", "text", true),
            col("trigger_name", "text", true),
            col("function_schema", "text", true),
            col("function_name", "text", true),
            col("fingerprint", "bytea", true),
        ],
        primary_key: &[
            "trigger_schema",
            "table_schema",
            "table_name",
            "trigger_name",
        ],
        required_checks: &[],
        required_indexes: &[],
    },
    ExpectedSystemTable {
        name: CONFLICT_AUDIT_TABLE,
        columns: &[
            col("pipeline_id", "text", true),
            col("resolution_id", "bytea", true),
            col("table_name", "text", true),
            col("redacted_pk_id", "bytea", true),
            col("source_node_id", "text", true),
            col("source_generation", "numeric(20,0)", true),
            col("source_event_id", "numeric(20,0)", true),
            col("source_version", "numeric(20,0)", true),
            col("peer_node_id", "text", true),
            col("peer_generation", "numeric(20,0)", true),
            col("peer_version", "numeric(20,0)", true),
            col("detect_type", "text", true),
            col("resolve_type", "text", true),
            col("conflict_type", "text", true),
            col("resolution_outcome", "text", true),
            col("winner_node_id", "text", false),
            col("audit_state", "text", true),
            col("repaired_node", "text", false),
            col("operator_id", "text", false),
            col("created_at", "timestamp with time zone", true),
            col("updated_at", "timestamp with time zone", true),
        ],
        primary_key: &["pipeline_id", "resolution_id"],
        required_checks: &[
            ExpectedCheck::PositiveU64("source_generation"),
            ExpectedCheck::PositiveU64("source_event_id"),
            ExpectedCheck::NonNegativeU64("source_version"),
            ExpectedCheck::NonNegativeU64("peer_generation"),
            ExpectedCheck::NonNegativeU64("peer_version"),
        ],
        required_indexes: &[&["pipeline_id", "audit_state", "updated_at"]],
    },
];

/// Persisted snapshot of one direction row in `sync_pipeline_state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgPipelineStateRow {
    pub pipeline_id: String,
    pub source_node_id: String,
    pub target_node_id: String,
    pub source_generation: u64,
    pub event_id_high_watermark: u64,
    pub lease_epoch: u64,
    pub holder_id: String,
    pub fence_seq: i64,
}

/// Manages creation, structural verification, and pipeline state rows for the PG managed schema.
#[derive(Clone)]
pub struct PgSchemaManager {
    pool: PgPoolManager,
}

impl PgSchemaManager {
    pub fn new(pool: PgPoolManager) -> Self {
        Self { pool }
    }

    pub fn managed_schema(&self) -> &str {
        self.pool.managed_schema()
    }

    /// Idempotently creates the managed schema and all 8 Milestone 3.2 PostgreSQL system tables,
    /// then verifies existing columns, types, constraints, `GENERATED ALWAYS` identity, and
    /// indexes match expectations on the same connection (fails closed on schema drift).
    pub async fn ensure_system_tables(&self) -> SyncResult<()> {
        let statements = PostgresSystemSchema.all_system_tables_sql(self.managed_schema())?;
        let conn = self.pool.connect_install().await?;
        let deadline = conn.query_timeout();
        run_pg(
            deadline,
            "create PostgreSQL managed system tables",
            conn.batch_execute(&statements.join(";\n")),
        )
        .await?;
        verify_system_tables_on_client(&conn, deadline, self.managed_schema()).await
    }

    /// Safely adds N-1 `sync_outbox_meta` binding columns (`pipeline_id`, `source_node_id`,
    /// `target_node_id`) on a pre-existing managed schema (idempotent).
    pub async fn ensure_outbox_meta_columns(&self) -> SyncResult<()> {
        let sql = PostgresSystemSchema.migrate_outbox_meta_columns_sql(self.managed_schema())?;
        let conn = self.pool.connect_install().await?;
        let deadline = conn.query_timeout();
        run_pg(
            deadline,
            "migrate PostgreSQL sync_outbox_meta binding columns",
            conn.batch_execute(&sql),
        )
        .await
    }

    /// Seeds or verifies the singleton `sync_outbox_meta` (`id = 1`) binding row.
    /// Inserts the row if absent; fails closed if an existing row has empty or mismatched
    /// `(pipeline_id, source_node_id, target_node_id, source_generation)`.
    pub async fn ensure_outbox_meta_row(
        &self,
        pipeline_id: &str,
        source_node_id: &str,
        target_node_id: &str,
        source_generation: u64,
    ) -> SyncResult<()> {
        validate_scope_id_config(pipeline_id, "sync_outbox_meta.pipeline_id")?;
        validate_node_id_config(source_node_id, "sync_outbox_meta.source_node_id")?;
        validate_node_id_config(target_node_id, "sync_outbox_meta.target_node_id")?;
        if source_node_id == target_node_id || source_generation == 0 {
            return Err(SyncError::ConfigurationError(
                "sync_outbox_meta requires distinct source/target node IDs and active generation > 0"
                    .into(),
            ));
        }
        let meta = quote_qualified_pg_table(self.managed_schema(), OUTBOX_META_TABLE)?;
        let client = self.pool.get_client_with_reconnect().await?;
        let deadline = self.pool.query_timeout();
        let gen_dec = rust_decimal::Decimal::from(source_generation);
        run_pg(
            deadline,
            "seed PostgreSQL sync_outbox_meta binding row",
            client.execute(
                &format!(
                    "INSERT INTO {meta} (\"id\", \"source_generation\", \"high_water_mark\", \"pipeline_id\", \"source_node_id\", \"target_node_id\")
                     VALUES (1, $1, 0, $2, $3, $4)
                     ON CONFLICT (\"id\") DO NOTHING"
                ),
                &[&gen_dec, &pipeline_id, &source_node_id, &target_node_id],
            ),
        )
        .await?;
        let row = run_pg(
            deadline,
            "verify PostgreSQL sync_outbox_meta binding row",
            client.query_opt(
                &format!(
                    "SELECT \"source_generation\"::text, \"pipeline_id\", \"source_node_id\", \"target_node_id\"
                     FROM {meta} WHERE \"id\" = 1"
                ),
                &[],
            ),
        )
        .await?
        .ok_or_else(|| {
            SyncError::LeaseLost("sync_outbox_meta singleton row (id = 1) is missing".into())
        })?;
        let live_gen = parse_u64_numeric(row.get::<_, String>(0).as_str(), "source_generation")?;
        let live_pipe: &str = row.get(1);
        let live_src: &str = row.get(2);
        let live_tgt: &str = row.get(3);
        validate_scope_id_lease(live_pipe, "sync_outbox_meta.pipeline_id")?;
        validate_node_id_lease(live_src, "sync_outbox_meta.source_node_id")?;
        validate_node_id_lease(live_tgt, "sync_outbox_meta.target_node_id")?;
        if live_gen != source_generation
            || live_pipe != pipeline_id
            || live_src != source_node_id
            || live_tgt != target_node_id
        {
            return Err(SyncError::LeaseLost(format!(
                "sync_outbox_meta binding mismatch: expected ({pipeline_id:?}, {source_node_id:?} -> {target_node_id:?}, gen={source_generation}), observed ({live_pipe:?}, {live_src:?} -> {live_tgt:?}, gen={live_gen})"
            )));
        }
        Ok(())
    }

    /// Verifies that all 8 managed system tables already match exact expected columns, types,
    /// `u64::MAX` CHECK bounds, `GENERATED ALWAYS` identity, primary keys, and indexes.
    pub async fn verify_system_tables(&self) -> SyncResult<()> {
        let client = self.pool.get_client_with_reconnect().await?;
        verify_system_tables_on_client(&client, self.pool.query_timeout(), self.managed_schema())
            .await
    }

    /// Lists all existing system tables from `ALL_PG_SYSTEM_TABLES` in the managed schema.
    pub async fn inspect_existing_system_tables(&self) -> SyncResult<BTreeSet<String>> {
        let client = self.pool.get_client_with_reconnect().await?;
        let schema = self.managed_schema().to_owned();
        let rows = run_pg(
            self.pool.query_timeout(),
            "inspect PostgreSQL system tables",
            client.query(
                "SELECT c.relname
                 FROM pg_class c
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = $1
                   AND c.relkind IN ('r', 'p')
                   AND c.relname = ANY($2)",
                &[&schema, &ALL_PG_SYSTEM_TABLES],
            ),
        )
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| row.get::<_, String>(0))
            .collect())
    }

    /// Idempotently inserts the pipeline direction row into `sync_pipeline_state` if missing,
    /// using a single pooled connection end-to-end (safe with `max_connections = 1`).
    pub async fn ensure_pipeline_state_row(
        &self,
        pipeline_id: &str,
        source_node_id: &str,
        target_node_id: &str,
        source_generation: u64,
        initial_lease_epoch: u64,
        holder_id: &str,
    ) -> SyncResult<PgPipelineStateRow> {
        if pipeline_id.trim().is_empty() || source_generation == 0 {
            return Err(SyncError::ConfigurationError(
                "pipeline state row requires non-empty pipeline_id and active generation".into(),
            ));
        }
        validate_node_id_config(source_node_id, "sync_pipeline_state.source_node_id")?;
        validate_node_id_config(target_node_id, "sync_pipeline_state.target_node_id")?;
        if source_node_id == target_node_id {
            return Err(SyncError::ConfigurationError(
                "sync_pipeline_state source_node_id and target_node_id must be distinct".into(),
            ));
        }
        let schema = self.managed_schema();
        let table = quote_qualified_pg_table(schema, PIPELINE_STATE_TABLE)?;
        let client = self.pool.get_client_with_reconnect().await?;
        let deadline = self.pool.query_timeout();
        let gen_dec = rust_decimal::Decimal::from(source_generation);
        let epoch_i64 = i64::try_from(initial_lease_epoch).map_err(|_| {
            SyncError::DataConversionError("lease_epoch exceeds PostgreSQL BIGINT".into())
        })?;
        let sql = format!(
            "INSERT INTO {table} (
                \"pipeline_id\", \"source_node_id\", \"target_node_id\",
                \"source_generation\", \"event_id_high_watermark\", \"lease_epoch\", \"holder_id\"
             ) VALUES ($1, $2, $3, $4, 0, $5, $6)
             ON CONFLICT (\"pipeline_id\", \"source_node_id\") DO NOTHING"
        );
        run_pg(
            deadline,
            "seed PostgreSQL sync_pipeline_state row",
            client.execute(
                &sql,
                &[
                    &pipeline_id,
                    &source_node_id,
                    &target_node_id,
                    &gen_dec,
                    &epoch_i64,
                    &holder_id,
                ],
            ),
        )
        .await?;
        let row =
            read_pipeline_state_with_client(&client, deadline, schema, pipeline_id, source_node_id)
                .await?
                .ok_or_else(|| {
                    SyncError::SchemaMismatch(
                        "sync_pipeline_state row missing immediately after upsert".into(),
                    )
                })?;
        if row.target_node_id != target_node_id {
            return Err(SyncError::SchemaMismatch(format!(
                "existing sync_pipeline_state target_node_id {:?} conflicts with expected {target_node_id:?}",
                row.target_node_id
            )));
        }
        Ok(row)
    }

    /// Reads the persisted `sync_pipeline_state` row for `(pipeline_id, source_node_id)`.
    pub async fn read_pipeline_state(
        &self,
        pipeline_id: &str,
        source_node_id: &str,
    ) -> SyncResult<Option<PgPipelineStateRow>> {
        let client = self.pool.get_client_with_reconnect().await?;
        read_pipeline_state_with_client(
            &client,
            self.pool.query_timeout(),
            self.managed_schema(),
            pipeline_id,
            source_node_id,
        )
        .await
    }

    /// Reads the persisted `sync_pipeline_state` row for `(pipeline_id, source_node_id)` and
    /// fails closed if `target_node_id` is empty or does not match `expected_target_node_id`.
    pub async fn read_pipeline_state_for_target(
        &self,
        pipeline_id: &str,
        source_node_id: &str,
        expected_target_node_id: &str,
    ) -> SyncResult<Option<PgPipelineStateRow>> {
        validate_node_id_config(expected_target_node_id, "expected_target_node_id")?;
        let row = self
            .read_pipeline_state(pipeline_id, source_node_id)
            .await?;
        if let Some(ref r) = row
            && r.target_node_id != expected_target_node_id
        {
            return Err(SyncError::SchemaMismatch(format!(
                "sync_pipeline_state target_node_id {:?} does not match expected {expected_target_node_id:?}",
                r.target_node_id
            )));
        }
        Ok(row)
    }
}

async fn read_pipeline_state_with_client(
    client: &Client,
    deadline: Duration,
    schema: &str,
    pipeline_id: &str,
    source_node_id: &str,
) -> SyncResult<Option<PgPipelineStateRow>> {
    if pipeline_id.trim().is_empty() {
        return Err(SyncError::ConfigurationError(
            "read_pipeline_state requires non-empty pipeline_id".into(),
        ));
    }
    validate_node_id_config(source_node_id, "source_node_id")?;
    let table = quote_qualified_pg_table(schema, PIPELINE_STATE_TABLE)?;
    let sql = format!(
        "SELECT \"pipeline_id\", \"source_node_id\", \"target_node_id\",
                \"source_generation\"::text, \"event_id_high_watermark\"::text,
                \"lease_epoch\", \"holder_id\", \"fence_seq\"
         FROM {table}
         WHERE \"pipeline_id\" = $1 AND \"source_node_id\" = $2"
    );
    let row = run_pg(
        deadline,
        "read PostgreSQL sync_pipeline_state row",
        client.query_opt(&sql, &[&pipeline_id, &source_node_id]),
    )
    .await?;
    let Some(row) = row else {
        return Ok(None);
    };
    let row_pipeline_id: String = row.get(0);
    let row_source_node_id: String = row.get(1);
    let row_target_node_id: String = row.get(2);
    if row_pipeline_id.trim().is_empty() {
        return Err(SyncError::SchemaMismatch(
            "sync_pipeline_state.pipeline_id cannot be empty".into(),
        ));
    }
    validate_node_id_schema(&row_source_node_id, "sync_pipeline_state.source_node_id")?;
    validate_node_id_schema(&row_target_node_id, "sync_pipeline_state.target_node_id")?;
    if row_source_node_id == row_target_node_id {
        return Err(SyncError::SchemaMismatch(
            "sync_pipeline_state source_node_id and target_node_id cannot be equal".into(),
        ));
    }
    let gen_txt: String = row.get(3);
    let hwm_txt: String = row.get(4);
    let epoch_i64: i64 = row.get(5);
    Ok(Some(PgPipelineStateRow {
        pipeline_id: row_pipeline_id,
        source_node_id: row_source_node_id,
        target_node_id: row_target_node_id,
        source_generation: parse_u64_numeric(&gen_txt, "source_generation")?,
        event_id_high_watermark: parse_u64_numeric(&hwm_txt, "event_id_high_watermark")?,
        lease_epoch: u64::try_from(epoch_i64).map_err(|_| {
            SyncError::DataConversionError("negative lease_epoch in sync_pipeline_state".into())
        })?,
        holder_id: row.get(6),
        fence_seq: row.get(7),
    }))
}

pub(crate) async fn verify_system_tables_on_client(
    client: &Client,
    deadline: Duration,
    schema: &str,
) -> SyncResult<()> {
    let rel_rows = run_pg(
        deadline,
        "verify PostgreSQL system table relations",
        client.query(
            "SELECT c.relname, c.oid, c.relkind::text
             FROM pg_class c
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = $1 AND c.relname = ANY($2)",
            &[&schema, &ALL_PG_SYSTEM_TABLES],
        ),
    )
    .await?;

    let mut table_oids: BTreeMap<String, u32> = BTreeMap::new();
    for row in rel_rows {
        let name: String = row.get(0);
        let oid: u32 = row.get(1);
        let relkind: String = row.get(2);
        if relkind != "r" && relkind != "p" {
            return Err(SyncError::SchemaMismatch(format!(
                "system object {schema}.{name} has unsupported relkind {relkind:?}"
            )));
        }
        table_oids.insert(name, oid);
    }

    for spec in EXPECTED_SYSTEM_TABLES {
        let Some(&oid) = table_oids.get(spec.name) else {
            return Err(SyncError::SchemaMismatch(format!(
                "missing required PostgreSQL system table {schema}.{}",
                spec.name
            )));
        };

        // 1. Verify columns: type, NOT NULL, and GENERATED ALWAYS identity.
        let col_rows = run_pg(
            deadline,
            "verify PostgreSQL system table columns",
            client.query(
                "SELECT a.attname, format_type(a.atttypid, a.atttypmod), a.attnotnull, a.attidentity::text
                 FROM pg_attribute a
                 WHERE a.attrelid = $1 AND a.attnum > 0 AND NOT a.attisdropped
                 ORDER BY a.attnum",
                &[&oid],
            ),
        )
        .await?;
        let mut actual_cols: BTreeMap<String, (String, bool, String)> = BTreeMap::new();
        for row in col_rows {
            actual_cols.insert(row.get(0), (row.get(1), row.get(2), row.get(3)));
        }
        for expected_col in spec.columns {
            let Some((actual_ty, actual_not_null, actual_ident)) =
                actual_cols.get(expected_col.name)
            else {
                return Err(SyncError::SchemaMismatch(format!(
                    "system table {schema}.{} is missing column {:?}",
                    spec.name, expected_col.name
                )));
            };
            if actual_ty != expected_col.pg_type || *actual_not_null != expected_col.not_null {
                return Err(SyncError::SchemaMismatch(format!(
                    "system table {schema}.{} column {:?} has drifted shape (type={actual_ty}, not_null={actual_not_null}; expected type={}, not_null={})",
                    spec.name, expected_col.name, expected_col.pg_type, expected_col.not_null
                )));
            }
            if let Some(expected_ident) = expected_col.identity
                && actual_ident != expected_ident
            {
                return Err(SyncError::SchemaMismatch(format!(
                    "system table {schema}.{} column {:?} identity mode {actual_ident:?} does not match expected {expected_ident:?} (GENERATED ALWAYS)",
                    spec.name, expected_col.name
                )));
            }
        }

        // 2. Verify primary key columns and exact order.
        let pk_rows = run_pg(
            deadline,
            "verify PostgreSQL system table primary key",
            client.query(
                "SELECT a.attname
                 FROM pg_constraint con
                 CROSS JOIN LATERAL UNNEST(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                 JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum
                 WHERE con.conrelid = $1 AND con.contype = 'p'
                 ORDER BY k.ord",
                &[&oid],
            ),
        )
        .await?;
        let actual_pk: Vec<String> = pk_rows.into_iter().map(|r| r.get(0)).collect();
        let expected_pk: Vec<&str> = spec.primary_key.to_vec();
        if actual_pk.iter().map(String::as_str).collect::<Vec<_>>() != expected_pk {
            return Err(SyncError::SchemaMismatch(format!(
                "system table {schema}.{} primary key {actual_pk:?} does not match expected {expected_pk:?}",
                spec.name
            )));
        }

        // 3. Verify CHECK constraints: all checks must be convalidated=true AND conenforced=true,
        // and each required check must match BOTH its checked column name (via conkey -> pg_attribute
        // attnum) AND its canonical PG 18 pg_get_constraintdef() with quotes preserved (so quoted
        // spoof columns like `"event_id"` or `"""event_id"""` can never masquerade as `event_id`).
        let check_rows = run_pg(
            deadline,
            "verify PostgreSQL system table CHECK constraints",
            client.query(
                "SELECT
                    con.conname,
                    con.convalidated,
                    con.conenforced,
                    pg_get_constraintdef(con.oid, true),
                    COALESCE(ARRAY(
                        SELECT a.attname
                        FROM UNNEST(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                        JOIN pg_attribute a
                          ON a.attrelid = con.conrelid
                         AND a.attnum = k.attnum
                         AND NOT a.attisdropped
                        ORDER BY k.ord
                    ), ARRAY[]::text[]) AS checked_cols
                 FROM pg_constraint con
                 WHERE con.conrelid = $1 AND con.contype = 'c'",
                &[&oid],
            ),
        )
        .await?;
        let mut verified_checks: Vec<(String, Vec<String>)> = Vec::with_capacity(check_rows.len());
        for row in check_rows {
            let conname: String = row.get(0);
            let convalidated: bool = row.get(1);
            let conenforced: bool = row.get(2);
            let def: String = row.get(3);
            let checked_cols: Vec<String> = row.get(4);
            if !convalidated || !conenforced {
                return Err(SyncError::SchemaMismatch(format!(
                    "system table {schema}.{} CHECK constraint {conname:?} is not valid/enforced (convalidated={convalidated}, conenforced={conenforced}): {def}",
                    spec.name
                )));
            }
            verified_checks.push((normalize_pg_check_def(&def), checked_cols));
        }
        for required in spec.required_checks {
            let expected_def = normalize_pg_check_def(&required.canonical_pg18_def());
            let expected_col = required.column();
            if !verified_checks.iter().any(|(actual_def, actual_cols)| {
                actual_def == &expected_def
                    && actual_cols.iter().map(String::as_str).collect::<Vec<_>>() == [expected_col]
            }) {
                return Err(SyncError::SchemaMismatch(format!(
                    "system table {schema}.{} lacks exact enforced CHECK constraint {expected_def:?} on column {expected_col:?}; observed {verified_checks:?}",
                    spec.name
                )));
            }
        }

        // 4. Verify required valid indexes by ordered key column list.
        if !spec.required_indexes.is_empty() {
            let idx_rows = run_pg(
                deadline,
                "verify PostgreSQL system table indexes",
                client.query(
                    "SELECT
                        i.indexrelid,
                        a.attname,
                        k.ord::int4
                     FROM pg_index i
                     CROSS JOIN LATERAL UNNEST(i.indkey) WITH ORDINALITY AS k(attnum, ord)
                     JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum
                     WHERE i.indrelid = $1
                       AND i.indisvalid
                       AND k.ord <= i.indnkeyatts
                     ORDER BY i.indexrelid, k.ord",
                    &[&oid],
                ),
            )
            .await?;
            let mut idx_cols: BTreeMap<u32, Vec<String>> = BTreeMap::new();
            for row in idx_rows {
                idx_cols.entry(row.get(0)).or_default().push(row.get(1));
            }
            for expected_idx in spec.required_indexes {
                let matched = idx_cols.values().any(|cols| {
                    cols.iter().map(String::as_str).collect::<Vec<_>>() == *expected_idx
                });
                if !matched {
                    return Err(SyncError::SchemaMismatch(format!(
                        "system table {schema}.{} is missing required valid index on {expected_idx:?}",
                        spec.name
                    )));
                }
            }
        }
    }

    Ok(())
}

fn normalize_pg_check_def(raw: &str) -> String {
    // Preserve quotes and quoted identifiers/literals verbatim; only collapse whitespace runs
    // outside single- and double-quoted tokens so quoted spoof identifiers cannot match unquoted ones.
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    let mut in_single = false;
    let mut in_double = false;
    let mut pending_space = false;

    while let Some(ch) = chars.next() {
        if in_single {
            out.push(ch);
            if ch == '\'' {
                if chars.peek() == Some(&'\'') {
                    out.push(chars.next().expect("peeked quote"));
                } else {
                    in_single = false;
                }
            }
            continue;
        }
        if in_double {
            out.push(ch);
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    out.push(chars.next().expect("peeked quote"));
                } else {
                    in_double = false;
                }
            }
            continue;
        }
        if ch.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        if ch == '\'' {
            in_single = true;
        } else if ch == '"' {
            in_double = true;
        }
        out.push(ch);
    }

    out
}

pub(crate) fn parse_u64_numeric(text: &str, field: &str) -> SyncResult<u64> {
    text.trim().parse::<u64>().map_err(|_| {
        SyncError::DataConversionError(format!("invalid u64 NUMERIC value {text:?} for {field}"))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifier_quoting_enforces_pg_63_byte_limit_and_escapes_quotes() {
        assert_eq!(quote_pg_identifier("mirror").unwrap(), "\"mirror\"");
        assert!(quote_pg_identifier("").is_err());
        assert!(quote_pg_identifier(" leading").is_err());
        assert!(quote_pg_identifier("bad;name").is_err());
        assert!(quote_pg_identifier(&"a".repeat(64)).is_err());
        assert_eq!(quote_pg_identifier(&"a".repeat(63)).unwrap().len(), 65);
    }

    #[test]
    fn system_table_ddl_includes_all_eight_tables_upper_bounds_and_generated_always() {
        let sqls = PostgresSystemSchema
            .all_system_tables_sql("mirror")
            .expect("generate PG DDL");
        let joined = sqls.join("\n");
        for table in ALL_PG_SYSTEM_TABLES {
            assert!(
                joined.contains(&format!("\"mirror\".\"{table}\"")),
                "missing table DDL for {table}"
            );
        }
        assert!(joined.contains("\"id\" BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY"));
        assert!(joined.contains(U64_MAX_STR));
        assert!(joined.contains("\"event_id\" NUMERIC(20, 0) NOT NULL CHECK (\"event_id\" > 0 AND \"event_id\" <= 18446744073709551615)"));
        assert!(joined.contains("\"lease_epoch\" BIGINT NOT NULL DEFAULT 0"));
        assert!(joined.contains("\"resolution_id\" BYTEA NOT NULL"));
        assert!(joined.contains("\"redacted_pk_id\" BYTEA NOT NULL"));
        assert!(joined.contains("\"pipeline_id\" TEXT NOT NULL DEFAULT ''"));
        assert!(joined.contains("\"source_node_id\" TEXT NOT NULL DEFAULT ''"));
        assert!(joined.contains("\"target_node_id\" TEXT NOT NULL DEFAULT ''"));
        assert!(joined.contains("ALTER TABLE IF EXISTS \"mirror\".\"sync_outbox_meta\""));
        assert!(!joined.contains("BIGSERIAL"));
        let outbox_meta_spec = EXPECTED_SYSTEM_TABLES
            .iter()
            .find(|s| s.name == OUTBOX_META_TABLE)
            .expect("sync_outbox_meta spec");
        let meta_cols: Vec<&str> = outbox_meta_spec.columns.iter().map(|c| c.name).collect();
        assert_eq!(
            meta_cols,
            [
                "id",
                "source_generation",
                "high_water_mark",
                "pipeline_id",
                "source_node_id",
                "target_node_id"
            ]
        );
        let pipeline_spec = EXPECTED_SYSTEM_TABLES
            .iter()
            .find(|s| s.name == PIPELINE_STATE_TABLE)
            .expect("sync_pipeline_state spec");
        assert_eq!(pipeline_spec.primary_key, ["pipeline_id", "source_node_id"]);
        let bootstrap_spec = EXPECTED_SYSTEM_TABLES
            .iter()
            .find(|s| s.name == BOOTSTRAP_STATE_TABLE)
            .expect("sync_bootstrap_state spec");
        assert_eq!(
            bootstrap_spec.primary_key,
            [
                "pipeline_id",
                "source_node_id",
                "target_node_id",
                "table_name"
            ]
        );
    }

    #[test]
    fn node_id_validation_enforces_non_empty_utf8_and_128_byte_limit() {
        assert!(is_valid_node_id("pg"));
        assert!(is_valid_node_id("节点-1"));
        assert!(is_valid_node_id(&"a".repeat(MAX_NODE_ID_BYTES)));
        assert!(!is_valid_node_id(""));
        assert!(!is_valid_node_id("   "));
        assert!(!is_valid_node_id(" pg"));
        assert!(!is_valid_node_id("pg "));
        assert!(!is_valid_node_id("pg\0node"));
        assert!(!is_valid_node_id(&"a".repeat(MAX_NODE_ID_BYTES + 1)));
        // 43 * 3 bytes = 129 UTF-8 bytes (> 128 byte limit even though 43 chars)
        assert!(!is_valid_node_id(&"节".repeat(43)));
        assert!(is_valid_node_id(&"节".repeat(42)));
    }

    #[test]
    fn canonical_check_matching_rejects_weaker_and_quoted_spoof_predicates() {
        let expected =
            normalize_pg_check_def(&ExpectedCheck::PositiveU64("event_id").canonical_pg18_def());
        assert_eq!(
            normalize_pg_check_def(
                "CHECK (\n  event_id > 0::numeric  AND event_id <= '18446744073709551615'::numeric )"
            ),
            "CHECK ( event_id > 0::numeric AND event_id <= '18446744073709551615'::numeric )"
        );
        assert_eq!(
            normalize_pg_check_def(
                "CHECK (event_id > 0::numeric   AND event_id <= '18446744073709551615'::numeric)"
            ),
            expected
        );
        // Quoted spoofed identifiers MUST remain distinct (never strip double quotes).
        assert_ne!(
            normalize_pg_check_def(
                "CHECK (\"event_id\" > 0::numeric AND \"event_id\" <= '18446744073709551615'::numeric)"
            ),
            expected
        );
        assert_ne!(
            normalize_pg_check_def(
                "CHECK (\"\"\"event_id\"\"\" > 0::numeric AND \"\"\"event_id\"\"\" <= '18446744073709551615'::numeric)"
            ),
            expected
        );
        assert_ne!(
            normalize_pg_check_def(
                "CHECK (\"event_id \" > 0::numeric AND \"event_id \" <= '18446744073709551615'::numeric)"
            ),
            expected
        );
        // Weaker predicates MUST never match under exact canonical comparison.
        assert_ne!(
            normalize_pg_check_def(
                "CHECK (event_id >= 0::numeric AND event_id <= '18446744073709551615'::numeric)"
            ),
            expected
        );
        assert_ne!(
            normalize_pg_check_def(
                "CHECK (event_id > 0::numeric AND event_id <= '18446744073709551616'::numeric)"
            ),
            expected
        );
        assert_ne!(
            normalize_pg_check_def(
                "CHECK (event_id > 0::numeric AND event_id <= '18446744073709551615'::numeric OR event_id = 0::numeric)"
            ),
            expected
        );
    }
}
