//! PostgreSQL 18.7 managed system-table DDL and idempotent initialization
//! (`SPEC.md` Sections 3.8.3, 8.1, 8.4, `PLAN.md` Milestone 3.2).

use std::collections::BTreeSet;

use crate::core::errors::{SyncError, SyncResult};
use crate::core::traits::DdlDialect;

use super::pool::{PgPoolManager, run_pg};

pub const MAX_PG_IDENTIFIER_BYTES: usize = 63;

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
            // 1. Target exact event deduplication (lossless u64 via NUMERIC(20,0)).
            format!(
                "CREATE TABLE IF NOT EXISTS {applied} (
                    \"pipeline_id\" TEXT NOT NULL,
                    \"source_node_id\" TEXT NOT NULL,
                    \"source_generation\" NUMERIC(20, 0) NOT NULL CHECK (\"source_generation\" > 0),
                    \"event_id\" NUMERIC(20, 0) NOT NULL CHECK (\"event_id\" > 0),
                    \"table_name\" TEXT NOT NULL,
                    \"applied_at\" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    PRIMARY KEY (\"pipeline_id\", \"source_node_id\", \"source_generation\", \"event_id\")
                )"
            ),
            // 2. Per-direction persistent watermark + monotonic lease_epoch / fence state.
            format!(
                "CREATE TABLE IF NOT EXISTS {pipeline_state} (
                    \"pipeline_id\" TEXT NOT NULL,
                    \"source_node_id\" TEXT NOT NULL,
                    \"target_node_id\" TEXT NOT NULL DEFAULT '',
                    \"source_generation\" NUMERIC(20, 0) NOT NULL DEFAULT 0,
                    \"event_id_high_watermark\" NUMERIC(20, 0) NOT NULL DEFAULT 0,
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
                    \"source_generation\" NUMERIC(20, 0) NOT NULL CHECK (\"source_generation\" > 0),
                    \"event_id\" NUMERIC(20, 0) NOT NULL CHECK (\"event_id\" > 0),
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
                    \"source_generation\" NUMERIC(20, 0) NOT NULL DEFAULT 0,
                    \"table_name\" TEXT NOT NULL,
                    \"phase\" TEXT NOT NULL,
                    \"bootstrap_strategy\" TEXT NOT NULL,
                    \"reconcile_policy\" TEXT NULL,
                    \"snapshot_cursor\" BYTEA NULL,
                    \"rows_copied\" NUMERIC(20, 0) NOT NULL DEFAULT 0,
                    \"last_error\" TEXT NULL,
                    \"updated_at\" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    PRIMARY KEY (\"pipeline_id\", \"source_node_id\", \"target_node_id\", \"table_name\")
                )"
            ),
            // 5. PostgreSQL source capture outbox queue (bidirectional-ready).
            format!(
                "CREATE TABLE IF NOT EXISTS {outbox} (
                    \"id\" BIGSERIAL PRIMARY KEY,
                    \"table_name\" TEXT NOT NULL,
                    \"op_type\" CHAR(1) NOT NULL CHECK (\"op_type\" IN ('I', 'U', 'D')),
                    \"old_pk_payload\" BYTEA NULL,
                    \"new_pk_payload\" BYTEA NULL,
                    \"origin_node_id\" TEXT NOT NULL DEFAULT '',
                    \"peer_node_id\" TEXT NOT NULL DEFAULT '',
                    \"capture_generation\" NUMERIC(20, 0) NOT NULL DEFAULT 0,
                    \"old_row_payload\" BYTEA NULL,
                    \"new_row_payload\" BYTEA NULL,
                    \"old_base_version\" NUMERIC(20, 0) NULL,
                    \"new_base_version\" NUMERIC(20, 0) NULL,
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
            // 6. PostgreSQL outbox singleton generation & high-water-mark metadata.
            format!(
                "CREATE TABLE IF NOT EXISTS {outbox_meta} (
                    \"id\" SMALLINT PRIMARY KEY CHECK (\"id\" = 1),
                    \"source_generation\" NUMERIC(20, 0) NOT NULL CHECK (\"source_generation\" > 0),
                    \"high_water_mark\" NUMERIC(20, 0) NOT NULL DEFAULT 0
                )"
            ),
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
                    \"source_generation\" NUMERIC(20, 0) NOT NULL,
                    \"source_event_id\" NUMERIC(20, 0) NOT NULL,
                    \"source_version\" NUMERIC(20, 0) NOT NULL,
                    \"peer_node_id\" TEXT NOT NULL,
                    \"peer_generation\" NUMERIC(20, 0) NOT NULL,
                    \"peer_version\" NUMERIC(20, 0) NOT NULL,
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

    /// Generates target-only base DDL statements (`sync_applied_events`, `sync_pipeline_state`,
    /// `sync_dead_letter`, `sync_bootstrap_state`) for `DdlDialect::create_system_tables_sql`.
    pub fn one_way_target_tables_sql(&self, schema_name: &str) -> SyncResult<Vec<String>> {
        // First 5 statements: CREATE SCHEMA + applied + pipeline_state + dead_letter + bootstrap_state.
        let all = self.all_system_tables_sql(schema_name)?;
        Ok(all.into_iter().take(5).collect())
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

/// Manages creation, verification, and pipeline state rows for the PG managed schema.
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

    /// Idempotently creates the managed schema and all 8 Milestone 3.2 PostgreSQL system tables.
    /// Safe to run repeatedly on existing schemas/tables (re-entrant).
    pub async fn ensure_system_tables(&self) -> SyncResult<()> {
        let statements = PostgresSystemSchema.all_system_tables_sql(self.managed_schema())?;
        let conn = self.pool.connect_install().await?;
        let timeout = conn.query_timeout();
        run_pg(
            timeout,
            "create PostgreSQL managed system tables",
            conn.batch_execute(&statements.join(";\n")),
        )
        .await?;
        Ok(())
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
    /// returning the current persisted state without lowering `lease_epoch` or `high_watermark`.
    pub async fn ensure_pipeline_state_row(
        &self,
        pipeline_id: &str,
        source_node_id: &str,
        target_node_id: &str,
        source_generation: u64,
        initial_lease_epoch: u64,
        holder_id: &str,
    ) -> SyncResult<PgPipelineStateRow> {
        if pipeline_id.trim().is_empty()
            || source_node_id.trim().is_empty()
            || source_generation == 0
        {
            return Err(SyncError::ConfigurationError(
                "pipeline state row requires non-empty pipeline/source and active generation"
                    .into(),
            ));
        }
        let table = quote_qualified_pg_table(self.managed_schema(), PIPELINE_STATE_TABLE)?;
        let client = self.pool.get_client_with_reconnect().await?;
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
            self.pool.query_timeout(),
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
        self.read_pipeline_state(pipeline_id, source_node_id)
            .await?
            .ok_or_else(|| {
                SyncError::SchemaMismatch(
                    "sync_pipeline_state row missing immediately after upsert".into(),
                )
            })
    }

    /// Reads the persisted `sync_pipeline_state` row for `(pipeline_id, source_node_id)`.
    pub async fn read_pipeline_state(
        &self,
        pipeline_id: &str,
        source_node_id: &str,
    ) -> SyncResult<Option<PgPipelineStateRow>> {
        let table = quote_qualified_pg_table(self.managed_schema(), PIPELINE_STATE_TABLE)?;
        let client = self.pool.get_client_with_reconnect().await?;
        let sql = format!(
            "SELECT \"pipeline_id\", \"source_node_id\", \"target_node_id\",
                    \"source_generation\"::text, \"event_id_high_watermark\"::text,
                    \"lease_epoch\", \"holder_id\", \"fence_seq\"
             FROM {table}
             WHERE \"pipeline_id\" = $1 AND \"source_node_id\" = $2"
        );
        let row = run_pg(
            self.pool.query_timeout(),
            "read PostgreSQL sync_pipeline_state row",
            client.query_opt(&sql, &[&pipeline_id, &source_node_id]),
        )
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let gen_txt: String = row.get(3);
        let hwm_txt: String = row.get(4);
        let epoch_i64: i64 = row.get(5);
        Ok(Some(PgPipelineStateRow {
            pipeline_id: row.get(0),
            source_node_id: row.get(1),
            target_node_id: row.get(2),
            source_generation: parse_u64_numeric(&gen_txt, "source_generation")?,
            event_id_high_watermark: parse_u64_numeric(&hwm_txt, "event_id_high_watermark")?,
            lease_epoch: u64::try_from(epoch_i64).map_err(|_| {
                SyncError::DataConversionError("negative lease_epoch in sync_pipeline_state".into())
            })?,
            holder_id: row.get(6),
            fence_seq: row.get(7),
        }))
    }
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
    fn system_table_ddl_includes_all_eight_tables_and_lossless_u64_numeric() {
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
        assert!(joined.contains("\"event_id\" NUMERIC(20, 0)"));
        assert!(joined.contains("\"lease_epoch\" BIGINT NOT NULL DEFAULT 0"));
        assert!(joined.contains("\"resolution_id\" BYTEA NOT NULL"));
        assert!(joined.contains("\"redacted_pk_id\" BYTEA NOT NULL"));
        assert!(!joined.contains("CREATE TABLE \"mirror\"")); // Always IF NOT EXISTS
    }
}
