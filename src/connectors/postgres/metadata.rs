//! PostgreSQL 18.7 schema, constraint, foreign-key, GAP-07 deferrable unique,
//! string-PK collation, trigger, and privilege metadata inspection
//! (`SPEC.md` Sections 7.4, 8.1, 10.1, 11, 12, `PLAN.md` Milestone 3.1).

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use sha2::{Digest, Sha256};

use crate::config::{DbDriver, NodeConfig, SyncConfig, TableConfig};
use crate::core::errors::{SyncError, SyncResult};
use crate::core::metadata::{
    ColumnSchema, ForeignKeySchema, PrimaryKeyGeneration, ReferentialAction, SchemaFingerprint,
    TableSchema, TriggerInfo, TriggerTiming, UniqueConstraint,
};
use crate::core::models::{MAX_PK_COMPONENTS, OpType};
use crate::core::traits::{DbConnector, SchemaInspector};

use super::pool::{PgPoolManager, run_pg};

/// Detailed PG column metadata preserving resolved effective collation and identity flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgColumnDetail {
    pub column: ColumnSchema,
    pub udt_name: String,
    pub raw_collation: Option<String>,
    pub effective_collation: Option<String>,
    pub collation_provider: Option<String>,
    pub collation_deterministic: bool,
    pub is_identity: bool,
    pub is_generated: bool,
    pub has_owned_sequence: bool,
}

/// Detailed PG unique constraint/index metadata used for GAP-07 deferrable validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgUniqueConstraintDetail {
    pub relation_schema: String,
    pub relation_table: String,
    pub name: String,
    pub columns: Vec<String>,
    pub deferrable: bool,
    pub initially_deferred: bool,
    pub is_constraint_backed: bool,
    pub is_partial: bool,
    pub is_expression: bool,
    pub predicate: Option<String>,
    pub expression: Option<String>,
}

/// Foreign key scoped to a specific child relation (root, partition leaf, or inherited child).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgScopedForeignKey {
    pub child_schema: String,
    pub child_table: String,
    pub fk: ForeignKeySchema,
}

/// Incoming or outgoing foreign-key metadata returned by [`PgMetadataInspector`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgIncomingForeignKey {
    pub schema_name: String,
    pub table_name: String,
    pub constraint_name: String,
    pub columns: Vec<String>,
    pub referenced_schema: String,
    pub referenced_table: String,
    pub referenced_columns: Vec<String>,
    pub on_update: ReferentialAction,
    pub on_delete: ReferentialAction,
    pub deferrable: bool,
    pub initially_deferred: bool,
}

/// Full inspected PostgreSQL table metadata including GAP-07, PK collation, inheritance FKs, and incoming FKs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgTableMetadata {
    pub oid: u32,
    pub relkind: String,
    pub owner: String,
    pub schema: TableSchema,
    pub column_details: Vec<PgColumnDetail>,
    pub pk_constraint_name: Option<String>,
    pub pk_deferrable: bool,
    pub pk_initially_deferred: bool,
    pub unique_details: Vec<PgUniqueConstraintDetail>,
    /// Outgoing FKs declared on descendant partitions / inherited child tables (`pg_inherits`).
    pub inheritance_outgoing_foreign_keys: Vec<PgScopedForeignKey>,
    /// Incoming FKs referencing this table or any partition / inherited descendant (`pg_inherits`).
    pub incoming_foreign_keys: Vec<PgIncomingForeignKey>,
    pub triggers: Vec<TriggerInfo>,
}

/// Preflight options specific to PostgreSQL table validation (`PLAN.md` Section 3.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PgPreflightOptions {
    /// When `true`, requires secondary unique constraints to be `DEFERRABLE` (GAP-07, SPEC §11.1).
    pub allow_secondary_unique_swap: bool,
    /// When `true`, checks string-PK collation strict byte-order equivalence against peer sources.
    pub strict_string_pk_collation: bool,
    /// Non-standard partial/expression unique index names explicitly acknowledged (forbidden when swap enabled).
    pub allowed_nonstandard_unique_indexes: BTreeSet<String>,
}

/// Explicit cross-engine string primary-key collation equivalence policy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StringPkEquivalenceOptions {
    /// Explicitly permits equivalent `NO PAD` byte-order aliases within the exact byte-comparison
    /// family (for example `"C"` <-> `"C.UTF-8"` or `"POSIX"`). Never overrides incompatible
    /// semantics such as MySQL `PAD SPACE` (`utf8mb4_bin`) or case-insensitive (`*_ci` / `citext`).
    pub allow_compatible_no_pad_aliases: bool,
}

/// Sealed, unforgeable source-table schema metadata queried directly from a live connector,
/// binding the source engine driver, endpoint (`host`, `port`, live `database`), and inspected
/// table schema (primary key and column collations) so hand-crafted, cross-engine, or
/// wrong-server credentials are rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSourceTableSchema {
    driver: DbDriver,
    host: String,
    port: u16,
    database: String,
    schema: TableSchema,
}

impl VerifiedSourceTableSchema {
    /// Connects to the configured MySQL 5.5 source endpoint, verifies live `SELECT DATABASE()`
    /// matches `source_node.database` AND queries `schema_name.table_name` on the SAME checked-out
    /// MySQL connection, sealing the result with `(DbDriver::Mysql55, host, port, live_database)`.
    pub async fn inspect_mysql55(
        source_node: &NodeConfig,
        schema_name: &str,
        table_name: &str,
    ) -> SyncResult<Self> {
        if source_node.driver != DbDriver::Mysql55 {
            return Err(SyncError::ConfigurationError(format!(
                "expected mysql55 driver for source inspection, got {:?}",
                source_node.driver
            )));
        }
        let connector = crate::connectors::mysql55::MySql55Connector::new(source_node.clone())?;
        connector.connect().await?;
        let res = async {
            let (live_db, schema) = connector
                .metadata()
                .inspect_table_and_database(&source_node.database, schema_name, table_name)
                .await?;
            Self::from_queried(
                DbDriver::Mysql55,
                source_node.host.clone(),
                source_node.port,
                live_db,
                schema_name,
                table_name,
                schema,
            )
        }
        .await;
        let _ = connector.close().await;
        res
    }

    /// Queries PostgreSQL live metadata from `inspector`, verifies `SELECT current_database()`
    /// AND reads full table metadata on the SAME checked-out PostgreSQL client, sealing the result
    /// with `(DbDriver::Postgres, host, port, live_database)`.
    pub async fn inspect_postgres(
        inspector: &PgMetadataInspector,
        schema_name: &str,
        table_name: &str,
    ) -> SyncResult<Self> {
        let node = inspector.pool.node_config();
        let client = inspector.pool.get_client_with_reconnect().await?;
        let deadline = inspector.pool.query_timeout();
        let live_db: String = run_pg(
            deadline,
            "read live PostgreSQL current_database()",
            client.query_one("SELECT current_database()", &[]),
        )
        .await?
        .get(0);
        if live_db != node.database {
            return Err(SyncError::SchemaMismatch(format!(
                "live PostgreSQL current_database() {live_db:?} does not match configured database {:?}",
                node.database
            )));
        }
        let meta = inspector
            .inspect_table_detail_on_client(&client, deadline, schema_name, table_name)
            .await?;
        Self::from_queried(
            DbDriver::Postgres,
            node.host.clone(),
            node.port,
            live_db,
            schema_name,
            table_name,
            meta.schema,
        )
    }

    fn from_queried(
        driver: DbDriver,
        host: String,
        port: u16,
        database: String,
        expected_schema: &str,
        expected_table: &str,
        schema: TableSchema,
    ) -> SyncResult<Self> {
        if host.trim().is_empty() || port == 0 || database.trim().is_empty() {
            return Err(SyncError::ConfigurationError(
                "queried source schema requires non-empty host, port, and database".into(),
            ));
        }
        if schema.schema_name != expected_schema || schema.table_name != expected_table {
            return Err(SyncError::SchemaMismatch(format!(
                "queried source table {}.{} does not match requested {expected_schema}.{expected_table}",
                schema.schema_name, schema.table_name
            )));
        }
        validate_driver_storage_engine(&driver, &schema)?;
        Ok(Self {
            driver,
            host,
            port,
            database,
            schema,
        })
    }

    #[cfg(test)]
    pub(crate) fn for_test(
        driver: DbDriver,
        host: impl Into<String>,
        port: u16,
        database: impl Into<String>,
        schema: TableSchema,
    ) -> Self {
        Self {
            driver,
            host: host.into(),
            port,
            database: database.into(),
            schema,
        }
    }

    pub fn driver(&self) -> &DbDriver {
        &self.driver
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn database(&self) -> &str {
        &self.database
    }

    pub fn schema(&self) -> &TableSchema {
        &self.schema
    }
}

/// Metadata inspector for PostgreSQL 18.7 endpoints.
#[derive(Clone)]
pub struct PgMetadataInspector {
    pool: PgPoolManager,
}

impl PgMetadataInspector {
    pub fn new(pool: PgPoolManager) -> Self {
        Self { pool }
    }

    /// Inspects full table, column, collation, constraint, incoming/outgoing FK, and trigger state.
    pub async fn inspect_table_detail(
        &self,
        schema_name: &str,
        table_name: &str,
    ) -> SyncResult<PgTableMetadata> {
        let client = self.pool.get_client_with_reconnect().await?;
        let deadline = self.pool.query_timeout();
        self.inspect_table_detail_on_client(&client, deadline, schema_name, table_name)
            .await
    }

    async fn inspect_table_detail_on_client(
        &self,
        client: &tokio_postgres::Client,
        deadline: std::time::Duration,
        schema_name: &str,
        table_name: &str,
    ) -> SyncResult<PgTableMetadata> {
        let rel_row = run_pg(
            deadline,
            "inspect PostgreSQL relation",
            client.query_opt(
                "SELECT c.oid, c.relkind::text, pg_get_userbyid(c.relowner)
                 FROM pg_class c
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE n.nspname = $1 AND c.relname = $2",
                &[&schema_name, &table_name],
            ),
        )
        .await?;

        let Some(rel_row) = rel_row else {
            return Err(SyncError::SchemaMismatch(format!(
                "PostgreSQL table {schema_name}.{table_name} does not exist or is not visible"
            )));
        };
        let oid: u32 = rel_row.get(0);
        let relkind: String = rel_row.get(1);
        let owner: String = rel_row.get(2);
        if relkind != "r" && relkind != "p" {
            return Err(SyncError::SchemaMismatch(format!(
                "PostgreSQL object {schema_name}.{table_name} has unsupported relkind {relkind:?}"
            )));
        }

        let col_rows = run_pg(
            deadline,
            "inspect PostgreSQL columns",
            client.query(
                "SELECT
                    a.attname,
                    format_type(a.atttypid, NULL) AS data_type,
                    t.typname,
                    NOT a.attnotnull AS is_nullable,
                    information_schema._pg_char_max_length(a.atttypid, a.atttypmod)::bigint AS max_length,
                    information_schema._pg_numeric_precision(a.atttypid, a.atttypmod)::int4 AS numeric_precision,
                    information_schema._pg_numeric_scale(a.atttypid, a.atttypmod)::int4 AS numeric_scale,
                    CASE
                        WHEN a.attcollation = 0 THEN NULL
                        WHEN col.collname = 'default' THEN (SELECT datcollate FROM pg_database WHERE datname = current_database())
                        ELSE col.collname
                    END AS effective_collation,
                    col.collname AS raw_collation_name,
                    col.collprovider::text AS collation_provider,
                    COALESCE(col.collisdeterministic, true) AS collation_deterministic,
                    a.attidentity::text,
                    a.attgenerated::text,
                    pg_get_expr(ad.adbin, ad.adrelid) AS default_expr,
                    EXISTS (
                        SELECT 1
                        FROM pg_depend d
                        JOIN pg_class seq ON seq.oid = d.objid AND seq.relkind = 'S'
                        WHERE d.refclassid = 'pg_class'::regclass
                          AND d.refobjid = c.oid
                          AND d.refobjsubid = a.attnum
                    ) AS has_owned_sequence
                 FROM pg_attribute a
                 JOIN pg_class c ON c.oid = a.attrelid
                 JOIN pg_type t ON t.oid = a.atttypid
                 LEFT JOIN pg_collation col ON col.oid = a.attcollation
                 LEFT JOIN pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum
                 WHERE c.oid = $1
                   AND a.attnum > 0
                   AND NOT a.attisdropped
                 ORDER BY a.attnum",
                &[&oid],
            ),
        )
        .await?;

        if col_rows.is_empty() {
            return Err(SyncError::SchemaMismatch(format!(
                "PostgreSQL table {schema_name}.{table_name} has no columns"
            )));
        }

        let mut columns = Vec::with_capacity(col_rows.len());
        let mut column_details = Vec::with_capacity(col_rows.len());
        for row in col_rows {
            let name: String = row.get(0);
            let data_type: String = row.get(1);
            let udt_name: String = row.get(2);
            let nullable: bool = row.get(3);
            let max_length_i64: Option<i64> = row.get(4);
            let precision_i32: Option<i32> = row.get(5);
            let scale: Option<i32> = row.get(6);
            let effective_collation: Option<String> = row.get(7);
            let raw_collation: Option<String> = row.get(8);
            let collation_provider: Option<String> = row.get(9);
            let collation_deterministic: bool = row.get(10);
            let attidentity: String = row.get(11);
            let attgenerated: String = row.get(12);
            let default_expression: Option<String> = row.get(13);
            let has_owned_sequence: bool = row.get(14);

            let max_length = max_length_i64.and_then(|v| u64::try_from(v).ok());
            let precision = precision_i32.and_then(|v| u32::try_from(v).ok());

            let col = ColumnSchema {
                name,
                data_type,
                nullable,
                unsigned: false,
                max_length,
                precision,
                scale,
                character_set: effective_collation.as_ref().map(|_| "UTF8".to_owned()),
                collation: effective_collation.clone(),
                default_expression,
            };
            column_details.push(PgColumnDetail {
                column: col.clone(),
                udt_name,
                raw_collation,
                effective_collation,
                collation_provider,
                collation_deterministic,
                is_identity: !attidentity.is_empty() && attidentity != " ",
                is_generated: !attgenerated.is_empty() && attgenerated != " ",
                has_owned_sequence,
            });
            columns.push(col);
        }

        // Primary key & constraint-backed unique constraints across root + leaf partitions/children.
        let constraint_rows = run_pg(
            deadline,
            "inspect PostgreSQL PK and unique constraints across inheritance tree",
            client.query(
                "WITH RECURSIVE inh_desc(oid) AS (
                    SELECT $1::oid
                    UNION
                    SELECT i.inhrelid
                    FROM pg_inherits i
                    JOIN inh_desc d ON d.oid = i.inhparent
                 )
                 SELECT
                    rn.nspname AS rel_schema,
                    rc.relname AS rel_table,
                    con.conname,
                    con.contype::text,
                    con.condeferrable,
                    con.condeferred,
                    a.attname,
                    k.ord::int4,
                    (con.conrelid = $1) AS is_root_table
                 FROM pg_constraint con
                 JOIN pg_class rc ON rc.oid = con.conrelid
                 JOIN pg_namespace rn ON rn.oid = rc.relnamespace
                 CROSS JOIN LATERAL UNNEST(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                 JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum
                 WHERE (
                     (con.conrelid = $1 AND con.contype IN ('p', 'u'))
                     OR (
                         con.conrelid IN (SELECT oid FROM inh_desc WHERE oid <> $1)
                         AND con.contype = 'u'
                         AND con.conparentid = 0
                     )
                 )
                 ORDER BY (con.conrelid = $1) DESC, con.contype, rn.nspname, rc.relname, con.conname, k.ord",
                &[&oid],
            ),
        )
        .await?;

        let mut pk_constraint_name: Option<String> = None;
        let mut pk_deferrable = false;
        let mut pk_initially_deferred = false;
        let mut primary_key = Vec::new();
        let mut unique_map: BTreeMap<(String, String, String), PgUniqueConstraintDetail> =
            BTreeMap::new();

        for row in constraint_rows {
            let rel_schema: String = row.get(0);
            let rel_table: String = row.get(1);
            let conname: String = row.get(2);
            let contype: String = row.get(3);
            let deferrable: bool = row.get(4);
            let initially_deferred: bool = row.get(5);
            let colname: String = row.get(6);
            let is_root: bool = row.get(8);
            if contype == "p" && is_root {
                pk_constraint_name = Some(conname);
                pk_deferrable = deferrable;
                pk_initially_deferred = initially_deferred;
                primary_key.push(colname);
            } else {
                let key = (rel_schema.clone(), rel_table.clone(), conname.clone());
                let entry = unique_map
                    .entry(key)
                    .or_insert_with(|| PgUniqueConstraintDetail {
                        relation_schema: rel_schema,
                        relation_table: rel_table,
                        name: conname,
                        columns: Vec::new(),
                        deferrable,
                        initially_deferred,
                        is_constraint_backed: true,
                        is_partial: false,
                        is_expression: false,
                        predicate: None,
                        expression: None,
                    });
                entry.columns.push(colname);
            }
        }

        // Capture ALL standalone UNIQUE indexes (standard, partial `WHERE`, expression, AND
        // foreign-key-backing indexes where `con.contype = 'f'`) across root + leaf partitions.
        // Deduplicate a child partition index ONLY when its parent index's table is ALSO within
        // `inh_desc`; when inspecting a leaf partition directly, parent-attached partition indexes
        // MUST still be reported (because `parent_idx.indrelid` is outside `inh_desc`).
        let idx_rows = run_pg(
            deadline,
            "inspect PostgreSQL unique indexes across inheritance tree",
            client.query(
                "WITH RECURSIVE inh_desc(oid) AS (
                    SELECT $1::oid
                    UNION
                    SELECT i.inhrelid
                    FROM pg_inherits i
                    JOIN inh_desc d ON d.oid = i.inhparent
                 )
                 SELECT
                    rn.nspname AS rel_schema,
                    rc.relname AS rel_table,
                    ic.relname AS index_name,
                    COALESCE(a.attname, '<expr>') AS col_name,
                    (i.indpred IS NOT NULL) AS is_partial,
                    (i.indexprs IS NOT NULL) AS is_expression,
                    pg_get_expr(i.indpred, i.indrelid) AS predicate,
                    pg_get_expr(i.indexprs, i.indrelid) AS expression,
                    k.ord::int4
                 FROM pg_index i
                 JOIN pg_class rc ON rc.oid = i.indrelid
                 JOIN pg_namespace rn ON rn.oid = rc.relnamespace
                 JOIN pg_class ic ON ic.oid = i.indexrelid
                 CROSS JOIN LATERAL UNNEST(i.indkey) WITH ORDINALITY AS k(attnum, ord)
                 LEFT JOIN pg_attribute a
                   ON a.attrelid = i.indrelid
                  AND a.attnum = k.attnum
                  AND k.attnum > 0
                 WHERE i.indrelid IN (SELECT oid FROM inh_desc)
                   AND i.indisunique
                   AND NOT i.indisprimary
                   AND NOT EXISTS (
                       SELECT 1 FROM pg_constraint con
                       WHERE con.conindid = i.indexrelid
                         AND con.contype IN ('p', 'u')
                   )
                   AND NOT EXISTS (
                       SELECT 1
                       FROM pg_inherits pi
                       JOIN pg_index parent_idx ON parent_idx.indexrelid = pi.inhparent
                       WHERE pi.inhrelid = i.indexrelid
                         AND parent_idx.indrelid IN (SELECT oid FROM inh_desc)
                   )
                   AND k.ord <= i.indnkeyatts
                 ORDER BY (i.indrelid = $1) DESC, rn.nspname, rc.relname, ic.relname, k.ord",
                &[&oid],
            ),
        )
        .await?;

        for row in idx_rows {
            let rel_schema: String = row.get(0);
            let rel_table: String = row.get(1);
            let index_name: String = row.get(2);
            let colname: String = row.get(3);
            let is_partial: bool = row.get(4);
            let is_expression: bool = row.get(5);
            let predicate: Option<String> = row.get(6);
            let expression: Option<String> = row.get(7);
            let key = (rel_schema.clone(), rel_table.clone(), index_name.clone());
            let entry = unique_map
                .entry(key)
                .or_insert_with(|| PgUniqueConstraintDetail {
                    relation_schema: rel_schema,
                    relation_table: rel_table,
                    name: index_name,
                    columns: Vec::new(),
                    deferrable: false,
                    initially_deferred: false,
                    is_constraint_backed: false,
                    is_partial,
                    is_expression,
                    predicate,
                    expression,
                });
            entry.columns.push(colname);
        }

        let unique_details: Vec<PgUniqueConstraintDetail> = unique_map.into_values().collect();
        let unique_constraints: Vec<UniqueConstraint> = unique_details
            .iter()
            .map(|u| UniqueConstraint {
                name: u.name.clone(),
                columns: u.columns.clone(),
                deferrable: u.deferrable,
            })
            .collect();

        // Outgoing foreign keys across this relation and all recursive pg_inherits descendants/ancestors.
        let outgoing_fk_rows = run_pg(
            deadline,
            "inspect PostgreSQL outgoing foreign keys across inheritance tree",
            client.query(
                "WITH RECURSIVE inh_desc(oid) AS (
                    SELECT $1::oid
                    UNION
                    SELECT i.inhrelid
                    FROM pg_inherits i
                    JOIN inh_desc d ON d.oid = i.inhparent
                 ),
                 inh_anc(oid) AS (
                    SELECT $1::oid
                    UNION
                    SELECT i.inhparent
                    FROM pg_inherits i
                    JOIN inh_anc a ON a.oid = i.inhrelid
                 ),
                 inh_family(oid) AS (
                    SELECT oid FROM inh_desc
                    UNION
                    SELECT oid FROM inh_anc
                 )
                 SELECT
                    ln.nspname AS child_schema,
                    lc.relname AS child_table,
                    con.conname,
                    rn.nspname AS ref_schema,
                    rc.relname AS ref_table,
                    la.attname AS local_col,
                    ra.attname AS ref_col,
                    con.confupdtype::text,
                    con.confdeltype::text,
                    con.condeferrable,
                    con.condeferred,
                    (con.conrelid = $1) AS is_root_table
                 FROM pg_constraint con
                 JOIN pg_class lc ON lc.oid = con.conrelid
                 JOIN pg_namespace ln ON ln.oid = lc.relnamespace
                 JOIN pg_class rc ON rc.oid = con.confrelid
                 JOIN pg_namespace rn ON rn.oid = rc.relnamespace
                 CROSS JOIN LATERAL UNNEST(con.conkey, con.confkey) WITH ORDINALITY AS k(lnum, rnum, ord)
                 JOIN pg_attribute la ON la.attrelid = con.conrelid AND la.attnum = k.lnum
                 JOIN pg_attribute ra ON ra.attrelid = con.confrelid AND ra.attnum = k.rnum
                 WHERE con.conrelid IN (SELECT oid FROM inh_family)
                   AND con.contype = 'f'
                 ORDER BY (con.conrelid = $1) DESC, ln.nspname, lc.relname, con.conname, k.ord",
                &[&oid],
            ),
        )
        .await?;

        let mut root_outgoing_fks: BTreeMap<String, ForeignKeySchema> = BTreeMap::new();
        let mut inheritance_outgoing_fks: BTreeMap<(String, String, String), PgScopedForeignKey> =
            BTreeMap::new();
        for row in outgoing_fk_rows {
            let child_schema: String = row.get(0);
            let child_table: String = row.get(1);
            let name: String = row.get(2);
            let ref_schema: String = row.get(3);
            let ref_table: String = row.get(4);
            let local_col: String = row.get(5);
            let ref_col: String = row.get(6);
            let on_update = parse_pg_fk_action(row.get::<_, String>(7).as_str())?;
            let on_delete = parse_pg_fk_action(row.get::<_, String>(8).as_str())?;
            let deferrable: bool = row.get(9);
            let initially_deferred: bool = row.get(10);
            let is_root: bool = row.get(11);
            if is_root {
                let entry =
                    root_outgoing_fks
                        .entry(name.clone())
                        .or_insert_with(|| ForeignKeySchema {
                            name: name.clone(),
                            columns: Vec::new(),
                            referenced_schema: ref_schema.clone(),
                            referenced_table: ref_table.clone(),
                            referenced_columns: Vec::new(),
                            on_update,
                            on_delete,
                            deferrable,
                            initially_deferred,
                        });
                entry.columns.push(local_col.clone());
                entry.referenced_columns.push(ref_col.clone());
            } else {
                let key = (child_schema.clone(), child_table.clone(), name.clone());
                let entry =
                    inheritance_outgoing_fks
                        .entry(key)
                        .or_insert_with(|| PgScopedForeignKey {
                            child_schema,
                            child_table,
                            fk: ForeignKeySchema {
                                name,
                                columns: Vec::new(),
                                referenced_schema: ref_schema,
                                referenced_table: ref_table,
                                referenced_columns: Vec::new(),
                                on_update,
                                on_delete,
                                deferrable,
                                initially_deferred,
                            },
                        });
                entry.fk.columns.push(local_col);
                entry.fk.referenced_columns.push(ref_col);
            }
        }

        // Incoming foreign keys referencing this table OR any recursive pg_inherits partition/child/ancestor.
        let incoming_fk_rows = run_pg(
            deadline,
            "inspect PostgreSQL incoming foreign keys across inheritance tree",
            client.query(
                "WITH RECURSIVE inh_desc(oid) AS (
                    SELECT $1::oid
                    UNION
                    SELECT i.inhrelid
                    FROM pg_inherits i
                    JOIN inh_desc d ON d.oid = i.inhparent
                 ),
                 inh_anc(oid) AS (
                    SELECT $1::oid
                    UNION
                    SELECT i.inhparent
                    FROM pg_inherits i
                    JOIN inh_anc a ON a.oid = i.inhrelid
                 ),
                 inh_family(oid) AS (
                    SELECT oid FROM inh_desc
                    UNION
                    SELECT oid FROM inh_anc
                 )
                 SELECT
                    ln.nspname AS child_schema,
                    lc.relname AS child_table,
                    con.conname,
                    la.attname AS child_col,
                    rn.nspname AS ref_schema,
                    rc.relname AS ref_table,
                    ra.attname AS parent_col,
                    con.confupdtype::text,
                    con.confdeltype::text,
                    con.condeferrable,
                    con.condeferred
                 FROM pg_constraint con
                 JOIN pg_class lc ON lc.oid = con.conrelid
                 JOIN pg_namespace ln ON ln.oid = lc.relnamespace
                 JOIN pg_class rc ON rc.oid = con.confrelid
                 JOIN pg_namespace rn ON rn.oid = rc.relnamespace
                 CROSS JOIN LATERAL UNNEST(con.conkey, con.confkey) WITH ORDINALITY AS k(lnum, rnum, ord)
                 JOIN pg_attribute la ON la.attrelid = con.conrelid AND la.attnum = k.lnum
                 JOIN pg_attribute ra ON ra.attrelid = con.confrelid AND ra.attnum = k.rnum
                 WHERE con.confrelid IN (SELECT oid FROM inh_family)
                   AND con.contype = 'f'
                 ORDER BY ln.nspname, lc.relname, rn.nspname, rc.relname, con.conname, k.ord",
                &[&oid],
            ),
        )
        .await?;

        let mut incoming_fks: BTreeMap<
            (String, String, String, String, String),
            PgIncomingForeignKey,
        > = BTreeMap::new();
        for row in incoming_fk_rows {
            let child_schema: String = row.get(0);
            let child_table: String = row.get(1);
            let name: String = row.get(2);
            let child_col: String = row.get(3);
            let ref_schema: String = row.get(4);
            let ref_table: String = row.get(5);
            let parent_col: String = row.get(6);
            let on_update = parse_pg_fk_action(row.get::<_, String>(7).as_str())?;
            let on_delete = parse_pg_fk_action(row.get::<_, String>(8).as_str())?;
            let deferrable: bool = row.get(9);
            let initially_deferred: bool = row.get(10);
            let key = (
                child_schema.clone(),
                child_table.clone(),
                ref_schema.clone(),
                ref_table.clone(),
                name.clone(),
            );
            let entry = incoming_fks
                .entry(key)
                .or_insert_with(|| PgIncomingForeignKey {
                    schema_name: child_schema,
                    table_name: child_table,
                    constraint_name: name,
                    columns: Vec::new(),
                    referenced_schema: ref_schema,
                    referenced_table: ref_table,
                    referenced_columns: Vec::new(),
                    on_update,
                    on_delete,
                    deferrable,
                    initially_deferred,
                });
            entry.columns.push(child_col);
            entry.referenced_columns.push(parent_col);
        }

        let triggers = self
            .inspect_triggers_on_oid(client, schema_name, table_name, oid)
            .await?;

        let table_schema = TableSchema {
            schema_name: schema_name.to_owned(),
            table_name: table_name.to_owned(),
            storage_engine: Some("postgresql".into()),
            columns,
            primary_key,
            unique_constraints,
            foreign_keys: root_outgoing_fks.into_values().collect(),
        };

        Ok(PgTableMetadata {
            oid,
            relkind,
            owner,
            schema: table_schema,
            column_details,
            pk_constraint_name,
            pk_deferrable,
            pk_initially_deferred,
            unique_details,
            inheritance_outgoing_foreign_keys: inheritance_outgoing_fks.into_values().collect(),
            incoming_foreign_keys: incoming_fks.into_values().collect(),
            triggers,
        })
    }

    /// Inspects table metadata and runs all §3.1 preflight rules (PK, non-deferrable PK,
    /// FK actions on both directions + partitions/inheritance children, string PK collation equivalence,
    /// and GAP-07 deferrable + partial/expression unique checks).
    pub async fn preflight_table(
        &self,
        schema_name: &str,
        table_name: &str,
        options: PgPreflightOptions,
    ) -> SyncResult<PgTableMetadata> {
        let meta = self.inspect_table_detail(schema_name, table_name).await?;
        validate_pg_table_preflight(&meta, &options)?;
        Ok(meta)
    }

    /// Preflights a PostgreSQL table against a loaded `SyncConfig` (validates PG constraints +
    /// requires peer metadata verification when string PKs exist, failing closed when missing).
    pub async fn preflight_table_for_config(
        &self,
        config: &SyncConfig,
        schema_name: &str,
        table_name: &str,
        allow_secondary_unique_swap: bool,
    ) -> SyncResult<PgTableMetadata> {
        self.preflight_table_for_config_with_sources(
            config,
            schema_name,
            table_name,
            allow_secondary_unique_swap,
            None,
            StringPkEquivalenceOptions::default(),
        )
        .await
    }

    /// Preflights one configured table against real sealed peer schemas queried via
    /// [`VerifiedSourceTableSchema`] keyed strictly by `(peer_schema, peer_table)`.
    /// Rejects hand-crafted/unverified schemas, mismatched peer drivers, disabled/excluded tables,
    /// and any config PK mapping that deviates from actual endpoint primary keys.
    pub async fn preflight_table_for_config_with_sources(
        &self,
        config: &SyncConfig,
        schema_name: &str,
        table_name: &str,
        allow_secondary_unique_swap: bool,
        source_schemas: Option<&BTreeMap<(String, String), VerifiedSourceTableSchema>>,
        equivalence_options: StringPkEquivalenceOptions,
    ) -> SyncResult<PgTableMetadata> {
        let (pg_node_id, _pg_node_cfg) = config.pg_node().ok_or_else(|| {
            SyncError::ConfigurationError("SyncConfig does not declare a PostgreSQL node".into())
        })?;
        let matched = config.tables.iter().find(|(logical_name, _)| {
            config.physical_table_for_node(logical_name, pg_node_id)
                == Some((schema_name.to_owned(), table_name.to_owned()))
        });
        let Some((logical_name, table_cfg)) = matched else {
            let meta = self.inspect_table_detail(schema_name, table_name).await?;
            let options = PgPreflightOptions {
                allow_secondary_unique_swap,
                strict_string_pk_collation: matches!(
                    config.type_policy.charset_policy,
                    crate::config::CharsetPolicy::Strict
                ),
                allowed_nonstandard_unique_indexes: BTreeSet::new(),
            };
            validate_pg_table_preflight(&meta, &options)?;
            if table_has_pg_string_pk(&meta) || source_schemas.is_some() {
                return Err(SyncError::SchemaMismatch(format!(
                    "PostgreSQL table {schema_name}.{table_name} has no matching table mapping in SyncConfig; cannot verify primary keys and cross-engine collation"
                )));
            }
            return Ok(meta);
        };

        let shape = config.table_sync_shape(logical_name);
        if !shape.is_enabled() {
            return Err(SyncError::ConfigurationError(format!(
                "PostgreSQL table {schema_name}.{table_name} (logical {logical_name:?}) is disabled or excluded from all enabled links"
            )));
        }
        let meta = self.inspect_table_detail(schema_name, table_name).await?;
        let options = PgPreflightOptions {
            allow_secondary_unique_swap,
            strict_string_pk_collation: shape.is_bidirectional()
                || matches!(
                    config.type_policy.charset_policy,
                    crate::config::CharsetPolicy::Strict
                ),
            allowed_nonstandard_unique_indexes: BTreeSet::new(),
        };
        validate_pg_table_preflight(&meta, &options)?;

        let (peer_node_id, peer_node_cfg) = resolve_peer_node_for_table(config, pg_node_id, &shape)?;
        let (peer_schema, peer_table) = config
            .physical_table_for_node(logical_name, peer_node_id)
            .ok_or_else(|| {
                SyncError::ConfigurationError(format!(
                    "cannot resolve peer physical table for logical table {logical_name:?} on node {peer_node_id:?}"
                ))
            })?;
        validate_configured_table_string_pks(
            Some(peer_node_cfg),
            &peer_schema,
            &peer_table,
            table_cfg,
            &meta,
            source_schemas,
            equivalence_options,
        )?;
        Ok(meta)
    }

    /// Runs startup preflight across all tables in the active links' effective sets (`SPEC.md`
    /// §12.1 #6), enforcing exact PK alignment, cross-engine string PK equivalence strictly
    /// against live-queried [`VerifiedSourceTableSchema`], and live-DB FK closure
    /// (`SPEC.md` §2.4 #7, §12.1 #3, §20 D-4) on every enabled inbound PG link.
    /// Excluded or globally disabled tables are skipped from structural/type preflight.
    pub async fn preflight_config(
        &self,
        config: &SyncConfig,
        source_schemas: Option<&BTreeMap<(String, String), VerifiedSourceTableSchema>>,
        table_options: &PgPreflightOptions,
        equivalence_options: StringPkEquivalenceOptions,
    ) -> SyncResult<BTreeMap<String, PgTableMetadata>> {
        let (pg_node_id, _pg_node_cfg) = config.pg_node().ok_or_else(|| {
            SyncError::ConfigurationError("SyncConfig does not declare a PostgreSQL node".into())
        })?;
        if let Some(audit_id) = config.audit_node_id() {
            let audit_is_pg = config
                .nodes
                .get(audit_id)
                .is_some_and(|n| n.driver == DbDriver::Postgres);
            if !audit_is_pg || audit_id != pg_node_id {
                return Err(SyncError::ConfigurationError(format!(
                    "V1 audit_node {audit_id:?} must reference PostgreSQL node {pg_node_id:?}"
                )));
            }
        }

        let enabled_pg_links: Vec<(&str, &crate::config::LinkConfig)> = config
            .enabled_links()
            .into_iter()
            .filter(|(_, link)| link.source_node == pg_node_id || link.target_node == pg_node_id)
            .collect();
        if enabled_pg_links.is_empty() {
            return Err(SyncError::ConfigurationError(format!(
                "no enabled links reference PostgreSQL node {pg_node_id:?}"
            )));
        }

        let mut effective_logical = BTreeSet::new();
        for (link_id, _) in &enabled_pg_links {
            for logical in config.effective_tables_for_link(link_id) {
                effective_logical.insert(logical);
            }
        }
        if effective_logical.is_empty() {
            return Err(SyncError::ConfigurationError(format!(
                "enabled links for PostgreSQL node {pg_node_id:?} have an empty effective table set"
            )));
        }

        let mut results = BTreeMap::new();
        for logical_key in &effective_logical {
            let table_cfg = config.tables.get(logical_key).ok_or_else(|| {
                SyncError::ConfigurationError(format!(
                    "effective table {logical_key:?} missing from [tables]"
                ))
            })?;
            let (schema_name, pg_table) = config
                .physical_table_for_node(logical_key, pg_node_id)
                .ok_or_else(|| {
                    SyncError::ConfigurationError(format!(
                        "cannot resolve PG physical table for {logical_key:?}"
                    ))
                })?;
            let meta = self.inspect_table_detail(&schema_name, &pg_table).await?;
            validate_pg_table_preflight(&meta, table_options)?;

            let shape = config.table_sync_shape(logical_key);
            let (peer_node_id, peer_node_cfg) =
                resolve_peer_node_for_table(config, pg_node_id, &shape)?;
            let (peer_schema, peer_table) = config
                .physical_table_for_node(logical_key, peer_node_id)
                .ok_or_else(|| {
                    SyncError::ConfigurationError(format!(
                        "cannot resolve peer physical table for {logical_key:?} on {peer_node_id:?}"
                    ))
                })?;
            validate_configured_table_string_pks(
                Some(peer_node_cfg),
                &peer_schema,
                &peer_table,
                table_cfg,
                &meta,
                source_schemas,
                equivalence_options,
            )?;
            results.insert(logical_key.clone(), meta);
        }

        for (link_id, link) in &enabled_pg_links {
            if link.target_node == pg_node_id {
                validate_pg_link_fk_closure(config, link_id, &results)?;
            }
        }
        Ok(results)
    }

    /// Runs live-DB foreign-key closure validation on `link_id` (`SPEC.md` §2.4 #7, §12.1 #3, §20 D-4).
    /// Inspects real PostgreSQL foreign keys for every effective table on `link_id` and rejects if
    /// any effective child table references a parent table that is excluded, disabled, or undeclared.
    pub async fn check_link_fk_closure(
        &self,
        config: &SyncConfig,
        link_id: &str,
    ) -> SyncResult<()> {
        let link = config.links.get(link_id).ok_or_else(|| {
            SyncError::ConfigurationError(format!("unknown link {link_id:?} in SyncConfig"))
        })?;
        if !link.enabled {
            return Ok(());
        }
        let (pg_node_id, _) = config.pg_node().ok_or_else(|| {
            SyncError::ConfigurationError("SyncConfig does not declare a PostgreSQL node".into())
        })?;
        if link.target_node != pg_node_id {
            return Err(SyncError::ConfigurationError(format!(
                "check_link_fk_closure called for link {link_id:?} whose target {:?} is not PostgreSQL node {pg_node_id:?}",
                link.target_node
            )));
        }
        let effective = config.effective_tables_for_link(link_id);
        if effective.is_empty() {
            return Err(SyncError::ConfigurationError(format!(
                "enabled link {link_id:?} has an empty effective table set"
            )));
        }
        let mut inspected = BTreeMap::new();
        for logical in effective {
            let (pg_schema, pg_table) = config
                .physical_table_for_node(&logical, pg_node_id)
                .ok_or_else(|| {
                    SyncError::ConfigurationError(format!(
                        "cannot resolve PG physical table for {logical:?} on link {link_id:?}"
                    ))
                })?;
            let meta = self.inspect_table_detail(&pg_schema, &pg_table).await?;
            inspected.insert(logical, meta);
        }
        validate_pg_link_fk_closure(config, link_id, &inspected)
    }

    /// Checks runtime and/or installation privileges on the target schema and business tables.
    pub async fn check_permissions(
        &self,
        managed_schema: &str,
        business_schema: &str,
        business_tables: &[&str],
        require_ddl_on_managed_schema: bool,
    ) -> SyncResult<()> {
        let client = self.pool.get_client_with_reconnect().await?;
        let deadline = self.pool.query_timeout();

        let schema_priv = run_pg(
            deadline,
            "check PostgreSQL schema privileges",
            client.query_one(
                "SELECT
                    pg_catalog.has_schema_privilege(current_user, $1, 'USAGE'),
                    pg_catalog.has_schema_privilege(current_user, $1, 'CREATE')",
                &[&managed_schema],
            ),
        )
        .await?;
        let has_usage: bool = schema_priv.get(0);
        let has_create: bool = schema_priv.get(1);
        if !has_usage || (require_ddl_on_managed_schema && !has_create) {
            return Err(SyncError::AuthenticationError(format!(
                "PostgreSQL role lacks required privileges on schema {managed_schema} (USAGE={has_usage}, CREATE={has_create})"
            )));
        }

        for table in business_tables {
            let qualified = format!(
                "{}.{}",
                super::schema::quote_pg_identifier(business_schema)?,
                super::schema::quote_pg_identifier(table)?
            );
            let tbl_priv = run_pg(
                deadline,
                "check PostgreSQL table privileges",
                client.query_one(
                    "SELECT
                        pg_catalog.has_table_privilege(current_user, $1, 'SELECT'),
                        pg_catalog.has_table_privilege(current_user, $1, 'INSERT'),
                        pg_catalog.has_table_privilege(current_user, $1, 'UPDATE'),
                        pg_catalog.has_table_privilege(current_user, $1, 'DELETE')",
                    &[&qualified],
                ),
            )
            .await?;
            let can_rw = tbl_priv.get::<_, bool>(0)
                && tbl_priv.get::<_, bool>(1)
                && tbl_priv.get::<_, bool>(2)
                && tbl_priv.get::<_, bool>(3);
            if !can_rw {
                return Err(SyncError::AuthenticationError(format!(
                    "PostgreSQL role lacks SELECT/INSERT/UPDATE/DELETE privileges on {business_schema}.{table}"
                )));
            }
        }
        Ok(())
    }

    async fn inspect_triggers_on_oid(
        &self,
        client: &tokio_postgres::Client,
        schema_name: &str,
        table_name: &str,
        oid: u32,
    ) -> SyncResult<Vec<TriggerInfo>> {
        let deadline = self.pool.query_timeout();
        let rows = run_pg(
            deadline,
            "inspect PostgreSQL table triggers",
            client.query(
                "SELECT
                    n.nspname AS trigger_schema,
                    t.tgname AS trigger_name,
                    n.nspname AS table_schema,
                    c.relname AS table_name,
                    t.tgtype::int4,
                    pn.nspname AS function_schema,
                    p.proname AS function_name,
                    pg_get_triggerdef(t.oid, true) AS trigger_def,
                    CASE
                        WHEN l.lanname IN ('sql', 'plpgsql') THEN pg_get_functiondef(p.oid)
                        ELSE pg_get_triggerdef(t.oid, true)
                    END AS body_def,
                    pg_get_userbyid(p.proowner) AS definer
                 FROM pg_trigger t
                 JOIN pg_class c ON c.oid = t.tgrelid
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 JOIN pg_proc p ON p.oid = t.tgfoid
                 JOIN pg_namespace pn ON pn.oid = p.pronamespace
                 JOIN pg_language l ON l.oid = p.prolang
                 WHERE c.oid = $1
                   AND NOT t.tgisinternal
                 ORDER BY t.tgname",
                &[&oid],
            ),
        )
        .await?;

        let mut triggers = Vec::with_capacity(rows.len());
        for row in rows {
            let trigger_schema: String = row.get(0);
            let name: String = row.get(1);
            let table_schema_db: String = row.get(2);
            let table_name_db: String = row.get(3);
            let tgtype: i32 = row.get(4);
            let _fn_schema: String = row.get(5);
            let _fn_name: String = row.get(6);
            let trigger_def: String = row.get(7);
            let body_def: String = row.get(8);
            let definer: String = row.get(9);

            if table_schema_db != schema_name || table_name_db != table_name {
                return Err(SyncError::SchemaMismatch(
                    "inspected PostgreSQL trigger table mismatch".into(),
                ));
            }
            let timing = decode_pg_trigger_timing(tgtype)?;
            let events = decode_pg_trigger_events(tgtype)?;
            let definition = format!("{trigger_def}\n--\n{body_def}");

            triggers.push(TriggerInfo {
                schema_name: trigger_schema,
                name,
                table_schema: table_schema_db,
                table_name: table_name_db,
                timing,
                events,
                definition,
                definer: Some(definer),
                sql_mode: None,
                character_set_client: None,
                collation_connection: None,
                database_collation: None,
            });
        }
        Ok(triggers)
    }
}

#[async_trait]
impl SchemaInspector for PgMetadataInspector {
    async fn inspect_table(&self, schema_name: &str, table_name: &str) -> SyncResult<TableSchema> {
        Ok(self
            .inspect_table_detail(schema_name, table_name)
            .await?
            .schema)
    }

    async fn inspect_triggers(
        &self,
        schema_name: &str,
        table_name: &str,
    ) -> SyncResult<Vec<TriggerInfo>> {
        let meta = self.inspect_table_detail(schema_name, table_name).await?;
        Ok(meta.triggers)
    }

    async fn schema_fingerprint(
        &self,
        schema_name: &str,
        table_name: &str,
    ) -> SyncResult<SchemaFingerprint> {
        let meta = self.inspect_table_detail(schema_name, table_name).await?;
        compute_pg_schema_fingerprint(&meta)
    }

    async fn inspect_primary_key_generation(
        &self,
        schema_name: &str,
        table_name: &str,
    ) -> SyncResult<PrimaryKeyGeneration> {
        let meta = self.inspect_table_detail(schema_name, table_name).await?;
        let pk_set: BTreeSet<&str> = meta.schema.primary_key.iter().map(String::as_str).collect();
        let generated_columns = meta
            .column_details
            .iter()
            .filter(|col| pk_set.contains(col.column.name.as_str()))
            .filter(|col| is_generated_pg_column(col))
            .map(|col| col.column.name.clone())
            .collect();
        Ok(PrimaryKeyGeneration { generated_columns })
    }
}

/// Validates pure PG schema preflight rules against inspected metadata (usable in unit tests too).
pub fn validate_pg_table_preflight(
    meta: &PgTableMetadata,
    options: &PgPreflightOptions,
) -> SyncResult<()> {
    let table = &meta.schema;
    if !(1..=MAX_PK_COMPONENTS).contains(&table.primary_key.len()) {
        return Err(SyncError::SchemaMismatch(format!(
            "PostgreSQL table {}.{} must have a primary key with 1 to {MAX_PK_COMPONENTS} columns",
            table.schema_name, table.table_name
        )));
    }
    if meta.pk_deferrable {
        return Err(SyncError::SchemaMismatch(format!(
            "PostgreSQL primary key on {}.{} cannot be DEFERRABLE (SPEC §8.2 ON CONFLICT requires immediate PK arbitration)",
            table.schema_name, table.table_name
        )));
    }

    // SPEC §7.4 & §11: reject automatic child-modifying FK actions across root, inherited/partition children, and incoming refs.
    for fk in &table.foreign_keys {
        validate_pg_fk_actions(&fk.name, fk.on_update, fk.on_delete)?;
    }
    for scoped in &meta.inheritance_outgoing_foreign_keys {
        validate_pg_fk_actions(
            &format!(
                "{}.{}.{}",
                scoped.child_schema, scoped.child_table, scoped.fk.name
            ),
            scoped.fk.on_update,
            scoped.fk.on_delete,
        )?;
    }
    for fk in &meta.incoming_foreign_keys {
        validate_pg_fk_actions(
            &format!(
                "{}.{}.{}",
                fk.schema_name, fk.table_name, fk.constraint_name
            ),
            fk.on_update,
            fk.on_delete,
        )?;
    }

    // Reject partial (`WHERE`) and expression unique indexes unless explicitly registered
    // (and unconditionally reject them under GAP-07 swap mode since PostgreSQL cannot defer them).
    for uq in &meta.unique_details {
        if (uq.is_partial || uq.is_expression)
            && (options.allow_secondary_unique_swap
                || !options
                    .allowed_nonstandard_unique_indexes
                    .contains(&uq.name))
        {
            return Err(SyncError::SchemaMismatch(format!(
                "PostgreSQL unique index {} on {}.{} is partial/expression (partial={}, expr={}); register explicitly (forbidden under GAP-07 swap mode)",
                uq.name, table.schema_name, table.table_name, uq.is_partial, uq.is_expression
            )));
        }
    }

    // GAP-07 (SPEC §11.1): secondary unique swaps require every secondary unique constraint to be DEFERRABLE.
    if options.allow_secondary_unique_swap {
        if meta.unique_details.is_empty() {
            return Err(SyncError::SchemaMismatch(format!(
                "PostgreSQL table {}.{} declared secondary unique swap without any secondary UNIQUE constraint",
                table.schema_name, table.table_name
            )));
        }
        for uq in &meta.unique_details {
            if !uq.deferrable {
                return Err(SyncError::SchemaMismatch(format!(
                    "PostgreSQL secondary unique constraint {} on {}.{} must be DEFERRABLE for GAP-07 swap support",
                    uq.name, table.schema_name, table.table_name
                )));
            }
        }
    }

    // String primary-key collation and equivalence checks.
    for pk_col in &table.primary_key {
        let detail = meta
            .column_details
            .iter()
            .find(|c| &c.column.name == pk_col)
            .ok_or_else(|| {
                SyncError::SchemaMismatch(format!(
                    "PostgreSQL primary key references missing column {pk_col}"
                ))
            })?;
        validate_string_pk_collation(detail, options.strict_string_pk_collation)?;
    }

    Ok(())
}

/// Validates PG string primary-key collation determinism and binary equivalence safety.
pub fn validate_string_pk_collation(detail: &PgColumnDetail, strict: bool) -> SyncResult<()> {
    if !is_pg_string_type(&detail.udt_name, &detail.column.data_type) {
        return Ok(());
    }
    if detail.udt_name.eq_ignore_ascii_case("citext") {
        return Err(SyncError::SchemaMismatch(format!(
            "PostgreSQL case-insensitive type citext is rejected for primary key column {}",
            detail.column.name
        )));
    }
    if detail.udt_name.eq_ignore_ascii_case("bpchar") {
        return Err(SyncError::SchemaMismatch(format!(
            "PostgreSQL blank-padded CHAR(n) type {} alters trailing-space equality for primary keys",
            detail.column.name
        )));
    }
    if !detail.collation_deterministic {
        return Err(SyncError::SchemaMismatch(format!(
            "PostgreSQL nondeterministic collation {:?} is forbidden on primary key column {}",
            detail.effective_collation, detail.column.name
        )));
    }
    let collation = detail.effective_collation.as_deref().unwrap_or("unknown");
    if strict && !is_binary_byte_order_collation(collation) {
        return Err(SyncError::SchemaMismatch(format!(
            "PostgreSQL string primary key {} uses locale collation {collation:?}; use C / POSIX / C.UTF-8 for cross-engine PK equivalence",
            detail.column.name
        )));
    }
    Ok(())
}

/// Verifies cross-engine equivalence between a mapped source string column and a PG string PK column.
///
/// Known incompatible rules (`PAD SPACE` collations such as MySQL `utf8mb4_bin` or locale collations
/// against PG `NO PAD`, and case-insensitive `*_ci`/`citext` collations against PG byte-order
/// collations) are ALWAYS rejected even if `options.allow_compatible_no_pad_aliases` is enabled.
/// Only genuinely equivalent `NO PAD` byte-order collations (`C`, `POSIX`, `C.UTF-8`, `C.utf8`,
/// `ucs_basic`) or raw binary columns are accepted.
pub fn check_string_pk_equivalence(
    source_pk: &ColumnSchema,
    pg_pk: &PgColumnDetail,
    options: StringPkEquivalenceOptions,
) -> SyncResult<()> {
    validate_string_pk_collation(pg_pk, true)?;
    if let Some(src_max) = source_pk.max_length
        && let Some(pg_max) = pg_pk.column.max_length
        && pg_max < src_max
    {
        return Err(SyncError::SchemaMismatch(format!(
            "PostgreSQL string PK column {} max_length ({pg_max}) is shorter than source ({src_max})",
            pg_pk.column.name
        )));
    }

    let is_binary_bytes = matches!(
        source_pk.data_type.to_ascii_lowercase().as_str(),
        "binary" | "varbinary" | "tinyblob" | "blob" | "mediumblob" | "longblob" | "bytea"
    ) && source_pk.collation.is_none()
        && source_pk.character_set.is_none();
    if is_binary_bytes {
        return Ok(());
    }

    let Some(src_coll) = source_pk.collation.as_deref() else {
        return Err(SyncError::SchemaMismatch(format!(
            "source string PK {} lacks explicit NO PAD collation metadata",
            source_pk.name
        )));
    };
    let lower = src_coll.to_ascii_lowercase();
    if lower.ends_with("_ci") || lower == "citext" {
        return Err(SyncError::SchemaMismatch(format!(
            "source PK {} uses case-insensitive collation {src_coll:?}, permanently incompatible with PostgreSQL byte-order collation {:?}",
            source_pk.name, pg_pk.effective_collation
        )));
    }
    if !is_binary_byte_order_collation(src_coll) {
        return Err(SyncError::SchemaMismatch(format!(
            "source PK {} uses PAD SPACE/locale collation {src_coll:?}, permanently incompatible with PostgreSQL NO PAD collation {:?}",
            source_pk.name, pg_pk.effective_collation
        )));
    }

    let pg_coll = pg_pk.effective_collation.as_deref().unwrap_or("unknown");
    if canonical_no_pad_collation(src_coll) != canonical_no_pad_collation(pg_coll)
        && !options.allow_compatible_no_pad_aliases
    {
        return Err(SyncError::SchemaMismatch(format!(
            "source PK {} NO PAD collation {src_coll:?} differs from PostgreSQL collation {pg_coll:?}; enable explicit alias opt-in if both use pure byte equality",
            source_pk.name
        )));
    }
    Ok(())
}

fn table_has_pg_string_pk(meta: &PgTableMetadata) -> bool {
    meta.schema.primary_key.iter().any(|pk_col| {
        meta.column_details.iter().any(|c| {
            &c.column.name == pk_col && is_pg_string_type(&c.udt_name, &c.column.data_type)
        })
    })
}

fn validate_driver_storage_engine(driver: &DbDriver, schema: &TableSchema) -> SyncResult<()> {
    match driver {
        DbDriver::Mysql55 => match schema.storage_engine.as_deref() {
            Some(engine) if !engine.eq_ignore_ascii_case("postgresql") => Ok(()),
            other => Err(SyncError::SchemaMismatch(format!(
                "MySQL 5.5 source table {}.{} has incompatible storage_engine {other:?}",
                schema.schema_name, schema.table_name
            ))),
        },
        DbDriver::Postgres => match schema.storage_engine.as_deref() {
            Some(engine) if engine.eq_ignore_ascii_case("postgresql") => Ok(()),
            other => Err(SyncError::SchemaMismatch(format!(
                "PostgreSQL source table {}.{} has incompatible storage_engine {other:?}",
                schema.schema_name, schema.table_name
            ))),
        },
        DbDriver::Unsupported(name) => Err(SyncError::UnsupportedOperation(format!(
            "unsupported source database driver {name:?} for {}.{}",
            schema.schema_name, schema.table_name
        ))),
    }
}

fn is_source_string_type(col: &ColumnSchema) -> bool {
    if col.collation.is_some() || col.character_set.is_some() {
        return true;
    }
    let dt = col.data_type.to_ascii_lowercase();
    let base = dt.split('(').next().unwrap_or(dt.as_str()).trim();
    matches!(
        base,
        "char"
            | "nchar"
            | "varchar"
            | "nvarchar"
            | "character"
            | "character varying"
            | "bpchar"
            | "text"
            | "tinytext"
            | "mediumtext"
            | "longtext"
            | "enum"
            | "set"
            | "citext"
    )
}

/// Validates live-DB foreign-key closure for `link_id` using inspected target PG metadata
/// (`SPEC.md` §2.4 #7, §12.1 #3, §20 D-4).
///
/// Rejects if any effective child table on `link_id` has a real PostgreSQL foreign key referencing
/// a parent `(schema, table)` that is excluded, globally disabled, or outside `link_id`'s
/// effective table set.
pub fn validate_pg_link_fk_closure(
    config: &SyncConfig,
    link_id: &str,
    inspected_tables: &BTreeMap<String, PgTableMetadata>,
) -> SyncResult<()> {
    let link = config.links.get(link_id).ok_or_else(|| {
        SyncError::ConfigurationError(format!("unknown link {link_id:?} in SyncConfig"))
    })?;
    if !link.enabled {
        return Ok(());
    }
    let (pg_node_id, _) = config.pg_node().ok_or_else(|| {
        SyncError::ConfigurationError("SyncConfig does not declare a PostgreSQL node".into())
    })?;
    if link.target_node != pg_node_id {
        return Err(SyncError::ConfigurationError(format!(
            "validate_pg_link_fk_closure target {:?} is not PostgreSQL node {pg_node_id:?}",
            link.target_node
        )));
    }
    let effective_logical = config.effective_tables_for_link(link_id);
    if effective_logical.is_empty() {
        return Err(SyncError::ConfigurationError(format!(
            "enabled link {link_id:?} has an empty effective table set"
        )));
    }

    let mut effective_physical: BTreeSet<(String, String)> = BTreeSet::new();
    for logical in &effective_logical {
        let phys = config
            .physical_table_for_node(logical, pg_node_id)
            .ok_or_else(|| {
                SyncError::ConfigurationError(format!(
                    "cannot resolve PG physical table for effective table {logical:?}"
                ))
            })?;
        effective_physical.insert(phys);
    }

    let describe_unselected = |ref_schema: &str, ref_table: &str| -> &'static str {
        let matching_logical = config.tables.iter().find(|(name, _)| {
            config.physical_table_for_node(name, pg_node_id)
                == Some((ref_schema.to_owned(), ref_table.to_owned()))
        });
        match matching_logical {
            Some((name, _)) if !config.is_table_enabled(name) => "globally disabled",
            Some(_) => "excluded/unselected on this link",
            None => "not declared in this link's effective set",
        }
    };

    for logical in &effective_logical {
        let meta = inspected_tables.get(logical).ok_or_else(|| {
            SyncError::SchemaMismatch(format!(
                "missing inspected PostgreSQL metadata for effective table {logical:?} during FK closure check"
            ))
        })?;
        for fk in &meta.schema.foreign_keys {
            let parent = (fk.referenced_schema.clone(), fk.referenced_table.clone());
            if !effective_physical.contains(&parent) {
                let reason = describe_unselected(&fk.referenced_schema, &fk.referenced_table);
                return Err(SyncError::SchemaMismatch(format!(
                    "link {link_id:?} live FK closure violation: child {}.{} (logical {logical:?}) references parent {}.{} via constraint {:?} which is {reason} (SPEC §2.4 #7, §20 D-4)",
                    meta.schema.schema_name,
                    meta.schema.table_name,
                    fk.referenced_schema,
                    fk.referenced_table,
                    fk.name
                )));
            }
        }
        for scoped in &meta.inheritance_outgoing_foreign_keys {
            let parent = (
                scoped.fk.referenced_schema.clone(),
                scoped.fk.referenced_table.clone(),
            );
            if !effective_physical.contains(&parent) {
                let reason = describe_unselected(
                    &scoped.fk.referenced_schema,
                    &scoped.fk.referenced_table,
                );
                return Err(SyncError::SchemaMismatch(format!(
                    "link {link_id:?} live FK closure violation: child {}.{} (logical {logical:?}) references parent {}.{} via constraint {:?} which is {reason} (SPEC §2.4 #7, §20 D-4)",
                    scoped.child_schema,
                    scoped.child_table,
                    scoped.fk.referenced_schema,
                    scoped.fk.referenced_table,
                    scoped.fk.name
                )));
            }
        }
    }
    Ok(())
}

fn resolve_peer_node_for_table<'a>(
    config: &'a SyncConfig,
    pg_node_id: &str,
    shape: &crate::config::TableSyncShape,
) -> SyncResult<(&'a str, &'a NodeConfig)> {
    let peer_id = match shape {
        crate::config::TableSyncShape::Bidirectional => config
            .mysql_node()
            .map(|(id, _)| id)
            .or_else(|| {
                config
                    .nodes
                    .keys()
                    .find(|id| id.as_str() != pg_node_id)
                    .map(String::as_str)
            })
            .ok_or_else(|| {
                SyncError::ConfigurationError(
                    "bidirectional table requires a peer node in SyncConfig".into(),
                )
            })?,
        crate::config::TableSyncShape::OneWay {
            source_node,
            target_node,
            ..
        } => {
            if target_node == pg_node_id {
                source_node.as_str()
            } else if source_node == pg_node_id {
                target_node.as_str()
            } else {
                return Err(SyncError::ConfigurationError(format!(
                    "one-way link ({source_node} -> {target_node}) does not include PostgreSQL node {pg_node_id:?}"
                )));
            }
        }
        crate::config::TableSyncShape::Disabled => {
            return Err(SyncError::ConfigurationError(
                "disabled table cannot be preflighted".into(),
            ));
        }
    };
    let node = config.nodes.get(peer_id).ok_or_else(|| {
        SyncError::ConfigurationError(format!("missing peer node {peer_id:?} in SyncConfig"))
    })?;
    Ok((peer_id, node))
}

fn resolve_expected_source_node<'a>(
    peer_node: Option<&'a NodeConfig>,
    expected_src_table: &str,
) -> SyncResult<&'a NodeConfig> {
    let Some(node) = peer_node else {
        return Err(SyncError::ConfigurationError(format!(
            "cannot resolve peer endpoint for table {expected_src_table:?}: missing peer node configuration"
        )));
    };
    if matches!(node.driver, DbDriver::Unsupported(_)) {
        return Err(SyncError::UnsupportedOperation(format!(
            "unsupported peer database driver {:?} for table {expected_src_table:?}",
            node.driver
        )));
    }
    Ok(node)
}

#[allow(clippy::too_many_arguments)]
fn validate_configured_table_string_pks(
    peer_node: Option<&NodeConfig>,
    expected_src_schema: &str,
    expected_src_table: &str,
    table_cfg: &TableConfig,
    pg_meta: &PgTableMetadata,
    source_schemas: Option<&BTreeMap<(String, String), VerifiedSourceTableSchema>>,
    equivalence_options: StringPkEquivalenceOptions,
) -> SyncResult<()> {
    let expected_src_node = resolve_expected_source_node(peer_node, expected_src_table)?;
    let expected_src_driver = &expected_src_node.driver;
    let qualified_pg_tbl = format!(
        "{}.{}",
        pg_meta.schema.schema_name, pg_meta.schema.table_name
    );
    let qualified_src_tbl = format!("{expected_src_schema}.{expected_src_table}");

    // Step 1: Verify the configured PK mapping matches the ACTUAL PostgreSQL primary key
    // in exact column set and order so remapping to non-string columns can NEVER bypass checks.
    let mapped_cfg_pks = table_cfg.mapped_primary_key();
    if mapped_cfg_pks != pg_meta.schema.primary_key {
        return Err(SyncError::SchemaMismatch(format!(
            "configured primary key mapping {:?} -> {mapped_cfg_pks:?} does not match actual PostgreSQL primary key {:?} on {qualified_pg_tbl}",
            table_cfg.primary_key, pg_meta.schema.primary_key
        )));
    }

    // Step 2: Require live-queried sealed peer metadata matched strictly by `(peer_schema, peer_table)`
    // AND matching the configured peer node's FULL endpoint `(driver, host, port, database)`.
    let Some(schema_map) = source_schemas else {
        return Err(SyncError::SchemaMismatch(format!(
            "preflight for {qualified_src_tbl} -> {qualified_pg_tbl} requires live-queried VerifiedSourceTableSchema metadata (cannot synthesize)"
        )));
    };
    let lookup_key = (
        expected_src_schema.to_owned(),
        expected_src_table.to_owned(),
    );
    let Some(verified_src) = schema_map.get(&lookup_key) else {
        return Err(SyncError::SchemaMismatch(format!(
            "live-queried source metadata missing full qualified table {qualified_src_tbl}"
        )));
    };
    if &verified_src.driver != expected_src_driver
        || verified_src.host != expected_src_node.host
        || verified_src.port != expected_src_node.port
        || verified_src.database != expected_src_node.database
    {
        return Err(SyncError::SchemaMismatch(format!(
            "source metadata endpoint ({:?}, {}:{}, db={:?}) for {qualified_src_tbl} does not match configured source node ({:?}, {}:{}, db={:?})",
            verified_src.driver,
            verified_src.host,
            verified_src.port,
            verified_src.database,
            expected_src_driver,
            expected_src_node.host,
            expected_src_node.port,
            expected_src_node.database
        )));
    }
    validate_driver_storage_engine(expected_src_driver, &verified_src.schema)?;

    let src_tbl = &verified_src.schema;
    if src_tbl.schema_name != expected_src_schema || src_tbl.table_name != expected_src_table {
        return Err(SyncError::SchemaMismatch(format!(
            "queried source metadata {}.{} does not match expected qualified table {qualified_src_tbl}",
            src_tbl.schema_name, src_tbl.table_name
        )));
    }

    // Step 3: Verify configured `primary_key` matches the ACTUAL queried source primary key
    // in exact column set and order, and both endpoints align in PK length.
    if table_cfg.primary_key != src_tbl.primary_key {
        return Err(SyncError::SchemaMismatch(format!(
            "configured source primary key {:?} does not match actual queried primary key {:?} on {qualified_src_tbl}",
            table_cfg.primary_key, src_tbl.primary_key
        )));
    }
    if src_tbl.primary_key.len() != pg_meta.schema.primary_key.len() {
        return Err(SyncError::SchemaMismatch(format!(
            "queried source PK {:?} on {qualified_src_tbl} length differs from PostgreSQL PK {:?} on {qualified_pg_tbl}",
            src_tbl.primary_key, pg_meta.schema.primary_key
        )));
    }

    // Step 4: Validate string PK collation equivalence strictly over the ACTUAL PK columns on both sides.
    for (src_pk_name, target_pk_col) in src_tbl
        .primary_key
        .iter()
        .zip(pg_meta.schema.primary_key.iter())
    {
        let expected_mapped_target = table_cfg
            .columns
            .get(src_pk_name)
            .map(|c| c.target_column_name(src_pk_name))
            .unwrap_or(src_pk_name.as_str());
        if expected_mapped_target != target_pk_col {
            return Err(SyncError::SchemaMismatch(format!(
                "configured column mapping maps source PK {qualified_src_tbl}.{src_pk_name} to {expected_mapped_target:?}, expected actual PostgreSQL PK column {qualified_pg_tbl}.{target_pk_col}"
            )));
        }

        let mut pg_matches = pg_meta
            .column_details
            .iter()
            .filter(|c| &c.column.name == target_pk_col);
        let Some(pg_detail) = pg_matches.next() else {
            return Err(SyncError::SchemaMismatch(format!(
                "actual primary key column {qualified_pg_tbl}.{target_pk_col} missing in PostgreSQL column metadata"
            )));
        };
        if pg_matches.next().is_some() {
            return Err(SyncError::SchemaMismatch(format!(
                "ambiguous PostgreSQL primary key column {qualified_pg_tbl}.{target_pk_col}"
            )));
        }

        let mut src_matches = src_tbl.columns.iter().filter(|c| &c.name == src_pk_name);
        let Some(src_col) = src_matches.next() else {
            return Err(SyncError::SchemaMismatch(format!(
                "actual source PK column {qualified_src_tbl}.{src_pk_name} missing in queried source table"
            )));
        };
        if src_matches.next().is_some() {
            return Err(SyncError::SchemaMismatch(format!(
                "ambiguous source PK column {qualified_src_tbl}.{src_pk_name}"
            )));
        }

        if is_pg_string_type(&pg_detail.udt_name, &pg_detail.column.data_type) {
            check_string_pk_equivalence(src_col, pg_detail, equivalence_options)?;
        } else if is_source_string_type(src_col) {
            return Err(SyncError::SchemaMismatch(format!(
                "source PK column {qualified_src_tbl}.{src_pk_name} is string type {:?} (collation={:?}), cannot map onto non-string PostgreSQL PK {qualified_pg_tbl}.{target_pk_col} ({})",
                src_col.data_type, src_col.collation, pg_detail.udt_name
            )));
        }
    }
    Ok(())
}

fn canonical_no_pad_collation(collation: &str) -> &str {
    match collation.trim().trim_matches('"') {
        "C.utf8" | "C.UTF-8" => "C.UTF-8",
        other => other,
    }
}

pub fn compute_pg_schema_fingerprint(meta: &PgTableMetadata) -> SyncResult<SchemaFingerprint> {
    let cols_repr: Vec<_> = meta
        .column_details
        .iter()
        .map(|c| {
            (
                &c.column.name,
                &c.column.data_type,
                &c.udt_name,
                c.column.nullable,
                c.column.max_length,
                c.column.precision,
                c.column.scale,
                &c.effective_collation,
                c.collation_deterministic,
                &c.column.default_expression,
                c.is_identity,
                c.is_generated,
            )
        })
        .collect();
    let unique_repr: Vec<_> = meta
        .unique_details
        .iter()
        .map(|u| {
            (
                &u.name,
                &u.columns,
                u.deferrable,
                u.initially_deferred,
                u.is_constraint_backed,
                u.is_partial,
                u.is_expression,
                &u.predicate,
                &u.expression,
            )
        })
        .collect();
    let fk_repr: Vec<_> = meta
        .schema
        .foreign_keys
        .iter()
        .map(|f| {
            (
                &f.name,
                &f.columns,
                &f.referenced_schema,
                &f.referenced_table,
                &f.referenced_columns,
                format!("{:?}", f.on_update),
                format!("{:?}", f.on_delete),
                f.deferrable,
                f.initially_deferred,
            )
        })
        .collect();
    let canonical = serde_json::to_vec(&(
        &meta.schema.schema_name,
        &meta.schema.table_name,
        &meta.relkind,
        &cols_repr,
        &meta.schema.primary_key,
        meta.pk_deferrable,
        meta.pk_initially_deferred,
        &unique_repr,
        &fk_repr,
    ))
    .map_err(|err| SyncError::SerializationError(err.into()))?;
    Ok(SchemaFingerprint(format!(
        "pg18:v1:sha256:{:x}",
        Sha256::digest(canonical)
    )))
}

fn validate_pg_fk_actions(
    name: &str,
    on_update: ReferentialAction,
    on_delete: ReferentialAction,
) -> SyncResult<()> {
    let mutates_children = |action| {
        matches!(
            action,
            ReferentialAction::Cascade | ReferentialAction::SetNull | ReferentialAction::SetDefault
        )
    };
    if mutates_children(on_update) || mutates_children(on_delete) {
        return Err(SyncError::SchemaMismatch(format!(
            "PostgreSQL foreign key {name} uses disallowed cascading action (on_update={on_update:?}, on_delete={on_delete:?}); V1 requires RESTRICT or NO ACTION"
        )));
    }
    Ok(())
}

fn parse_pg_fk_action(code: &str) -> SyncResult<ReferentialAction> {
    match code {
        "a" => Ok(ReferentialAction::NoAction),
        "r" => Ok(ReferentialAction::Restrict),
        "c" => Ok(ReferentialAction::Cascade),
        "n" => Ok(ReferentialAction::SetNull),
        "d" => Ok(ReferentialAction::SetDefault),
        other => Err(SyncError::SchemaMismatch(format!(
            "unrecognized PostgreSQL foreign-key action code {other:?}"
        ))),
    }
}

fn decode_pg_trigger_timing(tgtype: i32) -> SyncResult<TriggerTiming> {
    const TRIGGER_TYPE_BEFORE: i32 = 1 << 1;
    const TRIGGER_TYPE_INSTEAD: i32 = 1 << 6;
    if tgtype & TRIGGER_TYPE_INSTEAD != 0 {
        Ok(TriggerTiming::InsteadOf)
    } else if tgtype & TRIGGER_TYPE_BEFORE != 0 {
        Ok(TriggerTiming::Before)
    } else {
        Ok(TriggerTiming::After)
    }
}

fn decode_pg_trigger_events(tgtype: i32) -> SyncResult<Vec<OpType>> {
    const TRIGGER_TYPE_INSERT: i32 = 1 << 2;
    const TRIGGER_TYPE_DELETE: i32 = 1 << 3;
    const TRIGGER_TYPE_UPDATE: i32 = 1 << 4;
    let mut events = Vec::new();
    if tgtype & TRIGGER_TYPE_INSERT != 0 {
        events.push(OpType::Insert);
    }
    if tgtype & TRIGGER_TYPE_UPDATE != 0 {
        events.push(OpType::Update);
    }
    if tgtype & TRIGGER_TYPE_DELETE != 0 {
        events.push(OpType::Delete);
    }
    if events.is_empty() {
        return Err(SyncError::SchemaMismatch(format!(
            "PostgreSQL trigger has no DML event bits in tgtype={tgtype}"
        )));
    }
    Ok(events)
}

fn is_generated_pg_column(detail: &PgColumnDetail) -> bool {
    if detail.is_identity || detail.is_generated || detail.has_owned_sequence {
        return true;
    }
    detail
        .column
        .default_expression
        .as_deref()
        .is_some_and(|expr| expr.to_ascii_lowercase().contains("nextval("))
}

fn is_pg_string_type(udt_name: &str, data_type: &str) -> bool {
    matches!(
        udt_name.to_ascii_lowercase().as_str(),
        "varchar" | "text" | "bpchar" | "char" | "citext" | "name"
    ) || matches!(
        data_type.to_ascii_lowercase().as_str(),
        "character varying" | "text" | "character" | "citext" | "name"
    )
}

fn is_binary_byte_order_collation(collation: &str) -> bool {
    let trimmed = collation.trim().trim_matches('"');
    matches!(trimmed, "C" | "POSIX" | "C.UTF-8" | "C.utf8" | "ucs_basic")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_meta() -> PgTableMetadata {
        PgTableMetadata {
            oid: 1001,
            relkind: "r".into(),
            owner: "bifrost_sync".into(),
            schema: TableSchema {
                schema_name: "mirror".into(),
                table_name: "orders".into(),
                storage_engine: Some("postgresql".into()),
                columns: vec![
                    ColumnSchema {
                        name: "id".into(),
                        data_type: "bigint".into(),
                        nullable: false,
                        unsigned: false,
                        max_length: None,
                        precision: Some(64),
                        scale: Some(0),
                        character_set: None,
                        collation: None,
                        default_expression: None,
                    },
                    ColumnSchema {
                        name: "code".into(),
                        data_type: "character varying".into(),
                        nullable: false,
                        unsigned: false,
                        max_length: Some(64),
                        precision: None,
                        scale: None,
                        character_set: Some("UTF8".into()),
                        collation: Some("C.UTF-8".into()),
                        default_expression: None,
                    },
                ],
                primary_key: vec!["id".into()],
                unique_constraints: vec![UniqueConstraint {
                    name: "uq_orders_code".into(),
                    columns: vec!["code".into()],
                    deferrable: false,
                }],
                foreign_keys: vec![],
            },
            column_details: vec![
                PgColumnDetail {
                    column: ColumnSchema {
                        name: "id".into(),
                        data_type: "bigint".into(),
                        nullable: false,
                        unsigned: false,
                        max_length: None,
                        precision: Some(64),
                        scale: Some(0),
                        character_set: None,
                        collation: None,
                        default_expression: None,
                    },
                    udt_name: "int8".into(),
                    raw_collation: None,
                    effective_collation: None,
                    collation_provider: None,
                    collation_deterministic: true,
                    is_identity: false,
                    is_generated: false,
                    has_owned_sequence: false,
                },
                PgColumnDetail {
                    column: ColumnSchema {
                        name: "code".into(),
                        data_type: "character varying".into(),
                        nullable: false,
                        unsigned: false,
                        max_length: Some(64),
                        precision: None,
                        scale: None,
                        character_set: Some("UTF8".into()),
                        collation: Some("C.UTF-8".into()),
                        default_expression: None,
                    },
                    udt_name: "varchar".into(),
                    raw_collation: Some("default".into()),
                    effective_collation: Some("C.UTF-8".into()),
                    collation_provider: Some("c".into()),
                    collation_deterministic: true,
                    is_identity: false,
                    is_generated: false,
                    has_owned_sequence: false,
                },
            ],
            pk_constraint_name: Some("orders_pkey".into()),
            pk_deferrable: false,
            pk_initially_deferred: false,
            unique_details: vec![PgUniqueConstraintDetail {
                relation_schema: "mirror".into(),
                relation_table: "orders".into(),
                name: "uq_orders_code".into(),
                columns: vec!["code".into()],
                deferrable: false,
                initially_deferred: false,
                is_constraint_backed: true,
                is_partial: false,
                is_expression: false,
                predicate: None,
                expression: None,
            }],
            inheritance_outgoing_foreign_keys: vec![],
            incoming_foreign_keys: vec![],
            triggers: vec![],
        }
    }

    #[test]
    fn preflight_rejects_cascading_fks_nondeferrable_swap_and_bad_string_pk_collations() {
        let base = sample_meta();
        assert!(validate_pg_table_preflight(&base, &PgPreflightOptions::default()).is_ok());

        // Reject cascading incoming FK
        let mut with_incoming_cascade = base.clone();
        with_incoming_cascade
            .incoming_foreign_keys
            .push(PgIncomingForeignKey {
                schema_name: "mirror".into(),
                table_name: "order_items".into(),
                constraint_name: "fk_child".into(),
                columns: vec!["order_id".into()],
                referenced_schema: "mirror".into(),
                referenced_table: "orders".into(),
                referenced_columns: vec!["id".into()],
                on_update: ReferentialAction::NoAction,
                on_delete: ReferentialAction::Cascade,
                deferrable: false,
                initially_deferred: false,
            });
        assert!(matches!(
            validate_pg_table_preflight(&with_incoming_cascade, &PgPreflightOptions::default()),
            Err(SyncError::SchemaMismatch(_))
        ));

        // GAP-07: require DEFERRABLE when allow_secondary_unique_swap is true
        assert!(matches!(
            validate_pg_table_preflight(
                &base,
                &PgPreflightOptions {
                    allow_secondary_unique_swap: true,
                    strict_string_pk_collation: false,
                    allowed_nonstandard_unique_indexes: BTreeSet::new(),
                }
            ),
            Err(SyncError::SchemaMismatch(_))
        ));

        let mut deferrable_swap = base.clone();
        deferrable_swap.unique_details[0].deferrable = true;
        deferrable_swap.schema.unique_constraints[0].deferrable = true;
        assert!(
            validate_pg_table_preflight(
                &deferrable_swap,
                &PgPreflightOptions {
                    allow_secondary_unique_swap: true,
                    strict_string_pk_collation: false,
                    allowed_nonstandard_unique_indexes: BTreeSet::new(),
                }
            )
            .is_ok()
        );

        // String PK collation validation
        let mut locale_pk = base.clone();
        locale_pk.schema.primary_key = vec!["code".into()];
        locale_pk.column_details[1].effective_collation = Some("en_US.utf8".into());
        assert!(matches!(
            validate_pg_table_preflight(
                &locale_pk,
                &PgPreflightOptions {
                    allow_secondary_unique_swap: false,
                    strict_string_pk_collation: true,
                    allowed_nonstandard_unique_indexes: BTreeSet::new(),
                }
            ),
            Err(SyncError::SchemaMismatch(_))
        ));
    }

    #[test]
    fn trigger_tgtype_decoder_handles_before_after_instead_and_multi_events() {
        assert_eq!(
            decode_pg_trigger_timing(2 | 4).unwrap(),
            TriggerTiming::Before
        );
        assert_eq!(
            decode_pg_trigger_timing(4 | 16).unwrap(),
            TriggerTiming::After
        );
        assert_eq!(
            decode_pg_trigger_timing(64 | 8).unwrap(),
            TriggerTiming::InsteadOf
        );
        assert_eq!(
            decode_pg_trigger_events(4 | 8 | 16).unwrap(),
            vec![OpType::Insert, OpType::Update, OpType::Delete]
        );
    }

    #[test]
    fn preflight_string_pk_enforces_engine_binding_pk_alignment_and_qualified_match() {
        let mut cfg = SyncConfig::load_from_str(include_str!("../../../config.example.toml"))
            .expect("load example config");
        cfg.tables.clear();
        cfg.tables.insert(
            "orders".into(),
            TableConfig {
                source_schema: Some("source_db".into()),
                source: "orders".into(),
                target_schema: Some("mirror".into()),
                target: "orders".into(),
                primary_key: vec!["code".into()],
                conflict_key: None,
                columns: Default::default(),
                ignore_columns: vec![],
                depends_on: vec![],
                deferrable_fk: false,
                require_explicit_columns: false,
                type_policy: None,
                conflict: Default::default(),
            },
        );
        let mut meta = sample_meta();
        meta.schema.primary_key = vec!["code".into()];
        let tbl_cfg = cfg.tables.get("orders").unwrap().clone();

        // 1. Switch config peer node to Postgres so C.UTF-8 PG metadata is valid for engine=Postgres.
        let mut pg_peer_cfg = cfg.clone();
        pg_peer_cfg.nodes.get_mut("mysql_source").unwrap().driver = DbDriver::Postgres;
        let pg_peer = pg_peer_cfg.nodes.get("mysql_source");
        let mysql_peer = cfg.mysql_node().map(|(_, n)| n);

        // Missing source_schemas MUST fail closed rather than synthesize.
        assert!(matches!(
            validate_configured_table_string_pks(
                pg_peer,
                "source_db",
                "orders",
                &tbl_cfg,
                &meta,
                None,
                StringPkEquivalenceOptions::default()
            ),
            Err(SyncError::SchemaMismatch(_))
        ));

        let pg_src_schema = TableSchema {
            schema_name: "source_db".into(),
            table_name: "orders".into(),
            storage_engine: Some("postgresql".into()),
            columns: vec![ColumnSchema {
                name: "code".into(),
                data_type: "varchar".into(),
                nullable: false,
                unsigned: false,
                max_length: Some(64),
                precision: None,
                scale: None,
                character_set: Some("UTF8".into()),
                collation: Some("C.UTF-8".into()),
                default_expression: None,
            }],
            primary_key: vec!["code".into()],
            unique_constraints: vec![],
            foreign_keys: vec![],
        };

        // 2. Feeding PG source metadata into a Mysql55 source config MUST reject (engine mismatch!).
        let mut pg_sealed_map = BTreeMap::new();
        pg_sealed_map.insert(
            ("source_db".into(), "orders".into()),
            VerifiedSourceTableSchema::for_test(
                DbDriver::Postgres,
                pg_peer.unwrap().host.clone(),
                pg_peer.unwrap().port,
                pg_peer.unwrap().database.clone(),
                pg_src_schema.clone(),
            ),
        );
        assert!(matches!(
            validate_configured_table_string_pks(
                mysql_peer,
                "source_db",
                "orders",
                &tbl_cfg,
                &meta,
                Some(&pg_sealed_map),
                StringPkEquivalenceOptions::default()
            ),
            Err(SyncError::SchemaMismatch(_))
        ));

        // 2b. Same engine & qualified table, but wrong host/port/database endpoint MUST reject!
        for (bad_host, bad_port, bad_db) in [
            (
                "10.0.0.99",
                pg_peer.unwrap().port,
                pg_peer.unwrap().database.as_str(),
            ),
            (
                pg_peer.unwrap().host.as_str(),
                pg_peer.unwrap().port + 1,
                pg_peer.unwrap().database.as_str(),
            ),
            (
                pg_peer.unwrap().host.as_str(),
                pg_peer.unwrap().port,
                "other_pg_db",
            ),
        ] {
            let mut wrong_ep_map = BTreeMap::new();
            wrong_ep_map.insert(
                ("source_db".into(), "orders".into()),
                VerifiedSourceTableSchema::for_test(
                    DbDriver::Postgres,
                    bad_host,
                    bad_port,
                    bad_db,
                    pg_src_schema.clone(),
                ),
            );
            assert!(matches!(
                validate_configured_table_string_pks(
                    pg_peer,
                    "source_db",
                    "orders",
                    &tbl_cfg,
                    &meta,
                    Some(&wrong_ep_map),
                    StringPkEquivalenceOptions::default()
                ),
                Err(SyncError::SchemaMismatch(_))
            ));
        }

        // 2c. Correct map key `(source_db, orders)` & endpoint, but inner schema/table differs -> reject!
        let mut inner_mismatch_map = BTreeMap::new();
        inner_mismatch_map.insert(
            ("source_db".into(), "orders".into()),
            VerifiedSourceTableSchema::for_test(
                DbDriver::Postgres,
                pg_peer.unwrap().host.clone(),
                pg_peer.unwrap().port,
                pg_peer.unwrap().database.clone(),
                TableSchema {
                    table_name: "wrong_orders".into(),
                    ..pg_src_schema.clone()
                },
            ),
        );
        assert!(matches!(
            validate_configured_table_string_pks(
                pg_peer,
                "source_db",
                "orders",
                &tbl_cfg,
                &meta,
                Some(&inner_mismatch_map),
                StringPkEquivalenceOptions::default()
            ),
            Err(SyncError::SchemaMismatch(_))
        ));

        // 3. Wrong source schema key MUST be rejected.
        let mut wrong_schema_map = BTreeMap::new();
        wrong_schema_map.insert(
            ("other_db".into(), "orders".into()),
            VerifiedSourceTableSchema::for_test(
                DbDriver::Postgres,
                pg_peer.unwrap().host.clone(),
                pg_peer.unwrap().port,
                pg_peer.unwrap().database.clone(),
                TableSchema {
                    schema_name: "other_db".into(),
                    ..pg_src_schema.clone()
                },
            ),
        );
        assert!(matches!(
            validate_configured_table_string_pks(
                pg_peer,
                "source_db",
                "orders",
                &tbl_cfg,
                &meta,
                Some(&wrong_schema_map),
                StringPkEquivalenceOptions::default()
            ),
            Err(SyncError::SchemaMismatch(_))
        ));

        // 4a. Target-only PK deviation: source matches `["code"]`, target PG actual PK is `["id"]` while config says `["code"]`.
        let mut target_only_drift_meta = meta.clone();
        target_only_drift_meta.schema.primary_key = vec!["id".into()];
        assert!(matches!(
            validate_configured_table_string_pks(
                pg_peer,
                "source_db",
                "orders",
                &tbl_cfg,
                &target_only_drift_meta,
                Some(&pg_sealed_map),
                StringPkEquivalenceOptions::default()
            ),
            Err(SyncError::SchemaMismatch(_))
        ));

        // 4b. Source-only PK deviation: PG target & config both match `["id"]`, but real source PK is `["code"]`!
        let mut id_cfg = tbl_cfg.clone();
        id_cfg.primary_key = vec!["id".into()];
        let mut pg_id_meta = meta.clone();
        pg_id_meta.schema.primary_key = vec!["id".into()];
        assert!(matches!(
            validate_configured_table_string_pks(
                pg_peer,
                "source_db",
                "orders",
                &id_cfg,
                &pg_id_meta,
                Some(&pg_sealed_map),
                StringPkEquivalenceOptions::default()
            ),
            Err(SyncError::SchemaMismatch(_))
        ));

        // 5. Exact qualified Postgres->Postgres `(source_db, orders, code)` with NO PAD C.UTF-8 passes.
        assert!(
            validate_configured_table_string_pks(
                pg_peer,
                "source_db",
                "orders",
                &tbl_cfg,
                &meta,
                Some(&pg_sealed_map),
                StringPkEquivalenceOptions::default()
            )
            .is_ok()
        );

        // 6. Real MySQL 5.5 InnoDB `utf8mb4_bin` (PAD SPACE) MUST reject against PG `C.UTF-8`,
        //    whereas MySQL 5.5 `VARBINARY(64)` passes against PG `C.UTF-8`.
        let mut mysql_bin_str_map = BTreeMap::new();
        mysql_bin_str_map.insert(
            ("source_db".into(), "orders".into()),
            VerifiedSourceTableSchema::for_test(
                DbDriver::Mysql55,
                mysql_peer.unwrap().host.clone(),
                mysql_peer.unwrap().port,
                mysql_peer.unwrap().database.clone(),
                TableSchema {
                    schema_name: "source_db".into(),
                    table_name: "orders".into(),
                    storage_engine: Some("InnoDB".into()),
                    columns: vec![ColumnSchema {
                        name: "code".into(),
                        data_type: "varchar".into(),
                        nullable: false,
                        unsigned: false,
                        max_length: Some(64),
                        precision: None,
                        scale: None,
                        character_set: Some("utf8mb4".into()),
                        collation: Some("utf8mb4_bin".into()),
                        default_expression: None,
                    }],
                    primary_key: vec!["code".into()],
                    unique_constraints: vec![],
                    foreign_keys: vec![],
                },
            ),
        );
        assert!(matches!(
            validate_configured_table_string_pks(
                mysql_peer,
                "source_db",
                "orders",
                &tbl_cfg,
                &meta,
                Some(&mysql_bin_str_map),
                StringPkEquivalenceOptions {
                    allow_compatible_no_pad_aliases: true,
                }
            ),
            Err(SyncError::SchemaMismatch(_))
        ));

        let mut mysql_varbinary_map = BTreeMap::new();
        mysql_varbinary_map.insert(
            ("source_db".into(), "orders".into()),
            VerifiedSourceTableSchema::for_test(
                DbDriver::Mysql55,
                mysql_peer.unwrap().host.clone(),
                mysql_peer.unwrap().port,
                mysql_peer.unwrap().database.clone(),
                TableSchema {
                    schema_name: "source_db".into(),
                    table_name: "orders".into(),
                    storage_engine: Some("InnoDB".into()),
                    columns: vec![ColumnSchema {
                        name: "code".into(),
                        data_type: "varbinary".into(),
                        nullable: false,
                        unsigned: false,
                        max_length: Some(64),
                        precision: None,
                        scale: None,
                        character_set: None,
                        collation: None,
                        default_expression: None,
                    }],
                    primary_key: vec!["code".into()],
                    unique_constraints: vec![],
                    foreign_keys: vec![],
                },
            ),
        );
        assert!(
            validate_configured_table_string_pks(
                mysql_peer,
                "source_db",
                "orders",
                &tbl_cfg,
                &meta,
                Some(&mysql_varbinary_map),
                StringPkEquivalenceOptions::default()
            )
            .is_ok()
        );
    }

    #[test]
    fn live_fk_closure_rejects_excluded_or_disabled_parent_and_allows_closed_and_self_ref() {
        let cfg = SyncConfig::load_from_str(include_str!("../../../config.example.toml"))
            .expect("load v2 example config");
        let mut users = sample_meta();
        users.schema.table_name = "users".into();
        let mut order_items = sample_meta();
        order_items.schema.table_name = "order_items".into();
        order_items.schema.foreign_keys.push(ForeignKeySchema {
            name: "fk_order_items_users".into(),
            columns: vec!["id".into()],
            referenced_schema: "mirror".into(),
            referenced_table: "users".into(),
            referenced_columns: vec!["id".into()],
            on_update: ReferentialAction::NoAction,
            on_delete: ReferentialAction::NoAction,
            deferrable: false,
            initially_deferred: false,
        });
        // Self-referencing FK is allowed.
        order_items.schema.foreign_keys.push(ForeignKeySchema {
            name: "fk_order_items_self".into(),
            columns: vec!["id".into()],
            referenced_schema: "mirror".into(),
            referenced_table: "order_items".into(),
            referenced_columns: vec!["id".into()],
            on_update: ReferentialAction::NoAction,
            on_delete: ReferentialAction::NoAction,
            deferrable: false,
            initially_deferred: false,
        });
        let mut price_list = sample_meta();
        price_list.schema.table_name = "price_list".into();

        let inspected = BTreeMap::from([
            ("users".to_owned(), users.clone()),
            ("order_items".to_owned(), order_items.clone()),
            ("price_list".to_owned(), price_list.clone()),
        ]);
        validate_pg_link_fk_closure(&cfg, "mysql_to_pg", &inspected).expect("closed FK set passes");

        // Reference excluded `audit_log` -> must fail closed!
        let mut bad_excluded = inspected.clone();
        bad_excluded
            .get_mut("order_items")
            .unwrap()
            .schema
            .foreign_keys
            .push(ForeignKeySchema {
                name: "fk_order_items_audit".into(),
                columns: vec!["id".into()],
                referenced_schema: "mirror".into(),
                referenced_table: "audit_log".into(),
                referenced_columns: vec!["id".into()],
                on_update: ReferentialAction::NoAction,
                on_delete: ReferentialAction::NoAction,
                deferrable: false,
                initially_deferred: false,
            });
        let err = validate_pg_link_fk_closure(&cfg, "mysql_to_pg", &bad_excluded).unwrap_err();
        assert!(matches!(err, SyncError::SchemaMismatch(ref msg) if msg.contains("audit_log")));

        // Globally disabled `users` -> `order_items` FK to `users` must fail closed!
        let mut disabled_cfg = cfg.clone();
        disabled_cfg.disabled_tables.insert("users".into());
        let err_disabled =
            validate_pg_link_fk_closure(&disabled_cfg, "mysql_to_pg", &inspected).unwrap_err();
        assert!(matches!(err_disabled, SyncError::SchemaMismatch(ref msg) if msg.contains("users")));
    }
}
