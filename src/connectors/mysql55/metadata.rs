//! MySQL 5.5 table, constraint, trigger and privilege metadata.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use async_trait::async_trait;
use mysql_async::prelude::{FromRow, Queryable};
use mysql_async::{Conn, Row};
use sha2::{Digest, Sha256};

use crate::config::SyncConfig;
use crate::core::errors::{SyncError, SyncResult};
use crate::core::metadata::{
    ColumnSchema, ForeignKeySchema, MysqlPacketLimits, MysqlPayloadBudget, PacketBudgetBinding,
    PrimaryKeyGeneration, ReferentialAction, SchemaFingerprint, TableSchema, TriggerInfo,
    TriggerTiming, UniqueConstraint, VerifiedMysqlPacketBudget,
};
use crate::core::models::{EventScope, MAX_PK_COMPONENTS, OpType, SourceGeneration};
use crate::core::traits::SchemaInspector;

use super::{MySql55Connector, run, validate_node_id};

/// Conservative room for the one-column prepared result's header and field framing.
pub(crate) const EXTERNAL_PACKET_OVERHEAD: u64 = 64;

/// Additional scope and connection context for bidirectional preflight checks.
#[derive(Clone, Copy)]
pub struct BidirectionalPreflightOptions<'a> {
    pub outbox_schema: &'a str,
    pub allowed_side_effect_tables: &'a BTreeSet<(String, String)>,
    pub allowed_routines: &'a BTreeSet<(String, String)>,
    pub write_connector: Option<&'a MySql55Connector>,
    pub source_generation: Option<SourceGeneration>,
}

#[derive(Clone)]
pub struct MySql55MetadataInspector {
    connector: MySql55Connector,
}

impl MySql55MetadataInspector {
    pub fn new(connector: MySql55Connector) -> Self {
        Self { connector }
    }

    /// Reads live `DATABASE()` and `schema_name.table_name` metadata over a single checked-out
    /// MySQL connection, failing closed if `DATABASE()` diverges from `expected_db`.
    pub(crate) async fn inspect_table_and_database(
        &self,
        expected_db: &str,
        schema_name: &str,
        table_name: &str,
    ) -> SyncResult<(String, TableSchema)> {
        let mut conn = self.connector.get_conn().await?;
        let deadline = self.connector.query_timeout();
        let live_db: Option<String> = run(
            deadline,
            "read live MySQL DATABASE()",
            conn.query_first("SELECT DATABASE()"),
        )
        .await?
        .flatten();
        let Some(live_db) = live_db.filter(|s| !s.is_empty()) else {
            return Err(SyncError::SchemaMismatch(
                "MySQL source connection has no active DATABASE()".into(),
            ));
        };
        if live_db != expected_db {
            return Err(SyncError::SchemaMismatch(format!(
                "live MySQL DATABASE() {live_db:?} does not match configured source database {expected_db:?}"
            )));
        }
        let table = RawTable::read(&mut conn, deadline, schema_name, table_name)
            .await?
            .to_schema(schema_name, table_name)?;
        Ok((live_db, table))
    }

    /// Business tables require SELECT. The outbox also requires UPDATE and DELETE.
    pub async fn check_runtime_permissions(
        &self,
        schema: &str,
        outbox: &str,
        tables: &[&str],
    ) -> SyncResult<()> {
        let mut conn = self.connector.get_conn().await?;
        let grants = show_grants(&mut conn, self.connector.query_timeout()).await?;
        for table in tables {
            require_grants(&grants, schema, table, &["SELECT"])?;
        }
        require_grants(&grants, schema, outbox, &["SELECT", "UPDATE", "DELETE"])
    }

    /// Check the install/trigger definer account, which can differ from the runtime account.
    pub async fn check_install_permissions(
        &self,
        schema: &str,
        outbox: &str,
        tables: &[&str],
    ) -> SyncResult<()> {
        let mut conn = self.connector.installation_conn().await?;
        let deadline = self.connector.query_timeout();
        let grants = show_grants(&mut conn, deadline).await?;
        for table in tables {
            require_grants(&grants, schema, table, &["SELECT", "TRIGGER"])?;
        }
        require_grants(&grants, schema, outbox, &["CREATE", "INSERT"])?;
        let settings: Option<(u8, u8)> = run(
            deadline,
            "check MySQL binary logging settings",
            conn.query_first("SELECT @@GLOBAL.log_bin, @@GLOBAL.log_bin_trust_function_creators"),
        )
        .await?;
        if let Some((1, 0)) = settings {
            require_grants(&grants, schema, outbox, &["SUPER"])?;
        } else if settings.is_none() {
            return Err(SyncError::ConfigurationError(
                "missing MySQL binary logging settings".into(),
            ));
        }
        Ok(())
    }

    /// Validate metadata rules on both sides of every foreign key visible to the inspector.
    /// Use an inspection account with metadata visibility across the relevant schemas.
    pub async fn preflight_table(&self, schema: &str, table: &str) -> SyncResult<TableSchema> {
        let mut conn = self.connector.installation_conn().await?;
        let deadline = self.connector.query_timeout();
        let definition = RawTable::read(&mut conn, deadline, schema, table).await?;
        let schema_definition = definition.to_schema(schema, table)?;
        validate_table_preflight(&schema_definition)?;
        let incoming: Vec<(String, String, String)> = read_rows(
            &mut conn,
            deadline,
            "read incoming MySQL foreign keys",
            "SELECT CONSTRAINT_NAME, UPDATE_RULE, DELETE_RULE \
             FROM INFORMATION_SCHEMA.REFERENTIAL_CONSTRAINTS \
             WHERE BINARY UNIQUE_CONSTRAINT_SCHEMA = BINARY ? \
               AND BINARY REFERENCED_TABLE_NAME = BINARY ?",
            schema,
            table,
        )
        .await?;
        for (name, on_update, on_delete) in incoming {
            validate_fk_actions(
                &name,
                referential_action(&on_update)?,
                referential_action(&on_delete)?,
            )?;
        }
        Ok(schema_definition)
    }

    /// The peer supplies generated-key evidence from its own schema inspector, including
    /// PostgreSQL identity/sequence defaults. Returns a verified paired packet budget bound by
    /// `min(read, write)` limits.
    pub async fn check_bidirectional_preflight(
        &self,
        config: &SyncConfig,
        table: &TableSchema,
        peer_key: &PrimaryKeyGeneration,
        budget: MysqlPayloadBudget,
    ) -> SyncResult<VerifiedMysqlPacketBudget> {
        let allowed = BTreeSet::new();
        let allowed_routines = BTreeSet::new();
        self.check_bidirectional_preflight_with_side_effects(
            config,
            table,
            peer_key,
            budget,
            BidirectionalPreflightOptions {
                outbox_schema: &table.schema_name,
                allowed_side_effect_tables: &allowed,
                allowed_routines: &allowed_routines,
                write_connector: None,
                source_generation: None,
            },
        )
        .await
    }

    /// Runs bidirectional preflight with an explicit outbox schema, explicitly registered
    /// cross-table side-effect targets/routines (M3), and an optional separate write connector (M6).
    pub async fn check_bidirectional_preflight_with_side_effects(
        &self,
        config: &SyncConfig,
        table: &TableSchema,
        peer_key: &PrimaryKeyGeneration,
        budget: MysqlPayloadBudget,
        options: BidirectionalPreflightOptions<'_>,
    ) -> SyncResult<VerifiedMysqlPacketBudget> {
        if self
            .preflight_table(&table.schema_name, &table.table_name)
            .await?
            != *table
        {
            return Err(SyncError::SchemaMismatch(
                "MySQL mapping changed after inspection".into(),
            ));
        }
        let mut conn = self.connector.installation_conn().await?;
        let preflight_scope = resolve_preflight_scope(
            &mut conn,
            self.connector.query_timeout(),
            config,
            options.outbox_schema,
            options.source_generation,
        )
        .await?;
        super::trigger::check_cross_table_trigger_side_effects(
            &mut conn,
            options.outbox_schema,
            table,
            options.allowed_side_effect_tables,
            options.allowed_routines,
            &[&preflight_scope],
            false,
        )
        .await?;
        drop(conn);
        let mysql_key = self
            .inspect_primary_key_generation(&table.schema_name, &table.table_name)
            .await?;
        config.check_shared_pk_collision_risk(&table.table_name, &mysql_key, peer_key)?;
        let limits = match options.write_connector {
            Some(writer) => self.inspect_paired_packet_limits(writer).await?,
            None => self.inspect_mysql_packet_limits().await?,
        };
        let shared = limits
            .source_max_allowed_packet
            .min(limits.target_max_allowed_packet);
        let images = budget
            .encoded_row_bytes
            .saturating_mul(super::reader::POLL_IMAGE_COUNT)
            .saturating_add(super::reader::POLL_PACKET_OVERHEAD);
        if images > shared {
            return Err(SyncError::PayloadLimitExceeded("MySQL local and peer image pairs plus the protocol envelope exceed max_allowed_packet; configure external digests or a larger packet budget".into()));
        }
        config.payload.check_mysql_packet_budget(limits, budget)?;
        let read_pool = self.connector.instance_id();
        let write_pool = options
            .write_connector
            .map_or(read_pool, MySql55Connector::instance_id);
        VerifiedMysqlPacketBudget::from_preflight(
            limits,
            budget,
            PacketBudgetBinding::new(&preflight_scope.pipeline_id, read_pool, write_pool),
        )
    }

    /// Verifies that no non-Bifrost trigger on `table` mutates an unguarded table or calls an
    /// unverified routine without explicit registration, verifying any Bifrost triggers against `scope`.
    pub async fn check_trigger_side_effects(
        &self,
        outbox_schema: &str,
        table: &TableSchema,
        allowed_side_effect_tables: &BTreeSet<(String, String)>,
        allowed_routines: &BTreeSet<(String, String)>,
        scope: &EventScope,
    ) -> SyncResult<()> {
        let mut conn = self.connector.installation_conn().await?;
        super::trigger::check_cross_table_trigger_side_effects(
            &mut conn,
            outbox_schema,
            table,
            allowed_side_effect_tables,
            allowed_routines,
            &[scope],
            false,
        )
        .await
    }

    /// Inspects paired read and write MySQL session packet limits and bounds the shared budget
    /// by `min(read, write, fresh_server_session)` so asymmetric session limits fail closed.
    pub async fn inspect_paired_packet_limits(
        &self,
        write_connector: &MySql55Connector,
    ) -> SyncResult<MysqlPacketLimits> {
        let mut read = self.connector.get_conn().await?;
        let (read_session, read_global): (u64, u64) = run(
            self.connector.query_timeout(),
            "read MySQL source packet limits",
            read.query_first("SELECT @@SESSION.max_allowed_packet, @@GLOBAL.max_allowed_packet"),
        )
        .await?
        .ok_or_else(|| SyncError::SchemaMismatch("missing MySQL capture packet limits".into()))?;
        drop(read);

        let mut write = write_connector.get_conn().await?;
        let (write_session, write_global): (u64, u64) = run(
            write_connector.query_timeout(),
            "read MySQL write packet limits",
            write.query_first("SELECT @@SESSION.max_allowed_packet, @@GLOBAL.max_allowed_packet"),
        )
        .await?
        .ok_or_else(|| SyncError::SchemaMismatch("missing MySQL write packet limits".into()))?;
        drop(write);

        let target = write_connector.direct_server_info().await?;
        let shared = read_session
            .min(read_global)
            .min(write_session)
            .min(write_global)
            .min(target.max_allowed_packet);
        Ok(MysqlPacketLimits {
            source_max_allowed_packet: shared,
            target_max_allowed_packet: shared,
        })
    }

    /// Computes paired packet limits directly from an active read session and write session,
    /// bounding both sides by `min(read_session, read_global, write_session, write_global)`.
    pub async fn inspect_session_packet_limits(
        read: &mut Conn,
        write: &mut Conn,
        timeout: Duration,
    ) -> SyncResult<MysqlPacketLimits> {
        let (read_session, read_global): (u64, u64) = run(
            timeout,
            "read MySQL active read session packet limits",
            read.query_first("SELECT @@SESSION.max_allowed_packet, @@GLOBAL.max_allowed_packet"),
        )
        .await?
        .ok_or_else(|| SyncError::SchemaMismatch("missing MySQL read packet limits".into()))?;
        let (write_session, write_global): (u64, u64) = run(
            timeout,
            "read MySQL active write session packet limits",
            write.query_first("SELECT @@SESSION.max_allowed_packet, @@GLOBAL.max_allowed_packet"),
        )
        .await?
        .ok_or_else(|| SyncError::SchemaMismatch("missing MySQL write packet limits".into()))?;
        let shared = read_session
            .min(read_global)
            .min(write_session)
            .min(write_global);
        Ok(MysqlPacketLimits {
            source_max_allowed_packet: shared,
            target_max_allowed_packet: shared,
        })
    }
}

async fn resolve_preflight_scope(
    conn: &mut Conn,
    timeout: Duration,
    config: &SyncConfig,
    outbox_schema: &str,
    explicit_generation: Option<SourceGeneration>,
) -> SyncResult<EventScope> {
    use super::dialect::{MySql55Dialect, OUTBOX_META_TABLE, TRIGGER_REGISTRY_TABLE};

    let meta_exists: Option<u8> = run(
        timeout,
        "check MySQL outbox metadata table",
        conn.exec_first(
            "SELECT 1 FROM INFORMATION_SCHEMA.TABLES \
             WHERE BINARY TABLE_SCHEMA = BINARY ? AND TABLE_NAME = ?",
            (outbox_schema, OUTBOX_META_TABLE),
        ),
    )
    .await?;
    let live_gen = if meta_exists.is_some() {
        let meta = MySql55Dialect.qualified_name(outbox_schema, OUTBOX_META_TABLE)?;
        run(
            timeout,
            "read MySQL outbox source generation",
            conn.query_first(format!(
                "SELECT `source_generation` FROM {meta} WHERE `id` = 1"
            )),
        )
        .await?
    } else {
        None
    };
    let source_generation = match live_gen {
        Some(active_gen) => {
            if let Some(expected) = explicit_generation
                && expected != active_gen
            {
                return Err(SyncError::LeaseLost(format!(
                    "preflight generation {expected} does not match active MySQL outbox generation {active_gen}"
                )));
            }
            active_gen
        }
        None => {
            let registry_exists: Option<u8> = run(
                timeout,
                "check MySQL trigger registry existence during preflight",
                conn.exec_first(
                    "SELECT 1 FROM INFORMATION_SCHEMA.TABLES \
                     WHERE BINARY TABLE_SCHEMA = BINARY ? AND TABLE_NAME = ?",
                    (outbox_schema, TRIGGER_REGISTRY_TABLE),
                ),
            )
            .await?;
            if registry_exists.is_some() {
                let registry =
                    MySql55Dialect.qualified_name(outbox_schema, TRIGGER_REGISTRY_TABLE)?;
                let has_rows: Option<u8> = run(
                    timeout,
                    "check populated MySQL trigger registry during preflight",
                    conn.query_first(format!("SELECT 1 FROM {registry} LIMIT 1")),
                )
                .await?;
                if has_rows.is_some() {
                    return Err(SyncError::SchemaMismatch(
                        "trigger registry is populated without an authoritative sync_outbox_meta control row"
                            .into(),
                    ));
                }
            }
            explicit_generation.unwrap_or(1)
        }
    };
    validate_node_id(
        &config.pipeline.id,
        "pipeline_id",
        SyncError::ConfigurationError,
    )?;
    validate_node_id(
        &config.pipeline.source,
        "source_node_id",
        SyncError::ConfigurationError,
    )?;
    Ok(EventScope {
        pipeline_id: config.pipeline.id.clone(),
        source_node_id: config.pipeline.source.clone(),
        source_generation,
    })
}

#[async_trait]
impl SchemaInspector for MySql55MetadataInspector {
    async fn inspect_table(&self, schema_name: &str, table_name: &str) -> SyncResult<TableSchema> {
        let mut conn = self.connector.get_conn().await?;
        RawTable::read(
            &mut conn,
            self.connector.query_timeout(),
            schema_name,
            table_name,
        )
        .await?
        .to_schema(schema_name, table_name)
    }

    async fn inspect_triggers(
        &self,
        schema_name: &str,
        table_name: &str,
    ) -> SyncResult<Vec<TriggerInfo>> {
        let mut conn = self.connector.installation_conn().await?;
        let deadline = self.connector.query_timeout();
        // MySQL hides trigger metadata from accounts without TRIGGER on the table.
        let grants = show_grants(&mut conn, deadline).await?;
        require_grants(&grants, schema_name, table_name, &["TRIGGER"])?;
        let rows: Vec<TriggerRow> = read_rows(
            &mut conn,
            deadline,
            "read MySQL triggers",
            "SELECT TRIGGER_SCHEMA, TRIGGER_NAME, EVENT_OBJECT_SCHEMA, EVENT_OBJECT_TABLE, \
                    ACTION_TIMING, EVENT_MANIPULATION, ACTION_STATEMENT, DEFINER, SQL_MODE, \
                    CHARACTER_SET_CLIENT, COLLATION_CONNECTION, DATABASE_COLLATION \
             FROM INFORMATION_SCHEMA.TRIGGERS \
             WHERE BINARY EVENT_OBJECT_SCHEMA = BINARY ? AND BINARY EVENT_OBJECT_TABLE = BINARY ? \
             ORDER BY BINARY TRIGGER_NAME",
            schema_name,
            table_name,
        )
        .await?;
        rows.into_iter().map(trigger_info).collect()
    }

    async fn schema_fingerprint(
        &self,
        schema_name: &str,
        table_name: &str,
    ) -> SyncResult<SchemaFingerprint> {
        let mut conn = self.connector.get_conn().await?;
        RawTable::read(
            &mut conn,
            self.connector.query_timeout(),
            schema_name,
            table_name,
        )
        .await?
        .fingerprint(schema_name, table_name)
    }

    async fn inspect_primary_key_generation(
        &self,
        schema: &str,
        table: &str,
    ) -> SyncResult<PrimaryKeyGeneration> {
        let mut conn = self.connector.get_conn().await?;
        let raw = RawTable::read(&mut conn, self.connector.query_timeout(), schema, table).await?;
        let definition = raw.to_schema(schema, table)?;
        let generated_columns = raw
            .columns
            .iter()
            .filter(|column| {
                definition.primary_key.contains(&column.0)
                    && column
                        .10
                        .split_ascii_whitespace()
                        .any(|part| part.eq_ignore_ascii_case("auto_increment"))
            })
            .map(|column| column.0.clone())
            .collect();
        Ok(PrimaryKeyGeneration { generated_columns })
    }

    async fn inspect_mysql_packet_limits(&self) -> SyncResult<MysqlPacketLimits> {
        let mut source = self.connector.get_conn().await?;
        let (source_session, new_session): (u64, u64) = run(
            self.connector.query_timeout(),
            "read MySQL capture packet limits",
            source.query_first("SELECT @@SESSION.max_allowed_packet, @@GLOBAL.max_allowed_packet"),
        )
        .await?
        .ok_or_else(|| SyncError::SchemaMismatch("missing MySQL capture packet limits".into()))?;
        drop(source);
        // Open a fresh connection so a pool's older per-session value cannot hide a lower
        // server limit for new target and business sessions, and bound both by min(read, write).
        let target = self.connector.direct_server_info().await?;
        let shared = source_session
            .min(new_session)
            .min(target.max_allowed_packet);
        Ok(MysqlPacketLimits {
            source_max_allowed_packet: shared,
            target_max_allowed_packet: shared,
        })
    }
}

pub(crate) async fn verify_capture_layout(conn: &mut Conn, table: &TableSchema) -> SyncResult<()> {
    let raw = RawTable::read(
        conn,
        Duration::from_secs(10),
        &table.schema_name,
        &table.table_name,
    )
    .await?;
    if raw.to_schema(&table.schema_name, &table.table_name)? != *table {
        return Err(SyncError::SchemaMismatch(
            "live MySQL row capture layout has changed".into(),
        ));
    }
    Ok(())
}

type ColumnRow = (
    String,
    String,
    String,
    String,
    Option<u64>,
    Option<u32>,
    Option<i32>,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
    u32,
);
type UniqueRow = (String, String, u32, Option<u64>, Option<String>, String);
type ForeignRow = (String, String, String, String, String, u32, String, String);
type TriggerRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

struct RawTable {
    engine: Option<String>,
    collation: Option<String>,
    columns: Vec<ColumnRow>,
    unique: Vec<UniqueRow>,
    foreign: Vec<ForeignRow>,
}

impl RawTable {
    async fn read(
        conn: &mut Conn,
        deadline: Duration,
        schema: &str,
        table: &str,
    ) -> SyncResult<Self> {
        let tables: Vec<(Option<String>, Option<String>)> = read_rows(
            conn,
            deadline,
            "read MySQL table metadata",
            "SELECT ENGINE, TABLE_COLLATION FROM INFORMATION_SCHEMA.TABLES \
             WHERE BINARY TABLE_SCHEMA = BINARY ? AND BINARY TABLE_NAME = BINARY ?",
            schema,
            table,
        )
        .await?;
        let [(engine, collation)] = tables.as_slice() else {
            return Err(SyncError::SchemaMismatch(
                "MySQL table is absent or not visible".into(),
            ));
        };
        let columns = read_rows(
            conn,
            deadline,
            "read MySQL columns",
            "SELECT COLUMN_NAME, DATA_TYPE, COLUMN_TYPE, IS_NULLABLE, CHARACTER_MAXIMUM_LENGTH, \
                    NUMERIC_PRECISION, NUMERIC_SCALE, CHARACTER_SET_NAME, COLLATION_NAME, \
                    COLUMN_DEFAULT, EXTRA, ORDINAL_POSITION \
             FROM INFORMATION_SCHEMA.COLUMNS \
             WHERE BINARY TABLE_SCHEMA = BINARY ? AND BINARY TABLE_NAME = BINARY ? \
             ORDER BY ORDINAL_POSITION",
            schema,
            table,
        )
        .await?;
        let unique = read_rows(
            conn, deadline, "read MySQL unique indexes",
            "SELECT INDEX_NAME, COLUMN_NAME, SEQ_IN_INDEX, SUB_PART, COLLATION, INDEX_TYPE \
             FROM INFORMATION_SCHEMA.STATISTICS \
             WHERE BINARY TABLE_SCHEMA = BINARY ? AND BINARY TABLE_NAME = BINARY ? AND NON_UNIQUE = 0 \
             ORDER BY BINARY INDEX_NAME, SEQ_IN_INDEX",
            schema, table,
        ).await?;
        let foreign = read_rows(
            conn,
            deadline,
            "read outgoing MySQL foreign keys",
            "SELECT k.CONSTRAINT_NAME, k.COLUMN_NAME, k.REFERENCED_TABLE_SCHEMA, \
                    k.REFERENCED_TABLE_NAME, k.REFERENCED_COLUMN_NAME, \
                    k.ORDINAL_POSITION, r.UPDATE_RULE, r.DELETE_RULE \
             FROM INFORMATION_SCHEMA.KEY_COLUMN_USAGE AS k \
             JOIN INFORMATION_SCHEMA.REFERENTIAL_CONSTRAINTS AS r \
               ON BINARY r.CONSTRAINT_SCHEMA = BINARY k.CONSTRAINT_SCHEMA \
              AND BINARY r.CONSTRAINT_NAME = BINARY k.CONSTRAINT_NAME \
              AND BINARY r.TABLE_NAME = BINARY k.TABLE_NAME \
             WHERE BINARY k.TABLE_SCHEMA = BINARY ? AND BINARY k.TABLE_NAME = BINARY ? \
               AND k.REFERENCED_TABLE_NAME IS NOT NULL \
             ORDER BY BINARY k.CONSTRAINT_NAME, k.ORDINAL_POSITION",
            schema,
            table,
        )
        .await?;
        Ok(Self {
            engine: engine.clone(),
            collation: collation.clone(),
            columns,
            unique,
            foreign,
        })
    }

    fn to_schema(&self, schema_name: &str, table_name: &str) -> SyncResult<TableSchema> {
        if self.columns.is_empty() {
            return Err(SyncError::SchemaMismatch(
                "no visible columns in MySQL table metadata".into(),
            ));
        }
        let mut schema = TableSchema {
            schema_name: schema_name.into(),
            table_name: table_name.into(),
            storage_engine: self.engine.clone(),
            columns: self.columns.iter().map(column_schema).collect(),
            primary_key: Vec::new(),
            unique_constraints: Vec::new(),
            foreign_keys: Vec::new(),
        };

        let mut unique = BTreeMap::<_, Vec<_>>::new();
        for (name, column, ..) in &self.unique {
            if name == "PRIMARY" {
                schema.primary_key.push(column.clone());
            } else {
                unique.entry(name).or_default().push(column.clone());
            }
        }
        for (name, columns) in unique {
            schema.unique_constraints.push(UniqueConstraint {
                name: name.clone(),
                columns,
                deferrable: false,
            });
        }

        let mut foreign = BTreeMap::new();
        for (name, column, ref_schema, ref_table, ref_column, _, on_update, on_delete) in
            &self.foreign
        {
            let key = foreign.entry(name).or_insert(ForeignKeySchema {
                name: name.clone(),
                columns: Vec::new(),
                referenced_schema: ref_schema.clone(),
                referenced_table: ref_table.clone(),
                referenced_columns: Vec::new(),
                on_update: referential_action(on_update)?,
                on_delete: referential_action(on_delete)?,
                deferrable: false,
                initially_deferred: false,
            });
            key.columns.push(column.clone());
            key.referenced_columns.push(ref_column.clone());
        }
        schema.foreign_keys.extend(foreign.into_values());
        Ok(schema)
    }

    fn fingerprint(&self, schema: &str, table: &str) -> SyncResult<SchemaFingerprint> {
        // SQL orders each result by its key, with binary ordering for constraint names.
        // Serialize typed fields directly so NULL, empty text and key order stay distinct.
        let canonical = serde_json::to_vec(&(
            schema,
            table,
            &self.engine,
            &self.collation,
            &self.columns,
            &self.unique,
            &self.foreign,
        ))
        .map_err(|error| SyncError::SerializationError(error.into()))?;
        Ok(SchemaFingerprint(format!(
            "mysql55:v1:sha256:{:x}",
            Sha256::digest(canonical)
        )))
    }
}

async fn read_rows<T: FromRow>(
    conn: &mut Conn,
    deadline: Duration,
    operation: &'static str,
    sql: &str,
    schema: &str,
    table: &str,
) -> SyncResult<Vec<T>> {
    let rows: Vec<Row> = run(deadline, operation, conn.exec(sql, (schema, table))).await?;
    rows.into_iter()
        .map(|row| {
            mysql_async::from_row_opt(row).map_err(|_| {
                SyncError::SchemaMismatch(format!("{operation} returned invalid metadata"))
            })
        })
        .collect()
}

fn column_schema(row: &ColumnRow) -> ColumnSchema {
    let (
        name,
        data_type,
        column_type,
        nullable,
        max_length,
        precision,
        scale,
        charset,
        collation,
        default,
        ..,
    ) = row;
    let modifiers = column_type
        .rsplit_once(')')
        .map_or(column_type.as_str(), |(_, tail)| tail);
    ColumnSchema {
        name: name.clone(),
        data_type: if data_type == "tinyint"
            && column_type.split_ascii_whitespace().next() == Some("tinyint(1)")
        {
            "tinyint(1)".into()
        } else {
            data_type.clone()
        },
        nullable: nullable == "YES",
        unsigned: modifiers
            .split_ascii_whitespace()
            .any(|modifier| modifier == "unsigned"),
        max_length: *max_length,
        precision: *precision,
        scale: *scale,
        character_set: charset.clone(),
        collation: collation.clone(),
        default_expression: default.clone(),
    }
}

fn referential_action(action: &str) -> SyncResult<ReferentialAction> {
    match action {
        "NO ACTION" => Ok(ReferentialAction::NoAction),
        "RESTRICT" => Ok(ReferentialAction::Restrict),
        "CASCADE" => Ok(ReferentialAction::Cascade),
        "SET NULL" => Ok(ReferentialAction::SetNull),
        "SET DEFAULT" => Ok(ReferentialAction::SetDefault),
        _ => Err(SyncError::SchemaMismatch(
            "unrecognized MySQL referential action".into(),
        )),
    }
}

fn trigger_info(row: TriggerRow) -> SyncResult<TriggerInfo> {
    let (
        schema_name,
        name,
        table_schema,
        table_name,
        timing,
        event,
        definition,
        definer,
        sql_mode,
        character_set_client,
        collation_connection,
        database_collation,
    ) = row;
    let timing = match timing.as_str() {
        "BEFORE" => TriggerTiming::Before,
        "AFTER" => TriggerTiming::After,
        _ => {
            return Err(SyncError::SchemaMismatch(
                "unrecognized MySQL trigger timing".into(),
            ));
        }
    };
    let event = match event.as_str() {
        "INSERT" => OpType::Insert,
        "UPDATE" => OpType::Update,
        "DELETE" => OpType::Delete,
        _ => {
            return Err(SyncError::SchemaMismatch(
                "unrecognized MySQL trigger event".into(),
            ));
        }
    };
    Ok(TriggerInfo {
        schema_name,
        name,
        table_schema,
        table_name,
        timing,
        events: vec![event],
        definition,
        definer,
        sql_mode,
        character_set_client,
        collation_connection,
        database_collation,
    })
}

/// Apply the source-side schema rules in SPEC §§6.1, 7.4, 10 and 12.
pub fn validate_table_preflight(table: &TableSchema) -> SyncResult<()> {
    if !table
        .storage_engine
        .as_deref()
        .is_some_and(|engine| engine.eq_ignore_ascii_case("InnoDB"))
    {
        return Err(SyncError::SchemaMismatch(format!(
            "MySQL table {} must use InnoDB",
            table.table_name
        )));
    }
    if !(1..=MAX_PK_COMPONENTS).contains(&table.primary_key.len()) {
        return Err(SyncError::SchemaMismatch(format!(
            "MySQL table {} must have a primary key with 1 to {MAX_PK_COMPONENTS} columns",
            table.table_name
        )));
    }
    for fk in &table.foreign_keys {
        validate_fk_actions(&fk.name, fk.on_update, fk.on_delete)?;
    }
    for column in &table.columns {
        if column.data_type.eq_ignore_ascii_case("decimal")
            && column.precision.is_none_or(|p| p > 28)
        {
            return Err(SyncError::SchemaMismatch(format!(
                "MySQL DECIMAL column {} must have precision at most 28",
                column.name
            )));
        }
    }
    for name in &table.primary_key {
        let column = table
            .columns
            .iter()
            .find(|column| &column.name == name)
            .ok_or_else(|| {
                SyncError::SchemaMismatch("MySQL primary key references a missing column".into())
            })?;
        if column.character_set.is_some() || column.collation.is_some() {
            // MySQL 5.5 uses PAD SPACE for nonbinary character data, including *_bin
            // collations. The PK codec preserves those trailing bytes.
            let collation = column.collation.as_deref().unwrap_or("unknown");
            return Err(SyncError::SchemaMismatch(format!(
                "MySQL string primary key {} uses collation {collation}, whose equality can differ from encoded bytes",
                column.name
            )));
        }
    }
    Ok(())
}

fn validate_fk_actions(
    name: &str,
    on_update: ReferentialAction,
    on_delete: ReferentialAction,
) -> SyncResult<()> {
    let changes_children = |action| {
        matches!(
            action,
            ReferentialAction::Cascade | ReferentialAction::SetNull | ReferentialAction::SetDefault
        )
    };
    if changes_children(on_update) || changes_children(on_delete) {
        return Err(SyncError::SchemaMismatch(format!(
            "MySQL foreign key {name} has an automatic child-row update or delete action"
        )));
    }
    Ok(())
}

pub(crate) async fn ensure_table_trigger_privilege(
    conn: &mut Conn,
    deadline: Duration,
    schema: &str,
    table: &str,
) -> SyncResult<()> {
    let grants = show_grants(conn, deadline).await?;
    require_grants(&grants, schema, table, &["TRIGGER"])
}

pub(crate) async fn show_grants(conn: &mut Conn, deadline: Duration) -> SyncResult<Vec<String>> {
    run(
        deadline,
        "read MySQL account grants",
        conn.query("SHOW GRANTS"),
    )
    .await
}

pub(crate) fn require_grants(
    grants: &[String],
    schema: &str,
    table: &str,
    privileges: &[&str],
) -> SyncResult<()> {
    for &privilege in privileges {
        if !grants
            .iter()
            .any(|grant| grants_privilege(grant, schema, table, privilege))
        {
            return Err(SyncError::AuthenticationError(format!(
                "MySQL account requires {privilege} on {schema}.{table}"
            )));
        }
    }
    Ok(())
}

fn grants_privilege(grant: &str, schema: &str, table: &str, privilege: &str) -> bool {
    let Some(grant) = grant.strip_prefix("GRANT ") else {
        return false;
    };
    let Some((privileges, target)) = split_unquoted(grant, " ON ") else {
        return false;
    };
    // The account and authentication clauses may contain credential data.
    let Some((scope, _)) = split_unquoted(target, " TO ") else {
        return false;
    };
    let Some((database, object)) = split_unquoted(scope, ".") else {
        return false;
    };
    let global = database == "*" && object == "*";
    let applies = global
        || (privilege != "SUPER"
            && match (identifier(database), identifier(object)) {
                (Some(database), _) if object == "*" => matches_database_pattern(&database, schema),
                (Some(database), Some(object)) => database == schema && object == table,
                _ => false,
            });
    applies
        && privileges
            .split(", ")
            .any(|name| name == privilege || name == "ALL PRIVILEGES" || name == "ALL")
}

fn split_unquoted<'a>(input: &'a str, separator: &str) -> Option<(&'a str, &'a str)> {
    let mut quoted = false;
    for (index, character) in input.char_indices() {
        if character == '`' {
            quoted = !quoted;
        } else if !quoted && input[index..].starts_with(separator) {
            return Some((&input[..index], &input[index + separator.len()..]));
        }
    }
    None
}

/// A database or table name from a grant: backquoted (doubled backquotes unescaped) or a bare
/// name. Bare names may not contain quotes, whitespace, or dots; anything else is unreadable.
fn identifier(input: &str) -> Option<String> {
    if let Some(inner) = input.strip_prefix('`') {
        let quoted = inner.strip_suffix('`')?;
        return Some(quoted.replace("``", "`"));
    }
    let bare = !input.is_empty()
        && !input
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '`' | '\'' | '"' | '.'));
    bare.then(|| input.to_owned())
}

fn matches_database_pattern(pattern: &str, schema: &str) -> bool {
    let value: Vec<_> = schema.chars().collect();
    let mut matches = vec![false; value.len() + 1];
    matches[0] = true;
    let mut pattern = pattern.chars();
    while let Some(token) = pattern.next() {
        let escaped = token == '\\';
        let token = if escaped {
            pattern.next().unwrap_or('\\')
        } else {
            token
        };
        if token == '%' && !escaped {
            for index in 1..matches.len() {
                matches[index] |= matches[index - 1];
            }
        } else {
            for index in (1..matches.len()).rev() {
                matches[index] =
                    matches[index - 1] && (token == value[index - 1] || (token == '_' && !escaped));
            }
            matches[0] = false;
        }
    }
    matches[value.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> RawTable {
        RawTable {
            engine: Some("InnoDB".into()),
            collation: Some("utf8mb4_bin".into()),
            columns: vec![
                (
                    "id".into(),
                    "bigint".into(),
                    "bigint(20) unsigned".into(),
                    "NO".into(),
                    None,
                    Some(20),
                    Some(0),
                    None,
                    None,
                    None,
                    "auto_increment".into(),
                    1,
                ),
                (
                    "flag".into(),
                    "tinyint".into(),
                    "tinyint(1) unsigned".into(),
                    "NO".into(),
                    None,
                    Some(3),
                    Some(0),
                    None,
                    None,
                    Some("0".into()),
                    String::new(),
                    2,
                ),
                (
                    "code".into(),
                    "varbinary".into(),
                    "varbinary(64)".into(),
                    "NO".into(),
                    Some(64),
                    None,
                    None,
                    None,
                    None,
                    Some(String::new()),
                    String::new(),
                    3,
                ),
            ],
            unique: vec![
                (
                    "PRIMARY".into(),
                    "code".into(),
                    1,
                    None,
                    Some("A".into()),
                    "BTREE".into(),
                ),
                (
                    "PRIMARY".into(),
                    "id".into(),
                    2,
                    None,
                    Some("A".into()),
                    "BTREE".into(),
                ),
                (
                    "uniq".into(),
                    "flag".into(),
                    1,
                    None,
                    Some("A".into()),
                    "BTREE".into(),
                ),
                (
                    "uniq".into(),
                    "code".into(),
                    2,
                    Some(4),
                    Some("A".into()),
                    "BTREE".into(),
                ),
            ],
            foreign: vec![
                (
                    "ref".into(),
                    "code".into(),
                    "other".into(),
                    "parent".into(),
                    "parent_code".into(),
                    1,
                    "RESTRICT".into(),
                    "NO ACTION".into(),
                ),
                (
                    "ref".into(),
                    "id".into(),
                    "other".into(),
                    "parent".into(),
                    "parent_id".into(),
                    2,
                    "RESTRICT".into(),
                    "NO ACTION".into(),
                ),
            ],
        }
    }

    #[test]
    fn metadata_preserves_physical_column_order_and_composite_key_order() {
        let table = table().to_schema("source", "records").unwrap();
        assert_eq!(
            table
                .columns
                .iter()
                .map(|column| column.name.as_str())
                .collect::<Vec<_>>(),
            ["id", "flag", "code"]
        );
        assert_eq!(table.primary_key, ["code", "id"]);
        assert_eq!(table.unique_constraints[0].columns, ["flag", "code"]);
        assert_eq!(table.foreign_keys[0].columns, ["code", "id"]);
        assert_eq!(
            table.foreign_keys[0].referenced_columns,
            ["parent_code", "parent_id"]
        );
        assert_eq!(table.foreign_keys[0].on_update, ReferentialAction::Restrict);
        assert_eq!(table.foreign_keys[0].on_delete, ReferentialAction::NoAction);
        assert_eq!(table.columns[1].data_type, "tinyint(1)");
        assert!(table.columns[0].unsigned && table.columns[1].unsigned);
        assert_eq!(table.columns[1].default_expression.as_deref(), Some("0"));
        assert_eq!(table.columns[2].max_length, Some(64));
        assert_eq!(table.columns[2].default_expression.as_deref(), Some(""));
        validate_table_preflight(&table).unwrap();
    }

    #[test]
    fn versioned_fingerprint_detects_key_order_prefix_and_default_changes() {
        let fingerprint = |table: &RawTable| table.fingerprint("source", "records").unwrap();
        let mut raw = table();
        let original = fingerprint(&raw);
        assert!(original.0.starts_with("mysql55:v1:sha256:"));
        assert_eq!(original, fingerprint(&table()));

        raw.unique[3].3 = Some(5);
        assert_ne!(original, fingerprint(&raw));
        raw.unique[3].3 = Some(4);
        raw.unique.swap(0, 1);
        assert_ne!(original, fingerprint(&raw));
        raw.unique.swap(0, 1);
        raw.columns[2].9 = None;
        assert_ne!(original, fingerprint(&raw));
        raw.columns[2].9 = Some(String::new());
        assert_eq!(original, fingerprint(&raw));
        raw.foreign[0].7 = "CASCADE".into();
        assert_ne!(original, fingerprint(&raw));
    }

    #[test]
    fn preflight_rejects_engines_keys_and_implicit_writes_outside_v1() {
        let original = table().to_schema("source", "records").unwrap();
        let mut table = original.clone();
        table.storage_engine = Some("MyISAM".into());
        assert!(validate_table_preflight(&table).is_err());
        table = original;
        let primary = std::mem::take(&mut table.primary_key);
        assert!(validate_table_preflight(&table).is_err());
        table.primary_key = primary;
        for action in [
            ReferentialAction::Cascade,
            ReferentialAction::SetNull,
            ReferentialAction::SetDefault,
        ] {
            assert!(validate_fk_actions("fk", action, ReferentialAction::NoAction).is_err());
            assert!(validate_fk_actions("fk", ReferentialAction::NoAction, action).is_err());
        }
        table.foreign_keys[0].on_delete = ReferentialAction::Cascade;
        assert!(validate_table_preflight(&table).is_err());
    }

    #[test]
    fn preflight_rejects_case_and_pad_space_key_equality_and_large_decimals() {
        let mut table = table().to_schema("source", "records").unwrap();
        let key = table.columns.last_mut().unwrap();
        key.data_type = "varchar".into();
        key.character_set = Some("utf8mb4".into());
        for collation in ["utf8mb4_general_ci", "utf8mb4_bin"] {
            table.columns[2].collation = Some(collation.into());
            let error = validate_table_preflight(&table).unwrap_err();
            assert!(error.to_string().contains(collation));
        }
        table.primary_key = vec!["id".into()];
        table.columns[1].data_type = "decimal".into();
        table.columns[1].precision = Some(28);
        validate_table_preflight(&table).unwrap();
        table.columns[1].precision = Some(29);
        assert!(validate_table_preflight(&table).is_err());
    }

    #[test]
    fn trigger_definition_preserves_creation_context() {
        let info = trigger_info((
            "source".into(),
            "audit".into(),
            "source".into(),
            "records".into(),
            "AFTER".into(),
            "UPDATE".into(),
            "SET @changed = 1".into(),
            Some("sync@localhost".into()),
            Some(String::new()),
            Some("utf8mb4".into()),
            Some("utf8mb4_bin".into()),
            Some("utf8mb4_general_ci".into()),
        ))
        .unwrap();
        assert_eq!(info.timing, TriggerTiming::After);
        assert_eq!(info.events, [OpType::Update]);
        assert_eq!(info.definition, "SET @changed = 1");
        assert_eq!(info.definer.as_deref(), Some("sync@localhost"));
        assert_eq!(info.sql_mode.as_deref(), Some(""));
        assert_eq!(info.character_set_client.as_deref(), Some("utf8mb4"));
        assert_eq!(info.collation_connection.as_deref(), Some("utf8mb4_bin"));
        assert_eq!(
            info.database_collation.as_deref(),
            Some("utf8mb4_general_ci")
        );
    }

    #[test]
    fn grant_checks_respect_scope_wildcards_and_full_table_privileges() {
        let grants = [
            "GRANT SELECT (a), UPDATE ON `src`.`wrong` TO 'sync'@'%'",
            "GRANT SELECT ON `src`.`a.`` TO b` TO 'sync'@'%'",
            r"GRANT INSERT ON `source\_prod%`.* TO 'sync'@'%'",
            "GRANT DELETE ON *.* TO 'sync'@'%' IDENTIFIED BY PASSWORD 'test-secret'",
            "GRANT ALL PRIVILEGES ON `src`.`outbox` TO 'sync'@'%'",
        ]
        .map(str::to_owned);
        require_grants(&grants, "src", "a.` TO b", &["SELECT", "DELETE"]).unwrap();
        require_grants(
            &grants,
            "src",
            "outbox",
            &["SELECT", "UPDATE", "DELETE", "INSERT"],
        )
        .unwrap();
        require_grants(&grants, "source_prod1", "outbox", &["INSERT"]).unwrap();
        for (schema, table, privilege) in [
            ("src", "wrong", "SELECT"),
            ("src", "any", "UPDATE"),
            ("src", "outbox", "SUPER"),
            ("sourceXprod", "outbox", "INSERT"),
        ] {
            let error = require_grants(&grants, schema, table, &[privilege]).unwrap_err();
            assert!(matches!(error, SyncError::AuthenticationError(_)));
            assert!(!error.to_string().contains("test-secret"));
        }
    }
}
