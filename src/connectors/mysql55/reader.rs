//! MySQL 5.5 Outbox reader (`SPEC.md` Sections 3.3, 3.5, 6.1, 6.5, 7.1; `PLAN.md` Milestone 2.5).
//!
//! Responsibilities:
//! - Polls `PENDING` Outbox events strictly by `status = 0 AND next_attempt_at <= NOW()
//!   ORDER BY next_attempt_at, id LIMIT ?` (never skipping events via `id > last_id` or `MAX(id)`).
//! - Decodes binary `PkPayload` v1 values using `crate::core::models::PkPayload::decode`.
//! - Resolves every affected primary key (single, composite, and PK-change old+new keys)
//!   against current committed source table state using fully parameterized SQL queries.
//! - Maps `mysql_async::Value` values into `SyncValue` without unchecked lossy coercions.
//! - Reports GAP-01 `OutboxWatermark` from `sync_outbox`, `sync_outbox_meta` (`WHERE id = 1`),
//!   and `INFORMATION_SCHEMA.TABLES.AUTO_INCREMENT`.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime, Offset, TimeZone, Utc};
use indexmap::IndexMap;
use mysql_async::prelude::Queryable;
use mysql_async::{Conn, IsolationLevel, Params, Pool, Row, TxOpts, Value};
use rust_decimal::Decimal;
use sha2::{Digest, Sha256};

use crate::config::TableConfig;
use crate::core::conflict::{KeyVersionEvidence, PeerImageEvidence};
use crate::core::errors::{ConstraintKind, SyncError, SyncResult, TransactionKind};
use crate::core::metadata::{ColumnSchema, TableSchema};
use crate::core::models::{
    AffectedKey, ChangeRow, EventCausality, EventChangeMapping, EventScope, MAX_PK_COMPONENTS,
    MAX_PK_PAYLOAD_BYTES, OpType, OutboxEvent, OutboxWatermark, PkComponent, PkPayload, RowPayload,
    RowVersion, SourceGeneration, SyncValue,
};
use crate::core::row_payload::{ExternalColumnRead, RowColumnValue};

use super::dialect::{
    CAPTURE_VERSIONS_TABLE, MySql55RowLayout, canonical_row_bytes, is_external_column,
};
use super::{
    MySql55Connector, validate_link_node_ids, validate_node_id, validate_outbox_meta_binding,
};

/// Default MySQL 5.5 Outbox table name (`SPEC.md` Section 7.1).
pub const DEFAULT_OUTBOX_TABLE: &str = "sync_outbox";

/// Default MySQL 5.5 Outbox control metadata table name (singleton row `WHERE id = 1`).
pub const DEFAULT_OUTBOX_META_TABLE: &str = "sync_outbox_meta";

/// Outbox `PENDING` status code (`SPEC.md` Section 3.3).
const OUTBOX_STATUS_PENDING: u8 = 0;

/// Maximum identifier character length enforced by MySQL 5.5.
const MAX_MYSQL_IDENTIFIER_CHARS: usize = 64;

/// Maximum `DECIMAL` precision supported by `rust_decimal` and V1 (`SPEC.md` Section 10).
const MAX_V1_DECIMAL_PRECISION: u32 = 28;

/// Configuration for [`MySql55Reader`].
#[derive(Debug, Clone)]
pub struct MySql55ReaderConfig {
    /// Default source database/schema name containing `sync_outbox`, `sync_outbox_meta`,
    /// and synchronized business tables.
    pub schema_name: String,
    /// Active outbox incarnation generation attached to polled events (`SPEC.md` Section 7.1.1).
    pub source_generation: SourceGeneration,
    /// Outbox event table name (defaults to [`DEFAULT_OUTBOX_TABLE`]).
    pub outbox_table: String,
    /// Outbox metadata control table name (defaults to [`DEFAULT_OUTBOX_META_TABLE`]).
    pub outbox_meta_table: String,
    /// Inspected source table schemas keyed by source table name.
    pub table_schemas: HashMap<String, TableSchema>,
    /// Capture layouts for a bidirectional source. Empty retains the legacy wire format.
    pub row_layouts: HashMap<String, MySql55RowLayout>,
    /// Columns explicitly configured to map `TINYINT(1)` / integer flags to `SyncValue::Bool`
    /// (`SPEC.md` Section 10), keyed by source table name -> set of source column names.
    pub bool_columns: HashMap<String, HashSet<String>>,
    /// Explicit MySQL session timezone offset used to interpret `TIMESTAMP` columns and
    /// `sync_outbox.created_at` (`SPEC.md` Section 10). Defaults to UTC (`+00:00`).
    pub session_offset: FixedOffset,
    /// Strictest packet budget of the registered row layouts. Private: it is derived only from
    /// preflight-produced layouts, never supplied separately.
    verified_packet_budget: Option<crate::core::metadata::VerifiedMysqlPacketBudget>,
    /// Installed captures this reader consumes, keyed by source table. Every bidirectional layout
    /// must come from one of them.
    installed: HashMap<String, super::trigger::InstalledCapture>,
    /// Optional directed link scope `(pipeline_id, source_node_id, target_node_id)` for N-1
    /// `sync_outbox_meta` validation.
    link_scope: Option<(String, String, String)>,
}

impl MySql55ReaderConfig {
    /// Creates a new reader configuration with default outbox table names and UTC session offset.
    pub fn new(schema_name: impl Into<String>, source_generation: SourceGeneration) -> Self {
        Self {
            schema_name: schema_name.into(),
            source_generation,
            outbox_table: DEFAULT_OUTBOX_TABLE.to_owned(),
            outbox_meta_table: DEFAULT_OUTBOX_META_TABLE.to_owned(),
            table_schemas: HashMap::new(),
            row_layouts: HashMap::new(),
            bool_columns: HashMap::new(),
            session_offset: FixedOffset::east_opt(0).expect("UTC offset +00:00 is always valid"),
            verified_packet_budget: None,
            installed: HashMap::new(),
            link_scope: None,
        }
    }

    /// Binds the active link scope `(pipeline_id, source_node_id, target_node_id)` for N-1
    /// `sync_outbox_meta` validation.
    pub fn with_link_scope(
        mut self,
        pipeline_id: impl Into<String>,
        source_node_id: impl Into<String>,
        target_node_id: impl Into<String>,
    ) -> Self {
        self.link_scope = Some((
            pipeline_id.into(),
            source_node_id.into(),
            target_node_id.into(),
        ));
        self
    }

    pub(crate) fn link_scope(&self) -> Option<(&str, &str, &str)> {
        self.link_scope
            .as_ref()
            .map(|(p, s, t)| (p.as_str(), s.as_str(), t.as_str()))
    }

    /// Consumes an installed (or verified) capture: its layout, budget, and actual read/write
    /// connectors come from the same handle the live triggers were installed with.
    pub fn with_installed_capture(mut self, installed: &super::trigger::InstalledCapture) -> Self {
        self = self.with_row_layout(installed.capture().layout.clone());
        if self.link_scope.is_none() {
            self.link_scope = Some((
                installed.scope().pipeline_id.clone(),
                installed.scope().source_node_id.clone(),
                installed.capture().peer_node_id.clone(),
            ));
        }
        self.installed
            .insert(installed.table().table_name.clone(), installed.clone());
        self
    }

    pub(crate) fn installed_captures(
        &self,
    ) -> impl Iterator<Item = &super::trigger::InstalledCapture> {
        self.installed.values()
    }

    /// Registers a single source [`TableSchema`].
    pub fn with_table_schema(mut self, schema: TableSchema) -> Self {
        self.table_schemas.insert(schema.table_name.clone(), schema);
        self
    }

    pub fn with_row_layout(mut self, layout: MySql55RowLayout) -> Self {
        let layout_budget = layout.verified_packet_budget();
        let key = layout.table.table_name.clone();
        self.table_schemas.insert(key.clone(), layout.table.clone());
        self.row_layouts.insert(key, layout);
        self.verified_packet_budget = Some(match self.verified_packet_budget {
            Some(existing)
                if existing.shared_max_allowed_packet()
                    <= layout_budget.shared_max_allowed_packet() =>
            {
                existing
            }
            _ => layout_budget,
        });
        self
    }

    /// Registers multiple source [`TableSchema`] definitions.
    pub fn with_table_schemas(mut self, schemas: impl IntoIterator<Item = TableSchema>) -> Self {
        for schema in schemas {
            self.table_schemas.insert(schema.table_name.clone(), schema);
        }
        self
    }

    /// Marks a specific `(table_name, column_name)` pair as explicitly boolean-mapped (`SPEC.md` §10).
    pub fn with_bool_column(
        mut self,
        table_name: impl Into<String>,
        column_name: impl Into<String>,
    ) -> Self {
        self.bool_columns
            .entry(table_name.into())
            .or_default()
            .insert(column_name.into());
        self
    }

    /// Imports explicit boolean column opt-ins from a [`TableConfig`] (`SPEC.md` §§ 10, 13).
    pub fn with_table_config(mut self, config: &TableConfig) -> Self {
        let table_tinyint_as_bool = config
            .type_policy
            .as_ref()
            .is_some_and(|policy| policy.tinyint_as_bool);
        for (source_col, mapping) in &config.columns {
            let target_is_bool = mapping.target_type.eq_ignore_ascii_case("bool")
                || mapping.target_type.eq_ignore_ascii_case("boolean");
            let explicit_bool =
                mapping.tinyint_as_bool.unwrap_or(false) || target_is_bool || table_tinyint_as_bool;
            if explicit_bool {
                self.bool_columns
                    .entry(config.mysql_table().to_owned())
                    .or_default()
                    .insert(source_col.clone());
            }
        }
        self
    }

    /// Sets the explicit MySQL session timezone offset (`SPEC.md` Section 10).
    pub fn with_session_offset(mut self, offset: FixedOffset) -> Self {
        self.session_offset = offset;
        self
    }

    /// Overrides the outbox table name.
    pub fn with_outbox_table(mut self, outbox_table: impl Into<String>) -> Self {
        self.outbox_table = outbox_table.into();
        self
    }

    /// Overrides the outbox metadata table name.
    pub fn with_outbox_meta_table(mut self, outbox_meta_table: impl Into<String>) -> Self {
        self.outbox_meta_table = outbox_meta_table.into();
        self
    }
}

/// Singleton metadata record stored in `sync_outbox_meta` (`WHERE id = 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxMetaRecord {
    pub pipeline_id: String,
    pub source_node_id: String,
    pub target_node_id: String,
    pub source_generation: SourceGeneration,
    pub high_water_mark: u64,
}

/// Parameterized SQL statement paired with positional `mysql_async::Value` arguments.
#[derive(Debug, Clone, PartialEq)]
pub struct LookupQuery {
    pub sql: String,
    pub params: Vec<Value>,
}

/// Raw column values for one row fetched from `sync_outbox`.
#[derive(Debug, Clone, PartialEq)]
pub struct RawOutboxRow {
    pub id: Value,
    pub table_name: Value,
    pub op_type: Value,
    pub old_pk_payload: Value,
    pub new_pk_payload: Value,
    pub created_at: Value,
}

#[derive(Debug)]
struct ReconnectPacketState {
    last_pool_epoch: AtomicU64,
    live_packet_limit: AtomicU64,
    reconnect_requeries: AtomicU64,
}

impl ReconnectPacketState {
    fn new(initial_epoch: u64) -> Self {
        Self {
            last_pool_epoch: AtomicU64::new(initial_epoch),
            live_packet_limit: AtomicU64::new(0),
            reconnect_requeries: AtomicU64::new(0),
        }
    }
}

/// MySQL 5.5 Outbox polling, row resolution, and watermark queries.
#[derive(Debug, Clone)]
pub struct MySql55Reader {
    connection: ReaderConnection,
    schema_name: String,
    source_generation: SourceGeneration,
    outbox_table: String,
    outbox_meta_table: String,
    table_schemas: HashMap<String, TableSchema>,
    row_layouts: HashMap<String, MySql55RowLayout>,
    one_way_tables: BTreeSet<String>,
    bool_columns: HashMap<String, HashSet<String>>,
    session_offset: FixedOffset,
    verified_packet_budget: Option<crate::core::metadata::VerifiedMysqlPacketBudget>,
    reconnect_state: Arc<ReconnectPacketState>,
    link_scope: Option<(String, String, String)>,
}

#[derive(Debug, Clone)]
enum ReaderConnection {
    Pool(Pool),
    Connector(MySql55Connector),
}

/// Backward-compatible alias for the Milestone 1 module skeleton name.
pub type MySql55OutboxReader = MySql55Reader;

impl MySql55Reader {
    /// Constructs a validated [`MySql55Reader`] with default outbox/meta table names.
    pub fn new(
        pool: Pool,
        schema_name: impl Into<String>,
        table_schemas: HashMap<String, TableSchema>,
        source_generation: SourceGeneration,
    ) -> SyncResult<Self> {
        let mut config = MySql55ReaderConfig::new(schema_name, source_generation);
        config.table_schemas = table_schemas;
        Self::from_config(pool, config)
    }

    /// Constructs a validated [`MySql55Reader`] from an explicit [`MySql55ReaderConfig`].
    pub fn from_config(pool: Pool, config: MySql55ReaderConfig) -> SyncResult<Self> {
        Self::from_connection(ReaderConnection::Pool(pool), config)
    }

    pub(crate) fn from_connector(
        connector: MySql55Connector,
        config: MySql55ReaderConfig,
    ) -> SyncResult<Self> {
        Self::from_connection(ReaderConnection::Connector(connector), config)
    }

    fn from_connection(
        connection: ReaderConnection,
        config: MySql55ReaderConfig,
    ) -> SyncResult<Self> {
        validate_mysql_identifier(&config.schema_name)?;
        validate_mysql_identifier(&config.outbox_table)?;
        validate_mysql_identifier(&config.outbox_meta_table)?;

        for (key, schema) in &config.table_schemas {
            if key != &schema.table_name {
                return Err(SyncError::ConfigurationError(format!(
                    "table_schemas key `{key}` does not match TableSchema.table_name `{}`",
                    schema.table_name
                )));
            }
            validate_table_schema(schema, &config.schema_name)?;
        }
        if !config.row_layouts.is_empty() {
            let ReaderConnection::Connector(connector) = &connection else {
                return Err(SyncError::ConfigurationError(
                    "bidirectional MySQL reader must be created by its connector so its packet budget is bound to that pool".into(),
                ));
            };
            let mut writer: Option<u64> = None;
            for (name, layout) in &config.row_layouts {
                let Some(installed) = config.installed.get(name) else {
                    return Err(SyncError::ConfigurationError(format!(
                        "bidirectional MySQL reader layout `{name}` must come from an installed capture"
                    )));
                };
                let pools = &installed.capture().pools;
                if &installed.capture().layout != layout {
                    return Err(SyncError::ConfigurationError(format!(
                        "bidirectional MySQL reader layout `{name}` differs from its installed capture"
                    )));
                }
                if pools.reader().instance_id() != connector.instance_id() {
                    return Err(SyncError::ConfigurationError(
                        "bidirectional MySQL reader must read through the capture's read connector"
                            .into(),
                    ));
                }
                pools.require_budget(&layout.verified_packet_budget())?;
                let writer_id = pools.writer().instance_id();
                if writer
                    .replace(writer_id)
                    .is_some_and(|previous| previous != writer_id)
                {
                    return Err(SyncError::ConfigurationError(
                        "bidirectional MySQL reader captures must share one write connector".into(),
                    ));
                }
            }
        }
        if let Some((pipeline_id, source_node_id, target_node_id)) = &config.link_scope {
            validate_node_id(pipeline_id, "pipeline_id", SyncError::ConfigurationError)?;
            validate_link_node_ids(
                source_node_id,
                target_node_id,
                SyncError::ConfigurationError,
            )?;
            for installed in config.installed.values() {
                if &installed.scope().pipeline_id != pipeline_id
                    || &installed.scope().source_node_id != source_node_id
                    || &installed.capture().peer_node_id != target_node_id
                {
                    return Err(SyncError::ConfigurationError(
                        "installed capture link scope disagrees with MySql55ReaderConfig link_scope"
                            .into(),
                    ));
                }
            }
        }
        // Recompute from the layouts: a budget can never come from anywhere else.
        let derived_budget = config
            .row_layouts
            .values()
            .map(MySql55RowLayout::verified_packet_budget)
            .min_by_key(|budget| budget.shared_max_allowed_packet());
        if !config.row_layouts.is_empty()
            && (config
                .row_layouts
                .iter()
                .any(|(name, layout)| config.table_schemas.get(name) != Some(&layout.table))
                || config.verified_packet_budget.is_none()
                || config.outbox_table != DEFAULT_OUTBOX_TABLE
                || config.outbox_meta_table != DEFAULT_OUTBOX_META_TABLE)
        {
            return Err(SyncError::ConfigurationError("bidirectional reader requires a capture layout with preflight-verified packet budget for each bidirectional table and the standard Outbox tables".into()));
        }

        let one_way_tables: BTreeSet<String> = config
            .table_schemas
            .keys()
            .filter(|name| !config.row_layouts.contains_key(*name))
            .cloned()
            .collect();

        let initial_epoch = match &connection {
            ReaderConnection::Connector(connector) => connector.pool_epoch(),
            ReaderConnection::Pool(_) => 0,
        };
        Ok(Self {
            connection,
            schema_name: config.schema_name,
            source_generation: config.source_generation,
            outbox_table: config.outbox_table,
            outbox_meta_table: config.outbox_meta_table,
            table_schemas: config.table_schemas,
            row_layouts: config.row_layouts,
            one_way_tables,
            bool_columns: config.bool_columns,
            session_offset: config.session_offset,
            verified_packet_budget: derived_budget,
            reconnect_state: Arc::new(ReconnectPacketState::new(initial_epoch)),
            link_scope: config.link_scope,
        })
    }

    /// Returns the configured source schema name.
    pub fn schema_name(&self) -> &str {
        &self.schema_name
    }

    /// Returns the configured source generation attached to polled events.
    pub fn source_generation(&self) -> SourceGeneration {
        self.source_generation
    }

    /// Returns the configured outbox table name.
    pub fn outbox_table(&self) -> &str {
        &self.outbox_table
    }

    /// Returns the configured outbox metadata table name.
    pub fn outbox_meta_table(&self) -> &str {
        &self.outbox_meta_table
    }

    /// Looks up a registered [`TableSchema`] by source table name.
    pub fn table_schema(&self, table_name: &str) -> Option<&TableSchema> {
        self.table_schemas.get(table_name)
    }

    /// Physical source tables operating in `OneWay` mode on this reader (T-2).
    pub fn one_way_tables(&self) -> &BTreeSet<String> {
        &self.one_way_tables
    }

    async fn get_conn(&self) -> SyncResult<Conn> {
        match &self.connection {
            ReaderConnection::Pool(pool) => pool.get_conn().await.map_err(map_mysql_error),
            ReaderConnection::Connector(connector) => connector.get_conn().await,
        }
    }

    /// Polls up to `limit` pending events ready for delivery (`SPEC.md` Section 3.3).
    ///
    /// Strictly scans `status = 0 AND next_attempt_at <= NOW() ORDER BY next_attempt_at, id LIMIT ?`
    /// without any `id > last_id` or `MAX(id)` checkpoint skipping.
    pub async fn poll_pending(&self, limit: usize) -> SyncResult<Vec<OutboxEvent>> {
        self.poll_pending_filtered(limit, None).await
    }

    /// Polls pending events optionally restricted to `allowed_tables` (`SPEC.md` §§3.3, 9.7, 20 T-1).
    ///
    /// Filtered-out rows remain `status = 0` with `attempts` unchanged and no watermark/cursor
    /// advancement. Any pending event outside this reader's routed tables fails closed with
    /// [`SyncError::TableNotRouted`].
    pub async fn poll_pending_filtered(
        &self,
        limit: usize,
        allowed_tables: Option<&BTreeSet<String>>,
    ) -> SyncResult<Vec<OutboxEvent>> {
        if let Some(tables) = allowed_tables {
            for table in tables {
                if !self.table_schemas.contains_key(table) {
                    return Err(SyncError::TableNotRouted(format!(
                        "filtered poll table `{table}` is not in the routed effective set"
                    )));
                }
                if self.row_layouts.contains_key(table) {
                    return Err(SyncError::UnsupportedOperation(
                        "bidirectional readers require scoped polling".into(),
                    ));
                }
            }
            if tables.is_empty() || limit == 0 {
                return Ok(Vec::new());
            }
        } else {
            if self.is_bidirectional() {
                return Err(SyncError::UnsupportedOperation(
                    "bidirectional readers require scoped polling".into(),
                ));
            }
            if limit == 0 {
                return Ok(Vec::new());
            }
        }
        let limit_u64 = u64::try_from(limit).map_err(|_| {
            SyncError::ConfigurationError(format!("poll_pending limit {limit} exceeds u64::MAX"))
        })?;
        let (sql, mut params) = match allowed_tables {
            None => (
                build_poll_pending_sql(&self.schema_name, &self.outbox_table)?,
                Vec::with_capacity(1),
            ),
            Some(tables) => (
                build_poll_pending_filtered_sql(
                    &self.schema_name,
                    &self.outbox_table,
                    Some(tables.len()),
                )?,
                tables
                    .iter()
                    .map(|t| Value::Bytes(t.as_bytes().to_vec()))
                    .collect(),
            ),
        };
        params.push(Value::UInt(limit_u64));

        let mut conn = self.get_conn().await?;
        if self.link_scope.is_some() {
            self.require_generation(&mut conn).await?;
        }
        let rows: Vec<Row> = conn
            .exec(&sql, Params::Positional(params))
            .await
            .map_err(map_mysql_error)?;

        let mut events = Vec::with_capacity(rows.len());
        for row in rows {
            let raw = extract_raw_outbox_row(row)?;
            let event = decode_outbox_row(raw, self.source_generation, self.session_offset)?;
            if !self.table_schemas.contains_key(&event.table_name) {
                return Err(SyncError::TableNotRouted(format!(
                    "outbox event {} references unrouted table `{}`",
                    event.event_id, event.table_name
                )));
            }
            events.push(event);
        }
        Ok(events)
    }

    /// Routed polling with explicit unrouted-table detection (`SPEC.md` §9.7, §20 T-1):
    /// detects any pending event whose table is outside `routed_tables` (returning
    /// [`SyncError::TableNotRouted`] without mutating or ACKing the event), then polls
    /// `consumable_tables` via [`Self::poll_pending_filtered`].
    pub async fn poll_routed(
        &self,
        limit: usize,
        routed_tables: &BTreeSet<String>,
        consumable_tables: Option<&BTreeSet<String>>,
    ) -> SyncResult<Vec<OutboxEvent>> {
        self.check_unrouted_pending_events(routed_tables).await?;
        self.poll_pending_filtered(limit, consumable_tables).await
    }

    async fn check_unrouted_pending_events(
        &self,
        routed_tables: &BTreeSet<String>,
    ) -> SyncResult<()> {
        let mut conn = self.get_conn().await?;
        let outbox = quote_qualified_table(&self.schema_name, &self.outbox_table)?;
        let (sql, params) = if routed_tables.is_empty() {
            (
                format!(
                    "SELECT `id`, `table_name` FROM {outbox} \
                     WHERE `status` = {OUTBOX_STATUS_PENDING} AND `next_attempt_at` <= NOW() \
                     ORDER BY `next_attempt_at`, `id` LIMIT 1"
                ),
                Vec::new(),
            )
        } else {
            let placeholders = vec!["?"; routed_tables.len()].join(", ");
            (
                format!(
                    "SELECT `id`, `table_name` FROM {outbox} \
                     WHERE `status` = {OUTBOX_STATUS_PENDING} AND `next_attempt_at` <= NOW() \
                       AND BINARY `table_name` NOT IN ({placeholders}) \
                     ORDER BY `next_attempt_at`, `id` LIMIT 1"
                ),
                routed_tables
                    .iter()
                    .map(|t| Value::Bytes(t.as_bytes().to_vec()))
                    .collect(),
            )
        };
        let found: Option<(u64, String)> = conn
            .exec_first(sql, Params::Positional(params))
            .await
            .map_err(map_mysql_error)?;
        if let Some((event_id, table_name)) = found {
            return Err(SyncError::TableNotRouted(format!(
                "outbox event {event_id} references unrouted table `{table_name}`"
            )));
        }
        Ok(())
    }

    pub(crate) fn is_bidirectional(&self) -> bool {
        !self.row_layouts.is_empty()
    }

    /// Read captured images and immutable per-key baseline evidence together, supporting mixed
    /// bidirectional and one-way tables in the same Outbox (T-2).
    pub async fn poll_bidirectional(
        &self,
        scope: &EventScope,
        peer_node_id: &str,
        limit: usize,
    ) -> SyncResult<Vec<OutboxEvent>> {
        self.poll_bidirectional_filtered(scope, peer_node_id, limit, None)
            .await
    }

    /// Filtered variant of [`Self::poll_bidirectional`] for mixed Outboxes and deferred-table
    /// lifecycle gating (T-1, T-2).
    pub async fn poll_bidirectional_filtered(
        &self,
        scope: &EventScope,
        peer_node_id: &str,
        limit: usize,
        allowed_tables: Option<&BTreeSet<String>>,
    ) -> SyncResult<Vec<OutboxEvent>> {
        let max_row = self
            .row_layouts
            .values()
            .map(|layout| layout.payload.max_inline_row_bytes)
            .max()
            .ok_or_else(|| {
                SyncError::UnsupportedOperation("reader has no bidirectional layouts".into())
            })?;
        validate_node_id(&scope.pipeline_id, "pipeline_id", SyncError::LeaseLost)?;
        validate_link_node_ids(&scope.source_node_id, peer_node_id, SyncError::LeaseLost)?;
        if let Some((exp_p, exp_s, exp_t)) = &self.link_scope
            && (exp_p != &scope.pipeline_id
                || exp_s != &scope.source_node_id
                || exp_t != peer_node_id)
        {
            return Err(SyncError::LeaseLost(
                "poll link scope differs from configured MySql55Reader link_scope".into(),
            ));
        }
        if scope.source_generation != self.source_generation {
            return Err(SyncError::LeaseLost(
                "poll scope differs from the active MySQL source".into(),
            ));
        }
        for layout in self.row_layouts.values() {
            layout
                .verified_packet_budget()
                .binding()
                .require_pipeline(&scope.pipeline_id)?;
        }
        if let Some(tables) = allowed_tables {
            for table in tables {
                if !self.table_schemas.contains_key(table) {
                    return Err(SyncError::TableNotRouted(format!(
                        "filtered bidirectional poll table `{table}` is not in the routed effective set"
                    )));
                }
            }
            if tables.is_empty() || limit == 0 {
                return Ok(Vec::new());
            }
        } else if limit == 0 {
            return Ok(Vec::new());
        }
        let outbox = quote_qualified_table(&self.schema_name, &self.outbox_table)?;
        let images = [
            "old_row_payload",
            "new_row_payload",
            "old_peer_row_payload",
            "new_peer_row_payload",
        ];
        let lengths = images.map(|image| format!("COALESCE(OCTET_LENGTH(`{image}`), 0)"));
        let all_lengths = lengths.join(" + ");
        let each_length = lengths
            .map(|len| format!("{len} <= {max_row}"))
            .join(" AND ");
        let fits = format!("{all_lengths} <= ? AND {each_length}");
        let bounded_images = images
            .map(|image| format!("IF({fits}, `{image}`, NULL)"))
            .join(", ");
        let table_filter = match allowed_tables {
            Some(tables) => {
                let placeholders = vec!["?"; tables.len()].join(", ");
                format!(" AND BINARY `table_name` IN ({placeholders})")
            }
            None => String::new(),
        };
        let sql = format!(
            "SELECT `id`, `table_name`, `op_type`, `old_pk_payload`, `new_pk_payload`, `created_at`, \
             `origin_node_id`, `peer_node_id`, `capture_generation`, {bounded_images}, \
             `old_base_version`, `new_base_version`, `old_peer_baseline`, `new_peer_baseline`, \
             NOT ({fits}) \
             FROM {outbox} WHERE `status` = {OUTBOX_STATUS_PENDING} AND `next_attempt_at` <= UTC_TIMESTAMP(){table_filter} \
             ORDER BY `next_attempt_at`, `id` LIMIT ?"
        );
        let mut conn = self.get_conn().await?;
        let mut tx = conn
            .start_transaction(consistent_read())
            .await
            .map_err(map_mysql_error)?;
        self.require_generation_for_scope(
            &mut tx,
            (&scope.pipeline_id, &scope.source_node_id, peer_node_id),
        )
        .await?;
        let packet_limit = self.effective_packet_limit(&mut tx).await?;
        // Check every image before sending any LONGBLOB in the prepared result row.
        let image_budget = packet_limit
            .checked_sub(POLL_PACKET_OVERHEAD)
            .ok_or_else(|| {
                SyncError::PayloadLimitExceeded(
                    "MySQL max_allowed_packet is too small for the Outbox row envelope".into(),
                )
            })?;
        let mut params = vec![
            Value::UInt(image_budget),
            Value::UInt(image_budget),
            Value::UInt(image_budget),
            Value::UInt(image_budget),
            Value::UInt(image_budget),
        ];
        if let Some(tables) = allowed_tables {
            params.extend(tables.iter().map(|t| Value::Bytes(t.as_bytes().to_vec())));
        }
        params.push(Value::UInt(limit as u64));
        let rows: Vec<Row> = tx
            .exec(sql, Params::Positional(params))
            .await
            .map_err(map_mysql_error)?;
        tx.commit().await.map_err(map_mysql_error)?;
        rows.into_iter()
            .map(|row| self.decode_bidirectional_row(row, scope, peer_node_id))
            .collect()
    }

    fn decode_bidirectional_row(
        &self,
        row: Row,
        scope: &EventScope,
        peer_node_id: &str,
    ) -> SyncResult<OutboxEvent> {
        let [
            id,
            table_name,
            op_type,
            old_pk_payload,
            new_pk_payload,
            created_at,
            origin,
            captured_peer,
            generation,
            old,
            new,
            old_peer_row,
            new_peer_row,
            old_base,
            new_base,
            old_peer,
            new_peer,
            oversized,
        ]: [Value; 18] = extract_row_values(row, 18)?
            .try_into()
            .expect("validated row field count");
        if parse_required_u64(oversized, "row payload limit flag")? != 0 {
            return Err(SyncError::PayloadLimitExceeded(
                "MySQL Outbox images exceed the configured row limit or max_allowed_packet; recapture via external digests or increase the packet limit before retrying".into(),
            ));
        }
        let mut event = decode_outbox_row(
            RawOutboxRow {
                id,
                table_name,
                op_type,
                old_pk_payload,
                new_pk_payload,
                created_at,
            },
            scope.source_generation,
            Utc.fix(),
        )?;
        let Some(layout) = self.row_layouts.get(&event.table_name) else {
            if !self.table_schemas.contains_key(&event.table_name) {
                return Err(SyncError::TableNotRouted(format!(
                    "outbox event {} references unrouted table `{}`",
                    event.event_id, event.table_name
                )));
            }
            // T-2: One-way table event inside a mixed Outbox. Row images and version/baseline
            // evidence must remain NULL; route columns may be default-empty or link-bound.
            if old != Value::NULL
                || new != Value::NULL
                || old_peer_row != Value::NULL
                || new_peer_row != Value::NULL
                || old_base != Value::NULL
                || new_base != Value::NULL
                || old_peer != Value::NULL
                || new_peer != Value::NULL
            {
                return Err(SyncError::PayloadVerificationFailed(format!(
                    "one-way table `{}` event {} unexpectedly carries bidirectional row images or version evidence",
                    event.table_name, event.event_id
                )));
            }
            let origin_str =
                parse_required_utf8_string(origin, "sync_outbox.origin_node_id").map_err(|_| {
                    SyncError::InvalidEventOrigin("invalid MySQL Outbox origin".into())
                })?;
            let peer_str =
                parse_required_utf8_string(captured_peer, "sync_outbox.peer_node_id").map_err(
                    |_| SyncError::InvalidEventOrigin("invalid MySQL Outbox peer".into()),
                )?;
            let gen_val = parse_required_u64(generation, "sync_outbox.capture_generation")?;
            if origin_str.is_empty() && peer_str.is_empty() && gen_val == 0 {
                event.origin_node_id = None;
            } else {
                validate_node_id(
                    &origin_str,
                    "sync_outbox.origin_node_id",
                    SyncError::InvalidEventOrigin,
                )?;
                validate_node_id(
                    &peer_str,
                    "sync_outbox.peer_node_id",
                    SyncError::InvalidEventOrigin,
                )?;
                if peer_str != peer_node_id {
                    return Err(SyncError::InvalidEventOrigin(
                        "MySQL Outbox peer does not match the configured direction".into(),
                    ));
                }
                if gen_val != scope.source_generation {
                    return Err(SyncError::LeaseLost(
                        "MySQL Outbox event was captured in a different generation".into(),
                    ));
                }
                event.origin_node_id = Some(origin_str);
            }
            return Ok(event);
        };
        let captured_peer = parse_required_utf8_string(captured_peer, "sync_outbox.peer_node_id")?;
        validate_node_id(
            &captured_peer,
            "sync_outbox.peer_node_id",
            SyncError::InvalidEventOrigin,
        )?;
        if captured_peer != peer_node_id {
            return Err(SyncError::InvalidEventOrigin(
                "MySQL Outbox peer does not match the configured direction".into(),
            ));
        }
        if parse_required_u64(generation, "sync_outbox.capture_generation")?
            != scope.source_generation
        {
            return Err(SyncError::LeaseLost(
                "MySQL Outbox event was captured in a different generation".into(),
            ));
        }
        let origin = parse_required_utf8_string(origin, "sync_outbox.origin_node_id")
            .map_err(|_| SyncError::InvalidEventOrigin("invalid MySQL Outbox origin".into()))?;
        validate_node_id(
            &origin,
            "sync_outbox.origin_node_id",
            SyncError::InvalidEventOrigin,
        )?;
        event.origin_node_id = Some(origin);
        event.old_row_payload = decode_row_image(old, layout)?;
        event.new_row_payload = decode_row_image(new, layout)?;
        let old_base = parse_optional_u64(old_base, "old_base_version")?;
        let new_base = parse_optional_u64(new_base, "new_base_version")?;
        let evidence =
            |key: &Option<PkPayload>,
             image: &Option<RowPayload>,
             base: Option<u64>,
             peer: Value,
             peer_row: Value| match (key, image, base, peer, peer_row) {
                (None, None, None, Value::NULL, Value::NULL) => Ok(None),
                (Some(key), Some(_), Some(base), peer, peer_row) if base < event.event_id => {
                    let mut baseline = std::collections::BTreeMap::from([(
                        scope.source_node_id.clone(),
                        RowVersion {
                            generation: scope.source_generation,
                            version: base,
                        },
                    )]);
                    let peer_image = match decode_peer_baseline(peer, peer_row, layout)? {
                        Some((version, image)) => {
                            baseline.insert(peer_node_id.to_owned(), version);
                            Some(image)
                        }
                        None => {
                            // `peer_baseline IS NULL` means MySQL did not record a peer baseline
                            // for this key. Leave peer evidence absent (`None`, unknown) rather than
                            // fabricating a tombstone `(0, 0)` without target absence proof.
                            None
                        }
                    };
                    Ok(Some(KeyVersionEvidence {
                        key: key.clone(),
                        baseline,
                        peer_image,
                        new_version: event.event_id,
                    }))
                }
                _ => Err(SyncError::PayloadVerificationFailed(
                    "MySQL Outbox key, image and capture version disagree".into(),
                )),
            };
        let old = evidence(
            &event.old_pk,
            &event.old_row_payload,
            old_base,
            old_peer,
            old_peer_row,
        )?;
        let new = evidence(
            &event.new_pk,
            &event.new_row_payload,
            new_base,
            new_peer,
            new_peer_row,
        )?;
        let mut keys = Vec::new();
        match (old, new) {
            (Some(old), Some(new)) if old.key == new.key => {
                if old != new {
                    return Err(external_mismatch());
                }
                keys.push(old);
            }
            (old, new) => keys.extend(old.into_iter().chain(new)),
        }
        let changed_columns = match (&event.old_row_payload, &event.new_row_payload) {
            (Some(old), Some(new)) => old
                .columns()
                .iter()
                .zip(new.columns())
                .enumerate()
                .filter(|(_, (old, new))| !same_row_value(&old.value, &new.value))
                .map(|(ordinal, _)| ordinal as u16)
                .collect(),
            _ => (0..layout.columns.len() as u16).collect(),
        };
        event.causality = Some(EventCausality {
            keys,
            changed_columns,
        });
        Ok(event)
    }

    pub async fn read_external_column(
        &self,
        request: &ExternalColumnRead,
        staging: &mut (dyn Write + Send),
    ) -> SyncResult<()> {
        validate_node_id(
            &request.scope.pipeline_id,
            "request.scope.pipeline_id",
            SyncError::InvalidEventOrigin,
        )?;
        validate_node_id(
            &request.scope.source_node_id,
            "request.scope.source_node_id",
            SyncError::InvalidEventOrigin,
        )?;
        let mut verifier = request.verifier()?;
        let layout = self
            .row_layouts
            .get(&request.key.table_name)
            .ok_or_else(|| SyncError::SchemaMismatch("unknown external column mapping".into()))?;
        let ordinal = usize::from(request.column_ordinal);
        let (column, tag) = layout.columns.get(ordinal).ok_or_else(external_mismatch)?;
        if !is_external_column(column)
            || request.mapping_fingerprint != layout.fingerprint
            || request.expected_version.version != request.event.event_id
            || request.expected_version.generation != self.source_generation
            || request.chunk_bytes.get() > layout.payload.external_read_chunk_bytes
        {
            return Err(external_mismatch());
        }
        let (source, predicate, key_params) =
            row_key_predicate(&self.schema_name, &layout.table, &request.key.pk)?;
        let key = request.key.pk.encode()?;
        let mut conn = self.get_conn().await?;
        let mut tx = conn
            .start_transaction(consistent_read())
            .await
            .map_err(map_mysql_error)?;
        self.require_generation(&mut tx).await?;

        // Enforce packet budget before querying any row image from `sync_outbox`.
        let packet = self.effective_packet_limit(&mut tx).await?;
        if (request.chunk_bytes.get() as u64)
            .saturating_add(super::metadata::EXTERNAL_PACKET_OVERHEAD)
            > packet
        {
            return Err(SyncError::PayloadLimitExceeded(
                "external MySQL chunk exceeds max_allowed_packet".into(),
            ));
        }

        let max_row_bytes = (layout.payload.max_inline_row_bytes as u64)
            .min(packet.saturating_sub(super::metadata::EXTERNAL_PACKET_OVERHEAD));
        let outbox = quote_qualified_table(&self.schema_name, &self.outbox_table)?;
        let wire: Vec<u8> = tx.exec_first(format!(
            "SELECT `new_row_payload` FROM {outbox} WHERE `id` = ? AND BINARY `table_name` = BINARY ? \
             AND BINARY `origin_node_id` = BINARY ? AND `capture_generation` = ? AND `new_pk_payload` = ? \
             AND OCTET_LENGTH(`new_row_payload`) <= ?"
        ), (request.event.event_id, &request.key.table_name, &request.scope.source_node_id, self.source_generation, &key, max_row_bytes))
            .await.map_err(map_mysql_error)?.ok_or_else(external_mismatch)?;
        let image = decode_row_image(Value::Bytes(wire), layout)?.ok_or_else(external_mismatch)?;
        if image.columns()[ordinal].value
            != (RowColumnValue::ExternalDigest {
                byte_len: request.byte_len,
                sha256: request.sha256,
            })
        {
            return Err(external_mismatch());
        }
        let versions = quote_qualified_table(&self.schema_name, CAPTURE_VERSIONS_TABLE)?;
        let key_digest: [u8; 32] = Sha256::digest(&key).into();
        let version: u64 = tx.exec_first(format!(
            "SELECT `local_version` FROM {versions} WHERE `table_name` = ? AND `key_digest` = ? \
             AND `key_payload` = ? AND `source_generation` = ? AND `current_image` = 1"
        ), (request.key.table_name.as_bytes(), key_digest.as_slice(), &key, self.source_generation))
            .await.map_err(map_mysql_error)?.ok_or_else(external_mismatch)?;
        if version != request.expected_version.version {
            return Err(external_mismatch());
        }
        let reference = quote_mysql_identifier(&column.name)?;
        let bytes = canonical_row_bytes(&reference, *tag);
        let len: Option<u64> = tx
            .exec_first(
                format!("SELECT OCTET_LENGTH({bytes}) FROM {source} WHERE {predicate}"),
                Params::Positional(key_params.clone()),
            )
            .await
            .map_err(map_mysql_error)?
            .ok_or_else(external_mismatch)?;
        if len != Some(request.byte_len) {
            return Err(external_mismatch());
        }
        let chunk_sql = format!("SELECT SUBSTRING({bytes}, ?, ?) FROM {source} WHERE {predicate}");
        let mut offset = 0;
        while offset < request.byte_len {
            let remaining = request.byte_len - offset;
            let len = remaining.min(request.chunk_bytes.get() as u64);
            let mut params = vec![Value::UInt(offset + 1), Value::UInt(len)];
            params.extend_from_slice(&key_params);
            let chunk: Vec<u8> = tx
                .exec_first(&chunk_sql, Params::Positional(params))
                .await
                .map_err(map_mysql_error)?
                .ok_or_else(external_mismatch)?;
            if chunk.len() as u64 != len {
                return Err(external_mismatch());
            }
            verifier.update(&chunk)?;
            staging
                .write_all(&chunk)
                .map_err(|error| SyncError::SerializationError(error.into()))?;
            offset += len;
        }
        verifier.finish(RowVersion {
            generation: self.source_generation,
            version,
        })?;
        tx.commit().await.map_err(map_mysql_error)
    }

    async fn require_generation(&self, conn: &mut impl Queryable) -> SyncResult<()> {
        let meta = read_outbox_meta_on_conn(
            conn,
            &self.schema_name,
            &self.outbox_meta_table,
            self.link_scope(),
        )
        .await?;
        if meta.source_generation != self.source_generation {
            return Err(SyncError::LeaseLost(
                "MySQL Outbox generation changed".into(),
            ));
        }
        Ok(())
    }

    async fn require_generation_for_scope(
        &self,
        conn: &mut impl Queryable,
        scope: (&str, &str, &str),
    ) -> SyncResult<()> {
        let meta = read_outbox_meta_on_conn(
            conn,
            &self.schema_name,
            &self.outbox_meta_table,
            Some(scope),
        )
        .await?;
        if meta.source_generation != self.source_generation {
            return Err(SyncError::LeaseLost(
                "MySQL Outbox generation changed".into(),
            ));
        }
        Ok(())
    }

    fn link_scope(&self) -> Option<(&str, &str, &str)> {
        self.link_scope
            .as_ref()
            .map(|(p, s, t)| (p.as_str(), s.as_str(), t.as_str()))
    }

    /// Re-queries live `@@SESSION.max_allowed_packet` and `@@GLOBAL.max_allowed_packet` against
    /// a connection (picking up any pool replacement after `reconnect()`) and returns the
    /// effective minimum with the preflight-verified packet budget.
    pub async fn refresh_packet_limit(&self) -> SyncResult<u64> {
        let mut conn = self.get_conn().await?;
        self.effective_packet_limit(&mut conn).await
    }

    pub fn last_live_packet_limit(&self) -> Option<u64> {
        match self
            .reconnect_state
            .live_packet_limit
            .load(Ordering::Acquire)
        {
            0 => None,
            v => Some(v),
        }
    }

    pub fn reconnect_requery_count(&self) -> u64 {
        self.reconnect_state
            .reconnect_requeries
            .load(Ordering::Acquire)
    }

    async fn effective_packet_limit(&self, conn: &mut impl Queryable) -> SyncResult<u64> {
        let verified_budget = if self.is_bidirectional() {
            Some(
                self.verified_packet_budget
                    .ok_or_else(|| {
                        SyncError::ConfigurationError(
                            "bidirectional MySQL reader requires a preflight-verified packet budget"
                                .into(),
                        )
                    })?
                    .shared_max_allowed_packet(),
            )
        } else {
            self.verified_packet_budget
                .map(|budget| budget.shared_max_allowed_packet())
        };
        let (session_packet, global_packet): (u64, u64) = conn
            .query_first("SELECT @@SESSION.max_allowed_packet, @@GLOBAL.max_allowed_packet")
            .await
            .map_err(map_mysql_error)?
            .ok_or_else(|| SyncError::SchemaMismatch("missing MySQL packet limit".into()))?;
        let live = session_packet.min(global_packet);
        self.reconnect_state
            .live_packet_limit
            .store(live, Ordering::Release);
        if let ReaderConnection::Connector(connector) = &self.connection {
            let current_epoch = connector.pool_epoch();
            let prev = self
                .reconnect_state
                .last_pool_epoch
                .swap(current_epoch, Ordering::AcqRel);
            if current_epoch != prev {
                self.reconnect_state
                    .reconnect_requeries
                    .fetch_add(1, Ordering::AcqRel);
            }
        }
        Ok(live.min(verified_budget.unwrap_or(u64::MAX)))
    }

    /// Converts a bidirectional [`OutboxEvent`] returned by [`Self::poll_bidirectional`] into
    /// core [`EventChangeMapping`] entries without falling back to one-way current-row lookups.
    pub fn bidirectional_changes(
        &self,
        event: &OutboxEvent,
    ) -> SyncResult<Vec<EventChangeMapping>> {
        if !self.is_bidirectional() {
            return Err(SyncError::UnsupportedOperation(
                "bidirectional_changes requires bidirectional row layouts".into(),
            ));
        }
        let origin = event.origin_node_id.as_deref().ok_or_else(|| {
            SyncError::InvalidEventOrigin(format!(
                "bidirectional event {} is missing origin_node_id",
                event.event_id
            ))
        })?;
        validate_node_id(
            origin,
            "event.origin_node_id",
            SyncError::InvalidEventOrigin,
        )?;
        validate_event_for_resolution(event, self.source_generation)?;
        let layout = self.row_layouts.get(&event.table_name).ok_or_else(|| {
            SyncError::SchemaMismatch(format!(
                "source table `{}` is not registered in MySql55Reader bidirectional layouts",
                event.table_name
            ))
        })?;
        let bool_cols = self.bool_columns.get(&event.table_name);
        let affected_pks: Vec<&PkPayload> = event.affected_keys()?.collect();
        if affected_pks.is_empty() {
            return Err(SyncError::DataConversionError(format!(
                "event {} on table `{}` has no affected primary keys",
                event.event_id, event.table_name
            )));
        }

        let mut mappings = Vec::with_capacity(affected_pks.len());
        for pk in affected_pks {
            let pk_values = decode_pk_values(&layout.table, pk, bool_cols)?;
            let is_delete = event.op_type == OpType::Delete
                || (event.op_type == OpType::Update && event.new_pk.as_ref() != Some(pk));
            let change = if is_delete {
                ChangeRow {
                    table_name: event.table_name.clone(),
                    op_type: OpType::Delete,
                    pk_values,
                    values: IndexMap::new(),
                }
            } else {
                let image = event.new_row_payload.as_ref().ok_or_else(|| {
                    SyncError::PayloadVerificationFailed(format!(
                        "bidirectional event {} on `{}` is missing new_row_payload",
                        event.event_id, event.table_name
                    ))
                })?;
                if image.mapping_fingerprint() != layout.fingerprint
                    || image.columns().len() != layout.columns.len()
                {
                    return Err(SyncError::SchemaMismatch(format!(
                        "bidirectional event {} row payload does not match layout for `{}`",
                        event.event_id, event.table_name
                    )));
                }
                let mut values = IndexMap::with_capacity(layout.columns.len());
                for ((col_schema, expected_tag), row_col) in
                    layout.columns.iter().zip(image.columns())
                {
                    if row_col.type_tag != *expected_tag {
                        return Err(SyncError::SchemaMismatch(format!(
                            "column `{}` type tag mismatch in bidirectional event {}",
                            col_schema.name, event.event_id
                        )));
                    }
                    let is_bool = is_column_bool(col_schema, bool_cols);
                    if let Some(sync_val) = row_column_to_sync_value(row_col, col_schema, is_bool)?
                    {
                        values.insert(col_schema.name.clone(), sync_val);
                    }
                }
                let op_type =
                    if event.op_type == OpType::Insert || event.old_pk.as_ref() != Some(pk) {
                        OpType::Insert
                    } else {
                        OpType::Update
                    };
                ChangeRow {
                    table_name: event.table_name.clone(),
                    op_type,
                    pk_values,
                    values,
                }
            };
            mappings.push(EventChangeMapping {
                source_key: AffectedKey {
                    table_name: event.table_name.clone(),
                    pk: pk.clone(),
                },
                change,
                source_event_ids: vec![event.event_id],
            });
        }
        ensure_non_empty_mappings(event, &mappings)?;
        Ok(mappings)
    }

    /// Resolves every primary key affected by `event` against current committed MySQL state
    /// (`SPEC.md` Sections 3.5 & 6.5).
    ///
    /// - Single and composite primary keys are looked up via parameterized queries.
    /// - Primary-key changes (`old_pk != new_pk`) resolve both the old key and the new key.
    /// - Existing source rows produce `OpType::Update` (UPSERT); missing rows produce `OpType::Delete`.
    /// - Guarantees a non-empty `Vec<EventChangeMapping>` whose keys match `event.affected_keys()`.
    pub async fn resolve_event(&self, event: &OutboxEvent) -> SyncResult<Vec<EventChangeMapping>> {
        if self.row_layouts.contains_key(&event.table_name)
            || event.old_row_payload.is_some()
            || event.new_row_payload.is_some()
            || event.causality.is_some()
        {
            return Err(SyncError::UnsupportedOperation(
                "bidirectional row images cannot use one-way current-row resolution".into(),
            ));
        }
        if let Some(origin) = event.origin_node_id.as_deref() {
            validate_node_id(
                origin,
                "event.origin_node_id",
                SyncError::InvalidEventOrigin,
            )?;
            if let Some((_, expected_source, _)) = self.link_scope()
                && origin != expected_source
            {
                return Err(SyncError::InvalidEventOrigin(format!(
                    "one-way event {} origin {:?} does not match source node {:?}",
                    event.event_id, origin, expected_source
                )));
            }
        }
        validate_event_for_resolution(event, self.source_generation)?;

        let table_schema = self.table_schemas.get(&event.table_name).ok_or_else(|| {
            SyncError::SchemaMismatch(format!(
                "source table `{}` is not registered in MySql55Reader",
                event.table_name
            ))
        })?;

        let affected_pks: Vec<&PkPayload> = event.affected_keys()?.collect();
        if affected_pks.is_empty() {
            return Err(SyncError::DataConversionError(format!(
                "event {} on table `{}` has no affected primary keys",
                event.event_id, event.table_name
            )));
        }

        // Validate every affected key and build all parameterized lookup queries before querying DB.
        let mut planned_lookups = Vec::with_capacity(affected_pks.len());
        for pk in affected_pks {
            let query = build_row_lookup_query(&self.schema_name, table_schema, pk)?;
            planned_lookups.push((pk, query));
        }

        let bool_cols = self.bool_columns.get(&event.table_name);
        let mut conn = self.get_conn().await?;

        let mut mappings = Vec::with_capacity(planned_lookups.len());
        for (pk, query) in planned_lookups {
            // Each exec_first runs as an independent autocommit read (fresh committed view, SPEC §3.5).
            let maybe_row: Option<Row> = conn
                .exec_first(&query.sql, Params::Positional(query.params))
                .await
                .map_err(map_mysql_error)?;
            let raw_values = maybe_row
                .map(|row| extract_row_values(row, table_schema.columns.len()))
                .transpose()?;
            let mapping = build_event_change_mapping(
                event,
                table_schema,
                pk,
                raw_values,
                bool_cols,
                self.session_offset,
            )?;
            mappings.push(mapping);
        }

        ensure_non_empty_mappings(event, &mappings)?;
        Ok(mappings)
    }

    /// Reads the singleton metadata row (`WHERE id = 1`) from `sync_outbox_meta`.
    pub async fn read_outbox_meta(&self) -> SyncResult<OutboxMetaRecord> {
        let mut conn = self.get_conn().await?;
        read_outbox_meta_on_conn(
            &mut conn,
            &self.schema_name,
            &self.outbox_meta_table,
            self.link_scope(),
        )
        .await
    }

    /// Reads GAP-01 watermark state from `sync_outbox`, `sync_outbox_meta` (`WHERE id = 1`),
    /// and `INFORMATION_SCHEMA.TABLES.AUTO_INCREMENT` (`SPEC.md` Section 7.1.1).
    pub async fn outbox_watermark(&self) -> SyncResult<OutboxWatermark> {
        let max_id_sql = build_outbox_max_id_sql(&self.schema_name, &self.outbox_table)?;
        let auto_inc_sql = build_auto_increment_sql();

        let mut conn = self.get_conn().await?;

        let meta = read_outbox_meta_on_conn(
            &mut conn,
            &self.schema_name,
            &self.outbox_meta_table,
            self.link_scope(),
        )
        .await?;

        let max_id_row: Option<Row> = conn
            .query_first(&max_id_sql)
            .await
            .map_err(map_mysql_error)?;
        let outbox_max_id = match max_id_row {
            Some(row) => {
                let mut values = extract_row_values(row, 1)?;
                parse_optional_u64(values.remove(0), "sync_outbox.max_event_id")?
            }
            None => None,
        };

        let auto_inc_row: Option<Row> = conn
            .exec_first(
                auto_inc_sql,
                Params::Positional(vec![
                    Value::Bytes(self.schema_name.as_bytes().to_vec()),
                    Value::Bytes(self.outbox_table.as_bytes().to_vec()),
                ]),
            )
            .await
            .map_err(map_mysql_error)?;
        let auto_inc_row = auto_inc_row.ok_or_else(|| {
            SyncError::SchemaMismatch(format!(
                "outbox table `{}`.`{}` was not found in INFORMATION_SCHEMA.TABLES",
                self.schema_name, self.outbox_table
            ))
        })?;
        let mut auto_inc_values = extract_row_values(auto_inc_row, 1)?;
        let auto_increment = parse_optional_u64(
            auto_inc_values.remove(0),
            "INFORMATION_SCHEMA.TABLES.AUTO_INCREMENT",
        )?;

        compute_outbox_watermark(
            meta.source_generation,
            meta.high_water_mark,
            outbox_max_id,
            auto_increment,
        )
    }
}

async fn read_outbox_meta_on_conn(
    conn: &mut impl Queryable,
    schema_name: &str,
    meta_table: &str,
    expected_scope: Option<(&str, &str, &str)>,
) -> SyncResult<OutboxMetaRecord> {
    let meta_sql = build_outbox_meta_sql(schema_name, meta_table)?;
    let meta_row: Option<Row> = conn.query_first(&meta_sql).await.map_err(map_mysql_error)?;
    let meta_row = meta_row.ok_or_else(|| {
        SyncError::SchemaMismatch(format!(
            "singleton control row (id = 1) missing from `{schema_name}`.`{meta_table}`"
        ))
    })?;
    let mut values = extract_row_values(meta_row, 5)?;
    let pipeline_id = parse_required_utf8_string(values.remove(0), "sync_outbox_meta.pipeline_id")?;
    let source_node_id =
        parse_required_utf8_string(values.remove(0), "sync_outbox_meta.source_node_id")?;
    let target_node_id =
        parse_required_utf8_string(values.remove(0), "sync_outbox_meta.target_node_id")?;
    validate_outbox_meta_binding(
        &pipeline_id,
        &source_node_id,
        &target_node_id,
        expected_scope,
        SyncError::LeaseLost,
    )?;
    let source_generation =
        parse_required_u64(values.remove(0), "sync_outbox_meta.source_generation")?;
    let high_water_mark = parse_required_u64(values.remove(0), "sync_outbox_meta.high_water_mark")?;
    Ok(OutboxMetaRecord {
        pipeline_id,
        source_node_id,
        target_node_id,
        source_generation,
        high_water_mark,
    })
}

fn consistent_read() -> TxOpts {
    let mut opts = TxOpts::default();
    opts.with_isolation_level(IsolationLevel::RepeatableRead)
        .with_consistent_snapshot(true);
    opts
}

// Two bounded PkPayloads, three UTF-8 identifiers, two peer baselines and framing.
pub(crate) const POLL_PACKET_OVERHEAD: u64 =
    2 * MAX_PK_PAYLOAD_BYTES as u64 + 3 * 512 + 2 * 80 + 256;
pub(crate) const POLL_IMAGE_COUNT: u64 = 4;

// SPEC §20 N-4 (D-5): Decodes the frozen V1 80-byte `peer_baseline` layout
// (`peer_generation(8B BE) || peer_version(8B BE) || mapping_fingerprint(32B) || peer_image_digest(32B)`),
// implicitly bound to the single peer of the active link; V2 migrates to multi-peer vectors on generation switch.
fn decode_peer_baseline(
    value: Value,
    peer_row: Value,
    layout: &MySql55RowLayout,
) -> SyncResult<Option<(RowVersion, PeerImageEvidence)>> {
    let bytes = match value {
        Value::NULL if peer_row == Value::NULL => return Ok(None),
        Value::Bytes(bytes) if bytes.len() == super::apply_guard::PEER_BASELINE_WIRE_BYTES => {
            bytes
        }
        _ => {
            return Err(SyncError::PayloadVerificationFailed(
                "invalid captured peer baseline length".into(),
            ));
        }
    };
    let generation = u64::from_be_bytes(bytes[..8].try_into().unwrap());
    let version = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
    if generation == 0 || bytes[16..48] != layout.fingerprint.0 {
        return Err(SyncError::SchemaMismatch(
            "captured peer baseline has no generation or a different mapping fingerprint".into(),
        ));
    }
    let digest = match &peer_row {
        Value::Bytes(row) => Sha256::digest(row).into(),
        Value::NULL => PeerImageEvidence::tombstone_digest(),
        _ => {
            return Err(SyncError::PayloadVerificationFailed(
                "invalid captured MySQL peer row".into(),
            ));
        }
    };
    if bytes[48..] != digest {
        return Err(SyncError::PayloadVerificationFailed(
            "captured MySQL peer row does not match its digest".into(),
        ));
    }
    let row = decode_row_image(peer_row, layout)?;
    Ok(Some((
        RowVersion {
            generation,
            version,
        },
        PeerImageEvidence {
            mapping_fingerprint: layout.fingerprint,
            image_digest: digest,
            row,
            absent_proof: None,
        },
    )))
}

fn external_mismatch() -> SyncError {
    SyncError::PayloadVerificationFailed(
        "MySQL external read does not match the event key, version or digest".into(),
    )
}

fn decode_row_image(value: Value, layout: &MySql55RowLayout) -> SyncResult<Option<RowPayload>> {
    match value {
        Value::NULL => Ok(None),
        Value::Bytes(bytes) => {
            let row = RowPayload::decode(&bytes, &layout.fingerprint, layout.limits())?;
            row.validate_column_types(
                &layout
                    .columns
                    .iter()
                    .map(|(_, tag)| *tag)
                    .collect::<Vec<_>>(),
            )?;
            Ok(Some(row))
        }
        _ => Err(SyncError::DataConversionError(
            "invalid MySQL binary row image".into(),
        )),
    }
}

fn same_row_value(old: &RowColumnValue, new: &RowColumnValue) -> bool {
    match (old, new) {
        (RowColumnValue::Inline(bytes), RowColumnValue::ExternalDigest { byte_len, sha256 })
        | (RowColumnValue::ExternalDigest { byte_len, sha256 }, RowColumnValue::Inline(bytes)) => {
            let hash: [u8; 32] = Sha256::digest(bytes).into();
            bytes.len() as u64 == *byte_len && &hash == sha256
        }
        _ => old == new,
    }
}

/// Validates a MySQL 5.5 identifier (non-empty, `<= 64` BMP characters, no NUL/control chars,
/// no trailing space per MySQL 5.5 identifier rules and `character_set_system = utf8`).
pub fn validate_mysql_identifier(ident: &str) -> SyncResult<()> {
    if ident.is_empty() {
        return Err(SyncError::ConfigurationError(
            "MySQL identifier must not be empty".into(),
        ));
    }
    let char_count = ident.chars().count();
    if char_count > MAX_MYSQL_IDENTIFIER_CHARS {
        return Err(SyncError::ConfigurationError(format!(
            "MySQL identifier `{ident}` exceeds {MAX_MYSQL_IDENTIFIER_CHARS} characters"
        )));
    }
    if ident.ends_with(' ') {
        return Err(SyncError::ConfigurationError(format!(
            "MySQL identifier `{ident}` must not end with a space"
        )));
    }
    for ch in ident.chars() {
        if ch == '\0' || ch.is_control() || (ch as u32) > 0xFFFF {
            return Err(SyncError::ConfigurationError(format!(
                "MySQL identifier `{ident}` contains an unsupported character U+{:04X}",
                ch as u32
            )));
        }
    }
    Ok(())
}

/// Validates and safely backtick-quotes a MySQL 5.5 identifier.
pub fn quote_mysql_identifier(ident: &str) -> SyncResult<String> {
    validate_mysql_identifier(ident)?;
    let escaped = ident.replace('`', "``");
    Ok(format!("`{escaped}`"))
}

/// Quotes a schema-qualified MySQL table name (`` `schema`.`table` ``).
pub fn quote_qualified_table(schema_name: &str, table_name: &str) -> SyncResult<String> {
    let quoted_schema = quote_mysql_identifier(schema_name)?;
    let quoted_table = quote_mysql_identifier(table_name)?;
    Ok(format!("{quoted_schema}.{quoted_table}"))
}

/// Builds the `SPEC.md` §3.3 pending outbox poll query.
///
/// Strictly scans `status = 0 AND next_attempt_at <= NOW() ORDER BY next_attempt_at, id LIMIT ?`
/// without any `id > last_id` or `MAX(id)` checkpoint predicate.
pub fn build_poll_pending_sql(schema_name: &str, outbox_table: &str) -> SyncResult<String> {
    build_poll_pending_filtered_sql(schema_name, outbox_table, None)
}

/// Builds the parameterized `SPEC.md` §3.3 & §9.7 pending outbox poll query with an optional
/// `AND BINARY table_name IN (?, ...)` filter (`T-1`).
pub fn build_poll_pending_filtered_sql(
    schema_name: &str,
    outbox_table: &str,
    table_filter_count: Option<usize>,
) -> SyncResult<String> {
    let qualified = quote_qualified_table(schema_name, outbox_table)?;
    let filter_clause = match table_filter_count {
        Some(0) => {
            return Err(SyncError::ConfigurationError(
                "filtered poll SQL requires at least one table when Some".into(),
            ));
        }
        Some(n) => {
            let placeholders = vec!["?"; n].join(", ");
            format!(" AND BINARY `table_name` IN ({placeholders})")
        }
        None => String::new(),
    };
    Ok(format!(
        "SELECT `id`, `table_name`, `op_type`, `old_pk_payload`, `new_pk_payload`, `created_at` \
         FROM {qualified} \
         WHERE `status` = {OUTBOX_STATUS_PENDING} AND `next_attempt_at` <= NOW(){filter_clause} \
         ORDER BY `next_attempt_at`, `id` \
         LIMIT ?"
    ))
}

/// Builds the `SELECT MAX(id)` query against `sync_outbox` for GAP-01 watermark checks.
pub fn build_outbox_max_id_sql(schema_name: &str, outbox_table: &str) -> SyncResult<String> {
    let qualified = quote_qualified_table(schema_name, outbox_table)?;
    Ok(format!(
        "SELECT MAX(`id`) AS `max_event_id` FROM {qualified}"
    ))
}

/// Builds the singleton metadata query against `sync_outbox_meta` (`WHERE id = 1`).
pub fn build_outbox_meta_sql(schema_name: &str, meta_table: &str) -> SyncResult<String> {
    let qualified = quote_qualified_table(schema_name, meta_table)?;
    Ok(format!(
        "SELECT `pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, `high_water_mark` \
         FROM {qualified} WHERE `id` = 1"
    ))
}

/// Returns the parameterized query for reading `AUTO_INCREMENT` from `INFORMATION_SCHEMA.TABLES`.
///
/// Uses `BINARY` comparisons to avoid case-insensitive collation ambiguity on Linux (`mysql55_compatibility.md` §7.4).
pub const fn build_auto_increment_sql() -> &'static str {
    "SELECT `AUTO_INCREMENT` FROM `INFORMATION_SCHEMA`.`TABLES` \
     WHERE BINARY `TABLE_SCHEMA` = ? AND BINARY `TABLE_NAME` = ?"
}

/// Builds a fully parameterized `SELECT ... FROM schema.table WHERE pk1 = ? [AND pk2 = ?] LIMIT 1`
/// query for looking up current source row state by single or composite primary key.
///
/// User primary-key values are never interpolated into the SQL string; every predicate value is
/// bound as a positional [`mysql_async::Value`].
pub fn build_row_lookup_query(
    default_schema: &str,
    table: &TableSchema,
    pk: &PkPayload,
) -> SyncResult<LookupQuery> {
    let (qualified_table, predicate, params) = row_key_predicate(default_schema, table, pk)?;
    let select_cols = table
        .columns
        .iter()
        .map(|column| quote_mysql_identifier(&column.name))
        .collect::<SyncResult<Vec<_>>>()?;
    let sql = format!(
        "SELECT {} FROM {qualified_table} WHERE {predicate} LIMIT 1",
        select_cols.join(", ")
    );
    Ok(LookupQuery { sql, params })
}

pub(crate) fn row_key_predicate(
    default_schema: &str,
    table: &TableSchema,
    pk: &PkPayload,
) -> SyncResult<(String, String, Vec<Value>)> {
    validate_table_schema(table, default_schema)?;
    pk.encode()?;

    if pk.components.len() != table.primary_key.len() {
        return Err(SyncError::DataConversionError(format!(
            "PkPayload for table `{}` has {} components, expected {} primary key columns",
            table.table_name,
            pk.components.len(),
            table.primary_key.len()
        )));
    }

    let effective_schema = if table.schema_name.is_empty() {
        default_schema
    } else {
        table.schema_name.as_str()
    };
    let qualified_table = quote_qualified_table(effective_schema, &table.table_name)?;

    let mut predicates = Vec::with_capacity(table.primary_key.len());
    let mut params = Vec::with_capacity(table.primary_key.len());

    for (pk_col_name, component) in table.primary_key.iter().zip(&pk.components) {
        let col_schema = find_column(table, pk_col_name)?;
        validate_pk_component_for_column(component, col_schema, &table.table_name)?;

        let quoted_col = quote_mysql_identifier(pk_col_name)?;
        let (predicate, param) = build_pk_predicate(&quoted_col, component);
        predicates.push(predicate);
        params.push(param);
    }

    Ok((qualified_table, predicates.join(" AND "), params))
}

fn build_pk_predicate(quoted_col: &str, component: &PkComponent) -> (String, Value) {
    match component {
        PkComponent::I64(v) => (format!("{quoted_col} = ?"), Value::Int(*v)),
        PkComponent::U64(v) => (format!("{quoted_col} = ?"), Value::UInt(*v)),
        PkComponent::Utf8String(s) => (
            format!("{quoted_col} = ?"),
            Value::Bytes(s.as_bytes().to_vec()),
        ),
        PkComponent::Bytes(b) => (format!("{quoted_col} = ?"), Value::Bytes(b.clone())),
        PkComponent::Date(s) => (
            format!("{quoted_col} = ?"),
            Value::Bytes(s.as_bytes().to_vec()),
        ),
        PkComponent::DateTime(s) => (
            format!("{quoted_col} = ?"),
            Value::Bytes(s.as_bytes().to_vec()),
        ),
        // Zero TIMESTAMP is uniquely encoded as 0 in PkPayload v1 (`mysql55_compatibility.md` §5.1).
        PkComponent::Timestamp(0) => (
            format!("{quoted_col} = ?"),
            Value::Bytes(b"0000-00-00 00:00:00".to_vec()),
        ),
        // Non-zero TIMESTAMP uses FROM_UNIXTIME(?) so lookup is session-timezone-independent and index-friendly.
        PkComponent::Timestamp(epoch_secs) => (
            format!("{quoted_col} = FROM_UNIXTIME(?)"),
            Value::UInt(*epoch_secs),
        ),
        PkComponent::Decimal(s) => (
            format!("{quoted_col} = ?"),
            Value::Bytes(s.as_bytes().to_vec()),
        ),
    }
}

/// Decodes a raw `sync_outbox` row into a validated [`OutboxEvent`], decoding `old_pk_payload`
/// and `new_pk_payload` via [`PkPayload::decode`] and attaching `source_generation`.
pub fn decode_outbox_row(
    raw: RawOutboxRow,
    source_generation: SourceGeneration,
    session_offset: FixedOffset,
) -> SyncResult<OutboxEvent> {
    let event_id = parse_required_u64(raw.id, "sync_outbox.id")?;
    if event_id == 0 {
        return Err(SyncError::DataConversionError(
            "sync_outbox.id must be positive (>= 1)".into(),
        ));
    }

    let table_name = parse_required_utf8_string(raw.table_name, "sync_outbox.table_name")?;
    if table_name.is_empty() {
        return Err(SyncError::DataConversionError(
            "sync_outbox.table_name must not be empty".into(),
        ));
    }

    let op_str = parse_required_utf8_string(raw.op_type, "sync_outbox.op_type")?;
    let op_type = parse_outbox_op_type(&op_str)?;

    let old_pk = parse_optional_pk_payload(raw.old_pk_payload, "sync_outbox.old_pk_payload")?;
    let new_pk = parse_optional_pk_payload(raw.new_pk_payload, "sync_outbox.new_pk_payload")?;

    let created_naive = parse_naive_datetime(raw.created_at, "sync_outbox.created_at")?;
    let created_at = apply_fixed_offset(created_naive, session_offset, "sync_outbox.created_at")?;

    let event = OutboxEvent {
        event_id,
        source_generation,
        origin_node_id: None,
        old_row_payload: None,
        new_row_payload: None,
        causality: None,
        table_name,
        op_type,
        old_pk,
        new_pk,
        created_at,
    };

    // Enforce SPEC §6.5 & §7.2 event PK shape contract immediately.
    let _ = event.affected_keys()?;
    Ok(event)
}

/// Converts a single lookup result (`Some(row_values)` or `None`) into an [`EventChangeMapping`].
///
/// - When `fetched_values` is `Some`, builds an `OpType::Update` (UPSERT) `ChangeRow` with all
///   table columns converted via [`mysql_value_to_sync_value`] and `pk_values` in key order.
/// - When `fetched_values` is `None`, builds an `OpType::Delete` `ChangeRow` with `pk_values`
///   decoded from `pk` and an empty `values` map.
pub fn build_event_change_mapping(
    event: &OutboxEvent,
    table: &TableSchema,
    pk: &PkPayload,
    fetched_values: Option<Vec<Value>>,
    bool_columns: Option<&HashSet<String>>,
    session_offset: FixedOffset,
) -> SyncResult<EventChangeMapping> {
    let source_key = AffectedKey {
        table_name: event.table_name.clone(),
        pk: pk.clone(),
    };

    let change = match fetched_values {
        Some(raw_values) => {
            if raw_values.len() != table.columns.len() {
                return Err(SyncError::SchemaMismatch(format!(
                    "lookup row for `{}` returned {} columns, expected {}",
                    table.table_name,
                    raw_values.len(),
                    table.columns.len()
                )));
            }

            let mut values = IndexMap::with_capacity(table.columns.len());
            for (col, raw_val) in table.columns.iter().zip(raw_values) {
                let is_bool = is_column_bool(col, bool_columns);
                let sync_val = mysql_value_to_sync_value(raw_val, col, is_bool, session_offset)?;
                values.insert(col.name.clone(), sync_val);
            }

            let mut pk_values = Vec::with_capacity(table.primary_key.len());
            for pk_col in &table.primary_key {
                let val = values.get(pk_col).ok_or_else(|| {
                    SyncError::SchemaMismatch(format!(
                        "primary key column `{pk_col}` missing from resolved row of `{}`",
                        table.table_name
                    ))
                })?;
                if matches!(val, SyncValue::Null) {
                    return Err(SyncError::DataConversionError(format!(
                        "resolved row for `{}` has NULL in primary key column `{pk_col}`",
                        table.table_name
                    )));
                }
                pk_values.push(val.clone());
            }

            ChangeRow {
                table_name: event.table_name.clone(),
                op_type: OpType::Update,
                pk_values,
                values,
            }
        }
        None => {
            let pk_values = decode_pk_values(table, pk, bool_columns)?;
            ChangeRow {
                table_name: event.table_name.clone(),
                op_type: OpType::Delete,
                pk_values,
                values: IndexMap::new(),
            }
        }
    };

    Ok(EventChangeMapping {
        source_key,
        change,
        source_event_ids: vec![event.event_id],
    })
}

fn decode_pk_values(
    table: &TableSchema,
    pk: &PkPayload,
    bool_columns: Option<&HashSet<String>>,
) -> SyncResult<Vec<SyncValue>> {
    if pk.components.len() != table.primary_key.len() {
        return Err(SyncError::DataConversionError(format!(
            "PkPayload for table `{}` has {} components, expected {}",
            table.table_name,
            pk.components.len(),
            table.primary_key.len()
        )));
    }
    let mut pk_values = Vec::with_capacity(table.primary_key.len());
    for (pk_col_name, component) in table.primary_key.iter().zip(&pk.components) {
        let col_schema = find_column(table, pk_col_name)?;
        validate_pk_component_for_column(component, col_schema, &table.table_name)?;
        let is_bool = is_column_bool(col_schema, bool_columns);
        let sync_val = pk_component_to_sync_value(component, col_schema, is_bool)?;
        if matches!(sync_val, SyncValue::Null) {
            return Err(SyncError::DataConversionError(format!(
                "primary key component for `{}`.`{pk_col_name}` resolved to NULL",
                table.table_name
            )));
        }
        pk_values.push(sync_val);
    }
    Ok(pk_values)
}

fn row_column_to_sync_value(
    row_col: &crate::core::row_payload::RowColumn,
    column: &ColumnSchema,
    is_bool: bool,
) -> SyncResult<Option<SyncValue>> {
    use crate::core::row_payload::RowTypeTag;

    let raw = match &row_col.value {
        RowColumnValue::Null => return Ok(Some(SyncValue::Null)),
        RowColumnValue::ExternalDigest { .. } => return Ok(None),
        RowColumnValue::Inline(bytes) => bytes,
    };
    let val = match row_col.type_tag {
        RowTypeTag::I64 => {
            let text = std::str::from_utf8(raw).map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid UTF-8 for column `{}`: {err}",
                    column.name
                ))
            })?;
            let n = text.parse::<i64>().map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid i64 `{text}` for column `{}`: {err}",
                    column.name
                ))
            })?;
            if is_bool {
                match n {
                    0 => SyncValue::Bool(false),
                    1 => SyncValue::Bool(true),
                    other => {
                        return Err(SyncError::DataConversionError(format!(
                            "non-boolean value {other} for column `{}`",
                            column.name
                        )));
                    }
                }
            } else {
                SyncValue::I64(n)
            }
        }
        RowTypeTag::U64 => {
            let text = std::str::from_utf8(raw).map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid UTF-8 for column `{}`: {err}",
                    column.name
                ))
            })?;
            let n = text.parse::<u64>().map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid u64 `{text}` for column `{}`: {err}",
                    column.name
                ))
            })?;
            if is_bool {
                match n {
                    0 => SyncValue::Bool(false),
                    1 => SyncValue::Bool(true),
                    other => {
                        return Err(SyncError::DataConversionError(format!(
                            "non-boolean value {other} for column `{}`",
                            column.name
                        )));
                    }
                }
            } else {
                SyncValue::U64(n)
            }
        }
        RowTypeTag::Bool => match raw.as_slice() {
            b"0" | [0] => SyncValue::Bool(false),
            b"1" | [1] => SyncValue::Bool(true),
            _ => {
                return Err(SyncError::DataConversionError(format!(
                    "invalid bool payload for column `{}`",
                    column.name
                )));
            }
        },
        RowTypeTag::F64 => {
            let text = std::str::from_utf8(raw).map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid UTF-8 for column `{}`: {err}",
                    column.name
                ))
            })?;
            let f = text.parse::<f64>().map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid f64 `{text}` for column `{}`: {err}",
                    column.name
                ))
            })?;
            if !f.is_finite() {
                return Err(SyncError::DataConversionError(format!(
                    "non-finite f64 for column `{}`",
                    column.name
                )));
            }
            SyncValue::F64(f)
        }
        RowTypeTag::Decimal => {
            validate_decimal_column_precision(column)?;
            let text = std::str::from_utf8(raw).map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid UTF-8 for column `{}`: {err}",
                    column.name
                ))
            })?;
            let dec = Decimal::from_str_exact(text).map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid decimal `{text}` for column `{}`: {err}",
                    column.name
                ))
            })?;
            SyncValue::Decimal(dec)
        }
        RowTypeTag::Text => {
            let text = String::from_utf8(raw.clone()).map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid UTF-8 for column `{}`: {err}",
                    column.name
                ))
            })?;
            SyncValue::String(text)
        }
        RowTypeTag::Bytes => SyncValue::Bytes(raw.clone()),
        RowTypeTag::Date => {
            let text = std::str::from_utf8(raw).map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid UTF-8 for column `{}`: {err}",
                    column.name
                ))
            })?;
            let date = NaiveDate::parse_from_str(text, "%Y-%m-%d").map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid date `{text}` for column `{}`: {err}",
                    column.name
                ))
            })?;
            SyncValue::NaiveDate(date)
        }
        RowTypeTag::DateTime => {
            let text = std::str::from_utf8(raw).map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid UTF-8 for column `{}`: {err}",
                    column.name
                ))
            })?;
            let dt = NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S").map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid datetime `{text}` for column `{}`: {err}",
                    column.name
                ))
            })?;
            SyncValue::NaiveDateTime(dt)
        }
        RowTypeTag::Timestamp => {
            let text = std::str::from_utf8(raw).map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid UTF-8 for column `{}`: {err}",
                    column.name
                ))
            })?;
            let secs = text.parse::<i64>().map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid timestamp `{text}` for column `{}`: {err}",
                    column.name
                ))
            })?;
            let dt = DateTime::<Utc>::from_timestamp(secs, 0).ok_or_else(|| {
                SyncError::DataConversionError(format!(
                    "out-of-range timestamp `{secs}` for column `{}`",
                    column.name
                ))
            })?;
            SyncValue::DateTime(dt)
        }
    };
    Ok(Some(val))
}

/// Resolves an [`OutboxEvent`] using a caller-provided lookup callback.
///
/// This pure helper mirrors [`MySql55Reader::resolve_event`] so single/composite PK lookups,
/// PK-change resolution (`old_pk != new_pk`), DELETE/UPSERT semantics, and non-empty contracts
/// can be verified deterministically in unit tests without requiring a live MySQL instance.
pub fn resolve_event_with_lookup<F>(
    event: &OutboxEvent,
    expected_generation: SourceGeneration,
    default_schema: &str,
    table_schema: &TableSchema,
    bool_columns: Option<&HashSet<String>>,
    session_offset: FixedOffset,
    mut lookup_fn: F,
) -> SyncResult<Vec<EventChangeMapping>>
where
    F: FnMut(&PkPayload, &LookupQuery) -> SyncResult<Option<Vec<Value>>>,
{
    validate_event_for_resolution(event, expected_generation)?;
    if event.table_name != table_schema.table_name {
        return Err(SyncError::SchemaMismatch(format!(
            "event {} targets table `{}`, but schema is for `{}`",
            event.event_id, event.table_name, table_schema.table_name
        )));
    }

    let affected_pks: Vec<&PkPayload> = event.affected_keys()?.collect();
    if affected_pks.is_empty() {
        return Err(SyncError::DataConversionError(format!(
            "event {} on table `{}` has no affected primary keys",
            event.event_id, event.table_name
        )));
    }

    let mut mappings = Vec::with_capacity(affected_pks.len());
    for pk in affected_pks {
        let query = build_row_lookup_query(default_schema, table_schema, pk)?;
        let fetched_values = lookup_fn(pk, &query)?;
        let mapping = build_event_change_mapping(
            event,
            table_schema,
            pk,
            fetched_values,
            bool_columns,
            session_offset,
        )?;
        mappings.push(mapping);
    }

    ensure_non_empty_mappings(event, &mappings)?;
    Ok(mappings)
}

/// Computes and validates a GAP-01 [`OutboxWatermark`] from `sync_outbox_meta`,
/// `sync_outbox` `MAX(id)`, and `INFORMATION_SCHEMA.TABLES.AUTO_INCREMENT` (`SPEC.md` §7.1.1).
pub fn compute_outbox_watermark(
    source_generation: SourceGeneration,
    persisted_high_water_mark: u64,
    outbox_max_id: Option<u64>,
    auto_increment: Option<u64>,
) -> SyncResult<OutboxWatermark> {
    let observed_max = outbox_max_id.unwrap_or(0);
    if observed_max < persisted_high_water_mark {
        return Err(SyncError::SchemaMismatch(format!(
            "GAP-01 outbox continuity violation: sync_outbox MAX(id) ({observed_max}) is below \
             persisted sync_outbox_meta.high_water_mark ({persisted_high_water_mark})"
        )));
    }

    let next_event_id = if outbox_max_id == Some(u64::MAX) {
        // BIGINT UNSIGNED ID space is exhausted; no further ID can be allocated safely.
        None
    } else {
        let next = auto_increment.ok_or_else(|| {
            SyncError::SchemaMismatch(
                "GAP-01 outbox continuity check failed: sync_outbox AUTO_INCREMENT metadata is NULL"
                    .into(),
            )
        })?;
        if next == 0 || next <= observed_max {
            return Err(SyncError::SchemaMismatch(format!(
                "GAP-01 outbox continuity violation: sync_outbox AUTO_INCREMENT ({next}) is not \
                 strictly greater than MAX(id) ({observed_max})"
            )));
        }
        Some(next)
    };

    Ok(OutboxWatermark {
        source_generation,
        max_event_id: outbox_max_id,
        next_event_id,
    })
}

/// Converts a [`mysql_async::Value`] into a [`SyncValue`] according to [`ColumnSchema`] without
/// unchecked lossy casts (`SPEC.md` Sections 6.3 & 10).
pub fn mysql_value_to_sync_value(
    value: Value,
    column: &ColumnSchema,
    is_bool: bool,
    session_offset: FixedOffset,
) -> SyncResult<SyncValue> {
    if matches!(value, Value::NULL) {
        return Ok(SyncValue::Null);
    }

    let sql_type = normalize_mysql_type(&column.data_type);

    if is_bool || matches!(sql_type.as_str(), "bool" | "boolean") {
        return parse_strict_bool(value, &column.name).map(SyncValue::Bool);
    }

    match sql_type.as_str() {
        "tinyint" | "smallint" | "mediumint" | "int" | "integer" | "bigint" | "year" => {
            if column.unsigned {
                parse_required_u64(value, &column.name).map(SyncValue::U64)
            } else {
                parse_required_i64(value, &column.name).map(SyncValue::I64)
            }
        }
        "float" | "double" | "double precision" | "real" => {
            parse_finite_f64(value, &column.name).map(SyncValue::F64)
        }
        "decimal" | "numeric" | "dec" | "fixed" => {
            validate_decimal_column_precision(column)?;
            parse_exact_decimal(value, &column.name).map(SyncValue::Decimal)
        }
        "char" | "varchar" | "tinytext" | "text" | "mediumtext" | "longtext" | "enum" | "set" => {
            parse_required_utf8_string(value, &column.name).map(SyncValue::String)
        }
        "binary" | "varbinary" | "tinyblob" | "blob" | "mediumblob" | "longblob" | "bit" => {
            match value {
                Value::Bytes(bytes) => Ok(SyncValue::Bytes(bytes)),
                other => Err(SyncError::DataConversionError(format!(
                    "expected binary bytes for column `{}` ({}), got {:?}",
                    column.name, column.data_type, other
                ))),
            }
        }
        "date" => parse_naive_date(value, &column.name).map(SyncValue::NaiveDate),
        "datetime" => parse_naive_datetime(value, &column.name).map(SyncValue::NaiveDateTime),
        "timestamp" => {
            let naive = parse_naive_datetime(value, &column.name)?;
            apply_fixed_offset(naive, session_offset, &column.name).map(SyncValue::DateTime)
        }
        "time" => parse_mysql_time_string(value, &column.name).map(SyncValue::String),
        other => Err(SyncError::UnsupportedOperation(format!(
            "unsupported MySQL 5.5 column type `{other}` on column `{}`",
            column.name
        ))),
    }
}

/// Converts a decoded [`PkComponent`] into a [`SyncValue`] for DELETE rows when the source row
/// no longer exists.
pub fn pk_component_to_sync_value(
    component: &PkComponent,
    column: &ColumnSchema,
    is_bool: bool,
) -> SyncResult<SyncValue> {
    match component {
        PkComponent::I64(v) => {
            if is_bool {
                match *v {
                    0 => Ok(SyncValue::Bool(false)),
                    1 => Ok(SyncValue::Bool(true)),
                    other => Err(SyncError::DataConversionError(format!(
                        "boolean primary key column `{}` has non-boolean integer value {other}",
                        column.name
                    ))),
                }
            } else {
                Ok(SyncValue::I64(*v))
            }
        }
        PkComponent::U64(v) => {
            if is_bool {
                match *v {
                    0 => Ok(SyncValue::Bool(false)),
                    1 => Ok(SyncValue::Bool(true)),
                    other => Err(SyncError::DataConversionError(format!(
                        "boolean primary key column `{}` has non-boolean unsigned value {other}",
                        column.name
                    ))),
                }
            } else {
                Ok(SyncValue::U64(*v))
            }
        }
        PkComponent::Utf8String(s) => Ok(SyncValue::String(s.clone())),
        PkComponent::Bytes(b) => Ok(SyncValue::Bytes(b.clone())),
        PkComponent::Date(s) => {
            let date = NaiveDate::parse_from_str(s, "%Y-%m-%d").map_err(|_| {
                SyncError::DataConversionError(format!(
                    "zero or invalid DATE `{s}` in primary key column `{}`",
                    column.name
                ))
            })?;
            Ok(SyncValue::NaiveDate(date))
        }
        PkComponent::DateTime(s) => {
            let dt = NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S").map_err(|_| {
                SyncError::DataConversionError(format!(
                    "zero or invalid DATETIME `{s}` in primary key column `{}`",
                    column.name
                ))
            })?;
            Ok(SyncValue::NaiveDateTime(dt))
        }
        PkComponent::Timestamp(0) => Err(SyncError::DataConversionError(format!(
            "zero TIMESTAMP (0000-00-00 00:00:00) in primary key column `{}` cannot be coerced",
            column.name
        ))),
        PkComponent::Timestamp(secs) => {
            let secs_i64 = i64::try_from(*secs).map_err(|_| {
                SyncError::DataConversionError(format!(
                    "TIMESTAMP epoch {secs} overflows i64 on primary key column `{}`",
                    column.name
                ))
            })?;
            let dt = DateTime::<Utc>::from_timestamp(secs_i64, 0).ok_or_else(|| {
                SyncError::DataConversionError(format!(
                    "invalid TIMESTAMP epoch {secs} on primary key column `{}`",
                    column.name
                ))
            })?;
            Ok(SyncValue::DateTime(dt))
        }
        PkComponent::Decimal(s) => {
            validate_decimal_column_precision(column)?;
            let dec = Decimal::from_str_exact(s).map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid or out-of-precision DECIMAL `{s}` in primary key column `{}`: {err}",
                    column.name
                ))
            })?;
            Ok(SyncValue::Decimal(dec))
        }
    }
}

fn validate_table_schema(schema: &TableSchema, default_schema: &str) -> SyncResult<()> {
    let effective_schema = if schema.schema_name.is_empty() {
        default_schema
    } else {
        schema.schema_name.as_str()
    };
    validate_mysql_identifier(effective_schema)?;
    validate_mysql_identifier(&schema.table_name)?;

    if schema.columns.is_empty() {
        return Err(SyncError::SchemaMismatch(format!(
            "table `{}` has no columns",
            schema.table_name
        )));
    }
    let mut seen_cols = HashSet::with_capacity(schema.columns.len());
    for col in &schema.columns {
        validate_mysql_identifier(&col.name)?;
        if !seen_cols.insert(col.name.as_str()) {
            return Err(SyncError::SchemaMismatch(format!(
                "table `{}` contains duplicate column `{}`",
                schema.table_name, col.name
            )));
        }
    }

    if schema.primary_key.is_empty() || schema.primary_key.len() > MAX_PK_COMPONENTS {
        return Err(SyncError::SchemaMismatch(format!(
            "table `{}` primary key column count {} is outside 1..={MAX_PK_COMPONENTS}",
            schema.table_name,
            schema.primary_key.len()
        )));
    }

    let mut seen_pks = HashSet::with_capacity(schema.primary_key.len());
    for pk_col in &schema.primary_key {
        validate_mysql_identifier(pk_col)?;
        if !seen_pks.insert(pk_col.as_str()) {
            return Err(SyncError::SchemaMismatch(format!(
                "table `{}` contains duplicate primary key column `{pk_col}`",
                schema.table_name
            )));
        }
        if !seen_cols.contains(pk_col.as_str()) {
            return Err(SyncError::SchemaMismatch(format!(
                "table `{}` primary key column `{pk_col}` is not present in columns list",
                schema.table_name
            )));
        }
    }
    Ok(())
}

fn validate_event_for_resolution(
    event: &OutboxEvent,
    expected_generation: SourceGeneration,
) -> SyncResult<()> {
    if event.event_id == 0 {
        return Err(SyncError::DataConversionError(
            "outbox event_id must be positive (>= 1)".into(),
        ));
    }
    if event.source_generation != expected_generation {
        return Err(SyncError::ConfigurationError(format!(
            "event {} has source_generation {}, expected active generation {expected_generation}",
            event.event_id, event.source_generation
        )));
    }
    Ok(())
}

fn ensure_non_empty_mappings(
    event: &OutboxEvent,
    mappings: &[EventChangeMapping],
) -> SyncResult<()> {
    if mappings.is_empty() {
        return Err(SyncError::DataConversionError(format!(
            "resolve_event contract violation: empty change list for event {} on table `{}`",
            event.event_id, event.table_name
        )));
    }
    Ok(())
}

fn find_column<'a>(table: &'a TableSchema, name: &str) -> SyncResult<&'a ColumnSchema> {
    table
        .columns
        .iter()
        .find(|col| col.name == name)
        .ok_or_else(|| {
            SyncError::SchemaMismatch(format!(
                "column `{name}` not found in table `{}`",
                table.table_name
            ))
        })
}

fn normalize_mysql_type(data_type: &str) -> String {
    let trimmed = data_type.trim();
    let base = trimmed
        .split('(')
        .next()
        .unwrap_or(trimmed)
        .trim()
        .to_ascii_lowercase();
    base.strip_suffix(" unsigned")
        .map(str::trim)
        .unwrap_or(&base)
        .to_owned()
}

fn is_column_bool(col: &ColumnSchema, bool_columns: Option<&HashSet<String>>) -> bool {
    let sql_type = normalize_mysql_type(&col.data_type);
    matches!(sql_type.as_str(), "bool" | "boolean")
        || bool_columns.is_some_and(|set| set.contains(&col.name))
}

fn validate_decimal_column_precision(column: &ColumnSchema) -> SyncResult<()> {
    if let Some(precision) = column.precision
        && precision > MAX_V1_DECIMAL_PRECISION
    {
        return Err(SyncError::DataConversionError(format!(
            "DECIMAL column `{}` declared precision {precision} exceeds V1 limit {MAX_V1_DECIMAL_PRECISION}",
            column.name
        )));
    }
    Ok(())
}

fn validate_pk_component_for_column(
    component: &PkComponent,
    column: &ColumnSchema,
    table_name: &str,
) -> SyncResult<()> {
    let sql_type = normalize_mysql_type(&column.data_type);
    let compatible = match component {
        PkComponent::I64(_) => {
            !column.unsigned
                && matches!(
                    sql_type.as_str(),
                    "tinyint"
                        | "smallint"
                        | "mediumint"
                        | "int"
                        | "integer"
                        | "bigint"
                        | "bool"
                        | "boolean"
                )
        }
        PkComponent::U64(_) => {
            (column.unsigned
                && matches!(
                    sql_type.as_str(),
                    "tinyint" | "smallint" | "mediumint" | "int" | "integer" | "bigint"
                ))
                || matches!(sql_type.as_str(), "year" | "bit")
        }
        PkComponent::Utf8String(_) => matches!(
            sql_type.as_str(),
            "char" | "varchar" | "tinytext" | "text" | "mediumtext" | "longtext" | "enum" | "set"
        ),
        PkComponent::Bytes(_) => matches!(
            sql_type.as_str(),
            "binary"
                | "varbinary"
                | "tinyblob"
                | "blob"
                | "mediumblob"
                | "longblob"
                | "bit"
                // Legacy non-UTF8 string PK raw-byte passthrough (`mysql55_compatibility.md` §5.3).
                | "char"
                | "varchar"
                | "tinytext"
                | "text"
                | "mediumtext"
                | "longtext"
        ),
        PkComponent::Date(_) => sql_type == "date",
        PkComponent::DateTime(_) => sql_type == "datetime",
        PkComponent::Timestamp(_) => sql_type == "timestamp",
        PkComponent::Decimal(_) => {
            validate_decimal_column_precision(column)?;
            matches!(sql_type.as_str(), "decimal" | "numeric" | "dec" | "fixed")
        }
    };

    if !compatible {
        return Err(SyncError::DataConversionError(format!(
            "PkPayload component {:?} does not match primary key column `{table_name}`.`{}` (type `{}`, unsigned={})",
            component_tag_name(component),
            column.name,
            column.data_type,
            column.unsigned
        )));
    }
    Ok(())
}

const fn component_tag_name(component: &PkComponent) -> &'static str {
    match component {
        PkComponent::I64(_) => "I64",
        PkComponent::U64(_) => "U64",
        PkComponent::Utf8String(_) => "Utf8String",
        PkComponent::Bytes(_) => "Bytes",
        PkComponent::Date(_) => "Date",
        PkComponent::DateTime(_) => "DateTime",
        PkComponent::Timestamp(_) => "Timestamp",
        PkComponent::Decimal(_) => "Decimal",
    }
}

fn extract_raw_outbox_row(row: Row) -> SyncResult<RawOutboxRow> {
    let mut values = extract_row_values(row, 6)?;
    let created_at = values.pop().expect("validated length 6");
    let new_pk_payload = values.pop().expect("validated length 6");
    let old_pk_payload = values.pop().expect("validated length 6");
    let op_type = values.pop().expect("validated length 6");
    let table_name = values.pop().expect("validated length 6");
    let id = values.pop().expect("validated length 6");
    Ok(RawOutboxRow {
        id,
        table_name,
        op_type,
        old_pk_payload,
        new_pk_payload,
        created_at,
    })
}

fn extract_row_values(mut row: Row, expected_len: usize) -> SyncResult<Vec<Value>> {
    if row.len() != expected_len {
        return Err(SyncError::SchemaMismatch(format!(
            "MySQL row returned {} columns, expected {expected_len}",
            row.len()
        )));
    }
    let mut values = Vec::with_capacity(expected_len);
    for idx in 0..expected_len {
        let value = row.take::<Value, usize>(idx).ok_or_else(|| {
            SyncError::SchemaMismatch(format!("missing column at index {idx} in MySQL row"))
        })?;
        values.push(value);
    }
    Ok(values)
}

fn parse_outbox_op_type(raw: &str) -> SyncResult<OpType> {
    match raw.trim() {
        "I" | "i" => Ok(OpType::Insert),
        "U" | "u" => Ok(OpType::Update),
        "D" | "d" => Ok(OpType::Delete),
        other => Err(SyncError::DataConversionError(format!(
            "unknown sync_outbox.op_type `{other}` (expected 'I', 'U', or 'D')"
        ))),
    }
}

fn parse_optional_pk_payload(value: Value, field: &str) -> SyncResult<Option<PkPayload>> {
    match value {
        Value::NULL => Ok(None),
        Value::Bytes(bytes) => {
            let decoded = PkPayload::decode(&bytes)?;
            Ok(Some(decoded))
        }
        other => Err(SyncError::DataConversionError(format!(
            "expected BLOB or NULL for `{field}`, got {other:?}"
        ))),
    }
}

fn parse_optional_u64(value: Value, field: &str) -> SyncResult<Option<u64>> {
    match value {
        Value::NULL => Ok(None),
        other => parse_required_u64(other, field).map(Some),
    }
}

fn parse_required_u64(value: Value, field: &str) -> SyncResult<u64> {
    match value {
        Value::UInt(v) => Ok(v),
        Value::Int(v) => u64::try_from(v).map_err(|_| {
            SyncError::DataConversionError(format!(
                "negative integer {v} cannot be converted to u64 for `{field}`"
            ))
        }),
        Value::Bytes(bytes) => {
            let text = std::str::from_utf8(&bytes).map_err(|err| {
                SyncError::DataConversionError(format!("invalid UTF-8 in `{field}`: {err}"))
            })?;
            text.trim().parse::<u64>().map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid u64 value `{text}` for `{field}`: {err}"
                ))
            })
        }
        other => Err(SyncError::DataConversionError(format!(
            "cannot convert {other:?} to u64 for `{field}`"
        ))),
    }
}

fn parse_required_i64(value: Value, field: &str) -> SyncResult<i64> {
    match value {
        Value::Int(v) => Ok(v),
        Value::UInt(v) => i64::try_from(v).map_err(|_| {
            SyncError::DataConversionError(format!(
                "unsigned integer {v} overflows i64 for `{field}`"
            ))
        }),
        Value::Bytes(bytes) => {
            let text = std::str::from_utf8(&bytes).map_err(|err| {
                SyncError::DataConversionError(format!("invalid UTF-8 in `{field}`: {err}"))
            })?;
            text.trim().parse::<i64>().map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid i64 value `{text}` for `{field}`: {err}"
                ))
            })
        }
        other => Err(SyncError::DataConversionError(format!(
            "cannot convert {other:?} to i64 for `{field}`"
        ))),
    }
}

fn parse_strict_bool(value: Value, field: &str) -> SyncResult<bool> {
    match value {
        Value::Int(0) | Value::UInt(0) => Ok(false),
        Value::Int(1) | Value::UInt(1) => Ok(true),
        Value::Bytes(bytes) => match bytes.as_slice() {
            b"0" | [0] => Ok(false),
            b"1" | [1] => Ok(true),
            _ => Err(SyncError::DataConversionError(format!(
                "non-boolean byte value {bytes:?} for boolean column `{field}`"
            ))),
        },
        other => Err(SyncError::DataConversionError(format!(
            "non-boolean value {other:?} for boolean column `{field}` (expected 0 or 1)"
        ))),
    }
}

fn parse_finite_f64(value: Value, field: &str) -> SyncResult<f64> {
    let parsed = match value {
        Value::Double(v) => v,
        Value::Float(v) => f64::from(v),
        Value::Bytes(bytes) => {
            let text = std::str::from_utf8(&bytes).map_err(|err| {
                SyncError::DataConversionError(format!("invalid UTF-8 in `{field}`: {err}"))
            })?;
            text.trim().parse::<f64>().map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid floating-point value `{text}` for `{field}`: {err}"
                ))
            })?
        }
        other => {
            return Err(SyncError::DataConversionError(format!(
                "cannot losslessly convert {other:?} to f64 for `{field}`"
            )));
        }
    };
    if !parsed.is_finite() {
        return Err(SyncError::DataConversionError(format!(
            "non-finite floating-point value {parsed} for `{field}`"
        )));
    }
    Ok(parsed)
}

fn parse_exact_decimal(value: Value, field: &str) -> SyncResult<Decimal> {
    match value {
        Value::Bytes(bytes) => {
            let text = std::str::from_utf8(&bytes).map_err(|err| {
                SyncError::DataConversionError(format!("invalid UTF-8 in `{field}`: {err}"))
            })?;
            Decimal::from_str_exact(text.trim()).map_err(|err| {
                SyncError::DataConversionError(format!(
                    "cannot parse exact Decimal from `{text}` for `{field}`: {err}"
                ))
            })
        }
        Value::Int(v) => Ok(Decimal::from(v)),
        Value::UInt(v) => Ok(Decimal::from(v)),
        other => Err(SyncError::DataConversionError(format!(
            "cannot convert {other:?} to exact Decimal for `{field}` (float coercion forbidden)"
        ))),
    }
}

fn parse_required_utf8_string(value: Value, field: &str) -> SyncResult<String> {
    match value {
        Value::Bytes(bytes) => String::from_utf8(bytes).map_err(|err| {
            SyncError::DataConversionError(format!(
                "invalid UTF-8 sequence in `{field}` (lossy replacement forbidden): {err}"
            ))
        }),
        other => Err(SyncError::DataConversionError(format!(
            "expected UTF-8 string bytes for `{field}`, got {other:?}"
        ))),
    }
}

fn parse_naive_date(value: Value, field: &str) -> SyncResult<NaiveDate> {
    match value {
        Value::Date(year, month, day, hour, minute, second, micros) => {
            if hour != 0 || minute != 0 || second != 0 || micros != 0 {
                return Err(SyncError::DataConversionError(format!(
                    "unexpected non-zero time component {hour:02}:{minute:02}:{second:02}.{micros:06} \
                     in DATE column `{field}`"
                )));
            }
            if year == 0 || month == 0 || day == 0 {
                return Err(SyncError::DataConversionError(format!(
                    "zero or partial-zero MySQL DATE ({year:04}-{month:02}-{day:02}) in `{field}` \
                     cannot be silently coerced"
                )));
            }
            NaiveDate::from_ymd_opt(i32::from(year), u32::from(month), u32::from(day)).ok_or_else(
                || {
                    SyncError::DataConversionError(format!(
                        "invalid MySQL DATE ({year:04}-{month:02}-{day:02}) in `{field}`"
                    ))
                },
            )
        }
        Value::Bytes(bytes) => {
            let text = std::str::from_utf8(&bytes).map_err(|err| {
                SyncError::DataConversionError(format!("invalid UTF-8 in `{field}`: {err}"))
            })?;
            NaiveDate::parse_from_str(text.trim(), "%Y-%m-%d").map_err(|err| {
                SyncError::DataConversionError(format!(
                    "invalid or zero DATE `{text}` in `{field}`: {err}"
                ))
            })
        }
        other => Err(SyncError::DataConversionError(format!(
            "cannot convert {other:?} to NaiveDate for `{field}`"
        ))),
    }
}

fn parse_naive_datetime(value: Value, field: &str) -> SyncResult<NaiveDateTime> {
    match value {
        Value::Date(year, month, day, hour, minute, second, micros) => {
            if year == 0 || month == 0 || day == 0 {
                return Err(SyncError::DataConversionError(format!(
                    "zero or partial-zero MySQL DATETIME/TIMESTAMP \
                     ({year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}) in `{field}` \
                     cannot be silently coerced"
                )));
            }
            let date = NaiveDate::from_ymd_opt(i32::from(year), u32::from(month), u32::from(day))
                .ok_or_else(|| {
                SyncError::DataConversionError(format!(
                    "invalid date part ({year:04}-{month:02}-{day:02}) in `{field}`"
                ))
            })?;
            date.and_hms_micro_opt(
                u32::from(hour),
                u32::from(minute),
                u32::from(second),
                micros,
            )
            .ok_or_else(|| {
                SyncError::DataConversionError(format!(
                    "invalid time part ({hour:02}:{minute:02}:{second:02}.{micros:06}) in `{field}`"
                ))
            })
        }
        Value::Bytes(bytes) => {
            let text = std::str::from_utf8(&bytes).map_err(|err| {
                SyncError::DataConversionError(format!("invalid UTF-8 in `{field}`: {err}"))
            })?;
            let trimmed = text.trim();
            NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S")
                .or_else(|_| NaiveDateTime::parse_from_str(trimmed, "%Y-%m-%d %H:%M:%S%.f"))
                .map_err(|err| {
                    SyncError::DataConversionError(format!(
                        "invalid or zero DATETIME/TIMESTAMP `{trimmed}` in `{field}`: {err}"
                    ))
                })
        }
        other => Err(SyncError::DataConversionError(format!(
            "cannot convert {other:?} to NaiveDateTime for `{field}`"
        ))),
    }
}

fn apply_fixed_offset(
    naive: NaiveDateTime,
    offset: FixedOffset,
    field: &str,
) -> SyncResult<DateTime<Utc>> {
    offset
        .from_local_datetime(&naive)
        .single()
        .map(|dt| dt.with_timezone(&Utc))
        .ok_or_else(|| {
            SyncError::DataConversionError(format!(
                "failed to apply session timezone offset {offset} to `{field}` ({naive})"
            ))
        })
}

fn parse_mysql_time_string(value: Value, field: &str) -> SyncResult<String> {
    match value {
        Value::Time(is_neg, days, hours, minutes, seconds, micros) => {
            if minutes > 59 || seconds > 59 || micros >= 1_000_000 {
                return Err(SyncError::DataConversionError(format!(
                    "invalid TIME components ({days}d {hours}:{minutes}:{seconds}.{micros}) in `{field}`"
                )));
            }
            let total_hours = u64::from(days) * 24 + u64::from(hours);
            let sign = if is_neg { "-" } else { "" };
            if micros == 0 {
                Ok(format!("{sign}{total_hours:02}:{minutes:02}:{seconds:02}"))
            } else {
                Ok(format!(
                    "{sign}{total_hours:02}:{minutes:02}:{seconds:02}.{micros:06}"
                ))
            }
        }
        Value::Bytes(bytes) => parse_required_utf8_string(Value::Bytes(bytes), field),
        other => Err(SyncError::DataConversionError(format!(
            "cannot convert {other:?} to MySQL TIME string for `{field}`"
        ))),
    }
}

fn map_mysql_error(err: mysql_async::Error) -> SyncError {
    match err {
        mysql_async::Error::Server(server_err) => {
            let msg = format!(
                "MySQL server error {} ({}): {}",
                server_err.code, server_err.state, server_err.message
            );
            match server_err.code {
                // Access / privilege errors -> PausePipeline
                1044 | 1045 | 1142 | 1143 | 1227 => SyncError::AuthenticationError(msg),
                // Missing database/table/column or table definition changed -> PausePipeline
                1049 | 1054 | 1146 | 1412 => SyncError::SchemaMismatch(msg),
                // Deadlock -> RetryTransaction
                1213 => SyncError::TransactionError {
                    kind: TransactionKind::Deadlock,
                    message: msg,
                },
                // Lock wait timeout -> RetryAfterDelay
                1205 => SyncError::TransactionError {
                    kind: TransactionKind::LockConflict,
                    message: msg,
                },
                // Foreign key constraint violation
                1451 | 1452 => SyncError::ConstraintViolation {
                    kind: ConstraintKind::ForeignKey,
                    message: msg,
                },
                // Duplicate key / other constraint violation
                1062 => SyncError::ConstraintViolation {
                    kind: ConstraintKind::Other,
                    message: msg,
                },
                // Server shutdown / connection lost
                1053 | 2002..=2014 => SyncError::ConnectionError(msg),
                _ => SyncError::TransactionError {
                    kind: TransactionKind::Other,
                    message: msg,
                },
            }
        }
        mysql_async::Error::Url(url_err) => {
            SyncError::ConfigurationError(format!("invalid MySQL URL/config: {url_err}"))
        }
        mysql_async::Error::Io(io_err) => {
            SyncError::ConnectionError(format!("MySQL I/O error: {io_err}"))
        }
        mysql_async::Error::Driver(driver_err) => {
            SyncError::ConnectionError(format!("MySQL driver error: {driver_err}"))
        }
        mysql_async::Error::Other(other_err) => {
            SyncError::ConnectionError(format!("MySQL error: {other_err}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::models::{ApplyBatch, EventScope};

    fn col(name: &str, data_type: &str, unsigned: bool) -> ColumnSchema {
        ColumnSchema {
            name: name.to_owned(),
            data_type: data_type.to_owned(),
            nullable: false,
            unsigned,
            max_length: None,
            precision: None,
            scale: None,
            character_set: None,
            collation: None,
            default_expression: None,
        }
    }

    fn decimal_col(name: &str, precision: u32, scale: i32) -> ColumnSchema {
        ColumnSchema {
            precision: Some(precision),
            scale: Some(scale),
            ..col(name, "decimal", false)
        }
    }

    fn single_pk_table() -> TableSchema {
        TableSchema {
            schema_name: "bifrost_src".to_owned(),
            table_name: "orders".to_owned(),
            storage_engine: Some("InnoDB".to_owned()),
            columns: vec![
                col("id", "bigint", true),
                col("title", "varchar", false),
                decimal_col("amount", 18, 4),
                col("is_active", "tinyint", false),
                col("created_at", "datetime", false),
            ],
            primary_key: vec!["id".to_owned()],
            unique_constraints: Vec::new(),
            foreign_keys: Vec::new(),
        }
    }

    fn composite_pk_table() -> TableSchema {
        TableSchema {
            schema_name: "bifrost_src".to_owned(),
            table_name: "tenant_items".to_owned(),
            storage_engine: Some("InnoDB".to_owned()),
            columns: vec![
                col("tenant_id", "int", true),
                col("item_code", "varchar", false),
                col("raw_key", "varbinary", false),
                col("label", "varchar", false),
            ],
            primary_key: vec![
                "tenant_id".to_owned(),
                "item_code".to_owned(),
                "raw_key".to_owned(),
            ],
            unique_constraints: Vec::new(),
            foreign_keys: Vec::new(),
        }
    }

    fn temporal_decimal_pk_table() -> TableSchema {
        TableSchema {
            schema_name: "bifrost_src".to_owned(),
            table_name: "ledger".to_owned(),
            storage_engine: Some("InnoDB".to_owned()),
            columns: vec![
                col("biz_date", "date", false),
                col("recorded_at", "datetime", false),
                col("ts", "timestamp", false),
                decimal_col("seq_dec", 18, 2),
                col("note", "text", false),
            ],
            primary_key: vec![
                "biz_date".to_owned(),
                "recorded_at".to_owned(),
                "ts".to_owned(),
                "seq_dec".to_owned(),
            ],
            unique_constraints: Vec::new(),
            foreign_keys: Vec::new(),
        }
    }

    fn utc() -> FixedOffset {
        FixedOffset::east_opt(0).unwrap()
    }

    fn shanghai() -> FixedOffset {
        FixedOffset::east_opt(8 * 3600).unwrap()
    }

    #[test]
    fn poll_pending_sql_strictly_uses_status_and_never_uses_id_checkpoint() {
        let sql = build_poll_pending_sql("bifrost_src", "sync_outbox").unwrap();
        assert_eq!(
            sql,
            "SELECT `id`, `table_name`, `op_type`, `old_pk_payload`, `new_pk_payload`, `created_at` \
             FROM `bifrost_src`.`sync_outbox` \
             WHERE `status` = 0 AND `next_attempt_at` <= NOW() \
             ORDER BY `next_attempt_at`, `id` \
             LIMIT ?"
        );
        let lower = sql.to_ascii_lowercase();
        assert!(!lower.contains("id >"), "must never skip via id > last_id");
        assert!(!lower.contains("max(id)"), "must never use MAX(id) offset");
        assert!(!lower.contains("last_id"), "must never reference last_id");
    }

    #[test]
    fn watermark_sql_aligns_with_sync_outbox_meta_singleton_schema() {
        let max_sql = build_outbox_max_id_sql("bifrost_src", "sync_outbox").unwrap();
        assert_eq!(
            max_sql,
            "SELECT MAX(`id`) AS `max_event_id` FROM `bifrost_src`.`sync_outbox`"
        );

        let meta_sql = build_outbox_meta_sql("bifrost_src", "sync_outbox_meta").unwrap();
        assert_eq!(
            meta_sql,
            "SELECT `pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, `high_water_mark` FROM `bifrost_src`.`sync_outbox_meta` WHERE `id` = 1"
        );

        let filtered_sql =
            build_poll_pending_filtered_sql("bifrost_src", "sync_outbox", Some(2)).unwrap();
        assert_eq!(
            filtered_sql,
            "SELECT `id`, `table_name`, `op_type`, `old_pk_payload`, `new_pk_payload`, `created_at` \
             FROM `bifrost_src`.`sync_outbox` \
             WHERE `status` = 0 AND `next_attempt_at` <= NOW() AND BINARY `table_name` IN (?, ?) \
             ORDER BY `next_attempt_at`, `id` \
             LIMIT ?"
        );

        let auto_inc_sql = build_auto_increment_sql();
        assert!(auto_inc_sql.contains("INFORMATION_SCHEMA"));
        assert!(auto_inc_sql.contains("BINARY `TABLE_SCHEMA` = ?"));
        assert!(auto_inc_sql.contains("BINARY `TABLE_NAME` = ?"));
    }

    #[test]
    fn identifier_validation_and_quoting_rejects_unsafe_names() {
        assert_eq!(quote_mysql_identifier("orders").unwrap(), "`orders`");
        assert_eq!(quote_mysql_identifier("a`b").unwrap(), "`a``b`");

        for invalid in [
            "",
            "trailing_space ",
            "bad\0nul",
            "bad\nnewline",
            "emoji_🚀",
            &"a".repeat(65),
        ] {
            assert!(
                validate_mysql_identifier(invalid).is_err(),
                "expected `{invalid:?}` to be rejected"
            );
        }
    }

    #[test]
    fn single_and_composite_pk_lookup_queries_bind_all_values_as_parameters() {
        let single_table = single_pk_table();
        let single_pk = PkPayload::new(vec![PkComponent::U64(u64::MAX)]);
        let query = build_row_lookup_query("bifrost_src", &single_table, &single_pk).unwrap();
        assert_eq!(
            query.sql,
            "SELECT `id`, `title`, `amount`, `is_active`, `created_at` \
             FROM `bifrost_src`.`orders` WHERE `id` = ? LIMIT 1"
        );
        assert_eq!(query.params, vec![Value::UInt(u64::MAX)]);

        let comp_table = composite_pk_table();
        let malicious_code = "x' OR '1'='1; DROP TABLE orders; --";
        let raw_bytes = vec![0x00, 0xFF, 0x00, 0xFE];
        let comp_pk = PkPayload::new(vec![
            PkComponent::U64(42),
            PkComponent::Utf8String(malicious_code.to_owned()),
            PkComponent::Bytes(raw_bytes.clone()),
        ]);
        let comp_query = build_row_lookup_query("bifrost_src", &comp_table, &comp_pk).unwrap();
        assert_eq!(
            comp_query.sql,
            "SELECT `tenant_id`, `item_code`, `raw_key`, `label` \
             FROM `bifrost_src`.`tenant_items` \
             WHERE `tenant_id` = ? AND `item_code` = ? AND `raw_key` = ? LIMIT 1"
        );
        assert!(
            !comp_query.sql.contains("DROP TABLE"),
            "user value must never be interpolated into SQL"
        );
        assert_eq!(
            comp_query.params,
            vec![
                Value::UInt(42),
                Value::Bytes(malicious_code.as_bytes().to_vec()),
                Value::Bytes(raw_bytes),
            ]
        );
    }

    #[test]
    fn temporal_and_decimal_pk_lookup_handles_from_unixtime_and_zero_timestamp() {
        let table = temporal_decimal_pk_table();
        let pk_nonzero = PkPayload::new(vec![
            PkComponent::Date("2026-12-03".into()),
            PkComponent::DateTime("2026-12-03 09:00:00".into()),
            PkComponent::Timestamp(1_796_288_400),
            PkComponent::Decimal("12345.67".into()),
        ]);
        let q = build_row_lookup_query("bifrost_src", &table, &pk_nonzero).unwrap();
        assert_eq!(
            q.sql,
            "SELECT `biz_date`, `recorded_at`, `ts`, `seq_dec`, `note` \
             FROM `bifrost_src`.`ledger` \
             WHERE `biz_date` = ? AND `recorded_at` = ? AND `ts` = FROM_UNIXTIME(?) AND `seq_dec` = ? LIMIT 1"
        );
        assert_eq!(
            q.params,
            vec![
                Value::Bytes(b"2026-12-03".to_vec()),
                Value::Bytes(b"2026-12-03 09:00:00".to_vec()),
                Value::UInt(1_796_288_400),
                Value::Bytes(b"12345.67".to_vec()),
            ]
        );

        let pk_zero_ts = PkPayload::new(vec![
            PkComponent::Date("0000-00-00".into()),
            PkComponent::DateTime("0000-00-00 00:00:00".into()),
            PkComponent::Timestamp(0),
            PkComponent::Decimal("0.00".into()),
        ]);
        let q_zero = build_row_lookup_query("bifrost_src", &table, &pk_zero_ts).unwrap();
        assert!(
            q_zero.sql.contains("AND `ts` = ? AND"),
            "zero TIMESTAMP must bind literal zero timestamp instead of FROM_UNIXTIME(0)"
        );
        assert_eq!(
            q_zero.params[2],
            Value::Bytes(b"0000-00-00 00:00:00".to_vec())
        );
    }

    #[test]
    fn pk_lookup_rejects_mismatched_component_count_and_types() {
        let table = single_pk_table();

        // Wrong count
        let two_components = PkPayload::new(vec![PkComponent::U64(1), PkComponent::U64(2)]);
        assert!(matches!(
            build_row_lookup_query("bifrost_src", &table, &two_components),
            Err(SyncError::DataConversionError(_))
        ));

        // Signed I64 for BIGINT UNSIGNED column
        let wrong_sign = PkPayload::new(vec![PkComponent::I64(1)]);
        assert!(matches!(
            build_row_lookup_query("bifrost_src", &table, &wrong_sign),
            Err(SyncError::DataConversionError(_))
        ));

        // String for BIGINT UNSIGNED column
        let wrong_type = PkPayload::new(vec![PkComponent::Utf8String("1".into())]);
        assert!(matches!(
            build_row_lookup_query("bifrost_src", &table, &wrong_type),
            Err(SyncError::DataConversionError(_))
        ));
    }

    #[test]
    fn decode_outbox_row_decodes_m0_wire_samples_and_attaches_generation() {
        // Exact M0 wire bytes for U64(u64::MAX) verified in mysql55_compatibility.md §5.2 (row 6).
        let u64_max_wire = PkPayload::new(vec![PkComponent::U64(u64::MAX)])
            .encode()
            .unwrap();
        let raw = RawOutboxRow {
            id: Value::UInt(u64::MAX),
            table_name: Value::Bytes(b"orders".to_vec()),
            op_type: Value::Bytes(b"I".to_vec()),
            old_pk_payload: Value::NULL,
            new_pk_payload: Value::Bytes(u64_max_wire),
            created_at: Value::Date(2026, 12, 4, 10, 30, 0, 0),
        };

        let event = decode_outbox_row(raw, 7, shanghai()).unwrap();
        assert_eq!(event.event_id, u64::MAX);
        assert_eq!(event.source_generation, 7);
        assert_eq!(event.table_name, "orders");
        assert_eq!(event.op_type, OpType::Insert);
        assert_eq!(event.old_pk, None);
        assert_eq!(
            event.new_pk,
            Some(PkPayload::new(vec![PkComponent::U64(u64::MAX)]))
        );
        // 10:30:00 +08:00 == 02:30:00 UTC
        assert_eq!(
            event.created_at,
            NaiveDate::from_ymd_opt(2026, 12, 4)
                .unwrap()
                .and_hms_opt(2, 30, 0)
                .unwrap()
                .and_utc()
        );
    }

    #[test]
    fn decode_outbox_row_rejects_corrupt_payload_invalid_op_and_bad_shape() {
        let valid_pk = PkPayload::new(vec![PkComponent::U64(1)]).encode().unwrap();

        // Corrupt PkPayload -> SerializationError
        let corrupt = RawOutboxRow {
            id: Value::UInt(1),
            table_name: Value::Bytes(b"orders".to_vec()),
            op_type: Value::Bytes(b"I".to_vec()),
            old_pk_payload: Value::NULL,
            new_pk_payload: Value::Bytes(vec![0x99, 0x01]),
            created_at: Value::Date(2026, 12, 4, 0, 0, 0, 0),
        };
        assert!(matches!(
            decode_outbox_row(corrupt, 1, utc()),
            Err(SyncError::SerializationError(_))
        ));

        // Invalid op_type
        let bad_op = RawOutboxRow {
            id: Value::UInt(1),
            table_name: Value::Bytes(b"orders".to_vec()),
            op_type: Value::Bytes(b"X".to_vec()),
            old_pk_payload: Value::NULL,
            new_pk_payload: Value::Bytes(valid_pk.clone()),
            created_at: Value::Date(2026, 12, 4, 0, 0, 0, 0),
        };
        assert!(matches!(
            decode_outbox_row(bad_op, 1, utc()),
            Err(SyncError::DataConversionError(_))
        ));

        // Invalid shape: INSERT with old_pk present
        let bad_shape = RawOutboxRow {
            id: Value::UInt(1),
            table_name: Value::Bytes(b"orders".to_vec()),
            op_type: Value::Bytes(b"I".to_vec()),
            old_pk_payload: Value::Bytes(valid_pk.clone()),
            new_pk_payload: Value::Bytes(valid_pk),
            created_at: Value::Date(2026, 12, 4, 0, 0, 0, 0),
        };
        assert!(matches!(
            decode_outbox_row(bad_shape, 1, utc()),
            Err(SyncError::DataConversionError(_))
        ));
    }

    #[test]
    fn resolve_event_handles_insert_update_delete_and_pk_change_with_apply_batch_contract() {
        let table = single_pk_table();
        let mut bool_cols = HashSet::new();
        bool_cols.insert("is_active".to_owned());

        let scope = EventScope {
            pipeline_id: "mirror".into(),
            source_node_id: "mysql-1".into(),
            source_generation: 3,
        };

        // 1. UPDATE with unchanged PK -> single lookup, row exists -> OpType::Update (UPSERT).
        let pk_10 = PkPayload::new(vec![PkComponent::U64(10)]);
        let update_same_pk = OutboxEvent {
            event_id: 100,
            source_generation: 3,
            origin_node_id: None,
            old_row_payload: None,
            new_row_payload: None,
            causality: None,
            table_name: "orders".into(),
            op_type: OpType::Update,
            old_pk: Some(pk_10.clone()),
            new_pk: Some(pk_10.clone()),
            created_at: DateTime::UNIX_EPOCH,
        };
        let mut lookup_count = 0usize;
        let mappings = resolve_event_with_lookup(
            &update_same_pk,
            3,
            "bifrost_src",
            &table,
            Some(&bool_cols),
            utc(),
            |pk, _q| {
                lookup_count += 1;
                assert_eq!(pk, &pk_10);
                Ok(Some(vec![
                    Value::UInt(10),
                    Value::Bytes(b"order-10".to_vec()),
                    Value::Bytes(b"99.9500".to_vec()),
                    Value::Int(1),
                    Value::Date(2026, 12, 4, 8, 0, 0, 0),
                ]))
            },
        )
        .unwrap();
        assert_eq!(lookup_count, 1, "unchanged PK must be looked up only once");
        assert_eq!(mappings.len(), 1);
        assert_eq!(mappings[0].change.op_type, OpType::Update);
        assert_eq!(mappings[0].change.pk_values, vec![SyncValue::U64(10)]);
        assert_eq!(
            mappings[0].change.values.get("is_active"),
            Some(&SyncValue::Bool(true))
        );
        assert_eq!(mappings[0].source_event_ids, vec![100]);
        ApplyBatch::new(scope.clone(), vec![update_same_pk], mappings).unwrap();

        // 2. UPDATE with PK change (old_pk != new_pk) -> two lookups: old_pk deleted, new_pk exists.
        let pk_old = PkPayload::new(vec![PkComponent::U64(20)]);
        let pk_new = PkPayload::new(vec![PkComponent::U64(21)]);
        let pk_move_event = OutboxEvent {
            event_id: 101,
            source_generation: 3,
            origin_node_id: None,
            old_row_payload: None,
            new_row_payload: None,
            causality: None,
            table_name: "orders".into(),
            op_type: OpType::Update,
            old_pk: Some(pk_old.clone()),
            new_pk: Some(pk_new.clone()),
            created_at: DateTime::UNIX_EPOCH,
        };
        let mut seen_pks = Vec::new();
        let move_mappings = resolve_event_with_lookup(
            &pk_move_event,
            3,
            "bifrost_src",
            &table,
            Some(&bool_cols),
            utc(),
            |pk, _q| {
                seen_pks.push(pk.clone());
                if pk == &pk_old {
                    Ok(None)
                } else {
                    Ok(Some(vec![
                        Value::UInt(21),
                        Value::Bytes(b"moved-order".to_vec()),
                        Value::Bytes(b"12.3400".to_vec()),
                        Value::Int(0),
                        Value::Date(2026, 12, 4, 9, 0, 0, 0),
                    ]))
                }
            },
        )
        .unwrap();
        assert_eq!(seen_pks, vec![pk_old.clone(), pk_new.clone()]);
        assert_eq!(move_mappings.len(), 2);
        assert_eq!(move_mappings[0].source_key.pk, pk_old);
        assert_eq!(move_mappings[0].change.op_type, OpType::Delete);
        assert_eq!(move_mappings[0].change.pk_values, vec![SyncValue::U64(20)]);
        assert!(move_mappings[0].change.values.is_empty());
        assert_eq!(move_mappings[1].source_key.pk, pk_new);
        assert_eq!(move_mappings[1].change.op_type, OpType::Update);
        assert_eq!(move_mappings[1].change.pk_values, vec![SyncValue::U64(21)]);
        assert_eq!(
            move_mappings[1].change.values.get("is_active"),
            Some(&SyncValue::Bool(false))
        );
        ApplyBatch::new(scope.clone(), vec![pk_move_event], move_mappings).unwrap();

        // 3. DELETE where PK was subsequently re-inserted -> converges to OpType::Update!
        let reinserted_delete = OutboxEvent {
            event_id: 102,
            source_generation: 3,
            origin_node_id: None,
            old_row_payload: None,
            new_row_payload: None,
            causality: None,
            table_name: "orders".into(),
            op_type: OpType::Delete,
            old_pk: Some(pk_10.clone()),
            new_pk: None,
            created_at: DateTime::UNIX_EPOCH,
        };
        let reinserted_mappings = resolve_event_with_lookup(
            &reinserted_delete,
            3,
            "bifrost_src",
            &table,
            Some(&bool_cols),
            utc(),
            |_pk, _q| {
                Ok(Some(vec![
                    Value::UInt(10),
                    Value::Bytes(b"reborn".to_vec()),
                    Value::Bytes(b"1.0000".to_vec()),
                    Value::Int(1),
                    Value::Date(2026, 12, 4, 10, 0, 0, 0),
                ]))
            },
        )
        .unwrap();
        assert_eq!(reinserted_mappings[0].change.op_type, OpType::Update);
        ApplyBatch::new(scope, vec![reinserted_delete], reinserted_mappings).unwrap();
    }

    #[test]
    fn resolve_event_composite_pk_move_and_non_empty_contract() {
        let table = composite_pk_table();
        let old_pk = PkPayload::new(vec![
            PkComponent::U64(1),
            PkComponent::Utf8String("sku-old".into()),
            PkComponent::Bytes(vec![0x00, 0xAA]),
        ]);
        let new_pk = PkPayload::new(vec![
            PkComponent::U64(1),
            PkComponent::Utf8String("sku-new".into()),
            PkComponent::Bytes(vec![0x00, 0xBB]),
        ]);
        let event = OutboxEvent {
            event_id: 200,
            source_generation: 5,
            origin_node_id: None,
            old_row_payload: None,
            new_row_payload: None,
            causality: None,
            table_name: "tenant_items".into(),
            op_type: OpType::Update,
            old_pk: Some(old_pk.clone()),
            new_pk: Some(new_pk.clone()),
            created_at: DateTime::UNIX_EPOCH,
        };

        let mappings =
            resolve_event_with_lookup(&event, 5, "bifrost_src", &table, None, utc(), |pk, _q| {
                if pk == &old_pk {
                    Ok(None)
                } else {
                    Ok(Some(vec![
                        Value::UInt(1),
                        Value::Bytes(b"sku-new".to_vec()),
                        Value::Bytes(vec![0x00, 0xBB]),
                        Value::Bytes("🚀item".as_bytes().to_vec()),
                    ]))
                }
            })
            .unwrap();

        assert_eq!(mappings.len(), 2);
        assert_eq!(mappings[0].change.op_type, OpType::Delete);
        assert_eq!(
            mappings[0].change.pk_values,
            vec![
                SyncValue::U64(1),
                SyncValue::String("sku-old".into()),
                SyncValue::Bytes(vec![0x00, 0xAA]),
            ]
        );
        assert_eq!(mappings[1].change.op_type, OpType::Update);
        assert_eq!(
            mappings[1].change.pk_values,
            vec![
                SyncValue::U64(1),
                SyncValue::String("sku-new".into()),
                SyncValue::Bytes(vec![0x00, 0xBB]),
            ]
        );

        let scope = EventScope {
            pipeline_id: "mirror".into(),
            source_node_id: "mysql-1".into(),
            source_generation: 5,
        };
        ApplyBatch::new(scope, vec![event.clone()], mappings).unwrap();

        // Generation mismatch must fail loudly.
        assert!(matches!(
            resolve_event_with_lookup(&event, 99, "bifrost_src", &table, None, utc(), |_, _| Ok(
                None
            )),
            Err(SyncError::ConfigurationError(_))
        ));

        // Invalid shape (DELETE with no old_pk) must fail loudly instead of returning empty vec.
        let invalid_event = OutboxEvent {
            event_id: 201,
            source_generation: 5,
            origin_node_id: None,
            old_row_payload: None,
            new_row_payload: None,
            causality: None,
            table_name: "tenant_items".into(),
            op_type: OpType::Delete,
            old_pk: None,
            new_pk: None,
            created_at: DateTime::UNIX_EPOCH,
        };
        assert!(matches!(
            resolve_event_with_lookup(
                &invalid_event,
                5,
                "bifrost_src",
                &table,
                None,
                utc(),
                |_, _| Ok(None)
            ),
            Err(SyncError::DataConversionError(_))
        ));
    }

    #[test]
    fn sync_value_conversion_covers_all_variants_and_rejects_lossy_coercions() {
        // Null
        assert_eq!(
            mysql_value_to_sync_value(Value::NULL, &col("c", "bigint", false), false, utc())
                .unwrap(),
            SyncValue::Null
        );

        // Bool (explicit opt-in) vs plain TINYINT integer
        let tinyint = col("flag", "tinyint", false);
        assert_eq!(
            mysql_value_to_sync_value(Value::Int(1), &tinyint, true, utc()).unwrap(),
            SyncValue::Bool(true)
        );
        assert_eq!(
            mysql_value_to_sync_value(Value::Int(0), &tinyint, true, utc()).unwrap(),
            SyncValue::Bool(false)
        );
        assert!(matches!(
            mysql_value_to_sync_value(Value::Int(2), &tinyint, true, utc()),
            Err(SyncError::DataConversionError(_))
        ));
        assert_eq!(
            mysql_value_to_sync_value(Value::Int(1), &tinyint, false, utc()).unwrap(),
            SyncValue::I64(1)
        );

        // Signed I64 boundaries & overflow rejection
        let bigint_signed = col("s", "bigint", false);
        assert_eq!(
            mysql_value_to_sync_value(Value::Int(i64::MIN), &bigint_signed, false, utc()).unwrap(),
            SyncValue::I64(i64::MIN)
        );
        assert!(matches!(
            mysql_value_to_sync_value(Value::UInt(u64::MAX), &bigint_signed, false, utc()),
            Err(SyncError::DataConversionError(_))
        ));

        // Unsigned U64 boundaries & negative rejection
        let bigint_unsigned = col("u", "bigint", true);
        assert_eq!(
            mysql_value_to_sync_value(Value::UInt(u64::MAX), &bigint_unsigned, false, utc())
                .unwrap(),
            SyncValue::U64(u64::MAX)
        );
        assert!(matches!(
            mysql_value_to_sync_value(Value::Int(-1), &bigint_unsigned, false, utc()),
            Err(SyncError::DataConversionError(_))
        ));

        // F64 & non-finite rejection
        let dbl = col("d", "double", false);
        assert_eq!(
            mysql_value_to_sync_value(Value::Float(1.5), &dbl, false, utc()).unwrap(),
            SyncValue::F64(1.5)
        );
        assert!(matches!(
            mysql_value_to_sync_value(Value::Double(f64::NAN), &dbl, false, utc()),
            Err(SyncError::DataConversionError(_))
        ));
        assert!(matches!(
            mysql_value_to_sync_value(Value::Double(f64::INFINITY), &dbl, false, utc()),
            Err(SyncError::DataConversionError(_))
        ));

        // Decimal exactness & SPEC §10 precision <= 28 + no float coercion
        let dec28 = decimal_col("amt", 28, 6);
        assert_eq!(
            mysql_value_to_sync_value(
                Value::Bytes(b"-1234567890123456789012.123456".to_vec()),
                &dec28,
                false,
                utc()
            )
            .unwrap(),
            SyncValue::Decimal(Decimal::from_str_exact("-1234567890123456789012.123456").unwrap())
        );
        assert!(matches!(
            mysql_value_to_sync_value(Value::Double(1.25), &dec28, false, utc()),
            Err(SyncError::DataConversionError(_))
        ));
        let dec29 = decimal_col("too_wide", 29, 2);
        assert!(matches!(
            mysql_value_to_sync_value(Value::Bytes(b"1.00".to_vec()), &dec29, false, utc()),
            Err(SyncError::DataConversionError(_))
        ));

        // String strict UTF-8 & Bytes raw preservation
        let vc = col("name", "varchar", false);
        assert_eq!(
            mysql_value_to_sync_value(
                Value::Bytes("🚀emoji".as_bytes().to_vec()),
                &vc,
                false,
                utc()
            )
            .unwrap(),
            SyncValue::String("🚀emoji".into())
        );
        assert!(matches!(
            mysql_value_to_sync_value(Value::Bytes(vec![0xFF, 0xFE]), &vc, false, utc()),
            Err(SyncError::DataConversionError(_))
        ));
        let blob = col("raw", "varbinary", false);
        assert_eq!(
            mysql_value_to_sync_value(Value::Bytes(vec![0x00, 0xFF, 0x00]), &blob, false, utc())
                .unwrap(),
            SyncValue::Bytes(vec![0x00, 0xFF, 0x00])
        );

        // DATE, DATETIME, TIMESTAMP + zero-date rejection
        let date_col = col("d", "date", false);
        assert_eq!(
            mysql_value_to_sync_value(
                Value::Date(2024, 2, 29, 0, 0, 0, 0),
                &date_col,
                false,
                utc()
            )
            .unwrap(),
            SyncValue::NaiveDate(NaiveDate::from_ymd_opt(2024, 2, 29).unwrap())
        );
        assert!(matches!(
            mysql_value_to_sync_value(Value::Date(0, 0, 0, 0, 0, 0, 0), &date_col, false, utc()),
            Err(SyncError::DataConversionError(_))
        ));
        assert!(matches!(
            mysql_value_to_sync_value(
                Value::Bytes(b"2026-00-15".to_vec()),
                &date_col,
                false,
                utc()
            ),
            Err(SyncError::DataConversionError(_))
        ));

        let dt_col = col("dt", "datetime", false);
        assert_eq!(
            mysql_value_to_sync_value(
                Value::Date(2026, 12, 4, 10, 45, 30, 0),
                &dt_col,
                false,
                utc()
            )
            .unwrap(),
            SyncValue::NaiveDateTime(
                NaiveDate::from_ymd_opt(2026, 12, 4)
                    .unwrap()
                    .and_hms_opt(10, 45, 30)
                    .unwrap()
            )
        );
        assert!(matches!(
            mysql_value_to_sync_value(Value::Date(0, 0, 0, 0, 0, 0, 0), &dt_col, false, utc()),
            Err(SyncError::DataConversionError(_))
        ));

        let ts_col = col("ts", "timestamp", false);
        assert_eq!(
            mysql_value_to_sync_value(
                Value::Date(2026, 12, 3, 17, 0, 0, 0),
                &ts_col,
                false,
                shanghai()
            )
            .unwrap(),
            SyncValue::DateTime(
                NaiveDate::from_ymd_opt(2026, 12, 3)
                    .unwrap()
                    .and_hms_opt(9, 0, 0)
                    .unwrap()
                    .and_utc()
            )
        );
        assert!(matches!(
            mysql_value_to_sync_value(Value::Date(0, 0, 0, 0, 0, 0, 0), &ts_col, false, shanghai()),
            Err(SyncError::DataConversionError(_))
        ));
    }

    #[test]
    fn compute_outbox_watermark_enforces_gap01_continuity_and_exhaustion() {
        // Fresh empty outbox
        let fresh = compute_outbox_watermark(1, 0, None, Some(1)).unwrap();
        assert_eq!(
            fresh,
            OutboxWatermark {
                source_generation: 1,
                max_event_id: None,
                next_event_id: Some(1),
            }
        );

        // Active healthy outbox (rolled-back tx gap where auto_increment > max_id + 1)
        let active = compute_outbox_watermark(2, 80, Some(100), Some(115)).unwrap();
        assert_eq!(
            active,
            OutboxWatermark {
                source_generation: 2,
                max_event_id: Some(100),
                next_event_id: Some(115),
            }
        );

        // Exhausted BIGINT UNSIGNED ID space
        let exhausted =
            compute_outbox_watermark(3, u64::MAX, Some(u64::MAX), Some(u64::MAX)).unwrap();
        assert_eq!(
            exhausted,
            OutboxWatermark {
                source_generation: 3,
                max_event_id: Some(u64::MAX),
                next_event_id: None,
            }
        );

        // GAP-01 regression: empty outbox while persisted high_water_mark > 0
        assert!(matches!(
            compute_outbox_watermark(2, 10, None, Some(1)),
            Err(SyncError::SchemaMismatch(_))
        ));

        // GAP-01 regression: MAX(id) dropped below persisted high_water_mark
        assert!(matches!(
            compute_outbox_watermark(2, 80, Some(50), Some(51)),
            Err(SyncError::SchemaMismatch(_))
        ));

        // GAP-01 regression: AUTO_INCREMENT <= MAX(id)
        assert!(matches!(
            compute_outbox_watermark(2, 40, Some(50), Some(50)),
            Err(SyncError::SchemaMismatch(_))
        ));

        // Missing AUTO_INCREMENT metadata when not exhausted
        assert!(matches!(
            compute_outbox_watermark(2, 40, Some(50), None),
            Err(SyncError::SchemaMismatch(_))
        ));
    }

    #[test]
    fn pk_component_to_sync_value_handles_all_tags_and_rejects_zero_temporals() {
        assert_eq!(
            pk_component_to_sync_value(&PkComponent::I64(-42), &col("id", "bigint", false), false)
                .unwrap(),
            SyncValue::I64(-42)
        );
        assert_eq!(
            pk_component_to_sync_value(&PkComponent::I64(1), &col("flag", "tinyint", false), true)
                .unwrap(),
            SyncValue::Bool(true)
        );
        assert!(matches!(
            pk_component_to_sync_value(&PkComponent::I64(2), &col("flag", "tinyint", false), true),
            Err(SyncError::DataConversionError(_))
        ));
        assert_eq!(
            pk_component_to_sync_value(
                &PkComponent::Date("2024-02-29".into()),
                &col("d", "date", false),
                false
            )
            .unwrap(),
            SyncValue::NaiveDate(NaiveDate::from_ymd_opt(2024, 2, 29).unwrap())
        );
        assert!(matches!(
            pk_component_to_sync_value(
                &PkComponent::Date("0000-00-00".into()),
                &col("d", "date", false),
                false
            ),
            Err(SyncError::DataConversionError(_))
        ));
        assert_eq!(
            pk_component_to_sync_value(
                &PkComponent::DateTime("2026-12-03 09:00:00".into()),
                &col("dt", "datetime", false),
                false
            )
            .unwrap(),
            SyncValue::NaiveDateTime(
                NaiveDate::from_ymd_opt(2026, 12, 3)
                    .unwrap()
                    .and_hms_opt(9, 0, 0)
                    .unwrap()
            )
        );
        assert!(matches!(
            pk_component_to_sync_value(
                &PkComponent::DateTime("0000-00-00 00:00:00".into()),
                &col("dt", "datetime", false),
                false
            ),
            Err(SyncError::DataConversionError(_))
        ));
        assert_eq!(
            pk_component_to_sync_value(
                &PkComponent::Timestamp(1_796_288_400),
                &col("ts", "timestamp", false),
                false
            )
            .unwrap(),
            SyncValue::DateTime(DateTime::<Utc>::from_timestamp(1_796_288_400, 0).unwrap())
        );
        assert!(matches!(
            pk_component_to_sync_value(
                &PkComponent::Timestamp(0),
                &col("ts", "timestamp", false),
                false
            ),
            Err(SyncError::DataConversionError(_))
        ));
        assert_eq!(
            pk_component_to_sync_value(
                &PkComponent::Decimal("1234.50".into()),
                &decimal_col("amt", 18, 2),
                false
            )
            .unwrap(),
            SyncValue::Decimal(Decimal::from_str_exact("1234.50").unwrap())
        );
        assert!(matches!(
            pk_component_to_sync_value(
                &PkComponent::Decimal("1.0".into()),
                &decimal_col("amt", 29, 1),
                false
            ),
            Err(SyncError::DataConversionError(_))
        ));

        // TIME formatting (including negative durations > 24h)
        let time_col = col("dur", "time", false);
        assert_eq!(
            mysql_value_to_sync_value(Value::Time(true, 2, 3, 4, 5, 0), &time_col, false, utc())
                .unwrap(),
            SyncValue::String("-51:04:05".into())
        );
    }

    #[tokio::test]
    async fn reader_validates_config_and_handles_zero_limit_and_pre_query_guards() {
        let pool = Pool::new("mysql://127.0.0.1:3306/bifrost_src");

        // Reject schema with PK column not in columns list.
        let mut bad_table = single_pk_table();
        bad_table.primary_key = vec!["nonexistent".to_owned()];
        let bad_cfg = MySql55ReaderConfig::new("bifrost_src", 1).with_table_schema(bad_table);
        assert!(matches!(
            MySql55Reader::from_config(pool.clone(), bad_cfg),
            Err(SyncError::SchemaMismatch(_))
        ));

        // Valid reader construction also allows pre-query validation.
        let mut schemas = HashMap::new();
        schemas.insert("orders".to_owned(), single_pk_table());
        let reader = MySql55Reader::new(pool, "bifrost_src", schemas, 4).unwrap();

        // poll_pending(0) returns empty immediately without hitting MySQL.
        assert!(reader.poll_pending(0).await.unwrap().is_empty());

        // resolve_event rejects unknown table with SchemaMismatch before DB I/O.
        let unknown_table_event = OutboxEvent {
            event_id: 1,
            source_generation: 4,
            origin_node_id: None,
            old_row_payload: None,
            new_row_payload: None,
            causality: None,
            table_name: "missing_table".into(),
            op_type: OpType::Insert,
            old_pk: None,
            new_pk: Some(PkPayload::new(vec![PkComponent::U64(1)])),
            created_at: DateTime::UNIX_EPOCH,
        };
        assert!(matches!(
            reader.resolve_event(&unknown_table_event).await,
            Err(SyncError::SchemaMismatch(_))
        ));
        // poll_pending_filtered with empty allowed_tables returns empty without DB I/O.
        let empty = BTreeSet::new();
        assert!(
            reader
                .poll_pending_filtered(10, Some(&empty))
                .await
                .unwrap()
                .is_empty()
        );
        // poll_pending_filtered with unrouted table rejects with TableNotRouted before DB I/O.
        let unrouted = BTreeSet::from(["unrouted_tbl".to_owned()]);
        assert!(matches!(
            reader.poll_pending_filtered(10, Some(&unrouted)).await,
            Err(SyncError::TableNotRouted(_))
        ));
    }

    #[test]
    fn decode_peer_baseline_roundtrips_frozen_80_byte_n4_layout() {
        let table = single_pk_table();
        let fp = MappingFingerprint([0x3C; 32]);
        let budget = crate::core::metadata::VerifiedMysqlPacketBudget::new_for_test(
            crate::core::metadata::MysqlPacketLimits {
                source_max_allowed_packet: 4_194_304,
                target_max_allowed_packet: 4_194_304,
            },
            crate::core::metadata::MysqlPayloadBudget {
                encoded_row_bytes: 256,
                trigger_intermediate_bytes: 4096,
                outbox_packet_bytes: 8192,
                external_read_packet_bytes: None,
                target_write_packet_bytes: 4096,
            },
        )
        .unwrap();
        let layout = MySql55RowLayout::new(
            &table,
            &["id"],
            fp,
            crate::config::PayloadConfig::default(),
            budget,
        )
        .unwrap();
        let row = RowPayload::new(
            fp,
            vec![crate::core::row_payload::RowColumn {
                type_tag: crate::core::row_payload::RowTypeTag::U64,
                value: crate::core::row_payload::RowColumnValue::Inline(b"42".to_vec()),
            }],
        );
        let row_bytes = row.encode(RowPayloadLimits::UNBOUNDED).unwrap();
        let digest: [u8; 32] = Sha256::digest(&row_bytes).into();
        let encoded = super::super::apply_guard::encode_peer_baseline(
            RowVersion {
                generation: 9,
                version: 123,
            },
            fp,
            digest,
        );
        let (ver, evidence) =
            decode_peer_baseline(Value::Bytes(encoded.to_vec()), Value::Bytes(row_bytes), &layout)
                .unwrap()
                .unwrap();
        assert_eq!(
            ver,
            RowVersion {
                generation: 9,
                version: 123
            }
        );
        assert_eq!(evidence.mapping_fingerprint, fp);
        assert_eq!(evidence.image_digest, digest);
        // Wrong length fails closed.
        assert!(matches!(
            decode_peer_baseline(Value::Bytes(vec![0; 79]), Value::NULL, &layout),
            Err(SyncError::PayloadVerificationFailed(_))
        ));
    }

    #[test]
    fn reader_config_with_table_config_uses_v2_mysql_table() {
        let cfg: TableConfig = toml::from_str(
            r#"
            mysql_table = "orders_v2"
            pg_table = "orders_pg"
            primary_key = ["id"]
            [columns.is_active]
            target_type = "boolean"
            tinyint_as_bool = true
            "#,
        )
        .unwrap();
        let reader_cfg = MySql55ReaderConfig::new("app", 1).with_table_config(&cfg);
        assert!(
            reader_cfg
                .bool_columns
                .get("orders_v2")
                .is_some_and(|cols| cols.contains("is_active"))
        );
    }
}
