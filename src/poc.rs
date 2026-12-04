//! Real-database PoC primitives for Milestone 0 (Tests A through H).

use std::env;
use std::fmt;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use chrono::NaiveDateTime;
use deadpool_postgres::{
    Config as PgPoolConfig, ManagerConfig, Pool as PgPool, RecyclingMethod, Runtime,
};
use mysql_async::prelude::*;
use mysql_async::{
    Conn as MySqlConn, OptsBuilder, Pool as MySqlPool, PoolConstraints, PoolOpts, Row as MySqlRow,
};
use rust_decimal::Decimal;
use thiserror::Error;
use tokio_postgres::NoTls;

/// Engine-managed trigger name prefix (SPEC.md Section 7.3).
pub const ENGINE_TRIGGER_PREFIX: &str = "bifrost_sync_";

/// Binary `PkPayload` wire format version (SPEC.md Section 6.1).
pub const PK_PAYLOAD_VERSION: u8 = 0x01;

/// Type tags inside binary `PkPayload` v1 (aligned with `mysql55_compatibility.md` §5.1).
///
/// Reserved v1 tags for Milestone 1+ temporal/decimal PKs:
/// `0x05 = DATE`, `0x06 = DATETIME`, `0x07 = TIMESTAMP`, `0x08 = DECIMAL`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkTypeTag {
    I64 = 0x01,
    U64 = 0x02,
    Utf8String = 0x03,
    Bytes = 0x04,
}

impl TryFrom<u8> for PkTypeTag {
    type Error = PkCodecError;

    fn try_from(value: u8) -> std::result::Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::I64),
            0x02 => Ok(Self::U64),
            0x03 => Ok(Self::Utf8String),
            0x04 => Ok(Self::Bytes),
            other => Err(PkCodecError::UnknownTypeTag(other)),
        }
    }
}

/// Typed primary-key component encoded inside `PkPayload`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PkComponent {
    U64(u64),
    I64(i64),
    Utf8String(String),
    Bytes(Vec<u8>),
}

/// Versioned, type-tagged, length-prefixed binary primary-key payload.
///
/// Wire format (big-endian):
/// `[version: u8 = 0x01][count: u8]([type_tag: u8][byte_len: u32 BE][raw_bytes])*`
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PkPayload {
    pub version: u8,
    pub components: Vec<PkComponent>,
}

#[derive(Debug, Error)]
pub enum PkCodecError {
    #[error("empty PkPayload buffer")]
    Empty,
    #[error("unsupported PkPayload version: {0}")]
    UnsupportedVersion(u8),
    #[error("unknown PkPayload type tag: 0x{0:02x}")]
    UnknownTypeTag(u8),
    #[error("truncated PkPayload while reading {0}")]
    Truncated(&'static str),
    #[error("trailing bytes ({0}) remaining after decoding PkPayload")]
    TrailingBytes(usize),
    #[error("invalid UTF-8 in PkPayload component: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
    #[error("invalid integer text in PkPayload component: {0}")]
    InvalidInt(String),
    #[error("too many PK components: {0} (max 255)")]
    TooManyComponents(usize),
}

impl PkPayload {
    pub fn new(components: Vec<PkComponent>) -> Self {
        Self {
            version: PK_PAYLOAD_VERSION,
            components,
        }
    }

    pub fn encode(&self) -> std::result::Result<Vec<u8>, PkCodecError> {
        if self.components.len() > u8::MAX as usize {
            return Err(PkCodecError::TooManyComponents(self.components.len()));
        }
        let mut out = Vec::with_capacity(2 + self.components.len() * 12);
        out.push(self.version);
        out.push(self.components.len() as u8);
        for component in &self.components {
            match component {
                PkComponent::U64(v) => {
                    let text = v.to_string();
                    let bytes = text.as_bytes();
                    out.push(PkTypeTag::U64 as u8);
                    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                    out.extend_from_slice(bytes);
                }
                PkComponent::I64(v) => {
                    let text = v.to_string();
                    let bytes = text.as_bytes();
                    out.push(PkTypeTag::I64 as u8);
                    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                    out.extend_from_slice(bytes);
                }
                PkComponent::Utf8String(s) => {
                    let bytes = s.as_bytes();
                    out.push(PkTypeTag::Utf8String as u8);
                    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                    out.extend_from_slice(bytes);
                }
                PkComponent::Bytes(b) => {
                    out.push(PkTypeTag::Bytes as u8);
                    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
                    out.extend_from_slice(b);
                }
            }
        }
        Ok(out)
    }

    pub fn decode(buf: &[u8]) -> std::result::Result<Self, PkCodecError> {
        if buf.len() < 2 {
            return Err(if buf.is_empty() {
                PkCodecError::Empty
            } else {
                PkCodecError::Truncated("header")
            });
        }
        let version = buf[0];
        if version != PK_PAYLOAD_VERSION {
            return Err(PkCodecError::UnsupportedVersion(version));
        }
        let count = buf[1] as usize;
        let mut pos = 2usize;
        let mut components = Vec::with_capacity(count);
        for _ in 0..count {
            if pos + 5 > buf.len() {
                return Err(PkCodecError::Truncated("component header"));
            }
            let tag = PkTypeTag::try_from(buf[pos])?;
            pos += 1;
            let len =
                u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
            pos += 4;
            if pos + len > buf.len() {
                return Err(PkCodecError::Truncated("component body"));
            }
            let raw = &buf[pos..pos + len];
            pos += len;
            let comp = match tag {
                PkTypeTag::U64 => {
                    let s = String::from_utf8(raw.to_vec())?;
                    let v = s.parse::<u64>().map_err(|_| PkCodecError::InvalidInt(s))?;
                    PkComponent::U64(v)
                }
                PkTypeTag::I64 => {
                    let s = String::from_utf8(raw.to_vec())?;
                    let v = s.parse::<i64>().map_err(|_| PkCodecError::InvalidInt(s))?;
                    PkComponent::I64(v)
                }
                PkTypeTag::Utf8String => PkComponent::Utf8String(String::from_utf8(raw.to_vec())?),
                PkTypeTag::Bytes => PkComponent::Bytes(raw.to_vec()),
            };
            components.push(comp);
        }
        if pos != buf.len() {
            return Err(PkCodecError::TrailingBytes(buf.len() - pos));
        }
        Ok(Self {
            version,
            components,
        })
    }
}

/// Generates a pure MySQL 5.5 SQL expression (`UNHEX(CONCAT(...))`) that encodes primary key
/// columns into the canonical `PkPayload` v1 binary format (aligned with `mysql55_compatibility.md` §5.1)
/// decodable by [`PkPayload::decode`].
pub fn mysql55_pk_expr(row_alias: &str, pk_columns: &[(&str, PkTypeTag)]) -> Result<String> {
    if pk_columns.is_empty() || pk_columns.len() > u8::MAX as usize {
        bail!("pk_columns must contain 1..=255 columns");
    }
    let mut parts = Vec::with_capacity(2 + pk_columns.len() * 3);
    parts.push(format!("'{:02X}'", PK_PAYLOAD_VERSION));
    parts.push(format!("'{:02X}'", pk_columns.len() as u8));
    for (col, tag) in pk_columns {
        validate_identifier(col)?;
        parts.push(format!("'{:02X}'", *tag as u8));
        let val_expr = match tag {
            PkTypeTag::I64 | PkTypeTag::U64 => format!("CAST({row_alias}.`{col}` AS CHAR)"),
            PkTypeTag::Utf8String => format!("CONVERT({row_alias}.`{col}` USING utf8mb4)"),
            PkTypeTag::Bytes => format!("{row_alias}.`{col}`"),
        };
        parts.push(format!("LPAD(HEX(OCTET_LENGTH({val_expr})), 8, '0')"));
        parts.push(format!("HEX({val_expr})"));
    }
    Ok(format!("UNHEX(CONCAT({}))", parts.join(", ")))
}

/// Validates simple SQL identifiers (alphanumeric + underscore) for PoC DDL generation.
pub fn validate_identifier(ident: &str) -> Result<()> {
    if ident.is_empty() || ident.len() > 64 {
        bail!("invalid SQL identifier length: {ident:?}");
    }
    let mut chars = ident.chars();
    let first = chars.next().ok_or_else(|| anyhow!("empty identifier"))?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        bail!("invalid SQL identifier start: {ident:?}");
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        bail!("invalid SQL identifier characters: {ident:?}");
    }
    Ok(())
}

/// Localhost-only connection configuration for Milestone 0 PoC.
/// Password fields are intentionally redacted in `Debug`.
#[derive(Clone)]
pub struct PocDbConfig {
    pub mysql_host: String,
    pub mysql_port: u16,
    pub mysql_database: String,
    pub mysql_user: String,
    pub mysql_password: String,
    pub mysql_root_password: String,
    pub pg_host: String,
    pub pg_port: u16,
    pub pg_database: String,
    pub pg_user: String,
    pub pg_password: String,
}

impl fmt::Debug for PocDbConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PocDbConfig")
            .field("mysql_host", &self.mysql_host)
            .field("mysql_port", &self.mysql_port)
            .field("mysql_database", &self.mysql_database)
            .field("mysql_user", &self.mysql_user)
            .field("mysql_password", &"<redacted>")
            .field("pg_host", &self.pg_host)
            .field("pg_port", &self.pg_port)
            .field("pg_database", &self.pg_database)
            .field("pg_user", &self.pg_user)
            .field("pg_password", &"<redacted>")
            .finish()
    }
}

impl PocDbConfig {
    pub fn from_env() -> Self {
        Self {
            mysql_host: env::var("BIFROST_MYSQL_HOST").unwrap_or_else(|_| "127.0.0.1".to_string()),
            mysql_port: env::var("BIFROST_MYSQL_PORT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(3306),
            mysql_database: env::var("BIFROST_MYSQL_DATABASE")
                .unwrap_or_else(|_| "bifrost_src".to_string()),
            mysql_user: env::var("BIFROST_MYSQL_USER")
                .unwrap_or_else(|_| "bifrost_sync".to_string()),
            mysql_password: env::var("BIFROST_MYSQL_PASSWORD")
                .unwrap_or_else(|_| "bifrost_local_sync_2026".to_string()),
            mysql_root_password: env::var("BIFROST_MYSQL_ROOT_PASSWORD")
                .unwrap_or_else(|_| "bifrost_local_root_2026".to_string()),
            pg_host: env::var("BIFROST_PG_HOST").unwrap_or_else(|_| "127.0.0.1".to_string()),
            pg_port: env::var("BIFROST_PG_PORT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(5432),
            pg_database: env::var("BIFROST_PG_DATABASE")
                .unwrap_or_else(|_| "bifrost_dst".to_string()),
            pg_user: env::var("BIFROST_PG_USER").unwrap_or_else(|_| "bifrost_sync".to_string()),
            pg_password: env::var("BIFROST_PG_PASSWORD")
                .unwrap_or_else(|_| "bifrost_local_sync_2026".to_string()),
        }
    }

    pub fn mysql_pool(&self) -> MySqlPool {
        let constraints = PoolConstraints::new(1, 16).expect("valid pool constraints");
        let pool_opts = PoolOpts::default()
            .with_constraints(constraints)
            .with_inactive_connection_ttl(Duration::from_secs(30));
        let opts = OptsBuilder::default()
            .ip_or_hostname(&self.mysql_host)
            .tcp_port(self.mysql_port)
            .db_name(Some(&self.mysql_database))
            .user(Some(&self.mysql_user))
            .pass(Some(&self.mysql_password))
            .pool_opts(pool_opts);
        MySqlPool::new(opts)
    }

    pub fn mysql_root_pool(&self) -> MySqlPool {
        let constraints = PoolConstraints::new(1, 4).expect("valid pool constraints");
        let pool_opts = PoolOpts::default().with_constraints(constraints);
        let opts = OptsBuilder::default()
            .ip_or_hostname(&self.mysql_host)
            .tcp_port(self.mysql_port)
            .db_name(Some(&self.mysql_database))
            .user(Some("root"))
            .pass(Some(&self.mysql_root_password))
            .pool_opts(pool_opts);
        MySqlPool::new(opts)
    }

    pub fn pg_pool(&self) -> Result<PgPool> {
        let mut cfg = PgPoolConfig::new();
        cfg.host = Some(self.pg_host.clone());
        cfg.port = Some(self.pg_port);
        cfg.dbname = Some(self.pg_database.clone());
        cfg.user = Some(self.pg_user.clone());
        cfg.password = Some(self.pg_password.clone());
        cfg.manager = Some(ManagerConfig {
            recycling_method: RecyclingMethod::Verified,
        });
        cfg.create_pool(Some(Runtime::Tokio1), NoTls)
            .context("failed to build deadpool-postgres pool")
    }
}

/// Existing MySQL trigger metadata inspected from `INFORMATION_SCHEMA.TRIGGERS`.
#[derive(Debug, Clone)]
pub struct ExistingTrigger {
    pub trigger_name: String,
    pub action_timing: String,
    pub event_manipulation: String,
    pub action_statement: String,
}

/// Diagnostic details for a non-engine trigger conflict on MySQL 5.5.
#[derive(Debug, Clone)]
pub struct BusinessTriggerConflictInfo {
    pub table: String,
    pub timing: String,
    pub event: String,
    pub existing_name: String,
    pub existing_statement: String,
    pub required_sync_sql: String,
}

#[derive(Debug, Error)]
pub enum TriggerInstallError {
    #[error(
        "Trigger conflict on `{}` for {} {}: existing non-engine trigger `{}` cannot be overwritten.\nOriginal definition:\n{}\nRequired sync logic to merge manually:\n{}",
        .0.table,
        .0.timing,
        .0.event,
        .0.existing_name,
        .0.existing_statement,
        .0.required_sync_sql
    )]
    BusinessTriggerConflict(Box<BusinessTriggerConflictInfo>),
    #[error("Table `{table}` uses storage engine `{engine}` instead of InnoDB")]
    NonInnoDbTable { table: String, engine: String },
    #[error("database error during trigger management: {0}")]
    Db(#[from] anyhow::Error),
}

pub fn engine_trigger_name(table: &str, event: &str) -> String {
    format!(
        "{ENGINE_TRIGGER_PREFIX}{table}_a{}",
        event.to_ascii_lowercase()
    )
}

/// Inspects existing triggers on `table` in `database`.
pub async fn inspect_table_triggers(
    conn: &mut MySqlConn,
    database: &str,
    table: &str,
) -> Result<Vec<ExistingTrigger>> {
    let rows: Vec<(String, String, String, String)> = conn
        .exec(
            "SELECT TRIGGER_NAME, ACTION_TIMING, EVENT_MANIPULATION, ACTION_STATEMENT \
             FROM INFORMATION_SCHEMA.TRIGGERS \
             WHERE TRIGGER_SCHEMA = ? AND EVENT_OBJECT_TABLE = ?",
            (database, table),
        )
        .await
        .context("failed to query INFORMATION_SCHEMA.TRIGGERS")?;
    Ok(rows
        .into_iter()
        .map(
            |(trigger_name, action_timing, event_manipulation, action_statement)| ExistingTrigger {
                trigger_name,
                action_timing,
                event_manipulation,
                action_statement,
            },
        )
        .collect())
}

/// Installs AFTER INSERT, AFTER UPDATE, AFTER DELETE outbox triggers for `table`.
/// Strictly refuses to overwrite any non-engine business trigger (SPEC.md Section 7.3).
pub async fn install_outbox_triggers(
    conn: &mut MySqlConn,
    database: &str,
    table: &str,
    pk_columns: &[(&str, PkTypeTag)],
) -> std::result::Result<Vec<String>, TriggerInstallError> {
    validate_identifier(table).map_err(TriggerInstallError::Db)?;

    let engine: Option<String> = conn
        .exec_first(
            "SELECT ENGINE FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ?",
            (database, table),
        )
        .await
        .map_err(|e| TriggerInstallError::Db(e.into()))?;
    match engine.as_deref() {
        Some("InnoDB") => {}
        Some(other) => {
            return Err(TriggerInstallError::NonInnoDbTable {
                table: table.to_string(),
                engine: other.to_string(),
            });
        }
        None => {
            return Err(TriggerInstallError::Db(anyhow!(
                "table `{database}`.`{table}` does not exist"
            )));
        }
    }

    let existing = inspect_table_triggers(conn, database, table)
        .await
        .map_err(TriggerInstallError::Db)?;

    let old_expr = mysql55_pk_expr("OLD", pk_columns).map_err(TriggerInstallError::Db)?;
    let new_expr = mysql55_pk_expr("NEW", pk_columns).map_err(TriggerInstallError::Db)?;

    let specs = [
        (
            "INSERT",
            "I",
            format!(
                "INSERT INTO `sync_outbox` (`table_name`, `op_type`, `old_pk_payload`, `new_pk_payload`, `status`, `attempts`, `created_at`, `next_attempt_at`) \
                 VALUES ('{table}', 'I', NULL, {new_expr}, 0, 0, NOW(), NOW())"
            ),
        ),
        (
            "UPDATE",
            "U",
            format!(
                "INSERT INTO `sync_outbox` (`table_name`, `op_type`, `old_pk_payload`, `new_pk_payload`, `status`, `attempts`, `created_at`, `next_attempt_at`) \
                 VALUES ('{table}', 'U', {old_expr}, {new_expr}, 0, 0, NOW(), NOW())"
            ),
        ),
        (
            "DELETE",
            "D",
            format!(
                "INSERT INTO `sync_outbox` (`table_name`, `op_type`, `old_pk_payload`, `new_pk_payload`, `status`, `attempts`, `created_at`, `next_attempt_at`) \
                 VALUES ('{table}', 'D', {old_expr}, NULL, 0, 0, NOW(), NOW())"
            ),
        ),
    ];

    // Check ALL three slots before modifying anything so conflicts never partially install.
    for (event, _op, sync_stmt) in &specs {
        if let Some(conflict) = existing.iter().find(|t| {
            t.action_timing.eq_ignore_ascii_case("AFTER")
                && t.event_manipulation.eq_ignore_ascii_case(event)
                && !t.trigger_name.starts_with(ENGINE_TRIGGER_PREFIX)
        }) {
            return Err(TriggerInstallError::BusinessTriggerConflict(Box::new(
                BusinessTriggerConflictInfo {
                    table: table.to_string(),
                    timing: "AFTER".to_string(),
                    event: (*event).to_string(),
                    existing_name: conflict.trigger_name.clone(),
                    existing_statement: conflict.action_statement.clone(),
                    required_sync_sql: sync_stmt.clone(),
                },
            )));
        }
    }

    let mut installed = Vec::with_capacity(3);
    for (event, _op, sync_stmt) in &specs {
        let trg_name = engine_trigger_name(table, event);
        // Only drop our own engine-prefixed trigger if re-installing idempotently.
        conn.query_drop(format!("DROP TRIGGER IF EXISTS `{trg_name}`"))
            .await
            .map_err(|e| TriggerInstallError::Db(e.into()))?;
        let create_sql = format!(
            "CREATE TRIGGER `{trg_name}` AFTER {event} ON `{table}` FOR EACH ROW {sync_stmt}"
        );
        conn.query_drop(create_sql)
            .await
            .map_err(|e| TriggerInstallError::Db(e.into()))?;
        installed.push(trg_name);
    }

    Ok(installed)
}

/// Uninstalls only engine-owned triggers on `table`.
pub async fn uninstall_engine_triggers(conn: &mut MySqlConn, table: &str) -> Result<()> {
    validate_identifier(table)?;
    for event in ["INSERT", "UPDATE", "DELETE"] {
        let trg_name = engine_trigger_name(table, event);
        conn.query_drop(format!("DROP TRIGGER IF EXISTS `{trg_name}`"))
            .await
            .with_context(|| format!("failed to drop engine trigger `{trg_name}`"))?;
    }
    Ok(())
}

/// Raw outbox event polled from MySQL `sync_outbox`.
#[derive(Debug, Clone)]
pub struct PocOutboxEvent {
    pub id: u64,
    pub table_name: String,
    pub op_type: String,
    pub old_pk: Option<PkPayload>,
    pub new_pk: Option<PkPayload>,
}

/// Polls pending events (`status = 0 AND next_attempt_at <= NOW()`) without using `id > last_id`.
pub async fn poll_pending_outbox(conn: &mut MySqlConn, limit: u64) -> Result<Vec<PocOutboxEvent>> {
    let rows: Vec<MySqlRow> = conn
        .exec(
            "SELECT id, table_name, op_type, old_pk_payload, new_pk_payload \
             FROM sync_outbox \
             WHERE status = 0 AND next_attempt_at <= NOW() \
             ORDER BY next_attempt_at, id \
             LIMIT ?",
            (limit,),
        )
        .await
        .context("failed to poll pending sync_outbox events")?;

    let mut events = Vec::with_capacity(rows.len());
    for mut row in rows {
        let id: u64 = row.take("id").context("missing outbox id")?;
        let table_name: String = row.take("table_name").context("missing table_name")?;
        let op_type: String = row.take("op_type").context("missing op_type")?;
        let old_raw: Option<Vec<u8>> = row.take("old_pk_payload").unwrap_or(None);
        let new_raw: Option<Vec<u8>> = row.take("new_pk_payload").unwrap_or(None);
        let old_pk = old_raw
            .map(|b| PkPayload::decode(&b))
            .transpose()
            .context("failed to decode old_pk_payload")?;
        let new_pk = new_raw
            .map(|b| PkPayload::decode(&b))
            .transpose()
            .context("failed to decode new_pk_payload")?;
        events.push(PocOutboxEvent {
            id,
            table_name,
            op_type,
            old_pk,
            new_pk,
        });
    }
    Ok(events)
}

/// Marks outbox events as ACKED (`status = 1`, `acked_at = NOW()`).
pub async fn ack_outbox_events(conn: &mut MySqlConn, ids: &[u64]) -> Result<()> {
    if ids.is_empty() {
        return Ok(());
    }
    let placeholders = vec!["?"; ids.len()].join(", ");
    let sql =
        format!("UPDATE sync_outbox SET status = 1, acked_at = NOW() WHERE id IN ({placeholders})");
    let params: Vec<mysql_async::Value> =
        ids.iter().map(|&id| mysql_async::Value::UInt(id)).collect();
    conn.exec_drop(sql, mysql_async::Params::Positional(params))
        .await
        .context("failed to ACK sync_outbox events")?;
    Ok(())
}

/// Single-PK business row used across PoC Tests A, B, C, F, G, H.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PocItemRow {
    pub id: u64,
    pub name: String,
    pub amount: Decimal,
    pub updated_at: NaiveDateTime,
}

/// Composite-PK business row used in PoC Test F.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PocCompositeRow {
    pub tenant_id: u32,
    pub item_code: String,
    pub label: String,
    pub payload: Option<Vec<u8>>,
}

/// Queries the current authoritative row in MySQL `poc_items` by primary key.
pub async fn fetch_mysql_poc_item(conn: &mut MySqlConn, id: u64) -> Result<Option<PocItemRow>> {
    let row: Option<(u64, String, Decimal, NaiveDateTime)> = conn
        .exec_first(
            "SELECT id, name, amount, updated_at FROM poc_items WHERE id = ?",
            (id,),
        )
        .await
        .context("failed to fetch poc_items row")?;
    Ok(row.map(|(id, name, amount, updated_at)| PocItemRow {
        id,
        name,
        amount,
        updated_at,
    }))
}

/// Queries the current authoritative row in MySQL `poc_composite_items` by composite PK.
pub async fn fetch_mysql_composite_item(
    conn: &mut MySqlConn,
    tenant_id: u32,
    item_code: &str,
) -> Result<Option<PocCompositeRow>> {
    let row: Option<(u32, String, String, Option<Vec<u8>>)> = conn
        .exec_first(
            "SELECT tenant_id, item_code, label, payload FROM poc_composite_items WHERE tenant_id = ? AND item_code = ?",
            (tenant_id, item_code),
        )
        .await
        .context("failed to fetch poc_composite_items row")?;
    Ok(
        row.map(|(tenant_id, item_code, label, payload)| PocCompositeRow {
            tenant_id,
            item_code,
            label,
            payload,
        }),
    )
}

/// Applies one resolved `poc_items` outbox event to PostgreSQL inside a single transaction
/// alongside `mirror.sync_applied_events` deduplication (SPEC.md Sections 3.4 & 8.3).
/// Returns `Ok(true)` if the event was newly applied, or `Ok(false)` if deduplicated.
pub async fn apply_poc_item_event_to_pg(
    mysql_conn: &mut MySqlConn,
    pg_client: &mut deadpool_postgres::Object,
    pipeline_id: &str,
    source_node_id: &str,
    event: &PocOutboxEvent,
) -> Result<bool> {
    let mut candidate_pks: Vec<u64> = Vec::new();
    for pk in [event.old_pk.as_ref(), event.new_pk.as_ref()]
        .into_iter()
        .flatten()
    {
        if let [PkComponent::U64(id)] = pk.components.as_slice()
            && !candidate_pks.contains(id)
        {
            candidate_pks.push(*id);
        }
    }

    // Re-query current authoritative state in MySQL for every affected PK.
    let mut resolved: Vec<(u64, Option<PocItemRow>)> = Vec::with_capacity(candidate_pks.len());
    for pk_id in candidate_pks {
        let current = fetch_mysql_poc_item(mysql_conn, pk_id).await?;
        resolved.push((pk_id, current));
    }

    let tx = pg_client.transaction().await.context("PG BEGIN failed")?;
    let event_id_i64 = i64::try_from(event.id).context("event_id exceeds i64")?;
    let inserted = tx
        .execute(
            "INSERT INTO mirror.sync_applied_events (pipeline_id, source_node_id, event_id) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (pipeline_id, source_node_id, event_id) DO NOTHING",
            &[&pipeline_id, &source_node_id, &event_id_i64],
        )
        .await
        .context("failed inserting sync_applied_events")?;

    if inserted == 0 {
        // Already applied in an earlier attempt (e.g. crash before MySQL ACK).
        tx.commit().await.context("PG COMMIT (dedup) failed")?;
        return Ok(false);
    }

    for (pk_id, maybe_row) in resolved {
        let id_dec = Decimal::from(pk_id);
        if let Some(row) = maybe_row {
            tx.execute(
                "INSERT INTO mirror.poc_items (id, name, amount, updated_at) \
                 VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (id) DO UPDATE SET \
                     name = EXCLUDED.name, \
                     amount = EXCLUDED.amount, \
                     updated_at = EXCLUDED.updated_at",
                &[&id_dec, &row.name, &row.amount, &row.updated_at],
            )
            .await
            .context("PG UPSERT mirror.poc_items failed")?;
        } else {
            tx.execute("DELETE FROM mirror.poc_items WHERE id = $1", &[&id_dec])
                .await
                .context("PG DELETE mirror.poc_items failed")?;
        }
    }

    tx.commit().await.context("PG COMMIT failed")?;
    Ok(true)
}

/// Applies one resolved `poc_composite_items` outbox event to PostgreSQL with deduplication.
pub async fn apply_composite_event_to_pg(
    mysql_conn: &mut MySqlConn,
    pg_client: &mut deadpool_postgres::Object,
    pipeline_id: &str,
    source_node_id: &str,
    event: &PocOutboxEvent,
) -> Result<bool> {
    let mut candidate_pks: Vec<(u32, String)> = Vec::new();
    for pk in [event.old_pk.as_ref(), event.new_pk.as_ref()]
        .into_iter()
        .flatten()
    {
        if let [PkComponent::U64(tid), PkComponent::Utf8String(code)] = pk.components.as_slice() {
            let tid_u32 = u32::try_from(*tid).context("tenant_id exceeds u32")?;
            let key = (tid_u32, code.clone());
            if !candidate_pks.contains(&key) {
                candidate_pks.push(key);
            }
        }
    }

    let mut resolved = Vec::with_capacity(candidate_pks.len());
    for (tid, code) in candidate_pks {
        let current = fetch_mysql_composite_item(mysql_conn, tid, &code).await?;
        resolved.push((tid, code, current));
    }

    let tx = pg_client.transaction().await.context("PG BEGIN failed")?;
    let event_id_i64 = i64::try_from(event.id).context("event_id exceeds i64")?;
    let inserted = tx
        .execute(
            "INSERT INTO mirror.sync_applied_events (pipeline_id, source_node_id, event_id) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (pipeline_id, source_node_id, event_id) DO NOTHING",
            &[&pipeline_id, &source_node_id, &event_id_i64],
        )
        .await
        .context("failed inserting sync_applied_events")?;

    if inserted == 0 {
        tx.commit().await.context("PG COMMIT (dedup) failed")?;
        return Ok(false);
    }

    for (tid, code, maybe_row) in resolved {
        let tid_i64 = i64::from(tid);
        if let Some(row) = maybe_row {
            tx.execute(
                "INSERT INTO mirror.poc_composite_items (tenant_id, item_code, label, payload) \
                 VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (tenant_id, item_code) DO UPDATE SET \
                     label = EXCLUDED.label, \
                     payload = EXCLUDED.payload",
                &[&tid_i64, &row.item_code, &row.label, &row.payload],
            )
            .await
            .context("PG UPSERT mirror.poc_composite_items failed")?;
        } else {
            tx.execute(
                "DELETE FROM mirror.poc_composite_items WHERE tenant_id = $1 AND item_code = $2",
                &[&tid_i64, &code],
            )
            .await
            .context("PG DELETE mirror.poc_composite_items failed")?;
        }
    }

    tx.commit().await.context("PG COMMIT failed")?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pk_payload_roundtrip_single_and_composite() {
        let single_u64 = PkPayload::new(vec![PkComponent::U64(u64::MAX)]);
        let bytes_u64 = single_u64.encode().unwrap();
        assert_eq!(PkPayload::decode(&bytes_u64).unwrap(), single_u64);
        // Exact wire hex verified in mysql55_compatibility.md §5.2 (row 6).
        let hex_u64: String = bytes_u64.iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(
            hex_u64,
            "010102000000143138343436373434303733373039353531363135"
        );

        let single_i64 = PkPayload::new(vec![PkComponent::I64(i64::MIN)]);
        let bytes_i64 = single_i64.encode().unwrap();
        assert_eq!(PkPayload::decode(&bytes_i64).unwrap(), single_i64);
        // Exact wire hex verified in mysql55_compatibility.md §5.2 (row 1).
        let hex_i64: String = bytes_i64.iter().map(|b| format!("{b:02X}")).collect();
        assert_eq!(
            hex_i64,
            "010101000000142D39323233333732303336383534373735383038"
        );

        let composite = PkPayload::new(vec![
            PkComponent::U64(42),
            PkComponent::I64(-9001),
            PkComponent::Utf8String("a|b,c'd\\e\0🚀".to_string()),
            PkComponent::Bytes(vec![0x00, 0xff, 0x01, 0x7f]),
        ]);
        let bytes = composite.encode().unwrap();
        assert_eq!(PkPayload::decode(&bytes).unwrap(), composite);
    }

    #[test]
    fn pk_payload_rejects_corrupted_buffers() {
        assert!(matches!(PkPayload::decode(&[]), Err(PkCodecError::Empty)));
        assert!(matches!(
            PkPayload::decode(&[0x99, 0x00]),
            Err(PkCodecError::UnsupportedVersion(0x99))
        ));
        assert!(matches!(
            PkPayload::decode(&[0x01, 0x01, 0x01, 0x00]),
            Err(PkCodecError::Truncated(_))
        ));
    }

    #[test]
    fn mysql55_pk_expr_builds_expected_sql() {
        let expr = mysql55_pk_expr(
            "NEW",
            &[
                ("tenant_id", PkTypeTag::U64),
                ("item_code", PkTypeTag::Utf8String),
            ],
        )
        .unwrap();
        assert!(expr.starts_with("UNHEX(CONCAT('01', '02', '02',"));
        assert!(expr.contains("OCTET_LENGTH(CONVERT(NEW.`item_code` USING utf8mb4))"));
        assert!(expr.contains("HEX(CAST(NEW.`tenant_id` AS CHAR))"));
    }
}
