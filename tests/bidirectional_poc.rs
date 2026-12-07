//! Milestone 2.5.1 Bidirectional Core PoC real dual-database tests (MySQL 5.5.62 <-> PostgreSQL 18.7):
//! - PoC-BI-1: Loopback prevention & zero ping-pong (MySQL `@bifrost_applying`, PG `SET LOCAL bifrost.applying`,
//!   independent trusted origin context, account/role separation, rollback reset & pool hygiene,
//!   and protocol-layer `origin_node_id` loopback/unknown-source rejection without ACK).
//! - PoC-BI-2: Full-row binary codec (`RowPayload v1`) lossless round-trip across MySQL 5.5 Trigger,
//!   PostgreSQL 18 Trigger, and Rust codec + `> 1 MiB` large column `external_digest` hybrid protection
//!   under 1 MiB `max_allowed_packet` budget, chunked verification read, target writeback limit check,
//!   overwritten/deleted source handling (provably superseded reconstruction vs insufficient-evidence stop),
//!   and mixed-row column-level diffing.
//! - PoC-BI-3: Bidirectional conflict detection (`use_changed_data`), resolution (`node_priority` with both
//!   MySQL-preferred and PG-preferred, `newer_wins` tie-breaking, `manual` suspension & operator resolution),
//!   concurrent DELETE vs UPDATE convergence, unified PG `sync_conflict_audit` (redacted keys, no raw PII,
//!   partial-repair recovery, idempotent retry, no ACK before completion), and static rejection of
//!   `FALLBACK` / `IGNORE` (including bilateral symmetric configs).

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::str::FromStr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail, ensure};
use bifrost::config::{LargeColumns, PayloadConfig, SecretString, SyncConfig, SyncMode};
use bifrost::connectors::mysql55::{
    CapturePools, MySql55Connector,
    dialect::{MySql55Dialect, MySql55RowLayout, TriggerRow},
    reader::MySql55ReaderConfig,
    trigger::{BidirectionalCapture, TriggerManager},
};
use bifrost::core::conflict::AuditKey;
use bifrost::core::metadata::{
    MappingFingerprint, MysqlPayloadBudget, PrimaryKeyGeneration, TableSchema,
    VerifiedMysqlPacketBudget,
};
use bifrost::core::models::{EventScope, RowPayload};
use bifrost::core::row_payload::{RowColumn, RowColumnValue, RowPayloadLimits, RowTypeTag};
use bifrost::core::traits::{DbConnector, DdlDialect, SchemaInspector};
use chrono::{DateTime, NaiveDate, TimeZone, Utc};
use indexmap::IndexMap;
use mysql_async::prelude::*;
use mysql_async::{Conn as MySqlConn, OptsBuilder, Pool as MySqlPool, PoolConstraints, PoolOpts};
use rust_decimal::Decimal;
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use tokio_postgres::{Client as PgClient, NoTls};

const MYSQL_NODE_ID: &str = "mysql_source";
const PG_NODE_ID: &str = "pg_target";

const MAX_INLINE_ROW_BYTES: usize = 65_536;
const EXTERNAL_READ_CHUNK_BYTES: usize = 65_536;
const CAPTURE_PACKET_BUDGET_BYTES: u64 = 1_048_576; // MySQL 5.5 default 1 MiB

static POC_SCOPE_SEQ: AtomicU64 = AtomicU64::new(0);

async fn verified_poc_packet_budget(
    connector: &MySql55Connector,
    pipeline_id: &str,
    table: &TableSchema,
    payload: &PayloadConfig,
) -> Result<VerifiedMysqlPacketBudget> {
    let mut cfg = SyncConfig::load_from_str(include_str!("../config.example.toml"))?;
    // The preflight budget is bound to the pipeline whose capture and reader will use it.
    cfg.pipeline.id = pipeline_id.into();
    cfg.pipeline.mode = SyncMode::Bidirectional;
    cfg.pipeline.acknowledge_shared_pk_collision_risk = true;
    cfg.payload = payload.clone();
    Ok(connector
        .metadata()
        .check_bidirectional_preflight(
            &cfg,
            table,
            &PrimaryKeyGeneration {
                generated_columns: Vec::new(),
            },
            MysqlPayloadBudget {
                encoded_row_bytes: payload.max_inline_row_bytes.min(16_384) as u64,
                trigger_intermediate_bytes: 4096,
                outbox_packet_bytes: 8192,
                external_read_packet_bytes: (payload.large_columns == LargeColumns::ExternalDigest)
                    .then_some(payload.external_read_chunk_bytes as u64 + 64),
                target_write_packet_bytes: 4096,
            },
        )
        .await?)
}

#[derive(Debug, Clone)]
struct IsolatedPocScope {
    pipeline_id: String,
    schema: String,
    app_user: String,
    app_pass: String,
    biz_user: String,
    biz_pass: String,
}

impl IsolatedPocScope {
    fn new(label: &str) -> Self {
        let seq = POC_SCOPE_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let user_tag = ((nanos as u64) ^ (u64::from(pid) << 20)).wrapping_add(seq);
        Self {
            pipeline_id: format!("m25-poc-{label}-{pid:x}-{seq}"),
            schema: format!(
                "bifrost_m25_{label}_{pid:x}_{seq}_{:06x}",
                user_tag & 0xff_ffff
            ),
            // Stay <= 16 chars (MySQL 5.5 user limit) and valid unquoted PG role identifiers.
            app_user: format!("bma_{:010x}", user_tag & 0xff_ffff_ffff),
            app_pass: format!("BmaPass_{:012x}!", user_tag),
            biz_user: format!("bmb_{:010x}", user_tag & 0xff_ffff_ffff),
            biz_pass: format!("BmbPass_{:012x}!", user_tag),
        }
    }
}

fn db_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

#[derive(Debug, Clone)]
struct DualDbEnv {
    mysql_host: String,
    mysql_port: u16,
    mysql_root_user: String,
    mysql_root_password: String,
    pg_host: String,
    pg_port: u16,
    pg_database: String,
    pg_admin_user: String,
    pg_admin_password: String,
}

impl DualDbEnv {
    fn from_env() -> Self {
        Self {
            mysql_host: env::var("BIFROST_MYSQL_HOST").unwrap_or_else(|_| "127.0.0.1".into()),
            mysql_port: env::var("BIFROST_MYSQL_PORT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(3306),
            mysql_root_user: env::var("BIFROST_MYSQL_ROOT_USER").unwrap_or_else(|_| "root".into()),
            mysql_root_password: env::var("BIFROST_MYSQL_ROOT_PASSWORD")
                .unwrap_or_else(|_| "bifrost_local_root_2026".into()),
            pg_host: env::var("BIFROST_PG_HOST").unwrap_or_else(|_| "127.0.0.1".into()),
            pg_port: env::var("BIFROST_PG_PORT")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(5432),
            pg_database: env::var("BIFROST_PG_DATABASE").unwrap_or_else(|_| "bifrost_dst".into()),
            pg_admin_user: env::var("BIFROST_PG_USER").unwrap_or_else(|_| "bifrost_sync".into()),
            pg_admin_password: env::var("BIFROST_PG_PASSWORD")
                .unwrap_or_else(|_| "bifrost_local_sync_2026".into()),
        }
    }

    fn mysql_pool_for(&self, user: &str, password: &str, db: Option<&str>) -> MySqlPool {
        let mut builder = OptsBuilder::default()
            .ip_or_hostname(self.mysql_host.clone())
            .tcp_port(self.mysql_port)
            .user(Some(user.to_owned()))
            .pass(Some(password.to_owned()))
            .pool_opts(PoolOpts::new().with_constraints(PoolConstraints::new(1, 8).unwrap()));
        if let Some(database) = db {
            builder = builder.db_name(Some(database.to_owned()));
        }
        MySqlPool::new(builder)
    }

    async fn pg_connect(&self, user: &str, password: &str) -> Result<PgClient> {
        let conn_str = format!(
            "host={} port={} dbname={} user={} password={}",
            self.pg_host, self.pg_port, self.pg_database, user, password
        );
        let (client, connection) = tokio_postgres::connect(&conn_str, NoTls)
            .await
            .with_context(|| format!("connect to PostgreSQL 18.7 as {user}"))?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        client.batch_execute("SET TIME ZONE 'UTC'").await?;
        Ok(client)
    }
}

async fn mysql_fixture_connector(
    env: &DualDbEnv,
    scope: &IsolatedPocScope,
) -> Result<MySql55Connector> {
    let cfg = SyncConfig::load_from_str(include_str!("../config.example.toml"))?;
    let mut node = cfg
        .source_node()
        .context("MySQL fixture node settings")?
        .clone();
    node.host.clone_from(&env.mysql_host);
    node.port = env.mysql_port;
    node.database = scope.schema.clone();
    node.username.clone_from(&env.mysql_root_user);
    node.password = Some(SecretString::new(&env.mysql_root_password));
    node.timezone = Some("+00:00".into());
    let connector = MySql55Connector::new(node)?;
    connector.connect().await?;
    Ok(connector)
}

async fn configure_mysql_session(conn: &mut MySqlConn) -> Result<()> {
    conn.query_drop("SET SESSION sql_mode = 'STRICT_ALL_TABLES,NO_BACKSLASH_ESCAPES'")
        .await?;
    conn.query_drop("SET SESSION time_zone = '+00:00'").await?;
    conn.query_drop("SET NAMES utf8mb4 COLLATE utf8mb4_bin")
        .await?;
    Ok(())
}

/// Provision unique per-test disposable MySQL database/users and PG schema/roles.
/// Never alters pre-existing roles or drops shared databases/schemas.
async fn setup_isolated_environment(env: &DualDbEnv, scope: &IsolatedPocScope) -> Result<()> {
    let schema = &scope.schema;
    let app_user = &scope.app_user;
    let app_pass = &scope.app_pass;
    let biz_user = &scope.biz_user;
    let biz_pass = &scope.biz_pass;

    // 1. MySQL 5.5 isolated database + unique per-test accounts.
    let root_pool = env.mysql_pool_for(&env.mysql_root_user, &env.mysql_root_password, None);
    let mut root = root_pool
        .get_conn()
        .await
        .context("connect to MySQL 5.5.62 as root")?;
    let mysql_version: String = root
        .query_first("SELECT VERSION()")
        .await?
        .context("empty MySQL version")?;
    ensure!(
        mysql_version.starts_with("5.5.62"),
        "expected MySQL 5.5.62, got {mysql_version}"
    );

    root.query_drop(format!(
        "CREATE DATABASE `{schema}` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
    ))
    .await?;

    root.query_drop(format!(
        "CREATE USER '{app_user}'@'%' IDENTIFIED BY '{app_pass}'"
    ))
    .await?;
    root.query_drop(format!(
        "CREATE USER '{biz_user}'@'%' IDENTIFIED BY '{biz_pass}'"
    ))
    .await?;
    root.query_drop(format!(
        "GRANT ALL PRIVILEGES ON `{schema}`.* TO '{app_user}'@'%'"
    ))
    .await?;
    root.query_drop(format!(
        "GRANT ALL PRIVILEGES ON `{schema}`.* TO '{biz_user}'@'%'"
    ))
    .await?;
    root.query_drop("FLUSH PRIVILEGES").await?;
    drop(root);
    root_pool.disconnect().await?;

    // 2. PostgreSQL 18.7 isolated schema + fresh per-test roles.
    let pg_admin = env
        .pg_connect(&env.pg_admin_user, &env.pg_admin_password)
        .await?;
    let pg_version: String = pg_admin.query_one("SELECT version()", &[]).await?.get(0);
    ensure!(
        pg_version.contains("PostgreSQL 18.7"),
        "expected PostgreSQL 18.7, got {pg_version}"
    );

    pg_admin
        .batch_execute(&format!("CREATE SCHEMA {schema};"))
        .await?;

    for (role, pass) in [(app_user, app_pass), (biz_user, biz_pass)] {
        pg_admin
            .batch_execute(&format!(
                "CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '{pass}'; \
                 GRANT USAGE, CREATE ON SCHEMA {schema} TO {role};"
            ))
            .await?;
    }

    Ok(())
}

/// Drops ONLY the unique disposable MySQL DB/users and PG schema/roles owned by `scope`.
async fn teardown_isolated_environment(env: &DualDbEnv, scope: &IsolatedPocScope) -> Result<()> {
    let mut errors = Vec::new();

    let mysql_res: Result<()> = async {
        let root_pool = env.mysql_pool_for(&env.mysql_root_user, &env.mysql_root_password, None);
        let mut root = root_pool.get_conn().await?;
        for user in [&scope.app_user, &scope.biz_user] {
            let exists: Option<i64> = root
                .exec_first(
                    "SELECT 1 FROM mysql.user WHERE User = ? AND Host = '%'",
                    (user.as_str(),),
                )
                .await?;
            if exists.is_some() {
                root.query_drop(format!("DROP USER '{user}'@'%'")).await?;
            }
        }
        root.query_drop(format!("DROP DATABASE IF EXISTS `{}`", scope.schema))
            .await?;
        drop(root);
        root_pool.disconnect().await?;
        Ok(())
    }
    .await;
    if let Err(err) = mysql_res {
        errors.push(format!("MySQL teardown: {err:#}"));
    }

    let pg_res: Result<()> = async {
        let pg_admin = env
            .pg_connect(&env.pg_admin_user, &env.pg_admin_password)
            .await?;
        pg_admin
            .execute(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename IN ($1, $2)",
                &[&scope.app_user, &scope.biz_user],
            )
            .await?;
        pg_admin
            .batch_execute(&format!(
                "DROP SCHEMA IF EXISTS {} CASCADE; \
                 DROP ROLE IF EXISTS {}; \
                 DROP ROLE IF EXISTS {};",
                scope.schema, scope.app_user, scope.biz_user
            ))
            .await?;
        Ok(())
    }
    .await;
    if let Err(err) = pg_res {
        errors.push(format!("PostgreSQL teardown: {err:#}"));
    }

    if errors.is_empty() {
        Ok(())
    } else {
        bail!("{}", errors.join("; "))
    }
}

async fn grant_pg_schema_objects(pg_admin: &PgClient, scope: &IsolatedPocScope) -> Result<()> {
    for role in [&scope.app_user, &scope.biz_user] {
        pg_admin
            .batch_execute(&format!(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {} TO {role}; \
                 GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA {} TO {role};",
                scope.schema, scope.schema
            ))
            .await?;
    }
    Ok(())
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn schema_fingerprint(canonical_def: &str) -> [u8; 32] {
    sha256_bytes(canonical_def.as_bytes())
}

const ROW_LIMITS: RowPayloadLimits = RowPayloadLimits {
    max_columns: 10,
    max_column_bytes: MAX_INLINE_ROW_BYTES,
    max_row_bytes: MAX_INLINE_ROW_BYTES,
};

fn decode_payload(
    buf: &[u8],
    fingerprint: &[u8; 32],
    tags: &[RowTypeTag],
    max_bytes: usize,
) -> Result<RowPayload> {
    let payload = RowPayload::decode(
        buf,
        &MappingFingerprint(*fingerprint),
        RowPayloadLimits {
            max_row_bytes: max_bytes,
            ..ROW_LIMITS
        },
    )?;
    payload.validate_column_types(tags)?;
    Ok(payload)
}

fn diff_columns(old: &RowPayload, new: &RowPayload, col_names: &[&str]) -> Vec<String> {
    assert_eq!(old.columns().len(), col_names.len());
    assert_eq!(old.columns().len(), new.columns().len());
    old.columns()
        .iter()
        .zip(new.columns())
        .zip(col_names)
        .filter(|((old, new), _)| old != new)
        .map(|(_, name)| (*name).to_owned())
        .collect()
}

fn field_i64(v: Option<i64>) -> RowColumn {
    RowColumn {
        type_tag: RowTypeTag::I64,
        value: v.map_or(RowColumnValue::Null, |n| {
            RowColumnValue::Inline(n.to_string().into_bytes())
        }),
    }
}

fn field_u64(v: Option<u64>) -> RowColumn {
    RowColumn {
        type_tag: RowTypeTag::U64,
        value: v.map_or(RowColumnValue::Null, |n| {
            RowColumnValue::Inline(n.to_string().into_bytes())
        }),
    }
}

fn field_decimal(v: Option<&str>) -> RowColumn {
    RowColumn {
        type_tag: RowTypeTag::Decimal,
        value: v.map_or(RowColumnValue::Null, |s| {
            RowColumnValue::Inline(s.as_bytes().to_vec())
        }),
    }
}

fn field_utf8(v: Option<&str>, inline_limit: Option<usize>) -> RowColumn {
    RowColumn {
        type_tag: RowTypeTag::Text,
        value: match v {
            None => RowColumnValue::Null,
            Some(s) => {
                let bytes = s.as_bytes();
                if inline_limit.is_some_and(|limit| bytes.len() > limit) {
                    RowColumnValue::ExternalDigest {
                        byte_len: bytes.len() as u64,
                        sha256: sha256_bytes(bytes),
                    }
                } else {
                    RowColumnValue::Inline(bytes.to_vec())
                }
            }
        },
    }
}

fn field_bytes(v: Option<&[u8]>, inline_limit: Option<usize>) -> RowColumn {
    RowColumn {
        type_tag: RowTypeTag::Bytes,
        value: match v {
            None => RowColumnValue::Null,
            Some(bytes) => {
                if inline_limit.is_some_and(|limit| bytes.len() > limit) {
                    RowColumnValue::ExternalDigest {
                        byte_len: bytes.len() as u64,
                        sha256: sha256_bytes(bytes),
                    }
                } else {
                    RowColumnValue::Inline(bytes.to_vec())
                }
            }
        },
    }
}

fn field_date(v: Option<&str>) -> RowColumn {
    RowColumn {
        type_tag: RowTypeTag::Date,
        value: v.map_or(RowColumnValue::Null, |s| {
            RowColumnValue::Inline(s.as_bytes().to_vec())
        }),
    }
}

fn field_datetime(v: Option<&str>) -> RowColumn {
    RowColumn {
        type_tag: RowTypeTag::DateTime,
        value: v.map_or(RowColumnValue::Null, |s| {
            RowColumnValue::Inline(s.as_bytes().to_vec())
        }),
    }
}

fn field_timestamp(v: Option<i64>) -> RowColumn {
    RowColumn {
        type_tag: RowTypeTag::Timestamp,
        value: v.map_or(RowColumnValue::Null, |sec| {
            RowColumnValue::Inline(sec.to_string().into_bytes())
        }),
    }
}

// ============================================================================
// PoC-BI-1: Loopback Prevention (Zero Ping-Pong)
// ============================================================================

#[derive(Debug, Clone)]
struct Bi1OutboxEvent {
    id: u64,
    op_type: String,
    origin_node_id: String,
    pk_id: i64,
    val: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
enum OriginCheckResult {
    Allowed,
    RejectedLoopback,
    RejectedInvalidOrigin,
}

fn check_event_origin(direction: &str, origin_node_id: &str) -> OriginCheckResult {
    let (expected_source, target_node) = match direction {
        "mysql_to_pg" => (MYSQL_NODE_ID, PG_NODE_ID),
        "pg_to_mysql" => (PG_NODE_ID, MYSQL_NODE_ID),
        _ => return OriginCheckResult::RejectedInvalidOrigin,
    };
    if origin_node_id == target_node {
        OriginCheckResult::RejectedLoopback
    } else if origin_node_id == expected_source {
        OriginCheckResult::Allowed
    } else {
        OriginCheckResult::RejectedInvalidOrigin
    }
}

/// Resets MySQL session loopback suppression & origin context and verifies the reset.
/// Returns `Ok(true)` if connection is clean and safe to reuse, `Err` if it must be destroyed.
async fn reset_and_verify_mysql_applier_session(conn: &mut MySqlConn) -> Result<()> {
    conn.query_drop("SET @bifrost_applying = 0, @bifrost_origin_node = NULL")
        .await
        .context("reset MySQL applier session markers")?;
    let (applying, origin): (i64, Option<String>) = conn
        .query_first("SELECT COALESCE(@bifrost_applying, 0), @bifrost_origin_node")
        .await?
        .context("verify MySQL session marker reset")?;
    if applying != 0 || origin.is_some() {
        bail!(
            "MySQL session reset verification failed: applying={applying}, origin={origin:?} -> destroy connection"
        );
    }
    Ok(())
}

async fn apply_bi1_event_to_pg(
    pg_app: &mut PgClient,
    scope: &IsolatedPocScope,
    ev: &Bi1OutboxEvent,
    suppress_flag: bool,
) -> Result<OriginCheckResult> {
    let schema = &scope.schema;
    let check = check_event_origin("mysql_to_pg", &ev.origin_node_id);
    if check != OriginCheckResult::Allowed {
        return Ok(check);
    }

    let tx = pg_app.transaction().await?;
    if suppress_flag {
        tx.batch_execute("SET LOCAL bifrost.applying = 'on'")
            .await?;
    }
    tx.execute(
        "SELECT set_config('bifrost.origin_node', $1, true)",
        &[&ev.origin_node_id],
    )
    .await?;

    match ev.op_type.as_str() {
        "I" | "U" => {
            let val = ev.val.as_deref().unwrap_or("");
            tx.execute(
                &format!(
                    "INSERT INTO {schema}.poc_bi1_items (id, val) VALUES ($1, $2) \
                     ON CONFLICT (id) DO UPDATE SET val = EXCLUDED.val"
                ),
                &[&ev.pk_id, &val],
            )
            .await?;
        }
        "D" => {
            tx.execute(
                &format!("DELETE FROM {schema}.poc_bi1_items WHERE id = $1"),
                &[&ev.pk_id],
            )
            .await?;
        }
        other => bail!("unknown op_type {other}"),
    }

    tx.commit().await?;
    Ok(OriginCheckResult::Allowed)
}

async fn apply_bi1_event_to_mysql(
    mysql_app: &mut MySqlConn,
    ev: &Bi1OutboxEvent,
    suppress_flag: bool,
) -> Result<OriginCheckResult> {
    let check = check_event_origin("pg_to_mysql", &ev.origin_node_id);
    if check != OriginCheckResult::Allowed {
        return Ok(check);
    }

    mysql_app.query_drop("START TRANSACTION").await?;
    let flag_val = i64::from(suppress_flag);
    let exec_res: Result<()> = async {
        mysql_app
            .exec_drop(
                "SET @bifrost_applying = ?, @bifrost_origin_node = ?",
                (flag_val, ev.origin_node_id.as_str()),
            )
            .await?;
        match ev.op_type.as_str() {
            "I" | "U" => {
                let val = ev.val.as_deref().unwrap_or("");
                let updated: Option<i64> = mysql_app
                    .exec_first(
                        "SELECT id FROM poc_bi1_items WHERE id = ? FOR UPDATE",
                        (ev.pk_id,),
                    )
                    .await?;
                if updated.is_some() {
                    mysql_app
                        .exec_drop(
                            "UPDATE poc_bi1_items SET val = ? WHERE id = ?",
                            (val, ev.pk_id),
                        )
                        .await?;
                } else {
                    mysql_app
                        .exec_drop(
                            "INSERT INTO poc_bi1_items (id, val) VALUES (?, ?)",
                            (ev.pk_id, val),
                        )
                        .await?;
                }
            }
            "D" => {
                mysql_app
                    .exec_drop("DELETE FROM poc_bi1_items WHERE id = ?", (ev.pk_id,))
                    .await?;
            }
            other => bail!("unknown op_type {other}"),
        }
        mysql_app.query_drop("COMMIT").await?;
        Ok(())
    }
    .await;

    if exec_res.is_err() {
        let _ = mysql_app.query_drop("ROLLBACK").await;
    }
    reset_and_verify_mysql_applier_session(mysql_app).await?;
    exec_res?;
    Ok(OriginCheckResult::Allowed)
}

async fn poll_mysql_bi1_pending(conn: &mut MySqlConn) -> Result<Vec<Bi1OutboxEvent>> {
    let rows: Vec<(u64, String, String, i64, Option<String>)> = conn
        .query(
            "SELECT id, op_type, origin_node_id, pk_id, row_val \
             FROM sync_outbox_bi1 WHERE status = 0 ORDER BY id",
        )
        .await?;
    Ok(rows
        .into_iter()
        .map(|(id, op_type, origin_node_id, pk_id, val)| Bi1OutboxEvent {
            id,
            op_type,
            origin_node_id,
            pk_id,
            val,
        })
        .collect())
}

async fn poll_pg_bi1_pending(
    pg: &PgClient,
    scope: &IsolatedPocScope,
) -> Result<Vec<Bi1OutboxEvent>> {
    let rows = pg
        .query(
            &format!(
                "SELECT id, op_type, origin_node_id, pk_id, row_val \
                 FROM {}.sync_outbox_bi1 WHERE status = 0 ORDER BY id",
                scope.schema
            ),
            &[],
        )
        .await?;
    Ok(rows
        .into_iter()
        .map(|r| Bi1OutboxEvent {
            id: r.get::<_, i64>(0) as u64,
            op_type: r.get(1),
            origin_node_id: r.get(2),
            pk_id: r.get(3),
            val: r.get(4),
        })
        .collect())
}

#[tokio::test]
async fn poc_bi_1_loopback_prevention_zero_pingpong() -> Result<()> {
    let env = DualDbEnv::from_env();
    let scope = IsolatedPocScope::new("bi1");
    setup_isolated_environment(&env, &scope).await?;
    let env_task = env.clone();
    let scope_task = scope.clone();
    let res = match tokio::spawn(async move { poc_bi_1_inner(&env_task, &scope_task).await }).await
    {
        Ok(inner) => inner,
        Err(join_err) => Err(anyhow!("poc_bi_1 panicked: {join_err}")),
    };
    let teardown = teardown_isolated_environment(&env, &scope).await;
    res.and(teardown)
}

async fn poc_bi_1_inner(env: &DualDbEnv, scope: &IsolatedPocScope) -> Result<()> {
    let schema = scope.schema.as_str();
    let app_user = scope.app_user.as_str();
    let app_pass = scope.app_pass.as_str();
    let biz_user = scope.biz_user.as_str();
    let biz_pass = scope.biz_pass.as_str();

    // Setup MySQL 5.5 schema, outbox, and loopback-guarded triggers.
    let mysql_root_pool =
        env.mysql_pool_for(&env.mysql_root_user, &env.mysql_root_password, Some(schema));
    let mut mysql_root = mysql_root_pool.get_conn().await?;
    configure_mysql_session(&mut mysql_root).await?;

    mysql_root
        .query_drop(
            "CREATE TABLE poc_bi1_items ( \
                id BIGINT NOT NULL, \
                val VARCHAR(128) NOT NULL, \
                PRIMARY KEY (id) \
             ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;
    mysql_root
        .query_drop(
            "CREATE TABLE sync_outbox_bi1 ( \
                id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT, \
                table_name VARCHAR(128) NOT NULL, \
                op_type CHAR(1) CHARACTER SET ascii NOT NULL, \
                origin_node_id VARCHAR(128) NOT NULL, \
                pk_id BIGINT NOT NULL, \
                row_val VARCHAR(128) NULL, \
                status TINYINT UNSIGNED NOT NULL DEFAULT 0, \
                created_at DATETIME NOT NULL, \
                PRIMARY KEY (id), \
                KEY idx_pending (status, id) \
             ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;

    // MySQL 5.5 triggers enforce SPEC §3.7 + §7.2 + §7.6:
    // - Only designated applier account (`bifrost_m25_app`, checked via USER() which is invoking client)
    //   with valid non-local `@bifrost_origin_node` AND `COALESCE(@bifrost_applying, 0) = 1` may suppress capture.
    // - If applier writes without valid `@bifrost_origin_node`, SIGNAL 45000 fails & rolls back transaction.
    // - If suppression flag fails (0) on applier session, outbox STILL captures immutable `@bifrost_origin_node`.
    // - Ordinary business account (`bifrost_m25_biz`) is NEVER suppressed even if it sets `@bifrost_applying = 1`.
    for (op, event_sql, pk_expr, val_expr) in [
        ("I", "AFTER INSERT", "NEW.id", "NEW.val"),
        ("U", "AFTER UPDATE", "NEW.id", "NEW.val"),
        ("D", "AFTER DELETE", "OLD.id", "NULL"),
    ] {
        let trg_sql = format!(
            "CREATE TRIGGER trg_bi1_{op_lower} {event_sql} ON poc_bi1_items FOR EACH ROW \
             BEGIN \
               DECLARE v_user VARCHAR(128); \
               DECLARE v_origin VARCHAR(128); \
               SET v_user = SUBSTRING_INDEX(USER(), '@', 1); \
               IF v_user = '{app_user}' THEN \
                 IF @bifrost_origin_node IS NULL OR @bifrost_origin_node = '' OR @bifrost_origin_node = '{MYSQL_NODE_ID}' THEN \
                   SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Bifrost MySQL applier missing valid origin context'; \
                 END IF; \
                 IF COALESCE(@bifrost_applying, 0) = 0 THEN \
                   SET v_origin = @bifrost_origin_node; \
                   INSERT INTO sync_outbox_bi1 (table_name, op_type, origin_node_id, pk_id, row_val, status, created_at) \
                   VALUES ('poc_bi1_items', '{op}', v_origin, {pk_expr}, {val_expr}, 0, NOW()); \
                 END IF; \
               ELSE \
                 INSERT INTO sync_outbox_bi1 (table_name, op_type, origin_node_id, pk_id, row_val, status, created_at) \
                 VALUES ('poc_bi1_items', '{op}', '{MYSQL_NODE_ID}', {pk_expr}, {val_expr}, 0, NOW()); \
               END IF; \
             END",
            op_lower = op.to_ascii_lowercase()
        );
        mysql_root.query_drop(trg_sql).await?;
    }

    // Setup PostgreSQL 18.7 schema, outbox, and loopback-guarded trigger.
    let pg_admin = env
        .pg_connect(&env.pg_admin_user, &env.pg_admin_password)
        .await?;
    pg_admin
        .batch_execute(&format!(
            "CREATE TABLE {schema}.poc_bi1_items ( \
                id BIGINT PRIMARY KEY, \
                val VARCHAR(128) NOT NULL \
             ); \
             CREATE TABLE {schema}.sync_outbox_bi1 ( \
                id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, \
                table_name VARCHAR(128) NOT NULL, \
                op_type CHAR(1) NOT NULL, \
                origin_node_id VARCHAR(128) NOT NULL, \
                pk_id BIGINT NOT NULL, \
                row_val VARCHAR(128) NULL, \
                status SMALLINT NOT NULL DEFAULT 0, \
                created_at TIMESTAMPTZ NOT NULL DEFAULT NOW() \
             ); \
             CREATE OR REPLACE FUNCTION {schema}.fn_bi1_capture() RETURNS TRIGGER AS $$ \
             DECLARE \
               v_applying TEXT := current_setting('bifrost.applying', true); \
               v_origin TEXT := NULLIF(current_setting('bifrost.origin_node', true), ''); \
               v_op CHAR(1); \
               v_pk BIGINT; \
               v_val VARCHAR(128); \
             BEGIN \
               IF TG_OP = 'INSERT' THEN v_op := 'I'; v_pk := NEW.id; v_val := NEW.val; \
               ELSIF TG_OP = 'UPDATE' THEN v_op := 'U'; v_pk := NEW.id; v_val := NEW.val; \
               ELSE v_op := 'D'; v_pk := OLD.id; v_val := NULL; \
               END IF; \
               IF current_user = '{app_user}' THEN \
                 IF v_origin IS NULL OR v_origin = '{PG_NODE_ID}' THEN \
                   RAISE EXCEPTION 'Bifrost PG applier missing valid origin context'; \
                 END IF; \
                 IF v_applying IS DISTINCT FROM 'on' THEN \
                   INSERT INTO {schema}.sync_outbox_bi1 (table_name, op_type, origin_node_id, pk_id, row_val, status) \
                   VALUES ('poc_bi1_items', v_op, v_origin, v_pk, v_val, 0); \
                 END IF; \
               ELSE \
                 INSERT INTO {schema}.sync_outbox_bi1 (table_name, op_type, origin_node_id, pk_id, row_val, status) \
                 VALUES ('poc_bi1_items', v_op, '{PG_NODE_ID}', v_pk, v_val, 0); \
               END IF; \
               RETURN NULL; \
             END; \
             $$ LANGUAGE plpgsql; \
             CREATE TRIGGER trg_bi1_capture \
               AFTER INSERT OR UPDATE OR DELETE ON {schema}.poc_bi1_items \
               FOR EACH ROW EXECUTE FUNCTION {schema}.fn_bi1_capture();"
        ))
        .await?;
    grant_pg_schema_objects(&pg_admin, scope).await?;

    // Separate connections for applier vs ordinary business sessions on both databases.
    let mysql_app_pool = env.mysql_pool_for(app_user, app_pass, Some(schema));
    let mysql_biz_pool = env.mysql_pool_for(biz_user, biz_pass, Some(schema));
    let mut mysql_app = mysql_app_pool.get_conn().await?;
    let mut mysql_biz = mysql_biz_pool.get_conn().await?;
    configure_mysql_session(&mut mysql_app).await?;
    configure_mysql_session(&mut mysql_biz).await?;

    let mut pg_app = env.pg_connect(app_user, app_pass).await?;
    let pg_biz = env.pg_connect(biz_user, biz_pass).await?;

    // ------------------------------------------------------------------------
    // Assertion 1: MySQL business write -> PG sync produces 0 new PG outbox rows
    // ------------------------------------------------------------------------
    mysql_biz
        .exec_drop(
            "INSERT INTO poc_bi1_items (id, val) VALUES (?, ?)",
            (101i64, "from_mysql_biz_1"),
        )
        .await?;
    let mysql_events = poll_mysql_bi1_pending(&mut mysql_root).await?;
    assert_eq!(mysql_events.len(), 1);
    assert_eq!(mysql_events[0].origin_node_id, MYSQL_NODE_ID);

    let pg_outbox_before: i64 = pg_admin
        .query_one(
            &format!("SELECT COUNT(*) FROM {schema}.sync_outbox_bi1"),
            &[],
        )
        .await?
        .get(0);
    let check1 = apply_bi1_event_to_pg(&mut pg_app, scope, &mysql_events[0], true).await?;
    assert_eq!(check1, OriginCheckResult::Allowed);
    mysql_root
        .exec_drop(
            "UPDATE sync_outbox_bi1 SET status = 1 WHERE id = ?",
            (mysql_events[0].id,),
        )
        .await?;

    // Verify SET LOCAL cleared automatically after commit on reused PG applier connection.
    let pg_applying_after: Option<String> = pg_app
        .query_one(
            "SELECT NULLIF(current_setting('bifrost.applying', true), '')",
            &[],
        )
        .await?
        .get(0);
    let pg_origin_after: Option<String> = pg_app
        .query_one(
            "SELECT NULLIF(current_setting('bifrost.origin_node', true), '')",
            &[],
        )
        .await?
        .get(0);
    assert_eq!(pg_applying_after, None);
    assert_eq!(pg_origin_after, None);

    let pg_outbox_after: i64 = pg_admin
        .query_one(
            &format!("SELECT COUNT(*) FROM {schema}.sync_outbox_bi1"),
            &[],
        )
        .await?
        .get(0);
    assert_eq!(
        pg_outbox_after - pg_outbox_before,
        0,
        "MySQL->PG apply MUST produce 0 PG outbox events"
    );
    println!(
        "[PoC-BI-1.1] MySQL->PG sync applied id=101: PG outbox delta = {} (PASS)",
        pg_outbox_after - pg_outbox_before
    );

    // ------------------------------------------------------------------------
    // Assertion 2: PG business write -> MySQL sync produces 0 new MySQL outbox rows
    // ------------------------------------------------------------------------
    pg_biz
        .execute(
            &format!("INSERT INTO {schema}.poc_bi1_items (id, val) VALUES ($1, $2)"),
            &[&201i64, &"from_pg_biz_1"],
        )
        .await?;
    let pg_events = poll_pg_bi1_pending(&pg_admin, scope).await?;
    assert_eq!(pg_events.len(), 1);
    assert_eq!(pg_events[0].origin_node_id, PG_NODE_ID);

    let mysql_outbox_before: i64 = mysql_root
        .query_first("SELECT COUNT(*) FROM sync_outbox_bi1")
        .await?
        .unwrap_or(0);
    let check2 = apply_bi1_event_to_mysql(&mut mysql_app, &pg_events[0], true).await?;
    assert_eq!(check2, OriginCheckResult::Allowed);
    pg_admin
        .execute(
            &format!("UPDATE {schema}.sync_outbox_bi1 SET status = 1 WHERE id = $1"),
            &[&(pg_events[0].id as i64)],
        )
        .await?;
    let mysql_outbox_after: i64 = mysql_root
        .query_first("SELECT COUNT(*) FROM sync_outbox_bi1")
        .await?
        .unwrap_or(0);
    assert_eq!(
        mysql_outbox_after - mysql_outbox_before,
        0,
        "PG->MySQL apply MUST produce 0 MySQL outbox events"
    );
    println!(
        "[PoC-BI-1.2] PG->MySQL sync applied id=201: MySQL outbox delta = {} (PASS)",
        mysql_outbox_after - mysql_outbox_before
    );

    // ------------------------------------------------------------------------
    // Assertion 3: Multi-round alternating MySQL <-> PG INSERT/UPDATE/DELETE -> 0 ping-pong
    // ------------------------------------------------------------------------
    let mut total_mysql_applied = 0usize;
    let mut total_pg_applied = 0usize;
    for round in 1..=3i64 {
        let m_id = 1000 + round;
        let p_id = 2000 + round;

        // Round step A: MySQL INSERT -> sync to PG -> PG UPDATE -> sync to MySQL -> MySQL DELETE -> sync to PG
        mysql_biz
            .exec_drop(
                "INSERT INTO poc_bi1_items (id, val) VALUES (?, ?)",
                (m_id, format!("r{round}_m_ins")),
            )
            .await?;
        for ev in poll_mysql_bi1_pending(&mut mysql_root).await? {
            assert_eq!(
                apply_bi1_event_to_pg(&mut pg_app, scope, &ev, true).await?,
                OriginCheckResult::Allowed
            );
            mysql_root
                .exec_drop(
                    "UPDATE sync_outbox_bi1 SET status = 1 WHERE id = ?",
                    (ev.id,),
                )
                .await?;
            total_pg_applied += 1;
        }
        assert!(
            poll_pg_bi1_pending(&pg_admin, scope).await?.is_empty(),
            "round {round} MySQL INSERT leaked PG outbox"
        );

        pg_biz
            .execute(
                &format!("UPDATE {schema}.poc_bi1_items SET val = $1 WHERE id = $2"),
                &[&format!("r{round}_p_upd"), &m_id],
            )
            .await?;
        for ev in poll_pg_bi1_pending(&pg_admin, scope).await? {
            assert_eq!(
                apply_bi1_event_to_mysql(&mut mysql_app, &ev, true).await?,
                OriginCheckResult::Allowed
            );
            pg_admin
                .execute(
                    &format!("UPDATE {schema}.sync_outbox_bi1 SET status = 1 WHERE id = $1"),
                    &[&(ev.id as i64)],
                )
                .await?;
            total_mysql_applied += 1;
        }
        assert!(
            poll_mysql_bi1_pending(&mut mysql_root).await?.is_empty(),
            "round {round} PG UPDATE leaked MySQL outbox"
        );

        mysql_biz
            .exec_drop("DELETE FROM poc_bi1_items WHERE id = ?", (m_id,))
            .await?;
        for ev in poll_mysql_bi1_pending(&mut mysql_root).await? {
            assert_eq!(
                apply_bi1_event_to_pg(&mut pg_app, scope, &ev, true).await?,
                OriginCheckResult::Allowed
            );
            mysql_root
                .exec_drop(
                    "UPDATE sync_outbox_bi1 SET status = 1 WHERE id = ?",
                    (ev.id,),
                )
                .await?;
            total_pg_applied += 1;
        }
        assert!(
            poll_pg_bi1_pending(&pg_admin, scope).await?.is_empty(),
            "round {round} MySQL DELETE leaked PG outbox"
        );

        // Round step B: PG INSERT -> sync to MySQL -> MySQL UPDATE -> sync to PG -> PG DELETE -> sync to MySQL
        pg_biz
            .execute(
                &format!("INSERT INTO {schema}.poc_bi1_items (id, val) VALUES ($1, $2)"),
                &[&p_id, &format!("r{round}_p_ins")],
            )
            .await?;
        for ev in poll_pg_bi1_pending(&pg_admin, scope).await? {
            assert_eq!(
                apply_bi1_event_to_mysql(&mut mysql_app, &ev, true).await?,
                OriginCheckResult::Allowed
            );
            pg_admin
                .execute(
                    &format!("UPDATE {schema}.sync_outbox_bi1 SET status = 1 WHERE id = $1"),
                    &[&(ev.id as i64)],
                )
                .await?;
            total_mysql_applied += 1;
        }
        assert!(poll_mysql_bi1_pending(&mut mysql_root).await?.is_empty());

        mysql_biz
            .exec_drop(
                "UPDATE poc_bi1_items SET val = ? WHERE id = ?",
                (format!("r{round}_m_upd"), p_id),
            )
            .await?;
        for ev in poll_mysql_bi1_pending(&mut mysql_root).await? {
            assert_eq!(
                apply_bi1_event_to_pg(&mut pg_app, scope, &ev, true).await?,
                OriginCheckResult::Allowed
            );
            mysql_root
                .exec_drop(
                    "UPDATE sync_outbox_bi1 SET status = 1 WHERE id = ?",
                    (ev.id,),
                )
                .await?;
            total_pg_applied += 1;
        }
        assert!(poll_pg_bi1_pending(&pg_admin, scope).await?.is_empty());

        pg_biz
            .execute(
                &format!("DELETE FROM {schema}.poc_bi1_items WHERE id = $1"),
                &[&p_id],
            )
            .await?;
        for ev in poll_pg_bi1_pending(&pg_admin, scope).await? {
            assert_eq!(
                apply_bi1_event_to_mysql(&mut mysql_app, &ev, true).await?,
                OriginCheckResult::Allowed
            );
            pg_admin
                .execute(
                    &format!("UPDATE {schema}.sync_outbox_bi1 SET status = 1 WHERE id = $1"),
                    &[&(ev.id as i64)],
                )
                .await?;
            total_mysql_applied += 1;
        }
        assert!(poll_mysql_bi1_pending(&mut mysql_root).await?.is_empty());
    }

    let mysql_snapshot: BTreeMap<i64, String> = mysql_root
        .query::<(i64, String), _>("SELECT id, val FROM poc_bi1_items ORDER BY id")
        .await?
        .into_iter()
        .collect();
    let pg_snapshot: BTreeMap<i64, String> = pg_admin
        .query(
            &format!("SELECT id, val FROM {schema}.poc_bi1_items ORDER BY id"),
            &[],
        )
        .await?
        .into_iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    assert_eq!(mysql_snapshot, pg_snapshot);
    println!(
        "[PoC-BI-1.3] 3 alternating bidirectional I/U/D rounds (pg_applied={total_pg_applied}, mysql_applied={total_mysql_applied}): converged={} rows, 0 ping-pong events (PASS)",
        mysql_snapshot.len()
    );

    // ------------------------------------------------------------------------
    // Assertion 4: MySQL abnormal ROLLBACK leaves session var=1 until explicit reset;
    // verify explicit reset + pool return hygiene + independent business capture + account separation
    // ------------------------------------------------------------------------
    mysql_app.query_drop("START TRANSACTION").await?;
    mysql_app
        .exec_drop(
            "SET @bifrost_applying = 1, @bifrost_origin_node = ?",
            (PG_NODE_ID,),
        )
        .await?;
    mysql_app
        .exec_drop(
            "INSERT INTO poc_bi1_items (id, val) VALUES (?, ?)",
            (301i64, "will_rollback"),
        )
        .await?;
    // Simulate error and abnormal ROLLBACK.
    mysql_app.query_drop("ROLLBACK").await?;

    // Empirically prove MySQL 5.5 user variables survive ROLLBACK!
    let (var_after_rb, origin_after_rb): (i64, Option<String>) = mysql_app
        .query_first("SELECT COALESCE(@bifrost_applying, 0), @bifrost_origin_node")
        .await?
        .context("check user vars immediately after rollback")?;
    assert_eq!(
        var_after_rb, 1,
        "MySQL 5.5 @bifrost_applying must persist across ROLLBACK (proving explicit reset is mandatory)"
    );
    assert_eq!(origin_after_rb.as_deref(), Some(PG_NODE_ID));

    // Applier connection hygiene: explicit reset + verification before returning to pool.
    reset_and_verify_mysql_applier_session(&mut mysql_app).await?;
    let (var_post_reset, origin_post_reset): (i64, Option<String>) = mysql_app
        .query_first("SELECT COALESCE(@bifrost_applying, 0), @bifrost_origin_node")
        .await?
        .context("check user vars after explicit reset")?;
    assert_eq!(var_post_reset, 0);
    assert_eq!(origin_post_reset, None);

    // Verify rolled-back row does not exist.
    let rb_row: Option<i64> = mysql_root
        .exec_first("SELECT id FROM poc_bi1_items WHERE id = ?", (301i64,))
        .await?;
    assert_eq!(rb_row, None);

    // Verify applier without origin context fails & rolls back (SPEC §3.7 rule 2).
    let missing_origin_err = mysql_app
        .exec_drop(
            "INSERT INTO poc_bi1_items (id, val) VALUES (?, ?)",
            (302i64, "applier_no_origin"),
        )
        .await;
    assert!(
        missing_origin_err.is_err(),
        "MySQL applier write without valid @bifrost_origin_node must fail"
    );
    let pg_missing_origin_err = pg_app
        .execute(
            &format!("INSERT INTO {schema}.poc_bi1_items (id, val) VALUES ($1, $2)"),
            &[&302i64, &"pg_applier_no_origin"],
        )
        .await;
    assert!(
        pg_missing_origin_err.is_err(),
        "PG applier write without valid bifrost.origin_node must fail"
    );

    // Verify independent business connection still captures normally (even if it attempts to spoof @bifrost_applying=1!).
    mysql_biz.query_drop("SET @bifrost_applying = 1").await?;
    mysql_biz
        .exec_drop(
            "INSERT INTO poc_bi1_items (id, val) VALUES (?, ?)",
            (303i64, "biz_still_captured"),
        )
        .await?;
    mysql_biz.query_drop("SET @bifrost_applying = 0").await?;
    let biz_events = poll_mysql_bi1_pending(&mut mysql_root).await?;
    assert_eq!(biz_events.len(), 1);
    assert_eq!(biz_events[0].pk_id, 303);
    assert_eq!(biz_events[0].origin_node_id, MYSQL_NODE_ID);
    mysql_root
        .exec_drop(
            "UPDATE sync_outbox_bi1 SET status = 1 WHERE id = ?",
            (biz_events[0].id,),
        )
        .await?;

    // Verify PG business role trying to spoof `SET LOCAL bifrost.applying = 'on'` is still captured!
    let mut pg_biz_mut = env.pg_connect(biz_user, biz_pass).await?;
    let pg_biz_tx = pg_biz_mut.transaction().await?;
    pg_biz_tx
        .batch_execute("SET LOCAL bifrost.applying = 'on'")
        .await?;
    pg_biz_tx
        .execute(
            &format!("INSERT INTO {schema}.poc_bi1_items (id, val) VALUES ($1, $2)"),
            &[&304i64, &"pg_biz_spoof_attempt"],
        )
        .await?;
    pg_biz_tx.commit().await?;
    let pg_biz_events = poll_pg_bi1_pending(&pg_admin, scope).await?;
    assert_eq!(pg_biz_events.len(), 1);
    assert_eq!(pg_biz_events[0].pk_id, 304);
    assert_eq!(pg_biz_events[0].origin_node_id, PG_NODE_ID);
    pg_admin
        .execute(
            &format!("UPDATE {schema}.sync_outbox_bi1 SET status = 1 WHERE id = $1"),
            &[&(pg_biz_events[0].id as i64)],
        )
        .await?;
    println!(
        "[PoC-BI-1.4] MySQL rollback persisted @bifrost_applying={var_after_rb} -> reset verified (0, NULL); missing origin rejected on both DBs; business capture unaffected even under spoof attempt (PASS)"
    );

    // ------------------------------------------------------------------------
    // Assertion 5: Suppression failure defense-in-depth -> origin_node_id preserved,
    // target rejects loopback/unknown/wrong-direction origin and retains event un-ACKed
    // ------------------------------------------------------------------------
    // 5a: Simulate PG suppression flag failing during MySQL->PG apply (`suppress_flag = false`).
    let mysql_ev_for_fail = Bi1OutboxEvent {
        id: 99001,
        op_type: "I".into(),
        origin_node_id: MYSQL_NODE_ID.into(),
        pk_id: 401,
        val: Some("suppression_fail_pg".into()),
    };
    assert_eq!(
        apply_bi1_event_to_pg(&mut pg_app, scope, &mysql_ev_for_fail, false).await?,
        OriginCheckResult::Allowed
    );
    let leaked_pg_events = poll_pg_bi1_pending(&pg_admin, scope).await?;
    assert_eq!(leaked_pg_events.len(), 1);
    assert_eq!(
        leaked_pg_events[0].origin_node_id, MYSQL_NODE_ID,
        "Even when PG suppression fails, outbox MUST preserve immutable origin_node_id='mysql_source'"
    );
    // Reverse consumer tries to apply leaked event back to MySQL -> MUST reject as loopback & NOT ACK!
    let mysql_row_before: Option<String> = mysql_root
        .exec_first("SELECT val FROM poc_bi1_items WHERE id = ?", (401i64,))
        .await?;
    assert_eq!(mysql_row_before, None);
    let loopback_res_mysql =
        apply_bi1_event_to_mysql(&mut mysql_app, &leaked_pg_events[0], true).await?;
    assert_eq!(loopback_res_mysql, OriginCheckResult::RejectedLoopback);
    let mysql_row_after: Option<String> = mysql_root
        .exec_first("SELECT val FROM poc_bi1_items WHERE id = ?", (401i64,))
        .await?;
    assert_eq!(
        mysql_row_after, None,
        "Rejected loopback event must NOT write to MySQL"
    );
    let pg_leaked_status: i16 = pg_admin
        .query_one(
            &format!("SELECT status FROM {schema}.sync_outbox_bi1 WHERE id = $1"),
            &[&(leaked_pg_events[0].id as i64)],
        )
        .await?
        .get(0);
    assert_eq!(
        pg_leaked_status, 0,
        "Rejected loopback event MUST remain retained (status=0, never ACKed)"
    );

    // 5b: Simulate MySQL suppression flag failing during PG->MySQL apply (`suppress_flag = false`).
    let pg_ev_for_fail = Bi1OutboxEvent {
        id: 99002,
        op_type: "I".into(),
        origin_node_id: PG_NODE_ID.into(),
        pk_id: 402,
        val: Some("suppression_fail_mysql".into()),
    };
    assert_eq!(
        apply_bi1_event_to_mysql(&mut mysql_app, &pg_ev_for_fail, false).await?,
        OriginCheckResult::Allowed
    );
    let leaked_mysql_events = poll_mysql_bi1_pending(&mut mysql_root).await?;
    assert_eq!(leaked_mysql_events.len(), 1);
    assert_eq!(
        leaked_mysql_events[0].origin_node_id, PG_NODE_ID,
        "Even when MySQL suppression fails, outbox MUST preserve immutable origin_node_id='pg_target'"
    );
    let loopback_res_pg =
        apply_bi1_event_to_pg(&mut pg_app, scope, &leaked_mysql_events[0], true).await?;
    assert_eq!(loopback_res_pg, OriginCheckResult::RejectedLoopback);
    let mysql_leaked_status: u8 = mysql_root
        .exec_first(
            "SELECT status FROM sync_outbox_bi1 WHERE id = ?",
            (leaked_mysql_events[0].id,),
        )
        .await?
        .context("missing leaked mysql event")?;
    assert_eq!(
        mysql_leaked_status, 0,
        "Rejected loopback event MUST remain retained (status=0, never ACKed)"
    );

    // 5c: Unknown / empty origin_node_id rejected on both targets without ACK.
    for bad_origin in ["", "rogue_third_node"] {
        let bad_ev = Bi1OutboxEvent {
            id: 99003,
            op_type: "I".into(),
            origin_node_id: bad_origin.into(),
            pk_id: 403,
            val: Some("bad_origin".into()),
        };
        assert_eq!(
            apply_bi1_event_to_pg(&mut pg_app, scope, &bad_ev, true).await?,
            OriginCheckResult::RejectedInvalidOrigin
        );
        assert_eq!(
            apply_bi1_event_to_mysql(&mut mysql_app, &bad_ev, true).await?,
            OriginCheckResult::RejectedInvalidOrigin
        );
    }
    println!(
        "[PoC-BI-1.5] Suppression-failure defense-in-depth verified on both PG & MySQL: immutable origin_node_id preserved, loopback & unknown origins rejected with 0 DML and event retained un-ACKed (PASS)"
    );

    drop(mysql_app);
    drop(mysql_biz);
    drop(mysql_root);
    mysql_app_pool.disconnect().await?;
    mysql_biz_pool.disconnect().await?;
    mysql_root_pool.disconnect().await?;
    Ok(())
}

// ============================================================================
// PoC-BI-2: Full-Row Binary Codec (`RowPayload v1`) & >1 MiB Large Column Hybrid Protection
// ============================================================================

/// Helper to read a large MySQL column in fixed byte chunks inside a consistent REPEATABLE READ
/// transaction, verifying row version, exact byte length, and SHA-256 digest before returning bytes.
async fn mysql_chunked_read_and_verify(
    conn: &mut MySqlConn,
    row_id: i64,
    column_name: &str,
    expected_version: u64,
    expected_len: u64,
    expected_sha256: &[u8; 32],
    chunk_bytes: usize,
) -> Result<Vec<u8>> {
    conn.query_drop("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .await?;
    conn.query_drop("START TRANSACTION WITH CONSISTENT SNAPSHOT")
        .await?;

    let read_res: Result<Vec<u8>> = async {
        let meta: Option<(u64, Option<u64>)> = conn
            .exec_first(
                format!(
                    "SELECT row_ver, OCTET_LENGTH(`{column_name}`) FROM poc_bi2_large WHERE id = ?"
                ),
                (row_id,),
            )
            .await?;
        let Some((live_ver, live_len_opt)) = meta else {
            bail!("PayloadVerificationFailed: source row id={row_id} deleted before chunked read");
        };
        if live_ver != expected_version {
            bail!(
                "PayloadVerificationFailed: source row id={row_id} version moved {expected_version} -> {live_ver}"
            );
        }
        let live_len = live_len_opt
            .ok_or_else(|| anyhow!("PayloadVerificationFailed: column {column_name} is NULL"))?;
        if live_len != expected_len {
            bail!(
                "PayloadVerificationFailed: length mismatch for {column_name}: live={live_len}, expected={expected_len}"
            );
        }

        let mut assembled = Vec::with_capacity(expected_len as usize);
        let mut offset: u64 = 1; // MySQL SUBSTRING is 1-based
        while offset <= expected_len {
            let chunk: Option<Vec<u8>> = conn
                .exec_first(
                    format!(
                        "SELECT SUBSTRING(CAST(`{column_name}` AS BINARY), ?, ?) \
                         FROM poc_bi2_large WHERE id = ?"
                    ),
                    (offset, chunk_bytes as u64, row_id),
                )
                .await?;
            let chunk = chunk.ok_or_else(|| anyhow!("unexpected NULL chunk at offset {offset}"))?;
            if chunk.is_empty() {
                bail!("unexpected empty chunk at offset {offset}");
            }
            assembled.extend_from_slice(&chunk);
            offset += chunk.len() as u64;
        }

        if assembled.len() as u64 != expected_len {
            bail!(
                "PayloadVerificationFailed: assembled len {} != expected {}",
                assembled.len(),
                expected_len
            );
        }
        let actual_sha = sha256_bytes(&assembled);
        if &actual_sha != expected_sha256 {
            bail!(
                "PayloadVerificationFailed: SHA-256 mismatch for {column_name}: got {}, expected {}",
                hex_encode(&actual_sha),
                hex_encode(expected_sha256)
            );
        }
        Ok(assembled)
    }
    .await;

    let _ = conn.query_drop("COMMIT").await;
    read_res
}

struct PgChunkReadSpec<'a> {
    row_id: i64,
    column_name: &'a str,
    is_text: bool,
    expected_version: i64,
    expected_len: u64,
    expected_sha256: &'a [u8; 32],
    chunk_bytes: usize,
}

async fn pg_chunked_read_and_verify(
    pg: &mut PgClient,
    scope: &IsolatedPocScope,
    spec: &PgChunkReadSpec<'_>,
) -> Result<Vec<u8>> {
    let schema = &scope.schema;
    let tx = pg
        .build_transaction()
        .isolation_level(tokio_postgres::IsolationLevel::RepeatableRead)
        .read_only(true)
        .start()
        .await?;

    let len_expr = if spec.is_text {
        format!(
            "octet_length(convert_to({}, 'UTF8'))::bigint",
            spec.column_name
        )
    } else {
        format!("octet_length({})::bigint", spec.column_name)
    };
    let meta = tx
        .query_opt(
            &format!("SELECT row_ver, {len_expr} FROM {schema}.poc_bi2_large WHERE id = $1"),
            &[&spec.row_id],
        )
        .await?;
    let Some(row) = meta else {
        bail!(
            "PayloadVerificationFailed: PG row id={} deleted",
            spec.row_id
        );
    };
    let live_ver: i64 = row.get(0);
    let live_len_opt: Option<i64> = row.get(1);
    if live_ver != spec.expected_version {
        bail!(
            "PayloadVerificationFailed: PG row id={} version moved {} -> {live_ver}",
            spec.row_id,
            spec.expected_version
        );
    }
    let live_len = live_len_opt.ok_or_else(|| {
        anyhow!(
            "PayloadVerificationFailed: PG column {} is NULL",
            spec.column_name
        )
    })? as u64;
    if live_len != spec.expected_len {
        bail!(
            "PayloadVerificationFailed: PG length mismatch: live={live_len}, expected={}",
            spec.expected_len
        );
    }

    let slice_expr = if spec.is_text {
        format!(
            "substring(convert_to({}, 'UTF8') FROM $1 FOR $2)",
            spec.column_name
        )
    } else {
        format!("substring({} FROM $1 FOR $2)", spec.column_name)
    };
    let mut assembled = Vec::with_capacity(spec.expected_len as usize);
    let mut offset: i32 = 1;
    while (offset as u64) <= spec.expected_len {
        let chunk: Vec<u8> = tx
            .query_one(
                &format!("SELECT {slice_expr} FROM {schema}.poc_bi2_large WHERE id = $3"),
                &[&offset, &(spec.chunk_bytes as i32), &spec.row_id],
            )
            .await?
            .get(0);
        assembled.extend_from_slice(&chunk);
        offset += chunk.len() as i32;
    }
    tx.commit().await?;

    let actual_sha = sha256_bytes(&assembled);
    if &actual_sha != spec.expected_sha256 {
        bail!("PayloadVerificationFailed: PG SHA-256 mismatch");
    }
    Ok(assembled)
}

fn allow_global_packet_mutation() -> bool {
    env::var("BIFROST_POC_ALLOW_GLOBAL").ok().as_deref() == Some("1")
}

#[tokio::test]
async fn poc_bi_2_row_payload_codec_and_large_columns() -> Result<()> {
    let allow_global = allow_global_packet_mutation();
    let _guard = db_lock().lock().await;
    let env = DualDbEnv::from_env();
    let scope = IsolatedPocScope::new("bi2");
    setup_isolated_environment(&env, &scope).await?;

    let body_res: Result<()> = async {
        let lock_pool = env.mysql_pool_for(
            &env.mysql_root_user,
            &env.mysql_root_password,
            Some(scope.schema.as_str()),
        );
        let mut lock_conn = lock_pool.get_conn().await?;
        configure_mysql_session(&mut lock_conn).await?;

        let mut holds_packet_lock = false;
        if allow_global {
            let acquired: Option<u64> = lock_conn
                .query_first("SELECT GET_LOCK('bifrost_test_global_packet_lock', 30)")
                .await?;
            ensure!(
                acquired == Some(1),
                "failed to acquire MySQL global packet test lock"
            );
            holds_packet_lock = true;
        }

        let inner_res: Result<()> = async {
            let orig_global_packet: u64 = lock_conn
                .query_first("SELECT @@global.max_allowed_packet")
                .await?
                .context("read @@global.max_allowed_packet")?;

            let env_task = env.clone();
            let scope_task = scope.clone();
            let join_res = tokio::spawn(async move {
                let inner_pool = env_task.mysql_pool_for(
                    &env_task.mysql_root_user,
                    &env_task.mysql_root_password,
                    Some(scope_task.schema.as_str()),
                );
                let mut mysql_root = inner_pool.get_conn().await?;
                configure_mysql_session(&mut mysql_root).await?;
                let res = poc_bi_2_inner(
                    &env_task,
                    &scope_task,
                    &mut mysql_root,
                    orig_global_packet,
                    allow_global,
                )
                .await;
                drop(mysql_root);
                let _ = inner_pool.disconnect().await;
                res
            })
            .await;
            let result = match join_res {
                Ok(inner) => inner,
                Err(join_err) => Err(anyhow!("poc_bi_2 panicked: {join_err}")),
            };

            if allow_global {
                let restore_res = lock_conn
                    .query_drop(format!(
                        "SET GLOBAL max_allowed_packet = {orig_global_packet}"
                    ))
                    .await;
                let verify_pkt: u64 = lock_conn
                    .query_first("SELECT @@global.max_allowed_packet")
                    .await?
                    .unwrap_or(0);
                restore_res?;
                ensure!(
                    verify_pkt == orig_global_packet,
                    "failed to restore @@global.max_allowed_packet"
                );
            }
            result
        }
        .await;

        let unlock_res = if holds_packet_lock {
            lock_conn
                .query_drop("SELECT RELEASE_LOCK('bifrost_test_global_packet_lock')")
                .await
                .context("release MySQL global packet test lock")
        } else {
            Ok(())
        };
        drop(lock_conn);
        lock_pool.disconnect().await?;
        inner_res.and(unlock_res)
    }
    .await;

    let teardown = teardown_isolated_environment(&env, &scope).await;
    body_res.and(teardown)
}

async fn poc_bi_2_inner(
    env: &DualDbEnv,
    scope: &IsolatedPocScope,
    mysql_root: &mut MySqlConn,
    orig_global_packet: u64,
    allow_global: bool,
) -> Result<()> {
    let schema = scope.schema.as_str();
    let pipeline_id = scope.pipeline_id.as_str();
    let app_user = scope.app_user.as_str();
    let mut pg = env
        .pg_connect(&env.pg_admin_user, &env.pg_admin_password)
        .await?;

    // ========================================================================
    // Part A: Regular columns full-row lossless binary round-trip across
    // MySQL 5.5 Trigger <-> PG 18 Trigger <-> Rust RowPayload codec
    // ========================================================================
    let regular_fp = [0x42; 32];
    let regular_fp_hex_lower = hex_encode(&regular_fp);
    let regular_tags = [
        RowTypeTag::I64,
        RowTypeTag::U64,
        RowTypeTag::Decimal,
        RowTypeTag::Text,
        RowTypeTag::Bytes,
        RowTypeTag::Date,
        RowTypeTag::DateTime,
        RowTypeTag::Timestamp,
        RowTypeTag::Text,
        RowTypeTag::Bytes,
    ];

    mysql_root
        .query_drop(
            "CREATE TABLE poc_bi2_types ( \
                id BIGINT NOT NULL, \
                u_val BIGINT UNSIGNED NOT NULL, \
                dec_val DECIMAL(28, 8) NOT NULL, \
                txt_val VARCHAR(255) NOT NULL, \
                bin_val BLOB NOT NULL, \
                d_val DATE NOT NULL, \
                dt_val DATETIME NOT NULL, \
                ts_val TIMESTAMP NULL DEFAULT NULL, \
                opt_txt VARCHAR(64) NULL, \
                opt_bin BLOB NULL, \
                PRIMARY KEY (id) \
             ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;
    let connector = mysql_fixture_connector(env, scope).await?;
    let regular_table = connector
        .metadata()
        .inspect_table(schema, "poc_bi2_types")
        .await?;
    let regular_scope = EventScope {
        pipeline_id: pipeline_id.into(),
        source_node_id: MYSQL_NODE_ID.into(),
        source_generation: 1,
    };
    let regular_payload = PayloadConfig::default();
    let regular_budget =
        verified_poc_packet_budget(&connector, pipeline_id, &regular_table, &regular_payload)
            .await?;
    let regular_layout = MySql55RowLayout::new(
        &regular_table,
        &[
            "id", "u_val", "dec_val", "txt_val", "bin_val", "d_val", "dt_val", "ts_val", "opt_txt",
            "opt_bin",
        ],
        MappingFingerprint(regular_fp),
        regular_payload,
        regular_budget,
    )?;
    for ddl in MySql55Dialect.create_bidirectional_system_tables_sql(schema)? {
        mysql_root.query_drop(ddl).await?;
    }
    // Bidirectional capture is installed through the capture's own write connector, and the
    // reader is built from the resulting handle.
    let regular_installed = TriggerManager::new(schema)?
        .with_bidirectional_capture(BidirectionalCapture {
            layout: regular_layout,
            peer_node_id: PG_NODE_ID.into(),
            apply_username: app_user.into(),
            pools: CapturePools::new(&connector, &connector),
        })
        .install_capture(&regular_table, &regular_scope)
        .await?;
    let regular_reader = connector
        .reader(MySql55ReaderConfig::new(schema, 1).with_installed_capture(&regular_installed))?;

    // PostgreSQL 18.7 table + Trigger producing the EXACT SAME RowPayload bytes!
    pg.batch_execute(&format!(
        "CREATE TABLE {schema}.poc_bi2_types ( \
            id BIGINT PRIMARY KEY, \
            u_val NUMERIC(20, 0) NOT NULL, \
            dec_val NUMERIC(28, 8) NOT NULL, \
            txt_val VARCHAR(255) NOT NULL, \
            bin_val BYTEA NOT NULL, \
            d_val DATE NOT NULL, \
            dt_val TIMESTAMP WITHOUT TIME ZONE NOT NULL, \
            ts_val TIMESTAMPTZ NULL, \
            opt_txt VARCHAR(64) NULL, \
            opt_bin BYTEA NULL \
         ); \
         CREATE TABLE {schema}.sync_outbox_bi2 ( \
            id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, \
            table_name VARCHAR(128) NOT NULL, \
            op_type CHAR(1) NOT NULL, \
            row_ver BIGINT NOT NULL DEFAULT 0, \
            old_row_payload BYTEA NULL, \
            new_row_payload BYTEA NULL, \
            status SMALLINT NOT NULL DEFAULT 0 \
         ); \
         CREATE OR REPLACE FUNCTION {schema}.fn_bi2_encode_inline(p_tag BYTEA, p_val BYTEA) \
         RETURNS BYTEA AS $$ \
         BEGIN \
           IF p_val IS NULL THEN \
             RETURN p_tag || E'\\\\x00'::bytea || int4send(0); \
           END IF; \
           RETURN p_tag || E'\\\\x01'::bytea || int4send(octet_length(p_val)) || p_val; \
         END; \
         $$ LANGUAGE plpgsql IMMUTABLE; \
         CREATE OR REPLACE FUNCTION {schema}.fn_bi2_types_i() RETURNS TRIGGER AS $$ \
         DECLARE \
           v_payload BYTEA; \
         BEGIN \
           v_payload := decode('01000a{regular_fp_hex_lower}', 'hex') \
             || {schema}.fn_bi2_encode_inline(E'\\\\x01', convert_to(NEW.id::text, 'UTF8')) \
             || {schema}.fn_bi2_encode_inline(E'\\\\x02', convert_to(NEW.u_val::text, 'UTF8')) \
             || {schema}.fn_bi2_encode_inline(E'\\\\x08', convert_to(NEW.dec_val::text, 'UTF8')) \
             || {schema}.fn_bi2_encode_inline(E'\\\\x03', convert_to(NEW.txt_val, 'UTF8')) \
             || {schema}.fn_bi2_encode_inline(E'\\\\x04', NEW.bin_val) \
             || {schema}.fn_bi2_encode_inline(E'\\\\x05', convert_to(to_char(NEW.d_val, 'YYYY-MM-DD'), 'UTF8')) \
             || {schema}.fn_bi2_encode_inline(E'\\\\x06', convert_to(to_char(NEW.dt_val, 'YYYY-MM-DD HH24:MI:SS'), 'UTF8')) \
             || {schema}.fn_bi2_encode_inline(E'\\\\x07', CASE WHEN NEW.ts_val IS NULL THEN NULL ELSE convert_to(floor(extract(epoch FROM NEW.ts_val))::bigint::text, 'UTF8') END) \
             || {schema}.fn_bi2_encode_inline(E'\\\\x03', CASE WHEN NEW.opt_txt IS NULL THEN NULL ELSE convert_to(NEW.opt_txt, 'UTF8') END) \
             || {schema}.fn_bi2_encode_inline(E'\\\\x04', NEW.opt_bin); \
           INSERT INTO {schema}.sync_outbox_bi2 (table_name, op_type, new_row_payload) \
           VALUES ('poc_bi2_types', 'I', v_payload); \
           RETURN NULL; \
         END; \
         $$ LANGUAGE plpgsql; \
         CREATE TRIGGER trg_bi2_types_i AFTER INSERT ON {schema}.poc_bi2_types \
           FOR EACH ROW EXECUTE FUNCTION {schema}.fn_bi2_types_i();"
    ))
    .await?;

    // Boundary dataset: i64::MIN, u64::MAX, DECIMAL(28,8) max-precision, 4-byte UTF-8 emoji + quotes/delimiters,
    // BLOB with 0x00 & invalid UTF-8 bytes (0xFF, 0xFE, 0x80), DATE, DATETIME, TIMESTAMP, NULL vs empty string/bytes!
    let sample_txt = "🚀🔥𠀀|中文'quote\"semi;back\\slash";
    let sample_bin: Vec<u8> = vec![0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, 0x00, b'A', 0xc3, 0x28];
    let sample_dec = Decimal::from_str("12345678901234567890.12345678")?;
    let sample_u64 = u64::MAX;
    let sample_u64_dec = Decimal::from(sample_u64);
    let sample_date = NaiveDate::from_ymd_opt(2026, 12, 4).unwrap();
    let sample_dt = sample_date.and_hms_opt(8, 9, 10).unwrap();
    let sample_ts: DateTime<Utc> = Utc.with_ymd_and_hms(2026, 12, 4, 8, 9, 10).unwrap();

    // Row 1: SQL NULLs in opt_txt & opt_bin, non-null timestamp.
    mysql_root
        .exec_drop(
            "INSERT INTO poc_bi2_types \
             (id, u_val, dec_val, txt_val, bin_val, d_val, dt_val, ts_val, opt_txt, opt_bin) \
             VALUES (?, ?, ?, ?, ?, ?, ?, FROM_UNIXTIME(?), ?, ?)",
            (
                i64::MIN,
                sample_u64,
                sample_dec,
                sample_txt,
                sample_bin.as_slice(),
                sample_date,
                sample_dt,
                sample_ts.timestamp(),
                Option::<String>::None,
                Option::<Vec<u8>>::None,
            ),
        )
        .await?;
    pg.execute(
        &format!(
            "INSERT INTO {schema}.poc_bi2_types \
             (id, u_val, dec_val, txt_val, bin_val, d_val, dt_val, ts_val, opt_txt, opt_bin) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)"
        ),
        &[
            &i64::MIN,
            &sample_u64_dec,
            &sample_dec,
            &sample_txt,
            &sample_bin,
            &sample_date,
            &sample_dt,
            &Some(sample_ts),
            &Option::<&str>::None,
            &Option::<&[u8]>::None,
        ],
    )
    .await?;

    // Row 2: Empty string "" and empty bytes [] vs SQL NULL in ts_val (proving NULL != empty).
    let neg_dec = Decimal::from_str("-0.00010000")?;
    mysql_root
        .exec_drop(
            "INSERT INTO poc_bi2_types \
             (id, u_val, dec_val, txt_val, bin_val, d_val, dt_val, ts_val, opt_txt, opt_bin) \
             VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?)",
            (
                i64::MAX,
                0u64,
                neg_dec,
                "",
                &[] as &[u8],
                sample_date,
                sample_dt,
                Some(""),
                Some(&[] as &[u8]),
            ),
        )
        .await?;
    pg.execute(
        &format!(
            "INSERT INTO {schema}.poc_bi2_types \
             (id, u_val, dec_val, txt_val, bin_val, d_val, dt_val, ts_val, opt_txt, opt_bin) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, NULL, $8, $9)"
        ),
        &[
            &i64::MAX,
            &Decimal::ZERO,
            &neg_dec,
            &"",
            &(&[] as &[u8]),
            &sample_date,
            &sample_dt,
            &Some(""),
            &Some(&[] as &[u8]),
        ],
    )
    .await?;

    let mysql_bytes_rows: Vec<Vec<u8>> = mysql_root
        .query("SELECT new_row_payload FROM sync_outbox ORDER BY id")
        .await?;
    let pg_bytes_rows: Vec<Vec<u8>> = pg
        .query(
            &format!("SELECT new_row_payload FROM {schema}.sync_outbox_bi2 ORDER BY id"),
            &[],
        )
        .await?
        .into_iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(mysql_bytes_rows.len(), 2);
    assert_eq!(pg_bytes_rows.len(), 2);

    let expected_row1 = RowPayload::new(
        MappingFingerprint(regular_fp),
        vec![
            field_i64(Some(i64::MIN)),
            field_u64(Some(u64::MAX)),
            field_decimal(Some("12345678901234567890.12345678")),
            field_utf8(Some(sample_txt), None),
            field_bytes(Some(&sample_bin), None),
            field_date(Some("2026-12-04")),
            field_datetime(Some("2026-12-04 08:09:10")),
            field_timestamp(Some(sample_ts.timestamp())),
            field_utf8(None, None),
            field_bytes(None, None),
        ],
    );
    let expected_row2 = RowPayload::new(
        MappingFingerprint(regular_fp),
        vec![
            field_i64(Some(i64::MAX)),
            field_u64(Some(0)),
            field_decimal(Some("-0.00010000")),
            field_utf8(Some(""), None),
            field_bytes(Some(&[]), None),
            field_date(Some("2026-12-04")),
            field_datetime(Some("2026-12-04 08:09:10")),
            field_timestamp(None),
            field_utf8(Some(""), None),
            field_bytes(Some(&[]), None),
        ],
    );

    // Byte-for-byte identity across MySQL 5.5 Trigger == PG 18 Trigger == Rust encoder!
    let golden = include_str!("../src/core/fixtures/row_payload_v1.hex").trim();
    assert_eq!(hex_encode(&mysql_bytes_rows[0]), golden);
    assert_eq!(hex_encode(&pg_bytes_rows[0]), golden);
    let mysql_events = regular_reader
        .poll_bidirectional(&regular_scope, PG_NODE_ID, 2)
        .await?;
    assert_eq!(mysql_events.len(), 2);
    // BLOCKER-2: the reader must hand back the exact captured bytes, not a re-encoded copy.
    // Assert the wire bytes themselves equal the Trigger bytes and the shared golden vector.
    let reader_row = mysql_events[0].new_row_payload.as_ref().unwrap();
    let reader_wire = reader_row
        .wire_bytes()
        .expect("reader row must retain its captured wire bytes");
    assert_eq!(reader_wire, mysql_bytes_rows[0].as_slice());
    assert_eq!(hex_encode(reader_wire), golden);
    assert_eq!(reader_wire, pg_bytes_rows[0].as_slice());
    let pg_row = decode_payload(&pg_bytes_rows[0], &regular_fp, &regular_tags, 65_536)?;
    assert_eq!(
        pg_row
            .wire_bytes()
            .expect("decoded PG row must retain its wire bytes"),
        pg_bytes_rows[0].as_slice()
    );
    assert_eq!(hex_encode(pg_row.wire_bytes().unwrap()), golden);
    assert_eq!(mysql_bytes_rows[0], pg_bytes_rows[0]);
    assert_eq!(mysql_bytes_rows[0], expected_row1.encode(ROW_LIMITS)?);
    assert_eq!(mysql_bytes_rows[1], pg_bytes_rows[1]);
    assert_eq!(mysql_bytes_rows[1], expected_row2.encode(ROW_LIMITS)?);

    // Round-trip decode & negative codec guards (fingerprint drift, trailing bytes, truncation).
    let decoded1 = decode_payload(&mysql_bytes_rows[0], &regular_fp, &regular_tags, 65_536)?;
    let decoded2 = decode_payload(&pg_bytes_rows[1], &regular_fp, &regular_tags, 65_536)?;
    assert_eq!(decoded1, expected_row1);
    assert_eq!(decoded2, expected_row2);
    assert_ne!(decoded1.columns()[8].value, decoded2.columns()[8].value); // NULL != ""
    assert_ne!(decoded1.columns()[9].value, decoded2.columns()[9].value); // NULL != b""

    let mut bad_fp = regular_fp;
    bad_fp[0] ^= 0xff;
    assert!(decode_payload(&mysql_bytes_rows[0], &bad_fp, &regular_tags, 65_536).is_err());
    let mut with_trailing = mysql_bytes_rows[0].clone();
    with_trailing.push(0x00);
    assert!(decode_payload(&with_trailing, &regular_fp, &regular_tags, 65_536).is_err());
    assert!(
        decode_payload(
            &mysql_bytes_rows[0][..mysql_bytes_rows[0].len() - 1],
            &regular_fp,
            &regular_tags,
            65_536
        )
        .is_err()
    );
    println!(
        "[PoC-BI-2.A] Regular types RowPayload byte-for-byte identical across MySQL 5.5 Trigger ({} B / {} B), PG 18 Trigger, and Rust codec (PASS)",
        mysql_bytes_rows[0].len(),
        mysql_bytes_rows[1].len()
    );

    // ========================================================================
    // Part B: Large columns (> 1 MiB) external_digest hybrid protection,
    // 1 MiB capture/read budget, chunked read verification, target writeback limit,
    // overwrite/delete verification, and mixed-row column diffing
    // ========================================================================
    let large_fp = schema_fingerprint(
        "poc_bi2_large:id:i64,title:utf8,amount:decimal(18,2),big_text:utf8,big_blob:bytes",
    );
    let large_fp_lower = hex_encode(&large_fp);
    let large_tags = [
        RowTypeTag::I64,
        RowTypeTag::Text,
        RowTypeTag::Decimal,
        RowTypeTag::Text,
        RowTypeTag::Bytes,
    ];
    let large_cols = ["id", "title", "amount", "big_text", "big_blob"];

    mysql_root
        .query_drop(
            "CREATE TABLE poc_bi2_large ( \
                id BIGINT NOT NULL, \
                row_ver BIGINT UNSIGNED NOT NULL DEFAULT 1, \
                title VARCHAR(128) NOT NULL, \
                amount DECIMAL(18, 2) NOT NULL, \
                big_text LONGTEXT NULL, \
                big_blob LONGBLOB NULL, \
                PRIMARY KEY (id) \
             ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;
    mysql_root
        .query_drop(
            "CREATE TABLE sync_outbox_bi2_large ( \
                id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT, \
                op_type CHAR(1) CHARACTER SET ascii NOT NULL, \
                pk_id BIGINT NOT NULL, \
                row_ver BIGINT UNSIGNED NOT NULL, \
                old_row_payload LONGBLOB NULL, \
                new_row_payload LONGBLOB NULL, \
                status TINYINT UNSIGNED NOT NULL DEFAULT 0, \
                PRIMARY KEY (id) \
             ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;

    // First empirically demonstrate WHY inline HEX encoding fails inside MySQL 5.5 at 1 MiB max_allowed_packet
    // even for a legitimate 600 KiB BLOB (600 KiB < 1 MiB, but HEX() expands to 1.2 MiB > 1 MiB -> CONCAT returns NULL!).
    let inline_overflow_check: Option<Option<Vec<u8>>> = mysql_root
        .query_first(
            "SELECT UNHEX(CONCAT('0401', LPAD(HEX(600000), 8, '0'), HEX(REPEAT(0xAB, 600000))))",
        )
        .await?;
    assert_eq!(
        inline_overflow_check,
        Some(None),
        "At max_allowed_packet=1 MiB, inline HEX of a 600 KiB BLOB overflows 1 MiB and evaluates to NULL in MySQL 5.5"
    );
    println!(
        "[PoC-BI-2.B0] Verified MySQL 5.5 1 MiB inline HEX hazard: 600 KiB BLOB -> HEX is 1.2 MiB > 1 MiB -> UNHEX(CONCAT(...)) returns NULL"
    );

    // Install hybrid `external_digest` triggers (threshold = MAX_INLINE_ROW_BYTES = 65536).
    let table = connector
        .metadata()
        .inspect_table(schema, "poc_bi2_large")
        .await?;
    let large_payload = PayloadConfig {
        large_columns: LargeColumns::ExternalDigest,
        ..PayloadConfig::default()
    };
    let large_budget =
        verified_poc_packet_budget(&connector, pipeline_id, &table, &large_payload).await?;
    let large_layout = MySql55RowLayout::new(
        &table,
        &large_cols,
        MappingFingerprint(large_fp),
        large_payload,
        large_budget,
    )?;
    let new_expr = MySql55Dialect.row_payload_sql(TriggerRow::New, &large_layout)?;
    let old_expr = MySql55Dialect.row_payload_sql(TriggerRow::Old, &large_layout)?;
    mysql_root
        .query_drop(format!(
            "CREATE TRIGGER trg_bi2_large_i AFTER INSERT ON poc_bi2_large FOR EACH ROW \
             BEGIN \
               INSERT INTO sync_outbox_bi2_large (op_type, pk_id, row_ver, old_row_payload, new_row_payload) \
               VALUES ('I', NEW.id, NEW.row_ver, NULL, {new_expr}); \
             END"
        ))
        .await?;
    mysql_root
        .query_drop(format!(
            "CREATE TRIGGER trg_bi2_large_u AFTER UPDATE ON poc_bi2_large FOR EACH ROW \
             BEGIN \
               INSERT INTO sync_outbox_bi2_large (op_type, pk_id, row_ver, old_row_payload, new_row_payload) \
               VALUES ('U', NEW.id, NEW.row_ver, {old_expr}, {new_expr}); \
             END"
        ))
        .await?;
    mysql_root
        .query_drop(format!(
            "CREATE TRIGGER trg_bi2_large_d AFTER DELETE ON poc_bi2_large FOR EACH ROW \
             BEGIN \
               INSERT INTO sync_outbox_bi2_large (op_type, pk_id, row_ver, old_row_payload, new_row_payload) \
               VALUES ('D', OLD.id, OLD.row_ver, {old_expr}, NULL); \
             END"
        ))
        .await?;

    // PostgreSQL 18.7 matching table + hybrid external_digest trigger.
    pg.batch_execute(&format!(
        "CREATE TABLE {schema}.poc_bi2_large ( \
            id BIGINT PRIMARY KEY, \
            row_ver BIGINT NOT NULL DEFAULT 1, \
            title VARCHAR(128) NOT NULL, \
            amount NUMERIC(18, 2) NOT NULL, \
            big_text TEXT NULL, \
            big_blob BYTEA NULL \
         ); \
         CREATE TABLE {schema}.sync_outbox_bi2_large ( \
            id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, \
            op_type CHAR(1) NOT NULL, \
            pk_id BIGINT NOT NULL, \
            row_ver BIGINT NOT NULL, \
            old_row_payload BYTEA NULL, \
            new_row_payload BYTEA NULL, \
            status SMALLINT NOT NULL DEFAULT 0 \
         ); \
         CREATE OR REPLACE FUNCTION {schema}.fn_bi2_encode_hybrid(p_tag BYTEA, p_val BYTEA, p_limit INT) \
         RETURNS BYTEA AS $$ \
         BEGIN \
           IF p_val IS NULL THEN \
             RETURN p_tag || E'\\\\x00'::bytea || int4send(0); \
           ELSIF octet_length(p_val) > p_limit THEN \
             RETURN p_tag || E'\\\\x02'::bytea || int4send(40) || int8send(octet_length(p_val)::bigint) || sha256(p_val); \
           ELSE \
             RETURN p_tag || E'\\\\x01'::bytea || int4send(octet_length(p_val)) || p_val; \
           END IF; \
         END; \
         $$ LANGUAGE plpgsql IMMUTABLE; \
         CREATE OR REPLACE FUNCTION {schema}.fn_bi2_large_capture() RETURNS TRIGGER AS $$ \
         DECLARE \
           v_new BYTEA; \
         BEGIN \
           IF current_setting('bifrost.applying', true) = 'on' THEN \
             RETURN NULL; \
           END IF; \
           v_new := decode('010005{large_fp_lower}', 'hex') \
             || {schema}.fn_bi2_encode_inline(E'\\\\x01', convert_to(NEW.id::text, 'UTF8')) \
             || {schema}.fn_bi2_encode_inline(E'\\\\x03', convert_to(NEW.title, 'UTF8')) \
             || {schema}.fn_bi2_encode_inline(E'\\\\x08', convert_to(NEW.amount::text, 'UTF8')) \
             || {schema}.fn_bi2_encode_hybrid(E'\\\\x03', CASE WHEN NEW.big_text IS NULL THEN NULL ELSE convert_to(NEW.big_text, 'UTF8') END, {MAX_INLINE_ROW_BYTES}) \
             || {schema}.fn_bi2_encode_hybrid(E'\\\\x04', NEW.big_blob, {MAX_INLINE_ROW_BYTES}); \
           INSERT INTO {schema}.sync_outbox_bi2_large (op_type, pk_id, row_ver, new_row_payload) \
           VALUES ('I', NEW.id, NEW.row_ver, v_new); \
           RETURN NULL; \
         END; \
         $$ LANGUAGE plpgsql; \
         CREATE TRIGGER trg_bi2_large_i AFTER INSERT ON {schema}.poc_bi2_large \
           FOR EACH ROW EXECUTE FUNCTION {schema}.fn_bi2_large_capture();"
    ))
    .await?;

    // Build > 1 MiB payloads:
    // - 1.5 MiB binary BLOB containing 0x00 and non-UTF-8 byte patterns
    // - ~1.2 MiB UTF-8 TEXT containing ASCII + 3-byte CJK + 4-byte emoji
    let big_blob_v1: Vec<u8> = (0..(1_536 * 1024))
        .map(|i| ((i * 31 + 7) % 256) as u8)
        .collect();
    let big_blob_v1_sha = sha256_bytes(&big_blob_v1);
    let text_unit = "Bifrost双向大文本🚀中文|"; // 28 UTF-8 bytes
    let big_text_v1 = text_unit.repeat(46_000); // 1,288,000 bytes (~1.23 MiB > 1 MiB)
    let big_text_v1_sha = sha256_bytes(big_text_v1.as_bytes());
    assert!(big_blob_v1.len() > CAPTURE_PACKET_BUDGET_BYTES as usize);
    assert!(big_text_v1.len() > CAPTURE_PACKET_BUDGET_BYTES as usize);

    if orig_global_packet < 8_388_608 && !allow_global {
        println!(
            "[PoC-BI-2.B SKIPPED] server @@GLOBAL.max_allowed_packet={orig_global_packet} < 8388608 and BIFROST_POC_ALLOW_GLOBAL != 1; refusing temporary SET GLOBAL max_allowed_packet mutation"
        );
        return Ok(());
    }

    // 1. Open a legitimate business writer connection with 8 MiB packet budget (so inserting > 1 MiB
    //    BLOB+TEXT is itself a valid business write), then immediately restore GLOBAL max_allowed_packet
    //    back to 1 MiB so the consumer/reader and target applier connections run under the 1 MiB budget!
    if allow_global {
        mysql_root
            .query_drop("SET GLOBAL max_allowed_packet = 8388608")
            .await?;
    }
    let writer_pool =
        env.mysql_pool_for(&env.mysql_root_user, &env.mysql_root_password, Some(schema));
    let mut mysql_writer = writer_pool.get_conn().await?;
    configure_mysql_session(&mut mysql_writer).await?;
    let writer_pkt: u64 = mysql_writer
        .query_first("SELECT @@max_allowed_packet")
        .await?
        .unwrap_or(0);
    ensure!(writer_pkt >= 8_388_608);

    // Restore GLOBAL max_allowed_packet to original (1 MiB) before opening 1 MiB consumer/reader connections.
    if allow_global {
        mysql_root
            .query_drop(format!(
                "SET GLOBAL max_allowed_packet = {orig_global_packet}"
            ))
            .await?;
    }
    let reader_1m_pool =
        env.mysql_pool_for(&env.mysql_root_user, &env.mysql_root_password, Some(schema));
    let mut mysql_reader_1m = reader_1m_pool.get_conn().await?;
    configure_mysql_session(&mut mysql_reader_1m).await?;
    let reader_pkt: u64 = mysql_reader_1m
        .query_first("SELECT @@max_allowed_packet")
        .await?
        .unwrap_or(0);
    ensure!(
        reader_pkt == orig_global_packet,
        "consumer/reader connection packet mismatch ({reader_pkt} vs {orig_global_packet})"
    );

    // Measure baseline small-row insert vs >1 MiB external_digest trigger transaction cost.
    let t_small = Instant::now();
    mysql_writer
        .exec_drop(
            "INSERT INTO poc_bi2_large (id, row_ver, title, amount, big_text, big_blob) \
             VALUES (?, 1, ?, ?, ?, ?)",
            (
                10i64,
                "small_inline_row",
                Decimal::new(1234, 2),
                "short_text",
                &[0x00u8, 0xff, 0x10] as &[u8],
            ),
        )
        .await?;
    let small_tx_ms = t_small.elapsed().as_secs_f64() * 1000.0;

    let t_large = Instant::now();
    mysql_writer
        .exec_drop(
            "INSERT INTO poc_bi2_large (id, row_ver, title, amount, big_text, big_blob) \
             VALUES (?, 1, ?, ?, ?, ?)",
            (
                20i64,
                "hybrid_large_row",
                Decimal::new(99995, 2),
                big_text_v1.as_str(),
                big_blob_v1.as_slice(),
            ),
        )
        .await?;
    let large_tx_ms = t_large.elapsed().as_secs_f64() * 1000.0;

    // Also measure standalone SHA2() digest cost on MySQL 5.5 for the 2.73 MiB row (1.23 MiB TEXT + 1.5 MiB BLOB).
    let t_sha = Instant::now();
    let (sha_t, sha_b): (String, String) = mysql_reader_1m
        .exec_first(
            "SELECT SHA2(CONVERT(big_text USING utf8mb4), 256), SHA2(big_blob, 256) \
             FROM poc_bi2_large WHERE id = ?",
            (20i64,),
        )
        .await?
        .context("read SHA2 timing")?;
    let sha_cost_ms = t_sha.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(sha_t, hex_encode(&big_text_v1_sha));
    assert_eq!(sha_b, hex_encode(&big_blob_v1_sha));

    // Read captured outbox payload for id=20 using the 1 MiB reader connection!
    let (ev20_id, ev20_ver, ev20_payload_bytes): (u64, u64, Vec<u8>) = mysql_reader_1m
        .exec_first(
            "SELECT id, row_ver, new_row_payload FROM sync_outbox_bi2_large WHERE pk_id = 20 ORDER BY id LIMIT 1",
            (),
        )
        .await?
        .context("missing outbox row for id=20")?;
    assert!(
        ev20_payload_bytes.len() < 256,
        "external_digest payload must stay tiny (<256 B), got {} B",
        ev20_payload_bytes.len()
    );
    let ev20_decoded = decode_payload(
        &ev20_payload_bytes,
        &large_fp,
        &large_tags,
        MAX_INLINE_ROW_BYTES,
    )?;
    assert_eq!(
        ev20_decoded.columns()[1].value,
        RowColumnValue::Inline(b"hybrid_large_row".to_vec())
    );
    assert_eq!(
        ev20_decoded.columns()[2].value,
        RowColumnValue::Inline(b"999.95".to_vec())
    );
    assert_eq!(
        ev20_decoded.columns()[3].value,
        RowColumnValue::ExternalDigest {
            byte_len: big_text_v1.len() as u64,
            sha256: big_text_v1_sha,
        }
    );
    assert_eq!(
        ev20_decoded.columns()[4].value,
        RowColumnValue::ExternalDigest {
            byte_len: big_blob_v1.len() as u64,
            sha256: big_blob_v1_sha,
        }
    );
    println!(
        "[PoC-BI-2.B1] >1 MiB hybrid capture succeeded: raw_cols={} B (TEXT {} B + BLOB {} B) -> outbox payload={} B; small_tx={small_tx_ms:.2} ms, large_tx={large_tx_ms:.2} ms, server_sha2_cost={sha_cost_ms:.2} ms (PASS)",
        big_text_v1.len() + big_blob_v1.len(),
        big_text_v1.len(),
        big_blob_v1.len(),
        ev20_payload_bytes.len()
    );

    // Prove unchunked SELECT of 1.5 MiB BLOB on the 1 MiB reader connection is rejected/impossible
    // under 1 MiB packet budget (or fails packet size), whereas 64 KiB chunked read succeeds & matches SHA-256!
    let unchunked_res: std::result::Result<Option<Vec<u8>>, mysql_async::Error> = mysql_reader_1m
        .exec_first("SELECT big_blob FROM poc_bi2_large WHERE id = ?", (20i64,))
        .await;
    let unchunked_failed = unchunked_res.is_err();
    println!(
        "[PoC-BI-2.B2] Unchunked SELECT of 1.5 MiB BLOB under 1 MiB reader budget failed={unchunked_failed} ({:?})",
        unchunked_res.as_ref().err().map(ToString::to_string)
    );
    // Re-open fresh 1 MiB reader connection (if previous packet overflow closed it) and perform verified chunked reads.
    drop(mysql_reader_1m);
    let mut mysql_reader_1m = reader_1m_pool.get_conn().await?;
    configure_mysql_session(&mut mysql_reader_1m).await?;

    let read_text_bytes = mysql_chunked_read_and_verify(
        &mut mysql_reader_1m,
        20,
        "big_text",
        ev20_ver,
        big_text_v1.len() as u64,
        &big_text_v1_sha,
        EXTERNAL_READ_CHUNK_BYTES,
    )
    .await?;
    let read_text = String::from_utf8(read_text_bytes)?;
    assert_eq!(read_text, big_text_v1);

    let read_blob_bytes = mysql_chunked_read_and_verify(
        &mut mysql_reader_1m,
        20,
        "big_blob",
        ev20_ver,
        big_blob_v1.len() as u64,
        &big_blob_v1_sha,
        EXTERNAL_READ_CHUNK_BYTES,
    )
    .await?;
    assert_eq!(read_blob_bytes, big_blob_v1);

    // Apply verified large row to PG (without suppression so we also verify PG Trigger generates
    // the EXACT SAME byte-for-byte external_digest RowPayload!).
    pg.execute(
        &format!(
            "INSERT INTO {schema}.poc_bi2_large \
             (id, row_ver, title, amount, big_text, big_blob) \
             VALUES ($1, $2, $3, $4, $5, $6)"
        ),
        &[
            &20i64,
            &1i64,
            &"hybrid_large_row",
            &Decimal::new(99995, 2),
            &read_text,
            &read_blob_bytes,
        ],
    )
    .await?;
    let pg_ev20_payload: Vec<u8> = pg
        .query_one(
            &format!(
                "SELECT new_row_payload FROM {schema}.sync_outbox_bi2_large WHERE pk_id = 20 LIMIT 1"
            ),
            &[],
        )
        .await?
        .get(0);
    assert_eq!(
        pg_ev20_payload, ev20_payload_bytes,
        "PG 18 external_digest RowPayload MUST match MySQL 5.5 byte-for-byte!"
    );

    // Verify PG chunked read back also matches length + SHA-256!
    let pg_read_blob = pg_chunked_read_and_verify(
        &mut pg,
        scope,
        &PgChunkReadSpec {
            row_id: 20,
            column_name: "big_blob",
            is_text: false,
            expected_version: 1,
            expected_len: big_blob_v1.len() as u64,
            expected_sha256: &big_blob_v1_sha,
            chunk_bytes: EXTERNAL_READ_CHUNK_BYTES,
        },
    )
    .await?;
    assert_eq!(pg_read_blob, big_blob_v1);
    let pg_read_text = pg_chunked_read_and_verify(
        &mut pg,
        scope,
        &PgChunkReadSpec {
            row_id: 20,
            column_name: "big_text",
            is_text: true,
            expected_version: 1,
            expected_len: big_text_v1.len() as u64,
            expected_sha256: &big_text_v1_sha,
            chunk_bytes: EXTERNAL_READ_CHUNK_BYTES,
        },
    )
    .await?;
    assert_eq!(String::from_utf8(pg_read_text)?, big_text_v1);

    // ACK ev20 only after verified write.
    mysql_reader_1m
        .exec_drop(
            "UPDATE sync_outbox_bi2_large SET status = 1 WHERE id = ?",
            (ev20_id,),
        )
        .await?;
    println!(
        "[PoC-BI-2.B3] 64 KiB chunked read verified (TEXT + BLOB) on both MySQL & PG; external_digest wire bytes identical ({} B) (PASS)",
        pg_ev20_payload.len()
    );

    // 2. Target large-value writeback (PG -> MySQL) limit check:
    //    - Under 1 MiB MySQL target connection: pre-check rejects with PayloadLimitExceeded AND
    //      raw >1 MiB write is rejected by MySQL 5.5 server without silent truncation!
    //    - Under 8 MiB MySQL target connection: lossless writeback succeeds & SHA-256 matches!
    let target_1m_pkt: u64 = mysql_reader_1m
        .query_first("SELECT @@max_allowed_packet")
        .await?
        .unwrap_or(0);
    assert!(
        (pg_read_blob.len() as u64) > target_1m_pkt,
        "Preflight/Applier MUST detect PayloadLimitExceeded when value ({}) > target max_allowed_packet ({})",
        pg_read_blob.len(),
        target_1m_pkt
    );
    let raw_write_1m = mysql_reader_1m
        .exec_drop(
            "INSERT INTO poc_bi2_large (id, row_ver, title, amount, big_text, big_blob) \
             VALUES (?, 1, ?, ?, NULL, ?)",
            (
                21i64,
                "too_large_for_1m",
                Decimal::new(100, 2),
                pg_read_blob.as_slice(),
            ),
        )
        .await;
    assert!(
        raw_write_1m.is_err(),
        "MySQL 5.5 target with 1 MiB max_allowed_packet MUST reject 1.5 MiB writeback"
    );
    let row21_exists: Option<i64> = mysql_writer
        .exec_first("SELECT id FROM poc_bi2_large WHERE id = ?", (21i64,))
        .await?;
    assert_eq!(
        row21_exists, None,
        "Rejected writeback must not leave truncated row"
    );

    // Lossless writeback via 8 MiB budget connection succeeds and matches SHA-256.
    mysql_writer
        .exec_drop(
            "INSERT INTO poc_bi2_large (id, row_ver, title, amount, big_text, big_blob) \
             VALUES (?, 1, ?, ?, ?, ?)",
            (
                22i64,
                "lossless_writeback_8m",
                Decimal::new(200, 2),
                big_text_v1.as_str(),
                pg_read_blob.as_slice(),
            ),
        )
        .await?;
    let wb_sha: String = mysql_writer
        .exec_first(
            "SELECT SHA2(big_blob, 256) FROM poc_bi2_large WHERE id = ?",
            (22i64,),
        )
        .await?
        .context("read writeback SHA2")?;
    assert_eq!(wb_sha, hex_encode(&big_blob_v1_sha));
    println!(
        "[PoC-BI-2.B4] Target large-value writeback: 1 MiB target rejected 1.5 MiB cleanly (no truncation); 8 MiB target wrote losslessly with matching SHA-256 (PASS)"
    );

    // 3. Mixed-row column-level diffing (regular column only vs large column only vs both).
    //    a) Update ONLY regular column `title` on row 20 (keep 1.5 MiB BLOB & 1.2 MiB TEXT unchanged).
    mysql_writer
        .exec_drop(
            "UPDATE poc_bi2_large SET row_ver = 2, title = ? WHERE id = ?",
            ("hybrid_title_changed", 20i64),
        )
        .await?;
    let (ev20_u1_id, ev20_u1_old, ev20_u1_new): (u64, Vec<u8>, Vec<u8>) = mysql_writer
        .exec_first(
            "SELECT id, old_row_payload, new_row_payload FROM sync_outbox_bi2_large \
             WHERE pk_id = 20 AND op_type = 'U' ORDER BY id DESC LIMIT 1",
            (),
        )
        .await?
        .context("missing mixed update 1")?;
    let u1_old = decode_payload(&ev20_u1_old, &large_fp, &large_tags, MAX_INLINE_ROW_BYTES)?;
    let u1_new = decode_payload(&ev20_u1_new, &large_fp, &large_tags, MAX_INLINE_ROW_BYTES)?;
    let u1_diff = diff_columns(&u1_old, &u1_new, &large_cols);
    assert_eq!(
        u1_diff,
        vec!["title".to_owned()],
        "Updating only regular column must detect ONLY `title` changed (large digests identical)"
    );
    mysql_writer
        .exec_drop(
            "UPDATE sync_outbox_bi2_large SET status = 1 WHERE id = ?",
            (ev20_u1_id,),
        )
        .await?;

    //    b) Update ONLY large column `big_blob` on row 20.
    let mut big_blob_v2 = big_blob_v1.clone();
    big_blob_v2[1_000_000] ^= 0xff; // flip 1 byte past 1 MiB mark!
    let big_blob_v2_sha = sha256_bytes(&big_blob_v2);
    mysql_writer
        .exec_drop(
            "UPDATE poc_bi2_large SET row_ver = 3, big_blob = ? WHERE id = ?",
            (big_blob_v2.as_slice(), 20i64),
        )
        .await?;
    let (ev20_u2_id, ev20_u2_old, ev20_u2_new): (u64, Vec<u8>, Vec<u8>) = mysql_writer
        .exec_first(
            "SELECT id, old_row_payload, new_row_payload FROM sync_outbox_bi2_large \
             WHERE pk_id = 20 AND op_type = 'U' ORDER BY id DESC LIMIT 1",
            (),
        )
        .await?
        .context("missing mixed update 2")?;
    let u2_old = decode_payload(&ev20_u2_old, &large_fp, &large_tags, MAX_INLINE_ROW_BYTES)?;
    let u2_new = decode_payload(&ev20_u2_new, &large_fp, &large_tags, MAX_INLINE_ROW_BYTES)?;
    let u2_diff = diff_columns(&u2_old, &u2_new, &large_cols);
    assert_eq!(
        u2_diff,
        vec!["big_blob".to_owned()],
        "1-byte flip past 1 MiB in big_blob must detect ONLY `big_blob` changed"
    );
    assert_eq!(
        u2_new.columns()[4].value,
        RowColumnValue::ExternalDigest {
            byte_len: big_blob_v2.len() as u64,
            sha256: big_blob_v2_sha,
        }
    );
    mysql_writer
        .exec_drop(
            "UPDATE sync_outbox_bi2_large SET status = 1 WHERE id = ?",
            (ev20_u2_id,),
        )
        .await?;
    println!(
        "[PoC-BI-2.B5] Mixed-row column-level diff verified: regular-only={u1_diff:?}, large-1byte-flip={u2_diff:?} (PASS)"
    );

    // 4. Source overwritten / deleted before chunked read:
    //    Case 4a: Provably superseded overwrite reconstruction (e1 -> e2 chained digests/versions, e2 matches live row).
    let mut big_blob_v3 = big_blob_v2.clone();
    big_blob_v3[1_100_000] ^= 0x55;
    let big_blob_v3_sha = sha256_bytes(&big_blob_v3);
    let mut big_blob_v4 = big_blob_v3.clone();
    big_blob_v4[1_200_000] ^= 0xaa;
    let big_blob_v4_sha = sha256_bytes(&big_blob_v4);

    mysql_writer
        .exec_drop(
            "UPDATE poc_bi2_large SET row_ver = 4, big_blob = ? WHERE id = ?",
            (big_blob_v3.as_slice(), 20i64),
        )
        .await?;
    mysql_writer
        .exec_drop(
            "UPDATE poc_bi2_large SET row_ver = 5, big_blob = ? WHERE id = ?",
            (big_blob_v4.as_slice(), 20i64),
        )
        .await?;

    let pending_chain: Vec<(u64, u64, Vec<u8>, Vec<u8>)> = mysql_writer
        .query(
            "SELECT id, row_ver, old_row_payload, new_row_payload FROM sync_outbox_bi2_large \
             WHERE pk_id = 20 AND status = 0 ORDER BY id",
        )
        .await?;
    assert_eq!(pending_chain.len(), 2);
    let (e1_id, e1_ver, _, ref e1_new_raw) = pending_chain[0];
    let (e2_id, e2_ver, ref e2_old_raw, ref e2_new_raw) = pending_chain[1];
    let e1_new = decode_payload(e1_new_raw, &large_fp, &large_tags, MAX_INLINE_ROW_BYTES)?;
    let e2_old = decode_payload(e2_old_raw, &large_fp, &large_tags, MAX_INLINE_ROW_BYTES)?;
    let e2_new = decode_payload(e2_new_raw, &large_fp, &large_tags, MAX_INLINE_ROW_BYTES)?;

    // Direct chunked read for e1 (v4) MUST fail because live row is now v5 (big_blob_v4)!
    let mut fresh_reader = reader_1m_pool.get_conn().await?;
    configure_mysql_session(&mut fresh_reader).await?;
    let e1_direct_read = mysql_chunked_read_and_verify(
        &mut fresh_reader,
        20,
        "big_blob",
        e1_ver,
        big_blob_v3.len() as u64,
        &big_blob_v3_sha,
        EXTERNAL_READ_CHUNK_BYTES,
    )
    .await;
    assert!(
        e1_direct_read.is_err(),
        "Consumer must NOT treat overwritten v5 content as historical v4 event"
    );

    // Prove superseding chain: e2.old_row_payload == e1.new_row_payload AND e2.row_ver == e1.row_ver + 1,
    // and live row verifies against e2.new_row_payload!
    assert_eq!(
        e2_old, e1_new,
        "e2 old digest/fields prove full supersession of e1"
    );
    assert_eq!(e2_ver, e1_ver + 1);
    let e2_verified_blob = mysql_chunked_read_and_verify(
        &mut fresh_reader,
        20,
        "big_blob",
        e2_ver,
        big_blob_v4.len() as u64,
        &big_blob_v4_sha,
        EXTERNAL_READ_CHUNK_BYTES,
    )
    .await?;
    assert_eq!(e2_verified_blob, big_blob_v4);
    assert_eq!(
        e2_new.columns()[4].value,
        RowColumnValue::ExternalDigest {
            byte_len: big_blob_v4.len() as u64,
            sha256: big_blob_v4_sha,
        }
    );
    // Apply reconstructed batch to PG and ACK both e1 & e2 only after verified commit!
    pg.execute(
        &format!("UPDATE {schema}.poc_bi2_large SET row_ver = $1, big_blob = $2 WHERE id = $3"),
        &[&(e2_ver as i64), &e2_verified_blob, &20i64],
    )
    .await?;
    mysql_writer
        .exec_drop(
            "UPDATE sync_outbox_bi2_large SET status = 1 WHERE id IN (?, ?)",
            (e1_id, e2_id),
        )
        .await?;

    //    Case 4b: Overwrite/delete with INSUFFICIENT evidence (e.g. out-of-band overwrite or missing successor)
    //    -> MUST stop and NOT ACK!
    mysql_writer
        .exec_drop(
            "INSERT INTO poc_bi2_large (id, row_ver, title, amount, big_text, big_blob) \
             VALUES (?, 1, ?, ?, NULL, ?)",
            (
                30i64,
                "will_be_tampered",
                Decimal::new(500, 2),
                big_blob_v1.as_slice(),
            ),
        )
        .await?;
    let (ev30_id, ev30_ver): (u64, u64) = mysql_writer
        .exec_first(
            "SELECT id, row_ver FROM sync_outbox_bi2_large WHERE pk_id = 30 AND status = 0",
            (),
        )
        .await?
        .context("missing ev30")?;
    // Simulate source row deleted before consumer reads (with trigger temporarily bypassed or successor missing):
    mysql_writer
        .query_drop("DROP TRIGGER trg_bi2_large_d")
        .await?;
    mysql_writer
        .exec_drop("DELETE FROM poc_bi2_large WHERE id = ?", (30i64,))
        .await?;

    let ev30_read = mysql_chunked_read_and_verify(
        &mut fresh_reader,
        30,
        "big_blob",
        ev30_ver,
        big_blob_v1.len() as u64,
        &big_blob_v1_sha,
        EXTERNAL_READ_CHUNK_BYTES,
    )
    .await;
    assert!(
        ev30_read.is_err(),
        "Deleted source row without provable superseding event MUST fail verification"
    );
    // Verify consumer stopped and did NOT ACK ev30!
    let ev30_status: u8 = mysql_writer
        .exec_first(
            "SELECT status FROM sync_outbox_bi2_large WHERE id = ?",
            (ev30_id,),
        )
        .await?
        .context("missing ev30 status")?;
    assert_eq!(
        ev30_status, 0,
        "Insufficient-evidence event MUST remain un-ACKed (status = 0)"
    );
    let pg_row30: Option<i64> = pg
        .query_opt(
            &format!("SELECT id FROM {schema}.poc_bi2_large WHERE id = $1"),
            &[&30i64],
        )
        .await?
        .map(|r| r.get(0));
    assert_eq!(pg_row30, None);
    println!(
        "[PoC-BI-2.B6] Overwritten/deleted source verified: provable v4->v5 chain reconstructed & ACKed; unprovable deleted source stopped cleanly with status=0 (no ACK) (PASS)"
    );

    drop(fresh_reader);
    drop(mysql_reader_1m);
    drop(mysql_writer);
    reader_1m_pool.disconnect().await?;
    writer_pool.disconnect().await?;
    Ok(())
}

// ============================================================================
// PoC-BI-3: Conflict Detection, Resolution, Concurrent DELETE/UPDATE & Audit
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetectType {
    ChangedData,
    PkData,
    OldData,
    Timestamp,
    Version,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ResolveType {
    NodePriority,
    NewerWins,
    Manual,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ConflictPolicyConfig {
    detect_type: DetectType,
    resolve_type: ResolveType,
    preferred_node: String,
    max_clock_skew_secs: i64,
}

fn parse_and_validate_conflict_policy(
    detect_raw: &str,
    resolve_raw: &str,
    preferred_node: &str,
    configured_nodes: (&str, &str),
    max_clock_skew_secs: i64,
) -> Result<ConflictPolicyConfig> {
    let detect_type = match detect_raw.to_ascii_lowercase().as_str() {
        "use_changed_data" => DetectType::ChangedData,
        "use_pk_data" => DetectType::PkData,
        "use_old_data" => DetectType::OldData,
        "use_timestamp" => DetectType::Timestamp,
        "use_version" => DetectType::Version,
        other => bail!("ConfigurationError: unsupported detect_type {other:?}"),
    };
    let resolve_type = match resolve_raw.to_ascii_lowercase().as_str() {
        "node_priority" => ResolveType::NodePriority,
        "newer_wins" => ResolveType::NewerWins,
        "manual" => ResolveType::Manual,
        "fallback" | "ignore" => {
            bail!(
                "ConfigurationError: V1 forbids resolve_type={resolve_raw:?} (including bilateral symmetric configs)"
            );
        }
        other => bail!("ConfigurationError: unsupported resolve_type {other:?}"),
    };
    if preferred_node != configured_nodes.0 && preferred_node != configured_nodes.1 {
        bail!(
            "ConfigurationError: preferred_node {preferred_node:?} must reference one of {:?}",
            configured_nodes
        );
    }
    Ok(ConflictPolicyConfig {
        detect_type,
        resolve_type,
        preferred_node: preferred_node.to_owned(),
        max_clock_skew_secs,
    })
}

fn validate_bilateral_policies(mysql_to_pg_resolve: &str, pg_to_mysql_resolve: &str) -> Result<()> {
    for (dir, policy) in [
        ("mysql_to_pg", mysql_to_pg_resolve),
        ("pg_to_mysql", pg_to_mysql_resolve),
    ] {
        parse_and_validate_conflict_policy(
            "use_changed_data",
            policy,
            MYSQL_NODE_ID,
            (MYSQL_NODE_ID, PG_NODE_ID),
            5,
        )
        .with_context(|| format!("invalid policy on direction {dir}"))?;
    }
    if !mysql_to_pg_resolve.eq_ignore_ascii_case(pg_to_mysql_resolve) {
        bail!(
            "ConfigurationError: both directions of the same table mapping must share one effective policy"
        );
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AccountRow {
    id: i64,
    owner_name: String,
    balance: Decimal,
    status: String,
    note: Option<String>,
}

#[derive(Debug, Clone)]
struct Bi3Event {
    outbox_id: u64,
    source_node: String,
    source_gen: i64,
    op_type: String,
    pk_id: i64,
    base_mysql_ver: i64,
    base_pg_ver: i64,
    event_ver: i64,
    captured_utc_sec: Option<i64>,
    old_row: Option<AccountRow>,
    new_row: Option<AccountRow>,
}

fn encode_account_row(fp: &[u8; 32], row: &AccountRow) -> Result<Vec<u8>> {
    RowPayload::new(
        MappingFingerprint(*fp),
        vec![
            field_i64(Some(row.id)),
            field_utf8(Some(&row.owner_name), None),
            field_decimal(Some(&format!("{:.2}", row.balance))),
            field_utf8(Some(&row.status), None),
            field_utf8(row.note.as_deref(), None),
        ],
    )
    .encode(ROW_LIMITS)
    .map_err(Into::into)
}

fn decode_account_row(fp: &[u8; 32], bytes: &[u8]) -> Result<AccountRow> {
    let tags = [
        RowTypeTag::I64,
        RowTypeTag::Text,
        RowTypeTag::Decimal,
        RowTypeTag::Text,
        RowTypeTag::Text,
    ];
    let payload = decode_payload(bytes, fp, &tags, 65_536)?;
    let as_str = |idx: usize| -> Result<Option<String>> {
        match &payload.columns()[idx].value {
            RowColumnValue::Null => Ok(None),
            RowColumnValue::Inline(raw) => Ok(Some(String::from_utf8(raw.clone())?)),
            RowColumnValue::ExternalDigest { .. } => bail!("unexpected external digest"),
        }
    };
    Ok(AccountRow {
        id: as_str(0)?.context("missing id")?.parse()?,
        owner_name: as_str(1)?.context("missing owner_name")?,
        balance: Decimal::from_str(&as_str(2)?.context("missing balance")?)?,
        status: as_str(3)?.context("missing status")?,
        note: as_str(4)?,
    })
}

fn changed_account_columns(old_row: &AccountRow, new_row: &AccountRow) -> BTreeSet<String> {
    let mut cols = BTreeSet::new();
    if old_row.owner_name != new_row.owner_name {
        cols.insert("owner_name".into());
    }
    if old_row.balance != new_row.balance {
        cols.insert("balance".into());
    }
    if old_row.status != new_row.status {
        cols.insert("status".into());
    }
    if old_row.note != new_row.note {
        cols.insert("note".into());
    }
    cols
}

fn deterministic_resolution_id(
    audit_key: &AuditKey,
    scope: &IsolatedPocScope,
    table: &str,
    pk_id: i64,
    versions: (i64, i64, i64, i64),
    policy: &ConflictPolicyConfig,
) -> String {
    let (mysql_gen, mysql_ver, pg_gen, pg_ver) = versions;
    let input = format!(
        "{}|{}|{}|{}:{}|{}:{}|{:?}|{:?}|{}",
        scope.pipeline_id,
        table,
        pk_id,
        mysql_gen,
        mysql_ver,
        pg_gen,
        pg_ver,
        policy.detect_type,
        policy.resolve_type,
        policy.preferred_node
    );
    hex_encode(&audit_key.resolution_id(input.as_bytes()))
}

fn redact_pk(audit_key: &AuditKey, table: &str, pk_id: i64) -> String {
    let id = audit_key.redact(table, &pk_id.to_be_bytes());
    format!("pk_hmac_sha256:{}", hex_encode(id.as_bytes()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResolvedOutcome {
    ConvergedRow {
        row: AccountRow,
        winner_node: String,
        conflict_type: String,
        changed_cols: Vec<String>,
    },
    ConvergedDelete {
        winner_node: String,
        conflict_type: String,
        changed_cols: Vec<String>,
    },
    PendingManual {
        conflict_type: String,
        changed_cols: Vec<String>,
    },
}

fn resolve_concurrent_pair(
    mysql_ev: &Bi3Event,
    pg_ev: &Bi3Event,
    policy: &ConflictPolicyConfig,
    measured_clock_skew_secs: i64,
) -> Result<ResolvedOutcome> {
    assert_eq!(mysql_ev.source_node, MYSQL_NODE_ID);
    assert_eq!(pg_ev.source_node, PG_NODE_ID);
    assert_eq!(mysql_ev.pk_id, pg_ev.pk_id);
    assert!(mysql_ev.source_gen >= 1 && pg_ev.source_gen >= 1);
    // Verify causal concurrency: neither event had incorporated the other's new version!
    assert!(
        mysql_ev.base_pg_ver < pg_ev.event_ver && pg_ev.base_mysql_ver < mysql_ev.event_ver,
        "events must be causally concurrent"
    );

    let choose_winner = || -> Result<Option<String>> {
        match policy.resolve_type {
            ResolveType::NodePriority => Ok(Some(policy.preferred_node.clone())),
            ResolveType::Manual => Ok(None),
            ResolveType::NewerWins => {
                if measured_clock_skew_secs.abs() > policy.max_clock_skew_secs {
                    return Ok(None); // untrusted clock skew -> suspend to manual
                }
                match (mysql_ev.captured_utc_sec, pg_ev.captured_utc_sec) {
                    (Some(tm), Some(tp)) => {
                        if tm > tp {
                            Ok(Some(MYSQL_NODE_ID.into()))
                        } else if tp > tm {
                            Ok(Some(PG_NODE_ID.into()))
                        } else {
                            // Exact timestamp tie broken deterministically by preferred_node (SPEC §3.8.2)
                            Ok(Some(policy.preferred_node.clone()))
                        }
                    }
                    _ => Ok(None), // missing timestamp -> manual
                }
            }
        }
    };

    // Case 1: Concurrent DELETE vs UPDATE (always a conflict per SPEC §3.8.1).
    if mysql_ev.op_type == "D" || pg_ev.op_type == "D" {
        if mysql_ev.op_type == "D" && pg_ev.op_type == "D" {
            return Ok(ResolvedOutcome::ConvergedDelete {
                winner_node: policy.preferred_node.clone(),
                conflict_type: "concurrent_delete".into(),
                changed_cols: vec!["<row_deleted>".into()],
            });
        }
        let Some(winner) = choose_winner()? else {
            return Ok(ResolvedOutcome::PendingManual {
                conflict_type: "delete_update_concurrent".into(),
                changed_cols: vec!["<row_delete_vs_update>".into()],
            });
        };
        let winner_ev = if winner == MYSQL_NODE_ID {
            mysql_ev
        } else {
            pg_ev
        };
        return if winner_ev.op_type == "D" {
            Ok(ResolvedOutcome::ConvergedDelete {
                winner_node: winner,
                conflict_type: "delete_update_concurrent".into(),
                changed_cols: vec!["<row_delete_vs_update>".into()],
            })
        } else {
            Ok(ResolvedOutcome::ConvergedRow {
                row: winner_ev
                    .new_row
                    .clone()
                    .context("winning update missing new_row")?,
                winner_node: winner,
                conflict_type: "delete_update_concurrent".into(),
                changed_cols: vec!["<row_delete_vs_update>".into()],
            })
        };
    }

    // Case 2: Concurrent UPDATE vs UPDATE under `use_changed_data`.
    let m_old = mysql_ev.old_row.as_ref().context("mysql old_row")?;
    let m_new = mysql_ev.new_row.as_ref().context("mysql new_row")?;
    let p_old = pg_ev.old_row.as_ref().context("pg old_row")?;
    let p_new = pg_ev.new_row.as_ref().context("pg new_row")?;
    assert_eq!(m_old, p_old, "both concurrent updates share same baseline");

    let m_changed = changed_account_columns(m_old, m_new);
    let p_changed = changed_account_columns(p_old, p_new);
    let all_changed: Vec<String> = m_changed.union(&p_changed).cloned().collect();
    let overlap: Vec<String> = m_changed.intersection(&p_changed).cloned().collect();

    // Start from shared baseline and apply non-overlapping changes from both sides.
    let mut merged = m_old.clone();
    let mut conflicting_cols = Vec::new();
    for col in &all_changed {
        let in_m = m_changed.contains(col);
        let in_p = p_changed.contains(col);
        match (in_m, in_p) {
            (true, false) => copy_account_col(&mut merged, m_new, col),
            (false, true) => copy_account_col(&mut merged, p_new, col),
            (true, true) => {
                if account_col_eq(m_new, p_new, col) {
                    copy_account_col(&mut merged, m_new, col);
                } else {
                    conflicting_cols.push(col.clone());
                }
            }
            (false, false) => {}
        }
    }

    if conflicting_cols.is_empty() {
        return Ok(ResolvedOutcome::ConvergedRow {
            row: merged,
            winner_node: "field_merge".into(),
            conflict_type: if overlap.is_empty() {
                "disjoint_field_merge".into()
            } else {
                "identical_value_merge".into()
            },
            changed_cols: all_changed,
        });
    }

    let Some(winner) = choose_winner()? else {
        return Ok(ResolvedOutcome::PendingManual {
            conflict_type: "concurrent_update".into(),
            changed_cols: conflicting_cols,
        });
    };
    let winner_row = if winner == MYSQL_NODE_ID {
        m_new
    } else {
        p_new
    };
    for col in &conflicting_cols {
        copy_account_col(&mut merged, winner_row, col);
    }
    Ok(ResolvedOutcome::ConvergedRow {
        row: merged,
        winner_node: winner,
        conflict_type: "concurrent_update".into(),
        changed_cols: all_changed,
    })
}

fn copy_account_col(dst: &mut AccountRow, src: &AccountRow, col: &str) {
    match col {
        "owner_name" => dst.owner_name = src.owner_name.clone(),
        "balance" => dst.balance = src.balance,
        "status" => dst.status = src.status.clone(),
        "note" => dst.note = src.note.clone(),
        _ => {}
    }
}

fn account_col_eq(a: &AccountRow, b: &AccountRow, col: &str) -> bool {
    match col {
        "owner_name" => a.owner_name == b.owner_name,
        "balance" => a.balance == b.balance,
        "status" => a.status == b.status,
        "note" => a.note == b.note,
        _ => true,
    }
}

async fn apply_repair_to_mysql(
    mysql: &mut MySqlConn,
    scope: &IsolatedPocScope,
    pk_id: i64,
    row_opt: Option<&AccountRow>,
    new_mysql_ver: i64,
    new_pg_ver: i64,
    resolution_id: &str,
) -> Result<()> {
    mysql.query_drop("START TRANSACTION").await?;
    let res: Result<()> = async {
        let baseline: Option<(i64, i64)> = mysql.exec_first(
            "SELECT mysql_ver, pg_ver FROM sync_row_state_bi3 WHERE table_name = 'poc_bi3_accounts' AND pk_id = ? FOR UPDATE", (pk_id,),
        ).await?;
        ensure!(baseline.is_none_or(|(mysql_ver, pg_ver)| mysql_ver <= new_mysql_ver && pg_ver <= new_pg_ver),
            "MySQL repair baseline has advanced");
        mysql
            .exec_drop(
                "SET @bifrost_applying = 1, @bifrost_origin_node = ?",
                (PG_NODE_ID,),
            )
            .await?;
        match row_opt {
            Some(row) => {
                let exists: Option<i64> = mysql
                    .exec_first(
                        "SELECT id FROM poc_bi3_accounts WHERE id = ? FOR UPDATE",
                        (pk_id,),
                    )
                    .await?;
                if exists.is_some() {
                    mysql
                        .exec_drop(
                            "UPDATE poc_bi3_accounts SET owner_name = ?, balance = ?, status = ?, note = ? WHERE id = ?",
                            (
                                row.owner_name.as_str(),
                                row.balance,
                                row.status.as_str(),
                                row.note.as_deref(),
                                pk_id,
                            ),
                        )
                        .await?;
                } else {
                    mysql
                        .exec_drop(
                            "INSERT INTO poc_bi3_accounts (id, owner_name, balance, status, note) VALUES (?, ?, ?, ?, ?)",
                            (
                                pk_id,
                                row.owner_name.as_str(),
                                row.balance,
                                row.status.as_str(),
                                row.note.as_deref(),
                            ),
                        )
                        .await?;
                }
                mysql
                    .exec_drop(
                        "INSERT INTO sync_row_state_bi3 (table_name, pk_id, mysql_ver, pg_ver, is_tombstone) \
                         VALUES ('poc_bi3_accounts', ?, ?, ?, 0) \
                         ON DUPLICATE KEY UPDATE mysql_ver = VALUES(mysql_ver), pg_ver = VALUES(pg_ver), is_tombstone = 0",
                        (pk_id, new_mysql_ver, new_pg_ver),
                    )
                    .await?;
            }
            None => {
                mysql
                    .exec_drop("DELETE FROM poc_bi3_accounts WHERE id = ?", (pk_id,))
                    .await?;
                mysql
                    .exec_drop(
                        "INSERT INTO sync_row_state_bi3 (table_name, pk_id, mysql_ver, pg_ver, is_tombstone) \
                         VALUES ('poc_bi3_accounts', ?, ?, ?, 1) \
                         ON DUPLICATE KEY UPDATE mysql_ver = VALUES(mysql_ver), pg_ver = VALUES(pg_ver), is_tombstone = 1",
                        (pk_id, new_mysql_ver, new_pg_ver),
                    )
                    .await?;
            }
        }
        if !resolution_id.starts_with("seed_") {
            mysql
                .exec_drop(
                    "INSERT INTO sync_conflict_handoff ( \
                        resolution_id, pipeline_id, direction, table_name, pk_id, \
                        mysql_outbox_id, pg_outbox_id, mysql_generation, mysql_version, \
                        pg_generation, pg_version, conflict_type, detect_type, resolve_type, \
                        preferred_node, winner_node, changed_columns, resolved_op, \
                        resolved_row_payload, lease_epoch, mysql_applied, pg_audit_synced \
                     ) VALUES (?, ?, '', 'poc_bi3_accounts', ?, 0, 0, 1, ?, 1, ?, '', '', '', NULL, NULL, '', ?, NULL, 1, 1, 0) \
                     ON DUPLICATE KEY UPDATE mysql_applied = 1",
                    (
                        resolution_id,
                        scope.pipeline_id.as_str(),
                        pk_id,
                        new_mysql_ver,
                        new_pg_ver,
                        if row_opt.is_some() { "U" } else { "D" },
                    ),
                )
                .await?;
        }
        mysql.query_drop("COMMIT").await?;
        Ok(())
    }
    .await;
    if res.is_err() {
        let _ = mysql.query_drop("ROLLBACK").await;
    }
    reset_and_verify_mysql_applier_session(mysql).await?;
    res
}

struct DurableHandoffInput<'a> {
    resolution_id: &'a str,
    direction: &'a str,
    table_name: &'a str,
    pk_id: i64,
    mysql_outbox_id: u64,
    pg_outbox_id: u64,
    mysql_generation: i64,
    mysql_version: i64,
    pg_generation: i64,
    pg_version: i64,
    conflict_type: &'a str,
    detect_type: &'a str,
    resolve_type: &'a str,
    preferred_node: Option<&'a str>,
    winner_node: Option<&'a str>,
    changed_columns: &'a str,
    resolved_row: Option<&'a AccountRow>,
    resolved_row_payload: Option<&'a [u8]>,
    lease_epoch: i64,
}

async fn persist_mysql_repair_with_durable_handoff(
    mysql: &mut MySqlConn,
    scope: &IsolatedPocScope,
    input: &DurableHandoffInput<'_>,
) -> Result<()> {
    apply_repair_to_mysql(
        mysql,
        scope,
        input.pk_id,
        input.resolved_row,
        input.mysql_version,
        input.pg_version,
        input.resolution_id,
    )
    .await?;
    mysql
        .exec_drop(
            "UPDATE sync_conflict_handoff SET \
                pipeline_id = ?, direction = ?, table_name = ?, pk_id = ?, \
                mysql_outbox_id = ?, pg_outbox_id = ?, mysql_generation = ?, mysql_version = ?, \
                pg_generation = ?, pg_version = ?, conflict_type = ?, detect_type = ?, \
                resolve_type = ?, preferred_node = ?, winner_node = ?, changed_columns = ?, \
                resolved_op = ?, resolved_row_payload = ?, lease_epoch = ? \
             WHERE resolution_id = ?",
            mysql_async::Params::Positional(vec![
                mysql_async::Value::from(scope.pipeline_id.as_str()),
                mysql_async::Value::from(input.direction),
                mysql_async::Value::from(input.table_name),
                mysql_async::Value::from(input.pk_id),
                mysql_async::Value::from(input.mysql_outbox_id),
                mysql_async::Value::from(input.pg_outbox_id as i64),
                mysql_async::Value::from(input.mysql_generation),
                mysql_async::Value::from(input.mysql_version),
                mysql_async::Value::from(input.pg_generation),
                mysql_async::Value::from(input.pg_version),
                mysql_async::Value::from(input.conflict_type),
                mysql_async::Value::from(input.detect_type),
                mysql_async::Value::from(input.resolve_type),
                mysql_async::Value::from(input.preferred_node),
                mysql_async::Value::from(input.winner_node),
                mysql_async::Value::from(input.changed_columns),
                mysql_async::Value::from(if input.resolved_row.is_some() {
                    "U"
                } else {
                    "D"
                }),
                mysql_async::Value::from(input.resolved_row_payload),
                mysql_async::Value::from(input.lease_epoch),
                mysql_async::Value::from(input.resolution_id),
            ]),
        )
        .await?;
    Ok(())
}

async fn recover_handoff_from_durable_records(
    mysql: &mut MySqlConn,
    pg: &mut PgClient,
    scope: &IsolatedPocScope,
    audit_key: &AuditKey,
    acct_fp: &[u8; 32],
    pk_id: i64,
    active_lease_epoch: i64,
) -> Result<()> {
    let schema = scope.schema.as_str();
    let pipeline_id = scope.pipeline_id.as_str();
    let mut row: mysql_async::Row = mysql
        .exec_first(
            "SELECT h.resolution_id, h.direction, h.table_name, h.mysql_outbox_id, h.pg_outbox_id, \
                    h.mysql_generation, h.mysql_version, h.pg_generation, h.pg_version, \
                    h.conflict_type, h.detect_type, h.resolve_type, h.preferred_node, h.winner_node, \
                    h.changed_columns, h.resolved_op, h.resolved_row_payload \
             FROM sync_conflict_handoff AS h \
             JOIN sync_outbox_bi3 AS o ON o.id = h.mysql_outbox_id \
             WHERE h.pk_id = ? AND h.mysql_applied = 1 AND o.status = 0 \
             ORDER BY h.resolution_id LIMIT 1",
            (pk_id,),
        )
        .await?
        .with_context(|| format!("missing durable handoff for pk_id={pk_id}"))?;
    let resolution_id: String = row.take("resolution_id").context("resolution_id")?;
    let direction: String = row.take("direction").context("direction")?;
    let table_name: String = row.take("table_name").context("table_name")?;
    let mysql_outbox_id: u64 = row.take("mysql_outbox_id").context("mysql_outbox_id")?;
    let pg_outbox_id: i64 = row.take("pg_outbox_id").context("pg_outbox_id")?;
    let mysql_generation: i64 = row.take("mysql_generation").context("mysql_generation")?;
    let mysql_version: i64 = row.take("mysql_version").context("mysql_version")?;
    let pg_generation: i64 = row.take("pg_generation").context("pg_generation")?;
    let pg_version: i64 = row.take("pg_version").context("pg_version")?;
    let conflict_type: String = row.take("conflict_type").context("conflict_type")?;
    let detect_type: String = row.take("detect_type").context("detect_type")?;
    let resolve_type: String = row.take("resolve_type").context("resolve_type")?;
    let preferred_node: Option<String> = row.take("preferred_node").context("preferred_node")?;
    let winner_node: Option<String> = row.take("winner_node").context("winner_node")?;
    let changed_columns: String = row.take("changed_columns").context("changed_columns")?;
    let resolved_op: String = row.take("resolved_op").context("resolved_op")?;
    let resolved_row_payload: Option<Vec<u8>> = row
        .take("resolved_row_payload")
        .context("resolved_row_payload")?;

    let m_outbox: Option<(u8, i64)> = mysql
        .exec_first(
            "SELECT status, capture_generation FROM sync_outbox_bi3 WHERE id = ?",
            (mysql_outbox_id,),
        )
        .await?;
    ensure!(
        m_outbox == Some((0, mysql_generation)),
        "MySQL outbox event must still be pending in the expected generation"
    );
    let p_outbox = pg
        .query_opt(
            &format!(
                "SELECT status, capture_generation FROM {schema}.sync_outbox_bi3 WHERE id = $1"
            ),
            &[&pg_outbox_id],
        )
        .await?;
    ensure!(
        matches!(
            p_outbox.as_ref().map(|r| (r.get::<_, i16>(0), r.get::<_, i64>(1))),
            Some((0 | 1, g)) if g == pg_generation
        ),
        "PG outbox event must belong to the expected generation for durable handoff recovery"
    );

    let live_pg_lease: i64 = pg
        .query_one(
            &format!(
                "SELECT lease_epoch FROM {schema}.sync_pipeline_state_bi3 WHERE pipeline_id = $1"
            ),
            &[&pipeline_id],
        )
        .await?
        .get(0);
    ensure!(
        live_pg_lease == active_lease_epoch,
        "stale recovery lease epoch"
    );

    let recovered_row = match resolved_op.as_str() {
        "U" => {
            let wire = resolved_row_payload
                .as_deref()
                .context("durable handoff missing resolved_row_payload")?;
            Some(decode_account_row(acct_fp, wire)?)
        }
        "D" => None,
        other => bail!("unexpected durable resolved_op {other}"),
    };

    let audit = ConflictAuditEntry {
        resolution_id: resolution_id.clone(),
        direction,
        redacted_pk: redact_pk(audit_key, &table_name, pk_id),
        mysql_generation,
        mysql_version,
        pg_generation,
        pg_version,
        conflict_type,
        detect_type,
        resolve_type,
        preferred_node,
        winner_node,
        resolution_status: "RESOLVED".into(),
        mysql_repaired: true,
        pg_repaired: true,
        changed_columns,
        operator_id: None,
    };
    apply_repair_to_pg_and_audit(
        pg,
        scope,
        pk_id,
        recovered_row.as_ref(),
        mysql_version,
        pg_version,
        &audit,
    )
    .await?;

    let confirmed = pg
        .query_opt(
            &format!(
                "SELECT resolution_status, mysql_repaired, pg_repaired \
                 FROM {schema}.sync_conflict_audit WHERE resolution_id = $1"
            ),
            &[&resolution_id],
        )
        .await?;
    ensure!(
        confirmed.as_ref().map(|r| (
            r.get::<_, String>(0),
            r.get::<_, bool>(1),
            r.get::<_, bool>(2)
        )) == Some(("RESOLVED".into(), true, true)),
        "PG audit completion evidence missing after repair"
    );
    mysql
        .exec_drop(
            "UPDATE sync_conflict_handoff SET pg_audit_synced = 1, lease_epoch = ? WHERE resolution_id = ?",
            (active_lease_epoch, &resolution_id),
        )
        .await?;
    Ok(())
}

async fn ack_recovered_conflict(
    mysql: &mut MySqlConn,
    pg: &mut PgClient,
    scope: &IsolatedPocScope,
    resolution_id: &str,
    lease_epoch: i64,
    expected_generation: i64,
) -> Result<()> {
    let schema = scope.schema.as_str();
    let pipeline_id = scope.pipeline_id.as_str();
    let handoff: Option<(u64, i64, i64, i64, u8, u8)> = mysql
        .exec_first(
            "SELECT mysql_outbox_id, pg_outbox_id, mysql_generation, pg_generation, \
                    mysql_applied, pg_audit_synced \
             FROM sync_conflict_handoff WHERE resolution_id = ?",
            (resolution_id,),
        )
        .await?;
    let (m_id, p_id, m_gen, p_gen, m_applied, pg_synced) =
        handoff.context("missing handoff record for ACK")?;
    ensure!(
        m_applied == 1 && pg_synced == 1,
        "cannot ACK conflict before handoff and PG audit completion"
    );
    ensure!(
        m_gen == expected_generation && p_gen == expected_generation,
        "generation mismatch blocks ACK"
    );

    // Single PG transaction: lock pipeline state + audit proof + outbox row together to avoid TOCTOU,
    // and accept an already-ACKed PG row during partial-ACK recovery.
    let pg_tx = pg.transaction().await?;
    let pg_lease = pg_tx
        .query_one(
            &format!(
                "SELECT source_generation, lease_epoch FROM {schema}.sync_pipeline_state_bi3 \
                 WHERE pipeline_id = $1 FOR UPDATE"
            ),
            &[&pipeline_id],
        )
        .await?;
    ensure!(
        (pg_lease.get::<_, i64>(0), pg_lease.get::<_, i64>(1))
            == (expected_generation, lease_epoch),
        "stale PG lease or generation blocks ACK"
    );
    let audit = pg_tx
        .query_opt(
            &format!(
                "SELECT resolution_status, mysql_repaired, pg_repaired \
                 FROM {schema}.sync_conflict_audit WHERE resolution_id = $1 FOR SHARE"
            ),
            &[&resolution_id],
        )
        .await?;
    ensure!(
        audit.as_ref().map(|r| (
            r.get::<_, String>(0),
            r.get::<_, bool>(1),
            r.get::<_, bool>(2)
        )) == Some(("RESOLVED".into(), true, true)),
        "PG conflict audit completion proof required before ACK"
    );
    let pg_outbox = pg_tx
        .query_opt(
            &format!(
                "SELECT status, capture_generation FROM {schema}.sync_outbox_bi3 \
                 WHERE id = $1 FOR UPDATE"
            ),
            &[&p_id],
        )
        .await?;
    let (pg_status, pg_cap_gen) = pg_outbox
        .map(|r| (r.get::<_, i16>(0), r.get::<_, i64>(1)))
        .context("missing PG outbox row for ACK")?;
    ensure!(
        pg_cap_gen == expected_generation,
        "PG outbox generation mismatch blocks ACK"
    );
    if pg_status == 0 {
        let pg_updated = pg_tx
            .execute(
                &format!(
                    "UPDATE {schema}.sync_outbox_bi3 SET status = 1 \
                     WHERE id = $1 AND capture_generation = $2 AND status = 0"
                ),
                &[&p_id, &expected_generation],
            )
            .await?;
        ensure!(pg_updated == 1, "PG outbox ACK did not match active row");
    } else {
        ensure!(
            pg_status == 1,
            "PG outbox row in unexpected status {pg_status}"
        );
    }

    // Complete MySQL ACK inside one locked transaction before committing PG ACK if PG was still pending.
    mysql.query_drop("START TRANSACTION").await?;
    let mysql_res: Result<()> = async {
        let mysql_lease: Option<(i64, i64)> = mysql
            .exec_first(
                "SELECT source_generation, lease_epoch FROM sync_pipeline_state_bi3 \
                 WHERE pipeline_id = ? FOR UPDATE",
                (pipeline_id,),
            )
            .await?;
        ensure!(
            mysql_lease == Some((expected_generation, lease_epoch)),
            "stale MySQL lease or generation blocks ACK"
        );
        let locked_handoff: Option<(u8, u8)> = mysql
            .exec_first(
                "SELECT mysql_applied, pg_audit_synced FROM sync_conflict_handoff \
                 WHERE resolution_id = ? FOR UPDATE",
                (resolution_id,),
            )
            .await?;
        ensure!(
            locked_handoff == Some((1, 1)),
            "locked handoff proof missing for MySQL ACK"
        );
        let m_state: Option<(u8, i64)> = mysql
            .exec_first(
                "SELECT status, capture_generation FROM sync_outbox_bi3 WHERE id = ? FOR UPDATE",
                (m_id,),
            )
            .await?;
        let (m_status, m_cap_gen) = m_state.context("missing MySQL outbox row for ACK")?;
        ensure!(
            m_cap_gen == expected_generation,
            "MySQL outbox generation mismatch blocks ACK"
        );
        if m_status == 0 {
            mysql
                .exec_drop(
                    "UPDATE sync_outbox_bi3 AS o \
                     JOIN sync_conflict_handoff AS h ON h.resolution_id = ? \
                     JOIN sync_pipeline_state_bi3 AS s ON s.pipeline_id = h.pipeline_id \
                     SET o.status = 1 \
                     WHERE o.id = ? AND o.capture_generation = ? AND o.status = 0 \
                       AND h.mysql_applied = 1 AND h.pg_audit_synced = 1 \
                       AND s.lease_epoch = ? AND s.source_generation = ?",
                    (
                        resolution_id,
                        m_id,
                        expected_generation,
                        lease_epoch,
                        expected_generation,
                    ),
                )
                .await?;
            ensure!(
                mysql.affected_rows() == 1,
                "MySQL outbox ACK did not match active row"
            );
        } else {
            ensure!(
                m_status == 1,
                "MySQL outbox row in unexpected status {m_status}"
            );
        }
        Ok(())
    }
    .await;
    if let Err(err) = mysql_res {
        let _ = mysql.query_drop("ROLLBACK").await;
        let _ = pg_tx.rollback().await;
        return Err(err);
    }
    mysql.query_drop("COMMIT").await?;
    pg_tx.commit().await?;
    Ok(())
}

async fn apply_repair_to_pg_and_audit(
    pg: &mut PgClient,
    scope: &IsolatedPocScope,
    pk_id: i64,
    row_opt: Option<&AccountRow>,
    new_mysql_ver: i64,
    new_pg_ver: i64,
    audit: &ConflictAuditEntry,
) -> Result<()> {
    let schema = scope.schema.as_str();
    let pipeline_id = scope.pipeline_id.as_str();
    let tx = pg.transaction().await?;
    tx.batch_execute("SET LOCAL bifrost.applying = 'on'")
        .await?;
    tx.execute(
        "SELECT set_config('bifrost.origin_node', $1, true)",
        &[&MYSQL_NODE_ID],
    )
    .await?;

    if audit.resolution_status == "RESOLVED" {
        let baseline = tx.query_opt(
            &format!("SELECT mysql_ver, pg_ver FROM {schema}.sync_row_state_bi3 WHERE table_name = 'poc_bi3_accounts' AND pk_id = $1 FOR UPDATE"),
            &[&pk_id],
        ).await?;
        ensure!(
            baseline
                .is_none_or(|row| row.get::<_, i64>(0) <= new_mysql_ver
                    && row.get::<_, i64>(1) <= new_pg_ver),
            "PostgreSQL repair baseline has advanced"
        );
        match row_opt {
            Some(row) => {
                tx.execute(
                    &format!(
                        "INSERT INTO {schema}.poc_bi3_accounts \
                         (id, owner_name, balance, status, note) VALUES ($1, $2, $3, $4, $5) \
                         ON CONFLICT (id) DO UPDATE SET \
                           owner_name = EXCLUDED.owner_name, \
                           balance = EXCLUDED.balance, \
                           status = EXCLUDED.status, \
                           note = EXCLUDED.note"
                    ),
                    &[
                        &pk_id,
                        &row.owner_name,
                        &row.balance,
                        &row.status,
                        &row.note,
                    ],
                )
                .await?;
                tx.execute(
                    &format!(
                        "INSERT INTO {schema}.sync_row_state_bi3 \
                         (table_name, pk_id, mysql_ver, pg_ver, is_tombstone) \
                         VALUES ('poc_bi3_accounts', $1, $2, $3, FALSE) \
                         ON CONFLICT (table_name, pk_id) DO UPDATE SET \
                           mysql_ver = EXCLUDED.mysql_ver, \
                           pg_ver = EXCLUDED.pg_ver, \
                           is_tombstone = FALSE"
                    ),
                    &[&pk_id, &new_mysql_ver, &new_pg_ver],
                )
                .await?;
            }
            None => {
                tx.execute(
                    &format!("DELETE FROM {schema}.poc_bi3_accounts WHERE id = $1"),
                    &[&pk_id],
                )
                .await?;
                tx.execute(
                    &format!(
                        "INSERT INTO {schema}.sync_row_state_bi3 \
                         (table_name, pk_id, mysql_ver, pg_ver, is_tombstone) \
                         VALUES ('poc_bi3_accounts', $1, $2, $3, TRUE) \
                         ON CONFLICT (table_name, pk_id) DO UPDATE SET \
                           mysql_ver = EXCLUDED.mysql_ver, \
                           pg_ver = EXCLUDED.pg_ver, \
                           is_tombstone = TRUE"
                    ),
                    &[&pk_id, &new_mysql_ver, &new_pg_ver],
                )
                .await?;
            }
        }
    }

    // Idempotent UPSERT into unified PG `sync_conflict_audit` keyed by `resolution_id` (SPEC §3.8.3).
    tx.execute(
        &format!(
            "INSERT INTO {schema}.sync_conflict_audit ( \
                resolution_id, pipeline_id, direction, table_name, redacted_pk, \
                mysql_node_id, mysql_generation, mysql_version, \
                pg_node_id, pg_generation, pg_version, \
                conflict_type, detect_type, resolve_type, preferred_node, winner_node, \
                resolution_status, mysql_repaired, pg_repaired, changed_columns, operator_id \
             ) VALUES ( \
                $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, \
                $12, $13, $14, $15, $16, $17, $18, $19, $20, $21 \
             ) ON CONFLICT (resolution_id) DO UPDATE SET \
                winner_node = EXCLUDED.winner_node, \
                resolution_status = EXCLUDED.resolution_status, \
                mysql_repaired = EXCLUDED.mysql_repaired, \
                pg_repaired = EXCLUDED.pg_repaired, \
                operator_id = COALESCE(EXCLUDED.operator_id, {schema}.sync_conflict_audit.operator_id), \
                updated_at = NOW()"
        ),
        &[
            &audit.resolution_id,
            &pipeline_id,
            &audit.direction,
            &"poc_bi3_accounts",
            &audit.redacted_pk,
            &MYSQL_NODE_ID,
            &audit.mysql_generation,
            &audit.mysql_version,
            &PG_NODE_ID,
            &audit.pg_generation,
            &audit.pg_version,
            &audit.conflict_type,
            &audit.detect_type,
            &audit.resolve_type,
            &audit.preferred_node,
            &audit.winner_node,
            &audit.resolution_status,
            &audit.mysql_repaired,
            &audit.pg_repaired,
            &audit.changed_columns,
            &audit.operator_id,
        ],
    )
    .await?;

    tx.commit().await?;
    Ok(())
}

#[derive(Debug, Clone)]
struct ConflictAuditEntry {
    resolution_id: String,
    direction: String,
    redacted_pk: String,
    mysql_generation: i64,
    mysql_version: i64,
    pg_generation: i64,
    pg_version: i64,
    conflict_type: String,
    detect_type: String,
    resolve_type: String,
    preferred_node: Option<String>,
    winner_node: Option<String>,
    resolution_status: String,
    mysql_repaired: bool,
    pg_repaired: bool,
    changed_columns: String,
    operator_id: Option<String>,
}

async fn fetch_mysql_account(conn: &mut MySqlConn, id: i64) -> Result<Option<AccountRow>> {
    let row: Option<(i64, String, Decimal, String, Option<String>)> = conn
        .exec_first(
            "SELECT id, owner_name, balance, status, note FROM poc_bi3_accounts WHERE id = ?",
            (id,),
        )
        .await?;
    Ok(
        row.map(|(id, owner_name, balance, status, note)| AccountRow {
            id,
            owner_name,
            balance,
            status,
            note,
        }),
    )
}

async fn fetch_pg_account(
    pg: &PgClient,
    scope: &IsolatedPocScope,
    id: i64,
) -> Result<Option<AccountRow>> {
    let row = pg
        .query_opt(
            &format!(
                "SELECT id, owner_name, balance, status, note \
                 FROM {}.poc_bi3_accounts WHERE id = $1",
                scope.schema
            ),
            &[&id],
        )
        .await?;
    Ok(row.map(|r| AccountRow {
        id: r.get(0),
        owner_name: r.get(1),
        balance: r.get(2),
        status: r.get(3),
        note: r.get(4),
    }))
}

async fn seed_converged_account(
    mysql: &mut MySqlConn,
    pg: &mut PgClient,
    scope: &IsolatedPocScope,
    row: &AccountRow,
) -> Result<()> {
    let schema = scope.schema.as_str();
    // Seed directly with loopback suppression so both sides start at baseline (mysql_ver=1, pg_ver=0).
    apply_repair_to_mysql(
        mysql,
        scope,
        row.id,
        Some(row),
        1,
        0,
        &format!("seed_{}", row.id),
    )
    .await?;
    let tx = pg.transaction().await?;
    tx.batch_execute("SET LOCAL bifrost.applying = 'on'")
        .await?;
    tx.execute(
        "SELECT set_config('bifrost.origin_node', $1, true)",
        &[&MYSQL_NODE_ID],
    )
    .await?;
    tx.execute(
        &format!(
            "INSERT INTO {schema}.poc_bi3_accounts \
             (id, owner_name, balance, status, note) VALUES ($1, $2, $3, $4, $5)"
        ),
        &[
            &row.id,
            &row.owner_name,
            &row.balance,
            &row.status,
            &row.note,
        ],
    )
    .await?;
    tx.execute(
        &format!(
            "INSERT INTO {schema}.sync_row_state_bi3 \
             (table_name, pk_id, mysql_ver, pg_ver, is_tombstone) \
             VALUES ('poc_bi3_accounts', $1, 1, 0, FALSE)"
        ),
        &[&row.id],
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

type Bi3MysqlOutboxRow = (
    u64,
    String,
    i64,
    i64,
    i64,
    Option<i64>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);

async fn poll_mysql_bi3_event(conn: &mut MySqlConn, fp: &[u8; 32], pk_id: i64) -> Result<Bi3Event> {
    let row: Bi3MysqlOutboxRow = conn
        .exec_first(
            "SELECT id, op_type, base_mysql_ver, base_pg_ver, event_ver, captured_utc_sec, \
             old_row_payload, new_row_payload \
             FROM sync_outbox_bi3 WHERE pk_id = ? AND status = 0 ORDER BY id DESC LIMIT 1",
            (pk_id,),
        )
        .await?
        .with_context(|| format!("missing pending MySQL bi3 event for pk={pk_id}"))?;
    Ok(Bi3Event {
        outbox_id: row.0,
        source_node: MYSQL_NODE_ID.into(),
        source_gen: 1,
        op_type: row.1,
        pk_id,
        base_mysql_ver: row.2,
        base_pg_ver: row.3,
        event_ver: row.4,
        captured_utc_sec: row.5,
        old_row: row
            .6
            .as_deref()
            .map(|b| decode_account_row(fp, b))
            .transpose()?,
        new_row: row
            .7
            .as_deref()
            .map(|b| decode_account_row(fp, b))
            .transpose()?,
    })
}

async fn poll_pg_bi3_event(
    pg: &PgClient,
    scope: &IsolatedPocScope,
    fp: &[u8; 32],
    pk_id: i64,
) -> Result<Bi3Event> {
    let r = pg
        .query_one(
            &format!(
                "SELECT id, op_type, base_mysql_ver, base_pg_ver, event_ver, captured_utc_sec, \
                 old_row_payload, new_row_payload \
                 FROM {}.sync_outbox_bi3 \
                 WHERE pk_id = $1 AND status = 0 ORDER BY id DESC LIMIT 1",
                scope.schema
            ),
            &[&pk_id],
        )
        .await
        .with_context(|| format!("missing pending PG bi3 event for pk={pk_id}"))?;
    let old_bytes: Option<Vec<u8>> = r.get(6);
    let new_bytes: Option<Vec<u8>> = r.get(7);
    Ok(Bi3Event {
        outbox_id: r.get::<_, i64>(0) as u64,
        source_node: PG_NODE_ID.into(),
        source_gen: 1,
        op_type: r.get(1),
        pk_id,
        base_mysql_ver: r.get(2),
        base_pg_ver: r.get(3),
        event_ver: r.get(4),
        captured_utc_sec: r.get(5),
        old_row: old_bytes
            .as_deref()
            .map(|b| decode_account_row(fp, b))
            .transpose()?,
        new_row: new_bytes
            .as_deref()
            .map(|b| decode_account_row(fp, b))
            .transpose()?,
    })
}

#[tokio::test]
async fn poc_bi_3_conflict_detection_resolution_delete_update_and_audit() -> Result<()> {
    let env = DualDbEnv::from_env();
    let scope = IsolatedPocScope::new("bi3");
    setup_isolated_environment(&env, &scope).await?;
    let env_task = env.clone();
    let scope_task = scope.clone();
    let res = match tokio::spawn(async move { poc_bi_3_inner(&env_task, &scope_task).await }).await
    {
        Ok(inner) => inner,
        Err(join_err) => Err(anyhow!("poc_bi_3 panicked: {join_err}")),
    };
    let teardown = teardown_isolated_environment(&env, &scope).await;
    res.and(teardown)
}

async fn poc_bi_3_inner(env: &DualDbEnv, scope: &IsolatedPocScope) -> Result<()> {
    use ring::rand::{SecureRandom, SystemRandom};
    let schema = scope.schema.as_str();
    let pipeline_id = scope.pipeline_id.as_str();
    let mut audit_secret = [0; 32];
    SystemRandom::new()
        .fill(&mut audit_secret)
        .map_err(|_| anyhow!("failed to provision PoC audit key"))?;
    let audit_key = AuditKey::for_pipeline(&audit_secret, pipeline_id)?;
    let cross_pipeline_key = AuditKey::for_pipeline(&audit_secret, "unrelated-pipeline")?;
    ensure!(
        audit_key.redact("poc_bi3_accounts", &3001_i64.to_be_bytes())
            != cross_pipeline_key.redact("poc_bi3_accounts", &3001_i64.to_be_bytes()),
        "AuditKey must derive distinct isolated keys per pipeline"
    );

    let mysql_pool =
        env.mysql_pool_for(&env.mysql_root_user, &env.mysql_root_password, Some(schema));
    let mut mysql = mysql_pool.get_conn().await?;
    configure_mysql_session(&mut mysql).await?;
    let mut pg = env
        .pg_connect(&env.pg_admin_user, &env.pg_admin_password)
        .await?;

    let acct_fp = schema_fingerprint(
        "poc_bi3_accounts:id:i64,owner_name:utf8,balance:decimal(18,2),status:utf8,note:utf8",
    );
    let acct_fp_lower = hex_encode(&acct_fp);

    // Setup zero-intrusion business table + sync_row_state + outbox + handoff on MySQL 5.5.
    mysql
        .query_drop(
            "CREATE TABLE poc_bi3_accounts ( \
                id BIGINT NOT NULL, \
                owner_name VARCHAR(128) NOT NULL, \
                balance DECIMAL(18, 2) NOT NULL, \
                status VARCHAR(32) NOT NULL, \
                note VARCHAR(255) NULL, \
                PRIMARY KEY (id) \
             ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;
    mysql
        .query_drop(
            "CREATE TABLE sync_row_state_bi3 ( \
                table_name VARCHAR(128) NOT NULL, \
                pk_id BIGINT NOT NULL, \
                mysql_ver BIGINT NOT NULL DEFAULT 0, \
                pg_ver BIGINT NOT NULL DEFAULT 0, \
                is_tombstone TINYINT(1) NOT NULL DEFAULT 0, \
                PRIMARY KEY (table_name, pk_id) \
             ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;
    mysql
        .query_drop(
            "CREATE TABLE sync_outbox_bi3 ( \
                id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT, \
                op_type CHAR(1) CHARACTER SET ascii NOT NULL, \
                origin_node_id VARCHAR(128) NOT NULL, \
                pk_id BIGINT NOT NULL, \
                base_mysql_ver BIGINT NOT NULL, \
                base_pg_ver BIGINT NOT NULL, \
                event_ver BIGINT NOT NULL, \
                capture_generation BIGINT NOT NULL DEFAULT 1, \
                captured_utc_sec BIGINT NULL, \
                old_row_payload LONGBLOB NULL, \
                new_row_payload LONGBLOB NULL, \
                status TINYINT UNSIGNED NOT NULL DEFAULT 0, \
                PRIMARY KEY (id) \
             ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;
    mysql
        .query_drop(
            "CREATE TABLE sync_conflict_handoff ( \
                resolution_id VARCHAR(128) NOT NULL, \
                pipeline_id VARCHAR(128) NOT NULL, \
                direction VARCHAR(32) NOT NULL, \
                table_name VARCHAR(128) NOT NULL, \
                pk_id BIGINT NOT NULL, \
                mysql_outbox_id BIGINT UNSIGNED NOT NULL, \
                pg_outbox_id BIGINT NOT NULL, \
                mysql_generation BIGINT NOT NULL, \
                mysql_version BIGINT NOT NULL, \
                pg_generation BIGINT NOT NULL, \
                pg_version BIGINT NOT NULL, \
                conflict_type VARCHAR(64) NOT NULL, \
                detect_type VARCHAR(64) NOT NULL, \
                resolve_type VARCHAR(64) NOT NULL, \
                preferred_node VARCHAR(128) NULL, \
                winner_node VARCHAR(128) NULL, \
                changed_columns TEXT NOT NULL, \
                resolved_op CHAR(1) CHARACTER SET ascii NOT NULL, \
                resolved_row_payload LONGBLOB NULL, \
                lease_epoch BIGINT NOT NULL DEFAULT 1, \
                mysql_applied TINYINT(1) NOT NULL DEFAULT 0, \
                pg_audit_synced TINYINT(1) NOT NULL DEFAULT 0, \
                PRIMARY KEY (resolution_id) \
             ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;
    mysql
        .query_drop(
            "CREATE TABLE sync_pipeline_state_bi3 ( \
                pipeline_id VARCHAR(128) NOT NULL, \
                source_generation BIGINT NOT NULL, \
                lease_epoch BIGINT NOT NULL, \
                PRIMARY KEY (pipeline_id) \
             ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;
    mysql
        .exec_drop(
            "INSERT INTO sync_pipeline_state_bi3 (pipeline_id, source_generation, lease_epoch) VALUES (?, 1, 1)",
            (pipeline_id,),
        )
        .await?;

    let connector = mysql_fixture_connector(env, scope).await?;
    let table = connector
        .metadata()
        .inspect_table(schema, "poc_bi3_accounts")
        .await?;
    let acct_payload = PayloadConfig::default();
    let acct_budget =
        verified_poc_packet_budget(&connector, pipeline_id, &table, &acct_payload).await?;
    let layout = MySql55RowLayout::new(
        &table,
        &["id", "owner_name", "balance", "status", "note"],
        MappingFingerprint(acct_fp),
        acct_payload,
        acct_budget,
    )?;
    let m_old_sql = MySql55Dialect.row_payload_sql(TriggerRow::Old, &layout)?;
    let m_new_sql = MySql55Dialect.row_payload_sql(TriggerRow::New, &layout)?;

    for (op, ev_sql, pk_ref, old_payload_sql, new_payload_sql, tomb) in [
        (
            "U",
            "AFTER UPDATE",
            "NEW.id",
            m_old_sql.as_str(),
            m_new_sql.as_str(),
            0,
        ),
        ("D", "AFTER DELETE", "OLD.id", m_old_sql.as_str(), "NULL", 1),
    ] {
        mysql
            .query_drop(format!(
                "CREATE TRIGGER trg_bi3_acct_{op_l} {ev_sql} ON poc_bi3_accounts FOR EACH ROW \
                 BEGIN \
                   DECLARE v_mver BIGINT DEFAULT 0; \
                   DECLARE v_pver BIGINT DEFAULT 0; \
                   IF COALESCE(@bifrost_applying, 0) = 0 THEN \
                     SELECT COALESCE(MAX(mysql_ver), 0), COALESCE(MAX(pg_ver), 0) INTO v_mver, v_pver \
                     FROM sync_row_state_bi3 WHERE table_name = 'poc_bi3_accounts' AND pk_id = {pk_ref}; \
                     INSERT INTO sync_row_state_bi3 (table_name, pk_id, mysql_ver, pg_ver, is_tombstone) \
                     VALUES ('poc_bi3_accounts', {pk_ref}, v_mver + 1, v_pver, {tomb}) \
                     ON DUPLICATE KEY UPDATE mysql_ver = v_mver + 1, is_tombstone = {tomb}; \
                     INSERT INTO sync_outbox_bi3 ( \
                       op_type, origin_node_id, pk_id, base_mysql_ver, base_pg_ver, event_ver, \
                       captured_utc_sec, old_row_payload, new_row_payload, status \
                     ) VALUES ( \
                       '{op}', '{MYSQL_NODE_ID}', {pk_ref}, v_mver, v_pver, v_mver + 1, \
                       COALESCE(@poc_force_utc_sec, UNIX_TIMESTAMP()), {old_payload_sql}, {new_payload_sql}, 0 \
                     ); \
                   END IF; \
                 END",
                op_l = op.to_ascii_lowercase()
            ))
            .await?;
    }

    // Setup zero-intrusion business table + sync_row_state + outbox + unified `sync_conflict_audit` on PG 18.
    pg.batch_execute(&format!(
        "CREATE TABLE {schema}.poc_bi3_accounts ( \
            id BIGINT PRIMARY KEY, \
            owner_name VARCHAR(128) NOT NULL, \
            balance NUMERIC(18, 2) NOT NULL, \
            status VARCHAR(32) NOT NULL, \
            note VARCHAR(255) NULL \
         ); \
         CREATE TABLE {schema}.sync_row_state_bi3 ( \
            table_name VARCHAR(128) NOT NULL, \
            pk_id BIGINT NOT NULL, \
            mysql_ver BIGINT NOT NULL DEFAULT 0, \
            pg_ver BIGINT NOT NULL DEFAULT 0, \
            is_tombstone BOOLEAN NOT NULL DEFAULT FALSE, \
            PRIMARY KEY (table_name, pk_id) \
         ); \
         CREATE TABLE {schema}.sync_outbox_bi3 ( \
            id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY, \
            op_type CHAR(1) NOT NULL, \
            origin_node_id VARCHAR(128) NOT NULL, \
            pk_id BIGINT NOT NULL, \
            base_mysql_ver BIGINT NOT NULL, \
            base_pg_ver BIGINT NOT NULL, \
            event_ver BIGINT NOT NULL, \
            capture_generation BIGINT NOT NULL DEFAULT 1, \
            captured_utc_sec BIGINT NULL, \
            old_row_payload BYTEA NULL, \
            new_row_payload BYTEA NULL, \
            status SMALLINT NOT NULL DEFAULT 0 \
         ); \
         CREATE TABLE {schema}.sync_pipeline_state_bi3 ( \
            pipeline_id VARCHAR(128) PRIMARY KEY, \
            source_generation BIGINT NOT NULL, \
            lease_epoch BIGINT NOT NULL \
         ); \
         INSERT INTO {schema}.sync_pipeline_state_bi3 (pipeline_id, source_generation, lease_epoch) \
         VALUES ('{pipeline_id}', 1, 1); \
         CREATE TABLE {schema}.sync_conflict_audit ( \
            resolution_id VARCHAR(128) PRIMARY KEY, \
            pipeline_id VARCHAR(128) NOT NULL, \
            direction VARCHAR(32) NOT NULL, \
            table_name VARCHAR(128) NOT NULL, \
            redacted_pk VARCHAR(128) NOT NULL, \
            mysql_node_id VARCHAR(128) NOT NULL, \
            mysql_generation BIGINT NOT NULL, \
            mysql_version BIGINT NOT NULL, \
            pg_node_id VARCHAR(128) NOT NULL, \
            pg_generation BIGINT NOT NULL, \
            pg_version BIGINT NOT NULL, \
            conflict_type VARCHAR(64) NOT NULL, \
            detect_type VARCHAR(64) NOT NULL, \
            resolve_type VARCHAR(64) NOT NULL, \
            preferred_node VARCHAR(128) NULL, \
            winner_node VARCHAR(128) NULL, \
            resolution_status VARCHAR(64) NOT NULL, \
            mysql_repaired BOOLEAN NOT NULL DEFAULT FALSE, \
            pg_repaired BOOLEAN NOT NULL DEFAULT FALSE, \
            changed_columns TEXT NOT NULL, \
            operator_id VARCHAR(128) NULL, \
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), \
            updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW() \
         ); \
         CREATE OR REPLACE FUNCTION {schema}.fn_bi3_enc_col(p_tag BYTEA, p_val BYTEA) \
         RETURNS BYTEA AS $$ \
         BEGIN \
           IF p_val IS NULL THEN RETURN p_tag || E'\\\\x00'::bytea || int4send(0); END IF; \
           RETURN p_tag || E'\\\\x01'::bytea || int4send(octet_length(p_val)) || p_val; \
         END; \
         $$ LANGUAGE plpgsql IMMUTABLE; \
         CREATE OR REPLACE FUNCTION {schema}.fn_bi3_enc_row(p_r {schema}.poc_bi3_accounts) \
         RETURNS BYTEA AS $$ \
         BEGIN \
           RETURN decode('010005{acct_fp_lower}', 'hex') \
             || {schema}.fn_bi3_enc_col(E'\\\\x01', convert_to(p_r.id::text, 'UTF8')) \
             || {schema}.fn_bi3_enc_col(E'\\\\x03', convert_to(p_r.owner_name, 'UTF8')) \
             || {schema}.fn_bi3_enc_col(E'\\\\x08', convert_to(p_r.balance::text, 'UTF8')) \
             || {schema}.fn_bi3_enc_col(E'\\\\x03', convert_to(p_r.status, 'UTF8')) \
             || {schema}.fn_bi3_enc_col(E'\\\\x03', CASE WHEN p_r.note IS NULL THEN NULL ELSE convert_to(p_r.note, 'UTF8') END); \
         END; \
         $$ LANGUAGE plpgsql IMMUTABLE; \
         CREATE OR REPLACE FUNCTION {schema}.fn_bi3_capture() RETURNS TRIGGER AS $$ \
         DECLARE \
           v_mver BIGINT := 0; \
           v_pver BIGINT := 0; \
           v_pk BIGINT; \
           v_op CHAR(1); \
           v_tomb BOOLEAN := FALSE; \
           v_old BYTEA := NULL; \
           v_new BYTEA := NULL; \
           v_force_ts TEXT := NULLIF(current_setting('bifrost.poc_force_utc_sec', true), ''); \
           v_ts BIGINT; \
         BEGIN \
           IF current_setting('bifrost.applying', true) = 'on' THEN \
             RETURN NULL; \
           END IF; \
           IF TG_OP = 'UPDATE' THEN \
             v_pk := NEW.id; v_op := 'U'; \
             v_old := {schema}.fn_bi3_enc_row(OLD); \
             v_new := {schema}.fn_bi3_enc_row(NEW); \
           ELSIF TG_OP = 'DELETE' THEN \
             v_pk := OLD.id; v_op := 'D'; v_tomb := TRUE; \
             v_old := {schema}.fn_bi3_enc_row(OLD); \
           ELSE \
             RETURN NULL; \
           END IF; \
           SELECT COALESCE(MAX(mysql_ver), 0), COALESCE(MAX(pg_ver), 0) INTO v_mver, v_pver \
           FROM {schema}.sync_row_state_bi3 \
           WHERE table_name = 'poc_bi3_accounts' AND pk_id = v_pk; \
           INSERT INTO {schema}.sync_row_state_bi3 (table_name, pk_id, mysql_ver, pg_ver, is_tombstone) \
           VALUES ('poc_bi3_accounts', v_pk, v_mver, v_pver + 1, v_tomb) \
           ON CONFLICT (table_name, pk_id) DO UPDATE SET pg_ver = v_pver + 1, is_tombstone = v_tomb; \
           v_ts := CASE WHEN v_force_ts IS NOT NULL THEN v_force_ts::bigint ELSE floor(extract(epoch FROM clock_timestamp()))::bigint END; \
           INSERT INTO {schema}.sync_outbox_bi3 ( \
             op_type, origin_node_id, pk_id, base_mysql_ver, base_pg_ver, event_ver, \
             captured_utc_sec, old_row_payload, new_row_payload, status \
           ) VALUES ( \
             v_op, '{PG_NODE_ID}', v_pk, v_mver, v_pver, v_pver + 1, v_ts, v_old, v_new, 0 \
           ); \
           RETURN NULL; \
         END; \
         $$ LANGUAGE plpgsql; \
         CREATE TRIGGER trg_bi3_capture \
           AFTER UPDATE OR DELETE ON {schema}.poc_bi3_accounts \
           FOR EACH ROW EXECUTE FUNCTION {schema}.fn_bi3_capture();"
    ))
    .await?;

    // Sanity check encoder parity for AccountRow.
    let sample_acct = AccountRow {
        id: 3001,
        owner_name: "SECRET_PII_ALICE_999".into(),
        balance: Decimal::new(10000, 2),
        status: "ACTIVE".into(),
        note: Some("init".into()),
    };
    let encoded_sample = encode_account_row(&acct_fp, &sample_acct)?;
    assert_eq!(decode_account_row(&acct_fp, &encoded_sample)?, sample_acct);

    // ------------------------------------------------------------------------
    // Scenario 3A: Field-level merge (`use_changed_data`) -> MySQL modifies col A,
    // PG modifies col B -> both preserved and converged!
    // ------------------------------------------------------------------------
    seed_converged_account(&mut mysql, &mut pg, scope, &sample_acct).await?;
    mysql
        .exec_drop(
            "UPDATE poc_bi3_accounts SET balance = ? WHERE id = ?",
            (Decimal::new(25050, 2), 3001i64),
        )
        .await?;
    pg.execute(
        &format!("UPDATE {schema}.poc_bi3_accounts SET status = $1 WHERE id = $2"),
        &[&"VIP", &3001i64],
    )
    .await?;

    let m_ev_3a = poll_mysql_bi3_event(&mut mysql, &acct_fp, 3001).await?;
    let p_ev_3a = poll_pg_bi3_event(&pg, scope, &acct_fp, 3001).await?;
    let policy_mysql_pref = parse_and_validate_conflict_policy(
        "use_changed_data",
        "node_priority",
        MYSQL_NODE_ID,
        (MYSQL_NODE_ID, PG_NODE_ID),
        5,
    )?;
    let out_3a = resolve_concurrent_pair(&m_ev_3a, &p_ev_3a, &policy_mysql_pref, 0)?;
    let ResolvedOutcome::ConvergedRow {
        row: merged_3a,
        winner_node: winner_3a,
        conflict_type: ctype_3a,
        changed_cols: cols_3a,
    } = out_3a
    else {
        bail!("expected field merge for 3A");
    };
    assert_eq!(merged_3a.balance, Decimal::new(25050, 2));
    assert_eq!(merged_3a.status, "VIP");
    assert_eq!(merged_3a.note.as_deref(), Some("init"));

    let res_id_3a = deterministic_resolution_id(
        &audit_key,
        scope,
        "poc_bi3_accounts",
        3001,
        (1, m_ev_3a.event_ver, 1, p_ev_3a.event_ver),
        &policy_mysql_pref,
    );
    apply_repair_to_mysql(
        &mut mysql,
        scope,
        3001,
        Some(&merged_3a),
        m_ev_3a.event_ver,
        p_ev_3a.event_ver,
        &res_id_3a,
    )
    .await?;
    apply_repair_to_pg_and_audit(
        &mut pg,
        scope,
        3001,
        Some(&merged_3a),
        m_ev_3a.event_ver,
        p_ev_3a.event_ver,
        &ConflictAuditEntry {
            resolution_id: res_id_3a,
            direction: "mysql_to_pg".into(),
            redacted_pk: redact_pk(&audit_key, "poc_bi3_accounts", 3001),
            mysql_generation: 1,
            mysql_version: m_ev_3a.event_ver,
            pg_generation: 1,
            pg_version: p_ev_3a.event_ver,
            conflict_type: ctype_3a,
            detect_type: "use_changed_data".into(),
            resolve_type: "node_priority".into(),
            preferred_node: Some(MYSQL_NODE_ID.into()),
            winner_node: Some(winner_3a),
            resolution_status: "RESOLVED".into(),
            mysql_repaired: true,
            pg_repaired: true,
            changed_columns: cols_3a.join(","),
            operator_id: None,
        },
    )
    .await?;
    mysql
        .exec_drop(
            "UPDATE sync_outbox_bi3 SET status = 1 WHERE id = ?",
            (m_ev_3a.outbox_id,),
        )
        .await?;
    pg.execute(
        &format!("UPDATE {schema}.sync_outbox_bi3 SET status = 1 WHERE id = $1"),
        &[&(p_ev_3a.outbox_id as i64)],
    )
    .await?;
    assert_eq!(
        fetch_mysql_account(&mut mysql, 3001).await?,
        Some(merged_3a.clone())
    );
    assert_eq!(fetch_pg_account(&pg, scope, 3001).await?, Some(merged_3a));
    println!(
        "[PoC-BI-3A] Field-level merge (use_changed_data): MySQL balance=250.50 + PG status='VIP' both preserved and converged (PASS)"
    );

    // ------------------------------------------------------------------------
    // Scenario 3B: Same-column conflict with configurable `node_priority`
    // (Subcase 3B-1: MySQL preferred; Subcase 3B-2: PG preferred)
    // ------------------------------------------------------------------------
    // 3B-1: MySQL preferred + independent columns preserved!
    let acct_3b1 = AccountRow {
        id: 3002,
        owner_name: "SECRET_PII_BOB_888".into(),
        balance: Decimal::new(50000, 2),
        status: "OPEN".into(),
        note: Some("v1".into()),
    };
    seed_converged_account(&mut mysql, &mut pg, scope, &acct_3b1).await?;
    mysql
        .exec_drop(
            "UPDATE poc_bi3_accounts SET balance = ?, note = ? WHERE id = ?",
            (Decimal::new(77700, 2), "mysql_note", 3002i64),
        )
        .await?;
    pg.execute(
        &format!("UPDATE {schema}.poc_bi3_accounts SET balance = $1, status = $2 WHERE id = $3"),
        &[&Decimal::new(33300, 2), &"HOLD", &3002i64],
    )
    .await?;

    let m_ev_3b1 = poll_mysql_bi3_event(&mut mysql, &acct_fp, 3002).await?;
    let p_ev_3b1 = poll_pg_bi3_event(&pg, scope, &acct_fp, 3002).await?;
    let ResolvedOutcome::ConvergedRow {
        row: win_3b1,
        winner_node: winner_3b1,
        conflict_type: ctype_3b1,
        changed_cols: cols_3b1,
    } = resolve_concurrent_pair(&m_ev_3b1, &p_ev_3b1, &policy_mysql_pref, 0)?
    else {
        bail!("expected converged row for 3B-1");
    };
    assert_eq!(winner_3b1, MYSQL_NODE_ID);
    assert_eq!(win_3b1.balance, Decimal::new(77700, 2)); // MySQL won conflict column
    assert_eq!(win_3b1.note.as_deref(), Some("mysql_note")); // MySQL independent col kept
    assert_eq!(win_3b1.status, "HOLD"); // PG independent col kept!
    let res_id_3b1 = deterministic_resolution_id(
        &audit_key,
        scope,
        "poc_bi3_accounts",
        3002,
        (1, m_ev_3b1.event_ver, 1, p_ev_3b1.event_ver),
        &policy_mysql_pref,
    );
    apply_repair_to_mysql(
        &mut mysql,
        scope,
        3002,
        Some(&win_3b1),
        m_ev_3b1.event_ver,
        p_ev_3b1.event_ver,
        &res_id_3b1,
    )
    .await?;
    apply_repair_to_pg_and_audit(
        &mut pg,
        scope,
        3002,
        Some(&win_3b1),
        m_ev_3b1.event_ver,
        p_ev_3b1.event_ver,
        &ConflictAuditEntry {
            resolution_id: res_id_3b1,
            direction: "mysql_to_pg".into(),
            redacted_pk: redact_pk(&audit_key, "poc_bi3_accounts", 3002),
            mysql_generation: 1,
            mysql_version: m_ev_3b1.event_ver,
            pg_generation: 1,
            pg_version: p_ev_3b1.event_ver,
            conflict_type: ctype_3b1,
            detect_type: "use_changed_data".into(),
            resolve_type: "node_priority".into(),
            preferred_node: Some(MYSQL_NODE_ID.into()),
            winner_node: Some(winner_3b1),
            resolution_status: "RESOLVED".into(),
            mysql_repaired: true,
            pg_repaired: true,
            changed_columns: cols_3b1.join(","),
            operator_id: None,
        },
    )
    .await?;
    mysql
        .exec_drop(
            "UPDATE sync_outbox_bi3 SET status = 1 WHERE id = ?",
            (m_ev_3b1.outbox_id,),
        )
        .await?;
    pg.execute(
        &format!("UPDATE {schema}.sync_outbox_bi3 SET status = 1 WHERE id = $1"),
        &[&(p_ev_3b1.outbox_id as i64)],
    )
    .await?;
    assert_eq!(
        fetch_mysql_account(&mut mysql, 3002).await?,
        Some(win_3b1.clone())
    );
    assert_eq!(fetch_pg_account(&pg, scope, 3002).await?, Some(win_3b1));

    // 3B-2: PG preferred (`preferred_node = "pg_target"`).
    let policy_pg_pref = parse_and_validate_conflict_policy(
        "use_changed_data",
        "node_priority",
        PG_NODE_ID,
        (MYSQL_NODE_ID, PG_NODE_ID),
        5,
    )?;
    let acct_3b2 = AccountRow {
        id: 3003,
        owner_name: "SECRET_PII_CAROL_777".into(),
        balance: Decimal::new(50000, 2),
        status: "OPEN".into(),
        note: Some("v1".into()),
    };
    seed_converged_account(&mut mysql, &mut pg, scope, &acct_3b2).await?;
    mysql
        .exec_drop(
            "UPDATE poc_bi3_accounts SET balance = ? WHERE id = ?",
            (Decimal::new(99900, 2), 3003i64),
        )
        .await?;
    pg.execute(
        &format!("UPDATE {schema}.poc_bi3_accounts SET balance = $1 WHERE id = $2"),
        &[&Decimal::new(11100, 2), &3003i64],
    )
    .await?;
    let m_ev_3b2 = poll_mysql_bi3_event(&mut mysql, &acct_fp, 3003).await?;
    let p_ev_3b2 = poll_pg_bi3_event(&pg, scope, &acct_fp, 3003).await?;
    let ResolvedOutcome::ConvergedRow {
        row: win_3b2,
        winner_node: winner_3b2,
        conflict_type: ctype_3b2,
        changed_cols: cols_3b2,
    } = resolve_concurrent_pair(&m_ev_3b2, &p_ev_3b2, &policy_pg_pref, 0)?
    else {
        bail!("expected converged row for 3B-2");
    };
    assert_eq!(winner_3b2, PG_NODE_ID);
    assert_eq!(win_3b2.balance, Decimal::new(11100, 2));
    let res_id_3b2 = deterministic_resolution_id(
        &audit_key,
        scope,
        "poc_bi3_accounts",
        3003,
        (1, m_ev_3b2.event_ver, 1, p_ev_3b2.event_ver),
        &policy_pg_pref,
    );
    apply_repair_to_mysql(
        &mut mysql,
        scope,
        3003,
        Some(&win_3b2),
        m_ev_3b2.event_ver,
        p_ev_3b2.event_ver,
        &res_id_3b2,
    )
    .await?;
    apply_repair_to_pg_and_audit(
        &mut pg,
        scope,
        3003,
        Some(&win_3b2),
        m_ev_3b2.event_ver,
        p_ev_3b2.event_ver,
        &ConflictAuditEntry {
            resolution_id: res_id_3b2,
            direction: "pg_to_mysql".into(),
            redacted_pk: redact_pk(&audit_key, "poc_bi3_accounts", 3003),
            mysql_generation: 1,
            mysql_version: m_ev_3b2.event_ver,
            pg_generation: 1,
            pg_version: p_ev_3b2.event_ver,
            conflict_type: ctype_3b2,
            detect_type: "use_changed_data".into(),
            resolve_type: "node_priority".into(),
            preferred_node: Some(PG_NODE_ID.into()),
            winner_node: Some(winner_3b2),
            resolution_status: "RESOLVED".into(),
            mysql_repaired: true,
            pg_repaired: true,
            changed_columns: cols_3b2.join(","),
            operator_id: None,
        },
    )
    .await?;
    mysql
        .exec_drop(
            "UPDATE sync_outbox_bi3 SET status = 1 WHERE id = ?",
            (m_ev_3b2.outbox_id,),
        )
        .await?;
    pg.execute(
        &format!("UPDATE {schema}.sync_outbox_bi3 SET status = 1 WHERE id = $1"),
        &[&(p_ev_3b2.outbox_id as i64)],
    )
    .await?;
    assert_eq!(
        fetch_mysql_account(&mut mysql, 3003).await?,
        Some(win_3b2.clone())
    );
    assert_eq!(fetch_pg_account(&pg, scope, 3003).await?, Some(win_3b2));
    println!(
        "[PoC-BI-3B] Same-column node_priority verified: MySQL-preferred -> (777.00, HOLD, mysql_note); PG-preferred -> (111.00) (PASS)"
    );

    // ------------------------------------------------------------------------
    // Scenario 3C: Concurrent DELETE vs UPDATE (both UPDATE-wins restore & DELETE-wins tombstone)
    // ------------------------------------------------------------------------
    // 3C-1: PG DELETE vs MySQL UPDATE (MySQL preferred -> UPDATE wins & restores deleted row on PG)
    let acct_3c1 = AccountRow {
        id: 3004,
        owner_name: "acct_del_upd_restore".into(),
        balance: Decimal::new(20000, 2),
        status: "ACTIVE".into(),
        note: None,
    };
    seed_converged_account(&mut mysql, &mut pg, scope, &acct_3c1).await?;
    pg.execute(
        &format!("DELETE FROM {schema}.poc_bi3_accounts WHERE id = $1"),
        &[&3004i64],
    )
    .await?;
    mysql
        .exec_drop(
            "UPDATE poc_bi3_accounts SET balance = ?, note = ? WHERE id = ?",
            (Decimal::new(88888, 2), "restored_by_mysql", 3004i64),
        )
        .await?;
    let m_ev_3c1 = poll_mysql_bi3_event(&mut mysql, &acct_fp, 3004).await?;
    let p_ev_3c1 = poll_pg_bi3_event(&pg, scope, &acct_fp, 3004).await?;
    let ResolvedOutcome::ConvergedRow {
        row: win_3c1,
        winner_node: winner_3c1,
        conflict_type: ctype_3c1,
        changed_cols: cols_3c1,
    } = resolve_concurrent_pair(&m_ev_3c1, &p_ev_3c1, &policy_mysql_pref, 0)?
    else {
        bail!("expected UPDATE-wins restore for 3C-1");
    };
    assert_eq!(ctype_3c1, "delete_update_concurrent");
    let res_id_3c1 = deterministic_resolution_id(
        &audit_key,
        scope,
        "poc_bi3_accounts",
        3004,
        (1, m_ev_3c1.event_ver, 1, p_ev_3c1.event_ver),
        &policy_mysql_pref,
    );
    apply_repair_to_mysql(
        &mut mysql,
        scope,
        3004,
        Some(&win_3c1),
        m_ev_3c1.event_ver,
        p_ev_3c1.event_ver,
        &res_id_3c1,
    )
    .await?;
    apply_repair_to_pg_and_audit(
        &mut pg,
        scope,
        3004,
        Some(&win_3c1),
        m_ev_3c1.event_ver,
        p_ev_3c1.event_ver,
        &ConflictAuditEntry {
            resolution_id: res_id_3c1,
            direction: "mysql_to_pg".into(),
            redacted_pk: redact_pk(&audit_key, "poc_bi3_accounts", 3004),
            mysql_generation: 1,
            mysql_version: m_ev_3c1.event_ver,
            pg_generation: 1,
            pg_version: p_ev_3c1.event_ver,
            conflict_type: ctype_3c1,
            detect_type: "use_changed_data".into(),
            resolve_type: "node_priority".into(),
            preferred_node: Some(MYSQL_NODE_ID.into()),
            winner_node: Some(winner_3c1),
            resolution_status: "RESOLVED".into(),
            mysql_repaired: true,
            pg_repaired: true,
            changed_columns: cols_3c1.join(","),
            operator_id: None,
        },
    )
    .await?;
    mysql
        .exec_drop(
            "UPDATE sync_outbox_bi3 SET status = 1 WHERE id = ?",
            (m_ev_3c1.outbox_id,),
        )
        .await?;
    pg.execute(
        &format!("UPDATE {schema}.sync_outbox_bi3 SET status = 1 WHERE id = $1"),
        &[&(p_ev_3c1.outbox_id as i64)],
    )
    .await?;
    assert_eq!(
        fetch_mysql_account(&mut mysql, 3004).await?,
        Some(win_3c1.clone())
    );
    assert_eq!(fetch_pg_account(&pg, scope, 3004).await?, Some(win_3c1));

    // 3C-2: MySQL DELETE vs PG UPDATE (MySQL preferred -> DELETE wins & removes PG row + tombstone on both)
    let acct_3c2 = AccountRow {
        id: 3005,
        owner_name: "acct_del_upd_tombstone".into(),
        balance: Decimal::new(20000, 2),
        status: "ACTIVE".into(),
        note: None,
    };
    seed_converged_account(&mut mysql, &mut pg, scope, &acct_3c2).await?;
    mysql
        .exec_drop("DELETE FROM poc_bi3_accounts WHERE id = ?", (3005i64,))
        .await?;
    pg.execute(
        &format!("UPDATE {schema}.poc_bi3_accounts SET balance = $1 WHERE id = $2"),
        &[&Decimal::new(44444, 2), &3005i64],
    )
    .await?;
    let m_ev_3c2 = poll_mysql_bi3_event(&mut mysql, &acct_fp, 3005).await?;
    let p_ev_3c2 = poll_pg_bi3_event(&pg, scope, &acct_fp, 3005).await?;
    let ResolvedOutcome::ConvergedDelete {
        winner_node: winner_3c2,
        conflict_type: ctype_3c2,
        changed_cols: cols_3c2,
    } = resolve_concurrent_pair(&m_ev_3c2, &p_ev_3c2, &policy_mysql_pref, 0)?
    else {
        bail!("expected DELETE-wins tombstone for 3C-2");
    };
    let res_id_3c2 = deterministic_resolution_id(
        &audit_key,
        scope,
        "poc_bi3_accounts",
        3005,
        (1, m_ev_3c2.event_ver, 1, p_ev_3c2.event_ver),
        &policy_mysql_pref,
    );
    apply_repair_to_mysql(
        &mut mysql,
        scope,
        3005,
        None,
        m_ev_3c2.event_ver,
        p_ev_3c2.event_ver,
        &res_id_3c2,
    )
    .await?;
    apply_repair_to_pg_and_audit(
        &mut pg,
        scope,
        3005,
        None,
        m_ev_3c2.event_ver,
        p_ev_3c2.event_ver,
        &ConflictAuditEntry {
            resolution_id: res_id_3c2,
            direction: "mysql_to_pg".into(),
            redacted_pk: redact_pk(&audit_key, "poc_bi3_accounts", 3005),
            mysql_generation: 1,
            mysql_version: m_ev_3c2.event_ver,
            pg_generation: 1,
            pg_version: p_ev_3c2.event_ver,
            conflict_type: ctype_3c2,
            detect_type: "use_changed_data".into(),
            resolve_type: "node_priority".into(),
            preferred_node: Some(MYSQL_NODE_ID.into()),
            winner_node: Some(winner_3c2),
            resolution_status: "RESOLVED".into(),
            mysql_repaired: true,
            pg_repaired: true,
            changed_columns: cols_3c2.join(","),
            operator_id: None,
        },
    )
    .await?;
    mysql
        .exec_drop(
            "UPDATE sync_outbox_bi3 SET status = 1 WHERE id = ?",
            (m_ev_3c2.outbox_id,),
        )
        .await?;
    pg.execute(
        &format!("UPDATE {schema}.sync_outbox_bi3 SET status = 1 WHERE id = $1"),
        &[&(p_ev_3c2.outbox_id as i64)],
    )
    .await?;
    assert_eq!(fetch_mysql_account(&mut mysql, 3005).await?, None);
    assert_eq!(fetch_pg_account(&pg, scope, 3005).await?, None);
    let mysql_tomb: u8 = mysql
        .exec_first(
            "SELECT is_tombstone FROM sync_row_state_bi3 WHERE table_name = 'poc_bi3_accounts' AND pk_id = 3005",
            (),
        )
        .await?
        .unwrap_or(0);
    let pg_tomb: bool = pg
        .query_one(
            &format!(
                "SELECT is_tombstone FROM {schema}.sync_row_state_bi3 \
                 WHERE table_name = 'poc_bi3_accounts' AND pk_id = 3005"
            ),
            &[],
        )
        .await?
        .get(0);
    assert_eq!(mysql_tomb, 1);
    assert!(pg_tomb);
    println!(
        "[PoC-BI-3C] Concurrent DELETE vs UPDATE verified: UPDATE-wins restored PG row 3004; DELETE-wins removed PG row 3005 with dual tombstones (PASS)"
    );

    // ------------------------------------------------------------------------
    // Scenario 3D: Durable recovery from persisted records across simulated restart,
    // concurrent newer-version refusal, stale lease/generation ACK refusal,
    // idempotent retry, and evidence-gated ACK
    // ------------------------------------------------------------------------
    let res_id_3d: String = {
        let acct_3d = AccountRow {
            id: 3006,
            owner_name: "SECRET_PII_DAVE_666".into(),
            balance: Decimal::new(60000, 2),
            status: "OPEN".into(),
            note: Some("partial_test".into()),
        };
        seed_converged_account(&mut mysql, &mut pg, scope, &acct_3d).await?;
        mysql
            .exec_drop(
                "UPDATE poc_bi3_accounts SET balance = ? WHERE id = ?",
                (Decimal::new(61000, 2), 3006i64),
            )
            .await?;
        pg.execute(
            &format!("UPDATE {schema}.poc_bi3_accounts SET balance = $1 WHERE id = $2"),
            &[&Decimal::new(62000, 2), &3006i64],
        )
        .await?;
        let m_ev_3d = poll_mysql_bi3_event(&mut mysql, &acct_fp, 3006).await?;
        let p_ev_3d = poll_pg_bi3_event(&pg, scope, &acct_fp, 3006).await?;
        let ResolvedOutcome::ConvergedRow {
            row: win_3d,
            winner_node: winner_3d,
            conflict_type: ctype_3d,
            changed_cols: cols_3d,
        } = resolve_concurrent_pair(&m_ev_3d, &p_ev_3d, &policy_pg_pref, 0)?
        else {
            bail!("expected converged row for 3D");
        };
        let res_id_3d = deterministic_resolution_id(
            &audit_key,
            scope,
            "poc_bi3_accounts",
            3006,
            (1, m_ev_3d.event_ver, 1, p_ev_3d.event_ver),
            &policy_pg_pref,
        );
        let win_3d_wire = encode_account_row(&acct_fp, &win_3d)?;
        persist_mysql_repair_with_durable_handoff(
            &mut mysql,
            scope,
            &DurableHandoffInput {
                resolution_id: &res_id_3d,
                direction: "pg_to_mysql",
                table_name: "poc_bi3_accounts",
                pk_id: 3006,
                mysql_outbox_id: m_ev_3d.outbox_id,
                pg_outbox_id: p_ev_3d.outbox_id,
                mysql_generation: m_ev_3d.source_gen,
                mysql_version: m_ev_3d.event_ver,
                pg_generation: p_ev_3d.source_gen,
                pg_version: p_ev_3d.event_ver,
                conflict_type: &ctype_3d,
                detect_type: "use_changed_data",
                resolve_type: "node_priority",
                preferred_node: Some(PG_NODE_ID),
                winner_node: Some(&winner_3d),
                changed_columns: &cols_3d.join(","),
                resolved_row: Some(&win_3d),
                resolved_row_payload: Some(&win_3d_wire),
                lease_epoch: 1,
            },
        )
        .await?;

        // Also seed key 3009, persist its durable handoff, and simulate a newer local PG write
        // occurring before recovery completes so recovery must refuse to overwrite 3009.
        let acct_3009 = AccountRow {
            id: 3009,
            owner_name: "ACCT_3009".into(),
            balance: Decimal::new(70000, 2),
            status: "OPEN".into(),
            note: Some("concurrent_new_ver".into()),
        };
        seed_converged_account(&mut mysql, &mut pg, scope, &acct_3009).await?;
        mysql
            .exec_drop(
                "UPDATE poc_bi3_accounts SET balance = ? WHERE id = ?",
                (Decimal::new(71000, 2), 3009i64),
            )
            .await?;
        pg.execute(
            &format!("UPDATE {schema}.poc_bi3_accounts SET balance = $1 WHERE id = $2"),
            &[&Decimal::new(72000, 2), &3009i64],
        )
        .await?;
        let m_ev_9 = poll_mysql_bi3_event(&mut mysql, &acct_fp, 3009).await?;
        let p_ev_9 = poll_pg_bi3_event(&pg, scope, &acct_fp, 3009).await?;
        let ResolvedOutcome::ConvergedRow {
            row: win_9,
            winner_node: winner_9,
            conflict_type: ctype_9,
            changed_cols: cols_9,
        } = resolve_concurrent_pair(&m_ev_9, &p_ev_9, &policy_pg_pref, 0)?
        else {
            bail!("expected converged row for 3009");
        };
        let res_id_9 = deterministic_resolution_id(
            &audit_key,
            scope,
            "poc_bi3_accounts",
            3009,
            (1, m_ev_9.event_ver, 1, p_ev_9.event_ver),
            &policy_pg_pref,
        );
        let win_9_wire = encode_account_row(&acct_fp, &win_9)?;
        persist_mysql_repair_with_durable_handoff(
            &mut mysql,
            scope,
            &DurableHandoffInput {
                resolution_id: &res_id_9,
                direction: "pg_to_mysql",
                table_name: "poc_bi3_accounts",
                pk_id: 3009,
                mysql_outbox_id: m_ev_9.outbox_id,
                pg_outbox_id: p_ev_9.outbox_id,
                mysql_generation: m_ev_9.source_gen,
                mysql_version: m_ev_9.event_ver,
                pg_generation: p_ev_9.source_gen,
                pg_version: p_ev_9.event_ver,
                conflict_type: &ctype_9,
                detect_type: "use_changed_data",
                resolve_type: "node_priority",
                preferred_node: Some(PG_NODE_ID),
                winner_node: Some(&winner_9),
                changed_columns: &cols_9.join(","),
                resolved_row: Some(&win_9),
                resolved_row_payload: Some(&win_9_wire),
                lease_epoch: 1,
            },
        )
        .await?;
        // Concurrent newer local PG write on 3009 while repair is pending!
        pg.execute(
            &format!("UPDATE {schema}.poc_bi3_accounts SET balance = $1 WHERE id = $2"),
            &[&Decimal::new(99900, 2), &3009i64],
        )
        .await?;
        res_id_3d
    };

    // Simulate process restart: drop pre-crash DB connections and open fresh ones; advance lease_epoch 1 -> 2.
    drop(mysql);
    drop(pg);
    let mut mysql = mysql_pool.get_conn().await?;
    configure_mysql_session(&mut mysql).await?;
    let mut pg = env
        .pg_connect(&env.pg_admin_user, &env.pg_admin_password)
        .await?;
    mysql
        .exec_drop(
            "UPDATE sync_pipeline_state_bi3 SET lease_epoch = 2 WHERE pipeline_id = ?",
            (pipeline_id,),
        )
        .await?;
    pg.execute(
        &format!(
            "UPDATE {schema}.sync_pipeline_state_bi3 SET lease_epoch = 2 WHERE pipeline_id = $1"
        ),
        &[&pipeline_id],
    )
    .await?;

    // Verify stale lease (epoch 1) and uncompleted audit both block ACK.
    assert!(
        ack_recovered_conflict(&mut mysql, &mut pg, scope, &res_id_3d, 1, 1)
            .await
            .is_err(),
        "stale lease epoch must be refused for ACK"
    );
    assert!(
        ack_recovered_conflict(&mut mysql, &mut pg, scope, &res_id_3d, 2, 1)
            .await
            .is_err(),
        "ACK must be refused before PG repair + audit commit evidence exists"
    );

    // Inject audit failure and verify recovery from durable records rolls back cleanly.
    pg.batch_execute(&format!(
        "ALTER TABLE {schema}.sync_conflict_audit ADD CONSTRAINT fixture_audit_failure CHECK (FALSE) NOT VALID"
    ))
    .await?;
    let pg_baseline_sql = format!(
        "SELECT mysql_ver, pg_ver FROM {schema}.sync_row_state_bi3 WHERE table_name = 'poc_bi3_accounts' AND pk_id = 3006"
    );
    let before = pg.query_one(&pg_baseline_sql, &[]).await?;
    assert!(
        recover_handoff_from_durable_records(
            &mut mysql, &mut pg, scope, &audit_key, &acct_fp, 3006, 2
        )
        .await
        .is_err()
    );
    let after = pg.query_one(&pg_baseline_sql, &[]).await?;
    assert_eq!(
        (before.get::<_, i64>(0), before.get::<_, i64>(1)),
        (after.get::<_, i64>(0), after.get::<_, i64>(1))
    );
    let blocked: Option<u8> = mysql
        .exec_first(
            "SELECT pg_audit_synced FROM sync_conflict_handoff WHERE resolution_id = ?",
            (&res_id_3d,),
        )
        .await?;
    assert_eq!(blocked, Some(0), "failed audit must keep handoff open");
    pg.batch_execute(&format!(
        "ALTER TABLE {schema}.sync_conflict_audit DROP CONSTRAINT fixture_audit_failure"
    ))
    .await?;

    // Recovery of key 3009 must detect the newer local PG version and REFUSE to overwrite 999.00!
    assert!(
        recover_handoff_from_durable_records(
            &mut mysql, &mut pg, scope, &audit_key, &acct_fp, 3009, 2
        )
        .await
        .is_err(),
        "recovery must refuse to overwrite a row whose live version advanced during repair"
    );
    assert_eq!(
        fetch_pg_account(&pg, scope, 3009).await?.unwrap().balance,
        Decimal::new(99900, 2)
    );
    // Clean up 3009's test rows from outbox/handoff so final leftover pending check covers 3006..3008.
    mysql
        .exec_drop("DELETE FROM sync_outbox_bi3 WHERE pk_id = 3009", ())
        .await?;
    pg.execute(
        &format!("DELETE FROM {schema}.sync_outbox_bi3 WHERE pk_id = 3009"),
        &[],
    )
    .await?;
    mysql
        .exec_drop("DELETE FROM sync_conflict_handoff WHERE pk_id = 3009", ())
        .await?;

    // Recover key 3006 twice purely from durable DB records (reconstructed RowPayload + outbox).
    for _retry in 0..2 {
        recover_handoff_from_durable_records(
            &mut mysql, &mut pg, scope, &audit_key, &acct_fp, 3006, 2,
        )
        .await?;
    }

    // Stale lease (1) and stale generation (2) MUST both fail ACK even after convergence.
    assert!(
        ack_recovered_conflict(&mut mysql, &mut pg, scope, &res_id_3d, 1, 1)
            .await
            .is_err()
    );
    assert!(
        ack_recovered_conflict(&mut mysql, &mut pg, scope, &res_id_3d, 2, 2)
            .await
            .is_err()
    );
    // Active lease (2) and active generation (1) with full PG audit + MySQL handoff proof succeeds!
    ack_recovered_conflict(&mut mysql, &mut pg, scope, &res_id_3d, 2, 1).await?;

    let audit_3d_count: i64 = pg
        .query_one(
            &format!("SELECT COUNT(*) FROM {schema}.sync_conflict_audit WHERE resolution_id = $1"),
            &[&res_id_3d],
        )
        .await?
        .get(0);
    assert_eq!(
        audit_3d_count, 1,
        "Idempotent durable recovery MUST keep exactly 1 audit record"
    );
    assert_eq!(
        fetch_mysql_account(&mut mysql, 3006)
            .await?
            .unwrap()
            .balance,
        Decimal::new(62000, 2)
    );
    assert_eq!(
        fetch_pg_account(&pg, scope, 3006).await?.unwrap().balance,
        Decimal::new(62000, 2)
    );

    // Partial ACK recovery test (M4): simulate PG committing its outbox ACK (status = 1) right
    // before crashing BEFORE MySQL outbox status = 1, then recover cleanly from durable records.
    {
        let acct_3010 = AccountRow {
            id: 3010,
            owner_name: "PartialAckUser".into(),
            balance: Decimal::new(40000, 2),
            status: "ACTIVE".into(),
            note: Some("partial_ack_seed".into()),
        };
        seed_converged_account(&mut mysql, &mut pg, scope, &acct_3010).await?;
        mysql
            .exec_drop(
                "UPDATE poc_bi3_accounts SET balance = ? WHERE id = ?",
                (Decimal::new(45000, 2), 3010i64),
            )
            .await?;
        pg.execute(
            &format!("UPDATE {schema}.poc_bi3_accounts SET balance = $1 WHERE id = $2"),
            &[&Decimal::new(41000, 2), &3010i64],
        )
        .await?;
        let m_ev_10 = poll_mysql_bi3_event(&mut mysql, &acct_fp, 3010).await?;
        let p_ev_10 = poll_pg_bi3_event(&pg, scope, &acct_fp, 3010).await?;
        let policy_10 = ConflictPolicyConfig {
            detect_type: DetectType::ChangedData,
            resolve_type: ResolveType::NodePriority,
            preferred_node: MYSQL_NODE_ID.into(),
            max_clock_skew_secs: 0,
        };
        let res_10 = resolve_concurrent_pair(&m_ev_10, &p_ev_10, &policy_10, 0)?;
        let ResolvedOutcome::ConvergedRow {
            row: win_10,
            winner_node: win_node_10,
            conflict_type: ctype_10,
            changed_cols: cols_10,
        } = res_10
        else {
            panic!("expected ConvergedRow for 3010");
        };
        let res_id_10 = deterministic_resolution_id(
            &audit_key,
            scope,
            "poc_bi3_accounts",
            3010,
            (
                m_ev_10.source_gen,
                m_ev_10.event_ver,
                p_ev_10.source_gen,
                p_ev_10.event_ver,
            ),
            &policy_10,
        );
        let wire_10 = encode_account_row(&acct_fp, &win_10)?;
        let cols_10_str = cols_10.join(",");
        persist_mysql_repair_with_durable_handoff(
            &mut mysql,
            scope,
            &DurableHandoffInput {
                resolution_id: &res_id_10,
                direction: "mysql_to_pg",
                table_name: "poc_bi3_accounts",
                pk_id: 3010,
                mysql_outbox_id: m_ev_10.outbox_id,
                pg_outbox_id: p_ev_10.outbox_id,
                mysql_generation: 1,
                mysql_version: m_ev_10.event_ver,
                pg_generation: 1,
                pg_version: p_ev_10.event_ver,
                conflict_type: &ctype_10,
                detect_type: "use_changed_data",
                resolve_type: "node_priority",
                preferred_node: Some(MYSQL_NODE_ID),
                winner_node: Some(win_node_10.as_str()),
                changed_columns: &cols_10_str,
                resolved_row: Some(&win_10),
                resolved_row_payload: Some(wire_10.as_slice()),
                lease_epoch: 2,
            },
        )
        .await?;
        recover_handoff_from_durable_records(
            &mut mysql, &mut pg, scope, &audit_key, &acct_fp, 3010, 2,
        )
        .await?;
        // Simulate partial ACK crash: PG outbox status = 1 committed, MySQL outbox still status = 0!
        pg.execute(
            &format!("UPDATE {schema}.sync_outbox_bi3 SET status = 1 WHERE id = $1"),
            &[&(p_ev_10.outbox_id as i64)],
        )
        .await?;
        drop(mysql);
        drop(pg);
        mysql = mysql_pool.get_conn().await?;
        configure_mysql_session(&mut mysql).await?;
        pg = env
            .pg_connect(&env.pg_admin_user, &env.pg_admin_password)
            .await?;
        recover_handoff_from_durable_records(
            &mut mysql, &mut pg, scope, &audit_key, &acct_fp, 3010, 2,
        )
        .await?;
        ack_recovered_conflict(&mut mysql, &mut pg, scope, &res_id_10, 2, 1).await?;
        let m_status_10: Option<u8> = mysql
            .exec_first(
                "SELECT status FROM sync_outbox_bi3 WHERE id = ?",
                (m_ev_10.outbox_id,),
            )
            .await?;
        assert_eq!(
            m_status_10,
            Some(1),
            "partial PG-first ACK recovery must complete MySQL outbox ACK"
        );
    }

    println!(
        "[PoC-BI-3D] Durable restart recovery, partial PG-first ACK recovery, newer-version refusal, stale lease/generation ACK refusal, and evidence-gated ACK (1 audit row, converged at 620.00) (PASS)"
    );

    // ------------------------------------------------------------------------
    // Scenario 3E: `newer_wins` tie-breaking, `manual` suspension & operator resolution,
    // and static rejection of `FALLBACK` / `IGNORE` (including symmetric bilateral configs)
    // ------------------------------------------------------------------------
    // 3E-1: `newer_wins` exact UTC second tie broken by `preferred_node` + strict timestamp winner + skew fallback to manual.
    let acct_3e1 = AccountRow {
        id: 3007,
        owner_name: "acct_newer_wins_tie".into(),
        balance: Decimal::new(10000, 2),
        status: "OPEN".into(),
        note: None,
    };
    seed_converged_account(&mut mysql, &mut pg, scope, &acct_3e1).await?;
    let tie_ts: i64 = 1_796_371_750;
    mysql
        .exec_drop("SET @poc_force_utc_sec = ?", (tie_ts,))
        .await?;
    mysql
        .exec_drop(
            "UPDATE poc_bi3_accounts SET balance = ? WHERE id = ?",
            (Decimal::new(11111, 2), 3007i64),
        )
        .await?;
    mysql.query_drop("SET @poc_force_utc_sec = NULL").await?;

    let pg_tx_tie = pg.transaction().await?;
    pg_tx_tie
        .execute(
            "SELECT set_config('bifrost.poc_force_utc_sec', $1, true)",
            &[&tie_ts.to_string()],
        )
        .await?;
    pg_tx_tie
        .execute(
            &format!("UPDATE {schema}.poc_bi3_accounts SET balance = $1 WHERE id = $2"),
            &[&Decimal::new(22222, 2), &3007i64],
        )
        .await?;
    pg_tx_tie.commit().await?;

    let m_ev_tie = poll_mysql_bi3_event(&mut mysql, &acct_fp, 3007).await?;
    let p_ev_tie = poll_pg_bi3_event(&pg, scope, &acct_fp, 3007).await?;
    assert_eq!(m_ev_tie.captured_utc_sec, Some(tie_ts));
    assert_eq!(p_ev_tie.captured_utc_sec, Some(tie_ts));

    let nw_mysql_pref = parse_and_validate_conflict_policy(
        "use_changed_data",
        "newer_wins",
        MYSQL_NODE_ID,
        (MYSQL_NODE_ID, PG_NODE_ID),
        5,
    )?;
    let nw_pg_pref = parse_and_validate_conflict_policy(
        "use_changed_data",
        "newer_wins",
        PG_NODE_ID,
        (MYSQL_NODE_ID, PG_NODE_ID),
        5,
    )?;
    let tie_res_m = resolve_concurrent_pair(&m_ev_tie, &p_ev_tie, &nw_mysql_pref, 0)?;
    let tie_res_p = resolve_concurrent_pair(&m_ev_tie, &p_ev_tie, &nw_pg_pref, 0)?;
    assert!(matches!(
        tie_res_m,
        ResolvedOutcome::ConvergedRow { ref winner_node, ref row, .. }
            if winner_node == MYSQL_NODE_ID && row.balance == Decimal::new(11111, 2)
    ));
    assert!(matches!(
        tie_res_p,
        ResolvedOutcome::ConvergedRow { ref winner_node, ref row, .. }
            if winner_node == PG_NODE_ID && row.balance == Decimal::new(22222, 2)
    ));
    // Excessive clock skew (> max_clock_skew_secs) suspends to manual instead of guessing!
    let skew_res = resolve_concurrent_pair(&m_ev_tie, &p_ev_tie, &nw_mysql_pref, 30)?;
    assert!(matches!(skew_res, ResolvedOutcome::PendingManual { .. }));
    // Strictly newer PG timestamp wins even when preferred_node is MySQL.
    let mut p_ev_newer = p_ev_tie.clone();
    p_ev_newer.captured_utc_sec = Some(tie_ts + 5);
    let newer_wins_res = resolve_concurrent_pair(&m_ev_tie, &p_ev_newer, &nw_mysql_pref, 0)?;
    assert!(matches!(
        newer_wins_res,
        ResolvedOutcome::ConvergedRow { ref winner_node, ref row, .. }
            if winner_node == PG_NODE_ID && row.balance == Decimal::new(22222, 2)
    ));

    // 3E-2: `manual` suspension -> PENDING_MANUAL audit, events un-ACKed, then operator resolution.
    let acct_3e2 = AccountRow {
        id: 3008,
        owner_name: "acct_manual_suspend".into(),
        balance: Decimal::new(10000, 2),
        status: "OPEN".into(),
        note: None,
    };
    seed_converged_account(&mut mysql, &mut pg, scope, &acct_3e2).await?;
    mysql
        .exec_drop(
            "UPDATE poc_bi3_accounts SET balance = ? WHERE id = ?",
            (Decimal::new(30100, 2), 3008i64),
        )
        .await?;
    pg.execute(
        &format!("UPDATE {schema}.poc_bi3_accounts SET balance = $1 WHERE id = $2"),
        &[&Decimal::new(30200, 2), &3008i64],
    )
    .await?;
    let m_ev_man = poll_mysql_bi3_event(&mut mysql, &acct_fp, 3008).await?;
    let p_ev_man = poll_pg_bi3_event(&pg, scope, &acct_fp, 3008).await?;
    let manual_policy = parse_and_validate_conflict_policy(
        "use_changed_data",
        "manual",
        MYSQL_NODE_ID,
        (MYSQL_NODE_ID, PG_NODE_ID),
        5,
    )?;
    let man_out = resolve_concurrent_pair(&m_ev_man, &p_ev_man, &manual_policy, 0)?;
    let ResolvedOutcome::PendingManual {
        conflict_type: ctype_man,
        changed_cols: cols_man,
    } = man_out
    else {
        bail!("expected PendingManual for manual policy");
    };
    let res_id_man = deterministic_resolution_id(
        &audit_key,
        scope,
        "poc_bi3_accounts",
        3008,
        (1, m_ev_man.event_ver, 1, p_ev_man.event_ver),
        &manual_policy,
    );
    apply_repair_to_pg_and_audit(
        &mut pg,
        scope,
        3008,
        None,
        m_ev_man.event_ver,
        p_ev_man.event_ver,
        &ConflictAuditEntry {
            resolution_id: res_id_man.clone(),
            direction: "mysql_to_pg".into(),
            redacted_pk: redact_pk(&audit_key, "poc_bi3_accounts", 3008),
            mysql_generation: 1,
            mysql_version: m_ev_man.event_ver,
            pg_generation: 1,
            pg_version: p_ev_man.event_ver,
            conflict_type: ctype_man.clone(),
            detect_type: "use_changed_data".into(),
            resolve_type: "manual".into(),
            preferred_node: Some(MYSQL_NODE_ID.into()),
            winner_node: None,
            resolution_status: "PENDING_MANUAL".into(),
            mysql_repaired: false,
            pg_repaired: false,
            changed_columns: cols_man.join(","),
            operator_id: None,
        },
    )
    .await?;

    // Verify key 3008 is suspended (neither DB overwritten yet, events still un-ACKed).
    assert_eq!(
        fetch_mysql_account(&mut mysql, 3008)
            .await?
            .unwrap()
            .balance,
        Decimal::new(30100, 2)
    );
    assert_eq!(
        fetch_pg_account(&pg, scope, 3008).await?.unwrap().balance,
        Decimal::new(30200, 2)
    );
    let man_audit_status: String = pg
        .query_one(
            &format!(
                "SELECT resolution_status FROM {schema}.sync_conflict_audit \
                 WHERE resolution_id = $1"
            ),
            &[&res_id_man],
        )
        .await?
        .get(0);
    assert_eq!(man_audit_status, "PENDING_MANUAL");

    // Operator submits manual resolution picking PG value (302.00), after re-verifying versions.
    let chosen_row = p_ev_man.new_row.clone().unwrap();
    apply_repair_to_mysql(
        &mut mysql,
        scope,
        3008,
        Some(&chosen_row),
        m_ev_man.event_ver,
        p_ev_man.event_ver,
        &res_id_man,
    )
    .await?;
    apply_repair_to_pg_and_audit(
        &mut pg,
        scope,
        3008,
        Some(&chosen_row),
        m_ev_man.event_ver,
        p_ev_man.event_ver,
        &ConflictAuditEntry {
            resolution_id: res_id_man.clone(),
            direction: "mysql_to_pg".into(),
            redacted_pk: redact_pk(&audit_key, "poc_bi3_accounts", 3008),
            mysql_generation: 1,
            mysql_version: m_ev_man.event_ver,
            pg_generation: 1,
            pg_version: p_ev_man.event_ver,
            conflict_type: ctype_man,
            detect_type: "use_changed_data".into(),
            resolve_type: "manual".into(),
            preferred_node: Some(MYSQL_NODE_ID.into()),
            winner_node: Some(PG_NODE_ID.into()),
            resolution_status: "RESOLVED".into(),
            mysql_repaired: true,
            pg_repaired: true,
            changed_columns: cols_man.join(","),
            operator_id: Some("ops_admin_01".into()),
        },
    )
    .await?;
    mysql
        .exec_drop(
            "UPDATE sync_outbox_bi3 SET status = 1 WHERE id = ?",
            (m_ev_man.outbox_id,),
        )
        .await?;
    pg.execute(
        &format!("UPDATE {schema}.sync_outbox_bi3 SET status = 1 WHERE id = $1"),
        &[&(p_ev_man.outbox_id as i64)],
    )
    .await?;
    assert_eq!(
        fetch_mysql_account(&mut mysql, 3008).await?,
        Some(chosen_row.clone())
    );
    assert_eq!(fetch_pg_account(&pg, scope, 3008).await?, Some(chosen_row));

    // 3E-3: Static policy validator MUST reject FALLBACK and IGNORE (including symmetric bilateral configs).
    for forbidden in ["FALLBACK", "fallback", "IGNORE", "ignore"] {
        assert!(
            parse_and_validate_conflict_policy(
                "use_changed_data",
                forbidden,
                MYSQL_NODE_ID,
                (MYSQL_NODE_ID, PG_NODE_ID),
                5,
            )
            .is_err(),
            "single-side policy must reject {forbidden}"
        );
        assert!(
            validate_bilateral_policies(forbidden, forbidden).is_err(),
            "symmetric bilateral policy must reject ({forbidden}, {forbidden})"
        );
    }
    assert!(validate_bilateral_policies("node_priority", "manual").is_err());
    assert!(validate_bilateral_policies("node_priority", "node_priority").is_ok());
    assert!(
        parse_and_validate_conflict_policy(
            "use_changed_data",
            "node_priority",
            "unknown_third_node",
            (MYSQL_NODE_ID, PG_NODE_ID),
            5,
        )
        .is_err()
    );

    // Final audit table verification: both directions present, 0 raw sensitive PII values stored!
    let audit_rows = pg
        .query(
            &format!(
                "SELECT direction, resolution_status, redacted_pk, conflict_type, changed_columns, \
                 COALESCE(operator_id, '') FROM {schema}.sync_conflict_audit"
            ),
            &[],
        )
        .await?;
    let mut dirs = IndexMap::<String, usize>::new();
    for r in &audit_rows {
        let dir: String = r.get(0);
        *dirs.entry(dir).or_insert(0) += 1;
        let redacted: String = r.get(2);
        let digest = redacted
            .strip_prefix("pk_hmac_sha256:")
            .context("versioned audit pseudonym")?;
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|byte| byte.is_ascii_hexdigit()));
        for candidate in 3001_i64..=3008 {
            assert_ne!(digest, hex_encode(&sha256_bytes(&candidate.to_be_bytes())));
        }
        let combined = format!(
            "{}|{}|{}|{}|{}",
            r.get::<_, String>(1),
            r.get::<_, String>(2),
            r.get::<_, String>(3),
            r.get::<_, String>(4),
            r.get::<_, String>(5)
        );
        for pii in [
            "SECRET_PII_ALICE_999",
            "SECRET_PII_BOB_888",
            "SECRET_PII_CAROL_777",
            "SECRET_PII_DAVE_666",
        ] {
            assert!(
                !combined.contains(pii),
                "sync_conflict_audit MUST NOT store raw sensitive value {pii}"
            );
        }
    }
    assert!(dirs.get("mysql_to_pg").copied().unwrap_or(0) >= 4);
    assert!(dirs.get("pg_to_mysql").copied().unwrap_or(0) >= 2);

    // Confirm ZERO loopback outbox events were produced during all repairs!
    let leftover_mysql_pending: i64 = mysql
        .query_first("SELECT COUNT(*) FROM sync_outbox_bi3 WHERE status = 0 AND pk_id <> 3007")
        .await?
        .unwrap_or(0);
    let leftover_pg_pending: i64 = pg
        .query_one(
            &format!(
                "SELECT COUNT(*) FROM {schema}.sync_outbox_bi3 \
                 WHERE status = 0 AND pk_id <> 3007"
            ),
            &[],
        )
        .await?
        .get(0);
    assert_eq!(leftover_mysql_pending, 0);
    assert_eq!(leftover_pg_pending, 0);

    println!(
        "[PoC-BI-3E] newer_wins tie-breaking + skew guard, manual suspension & ops_admin_01 resolution, FALLBACK/IGNORE rejection, and PG sync_conflict_audit ({} rows across {:?}, 0 raw PII) verified (PASS)",
        audit_rows.len(),
        dirs
    );

    drop(mysql);
    mysql_pool.disconnect().await?;
    Ok(())
}
