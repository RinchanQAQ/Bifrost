//! MySQL 5.5 Outbox ACK, retry scheduling, and retention purge manager
//! (`SPEC.md` Sections 3.3, 7.1, 7.5, 8.1, 14; `PLAN.md` Milestone 2.6).
//!
//! Responsibilities:
//! - Transition `sync_outbox` rows across `PENDING(0)`, `ACKED(1)`, `DEAD_LETTER(2)`,
//!   and `PAUSED(3)` strictly under an active lease and verified `source_generation`.
//! - Enforce terminal `ACKED` semantics: retries, dead-lettering, and pausing never
//!   resurrect already-acknowledged rows.
//! - Monotonically advance the singleton `sync_outbox_meta` row (`id = 1`) via
//!   `GREATEST(high_water_mark, ?)` (`WHERE id = 1 AND source_generation = ?`) inside
//!   the ACK transaction.
//! - Protect MySQL 5.5 `AUTO_INCREMENT` across restarts by excluding the maximum
//!   `sync_outbox.id` sentinel row during both purge candidate selection and deletion
//!   (`GAP-01`).
//! - Delete only exact target-confirmed cleaned event IDs after re-checking ACK status,
//!   retention window, and sentinel protection in SQL (`GAP-04`).

use std::collections::{BTreeSet, HashSet};
use std::fmt;
use std::sync::Arc;

use tracing::{debug, warn};

use super::{is_valid_node_id, lock_name, validate_node_id, validate_outbox_meta_binding};
use async_trait::async_trait;
use mysql_async::prelude::Queryable;
use mysql_async::{Conn as MySqlConn, Params as MySqlParams, Row as MySqlRow, Value as MySqlValue};
use tokio::sync::Mutex;

use crate::connectors::postgres::MySqlEndpointIdentity;
use crate::core::errors::{SyncError, SyncResult, TransactionKind};
use crate::core::models::{
    AckedEvents, ApplyContext, CleanedEvents, CommittedEvents, EventIdentity, EventScope,
    SourceGeneration, TargetCleanupBinding,
};

/// Default source outbox table name (`SPEC.md` §7.1).
pub const DEFAULT_OUTBOX_TABLE: &str = "sync_outbox";

/// Default source outbox singleton metadata table name (`SPEC.md` §7.1.1).
pub const DEFAULT_OUTBOX_META_TABLE: &str = "sync_outbox_meta";

/// Singleton primary key in `sync_outbox_meta` (`WHERE id = 1`).
pub const OUTBOX_META_SINGLETON_ID: u8 = 1;

/// Default maximum UTF-8 byte length persisted into `sync_outbox.last_error`.
pub const DEFAULT_MAX_ERROR_BYTES: usize = 1024;

/// Default maximum number of event IDs bound into a single parameterized `IN (?, ...)` clause.
pub const DEFAULT_MAX_IN_BATCH_SIZE: usize = 500;

/// Upper bound on retry delay (365 days) to keep MySQL 5.5 `DATE_ADD(NOW(), INTERVAL ? SECOND)`
/// safely inside the `DATETIME` range (`1000-01-01` .. `9999-12-31`).
pub const MAX_RETRY_DELAY_SECS: u64 = 365 * 24 * 60 * 60;

/// Upper bound on retention period (100 years) to keep MySQL 5.5 `DATE_SUB(NOW(), INTERVAL ? DAY)`
/// safely inside the `DATETIME` range.
pub const MAX_RETENTION_DAYS: u32 = 36_500;

/// Placeholder used to replace sensitive credentials in persisted error text (`SPEC.md` §13).
pub const REDACTED_TOKEN: &str = "[REDACTED]";

const TRUNCATED_SUFFIX: &str = "...[truncated]";

/// Outbox row status codes defined in `SPEC.md` Section 3.3.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutboxStatus {
    /// Waiting to be consumed or retried.
    Pending = 0,
    /// Target transaction committed and confirmed (terminal state).
    Acked = 1,
    /// Exhausted retries or hit a non-retryable data error.
    DeadLetter = 2,
    /// Waiting for manual operator intervention.
    Paused = 3,
}

impl OutboxStatus {
    /// Returns the numeric `TINYINT UNSIGNED` value stored in `sync_outbox.status`.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the canonical status label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "PENDING",
            Self::Acked => "ACKED",
            Self::DeadLetter => "DEAD_LETTER",
            Self::Paused => "PAUSED",
        }
    }

    /// Returns `true` when this status is terminal (`ACKED`) and must never be
    /// transitioned back to `PENDING`, `DEAD_LETTER`, or `PAUSED` (`SPEC.md` §3.3).
    pub const fn is_terminal(self) -> bool {
        matches!(self, Self::Acked)
    }

    /// Reports whether the normal runtime acker may transition from `self` to `target`.
    ///
    /// `PENDING` may transition to any runtime state (`PENDING` retry, `ACKED`,
    /// `DEAD_LETTER`, or `PAUSED`). `ACKED` is strictly terminal and only permits
    /// idempotent re-acknowledgement.
    pub const fn can_transition_to(self, target: Self) -> bool {
        match self {
            Self::Pending => true,
            Self::Acked => matches!(target, Self::Acked),
            Self::DeadLetter => matches!(target, Self::DeadLetter),
            Self::Paused => matches!(target, Self::Paused),
        }
    }
}

impl fmt::Display for OutboxStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl TryFrom<u8> for OutboxStatus {
    type Error = SyncError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Pending),
            1 => Ok(Self::Acked),
            2 => Ok(Self::DeadLetter),
            3 => Ok(Self::Paused),
            other => Err(SyncError::DataConversionError(format!(
                "unknown sync_outbox status code: {other}"
            ))),
        }
    }
}

/// Singleton source-side outbox control row persisted in `sync_outbox_meta` (`WHERE id = 1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxMetaRow {
    pub pipeline_id: String,
    pub source_node_id: String,
    pub target_node_id: String,
    pub source_generation: SourceGeneration,
    pub high_water_mark: u64,
}

/// Summary returned by [`MySql55Acker::ack_events`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AckReport {
    /// Total exact event IDs submitted in the committed receipt.
    pub requested: usize,
    /// Number of rows that actually transitioned from `PENDING` to `ACKED`.
    pub newly_acked: u64,
    /// Persisted `sync_outbox_meta.high_water_mark` after this ACK commit.
    pub high_water_mark: u64,
}

/// Outcome of a guarded single-event status or retry mutation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransitionOutcome {
    /// Row was `PENDING` and was updated as requested.
    Updated,
    /// Row was already in the requested target status; no mutation was needed.
    AlreadyInTargetStatus(OutboxStatus),
    /// Row was already `ACKED`; terminal state was preserved without resurrection.
    SkippedAlreadyAcked,
    /// Row was in another non-`PENDING` status and was left unchanged.
    SkippedNonPending(OutboxStatus),
    /// No row matched the supplied event ID.
    NotFound,
}

impl TransitionOutcome {
    /// Returns `true` if the `PENDING` row was actually updated.
    pub const fn was_updated(self) -> bool {
        matches!(self, Self::Updated)
    }
}

/// Bound SQL parameter value preserving lossless `u64` (`BIGINT UNSIGNED`) semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlParam {
    U64(u64),
    U32(u32),
    U8(u8),
    Str(String),
}

impl From<SqlParam> for MySqlValue {
    fn from(param: SqlParam) -> Self {
        match param {
            SqlParam::U64(v) => Self::UInt(v),
            SqlParam::U32(v) => Self::UInt(u64::from(v)),
            SqlParam::U8(v) => Self::UInt(u64::from(v)),
            SqlParam::Str(s) => Self::Bytes(s.into_bytes()),
        }
    }
}

/// Outcome of auditing `sync_outbox.origin_node_id` rows inside an active acker transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OutboxRowIdentityAudit {
    pub has_origin_column: bool,
    pub matched_rows: u64,
    pub one_way_rows: u64,
    pub ackable_rows: usize,
    pub pending_rows: u64,
    pub mismatched_route_rows: u64,
    pub invalid_origin_rows: u64,
    pub mismatched_origin_rows: u64,
}

impl OutboxRowIdentityAudit {
    fn record_status(&mut self, status: u8) {
        if status == OutboxStatus::Pending.as_u8() {
            self.pending_rows += 1;
            self.ackable_rows += 1;
        } else if status == OutboxStatus::Acked.as_u8() {
            self.ackable_rows += 1;
        }
    }
}

/// Low-level MySQL session abstraction used by [`MySql55Acker`].
///
/// Implemented for [`mysql_async::Conn`] for production execution on the dedicated
/// lease connection (`SPEC.md` §7.5), and mockable in unit tests without requiring
/// a live database server.
#[async_trait]
pub trait OutboxSession: Send {
    async fn begin_tx(&mut self) -> SyncResult<()>;
    async fn commit_tx(&mut self) -> SyncResult<()>;
    async fn rollback_tx(&mut self) -> SyncResult<()>;

    /// Verifies `SELECT IS_USED_LOCK(?) = CONNECTION_ID()` on the dedicated lease connection.
    async fn verify_named_lock(&mut self, lock_name: &str) -> SyncResult<bool>;

    /// Executes a parameterized DML statement and returns MySQL `affected_rows`.
    async fn exec_dml(&mut self, sql: &str, params: Vec<SqlParam>) -> SyncResult<u64>;

    /// Locks and reads the singleton `sync_outbox_meta` control row (`WHERE id = 1`).
    async fn query_meta(
        &mut self,
        sql: &str,
        params: Vec<SqlParam>,
    ) -> SyncResult<Option<OutboxMetaRow>>;

    /// Queries a single `BIGINT UNSIGNED` column as lossless `Vec<u64>`.
    async fn query_u64_column(&mut self, sql: &str, params: Vec<SqlParam>) -> SyncResult<Vec<u64>>;

    /// Queries an optional `TINYINT UNSIGNED` column (used to inspect existing status).
    async fn query_opt_u8(&mut self, sql: &str, params: Vec<SqlParam>) -> SyncResult<Option<u8>>;

    /// Queries an optional `BIGINT UNSIGNED` scalar (e.g. `SELECT MAX(id) FROM sync_outbox`).
    async fn query_opt_u64(&mut self, sql: &str, params: Vec<SqlParam>) -> SyncResult<Option<u64>>;

    /// Reads the live connection and managed schema bound to cleanup candidates.
    async fn inspect_cleanup_source(
        &mut self,
        _schema: Option<&str>,
        _source_node_id: &str,
    ) -> SyncResult<TargetCleanupBinding> {
        Err(SyncError::LeaseLost(
            "session cannot prove MySQL cleanup identity".into(),
        ))
    }

    /// Inspects whether `origin_node_id` exists on `outbox_table` and, when present and `ids` is
    /// non-empty, locks matching rows (`FOR UPDATE`) and classifies each row's `origin_node_id`
    /// against `expected_source_node_id` using strict SPEC §4.2 #3 validation.
    #[allow(clippy::too_many_arguments)]
    async fn audit_outbox_identities(
        &mut self,
        schema: Option<&str>,
        outbox_table: &str,
        qualified_outbox_table: &str,
        ids: &[u64],
        scope: &EventScope,
        expected_peer: Option<&str>,
        one_way_tables: &BTreeSet<String>,
    ) -> SyncResult<OutboxRowIdentityAudit>;
}

#[async_trait]
impl OutboxSession for MySqlConn {
    async fn begin_tx(&mut self) -> SyncResult<()> {
        self.query_drop("START TRANSACTION")
            .await
            .map_err(|e| map_mysql_error("start transaction", e))
    }

    async fn commit_tx(&mut self) -> SyncResult<()> {
        self.query_drop("COMMIT")
            .await
            .map_err(|e| map_mysql_error("commit transaction", e))
    }

    async fn rollback_tx(&mut self) -> SyncResult<()> {
        self.query_drop("ROLLBACK")
            .await
            .map_err(|e| map_mysql_error("rollback transaction", e))
    }

    async fn verify_named_lock(&mut self, lock_name: &str) -> SyncResult<bool> {
        let held: Option<Option<u8>> = self
            .exec_first(
                "SELECT IF(IS_USED_LOCK(?) = CONNECTION_ID(), 1, 0)",
                (lock_name,),
            )
            .await
            .map_err(|e| map_mysql_error("verify named lock", e))?;
        Ok(matches!(held, Some(Some(1))))
    }

    async fn exec_dml(&mut self, sql: &str, params: Vec<SqlParam>) -> SyncResult<u64> {
        let values: Vec<MySqlValue> = params.into_iter().map(MySqlValue::from).collect();
        self.exec_drop(sql, MySqlParams::Positional(values))
            .await
            .map_err(|e| map_mysql_error("execute outbox DML", e))?;
        Ok(self.affected_rows())
    }

    async fn query_meta(
        &mut self,
        sql: &str,
        params: Vec<SqlParam>,
    ) -> SyncResult<Option<OutboxMetaRow>> {
        let values: Vec<MySqlValue> = params.into_iter().map(MySqlValue::from).collect();
        let row: Option<MySqlRow> = self
            .exec_first(sql, MySqlParams::Positional(values))
            .await
            .map_err(|e| map_mysql_error("query sync_outbox_meta", e))?;

        let Some(mut row) = row else {
            return Ok(None);
        };

        let pipeline_id: String = row.take("pipeline_id").ok_or_else(|| {
            SyncError::SchemaMismatch("sync_outbox_meta missing pipeline_id column".into())
        })?;
        let source_node_id: String = row.take("source_node_id").ok_or_else(|| {
            SyncError::SchemaMismatch("sync_outbox_meta missing source_node_id column".into())
        })?;
        let target_node_id: String = row.take("target_node_id").ok_or_else(|| {
            SyncError::SchemaMismatch("sync_outbox_meta missing target_node_id column".into())
        })?;
        let source_generation: u64 = row.take("source_generation").ok_or_else(|| {
            SyncError::SchemaMismatch("sync_outbox_meta missing source_generation column".into())
        })?;
        let high_water_mark: u64 = row.take("high_water_mark").ok_or_else(|| {
            SyncError::SchemaMismatch("sync_outbox_meta missing high_water_mark column".into())
        })?;

        Ok(Some(OutboxMetaRow {
            pipeline_id,
            source_node_id,
            target_node_id,
            source_generation,
            high_water_mark,
        }))
    }

    async fn query_u64_column(&mut self, sql: &str, params: Vec<SqlParam>) -> SyncResult<Vec<u64>> {
        let values: Vec<MySqlValue> = params.into_iter().map(MySqlValue::from).collect();
        let rows: Vec<MySqlRow> = self
            .exec(sql, MySqlParams::Positional(values))
            .await
            .map_err(|e| map_mysql_error("query u64 column", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for mut row in rows {
            let id: u64 = row.take(0).ok_or_else(|| {
                SyncError::DataConversionError("expected BIGINT UNSIGNED column in row".into())
            })?;
            out.push(id);
        }
        Ok(out)
    }

    async fn query_opt_u8(&mut self, sql: &str, params: Vec<SqlParam>) -> SyncResult<Option<u8>> {
        let values: Vec<MySqlValue> = params.into_iter().map(MySqlValue::from).collect();
        let row: Option<MySqlRow> = self
            .exec_first(sql, MySqlParams::Positional(values))
            .await
            .map_err(|e| map_mysql_error("query u8 column", e))?;

        let Some(mut row) = row else {
            return Ok(None);
        };
        let value: u8 = row.take(0).ok_or_else(|| {
            SyncError::DataConversionError("expected TINYINT UNSIGNED status column in row".into())
        })?;
        Ok(Some(value))
    }

    async fn query_opt_u64(&mut self, sql: &str, params: Vec<SqlParam>) -> SyncResult<Option<u64>> {
        let values: Vec<MySqlValue> = params.into_iter().map(MySqlValue::from).collect();
        let row: Option<MySqlRow> = self
            .exec_first(sql, MySqlParams::Positional(values))
            .await
            .map_err(|e| map_mysql_error("query optional u64 scalar", e))?;

        let Some(mut row) = row else {
            return Ok(None);
        };
        let value: Option<u64> = row.take(0).ok_or_else(|| {
            SyncError::DataConversionError("expected nullable BIGINT UNSIGNED column in row".into())
        })?;
        Ok(value)
    }

    async fn inspect_cleanup_source(
        &mut self,
        schema: Option<&str>,
        source_node_id: &str,
    ) -> SyncResult<TargetCleanupBinding> {
        let (database, server_id): (Option<String>, u64) = self
            .query_first("SELECT DATABASE(), CAST(@@GLOBAL.server_id AS UNSIGNED)")
            .await
            .map_err(|e| map_mysql_error("inspect MySQL cleanup source", e))?
            .ok_or_else(|| SyncError::LeaseLost("missing MySQL cleanup source identity".into()))?;
        let database = database.ok_or_else(|| {
            SyncError::LeaseLost("MySQL cleanup source has no default database".into())
        })?;
        MySqlEndpointIdentity::from_live_tx(
            server_id,
            self.opts().ip_or_hostname().to_owned(),
            self.opts().tcp_port(),
            database.clone(),
            schema.unwrap_or(&database).to_owned(),
            source_node_id.to_owned(),
        )?
        .cleanup_binding()
    }

    async fn audit_outbox_identities(
        &mut self,
        schema: Option<&str>,
        outbox_table: &str,
        qualified_outbox_table: &str,
        ids: &[u64],
        scope: &EventScope,
        expected_peer: Option<&str>,
        one_way_tables: &BTreeSet<String>,
    ) -> SyncResult<OutboxRowIdentityAudit> {
        // Resolve the Outbox exactly as the server does: identifier case rules come from
        // lower_case_table_names; anything else, or an unresolvable table, fails closed.
        let session: Option<(u64, Option<String>)> = self
            .query_first("SELECT @@lower_case_table_names, DATABASE()")
            .await
            .map_err(|e| map_mysql_error("read lower_case_table_names", e))?;
        let Some((lower_case_table_names, current_schema)) = session else {
            return Err(SyncError::SchemaMismatch(
                "MySQL did not report lower_case_table_names".into(),
            ));
        };
        let Some(schema) = schema.map(str::to_owned).or(current_schema) else {
            return Err(SyncError::ConfigurationError(
                "cannot resolve the Outbox schema to audit outbox identities".into(),
            ));
        };
        // Hold a metadata lock before inspecting the transactional engine and route columns.
        self.query_drop(format!("SELECT id FROM {qualified_outbox_table} LIMIT 0"))
            .await
            .map_err(|e| map_mysql_error("lock outbox metadata", e))?;
        let candidates: Vec<(String, String, Option<String>, String)> = self
            .exec(
                "SELECT TABLE_SCHEMA, TABLE_NAME, ENGINE, TABLE_TYPE FROM INFORMATION_SCHEMA.TABLES \
                 WHERE LOWER(TABLE_SCHEMA) = LOWER(?) AND LOWER(TABLE_NAME) = LOWER(?)",
                (&schema, outbox_table),
            )
            .await
            .map_err(|e| map_mysql_error("resolve Outbox table", e))?;
        let mut resolved = Vec::new();
        for (stored_schema, stored_table, engine, table_type) in candidates {
            if mysql_identifier_eq(&stored_schema, &schema, lower_case_table_names)?
                && mysql_identifier_eq(&stored_table, outbox_table, lower_case_table_names)?
            {
                if !engine
                    .as_deref()
                    .is_some_and(|name| name.eq_ignore_ascii_case("InnoDB"))
                    || table_type != "BASE TABLE"
                {
                    return Err(SyncError::SchemaMismatch(
                        "MySQL outbox audit requires an InnoDB base table".into(),
                    ));
                }
                resolved.push((stored_schema, stored_table));
            }
        }
        let [(stored_schema, stored_table)] = resolved.as_slice() else {
            return Err(SyncError::SchemaMismatch(format!(
                "cannot resolve Outbox `{schema}`.`{outbox_table}` unambiguously under lower_case_table_names={lower_case_table_names} ({} match(es))",
                resolved.len()
            )));
        };
        let has_origin: Option<u64> = self
            .exec_first(
                "SELECT COUNT(*) FROM INFORMATION_SCHEMA.COLUMNS \
                 WHERE BINARY TABLE_SCHEMA = BINARY ? AND BINARY TABLE_NAME = BINARY ? \
                 AND LOWER(COLUMN_NAME) = 'origin_node_id'",
                (stored_schema, stored_table),
            )
            .await
            .map_err(|e| map_mysql_error("inspect outbox origin column", e))?;
        let has_origin_column = has_origin.unwrap_or(0) > 0;
        let mut audit = OutboxRowIdentityAudit {
            has_origin_column,
            ..Default::default()
        };
        if has_origin_column != expected_peer.is_some() {
            return Err(SyncError::SchemaMismatch(
                "MySQL outbox route columns disagree with the configured source capture".into(),
            ));
        }
        if ids.is_empty() {
            return Ok(audit);
        }
        let route_columns = if has_origin_column {
            ", `table_name`, `origin_node_id`, `peer_node_id`, `capture_generation`, \
             (`old_row_payload` IS NOT NULL OR `new_row_payload` IS NOT NULL \
              OR `old_base_version` IS NOT NULL OR `new_base_version` IS NOT NULL \
              OR `old_peer_baseline` IS NOT NULL OR `new_peer_baseline` IS NOT NULL \
              OR `old_peer_row_payload` IS NOT NULL OR `new_peer_row_payload` IS NOT NULL)"
        } else {
            ""
        };
        let placeholders = build_placeholders(ids.len());
        let rows: Vec<MySqlRow> = self
            .exec(
                format!(
                    "SELECT `status`{route_columns} FROM {qualified_outbox_table} \
                     WHERE `id` IN ({placeholders}) FOR UPDATE"
                ),
                MySqlParams::Positional(ids.iter().copied().map(MySqlValue::from).collect()),
            )
            .await
            .map_err(|e| map_mysql_error("audit outbox row identities", e))?;
        for mut row in rows {
            let status = row
                .take_opt::<u8, _>(0)
                .and_then(Result::ok)
                .ok_or_else(|| {
                    SyncError::DataConversionError(
                        "invalid status column in MySQL outbox audit".into(),
                    )
                })?;
            audit.record_status(status);
            let Some(expected_peer) = expected_peer else {
                continue;
            };
            let table_name = row.take_opt::<String, _>(1).and_then(Result::ok).ok_or_else(|| {
                SyncError::DataConversionError("invalid table_name in MySQL outbox audit".into())
            })?;
            let origin_opt: Option<String> = match row.take_opt::<Option<String>, _>(2) {
                Some(Ok(v)) => v,
                Some(Err(_)) => {
                    audit.invalid_origin_rows += 1;
                    continue;
                }
                None => {
                    return Err(SyncError::SchemaMismatch(
                        "outbox identity audit missing origin_node_id column".into(),
                    ));
                }
            };
            let peer = row.take_opt::<String, _>(3).and_then(Result::ok);
            let generation = row.take_opt::<u64, _>(4).and_then(Result::ok);
            let has_bidi_payload = row.take_opt::<u8, _>(5).and_then(Result::ok).unwrap_or(0) != 0;

            if !one_way_tables.is_empty()
                && one_way_tables.contains(&table_name)
                && !has_bidi_payload
            {
                let unattributed = origin_opt.as_deref() == Some("")
                    && peer.as_deref() == Some("")
                    && generation == Some(0);
                let attributed = origin_opt.as_deref() == Some(scope.source_node_id.as_str())
                    && peer.as_deref() == Some(expected_peer)
                    && generation == Some(scope.source_generation);
                if unattributed || attributed {
                    audit.one_way_rows += 1;
                } else {
                    audit.mismatched_route_rows += 1;
                }
                continue;
            }

            if peer.as_deref() != Some(expected_peer) || generation != Some(scope.source_generation)
            {
                audit.mismatched_route_rows += 1;
            }
            match origin_opt {
                Some(origin) if is_valid_node_id(&origin) => {
                    if origin == scope.source_node_id {
                        audit.matched_rows += 1;
                    } else {
                        audit.mismatched_origin_rows += 1;
                    }
                }
                _ => {
                    audit.invalid_origin_rows += 1;
                }
            }
        }
        Ok(audit)
    }
}

/// Compares a stored identifier with a configured one under the server's
/// `lower_case_table_names` rule: 0 is case-sensitive; 1 (stored lowercase) and 2 (stored as
/// given, compared lowercase) are case-insensitive. Any other value cannot be interpreted.
pub(crate) fn mysql_identifier_eq(
    stored: &str,
    configured: &str,
    lower_case_table_names: u64,
) -> SyncResult<bool> {
    match lower_case_table_names {
        0 => Ok(stored == configured),
        1 | 2 => Ok(stored.to_lowercase() == configured.to_lowercase()),
        other => Err(SyncError::SchemaMismatch(format!(
            "unsupported lower_case_table_names={other}; cannot compare identifiers"
        ))),
    }
}

/// Configuration for [`MySql55Acker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckerConfig {
    /// Active lease context (`pipeline_id`, `source_node_id`, `source_generation`, `lease_epoch`).
    pub active_context: ApplyContext,
    /// Optional schema name qualifying `sync_outbox` and `sync_outbox_meta`.
    pub schema_name: Option<String>,
    /// Name of the outbox table (default: `sync_outbox`).
    pub outbox_table: String,
    /// Name of the singleton source metadata table (default: `sync_outbox_meta`).
    pub meta_table: String,
    /// Optional MySQL `GET_LOCK` name verified via `IS_USED_LOCK(?) = CONNECTION_ID()`
    /// before executing mutations (`SPEC.md` §7.5).
    pub lock_name: Option<String>,
    /// Maximum UTF-8 bytes stored in `sync_outbox.last_error`.
    pub max_error_bytes: usize,
    /// Maximum IDs per `IN (?, ...)` statement when chunking large batches.
    pub max_in_batch_size: usize,
    /// Verified live target endpoint binding required by GAP-04 `purge_acked`.
    pub target_cleanup_binding: Option<TargetCleanupBinding>,
    /// Directed link `target_node_id` bound to `sync_outbox_meta.target_node_id` (N-1).
    pub target_node_id: Option<String>,
    expected_peer_node_id: Option<String>,
    /// Physical source table names routed as `OneWay` in a mixed Outbox (T-2).
    one_way_tables: BTreeSet<String>,
}

impl AckerConfig {
    /// Creates a validated configuration for the supplied active lease context.
    pub fn new(active_context: ApplyContext) -> SyncResult<Self> {
        let config = Self {
            active_context,
            schema_name: None,
            outbox_table: DEFAULT_OUTBOX_TABLE.to_owned(),
            meta_table: DEFAULT_OUTBOX_META_TABLE.to_owned(),
            lock_name: None,
            max_error_bytes: DEFAULT_MAX_ERROR_BYTES,
            max_in_batch_size: DEFAULT_MAX_IN_BATCH_SIZE,
            target_cleanup_binding: None,
            target_node_id: None,
            expected_peer_node_id: None,
            one_way_tables: BTreeSet::new(),
        };
        config.validate()?;
        Ok(config)
    }

    /// Sets the schema qualifying system tables.
    pub fn with_schema(mut self, schema_name: impl Into<String>) -> Self {
        self.schema_name = Some(schema_name.into());
        self
    }

    /// Sets the MySQL named lock verified before source mutations.
    pub fn with_lock_name(mut self, lock_name: impl Into<String>) -> Self {
        self.lock_name = Some(lock_name.into());
        self
    }

    /// Sets the maximum UTF-8 byte length persisted into `sync_outbox.last_error`.
    pub fn with_max_error_bytes(mut self, max_error_bytes: usize) -> Self {
        self.max_error_bytes = max_error_bytes;
        self
    }

    /// Sets the chunk size for parameterized `IN (?, ...)` clauses.
    pub fn with_max_in_batch_size(mut self, max_in_batch_size: usize) -> Self {
        self.max_in_batch_size = max_in_batch_size;
        self
    }

    /// Sets the peer configured for this bidirectional capture.
    pub fn with_expected_peer_node_id(mut self, peer_node_id: impl Into<String>) -> Self {
        self.expected_peer_node_id = Some(peer_node_id.into());
        self
    }

    /// Binds the active link's target node ID for `sync_outbox_meta` N-1 validation.
    pub fn with_target_node_id(mut self, target_node_id: impl Into<String>) -> Self {
        self.target_node_id = Some(target_node_id.into());
        self
    }

    /// Registers physical source table names operating in `OneWay` mode in a mixed Outbox.
    pub fn with_one_way_tables(mut self, tables: impl IntoIterator<Item = String>) -> Self {
        self.one_way_tables = tables.into_iter().collect();
        self
    }

    /// Returns the effective `target_node_id` from explicit binding, capture peer, or cleanup binding.
    pub fn effective_target_node_id(&self) -> Option<&str> {
        self.target_node_id
            .as_deref()
            .or(self.expected_peer_node_id.as_deref())
            .or_else(|| {
                self.target_cleanup_binding
                    .as_ref()
                    .map(TargetCleanupBinding::target_node_id)
            })
    }

    /// Binds this acker to a verified live target endpoint for GAP-04 `purge_acked`.
    pub fn with_target_cleanup_binding(mut self, binding: TargetCleanupBinding) -> Self {
        self.target_cleanup_binding = Some(binding);
        self
    }

    /// Validates identifiers, active lease epoch, and batch limits.
    pub fn validate(&self) -> SyncResult<()> {
        validate_node_id(
            &self.active_context.scope.pipeline_id,
            "pipeline_id",
            SyncError::ConfigurationError,
        )?;
        validate_node_id(
            &self.active_context.scope.source_node_id,
            "source_node_id",
            SyncError::ConfigurationError,
        )?;
        if self.active_context.lease_epoch.0 == 0 {
            return Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                message: "acker requires an active non-zero lease_epoch".into(),
            });
        }
        if let Some(schema) = self.schema_name.as_deref() {
            validate_mysql_identifier(schema)?;
        }
        if let (Some(target), Some(peer)) = (
            self.target_node_id.as_deref(),
            self.expected_peer_node_id.as_deref(),
        ) && target != peer
        {
            return Err(SyncError::ConfigurationError(format!(
                "acker target_node_id {target:?} disagrees with expected_peer_node_id {peer:?}"
            )));
        }
        if let Some(target) = self.effective_target_node_id() {
            super::validate_link_node_ids(
                &self.active_context.scope.source_node_id,
                target,
                SyncError::ConfigurationError,
            )?;
            if let Some(cleanup_target) = &self.target_cleanup_binding
                && cleanup_target.target_node_id() != target
            {
                return Err(SyncError::ConfigurationError(
                    "cleanup target must match the configured MySQL link target_node_id".into(),
                ));
            }
            if let Some(lock) = self.lock_name.as_deref() {
                let expected_lock = lock_name(
                    &self.active_context.scope.pipeline_id,
                    &self.active_context.scope.source_node_id,
                    target,
                )?;
                if lock != expected_lock {
                    return Err(SyncError::ConfigurationError(
                        "MySQL GET_LOCK name does not match (pipeline_id, source_node_id, target_node_id)"
                            .into(),
                    ));
                }
            }
        }
        validate_mysql_identifier(&self.outbox_table)?;
        validate_mysql_identifier(&self.meta_table)?;
        if let Some(lock_name) = self.lock_name.as_deref()
            && (lock_name.is_empty() || lock_name.len() > 64)
        {
            return Err(SyncError::ConfigurationError(
                "MySQL GET_LOCK name must be 1..=64 bytes".into(),
            ));
        }
        if self.max_in_batch_size == 0 {
            return Err(SyncError::ConfigurationError(
                "max_in_batch_size must be greater than zero".into(),
            ));
        }
        Ok(())
    }

    /// Returns the safely quoted `sync_outbox` table reference.
    pub fn qualified_outbox_table(&self) -> SyncResult<String> {
        qualified_mysql_table(self.schema_name.as_deref(), &self.outbox_table)
    }

    /// Returns the safely quoted `sync_outbox_meta` table reference.
    pub fn qualified_meta_table(&self) -> SyncResult<String> {
        qualified_mysql_table(self.schema_name.as_deref(), &self.meta_table)
    }
}

/// MySQL 5.5 Outbox ACK, retry scheduling, dead-letter/pause transition, and
/// retention purge manager (`PLAN.md` Milestone 2.6).
#[derive(Debug)]
pub struct MySql55Acker<S: OutboxSession = MySqlConn> {
    session: Arc<Mutex<S>>,
    config: AckerConfig,
    outbox_table_sql: String,
    meta_table_sql: String,
}

/// Alias retained for compatibility with the Milestone 1 skeleton naming.
pub type MySql55OutboxAcker<S = MySqlConn> = MySql55Acker<S>;

impl MySql55Acker<MySqlConn> {
    /// Wraps a dedicated MySQL 5.5 lease connection (`SPEC.md` §7.5).
    pub fn from_conn(conn: MySqlConn, config: AckerConfig) -> SyncResult<Self> {
        Self::with_session(Arc::new(Mutex::new(conn)), config)
    }

    /// Wraps a shared dedicated MySQL 5.5 lease connection.
    pub fn from_shared_conn(conn: Arc<Mutex<MySqlConn>>, config: AckerConfig) -> SyncResult<Self> {
        Self::with_session(conn, config)
    }
}

impl<S: OutboxSession> MySql55Acker<S> {
    /// Constructs an acker over any [`OutboxSession`] backend.
    pub fn with_session(session: Arc<Mutex<S>>, config: AckerConfig) -> SyncResult<Self> {
        config.validate()?;
        if config.effective_target_node_id().is_none() {
            return Err(SyncError::ConfigurationError(
                "MySql55Acker requires target_node_id for N-1 sync_outbox_meta validation".into(),
            ));
        }
        let outbox_table_sql = config.qualified_outbox_table()?;
        let meta_table_sql = config.qualified_meta_table()?;
        Ok(Self {
            session,
            config,
            outbox_table_sql,
            meta_table_sql,
        })
    }

    /// Returns the active lease context bound to this acker.
    pub fn active_context(&self) -> &ApplyContext {
        &self.config.active_context
    }

    /// Returns the active configuration.
    pub fn config(&self) -> &AckerConfig {
        &self.config
    }

    /// Idempotently ACKs the exact target-committed event IDs (`status = 0 -> 1`,
    /// `acked_at = NOW()`) and monotonically advances `sync_outbox_meta.high_water_mark`
    /// via `GREATEST(high_water_mark, ?)` (`WHERE id = 1 AND source_generation = ?`).
    ///
    /// Rejects empty ID lists, invalid/duplicate IDs, lease mismatches, and stale
    /// `source_generation` values.
    pub async fn ack_events(&self, committed: &CommittedEvents) -> SyncResult<AckReport> {
        let context = committed.context();
        self.validate_apply_context(context)?;
        let ids = committed.event_ids();
        validate_non_empty_unique_ids(ids)?;

        let batch_max_id = ids.iter().copied().max().ok_or_else(|| {
            SyncError::DataConversionError("committed event_ids must not be empty".into())
        })?;

        let mut session = self.session.lock().await;
        self.verify_lock_if_configured(&mut *session).await?;
        session.begin_tx().await?;

        let tx_result = async {
            let meta = self.lock_and_verify_meta(&mut *session, context).await?;

            // Persist node identity verification on every row before any mutation (P1-2).
            let mut has_origin_column = false;
            let mut expected_updates = 0;
            for chunk in ids.chunks(self.config.max_in_batch_size) {
                let audit = session
                    .audit_outbox_identities(
                        self.config.schema_name.as_deref(),
                        &self.config.outbox_table,
                        &self.outbox_table_sql,
                        chunk,
                        &context.scope,
                        self.config.expected_peer_node_id.as_deref(),
                        &self.config.one_way_tables,
                    )
                    .await?;
                if audit.has_origin_column {
                    has_origin_column = true;
                    if audit.invalid_origin_rows > 0 || audit.mismatched_origin_rows > 0
                        || audit.mismatched_route_rows > 0
                    {
                        return Err(SyncError::InvalidEventOrigin(
                            "refusing to ACK outbox rows outside the active route or generation".into()
                        ));
                    }
                    // A bidirectional event may be ACKed only with the receipt of the committed guarded
                    // target transaction that wrote it (decided from the stored rows, not the caller).
                    if !committed.is_guarded() && audit.matched_rows > 0 {
                        return Err(SyncError::LoopGuardViolation(format!(
                            "{} bidirectional event(s) can only be ACKed with a committed guarded target transaction receipt",
                            audit.matched_rows
                        )));
                    }
                }
                if audit.ackable_rows != chunk.len() {
                    return Err(SyncError::LeaseLost(
                        "MySQL ACK requires every requested event to exist and be pending or already ACKed".into(),
                    ));
                }
                expected_updates += audit.pending_rows;
            }

            let mut newly_acked = 0u64;
            let strict_origin_sql = has_origin_column && self.config.one_way_tables.is_empty();
            for chunk in ids.chunks(self.config.max_in_batch_size) {
                let (sql, mut params) = if strict_origin_sql {
                    (
                        build_ack_events_with_origin_sql(&self.outbox_table_sql, chunk.len())?,
                        Vec::with_capacity(chunk.len() + 1),
                    )
                } else {
                    (
                        build_ack_events_sql(&self.outbox_table_sql, chunk.len())?,
                        Vec::with_capacity(chunk.len()),
                    )
                };
                params.extend(chunk.iter().copied().map(SqlParam::U64));
                if strict_origin_sql {
                    params.push(SqlParam::Str(context.scope.source_node_id.clone()));
                }
                newly_acked = newly_acked.saturating_add(session.exec_dml(&sql, params).await?);
            }

            if newly_acked != expected_updates {
                return Err(SyncError::LeaseLost(
                    "locked MySQL ACK set changed before update".into(),
                ));
            }

            let expected_target = self.config.effective_target_node_id().ok_or_else(|| {
                SyncError::ConfigurationError("missing target_node_id in acker".into())
            })?;
            let new_high_water_mark = meta.high_water_mark.max(batch_max_id);
            let hwm_sql = build_advance_high_water_mark_sql(&self.meta_table_sql);
            let hwm_params = vec![
                SqlParam::U64(batch_max_id),
                SqlParam::Str(context.scope.pipeline_id.clone()),
                SqlParam::Str(context.scope.source_node_id.clone()),
                SqlParam::Str(expected_target.to_owned()),
                SqlParam::U64(context.scope.source_generation),
            ];
            let updated = session.exec_dml(&hwm_sql, hwm_params).await?;
            if new_high_water_mark > meta.high_water_mark && updated == 0 {
                return Err(SyncError::TransactionError {
                    kind: TransactionKind::LeaseLost,
                    message: format!(
                        "failed to advance sync_outbox_meta high_water_mark for pipeline '{}' generation {}",
                        context.scope.pipeline_id, context.scope.source_generation
                    ),
                });
            }

            Ok(AckReport {
                requested: ids.len(),
                newly_acked,
                high_water_mark: new_high_water_mark,
            })
        }
        .await;

        finish_tx(&mut *session, tx_result).await
    }

    /// Reschedules a still-`PENDING` (`status = 0`) event by incrementing `attempts`,
    /// advancing `next_attempt_at` via the MySQL server clock (`DATE_ADD(NOW(), INTERVAL ? SECOND)`),
    /// and storing a sanitized, bounded `last_error`.
    ///
    /// Strictly refuses to resurrect already-`ACKED` rows.
    pub async fn schedule_retry(
        &self,
        context: &ApplyContext,
        event: EventIdentity,
        error: &SyncError,
        delay_secs: u64,
    ) -> SyncResult<TransitionOutcome> {
        self.validate_apply_context(context)?;
        validate_event_identity(context, event)?;
        if delay_secs > MAX_RETRY_DELAY_SECS {
            return Err(SyncError::ConfigurationError(format!(
                "retry delay_secs {delay_secs} exceeds maximum supported {MAX_RETRY_DELAY_SECS}"
            )));
        }

        let sanitized_error = format_sanitized_error(error, self.config.max_error_bytes);

        let mut session = self.session.lock().await;
        self.verify_lock_if_configured(&mut *session).await?;
        session.begin_tx().await?;

        let tx_result = async {
            let _meta = self.lock_and_verify_meta(&mut *session, context).await?;
            let audit = session
                .audit_outbox_identities(
                    self.config.schema_name.as_deref(),
                    &self.config.outbox_table,
                    &self.outbox_table_sql,
                    &[event.event_id],
                    &context.scope,
                    self.config.expected_peer_node_id.as_deref(),
                    &self.config.one_way_tables,
                )
                .await?;
            if audit.has_origin_column
                && (audit.invalid_origin_rows > 0
                    || audit.mismatched_origin_rows > 0
                    || audit.mismatched_route_rows > 0)
            {
                return Err(SyncError::InvalidEventOrigin(format!(
                    "refusing retry for event {} with invalid/mismatched origin_node_id (expected {:?})",
                    event.event_id, context.scope.source_node_id
                )));
            }

            let (sql, params) = if audit.has_origin_column && audit.one_way_rows == 0 {
                (
                    build_schedule_retry_with_origin_sql(&self.outbox_table_sql),
                    vec![
                        SqlParam::U64(delay_secs),
                        SqlParam::Str(sanitized_error),
                        SqlParam::U64(event.event_id),
                        SqlParam::Str(context.scope.source_node_id.clone()),
                    ],
                )
            } else {
                (
                    build_schedule_retry_sql(&self.outbox_table_sql),
                    vec![
                        SqlParam::U64(delay_secs),
                        SqlParam::Str(sanitized_error),
                        SqlParam::U64(event.event_id),
                    ],
                )
            };
            let updated = session.exec_dml(&sql, params).await?;
            if updated > 0 {
                debug!(
                    event_id = event.event_id,
                    source_generation = event.source_generation,
                    delay_secs,
                    "scheduled outbox event retry"
                );
                return Ok(TransitionOutcome::Updated);
            }

            self.classify_unmodified_row(&mut *session, event.event_id, None)
                .await
        }
        .await;

        finish_tx(&mut *session, tx_result).await
    }

    /// Transitions a `PENDING` (`status = 0`) event into `DEAD_LETTER` (`status = 2`)
    /// with a sanitized, bounded `last_error`. Never resurrects `ACKED` rows.
    pub async fn mark_dead_letter(
        &self,
        context: &ApplyContext,
        event: EventIdentity,
        error: &SyncError,
    ) -> SyncResult<TransitionOutcome> {
        self.transition_pending_status(context, event, OutboxStatus::DeadLetter, error)
            .await
    }

    /// Transitions a `PENDING` (`status = 0`) event into `PAUSED` (`status = 3`)
    /// with a sanitized, bounded `last_error`. Never resurrects `ACKED` rows.
    pub async fn mark_paused(
        &self,
        context: &ApplyContext,
        event: EventIdentity,
        error: &SyncError,
    ) -> SyncResult<TransitionOutcome> {
        self.transition_pending_status(context, event, OutboxStatus::Paused, error)
            .await
    }

    /// Selects exact expired `ACKED` (`status = 1`) event IDs eligible for coordinated
    /// target-then-source cleanup (`SPEC.md` §7.1.1 & §8.1.1).
    ///
    /// Verifies `sync_outbox_meta` (`id = 1`) generation continuity and strictly excludes
    /// the maximum `sync_outbox.id` sentinel row regardless of its status (`GAP-01`) so
    /// MySQL 5.5 restarts never reset `AUTO_INCREMENT` into previously applied IDs.
    pub async fn list_purge_candidates(
        &self,
        context: &ApplyContext,
        retention_days: u32,
        limit: usize,
    ) -> SyncResult<AckedEvents> {
        self.validate_apply_context(context)?;
        validate_retention_days(retention_days)?;

        let mut session = self.session.lock().await;
        self.verify_lock_if_configured(&mut *session).await?;
        session.begin_tx().await?;

        let tx_result = async {
            let meta = self.lock_and_verify_meta(&mut *session, context).await?;
            let max_id = self.verify_sentinel_continuity(&mut *session, &meta).await?;

            let endpoints = if let Some(target) = &self.config.target_cleanup_binding {
                Some((
                    self.inspect_cleanup_source(&mut *session, context).await?,
                    target.clone(),
                ))
            } else {
                None
            };
            if limit == 0 || max_id.is_none() {
                let acked = AckedEvents::new(context.clone(), retention_days, Vec::new())?;
                return bind_cleanup_endpoints(
                    acked,
                    endpoints,
                    self.config.expected_peer_node_id.is_some(),
                );
            }

            let audit = session
                .audit_outbox_identities(
                    self.config.schema_name.as_deref(),
                    &self.config.outbox_table,
                    &self.outbox_table_sql,
                    &[],
                    &context.scope,
                    self.config.expected_peer_node_id.as_deref(),
                    &self.config.one_way_tables,
                )
                .await?;
            let limit_u64 = u64::try_from(limit).map_err(|_| {
                SyncError::ConfigurationError(format!("purge limit {limit} exceeds u64"))
            })?;
            let (sql, params) = if audit.has_origin_column {
                let peer = self
                    .config
                    .expected_peer_node_id
                    .clone()
                    .ok_or_else(|| SyncError::LeaseLost("missing MySQL cleanup peer".into()))?;
                if self.config.one_way_tables.is_empty() {
                    (
                        build_list_purge_candidates_with_origin_sql(&self.outbox_table_sql),
                        vec![
                            SqlParam::U32(retention_days),
                            SqlParam::Str(context.scope.source_node_id.clone()),
                            SqlParam::Str(peer),
                            SqlParam::U64(context.scope.source_generation),
                            SqlParam::U64(limit_u64),
                        ],
                    )
                } else {
                    let one_way: Vec<&str> = self
                        .config
                        .one_way_tables
                        .iter()
                        .map(String::as_str)
                        .collect();
                    let mut p = vec![
                        SqlParam::U32(retention_days),
                        SqlParam::Str(context.scope.source_node_id.clone()),
                        SqlParam::Str(peer),
                        SqlParam::U64(context.scope.source_generation),
                    ];
                    p.extend(one_way.iter().map(|t| SqlParam::Str((*t).to_owned())));
                    p.push(SqlParam::U64(limit_u64));
                    (
                        build_list_purge_candidates_mixed_sql(
                            &self.outbox_table_sql,
                            one_way.len(),
                        )?,
                        p,
                    )
                }
            } else {
                (
                    build_list_purge_candidates_sql(&self.outbox_table_sql),
                    vec![SqlParam::U32(retention_days), SqlParam::U64(limit_u64)],
                )
            };
            let ids = session.query_u64_column(&sql, params).await?;
            bind_cleanup_endpoints(
                AckedEvents::new(context.clone(), retention_days, ids)?,
                endpoints,
                self.config.expected_peer_node_id.is_some(),
            )
        }
        .await;

        finish_tx(&mut *session, tx_result).await
    }

    /// Deletes only the exact event IDs proven cleaned on the target (`CleanedEvents`),
    /// after verifying the bound target endpoint cleanup proof, `sync_outbox_meta` (`id = 1`)
    /// generation, persisted `origin_node_id` identity, `status = 1`, retention window, and
    /// `id < MAX(id)` sentinel protection directly in SQL (`GAP-01` & `GAP-04`).
    ///
    /// Never deletes `PENDING`/`DEAD_LETTER`/`PAUSED` rows and never performs range deletes
    /// such as `DELETE ... WHERE id <= ?`.
    pub async fn purge_acked(&self, cleaned: &CleanedEvents) -> SyncResult<u64> {
        let Some(binding) = self.config.target_cleanup_binding.as_ref() else {
            return Err(SyncError::LeaseLost(
                "purge_acked requires a verified target cleanup endpoint binding".into(),
            ));
        };
        let acked = cleaned.acked();
        let context = acked.context();
        let retention_days = acked.retention_days();
        let ids = acked.event_ids();

        self.validate_apply_context(context)?;
        let active = &self.config.active_context;
        let endpoints = acked.mysql_cleanup_endpoints()?;
        if &endpoints.target != binding
            || endpoints.bidirectional != self.config.expected_peer_node_id.is_some()
            || !binding.matches_cleaned(cleaned)
            || cleaned.target_lease_epoch() != active.lease_epoch.0
            || cleaned.target_node_id() == active.scope.source_node_id
        {
            return Err(SyncError::LeaseLost(format!(
                "target cleanup receipt failed verification against bound endpoint (bound_target={:?}, proof_target={:?}, expected_epoch={}, proof_epoch={})",
                binding.target_node_id(),
                cleaned.target_node_id(),
                active.lease_epoch.0,
                cleaned.target_lease_epoch(),
            )));
        }
        validate_retention_days(retention_days)?;
        validate_optional_unique_ids(ids)?;

        let mut session = self.session.lock().await;
        self.verify_lock_if_configured(&mut *session).await?;
        session.begin_tx().await?;

        let tx_result = async {
            let meta = self.lock_and_verify_meta(&mut *session, context).await?;
            if self.inspect_cleanup_source(&mut *session, context).await? != endpoints.source {
                return Err(SyncError::LeaseLost("MySQL cleanup receipt belongs to a different source".into()));
            }
            let max_id = self.verify_sentinel_continuity(&mut *session, &meta).await?;

            if ids.is_empty() || max_id.is_none() {
                return Ok(0);
            }

            let mut has_origin_column = false;
            for chunk in ids.chunks(self.config.max_in_batch_size) {
                let audit = session
                    .audit_outbox_identities(
                        self.config.schema_name.as_deref(),
                        &self.config.outbox_table,
                        &self.outbox_table_sql,
                        chunk,
                        &context.scope,
                        self.config.expected_peer_node_id.as_deref(),
                        &self.config.one_way_tables,
                    )
                    .await?;
                if audit.has_origin_column {
                    has_origin_column = true;
                    if audit.invalid_origin_rows > 0 || audit.mismatched_origin_rows > 0
                        || audit.mismatched_route_rows > 0
                    {
                        return Err(SyncError::InvalidEventOrigin(format!(
                            "refusing to purge outbox rows with {} invalid and {} mismatched origin_node_id(s) (expected {:?})",
                            audit.invalid_origin_rows,
                            audit.mismatched_origin_rows,
                            context.scope.source_node_id
                        )));
                    }
                }
            }

            let mut deleted = 0u64;
            let strict_origin_sql = has_origin_column && self.config.one_way_tables.is_empty();
            for chunk in ids.chunks(self.config.max_in_batch_size) {
                let (sql, mut params) = if strict_origin_sql {
                    (
                        build_purge_acked_with_origin_sql(&self.outbox_table_sql, chunk.len())?,
                        Vec::with_capacity(2 + chunk.len()),
                    )
                } else {
                    (
                        build_purge_acked_sql(&self.outbox_table_sql, chunk.len())?,
                        Vec::with_capacity(1 + chunk.len()),
                    )
                };
                params.push(SqlParam::U32(retention_days));
                if strict_origin_sql {
                    params.push(SqlParam::Str(context.scope.source_node_id.clone()));
                }
                params.extend(chunk.iter().copied().map(SqlParam::U64));
                deleted = deleted.saturating_add(session.exec_dml(&sql, params).await?);
            }

            Ok(deleted)
        }
        .await;

        finish_tx(&mut *session, tx_result).await
    }

    async fn inspect_cleanup_source(
        &self,
        session: &mut S,
        context: &ApplyContext,
    ) -> SyncResult<TargetCleanupBinding> {
        if self.config.outbox_table != DEFAULT_OUTBOX_TABLE
            || self.config.meta_table != DEFAULT_OUTBOX_META_TABLE
        {
            return Err(SyncError::LeaseLost(
                "coordinated cleanup requires the canonical MySQL outbox and metadata tables"
                    .into(),
            ));
        }
        session
            .inspect_cleanup_source(
                self.config.schema_name.as_deref(),
                &context.scope.source_node_id,
            )
            .await
    }

    async fn transition_pending_status(
        &self,
        context: &ApplyContext,
        event: EventIdentity,
        target_status: OutboxStatus,
        error: &SyncError,
    ) -> SyncResult<TransitionOutcome> {
        debug_assert!(matches!(
            target_status,
            OutboxStatus::DeadLetter | OutboxStatus::Paused
        ));

        self.validate_apply_context(context)?;
        validate_event_identity(context, event)?;

        let sanitized_error = format_sanitized_error(error, self.config.max_error_bytes);

        let mut session = self.session.lock().await;
        self.verify_lock_if_configured(&mut *session).await?;
        session.begin_tx().await?;

        let tx_result = async {
            let _meta = self.lock_and_verify_meta(&mut *session, context).await?;
            let audit = session
                .audit_outbox_identities(
                    self.config.schema_name.as_deref(),
                    &self.config.outbox_table,
                    &self.outbox_table_sql,
                    &[event.event_id],
                    &context.scope,
                    self.config.expected_peer_node_id.as_deref(),
                    &self.config.one_way_tables,
                )
                .await?;
            if audit.has_origin_column
                && (audit.invalid_origin_rows > 0
                    || audit.mismatched_origin_rows > 0
                    || audit.mismatched_route_rows > 0)
            {
                return Err(SyncError::InvalidEventOrigin(format!(
                    "refusing status transition to {} for event {} with invalid/mismatched origin_node_id (expected {:?})",
                    target_status, event.event_id, context.scope.source_node_id
                )));
            }

            let (sql, params) = if audit.has_origin_column && audit.one_way_rows == 0 {
                (
                    build_mark_status_with_origin_sql(&self.outbox_table_sql),
                    vec![
                        SqlParam::U8(target_status.as_u8()),
                        SqlParam::Str(sanitized_error),
                        SqlParam::U64(event.event_id),
                        SqlParam::Str(context.scope.source_node_id.clone()),
                    ],
                )
            } else {
                (
                    build_mark_status_sql(&self.outbox_table_sql),
                    vec![
                        SqlParam::U8(target_status.as_u8()),
                        SqlParam::Str(sanitized_error),
                        SqlParam::U64(event.event_id),
                    ],
                )
            };
            let updated = session.exec_dml(&sql, params).await?;
            if updated > 0 {
                debug!(
                    event_id = event.event_id,
                    source_generation = event.source_generation,
                    target_status = %target_status,
                    "transitioned outbox event status"
                );
                return Ok(TransitionOutcome::Updated);
            }

            self.classify_unmodified_row(&mut *session, event.event_id, Some(target_status))
                .await
        }
        .await;

        finish_tx(&mut *session, tx_result).await
    }

    async fn classify_unmodified_row(
        &self,
        session: &mut S,
        event_id: u64,
        target_status: Option<OutboxStatus>,
    ) -> SyncResult<TransitionOutcome> {
        let sql = build_select_status_sql(&self.outbox_table_sql);
        let current = session
            .query_opt_u8(&sql, vec![SqlParam::U64(event_id)])
            .await?;

        match current {
            None => Ok(TransitionOutcome::NotFound),
            Some(code) => {
                let status = OutboxStatus::try_from(code)?;
                if status.is_terminal() {
                    warn!(
                        event_id,
                        current_status = %status,
                        "refused to modify already-ACKED outbox event"
                    );
                    Ok(TransitionOutcome::SkippedAlreadyAcked)
                } else if target_status == Some(status) {
                    Ok(TransitionOutcome::AlreadyInTargetStatus(status))
                } else {
                    Ok(TransitionOutcome::SkippedNonPending(status))
                }
            }
        }
    }

    fn validate_apply_context(&self, context: &ApplyContext) -> SyncResult<()> {
        let active = &self.config.active_context;
        if context.lease_epoch.0 == 0 || context.lease_epoch != active.lease_epoch {
            return Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                message: format!(
                    "lease_epoch mismatch: expected {}, got {}",
                    active.lease_epoch.0, context.lease_epoch.0
                ),
            });
        }
        validate_scope_match(&active.scope, &context.scope)
    }

    async fn verify_lock_if_configured(&self, session: &mut S) -> SyncResult<()> {
        if let Some(lock_name) = self.config.lock_name.as_deref()
            && !session.verify_named_lock(lock_name).await?
        {
            return Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                message: format!(
                    "dedicated MySQL lease lock '{lock_name}' is no longer held by this connection"
                ),
            });
        }
        Ok(())
    }

    async fn lock_and_verify_meta(
        &self,
        session: &mut S,
        context: &ApplyContext,
    ) -> SyncResult<OutboxMetaRow> {
        let expected_target = self.config.effective_target_node_id().ok_or_else(|| {
            SyncError::ConfigurationError(
                "MySql55Acker requires target_node_id for N-1 sync_outbox_meta validation".into(),
            )
        })?;
        let sql = build_lock_meta_sql(&self.meta_table_sql);
        let meta = session.query_meta(&sql, Vec::new()).await?.ok_or_else(|| {
            SyncError::ConfigurationError(format!(
                "missing singleton sync_outbox_meta control row (id = {OUTBOX_META_SINGLETON_ID})"
            ))
        })?;

        validate_outbox_meta_binding(
            &meta.pipeline_id,
            &meta.source_node_id,
            &meta.target_node_id,
            Some((
                &context.scope.pipeline_id,
                &context.scope.source_node_id,
                expected_target,
            )),
            |message| SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                message,
            },
        )?;

        if meta.source_generation != context.scope.source_generation {
            return Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                message: format!(
                    "stale source_generation for pipeline '{}': persisted {}, got {}",
                    context.scope.pipeline_id,
                    meta.source_generation,
                    context.scope.source_generation
                ),
            });
        }

        Ok(meta)
    }

    async fn verify_sentinel_continuity(
        &self,
        session: &mut S,
        meta: &OutboxMetaRow,
    ) -> SyncResult<Option<u64>> {
        let sql = build_select_max_id_sql(&self.outbox_table_sql);
        let max_id = session.query_opt_u64(&sql, Vec::new()).await?;
        let observed_max = max_id.unwrap_or(0);
        if observed_max < meta.high_water_mark {
            return Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                message: format!(
                    "GAP-01 outbox continuity violation: sync_outbox MAX(id) ({observed_max}) \
                     is below persisted sync_outbox_meta.high_water_mark ({})",
                    meta.high_water_mark
                ),
            });
        }
        Ok(max_id)
    }
}

async fn finish_tx<S: OutboxSession, T>(session: &mut S, result: SyncResult<T>) -> SyncResult<T> {
    match result {
        Ok(value) => {
            session.commit_tx().await?;
            Ok(value)
        }
        Err(err) => {
            if let Err(rollback_err) = session.rollback_tx().await {
                warn!(
                    error = %rollback_err,
                    "failed to rollback MySQL outbox acker transaction"
                );
                return Err(SyncError::TransactionError {
                    kind: TransactionKind::LeaseLost,
                    message: "MySQL outbox transaction rollback was not confirmed".into(),
                });
            }
            Err(err)
        }
    }
}

fn validate_scope_match(expected: &EventScope, actual: &EventScope) -> SyncResult<()> {
    validate_node_id(
        &actual.pipeline_id,
        "pipeline_id",
        SyncError::ConfigurationError,
    )?;
    validate_node_id(
        &actual.source_node_id,
        "source_node_id",
        SyncError::ConfigurationError,
    )?;
    if expected.pipeline_id != actual.pipeline_id
        || expected.source_node_id != actual.source_node_id
    {
        return Err(SyncError::ConfigurationError(format!(
            "outbox scope mismatch: expected ({}, {}), got ({}, {})",
            expected.pipeline_id,
            expected.source_node_id,
            actual.pipeline_id,
            actual.source_node_id
        )));
    }
    if expected.source_generation != actual.source_generation {
        return Err(SyncError::TransactionError {
            kind: TransactionKind::LeaseLost,
            message: format!(
                "stale source_generation for pipeline '{}': active {}, got {}",
                expected.pipeline_id, expected.source_generation, actual.source_generation
            ),
        });
    }
    Ok(())
}

fn validate_event_identity(context: &ApplyContext, event: EventIdentity) -> SyncResult<()> {
    if event.event_id == 0 {
        return Err(SyncError::DataConversionError(
            "outbox event_id must be non-zero".into(),
        ));
    }
    if event.source_generation != context.scope.source_generation {
        return Err(SyncError::TransactionError {
            kind: TransactionKind::LeaseLost,
            message: format!(
                "stale event source_generation {} does not match active generation {}",
                event.source_generation, context.scope.source_generation
            ),
        });
    }
    Ok(())
}

fn validate_non_empty_unique_ids(ids: &[u64]) -> SyncResult<()> {
    if ids.is_empty() {
        return Err(SyncError::DataConversionError(
            "committed event_ids must not be empty".into(),
        ));
    }
    validate_optional_unique_ids(ids)
}

fn validate_optional_unique_ids(ids: &[u64]) -> SyncResult<()> {
    let mut seen = HashSet::with_capacity(ids.len());
    for &id in ids {
        if id == 0 || !seen.insert(id) {
            return Err(SyncError::DataConversionError(format!(
                "invalid or duplicate event ID {id}"
            )));
        }
    }
    Ok(())
}

fn bind_cleanup_endpoints(
    acked: AckedEvents,
    endpoints: Option<(TargetCleanupBinding, TargetCleanupBinding)>,
    bidirectional: bool,
) -> SyncResult<AckedEvents> {
    match endpoints {
        Some((source, target)) => acked.bind_mysql_cleanup(source, target, bidirectional),
        None => Ok(acked),
    }
}

fn validate_retention_days(retention_days: u32) -> SyncResult<()> {
    if retention_days > MAX_RETENTION_DAYS {
        return Err(SyncError::ConfigurationError(format!(
            "retention_days {retention_days} exceeds maximum supported {MAX_RETENTION_DAYS}"
        )));
    }
    Ok(())
}

/// Validates a simple MySQL identifier (`[A-Za-z_][A-Za-z0-9_]*`, 1..=64 bytes).
pub fn validate_mysql_identifier(identifier: &str) -> SyncResult<()> {
    if identifier.is_empty() || identifier.len() > 64 {
        return Err(SyncError::ConfigurationError(format!(
            "invalid MySQL identifier length: {identifier:?}"
        )));
    }
    let mut chars = identifier.chars();
    let Some(first) = chars.next() else {
        return Err(SyncError::ConfigurationError(
            "MySQL identifier must not be empty".into(),
        ));
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return Err(SyncError::ConfigurationError(format!(
            "invalid MySQL identifier start: {identifier:?}"
        )));
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(SyncError::ConfigurationError(format!(
            "invalid MySQL identifier characters: {identifier:?}"
        )));
    }
    Ok(())
}

fn qualified_mysql_table(schema: Option<&str>, table: &str) -> SyncResult<String> {
    validate_mysql_identifier(table)?;
    match schema {
        Some(s) => {
            validate_mysql_identifier(s)?;
            Ok(format!("`{s}`.`{table}`"))
        }
        None => Ok(format!("`{table}`")),
    }
}

/// Builds the parameterized `UPDATE` SQL for [`MySql55Acker::ack_events`].
pub fn build_ack_events_sql(qualified_outbox_table: &str, id_count: usize) -> SyncResult<String> {
    if id_count == 0 {
        return Err(SyncError::DataConversionError(
            "cannot build ACK SQL with zero event IDs".into(),
        ));
    }
    let placeholders = build_placeholders(id_count);
    Ok(format!(
        "UPDATE {qualified_outbox_table} \
         SET `status` = 1, `acked_at` = NOW() \
         WHERE `status` = 0 AND `id` IN ({placeholders})"
    ))
}

/// Builds the origin-scoped `UPDATE` SQL for [`MySql55Acker::ack_events`].
pub fn build_ack_events_with_origin_sql(
    qualified_outbox_table: &str,
    id_count: usize,
) -> SyncResult<String> {
    if id_count == 0 {
        return Err(SyncError::DataConversionError(
            "cannot build ACK SQL with zero event IDs".into(),
        ));
    }
    let placeholders = build_placeholders(id_count);
    Ok(format!(
        "UPDATE {qualified_outbox_table} \
         SET `status` = 1, `acked_at` = NOW() \
         WHERE `status` = 0 AND `id` IN ({placeholders}) AND BINARY `origin_node_id` = BINARY ?"
    ))
}

/// Builds the `SELECT ... FOR UPDATE` SQL locking the singleton `sync_outbox_meta` row (`id = 1`).
pub fn build_lock_meta_sql(qualified_meta_table: &str) -> String {
    format!(
        "SELECT `pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, `high_water_mark` \
         FROM {qualified_meta_table} \
         WHERE `id` = {OUTBOX_META_SINGLETON_ID} \
         FOR UPDATE"
    )
}

/// Builds the monotonic high-water-mark update SQL for singleton `sync_outbox_meta` (`id = 1`).
pub fn build_advance_high_water_mark_sql(qualified_meta_table: &str) -> String {
    format!(
        "UPDATE {qualified_meta_table} \
         SET `high_water_mark` = GREATEST(`high_water_mark`, ?) \
         WHERE `id` = {OUTBOX_META_SINGLETON_ID} \
           AND BINARY `pipeline_id` = BINARY ? \
           AND BINARY `source_node_id` = BINARY ? \
           AND BINARY `target_node_id` = BINARY ? \
           AND `source_generation` = ?"
    )
}

/// Builds the parameterized retry-scheduling SQL (`WHERE id = ? AND status = 0`).
pub fn build_schedule_retry_sql(qualified_outbox_table: &str) -> String {
    format!(
        "UPDATE {qualified_outbox_table} \
         SET `attempts` = `attempts` + 1, \
             `next_attempt_at` = DATE_ADD(NOW(), INTERVAL ? SECOND), \
             `last_error` = ? \
         WHERE `id` = ? AND `status` = 0"
    )
}

/// Builds the origin-scoped retry-scheduling SQL.
pub fn build_schedule_retry_with_origin_sql(qualified_outbox_table: &str) -> String {
    format!(
        "UPDATE {qualified_outbox_table} \
         SET `attempts` = `attempts` + 1, \
             `next_attempt_at` = DATE_ADD(NOW(), INTERVAL ? SECOND), \
             `last_error` = ? \
         WHERE `id` = ? AND `status` = 0 AND BINARY `origin_node_id` = BINARY ?"
    )
}

/// Builds the parameterized `PENDING -> DEAD_LETTER / PAUSED` transition SQL.
pub fn build_mark_status_sql(qualified_outbox_table: &str) -> String {
    format!(
        "UPDATE {qualified_outbox_table} \
         SET `status` = ?, `last_error` = ? \
         WHERE `id` = ? AND `status` = 0"
    )
}

/// Builds the origin-scoped `PENDING -> DEAD_LETTER / PAUSED` transition SQL.
pub fn build_mark_status_with_origin_sql(qualified_outbox_table: &str) -> String {
    format!(
        "UPDATE {qualified_outbox_table} \
         SET `status` = ?, `last_error` = ? \
         WHERE `id` = ? AND `status` = 0 AND BINARY `origin_node_id` = BINARY ?"
    )
}

/// Builds the single-row status lookup SQL used when a conditional update affects 0 rows.
pub fn build_select_status_sql(qualified_outbox_table: &str) -> String {
    format!("SELECT `status` FROM {qualified_outbox_table} WHERE `id` = ?")
}

/// Builds the sentinel `MAX(id)` lookup SQL used for GAP-01 continuity verification.
pub fn build_select_max_id_sql(qualified_outbox_table: &str) -> String {
    format!("SELECT MAX(`id`) FROM {qualified_outbox_table}")
}

/// Builds the sentinel-protected purge candidate query (`GAP-01` & `GAP-04`).
pub fn build_list_purge_candidates_sql(qualified_outbox_table: &str) -> String {
    format!(
        "SELECT `o`.`id` \
         FROM {qualified_outbox_table} AS `o` \
         INNER JOIN (SELECT MAX(`id`) AS `max_id` FROM {qualified_outbox_table}) AS `sentinel` \
           ON `o`.`id` < `sentinel`.`max_id` \
         WHERE `o`.`status` = 1 \
           AND `o`.`acked_at` IS NOT NULL \
           AND `o`.`acked_at` <= DATE_SUB(NOW(), INTERVAL ? DAY) \
         ORDER BY `o`.`acked_at` ASC, `o`.`id` ASC \
         LIMIT ?"
    )
}

/// Builds the origin-scoped sentinel-protected purge candidate query (`GAP-01` & `GAP-04`).
pub fn build_list_purge_candidates_with_origin_sql(qualified_outbox_table: &str) -> String {
    format!(
        "SELECT `o`.`id` \
         FROM {qualified_outbox_table} AS `o` \
         INNER JOIN (SELECT MAX(`id`) AS `max_id` FROM {qualified_outbox_table}) AS `sentinel` \
           ON `o`.`id` < `sentinel`.`max_id` \
         WHERE `o`.`status` = 1 \
           AND `o`.`acked_at` IS NOT NULL \
           AND `o`.`acked_at` <= DATE_SUB(NOW(), INTERVAL ? DAY) \
           AND BINARY `o`.`origin_node_id` = BINARY ? \
           AND BINARY `o`.`peer_node_id` = BINARY ? AND `o`.`capture_generation` = ? \
         ORDER BY `o`.`acked_at` ASC, `o`.`id` ASC \
         LIMIT ?"
    )
}

/// Builds the mixed-outbox sentinel-protected purge candidate query (`GAP-01`, `GAP-04`, T-2).
pub fn build_list_purge_candidates_mixed_sql(
    qualified_outbox_table: &str,
    one_way_table_count: usize,
) -> SyncResult<String> {
    if one_way_table_count == 0 {
        return Ok(build_list_purge_candidates_with_origin_sql(
            qualified_outbox_table,
        ));
    }
    let placeholders = build_placeholders(one_way_table_count);
    Ok(format!(
        "SELECT `o`.`id` \
         FROM {qualified_outbox_table} AS `o` \
         INNER JOIN (SELECT MAX(`id`) AS `max_id` FROM {qualified_outbox_table}) AS `sentinel` \
           ON `o`.`id` < `sentinel`.`max_id` \
         WHERE `o`.`status` = 1 \
           AND `o`.`acked_at` IS NOT NULL \
           AND `o`.`acked_at` <= DATE_SUB(NOW(), INTERVAL ? DAY) \
           AND ( \
               (BINARY `o`.`origin_node_id` = BINARY ? AND BINARY `o`.`peer_node_id` = BINARY ? AND `o`.`capture_generation` = ?) \
               OR (BINARY `o`.`table_name` IN ({placeholders}) \
                   AND `o`.`origin_node_id` = '' AND `o`.`peer_node_id` = '' AND `o`.`capture_generation` = 0 \
                   AND `o`.`old_row_payload` IS NULL AND `o`.`new_row_payload` IS NULL \
                   AND `o`.`old_base_version` IS NULL AND `o`.`new_base_version` IS NULL \
                   AND `o`.`old_peer_baseline` IS NULL AND `o`.`new_peer_baseline` IS NULL \
                   AND `o`.`old_peer_row_payload` IS NULL AND `o`.`new_peer_row_payload` IS NULL) \
           ) \
         ORDER BY `o`.`acked_at` ASC, `o`.`id` ASC \
         LIMIT ?"
    ))
}

/// Builds the MySQL 5.5-safe exact-ID `DELETE` SQL with status, retention, and
/// `id < MAX(id)` sentinel guards (`GAP-01` & `GAP-04`).
///
/// The nested derived table `(SELECT MAX(id) AS max_id FROM ...) AS sentinel` avoids
/// MySQL 5.5 Error 1093 (`You can't specify target table for update in FROM clause`).
pub fn build_purge_acked_sql(qualified_outbox_table: &str, id_count: usize) -> SyncResult<String> {
    if id_count == 0 {
        return Err(SyncError::DataConversionError(
            "cannot build purge SQL with zero event IDs".into(),
        ));
    }
    let placeholders = build_placeholders(id_count);
    Ok(format!(
        "DELETE FROM {qualified_outbox_table} \
         WHERE `status` = 1 \
           AND `acked_at` IS NOT NULL \
           AND `acked_at` <= DATE_SUB(NOW(), INTERVAL ? DAY) \
           AND `id` < (SELECT `sentinel`.`max_id` FROM (SELECT MAX(`id`) AS `max_id` FROM {qualified_outbox_table}) AS `sentinel`) \
           AND `id` IN ({placeholders})"
    ))
}

/// Builds the origin-scoped MySQL 5.5-safe exact-ID `DELETE` SQL (`GAP-01` & `GAP-04`).
pub fn build_purge_acked_with_origin_sql(
    qualified_outbox_table: &str,
    id_count: usize,
) -> SyncResult<String> {
    if id_count == 0 {
        return Err(SyncError::DataConversionError(
            "cannot build purge SQL with zero event IDs".into(),
        ));
    }
    let placeholders = build_placeholders(id_count);
    Ok(format!(
        "DELETE FROM {qualified_outbox_table} \
         WHERE `status` = 1 \
           AND `acked_at` IS NOT NULL \
           AND `acked_at` <= DATE_SUB(NOW(), INTERVAL ? DAY) \
           AND BINARY `origin_node_id` = BINARY ? \
           AND `id` < (SELECT `sentinel`.`max_id` FROM (SELECT MAX(`id`) AS `max_id` FROM {qualified_outbox_table}) AS `sentinel`) \
           AND `id` IN ({placeholders})"
    ))
}

fn build_placeholders(count: usize) -> String {
    let mut out = String::with_capacity(count.saturating_mul(3));
    for idx in 0..count {
        if idx > 0 {
            out.push_str(", ");
        }
        out.push('?');
    }
    out
}

/// Formats, sanitizes, and UTF-8-safely truncates a [`SyncError`] for storage in
/// `sync_outbox.last_error` (`SPEC.md` §13 & §14; `risk_register.md` R-SEC-04).
pub fn format_sanitized_error(error: &SyncError, max_bytes: usize) -> String {
    let category = error_category_label(error);
    let disposition = error.retry_disposition();
    let raw = format!("[{category}/{disposition:?}] {error}");
    sanitize_error_text(&raw, max_bytes)
}

fn error_category_label(error: &SyncError) -> &'static str {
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

/// Redacts embedded credentials/tokens, normalizes control characters, and truncates
/// to at most `max_bytes` UTF-8 bytes without splitting multi-byte characters.
pub fn sanitize_error_text(raw: &str, max_bytes: usize) -> String {
    let normalized = normalize_control_chars(raw);
    let step1 = redact_uri_credentials(&normalized);
    let step2 = redact_identified_by(&step1);
    let step3 = redact_bearer_and_basic(&step2);
    let step4 = redact_sensitive_kv_pairs(&step3);
    truncate_utf8(&step4, max_bytes)
}

fn normalize_control_chars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = false;
    for ch in input.chars() {
        if ch.is_control() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            prev_space = ch == ' ';
            out.push(ch);
        }
    }
    out.trim().to_owned()
}

/// Redacts password segments in URIs like `mysql://user:secret@host:3306/db`.
fn redact_uri_credentials(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;

    while let Some(rel_scheme) = input[cursor..].find("://") {
        let authority_start = cursor + rel_scheme + 3;
        out.push_str(&input[cursor..authority_start]);

        let authority_end = input[authority_start..]
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '\'' | '"' | ')'))
            .map_or(input.len(), |rel| authority_start + rel);
        let authority = &input[authority_start..authority_end];

        if let Some(at_idx) = authority.rfind('@') {
            let userinfo = &authority[..at_idx];
            let host_part = &authority[at_idx..];
            if let Some(colon_idx) = userinfo.find(':') {
                out.push_str(&userinfo[..=colon_idx]);
                out.push_str(REDACTED_TOKEN);
            } else {
                out.push_str(REDACTED_TOKEN);
            }
            out.push_str(host_part);
        } else {
            out.push_str(authority);
        }
        cursor = authority_end;
    }

    out.push_str(&input[cursor..]);
    out
}

/// Redacts MySQL `IDENTIFIED BY '...'` / `IDENTIFIED BY "..."` clauses.
fn redact_identified_by(input: &str) -> String {
    const NEEDLE: &str = "identified by";
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;

    while let Some(rel) = lower[cursor..].find(NEEDLE) {
        let match_start = cursor + rel;
        let match_end = match_start + NEEDLE.len();
        out.push_str(&input[cursor..match_end]);

        let mut val_start = match_end;
        while val_start < input.len() && input.as_bytes()[val_start].is_ascii_whitespace() {
            val_start += 1;
        }
        out.push_str(&input[match_end..val_start]);

        if val_start < input.len() {
            let consumed = consume_secret_value(&input[val_start..]);
            out.push_str(REDACTED_TOKEN);
            cursor = val_start + consumed;
        } else {
            cursor = val_start;
        }
    }

    out.push_str(&input[cursor..]);
    out
}

/// Redacts `Bearer <token>` and `Basic <credentials>` headers.
fn redact_bearer_and_basic(input: &str) -> String {
    let mut current = input.to_owned();
    for scheme in ["bearer ", "basic "] {
        let lower = current.to_ascii_lowercase();
        let mut out = String::with_capacity(current.len());
        let mut cursor = 0usize;

        while let Some(rel) = lower[cursor..].find(scheme) {
            let start = cursor + rel;
            let boundary_ok = start == 0
                || (!current.as_bytes()[start - 1].is_ascii_alphanumeric()
                    && current.as_bytes()[start - 1] != b'_');
            let after_scheme = start + scheme.len();
            if !boundary_ok {
                out.push_str(&current[cursor..after_scheme]);
                cursor = after_scheme;
                continue;
            }
            out.push_str(&current[cursor..after_scheme]);
            let consumed = consume_secret_value(&current[after_scheme..]);
            if consumed > 0 {
                out.push_str(REDACTED_TOKEN);
                cursor = after_scheme + consumed;
            } else {
                cursor = after_scheme;
            }
        }
        out.push_str(&current[cursor..]);
        current = out;
    }
    current
}

/// Redacts sensitive key-value pairs (`password=...`, `"token": "..."`, `secret: ...`, etc.).
fn redact_sensitive_kv_pairs(input: &str) -> String {
    const SENSITIVE_KEYS: &[&str] = &[
        "password",
        "passwd",
        "pwd",
        "secret",
        "access_key",
        "api_key",
        "apikey",
        "private_key",
        "auth_token",
        "token",
        "authorization",
        "credential",
    ];

    let bytes = input.as_bytes();
    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        let mut matched_key_len = None;
        if i == 0 || (!bytes[i - 1].is_ascii_alphanumeric() && bytes[i - 1] != b'_') {
            for key in SENSITIVE_KEYS {
                if lower[i..].starts_with(key) {
                    let after_key = i + key.len();
                    let next_is_ident = after_key < bytes.len()
                        && (bytes[after_key].is_ascii_alphanumeric() || bytes[after_key] == b'_');
                    if !next_is_ident {
                        matched_key_len = Some(key.len());
                        break;
                    }
                }
            }
        }

        if let Some(key_len) = matched_key_len {
            let mut pos = i + key_len;
            // Allow optional closing quote on JSON-style keys like `"password": "..."`.
            if pos < bytes.len() && matches!(bytes[pos], b'"' | b'\'') {
                pos += 1;
            }
            while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos < bytes.len() && matches!(bytes[pos], b'=' | b':') {
                pos += 1;
                while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                out.push_str(&input[i..pos]);
                if pos < bytes.len() {
                    let rest_lower = &lower[pos..];
                    let already_scheme_redacted = rest_lower.starts_with("bearer [redacted]")
                        || rest_lower.starts_with("basic [redacted]");
                    if already_scheme_redacted {
                        i = pos;
                        continue;
                    }
                    let first = bytes[pos];
                    if matches!(first, b'"' | b'\'') {
                        let consumed = consume_quoted_value(&input[pos..]);
                        out.push(first as char);
                        out.push_str(REDACTED_TOKEN);
                        out.push(first as char);
                        i = pos + consumed;
                    } else {
                        let consumed = consume_unquoted_value(&input[pos..]);
                        if consumed > 0 {
                            out.push_str(REDACTED_TOKEN);
                            i = pos + consumed;
                        } else {
                            i = pos;
                        }
                    }
                } else {
                    i = pos;
                }
                continue;
            }
        }

        let ch = input[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

fn consume_secret_value(s: &str) -> usize {
    match s.as_bytes().first().copied() {
        Some(b'\'' | b'"') => consume_quoted_value(s),
        Some(_) => consume_unquoted_value(s),
        None => 0,
    }
}

fn consume_quoted_value(s: &str) -> usize {
    let bytes = s.as_bytes();
    let Some(&quote) = bytes.first() else {
        return 0;
    };
    let mut i = 1usize;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == quote {
            return i + 1;
        }
        i += 1;
    }
    bytes.len()
}

fn consume_unquoted_value(s: &str) -> usize {
    let mut len = 0usize;
    for (idx, ch) in s.char_indices() {
        if ch.is_whitespace() || matches!(ch, ',' | ';' | '&' | ')' | ']' | '}' | '\'' | '"') {
            return idx;
        }
        len = idx + ch.len_utf8();
    }
    len
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    if max_bytes == 0 {
        return String::new();
    }
    if max_bytes <= TRUNCATED_SUFFIX.len() {
        let mut end = max_bytes;
        while end > 0 && !input.is_char_boundary(end) {
            end -= 1;
        }
        return input[..end].to_owned();
    }
    let mut prefix_end = max_bytes - TRUNCATED_SUFFIX.len();
    while prefix_end > 0 && !input.is_char_boundary(prefix_end) {
        prefix_end -= 1;
    }
    let mut out = String::with_capacity(prefix_end + TRUNCATED_SUFFIX.len());
    out.push_str(&input[..prefix_end]);
    out.push_str(TRUNCATED_SUFFIX);
    out
}

fn map_mysql_error(action: &str, err: mysql_async::Error) -> SyncError {
    let safe_msg = sanitize_error_text(&format!("{action}: {err}"), DEFAULT_MAX_ERROR_BYTES);
    match err {
        mysql_async::Error::Server(server_err) => match server_err.code {
            1213 => SyncError::TransactionError {
                kind: TransactionKind::Deadlock,
                message: safe_msg,
            },
            1205 => SyncError::TransactionError {
                kind: TransactionKind::LockConflict,
                message: safe_msg,
            },
            1044 | 1045 | 1142 | 1143 | 1227 => SyncError::AuthenticationError(safe_msg),
            1054 | 1146 | 1412 => SyncError::SchemaMismatch(safe_msg),
            _ => SyncError::TransactionError {
                kind: TransactionKind::Other,
                message: safe_msg,
            },
        },
        _ => SyncError::ConnectionError(safe_msg),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use chrono::{DateTime, Duration, Utc};
    use indexmap::IndexMap;

    use super::*;
    use crate::core::models::{
        AffectedKey, ApplyBatch, ApplyStats, ChangeRow, CommittedTargetCleanupProof,
        EventChangeMapping, LeaseEpoch, OpType, OutboxEvent, PkComponent, PkPayload, SyncValue,
    };

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct FakeOutboxRow {
        id: u64,
        table_name: String,
        origin_node_id: Option<String>,
        peer_node_id: String,
        capture_generation: u64,
        has_bidi_payload: bool,
        status: OutboxStatus,
        attempts: u32,
        created_at: DateTime<Utc>,
        next_attempt_at: DateTime<Utc>,
        acked_at: Option<DateTime<Utc>>,
        last_error: Option<String>,
    }

    #[derive(Debug, Clone)]
    struct RecordedQuery {
        sql: String,
        params: Vec<SqlParam>,
    }

    #[derive(Debug, Clone)]
    struct FakeDbState {
        now: DateTime<Utc>,
        lock_held: bool,
        meta: Option<OutboxMetaRow>,
        outbox: BTreeMap<u64, FakeOutboxRow>,
    }

    #[derive(Debug)]
    struct FakeMySqlSession {
        committed: FakeDbState,
        in_tx: Option<FakeDbState>,
        recorded: Vec<RecordedQuery>,
        fail_next_dml: Option<SyncError>,
        has_origin_column: bool,
    }

    impl FakeMySqlSession {
        fn new(
            source_generation: SourceGeneration,
            high_water_mark: u64,
            rows: Vec<FakeOutboxRow>,
        ) -> Self {
            let outbox = rows.into_iter().map(|r| (r.id, r)).collect();
            Self {
                committed: FakeDbState {
                    now: DateTime::parse_from_rfc3339("2026-12-04T10:00:00Z")
                        .unwrap()
                        .with_timezone(&Utc),
                    lock_held: true,
                    meta: Some(OutboxMetaRow {
                        pipeline_id: "mysql-to-pg".into(),
                        source_node_id: "mysql_source".into(),
                        target_node_id: "pg_target".into(),
                        source_generation,
                        high_water_mark,
                    }),
                    outbox,
                },
                in_tx: None,
                recorded: Vec::new(),
                fail_next_dml: None,
                has_origin_column: false,
            }
        }

        fn with_origin_column(mut self, has_origin_column: bool) -> Self {
            self.has_origin_column = has_origin_column;
            self
        }

        fn active_state_mut(&mut self) -> &mut FakeDbState {
            self.in_tx.as_mut().unwrap_or(&mut self.committed)
        }

        fn active_state(&self) -> &FakeDbState {
            self.in_tx.as_ref().unwrap_or(&self.committed)
        }
    }

    #[async_trait]
    impl OutboxSession for FakeMySqlSession {
        async fn begin_tx(&mut self) -> SyncResult<()> {
            assert!(self.in_tx.is_none(), "nested transaction not expected");
            self.in_tx = Some(self.committed.clone());
            Ok(())
        }

        async fn commit_tx(&mut self) -> SyncResult<()> {
            let state = self.in_tx.take().expect("commit without active tx");
            self.committed = state;
            Ok(())
        }

        async fn rollback_tx(&mut self) -> SyncResult<()> {
            self.in_tx = None;
            Ok(())
        }

        async fn verify_named_lock(&mut self, _lock_name: &str) -> SyncResult<bool> {
            Ok(self.committed.lock_held)
        }

        async fn exec_dml(&mut self, sql: &str, params: Vec<SqlParam>) -> SyncResult<u64> {
            self.recorded.push(RecordedQuery {
                sql: sql.to_owned(),
                params: params.clone(),
            });

            if let Some(err) = self.fail_next_dml.take() {
                return Err(err);
            }

            let state = self.active_state_mut();
            let now = state.now;

            if sql.starts_with("UPDATE ") && sql.contains("SET `status` = 1, `acked_at` = NOW()") {
                let (id_params, expected_origin) =
                    if sql.contains("AND BINARY `origin_node_id` = BINARY ?") {
                        let (last, head) = params.split_last().expect("origin param");
                        let SqlParam::Str(origin) = last else {
                            panic!("expected Str origin param");
                        };
                        (head, Some(origin.as_str()))
                    } else {
                        (params.as_slice(), None)
                    };
                let mut affected = 0u64;
                for param in id_params {
                    let SqlParam::U64(id) = param else {
                        panic!("expected u64 ID param");
                    };
                    if let Some(row) = state.outbox.get_mut(id)
                        && row.status == OutboxStatus::Pending
                        && expected_origin
                            .is_none_or(|exp| row.origin_node_id.as_deref() == Some(exp))
                    {
                        row.status = OutboxStatus::Acked;
                        row.acked_at = Some(now);
                        affected += 1;
                    }
                }
                return Ok(affected);
            }

            if sql.starts_with("UPDATE ")
                && sql.contains("SET `high_water_mark` = GREATEST(`high_water_mark`, ?)")
            {
                let [
                    SqlParam::U64(candidate_hwm),
                    SqlParam::Str(pipeline_id),
                    SqlParam::Str(source_node_id),
                    SqlParam::Str(target_node_id),
                    SqlParam::U64(source_generation),
                ] = params.as_slice()
                else {
                    panic!("unexpected high_water_mark update params: {params:?}");
                };
                if let Some(meta) = state.meta.as_mut()
                    && meta.pipeline_id == *pipeline_id
                    && meta.source_node_id == *source_node_id
                    && meta.target_node_id == *target_node_id
                    && meta.source_generation == *source_generation
                {
                    let next = meta.high_water_mark.max(*candidate_hwm);
                    let changed = next != meta.high_water_mark;
                    meta.high_water_mark = next;
                    return Ok(u64::from(changed));
                }
                return Ok(0);
            }

            if sql.starts_with("UPDATE ") && sql.contains("SET `attempts` = `attempts` + 1") {
                let (delay_secs, last_error, event_id, expected_origin) =
                    if sql.contains("AND BINARY `origin_node_id` = BINARY ?") {
                        let [
                            SqlParam::U64(delay_secs),
                            SqlParam::Str(last_error),
                            SqlParam::U64(event_id),
                            SqlParam::Str(origin),
                        ] = params.as_slice()
                        else {
                            panic!("unexpected scoped retry params: {params:?}");
                        };
                        (delay_secs, last_error, event_id, Some(origin.as_str()))
                    } else {
                        let [
                            SqlParam::U64(delay_secs),
                            SqlParam::Str(last_error),
                            SqlParam::U64(event_id),
                        ] = params.as_slice()
                        else {
                            panic!("unexpected retry params: {params:?}");
                        };
                        (delay_secs, last_error, event_id, None)
                    };
                if let Some(row) = state.outbox.get_mut(event_id)
                    && row.status == OutboxStatus::Pending
                    && expected_origin.is_none_or(|exp| row.origin_node_id.as_deref() == Some(exp))
                {
                    row.attempts += 1;
                    row.next_attempt_at =
                        now + Duration::seconds(i64::try_from(*delay_secs).unwrap());
                    row.last_error = Some(last_error.clone());
                    return Ok(1);
                }
                return Ok(0);
            }

            if sql.starts_with("UPDATE ") && sql.contains("SET `status` = ?, `last_error` = ?") {
                let (status_code, last_error, event_id, expected_origin) =
                    if sql.contains("AND BINARY `origin_node_id` = BINARY ?") {
                        let [
                            SqlParam::U8(status_code),
                            SqlParam::Str(last_error),
                            SqlParam::U64(event_id),
                            SqlParam::Str(origin),
                        ] = params.as_slice()
                        else {
                            panic!("unexpected scoped mark status params: {params:?}");
                        };
                        (status_code, last_error, event_id, Some(origin.as_str()))
                    } else {
                        let [
                            SqlParam::U8(status_code),
                            SqlParam::Str(last_error),
                            SqlParam::U64(event_id),
                        ] = params.as_slice()
                        else {
                            panic!("unexpected mark status params: {params:?}");
                        };
                        (status_code, last_error, event_id, None)
                    };
                let target = OutboxStatus::try_from(*status_code)?;
                if let Some(row) = state.outbox.get_mut(event_id)
                    && row.status == OutboxStatus::Pending
                    && expected_origin.is_none_or(|exp| row.origin_node_id.as_deref() == Some(exp))
                {
                    row.status = target;
                    row.last_error = Some(last_error.clone());
                    return Ok(1);
                }
                return Ok(0);
            }

            if sql.starts_with("DELETE FROM ") {
                let (retention_days, expected_origin, id_params) =
                    if sql.contains("AND BINARY `origin_node_id` = BINARY ?") {
                        let [
                            SqlParam::U32(retention_days),
                            SqlParam::Str(origin),
                            rest @ ..,
                        ] = params.as_slice()
                        else {
                            panic!("unexpected scoped purge params: {params:?}");
                        };
                        (retention_days, Some(origin.as_str()), rest)
                    } else {
                        let Some((SqlParam::U32(retention_days), id_params)) = params.split_first()
                        else {
                            panic!("unexpected purge params: {params:?}");
                        };
                        (retention_days, None, id_params)
                    };
                let cutoff = now - Duration::days(i64::from(*retention_days));
                let Some(max_id) = state.outbox.keys().next_back().copied() else {
                    return Ok(0);
                };
                let target_ids: HashSet<u64> = id_params
                    .iter()
                    .map(|p| match p {
                        SqlParam::U64(id) => *id,
                        other => panic!("expected u64 id param, got {other:?}"),
                    })
                    .collect();

                let to_delete: Vec<u64> = state
                    .outbox
                    .values()
                    .filter(|row| {
                        row.status == OutboxStatus::Acked
                            && row.acked_at.is_some_and(|ts| ts <= cutoff)
                            && row.id < max_id
                            && target_ids.contains(&row.id)
                            && expected_origin
                                .is_none_or(|exp| row.origin_node_id.as_deref() == Some(exp))
                    })
                    .map(|row| row.id)
                    .collect();

                let count = to_delete.len() as u64;
                for id in to_delete {
                    state.outbox.remove(&id);
                }
                return Ok(count);
            }

            panic!("unexpected DML SQL in fake session: {sql}");
        }

        async fn query_meta(
            &mut self,
            sql: &str,
            params: Vec<SqlParam>,
        ) -> SyncResult<Option<OutboxMetaRow>> {
            self.recorded.push(RecordedQuery {
                sql: sql.to_owned(),
                params: params.clone(),
            });
            assert!(params.is_empty(), "singleton meta query takes no params");
            assert!(sql.contains("WHERE `id` = 1"));
            Ok(self.active_state().meta.clone())
        }

        async fn query_u64_column(
            &mut self,
            sql: &str,
            params: Vec<SqlParam>,
        ) -> SyncResult<Vec<u64>> {
            self.recorded.push(RecordedQuery {
                sql: sql.to_owned(),
                params: params.clone(),
            });
            let (retention_days, expected_origin, limit) =
                if sql.contains("AND BINARY `o`.`origin_node_id` = BINARY ?") {
                    let [
                        SqlParam::U32(retention_days),
                        SqlParam::Str(origin),
                        SqlParam::Str(_peer),
                        SqlParam::U64(_generation),
                        SqlParam::U64(limit),
                    ] = params.as_slice()
                    else {
                        panic!("unexpected scoped list_purge_candidates params: {params:?}");
                    };
                    (retention_days, Some(origin.as_str()), limit)
                } else if sql.contains("BINARY `o`.`table_name` IN (") {
                    let (SqlParam::U32(retention_days), rest) =
                        (&params[0], &params[1..])
                    else {
                        panic!("unexpected mixed list_purge_candidates params: {params:?}");
                    };
                    let (SqlParam::U64(limit), _) = (rest.last().unwrap(), rest) else {
                        panic!("unexpected mixed list_purge_candidates limit: {params:?}");
                    };
                    (retention_days, None, limit)
                } else {
                    let [SqlParam::U32(retention_days), SqlParam::U64(limit)] = params.as_slice()
                    else {
                        panic!("unexpected list_purge_candidates params: {params:?}");
                    };
                    (retention_days, None, limit)
                };
            let state = self.active_state();
            let Some(max_id) = state.outbox.keys().next_back().copied() else {
                return Ok(Vec::new());
            };
            let cutoff = state.now - Duration::days(i64::from(*retention_days));
            let mut eligible: Vec<&FakeOutboxRow> = state
                .outbox
                .values()
                .filter(|row| {
                    row.status == OutboxStatus::Acked
                        && row.acked_at.is_some_and(|ts| ts <= cutoff)
                        && row.id < max_id
                        && expected_origin
                            .is_none_or(|exp| row.origin_node_id.as_deref() == Some(exp))
                })
                .collect();
            eligible.sort_by_key(|row| (row.acked_at, row.id));
            Ok(eligible
                .into_iter()
                .take(usize::try_from(*limit).unwrap())
                .map(|row| row.id)
                .collect())
        }

        async fn query_opt_u8(
            &mut self,
            sql: &str,
            params: Vec<SqlParam>,
        ) -> SyncResult<Option<u8>> {
            self.recorded.push(RecordedQuery {
                sql: sql.to_owned(),
                params: params.clone(),
            });
            let [SqlParam::U64(event_id)] = params.as_slice() else {
                panic!("unexpected status lookup params: {params:?}");
            };
            Ok(self
                .active_state()
                .outbox
                .get(event_id)
                .map(|row| row.status.as_u8()))
        }

        async fn query_opt_u64(
            &mut self,
            sql: &str,
            params: Vec<SqlParam>,
        ) -> SyncResult<Option<u64>> {
            self.recorded.push(RecordedQuery {
                sql: sql.to_owned(),
                params: params.clone(),
            });
            assert!(params.is_empty(), "MAX(id) query takes no params");
            assert!(sql.contains("SELECT MAX(`id`)"));
            Ok(self.active_state().outbox.keys().next_back().copied())
        }

        async fn inspect_cleanup_source(
            &mut self,
            _schema: Option<&str>,
            source_node_id: &str,
        ) -> SyncResult<TargetCleanupBinding> {
            Ok(test_binding(source_node_id, [0x93; 32]))
        }

        async fn audit_outbox_identities(
            &mut self,
            _schema: Option<&str>,
            _outbox_table: &str,
            qualified_outbox_table: &str,
            ids: &[u64],
            scope: &EventScope,
            expected_peer: Option<&str>,
            one_way_tables: &BTreeSet<String>,
        ) -> SyncResult<OutboxRowIdentityAudit> {
            self.recorded.push(RecordedQuery {
                sql: format!("AUDIT identities FROM {qualified_outbox_table}"),
                params: ids.iter().copied().map(SqlParam::U64).collect(),
            });
            let mut audit = OutboxRowIdentityAudit {
                has_origin_column: self.has_origin_column,
                ..Default::default()
            };
            let state = self.active_state();
            for id in ids {
                if let Some(row) = state.outbox.get(id) {
                    audit.record_status(row.status.as_u8());
                    if !self.has_origin_column {
                        continue;
                    }
                    if !one_way_tables.is_empty()
                        && one_way_tables.contains(&row.table_name)
                        && !row.has_bidi_payload
                    {
                        let unattributed = row.origin_node_id.as_deref() == Some("")
                            && row.peer_node_id.is_empty()
                            && row.capture_generation == 0;
                        let attributed = row.origin_node_id.as_deref()
                            == Some(scope.source_node_id.as_str())
                            && expected_peer == Some(row.peer_node_id.as_str())
                            && row.capture_generation == scope.source_generation;
                        if unattributed || attributed {
                            audit.one_way_rows += 1;
                        } else {
                            audit.mismatched_route_rows += 1;
                        }
                        continue;
                    }
                    match row.origin_node_id.as_deref() {
                        Some(origin) if is_valid_node_id(origin) => {
                            if origin == scope.source_node_id {
                                audit.matched_rows += 1;
                            } else {
                                audit.mismatched_origin_rows += 1;
                            }
                        }
                        _ => {
                            audit.invalid_origin_rows += 1;
                        }
                    }
                }
            }
            Ok(audit)
        }
    }

    fn base_time() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-04T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn test_scope(generation: SourceGeneration) -> EventScope {
        EventScope {
            pipeline_id: "mysql-to-pg".into(),
            source_node_id: "mysql_source".into(),
            source_generation: generation,
        }
    }

    fn test_context(generation: SourceGeneration, lease_epoch: u64) -> ApplyContext {
        ApplyContext {
            scope: test_scope(generation),
            lease_epoch: LeaseEpoch(lease_epoch),
        }
    }

    fn pending_row(id: u64) -> FakeOutboxRow {
        FakeOutboxRow {
            id,
            table_name: "items".into(),
            origin_node_id: Some("mysql_source".into()),
            peer_node_id: "pg_target".into(),
            capture_generation: 0,
            has_bidi_payload: false,
            status: OutboxStatus::Pending,
            attempts: 0,
            created_at: base_time() - Duration::hours(1),
            next_attempt_at: base_time() - Duration::hours(1),
            acked_at: None,
            last_error: None,
        }
    }

    fn acked_row(id: u64, acked_days_ago: i64) -> FakeOutboxRow {
        FakeOutboxRow {
            id,
            table_name: "items".into(),
            origin_node_id: Some("mysql_source".into()),
            peer_node_id: "pg_target".into(),
            capture_generation: 0,
            has_bidi_payload: false,
            status: OutboxStatus::Acked,
            attempts: 0,
            created_at: base_time() - Duration::days(acked_days_ago + 1),
            next_attempt_at: base_time() - Duration::days(acked_days_ago + 1),
            acked_at: Some(base_time() - Duration::days(acked_days_ago)),
            last_error: None,
        }
    }

    fn test_binding(target_node_id: &str, fp: [u8; 32]) -> TargetCleanupBinding {
        TargetCleanupBinding::new(target_node_id.into(), fp).unwrap()
    }

    fn build_cleaned_events(
        acked: &AckedEvents,
        target_node_id: &str,
        fp: [u8; 32],
        lease_epoch: u64,
        fence_seq: u64,
    ) -> CleanedEvents {
        let acked = acked
            .clone()
            .bind_mysql_cleanup(
                test_binding(&acked.context().scope.source_node_id, [0x93; 32]),
                test_binding(target_node_id, fp),
                acked
                    .mysql_cleanup_endpoints()
                    .is_ok_and(|binding| binding.bidirectional),
            )
            .unwrap();
        CleanedEvents::from_committed_target_cleanup(
            &acked,
            CommittedTargetCleanupProof {
                target_node_id: target_node_id.into(),
                target_endpoint_fingerprint: fp,
                target_lease_epoch: lease_epoch,
                target_fence_seq: fence_seq,
                deleted_rows: acked.event_ids().len() as u64,
            },
        )
        .unwrap()
    }

    fn build_guarded_committed_events(
        context: &ApplyContext,
        event_ids: &[u64],
    ) -> CommittedEvents {
        CommittedEvents::from_verified_ack_ready(
            context.clone(),
            event_ids.to_vec(),
            ApplyStats::default(),
            Some(crate::core::conflict::GuardedTxnIdentity::new(
                1,
                [0x77_u8; 32],
            )),
        )
        .unwrap()
    }

    fn build_committed_events(context: &ApplyContext, event_ids: &[u64]) -> CommittedEvents {
        let events: Vec<OutboxEvent> = event_ids
            .iter()
            .map(|&id| OutboxEvent {
                event_id: id,
                source_generation: context.scope.source_generation,
                origin_node_id: None,
                old_row_payload: None,
                new_row_payload: None,
                causality: None,
                table_name: "items".into(),
                op_type: OpType::Insert,
                old_pk: None,
                new_pk: Some(PkPayload::new(vec![PkComponent::U64(id)])),
                created_at: base_time(),
            })
            .collect();
        let changes: Vec<EventChangeMapping> = event_ids
            .iter()
            .map(|&id| EventChangeMapping {
                source_key: AffectedKey {
                    table_name: "items".into(),
                    pk: PkPayload::new(vec![PkComponent::U64(id)]),
                },
                change: ChangeRow {
                    table_name: "items".into(),
                    op_type: OpType::Insert,
                    pk_values: vec![SyncValue::U64(id)],
                    values: IndexMap::new(),
                },
                source_event_ids: vec![id],
            })
            .collect();
        let batch = ApplyBatch::new(context.scope.clone(), events, changes).unwrap();
        CommittedEvents::from_committed_batch(context, &batch, ApplyStats::default()).unwrap()
    }

    #[test]
    fn outbox_status_codes_and_terminal_transitions_match_spec() {
        assert_eq!(OutboxStatus::Pending.as_u8(), 0);
        assert_eq!(OutboxStatus::Acked.as_u8(), 1);
        assert_eq!(OutboxStatus::DeadLetter.as_u8(), 2);
        assert_eq!(OutboxStatus::Paused.as_u8(), 3);

        for code in 0..=3u8 {
            let status = OutboxStatus::try_from(code).unwrap();
            assert_eq!(status.as_u8(), code);
        }
        assert!(matches!(
            OutboxStatus::try_from(4),
            Err(SyncError::DataConversionError(_))
        ));

        assert!(!OutboxStatus::Pending.is_terminal());
        assert!(OutboxStatus::Acked.is_terminal());
        assert!(OutboxStatus::Pending.can_transition_to(OutboxStatus::Acked));
        assert!(OutboxStatus::Pending.can_transition_to(OutboxStatus::DeadLetter));
        assert!(OutboxStatus::Pending.can_transition_to(OutboxStatus::Paused));
        assert!(OutboxStatus::Acked.can_transition_to(OutboxStatus::Acked));
        assert!(!OutboxStatus::Acked.can_transition_to(OutboxStatus::Pending));
        assert!(!OutboxStatus::Acked.can_transition_to(OutboxStatus::DeadLetter));
        assert!(!OutboxStatus::Acked.can_transition_to(OutboxStatus::Paused));
    }

    #[test]
    fn sql_builders_enforce_parameterization_singleton_meta_and_sentinel_guards() {
        let meta_lock_sql = build_lock_meta_sql("`sync_outbox_meta`");
        assert!(meta_lock_sql.contains(
            "`pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, `high_water_mark`"
        ));
        assert!(meta_lock_sql.contains("WHERE `id` = 1 FOR UPDATE"));

        let hwm_sql = build_advance_high_water_mark_sql("`sync_outbox_meta`");
        assert!(hwm_sql.contains("SET `high_water_mark` = GREATEST(`high_water_mark`, ?)"));
        assert!(hwm_sql.contains("WHERE `id` = 1"));
        assert!(hwm_sql.contains("BINARY `pipeline_id` = BINARY ?"));
        assert!(hwm_sql.contains("BINARY `source_node_id` = BINARY ?"));
        assert!(hwm_sql.contains("BINARY `target_node_id` = BINARY ?"));
        assert!(hwm_sql.contains("`source_generation` = ?"));

        let ack_sql = build_ack_events_sql("`sync_outbox`", 3).unwrap();
        assert!(ack_sql.contains("WHERE `status` = 0 AND `id` IN (?, ?, ?)"));
        assert!(build_ack_events_sql("`sync_outbox`", 0).is_err());

        let retry_sql = build_schedule_retry_sql("`sync_outbox`");
        assert!(retry_sql.contains("`attempts` = `attempts` + 1"));
        assert!(retry_sql.contains("DATE_ADD(NOW(), INTERVAL ? SECOND)"));
        assert!(retry_sql.contains("WHERE `id` = ? AND `status` = 0"));

        let list_sql = build_list_purge_candidates_sql("`sync_outbox`");
        assert!(list_sql.contains("SELECT MAX(`id`) AS `max_id` FROM `sync_outbox`"));
        assert!(list_sql.contains("ON `o`.`id` < `sentinel`.`max_id`"));
        assert!(list_sql.contains("WHERE `o`.`status` = 1"));
        assert!(list_sql.contains("DATE_SUB(NOW(), INTERVAL ? DAY)"));

        let purge_sql = build_purge_acked_sql("`sync_outbox`", 2).unwrap();
        assert!(purge_sql.contains("WHERE `status` = 1"));
        assert!(purge_sql.contains("DATE_SUB(NOW(), INTERVAL ? DAY)"));
        assert!(
            purge_sql.contains("SELECT `sentinel`.`max_id` FROM (SELECT MAX(`id`) AS `max_id`")
        );
        assert!(purge_sql.contains("AND `id` IN (?, ?)"));
        assert!(!purge_sql.contains("`id` <="));
        assert!(build_purge_acked_sql("`sync_outbox`", 0).is_err());
    }

    #[test]
    fn sanitize_error_redacts_secrets_and_truncates_utf8_safely() {
        let raw = "connect mysql://sync_user:TopSecret!99@10.0.0.5:3306/db?password=inline_pw&ssl=1 \
                   failed; Authorization: Bearer eyJhbGciOi.secret.sig; \
                   {\"api_key\": \"ak_12345\", \"token\": 'tok_xyz'} \
                   ALTER USER IDENTIFIED BY 'db_pass_42'\nsecond\tline";
        let sanitized = sanitize_error_text(raw, 512);

        for secret in [
            "TopSecret!99",
            "inline_pw",
            "eyJhbGciOi.secret.sig",
            "ak_12345",
            "tok_xyz",
            "db_pass_42",
        ] {
            assert!(
                !sanitized.contains(secret),
                "secret {secret:?} leaked in: {sanitized}"
            );
        }
        assert!(sanitized.contains("mysql://sync_user:[REDACTED]@10.0.0.5:3306/db"));
        assert!(sanitized.contains("password=[REDACTED]"));
        assert!(sanitized.contains("Bearer [REDACTED]"));
        assert!(sanitized.contains("\"api_key\": \"[REDACTED]\""));
        assert!(sanitized.contains("IDENTIFIED BY [REDACTED]"));
        assert!(!sanitized.contains('\n'));
        assert!(!sanitized.contains('\t'));

        // Multi-byte UTF-8 truncation must never split a character and must fit <= max_bytes.
        let unicode_err = SyncError::DataConversionError(
            "主键转换失败🚀密码password=secret_zh超出长度限制测试字符串测试字符串".into(),
        );
        for limit in [0, 5, 16, 32, 48, 64] {
            let truncated = format_sanitized_error(&unicode_err, limit);
            assert!(
                truncated.len() <= limit,
                "len {} exceeded limit {limit}: {truncated:?}",
                truncated.len()
            );
            assert!(!truncated.contains("secret_zh"));
        }
        let truncated_48 = format_sanitized_error(&unicode_err, 48);
        assert!(truncated_48.ends_with(TRUNCATED_SUFFIX));
    }

    #[test]
    fn identifier_comparison_follows_lower_case_table_names() {
        assert!(mysql_identifier_eq("sync_outbox", "sync_outbox", 0).unwrap());
        assert!(!mysql_identifier_eq("Sync_Outbox", "sync_outbox", 0).unwrap());
        assert!(mysql_identifier_eq("sync_outbox", "Sync_Outbox", 1).unwrap());
        assert!(mysql_identifier_eq("Sync_Outbox", "sync_OUTBOX", 2).unwrap());
        assert!(!mysql_identifier_eq("sync_outbox", "other", 1).unwrap());
        assert!(matches!(
            mysql_identifier_eq("sync_outbox", "sync_outbox", 3),
            Err(SyncError::SchemaMismatch(_))
        ));
    }

    #[tokio::test]
    async fn bidirectional_events_require_a_guarded_commit_receipt() {
        let ctx = test_context(3, 7);
        let fake = FakeMySqlSession::new(
            ctx.scope.source_generation,
            1,
            vec![pending_row(5), pending_row(6)],
        )
        .with_origin_column(true);
        let session = Arc::new(Mutex::new(fake));
        let config = AckerConfig::new(ctx.clone())
            .unwrap()
            .with_expected_peer_node_id("pg_target")
            .with_lock_name(
                lock_name(
                    &ctx.scope.pipeline_id,
                    &ctx.scope.source_node_id,
                    "pg_target",
                )
                .unwrap(),
            );
        let acker = MySql55Acker::with_session(Arc::clone(&session), config).unwrap();

        // A receipt without a guarded commit cannot ACK a stored bidirectional event.
        let unguarded = build_committed_events(&ctx, &[5, 6]);
        assert!(!unguarded.is_guarded());
        assert!(matches!(
            acker.ack_events(&unguarded).await,
            Err(SyncError::LoopGuardViolation(_))
        ));
        {
            let guard = session.lock().await;
            assert_eq!(guard.committed.outbox[&5].status, OutboxStatus::Pending);
            assert_eq!(guard.committed.outbox[&6].status, OutboxStatus::Pending);
            assert_eq!(
                guard.committed.meta.as_ref().unwrap().high_water_mark,
                1
            );
        }

        // With a guarded commit receipt and valid origin_node_id, ACK succeeds.
        let guarded = build_guarded_committed_events(&ctx, &[5, 6]);
        let report = acker.ack_events(&guarded).await.unwrap();
        assert_eq!(report.newly_acked, 2);

        // Legacy one-way outbox (no origin_node_id column) ACKs with an ordinary receipt.
        let legacy_session = Arc::new(Mutex::new(FakeMySqlSession::new(
            ctx.scope.source_generation,
            1,
            vec![pending_row(5)],
        )));
        let legacy_acker = MySql55Acker::with_session(
            legacy_session,
            AckerConfig::new(ctx.clone())
                .unwrap()
                .with_target_node_id("pg_target"),
        )
        .unwrap();
        let report = legacy_acker
            .ack_events(&build_committed_events(&ctx, &[5]))
            .await
            .unwrap();
        assert_eq!(report.newly_acked, 1);
    }

    #[tokio::test]
    async fn origin_node_id_audit_rejects_invalid_and_mismatched_origins_across_all_paths() {
        let ctx = test_context(3, 7);
        let mut empty_origin = pending_row(10);
        empty_origin.origin_node_id = Some(String::new());
        let mut null_origin = pending_row(11);
        null_origin.origin_node_id = None;
        let mut foreign_origin = pending_row(12);
        foreign_origin.origin_node_id = Some("foreign_node".into());
        let mut acked_foreign = acked_row(13, 30);
        acked_foreign.origin_node_id = Some("foreign_node".into());
        let mut acked_empty = acked_row(14, 30);
        acked_empty.origin_node_id = Some(String::new());
        let valid_acked = acked_row(15, 30);
        let sentinel = acked_row(20, 30);

        let fake = FakeMySqlSession::new(
            ctx.scope.source_generation,
            5,
            vec![
                empty_origin,
                null_origin,
                foreign_origin,
                acked_foreign,
                acked_empty,
                valid_acked,
                sentinel,
            ],
        )
        .with_origin_column(true);
        let session = Arc::new(Mutex::new(fake));
        let fp = [0xC1; 32];
        let config = AckerConfig::new(ctx.clone())
            .unwrap()
            .with_expected_peer_node_id("pg_target")
            .with_target_cleanup_binding(test_binding("pg_target", fp));
        let acker = MySql55Acker::with_session(Arc::clone(&session), config).unwrap();

        for bad_id in [10, 11, 12] {
            // Even a guarded receipt MUST be rejected when persisted origin_node_id is empty/NULL/foreign!
            let guarded = build_guarded_committed_events(&ctx, &[bad_id]);
            assert!(
                matches!(
                    acker.ack_events(&guarded).await,
                    Err(SyncError::InvalidEventOrigin(_))
                ),
                "ack_events must reject bad origin for event {bad_id}"
            );
            let identity = EventIdentity {
                source_generation: ctx.scope.source_generation,
                event_id: bad_id,
            };
            let err = SyncError::ConnectionError("test".into());
            assert!(matches!(
                acker.schedule_retry(&ctx, identity, &err, 10).await,
                Err(SyncError::InvalidEventOrigin(_))
            ));
            assert!(matches!(
                acker.mark_dead_letter(&ctx, identity, &err).await,
                Err(SyncError::InvalidEventOrigin(_))
            ));
            assert!(matches!(
                acker.mark_paused(&ctx, identity, &err).await,
                Err(SyncError::InvalidEventOrigin(_))
            ));
        }

        // list_purge_candidates skips foreign/empty origins and returns only valid matched ID 15.
        let candidates = acker.list_purge_candidates(&ctx, 7, 100).await.unwrap();
        assert_eq!(candidates.event_ids(), &[15]);

        // purge_acked rejects foreign/empty origin_node_id with InvalidEventOrigin and 0 rows deleted.
        for bad_acked_id in [13, 14] {
            let selected_endpoints = candidates.mysql_cleanup_endpoints().unwrap();
            let acked = AckedEvents::new(ctx.clone(), 7, vec![bad_acked_id, 15])
                .unwrap()
                .bind_mysql_cleanup(
                    selected_endpoints.source.clone(),
                    selected_endpoints.target.clone(),
                    true,
                )
                .unwrap();
            let cleaned = build_cleaned_events(&acked, "pg_target", fp, ctx.lease_epoch.0, 1);
            assert!(matches!(
                acker.purge_acked(&cleaned).await,
                Err(SyncError::InvalidEventOrigin(_))
            ));
        }

        let guard = session.lock().await;
        for id in [10, 11, 12] {
            assert_eq!(guard.committed.outbox[&id].status, OutboxStatus::Pending);
            assert_eq!(guard.committed.outbox[&id].attempts, 0);
        }
        assert!(guard.committed.outbox.contains_key(&13));
        assert!(guard.committed.outbox.contains_key(&14));
        assert!(guard.committed.outbox.contains_key(&15));
        assert_eq!(guard.committed.meta.as_ref().unwrap().high_water_mark, 5);
    }

    #[tokio::test]
    async fn ack_events_is_idempotent_advances_watermark_monotonically_and_chunks() {
        let ctx = test_context(3, 7);
        let session = Arc::new(Mutex::new(FakeMySqlSession::new(
            ctx.scope.source_generation,
            10,
            vec![
                pending_row(5),
                acked_row(10, 1),
                pending_row(12),
                pending_row(u64::MAX),
            ],
        )));
        let config = AckerConfig::new(ctx.clone())
            .unwrap()
            .with_target_node_id("pg_target")
            .with_lock_name(
                lock_name(
                    &ctx.scope.pipeline_id,
                    &ctx.scope.source_node_id,
                    "pg_target",
                )
                .unwrap(),
            )
            .with_max_in_batch_size(2);
        let acker = MySql55Acker::with_session(Arc::clone(&session), config).unwrap();

        // First ACK mixes out-of-order low ID (5), already-ACKed ID (10), new ID (12), and u64::MAX.
        let committed = build_committed_events(&ctx, &[5, 10, 12, u64::MAX]);
        let report = acker.ack_events(&committed).await.unwrap();
        assert_eq!(report.requested, 4);
        assert_eq!(report.newly_acked, 3);
        assert_eq!(report.high_water_mark, u64::MAX);

        // Re-ACKing the same committed receipt is completely idempotent (0 newly acked).
        let second = acker.ack_events(&committed).await.unwrap();
        assert_eq!(second.newly_acked, 0);
        assert_eq!(second.high_water_mark, u64::MAX);

        let guard = session.lock().await;
        assert_eq!(
            guard.committed.meta.as_ref().unwrap().high_water_mark,
            u64::MAX
        );
        // Existing ACKed row (id=10) retained its original acked_at timestamp.
        assert_eq!(
            guard.committed.outbox[&10].acked_at,
            Some(base_time() - Duration::days(1))
        );
        // Chunk size 2 produced two parameterized IN (?, ?) updates per ACK call.
        let ack_updates: Vec<&RecordedQuery> = guard
            .recorded
            .iter()
            .filter(|q| q.sql.contains("SET `status` = 1, `acked_at` = NOW()"))
            .collect();
        assert_eq!(ack_updates.len(), 4);
        assert!(ack_updates.iter().all(|q| q.sql.contains("IN (?, ?)")));
        assert_eq!(
            ack_updates[0].params,
            vec![SqlParam::U64(5), SqlParam::U64(10)]
        );
        assert_eq!(
            ack_updates[1].params,
            vec![SqlParam::U64(12), SqlParam::U64(u64::MAX)]
        );

        // High-water-mark update used GREATEST(high_water_mark, ?) with full N-1 link binding.
        let hwm_updates: Vec<&RecordedQuery> = guard
            .recorded
            .iter()
            .filter(|q| q.sql.contains("GREATEST(`high_water_mark`, ?)"))
            .collect();
        assert_eq!(hwm_updates.len(), 2);
        assert!(
            hwm_updates
                .iter()
                .all(|q| q.sql.contains("BINARY `pipeline_id` = BINARY ?"))
        );
        assert_eq!(
            hwm_updates[0].params,
            vec![
                SqlParam::U64(u64::MAX),
                SqlParam::Str("mysql-to-pg".into()),
                SqlParam::Str("mysql_source".into()),
                SqlParam::Str("pg_target".into()),
                SqlParam::U64(3),
            ]
        );
    }

    #[tokio::test]
    async fn ack_events_does_not_lower_high_water_mark_on_out_of_order_low_id() {
        let ctx = test_context(3, 2);
        let session = Arc::new(Mutex::new(FakeMySqlSession::new(
            ctx.scope.source_generation,
            500,
            vec![pending_row(42), acked_row(500, 0)],
        )));
        let acker = MySql55Acker::with_session(
            Arc::clone(&session),
            AckerConfig::new(ctx.clone())
                .unwrap()
                .with_target_node_id("pg_target"),
        )
        .unwrap();

        let committed = build_committed_events(&ctx, &[42]);
        let report = acker.ack_events(&committed).await.unwrap();
        assert_eq!(report.newly_acked, 1);
        assert_eq!(report.high_water_mark, 500);

        let guard = session.lock().await;
        assert_eq!(guard.committed.outbox[&42].status, OutboxStatus::Acked);
        assert_eq!(
            guard.committed.meta.as_ref().unwrap().high_water_mark,
            500
        );
    }

    #[tokio::test]
    async fn schedule_retry_dead_letter_and_pause_never_resurrect_acked_rows() {
        let ctx = test_context(4, 9);
        let session = Arc::new(Mutex::new(FakeMySqlSession::new(
            ctx.scope.source_generation,
            20,
            vec![
                pending_row(1),
                pending_row(2),
                pending_row(3),
                acked_row(4, 2),
            ],
        )));
        let acker = MySql55Acker::with_session(
            Arc::clone(&session),
            AckerConfig::new(ctx.clone())
                .unwrap()
                .with_target_node_id("pg_target")
                .with_max_error_bytes(160),
        )
        .unwrap();

        // 1. Retry a PENDING event: increments attempts, schedules next_attempt_at, sanitizes error.
        let transient = SyncError::ConnectionError(
            "lost conn to mysql://u:my_secret_pw@127.0.0.1:3306/src".into(),
        );
        let outcome = acker
            .schedule_retry(
                &ctx,
                EventIdentity {
                    source_generation: 4,
                    event_id: 1,
                },
                &transient,
                15,
            )
            .await
            .unwrap();
        assert_eq!(outcome, TransitionOutcome::Updated);

        // 2. Mark PENDING event 2 as DEAD_LETTER.
        let data_err = SyncError::DataConversionError("bad value token=secret_tok_9".into());
        let dlq_outcome = acker
            .mark_dead_letter(
                &ctx,
                EventIdentity {
                    source_generation: 4,
                    event_id: 2,
                },
                &data_err,
            )
            .await
            .unwrap();
        assert_eq!(dlq_outcome, TransitionOutcome::Updated);
        // Repeating mark_dead_letter reports AlreadyInTargetStatus without error.
        let dlq_repeat = acker
            .mark_dead_letter(
                &ctx,
                EventIdentity {
                    source_generation: 4,
                    event_id: 2,
                },
                &data_err,
            )
            .await
            .unwrap();
        assert_eq!(
            dlq_repeat,
            TransitionOutcome::AlreadyInTargetStatus(OutboxStatus::DeadLetter)
        );

        // 3. Mark PENDING event 3 as PAUSED.
        let schema_err = SyncError::SchemaMismatch("column dropped".into());
        let pause_outcome = acker
            .mark_paused(
                &ctx,
                EventIdentity {
                    source_generation: 4,
                    event_id: 3,
                },
                &schema_err,
            )
            .await
            .unwrap();
        assert_eq!(pause_outcome, TransitionOutcome::Updated);

        // 4. Attempting retry / dead-letter / pause on ACKED event 4 MUST NOT resurrect it!
        let acked_id = EventIdentity {
            source_generation: 4,
            event_id: 4,
        };
        assert_eq!(
            acker
                .schedule_retry(&ctx, acked_id, &transient, 30)
                .await
                .unwrap(),
            TransitionOutcome::SkippedAlreadyAcked
        );
        assert_eq!(
            acker
                .mark_dead_letter(&ctx, acked_id, &data_err)
                .await
                .unwrap(),
            TransitionOutcome::SkippedAlreadyAcked
        );
        assert_eq!(
            acker
                .mark_paused(&ctx, acked_id, &schema_err)
                .await
                .unwrap(),
            TransitionOutcome::SkippedAlreadyAcked
        );

        let guard = session.lock().await;
        let row1 = &guard.committed.outbox[&1];
        assert_eq!(row1.status, OutboxStatus::Pending);
        assert_eq!(row1.attempts, 1);
        assert_eq!(row1.next_attempt_at, base_time() + Duration::seconds(15));
        assert!(!row1.last_error.as_deref().unwrap().contains("my_secret_pw"));
        assert!(row1.last_error.as_deref().unwrap().contains(REDACTED_TOKEN));

        let row2 = &guard.committed.outbox[&2];
        assert_eq!(row2.status, OutboxStatus::DeadLetter);
        assert!(!row2.last_error.as_deref().unwrap().contains("secret_tok_9"));

        let row3 = &guard.committed.outbox[&3];
        assert_eq!(row3.status, OutboxStatus::Paused);
        assert!(
            row3.last_error
                .as_deref()
                .unwrap()
                .contains("SchemaMismatch")
        );

        // ACKED row 4 is completely untouched.
        let row4 = &guard.committed.outbox[&4];
        assert_eq!(row4.status, OutboxStatus::Acked);
        assert_eq!(row4.attempts, 0);
        assert_eq!(row4.last_error, None);
        assert_eq!(row4.acked_at, Some(base_time() - Duration::days(2)));
    }

    #[tokio::test]
    async fn purge_candidates_and_purge_acked_preserve_sentinel_and_non_acked_rows() {
        let ctx = test_context(5, 11);
        // Row 10: ACKED, 10 days old -> eligible
        // Row 20: PENDING -> must NEVER be selected or purged
        // Row 30: ACKED, 9 days old -> eligible
        // Row 40: ACKED, 2 days old -> inside 7-day retention window -> must NOT be purged
        // Row 50: DEAD_LETTER -> must NEVER be purged
        // Row 60: ACKED, 30 days old, MAX(id) sentinel -> MUST BE EXCLUDED (GAP-01)
        let mut dlq_row = pending_row(50);
        dlq_row.status = OutboxStatus::DeadLetter;
        let session = Arc::new(Mutex::new(FakeMySqlSession::new(
            ctx.scope.source_generation,
            60,
            vec![
                acked_row(10, 10),
                pending_row(20),
                acked_row(30, 9),
                acked_row(40, 2),
                dlq_row,
                acked_row(60, 30),
            ],
        )));
        let fp = [0x11_u8; 32];
        let acker = MySql55Acker::with_session(
            Arc::clone(&session),
            AckerConfig::new(ctx.clone())
                .unwrap()
                .with_target_cleanup_binding(test_binding("pg_target", fp)),
        )
        .unwrap();

        let candidates = acker.list_purge_candidates(&ctx, 7, 100).await.unwrap();
        assert_eq!(candidates.event_ids(), &[10, 30]);
        assert_eq!(candidates.retention_days(), 7);

        // Even if a CleanedEvents includes PENDING (20), fresh ACKED (40),
        // DEAD_LETTER (50), and sentinel MAX(id) (60), SQL re-checks protect them all!
        let forged_acked = AckedEvents::new(ctx.clone(), 7, vec![10, 20, 40, 50, 60]).unwrap();
        let forged_cleaned =
            build_cleaned_events(&forged_acked, "pg_target", fp, ctx.lease_epoch.0, 1);
        let deleted = acker.purge_acked(&forged_cleaned).await.unwrap();
        assert_eq!(deleted, 1); // Only ID 10 was eligible and in the exact ID set (30 was NOT in forged set!)

        let guard = session.lock().await;
        assert!(!guard.committed.outbox.contains_key(&10));
        // GAP-04 proof: row 30 had id < 60 and was eligible, yet was NOT deleted because
        // purge_acked deletes ONLY exact IDs from CleanedEvents, never a range!
        assert!(guard.committed.outbox.contains_key(&30));
        // PENDING, fresh ACKED, DEAD_LETTER, and sentinel MAX(id)=60 are all preserved.
        assert_eq!(guard.committed.outbox[&20].status, OutboxStatus::Pending);
        assert_eq!(guard.committed.outbox[&40].status, OutboxStatus::Acked);
        assert_eq!(guard.committed.outbox[&50].status, OutboxStatus::DeadLetter);
        assert_eq!(guard.committed.outbox[&60].status, OutboxStatus::Acked);
        // High water mark never decreases during purge.
        assert_eq!(guard.committed.meta.as_ref().unwrap().high_water_mark, 60);
    }

    #[tokio::test]
    async fn single_row_table_never_deletes_sole_sentinel_row() {
        let ctx = test_context(6, 1);
        let session = Arc::new(Mutex::new(FakeMySqlSession::new(
            ctx.scope.source_generation,
            999,
            vec![acked_row(999, 365)],
        )));
        let fp = [0x22_u8; 32];
        let acker = MySql55Acker::with_session(
            Arc::clone(&session),
            AckerConfig::new(ctx.clone())
                .unwrap()
                .with_target_cleanup_binding(test_binding("pg_target", fp)),
        )
        .unwrap();

        let candidates = acker.list_purge_candidates(&ctx, 7, 100).await.unwrap();
        assert!(candidates.event_ids().is_empty());

        let forced = build_cleaned_events(
            &AckedEvents::new(ctx.clone(), 7, vec![999]).unwrap(),
            "pg_target",
            fp,
            ctx.lease_epoch.0,
            1,
        );
        let deleted = acker.purge_acked(&forced).await.unwrap();
        assert_eq!(deleted, 0);
        assert!(session.lock().await.committed.outbox.contains_key(&999));
    }

    #[tokio::test]
    async fn rejects_stale_generation_stale_lease_and_lost_named_lock() {
        let active_ctx = test_context(10, 5);
        let session = Arc::new(Mutex::new(FakeMySqlSession::new(
            active_ctx.scope.source_generation,
            100,
            vec![pending_row(101), acked_row(50, 30), acked_row(100, 1)],
        )));
        let fp = [0x33_u8; 32];
        let config = AckerConfig::new(active_ctx.clone())
            .unwrap()
            .with_target_node_id("pg_target")
            .with_lock_name(
                lock_name(
                    &active_ctx.scope.pipeline_id,
                    &active_ctx.scope.source_node_id,
                    "pg_target",
                )
                .unwrap(),
            )
            .with_target_cleanup_binding(test_binding("pg_target", fp));
        let acker = MySql55Acker::with_session(Arc::clone(&session), config).unwrap();

        // 1. Stale generation in CommittedEvents / ApplyContext.
        let stale_gen_ctx = test_context(9, 5);
        let stale_committed = build_committed_events(&stale_gen_ctx, &[101]);
        assert!(matches!(
            acker.ack_events(&stale_committed).await,
            Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                ..
            })
        ));

        // 2. Stale generation in EventIdentity passed to schedule_retry / mark_dead_letter / mark_paused.
        let stale_event = EventIdentity {
            source_generation: 9,
            event_id: 101,
        };
        let err = SyncError::ConnectionError("timeout".into());
        assert!(matches!(
            acker
                .schedule_retry(&active_ctx, stale_event, &err, 5)
                .await,
            Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                ..
            })
        ));
        assert!(matches!(
            acker.mark_dead_letter(&active_ctx, stale_event, &err).await,
            Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                ..
            })
        ));
        assert!(matches!(
            acker.mark_paused(&active_ctx, stale_event, &err).await,
            Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                ..
            })
        ));

        // 3. Stale lease_epoch on purge candidate listing and purge execution.
        let stale_lease_ctx = test_context(10, 4);
        assert!(matches!(
            acker.list_purge_candidates(&stale_lease_ctx, 7, 10).await,
            Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                ..
            })
        ));
        let stale_lease_epoch = stale_lease_ctx.lease_epoch.0;
        let stale_cleaned = build_cleaned_events(
            &AckedEvents::new(stale_lease_ctx, 7, vec![50]).unwrap(),
            "pg_target",
            fp,
            stale_lease_epoch,
            1,
        );
        assert!(matches!(
            acker.purge_acked(&stale_cleaned).await,
            Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                ..
            })
        ));

        // 4. Out-of-band generation advance persisted in sync_outbox_meta rejects mutations & purges.
        {
            let mut guard = session.lock().await;
            guard.committed.meta.as_mut().unwrap().source_generation = 11;
        }
        let valid_committed = build_committed_events(&active_ctx, &[101]);
        assert!(matches!(
            acker.ack_events(&valid_committed).await,
            Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                ..
            })
        ));
        assert!(matches!(
            acker.list_purge_candidates(&active_ctx, 7, 10).await,
            Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                ..
            })
        ));
        let valid_cleaned = build_cleaned_events(
            &AckedEvents::new(active_ctx.clone(), 7, vec![50]).unwrap(),
            "pg_target",
            fp,
            active_ctx.lease_epoch.0,
            1,
        );
        assert!(matches!(
            acker.purge_acked(&valid_cleaned).await,
            Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                ..
            })
        ));

        // 5. Lost MySQL GET_LOCK rejects mutations immediately.
        {
            let mut guard = session.lock().await;
            guard.committed.meta.as_mut().unwrap().source_generation = 10;
            guard.committed.lock_held = false;
        }
        assert!(matches!(
            acker.ack_events(&valid_committed).await,
            Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                ..
            })
        ));

        // Verify no mutations leaked through any rejected call.
        let guard = session.lock().await;
        assert_eq!(guard.committed.outbox[&101].status, OutboxStatus::Pending);
        assert!(guard.committed.outbox.contains_key(&50));
    }

    #[tokio::test]
    async fn ack_transaction_rolls_back_atomically_on_dml_failure() {
        let ctx = test_context(2, 3);
        let session = Arc::new(Mutex::new(FakeMySqlSession::new(
            ctx.scope.source_generation,
            10,
            vec![pending_row(11), pending_row(12)],
        )));
        let acker = MySql55Acker::with_session(
            Arc::clone(&session),
            AckerConfig::new(ctx.clone())
                .unwrap()
                .with_target_node_id("pg_target")
                .with_max_in_batch_size(1),
        )
        .unwrap();

        // Inject failure on first DML so commit never happens; verify rollback leaves state intact.
        session.lock().await.fail_next_dml = Some(SyncError::TransactionError {
            kind: TransactionKind::Deadlock,
            message: "deadlock".into(),
        });
        let committed = build_committed_events(&ctx, &[11, 12]);
        assert!(matches!(
            acker.ack_events(&committed).await,
            Err(SyncError::TransactionError {
                kind: TransactionKind::Deadlock,
                ..
            })
        ));

        let guard = session.lock().await;
        assert!(guard.in_tx.is_none());
        assert_eq!(guard.committed.outbox[&11].status, OutboxStatus::Pending);
        assert_eq!(guard.committed.outbox[&12].status, OutboxStatus::Pending);
        assert_eq!(
            guard.committed.meta.as_ref().unwrap().high_water_mark,
            10
        );
    }

    #[tokio::test]
    async fn rejects_purge_when_outbox_max_id_regressed_below_high_water_mark() {
        let ctx = test_context(7, 2);
        // Simulate GAP-01 regression: persisted high_water_mark is 100, but sync_outbox MAX(id) is 50.
        let session = Arc::new(Mutex::new(FakeMySqlSession::new(
            ctx.scope.source_generation,
            100,
            vec![acked_row(10, 30), acked_row(50, 30)],
        )));
        let fp = [0x44_u8; 32];
        let acker = MySql55Acker::with_session(
            Arc::clone(&session),
            AckerConfig::new(ctx.clone())
                .unwrap()
                .with_target_cleanup_binding(test_binding("pg_target", fp)),
        )
        .unwrap();

        assert!(matches!(
            acker.list_purge_candidates(&ctx, 7, 100).await,
            Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                ..
            })
        ));
        let cleaned = build_cleaned_events(
            &AckedEvents::new(ctx.clone(), 7, vec![10]).unwrap(),
            "pg_target",
            fp,
            ctx.lease_epoch.0,
            1,
        );
        assert!(matches!(
            acker.purge_acked(&cleaned).await,
            Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                ..
            })
        ));
        // Nothing was deleted when continuity failed.
        assert!(session.lock().await.committed.outbox.contains_key(&10));
    }

    #[tokio::test]
    async fn empty_purge_and_zero_limit_are_safe_noops() {
        let ctx = test_context(8, 3);
        let session = Arc::new(Mutex::new(FakeMySqlSession::new(
            ctx.scope.source_generation,
            10,
            vec![acked_row(10, 30)],
        )));
        let fp = [0x55_u8; 32];
        let acker = MySql55Acker::with_session(
            Arc::clone(&session),
            AckerConfig::new(ctx.clone())
                .unwrap()
                .with_target_cleanup_binding(test_binding("pg_target", fp)),
        )
        .unwrap();

        let empty_candidates = acker.list_purge_candidates(&ctx, 7, 0).await.unwrap();
        assert!(empty_candidates.event_ids().is_empty());

        let empty_cleaned =
            build_cleaned_events(&empty_candidates, "pg_target", fp, ctx.lease_epoch.0, 1);
        assert_eq!(acker.purge_acked(&empty_cleaned).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn purge_acked_fails_closed_on_unbound_or_mismatched_target_cleanup_proof() {
        let ctx = test_context(8, 3);
        let fp = [0x66_u8; 32];
        let session = Arc::new(Mutex::new(FakeMySqlSession::new(
            ctx.scope.source_generation,
            20,
            vec![acked_row(10, 30), acked_row(20, 0)],
        )));
        let acked = AckedEvents::new(ctx.clone(), 7, vec![10]).unwrap();
        let valid_cleaned = build_cleaned_events(&acked, "pg_target", fp, ctx.lease_epoch.0, 9);

        // 1. Unbound acker fails closed with zero rows deleted.
        let unbound = MySql55Acker::with_session(
            Arc::clone(&session),
            AckerConfig::new(ctx.clone())
                .unwrap()
                .with_target_node_id("pg_target"),
        )
        .unwrap();
        assert!(matches!(
            unbound.purge_acked(&valid_cleaned).await,
            Err(SyncError::LeaseLost(msg)) if msg.contains("target cleanup endpoint binding")
        ));

        // Bound acker for negative proof checks.
        let bound = MySql55Acker::with_session(
            Arc::clone(&session),
            AckerConfig::new(ctx.clone())
                .unwrap()
                .with_target_cleanup_binding(test_binding("pg_target", fp)),
        )
        .unwrap();

        // 2. Wrong target endpoint fingerprint.
        let wrong_fp =
            build_cleaned_events(&acked, "pg_target", [0x77_u8; 32], ctx.lease_epoch.0, 9);
        assert!(matches!(
            bound.purge_acked(&wrong_fp).await,
            Err(SyncError::LeaseLost(_))
        ));

        // 3. Wrong target node_id.
        let wrong_node = build_cleaned_events(&acked, "other_pg", fp, ctx.lease_epoch.0, 9);
        assert!(matches!(
            bound.purge_acked(&wrong_node).await,
            Err(SyncError::LeaseLost(_))
        ));

        // 4. Proof with target_lease_epoch != active.lease_epoch.0 (constructed via matching acked epoch).
        let wrong_epoch_ctx = test_context(8, ctx.lease_epoch.0 + 1);
        let wrong_epoch_acked = AckedEvents::new(wrong_epoch_ctx.clone(), 7, vec![10]).unwrap();
        let wrong_epoch_cleaned = build_cleaned_events(
            &wrong_epoch_acked,
            "pg_target",
            fp,
            wrong_epoch_ctx.lease_epoch.0,
            9,
        );
        assert!(matches!(
            bound.purge_acked(&wrong_epoch_cleaned).await,
            Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                ..
            } | SyncError::LeaseLost(_))
        ));

        // Verify row 10 was never deleted by any failed purge.
        assert!(session.lock().await.committed.outbox.contains_key(&10));
    }

    #[test]
    fn config_and_identifier_validation_rejects_unsafe_inputs() {
        assert!(AckerConfig::new(test_context(1, 0)).is_err());
        assert!(validate_mysql_identifier("sync_outbox").is_ok());
        assert!(validate_mysql_identifier("sync_outbox; DROP TABLE x").is_err());
        assert!(validate_mysql_identifier("123bad").is_err());
        assert!(validate_mysql_identifier("").is_err());
        assert!(
            AckerConfig::new(test_context(1, 1))
                .unwrap()
                .with_max_in_batch_size(0)
                .validate()
                .is_err()
        );
        assert!(
            AckerConfig::new(test_context(1, 1))
                .unwrap()
                .with_lock_name("x".repeat(65))
                .validate()
                .is_err()
        );
        // Rejects missing target_node_id and mismatched lock_name when constructing MySql55Acker.
        let ctx = test_context(1, 1);
        let dummy_session = Arc::new(Mutex::new(FakeMySqlSession::new(1, 0, Vec::new())));
        assert!(matches!(
            MySql55Acker::with_session(
                Arc::clone(&dummy_session),
                AckerConfig::new(ctx.clone()).unwrap(),
            ),
            Err(SyncError::ConfigurationError(_))
        ));
        assert!(
            AckerConfig::new(ctx.clone())
                .unwrap()
                .with_target_node_id("pg_target")
                .with_lock_name("bifrost:stale-v1-lock")
                .validate()
                .is_err()
        );
    }

    #[tokio::test]
    async fn n1_rejects_empty_or_mismatched_outbox_meta_binding() {
        let ctx = test_context(3, 7);
        let cases = [
            ("", "mysql_source", "pg_target"),
            ("mysql-to-pg", "", "pg_target"),
            ("mysql-to-pg", "mysql_source", ""),
            ("other-pipe", "mysql_source", "pg_target"),
            ("mysql-to-pg", "other_mysql", "pg_target"),
            ("mysql-to-pg", "mysql_source", "other_pg"),
        ];
        for (pipe, src, tgt) in cases {
            let session = Arc::new(Mutex::new(FakeMySqlSession::new(
                ctx.scope.source_generation,
                10,
                vec![pending_row(11)],
            )));
            {
                let mut guard = session.lock().await;
                let meta = guard.committed.meta.as_mut().unwrap();
                meta.pipeline_id = pipe.into();
                meta.source_node_id = src.into();
                meta.target_node_id = tgt.into();
            }
            let acker = MySql55Acker::with_session(
                Arc::clone(&session),
                AckerConfig::new(ctx.clone())
                    .unwrap()
                    .with_target_node_id("pg_target"),
            )
            .unwrap();
            let committed = build_committed_events(&ctx, &[11]);
            assert!(
                matches!(
                    acker.ack_events(&committed).await,
                    Err(SyncError::TransactionError {
                        kind: TransactionKind::LeaseLost,
                        ..
                    })
                ),
                "expected LeaseLost for meta ({pipe:?}, {src:?}, {tgt:?})"
            );
            assert_eq!(
                session.lock().await.committed.outbox[&11].status,
                OutboxStatus::Pending
            );
        }
    }

    #[tokio::test]
    async fn mixed_outbox_allows_unguarded_ack_for_one_way_tables_only() {
        let ctx = test_context(3, 7);
        let mut ow_row = pending_row(1);
        ow_row.table_name = "price_list".into();
        ow_row.origin_node_id = Some(String::new());
        ow_row.peer_node_id = String::new();
        ow_row.capture_generation = 0;

        let mut bi_row = pending_row(2);
        bi_row.table_name = "users".into();
        bi_row.origin_node_id = Some("mysql_source".into());
        bi_row.peer_node_id = "pg_target".into();
        bi_row.capture_generation = 3;
        bi_row.has_bidi_payload = true;

        let session = Arc::new(Mutex::new(
            FakeMySqlSession::new(ctx.scope.source_generation, 0, vec![ow_row, bi_row])
                .with_origin_column(true),
        ));
        let acker = MySql55Acker::with_session(
            Arc::clone(&session),
            AckerConfig::new(ctx.clone())
                .unwrap()
                .with_expected_peer_node_id("pg_target")
                .with_one_way_tables(["price_list".into()]),
        )
        .unwrap();

        // One-way row 1 ACKs cleanly with an unguarded receipt.
        let ow_committed = build_committed_events(&ctx, &[1]);
        let report = acker.ack_events(&ow_committed).await.unwrap();
        assert_eq!(report.newly_acked, 1);

        // Bidirectional row 2 STILL fails closed without a guarded receipt.
        let unguarded_bi = build_committed_events(&ctx, &[2]);
        assert!(matches!(
            acker.ack_events(&unguarded_bi).await,
            Err(SyncError::LoopGuardViolation(_))
        ));
        // Bidirectional row 2 succeeds with a guarded receipt.
        let guarded_bi = build_guarded_committed_events(&ctx, &[2]);
        let report_bi = acker.ack_events(&guarded_bi).await.unwrap();
        assert_eq!(report_bi.newly_acked, 1);
    }
}
