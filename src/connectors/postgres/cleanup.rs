//! Coordinated exact-ACK cleanup for PostgreSQL system ledgers (`SPEC.md` §8.1.1 / GAP-04,
//! `PLAN.md` Milestone 3.2).
//!
//! Receipts and ACK proofs carry private fields with strictly `pub(crate)` transaction-bound
//! constructors and are bound to the live PostgreSQL endpoint identity (`pg_control_system()`
//! `system_identifier`, `current_database()`, managed schema, and `node_id`).
//!
//! All PG source-side cleanup steps (`select_pg_outbox_purge_candidates`, `purge_pg_outbox_acked`)
//! MUST execute on the dedicated unpooled lease connection (`&mut PgDedicatedConnection`) and prove
//! inside the transaction via `pg_locks` that `pg_backend_pid()` holds the pipeline advisory lock,
//! alongside `sync_pipeline_state FOR UPDATE` and `sync_outbox_meta FOR UPDATE`.

use mysql_async::TxOpts;
use mysql_async::prelude::Queryable;
use rust_decimal::Decimal;
use sha2::{Digest, Sha256};
use tokio_postgres::Transaction;

use crate::config::{DbDriver, NodeConfig};
use crate::connectors::mysql55::dialect::{
    MySql55Dialect, PIPELINE_STATE_TABLE as MYSQL_PIPELINE_STATE_TABLE,
};
use crate::core::errors::{SyncError, SyncResult};
use crate::core::models::{AckedEvents, ApplyContext, CleanedEvents};
use crate::core::traits::DbConnector;

use super::pool::{PgDedicatedConnection, PgPoolManager, run_pg};
use super::schema::{
    APPLIED_EVENTS_TABLE, OUTBOX_META_TABLE, OUTBOX_TABLE, PIPELINE_STATE_TABLE, is_valid_node_id,
    parse_u64_numeric, quote_qualified_pg_table, validate_node_id_config, validate_node_id_lease,
    validate_scope_id_config, validate_scope_id_lease,
};

/// Derives the stable positive 64-bit PostgreSQL advisory lock key scoped to the directed link
/// `(pipeline_id, source_node_id, target_node_id)` (`SPEC.md` §4.2 #4, §8.4, §20 N-5).
pub fn pg_pipeline_advisory_lock_key(
    pipeline_id: &str,
    source_node_id: &str,
    target_node_id: &str,
) -> SyncResult<i64> {
    validate_scope_id_config(pipeline_id, "pg_pipeline_advisory_lock_key.pipeline_id")?;
    validate_node_id_config(source_node_id, "pg_pipeline_advisory_lock_key.source_node_id")?;
    validate_node_id_config(target_node_id, "pg_pipeline_advisory_lock_key.target_node_id")?;
    if source_node_id == target_node_id {
        return Err(SyncError::ConfigurationError(format!(
            "pg_pipeline_advisory_lock_key requires distinct source_node_id and target_node_id (got {source_node_id:?})"
        )));
    }
    let mut hasher = Sha256::new();
    hasher.update(b"bifrost/pg-advisory-lease/v2");
    for part in [pipeline_id, source_node_id, target_node_id] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    let digest = hasher.finalize();
    let raw = u64::from_be_bytes(digest[..8].try_into().expect("sha256 prefix is 8 bytes"));
    Ok(((raw & (i64::MAX as u64)).max(1)) as i64)
}

/// Physical PostgreSQL endpoint identity observed inside a database transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgEndpointIdentity {
    system_identifier: i64,
    database_name: String,
    managed_schema: String,
    node_id: String,
}

impl PgEndpointIdentity {
    pub(crate) fn from_live_tx(
        system_identifier: i64,
        database_name: String,
        managed_schema: String,
        node_id: String,
    ) -> SyncResult<Self> {
        if system_identifier == 0
            || database_name.trim().is_empty()
            || managed_schema.trim().is_empty()
            || !is_valid_node_id(&node_id)
        {
            return Err(SyncError::LeaseLost(
                "invalid PostgreSQL endpoint identity for cleanup proof".into(),
            ));
        }
        Ok(Self {
            system_identifier,
            database_name,
            managed_schema,
            node_id,
        })
    }

    /// Reads the live unforgeable PostgreSQL endpoint identity from a connected PostgreSQL client
    /// (`pg_control_system().system_identifier`, `current_database()`), validating via
    /// [`Self::from_live_tx`].
    pub async fn inspect_live(
        client: &tokio_postgres::Client,
        deadline: std::time::Duration,
        managed_schema: &str,
        node_id: &str,
    ) -> SyncResult<Self> {
        if managed_schema.trim().is_empty() || !is_valid_node_id(node_id) {
            return Err(SyncError::LeaseLost(
                "PostgreSQL endpoint identity inspection requires non-empty managed_schema and valid node_id"
                    .into(),
            ));
        }
        let row = run_pg(
            deadline,
            "read live PostgreSQL endpoint identity",
            client.query_one(
                "SELECT (SELECT system_identifier FROM pg_control_system()), current_database()",
                &[],
            ),
        )
        .await?;
        let system_identifier = row
            .try_get::<_, Option<i64>>(0)
            .map_err(|err| {
                SyncError::LeaseLost(format!(
                    "failed to decode PostgreSQL system_identifier: {err}"
                ))
            })?
            .unwrap_or(0);
        let database_name = row
            .try_get::<_, Option<String>>(1)
            .map_err(|err| {
                SyncError::LeaseLost(format!(
                    "failed to decode PostgreSQL current_database(): {err}"
                ))
            })?
            .unwrap_or_default();
        Self::from_live_tx(
            system_identifier,
            database_name,
            managed_schema.to_owned(),
            node_id.to_owned(),
        )
    }

    /// Computes the deterministic endpoint binding used to verify target cleanup receipts.
    pub fn cleanup_binding(&self) -> SyncResult<crate::core::models::TargetCleanupBinding> {
        if self.system_identifier == 0
            || self.database_name.trim().is_empty()
            || self.managed_schema.trim().is_empty()
        {
            return Err(SyncError::LeaseLost(
                "invalid PostgreSQL endpoint identity for cleanup binding".into(),
            ));
        }
        let mut hasher = Sha256::new();
        hasher.update(b"pg-target-cleanup-v1");
        hasher.update(self.system_identifier.to_be_bytes());
        for part in [&self.database_name, &self.managed_schema, &self.node_id] {
            let len = u32::try_from(part.len()).map_err(|_| {
                SyncError::LeaseLost("PostgreSQL endpoint identity field exceeds u32 length".into())
            })?;
            hasher.update(len.to_be_bytes());
            hasher.update(part.as_bytes());
        }
        let fingerprint: [u8; 32] = hasher.finalize().into();
        crate::core::models::TargetCleanupBinding::new(self.node_id.clone(), fingerprint)
    }

    pub fn system_identifier(&self) -> i64 {
        self.system_identifier
    }

    pub fn database_name(&self) -> &str {
        &self.database_name
    }

    pub fn managed_schema(&self) -> &str {
        &self.managed_schema
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }
}

/// Physical MySQL 5.5 endpoint identity observed inside a real MySQL database transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MySqlEndpointIdentity {
    server_id: u64,
    host: String,
    port: u16,
    database_name: String,
    managed_schema: String,
    node_id: String,
}

impl MySqlEndpointIdentity {
    pub(crate) fn from_live_tx(
        server_id: u64,
        host: String,
        port: u16,
        database_name: String,
        managed_schema: String,
        node_id: String,
    ) -> SyncResult<Self> {
        if host.trim().is_empty()
            || port == 0
            || database_name.trim().is_empty()
            || managed_schema.trim().is_empty()
            || !is_valid_node_id(&node_id)
        {
            return Err(SyncError::LeaseLost(
                "invalid MySQL endpoint identity for cleanup proof".into(),
            ));
        }
        Ok(Self {
            server_id,
            host,
            port,
            database_name,
            managed_schema,
            node_id,
        })
    }

    /// Reads the unforgeable MySQL 5.5 target endpoint identity inside a real MySQL transaction
    /// (`SELECT DATABASE(), CAST(@@GLOBAL.server_id AS UNSIGNED)`), verifying `DATABASE()` matches
    /// `target_node.database`.
    pub async fn inspect_live(
        target_node: &NodeConfig,
        managed_schema: &str,
        node_id: &str,
    ) -> SyncResult<Self> {
        if target_node.driver != DbDriver::Mysql55 {
            return Err(SyncError::ConfigurationError(format!(
                "expected mysql55 driver for MySQL target endpoint inspection, got {:?}",
                target_node.driver
            )));
        }
        if !is_valid_node_id(node_id) || managed_schema.trim().is_empty() {
            return Err(SyncError::LeaseLost(
                "MySQL endpoint identity inspection requires non-empty managed_schema and valid node_id (<= 128 bytes)"
                    .into(),
            ));
        }
        let connector = crate::connectors::mysql55::MySql55Connector::new(target_node.clone())?;
        connector.connect().await?;
        let deadline = connector.query_timeout();
        let res = async {
            let mut conn = connector.get_conn().await?;
            let mut tx = tokio::time::timeout(deadline, conn.start_transaction(TxOpts::default()))
                .await
                .map_err(|_| {
                    SyncError::ConnectionError(
                        "timed out starting MySQL endpoint inspection tx".into(),
                    )
                })?
                .map_err(|err| {
                    SyncError::ConnectionError(format!("start MySQL endpoint inspection tx: {err}"))
                })?;
            let row: Option<(Option<String>, u64)> = tokio::time::timeout(
                deadline,
                tx.query_first("SELECT DATABASE(), CAST(@@GLOBAL.server_id AS UNSIGNED)"),
            )
            .await
            .map_err(|_| {
                SyncError::ConnectionError("timed out reading MySQL DATABASE()/server_id".into())
            })?
            .map_err(|err| {
                SyncError::ConnectionError(format!("read MySQL DATABASE()/server_id: {err}"))
            })?;
            let Some((live_db_opt, server_id)) = row else {
                return Err(SyncError::LeaseLost(
                    "MySQL endpoint inspection returned empty result".into(),
                ));
            };
            let Some(live_db) = live_db_opt.filter(|s| !s.is_empty()) else {
                return Err(SyncError::LeaseLost(
                    "MySQL target connection has no active DATABASE()".into(),
                ));
            };
            if live_db != target_node.database {
                return Err(SyncError::LeaseLost(format!(
                    "live MySQL DATABASE() {live_db:?} does not match configured database {:?}",
                    target_node.database
                )));
            }
            tokio::time::timeout(deadline, tx.commit())
                .await
                .map_err(|_| {
                    SyncError::ConnectionError(
                        "timed out committing MySQL endpoint inspection".into(),
                    )
                })?
                .map_err(|err| {
                    SyncError::ConnectionError(format!("commit MySQL endpoint inspection: {err}"))
                })?;
            Self::from_live_tx(
                server_id,
                target_node.host.clone(),
                target_node.port,
                live_db,
                managed_schema.to_owned(),
                node_id.to_owned(),
            )
        }
        .await;
        let _ = connector.close().await;
        res
    }

    /// Computes the deterministic endpoint binding used to verify MySQL target cleanup receipts.
    pub fn cleanup_binding(&self) -> SyncResult<crate::core::models::TargetCleanupBinding> {
        if self.host.trim().is_empty()
            || self.port == 0
            || self.database_name.trim().is_empty()
            || self.managed_schema.trim().is_empty()
        {
            return Err(SyncError::LeaseLost(
                "invalid MySQL endpoint identity for cleanup binding".into(),
            ));
        }
        let mut hasher = Sha256::new();
        hasher.update(b"mysql-target-cleanup-v1");
        hasher.update(self.server_id.to_be_bytes());
        hasher.update(self.port.to_be_bytes());
        for part in [
            &self.host,
            &self.database_name,
            &self.managed_schema,
            &self.node_id,
        ] {
            let len = u32::try_from(part.len()).map_err(|_| {
                SyncError::LeaseLost("MySQL endpoint identity field exceeds u32 length".into())
            })?;
            hasher.update(len.to_be_bytes());
            hasher.update(part.as_bytes());
        }
        let fingerprint: [u8; 32] = hasher.finalize().into();
        crate::core::models::TargetCleanupBinding::new(self.node_id.clone(), fingerprint)
    }

    pub fn server_id(&self) -> u64 {
        self.server_id
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn database_name(&self) -> &str {
        &self.database_name
    }

    pub fn managed_schema(&self) -> &str {
        &self.managed_schema
    }

    pub fn node_id(&self) -> &str {
        &self.node_id
    }
}

/// Cross-engine physical target endpoint identity bound into cleanup proofs and receipts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CleanupTargetEndpoint {
    Postgres(PgEndpointIdentity),
    MySql(MySqlEndpointIdentity),
}

impl CleanupTargetEndpoint {
    pub fn node_id(&self) -> &str {
        match self {
            Self::Postgres(ep) => ep.node_id(),
            Self::MySql(ep) => ep.node_id(),
        }
    }

    pub fn database_name(&self) -> &str {
        match self {
            Self::Postgres(ep) => ep.database_name(),
            Self::MySql(ep) => ep.database_name(),
        }
    }

    pub fn managed_schema(&self) -> &str {
        match self {
            Self::Postgres(ep) => ep.managed_schema(),
            Self::MySql(ep) => ep.managed_schema(),
        }
    }

    pub fn cleanup_binding(&self) -> SyncResult<crate::core::models::TargetCleanupBinding> {
        match self {
            Self::Postgres(ep) => ep.cleanup_binding(),
            Self::MySql(ep) => ep.cleanup_binding(),
        }
    }
}

impl From<PgEndpointIdentity> for CleanupTargetEndpoint {
    fn from(ep: PgEndpointIdentity) -> Self {
        Self::Postgres(ep)
    }
}

impl From<MySqlEndpointIdentity> for CleanupTargetEndpoint {
    fn from(ep: MySqlEndpointIdentity) -> Self {
        Self::MySql(ep)
    }
}

/// Unforgeable proof of verified, retention-eligible source ACK IDs bound to a locked transaction
/// fence, advisory lease lock key, and live source + cross-engine target endpoint identities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgSourceAckProof {
    acked: AckedEvents,
    source_endpoint: PgEndpointIdentity,
    target_endpoint: CleanupTargetEndpoint,
    holder_id: String,
    source_fence_seq: i64,
    advisory_lock_key: i64,
    protected_max_id: Option<i64>,
}

impl PgSourceAckProof {
    /// Issues a verified source ACK proof from inside a locked source ACK / candidate transaction.
    pub(crate) fn issue_from_acker_tx(
        acked: AckedEvents,
        source_endpoint: PgEndpointIdentity,
        target_endpoint: CleanupTargetEndpoint,
        holder_id: String,
        source_fence_seq: i64,
        protected_max_id: Option<i64>,
    ) -> SyncResult<Self> {
        let ctx = acked.context();
        if ctx.scope.pipeline_id.trim().is_empty()
            || !is_valid_node_id(&ctx.scope.source_node_id)
            || !is_valid_node_id(target_endpoint.node_id())
            || target_endpoint.node_id() == ctx.scope.source_node_id
            || source_endpoint.node_id() != ctx.scope.source_node_id
            || ctx.scope.source_generation == 0
            || ctx.lease_epoch.0 == 0
            || holder_id.trim().is_empty()
            || source_fence_seq <= 0
        {
            return Err(SyncError::LeaseLost(
                "source ACK proof requires active generation (> 0), lease epoch, distinct endpoints, holder_id, and fence_seq"
                    .into(),
            ));
        }
        let advisory_lock_key = pg_pipeline_advisory_lock_key(
            &ctx.scope.pipeline_id,
            &ctx.scope.source_node_id,
            target_endpoint.node_id(),
        )?;
        Ok(Self {
            acked,
            source_endpoint,
            target_endpoint,
            holder_id,
            source_fence_seq,
            advisory_lock_key,
            protected_max_id,
        })
    }

    pub fn acked(&self) -> &AckedEvents {
        &self.acked
    }

    pub fn context(&self) -> &ApplyContext {
        self.acked.context()
    }

    pub fn source_endpoint(&self) -> &PgEndpointIdentity {
        &self.source_endpoint
    }

    pub fn target_endpoint(&self) -> &CleanupTargetEndpoint {
        &self.target_endpoint
    }

    pub fn target_node_id(&self) -> &str {
        self.target_endpoint.node_id()
    }

    pub fn holder_id(&self) -> &str {
        &self.holder_id
    }

    pub fn source_fence_seq(&self) -> i64 {
        self.source_fence_seq
    }

    pub fn advisory_lock_key(&self) -> i64 {
        self.advisory_lock_key
    }

    pub fn retention_days(&self) -> u32 {
        self.acked.retention_days()
    }

    pub fn event_ids(&self) -> &[u64] {
        self.acked.event_ids()
    }

    pub fn protected_max_id(&self) -> Option<i64> {
        self.protected_max_id
    }
}

/// Result of one locked PG source-outbox candidate query under GAP-04 retention + max-ID sentinel rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgPurgeCandidates {
    proof: PgSourceAckProof,
}

impl PgPurgeCandidates {
    pub fn proof(&self) -> &PgSourceAckProof {
        &self.proof
    }

    pub fn event_ids(&self) -> &[u64] {
        self.proof.event_ids()
    }

    pub fn protected_max_id(&self) -> Option<i64> {
        self.proof.protected_max_id()
    }

    pub fn source_fence_seq(&self) -> i64 {
        self.proof.source_fence_seq()
    }

    pub fn source_endpoint(&self) -> &PgEndpointIdentity {
        self.proof.source_endpoint()
    }

    pub fn target_endpoint(&self) -> &CleanupTargetEndpoint {
        self.proof.target_endpoint()
    }
}

/// Unforgeable receipt proving target-side deduplication cleanup committed under a locked target
/// fence transaction, bound to both PG source and cross-engine target endpoint identities.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgTargetCleanupReceipt {
    cleaned: CleanedEvents,
    source_endpoint: PgEndpointIdentity,
    target_endpoint: CleanupTargetEndpoint,
    holder_id: String,
    source_fence_seq: i64,
    target_fence_seq: i64,
    /// Generation stored in the target's fence row when the receipt was issued (the verified source
    /// generation for PG targets; MySQL's own capture generation for MySQL targets).
    target_fence_generation: u64,
    deleted_applied_rows: u64,
}

impl PgTargetCleanupReceipt {
    /// Issues a cleanup receipt strictly inside a committed target cleanup/applier transaction.
    pub(crate) fn from_committed_target_tx(
        source_proof: &PgSourceAckProof,
        target_endpoint: CleanupTargetEndpoint,
        target_fence_seq: i64,
        deleted_applied_rows: u64,
    ) -> SyncResult<Self> {
        if target_fence_seq <= 0 || &target_endpoint != source_proof.target_endpoint() {
            return Err(SyncError::LeaseLost(format!(
                "target cleanup receipt requires active target fence_seq and exact target endpoint identity (expected={:?}, actual={target_endpoint:?})",
                source_proof.target_endpoint()
            )));
        }
        let target_fence_seq_u64 = u64::try_from(target_fence_seq).map_err(|_| {
            SyncError::LeaseLost("target cleanup fence_seq must be positive".into())
        })?;
        let binding = target_endpoint.cleanup_binding()?;
        let cleaned = CleanedEvents::from_committed_target_cleanup(
            source_proof.acked(),
            crate::core::models::CommittedTargetCleanupProof {
                target_node_id: binding.target_node_id().to_owned(),
                target_endpoint_fingerprint: binding.endpoint_fingerprint(),
                target_lease_epoch: source_proof.acked().context().lease_epoch.0,
                target_fence_seq: target_fence_seq_u64,
                deleted_rows: deleted_applied_rows,
            },
        )?;
        Ok(Self {
            cleaned,
            source_endpoint: source_proof.source_endpoint.clone(),
            target_endpoint,
            holder_id: source_proof.holder_id.clone(),
            source_fence_seq: source_proof.source_fence_seq,
            target_fence_seq,
            target_fence_generation: source_proof.acked().context().scope.source_generation,
            deleted_applied_rows,
        })
    }

    /// Issues a cleanup receipt strictly inside a committed MySQL fenced cleanup transaction
    /// (`sync_applied_events` purge on MySQL target in PG -> MySQL direction).
    #[allow(dead_code)]
    pub(crate) fn from_committed_mysql_target_tx(
        source_proof: &PgSourceAckProof,
        target_endpoint: MySqlEndpointIdentity,
        target_fence_seq: i64,
        target_fence_generation: u64,
        deleted_applied_rows: u64,
    ) -> SyncResult<Self> {
        if target_fence_generation == 0 {
            return Err(SyncError::LeaseLost(
                "MySQL cleanup receipt requires an active MySQL fence generation".into(),
            ));
        }
        let mut receipt = Self::from_committed_target_tx(
            source_proof,
            CleanupTargetEndpoint::MySql(target_endpoint),
            target_fence_seq,
            deleted_applied_rows,
        )?;
        receipt.target_fence_generation = target_fence_generation;
        Ok(receipt)
    }

    pub fn target_fence_generation(&self) -> u64 {
        self.target_fence_generation
    }

    pub fn cleaned(&self) -> &CleanedEvents {
        &self.cleaned
    }

    pub fn context(&self) -> &ApplyContext {
        self.cleaned.acked().context()
    }

    pub fn source_endpoint(&self) -> &PgEndpointIdentity {
        &self.source_endpoint
    }

    pub fn target_endpoint(&self) -> &CleanupTargetEndpoint {
        &self.target_endpoint
    }

    pub fn holder_id(&self) -> &str {
        &self.holder_id
    }

    pub fn source_fence_seq(&self) -> i64 {
        self.source_fence_seq
    }

    pub fn target_fence_seq(&self) -> i64 {
        self.target_fence_seq
    }

    pub fn event_ids(&self) -> &[u64] {
        self.cleaned.acked().event_ids()
    }

    pub fn deleted_applied_rows(&self) -> u64 {
        self.deleted_applied_rows
    }
}

/// Coordinates GAP-04 coordinated cleanup on PostgreSQL system tables.
#[derive(Clone)]
pub struct PgCoordinatedCleanup {
    pool: PgPoolManager,
}

impl PgCoordinatedCleanup {
    pub fn new(pool: PgPoolManager) -> Self {
        Self { pool }
    }

    /// Reads the live unforgeable [`PgEndpointIdentity`] from this connector's database
    /// (`pg_control_system().system_identifier`, `current_database()`, managed schema, `node_id`).
    pub async fn inspect_endpoint_identity(&self, node_id: &str) -> SyncResult<PgEndpointIdentity> {
        validate_node_id_lease(node_id, "endpoint_identity.node_id")?;
        let schema = self.pool.managed_schema();
        let deadline = self.pool.query_timeout();
        let mut client = self.pool.get_client_with_reconnect().await?;
        let tx = run_pg(
            deadline,
            "begin endpoint identity inspection transaction",
            client.transaction(),
        )
        .await?;
        let ep = read_live_endpoint_identity_in_tx(&tx, deadline, schema, node_id).await?;
        let configured_db = &self.pool.node_config().database;
        if ep.database_name() != configured_db {
            return Err(SyncError::LeaseLost(format!(
                "live PostgreSQL database {:?} does not match configured connector database {:?}",
                ep.database_name(),
                configured_db
            )));
        }
        run_pg(deadline, "commit endpoint identity inspection", tx.commit()).await?;
        Ok(ep)
    }

    /// Reads live unforgeable [`MySqlEndpointIdentity`] wrapped as [`CleanupTargetEndpoint::MySql`].
    pub async fn inspect_mysql_target_endpoint(
        target_node: &NodeConfig,
        managed_schema: &str,
        node_id: &str,
    ) -> SyncResult<CleanupTargetEndpoint> {
        Ok(CleanupTargetEndpoint::MySql(
            MySqlEndpointIdentity::inspect_live(target_node, managed_schema, node_id).await?,
        ))
    }

    /// Executes target-side exact deduplication cleanup in a fenced PostgreSQL transaction
    /// (`SPEC.md` §8.1.1):
    ///
    /// 1. Verifies `ack_proof` scope, `target_node_id`, `holder_id`, and non-zero `(generation, epoch)`.
    /// 2. Reads live target `PgEndpointIdentity` (`system_identifier`, `current_database()`,
    ///    managed schema, `target_node_id`) inside the transaction and ensures `ack_proof` targets
    ///    `CleanupTargetEndpoint::Postgres` matching BOTH `database` and full endpoint identity.
    /// 3. Locks `sync_pipeline_state` `FOR UPDATE` and verifies `(source_generation, lease_epoch,
    ///    holder_id, target_node_id)`.
    /// 4. Deletes strictly the proven `event_id` set from `sync_applied_events` without lowering
    ///    `event_id_high_watermark`, commits, and returns an unforgeable [`PgTargetCleanupReceipt`].
    pub async fn purge_applied_events(
        &self,
        context: &ApplyContext,
        target_node_id: &str,
        holder_id: &str,
        ack_proof: &PgSourceAckProof,
    ) -> SyncResult<PgTargetCleanupReceipt> {
        validate_context_and_holder(context, holder_id)?;
        validate_node_id_lease(target_node_id, "target_node_id")?;
        if target_node_id == context.scope.source_node_id {
            return Err(SyncError::LeaseLost(
                "target cleanup requires a distinct non-empty target_node_id".into(),
            ));
        }
        if ack_proof.context() != context
            || ack_proof.holder_id() != holder_id
            || ack_proof.target_node_id() != target_node_id
        {
            return Err(SyncError::LeaseLost(
                "source ACK proof scope, target node, or lease holder does not match target cleanup context"
                    .into(),
            ));
        }
        let CleanupTargetEndpoint::Postgres(expected_pg_target) = ack_proof.target_endpoint()
        else {
            return Err(SyncError::LeaseLost(format!(
                "PostgreSQL purge_applied_events cannot consume proof bound to non-PostgreSQL target endpoint {:?}",
                ack_proof.target_endpoint()
            )));
        };

        let schema = self.pool.managed_schema();
        let state_table = quote_qualified_pg_table(schema, PIPELINE_STATE_TABLE)?;
        let applied_table = quote_qualified_pg_table(schema, APPLIED_EVENTS_TABLE)?;
        let deadline = self.pool.query_timeout();
        let mut client = self.pool.get_client_with_reconnect().await?;

        let tx = run_pg(
            deadline,
            "begin PostgreSQL fenced target cleanup transaction",
            client.transaction(),
        )
        .await?;

        let target_endpoint =
            read_live_endpoint_identity_in_tx(&tx, deadline, schema, target_node_id).await?;
        let configured_db = &self.pool.node_config().database;
        if target_endpoint.database_name() != configured_db
            || &target_endpoint != expected_pg_target
        {
            return Err(SyncError::LeaseLost(format!(
                "target endpoint identity mismatch during cleanup (live={target_endpoint:?}, configured_db={configured_db:?}, expected={expected_pg_target:?})"
            )));
        }
        let (target_fence_seq, live_target_node) =
            lock_and_verify_pipeline_fence(&tx, deadline, &state_table, context, holder_id, None)
                .await?;
        if live_target_node != target_node_id {
            return Err(SyncError::LeaseLost(format!(
                "sync_pipeline_state target_node_id mismatch (expected {target_node_id:?}, observed {live_target_node:?})"
            )));
        }

        let deleted_applied_rows = if ack_proof.event_ids().is_empty() {
            0
        } else {
            let id_decimals: Vec<Decimal> = ack_proof
                .event_ids()
                .iter()
                .copied()
                .map(Decimal::from)
                .collect();
            purge_pg_ack_ready_dedup_rows_in_tx(
                &tx,
                deadline,
                &applied_table,
                &context.scope,
                &id_decimals,
            )
            .await?
        };

        run_pg(
            deadline,
            "commit PostgreSQL fenced target cleanup transaction",
            tx.commit(),
        )
        .await?;

        PgTargetCleanupReceipt::from_committed_target_tx(
            ack_proof,
            CleanupTargetEndpoint::Postgres(target_endpoint),
            target_fence_seq,
            deleted_applied_rows,
        )
    }

    /// Selects PG source outbox purge candidates strictly on the dedicated lease connection
    /// (`&mut PgDedicatedConnection`; pooled connections rejected by type and by `pg_locks`
    /// `ExclusiveLock` check), binding both source [`PgEndpointIdentity`] and expected cross-engine
    /// target [`CleanupTargetEndpoint`].
    pub async fn select_pg_outbox_purge_candidates(
        &self,
        lease_conn: &mut PgDedicatedConnection,
        context: &ApplyContext,
        expected_target: &CleanupTargetEndpoint,
        holder_id: &str,
        retention_days: u32,
        limit: usize,
    ) -> SyncResult<PgPurgeCandidates> {
        validate_context_and_holder(context, holder_id)?;
        validate_node_id_lease(expected_target.node_id(), "expected_target.node_id")?;
        if expected_target.node_id() == context.scope.source_node_id {
            return Err(SyncError::LeaseLost(
                "source candidate selection requires distinct non-empty target endpoint identity"
                    .into(),
            ));
        }
        if lease_conn.is_closed() {
            return Err(SyncError::ConnectionError(
                "PostgreSQL lease connection is closed".into(),
            ));
        }

        let schema = self.pool.managed_schema();
        let state_table = quote_qualified_pg_table(schema, PIPELINE_STATE_TABLE)?;
        let meta_table = quote_qualified_pg_table(schema, OUTBOX_META_TABLE)?;
        let outbox_table = quote_qualified_pg_table(schema, OUTBOX_TABLE)?;
        let deadline = self.pool.query_timeout().min(lease_conn.query_timeout());

        let tx = run_pg(
            deadline,
            "begin PostgreSQL source candidate selection transaction",
            lease_conn.transaction(),
        )
        .await?;

        verify_dedicated_advisory_lease_in_tx(&tx, deadline, context, expected_target.node_id())
            .await?;
        let source_endpoint =
            read_live_endpoint_identity_in_tx(&tx, deadline, schema, &context.scope.source_node_id)
                .await?;
        let expected_configured_db = &self.pool.node_config().database;
        if source_endpoint.database_name() != expected_configured_db {
            return Err(SyncError::LeaseLost(format!(
                "dedicated lease connection database {:?} does not match connector database {:?}",
                source_endpoint.database_name(),
                expected_configured_db
            )));
        }

        let (source_fence_seq, target_node_id) =
            lock_and_verify_pipeline_fence(&tx, deadline, &state_table, context, holder_id, None)
                .await?;
        if target_node_id != expected_target.node_id() {
            return Err(SyncError::LeaseLost(format!(
                "sync_pipeline_state target_node_id {:?} does not match expected target endpoint {:?}",
                target_node_id, expected_target
            )));
        }
        lock_and_verify_outbox_meta_fence(
            &tx,
            deadline,
            &meta_table,
            &context.scope,
            expected_target.node_id(),
        )
        .await?;

        let max_sql = format!("SELECT MAX(\"id\") FROM {outbox_table}");
        let max_row = run_pg(
            deadline,
            "read PG sync_outbox max sentinel ID",
            tx.query_one(&max_sql, &[]),
        )
        .await?;
        let protected_max_id: Option<i64> = max_row.get(0);

        let ids = if let Some(max_id) = protected_max_id
            && limit > 0
        {
            let ret_days_i32 = i32::try_from(retention_days).map_err(|_| {
                SyncError::ConfigurationError(
                    "retention_days exceeds PostgreSQL interval range".into(),
                )
            })?;
            let limit_i64 = i64::try_from(limit).map_err(|_| {
                SyncError::ConfigurationError("purge batch limit exceeds PostgreSQL BIGINT".into())
            })?;
            let gen_dec = Decimal::from(context.scope.source_generation);

            let select_sql = format!(
                "SELECT \"id\", \"origin_node_id\", \"peer_node_id\"
                 FROM {outbox_table}
                 WHERE \"status\" = 1
                   AND \"acked_at\" IS NOT NULL
                   AND \"acked_at\" <= NOW() - make_interval(days => $1)
                   AND \"capture_generation\" = $2
                   AND \"id\" < $3
                 ORDER BY \"acked_at\", \"id\"
                 LIMIT $4"
            );
            let rows = run_pg(
                deadline,
                "select PG sync_outbox purge candidates",
                tx.query(&select_sql, &[&ret_days_i32, &gen_dec, &max_id, &limit_i64]),
            )
            .await?;
            let mut ids = Vec::with_capacity(rows.len());
            for row in rows {
                let id_i64: i64 = row.get(0);
                let row_origin: &str = row.get(1);
                let row_peer: &str = row.get(2);
                if !is_valid_node_id(row_origin) || row_origin != context.scope.source_node_id {
                    return Err(SyncError::InvalidEventOrigin(format!(
                        "PG sync_outbox row {id_i64} has empty or mismatched origin_node_id {row_origin:?} (expected {:?})",
                        context.scope.source_node_id
                    )));
                }
                if !is_valid_node_id(row_peer) || row_peer != expected_target.node_id() {
                    return Err(SyncError::InvalidEventOrigin(format!(
                        "PG sync_outbox row {id_i64} has empty or mismatched peer_node_id {row_peer:?} (expected {:?})",
                        expected_target.node_id()
                    )));
                }
                let id_u64 = u64::try_from(id_i64).map_err(|_| {
                    SyncError::DataConversionError("negative sync_outbox.id observed".into())
                })?;
                ids.push(id_u64);
            }
            ids
        } else {
            Vec::new()
        };

        run_pg(
            deadline,
            "commit PostgreSQL source candidate selection transaction",
            tx.commit(),
        )
        .await?;

        let acked = AckedEvents::new(context.clone(), retention_days, ids)?;
        let proof = PgSourceAckProof::issue_from_acker_tx(
            acked,
            source_endpoint,
            expected_target.clone(),
            holder_id.to_owned(),
            source_fence_seq,
            protected_max_id,
        )?;
        Ok(PgPurgeCandidates { proof })
    }

    /// Removes only the exact IDs proven by [`PgTargetCleanupReceipt`] from `sync_outbox` for a
    /// PostgreSQL target endpoint (`CleanupTargetEndpoint::Postgres`), verifying the dedicated lease
    /// advisory lock (`ExclusiveLock`), live PG source identity, `sync_pipeline_state`,
    /// `sync_outbox_meta`, retention, and `id < MAX(id)` sentinel.
    ///
    /// Rejects `CleanupTargetEndpoint::MySql`: cross-engine PG→MySQL cleanup MUST run through
    /// [`Self::purge_pg_outbox_acked_with_mysql_target`] while holding a live MySQL transaction
    /// and target fence lock.
    pub async fn purge_pg_outbox_acked(
        &self,
        lease_conn: &mut PgDedicatedConnection,
        context: &ApplyContext,
        expected_target: &CleanupTargetEndpoint,
        holder_id: &str,
        receipt: &PgTargetCleanupReceipt,
    ) -> SyncResult<u64> {
        validate_context_and_holder(context, holder_id)?;
        if matches!(expected_target, CleanupTargetEndpoint::MySql(_))
            || matches!(receipt.target_endpoint(), CleanupTargetEndpoint::MySql(_))
        {
            return Err(SyncError::LeaseLost(
                "PG-only purge_pg_outbox_acked rejects CleanupTargetEndpoint::MySql; use purge_pg_outbox_acked_with_mysql_target with live MySQL target fence verification"
                    .into(),
            ));
        }
        let CleanupTargetEndpoint::Postgres(expected_pg_target) = expected_target else {
            unreachable!("MySql variant rejected above");
        };
        if receipt.target_endpoint() != expected_target {
            return Err(SyncError::LeaseLost(format!(
                "target endpoint identity mismatch on cleanup receipt (expected={expected_target:?}, receipt_target={:?})",
                receipt.target_endpoint()
            )));
        }
        if expected_pg_target.database_name() != self.pool.node_config().database {
            return Err(SyncError::LeaseLost(
                "cross-database PG target requires purge_pg_outbox_acked_with_pg_target to verify remote target fence_seq"
                    .into(),
            ));
        }

        self.execute_pg_outbox_purge_on_lease(
            lease_conn,
            context,
            expected_pg_target.node_id(),
            Some(expected_pg_target),
            holder_id,
            receipt,
        )
        .await
    }

    /// Consumes a PG→PG [`PgTargetCleanupReceipt`] against an independent remote PG target pool,
    /// locking the target's `sync_pipeline_state FOR UPDATE` and verifying live identity and
    /// `target_fence_seq` alongside the dedicated source lease transaction.
    pub async fn purge_pg_outbox_acked_with_pg_target(
        &self,
        lease_conn: &mut PgDedicatedConnection,
        target_pool: &PgPoolManager,
        context: &ApplyContext,
        expected_target: &CleanupTargetEndpoint,
        holder_id: &str,
        receipt: &PgTargetCleanupReceipt,
    ) -> SyncResult<u64> {
        validate_context_and_holder(context, holder_id)?;
        let CleanupTargetEndpoint::Postgres(expected_pg_target) = expected_target else {
            return Err(SyncError::LeaseLost(
                "purge_pg_outbox_acked_with_pg_target requires CleanupTargetEndpoint::Postgres"
                    .into(),
            ));
        };
        if receipt.target_endpoint() != expected_target {
            return Err(SyncError::LeaseLost(format!(
                "PG target endpoint mismatch on cleanup receipt (expected={expected_target:?}, receipt={:?})",
                receipt.target_endpoint()
            )));
        }

        let target_deadline = target_pool.query_timeout();
        let target_schema = target_pool.managed_schema();
        let target_state_table = quote_qualified_pg_table(target_schema, PIPELINE_STATE_TABLE)?;
        let mut target_client = target_pool.get_client_with_reconnect().await?;
        let target_tx = run_pg(
            target_deadline,
            "begin remote PG target fence verification tx",
            target_client.transaction(),
        )
        .await?;
        let live_target_ep = read_live_endpoint_identity_in_tx(
            &target_tx,
            target_deadline,
            target_schema,
            expected_pg_target.node_id(),
        )
        .await?;
        if &live_target_ep != expected_pg_target
            || live_target_ep.database_name() != target_pool.node_config().database
        {
            return Err(SyncError::LeaseLost(format!(
                "remote PG target endpoint mismatch (live={live_target_ep:?}, expected={expected_pg_target:?})"
            )));
        }
        let (_seq, live_target_node) = lock_and_verify_pipeline_fence(
            &target_tx,
            target_deadline,
            &target_state_table,
            context,
            holder_id,
            Some(receipt.target_fence_seq()),
        )
        .await?;
        if live_target_node != expected_pg_target.node_id() {
            return Err(SyncError::LeaseLost(format!(
                "remote PG target node mismatch (expected {:?}, observed {live_target_node:?})",
                expected_pg_target.node_id()
            )));
        }

        let deleted = self
            .execute_pg_outbox_purge_on_lease(
                lease_conn,
                context,
                expected_pg_target.node_id(),
                None,
                holder_id,
                receipt,
            )
            .await?;
        run_pg(
            target_deadline,
            "commit remote PG target fence verification tx",
            target_tx.commit(),
        )
        .await?;
        Ok(deleted)
    }

    /// Consumes a PG source ACK proof inside a live repeatable-read MySQL target transaction:
    /// verifies live `DATABASE()`, `@@GLOBAL.server_id`, optional MySQL `IS_USED_LOCK`, and locks
    /// MySQL `sync_pipeline_state FOR UPDATE`, deletes the proven applied IDs from MySQL
    /// `sync_applied_events`, commits, and issues an unforgeable [`PgTargetCleanupReceipt`].
    #[allow(clippy::too_many_arguments)]
    pub async fn purge_mysql_applied_with_proof(
        &self,
        mysql_conn: &mut mysql_async::Conn,
        mysql_config: &NodeConfig,
        mysql_lock_name: Option<&str>,
        context: &ApplyContext,
        target_node_id: &str,
        holder_id: &str,
        ack_proof: &PgSourceAckProof,
    ) -> SyncResult<PgTargetCleanupReceipt> {
        validate_context_and_holder(context, holder_id)?;
        validate_node_id_lease(target_node_id, "target_node_id")?;
        if target_node_id == context.scope.source_node_id {
            return Err(SyncError::LeaseLost(
                "MySQL target cleanup requires a distinct non-empty target_node_id".into(),
            ));
        }
        if ack_proof.context() != context
            || ack_proof.holder_id() != holder_id
            || ack_proof.target_node_id() != target_node_id
        {
            return Err(SyncError::LeaseLost(
                "source ACK proof scope, target node, or lease holder does not match MySQL target cleanup context"
                    .into(),
            ));
        }
        let CleanupTargetEndpoint::MySql(expected_mysql) = ack_proof.target_endpoint() else {
            return Err(SyncError::LeaseLost(format!(
                "MySQL purge_mysql_applied_with_proof requires CleanupTargetEndpoint::MySql proof, got {:?}",
                ack_proof.target_endpoint()
            )));
        };

        let deadline = self.pool.query_timeout();
        tokio::time::timeout(
            deadline,
            mysql_conn.query_drop("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"),
        )
        .await
        .map_err(|_| SyncError::ConnectionError("timed out setting MySQL isolation".into()))?
        .map_err(|e| SyncError::ConnectionError(format!("set MySQL isolation: {e}")))?;
        let mut tx =
            tokio::time::timeout(deadline, mysql_conn.start_transaction(TxOpts::default()))
                .await
                .map_err(|_| {
                    SyncError::ConnectionError("timed out starting MySQL cleanup tx".into())
                })?
                .map_err(|e| SyncError::ConnectionError(format!("start MySQL cleanup tx: {e}")))?;
        let outcome = async {
            let (live_ep, target_fence_seq, target_generation) = verify_mysql_target_in_tx(
                &mut tx,
                deadline,
                mysql_config,
                expected_mysql.managed_schema(),
                mysql_lock_name,
                context,
                target_node_id,
            )
            .await?;
            if &live_ep != expected_mysql {
                return Err(SyncError::LeaseLost(format!(
                    "live MySQL endpoint mismatch during cleanup (live={live_ep:?}, expected={expected_mysql:?})"
                )));
            }
            let deleted = purge_mysql_ack_ready_dedup_rows_in_tx(
                &mut tx,
                deadline,
                live_ep.managed_schema(),
                &context.scope,
                ack_proof.event_ids(),
            )
            .await?;
            Ok((live_ep, target_fence_seq, target_generation, deleted))
        }
        .await;
        let (live_ep, target_fence_seq, target_generation, deleted_applied_rows) = match outcome {
            Ok(v) => v,
            Err(error) => {
                let _ = tokio::time::timeout(deadline, tx.rollback()).await;
                return Err(error);
            }
        };
        tokio::time::timeout(deadline, tx.commit())
            .await
            .map_err(|_| SyncError::ConnectionError("timed out committing MySQL cleanup".into()))?
            .map_err(|e| SyncError::ConnectionError(format!("commit MySQL cleanup: {e}")))?;

        PgTargetCleanupReceipt::from_committed_mysql_target_tx(
            ack_proof,
            live_ep,
            target_fence_seq,
            target_generation,
            deleted_applied_rows,
        )
    }

    /// Consumes a PG→MySQL [`PgTargetCleanupReceipt`] strictly while holding BOTH the PG dedicated
    /// advisory lease lock AND a live MySQL repeatable-read fence transaction locking MySQL
    /// `sync_pipeline_state FOR UPDATE`, re-verifying live MySQL identity, optional MySQL session
    /// lock (`IS_USED_LOCK`), and `live_mysql_fence_seq == receipt.target_fence_seq()`.
    #[allow(clippy::too_many_arguments)]
    pub async fn purge_pg_outbox_acked_with_mysql_target(
        &self,
        lease_conn: &mut PgDedicatedConnection,
        mysql_conn: &mut mysql_async::Conn,
        mysql_config: &NodeConfig,
        mysql_lock_name: Option<&str>,
        context: &ApplyContext,
        expected_target: &CleanupTargetEndpoint,
        holder_id: &str,
        receipt: &PgTargetCleanupReceipt,
    ) -> SyncResult<u64> {
        validate_context_and_holder(context, holder_id)?;
        let CleanupTargetEndpoint::MySql(expected_mysql) = expected_target else {
            return Err(SyncError::LeaseLost(
                "purge_pg_outbox_acked_with_mysql_target requires CleanupTargetEndpoint::MySql"
                    .into(),
            ));
        };
        if receipt.target_endpoint() != expected_target {
            return Err(SyncError::LeaseLost(format!(
                "MySQL target endpoint mismatch on cleanup receipt (expected={expected_target:?}, receipt={:?})",
                receipt.target_endpoint()
            )));
        }

        let deadline = self.pool.query_timeout().min(lease_conn.query_timeout());
        tokio::time::timeout(
            deadline,
            mysql_conn.query_drop("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ"),
        )
        .await
        .map_err(|_| SyncError::ConnectionError("timed out setting MySQL isolation".into()))?
        .map_err(|e| SyncError::ConnectionError(format!("set MySQL isolation: {e}")))?;
        let mut mysql_tx =
            tokio::time::timeout(deadline, mysql_conn.start_transaction(TxOpts::default()))
                .await
                .map_err(|_| {
                    SyncError::ConnectionError("timed out starting MySQL target fence tx".into())
                })?
                .map_err(|e| {
                    SyncError::ConnectionError(format!("start MySQL target fence tx: {e}"))
                })?;

        let outcome = async {
            let (live_mysql, live_mysql_fence_seq, live_mysql_gen) = verify_mysql_target_in_tx(
                &mut mysql_tx,
                deadline,
                mysql_config,
                expected_mysql.managed_schema(),
                mysql_lock_name,
                context,
                expected_mysql.node_id(),
            )
            .await?;
            if &live_mysql != expected_mysql
                || live_mysql_fence_seq != receipt.target_fence_seq()
                || live_mysql_gen != receipt.target_fence_generation()
            {
                return Err(SyncError::LeaseLost(format!(
                    "live MySQL endpoint/fence diverged before PG outbox purge (live={live_mysql:?}, live_fence_seq={live_mysql_fence_seq}, expected_seq={})",
                    receipt.target_fence_seq()
                )));
            }

            self
                .execute_pg_outbox_purge_on_lease(
                    lease_conn,
                    context,
                    expected_mysql.node_id(),
                    None,
                    holder_id,
                    receipt,
                )
                .await
        }
        .await;
        let deleted = match outcome {
            Ok(deleted) => deleted,
            Err(error) => {
                let _ = tokio::time::timeout(deadline, mysql_tx.rollback()).await;
                return Err(error);
            }
        };
        tokio::time::timeout(deadline, mysql_tx.commit())
            .await
            .map_err(|_| SyncError::ConnectionError("timed out committing MySQL fence tx".into()))?
            .map_err(|e| SyncError::ConnectionError(format!("commit MySQL fence tx: {e}")))?;

        Ok(deleted)
    }

    async fn execute_pg_outbox_purge_on_lease(
        &self,
        lease_conn: &mut PgDedicatedConnection,
        context: &ApplyContext,
        expected_target_node_id: &str,
        expected_local_pg_target: Option<&PgEndpointIdentity>,
        holder_id: &str,
        receipt: &PgTargetCleanupReceipt,
    ) -> SyncResult<u64> {
        if lease_conn.is_closed() {
            return Err(SyncError::ConnectionError(
                "PostgreSQL lease connection is closed".into(),
            ));
        }
        if receipt.context() != context || receipt.holder_id() != holder_id {
            return Err(SyncError::LeaseLost(
                "target cleanup receipt scope or holder does not match PG source cleanup context"
                    .into(),
            ));
        }
        if receipt.target_endpoint().node_id() != expected_target_node_id {
            return Err(SyncError::LeaseLost(format!(
                "target node_id mismatch on cleanup receipt (expected={expected_target_node_id:?}, receipt_target={:?})",
                receipt.target_endpoint()
            )));
        }

        let schema = self.pool.managed_schema();
        let state_table = quote_qualified_pg_table(schema, PIPELINE_STATE_TABLE)?;
        let meta_table = quote_qualified_pg_table(schema, OUTBOX_META_TABLE)?;
        let outbox = quote_qualified_pg_table(schema, OUTBOX_TABLE)?;
        let deadline = self.pool.query_timeout().min(lease_conn.query_timeout());

        let tx = run_pg(
            deadline,
            "begin PG outbox purge transaction",
            lease_conn.transaction(),
        )
        .await?;

        verify_dedicated_advisory_lease_in_tx(&tx, deadline, context, expected_target_node_id)
            .await?;
        let live_source_endpoint =
            read_live_endpoint_identity_in_tx(&tx, deadline, schema, &context.scope.source_node_id)
                .await?;
        if &live_source_endpoint != receipt.source_endpoint()
            || live_source_endpoint.database_name() != self.pool.node_config().database
        {
            return Err(SyncError::LeaseLost(format!(
                "source endpoint mismatch while consuming cleanup receipt (live={live_source_endpoint:?}, receipt_source={:?})",
                receipt.source_endpoint()
            )));
        }

        let (_fence_seq, live_target_node) = lock_and_verify_pipeline_fence(
            &tx,
            deadline,
            &state_table,
            context,
            holder_id,
            Some(receipt.source_fence_seq()),
        )
        .await?;
        if live_target_node != expected_target_node_id {
            return Err(SyncError::LeaseLost(format!(
                "receipt target endpoint {:?} does not match sync_pipeline_state target {:?}",
                receipt.target_endpoint(),
                live_target_node,
            )));
        }

        // A "local" PG target must live in the SAME cluster and database as the live source, so its
        // fence can be locked in this transaction. A same-named database on another cluster must use
        // the remote entry; it is never allowed to skip the target fence check.
        if let Some(pg_tgt) = expected_local_pg_target {
            ensure_same_cluster_local_target(&live_source_endpoint, pg_tgt)?;
            let tgt_state_table =
                quote_qualified_pg_table(pg_tgt.managed_schema(), PIPELINE_STATE_TABLE)?;
            let _ = lock_and_verify_pipeline_fence(
                &tx,
                deadline,
                &tgt_state_table,
                context,
                holder_id,
                Some(receipt.target_fence_seq()),
            )
            .await?;
        }

        lock_and_verify_outbox_meta_fence(
            &tx,
            deadline,
            &meta_table,
            &context.scope,
            expected_target_node_id,
        )
        .await?;

        if receipt.event_ids().is_empty() {
            run_pg(deadline, "commit empty PG outbox purge", tx.commit()).await?;
            return Ok(0);
        }

        let ids_i64: Vec<i64> = receipt
            .event_ids()
            .iter()
            .copied()
            .map(|id| {
                i64::try_from(id).map_err(|_| {
                    SyncError::DataConversionError("sync_outbox ID exceeds BIGINT".into())
                })
            })
            .collect::<SyncResult<Vec<_>>>()?;
        let ret_days_i32 =
            i32::try_from(receipt.cleaned().acked().retention_days()).map_err(|_| {
                SyncError::ConfigurationError(
                    "retention_days exceeds PostgreSQL interval range".into(),
                )
            })?;
        let gen_dec = Decimal::from(context.scope.source_generation);

        let max_sql = format!("SELECT MAX(\"id\") FROM {outbox}");
        let max_id: Option<i64> = run_pg(
            deadline,
            "re-check PG outbox max sentinel before purge",
            tx.query_one(&max_sql, &[]),
        )
        .await?
        .get(0);
        let Some(max_id) = max_id else {
            run_pg(deadline, "commit no-op PG outbox purge", tx.commit()).await?;
            return Ok(0);
        };

        let verify_outbox_sql = format!(
            "SELECT \"id\", \"origin_node_id\", \"peer_node_id\"
             FROM {outbox}
             WHERE \"id\" = ANY($1)
               AND \"capture_generation\" = $2
             FOR UPDATE"
        );
        let locked_outbox_rows = run_pg(
            deadline,
            "lock and validate PG sync_outbox node IDs before purge",
            tx.query(&verify_outbox_sql, &[&ids_i64, &gen_dec]),
        )
        .await?;
        for row in locked_outbox_rows {
            let id_i64: i64 = row.get(0);
            let row_origin: &str = row.get(1);
            let row_peer: &str = row.get(2);
            if !is_valid_node_id(row_origin) || row_origin != context.scope.source_node_id {
                return Err(SyncError::InvalidEventOrigin(format!(
                    "PG sync_outbox row {id_i64} has empty or mismatched origin_node_id {row_origin:?} during purge"
                )));
            }
            if !is_valid_node_id(row_peer) || row_peer != expected_target_node_id {
                return Err(SyncError::InvalidEventOrigin(format!(
                    "PG sync_outbox row {id_i64} has empty or mismatched peer_node_id {row_peer:?} during purge"
                )));
            }
        }

        let delete_sql = format!(
            "DELETE FROM {outbox}
             WHERE \"id\" = ANY($1)
               AND \"id\" < $2
               AND \"status\" = 1
               AND \"acked_at\" IS NOT NULL
               AND \"acked_at\" <= NOW() - make_interval(days => $3)
               AND \"capture_generation\" = $4
               AND \"origin_node_id\" = $5
               AND \"peer_node_id\" = $6"
        );
        let deleted = run_pg(
            deadline,
            "delete cleaned ACK rows from PG sync_outbox",
            tx.execute(
                &delete_sql,
                &[
                    &ids_i64,
                    &max_id,
                    &ret_days_i32,
                    &gen_dec,
                    &context.scope.source_node_id,
                    &expected_target_node_id,
                ],
            ),
        )
        .await?;
        run_pg(deadline, "commit PG outbox purge", tx.commit()).await?;
        Ok(deleted)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn verify_mysql_target_in_tx(
    tx: &mut mysql_async::Transaction<'_>,
    deadline: std::time::Duration,
    mysql_config: &NodeConfig,
    managed_schema: &str,
    mysql_lock_name: Option<&str>,
    context: &ApplyContext,
    target_node_id: &str,
) -> SyncResult<(MySqlEndpointIdentity, i64, u64)> {
    if mysql_config.driver != DbDriver::Mysql55 {
        return Err(SyncError::ConfigurationError(
            "MySQL target verification requires Mysql55 driver config".into(),
        ));
    }
    if let Some(lock_name) = mysql_lock_name {
        let held_opt: Option<u64> = tokio::time::timeout(
            deadline,
            tx.exec_first("SELECT IS_USED_LOCK(?) = CONNECTION_ID()", (lock_name,)),
        )
        .await
        .map_err(|_| SyncError::ConnectionError("timed out checking MySQL target lock".into()))?
        .map_err(|e| SyncError::ConnectionError(format!("check MySQL target lock: {e}")))?;
        if held_opt != Some(1) {
            return Err(SyncError::LeaseLost(format!(
                "MySQL cleanup connection does not hold expected session lock {lock_name:?}"
            )));
        }
    }

    let id_row: Option<(Option<String>, u64)> = tokio::time::timeout(
        deadline,
        tx.query_first("SELECT DATABASE(), CAST(@@GLOBAL.server_id AS UNSIGNED)"),
    )
    .await
    .map_err(|_| SyncError::ConnectionError("timed out reading MySQL DATABASE()/server_id".into()))?
    .map_err(|e| SyncError::ConnectionError(format!("read MySQL DATABASE()/server_id: {e}")))?;
    let Some((live_db_opt, server_id)) = id_row else {
        return Err(SyncError::LeaseLost(
            "MySQL endpoint query returned empty result".into(),
        ));
    };
    let Some(live_db) = live_db_opt.filter(|s| !s.is_empty()) else {
        return Err(SyncError::LeaseLost(
            "MySQL connection has no active DATABASE()".into(),
        ));
    };
    if live_db != mysql_config.database {
        return Err(SyncError::LeaseLost(format!(
            "live MySQL DATABASE() {live_db:?} differs from configured database {:?}",
            mysql_config.database
        )));
    }
    let live_ep = MySqlEndpointIdentity::from_live_tx(
        server_id,
        mysql_config.host.clone(),
        mysql_config.port,
        live_db,
        managed_schema.to_owned(),
        target_node_id.to_owned(),
    )?;

    validate_context_and_holder(context, target_node_id)?;
    validate_node_id_lease(target_node_id, "target_node_id")?;
    if context.scope.source_node_id == target_node_id {
        return Err(SyncError::LeaseLost(
            "MySQL target verification requires distinct source_node_id and target_node_id".into(),
        ));
    }
    let state_table = MySql55Dialect.qualified_name(managed_schema, MYSQL_PIPELINE_STATE_TABLE)?;
    let row: Option<(String, u64, u64, u64)> = tokio::time::timeout(
        deadline,
        tx.exec_first(
            format!(
                "SELECT `target_node_id`, `source_generation`, `lease_epoch`, `fence_seq`
                 FROM {state_table}
                 WHERE BINARY `pipeline_id` = BINARY ? AND BINARY `source_node_id` = BINARY ?
                 FOR UPDATE"
            ),
            (
                context.scope.pipeline_id.as_str(),
                context.scope.source_node_id.as_str(),
            ),
        ),
    )
    .await
    .map_err(|_| SyncError::ConnectionError("timed out locking MySQL sync_pipeline_state".into()))?
    .map_err(|e| SyncError::ConnectionError(format!("lock MySQL sync_pipeline_state: {e}")))?;
    let Some((live_target_node_id, live_gen, live_epoch, live_fence_u64)) = row else {
        return Err(SyncError::LeaseLost(format!(
            "missing MySQL sync_pipeline_state row for pipeline {:?} source {:?}",
            context.scope.pipeline_id, context.scope.source_node_id
        )));
    };
    validate_node_id_lease(
        &live_target_node_id,
        "mysql sync_pipeline_state.target_node_id",
    )?;
    if live_target_node_id != target_node_id {
        return Err(SyncError::LeaseLost(format!(
            "MySQL sync_pipeline_state target_node_id {live_target_node_id:?} does not match expected {target_node_id:?}"
        )));
    }
    let live_fence_i64 = i64::try_from(live_fence_u64).map_err(|_| {
        SyncError::LeaseLost("MySQL sync_pipeline_state fence_seq exceeds i64 range".into())
    })?;
    if live_gen == 0
        || live_gen != context.scope.source_generation
        || live_epoch == 0
        || live_epoch != context.lease_epoch.0
        || live_fence_i64 <= 0
    {
        return Err(SyncError::LeaseLost(format!(
            "MySQL target fence mismatch (expected gen={}, epoch={}, target={target_node_id:?}; observed gen={live_gen}, epoch={live_epoch}, target={live_target_node_id:?}, fence_seq={live_fence_i64})",
            context.scope.source_generation, context.lease_epoch.0
        )));
    }
    // `FOR UPDATE` only locks on a transactional engine: the fence table must be InnoDB.
    verify_mysql_innodb_tables_in_tx(tx, deadline, managed_schema, &[MYSQL_PIPELINE_STATE_TABLE])
        .await?;
    Ok((live_ep, live_fence_i64, live_gen))
}

/// Deletes exact PG target dedup rows under lock, refusing the whole cleanup if ANY proven row is
/// not `ack_ready = 1` (a held or unfinished target event) and requiring the delete to affect
/// exactly the locked rows.
pub(crate) async fn purge_pg_ack_ready_dedup_rows_in_tx(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    applied_table: &str,
    scope: &crate::core::models::EventScope,
    ids: &[Decimal],
) -> SyncResult<u64> {
    let gen_dec = Decimal::from(scope.source_generation);
    let locked = run_pg(
        deadline,
        "lock proven sync_applied_events rows for cleanup",
        tx.query(
            &format!(
                "SELECT \"event_id\"::text, \"ack_ready\" FROM {applied_table}
                 WHERE \"pipeline_id\" = $1 AND \"source_node_id\" = $2
                   AND \"source_generation\" = $3 AND \"event_id\" = ANY($4)
                 ORDER BY \"event_id\" FOR UPDATE"
            ),
            &[&scope.pipeline_id, &scope.source_node_id, &gen_dec, &ids],
        ),
    )
    .await?;
    if let Some(row) = locked.iter().find(|r| r.get::<_, i16>(1) != 1) {
        return Err(SyncError::ConflictPending(format!(
            "PG target event {} is not ACK-ready; cleanup refused",
            row.get::<_, String>(0)
        )));
    }
    let deleted = run_pg(
        deadline,
        "delete proven ACK-ready events from sync_applied_events",
        tx.execute(
            &format!(
                "DELETE FROM {applied_table}
                 WHERE \"pipeline_id\" = $1 AND \"source_node_id\" = $2
                   AND \"source_generation\" = $3 AND \"event_id\" = ANY($4)
                   AND \"ack_ready\" = 1"
            ),
            &[&scope.pipeline_id, &scope.source_node_id, &gen_dec, &ids],
        ),
    )
    .await?;
    if deleted != locked.len() as u64 {
        return Err(SyncError::LeaseLost(
            "locked PG dedup rows changed during cleanup".into(),
        ));
    }
    Ok(deleted)
}

/// Deletes exact MySQL target dedup rows with the same locked semantics as the B-track PG->MySQL
/// cleanup: lock every existing proven row `FOR UPDATE`, require an InnoDB ledger, refuse the whole
/// cleanup (no receipt) if ANY locked row is not `ack_ready = 1` (a held/unfinished target event),
/// delete only `ack_ready = 1` rows, and require the delete to affect exactly the locked rows.
pub(crate) async fn purge_mysql_ack_ready_dedup_rows_in_tx(
    tx: &mut mysql_async::Transaction<'_>,
    deadline: std::time::Duration,
    schema: &str,
    scope: &crate::core::models::EventScope,
    event_ids: &[u64],
) -> SyncResult<u64> {
    if event_ids.is_empty() {
        return Ok(0);
    }
    verify_mysql_innodb_tables_in_tx(tx, deadline, schema, &[APPLIED_EVENTS_TABLE]).await?;
    let applied_table = MySql55Dialect.qualified_name(schema, APPLIED_EVENTS_TABLE)?;
    let mut total_deleted = 0_u64;
    for chunk in event_ids.chunks(256) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let filter = format!(
            "`pipeline_id` = ? AND `source_node_id` = ?
             AND BINARY `pipeline_id` = BINARY ? AND BINARY `source_node_id` = BINARY ?
             AND `source_generation` = ? AND `event_id` IN ({placeholders})"
        );
        let mut params: Vec<mysql_async::Value> = vec![
            mysql_async::Value::from(scope.pipeline_id.as_str()),
            mysql_async::Value::from(scope.source_node_id.as_str()),
            mysql_async::Value::from(scope.pipeline_id.as_str()),
            mysql_async::Value::from(scope.source_node_id.as_str()),
            mysql_async::Value::UInt(scope.source_generation),
        ];
        params.extend(chunk.iter().map(|id| mysql_async::Value::UInt(*id)));
        let existing: Vec<(u64, u8)> = tokio::time::timeout(
            deadline,
            tx.exec(
                format!(
                    "SELECT `event_id`, `ack_ready` FROM {applied_table} WHERE {filter}
                     ORDER BY `event_id` FOR UPDATE"
                ),
                mysql_async::Params::Positional(params.clone()),
            ),
        )
        .await
        .map_err(|_| SyncError::ConnectionError("timed out locking MySQL dedup rows".into()))?
        .map_err(|e| SyncError::ConnectionError(format!("lock MySQL dedup rows: {e}")))?;
        if let Some((id, _)) = existing.iter().find(|(_, ready)| *ready != 1) {
            return Err(SyncError::ConflictPending(format!(
                "MySQL target event {id} is not ACK-ready; cleanup refused"
            )));
        }
        tokio::time::timeout(
            deadline,
            tx.exec_drop(
                format!("DELETE FROM {applied_table} WHERE {filter} AND `ack_ready` = 1"),
                mysql_async::Params::Positional(params),
            ),
        )
        .await
        .map_err(|_| SyncError::ConnectionError("timed out deleting MySQL dedup rows".into()))?
        .map_err(|e| SyncError::ConnectionError(format!("delete MySQL dedup rows: {e}")))?;
        let deleted = tx.affected_rows();
        if deleted != existing.len() as u64 {
            return Err(SyncError::LeaseLost(
                "locked MySQL dedup rows changed during cleanup".into(),
            ));
        }
        total_deleted = total_deleted.saturating_add(deleted);
    }
    Ok(total_deleted)
}

/// Fails closed unless every named MySQL ledger/fence table is an InnoDB base table, since
/// `SELECT ... FOR UPDATE` provides no locking on non-transactional engines.
pub(crate) async fn verify_mysql_innodb_tables_in_tx(
    tx: &mut mysql_async::Transaction<'_>,
    deadline: std::time::Duration,
    schema: &str,
    tables: &[&str],
) -> SyncResult<()> {
    for table in tables {
        let engine: Option<String> = tokio::time::timeout(
            deadline,
            tx.exec_first(
                "SELECT ENGINE FROM information_schema.TABLES
                 WHERE BINARY TABLE_SCHEMA = BINARY ? AND BINARY TABLE_NAME = BINARY ?
                   AND TABLE_TYPE = 'BASE TABLE'",
                (schema, *table),
            ),
        )
        .await
        .map_err(|_| SyncError::ConnectionError("timed out reading MySQL table engine".into()))?
        .map_err(|e| SyncError::ConnectionError(format!("read MySQL table engine: {e}")))?;
        if engine.as_deref() != Some("InnoDB") {
            return Err(SyncError::LeaseLost(format!(
                "MySQL table {schema}.{table} must be an InnoDB base table (found {engine:?})"
            )));
        }
    }
    Ok(())
}

fn ensure_same_cluster_local_target(
    live_source: &PgEndpointIdentity,
    target: &PgEndpointIdentity,
) -> SyncResult<()> {
    if target.system_identifier() != live_source.system_identifier()
        || target.database_name() != live_source.database_name()
    {
        return Err(SyncError::LeaseLost(format!(
            "PG target {target:?} is not in the live source cluster/database {live_source:?}; use purge_pg_outbox_acked_with_pg_target"
        )));
    }
    Ok(())
}

fn validate_context_and_holder(context: &ApplyContext, holder_id: &str) -> SyncResult<()> {
    if context.scope.pipeline_id.trim().is_empty()
        || !is_valid_node_id(&context.scope.source_node_id)
        || context.scope.source_generation == 0
        || context.lease_epoch.0 == 0
        || holder_id.trim().is_empty()
    {
        return Err(SyncError::LeaseLost(
            "PostgreSQL coordinated cleanup requires active generation (> 0), lease epoch, valid source_node_id, and holder_id"
                .into(),
        ));
    }
    Ok(())
}

async fn read_live_endpoint_identity_in_tx(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    managed_schema: &str,
    node_id: &str,
) -> SyncResult<PgEndpointIdentity> {
    let row = run_pg(
        deadline,
        "read live PostgreSQL endpoint identity",
        tx.query_one(
            "SELECT s.system_identifier, current_database() FROM pg_control_system() AS s",
            &[],
        ),
    )
    .await?;
    let system_identifier: i64 = row.get(0);
    let database_name: String = row.get(1);
    PgEndpointIdentity::from_live_tx(
        system_identifier,
        database_name,
        managed_schema.to_owned(),
        node_id.to_owned(),
    )
}

async fn verify_dedicated_advisory_lease_in_tx(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    context: &ApplyContext,
    target_node_id: &str,
) -> SyncResult<()> {
    let lock_key = pg_pipeline_advisory_lock_key(
        &context.scope.pipeline_id,
        &context.scope.source_node_id,
        target_node_id,
    )?;
    let key_u64 = lock_key as u64;
    let classid = (key_u64 >> 32) as u32;
    let objid = (key_u64 & 0xffff_ffff) as u32;
    let row = run_pg(
        deadline,
        "verify dedicated connection advisory lock ownership via pg_locks",
        tx.query_one(
            "SELECT EXISTS (
                SELECT 1
                FROM pg_locks
                WHERE locktype = 'advisory'
                  AND mode = 'ExclusiveLock'
                  AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
                  AND pid = pg_backend_pid()
                  AND granted = true
                  AND classid = $1
                  AND objid = $2
                  AND objsubid = 1
            )",
            &[&classid, &objid],
        ),
    )
    .await?;
    let holds_lock: bool = row.get(0);
    if !holds_lock {
        return Err(SyncError::LeaseLost(format!(
            "PostgreSQL backend does not hold required session advisory lock (key={lock_key}) for pipeline {:?} source {:?}",
            context.scope.pipeline_id, context.scope.source_node_id
        )));
    }
    Ok(())
}

async fn lock_and_verify_pipeline_fence(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    state_table: &str,
    context: &ApplyContext,
    expected_holder_id: &str,
    expected_fence_seq: Option<i64>,
) -> SyncResult<(i64, String)> {
    let lock_sql = format!(
        "SELECT \"source_generation\"::text, \"lease_epoch\", \"holder_id\", \"fence_seq\", \"target_node_id\"
         FROM {state_table}
         WHERE \"pipeline_id\" = $1 AND \"source_node_id\" = $2
         FOR UPDATE"
    );
    let state_row = run_pg(
        deadline,
        "lock PostgreSQL sync_pipeline_state fence for cleanup",
        tx.query_opt(
            &lock_sql,
            &[&context.scope.pipeline_id, &context.scope.source_node_id],
        ),
    )
    .await?;
    let Some(row) = state_row else {
        return Err(SyncError::LeaseLost(
            "sync_pipeline_state fence row is missing for cleanup".into(),
        ));
    };
    let live_gen = parse_u64_numeric(
        row.get::<_, String>(0).as_str(),
        "sync_pipeline_state.source_generation",
    )?;
    let live_epoch_i64: i64 = row.get(1);
    let live_epoch = u64::try_from(live_epoch_i64)
        .map_err(|_| SyncError::LeaseLost("negative lease_epoch in sync_pipeline_state".into()))?;
    let live_holder: String = row.get(2);
    let live_fence_seq: i64 = row.get(3);
    let live_target_node_id: String = row.get(4);

    if live_gen == 0
        || live_gen != context.scope.source_generation
        || live_epoch == 0
        || live_epoch != context.lease_epoch.0
        || live_holder != expected_holder_id
        || live_fence_seq <= 0
        || !is_valid_node_id(&live_target_node_id)
        || live_target_node_id == context.scope.source_node_id
    {
        return Err(SyncError::LeaseLost(format!(
            "PostgreSQL cleanup fence mismatch: expected (gen={}, epoch={}, holder={expected_holder_id:?}), observed (gen={live_gen}, epoch={live_epoch}, holder={live_holder:?}, fence_seq={live_fence_seq}, target={live_target_node_id:?})",
            context.scope.source_generation, context.lease_epoch.0
        )));
    }
    if let Some(expected_seq) = expected_fence_seq
        && live_fence_seq != expected_seq
    {
        return Err(SyncError::LeaseLost(format!(
            "PostgreSQL cleanup fence_seq rotated mid-flight (expected {expected_seq}, observed {live_fence_seq})"
        )));
    }
    Ok((live_fence_seq, live_target_node_id))
}

async fn lock_and_verify_outbox_meta_fence(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    meta_table: &str,
    scope: &crate::core::models::EventScope,
    expected_target_node_id: &str,
) -> SyncResult<()> {
    validate_scope_id_lease(&scope.pipeline_id, "scope.pipeline_id")?;
    validate_node_id_lease(&scope.source_node_id, "scope.source_node_id")?;
    validate_node_id_lease(expected_target_node_id, "expected_target_node_id")?;
    let sql = format!(
        "SELECT \"source_generation\"::text, \"pipeline_id\", \"source_node_id\", \"target_node_id\"
         FROM {meta_table} WHERE \"id\" = 1 FOR UPDATE"
    );
    let row = run_pg(
        deadline,
        "lock PostgreSQL sync_outbox_meta fence",
        tx.query_opt(&sql, &[]),
    )
    .await?;
    let Some(row) = row else {
        return Err(SyncError::LeaseLost(
            "sync_outbox_meta singleton fence row is missing".into(),
        ));
    };
    let live_gen = parse_u64_numeric(
        row.get::<_, String>(0).as_str(),
        "sync_outbox_meta.source_generation",
    )?;
    let live_pipeline: &str = row.get(1);
    let live_source: &str = row.get(2);
    let live_target: &str = row.get(3);
    validate_scope_id_lease(live_pipeline, "sync_outbox_meta.pipeline_id")?;
    validate_node_id_lease(live_source, "sync_outbox_meta.source_node_id")?;
    validate_node_id_lease(live_target, "sync_outbox_meta.target_node_id")?;
    if live_pipeline != scope.pipeline_id
        || live_source != scope.source_node_id
        || live_target != expected_target_node_id
    {
        return Err(SyncError::LeaseLost(format!(
            "sync_outbox_meta link binding mismatch: expected ({:?}, {:?} -> {:?}), observed ({live_pipeline:?}, {live_source:?} -> {live_target:?})",
            scope.pipeline_id, scope.source_node_id, expected_target_node_id
        )));
    }
    if live_gen == 0 || live_gen != scope.source_generation {
        return Err(SyncError::LeaseLost(format!(
            "sync_outbox_meta generation mismatch (expected {}, observed {live_gen})",
            scope.source_generation
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::models::{EventScope, LeaseEpoch};

    #[test]
    fn local_pg_target_on_another_cluster_with_same_db_name_fails_closed() {
        let ep = |sysid: i64, db: &str, schema: &str| {
            PgEndpointIdentity::from_live_tx(sysid, db.into(), schema.into(), "n".into()).unwrap()
        };
        let source = ep(100, "app", "src_sch");
        // Same database name, different cluster: must NOT be treated as local (its fence would be skipped).
        assert!(matches!(
            ensure_same_cluster_local_target(&source, &ep(200, "app", "tgt_sch")),
            Err(SyncError::LeaseLost(_))
        ));
        assert!(matches!(
            ensure_same_cluster_local_target(&source, &ep(100, "other", "tgt_sch")),
            Err(SyncError::LeaseLost(_))
        ));
        assert!(ensure_same_cluster_local_target(&source, &ep(100, "app", "tgt_sch")).is_ok());
    }

    #[test]
    fn ack_proof_and_target_receipt_bind_endpoint_identity_and_reject_stale() {
        let scope = EventScope {
            pipeline_id: "p1".into(),
            source_node_id: "pg".into(),
            source_generation: 2,
        };
        let valid_ctx = ApplyContext {
            scope: scope.clone(),
            lease_epoch: LeaseEpoch(1),
        };
        let src_ep = PgEndpointIdentity::from_live_tx(
            7714999725800525868,
            "bifrost_dst".into(),
            "mirror".into(),
            "pg".into(),
        )
        .unwrap();
        let dst_ep = CleanupTargetEndpoint::Postgres(
            PgEndpointIdentity::from_live_tx(
                7714999725800525868,
                "bifrost_target".into(),
                "target_schema".into(),
                "mysql".into(),
            )
            .unwrap(),
        );

        let acked = AckedEvents::new(valid_ctx.clone(), 7, vec![1, 2]).unwrap();
        assert!(matches!(
            PgSourceAckProof::issue_from_acker_tx(
                acked.clone(),
                src_ep.clone(),
                dst_ep.clone(),
                "".into(),
                1,
                Some(3)
            ),
            Err(SyncError::LeaseLost(_))
        ));
        assert!(matches!(
            PgSourceAckProof::issue_from_acker_tx(
                acked.clone(),
                src_ep.clone(),
                dst_ep.clone(),
                "holder".into(),
                0,
                Some(3)
            ),
            Err(SyncError::LeaseLost(_))
        ));

        let wrong_src_ep = PgEndpointIdentity::from_live_tx(
            7714999725800525868,
            "bifrost_dst".into(),
            "mirror".into(),
            "other_node".into(),
        )
        .unwrap();
        assert!(matches!(
            PgSourceAckProof::issue_from_acker_tx(
                acked.clone(),
                wrong_src_ep,
                dst_ep.clone(),
                "holder".into(),
                1,
                Some(3)
            ),
            Err(SyncError::LeaseLost(_))
        ));

        let zero_gen_ctx = ApplyContext {
            scope: EventScope {
                source_generation: 0,
                ..scope
            },
            lease_epoch: LeaseEpoch(1),
        };
        assert!(matches!(
            AckedEvents::new(zero_gen_ctx, 7, vec![1]),
            Err(SyncError::LeaseLost(_))
        ));

        let proof = PgSourceAckProof::issue_from_acker_tx(
            acked.clone(),
            src_ep.clone(),
            dst_ep.clone(),
            "holder".into(),
            4,
            Some(5),
        )
        .unwrap();
        assert!(matches!(
            PgTargetCleanupReceipt::from_committed_target_tx(&proof, dst_ep.clone(), 0, 2),
            Err(SyncError::LeaseLost(_))
        ));

        // Same node_id ("mysql"), different database -> MUST fail closed!
        let same_node_diff_db = CleanupTargetEndpoint::Postgres(
            PgEndpointIdentity::from_live_tx(
                7714999725800525868,
                "wrong_target_db".into(),
                "target_schema".into(),
                "mysql".into(),
            )
            .unwrap(),
        );
        assert!(matches!(
            PgTargetCleanupReceipt::from_committed_target_tx(&proof, same_node_diff_db, 9, 2),
            Err(SyncError::LeaseLost(_))
        ));

        let wrong_target_ep = CleanupTargetEndpoint::Postgres(
            PgEndpointIdentity::from_live_tx(
                7714999725800525868,
                "bifrost_target".into(),
                "target_schema".into(),
                "wrong_target".into(),
            )
            .unwrap(),
        );
        assert!(matches!(
            PgTargetCleanupReceipt::from_committed_target_tx(&proof, wrong_target_ep, 9, 2),
            Err(SyncError::LeaseLost(_))
        ));

        let receipt =
            PgTargetCleanupReceipt::from_committed_target_tx(&proof, dst_ep.clone(), 9, 2).unwrap();
        assert_eq!(receipt.source_endpoint(), &src_ep);
        assert_eq!(receipt.target_endpoint(), &dst_ep);
        assert_eq!(receipt.source_fence_seq(), 4);
        assert_eq!(receipt.target_fence_seq(), 9);
        assert_eq!(receipt.deleted_applied_rows(), 2);
        assert_eq!(receipt.cleaned().target_node_id(), "mysql");
        assert_eq!(receipt.cleaned().target_fence_seq(), 9);
        assert_eq!(receipt.cleaned().deleted_rows(), 2);

        // Cross-engine PG -> MySQL receipt path (for C-track MySQL sync_applied_events cleanup)
        let mysql_target = MySqlEndpointIdentity::from_live_tx(
            1,
            "127.0.0.1".into(),
            3306,
            "bifrost_mysql_dst".into(),
            "bifrost_mysql_dst".into(),
            "mysql".into(),
        )
        .unwrap();
        let mysql_proof = PgSourceAckProof::issue_from_acker_tx(
            acked,
            src_ep.clone(),
            CleanupTargetEndpoint::MySql(mysql_target.clone()),
            "holder".into(),
            4,
            Some(5),
        )
        .unwrap();
        let wrong_mysql_db = MySqlEndpointIdentity::from_live_tx(
            1,
            "127.0.0.1".into(),
            3306,
            "other_mysql_db".into(),
            "other_mysql_db".into(),
            "mysql".into(),
        )
        .unwrap();
        assert!(matches!(
            PgTargetCleanupReceipt::from_committed_mysql_target_tx(
                &mysql_proof,
                wrong_mysql_db,
                7,
                3,
                2
            ),
            Err(SyncError::LeaseLost(_))
        ));
        let mysql_receipt = PgTargetCleanupReceipt::from_committed_mysql_target_tx(
            &mysql_proof,
            mysql_target.clone(),
            7,
            3,
            2,
        )
        .unwrap();
        assert_eq!(
            mysql_receipt.target_endpoint(),
            &CleanupTargetEndpoint::MySql(mysql_target)
        );
        assert_eq!(mysql_receipt.cleaned().target_node_id(), "mysql");
        assert_eq!(mysql_receipt.cleaned().target_fence_seq(), 7);
        assert_eq!(mysql_receipt.cleaned().deleted_rows(), 2);
        let k1 = pg_pipeline_advisory_lock_key("p1", "pg", "mysql").unwrap();
        let k2 = pg_pipeline_advisory_lock_key("p1", "mysql", "pg").unwrap();
        let k3 = pg_pipeline_advisory_lock_key("p1", "pg", "mysql_b").unwrap();
        assert!(k1 > 0 && k2 > 0 && k3 > 0);
        assert_ne!(k1, k2);
        assert_ne!(k1, k3);
        assert!(pg_pipeline_advisory_lock_key("", "pg", "mysql").is_err());
        assert!(pg_pipeline_advisory_lock_key("p1", "", "mysql").is_err());
        assert!(pg_pipeline_advisory_lock_key("p1", "pg", "").is_err());
        assert!(pg_pipeline_advisory_lock_key("p1", "pg", "pg").is_err());
        assert!(pg_pipeline_advisory_lock_key("p1", &"a".repeat(129), "mysql").is_err());
    }
}
