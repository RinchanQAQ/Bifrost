//! PostgreSQL 18.7 connector foundation (`SPEC.md` Section 8, `PLAN.md` Milestone 3.1–3.2).

pub mod acker;
pub mod applier;
pub mod cleanup;
pub mod dialect;
pub mod lease;
pub mod metadata;
pub mod outbox;
pub mod pool;
pub mod reader;
pub mod schema;
pub mod trigger;

use async_trait::async_trait;

use crate::config::NodeConfig;
use crate::core::errors::SyncResult;
use crate::core::models::ApplyContext;
use crate::core::traits::DbConnector;

pub use self::applier::{
    CONFLICT_CANDIDATES_TABLE, PEER_BASELINE_BYTES, PgApplierColumnSpec, PgApplierTableSpec,
    PgApplyReceipt, PgConflictCandidate, PgTargetApplier, ROW_STATE_TABLE, decode_peer_baseline,
    encode_peer_baseline, encode_pk_hex, ensure_applier_tables_ddl,
    sync_pg_conflict_candidates_ddl, sync_pg_row_state_ddl,
};
pub use self::cleanup::{
    CleanupTargetEndpoint, MySqlEndpointIdentity, PgCoordinatedCleanup, PgEndpointIdentity,
    PgPurgeCandidates, PgSourceAckProof, PgTargetCleanupReceipt, pg_pipeline_advisory_lock_key,
};
pub use self::metadata::{
    PgMetadataInspector, VerifiedSourceTableSchema, validate_pg_link_fk_closure,
};
pub use self::pool::{PgDedicatedConnection, PgPoolManager, PgServerInfo};
use self::schema::PgSchemaManager;
pub use self::trigger::{
    PgCaptureSetInspection, PgManagedTriggerEntry, PgTriggerManager, PgTriggerStatus,
    PgVerifiedCapture,
};

/// Primary PostgreSQL 18.7 connector entrypoint providing pool management, metadata inspection,
/// system-table initialization, and GAP-04 coordinated cleanup.
#[derive(Debug, Clone)]
pub struct PostgresConnector {
    pool: PgPoolManager,
}

impl PostgresConnector {
    /// Builds a configured PostgreSQL connector without eagerly opening database sockets.
    pub fn new(config: NodeConfig) -> SyncResult<Self> {
        Ok(Self {
            pool: PgPoolManager::new(config)?,
        })
    }

    pub fn pool(&self) -> &PgPoolManager {
        &self.pool
    }

    pub fn metadata(&self) -> PgMetadataInspector {
        PgMetadataInspector::new(self.pool.clone())
    }

    pub fn schema_manager(&self) -> PgSchemaManager {
        PgSchemaManager::new(self.pool.clone())
    }

    pub fn cleanup(&self) -> PgCoordinatedCleanup {
        PgCoordinatedCleanup::new(self.pool.clone())
    }

    /// Ensures the managed schema and all 8 Milestone 3.2 system tables exist (idempotent/re-entrant).
    pub async fn ensure_system_tables(&self) -> SyncResult<()> {
        self.schema_manager().ensure_system_tables().await
    }

    /// Acquires a verified pooled client, automatically rebuilding the pool on broken links.
    pub async fn get_client(&self) -> SyncResult<deadpool_postgres::Object> {
        self.pool.get_client_with_reconnect().await
    }

    /// Opens an unpooled dedicated connection (used for session-bound advisory locks).
    pub async fn connect_dedicated(&self) -> SyncResult<PgDedicatedConnection> {
        self.pool.connect_dedicated().await
    }

    /// Opens an unpooled connection using configured `install_credentials` when provided.
    pub async fn connect_install(&self) -> SyncResult<PgDedicatedConnection> {
        self.pool.connect_install().await
    }

    /// Forces pool replacement and increments `pool_epoch`.
    pub async fn reconnect(&self) -> SyncResult<()> {
        self.pool.reconnect().await
    }

    /// Runs server connectivity, PG >= 18 version, and UTF8 encoding verification.
    pub async fn server_info(&self) -> SyncResult<PgServerInfo> {
        self.pool.health_check().await
    }

    /// Reads the live unforgeable [`PgEndpointIdentity`] from this connector's database.
    pub async fn inspect_endpoint_identity(&self, node_id: &str) -> SyncResult<PgEndpointIdentity> {
        self.cleanup().inspect_endpoint_identity(node_id).await
    }

    /// Performs GAP-04 fenced cleanup of `sync_applied_events` for proven source ACK candidates.
    pub async fn purge_applied_events(
        &self,
        context: &ApplyContext,
        target_node_id: &str,
        holder_id: &str,
        ack_proof: &PgSourceAckProof,
    ) -> SyncResult<PgTargetCleanupReceipt> {
        self.cleanup()
            .purge_applied_events(context, target_node_id, holder_id, ack_proof)
            .await
    }
}

#[async_trait]
impl DbConnector for PostgresConnector {
    async fn connect(&self) -> SyncResult<()> {
        self.pool.connect().await
    }

    async fn health_check(&self) -> SyncResult<()> {
        self.pool.health_check().await.map(|_| ())
    }

    async fn close(&self) -> SyncResult<()> {
        self.pool.close().await
    }
}
