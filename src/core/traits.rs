use async_trait::async_trait;

use super::errors::{SyncError, SyncResult};
use super::metadata::{SchemaFingerprint, TableSchema, TriggerInfo};
use super::models::{
    ApplyBatch, ApplyStats, ChangeRow, EventIdentity, LeaseEpoch, OutboxEvent, OutboxWatermark,
    PkPayload, SnapshotPage, SourceGeneration,
};

#[async_trait]
pub trait SourceReader: Send + Sync {
    /// Read committed events whose pending status and retry time make them eligible (SPEC §3.3).
    async fn poll_pending(&self, limit: usize) -> SyncResult<Vec<OutboxEvent>>;

    /// Use current source state for every affected PK, including both keys of a PK move.
    async fn resolve_event(&self, event: &OutboxEvent) -> SyncResult<Vec<ChangeRow>>;

    /// ACK the named event identities after target commit. Updates must be idempotent and
    /// reject a stale source generation rather than changing a reused event ID.
    async fn ack_events(&self, events: &[EventIdentity]) -> SyncResult<()>;

    /// Reschedule a still-pending event in the supplied generation without resurrecting ACKed work.
    async fn schedule_retry(&self, event: EventIdentity, error: &SyncError) -> SyncResult<()>;

    /// GAP-01: retain the current maximum outbox ID as a sentinel, even when it is ACKed
    /// and beyond the retention window. Return the count of deleted ACKed records.
    async fn purge_acked(
        &self,
        source_generation: SourceGeneration,
        retention_days: u32,
        limit: usize,
    ) -> SyncResult<u64>;

    /// GAP-01: report the generation and source high watermarks for startup comparison
    /// with the target ledger. The values do not serve as consumption offsets.
    async fn outbox_watermark(&self) -> SyncResult<OutboxWatermark>;
}

#[async_trait]
pub trait TargetApplier: Send + Sync {
    /// GAP-01: largest dedup record ID for the given pipeline, node and generation.
    async fn max_applied_event_id(
        &self,
        pipeline_id: &str,
        source_node_id: &str,
        source_generation: SourceGeneration,
    ) -> SyncResult<Option<u64>>;

    /// GAP-02: atomically advance and return the target epoch after obtaining the source lease.
    async fn advance_lease_epoch(
        &self,
        pipeline_id: &str,
        holder_id: &str,
    ) -> SyncResult<LeaseEpoch>;

    /// In one target transaction, dedup by pipeline, node, generation and event ID and apply
    /// each mapped change with at least one newly inserted event (GAP-03). Fence the commit
    /// with the supplied epoch in the same transaction (GAP-02). A stale epoch must roll back
    /// the entire transaction as `TransactionKind::LeaseLost`. Success means all events in
    /// the batch, including deduplicated events, are eligible for source ACK.
    async fn apply_batch(
        &self,
        pipeline_id: &str,
        source_node_id: &str,
        lease_epoch: LeaseEpoch,
        batch: &ApplyBatch,
    ) -> SyncResult<ApplyStats>;

    /// Persist the event and error under the full event identity with the same lease fence.
    async fn write_dead_letter(
        &self,
        pipeline_id: &str,
        source_node_id: &str,
        lease_epoch: LeaseEpoch,
        event: &OutboxEvent,
        error: &SyncError,
    ) -> SyncResult<()>;
}

/// Connection lifecycle for a configured source or target.
#[async_trait]
pub trait DbConnector: Send + Sync {
    async fn connect(&self) -> SyncResult<()>;
    async fn health_check(&self) -> SyncResult<()>;
    async fn close(&self) -> SyncResult<()>;
}

/// Generate SQL for the connector's database dialect and role.
pub trait DdlDialect: Send + Sync {
    fn quote_identifier(&self, identifier: &str) -> SyncResult<String>;
    fn create_system_tables_sql(&self, schema_name: &str) -> SyncResult<Vec<String>>;
}

/// One connection-bound snapshot session shared by all table pages (SPEC §9.3).
#[async_trait]
pub trait SnapshotReader: Send {
    async fn begin_snapshot(&mut self) -> SyncResult<()>;

    /// Read in primary-key order, strictly after `after` if supplied, within the active snapshot.
    async fn read_page(
        &mut self,
        table: &TableSchema,
        after: Option<&PkPayload>,
        limit: usize,
    ) -> SyncResult<SnapshotPage>;

    async fn finish_snapshot(&mut self) -> SyncResult<()>;
    async fn abort_snapshot(&mut self) -> SyncResult<()>;
}

#[async_trait]
pub trait BootstrapTarget: Send + Sync {
    /// Apply a page and return the committed row count.
    async fn write_snapshot_batch(
        &self,
        table: &TableSchema,
        rows: &[ChangeRow],
    ) -> SyncResult<u64>;

    /// Discard a partial load of explicitly confirmed, engine-managed target tables (SPEC §9.4).
    async fn reset_snapshot(&self, confirmed_tables: &[TableSchema]) -> SyncResult<()>;
}

#[async_trait]
pub trait SchemaInspector: Send + Sync {
    async fn inspect_table(&self, schema_name: &str, table_name: &str) -> SyncResult<TableSchema>;

    async fn inspect_triggers(
        &self,
        schema_name: &str,
        table_name: &str,
    ) -> SyncResult<Vec<TriggerInfo>>;

    /// A deterministic fingerprint of the table's columns and constraints, including key order.
    async fn schema_fingerprint(
        &self,
        schema_name: &str,
        table_name: &str,
    ) -> SyncResult<SchemaFingerprint>;
}
