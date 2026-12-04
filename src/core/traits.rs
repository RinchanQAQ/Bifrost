use async_trait::async_trait;

use super::errors::{SyncError, SyncResult};
use super::metadata::{SchemaFingerprint, TableSchema, TriggerInfo};
use super::models::{
    AckedEvents, ApplyBatch, ApplyContext, ChangeRow, CleanedEvents, CommittedEvents,
    EventChangeMapping, EventIdentity, EventScope, LeaseEpoch, OutboxEvent, OutboxWatermark,
    PkPayload, SnapshotPage, TargetWatermark,
};

#[async_trait]
pub trait SourceReader: Send + Sync {
    /// Read committed events whose pending status and retry time make them eligible (SPEC §3.3).
    async fn poll_pending(&self, limit: usize) -> SyncResult<Vec<OutboxEvent>>;

    /// Resolve every affected PK from current committed source state, including both keys of
    /// a PK move. Each result names its original source key and this event ID. An absent row
    /// yields a DELETE; an empty result is a contract error.
    async fn resolve_event(&self, event: &OutboxEvent) -> SyncResult<Vec<EventChangeMapping>>;

    /// ACK exactly the committed IDs while holding the source lease and verifying its scope.
    /// Updates are idempotent and must reject stale source generations.
    async fn ack_events(&self, committed: &CommittedEvents) -> SyncResult<()>;

    /// Reschedule a still-pending event in the supplied generation without resurrecting ACKed work.
    async fn schedule_retry(
        &self,
        context: &ApplyContext,
        event: EventIdentity,
        error: &SyncError,
    ) -> SyncResult<()>;

    /// Select exact old ACK records under the active source lease, excluding the maximum ID.
    async fn list_purge_candidates(
        &self,
        context: &ApplyContext,
        retention_days: u32,
        limit: usize,
    ) -> SyncResult<AckedEvents>;

    /// Remove only the exact target-cleaned IDs, rechecking the scope, lease, ACK status,
    /// retention and maximum ID sentinel on the source (SPEC §7.1 and §8.1).
    async fn purge_acked(&self, cleaned: &CleanedEvents) -> SyncResult<u64>;

    /// GAP-01: report the generation and source high watermarks for startup comparison
    /// with the persisted target high watermark. The values do not serve as consumption offsets.
    async fn outbox_watermark(&self) -> SyncResult<OutboxWatermark>;
}

#[async_trait]
pub trait TargetApplier: Send + Sync {
    /// Read the active source identity and durable high watermark independently of dedup cleanup.
    async fn event_watermark(&self, pipeline_id: &str) -> SyncResult<Option<TargetWatermark>>;

    /// GAP-02: atomically advance and return the target epoch after obtaining the source lease.
    async fn advance_lease_epoch(
        &self,
        scope: &EventScope,
        holder_id: &str,
    ) -> SyncResult<LeaseEpoch>;

    /// Validate batch scope and lock the persisted state row matching its generation and epoch
    /// before any writes, holding it through commit. Apply changes with at least one newly
    /// deduplicated ID and advance the persistent high watermark in the same transaction.
    /// Return a receipt only on confirmed commit. A stale fence rolls back as `LeaseLost`.
    async fn apply_batch(
        &self,
        context: &ApplyContext,
        batch: &ApplyBatch,
    ) -> SyncResult<CommittedEvents>;

    /// Verify that the candidate scope and epoch match the context. In the fenced target
    /// transaction, delete exactly the proven ACK IDs. Commit without changing the high watermark.
    async fn purge_applied(
        &self,
        context: &ApplyContext,
        acked: &AckedEvents,
    ) -> SyncResult<CleanedEvents>;

    /// Persist the event and error under the full event identity with the same lease fence.
    async fn write_dead_letter(
        &self,
        context: &ApplyContext,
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
    /// Apply a page in a fenced transaction and return the committed row count.
    async fn write_snapshot_batch(
        &self,
        context: &ApplyContext,
        table: &TableSchema,
        rows: &[ChangeRow],
    ) -> SyncResult<u64>;

    /// Discard a partial load of explicitly confirmed, engine-managed target tables (SPEC §9.4).
    async fn reset_snapshot(
        &self,
        context: &ApplyContext,
        confirmed_tables: &[TableSchema],
    ) -> SyncResult<()>;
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
