//! Observability metrics definitions (`SPEC.md` Section 15, `PLAN.md` Milestone 6.6).
//!
//! Defines all 15 required runtime metrics with `Serialize`/`Deserialize` support
//! for CLI `status --json` output and future Prometheus exposition.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Canonical metric field names mandated by `SPEC.md` Section 15.
pub const SPEC_METRIC_NAMES: [&str; 15] = [
    "pending_events",
    "oldest_pending_age_seconds",
    "events_per_second",
    "applied_events_total",
    "failed_events_total",
    "dead_letter_total",
    "retry_total",
    "snapshot_rows_total",
    "snapshot_progress",
    "outbox_storage_bytes",
    "source_connection_status",
    "target_connection_status",
    "last_successful_sync_time",
    "schema_fingerprint",
    "pipeline_status",
];

/// Connection state reported for source and target database connectors.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionStatus {
    /// Connector has not yet been probed.
    #[default]
    Unknown,
    /// Connector is healthy and accepting queries.
    Connected,
    /// Connector is reachable with elevated errors or reconnecting.
    Degraded,
    /// Connector cannot reach the database.
    Disconnected,
}

impl fmt::Display for ConnectionStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Unknown => "unknown",
            Self::Connected => "connected",
            Self::Degraded => "degraded",
            Self::Disconnected => "disconnected",
        };
        f.write_str(label)
    }
}

/// High-level runtime status of a synchronization pipeline (`SPEC.md` Sections 9.1, 15).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineStatus {
    /// Pipeline is initialized but not yet started.
    #[default]
    Idle,
    /// Executing preflight schema, engine, and permission checks.
    Preflight,
    /// Installing capture triggers on source tables.
    InstallCapture,
    /// Reading and loading consistent initial snapshot.
    SnapshotLoading,
    /// Consistent snapshot completed; transitioning to incremental catch-up.
    SnapshotComplete,
    /// Catching up Outbox backlog accumulated during snapshot.
    CatchingUp,
    /// Verifying consistency between source and target.
    Verifying,
    /// Bootstrap and verification passed; ready for steady-state sync.
    Ready,
    /// Steady-state incremental sync is actively running.
    Running,
    /// Pipeline paused due to operator action or fatal configuration/schema error.
    Paused,
    /// Pipeline halted in a failed state.
    Failed,
    /// Pipeline stopped cleanly.
    Stopped,
}

impl fmt::Display for PipelineStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Idle => "idle",
            Self::Preflight => "preflight",
            Self::InstallCapture => "install_capture",
            Self::SnapshotLoading => "snapshot_loading",
            Self::SnapshotComplete => "snapshot_complete",
            Self::CatchingUp => "catching_up",
            Self::Verifying => "verifying",
            Self::Ready => "ready",
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Failed => "failed",
            Self::Stopped => "stopped",
        };
        f.write_str(label)
    }
}

/// Complete set of 15 observability metrics required by `SPEC.md` Section 15.
///
/// All fields serialize unconditionally (no `skip_serializing_if`) so JSON status
/// output always exposes the full contract schema.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncMetrics {
    /// Current number of unacknowledged (`PENDING`) events in `sync_outbox`.
    pub pending_events: u64,
    /// Age in seconds of the oldest `PENDING` event, or `None` if queue is empty.
    pub oldest_pending_age_seconds: Option<u64>,
    /// Observed steady-state throughput in applied events per second.
    pub events_per_second: f64,
    /// Cumulative count of events successfully applied to the target database.
    pub applied_events_total: u64,
    /// Cumulative count of event processing failures.
    pub failed_events_total: u64,
    /// Cumulative count of events routed to the dead-letter queue.
    pub dead_letter_total: u64,
    /// Cumulative count of event retry attempts.
    pub retry_total: u64,
    /// Cumulative number of rows copied during consistent snapshot bootstrap.
    pub snapshot_rows_total: u64,
    /// Snapshot completion ratio in `[0.0, 1.0]`.
    pub snapshot_progress: f64,
    /// Estimated storage footprint of `sync_outbox` in bytes.
    pub outbox_storage_bytes: u64,
    /// Current connectivity status of the source database connector.
    pub source_connection_status: ConnectionStatus,
    /// Current connectivity status of the target database connector.
    pub target_connection_status: ConnectionStatus,
    /// UTC timestamp of the most recent committed target sync batch.
    pub last_successful_sync_time: Option<DateTime<Utc>>,
    /// Deterministic fingerprint of the validated source/target schema mapping.
    pub schema_fingerprint: Option<String>,
    /// Current lifecycle state of the sync pipeline.
    pub pipeline_status: PipelineStatus,
}

impl SyncMetrics {
    /// Render the metric snapshot as formatted JSON for CLI output.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn default_metrics_serialize_all_15_spec_fields() {
        let metrics = SyncMetrics::default();
        let value = serde_json::to_value(&metrics).expect("SyncMetrics should serialize to JSON");
        let obj = value
            .as_object()
            .expect("serialized SyncMetrics must be a JSON object");

        assert_eq!(obj.len(), SPEC_METRIC_NAMES.len());
        for name in SPEC_METRIC_NAMES {
            assert!(
                obj.contains_key(name),
                "missing SPEC §15 metric field in JSON output: {name}"
            );
        }
    }

    #[test]
    fn populated_metrics_round_trip_json() {
        let ts = Utc
            .with_ymd_and_hms(2026, 12, 4, 1, 30, 0)
            .single()
            .expect("valid UTC timestamp");
        let metrics = SyncMetrics {
            pending_events: 42,
            oldest_pending_age_seconds: Some(12),
            events_per_second: 1250.5,
            applied_events_total: 98_765,
            failed_events_total: 3,
            dead_letter_total: 1,
            retry_total: 7,
            snapshot_rows_total: 500_000,
            snapshot_progress: 1.0,
            outbox_storage_bytes: 2_097_152,
            source_connection_status: ConnectionStatus::Connected,
            target_connection_status: ConnectionStatus::Connected,
            last_successful_sync_time: Some(ts),
            schema_fingerprint: Some("sha256:abcdef0123456789".to_string()),
            pipeline_status: PipelineStatus::Running,
        };

        let json = metrics
            .to_json_pretty()
            .expect("SyncMetrics should serialize cleanly");
        let decoded: SyncMetrics =
            serde_json::from_str(&json).expect("SyncMetrics should deserialize cleanly");

        assert_eq!(decoded, metrics);
    }
}
