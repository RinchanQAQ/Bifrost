//! Observability subsystem (`SPEC.md` Section 15, `PLAN.md` Milestone 6.6).
//!
//! Exposes runtime metrics, component health status models, and combined JSON status reports.

use serde::{Deserialize, Serialize};

pub mod health;
pub mod metrics;

pub use health::{ComponentHealth, HealthReport, HealthState};
pub use metrics::{ConnectionStatus, PipelineStatus, SPEC_METRIC_NAMES, SyncMetrics};

/// Combined status snapshot emitted by `bifrost status [--json]`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatusReport {
    pub health: HealthReport,
    pub metrics: SyncMetrics,
}

impl StatusReport {
    /// Construct an uninitialized baseline status snapshot.
    pub fn baseline(pipeline_id: Option<String>) -> Self {
        Self {
            health: HealthReport::uninitialized(pipeline_id),
            metrics: SyncMetrics::default(),
        }
    }

    /// Serialize the full status report as formatted JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}
