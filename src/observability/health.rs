//! Health status model (`SPEC.md` Section 15).
//!
//! Represents component-level and aggregated pipeline health for CLI diagnostics
//! and future operational health probes.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Health state of an individual component or the overall sync service.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthState {
    /// Component is functioning normally.
    Healthy,
    /// Component is operational with warnings, lag, or transient retries.
    Degraded,
    /// Component cannot operate safely and requires attention or recovery.
    Unhealthy,
    /// Component has not yet been checked.
    #[default]
    Unknown,
}

impl fmt::Display for HealthState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Healthy => "healthy",
            Self::Degraded => "degraded",
            Self::Unhealthy => "unhealthy",
            Self::Unknown => "unknown",
        };
        f.write_str(label)
    }
}

/// Health snapshot of a single engine subsystem (e.g., source connector, target connector, pipeline).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentHealth {
    /// Stable component identifier.
    pub name: String,
    /// Reported component health state.
    pub state: HealthState,
    /// Optional human-readable diagnostic summary (must never contain credentials).
    pub message: Option<String>,
    /// UTC timestamp when this component was evaluated.
    pub checked_at: DateTime<Utc>,
}

impl ComponentHealth {
    /// Create a component health entry with an explicit timestamp.
    pub fn new(
        name: impl Into<String>,
        state: HealthState,
        message: Option<String>,
        checked_at: DateTime<Utc>,
    ) -> Self {
        Self {
            name: name.into(),
            state,
            message,
            checked_at,
        }
    }

    /// Convenience constructor for a `Healthy` component.
    pub fn healthy(name: impl Into<String>, message: Option<String>) -> Self {
        Self::new(name, HealthState::Healthy, message, Utc::now())
    }

    /// Convenience constructor for a `Degraded` component.
    pub fn degraded(name: impl Into<String>, message: Option<String>) -> Self {
        Self::new(name, HealthState::Degraded, message, Utc::now())
    }

    /// Convenience constructor for an `Unhealthy` component.
    pub fn unhealthy(name: impl Into<String>, message: Option<String>) -> Self {
        Self::new(name, HealthState::Unhealthy, message, Utc::now())
    }

    /// Convenience constructor for an `Unknown` component.
    pub fn unknown(name: impl Into<String>, message: Option<String>) -> Self {
        Self::new(name, HealthState::Unknown, message, Utc::now())
    }
}

/// Aggregated health report across all monitored sync components.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    /// Derived overall service health (`Unhealthy > Degraded > Unknown > Healthy`).
    pub overall: HealthState,
    /// Optional pipeline identifier associated with this health report.
    pub pipeline_id: Option<String>,
    /// UTC timestamp when the report was generated.
    pub checked_at: DateTime<Utc>,
    /// Individual component evaluations.
    pub components: Vec<ComponentHealth>,
}

impl HealthReport {
    /// Build a health report and compute the overall state from component states.
    pub fn from_components(
        pipeline_id: Option<String>,
        components: Vec<ComponentHealth>,
        checked_at: DateTime<Utc>,
    ) -> Self {
        let overall = aggregate_health(&components);
        Self {
            overall,
            pipeline_id,
            checked_at,
            components,
        }
    }

    /// Baseline health report before connectors and pipelines are initialized.
    pub fn uninitialized(pipeline_id: Option<String>) -> Self {
        let now = Utc::now();
        let components = vec![
            ComponentHealth::new(
                "source_connector",
                HealthState::Unknown,
                Some("not initialized".to_string()),
                now,
            ),
            ComponentHealth::new(
                "target_connector",
                HealthState::Unknown,
                Some("not initialized".to_string()),
                now,
            ),
            ComponentHealth::new(
                "pipeline",
                HealthState::Unknown,
                Some("not started".to_string()),
                now,
            ),
        ];
        Self::from_components(pipeline_id, components, now)
    }
}

fn aggregate_health(components: &[ComponentHealth]) -> HealthState {
    if components.is_empty() {
        return HealthState::Unknown;
    }

    let mut has_degraded = false;
    let mut has_unknown = false;

    for component in components {
        match component.state {
            HealthState::Unhealthy => return HealthState::Unhealthy,
            HealthState::Degraded => has_degraded = true,
            HealthState::Unknown => has_unknown = true,
            HealthState::Healthy => {}
        }
    }

    if has_degraded {
        HealthState::Degraded
    } else if has_unknown {
        HealthState::Unknown
    } else {
        HealthState::Healthy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_health_prioritizes_unhealthy_then_degraded_then_unknown() {
        let now = Utc::now();

        let empty = HealthReport::from_components(None, vec![], now);
        assert_eq!(empty.overall, HealthState::Unknown);

        let all_ok = HealthReport::from_components(
            Some("mysql-to-pg".to_string()),
            vec![
                ComponentHealth::new("source", HealthState::Healthy, None, now),
                ComponentHealth::new("target", HealthState::Healthy, None, now),
            ],
            now,
        );
        assert_eq!(all_ok.overall, HealthState::Healthy);

        let with_unknown = HealthReport::from_components(
            None,
            vec![
                ComponentHealth::new("source", HealthState::Healthy, None, now),
                ComponentHealth::new("target", HealthState::Unknown, None, now),
            ],
            now,
        );
        assert_eq!(with_unknown.overall, HealthState::Unknown);

        let with_degraded = HealthReport::from_components(
            None,
            vec![
                ComponentHealth::new("source", HealthState::Healthy, None, now),
                ComponentHealth::new("target", HealthState::Degraded, Some("lag".into()), now),
                ComponentHealth::new("pipeline", HealthState::Unknown, None, now),
            ],
            now,
        );
        assert_eq!(with_degraded.overall, HealthState::Degraded);

        let with_unhealthy = HealthReport::from_components(
            None,
            vec![
                ComponentHealth::new("source", HealthState::Degraded, None, now),
                ComponentHealth::new("target", HealthState::Unhealthy, Some("down".into()), now),
            ],
            now,
        );
        assert_eq!(with_unhealthy.overall, HealthState::Unhealthy);
    }

    #[test]
    fn uninitialized_health_report_serializes_to_json() {
        let report = HealthReport::uninitialized(Some("mysql-to-pg".to_string()));
        assert_eq!(report.overall, HealthState::Unknown);
        assert_eq!(report.components.len(), 3);

        let json = serde_json::to_string(&report).expect("HealthReport should serialize");
        let decoded: HealthReport =
            serde_json::from_str(&json).expect("HealthReport should deserialize");
        assert_eq!(decoded, report);
    }
}
