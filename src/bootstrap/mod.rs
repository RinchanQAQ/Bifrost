//! Full-load bootstrap subsystem skeleton (`SPEC.md` Section 9, `PLAN.md` Milestone 5).
//!
//! Coordinates preflight validation, capture installation, consistent InnoDB snapshots,
//! batched target loading, catch-up, and consistency verification.

use serde::{Deserialize, Serialize};

pub mod loader;
pub mod snapshot;
pub mod verifier;

/// Lifecycle phases of the bootstrap state machine (`SPEC.md` Section 9.1, `PLAN.md` Section 5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BootstrapPhase {
    Preflight,
    InstallCapture,
    StartConsistentSnapshot,
    SnapshotLoading,
    SnapshotComplete,
    CatchingUp,
    Verifying,
    Ready,
    Running,
    Failed,
}
