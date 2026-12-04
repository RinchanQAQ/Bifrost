//! Crash and disconnect recovery coordinator skeleton (`SPEC.md` Sections 3.4, 7.5, `PLAN.md` Milestone 6.3).
//!
//! Enforces single-instance pipeline leases/locks, reconnect flows for source/target
//! interruptions, and safe replay when target commits succeed before source ACK.

/// Placeholder crash and connection recovery coordinator.
///
/// Full lease management and fault-recovery workflows are scheduled for Milestone 6.
#[derive(Debug, Default, Clone, Copy)]
pub struct RecoveryCoordinator;
