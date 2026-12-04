//! MySQL 5.5 Trigger lifecycle manager skeleton (`SPEC.md` Sections 7.2–7.3, `PLAN.md` Milestone 2.3–2.4).
//!
//! Manages engine-owned `AFTER INSERT` / `AFTER UPDATE` / `AFTER DELETE` triggers
//! without ever overwriting or dropping non-engine business triggers.

/// Supported Trigger lifecycle operations (`PLAN.md` Section 2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerLifecycleAction {
    /// Inspect existing triggers and detect conflicts.
    Inspect,
    /// Install engine-managed capture triggers after pre-installation guards pass.
    Install,
    /// Verify installed engine triggers match expected definitions.
    Verify,
    /// Uninstall only engine-owned triggers.
    Uninstall,
}

/// Placeholder Trigger lifecycle manager for MySQL 5.5.
///
/// Full trigger generation and conflict-safe installation are scheduled for Milestone 2.
#[derive(Debug, Default, Clone, Copy)]
pub struct MySql55TriggerManager;
