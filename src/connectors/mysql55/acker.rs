//! MySQL 5.5 Outbox ACK and retry state manager skeleton (`SPEC.md` Section 3.3, `PLAN.md` Milestone 2.6).
//!
//! Transitions Outbox rows between `PENDING`, `ACKED`, `DEAD_LETTER`, and `PAUSED`
//! strictly after target-side transaction commit.

/// Outbox row status codes defined in `SPEC.md` Section 3.3.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboxStatus {
    /// Waiting to be consumed or retried.
    Pending = 0,
    /// Target transaction committed and confirmed.
    Acked = 1,
    /// Exhausted retries or hit a non-retryable error.
    DeadLetter = 2,
    /// Waiting for manual operator intervention.
    Paused = 3,
}

/// Placeholder Outbox status/ACK updater for MySQL 5.5.
///
/// Full ACK, retry scheduling, and retention purge SQL execution are scheduled for Milestone 2.
#[derive(Debug, Default, Clone, Copy)]
pub struct MySql55OutboxAcker;
