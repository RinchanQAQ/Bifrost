//! Synchronization engine subsystem skeleton (`SPEC.md` Sections 3, 4, 14, `PLAN.md` Milestone 6).
//!
//! Connects source polling, row transformation, idempotent target batch application,
//! retry backoff, retention cleanup, and crash recovery.

pub mod pipeline;
pub mod recovery;
pub mod retry;
pub mod routing;
pub mod scheduler;
