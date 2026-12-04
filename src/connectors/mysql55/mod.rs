//! MySQL 5.5 source connector skeleton (`SPEC.md` Section 7, `PLAN.md` Milestone 2).
//!
//! Driver connectivity, Outbox DDL, Trigger lifecycle management, Outbox reading,
//! and ACK state transitions are scheduled for Milestone 2.

pub mod acker;
pub mod dialect;
pub mod metadata;
pub mod reader;
pub mod trigger;

/// Skeleton entrypoint for the MySQL 5.5 source connector.
///
/// Full pool management, version checks, and trait implementations are scheduled
/// for Milestone 2 (`PLAN.md` Section 2.1).
#[derive(Debug, Default, Clone)]
pub struct MySql55Connector;
