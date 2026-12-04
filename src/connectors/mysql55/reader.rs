//! MySQL 5.5 Outbox reader skeleton (`SPEC.md` Sections 3.3, 3.5, `PLAN.md` Milestone 2.5).
//!
//! Polls `PENDING` Outbox rows by status (never advancing via `MAX(id)` checkpoints)
//! and resolves affected primary keys against current source table state.

/// Placeholder Outbox reader for MySQL 5.5.
///
/// Full `SourceReader` implementation is scheduled for Milestone 2.
#[derive(Debug, Default, Clone, Copy)]
pub struct MySql55OutboxReader;
