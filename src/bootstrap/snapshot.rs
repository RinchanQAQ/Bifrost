//! Consistent snapshot reader skeleton (`SPEC.md` Sections 9.2–9.3, `PLAN.md` Milestone 5.2).
//!
//! Uses a single `REPEATABLE READ` InnoDB transaction with
//! `START TRANSACTION WITH CONSISTENT SNAPSHOT` and primary-key keyset pagination
//! (never `OFFSET` deep pagination).

/// Placeholder consistent snapshot reader.
///
/// Full streaming keyset-paginated snapshot reading is scheduled for Milestone 5.
#[derive(Debug, Default, Clone, Copy)]
pub struct ConsistentSnapshotReader;
