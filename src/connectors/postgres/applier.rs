//! PostgreSQL 18.7 transactional target applier skeleton (`SPEC.md` Sections 3.4, 8.2–8.3, `PLAN.md` Milestone 3.3–3.5).
//!
//! Applies deduplicated change batches inside a single PostgreSQL transaction alongside
//! `sync_applied_events` idempotency markers and handles dead-letter persistence.

/// Placeholder target applier for PostgreSQL 18.7.
///
/// Full `TargetApplier` implementation is scheduled for Milestone 3.
#[derive(Debug, Default, Clone, Copy)]
pub struct PostgresTargetApplier;
