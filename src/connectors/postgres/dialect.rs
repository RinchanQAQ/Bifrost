//! PostgreSQL 18.7 SQL dialect skeleton (`SPEC.md` Sections 8.1–8.2, `PLAN.md` Milestone 3.2–3.3).
//!
//! Responsible for quoted PostgreSQL identifiers, parameterized `INSERT ... ON CONFLICT DO UPDATE`,
//! `DELETE`, and system-table DDL (`sync_applied_events`, `sync_pipeline_state`,
//! `sync_dead_letter`, `sync_bootstrap_state`).

/// Placeholder SQL dialect for PostgreSQL 18.7.
///
/// Full `DdlDialect` implementation is scheduled for Milestone 3.
#[derive(Debug, Default, Clone, Copy)]
pub struct PostgresDialect;
