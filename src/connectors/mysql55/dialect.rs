//! MySQL 5.5 SQL dialect skeleton (`SPEC.md` Section 7.1, `PLAN.md` Milestone 2.2–2.3).
//!
//! Responsible for safe identifier quoting, `sync_outbox` DDL generation (InnoDB,
//! without MySQL 5.5-incompatible JSON types), and Trigger SQL templates.

/// Placeholder SQL dialect for MySQL 5.5.
///
/// Full `DdlDialect` implementation is scheduled for Milestone 2.
#[derive(Debug, Default, Clone, Copy)]
pub struct MySql55Dialect;
