//! PostgreSQL 18.7 target connector skeleton (`SPEC.md` Section 8, `PLAN.md` Milestone 3).
//!
//! Pool management, schema validation, system tables, transactional idempotent apply,
//! and dead-letter persistence are scheduled for Milestone 3.

pub mod applier;
pub mod dialect;
pub mod metadata;

/// Skeleton entrypoint for the PostgreSQL target connector.
///
/// Full pool management and trait implementations are scheduled for Milestone 3 (`PLAN.md` Section 3.1).
#[derive(Debug, Default, Clone)]
pub struct PostgresConnector;
