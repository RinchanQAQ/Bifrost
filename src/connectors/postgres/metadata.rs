//! PostgreSQL 18.7 metadata inspector skeleton (`SPEC.md` Sections 8.1, 12, `PLAN.md` Milestone 3.1).
//!
//! Inspects target schemas, tables, columns, primary keys, unique constraints,
//! foreign keys, and required write permissions before sync starts.

/// Placeholder schema and constraint inspector for PostgreSQL 18.7.
///
/// Full `SchemaInspector` implementation is scheduled for Milestone 3.
#[derive(Debug, Default, Clone, Copy)]
pub struct PostgresMetadataInspector;
