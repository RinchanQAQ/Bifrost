//! MySQL 5.5 metadata inspector skeleton (`SPEC.md` Sections 7.3–7.4, `PLAN.md` Milestone 2.1).
//!
//! Responsible for inspecting server version, account privileges, InnoDB storage engine,
//! primary keys, foreign key cascade rules, and existing triggers before installation.

/// Placeholder schema and privilege inspector for MySQL 5.5.
///
/// Full `SchemaInspector` implementation is scheduled for Milestone 2.
#[derive(Debug, Default, Clone, Copy)]
pub struct MySql55MetadataInspector;
