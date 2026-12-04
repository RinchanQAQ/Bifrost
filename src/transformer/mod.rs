//! Type conversion and field mapping subsystem skeleton (`SPEC.md` Sections 10, 12, `PLAN.md` Milestone 4).
//!
//! Performs explicit, lossless or explicitly configured MySQL 5.5 -> PostgreSQL 18.7
//! type and value transformations without silent data loss.

pub mod mapping;
pub mod types;
pub mod values;

/// Placeholder row transformer orchestrating column mapping and value conversion.
///
/// Full implementation is scheduled for Milestone 4.
#[derive(Debug, Default, Clone, Copy)]
pub struct RowTransformer;
