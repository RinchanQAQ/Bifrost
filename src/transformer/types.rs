//! SQL type conversion rule definitions skeleton (`SPEC.md` Section 10, `PLAN.md` Milestone 4.1).
//!
//! Encodes MySQL 5.5 -> PostgreSQL 18.7 type compatibility rules, including explicit
//! `TINYINT(1)` boolean configuration, `BIGINT UNSIGNED -> NUMERIC(20,0)`,
//! zero-date handling, and strict UTF-8 / charset transcoding policies.

use serde::{Deserialize, Serialize};

/// Policy for MySQL zero dates (`0000-00-00` / `0000-00-00 00:00:00`, `SPEC.md` Section 10).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZeroDatePolicy {
    /// Reject zero dates as conversion errors / dead letters (safe default).
    #[default]
    Error,
    /// Convert to `NULL` only when the target column is nullable and explicitly configured.
    NullIfNullable,
}

/// Policy for invalid UTF-8 byte sequences (`SPEC.md` Section 10).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvalidUtf8Policy {
    /// Reject invalid byte sequences rather than silently substituting characters (safe default).
    #[default]
    Error,
    /// Apply an explicitly configured sanitization strategy.
    ExplicitSanitize,
}

/// Placeholder type-conversion rule table.
///
/// Full MySQL 5.5 -> PostgreSQL 18.7 type compatibility rules are scheduled for Milestone 4.
#[derive(Debug, Default, Clone, Copy)]
pub struct TypeConversionRules;
