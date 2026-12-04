//! Bifrost: Universal Multi-DB Sync Engine (MySQL 5.5 -> PostgreSQL 18.7).
//!
//! Module layout follows `SPEC.md` Section 5.
//! Note: `core` and `config` modules are developed in parallel Milestone 1.3-1.5 workstreams.

pub mod bootstrap;
pub mod cli;
pub mod connectors;
pub mod engine;
pub mod observability;
pub mod poc;
pub mod transformer;
