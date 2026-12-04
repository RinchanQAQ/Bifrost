//! Bootstrap target loader skeleton (`SPEC.md` Sections 9.4–9.5, `PLAN.md` Milestone 5.4–5.5).
//!
//! Streams snapshot batches into PostgreSQL in foreign-key dependency order with
//! configurable batch sizes, rate limiting, and explicit crash-recovery reset guards.

/// Placeholder bootstrap target loader.
///
/// Full batched loading, FK ordering, and crash-reset protection are scheduled for Milestone 5.
#[derive(Debug, Default, Clone, Copy)]
pub struct BootstrapLoader;
