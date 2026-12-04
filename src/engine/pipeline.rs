//! Incremental sync pipeline skeleton (`SPEC.md` Sections 3–4, `PLAN.md` Milestone 6.1).
//!
//! Executes `poll_pending -> resolve_event -> transform -> apply_batch -> target commit -> source ACK`
//! while preserving recoverable state if any step fails.

/// Placeholder incremental synchronization pipeline.
///
/// Full execution loop and per-PK ordering guards are scheduled for Milestone 6.
#[derive(Debug, Default, Clone, Copy)]
pub struct SyncPipeline;
