//! Retry and exponential backoff policy skeleton (`SPEC.md` Section 14, `PLAN.md` Milestone 6.2).
//!
//! Implements configurable exponential backoff (`1s -> 2s -> 4s -> 8s -> 16s -> 30s`)
//! with jitter for transient errors while routing permanent errors to dead-letter or pause.

/// Placeholder retry policy descriptor.
///
/// Full jittered exponential backoff and error classification are scheduled for Milestone 6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    pub initial_delay_secs: u64,
    pub max_delay_secs: u64,
    pub max_attempts: u32,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            initial_delay_secs: 1,
            max_delay_secs: 30,
            max_attempts: 10,
        }
    }
}
