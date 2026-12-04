//! Data consistency verifier skeleton (`SPEC.md` Section 17, `PLAN.md` Milestone 7.4).
//!
//! Compares source and target tables by row count, primary-key coverage, NULL counts,
//! and canonicalized chunk hashes without relying on driver-specific string formatting.

/// Placeholder source-to-target consistency verifier.
///
/// Full row-count and canonical chunk-hash verification is scheduled for Milestones 5 and 7.
#[derive(Debug, Default, Clone, Copy)]
pub struct ConsistencyVerifier;
