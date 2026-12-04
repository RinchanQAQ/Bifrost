//! Value conversion skeleton (`SPEC.md` Section 10, `PLAN.md` Milestone 4.2).
//!
//! Converts individual column values with strict boundary checks (unsigned integers,
//! max-precision decimals, temporal timezones, binary blobs, and empty vs NULL strings).

/// Placeholder value converter.
///
/// Full boundary-checked value conversion is scheduled for Milestone 4.
#[derive(Debug, Default, Clone, Copy)]
pub struct ValueConverter;
