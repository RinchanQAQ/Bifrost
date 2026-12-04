//! Driver-independent contracts for incremental sync, schema inspection and bootstrap.

pub mod conflict;
pub mod errors;
pub mod metadata;
pub mod models;
pub mod row_payload;
pub mod traits;

pub use crate::config::{NodeConfig, PipelineConfig, TableConfig};
