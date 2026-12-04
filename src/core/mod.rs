//! Driver-independent contracts for incremental sync, schema inspection and bootstrap.

pub mod errors;
pub mod metadata;
pub mod models;
pub mod traits;

pub use crate::config::{NodeConfig, PipelineConfig, TableConfig};
