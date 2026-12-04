//! Binary entrypoint for Bifrost.
//!
//! Strictly limited to tracing initialization and delegating to `bifrost::cli::run`
//! (`SPEC.md` Section 5, `PLAN.md` Milestone 1.2).

use std::process::ExitCode;

use anyhow::Result;
use tracing_subscriber::EnvFilter;

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(true)
        .try_init();
}

fn main() -> Result<ExitCode> {
    init_tracing();
    bifrost::cli::run()
}
