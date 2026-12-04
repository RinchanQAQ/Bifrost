//! Command-line interface subsystem (`SPEC.md` Section 5, `PLAN.md` Milestone 1.2).

use anyhow::Result;
use clap::Parser;

pub mod commands;

pub use commands::{Cli, Commands, LogFormat, execute, execute_with_writer};

/// Parse command-line arguments and dispatch the requested subcommand.
pub fn run() -> Result<()> {
    let cli = Cli::parse();
    commands::execute(cli)
}
