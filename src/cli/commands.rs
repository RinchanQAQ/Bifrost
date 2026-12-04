//! CLI subcommand definitions and dispatch skeleton (`SPEC.md` Sections 5, 15, `PLAN.md` Milestone 1.2).
//!
//! Defines the `clap` 4 derive argument parser for all operational subcommands.
//! Command handlers requiring config loading, database connectors, bootstrap, or
//! engine orchestration will be wired in Milestones 1.5–6.

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use tracing::info;

use crate::config::{ConfigError, load_from_file};
use crate::observability::StatusReport;

/// Structured log output format.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum LogFormat {
    /// Human-readable text logs.
    #[default]
    Text,
    /// Structured JSON logs.
    Json,
}

/// Top-level CLI entrypoint for Bifrost.
#[derive(Debug, Parser)]
#[command(
    name = "bifrost",
    version,
    about = "Bifrost: Universal Multi-DB Sync Engine (MySQL 5.5 -> PostgreSQL 18.7)",
    propagate_version = true
)]
pub struct Cli {
    /// Path to the TOML pipeline configuration file.
    #[arg(
        short,
        long,
        global = true,
        default_value = "config.toml",
        value_name = "PATH"
    )]
    pub config: PathBuf,

    /// Tracing log level filter (e.g. error, warn, info, debug, trace).
    #[arg(long, global = true, default_value = "info", value_name = "LEVEL")]
    pub log_level: String,

    /// Log output format.
    #[arg(long, global = true, value_enum, default_value_t = LogFormat::Text)]
    pub log_format: LogFormat,

    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Commands,
}

/// Operational subcommands exposed by the Bifrost CLI.
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum Commands {
    /// Validate TOML configuration structure, node references, and table mappings.
    ValidateConfig(ValidateConfigArgs),

    /// Display current pipeline health and SPEC §15 observability metrics.
    Status(StatusArgs),

    /// Run preflight checks against source and target databases without mutating data.
    Preflight(PreflightArgs),

    /// Execute full-load consistent snapshot bootstrap and catch-up.
    Bootstrap(BootstrapArgs),

    /// Start continuous incremental Outbox synchronization.
    Run(RunArgs),

    /// Verify source and target data consistency (row counts, PK coverage, chunk hashes).
    Verify(VerifyArgs),

    /// Inspect, export, or retry dead-letter queue entries.
    Dlq(DlqArgs),

    /// Manage engine-owned MySQL 5.5 capture triggers (inspect/install/verify/uninstall).
    Trigger(TriggerArgs),
}

/// Arguments for `validate-config`.
#[derive(Debug, Args, PartialEq, Eq)]
pub struct ValidateConfigArgs {
    /// Emit validation result as JSON.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `status`.
#[derive(Debug, Args, PartialEq, Eq)]
pub struct StatusArgs {
    /// Emit status and all SPEC §15 metrics as JSON.
    #[arg(long)]
    pub json: bool,

    /// Optional pipeline identifier filter.
    #[arg(long, value_name = "PIPELINE_ID")]
    pub pipeline: Option<String>,
}

/// Arguments for `preflight`.
#[derive(Debug, Args, PartialEq, Eq)]
pub struct PreflightArgs {
    /// Emit preflight diagnostics as JSON.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `bootstrap`.
#[derive(Debug, Args, PartialEq, Eq)]
pub struct BootstrapArgs {
    /// Explicitly confirm resetting incomplete target bootstrap state (`SPEC.md` §9.4).
    #[arg(long)]
    pub reset: bool,

    /// Validate bootstrap plan without writing to target tables.
    #[arg(long)]
    pub dry_run: bool,
}

/// Arguments for `run`.
#[derive(Debug, Args, PartialEq, Eq)]
pub struct RunArgs {
    /// Execute a single poll/apply cycle and exit.
    #[arg(long)]
    pub once: bool,

    /// Optional pipeline identifier override.
    #[arg(long, value_name = "PIPELINE_ID")]
    pub pipeline: Option<String>,
}

/// Arguments for `verify`.
#[derive(Debug, Args, PartialEq, Eq)]
pub struct VerifyArgs {
    /// Specific table(s) to verify; defaults to all configured tables when omitted.
    #[arg(long = "table", value_name = "TABLE")]
    pub tables: Vec<String>,

    /// Optional row count per chunk when computing canonical chunk hashes.
    #[arg(long, value_name = "ROWS")]
    pub chunk_size: Option<usize>,

    /// Emit verification report as JSON.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `dlq`.
#[derive(Debug, Args, PartialEq, Eq)]
pub struct DlqArgs {
    /// Dead-letter queue action to execute.
    #[command(subcommand)]
    pub action: DlqAction,
}

/// Dead-letter queue management actions (`PLAN.md` Sections 3.5, 6.4).
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum DlqAction {
    /// List persisted dead-letter events.
    List {
        /// Maximum number of entries to return.
        #[arg(long, default_value_t = 50)]
        limit: usize,

        /// Emit dead-letter entries as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Display dead-letter queue summary statistics.
    Stats {
        /// Emit dead-letter statistics as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Schedule manual retry for dead-letter event(s).
    Retry {
        /// Retry a specific Outbox event ID.
        #[arg(
            long,
            value_name = "EVENT_ID",
            conflicts_with = "all",
            required_unless_present = "all"
        )]
        event_id: Option<u64>,

        /// Retry all eligible dead-letter events.
        #[arg(
            long,
            conflicts_with = "event_id",
            required_unless_present = "event_id"
        )]
        all: bool,
    },

    /// Export dead-letter events to a file for offline inspection.
    Export {
        /// Output file path.
        #[arg(short, long, value_name = "PATH")]
        output: PathBuf,

        /// Optional maximum number of entries to export.
        #[arg(long)]
        limit: Option<usize>,
    },
}

/// Arguments for `trigger`.
#[derive(Debug, Args, PartialEq, Eq)]
pub struct TriggerArgs {
    /// Trigger lifecycle action (`PLAN.md` Section 2.4).
    #[command(subcommand)]
    pub action: TriggerAction,
}

/// Engine-managed MySQL 5.5 trigger lifecycle commands (`PLAN.md` Section 2.4).
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum TriggerAction {
    /// Inspect existing triggers and detect business trigger conflicts.
    Inspect {
        #[arg(long)]
        json: bool,
    },
    /// Install engine-managed capture triggers after pre-install checks pass.
    Install,
    /// Verify installed engine triggers match expected definitions.
    Verify {
        #[arg(long)]
        json: bool,
    },
    /// Uninstall only engine-managed triggers (never drops unknown triggers).
    Uninstall,
}

/// Execute a parsed CLI command writing output to standard output.
pub fn execute(cli: Cli) -> Result<ExitCode> {
    let mut stdout = io::stdout().lock();
    execute_with_writer(cli, &mut stdout)
}

/// Execute a parsed CLI command writing output to an arbitrary writer (for testing).
pub fn execute_with_writer<W: Write>(cli: Cli, out: &mut W) -> Result<ExitCode> {
    info!(
        config = %cli.config.display(),
        log_level = %cli.log_level,
        log_format = ?cli.log_format,
        "dispatching bifrost CLI command"
    );

    match cli.command {
        Commands::Status(args) => {
            let report = StatusReport::baseline(args.pipeline);
            if args.json {
                writeln!(out, "{}", report.to_json_pretty()?)?;
            } else {
                writeln!(
                    out,
                    "overall_health={} pipeline_status={} pending_events={} applied_events_total={} dead_letter_total={}",
                    report.health.overall,
                    report.metrics.pipeline_status,
                    report.metrics.pending_events,
                    report.metrics.applied_events_total,
                    report.metrics.dead_letter_total,
                )?;
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::ValidateConfig(args) => match load_from_file(&cli.config) {
            Ok(config) => {
                if args.json {
                    // SecretString serializes resolved and inline credentials as redacted values.
                    let result = serde_json::json!({ "valid": true, "config": config });
                    writeln!(out, "{}", serde_json::to_string_pretty(&result)?)?;
                } else {
                    writeln!(
                        out,
                        "Configuration is valid ({} nodes, {} tables)",
                        config.nodes.len(),
                        config.tables.len()
                    )?;
                }
                Ok(ExitCode::SUCCESS)
            }
            Err(error) => {
                let diagnostic = match error {
                    ConfigError::TomlParse {
                        offset: Some(offset),
                    } => {
                        format!("{error} at byte offset {offset}")
                    }
                    _ => error.to_string(),
                };
                if args.json {
                    writeln!(
                        out,
                        "{}",
                        serde_json::json!({ "valid": false, "error": diagnostic })
                    )?;
                } else {
                    writeln!(out, "{diagnostic}")?;
                }
                Ok(ExitCode::FAILURE)
            }
        },
        Commands::Preflight(_) => {
            bail!(
                "command `preflight` is a Milestone 1.2 CLI skeleton; source/target preflight checks are scheduled for Milestones 2-5"
            )
        }
        Commands::Bootstrap(_) => {
            bail!(
                "command `bootstrap` is a Milestone 1.2 CLI skeleton; consistent snapshot bootstrap is scheduled for Milestone 5"
            )
        }
        Commands::Run(_) => {
            bail!(
                "command `run` is a Milestone 1.2 CLI skeleton; continuous incremental sync engine is scheduled for Milestone 6"
            )
        }
        Commands::Verify(_) => {
            bail!(
                "command `verify` is a Milestone 1.2 CLI skeleton; consistency verification is scheduled for Milestones 5 and 7"
            )
        }
        Commands::Dlq(_) => {
            bail!(
                "command `dlq` is a Milestone 1.2 CLI skeleton; dead-letter queue operations are scheduled for Milestones 3 and 6"
            )
        }
        Commands::Trigger(_) => {
            bail!(
                "command `trigger` is a Milestone 1.2 CLI skeleton; MySQL 5.5 trigger lifecycle management is scheduled for Milestone 2"
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn validate_config_executes_with_redacted_json_and_failure_exit() {
        let mut cli = Cli::try_parse_from(["bifrost", "validate-config", "--json"]).unwrap();
        let example = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("config.example.toml");
        cli.config = example.clone();
        let mut output = Vec::new();
        assert_eq!(
            execute_with_writer(cli, &mut output).unwrap(),
            ExitCode::SUCCESS
        );
        let json: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(json["valid"], true);
        assert!(json["config"]["nodes"]["mysql_source"]["password"].is_string());
        assert!(!String::from_utf8(output).unwrap().contains("CHANGE_ME"));

        let mut cli = Cli::try_parse_from(["bifrost", "validate-config", "--json"]).unwrap();
        cli.config = example.with_extension("missing");
        let mut output = Vec::new();
        assert_eq!(
            execute_with_writer(cli, &mut output).unwrap(),
            ExitCode::FAILURE
        );
        let json: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(json["valid"], false);
    }
    use crate::observability::SPEC_METRIC_NAMES;

    #[test]
    fn clap_command_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn parses_validate_config_with_custom_path_and_json() {
        let cli = Cli::try_parse_from([
            "bifrost",
            "--config",
            "custom.toml",
            "validate-config",
            "--json",
        ])
        .expect("validate-config should parse");

        assert_eq!(cli.config, PathBuf::from("custom.toml"));
        assert_eq!(
            cli.command,
            Commands::ValidateConfig(ValidateConfigArgs { json: true })
        );
    }

    #[test]
    fn parses_status_plain_and_json() {
        let plain = Cli::try_parse_from(["bifrost", "status"]).expect("status should parse");
        assert_eq!(plain.config, PathBuf::from("config.toml"));
        assert_eq!(
            plain.command,
            Commands::Status(StatusArgs {
                json: false,
                pipeline: None,
            })
        );

        let json =
            Cli::try_parse_from(["bifrost", "status", "--json", "--pipeline", "mysql-to-pg"])
                .expect("status --json should parse");
        assert_eq!(
            json.command,
            Commands::Status(StatusArgs {
                json: true,
                pipeline: Some("mysql-to-pg".to_string()),
            })
        );
    }

    #[test]
    fn status_json_execution_emits_all_15_spec_metrics() {
        let cli = Cli::try_parse_from(["bifrost", "status", "--json", "--pipeline", "p1"])
            .expect("status --json should parse");
        let mut buf = Vec::new();
        assert_eq!(
            execute_with_writer(cli, &mut buf).expect("status --json should succeed"),
            ExitCode::SUCCESS
        );

        let output = String::from_utf8(buf).expect("status output must be valid UTF-8");
        let value: serde_json::Value =
            serde_json::from_str(&output).expect("status --json output must be valid JSON");

        assert_eq!(value["health"]["pipeline_id"], "p1");
        let metrics = value["metrics"]
            .as_object()
            .expect("metrics field must be a JSON object");
        for name in SPEC_METRIC_NAMES {
            assert!(
                metrics.contains_key(name),
                "status --json missing SPEC §15 metric: {name}"
            );
        }
    }

    #[test]
    fn parses_preflight_bootstrap_run_and_verify() {
        let preflight = Cli::try_parse_from(["bifrost", "preflight", "--json"])
            .expect("preflight should parse");
        assert_eq!(
            preflight.command,
            Commands::Preflight(PreflightArgs { json: true })
        );

        let bootstrap = Cli::try_parse_from(["bifrost", "bootstrap", "--reset", "--dry-run"])
            .expect("bootstrap should parse");
        assert_eq!(
            bootstrap.command,
            Commands::Bootstrap(BootstrapArgs {
                reset: true,
                dry_run: true,
            })
        );

        let run = Cli::try_parse_from(["bifrost", "run", "--once", "--pipeline", "main"])
            .expect("run should parse");
        assert_eq!(
            run.command,
            Commands::Run(RunArgs {
                once: true,
                pipeline: Some("main".to_string()),
            })
        );

        let verify = Cli::try_parse_from([
            "bifrost",
            "verify",
            "--table",
            "users",
            "--table",
            "orders",
            "--chunk-size",
            "1000",
            "--json",
        ])
        .expect("verify should parse");
        assert_eq!(
            verify.command,
            Commands::Verify(VerifyArgs {
                tables: vec!["users".to_string(), "orders".to_string()],
                chunk_size: Some(1000),
                json: true,
            })
        );
    }

    #[test]
    fn parses_dlq_subcommands_and_enforces_retry_exclusivity() {
        let list = Cli::try_parse_from(["bifrost", "dlq", "list", "--limit", "25", "--json"])
            .expect("dlq list should parse");
        assert_eq!(
            list.command,
            Commands::Dlq(DlqArgs {
                action: DlqAction::List {
                    limit: 25,
                    json: true,
                },
            })
        );

        let stats = Cli::try_parse_from(["bifrost", "dlq", "stats", "--json"])
            .expect("dlq stats should parse");
        assert_eq!(
            stats.command,
            Commands::Dlq(DlqArgs {
                action: DlqAction::Stats { json: true },
            })
        );

        let retry_one = Cli::try_parse_from(["bifrost", "dlq", "retry", "--event-id", "100"])
            .expect("dlq retry --event-id should parse");
        assert_eq!(
            retry_one.command,
            Commands::Dlq(DlqArgs {
                action: DlqAction::Retry {
                    event_id: Some(100),
                    all: false,
                },
            })
        );

        let retry_all = Cli::try_parse_from(["bifrost", "dlq", "retry", "--all"])
            .expect("dlq retry --all should parse");
        assert_eq!(
            retry_all.command,
            Commands::Dlq(DlqArgs {
                action: DlqAction::Retry {
                    event_id: None,
                    all: true,
                },
            })
        );

        assert!(
            Cli::try_parse_from(["bifrost", "dlq", "retry", "--event-id", "1", "--all"]).is_err(),
            "dlq retry must reject simultaneous --event-id and --all"
        );
        assert!(
            Cli::try_parse_from(["bifrost", "dlq", "retry"]).is_err(),
            "dlq retry must require either --event-id or --all"
        );

        let export = Cli::try_parse_from([
            "bifrost", "dlq", "export", "--output", "dlq.json", "--limit", "200",
        ])
        .expect("dlq export should parse");
        assert_eq!(
            export.command,
            Commands::Dlq(DlqArgs {
                action: DlqAction::Export {
                    output: PathBuf::from("dlq.json"),
                    limit: Some(200),
                },
            })
        );
    }

    #[test]
    fn parses_trigger_subcommands_and_global_log_flags() {
        let cli = Cli::try_parse_from([
            "bifrost",
            "--log-level",
            "debug",
            "--log-format",
            "json",
            "trigger",
            "inspect",
            "--json",
        ])
        .expect("trigger inspect should parse");

        assert_eq!(cli.log_level, "debug");
        assert_eq!(cli.log_format, LogFormat::Json);
        assert_eq!(
            cli.command,
            Commands::Trigger(TriggerArgs {
                action: TriggerAction::Inspect { json: true },
            })
        );
    }
}
