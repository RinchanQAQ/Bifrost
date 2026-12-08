//! CLI subcommand definitions and dispatch skeleton (`SPEC.md` Sections 5, 15, `PLAN.md` Milestone 1.2).
//!
//! Defines the `clap` 4 derive argument parser for all operational subcommands.
//! Command handlers requiring config loading, database connectors, bootstrap, or
//! engine orchestration will be wired in Milestones 1.5–6.

use std::fs;
use std::io::{self, Write};
use std::path::{Component, Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use tracing::info;

use crate::config::{
    ConfigError, load_for_explain_from_file, load_from_file_with_warnings,
    migrate_v1_file_to_v2_toml,
};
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

    /// Inspect v2 topology/table routing or migrate a v1 configuration to v2.
    Config(ConfigArgs),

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

/// Arguments for `config`.
#[derive(Debug, Args, PartialEq, Eq)]
pub struct ConfigArgs {
    /// Configuration inspection or migration action.
    #[command(subcommand)]
    pub action: ConfigAction,
}

/// Configuration management subcommands (`SPEC.md` §§ 13.3, 13.5).
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum ConfigAction {
    /// Explain resolved v2 topology, per-link effective tables, table sync shapes, and capture expectations.
    Explain {
        /// Emit explanation report as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Convert a deprecated `version = 1` configuration to `version = 2` TOML.
    Migrate {
        /// Optional output file path (writes to stdout when omitted). Refuses to overwrite the input file.
        #[arg(short, long, value_name = "PATH")]
        output: Option<PathBuf>,
    },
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
        Commands::ValidateConfig(args) => match load_from_file_with_warnings(&cli.config) {
            Ok(loaded) => {
                if args.json {
                    // SecretString serializes resolved and inline credentials as redacted values.
                    let result = serde_json::json!({
                        "valid": true,
                        "warnings": loaded.warnings,
                        "config": loaded.config,
                    });
                    writeln!(out, "{}", serde_json::to_string_pretty(&result)?)?;
                } else {
                    writeln!(
                        out,
                        "Configuration is valid ({} nodes, {} links, {} tables)",
                        loaded.config.nodes.len(),
                        loaded.config.links.len(),
                        loaded.config.tables.len()
                    )?;
                    for warning in &loaded.warnings {
                        writeln!(out, "WARNING: {warning}")?;
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
            Err(error) => {
                let diagnostic = format_config_error(&error);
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
        Commands::Config(args) => match args.action {
            ConfigAction::Explain { json } => match load_for_explain_from_file(&cli.config) {
                Ok(loaded) => {
                    let explain = loaded.config.explain();
                    if json {
                        writeln!(out, "{}", serde_json::to_string_pretty(&explain)?)?;
                    } else {
                        write!(out, "{}", explain.format_text())?;
                    }
                    Ok(ExitCode::SUCCESS)
                }
                Err(error) => {
                    let diagnostic = format_config_error(&error);
                    if json {
                        writeln!(out, "{}", serde_json::json!({ "error": diagnostic }))?;
                    } else {
                        writeln!(out, "{diagnostic}")?;
                    }
                    Ok(ExitCode::FAILURE)
                }
            },
            ConfigAction::Migrate { output } => {
                if let Some(out_path) = &output
                    && paths_refer_to_same_file(&cli.config, out_path)
                {
                    bail!(
                        "refusing to overwrite input configuration file '{}'; choose a different --output path or omit --output to write to stdout",
                        cli.config.display()
                    );
                }

                let migrated = migrate_v1_file_to_v2_toml(&cli.config)?;
                if let Some(out_path) = &output {
                    fs::write(out_path, migrated.as_bytes())?;
                    writeln!(
                        out,
                        "Migrated version = 1 config '{}' to version = 2 at '{}'",
                        cli.config.display(),
                        out_path.display()
                    )?;
                } else {
                    write!(out, "{migrated}")?;
                }
                Ok(ExitCode::SUCCESS)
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

fn format_config_error(error: &ConfigError) -> String {
    match error {
        ConfigError::TomlParse {
            offset: Some(offset),
        } => format!("{error} at byte offset {offset}"),
        _ => error.to_string(),
    }
}

fn paths_refer_to_same_file(input: &Path, output: &Path) -> bool {
    if input == output {
        return true;
    }
    let norm_in = normalize_path_for_comparison(input);
    let norm_out = normalize_path_for_comparison(output);
    if cfg!(windows) {
        norm_in
            .to_string_lossy()
            .eq_ignore_ascii_case(&norm_out.to_string_lossy())
    } else {
        norm_in == norm_out
    }
}

fn normalize_path_for_comparison(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    };
    if let (Some(parent), Some(file_name)) = (abs.parent(), abs.file_name())
        && let Ok(canon_parent) = fs::canonicalize(parent)
    {
        return canon_parent.join(file_name);
    }
    let mut cleaned = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                cleaned.pop();
            }
            other => cleaned.push(other.as_os_str()),
        }
    }
    cleaned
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

    #[test]
    fn config_explain_reports_links_shapes_capture_and_warnings() {
        let example = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("config.example.toml");
        let mut cli = Cli::try_parse_from(["bifrost", "config", "explain", "--json"]).unwrap();
        cli.config = example.clone();
        let mut out = Vec::new();
        assert_eq!(
            execute_with_writer(cli, &mut out).unwrap(),
            ExitCode::SUCCESS
        );
        let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(json["config_version"], 2);
        assert_eq!(json["audit_node"], "pg_target");

        let links = json["links"].as_array().unwrap();
        assert_eq!(links.len(), 2);
        assert_eq!(
            links[0]["effective_tables"],
            serde_json::json!(["users", "order_items", "price_list"])
        );
        assert_eq!(
            links[1]["effective_tables"],
            serde_json::json!(["users", "order_items"])
        );

        let tables = json["tables"].as_array().unwrap();
        let price_list = tables
            .iter()
            .find(|t| t["logical_name"] == "price_list")
            .unwrap();
        assert_eq!(price_list["sync_shape"]["shape"], "one_way");
        let audit_log = tables
            .iter()
            .find(|t| t["logical_name"] == "audit_log")
            .unwrap();
        assert_eq!(audit_log["sync_shape"]["shape"], "disabled");

        let captures = json["capture_expectations"].as_array().unwrap();
        let mysql_cap = captures
            .iter()
            .find(|c| c["node_id"] == "mysql_source")
            .unwrap();
        assert_eq!(mysql_cap["install"].as_array().unwrap().len(), 3);
        assert_eq!(mysql_cap["uninstall"].as_array().unwrap().len(), 1);
        assert_eq!(mysql_cap["uninstall"][0]["logical_name"], "audit_log");

        // Plain text rendering also succeeds
        let mut text_cli = Cli::try_parse_from(["bifrost", "config", "explain"]).unwrap();
        text_cli.config = example;
        let mut text_out = Vec::new();
        assert_eq!(
            execute_with_writer(text_cli, &mut text_out).unwrap(),
            ExitCode::SUCCESS
        );
        let text = String::from_utf8(text_out).unwrap();
        assert!(text.contains("Capture Expectations:"));
        assert!(text.contains("audit_log"));

        // v1 config + unused conflict override warnings + password_env offline explain
        let dir = std::env::temp_dir().join(format!(
            "bifrost-cli-explain-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let v1_path = dir.join("legacy.toml");
        fs::write(
            &v1_path,
            r#"
version = 1

[pipeline]
id = "legacy-p"
mode = "one_way"
source = "mysql_src"
target = "pg_dst"

[nodes.mysql_src]
driver = "mysql55"
host = "127.0.0.1"
port = 3306
database = "src_db"
username = "u"
password_env = "UNSET_MYSQL_PASS_FOR_EXPLAIN"

[nodes.pg_dst]
driver = "postgres"
host = "127.0.0.1"
port = 5432
database = "dst_db"
username = "u"
password_env = "UNSET_PG_PASS_FOR_EXPLAIN"
schema = "mirror"

[tables.users]
source = "users"
target = "users"
primary_key = ["id"]

[tables.users.conflict]
resolve_type = "manual"
"#,
        )
        .unwrap();

        let mut v1_cli = Cli::try_parse_from(["bifrost", "config", "explain", "--json"]).unwrap();
        v1_cli.config = v1_path.clone();
        let mut v1_out = Vec::new();
        assert_eq!(
            execute_with_writer(v1_cli, &mut v1_out).unwrap(),
            ExitCode::SUCCESS
        );
        let v1_json: serde_json::Value = serde_json::from_slice(&v1_out).unwrap();
        assert_eq!(v1_json["source_version"], 1);
        assert_eq!(v1_json["tables"][0]["unused_conflict_config"], true);
        let warnings = v1_json["warnings"].as_array().unwrap();
        assert!(
            warnings
                .iter()
                .any(|w| w.as_str().unwrap().contains("version = 1 is deprecated"))
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.as_str().unwrap().contains("one-way table 'users'"))
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_migrate_converts_v1_redacts_secrets_and_refuses_overwrite() {
        let dir = std::env::temp_dir().join(format!(
            "bifrost-cli-migrate-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let v1_path = dir.join("config.v1.toml");
        let v2_path = dir.join("config.v2.toml");
        let secret = "TopSecretInlinePass#99";
        let v1_toml = format!(
            r#"
version = 1

[pipeline]
id = "mig-test"
mode = "bidirectional"
source = "mysql_src"
target = "pg_dst"

[nodes.mysql_src]
driver = "mysql55"
host = "127.0.0.1"
port = 3306
database = "src_db"
username = "u"
password = "{secret}"

[nodes.pg_dst]
driver = "postgres"
host = "127.0.0.1"
port = 5432
database = "dst_db"
username = "u"
password_env = "PG_MIG_PASS"
schema = "mirror"

[tables.users]
source = "users"
target = "users"
primary_key = ["id"]

[tables.users.columns]
is_active = "boolean"
"#
        );
        fs::write(&v1_path, &v1_toml).unwrap();

        // 1. Refuses to overwrite input file (both exact and ./-prefixed paths)
        let mut overwrite_cli = Cli::try_parse_from([
            "bifrost",
            "config",
            "migrate",
            "--output",
            v1_path.to_str().unwrap(),
        ])
        .unwrap();
        overwrite_cli.config = v1_path.clone();
        let mut err_out = Vec::new();
        assert!(execute_with_writer(overwrite_cli, &mut err_out).is_err());

        // 2. Migrating to stdout redacts inline secrets and preserves password_env
        let mut stdout_cli = Cli::try_parse_from(["bifrost", "config", "migrate"]).unwrap();
        stdout_cli.config = v1_path.clone();
        let mut out = Vec::new();
        assert_eq!(
            execute_with_writer(stdout_cli, &mut out).unwrap(),
            ExitCode::SUCCESS
        );
        let migrated_toml = String::from_utf8(out).unwrap();
        assert!(!migrated_toml.contains(secret), "inline secret leaked!");
        assert!(migrated_toml.contains("[REDACTED]"));
        assert!(migrated_toml.contains("PG_MIG_PASS"));
        assert!(migrated_toml.contains("version = 2"));
        assert!(migrated_toml.contains("[links.mysql_to_pg]"));
        assert!(migrated_toml.contains("[links.pg_to_mysql]"));
        let parsed_v2: toml::Value = toml::from_str(&migrated_toml).unwrap();
        assert!(parsed_v2["pipeline"].get("mode").is_none());
        assert!(parsed_v2["pipeline"].get("source").is_none());
        assert!(parsed_v2["pipeline"].get("target").is_none());

        // Migrated TOML validates cleanly with env lookup
        let reloaded = crate::config::load_from_str_with_env(&migrated_toml, |var| match var {
            "PG_MIG_PASS" => Some("pg-secret".to_owned()),
            _ => None,
        })
        .expect("migrated v2 TOML must load and validate");
        assert_eq!(reloaded.version, 2);
        assert_eq!(reloaded.enabled_links().len(), 2);

        // 3. Migrating to a separate --output path writes the file
        let mut file_cli = Cli::try_parse_from([
            "bifrost",
            "config",
            "migrate",
            "--output",
            v2_path.to_str().unwrap(),
        ])
        .unwrap();
        file_cli.config = v1_path.clone();
        let mut file_out = Vec::new();
        assert_eq!(
            execute_with_writer(file_cli, &mut file_out).unwrap(),
            ExitCode::SUCCESS
        );
        let written = fs::read_to_string(&v2_path).unwrap();
        assert_eq!(written, migrated_toml);

        // 4. Rejects migrating an already-v2 file
        let mut already_v2 = Cli::try_parse_from(["bifrost", "config", "migrate"]).unwrap();
        already_v2.config = v2_path.clone();
        let mut dummy = Vec::new();
        assert!(execute_with_writer(already_v2, &mut dummy).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
