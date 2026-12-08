//! TOML configuration file loader, v1->v2 converter, strict non-mixing guard,
//! secret resolver, and v1->v2 migration serializer (`SPEC.md` §13).

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::config::topology::{LinkConfig, collect_unused_conflict_warnings};
use crate::config::validator::{ValidationError, ValidationErrors, validate_config};
use crate::config::{
    BootstrapConfig, BootstrapStrategy, ColumnMappingConfig, ConflictConfig, DbDriver,
    LEGACY_CONFIG_VERSION, NodeConfig, PayloadConfig, PipelineConfig, ResourceProtectionConfig,
    RetryConfig, SUPPORTED_CONFIG_VERSION, SecretString, SyncConfig, SyncMode, TableConfig,
    TableConflictConfig, TypePolicyConfig,
};

/// Result of parsing and validating a configuration together with any emitted warnings
/// (such as `version = 1` deprecation or unused `[tables.<t>.conflict]` overrides).
#[derive(Debug, Clone, PartialEq)]
pub struct LoadedConfig {
    pub config: SyncConfig,
    pub warnings: Vec<String>,
}

/// Errors returned while loading, resolving, migrating, or validating a Bifrost configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// Failed to read or write a configuration file on disk.
    #[error("failed to read configuration file '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// Failed to parse TOML syntax or deserialize into a supported schema.
    #[error("failed to parse TOML configuration")]
    TomlParse { offset: Option<usize> },

    /// Input mixed `version = 1` and `version = 2` keys in the same file (`SPEC.md` §13.5).
    #[error(
        "cannot mix v1 and v2 configuration keys in version = {version} config: {}",
        conflicting_keys.join(", ")
    )]
    MixedSchemaVersions {
        version: u32,
        conflicting_keys: Vec<String>,
    },

    /// A node referenced `password_env`, but the environment variable was unset or empty.
    #[error("node '{node}' requires non-empty environment variable '{var}' for {field}")]
    MissingEnvVar {
        node: String,
        field: &'static str,
        var: String,
    },

    /// Static semantic validation failed with one or more errors.
    #[error("configuration validation failed:\n{0}")]
    Validation(#[from] ValidationErrors),

    /// Migration-specific error (e.g. migrating a `version = 2` file).
    #[error("configuration migration failed: {0}")]
    MigrationError(String),
}

/// Parses TOML text (`version = 1` or `version = 2`) into canonical v2 [`SyncConfig`]
/// without running env resolution or semantic validation.
pub fn parse_from_str(input: &str) -> Result<SyncConfig, ConfigError> {
    parse_from_str_with_warnings(input).map(|loaded| loaded.config)
}

/// Parses TOML text (`version = 1` or `version = 2`) into canonical v2 [`SyncConfig`]
/// and returns any load-time deprecation warnings without running env resolution or validation.
pub fn parse_from_str_with_warnings(input: &str) -> Result<LoadedConfig, ConfigError> {
    let value: toml::Value =
        toml::from_str(input).map_err(|error: toml::de::Error| ConfigError::TomlParse {
            offset: error.span().map(|span| span.start),
        })?;

    let root = value
        .as_table()
        .ok_or(ConfigError::TomlParse { offset: None })?;
    let version = extract_version(root)?;

    match version {
        LEGACY_CONFIG_VERSION => {
            let v2_keys = collect_v2_only_keys(root);
            if !v2_keys.is_empty() {
                return Err(ConfigError::MixedSchemaVersions {
                    version: LEGACY_CONFIG_VERSION,
                    conflicting_keys: v2_keys,
                });
            }
            let raw: RawV1Config =
                toml::from_str(input).map_err(|error: toml::de::Error| ConfigError::TomlParse {
                    offset: error.span().map(|span| span.start),
                })?;
            let mut config = convert_v1_to_v2(raw);
            let deprecation = "config version = 1 is deprecated; migrate to version = 2 using 'bifrost config migrate'".to_owned();
            tracing::warn!("{deprecation}");
            let warnings = vec![deprecation];
            config.load_warnings = warnings.clone();
            Ok(LoadedConfig { config, warnings })
        }
        SUPPORTED_CONFIG_VERSION => {
            let v1_keys = collect_v1_only_keys(root);
            if !v1_keys.is_empty() {
                return Err(ConfigError::MixedSchemaVersions {
                    version: SUPPORTED_CONFIG_VERSION,
                    conflicting_keys: v1_keys,
                });
            }
            let raw: RawV2Config =
                toml::from_str(input).map_err(|error: toml::de::Error| ConfigError::TomlParse {
                    offset: error.span().map(|span| span.start),
                })?;
            let config = convert_v2_to_canonical(raw);
            Ok(LoadedConfig {
                config,
                warnings: Vec::new(),
            })
        }
        other => Err(ConfigError::Validation(ValidationErrors::from_single(
            ValidationError::UnsupportedVersion {
                found: other,
                expected: SUPPORTED_CONFIG_VERSION,
            },
        ))),
    }
}

/// Parses TOML text, resolves any `password_env` references using the process
/// environment, and validates the resulting [`SyncConfig`].
pub fn load_from_str(input: &str) -> Result<SyncConfig, ConfigError> {
    load_from_str_with_warnings(input).map(|loaded| loaded.config)
}

/// Parses TOML text, resolves any `password_env` references using the process
/// environment, validates, and returns both the [`SyncConfig`] and any warnings.
pub fn load_from_str_with_warnings(input: &str) -> Result<LoadedConfig, ConfigError> {
    load_from_str_with_env_and_warnings(input, |key| env::var(key).ok())
}

/// Parses TOML text, resolves any `password_env` references through a custom
/// lookup function (ideal for isolated unit tests), and validates the config.
pub fn load_from_str_with_env<F>(input: &str, env_lookup: F) -> Result<SyncConfig, ConfigError>
where
    F: FnMut(&str) -> Option<String>,
{
    load_from_str_with_env_and_warnings(input, env_lookup).map(|loaded| loaded.config)
}

/// Parses TOML text, resolves `password_env` through `env_lookup`, validates,
/// and returns both [`SyncConfig`] and deprecation/unused-override warnings.
pub fn load_from_str_with_env_and_warnings<F>(
    input: &str,
    mut env_lookup: F,
) -> Result<LoadedConfig, ConfigError>
where
    F: FnMut(&str) -> Option<String>,
{
    let LoadedConfig {
        mut config,
        mut warnings,
    } = parse_from_str_with_warnings(input)?;
    resolve_env_secrets(&mut config, &mut env_lookup)?;
    validate_config(&config)?;
    for warning in collect_unused_conflict_warnings(&config) {
        tracing::warn!("{warning}");
        warnings.push(warning);
    }
    config.load_warnings = warnings.clone();
    Ok(LoadedConfig { config, warnings })
}

/// Loads, resolves env-backed secrets, and validates a TOML configuration file.
pub fn load_from_file(path: impl AsRef<Path>) -> Result<SyncConfig, ConfigError> {
    load_from_file_with_warnings(path).map(|loaded| loaded.config)
}

/// Loads, resolves env-backed secrets, validates a TOML configuration file,
/// and returns both the [`SyncConfig`] and any warnings.
pub fn load_from_file_with_warnings(path: impl AsRef<Path>) -> Result<LoadedConfig, ConfigError> {
    let path_ref = path.as_ref();
    let content = fs::read_to_string(path_ref).map_err(|source| ConfigError::Io {
        path: path_ref.to_path_buf(),
        source,
    })?;
    load_from_str_with_warnings(&content)
}

/// Parses and validates a configuration string for offline inspection (`config explain`)
/// without requiring environment password variables to be populated.
pub fn load_for_explain_from_str(input: &str) -> Result<LoadedConfig, ConfigError> {
    let LoadedConfig {
        mut config,
        mut warnings,
    } = parse_from_str_with_warnings(input)?;
    validate_config(&config)?;
    for warning in collect_unused_conflict_warnings(&config) {
        tracing::warn!("{warning}");
        warnings.push(warning);
    }
    config.load_warnings = warnings.clone();
    Ok(LoadedConfig { config, warnings })
}

/// Parses and validates a configuration file for `bifrost config explain`
/// without requiring live `password_env` secrets in the shell environment.
pub fn load_for_explain_from_file(path: impl AsRef<Path>) -> Result<LoadedConfig, ConfigError> {
    let path_ref = path.as_ref();
    let content = fs::read_to_string(path_ref).map_err(|source| ConfigError::Io {
        path: path_ref.to_path_buf(),
        source,
    })?;
    load_for_explain_from_str(&content)
}

/// Converts a `version = 1` TOML string into an equivalent `version = 2` TOML string
/// without resolving env secrets and with any inline passwords redacted as `[REDACTED]`.
pub fn migrate_v1_str_to_v2_toml(input: &str) -> Result<String, ConfigError> {
    let value: toml::Value =
        toml::from_str(input).map_err(|error: toml::de::Error| ConfigError::TomlParse {
            offset: error.span().map(|span| span.start),
        })?;
    let root = value
        .as_table()
        .ok_or(ConfigError::TomlParse { offset: None })?;
    let version = extract_version(root)?;

    match version {
        SUPPORTED_CONFIG_VERSION => {
            return Err(ConfigError::MigrationError(
                "configuration is already version = 2".to_owned(),
            ));
        }
        LEGACY_CONFIG_VERSION => {}
        other => {
            return Err(ConfigError::Validation(ValidationErrors::from_single(
                ValidationError::UnsupportedVersion {
                    found: other,
                    expected: SUPPORTED_CONFIG_VERSION,
                },
            )));
        }
    }

    let v2_keys = collect_v2_only_keys(root);
    if !v2_keys.is_empty() {
        return Err(ConfigError::MixedSchemaVersions {
            version: LEGACY_CONFIG_VERSION,
            conflicting_keys: v2_keys,
        });
    }

    let raw: RawV1Config =
        toml::from_str(input).map_err(|error: toml::de::Error| ConfigError::TomlParse {
            offset: error.span().map(|span| span.start),
        })?;
    let mut config = convert_v1_to_v2(raw);
    validate_config(&config)?;

    if !config.bootstrap.enabled
        && config.is_one_way_pipeline()
        && config.bootstrap.strategy == BootstrapStrategy::EmptyTarget
    {
        config.bootstrap.strategy = BootstrapStrategy::Skip;
    }

    let has_inline_secrets = config.nodes.values().any(|n| {
        n.password.is_some()
            || n.install_credentials
                .as_ref()
                .is_some_and(|c| c.password.is_some())
    });

    let doc = SerializableV2Config::from_sync_config(&config);
    let rendered = toml::to_string_pretty(&doc).map_err(|err| {
        ConfigError::MigrationError(format!("failed to serialize v2 TOML: {err}"))
    })?;

    let mut header = String::from("# Migrated from Bifrost config version = 1 to version = 2.\n");
    if has_inline_secrets {
        header.push_str(
            "# NOTE: Inline passwords have been redacted as \"[REDACTED]\"; prefer password_env.\n",
        );
    }
    header.push('\n');
    header.push_str(&rendered);
    Ok(header)
}

/// Converts a `version = 1` TOML file on disk into an equivalent `version = 2` TOML string.
pub fn migrate_v1_file_to_v2_toml(path: impl AsRef<Path>) -> Result<String, ConfigError> {
    let path_ref = path.as_ref();
    let content = fs::read_to_string(path_ref).map_err(|source| ConfigError::Io {
        path: path_ref.to_path_buf(),
        source,
    })?;
    migrate_v1_str_to_v2_toml(&content)
}

fn extract_version(root: &toml::map::Map<String, toml::Value>) -> Result<u32, ConfigError> {
    let Some(version_val) = root.get("version") else {
        return Err(ConfigError::TomlParse { offset: None });
    };
    let Some(raw_int) = version_val.as_integer() else {
        return Err(ConfigError::TomlParse { offset: None });
    };
    u32::try_from(raw_int).map_err(|_| ConfigError::TomlParse { offset: None })
}

fn collect_v1_only_keys(root: &toml::map::Map<String, toml::Value>) -> Vec<String> {
    let mut found = Vec::new();
    if let Some(pipeline) = root.get("pipeline").and_then(toml::Value::as_table) {
        for key in ["mode", "source", "target"] {
            if pipeline.contains_key(key) {
                found.push(format!("pipeline.{key}"));
            }
        }
    }
    if let Some(tables) = root.get("tables").and_then(toml::Value::as_table) {
        for (tbl_name, tbl_val) in tables {
            if let Some(tbl) = tbl_val.as_table() {
                for key in ["source", "target", "source_schema", "target_schema"] {
                    if tbl.contains_key(key) {
                        found.push(format!("tables.{tbl_name}.{key}"));
                    }
                }
            }
        }
    }
    found
}

fn collect_v2_only_keys(root: &toml::map::Map<String, toml::Value>) -> Vec<String> {
    let mut found = Vec::new();
    if root.contains_key("links") {
        found.push("links".to_owned());
    }
    if let Some(pipeline) = root.get("pipeline").and_then(toml::Value::as_table)
        && pipeline.contains_key("audit_node")
    {
        found.push("pipeline.audit_node".to_owned());
    }
    if let Some(nodes) = root.get("nodes").and_then(toml::Value::as_table) {
        for (node_id, node_val) in nodes {
            if let Some(node) = node_val.as_table()
                && node.contains_key("group")
            {
                found.push(format!("nodes.{node_id}.group"));
            }
        }
    }
    if let Some(tables) = root.get("tables").and_then(toml::Value::as_table) {
        for (tbl_name, tbl_val) in tables {
            if let Some(tbl) = tbl_val.as_table() {
                for key in [
                    "enabled",
                    "mysql_table",
                    "pg_table",
                    "mysql_schema",
                    "pg_schema",
                ] {
                    if tbl.contains_key(key) {
                        found.push(format!("tables.{tbl_name}.{key}"));
                    }
                }
            }
        }
    }
    found
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawV1Config {
    #[allow(dead_code)]
    version: u32,
    pipeline: RawV1PipelineConfig,
    #[serde(default)]
    bootstrap: BootstrapConfig,
    #[serde(default)]
    conflict: ConflictConfig,
    #[serde(default)]
    payload: PayloadConfig,
    nodes: IndexMap<String, NodeConfig>,
    tables: IndexMap<String, TableConfig>,
    #[serde(default)]
    type_policy: TypePolicyConfig,
    #[serde(default)]
    resources: ResourceProtectionConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawV1PipelineConfig {
    id: String,
    mode: SyncMode,
    source: String,
    target: String,
    #[serde(default = "default_batch_size")]
    batch_size: usize,
    #[serde(default = "default_poll_interval_ms")]
    poll_interval_ms: u64,
    #[serde(default = "default_retry_max_attempts")]
    retry_max_attempts: u32,
    #[serde(default = "default_retention_days")]
    retention_days: u32,
    #[serde(default = "default_lease_ttl_secs")]
    lease_ttl_secs: u64,
    #[serde(default = "default_purge_batch_size")]
    purge_batch_size: usize,
    #[serde(default)]
    retry: RetryConfig,
    #[serde(default)]
    acknowledge_shared_pk_collision_risk: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawV2Config {
    #[allow(dead_code)]
    version: u32,
    pipeline: RawV2PipelineConfig,
    #[serde(default)]
    bootstrap: BootstrapConfig,
    #[serde(default)]
    conflict: ConflictConfig,
    #[serde(default)]
    payload: PayloadConfig,
    nodes: IndexMap<String, RawV2NodeConfig>,
    #[serde(default)]
    links: IndexMap<String, LinkConfig>,
    tables: IndexMap<String, RawV2TableConfig>,
    #[serde(default)]
    type_policy: TypePolicyConfig,
    #[serde(default)]
    resources: ResourceProtectionConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawV2PipelineConfig {
    id: String,
    #[serde(default = "default_batch_size")]
    batch_size: usize,
    #[serde(default = "default_poll_interval_ms")]
    poll_interval_ms: u64,
    #[serde(default = "default_retry_max_attempts")]
    retry_max_attempts: u32,
    #[serde(default = "default_retention_days")]
    retention_days: u32,
    #[serde(default = "default_lease_ttl_secs")]
    lease_ttl_secs: u64,
    #[serde(default = "default_purge_batch_size")]
    purge_batch_size: usize,
    #[serde(default)]
    retry: RetryConfig,
    #[serde(default)]
    acknowledge_shared_pk_collision_risk: bool,
    #[serde(default)]
    audit_node: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawV2NodeConfig {
    driver: DbDriver,
    #[serde(default)]
    group: Option<String>,
    host: String,
    port: u16,
    database: String,
    username: String,
    #[serde(default)]
    password: Option<SecretString>,
    #[serde(default)]
    password_env: Option<String>,
    #[serde(default)]
    schema: Option<String>,
    #[serde(default)]
    timezone: Option<String>,
    #[serde(default)]
    charset: Option<String>,
    #[serde(default)]
    pool: crate::config::PoolConfig,
    #[serde(default)]
    tls: crate::config::TlsConfig,
    #[serde(default)]
    timeouts: crate::config::TimeoutConfig,
    #[serde(default)]
    install_credentials: Option<crate::config::InstallCredentialsConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawV2TableConfig {
    #[serde(default = "default_true")]
    enabled: bool,
    mysql_table: String,
    pg_table: String,
    #[serde(default)]
    mysql_schema: Option<String>,
    #[serde(default)]
    pg_schema: Option<String>,
    primary_key: Vec<String>,
    #[serde(default)]
    conflict_key: Option<Vec<String>>,
    #[serde(default)]
    columns: IndexMap<String, ColumnMappingConfig>,
    #[serde(default)]
    ignore_columns: Vec<String>,
    #[serde(default)]
    depends_on: Vec<String>,
    #[serde(default)]
    deferrable_fk: bool,
    #[serde(default)]
    require_explicit_columns: bool,
    #[serde(default)]
    type_policy: Option<TypePolicyConfig>,
    #[serde(default)]
    conflict: TableConflictConfig,
}

fn convert_v1_to_v2(raw: RawV1Config) -> SyncConfig {
    let src_id = raw.pipeline.source.clone();
    let tgt_id = raw.pipeline.target.clone();
    let src_driver = raw.nodes.get(&src_id).map(|n| &n.driver);
    let tgt_driver = raw.nodes.get(&tgt_id).map(|n| &n.driver);

    let is_pg_to_mysql = matches!(
        (src_driver, tgt_driver),
        (Some(DbDriver::Postgres), Some(DbDriver::Mysql55))
    );
    let is_mysql_to_pg = matches!(
        (src_driver, tgt_driver),
        (Some(DbDriver::Mysql55), Some(DbDriver::Postgres))
    );

    let (fwd_link_id, rev_link_id) = if is_mysql_to_pg {
        ("mysql_to_pg".to_owned(), "pg_to_mysql".to_owned())
    } else if is_pg_to_mysql {
        ("pg_to_mysql".to_owned(), "mysql_to_pg".to_owned())
    } else {
        ("link_forward".to_owned(), "link_reverse".to_owned())
    };

    let mut links = IndexMap::new();
    links.insert(fwd_link_id, LinkConfig::new(&src_id, &tgt_id));
    if raw.pipeline.mode == SyncMode::Bidirectional {
        links.insert(rev_link_id, LinkConfig::new(&tgt_id, &src_id));
    }

    let tables = if is_pg_to_mysql {
        raw.tables
            .into_iter()
            .map(|(name, tbl)| {
                let converted = TableConfig {
                    source_schema: tbl.target_schema,
                    source: tbl.target,
                    target_schema: tbl.source_schema,
                    target: tbl.source,
                    primary_key: tbl.primary_key,
                    conflict_key: tbl.conflict_key,
                    columns: tbl.columns,
                    ignore_columns: tbl.ignore_columns,
                    depends_on: tbl.depends_on,
                    deferrable_fk: tbl.deferrable_fk,
                    require_explicit_columns: tbl.require_explicit_columns,
                    type_policy: tbl.type_policy,
                    conflict: tbl.conflict,
                };
                (name, converted)
            })
            .collect()
    } else {
        raw.tables
    };

    let (compat_source, compat_target) = if is_pg_to_mysql {
        (tgt_id, src_id)
    } else {
        (src_id, tgt_id)
    };

    SyncConfig {
        version: SUPPORTED_CONFIG_VERSION,
        pipeline: PipelineConfig {
            id: raw.pipeline.id,
            mode: raw.pipeline.mode,
            source: compat_source,
            target: compat_target,
            batch_size: raw.pipeline.batch_size,
            poll_interval_ms: raw.pipeline.poll_interval_ms,
            retry_max_attempts: raw.pipeline.retry_max_attempts,
            retention_days: raw.pipeline.retention_days,
            lease_ttl_secs: raw.pipeline.lease_ttl_secs,
            purge_batch_size: raw.pipeline.purge_batch_size,
            retry: raw.pipeline.retry,
            acknowledge_shared_pk_collision_risk: raw.pipeline.acknowledge_shared_pk_collision_risk,
            audit_node: None,
        },
        bootstrap: raw.bootstrap,
        conflict: raw.conflict,
        payload: raw.payload,
        nodes: raw.nodes,
        links,
        tables,
        type_policy: raw.type_policy,
        resources: raw.resources,
        node_groups: IndexMap::new(),
        disabled_tables: BTreeSet::new(),
        source_version: Some(LEGACY_CONFIG_VERSION),
        load_warnings: Vec::new(),
    }
}

fn convert_v2_to_canonical(raw: RawV2Config) -> SyncConfig {
    let mut nodes = IndexMap::new();
    let mut node_groups = IndexMap::new();

    for (id, raw_node) in raw.nodes {
        if let Some(group) = raw_node.group {
            node_groups.insert(id.clone(), group);
        }
        nodes.insert(
            id,
            NodeConfig {
                driver: raw_node.driver,
                host: raw_node.host,
                port: raw_node.port,
                database: raw_node.database,
                username: raw_node.username,
                password: raw_node.password,
                password_env: raw_node.password_env,
                schema: raw_node.schema,
                timezone: raw_node.timezone,
                charset: raw_node.charset,
                pool: raw_node.pool,
                tls: raw_node.tls,
                timeouts: raw_node.timeouts,
                install_credentials: raw_node.install_credentials,
            },
        );
    }

    let mut tables = IndexMap::new();
    let mut disabled_tables = BTreeSet::new();
    for (name, raw_table) in raw.tables {
        if !raw_table.enabled {
            disabled_tables.insert(name.clone());
        }
        tables.insert(
            name,
            TableConfig {
                source_schema: raw_table.mysql_schema,
                source: raw_table.mysql_table,
                target_schema: raw_table.pg_schema,
                target: raw_table.pg_table,
                primary_key: raw_table.primary_key,
                conflict_key: raw_table.conflict_key,
                columns: raw_table.columns,
                ignore_columns: raw_table.ignore_columns,
                depends_on: raw_table.depends_on,
                deferrable_fk: raw_table.deferrable_fk,
                require_explicit_columns: raw_table.require_explicit_columns,
                type_policy: raw_table.type_policy,
                conflict: raw_table.conflict,
            },
        );
    }

    let enabled_count = raw.links.values().filter(|link| link.enabled).count();
    let compat_mode = if enabled_count >= 2 {
        SyncMode::Bidirectional
    } else {
        SyncMode::OneWay
    };
    let compat_source = nodes
        .iter()
        .find(|(_, node)| node.driver == DbDriver::Mysql55)
        .map(|(id, _)| id.clone())
        .or_else(|| {
            raw.links
                .values()
                .find(|l| l.enabled)
                .map(|l| l.source_node.clone())
        })
        .or_else(|| nodes.keys().next().cloned())
        .unwrap_or_default();
    let compat_target = nodes
        .iter()
        .find(|(_, node)| node.driver == DbDriver::Postgres)
        .map(|(id, _)| id.clone())
        .or_else(|| {
            raw.links
                .values()
                .find(|l| l.enabled)
                .map(|l| l.target_node.clone())
        })
        .unwrap_or_default();

    SyncConfig {
        version: SUPPORTED_CONFIG_VERSION,
        pipeline: PipelineConfig {
            id: raw.pipeline.id,
            mode: compat_mode,
            source: compat_source,
            target: compat_target,
            batch_size: raw.pipeline.batch_size,
            poll_interval_ms: raw.pipeline.poll_interval_ms,
            retry_max_attempts: raw.pipeline.retry_max_attempts,
            retention_days: raw.pipeline.retention_days,
            lease_ttl_secs: raw.pipeline.lease_ttl_secs,
            purge_batch_size: raw.pipeline.purge_batch_size,
            retry: raw.pipeline.retry,
            acknowledge_shared_pk_collision_risk: raw.pipeline.acknowledge_shared_pk_collision_risk,
            audit_node: raw.pipeline.audit_node,
        },
        bootstrap: raw.bootstrap,
        conflict: raw.conflict,
        payload: raw.payload,
        nodes,
        links: raw.links,
        tables,
        type_policy: raw.type_policy,
        resources: raw.resources,
        node_groups,
        disabled_tables,
        source_version: Some(SUPPORTED_CONFIG_VERSION),
        load_warnings: Vec::new(),
    }
}

#[derive(Serialize)]
struct SerializableV2Config<'a> {
    version: u32,
    pipeline: SerializableV2Pipeline<'a>,
    bootstrap: &'a BootstrapConfig,
    conflict: &'a ConflictConfig,
    payload: &'a PayloadConfig,
    resources: &'a ResourceProtectionConfig,
    type_policy: &'a TypePolicyConfig,
    nodes: IndexMap<&'a str, SerializableV2Node<'a>>,
    links: IndexMap<&'a str, SerializableV2Link<'a>>,
    tables: IndexMap<&'a str, SerializableV2Table<'a>>,
}

#[derive(Serialize)]
struct SerializableV2Pipeline<'a> {
    id: &'a str,
    batch_size: usize,
    poll_interval_ms: u64,
    retry_max_attempts: u32,
    retention_days: u32,
    lease_ttl_secs: u64,
    purge_batch_size: usize,
    acknowledge_shared_pk_collision_risk: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    audit_node: Option<&'a str>,
    retry: &'a RetryConfig,
}

#[derive(Serialize)]
struct SerializableV2Node<'a> {
    driver: &'a DbDriver,
    #[serde(skip_serializing_if = "Option::is_none")]
    group: Option<&'a str>,
    host: &'a str,
    port: u16,
    database: &'a str,
    username: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    password: &'a Option<SecretString>,
    #[serde(skip_serializing_if = "Option::is_none")]
    password_env: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    schema: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    timezone: &'a Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    charset: &'a Option<String>,
    pool: &'a crate::config::PoolConfig,
    tls: &'a crate::config::TlsConfig,
    timeouts: &'a crate::config::TimeoutConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    install_credentials: &'a Option<crate::config::InstallCredentialsConfig>,
}

#[derive(Serialize)]
struct SerializableV2Link<'a> {
    source_node: &'a str,
    target_node: &'a str,
    enabled: bool,
    include_tables: &'a [String],
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    exclude_tables: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    batch_size: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    poll_interval_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_max_attempts: Option<u32>,
}

#[derive(Serialize)]
struct SerializableV2Table<'a> {
    enabled: bool,
    mysql_table: &'a str,
    pg_table: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    mysql_schema: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pg_schema: Option<&'a str>,
    primary_key: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    conflict_key: &'a Option<Vec<String>>,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    ignore_columns: &'a [String],
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    depends_on: &'a [String],
    #[serde(skip_serializing_if = "is_false")]
    deferrable_fk: bool,
    #[serde(skip_serializing_if = "is_false")]
    require_explicit_columns: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    type_policy: &'a Option<TypePolicyConfig>,
    #[serde(skip_serializing_if = "is_default_conflict")]
    conflict: &'a TableConflictConfig,
    #[serde(skip_serializing_if = "IndexMap::is_empty")]
    columns: &'a IndexMap<String, ColumnMappingConfig>,
}

fn is_false(val: &bool) -> bool {
    !*val
}

fn is_default_conflict(cfg: &TableConflictConfig) -> bool {
    !crate::config::topology::has_table_conflict_override(cfg)
}

impl<'a> SerializableV2Config<'a> {
    fn from_sync_config(config: &'a SyncConfig) -> Self {
        let audit_node = config.audit_node_id();
        let nodes = config
            .nodes
            .iter()
            .map(|(id, node)| {
                let s = SerializableV2Node {
                    driver: &node.driver,
                    group: config.node_groups.get(id).map(String::as_str),
                    host: &node.host,
                    port: node.port,
                    database: &node.database,
                    username: &node.username,
                    password: &node.password,
                    password_env: &node.password_env,
                    schema: &node.schema,
                    timezone: &node.timezone,
                    charset: &node.charset,
                    pool: &node.pool,
                    tls: &node.tls,
                    timeouts: &node.timeouts,
                    install_credentials: &node.install_credentials,
                };
                (id.as_str(), s)
            })
            .collect();

        let links = config
            .links
            .iter()
            .map(|(id, link)| {
                let s = SerializableV2Link {
                    source_node: &link.source_node,
                    target_node: &link.target_node,
                    enabled: link.enabled,
                    include_tables: &link.include_tables,
                    exclude_tables: &link.exclude_tables,
                    batch_size: link.batch_size,
                    poll_interval_ms: link.poll_interval_ms,
                    retry_max_attempts: link.retry_max_attempts,
                };
                (id.as_str(), s)
            })
            .collect();

        let tables = config
            .tables
            .iter()
            .map(|(name, table)| {
                let s = SerializableV2Table {
                    enabled: config.is_table_enabled(name),
                    mysql_table: table.mysql_table(),
                    pg_table: table.pg_table(),
                    mysql_schema: table.mysql_schema(),
                    pg_schema: table.pg_schema(),
                    primary_key: &table.primary_key,
                    conflict_key: &table.conflict_key,
                    ignore_columns: &table.ignore_columns,
                    depends_on: &table.depends_on,
                    deferrable_fk: table.deferrable_fk,
                    require_explicit_columns: table.require_explicit_columns,
                    type_policy: &table.type_policy,
                    conflict: &table.conflict,
                    columns: &table.columns,
                };
                (name.as_str(), s)
            })
            .collect();

        Self {
            version: SUPPORTED_CONFIG_VERSION,
            pipeline: SerializableV2Pipeline {
                id: &config.pipeline.id,
                batch_size: config.pipeline.batch_size,
                poll_interval_ms: config.pipeline.poll_interval_ms,
                retry_max_attempts: config.pipeline.retry_max_attempts,
                retention_days: config.pipeline.retention_days,
                lease_ttl_secs: config.pipeline.lease_ttl_secs,
                purge_batch_size: config.pipeline.purge_batch_size,
                acknowledge_shared_pk_collision_risk: config
                    .pipeline
                    .acknowledge_shared_pk_collision_risk,
                audit_node,
                retry: &config.pipeline.retry,
            },
            bootstrap: &config.bootstrap,
            conflict: &config.conflict,
            payload: &config.payload,
            resources: &config.resources,
            type_policy: &config.type_policy,
            nodes,
            links,
            tables,
        }
    }
}

fn resolve_env_secrets<F>(config: &mut SyncConfig, env_lookup: &mut F) -> Result<(), ConfigError>
where
    F: FnMut(&str) -> Option<String>,
{
    for (node_name, node) in &mut config.nodes {
        if node.password.is_none()
            && let Some(env_var) = node.password_env.as_deref()
        {
            let trimmed = env_var.trim();
            if !trimmed.is_empty() {
                let value = env_lookup(trimmed)
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| ConfigError::MissingEnvVar {
                        node: node_name.clone(),
                        field: "password",
                        var: trimmed.to_owned(),
                    })?;
                node.password = Some(SecretString::new(value));
            }
        }

        if let Some(install_creds) = &mut node.install_credentials
            && install_creds.password.is_none()
            && let Some(env_var) = install_creds.password_env.as_deref()
        {
            let trimmed = env_var.trim();
            if !trimmed.is_empty() {
                let value = env_lookup(trimmed)
                    .filter(|v| !v.is_empty())
                    .ok_or_else(|| ConfigError::MissingEnvVar {
                        node: node_name.clone(),
                        field: "install_credentials.password",
                        var: trimmed.to_owned(),
                    })?;
                install_creds.password = Some(SecretString::new(value));
            }
        }
    }

    Ok(())
}

const fn default_true() -> bool {
    true
}

const fn default_batch_size() -> usize {
    300
}

const fn default_poll_interval_ms() -> u64 {
    500
}

const fn default_retry_max_attempts() -> u32 {
    10
}

const fn default_retention_days() -> u32 {
    7
}

const fn default_lease_ttl_secs() -> u64 {
    30
}

const fn default_purge_batch_size() -> usize {
    1000
}
