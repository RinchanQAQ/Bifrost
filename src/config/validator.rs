//! Static semantic validator for [`SyncConfig`] (`PLAN.md` Milestone 1.5 & 3.6, `SPEC.md` §§ 2.3, 2.4, 12.1).
//!
//! Collects all validation issues into [`ValidationErrors`] instead of stopping
//! at the first error so operators can fix configuration issues in a single pass.

use std::collections::{HashMap, HashSet};
use std::fmt;

use thiserror::Error;

use crate::config::topology::{effective_tables_for_link, matches_table_pattern};
use crate::config::{
    BootstrapStrategy, ColumnMappingConfig, ConflictDetectType, ConflictResolveType, DbDriver,
    DecimalOverflowPolicy, NodeConfig, SUPPORTED_CONFIG_VERSION, SyncConfig, SyncMode, TableConfig,
    TlsMode, TypePolicyConfig, ZeroDatePolicy,
};

/// Upper bound for SQL identifier length matching MySQL 5.5 / PostgreSQL limits.
const MAX_SQL_IDENTIFIER_LEN: usize = 63;

/// Upper bound for UTF-8 node/group identifiers (`SPEC.md` §4.2 #3).
const MAX_NODE_ID_BYTES: usize = 128;

/// Supported MySQL source character sets for explicit transcoding (`SPEC.md` §10).
const SUPPORTED_CHARSETS: &[&str] = &[
    "utf8mb4", "utf8", "utf8mb3", "latin1", "gbk", "gb18030", "ascii", "binary", "utf16", "utf32",
];

/// Individual static validation failure.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValidationError {
    #[error("unsupported config version {found}; expected {expected}")]
    UnsupportedVersion { found: u32, expected: u32 },

    #[error("at least one node must be configured under [nodes]")]
    EmptyNodes,

    #[error("at least one table must be configured under [tables]")]
    EmptyTables,

    #[error("invalid identifier for {field}: '{value}' ({reason})")]
    InvalidIdentifier {
        field: String,
        value: String,
        reason: &'static str,
    },

    #[error("pipeline.{field} references unknown node '{node}'")]
    UnknownNodeReference { field: &'static str, node: String },

    #[error("pipeline source and target cannot reference the same node '{node}'")]
    SameSourceAndTargetNode { node: String },

    #[error("sync mode '{mode}' is not supported in V1 ({reason})")]
    UnsupportedSyncMode { mode: String, reason: &'static str },

    #[error("a V1 pipeline requires exactly 2 nodes, found {found}")]
    InvalidTopologyNodeCount { found: usize },

    #[error("V1 topology requires one 'mysql55' node and one 'postgres' node ({reason})")]
    InvalidV1NodeDrivers { reason: &'static str },

    #[error(
        "V1 requires each node group to contain exactly one node; group '{group}' is shared by '{first_node}' and '{second_node}'"
    )]
    DuplicateNodeGroup {
        group: String,
        first_node: String,
        second_node: String,
    },

    #[error("pipeline.audit_node '{node}' must use the 'postgres' driver in V1, got '{driver}'")]
    InvalidAuditNode { node: String, driver: String },

    #[error("at least one link must be configured under [links]")]
    EmptyLinks,

    #[error("V1 topology supports at most 2 directed links, found {found}")]
    TooManyLinks { found: usize },

    #[error("at least one link under [links] must have enabled = true")]
    NoEnabledLinks,

    #[error("links.{link}.{field} references unknown node '{node}'")]
    UnknownLinkNode {
        link: String,
        field: &'static str,
        node: String,
    },

    #[error("links.{link} cannot connect node '{node}' to itself")]
    SelfLoopLink { link: String, node: String },

    #[error(
        "links '{first_link}' and '{second_link}' duplicate direction '{source_node}' -> '{target_node}'"
    )]
    DuplicateLinkDirection {
        first_link: String,
        second_link: String,
        source_node: String,
        target_node: String,
    },

    #[error("links.{link}.{option} is reserved for V2 and is not supported in V1")]
    ReservedV2Option { link: String, option: &'static str },

    #[error("links.{link}.{list} entry '{pattern}' matched 0 declared [tables]")]
    UnmatchedTablePattern {
        link: String,
        list: &'static str,
        pattern: String,
    },

    #[error("enabled link '{link}' resolved to an empty effective table set")]
    EmptyLinkEffectiveTables { link: String },

    #[error(
        "enabled link '{link}' includes table '{table}' whose depends_on parent '{dependency}' is not in that link's effective table set"
    )]
    MissingFkDependencyInLink {
        link: String,
        table: String,
        dependency: String,
    },

    #[error("{field} must name a configured pipeline endpoint, got '{node}'")]
    InvalidPolicyNode { field: String, node: String },

    #[error("invalid configuration for '{field}': {reason}")]
    InvalidOption { field: String, reason: &'static str },

    #[error("node '{node}' uses unsupported driver '{driver}'")]
    UnsupportedDriver { node: String, driver: String },

    #[error(
        "V1 pipeline requires source driver 'mysql55' and target driver 'postgres', got '{source_driver}' -> '{target_driver}'"
    )]
    UnsupportedPipelineDirection {
        source_driver: String,
        target_driver: String,
    },

    #[error("node '{node}' field '{field}' is missing or empty")]
    MissingNodeField { node: String, field: &'static str },

    #[error("node '{node}' has invalid port {port}; must be in 1..=65535")]
    InvalidPort { node: String, port: u16 },

    #[error("node '{node}' TLS configuration is invalid: {reason}")]
    InvalidTlsConfig { node: String, reason: String },

    #[error("invalid numeric parameter '{field}': {reason}")]
    InvalidNumericValue { field: String, reason: String },

    #[error(
        "duplicate {side} table mapping '{qualified_table}' in tables '{first}' and '{second}'"
    )]
    DuplicateTableMapping {
        side: &'static str,
        qualified_table: String,
        first: String,
        second: String,
    },

    #[error("table '{table}' primary_key must not be empty")]
    EmptyPrimaryKey { table: String },

    #[error("table '{table}' primary_key contains duplicate column '{column}'")]
    DuplicatePrimaryKeyColumn { table: String, column: String },

    #[error("table '{table}' conflict_key must not be empty when explicitly specified")]
    EmptyConflictKey { table: String },

    #[error("table '{table}' conflict_key contains duplicate column '{column}'")]
    DuplicateConflictKeyColumn { table: String, column: String },

    #[error("table '{table}' conflict_key column '{column}' does not exist in target columns")]
    UnknownConflictKeyColumn { table: String, column: String },

    #[error("table '{table}' conflict_key must match its mapped primary key {expected:?}")]
    ConflictKeyMismatch {
        table: String,
        expected: Vec<String>,
    },

    #[error("'{field}' cannot use decimal overflow policy 'round' in V1")]
    DecimalRoundingUnsupported { field: String },

    #[error("table '{table}' ignore_columns contains duplicate column '{column}'")]
    DuplicateIgnoredColumn { table: String, column: String },

    #[error("table '{table}' cannot ignore primary key column '{column}'")]
    PrimaryKeyIgnored { table: String, column: String },

    #[error("table '{table}' column '{column}' cannot be both mapped and ignored")]
    MappedColumnIgnored { table: String, column: String },

    #[error(
        "table '{table}' maps multiple source columns ('{first}' and '{second}') to the same target column '{target}'"
    )]
    DuplicateTargetColumn {
        table: String,
        target: String,
        first: String,
        second: String,
    },

    #[error("table '{table}' depends_on references unknown table '{dependency}'")]
    UnknownTableDependency { table: String, dependency: String },

    #[error("table '{table}' depends_on contains duplicate table '{dependency}'")]
    DuplicateTableDependency { table: String, dependency: String },

    #[error(
        "table dependency cycle detected ({cycle}); set deferrable_fk = true on participating tables to allow deferred constraint checking"
    )]
    CircularTableDependency { cycle: String },

    #[error("table '{table}' column '{column}' has invalid target type '{target_type}': {reason}")]
    InvalidTargetType {
        table: String,
        column: String,
        target_type: String,
        reason: String,
    },

    #[error("table '{table}' column '{column}' has invalid source type '{source_type}': {reason}")]
    InvalidSourceType {
        table: String,
        column: String,
        source_type: String,
        reason: String,
    },

    #[error(
        "table '{table}' column '{column}' has incompatible or unsafe type mapping '{source_type}' -> '{target_type}': {reason}"
    )]
    IncompatibleTypeMapping {
        table: String,
        column: String,
        source_type: String,
        target_type: String,
        reason: &'static str,
    },

    #[error(
        "table '{table}' requires explicit column mapping for key column '{column}' under [tables.{table}.columns]"
    )]
    MissingExplicitColumnMapping { table: String, column: String },

    #[error("table '{table}' column '{column}' has invalid policy combination: {reason}")]
    InvalidColumnPolicy {
        table: String,
        column: String,
        reason: &'static str,
    },

    #[error("invalid charset '{charset}' in {field}")]
    InvalidCharset { field: String, charset: String },

    #[error("invalid timezone '{timezone}' in {field}")]
    InvalidTimezone { field: String, timezone: String },

    #[error(
        "table '{table}' column '{column}' maps to '{target_type}' without explicit timezone semantics (configure column, table, global type_policy, or source node timezone)"
    )]
    MissingTimezoneForTimestamptz {
        table: String,
        column: String,
        target_type: String,
    },
}

/// Collection of one or more [`ValidationError`]s produced by [`validate_config`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub struct ValidationErrors {
    errors: Vec<ValidationError>,
}

impl ValidationErrors {
    /// Creates a [`ValidationErrors`] container from a single error.
    pub fn from_single(error: ValidationError) -> Self {
        Self {
            errors: vec![error],
        }
    }

    /// Returns the slice of validation errors.
    pub fn errors(&self) -> &[ValidationError] {
        &self.errors
    }

    /// Consumes the container and returns the underlying vector of errors.
    pub fn into_errors(self) -> Vec<ValidationError> {
        self.errors
    }

    /// Returns the number of validation errors.
    pub fn len(&self) -> usize {
        self.errors.len()
    }

    /// Returns `true` if there are no errors.
    pub fn is_empty(&self) -> bool {
        self.errors.is_empty()
    }
}

impl fmt::Display for ValidationErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (idx, err) in self.errors.iter().enumerate() {
            if idx > 0 {
                writeln!(f)?;
            }
            write!(f, "  - {err}")?;
        }
        Ok(())
    }
}

/// Validates a [`SyncConfig`] against all `PLAN.md` Milestone 1.5 and `SPEC.md` V1 rules.
pub fn validate_config(config: &SyncConfig) -> Result<(), ValidationErrors> {
    let mut errors = Vec::new();

    if config.version != SUPPORTED_CONFIG_VERSION {
        errors.push(ValidationError::UnsupportedVersion {
            found: config.version,
            expected: SUPPORTED_CONFIG_VERSION,
        });
    }

    validate_nodes(config, &mut errors);
    validate_pipeline(config, &mut errors);
    validate_links(config, &mut errors);
    validate_bootstrap(config, &mut errors);
    validate_conflict(config, &mut errors);
    validate_payload(config, &mut errors);
    validate_resources(config, &mut errors);
    validate_type_policy("type_policy", &config.type_policy, &mut errors);
    validate_tables(config, &mut errors);
    validate_table_selection(config, &mut errors);

    if errors.is_empty() {
        Ok(())
    } else {
        Err(ValidationErrors { errors })
    }
}

fn validate_nodes(config: &SyncConfig, errors: &mut Vec<ValidationError>) {
    if config.nodes.is_empty() {
        errors.push(ValidationError::EmptyNodes);
        return;
    }

    if config.nodes.len() != 2 {
        errors.push(ValidationError::InvalidTopologyNodeCount {
            found: config.nodes.len(),
        });
    }

    for node_id in config.node_groups.keys() {
        if !config.nodes.contains_key(node_id) {
            errors.push(ValidationError::InvalidPolicyNode {
                field: format!("nodes.{node_id}.group"),
                node: node_id.clone(),
            });
        }
    }

    let mut seen_groups: HashMap<String, String> = HashMap::new();
    let mut mysql_count = 0usize;
    let mut pg_count = 0usize;
    let mut has_unsupported_driver = false;

    for (node_name, node) in &config.nodes {
        validate_node_id(&format!("nodes.{node_name}"), node_name, errors);
        if let Some(group) = config.node_groups.get(node_name) {
            validate_node_id(&format!("nodes.{node_name}.group"), group, errors);
        }
        if let Some(effective_group) = config.node_group(node_name)
            && !effective_group.is_empty()
            && let Some(first_node) =
                seen_groups.insert(effective_group.to_owned(), node_name.clone())
        {
            errors.push(ValidationError::DuplicateNodeGroup {
                group: effective_group.to_owned(),
                first_node,
                second_node: node_name.clone(),
            });
        }

        match &node.driver {
            DbDriver::Mysql55 => mysql_count += 1,
            DbDriver::Postgres => pg_count += 1,
            DbDriver::Unsupported(_) => has_unsupported_driver = true,
        }

        validate_node(node_name, node, errors);
    }

    if config.nodes.len() == 2 && !has_unsupported_driver && (mysql_count != 1 || pg_count != 1) {
        errors.push(ValidationError::InvalidV1NodeDrivers {
            reason: if mysql_count == 2 {
                "found two 'mysql55' nodes"
            } else {
                "found two 'postgres' nodes"
            },
        });
    }
}

fn validate_node(node_name: &str, node: &NodeConfig, errors: &mut Vec<ValidationError>) {
    if let DbDriver::Unsupported(driver) = &node.driver {
        errors.push(ValidationError::UnsupportedDriver {
            node: node_name.to_owned(),
            driver: driver.clone(),
        });
    }

    if node.host.trim().is_empty() {
        errors.push(ValidationError::MissingNodeField {
            node: node_name.to_owned(),
            field: "host",
        });
    }

    if node.port == 0 {
        errors.push(ValidationError::InvalidPort {
            node: node_name.to_owned(),
            port: node.port,
        });
    }

    if node.database.trim().is_empty() {
        errors.push(ValidationError::MissingNodeField {
            node: node_name.to_owned(),
            field: "database",
        });
    } else {
        validate_sql_identifier(
            &format!("nodes.{node_name}.database"),
            &node.database,
            errors,
        );
    }

    if node.username.trim().is_empty() {
        errors.push(ValidationError::MissingNodeField {
            node: node_name.to_owned(),
            field: "username",
        });
    }

    let has_password = node.password.as_ref().is_some_and(|p| !p.is_empty());
    let has_password_env = node
        .password_env
        .as_deref()
        .is_some_and(|v| !v.trim().is_empty());
    if !has_password && !has_password_env {
        errors.push(ValidationError::MissingNodeField {
            node: node_name.to_owned(),
            field: "password (or password_env)",
        });
    }

    if let Some(schema) = &node.schema {
        validate_sql_identifier(&format!("nodes.{node_name}.schema"), schema, errors);
    }

    if let Some(tz) = &node.timezone
        && !is_valid_timezone(tz)
    {
        errors.push(ValidationError::InvalidTimezone {
            field: format!("nodes.{node_name}.timezone"),
            timezone: tz.clone(),
        });
    }

    if let Some(charset) = &node.charset
        && !is_valid_source_charset(charset)
    {
        errors.push(ValidationError::InvalidCharset {
            field: format!("nodes.{node_name}.charset"),
            charset: charset.clone(),
        });
    }

    if let Some(install_creds) = &node.install_credentials {
        if install_creds.username.trim().is_empty() {
            errors.push(ValidationError::MissingNodeField {
                node: node_name.to_owned(),
                field: "install_credentials.username",
            });
        }
        let has_install_pw = install_creds
            .password
            .as_ref()
            .is_some_and(|p| !p.is_empty());
        let has_install_env = install_creds
            .password_env
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty());
        if !has_install_pw && !has_install_env {
            errors.push(ValidationError::MissingNodeField {
                node: node_name.to_owned(),
                field: "install_credentials.password (or password_env)",
            });
        }
    }

    // Pool numeric checks
    let pool = &node.pool;
    if pool.max_connections == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: format!("nodes.{node_name}.pool.max_connections"),
            reason: "must be >= 1".to_owned(),
        });
    }
    if pool.min_connections > pool.max_connections {
        errors.push(ValidationError::InvalidNumericValue {
            field: format!("nodes.{node_name}.pool.min_connections"),
            reason: format!(
                "min_connections ({}) cannot exceed max_connections ({})",
                pool.min_connections, pool.max_connections
            ),
        });
    }
    if pool.acquire_timeout_ms == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: format!("nodes.{node_name}.pool.acquire_timeout_ms"),
            reason: "must be > 0".to_owned(),
        });
    }
    if pool.idle_timeout_secs == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: format!("nodes.{node_name}.pool.idle_timeout_secs"),
            reason: "must be > 0".to_owned(),
        });
    }
    if pool.max_lifetime_secs == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: format!("nodes.{node_name}.pool.max_lifetime_secs"),
            reason: "must be > 0".to_owned(),
        });
    } else if pool.max_lifetime_secs < pool.idle_timeout_secs {
        errors.push(ValidationError::InvalidNumericValue {
            field: format!("nodes.{node_name}.pool.max_lifetime_secs"),
            reason: format!(
                "max_lifetime_secs ({}) must be >= idle_timeout_secs ({})",
                pool.max_lifetime_secs, pool.idle_timeout_secs
            ),
        });
    }

    // Timeout checks
    if node.timeouts.connect_timeout_ms == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: format!("nodes.{node_name}.timeouts.connect_timeout_ms"),
            reason: "must be > 0".to_owned(),
        });
    }
    if node.timeouts.query_timeout_ms == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: format!("nodes.{node_name}.timeouts.query_timeout_ms"),
            reason: "must be > 0".to_owned(),
        });
    }
    if node.timeouts.statement_timeout_ms == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: format!("nodes.{node_name}.timeouts.statement_timeout_ms"),
            reason: "must be > 0".to_owned(),
        });
    }

    // TLS checks
    let tls = &node.tls;
    for (field, path_opt) in [
        ("ca_cert_path", &tls.ca_cert_path),
        ("client_cert_path", &tls.client_cert_path),
        ("client_key_path", &tls.client_key_path),
    ] {
        if let Some(path) = path_opt
            && path.trim().is_empty()
        {
            errors.push(ValidationError::InvalidTlsConfig {
                node: node_name.to_owned(),
                reason: format!("{field} must not be empty"),
            });
        }
    }

    if tls.client_cert_path.is_some() != tls.client_key_path.is_some() {
        errors.push(ValidationError::InvalidTlsConfig {
            node: node_name.to_owned(),
            reason: "client_cert_path and client_key_path must both be set for mTLS".to_owned(),
        });
    }

    if matches!(tls.mode, TlsMode::VerifyCa | TlsMode::VerifyFull)
        && tls.ca_cert_path.is_none()
        && !tls.use_system_roots
    {
        errors.push(ValidationError::InvalidTlsConfig {
            node: node_name.to_owned(),
            reason: "verify_ca/verify_full requires ca_cert_path or use_system_roots = true"
                .to_owned(),
        });
    }
}

fn validate_pipeline(config: &SyncConfig, errors: &mut Vec<ValidationError>) {
    let pipeline = &config.pipeline;

    validate_pipeline_id(&pipeline.id, errors);

    match &pipeline.mode {
        SyncMode::OneWay | SyncMode::Bidirectional => {}
        SyncMode::MultiMaster => errors.push(ValidationError::UnsupportedSyncMode {
            mode: pipeline.mode.to_string(),
            reason: "multi_master replication is deferred to V2",
        }),
        SyncMode::Unsupported(other) => errors.push(ValidationError::UnsupportedSyncMode {
            mode: other.clone(),
            reason: "V1 supports 'one_way' and 'bidirectional'",
        }),
    }

    if let Some(audit_node_id) = pipeline.audit_node.as_deref() {
        match config.nodes.get(audit_node_id) {
            None => errors.push(ValidationError::InvalidPolicyNode {
                field: "pipeline.audit_node".to_owned(),
                node: audit_node_id.to_owned(),
            }),
            Some(node) if !matches!(node.driver, DbDriver::Postgres | DbDriver::Unsupported(_)) => {
                errors.push(ValidationError::InvalidAuditNode {
                    node: audit_node_id.to_owned(),
                    driver: node.driver.to_string(),
                });
            }
            Some(_) => {}
        }
    }

    if config.links.is_empty() {
        if config.nodes.get(&pipeline.source).is_none() {
            errors.push(ValidationError::UnknownNodeReference {
                field: "source",
                node: pipeline.source.clone(),
            });
        }
        if config.nodes.get(&pipeline.target).is_none() {
            errors.push(ValidationError::UnknownNodeReference {
                field: "target",
                node: pipeline.target.clone(),
            });
        }
        if !pipeline.source.is_empty() && pipeline.source == pipeline.target {
            errors.push(ValidationError::SameSourceAndTargetNode {
                node: pipeline.source.clone(),
            });
        }
    }

    if pipeline.batch_size == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: "pipeline.batch_size".to_owned(),
            reason: "must be > 0".to_owned(),
        });
    }
    if pipeline.poll_interval_ms == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: "pipeline.poll_interval_ms".to_owned(),
            reason: "must be > 0".to_owned(),
        });
    }
    if pipeline.retry_max_attempts == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: "pipeline.retry_max_attempts".to_owned(),
            reason: "must be >= 1".to_owned(),
        });
    }
    if pipeline.retention_days == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: "pipeline.retention_days".to_owned(),
            reason: "must be >= 1".to_owned(),
        });
    }
    if pipeline.lease_ttl_secs == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: "pipeline.lease_ttl_secs".to_owned(),
            reason: "must be > 0".to_owned(),
        });
    }
    if pipeline.purge_batch_size == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: "pipeline.purge_batch_size".to_owned(),
            reason: "must be > 0".to_owned(),
        });
    }

    let retry = &pipeline.retry;
    if retry.initial_delay_ms == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: "pipeline.retry.initial_delay_ms".to_owned(),
            reason: "must be > 0".to_owned(),
        });
    }
    if retry.max_delay_ms < retry.initial_delay_ms {
        errors.push(ValidationError::InvalidNumericValue {
            field: "pipeline.retry.max_delay_ms".to_owned(),
            reason: format!(
                "max_delay_ms ({}) must be >= initial_delay_ms ({})",
                retry.max_delay_ms, retry.initial_delay_ms
            ),
        });
    }
    if !retry.backoff_multiplier.is_finite() || retry.backoff_multiplier < 1.0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: "pipeline.retry.backoff_multiplier".to_owned(),
            reason: "must be a finite number >= 1.0".to_owned(),
        });
    }
    if !retry.jitter_ratio.is_finite() || !(0.0..=1.0).contains(&retry.jitter_ratio) {
        errors.push(ValidationError::InvalidNumericValue {
            field: "pipeline.retry.jitter_ratio".to_owned(),
            reason: "must be a finite number within 0.0..=1.0".to_owned(),
        });
    }
}

fn validate_links(config: &SyncConfig, errors: &mut Vec<ValidationError>) {
    if config.links.is_empty() {
        errors.push(ValidationError::EmptyLinks);
        return;
    }

    if config.links.len() > 2 {
        errors.push(ValidationError::TooManyLinks {
            found: config.links.len(),
        });
    }

    let mut seen_directions: HashMap<(&str, &str), String> = HashMap::new();
    let mut enabled_count = 0usize;

    for (link_id, link) in &config.links {
        validate_config_key("links", link_id, errors);

        for reserved in link.reserved_fields_present() {
            errors.push(ValidationError::ReservedV2Option {
                link: link_id.clone(),
                option: reserved,
            });
        }

        let src_exists = config.nodes.contains_key(&link.source_node);
        let tgt_exists = config.nodes.contains_key(&link.target_node);
        if !src_exists {
            errors.push(ValidationError::UnknownLinkNode {
                link: link_id.clone(),
                field: "source_node",
                node: link.source_node.clone(),
            });
        }
        if !tgt_exists {
            errors.push(ValidationError::UnknownLinkNode {
                link: link_id.clone(),
                field: "target_node",
                node: link.target_node.clone(),
            });
        }

        if !link.source_node.is_empty() && link.source_node == link.target_node {
            errors.push(ValidationError::SelfLoopLink {
                link: link_id.clone(),
                node: link.source_node.clone(),
            });
        } else if src_exists
            && tgt_exists
            && let Some(first_link) = seen_directions.insert(
                (link.source_node.as_str(), link.target_node.as_str()),
                link_id.clone(),
            )
        {
            errors.push(ValidationError::DuplicateLinkDirection {
                first_link,
                second_link: link_id.clone(),
                source_node: link.source_node.clone(),
                target_node: link.target_node.clone(),
            });
        }

        if link.batch_size == Some(0) {
            errors.push(ValidationError::InvalidNumericValue {
                field: format!("links.{link_id}.batch_size"),
                reason: "must be > 0".to_owned(),
            });
        }
        if link.poll_interval_ms == Some(0) {
            errors.push(ValidationError::InvalidNumericValue {
                field: format!("links.{link_id}.poll_interval_ms"),
                reason: "must be > 0".to_owned(),
            });
        }
        if link.retry_max_attempts == Some(0) {
            errors.push(ValidationError::InvalidNumericValue {
                field: format!("links.{link_id}.retry_max_attempts"),
                reason: "must be >= 1".to_owned(),
            });
        }

        if link.enabled {
            enabled_count += 1;
        }
    }

    if enabled_count == 0 {
        errors.push(ValidationError::NoEnabledLinks);
    }
}

fn validate_bootstrap(config: &SyncConfig, errors: &mut Vec<ValidationError>) {
    let bootstrap = &config.bootstrap;
    validate_policy_node(
        config,
        "bootstrap.authoritative_node",
        bootstrap.authoritative_node.as_deref(),
        errors,
    );
    let reconcile = bootstrap.strategy == BootstrapStrategy::ReconcileFromAuthoritative;
    if reconcile && bootstrap.authoritative_node.is_none() {
        errors.push(ValidationError::InvalidOption {
            field: "bootstrap.authoritative_node".into(),
            reason: "required for 'reconcile_from_authoritative'",
        });
    }
    if bootstrap.reset_on_failure && bootstrap.strategy != BootstrapStrategy::EmptyTarget {
        errors.push(ValidationError::InvalidOption {
            field: "bootstrap.reset_on_failure".into(),
            reason: "only valid with 'empty_target'",
        });
    }
    if bootstrap.reconcile_policy.is_some() != reconcile {
        errors.push(ValidationError::InvalidOption {
            field: "bootstrap.reconcile_policy".into(),
            reason: if reconcile {
                "required for 'reconcile_from_authoritative'"
            } else {
                "only valid with 'reconcile_from_authoritative'"
            },
        });
    }
    if config.is_bidirectional_pipeline()
        && !bootstrap.enabled
        && bootstrap.strategy != BootstrapStrategy::Skip
    {
        errors.push(ValidationError::InvalidOption {
            field: "bootstrap.enabled".into(),
            reason: "use strategy = 'skip' to establish or verify the shared baseline without copying rows",
        });
    }
    if config.is_one_way_pipeline()
        && let Some(auth_node) = bootstrap.authoritative_node.as_deref()
        && let Some((_, link)) = config.enabled_links().first()
        && auth_node != link.source_node
    {
        errors.push(ValidationError::InvalidOption {
            field: "bootstrap.authoritative_node".into(),
            reason: "a one-way pipeline uses its enabled link source node as authority",
        });
    }
    if bootstrap.snapshot_batch_size == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: "bootstrap.snapshot_batch_size".to_owned(),
            reason: "must be > 0".to_owned(),
        });
    }
    if bootstrap.rate_limit_rows_per_second == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: "bootstrap.rate_limit_rows_per_second".to_owned(),
            reason: "must be > 0".to_owned(),
        });
    }
    if bootstrap.max_snapshot_duration_secs == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: "bootstrap.max_snapshot_duration_secs".to_owned(),
            reason: "must be > 0".to_owned(),
        });
    }
}

fn validate_policy_node(
    config: &SyncConfig,
    field: &str,
    node: Option<&str>,
    errors: &mut Vec<ValidationError>,
) {
    if let Some(node) = node
        && (!config.nodes.contains_key(node)
            || (!config.links.is_empty()
                && !config
                    .links
                    .values()
                    .any(|link| link.source_node == node || link.target_node == node)))
    {
        errors.push(ValidationError::InvalidPolicyNode {
            field: field.into(),
            node: node.into(),
        });
    }
}

fn validate_conflict(config: &SyncConfig, errors: &mut Vec<ValidationError>) {
    let policies = std::iter::once(("conflict".into(), None)).chain(
        config
            .tables
            .iter()
            .map(|(name, table)| (format!("tables.{name}.conflict"), Some(table))),
    );
    for (prefix, table) in policies {
        let preferred_node = table.map_or(config.conflict.preferred_node.as_deref(), |table| {
            table.conflict.preferred_node.as_deref()
        });
        validate_policy_node(
            config,
            &format!("{prefix}.preferred_node"),
            preferred_node,
            errors,
        );
        let policy = config.effective_conflict_policy(table);
        if (policy.detect_type == ConflictDetectType::UseTimestamp
            || policy.resolve_type == ConflictResolveType::NewerWins)
            && policy.max_clock_skew_ms.is_none()
        {
            errors.push(ValidationError::InvalidOption {
                field: format!("{prefix}.max_clock_skew_ms"),
                reason: "required for 'use_timestamp' or 'newer_wins'",
            });
        }
    }
}

fn validate_payload(config: &SyncConfig, errors: &mut Vec<ValidationError>) {
    for (field, size) in [
        (
            "payload.max_inline_row_bytes",
            config.payload.max_inline_row_bytes,
        ),
        (
            "payload.external_read_chunk_bytes",
            config.payload.external_read_chunk_bytes,
        ),
    ] {
        if size == 0 || u32::try_from(size).is_err() {
            errors.push(ValidationError::InvalidNumericValue {
                field: field.into(),
                reason: "must be within 1..=4294967295 bytes".into(),
            });
        }
    }
}

fn validate_resources(config: &SyncConfig, errors: &mut Vec<ValidationError>) {
    let res = &config.resources;
    if res.max_outbox_backlog == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: "resources.max_outbox_backlog".to_owned(),
            reason: "must be > 0".to_owned(),
        });
    }
    if res.max_outbox_disk_usage_bytes == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: "resources.max_outbox_disk_usage_bytes".to_owned(),
            reason: "must be > 0".to_owned(),
        });
    }
    if res.query_timeout_ms == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: "resources.query_timeout_ms".to_owned(),
            reason: "must be > 0".to_owned(),
        });
    }
    if res.connection_timeout_ms == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: "resources.connection_timeout_ms".to_owned(),
            reason: "must be > 0".to_owned(),
        });
    }
    if res.statement_timeout_ms == 0 {
        errors.push(ValidationError::InvalidNumericValue {
            field: "resources.statement_timeout_ms".to_owned(),
            reason: "must be > 0".to_owned(),
        });
    }
}

fn validate_type_policy(
    prefix: &str,
    policy: &TypePolicyConfig,
    errors: &mut Vec<ValidationError>,
) {
    if policy.decimal_overflow_policy == DecimalOverflowPolicy::Round {
        errors.push(ValidationError::DecimalRoundingUnsupported {
            field: format!("{prefix}.decimal_overflow_policy"),
        });
    }
    if !is_valid_source_charset(&policy.source_charset) {
        errors.push(ValidationError::InvalidCharset {
            field: format!("{prefix}.source_charset"),
            charset: policy.source_charset.clone(),
        });
    }
    if let Some(tz) = &policy.timezone
        && !is_valid_timezone(tz)
    {
        errors.push(ValidationError::InvalidTimezone {
            field: format!("{prefix}.timezone"),
            timezone: tz.clone(),
        });
    }
}

fn validate_tables(config: &SyncConfig, errors: &mut Vec<ValidationError>) {
    if config.tables.is_empty() {
        errors.push(ValidationError::EmptyTables);
        return;
    }

    let mut seen_sources: HashMap<String, String> = HashMap::new();
    let mut seen_targets: HashMap<String, String> = HashMap::new();

    for (table_key, table) in &config.tables {
        validate_config_key("tables", table_key, errors);
        validate_table(config, table_key, table, errors);

        let src_schema = config.effective_mysql_schema(table).unwrap_or("");
        let qualified_source = format!("{src_schema}.{}", table.mysql_table());
        if let Some(first) = seen_sources.insert(qualified_source.clone(), table_key.clone()) {
            errors.push(ValidationError::DuplicateTableMapping {
                side: "source",
                qualified_table: qualified_source,
                first,
                second: table_key.clone(),
            });
        }

        let tgt_schema = config.effective_pg_schema(table);
        let qualified_target = format!("{tgt_schema}.{}", table.pg_table());
        if let Some(first) = seen_targets.insert(qualified_target.clone(), table_key.clone()) {
            errors.push(ValidationError::DuplicateTableMapping {
                side: "target",
                qualified_table: qualified_target,
                first,
                second: table_key.clone(),
            });
        }
    }

    for disabled in &config.disabled_tables {
        if !config.tables.contains_key(disabled) {
            errors.push(ValidationError::InvalidOption {
                field: format!("tables.{disabled}.enabled"),
                reason: "unknown table referenced in disabled_tables",
            });
        }
    }

    detect_dependency_cycles(config, errors);
}

fn validate_table_selection(config: &SyncConfig, errors: &mut Vec<ValidationError>) {
    if config.tables.is_empty() || config.links.is_empty() {
        return;
    }

    for (link_id, link) in &config.links {
        for pattern in &link.include_tables {
            if !config
                .tables
                .keys()
                .any(|name| matches_table_pattern(pattern, name))
            {
                errors.push(ValidationError::UnmatchedTablePattern {
                    link: link_id.clone(),
                    list: "include_tables",
                    pattern: pattern.clone(),
                });
            }
        }
        for pattern in &link.exclude_tables {
            if !config
                .tables
                .keys()
                .any(|name| matches_table_pattern(pattern, name))
            {
                errors.push(ValidationError::UnmatchedTablePattern {
                    link: link_id.clone(),
                    list: "exclude_tables",
                    pattern: pattern.clone(),
                });
            }
        }

        if !link.enabled {
            continue;
        }

        let effective = effective_tables_for_link(config, link);
        if effective.is_empty() {
            errors.push(ValidationError::EmptyLinkEffectiveTables {
                link: link_id.clone(),
            });
            continue;
        }

        let effective_set: HashSet<&str> = effective.iter().map(String::as_str).collect();
        for table_name in &effective {
            if let Some(table_cfg) = config.tables.get(table_name) {
                for dep in &table_cfg.depends_on {
                    if config.tables.contains_key(dep) && !effective_set.contains(dep.as_str()) {
                        errors.push(ValidationError::MissingFkDependencyInLink {
                            link: link_id.clone(),
                            table: table_name.clone(),
                            dependency: dep.clone(),
                        });
                    }
                }
            }
        }
    }
}

fn validate_table(
    config: &SyncConfig,
    table_key: &str,
    table: &TableConfig,
    errors: &mut Vec<ValidationError>,
) {
    if let Some(src_schema) = &table.source_schema {
        validate_sql_identifier(
            &format!("tables.{table_key}.source_schema"),
            src_schema,
            errors,
        );
    }
    validate_sql_identifier(&format!("tables.{table_key}.source"), &table.source, errors);

    if let Some(tgt_schema) = &table.target_schema {
        validate_sql_identifier(
            &format!("tables.{table_key}.target_schema"),
            tgt_schema,
            errors,
        );
    }
    validate_sql_identifier(&format!("tables.{table_key}.target"), &table.target, errors);

    if let Some(policy) = &table.type_policy {
        validate_type_policy(&format!("tables.{table_key}.type_policy"), policy, errors);
    }

    // Primary key validation: non-empty, valid identifiers, no duplicates.
    let mut pk_set = HashSet::new();
    if table.primary_key.is_empty() {
        errors.push(ValidationError::EmptyPrimaryKey {
            table: table_key.to_owned(),
        });
    } else {
        for pk_col in &table.primary_key {
            validate_sql_identifier(&format!("tables.{table_key}.primary_key"), pk_col, errors);
            if !pk_set.insert(pk_col.as_str()) {
                errors.push(ValidationError::DuplicatePrimaryKeyColumn {
                    table: table_key.to_owned(),
                    column: pk_col.clone(),
                });
            }
        }
    }

    // Ignored columns validation: valid identifiers, no duplicates, no overlap with PK or columns.
    let mut ignored_set = HashSet::new();
    for ignored in &table.ignore_columns {
        validate_sql_identifier(
            &format!("tables.{table_key}.ignore_columns"),
            ignored,
            errors,
        );
        if !ignored_set.insert(ignored.as_str()) {
            errors.push(ValidationError::DuplicateIgnoredColumn {
                table: table_key.to_owned(),
                column: ignored.clone(),
            });
        }
        if pk_set.contains(ignored.as_str()) {
            errors.push(ValidationError::PrimaryKeyIgnored {
                table: table_key.to_owned(),
                column: ignored.clone(),
            });
        }
        if table.columns.contains_key(ignored) {
            errors.push(ValidationError::MappedColumnIgnored {
                table: table_key.to_owned(),
                column: ignored.clone(),
            });
        }
    }

    // Column mappings and target column uniqueness.
    let mut target_to_source: HashMap<String, String> = HashMap::new();
    let mut known_target_columns: HashSet<String> = HashSet::new();

    for (src_col, col_cfg) in &table.columns {
        validate_sql_identifier(&format!("tables.{table_key}.columns"), src_col, errors);
        if let Some(target_name) = &col_cfg.target {
            validate_sql_identifier(
                &format!("tables.{table_key}.columns.{src_col}.target"),
                target_name,
                errors,
            );
        }

        let target_col = col_cfg.target_column_name(src_col).to_owned();
        if let Some(first_src) = target_to_source.insert(target_col.clone(), src_col.clone()) {
            errors.push(ValidationError::DuplicateTargetColumn {
                table: table_key.to_owned(),
                target: target_col.clone(),
                first: first_src,
                second: src_col.clone(),
            });
        }
        known_target_columns.insert(target_col);

        validate_column_mapping(config, table_key, table, src_col, col_cfg, errors);
    }

    // Include unrenamed primary key columns in the known target column set
    // (when a PK column is renamed via `columns`, only its target name exists on target).
    for pk_col in &table.primary_key {
        if !ignored_set.contains(pk_col.as_str()) {
            let mapped_pk_target = table
                .columns
                .get(pk_col)
                .map(|c| c.target_column_name(pk_col).to_owned())
                .unwrap_or_else(|| pk_col.clone());
            if let Some(existing_src) = target_to_source.get(&mapped_pk_target)
                && existing_src != pk_col
            {
                errors.push(ValidationError::DuplicateTargetColumn {
                    table: table_key.to_owned(),
                    target: mapped_pk_target.clone(),
                    first: existing_src.clone(),
                    second: pk_col.clone(),
                });
            }
            known_target_columns.insert(mapped_pk_target);
        }
    }

    // Target conflict key validation.
    if let Some(conflict_keys) = &table.conflict_key {
        if conflict_keys.is_empty() {
            errors.push(ValidationError::EmptyConflictKey {
                table: table_key.to_owned(),
            });
        } else {
            let mut seen_conflict = HashSet::new();
            for ck in conflict_keys {
                validate_sql_identifier(&format!("tables.{table_key}.conflict_key"), ck, errors);
                if !seen_conflict.insert(ck.as_str()) {
                    errors.push(ValidationError::DuplicateConflictKeyColumn {
                        table: table_key.to_owned(),
                        column: ck.clone(),
                    });
                }
                if !known_target_columns.contains(ck) {
                    errors.push(ValidationError::UnknownConflictKeyColumn {
                        table: table_key.to_owned(),
                        column: ck.clone(),
                    });
                }
            }
            let expected = table.mapped_primary_key();
            if seen_conflict.len() != expected.len()
                || expected
                    .iter()
                    .any(|pk| !seen_conflict.contains(pk.as_str()))
            {
                errors.push(ValidationError::ConflictKeyMismatch {
                    table: table_key.to_owned(),
                    expected,
                });
            }
        }
    }

    // Explicit column mapping completeness check when enabled.
    if table.require_explicit_columns {
        for pk_col in &table.primary_key {
            if !table.columns.contains_key(pk_col) {
                errors.push(ValidationError::MissingExplicitColumnMapping {
                    table: table_key.to_owned(),
                    column: pk_col.clone(),
                });
            }
        }
        if let Some(conflict_keys) = &table.conflict_key {
            for ck in conflict_keys {
                let backed_by_mapping = table
                    .columns
                    .iter()
                    .any(|(src, cfg)| cfg.target_column_name(src) == ck);
                if !backed_by_mapping {
                    errors.push(ValidationError::MissingExplicitColumnMapping {
                        table: table_key.to_owned(),
                        column: ck.clone(),
                    });
                }
            }
        }
    }

    // Foreign key dependency validation.
    let mut seen_deps = HashSet::new();
    for dep in &table.depends_on {
        if !config.tables.contains_key(dep) {
            errors.push(ValidationError::UnknownTableDependency {
                table: table_key.to_owned(),
                dependency: dep.clone(),
            });
        }
        if !seen_deps.insert(dep.as_str()) {
            errors.push(ValidationError::DuplicateTableDependency {
                table: table_key.to_owned(),
                dependency: dep.clone(),
            });
        }
    }
}

fn validate_column_mapping(
    config: &SyncConfig,
    table_key: &str,
    table: &TableConfig,
    src_col: &str,
    col_cfg: &ColumnMappingConfig,
    errors: &mut Vec<ValidationError>,
) {
    if col_cfg.decimal_overflow_policy == Some(DecimalOverflowPolicy::Round) {
        errors.push(ValidationError::DecimalRoundingUnsupported {
            field: format!("tables.{table_key}.columns.{src_col}.decimal_overflow_policy"),
        });
    }
    if let Some(tz) = &col_cfg.timezone
        && !is_valid_timezone(tz)
    {
        errors.push(ValidationError::InvalidTimezone {
            field: format!("tables.{table_key}.columns.{src_col}.timezone"),
            timezone: tz.clone(),
        });
    }

    let parsed_target = match parse_pg_target_type(&col_cfg.target_type) {
        Ok(pg_type) => Some(pg_type),
        Err(reason) => {
            errors.push(ValidationError::InvalidTargetType {
                table: table_key.to_owned(),
                column: src_col.to_owned(),
                target_type: col_cfg.target_type.clone(),
                reason,
            });
            None
        }
    };

    let parsed_source = match &col_cfg.source_type {
        Some(raw_src) => match parse_mysql_source_type(raw_src) {
            Ok(mysql_type) => Some(mysql_type),
            Err(reason) => {
                errors.push(ValidationError::InvalidSourceType {
                    table: table_key.to_owned(),
                    column: src_col.to_owned(),
                    source_type: raw_src.clone(),
                    reason,
                });
                None
            }
        },
        None => None,
    };

    if let Some(pg_type) = parsed_target {
        if pg_type == PgTargetKind::Timestamptz
            && config.effective_timezone(table, Some(col_cfg)).is_none()
        {
            errors.push(ValidationError::MissingTimezoneForTimestamptz {
                table: table_key.to_owned(),
                column: src_col.to_owned(),
                target_type: col_cfg.target_type.clone(),
            });
        }

        if col_cfg.zero_date_policy == Some(ZeroDatePolicy::NullIfNullable)
            && col_cfg.nullable == Some(false)
        {
            errors.push(ValidationError::InvalidColumnPolicy {
                table: table_key.to_owned(),
                column: src_col.to_owned(),
                reason: "zero_date_policy = 'null_if_nullable' cannot be used when nullable = false",
            });
        }

        if let Some(mysql_type) = parsed_source
            && let Err(reason) = check_type_compatibility(mysql_type, pg_type, col_cfg)
        {
            errors.push(ValidationError::IncompatibleTypeMapping {
                table: table_key.to_owned(),
                column: src_col.to_owned(),
                source_type: col_cfg.source_type.clone().unwrap_or_default(),
                target_type: col_cfg.target_type.clone(),
                reason,
            });
        }
    }
}

fn detect_dependency_cycles(config: &SyncConfig, errors: &mut Vec<ValidationError>) {
    // 0 = unvisited, 1 = visiting, 2 = visited
    let mut state: HashMap<&str, u8> = HashMap::new();
    let mut stack: Vec<&str> = Vec::new();
    let mut reported_cycles: HashSet<String> = HashSet::new();

    for table_key in config.tables.keys() {
        if state.get(table_key.as_str()).copied().unwrap_or(0) == 0 {
            dfs_cycle(
                config,
                table_key.as_str(),
                &mut state,
                &mut stack,
                &mut reported_cycles,
                errors,
            );
        }
    }
}

fn dfs_cycle<'a>(
    config: &'a SyncConfig,
    node: &'a str,
    state: &mut HashMap<&'a str, u8>,
    stack: &mut Vec<&'a str>,
    reported_cycles: &mut HashSet<String>,
    errors: &mut Vec<ValidationError>,
) {
    state.insert(node, 1);
    stack.push(node);

    if let Some(table) = config.tables.get(node) {
        for dep in &table.depends_on {
            if !config.tables.contains_key(dep) {
                continue;
            }
            match state.get(dep.as_str()).copied().unwrap_or(0) {
                0 => dfs_cycle(config, dep.as_str(), state, stack, reported_cycles, errors),
                1 => {
                    if let Some(pos) = stack.iter().position(|&n| n == dep.as_str()) {
                        let cycle_nodes = &stack[pos..];
                        let all_deferrable = cycle_nodes.iter().all(|&name| {
                            config
                                .tables
                                .get(name)
                                .is_some_and(|table_cfg| table_cfg.deferrable_fk)
                        });
                        if !all_deferrable {
                            let mut cycle_display: Vec<&str> = cycle_nodes.to_vec();
                            cycle_display.push(dep.as_str());
                            let cycle_str = cycle_display.join(" -> ");
                            if reported_cycles.insert(cycle_str.clone()) {
                                errors.push(ValidationError::CircularTableDependency {
                                    cycle: cycle_str,
                                });
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    stack.pop();
    state.insert(node, 2);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PgTargetKind {
    Boolean,
    SmallInt,
    Integer,
    BigInt,
    Numeric,
    Real,
    DoublePrecision,
    Date,
    Timestamp,
    Timestamptz,
    Text,
    Varchar,
    Bytea,
    Uuid,
    Json,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MysqlSourceKind {
    TinyInt1,
    TinyInt,
    SmallInt,
    MediumInt,
    Int,
    IntUnsigned,
    BigInt,
    BigIntUnsigned,
    Decimal { precision: u32, scale: u32 },
    Float,
    Double,
    Date,
    DateTime,
    Timestamp,
    Text,
    Varchar,
    Blob,
    Enum,
    Set,
}

fn parse_pg_target_type(raw: &str) -> Result<PgTargetKind, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("target_type must not be empty".to_owned());
    }

    let normalized = collapse_whitespace(&trimmed.to_ascii_lowercase());
    let (base, params) = split_type_params(&normalized)?;

    match base.as_str() {
        "boolean" | "bool" => {
            reject_params(base.as_str(), params)?;
            Ok(PgTargetKind::Boolean)
        }
        "smallint" | "int2" => {
            reject_params(base.as_str(), params)?;
            Ok(PgTargetKind::SmallInt)
        }
        "integer" | "int" | "int4" => {
            reject_params(base.as_str(), params)?;
            Ok(PgTargetKind::Integer)
        }
        "bigint" | "int8" => {
            reject_params(base.as_str(), params)?;
            Ok(PgTargetKind::BigInt)
        }
        "numeric" | "decimal" => {
            if let Some(p) = params {
                parse_numeric_params(p)?;
            }
            Ok(PgTargetKind::Numeric)
        }
        "real" | "float4" => {
            reject_params(base.as_str(), params)?;
            Ok(PgTargetKind::Real)
        }
        "double precision" | "float8" => {
            reject_params(base.as_str(), params)?;
            Ok(PgTargetKind::DoublePrecision)
        }
        "date" => {
            reject_params(base.as_str(), params)?;
            Ok(PgTargetKind::Date)
        }
        "timestamp" | "timestamp without time zone" => {
            if let Some(p) = params {
                validate_fractional_seconds(p)?;
            }
            Ok(PgTargetKind::Timestamp)
        }
        "timestamptz" | "timestamp with time zone" => {
            if let Some(p) = params {
                validate_fractional_seconds(p)?;
            }
            Ok(PgTargetKind::Timestamptz)
        }
        "text" => {
            reject_params(base.as_str(), params)?;
            Ok(PgTargetKind::Text)
        }
        "varchar" | "character varying" | "char" | "character" => {
            if let Some(p) = params {
                validate_positive_length(p)?;
            }
            Ok(PgTargetKind::Varchar)
        }
        "bytea" => {
            reject_params(base.as_str(), params)?;
            Ok(PgTargetKind::Bytea)
        }
        "uuid" => {
            reject_params(base.as_str(), params)?;
            Ok(PgTargetKind::Uuid)
        }
        "json" | "jsonb" => {
            reject_params(base.as_str(), params)?;
            Ok(PgTargetKind::Json)
        }
        _ => Err(format!("unrecognized PostgreSQL type '{trimmed}'")),
    }
}

fn parse_mysql_source_type(raw: &str) -> Result<MysqlSourceKind, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("source_type must not be empty".to_owned());
    }

    let normalized = collapse_whitespace(&trimmed.to_ascii_lowercase());
    let is_unsigned = normalized.ends_with(" unsigned");
    let without_unsigned = normalized
        .strip_suffix(" unsigned")
        .unwrap_or(&normalized)
        .trim();
    let (base, params) = split_type_params(without_unsigned)?;

    match base.as_str() {
        "tinyint" => {
            if !is_unsigned && params.is_some_and(|p| p.trim() == "1") {
                Ok(MysqlSourceKind::TinyInt1)
            } else {
                Ok(MysqlSourceKind::TinyInt)
            }
        }
        "smallint" => Ok(MysqlSourceKind::SmallInt),
        "mediumint" => Ok(MysqlSourceKind::MediumInt),
        "int" | "integer" => {
            if is_unsigned {
                Ok(MysqlSourceKind::IntUnsigned)
            } else {
                Ok(MysqlSourceKind::Int)
            }
        }
        "bigint" => {
            if is_unsigned {
                Ok(MysqlSourceKind::BigIntUnsigned)
            } else {
                Ok(MysqlSourceKind::BigInt)
            }
        }
        "decimal" | "numeric" => {
            let (precision, scale) = params.map_or(Ok((10, 0)), parse_numeric_params)?;
            if precision > 28 {
                return Err(format!(
                    "MySQL DECIMAL precision {precision} exceeds the V1 maximum of 28"
                ));
            }
            Ok(MysqlSourceKind::Decimal { precision, scale })
        }
        "float" => Ok(MysqlSourceKind::Float),
        "double" | "double precision" => Ok(MysqlSourceKind::Double),
        "date" => Ok(MysqlSourceKind::Date),
        "datetime" => Ok(MysqlSourceKind::DateTime),
        "timestamp" => Ok(MysqlSourceKind::Timestamp),
        "text" | "tinytext" | "mediumtext" | "longtext" => Ok(MysqlSourceKind::Text),
        "varchar" | "char" => {
            if let Some(p) = params {
                validate_positive_length(p)?;
            }
            Ok(MysqlSourceKind::Varchar)
        }
        "blob" | "tinyblob" | "mediumblob" | "longblob" | "binary" | "varbinary" => {
            Ok(MysqlSourceKind::Blob)
        }
        "enum" => Ok(MysqlSourceKind::Enum),
        "set" => Ok(MysqlSourceKind::Set),
        _ => Err(format!("unrecognized MySQL 5.5 source type '{trimmed}'")),
    }
}

fn check_type_compatibility(
    source: MysqlSourceKind,
    target: PgTargetKind,
    col_cfg: &ColumnMappingConfig,
) -> Result<(), &'static str> {
    match source {
        MysqlSourceKind::BigIntUnsigned => match target {
            PgTargetKind::Numeric | PgTargetKind::Text | PgTargetKind::Varchar => Ok(()),
            PgTargetKind::BigInt => {
                Err("BIGINT UNSIGNED must not map to signed PostgreSQL BIGINT; use NUMERIC(20,0)")
            }
            _ => {
                Err("BIGINT UNSIGNED must map to NUMERIC(20,0) or an explicit text representation")
            }
        },
        MysqlSourceKind::IntUnsigned => match target {
            PgTargetKind::BigInt | PgTargetKind::Numeric => Ok(()),
            PgTargetKind::SmallInt | PgTargetKind::Integer => {
                Err("INT UNSIGNED can overflow signed PostgreSQL INTEGER/SMALLINT; use BIGINT")
            }
            _ => Err("INT UNSIGNED must map to PostgreSQL BIGINT or NUMERIC"),
        },
        MysqlSourceKind::TinyInt1 => {
            if target == PgTargetKind::Boolean {
                if col_cfg.tinyint_as_bool == Some(false) {
                    return Err(
                        "target_type is 'boolean' but tinyint_as_bool is explicitly set to false",
                    );
                }
                Ok(())
            } else if matches!(
                target,
                PgTargetKind::SmallInt | PgTargetKind::Integer | PgTargetKind::BigInt
            ) {
                Ok(())
            } else {
                Err("TINYINT(1) must map to BOOLEAN or an integer type")
            }
        }
        MysqlSourceKind::TinyInt => match target {
            PgTargetKind::SmallInt
            | PgTargetKind::Integer
            | PgTargetKind::BigInt
            | PgTargetKind::Numeric => Ok(()),
            _ => Err("TINYINT must map to SMALLINT or a wider numeric type"),
        },
        MysqlSourceKind::SmallInt => match target {
            PgTargetKind::SmallInt
            | PgTargetKind::Integer
            | PgTargetKind::BigInt
            | PgTargetKind::Numeric => Ok(()),
            _ => Err("SMALLINT must map to SMALLINT or a wider numeric type"),
        },
        MysqlSourceKind::MediumInt | MysqlSourceKind::Int => match target {
            PgTargetKind::Integer | PgTargetKind::BigInt | PgTargetKind::Numeric => Ok(()),
            _ => Err("INT/MEDIUMINT must map to INTEGER or a wider numeric type"),
        },
        MysqlSourceKind::BigInt => match target {
            PgTargetKind::BigInt | PgTargetKind::Numeric => Ok(()),
            _ => Err("BIGINT must map to BIGINT or NUMERIC"),
        },
        MysqlSourceKind::Decimal { precision, scale } => {
            if target != PgTargetKind::Numeric {
                return Err("DECIMAL must map to PostgreSQL NUMERIC to preserve exact precision");
            }
            // The target was already syntax-checked by parse_pg_target_type.
            if let Ok((_, Some(params))) = split_type_params(&col_cfg.target_type)
                && let Ok((target_precision, target_scale)) = parse_numeric_params(params)
                && (target_scale < scale || target_precision - target_scale < precision - scale)
            {
                return Err("target NUMERIC precision and scale cannot hold the source DECIMAL");
            }
            Ok(())
        }
        MysqlSourceKind::Float => match target {
            PgTargetKind::Real | PgTargetKind::DoublePrecision | PgTargetKind::Numeric => Ok(()),
            _ => Err("FLOAT must map to REAL, DOUBLE PRECISION, or NUMERIC"),
        },
        MysqlSourceKind::Double => match target {
            PgTargetKind::DoublePrecision | PgTargetKind::Numeric => Ok(()),
            _ => Err("DOUBLE must map to DOUBLE PRECISION or NUMERIC"),
        },
        MysqlSourceKind::Date => match target {
            PgTargetKind::Date | PgTargetKind::Timestamp | PgTargetKind::Text => Ok(()),
            _ => Err("DATE must map to DATE"),
        },
        MysqlSourceKind::DateTime => match target {
            PgTargetKind::Timestamp | PgTargetKind::Timestamptz => Ok(()),
            _ => Err("DATETIME must map to TIMESTAMP or TIMESTAMPTZ"),
        },
        MysqlSourceKind::Timestamp => match target {
            PgTargetKind::Timestamptz | PgTargetKind::Timestamp => Ok(()),
            _ => Err("TIMESTAMP must map to TIMESTAMPTZ or TIMESTAMP"),
        },
        MysqlSourceKind::Blob => match target {
            PgTargetKind::Bytea => Ok(()),
            _ => Err("BLOB/BINARY/VARBINARY must map to PostgreSQL BYTEA"),
        },
        MysqlSourceKind::Enum | MysqlSourceKind::Set => match target {
            PgTargetKind::Varchar | PgTargetKind::Text => Ok(()),
            _ => Err("ENUM/SET must map explicitly to PostgreSQL VARCHAR or TEXT"),
        },
        MysqlSourceKind::Text | MysqlSourceKind::Varchar => match target {
            PgTargetKind::Text
            | PgTargetKind::Varchar
            | PgTargetKind::Uuid
            | PgTargetKind::Json => Ok(()),
            _ => Err("TEXT/VARCHAR must map to a character, UUID, or JSON type"),
        },
    }
}

fn split_type_params(input: &str) -> Result<(String, Option<&str>), String> {
    let input = input.trim();
    if let Some(open) = input.find('(') {
        if !input.ends_with(')') {
            return Err("unclosed type parameter parenthesis".to_owned());
        }
        let close = input.len() - 1;
        let base = input[..open].trim().to_owned();
        let params = input[open + 1..close].trim();
        if params.is_empty() {
            return Err("empty type parameter list '()'".to_owned());
        }
        Ok((base, Some(params)))
    } else if input.contains(')') {
        Err("unexpected closing parenthesis ')'".to_owned())
    } else {
        Ok((input.to_owned(), None))
    }
}

fn reject_params(base: &str, params: Option<&str>) -> Result<(), String> {
    if params.is_some() {
        Err(format!(
            "type '{base}' does not accept length/precision parameters"
        ))
    } else {
        Ok(())
    }
}

fn validate_positive_length(params: &str) -> Result<(), String> {
    let n: u32 = params
        .trim()
        .parse()
        .map_err(|_| format!("invalid length parameter '{params}'"))?;
    if n == 0 {
        return Err("length parameter must be > 0".to_owned());
    }
    Ok(())
}

fn validate_fractional_seconds(params: &str) -> Result<(), String> {
    let n: u8 = params
        .trim()
        .parse()
        .map_err(|_| format!("invalid timestamp precision '{params}'"))?;
    if n > 6 {
        return Err(format!(
            "timestamp precision {n} exceeds PostgreSQL maximum 6"
        ));
    }
    Ok(())
}

fn parse_numeric_params(params: &str) -> Result<(u32, u32), String> {
    let (precision, scale) = params.split_once(',').unwrap_or((params, "0"));
    let precision = precision
        .trim()
        .parse::<u32>()
        .map_err(|_| format!("invalid numeric precision '{precision}'"))?;
    let scale = scale
        .trim()
        .parse::<u32>()
        .map_err(|_| format!("invalid numeric scale '{scale}'"))?;
    if !(1..=1000).contains(&precision) {
        return Err(format!("numeric precision {precision} must be in 1..=1000"));
    }
    if scale > precision {
        return Err(format!(
            "numeric scale ({scale}) cannot exceed precision ({precision})"
        ));
    }
    Ok((precision, scale))
}

fn collapse_whitespace(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn validate_pipeline_id(id: &str, errors: &mut Vec<ValidationError>) {
    if id.is_empty() {
        errors.push(ValidationError::InvalidIdentifier {
            field: "pipeline.id".to_owned(),
            value: id.to_owned(),
            reason: "must not be empty",
        });
        return;
    }
    if id.len() > MAX_SQL_IDENTIFIER_LEN {
        errors.push(ValidationError::InvalidIdentifier {
            field: "pipeline.id".to_owned(),
            value: id.to_owned(),
            reason: "exceeds maximum length of 63 characters",
        });
        return;
    }
    let valid = id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !valid {
        errors.push(ValidationError::InvalidIdentifier {
            field: "pipeline.id".to_owned(),
            value: id.to_owned(),
            reason: "must contain only ASCII letters, digits, '-' or '_'",
        });
    }
}

fn validate_node_id(field: &str, value: &str, errors: &mut Vec<ValidationError>) {
    if value.is_empty() {
        errors.push(ValidationError::InvalidIdentifier {
            field: field.to_owned(),
            value: value.to_owned(),
            reason: "node ID must not be empty",
        });
        return;
    }
    if value.len() > MAX_NODE_ID_BYTES {
        errors.push(ValidationError::InvalidIdentifier {
            field: field.to_owned(),
            value: value.to_owned(),
            reason: "node ID exceeds maximum length of 128 UTF-8 bytes",
        });
        return;
    }
    if value.trim() != value || value.chars().any(char::is_control) {
        errors.push(ValidationError::InvalidIdentifier {
            field: field.to_owned(),
            value: value.to_owned(),
            reason: "node ID must not contain control characters or surrounding whitespace",
        });
    }
}

fn validate_config_key(section: &str, key: &str, errors: &mut Vec<ValidationError>) {
    if key.is_empty() {
        errors.push(ValidationError::InvalidIdentifier {
            field: section.to_owned(),
            value: key.to_owned(),
            reason: "key must not be empty",
        });
        return;
    }
    let valid = key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !valid {
        errors.push(ValidationError::InvalidIdentifier {
            field: format!("{section}.{key}"),
            value: key.to_owned(),
            reason: "key must contain only ASCII letters, digits, '-' or '_'",
        });
    }
}

fn validate_sql_identifier(field: &str, value: &str, errors: &mut Vec<ValidationError>) {
    if value.is_empty() {
        errors.push(ValidationError::InvalidIdentifier {
            field: field.to_owned(),
            value: value.to_owned(),
            reason: "SQL identifier must not be empty",
        });
        return;
    }
    if value.len() > MAX_SQL_IDENTIFIER_LEN {
        errors.push(ValidationError::InvalidIdentifier {
            field: field.to_owned(),
            value: value.to_owned(),
            reason: "SQL identifier exceeds maximum length of 63 characters",
        });
        return;
    }
    let mut bytes = value.bytes();
    let first_ok = bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
    let rest_ok = bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if !first_ok || !rest_ok {
        errors.push(ValidationError::InvalidIdentifier {
            field: field.to_owned(),
            value: value.to_owned(),
            reason: "SQL identifier must start with an ASCII letter or '_' and contain only ASCII letters, digits, or '_'",
        });
    }
}

/// Checks whether a charset name is a recognized MySQL/PostgreSQL character set.
pub fn is_valid_source_charset(charset: &str) -> bool {
    let normalized = charset.trim().to_ascii_lowercase();
    SUPPORTED_CHARSETS.contains(&normalized.as_str())
}

/// Checks whether a timezone string is either `UTC`, a fixed offset (`+HH:MM` / `-HH:MM`),
/// or a well-formed IANA timezone name (such as `Asia/Shanghai`).
pub fn is_valid_timezone(tz: &str) -> bool {
    let trimmed = tz.trim();
    if trimmed.is_empty() || trimmed != tz {
        return false;
    }
    if trimmed.eq_ignore_ascii_case("UTC") || trimmed == "Z" {
        return true;
    }

    // Fixed UTC offset: +HH:MM or -HH:MM (valid range -12:00..=+14:00)
    if let Some(rest) = trimmed
        .strip_prefix('+')
        .or_else(|| trimmed.strip_prefix('-'))
    {
        let Some((h_str, m_str)) = rest.split_once(':') else {
            return false;
        };
        if h_str.len() != 2 || m_str.len() != 2 {
            return false;
        }
        let Ok(hours) = h_str.parse::<u8>() else {
            return false;
        };
        let Ok(minutes) = m_str.parse::<u8>() else {
            return false;
        };
        if minutes > 59 {
            return false;
        }
        let is_negative = trimmed.starts_with('-');
        let max_hours = if is_negative { 12 } else { 14 };
        if hours > max_hours || (hours == max_hours && minutes > 0) {
            return false;
        }
        return true;
    }

    // IANA zone format: Area/Location (or Area/Region/Location)
    let segments: Vec<&str> = trimmed.split('/').collect();
    if segments.len() < 2 || segments.len() > 3 {
        return false;
    }
    segments.iter().all(|seg| {
        !seg.is_empty()
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'+')
    })
}
