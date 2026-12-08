//! Configuration data model, TOML loader, topology projection, and static validator for Bifrost.
//!
//! Aligns with `SPEC.md` §§ 2.3, 2.4, 4.2, 9.5, 10, 12, 13, 16, and 20:
//! - Canonical `version = 2` topology (`[nodes.<id>].group`, `[links.<id>]`,
//!   `[tables.<t>].enabled`/`mysql_table`/`pg_table`, `[pipeline].audit_node`)
//!   plus strict non-mixing `version = 1` compatibility conversion (`SPEC.md` §13.5).
//! - Secret redaction via [`SecretString`] and custom [`fmt::Debug`] implementations
//!   so database passwords never appear in logs, `Debug` output, or serialized views.
//! - Exhaustive static validation covering V1 topology limits, wildcard table
//!   selection, per-link FK closure, and type mappings.

pub mod loader;
pub mod topology;
pub mod validator;

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use indexmap::IndexMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::core::errors::{SyncError, SyncResult};
use crate::core::metadata::{MysqlPacketLimits, MysqlPayloadBudget, PrimaryKeyGeneration};
pub use crate::core::models::{ConflictDetectType, ConflictResolveType};
use crate::core::models::{ConflictPolicy, NodePriority};

pub use loader::{
    ConfigError, LoadedConfig, load_for_explain_from_file, load_for_explain_from_str,
    load_from_file, load_from_file_with_warnings, load_from_str, load_from_str_with_env,
    load_from_str_with_env_and_warnings, load_from_str_with_warnings, migrate_v1_file_to_v2_toml,
    migrate_v1_str_to_v2_toml, parse_from_str, parse_from_str_with_warnings,
};
pub use topology::{
    CaptureTableExpectation, ConfigExplain, LinkConfig, LinkExplain, NodeCaptureExpectation,
    NodeExplain, TableExplain, TableSyncShape, UnselectedCaptureTable, matches_table_pattern,
};
pub use validator::{ValidationError, ValidationErrors, validate_config};

/// Supported canonical configuration schema version (`SPEC.md` §13).
pub const SUPPORTED_CONFIG_VERSION: u32 = 2;

/// Legacy configuration schema version converted to v2 on load (`SPEC.md` §13.5).
pub const LEGACY_CONFIG_VERSION: u32 = 1;

/// Placeholder rendered whenever a [`SecretString`] is formatted or serialized.
pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";

/// Wrapper around sensitive strings (such as database passwords) that prevents
/// accidental leakage through `Debug`, `Display`, or `Serialize`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SecretString(String);

impl SecretString {
    /// Creates a new secret wrapper from the given string value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Explicitly accesses the underlying plaintext secret.
    ///
    /// Callers must never pass the returned slice to logging or error formatting.
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    /// Returns `true` if the underlying secret string is empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "\"{REDACTED_PLACEHOLDER}\"")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_PLACEHOLDER)
    }
}

impl Serialize for SecretString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(REDACTED_PLACEHOLDER)
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self(raw))
    }
}

/// Top-level Bifrost synchronization configuration (`SPEC.md` §13).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncConfig {
    /// Canonical configuration schema version (`version = 2`; v1 is converted on load).
    pub version: u32,
    /// Pipeline execution, scheduling, and retry settings.
    pub pipeline: PipelineConfig,
    /// Full initial snapshot bootstrap settings.
    #[serde(default)]
    pub bootstrap: BootstrapConfig,
    /// Conflict defaults shared by both directions.
    #[serde(default)]
    pub conflict: ConflictConfig,
    /// Binary row payload and external read budgets.
    #[serde(default)]
    pub payload: PayloadConfig,
    /// Named database endpoints keyed by stable node ID.
    pub nodes: IndexMap<String, NodeConfig>,
    /// Directed synchronization links keyed by link ID (`SPEC.md` §2.3, §13.1).
    #[serde(default)]
    pub links: IndexMap<String, LinkConfig>,
    /// Synchronized table definitions keyed by logical table identifier.
    pub tables: IndexMap<String, TableConfig>,
    /// Global type conversion and data hygiene policies (`SPEC.md` §10).
    #[serde(default)]
    pub type_policy: TypePolicyConfig,
    /// Global resource protection thresholds and timeouts (`SPEC.md` §9.5).
    #[serde(default)]
    pub resources: ResourceProtectionConfig,
    /// Optional explicit `[nodes.<id>].group` overrides keyed by node ID.
    #[serde(default)]
    pub node_groups: IndexMap<String, String>,
    /// Logical tables explicitly disabled via `[tables.<t>].enabled = false`.
    #[serde(default)]
    pub disabled_tables: BTreeSet<String>,
    /// Original schema version before v1->v2 conversion (`None` defaults to `self.version`).
    #[serde(skip)]
    pub(crate) source_version: Option<u32>,
    /// Deprecation and unused-override warnings collected during loading.
    #[serde(skip)]
    pub(crate) load_warnings: Vec<String>,
}

impl SyncConfig {
    /// Loads, resolves env-backed secrets, and validates a configuration file.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        loader::load_from_file(path)
    }

    /// Parses, resolves env-backed secrets, and validates a TOML configuration string.
    pub fn load_from_str(input: &str) -> Result<Self, ConfigError> {
        loader::load_from_str(input)
    }

    /// Runs all static validation checks against this configuration.
    pub fn validate(&self) -> Result<(), ValidationErrors> {
        validator::validate_config(self)
    }

    /// Returns the original schema version declared in the input (`1` or `2`).
    pub fn loaded_version(&self) -> u32 {
        self.source_version.unwrap_or(self.version)
    }

    /// Returns any deprecation or unused-override warnings recorded during loading.
    pub fn warnings(&self) -> &[String] {
        &self.load_warnings
    }

    /// Returns all enabled directed links in declaration order.
    pub fn enabled_links(&self) -> Vec<(&str, &LinkConfig)> {
        self.links
            .iter()
            .filter(|(_, link)| link.enabled)
            .map(|(id, link)| (id.as_str(), link))
            .collect()
    }

    /// Returns `true` if more than one directed link is enabled (bidirectional in V1).
    pub fn is_bidirectional_pipeline(&self) -> bool {
        if self.links.is_empty() {
            self.pipeline.mode == SyncMode::Bidirectional
        } else {
            self.enabled_links().len() >= 2
        }
    }

    /// Returns `true` if exactly one directed link is enabled.
    pub fn is_one_way_pipeline(&self) -> bool {
        if self.links.is_empty() {
            self.pipeline.mode == SyncMode::OneWay
        } else {
            self.enabled_links().len() == 1
        }
    }

    /// Returns the effective group ID for `node_id` (`[nodes.<id>].group`, defaulting to `node_id`).
    pub fn node_group<'a>(&'a self, node_id: &'a str) -> Option<&'a str> {
        if !self.nodes.contains_key(node_id) {
            return None;
        }
        Some(
            self.node_groups
                .get(node_id)
                .map(String::as_str)
                .unwrap_or(node_id),
        )
    }

    /// Returns `true` if `logical_name` is declared and not disabled (`enabled != false`).
    pub fn is_table_enabled(&self, logical_name: &str) -> bool {
        self.tables.contains_key(logical_name) && !self.disabled_tables.contains(logical_name)
    }

    /// Returns the MySQL 5.5 node ID and config if present.
    pub fn mysql_node(&self) -> Option<(&str, &NodeConfig)> {
        self.nodes
            .iter()
            .find(|(_, node)| node.driver == DbDriver::Mysql55)
            .map(|(id, node)| (id.as_str(), node))
    }

    /// Returns the PostgreSQL node ID and config if present.
    pub fn pg_node(&self) -> Option<(&str, &NodeConfig)> {
        self.nodes
            .iter()
            .find(|(_, node)| node.driver == DbDriver::Postgres)
            .map(|(id, node)| (id.as_str(), node))
    }

    /// Returns the configured audit node ID, defaulting to the PostgreSQL node in V1.
    pub fn audit_node_id(&self) -> Option<&str> {
        self.pipeline
            .audit_node
            .as_deref()
            .or_else(|| self.pg_node().map(|(id, _)| id))
    }

    /// Computes the effective logical tables routed by `link_id` (`declared ∩ enabled ∩ include − exclude`).
    pub fn effective_tables_for_link(&self, link_id: &str) -> Vec<String> {
        self.links
            .get(link_id)
            .map(|link| topology::effective_tables_for_link(self, link))
            .unwrap_or_default()
    }

    /// Derives the synchronization shape for `logical_name` across enabled links.
    pub fn table_sync_shape(&self, logical_name: &str) -> TableSyncShape {
        if !self.is_table_enabled(logical_name) {
            return TableSyncShape::Disabled;
        }
        let mut active_links = self.enabled_links().into_iter().filter(|(link_id, _)| {
            self.effective_tables_for_link(link_id)
                .iter()
                .any(|name| name == logical_name)
        });
        match (active_links.next(), active_links.next()) {
            (None, _) => TableSyncShape::Disabled,
            (Some((link_id, link)), None) => TableSyncShape::OneWay {
                link_id: link_id.to_owned(),
                source_node: link.source_node.clone(),
                target_node: link.target_node.clone(),
            },
            (Some(_), Some(_)) => TableSyncShape::Bidirectional,
        }
    }

    /// Returns the tables that must have managed capture triggers installed on `node_id`
    /// (`SPEC.md` §2.4 #6).
    pub fn expected_capture_tables(&self, node_id: &str) -> Vec<CaptureTableExpectation> {
        let mut expectations = Vec::new();
        for (link_id, link) in self.enabled_links() {
            if link.source_node != node_id {
                continue;
            }
            for logical_name in self.effective_tables_for_link(link_id) {
                if let Some((schema, physical_table)) =
                    self.physical_table_for_node(&logical_name, node_id)
                {
                    expectations.push(CaptureTableExpectation {
                        sync_shape: self.table_sync_shape(&logical_name),
                        logical_name,
                        schema,
                        physical_table,
                        link_id: link_id.to_owned(),
                        target_node: link.target_node.clone(),
                    });
                }
            }
        }
        expectations
    }

    /// Resolves `(schema, physical_table)` for `logical_name` on `node_id`.
    pub fn physical_table_for_node(
        &self,
        logical_name: &str,
        node_id: &str,
    ) -> Option<(String, String)> {
        let table = self.tables.get(logical_name)?;
        let node = self.nodes.get(node_id)?;
        match node.driver {
            DbDriver::Mysql55 => Some((
                self.effective_mysql_schema(table)?.to_owned(),
                table.mysql_table().to_owned(),
            )),
            DbDriver::Postgres => Some((
                self.effective_pg_schema(table).to_owned(),
                table.pg_table().to_owned(),
            )),
            DbDriver::Unsupported(_) => None,
        }
    }

    /// Effective batch size for `link_id` (per-link override or `[pipeline].batch_size`).
    pub fn link_batch_size(&self, link_id: &str) -> usize {
        self.links
            .get(link_id)
            .and_then(|link| link.batch_size)
            .unwrap_or(self.pipeline.batch_size)
    }

    /// Effective poll interval in milliseconds for `link_id`.
    pub fn link_poll_interval_ms(&self, link_id: &str) -> u64 {
        self.links
            .get(link_id)
            .and_then(|link| link.poll_interval_ms)
            .unwrap_or(self.pipeline.poll_interval_ms)
    }

    /// Effective retry max attempts for `link_id`.
    pub fn link_retry_max_attempts(&self, link_id: &str) -> u32 {
        self.links
            .get(link_id)
            .and_then(|link| link.retry_max_attempts)
            .unwrap_or(self.pipeline.retry_max_attempts)
    }

    /// Projects a structured topology, table-selection, and capture explanation report.
    pub fn explain(&self) -> ConfigExplain {
        topology::build_explain(self, self.load_warnings.clone())
    }

    /// Transitional compatibility accessor: returns the node referenced by `pipeline.source`
    /// (populated as the MySQL node ID for v2 configs).
    pub fn source_node(&self) -> Option<&NodeConfig> {
        self.nodes.get(&self.pipeline.source)
    }

    /// Transitional compatibility accessor: returns the node referenced by `pipeline.target`
    /// (populated as the PostgreSQL node ID for v2 configs).
    pub fn target_node(&self) -> Option<&NodeConfig> {
        self.nodes.get(&self.pipeline.target)
    }

    /// Resolves the shared policy for a table in either direction. An absent table selects
    /// the global defaults. Call after configuration validation.
    pub fn effective_conflict_policy(&self, table: Option<&TableConfig>) -> ConflictPolicy {
        let table = table.map(|table| &table.conflict);
        let default_preferred = self
            .mysql_node()
            .map(|(id, _)| id)
            .unwrap_or(&self.pipeline.source);
        ConflictPolicy {
            detect_type: table
                .and_then(|policy| policy.detect_type)
                .unwrap_or(self.conflict.detect_type),
            resolve_type: table
                .and_then(|policy| policy.resolve_type)
                .unwrap_or(self.conflict.resolve_type),
            node_priority: NodePriority {
                preferred_node: table
                    .and_then(|policy| policy.preferred_node.as_ref())
                    .or(self.conflict.preferred_node.as_ref())
                    .map(String::as_str)
                    .unwrap_or(default_preferred)
                    .to_owned(),
            },
            max_clock_skew_ms: table
                .and_then(|policy| policy.max_clock_skew_ms)
                .or(self.conflict.max_clock_skew_ms),
        }
    }

    /// Initial authority defaults to the enabled link source in one-way setups, or MySQL
    /// in bidirectional setups.
    pub fn authoritative_node_id(&self) -> &str {
        if let Some(auth) = self.bootstrap.authoritative_node.as_deref() {
            return auth;
        }
        let enabled = self.enabled_links();
        if enabled.len() == 1 {
            return &enabled[0].1.source_node;
        }
        self.mysql_node()
            .map(|(id, _)| id)
            .unwrap_or(&self.pipeline.source)
    }

    /// Applies the legacy one-way `enabled` switch to the bootstrap strategy.
    pub fn bootstrap_strategy(&self) -> BootstrapStrategy {
        if !self.bootstrap.enabled && self.is_one_way_pipeline() {
            BootstrapStrategy::Skip
        } else {
            self.bootstrap.strategy
        }
    }

    /// Gate a bidirectional mapping after both endpoints have inspected their key metadata.
    ///
    /// Per `SPEC.md` §2.4 & §13.2, shared generated PK acknowledgment is only required for
    /// tables whose derived sync shape is [`TableSyncShape::Bidirectional`].
    pub fn check_shared_pk_collision_risk(
        &self,
        table: &str,
        source: &PrimaryKeyGeneration,
        target: &PrimaryKeyGeneration,
    ) -> SyncResult<()> {
        let logical_name = if self.tables.contains_key(table) {
            Some(table)
        } else {
            self.tables
                .iter()
                .find(|(_, cfg)| cfg.source == table || cfg.target == table)
                .map(|(name, _)| name.as_str())
        };
        let is_bidirectional = match logical_name {
            Some(name) => self.table_sync_shape(name).is_bidirectional(),
            None => self.is_bidirectional_pipeline(),
        };
        if is_bidirectional
            && !source.generated_columns.is_empty()
            && !target.generated_columns.is_empty()
        {
            tracing::warn!(
                table,
                source_columns = ?source.generated_columns,
                target_columns = ?target.generated_columns,
                acknowledged = self.pipeline.acknowledge_shared_pk_collision_risk,
                "both endpoints generate primary keys for the same mapping"
            );
            if !self.pipeline.acknowledge_shared_pk_collision_risk {
                return Err(SyncError::ConfigurationError(format!(
                    "mapping '{table}' requires pipeline.acknowledge_shared_pk_collision_risk"
                )));
            }
        }
        Ok(())
    }

    /// Returns the effective [`TypePolicyConfig`] for a table, falling back to
    /// the global `type_policy` when no table override is configured.
    pub fn effective_type_policy<'a>(&'a self, table: &'a TableConfig) -> &'a TypePolicyConfig {
        table.type_policy.as_ref().unwrap_or(&self.type_policy)
    }

    /// Returns the effective MySQL schema name for a table.
    pub fn effective_mysql_schema<'a>(&'a self, table: &'a TableConfig) -> Option<&'a str> {
        table
            .mysql_schema()
            .or_else(|| self.mysql_node().map(|(_, node)| node.database.as_str()))
            .or_else(|| self.source_node().map(|node| node.database.as_str()))
    }

    /// Returns the effective PostgreSQL schema name for a table.
    pub fn effective_pg_schema<'a>(&'a self, table: &'a TableConfig) -> &'a str {
        table
            .pg_schema()
            .or_else(|| self.pg_node().and_then(|(_, node)| node.schema.as_deref()))
            .or_else(|| self.target_node().and_then(|node| node.schema.as_deref()))
            .unwrap_or("public")
    }

    /// Transitional compatibility accessor: returns the effective MySQL source schema name.
    pub fn effective_source_schema<'a>(&'a self, table: &'a TableConfig) -> Option<&'a str> {
        self.effective_mysql_schema(table)
    }

    /// Transitional compatibility accessor: returns the effective PostgreSQL target schema name.
    pub fn effective_target_schema<'a>(&'a self, table: &'a TableConfig) -> &'a str {
        self.effective_pg_schema(table)
    }

    /// Resolves the effective timezone for a column, checking column override,
    /// table type policy, global type policy, and source node timezone in order.
    pub fn effective_timezone<'a>(
        &'a self,
        table: &'a TableConfig,
        column: Option<&'a ColumnMappingConfig>,
    ) -> Option<&'a str> {
        column
            .and_then(|c| c.timezone.as_deref())
            .or_else(|| {
                table
                    .type_policy
                    .as_ref()
                    .and_then(|policy| policy.timezone.as_deref())
            })
            .or(self.type_policy.timezone.as_deref())
            .or_else(|| {
                self.mysql_node()
                    .and_then(|(_, node)| node.timezone.as_deref())
            })
            .or_else(|| self.source_node().and_then(|node| node.timezone.as_deref()))
    }
}

/// Replication mode configured on a pipeline.
///
/// V1 supports [`SyncMode::OneWay`] and [`SyncMode::Bidirectional`]. Modes reserved for V2
/// and unknown mode values are preserved
/// during deserialization so [`validator::validate_config`] can reject them
/// with a structured diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncMode {
    OneWay,
    Bidirectional,
    MultiMaster,
    Unsupported(String),
}

impl SyncMode {
    /// Returns the canonical TOML string representation of this mode.
    pub fn as_str(&self) -> &str {
        match self {
            Self::OneWay => "one_way",
            Self::Bidirectional => "bidirectional",
            Self::MultiMaster => "multi_master",
            Self::Unsupported(other) => other.as_str(),
        }
    }
}

impl fmt::Display for SyncMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for SyncMode {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for SyncMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        let normalized = raw.trim().to_ascii_lowercase();
        Ok(match normalized.as_str() {
            "one_way" => Self::OneWay,
            "bidirectional" => Self::Bidirectional,
            "multi_master" => Self::MultiMaster,
            _ => Self::Unsupported(raw),
        })
    }
}

/// Pipeline execution settings (`[pipeline]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelineConfig {
    /// Stable pipeline identifier used in `sync_applied_events` and locks.
    pub id: String,
    /// Replication mode (`one_way` or `bidirectional`).
    pub mode: SyncMode,
    /// Source node name matching a key in `[nodes]`.
    pub source: String,
    /// Target node name matching a key in `[nodes]`.
    pub target: String,
    /// Maximum outbox events fetched and applied per incremental batch.
    #[serde(default = "default_batch_size")]
    pub batch_size: usize,
    /// Interval between outbox polls when idle, in milliseconds.
    #[serde(default = "default_poll_interval_ms")]
    pub poll_interval_ms: u64,
    /// Maximum delivery attempts before routing an event to dead letter.
    #[serde(default = "default_retry_max_attempts")]
    pub retry_max_attempts: u32,
    /// Retention period in days for acknowledged outbox events before purging.
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
    /// Local lease heartbeat failure budget in seconds. The MySQL named lock is
    /// tied to its dedicated connection and does not expire on this timer (SPEC §7.5).
    #[serde(default = "default_lease_ttl_secs")]
    pub lease_ttl_secs: u64,
    /// Batch size used when purging expired acknowledged outbox rows.
    #[serde(default = "default_purge_batch_size")]
    pub purge_batch_size: usize,
    /// Exponential backoff retry policy (`PLAN.md` 6.2).
    #[serde(default)]
    pub retry: RetryConfig,
    /// Explicit opt-in if preflight detects generated primary keys on both sides.
    #[serde(default)]
    pub acknowledge_shared_pk_collision_risk: bool,
    /// Node ID hosting unified conflict audit (`sync_conflict_audit`, `SPEC.md` §3.8.3, §13.1).
    /// Defaults to the PostgreSQL node in V1.
    #[serde(default)]
    pub audit_node: Option<String>,
}

/// Default conflict policy, shared by both directions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConflictConfig {
    pub detect_type: ConflictDetectType,
    pub resolve_type: ConflictResolveType,
    pub preferred_node: Option<String>,
    pub max_clock_skew_ms: Option<u64>,
}

/// Override individual fields of the global conflict policy for a mapped table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableConflictConfig {
    pub detect_type: Option<ConflictDetectType>,
    pub resolve_type: Option<ConflictResolveType>,
    pub preferred_node: Option<String>,
    pub max_clock_skew_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LargeColumns {
    #[default]
    Inline,
    ExternalDigest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PayloadConfig {
    pub large_columns: LargeColumns,
    pub max_inline_row_bytes: usize,
    pub external_read_chunk_bytes: usize,
}

impl Default for PayloadConfig {
    fn default() -> Self {
        Self {
            large_columns: LargeColumns::Inline,
            max_inline_row_bytes: 65_536,
            external_read_chunk_bytes: 65_536,
        }
    }
}

impl PayloadConfig {
    /// Check connector-measured packet limits and mapping-specific worst-case sizes.
    pub fn check_mysql_packet_budget(
        &self,
        limits: MysqlPacketLimits,
        budget: MysqlPayloadBudget,
    ) -> SyncResult<()> {
        if budget.encoded_row_bytes > self.max_inline_row_bytes as u64 {
            return Err(SyncError::PayloadLimitExceeded(
                "encoded row exceeds payload.max_inline_row_bytes".into(),
            ));
        }
        let external_read =
            match (self.large_columns, budget.external_read_packet_bytes) {
                (LargeColumns::Inline, None) => 0,
                (LargeColumns::ExternalDigest, Some(bytes))
                    if bytes >= self.external_read_chunk_bytes as u64 =>
                {
                    bytes
                }
                _ => return Err(SyncError::ConfigurationError(
                    "preflight must measure the configured large-column read mode and chunk budget"
                        .into(),
                )),
            };
        for (description, bytes, limit) in [
            (
                "trigger intermediate value",
                budget.trigger_intermediate_bytes,
                limits.source_max_allowed_packet,
            ),
            (
                "outbox packet",
                budget.outbox_packet_bytes,
                limits.source_max_allowed_packet,
            ),
            (
                "external read packet",
                external_read,
                limits.source_max_allowed_packet,
            ),
            (
                "target write packet",
                budget.target_write_packet_bytes,
                limits.target_max_allowed_packet,
            ),
        ] {
            if limit == 0 || bytes > limit {
                return Err(SyncError::PayloadLimitExceeded(format!(
                    "MySQL {description} requires {bytes} bytes, reported max_allowed_packet is {limit}"
                )));
            }
        }
        Ok(())
    }
}

/// Exponential backoff and jitter settings for transient error retries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetryConfig {
    /// Initial retry delay in milliseconds (default: 1000ms).
    #[serde(default = "default_retry_initial_delay_ms")]
    pub initial_delay_ms: u64,
    /// Maximum capped retry delay in milliseconds (default: 30000ms).
    #[serde(default = "default_retry_max_delay_ms")]
    pub max_delay_ms: u64,
    /// Backoff multiplier applied on each consecutive retry (default: 2.0).
    #[serde(default = "default_retry_backoff_multiplier")]
    pub backoff_multiplier: f64,
    /// Random jitter ratio in `[0.0, 1.0]` to avoid thundering-herd retries.
    #[serde(default = "default_retry_jitter_ratio")]
    pub jitter_ratio: f64,
}

impl Default for RetryConfig {
    fn default() -> Self {
        Self {
            initial_delay_ms: default_retry_initial_delay_ms(),
            max_delay_ms: default_retry_max_delay_ms(),
            backoff_multiplier: default_retry_backoff_multiplier(),
            jitter_ratio: default_retry_jitter_ratio(),
        }
    }
}

/// Initial consistent-snapshot bootstrap configuration (`[bootstrap]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapConfig {
    /// Whether full initial snapshot bootstrap is enabled before incremental sync.
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub strategy: BootstrapStrategy,
    pub authoritative_node: Option<String>,
    pub reconcile_policy: Option<ReconcilePolicy>,
    /// Number of rows read and written per snapshot keyset page.
    #[serde(default = "default_snapshot_batch_size")]
    pub snapshot_batch_size: usize,
    /// Maximum rows per second transferred during snapshot loading.
    #[serde(
        default = "default_rate_limit_rows_per_second",
        alias = "snapshot_rate_limit"
    )]
    pub rate_limit_rows_per_second: u64,
    /// Whether to reset incomplete target snapshot state on failure (`SPEC.md` §9.4).
    #[serde(default)]
    pub reset_on_failure: bool,
    /// Maximum allowed consistent snapshot duration in seconds (`SPEC.md` §9.5).
    #[serde(default = "default_max_snapshot_duration_secs")]
    pub max_snapshot_duration_secs: u64,
    /// Whether to run post-snapshot consistency verification before entering `READY`.
    #[serde(default = "default_true")]
    pub verify_after_snapshot: bool,
}

impl Default for BootstrapConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            strategy: BootstrapStrategy::default(),
            authoritative_node: None,
            reconcile_policy: None,
            snapshot_batch_size: default_snapshot_batch_size(),
            rate_limit_rows_per_second: default_rate_limit_rows_per_second(),
            reset_on_failure: false,
            max_snapshot_duration_secs: default_max_snapshot_duration_secs(),
            verify_after_snapshot: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BootstrapStrategy {
    #[default]
    EmptyTarget,
    ReconcileFromAuthoritative,
    Skip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconcilePolicy {
    AuthoritativeWins,
    AuditOnlyOnPgDiff,
}

/// Global resource protection limits and default timeouts (`SPEC.md` §9.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceProtectionConfig {
    /// Maximum tolerated pending outbox backlog before backpressure/alerting.
    #[serde(default = "default_max_outbox_backlog")]
    pub max_outbox_backlog: u64,
    /// Maximum tolerated outbox table storage size in bytes.
    #[serde(
        default = "default_max_outbox_disk_usage_bytes",
        alias = "max_outbox_disk_usage"
    )]
    pub max_outbox_disk_usage_bytes: u64,
    /// Default query timeout in milliseconds.
    #[serde(default = "default_query_timeout_ms", alias = "query_timeout")]
    pub query_timeout_ms: u64,
    /// Default connection establishment timeout in milliseconds.
    #[serde(
        default = "default_connection_timeout_ms",
        alias = "connection_timeout"
    )]
    pub connection_timeout_ms: u64,
    /// Default database statement timeout in milliseconds.
    #[serde(default = "default_statement_timeout_ms", alias = "statement_timeout")]
    pub statement_timeout_ms: u64,
}

impl Default for ResourceProtectionConfig {
    fn default() -> Self {
        Self {
            max_outbox_backlog: default_max_outbox_backlog(),
            max_outbox_disk_usage_bytes: default_max_outbox_disk_usage_bytes(),
            query_timeout_ms: default_query_timeout_ms(),
            connection_timeout_ms: default_connection_timeout_ms(),
            statement_timeout_ms: default_statement_timeout_ms(),
        }
    }
}

/// Database engine driver identifier for a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DbDriver {
    Mysql55,
    Postgres,
    Unsupported(String),
}

impl DbDriver {
    /// Returns the canonical TOML string representation of this driver.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Mysql55 => "mysql55",
            Self::Postgres => "postgres",
            Self::Unsupported(other) => other.as_str(),
        }
    }
}

impl fmt::Display for DbDriver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for DbDriver {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for DbDriver {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        let normalized = raw.trim().to_ascii_lowercase();
        Ok(match normalized.as_str() {
            "mysql55" => Self::Mysql55,
            "postgres" => Self::Postgres,
            _ => Self::Unsupported(raw),
        })
    }
}

/// Optional elevated credentials separated from runtime credentials for
/// installing/uninstalling capture triggers (`SPEC.md` §16.2).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallCredentialsConfig {
    pub username: String,
    #[serde(default)]
    pub password: Option<SecretString>,
    #[serde(default)]
    pub password_env: Option<String>,
}

impl fmt::Debug for InstallCredentialsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InstallCredentialsConfig")
            .field("username", &self.username)
            .field(
                "password",
                &self.password.as_ref().map(|_| REDACTED_PLACEHOLDER),
            )
            .field("password_env", &self.password_env)
            .finish()
    }
}

/// Database endpoint definition (`[nodes.<name>]`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    /// Database driver (`mysql55` or `postgres` in V1).
    pub driver: DbDriver,
    /// Hostname or IP address.
    pub host: String,
    /// TCP port (`1..=65535`).
    pub port: u16,
    /// Database name.
    pub database: String,
    /// Runtime database username (least-privilege account per `SPEC.md` §16.1).
    pub username: String,
    /// Runtime password (redacted in `Debug`, `Display`, and `Serialize`).
    #[serde(default)]
    pub password: Option<SecretString>,
    /// Environment variable name supplying the runtime password.
    #[serde(default)]
    pub password_env: Option<String>,
    /// Target/default schema name (primarily for PostgreSQL nodes, e.g. `mirror`).
    #[serde(default)]
    pub schema: Option<String>,
    /// Explicit session timezone (e.g. `+08:00`, `UTC`, `Asia/Shanghai`).
    #[serde(default)]
    pub timezone: Option<String>,
    /// Explicit connection character set (e.g. `utf8mb4`).
    #[serde(default)]
    pub charset: Option<String>,
    /// Connection pool limits and lifecycle settings.
    #[serde(default)]
    pub pool: PoolConfig,
    /// TLS transport security settings (`SPEC.md` §16.4).
    #[serde(default)]
    pub tls: TlsConfig,
    /// Per-node connection, query, and statement timeouts.
    #[serde(default)]
    pub timeouts: TimeoutConfig,
    /// Optional separate credentials for trigger/system-table installation.
    #[serde(default)]
    pub install_credentials: Option<InstallCredentialsConfig>,
}

impl fmt::Debug for NodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NodeConfig")
            .field("driver", &self.driver)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("username", &self.username)
            .field(
                "password",
                &self.password.as_ref().map(|_| REDACTED_PLACEHOLDER),
            )
            .field("password_env", &self.password_env)
            .field("schema", &self.schema)
            .field("timezone", &self.timezone)
            .field("charset", &self.charset)
            .field("pool", &self.pool)
            .field("tls", &self.tls)
            .field("timeouts", &self.timeouts)
            .field("install_credentials", &self.install_credentials)
            .finish()
    }
}

/// Database connection pool configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PoolConfig {
    /// Minimum idle connections retained in the pool.
    #[serde(default = "default_pool_min_connections")]
    pub min_connections: u32,
    /// Maximum concurrent connections in the pool.
    #[serde(default = "default_pool_max_connections")]
    pub max_connections: u32,
    /// Timeout waiting to acquire a connection from the pool, in milliseconds.
    #[serde(default = "default_pool_acquire_timeout_ms")]
    pub acquire_timeout_ms: u64,
    /// Idle connection eviction timeout in seconds.
    #[serde(default = "default_pool_idle_timeout_secs")]
    pub idle_timeout_secs: u64,
    /// Maximum connection lifetime in seconds.
    #[serde(default = "default_pool_max_lifetime_secs")]
    pub max_lifetime_secs: u64,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            min_connections: default_pool_min_connections(),
            max_connections: default_pool_max_connections(),
            acquire_timeout_ms: default_pool_acquire_timeout_ms(),
            idle_timeout_secs: default_pool_idle_timeout_secs(),
            max_lifetime_secs: default_pool_max_lifetime_secs(),
        }
    }
}

/// TLS verification mode for database connections (`SPEC.md` §16.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    #[default]
    Disable,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

/// TLS settings for a database node.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    #[serde(default)]
    pub mode: TlsMode,
    #[serde(default)]
    pub ca_cert_path: Option<String>,
    #[serde(default)]
    pub client_cert_path: Option<String>,
    #[serde(default)]
    pub client_key_path: Option<String>,
    /// Allow verifying against OS/system trust store when `ca_cert_path` is omitted.
    #[serde(default)]
    pub use_system_roots: bool,
}

/// Per-node connection and execution timeouts in milliseconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimeoutConfig {
    #[serde(
        default = "default_connection_timeout_ms",
        alias = "connection_timeout_ms"
    )]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_query_timeout_ms")]
    pub query_timeout_ms: u64,
    #[serde(default = "default_statement_timeout_ms")]
    pub statement_timeout_ms: u64,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            connect_timeout_ms: default_connection_timeout_ms(),
            query_timeout_ms: default_query_timeout_ms(),
            statement_timeout_ms: default_statement_timeout_ms(),
        }
    }
}

/// Handling policy for MySQL zero dates (`0000-00-00` / `0000-00-00 00:00:00`).
///
/// Per `SPEC.md` §10, zero dates must never be silently coerced to `NULL`;
/// `NullIfNullable` is permitted only when explicitly configured and the target
/// column allows `NULL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ZeroDatePolicy {
    #[default]
    Error,
    NullIfNullable,
    Epoch,
    DeadLetter,
}

/// Handling policy for `DECIMAL` / `NUMERIC` precision or scale overflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecimalOverflowPolicy {
    #[default]
    Error,
    DeadLetter,
    Round,
}

/// Handling policy for invalid byte sequences / UTF-8 transcoding errors (`SPEC.md` §10).
///
/// Per `SPEC.md` §10, lossy replacement must never be the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CharsetPolicy {
    #[default]
    Strict,
    DeadLetter,
    ReplaceLossy,
    StripInvalid,
}

/// Representation policy for MySQL `BIGINT UNSIGNED` (`SPEC.md` §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnsignedBigIntPolicy {
    /// Lossless `NUMERIC(20,0)` representation (required default in V1).
    #[default]
    Numeric20,
    /// Lossless decimal string representation (`TEXT` / `VARCHAR(20)`).
    Text,
}

/// Representation policy for MySQL `ENUM` / `SET` columns (`SPEC.md` §10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnumMappingPolicy {
    /// Explicit mapping to PostgreSQL `VARCHAR` / `TEXT`.
    #[default]
    Varchar,
    /// Explicit mapping to PostgreSQL `TEXT`.
    Text,
}

/// Type conversion and data quality policy (`SPEC.md` §10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypePolicyConfig {
    /// Policy for MySQL `0000-00-00` / `0000-00-00 00:00:00` values.
    #[serde(default)]
    pub zero_date_policy: ZeroDatePolicy,
    /// Whether `TINYINT(1)` columns should map to PostgreSQL `BOOLEAN` by default.
    /// Defaults to `false` per `SPEC.md` §10 (explicit opt-in required).
    #[serde(default)]
    pub tinyint_as_bool: bool,
    /// Policy when a `DECIMAL` value exceeds target precision/scale.
    #[serde(default, alias = "decimal_overflow")]
    pub decimal_overflow_policy: DecimalOverflowPolicy,
    /// Policy when source bytes fail strict character set decoding.
    #[serde(default, alias = "charset", alias = "invalid_utf8_policy")]
    pub charset_policy: CharsetPolicy,
    /// Expected source database character set used for transcoding.
    #[serde(default = "default_source_charset")]
    pub source_charset: String,
    /// Explicit timezone semantics for `TIMESTAMP` -> `TIMESTAMPTZ` conversion.
    /// Must be configured when any `timestamptz` column mapping is present.
    #[serde(default)]
    pub timezone: Option<String>,
    /// Mapping policy for `BIGINT UNSIGNED` columns (never coerced to signed `BIGINT`).
    #[serde(default)]
    pub unsigned_bigint_policy: UnsignedBigIntPolicy,
    /// Mapping policy for `ENUM` / `SET` columns.
    #[serde(default)]
    pub enum_policy: EnumMappingPolicy,
}

impl Default for TypePolicyConfig {
    fn default() -> Self {
        Self {
            zero_date_policy: ZeroDatePolicy::default(),
            tinyint_as_bool: false,
            decimal_overflow_policy: DecimalOverflowPolicy::default(),
            charset_policy: CharsetPolicy::default(),
            source_charset: default_source_charset(),
            timezone: None,
            unsigned_bigint_policy: UnsignedBigIntPolicy::default(),
            enum_policy: EnumMappingPolicy::default(),
        }
    }
}

/// Synchronized table mapping configuration (`[tables.<name>]`, `SPEC.md` §§ 12-13).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TableConfig {
    /// Optional source schema override (defaults to source node `database`).
    #[serde(default)]
    pub source_schema: Option<String>,
    /// Source table name in MySQL.
    pub source: String,
    /// Optional target schema override (defaults to target node `schema`).
    #[serde(default)]
    pub target_schema: Option<String>,
    /// Target table name in PostgreSQL.
    pub target: String,
    /// Source primary key column list (non-empty, single or composite).
    pub primary_key: Vec<String>,
    /// Explicit PostgreSQL `ON CONFLICT (...)` target columns.
    /// When omitted, inferred from `primary_key` after applying column renames.
    #[serde(default)]
    pub conflict_key: Option<Vec<String>>,
    /// Per-column mapping overrides keyed by source column name.
    #[serde(default)]
    pub columns: IndexMap<String, ColumnMappingConfig>,
    /// Source columns explicitly excluded from synchronization (`SPEC.md` §12).
    #[serde(default)]
    pub ignore_columns: Vec<String>,
    /// Logical table keys in `[tables]` that this table depends on via foreign keys.
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Indicates that target foreign key constraints are `DEFERRABLE` (required
    /// if a table participates in a foreign-key cycle per `SPEC.md` §11).
    #[serde(default)]
    pub deferrable_fk: bool,
    /// When `true`, requires every primary key / conflict key column to have an
    /// explicit type mapping entry under `columns`.
    #[serde(default)]
    pub require_explicit_columns: bool,
    /// Optional table-scoped override of global [`TypePolicyConfig`].
    #[serde(default)]
    pub type_policy: Option<TypePolicyConfig>,
    /// Optional per-field overrides of the shared conflict policy.
    #[serde(default)]
    pub conflict: TableConflictConfig,
}

impl TableConfig {
    /// Returns the canonical MySQL physical table name (`SPEC.md` §13.4).
    pub fn mysql_table(&self) -> &str {
        &self.source
    }

    /// Returns the canonical PostgreSQL physical table name (`SPEC.md` §13.4).
    pub fn pg_table(&self) -> &str {
        &self.target
    }

    /// Returns the optional MySQL schema override (`SPEC.md` §13.4).
    pub fn mysql_schema(&self) -> Option<&str> {
        self.source_schema.as_deref()
    }

    /// Returns the optional PostgreSQL schema override (`SPEC.md` §13.4).
    pub fn pg_schema(&self) -> Option<&str> {
        self.target_schema.as_deref()
    }

    /// Computes the effective target conflict key column names.
    ///
    /// If `conflict_key` is explicitly configured, returns a clone of it;
    /// otherwise maps each `primary_key` column through `columns` to its target name.
    pub fn effective_conflict_key(&self) -> Vec<String> {
        if let Some(explicit) = &self.conflict_key {
            return explicit.clone();
        }
        self.mapped_primary_key()
    }

    pub(crate) fn mapped_primary_key(&self) -> Vec<String> {
        self.primary_key
            .iter()
            .map(|pk| {
                self.columns
                    .get(pk)
                    .map(|mapping| mapping.target_column_name(pk).to_owned())
                    .unwrap_or_else(|| pk.clone())
            })
            .collect()
    }
}

/// Column mapping rule supporting both `SPEC.md` §13 shorthand (`is_active = "boolean"`)
/// and full structured table definitions (`[tables.users.columns.is_active]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ColumnMappingConfig {
    /// Target column name when renamed; defaults to the source column key when `None`.
    pub target: Option<String>,
    /// Optional declared MySQL 5.5 source column type for static compatibility checks.
    pub source_type: Option<String>,
    /// Target PostgreSQL column type (e.g. `boolean`, `bigint`, `numeric(20,0)`).
    pub target_type: String,
    /// Whether the target column allows `NULL`.
    pub nullable: Option<bool>,
    /// Optional fallback default expression/literal string.
    pub default_value: Option<String>,
    /// Per-column override for `TINYINT(1)` -> `BOOLEAN` conversion.
    pub tinyint_as_bool: Option<bool>,
    /// Per-column override for MySQL zero-date handling.
    pub zero_date_policy: Option<ZeroDatePolicy>,
    /// Per-column override for invalid UTF-8 / charset handling.
    pub charset_policy: Option<CharsetPolicy>,
    /// Per-column override for decimal overflow handling.
    pub decimal_overflow_policy: Option<DecimalOverflowPolicy>,
    /// Per-column timezone override for temporal conversions.
    pub timezone: Option<String>,
}

impl ColumnMappingConfig {
    /// Constructs a shorthand column mapping with only `target_type` set.
    pub fn shorthand(target_type: impl Into<String>) -> Self {
        Self {
            target: None,
            source_type: None,
            target_type: target_type.into(),
            nullable: None,
            default_value: None,
            tinyint_as_bool: None,
            zero_date_policy: None,
            charset_policy: None,
            decimal_overflow_policy: None,
            timezone: None,
        }
    }

    /// Returns the effective target column name given the source column key.
    pub fn target_column_name<'a>(&'a self, source_column: &'a str) -> &'a str {
        self.target.as_deref().unwrap_or(source_column)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DetailedColumnMapping {
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    source_type: Option<String>,
    #[serde(alias = "type")]
    target_type: String,
    #[serde(default)]
    nullable: Option<bool>,
    #[serde(default)]
    default_value: Option<String>,
    #[serde(default)]
    tinyint_as_bool: Option<bool>,
    #[serde(default)]
    zero_date_policy: Option<ZeroDatePolicy>,
    #[serde(default, alias = "charset")]
    charset_policy: Option<CharsetPolicy>,
    #[serde(default, alias = "decimal_overflow")]
    decimal_overflow_policy: Option<DecimalOverflowPolicy>,
    #[serde(default)]
    timezone: Option<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum ColumnMappingRepr {
    Shorthand(String),
    Detailed(DetailedColumnMapping),
}

impl<'de> Deserialize<'de> for ColumnMappingConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        match ColumnMappingRepr::deserialize(deserializer)? {
            ColumnMappingRepr::Shorthand(target_type) => Ok(Self::shorthand(target_type)),
            ColumnMappingRepr::Detailed(detail) => Ok(Self {
                target: detail.target,
                source_type: detail.source_type,
                target_type: detail.target_type,
                nullable: detail.nullable,
                default_value: detail.default_value,
                tinyint_as_bool: detail.tinyint_as_bool,
                zero_date_policy: detail.zero_date_policy,
                charset_policy: detail.charset_policy,
                decimal_overflow_policy: detail.decimal_overflow_policy,
                timezone: detail.timezone,
            }),
        }
    }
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

const fn default_retry_initial_delay_ms() -> u64 {
    1000
}

const fn default_retry_max_delay_ms() -> u64 {
    30_000
}

const fn default_retry_backoff_multiplier() -> f64 {
    2.0
}

const fn default_retry_jitter_ratio() -> f64 {
    0.1
}

const fn default_snapshot_batch_size() -> usize {
    500
}

const fn default_rate_limit_rows_per_second() -> u64 {
    5000
}

const fn default_max_snapshot_duration_secs() -> u64 {
    3600
}

const fn default_max_outbox_backlog() -> u64 {
    100_000
}

const fn default_max_outbox_disk_usage_bytes() -> u64 {
    1_073_741_824
}

const fn default_query_timeout_ms() -> u64 {
    30_000
}

const fn default_connection_timeout_ms() -> u64 {
    10_000
}

const fn default_statement_timeout_ms() -> u64 {
    30_000
}

const fn default_pool_min_connections() -> u32 {
    1
}

const fn default_pool_max_connections() -> u32 {
    16
}

const fn default_pool_acquire_timeout_ms() -> u64 {
    10_000
}

const fn default_pool_idle_timeout_secs() -> u64 {
    300
}

const fn default_pool_max_lifetime_secs() -> u64 {
    1800
}

fn default_source_charset() -> String {
    "utf8mb4".to_owned()
}

#[cfg(test)]
mod config_tests {
    use std::path::PathBuf;

    use super::*;

    const SPEC_MINIMAL_TOML: &str = r#"
version = 1

[pipeline]
id = "mysql-to-pg"
mode = "one_way"
source = "mysql_source"
target = "pg_target"
batch_size = 300
poll_interval_ms = 500
retry_max_attempts = 10
retention_days = 7

[bootstrap]
enabled = true
snapshot_batch_size = 500
rate_limit_rows_per_second = 5000
reset_on_failure = false

[nodes.mysql_source]
driver = "mysql55"
host = "127.0.0.1"
port = 3306
database = "source_db"
username = "sync_user"
password = "CHANGE_ME"

[nodes.pg_target]
driver = "postgres"
host = "127.0.0.1"
port = 5432
database = "target_db"
username = "sync_user"
password = "CHANGE_ME"
schema = "mirror"

[tables.users]
source = "users"
target = "users"
primary_key = ["id"]

[tables.users.columns]
is_active = "boolean"
"#;

    fn load_minimal_config() -> SyncConfig {
        load_from_str(SPEC_MINIMAL_TOML).expect("SPEC §13 minimal TOML must be valid")
    }

    fn bidirectional_toml() -> String {
        SPEC_MINIMAL_TOML.replace("mode = \"one_way\"", "mode = \"bidirectional\"")
    }

    #[test]
    fn config_bidirectional_defaults_follow_renamed_mysql_node() {
        let input = bidirectional_toml().replace("mysql_source", "legacy_mysql");
        let cfg = load_from_str(&input).unwrap();
        assert_eq!(cfg.pipeline.mode, SyncMode::Bidirectional);
        assert!(!cfg.pipeline.acknowledge_shared_pk_collision_risk);
        assert_eq!(cfg.authoritative_node_id(), "legacy_mysql");
        assert_eq!(cfg.bootstrap_strategy(), BootstrapStrategy::EmptyTarget);
        assert_eq!(cfg.payload, PayloadConfig::default());
        assert_eq!(cfg.conflict.detect_type, ConflictDetectType::UseChangedData);
        assert_eq!(cfg.conflict.resolve_type, ConflictResolveType::NodePriority);
        let policy = cfg.effective_conflict_policy(Some(&cfg.tables["users"]));
        assert_eq!(policy.detect_type, ConflictDetectType::UseChangedData);
        assert_eq!(policy.resolve_type, ConflictResolveType::NodePriority);
        assert_eq!(policy.node_priority.preferred_node, "legacy_mysql");
    }

    #[test]
    fn config_accepts_conflict_strategies_and_merges_table_fields() {
        for (name, expected) in [
            ("use_changed_data", ConflictDetectType::UseChangedData),
            ("use_pk_data", ConflictDetectType::UsePkData),
            ("use_old_data", ConflictDetectType::UseOldData),
            ("use_timestamp", ConflictDetectType::UseTimestamp),
            ("use_version", ConflictDetectType::UseVersion),
        ] {
            let input = format!(
                "{}\n[conflict]\ndetect_type = '{name}'\nresolve_type = 'newer_wins'\nmax_clock_skew_ms = 100\npreferred_node = 'pg_target'\n[tables.users.conflict]\nresolve_type = 'manual'\n",
                bidirectional_toml()
            );
            let cfg = load_from_str(&input).unwrap();
            let global = cfg.effective_conflict_policy(None);
            let table = cfg.effective_conflict_policy(Some(&cfg.tables["users"]));
            assert_eq!(global.resolve_type, ConflictResolveType::NewerWins);
            assert_eq!(table.resolve_type, ConflictResolveType::Manual);
            assert_eq!(table.detect_type, expected);
            assert_eq!(table.node_priority, global.node_priority);
            assert_eq!(table.node_priority.preferred_node, "pg_target");
            assert_eq!(table.max_clock_skew_ms, Some(100));
        }

        let input = format!(
            "{}\n[conflict]\nresolve_type = 'manual'\n[tables.users.conflict]\ndetect_type = 'use_timestamp'\npreferred_node = 'pg_target'\nmax_clock_skew_ms = 5\n",
            bidirectional_toml()
        );
        let cfg = load_from_str(&input).unwrap();
        let global = cfg.effective_conflict_policy(None);
        let table = cfg.effective_conflict_policy(Some(&cfg.tables["users"]));
        assert_eq!(global.node_priority.preferred_node, "mysql_source");
        assert_eq!(table.node_priority.preferred_node, "pg_target");
        assert_eq!(table.detect_type, ConflictDetectType::UseTimestamp);
        assert_eq!(table.max_clock_skew_ms, Some(5));
        assert_eq!(table.resolve_type, global.resolve_type);
    }

    #[test]
    fn config_rejects_nonconvergent_policies_at_every_scope_and_redacts_parse_errors() {
        for mode in ["FALLBACK", "IGNORE", "fallback", "ignore"] {
            for section in [
                format!("[conflict]\nresolve_type = '{mode}'\n"),
                format!("[tables.users.conflict]\nresolve_type = '{mode}'\n"),
                format!(
                    "[conflict]\nresolve_type = '{mode}'\n[tables.users.conflict]\nresolve_type = '{mode}'\n"
                ),
                format!(
                    "[conflict.mysql_source]\nresolve_type = '{mode}'\n[conflict.pg_target]\nresolve_type = '{mode}'\n"
                ),
            ] {
                let input = format!("{}\n{section}", bidirectional_toml())
                    .replace("CHANGE_ME", "secret-in-toml");
                let error = load_from_str(&input).unwrap_err();
                assert!(matches!(error, ConfigError::TomlParse { .. }));
                assert!(!format!("{error:?} {error}").contains("secret-in-toml"));
            }
        }
        for section in [
            "[conflict]\ndetect_type = 'unknown'",
            "[tables.users.conflict]\nresolve_type = 'unknown'",
            "[payload]\nlarge_columns = 'truncated'",
        ] {
            assert!(matches!(
                load_from_str(&format!("{}\n{section}", bidirectional_toml())),
                Err(ConfigError::TomlParse { .. })
            ));
        }
    }

    #[test]
    fn config_rejects_invalid_bidirectional_topology_and_policy_references() {
        let mut cfg = load_from_str(&bidirectional_toml()).unwrap();
        cfg.nodes
            .insert("extra".into(), cfg.nodes["pg_target"].clone());
        cfg.conflict.preferred_node = Some("extra".into());
        cfg.bootstrap.authoritative_node = Some("unknown".into());
        cfg.conflict.detect_type = ConflictDetectType::UseTimestamp;
        cfg.tables["users"].conflict.preferred_node = Some("unknown".into());
        let error = cfg.validate().unwrap_err();
        assert!(
            error
                .errors()
                .contains(&ValidationError::InvalidTopologyNodeCount { found: 3 })
        );
        for expected in [
            "conflict.preferred_node",
            "tables.users.conflict.preferred_node",
            "bootstrap.authoritative_node",
        ] {
            assert!(error.errors().iter().any(|error| matches!(
                error, ValidationError::InvalidPolicyNode { field, .. } if field == expected
            )));
        }
        assert!(error.errors().iter().any(|error| matches!(
            error, ValidationError::InvalidOption { field, .. } if field == "conflict.max_clock_skew_ms"
        )));
    }

    #[test]
    fn config_validates_bootstrap_strategies_and_preserves_legacy_disable_switch() {
        let input = bidirectional_toml();
        for (strategy, expected) in [
            ("skip", BootstrapStrategy::Skip),
            ("empty_target", BootstrapStrategy::EmptyTarget),
        ] {
            let config = load_from_str(&input.replace(
                "[bootstrap]",
                &format!("[bootstrap]\nstrategy = '{strategy}'"),
            ))
            .unwrap();
            assert_eq!(config.bootstrap_strategy(), expected);
        }
        for (policy, expected) in [
            ("authoritative_wins", ReconcilePolicy::AuthoritativeWins),
            ("audit_only_on_pg_diff", ReconcilePolicy::AuditOnlyOnPgDiff),
        ] {
            let config = load_from_str(&input.replace(
                "[bootstrap]",
                &format!("[bootstrap]\nstrategy = 'reconcile_from_authoritative'\nauthoritative_node = 'pg_target'\nreconcile_policy = '{policy}'"),
            )).unwrap();
            assert_eq!(
                config.bootstrap_strategy(),
                BootstrapStrategy::ReconcileFromAuthoritative
            );
            assert_eq!(config.authoritative_node_id(), "pg_target");
            assert_eq!(config.bootstrap.reconcile_policy, Some(expected));
        }
        for invalid in [
            "strategy = 'reconcile_from_authoritative'",
            "strategy = 'reconcile_from_authoritative'\nauthoritative_node = 'mysql_source'",
            "strategy = 'skip'\nreconcile_policy = 'authoritative_wins'",
            "strategy = 'reset_target'",
            "strategy = 'reconcile_from_authoritative'\nauthoritative_node = 'mysql_source'\nreconcile_policy = 'truncate'",
        ] {
            assert!(
                load_from_str(&input.replace("[bootstrap]", &format!("[bootstrap]\n{invalid}")))
                    .is_err()
            );
        }
        let mut legacy = load_minimal_config();
        legacy.bootstrap.enabled = false;
        legacy.validate().unwrap();
        assert_eq!(legacy.bootstrap_strategy(), BootstrapStrategy::Skip);

        let mut skip = load_from_str(&input).unwrap();
        skip.bootstrap.strategy = BootstrapStrategy::Skip;
        skip.bootstrap.reset_on_failure = true;
        assert!(skip.validate().unwrap_err().errors().iter().any(|error| matches!(
            error, ValidationError::InvalidOption { field, .. } if field == "bootstrap.reset_on_failure"
        )));
    }

    #[test]
    fn config_validates_payload_budgets_and_shared_generated_keys() {
        let input = bidirectional_toml().replace(
            "mode = \"bidirectional\"",
            "mode = \"bidirectional\"\nacknowledge_shared_pk_collision_risk = true",
        );
        let input = format!(
            "{input}\n[payload]\nlarge_columns = 'external_digest'\nmax_inline_row_bytes = 200\nexternal_read_chunk_bytes = 128\n"
        );
        let mut cfg = load_from_str(&input).unwrap();
        assert_eq!(cfg.payload.large_columns, LargeColumns::ExternalDigest);
        assert_eq!(cfg.payload.max_inline_row_bytes, 200);
        assert_eq!(cfg.payload.external_read_chunk_bytes, 128);
        for (field, value) in [
            ("max_inline_row_bytes", 200),
            ("external_read_chunk_bytes", 128),
        ] {
            for invalid in ["0", "4294967296"] {
                let invalid = input.replace(
                    &format!("{field} = {value}"),
                    &format!("{field} = {invalid}"),
                );
                assert!(matches!(
                    load_from_str(&invalid),
                    Err(ConfigError::Validation(_))
                ));
            }
        }
        let generated = PrimaryKeyGeneration {
            generated_columns: vec!["id".into()],
        };
        let supplied = PrimaryKeyGeneration {
            generated_columns: vec![],
        };
        cfg.check_shared_pk_collision_risk("users", &generated, &generated)
            .unwrap();
        cfg.pipeline.acknowledge_shared_pk_collision_risk = false;
        cfg.check_shared_pk_collision_risk("users", &generated, &supplied)
            .unwrap();
        assert!(matches!(
            cfg.check_shared_pk_collision_risk("users", &generated, &generated),
            Err(SyncError::ConfigurationError(_))
        ));
        let limits = MysqlPacketLimits {
            source_max_allowed_packet: 256,
            target_max_allowed_packet: 512,
        };
        let budget = MysqlPayloadBudget {
            encoded_row_bytes: 200,
            trigger_intermediate_bytes: 256,
            outbox_packet_bytes: 250,
            external_read_packet_bytes: Some(140),
            target_write_packet_bytes: 512,
        };
        cfg.payload
            .check_mysql_packet_budget(limits, budget)
            .unwrap();
        for exceeded in [
            MysqlPayloadBudget {
                encoded_row_bytes: 201,
                ..budget
            },
            MysqlPayloadBudget {
                trigger_intermediate_bytes: 257,
                ..budget
            },
            MysqlPayloadBudget {
                outbox_packet_bytes: 257,
                ..budget
            },
            MysqlPayloadBudget {
                external_read_packet_bytes: Some(257),
                ..budget
            },
            MysqlPayloadBudget {
                target_write_packet_bytes: 513,
                ..budget
            },
        ] {
            assert!(matches!(
                cfg.payload.check_mysql_packet_budget(limits, exceeded),
                Err(SyncError::PayloadLimitExceeded(_))
            ));
        }
    }

    #[test]
    fn config_loads_spec_section_13_minimal_toml() {
        let loaded = load_from_str_with_warnings(SPEC_MINIMAL_TOML)
            .expect("SPEC §13 minimal TOML must convert from v1 to v2 and validate");
        assert!(
            loaded
                .warnings
                .iter()
                .any(|w| w.contains("version = 1 is deprecated"))
        );
        let cfg = loaded.config;

        assert_eq!(cfg.version, 2);
        assert_eq!(cfg.loaded_version(), 1);
        assert_eq!(cfg.pipeline.id, "mysql-to-pg");
        assert_eq!(cfg.pipeline.mode, SyncMode::OneWay);
        assert_eq!(cfg.pipeline.source, "mysql_source");
        assert_eq!(cfg.pipeline.target, "pg_target");
        assert_eq!(cfg.enabled_links().len(), 1);
        assert_eq!(cfg.audit_node_id(), Some("pg_target"));
        assert!(cfg.table_sync_shape("users").is_one_way());
        assert_eq!(cfg.pipeline.batch_size, 300);
        assert_eq!(cfg.pipeline.poll_interval_ms, 500);
        assert_eq!(cfg.pipeline.retry_max_attempts, 10);
        assert_eq!(cfg.pipeline.retention_days, 7);

        assert!(cfg.bootstrap.enabled);
        assert_eq!(cfg.bootstrap.snapshot_batch_size, 500);
        assert_eq!(cfg.bootstrap.rate_limit_rows_per_second, 5000);
        assert!(!cfg.bootstrap.reset_on_failure);

        let src = cfg.source_node().expect("source node must exist");
        assert_eq!(src.driver, DbDriver::Mysql55);
        assert_eq!(src.port, 3306);
        assert_eq!(
            src.password.as_ref().map(SecretString::expose_secret),
            Some("CHANGE_ME")
        );

        let tgt = cfg.target_node().expect("target node must exist");
        assert_eq!(tgt.driver, DbDriver::Postgres);
        assert_eq!(tgt.schema.as_deref(), Some("mirror"));

        let users = cfg.tables.get("users").expect("users table must exist");
        assert_eq!(users.primary_key, vec!["id"]);
        assert_eq!(users.effective_conflict_key(), vec!["id"]);
        let is_active = users
            .columns
            .get("is_active")
            .expect("is_active mapping must exist");
        assert_eq!(is_active.target_type, "boolean");
        assert_eq!(is_active.target_column_name("is_active"), "is_active");

        // Verify safe V1 defaults
        assert_eq!(cfg.type_policy.zero_date_policy, ZeroDatePolicy::Error);
        assert!(!cfg.type_policy.tinyint_as_bool);
        assert_eq!(
            cfg.type_policy.decimal_overflow_policy,
            DecimalOverflowPolicy::Error
        );
        assert_eq!(cfg.type_policy.charset_policy, CharsetPolicy::Strict);
    }

    #[test]
    fn config_example_toml_loads_and_validates() {
        let example_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("config.example.toml");
        let cfg = SyncConfig::load_from_file(&example_path)
            .expect("config.example.toml must load and pass all validation checks");

        assert_eq!(cfg.version, 2);
        assert_eq!(cfg.loaded_version(), 2);
        assert!(cfg.warnings().is_empty());
        assert_eq!(cfg.enabled_links().len(), 2);
        assert_eq!(cfg.audit_node_id(), Some("pg_target"));
        assert_eq!(cfg.node_group("mysql_source"), Some("erp_mysql"));
        assert_eq!(cfg.node_group("pg_target"), Some("erp_pg"));
        assert_eq!(cfg.tables.len(), 4);
        assert_eq!(cfg.table_sync_shape("users"), TableSyncShape::Bidirectional);
        assert_eq!(
            cfg.table_sync_shape("order_items"),
            TableSyncShape::Bidirectional
        );
        assert_eq!(
            cfg.table_sync_shape("price_list"),
            TableSyncShape::OneWay {
                link_id: "mysql_to_pg".to_owned(),
                source_node: "mysql_source".to_owned(),
                target_node: "pg_target".to_owned(),
            }
        );
        assert_eq!(cfg.table_sync_shape("audit_log"), TableSyncShape::Disabled);
        assert_eq!(
            cfg.tables["order_items"].primary_key,
            vec!["order_id", "item_seq"]
        );
        assert_eq!(cfg.tables["order_items"].depends_on, vec!["users"]);
        assert_eq!(cfg.type_policy.timezone.as_deref(), Some("+08:00"));
        assert_eq!(
            cfg.tables["order_items"].columns["raw_payload"]
                .target
                .as_deref(),
            Some("payload_bytes")
        );
    }

    #[test]
    fn config_redacts_passwords_in_debug_display_and_serialization() {
        let secret_mysql = "SuperSecretMySQL!9876";
        let secret_pg = "UltraSecretPG#5432";
        let secret_install = "AdminInstallSecret$0001";

        let toml_input = SPEC_MINIMAL_TOML.replace(
            "password = \"CHANGE_ME\"",
            &format!("password = \"{secret_mysql}\""),
        );
        let mut cfg = load_from_str(&toml_input).expect("config with secrets must load");
        cfg.nodes.get_mut("pg_target").unwrap().password = Some(SecretString::new(secret_pg));
        cfg.nodes
            .get_mut("mysql_source")
            .unwrap()
            .install_credentials = Some(InstallCredentialsConfig {
            username: "sync_admin".to_owned(),
            password: Some(SecretString::new(secret_install)),
            password_env: None,
        });

        let secret = SecretString::new(secret_mysql);
        assert_eq!(format!("{secret:?}"), "\"[REDACTED]\"");
        assert_eq!(format!("{secret}"), "[REDACTED]");
        assert_eq!(secret.expose_secret(), secret_mysql);

        let full_debug = format!("{cfg:?}");
        let node_debug = format!("{:?}", cfg.nodes["mysql_source"]);
        let serialized_toml = toml::to_string(&cfg).expect("config serialization must succeed");

        for output in [&full_debug, &node_debug, &serialized_toml] {
            assert!(
                !output.contains(secret_mysql),
                "MySQL secret leaked: {output}"
            );
            assert!(!output.contains(secret_pg), "PG secret leaked: {output}");
            assert!(
                !output.contains(secret_install),
                "Install secret leaked: {output}"
            );
            assert!(
                output.contains(REDACTED_PLACEHOLDER),
                "expected redacted placeholder in output: {output}"
            );
        }
    }

    #[test]
    fn config_resolves_password_from_env_and_rejects_missing_env() {
        let toml_with_env = r#"
version = 1

[pipeline]
id = "env-test"
mode = "one_way"
source = "mysql_source"
target = "pg_target"

[nodes.mysql_source]
driver = "mysql55"
host = "127.0.0.1"
port = 3306
database = "source_db"
username = "sync_user"
password_env = "MYSQL_SYNC_PASS"

[nodes.mysql_source.install_credentials]
username = "sync_admin"
password_env = "MYSQL_ADMIN_PASS"

[nodes.pg_target]
driver = "postgres"
host = "127.0.0.1"
port = 5432
database = "target_db"
username = "sync_user"
password_env = "PG_SYNC_PASS"
schema = "mirror"

[tables.users]
source = "users"
target = "users"
primary_key = ["id"]
"#;

        let loaded = load_from_str_with_env(toml_with_env, |var| match var {
            "MYSQL_SYNC_PASS" => Some("mysql_env_secret".to_owned()),
            "MYSQL_ADMIN_PASS" => Some("mysql_admin_secret".to_owned()),
            "PG_SYNC_PASS" => Some("pg_env_secret".to_owned()),
            _ => None,
        })
        .expect("env-backed config should resolve and validate");

        assert_eq!(
            loaded.nodes["mysql_source"]
                .password
                .as_ref()
                .map(SecretString::expose_secret),
            Some("mysql_env_secret")
        );
        assert_eq!(
            loaded.nodes["mysql_source"]
                .install_credentials
                .as_ref()
                .and_then(|c| c.password.as_ref())
                .map(SecretString::expose_secret),
            Some("mysql_admin_secret")
        );

        let err =
            load_from_str_with_env(toml_with_env, |_| None).expect_err("missing env var must fail");
        assert!(matches!(
            err,
            ConfigError::MissingEnvVar { ref node, ref var, .. }
            if node == "mysql_source" && var == "MYSQL_SYNC_PASS"
        ));
    }

    #[test]
    fn config_rejects_unsupported_version() {
        let mut cfg = load_minimal_config();
        cfg.version = 3;
        let errs = cfg.validate().expect_err("version 3 must be rejected");
        assert!(
            errs.errors()
                .contains(&ValidationError::UnsupportedVersion {
                    found: 3,
                    expected: 2,
                })
        );

        let bad_toml = SPEC_MINIMAL_TOML.replace("version = 1", "version = 3");
        assert!(matches!(
            load_from_str(&bad_toml),
            Err(ConfigError::Validation(ref errs))
            if errs.errors().contains(&ValidationError::UnsupportedVersion { found: 3, expected: 2 })
        ));
    }

    #[test]
    fn config_rejects_missing_and_invalid_node_references() {
        let mut cfg = load_minimal_config();
        cfg.links.get_mut("mysql_to_pg").unwrap().source_node = "missing_mysql".to_owned();
        cfg.links.get_mut("mysql_to_pg").unwrap().target_node = "missing_pg".to_owned();
        let errs = cfg
            .validate()
            .expect_err("unknown node references must fail");
        assert!(errs.errors().contains(&ValidationError::UnknownLinkNode {
            link: "mysql_to_pg".to_owned(),
            field: "source_node",
            node: "missing_mysql".to_owned(),
        }));
        assert!(errs.errors().contains(&ValidationError::UnknownLinkNode {
            link: "mysql_to_pg".to_owned(),
            field: "target_node",
            node: "missing_pg".to_owned(),
        }));

        // Same node for both source and target
        let mut same_cfg = load_minimal_config();
        same_cfg.links.get_mut("mysql_to_pg").unwrap().target_node = "mysql_source".to_owned();
        let same_errs = same_cfg
            .validate()
            .expect_err("same source and target node must fail");
        assert!(same_errs.errors().contains(&ValidationError::SelfLoopLink {
            link: "mysql_to_pg".to_owned(),
            node: "mysql_source".to_owned(),
        }));

        // Empty nodes map
        let mut empty_nodes = load_minimal_config();
        empty_nodes.nodes.clear();
        let empty_errs = empty_nodes.validate().expect_err("empty nodes must fail");
        assert!(empty_errs.errors().contains(&ValidationError::EmptyNodes));
    }

    #[test]
    fn config_rejects_unsupported_v1_sync_modes_and_directions() {
        for mode in ["multi_master", "active_active"] {
            let bad_toml =
                SPEC_MINIMAL_TOML.replace("mode = \"one_way\"", &format!("mode = \"{mode}\""));
            let err = load_from_str(&bad_toml).expect_err("unsupported mode must fail");
            match err {
                ConfigError::Validation(val_errs) => {
                    assert!(
                        val_errs.errors().iter().any(|e| matches!(
                            e,
                            ValidationError::UnsupportedSyncMode { mode: found, .. } if found == mode
                        )),
                        "expected UnsupportedSyncMode for '{mode}', got: {val_errs}"
                    );
                }
                other => panic!("expected validation error for mode '{mode}', got: {other}"),
            }
        }

        // V1 PG -> MySQL one-way converts cleanly under SPEC §13.5
        let pg_to_mysql_v1 = SPEC_MINIMAL_TOML
            .replace("source = \"mysql_source\"", "source = \"pg_target\"")
            .replace("target = \"pg_target\"", "target = \"mysql_source\"");
        let pg_cfg = load_from_str(&pg_to_mysql_v1)
            .expect("PG -> MySQL one-way link is supported in V1 v4.1");
        assert_eq!(
            pg_cfg.table_sync_shape("users"),
            TableSyncShape::OneWay {
                link_id: "pg_to_mysql".to_owned(),
                source_node: "pg_target".to_owned(),
                target_node: "mysql_source".to_owned(),
            }
        );

        // Two nodes with the same driver must be rejected
        let two_pg = SPEC_MINIMAL_TOML.replace("driver = \"mysql55\"", "driver = \"postgres\"");
        let err = load_from_str(&two_pg).expect_err("two postgres nodes must fail");
        assert!(matches!(
            err,
            ConfigError::Validation(ref val_errs)
            if val_errs.errors().iter().any(|e| matches!(e, ValidationError::InvalidV1NodeDrivers { .. }))
        ));

        // Unknown driver
        let bad_driver =
            SPEC_MINIMAL_TOML.replace("driver = \"mysql55\"", "driver = \"oracle19c\"");
        let err = load_from_str(&bad_driver).expect_err("unknown driver must fail");
        assert!(matches!(
            err,
            ConfigError::Validation(ref val_errs)
            if val_errs.errors().iter().any(|e| matches!(e, ValidationError::UnsupportedDriver { .. }))
        ));
    }

    #[test]
    fn config_rejects_empty_duplicate_and_ignored_primary_keys() {
        // Empty primary key
        let mut empty_pk = load_minimal_config();
        empty_pk
            .tables
            .get_mut("users")
            .unwrap()
            .primary_key
            .clear();
        let errs = empty_pk.validate().expect_err("empty PK must fail");
        assert!(errs.errors().contains(&ValidationError::EmptyPrimaryKey {
            table: "users".to_owned(),
        }));

        // Duplicate primary key column
        let mut dup_pk = load_minimal_config();
        dup_pk.tables.get_mut("users").unwrap().primary_key =
            vec!["id".to_owned(), "id".to_owned()];
        let errs = dup_pk.validate().expect_err("duplicate PK must fail");
        assert!(
            errs.errors()
                .contains(&ValidationError::DuplicatePrimaryKeyColumn {
                    table: "users".to_owned(),
                    column: "id".to_owned(),
                })
        );

        // Ignored primary key column
        let mut ignored_pk = load_minimal_config();
        ignored_pk.tables.get_mut("users").unwrap().ignore_columns = vec!["id".to_owned()];
        let errs = ignored_pk.validate().expect_err("ignored PK must fail");
        assert!(errs.errors().contains(&ValidationError::PrimaryKeyIgnored {
            table: "users".to_owned(),
            column: "id".to_owned(),
        }));
    }

    #[test]
    fn config_validates_target_conflict_key_existence() {
        // Empty explicit conflict_key
        let mut empty_ck = load_minimal_config();
        empty_ck.tables.get_mut("users").unwrap().conflict_key = Some(vec![]);
        let errs = empty_ck
            .validate()
            .expect_err("empty conflict_key must fail");
        assert!(errs.errors().contains(&ValidationError::EmptyConflictKey {
            table: "users".to_owned(),
        }));

        // Duplicate conflict_key column
        let mut dup_ck = load_minimal_config();
        dup_ck.tables.get_mut("users").unwrap().conflict_key =
            Some(vec!["id".to_owned(), "id".to_owned()]);
        let errs = dup_ck
            .validate()
            .expect_err("duplicate conflict_key must fail");
        assert!(
            errs.errors()
                .contains(&ValidationError::DuplicateConflictKeyColumn {
                    table: "users".to_owned(),
                    column: "id".to_owned(),
                })
        );

        // Unknown conflict_key column
        let mut unknown_ck = load_minimal_config();
        unknown_ck.tables.get_mut("users").unwrap().conflict_key =
            Some(vec!["nonexistent_key".to_owned()]);
        let errs = unknown_ck
            .validate()
            .expect_err("unknown conflict_key must fail");
        assert!(
            errs.errors()
                .contains(&ValidationError::UnknownConflictKeyColumn {
                    table: "users".to_owned(),
                    column: "nonexistent_key".to_owned(),
                })
        );

        // Renamed primary key: stale source name in conflict_key must be rejected,
        // while renamed target column name must pass.
        let mut renamed = load_minimal_config();
        let users = renamed.tables.get_mut("users").unwrap();
        let mut id_map = ColumnMappingConfig::shorthand("bigint");
        id_map.target = Some("user_id".to_owned());
        users.columns.insert("id".to_owned(), id_map);
        users.conflict_key = Some(vec!["id".to_owned()]);

        let errs = renamed
            .validate()
            .expect_err("stale pre-rename conflict_key must fail");
        assert!(
            errs.errors()
                .contains(&ValidationError::UnknownConflictKeyColumn {
                    table: "users".to_owned(),
                    column: "id".to_owned(),
                })
        );

        renamed.tables.get_mut("users").unwrap().conflict_key = Some(vec!["user_id".to_owned()]);
        renamed
            .validate()
            .expect("renamed target conflict_key must succeed");
    }

    #[test]
    fn config_rejects_invalid_table_mappings_and_dependency_cycles() {
        // Duplicate source/target table mappings
        let mut dup_tbl = load_minimal_config();
        let users_clone = dup_tbl.tables["users"].clone();
        dup_tbl.tables.insert("users_alias".to_owned(), users_clone);
        let errs = dup_tbl
            .validate()
            .expect_err("duplicate source/target tables must fail");
        assert!(errs.errors().iter().any(|e| matches!(
            e,
            ValidationError::DuplicateTableMapping { side: "source", .. }
        )));
        assert!(errs.errors().iter().any(|e| matches!(
            e,
            ValidationError::DuplicateTableMapping { side: "target", .. }
        )));

        // Two source columns mapped to the same target column
        let mut dup_col = load_minimal_config();
        let users = dup_col.tables.get_mut("users").unwrap();
        let mut col_a = ColumnMappingConfig::shorthand("text");
        col_a.target = Some("display_name".to_owned());
        let mut col_b = ColumnMappingConfig::shorthand("text");
        col_b.target = Some("display_name".to_owned());
        users.columns.insert("first_name".to_owned(), col_a);
        users.columns.insert("nick_name".to_owned(), col_b);
        let errs = dup_col
            .validate()
            .expect_err("duplicate target column must fail");
        assert!(
            errs.errors()
                .iter()
                .any(|e| matches!(e, ValidationError::DuplicateTargetColumn { .. }))
        );

        // Unknown dependency and circular dependency without deferrable_fk
        let mut cycle_cfg = load_minimal_config();
        let mut orders = TableConfig {
            source_schema: None,
            source: "orders".to_owned(),
            target_schema: None,
            target: "orders".to_owned(),
            primary_key: vec!["id".to_owned()],
            conflict_key: None,
            columns: IndexMap::new(),
            ignore_columns: vec![],
            depends_on: vec!["users".to_owned(), "ghost_table".to_owned()],
            deferrable_fk: false,
            require_explicit_columns: false,
            type_policy: None,
            conflict: TableConflictConfig::default(),
        };
        cycle_cfg
            .tables
            .get_mut("users")
            .unwrap()
            .depends_on
            .push("orders".to_owned());
        cycle_cfg.tables.insert("orders".to_owned(), orders.clone());
        let errs = cycle_cfg
            .validate()
            .expect_err("unknown dep and non-deferrable cycle must fail");
        assert!(
            errs.errors()
                .contains(&ValidationError::UnknownTableDependency {
                    table: "orders".to_owned(),
                    dependency: "ghost_table".to_owned(),
                })
        );
        assert!(
            errs.errors()
                .iter()
                .any(|e| matches!(e, ValidationError::CircularTableDependency { .. }))
        );

        // Marking both tables as deferrable_fk = true and removing ghost_table allows the cycle
        orders.depends_on = vec!["users".to_owned()];
        orders.deferrable_fk = true;
        cycle_cfg.tables.insert("orders".to_owned(), orders);
        cycle_cfg.tables.get_mut("users").unwrap().deferrable_fk = true;
        cycle_cfg
            .validate()
            .expect("deferrable_fk cycle must be allowed per SPEC §11");
    }

    #[test]
    fn config_enforces_type_mapping_completeness_and_spec_section_10_safety() {
        // 1. Invalid target type & invalid numeric precision/scale
        let mut bad_type = load_minimal_config();
        bad_type.tables.get_mut("users").unwrap().columns.insert(
            "weird".to_owned(),
            ColumnMappingConfig::shorthand("bogus_type"),
        );
        bad_type.tables.get_mut("users").unwrap().columns.insert(
            "amount".to_owned(),
            ColumnMappingConfig::shorthand("numeric(5,10)"),
        );
        let errs = bad_type
            .validate()
            .expect_err("invalid PG target types must fail");
        assert!(errs.errors().iter().any(|e| matches!(
            e,
            ValidationError::InvalidTargetType { column, .. } if column == "weird"
        )));
        assert!(errs.errors().iter().any(|e| matches!(
            e,
            ValidationError::InvalidTargetType { column, .. } if column == "amount"
        )));

        // 2. BIGINT UNSIGNED -> BIGINT is strictly forbidden by SPEC §10
        let mut unsafe_u64 = load_minimal_config();
        let mut big_col = ColumnMappingConfig::shorthand("bigint");
        big_col.source_type = Some("bigint unsigned".to_owned());
        unsafe_u64
            .tables
            .get_mut("users")
            .unwrap()
            .columns
            .insert("external_id".to_owned(), big_col);
        let errs = unsafe_u64
            .validate()
            .expect_err("BIGINT UNSIGNED -> BIGINT must be rejected");
        assert!(
            errs.errors()
                .iter()
                .any(|e| matches!(e, ValidationError::IncompatibleTypeMapping { column, .. } if column == "external_id"))
        );

        // 3. INT UNSIGNED -> INTEGER is forbidden (must use BIGINT)
        let mut unsafe_u32 = load_minimal_config();
        let mut u32_col = ColumnMappingConfig::shorthand("integer");
        u32_col.source_type = Some("int unsigned".to_owned());
        unsafe_u32
            .tables
            .get_mut("users")
            .unwrap()
            .columns
            .insert("counter".to_owned(), u32_col);
        let errs = unsafe_u32
            .validate()
            .expect_err("INT UNSIGNED -> INTEGER must be rejected");
        assert!(
            errs.errors()
                .iter()
                .any(|e| matches!(e, ValidationError::IncompatibleTypeMapping { column, .. } if column == "counter"))
        );

        // 4. TIMESTAMPTZ without any explicit timezone must be rejected (SPEC §10)
        let mut no_tz = load_minimal_config();
        let mut ts_col = ColumnMappingConfig::shorthand("timestamptz");
        ts_col.source_type = Some("timestamp".to_owned());
        no_tz
            .tables
            .get_mut("users")
            .unwrap()
            .columns
            .insert("updated_at".to_owned(), ts_col);
        let errs = no_tz
            .validate()
            .expect_err("timestamptz without timezone must fail");
        assert!(
            errs.errors()
                .contains(&ValidationError::MissingTimezoneForTimestamptz {
                    table: "users".to_owned(),
                    column: "updated_at".to_owned(),
                    target_type: "timestamptz".to_owned(),
                })
        );

        no_tz.type_policy.timezone = Some("Asia/Shanghai".to_owned());
        no_tz
            .validate()
            .expect("timestamptz with global timezone must pass");

        // 5. zero_date_policy = null_if_nullable contradicts nullable = false
        let mut zero_date_conflict = load_minimal_config();
        let mut dt_col = ColumnMappingConfig::shorthand("date");
        dt_col.source_type = Some("date".to_owned());
        dt_col.nullable = Some(false);
        dt_col.zero_date_policy = Some(ZeroDatePolicy::NullIfNullable);
        zero_date_conflict
            .tables
            .get_mut("users")
            .unwrap()
            .columns
            .insert("joined_on".to_owned(), dt_col);
        let errs = zero_date_conflict
            .validate()
            .expect_err("null_if_nullable on non-nullable column must fail");
        assert!(
            errs.errors()
                .iter()
                .any(|e| matches!(e, ValidationError::InvalidColumnPolicy { column, .. } if column == "joined_on"))
        );

        // 6. require_explicit_columns = true requires PK columns in `columns`
        let mut incomplete = load_minimal_config();
        incomplete
            .tables
            .get_mut("users")
            .unwrap()
            .require_explicit_columns = true;
        let errs = incomplete
            .validate()
            .expect_err("require_explicit_columns without PK mapping must fail");
        assert!(
            errs.errors()
                .contains(&ValidationError::MissingExplicitColumnMapping {
                    table: "users".to_owned(),
                    column: "id".to_owned(),
                })
        );
    }

    #[test]
    fn config_rejects_invalid_numeric_pool_tls_timezone_and_charset_settings() {
        let mut cfg = load_minimal_config();
        cfg.pipeline.batch_size = 0;
        cfg.pipeline.poll_interval_ms = 0;
        cfg.pipeline.retry_max_attempts = 0;
        cfg.pipeline.retention_days = 0;
        cfg.pipeline.retry.initial_delay_ms = 5000;
        cfg.pipeline.retry.max_delay_ms = 1000;
        cfg.pipeline.retry.backoff_multiplier = 0.5;
        cfg.pipeline.retry.jitter_ratio = 1.5;

        cfg.bootstrap.snapshot_batch_size = 0;
        cfg.bootstrap.rate_limit_rows_per_second = 0;
        cfg.resources.max_outbox_backlog = 0;
        cfg.resources.max_outbox_disk_usage_bytes = 0;

        cfg.type_policy.source_charset = "ebcdic_unknown".to_owned();
        cfg.type_policy.timezone = Some("+25:00".to_owned());

        let mysql = cfg.nodes.get_mut("mysql_source").unwrap();
        mysql.port = 0;
        mysql.pool.min_connections = 20;
        mysql.pool.max_connections = 10;
        mysql.pool.idle_timeout_secs = 600;
        mysql.pool.max_lifetime_secs = 300;
        mysql.timeouts.connect_timeout_ms = 0;
        mysql.tls.mode = TlsMode::VerifyFull;
        mysql.tls.client_cert_path = Some("/tmp/client.pem".to_owned());
        mysql.tls.client_key_path = None;

        let errs = cfg
            .validate()
            .expect_err("multiple numeric/TLS/charset/timezone errors must be collected");
        let list = errs.errors();

        assert!(list.iter().any(|e| matches!(
            e,
            ValidationError::InvalidNumericValue { field, .. } if field == "pipeline.batch_size"
        )));
        assert!(list.iter().any(|e| matches!(
            e,
            ValidationError::InvalidNumericValue { field, .. } if field == "pipeline.retry.max_delay_ms"
        )));
        assert!(list.iter().any(|e| matches!(
            e,
            ValidationError::InvalidNumericValue { field, .. } if field == "pipeline.retry.jitter_ratio"
        )));
        assert!(list.iter().any(|e| matches!(
            e,
            ValidationError::InvalidNumericValue { field, .. } if field == "bootstrap.snapshot_batch_size"
        )));
        assert!(list.iter().any(|e| matches!(
            e,
            ValidationError::InvalidNumericValue { field, .. } if field == "resources.max_outbox_backlog"
        )));
        assert!(list.iter().any(|e| matches!(
            e,
            ValidationError::InvalidPort { node, port: 0 } if node == "mysql_source"
        )));
        assert!(list.iter().any(|e| matches!(
            e,
            ValidationError::InvalidNumericValue { field, .. }
            if field == "nodes.mysql_source.pool.min_connections"
        )));
        assert!(list.iter().any(|e| matches!(
            e,
            ValidationError::InvalidNumericValue { field, .. }
            if field == "nodes.mysql_source.pool.max_lifetime_secs"
        )));
        assert!(list.iter().any(|e| matches!(
            e,
            ValidationError::InvalidTlsConfig { node, .. } if node == "mysql_source"
        )));
        assert!(list.iter().any(|e| matches!(
            e,
            ValidationError::InvalidCharset { field, .. } if field == "type_policy.source_charset"
        )));
        assert!(list.iter().any(|e| matches!(
            e,
            ValidationError::InvalidTimezone { field, .. } if field == "type_policy.timezone"
        )));
    }

    #[test]
    fn config_requires_the_mapped_primary_key_as_conflict_target() {
        let mut config = parse_from_str(include_str!("../../config.example.toml")).unwrap();
        config.tables.get_mut("users").unwrap().conflict_key = Some(vec!["email".into()]);
        let errors = config.validate().unwrap_err();
        assert!(errors.errors().iter().any(|error| matches!(
            error, ValidationError::ConflictKeyMismatch { table, .. } if table == "users"
        )));
    }

    #[test]
    fn config_accepts_decimal_28_and_rejects_rounding_and_overflow() {
        let example = include_str!("../../config.example.toml");
        let at_limit = example.replace("(18,4)", "(28,4)");
        load_from_str(&at_limit).unwrap();

        for policy in ["error", "round"] {
            let invalid = at_limit.replace("decimal(28,4)", "decimal(29,4)").replace(
                "decimal_overflow_policy = \"error\"",
                &format!("decimal_overflow_policy = \"{policy}\""),
            );
            let ConfigError::Validation(errors) = load_from_str(&invalid).unwrap_err() else {
                panic!("expected semantic validation errors");
            };
            assert!(errors.errors().iter().any(|error| matches!(error, ValidationError::InvalidSourceType { reason, .. } if reason.contains("maximum of 28"))));
            assert_eq!(
                errors.errors().iter().any(|error| matches!(
                    error,
                    ValidationError::DecimalRoundingUnsupported { .. }
                )),
                policy == "round"
            );
        }

        let narrow_target = at_limit.replace("numeric(28,4)", "numeric(28,3) ");
        assert!(matches!(
            load_from_str(&narrow_target),
            Err(ConfigError::Validation(_))
        ));
    }

    #[test]
    fn config_parse_diagnostics_omit_the_original_password() {
        let input = "[nodes.src]\npassword = [\"config-test-secret\"]\n";
        let error = load_from_str(input).unwrap_err();
        assert!(matches!(error, ConfigError::TomlParse { .. }));
        assert!(!format!("{error:?} {error}").contains("config-test-secret"));
        assert!(std::error::Error::source(&error).is_none());
    }

    #[test]
    fn config_rejects_unknown_toml_fields_and_missing_files() {
        let with_typo = format!("{SPEC_MINIMAL_TOML}\nunknown_top_level = true\n");
        let err = load_from_str(&with_typo).expect_err("unknown TOML fields must fail");
        assert!(matches!(err, ConfigError::TomlParse { .. }));

        let io_err = load_from_file("/nonexistent/path/to/bifrost-missing.toml")
            .expect_err("missing file must return ConfigError::Io");
        assert!(matches!(io_err, ConfigError::Io { .. }));
    }

    const V2_BASE_TOML: &str = r#"
version = 2

[pipeline]
id = "v2-sync"
batch_size = 200
poll_interval_ms = 250
retry_max_attempts = 5

[nodes.mysql_main]
driver = "mysql55"
host = "127.0.0.1"
port = 3306
database = "app"
username = "sync"
password = "CHANGE_ME"

[nodes.pg_main]
driver = "postgres"
host = "127.0.0.1"
port = 5432
database = "app"
username = "sync"
password = "CHANGE_ME"
schema = "mirror"

[links.mysql_to_pg]
source_node = "mysql_main"
target_node = "pg_main"
enabled = true
include_tables = ["*"]
exclude_tables = ["audit_log"]
batch_size = 100
poll_interval_ms = 100
retry_max_attempts = 3

[links.pg_to_mysql]
source_node = "pg_main"
target_node = "mysql_main"
enabled = true
include_tables = ["users", "orders", "order_*"]

[tables.users]
mysql_table = "users"
pg_table = "users"
primary_key = ["id"]

[tables.orders]
mysql_table = "orders"
pg_table = "orders"
primary_key = ["id"]
depends_on = ["users"]

[tables.order_items]
mysql_table = "order_items"
pg_table = "order_items"
primary_key = ["id"]
depends_on = ["orders"]

[tables.price_list]
mysql_table = "price_list"
pg_table = "price_list"
primary_key = ["sku"]

[tables.audit_log]
enabled = false
mysql_table = "audit_log"
pg_table = "audit_log"
primary_key = ["id"]
"#;

    #[test]
    fn v2_config_parses_groups_audit_node_link_overrides_and_sync_shapes() {
        let loaded = load_from_str_with_warnings(V2_BASE_TOML).expect("valid v2 config must load");
        assert!(loaded.warnings.is_empty());
        let cfg = loaded.config;

        assert_eq!(cfg.version, 2);
        assert_eq!(cfg.node_group("mysql_main"), Some("mysql_main"));
        assert_eq!(cfg.node_group("pg_main"), Some("pg_main"));
        assert_eq!(cfg.audit_node_id(), Some("pg_main"));
        assert_eq!(cfg.mysql_node().map(|(id, _)| id), Some("mysql_main"));
        assert_eq!(cfg.pg_node().map(|(id, _)| id), Some("pg_main"));

        assert_eq!(cfg.link_batch_size("mysql_to_pg"), 100);
        assert_eq!(cfg.link_poll_interval_ms("mysql_to_pg"), 100);
        assert_eq!(cfg.link_retry_max_attempts("mysql_to_pg"), 3);
        assert_eq!(cfg.link_batch_size("pg_to_mysql"), 200);
        assert_eq!(cfg.link_poll_interval_ms("pg_to_mysql"), 250);
        assert_eq!(cfg.link_retry_max_attempts("pg_to_mysql"), 5);

        assert_eq!(
            cfg.effective_tables_for_link("mysql_to_pg"),
            vec!["users", "orders", "order_items", "price_list"]
        );
        assert_eq!(
            cfg.effective_tables_for_link("pg_to_mysql"),
            vec!["users", "orders", "order_items"]
        );

        assert_eq!(cfg.table_sync_shape("users"), TableSyncShape::Bidirectional);
        assert_eq!(
            cfg.table_sync_shape("orders"),
            TableSyncShape::Bidirectional
        );
        assert_eq!(
            cfg.table_sync_shape("order_items"),
            TableSyncShape::Bidirectional
        );
        assert_eq!(
            cfg.table_sync_shape("price_list"),
            TableSyncShape::OneWay {
                link_id: "mysql_to_pg".to_owned(),
                source_node: "mysql_main".to_owned(),
                target_node: "pg_main".to_owned(),
            }
        );
        assert_eq!(cfg.table_sync_shape("audit_log"), TableSyncShape::Disabled);

        let mysql_captures = cfg.expected_capture_tables("mysql_main");
        assert_eq!(mysql_captures.len(), 4);
        let pg_captures = cfg.expected_capture_tables("pg_main");
        assert_eq!(pg_captures.len(), 3);
    }

    #[test]
    fn v2_forbids_mixing_v1_and_v2_keys() {
        let v1_with_links = format!(
            "{SPEC_MINIMAL_TOML}\n[links.extra]\nsource_node = \"mysql_source\"\ntarget_node = \"pg_target\"\n"
        );
        assert!(matches!(
            load_from_str(&v1_with_links),
            Err(ConfigError::MixedSchemaVersions { version: 1, .. })
        ));

        let v1_with_group = SPEC_MINIMAL_TOML.replace(
            "driver = \"mysql55\"",
            "driver = \"mysql55\"\ngroup = \"g_mysql\"",
        );
        assert!(matches!(
            load_from_str(&v1_with_group),
            Err(ConfigError::MixedSchemaVersions { version: 1, .. })
        ));

        let v1_with_audit = SPEC_MINIMAL_TOML.replace(
            "id = \"mysql-to-pg\"",
            "id = \"mysql-to-pg\"\naudit_node = \"pg_target\"",
        );
        assert!(matches!(
            load_from_str(&v1_with_audit),
            Err(ConfigError::MixedSchemaVersions { version: 1, .. })
        ));

        let v1_with_v2_table_keys = SPEC_MINIMAL_TOML.replace(
            "source = \"users\"",
            "source = \"users\"\nmysql_table = \"users\"",
        );
        assert!(matches!(
            load_from_str(&v1_with_v2_table_keys),
            Err(ConfigError::MixedSchemaVersions { version: 1, .. })
        ));

        let v2_with_mode = V2_BASE_TOML.replace(
            "id = \"v2-sync\"",
            "id = \"v2-sync\"\nmode = \"bidirectional\"",
        );
        assert!(matches!(
            load_from_str(&v2_with_mode),
            Err(ConfigError::MixedSchemaVersions { version: 2, .. })
        ));

        let v2_with_v1_table = V2_BASE_TOML.replace(
            "mysql_table = \"users\"",
            "mysql_table = \"users\"\nsource = \"users\"",
        );
        assert!(matches!(
            load_from_str(&v2_with_v1_table),
            Err(ConfigError::MixedSchemaVersions { version: 2, .. })
        ));
    }

    #[test]
    fn v2_rejects_invalid_topologies_reserved_keys_and_non_pg_audit_node() {
        // 1. V2-reserved keys in [links.<id>]
        for reserved in [
            "source_group = \"g1\"",
            "target_group = \"g2\"",
            "relay = true",
            "allow_relay = true",
        ] {
            let input = V2_BASE_TOML.replace(
                "exclude_tables = [\"audit_log\"]",
                &format!("exclude_tables = [\"audit_log\"]\n{reserved}"),
            );
            let err = load_from_str(&input).expect_err("V2-reserved key must fail");
            assert!(
                matches!(
                    err,
                    ConfigError::Validation(ref errs)
                    if errs.errors().iter().any(|e| matches!(e, ValidationError::ReservedV2Option { .. }))
                ),
                "expected ReservedV2Option for {reserved}, got {err}"
            );
        }

        // 2. Duplicate link direction
        let dup_dir = V2_BASE_TOML.replace(
            "source_node = \"pg_main\"\ntarget_node = \"mysql_main\"",
            "source_node = \"mysql_main\"\ntarget_node = \"pg_main\"",
        );
        assert!(matches!(
            load_from_str(&dup_dir),
            Err(ConfigError::Validation(ref errs))
            if errs.errors().iter().any(|e| matches!(e, ValidationError::DuplicateLinkDirection { .. }))
        ));

        // 3. Third link rejected
        let three_links = format!(
            "{V2_BASE_TOML}\n[links.third]\nsource_node = \"mysql_main\"\ntarget_node = \"pg_main\"\n"
        );
        assert!(matches!(
            load_from_str(&three_links),
            Err(ConfigError::Validation(ref errs))
            if errs.errors().iter().any(|e| matches!(e, ValidationError::TooManyLinks { found: 3 }))
        ));

        // 4. All links disabled rejected
        let no_enabled = V2_BASE_TOML.replace("enabled = true", "enabled = false");
        assert!(matches!(
            load_from_str(&no_enabled),
            Err(ConfigError::Validation(ref errs))
            if errs.errors().iter().any(|e| matches!(e, ValidationError::NoEnabledLinks))
        ));

        // 5. Duplicate group across nodes rejected
        let dup_group = V2_BASE_TOML
            .replace(
                "driver = \"mysql55\"",
                "driver = \"mysql55\"\ngroup = \"shared_group\"",
            )
            .replace(
                "driver = \"postgres\"",
                "driver = \"postgres\"\ngroup = \"shared_group\"",
            );
        assert!(matches!(
            load_from_str(&dup_group),
            Err(ConfigError::Validation(ref errs))
            if errs.errors().iter().any(|e| matches!(e, ValidationError::DuplicateNodeGroup { .. }))
        ));

        // 6. Non-PG audit_node rejected
        let bad_audit = V2_BASE_TOML.replace(
            "id = \"v2-sync\"",
            "id = \"v2-sync\"\naudit_node = \"mysql_main\"",
        );
        assert!(matches!(
            load_from_str(&bad_audit),
            Err(ConfigError::Validation(ref errs))
            if errs.errors().iter().any(|e| matches!(e, ValidationError::InvalidAuditNode { .. }))
        ));

        // 7. Node ID exceeding 128 UTF-8 bytes rejected, <= 128 UTF-8 bytes accepted
        let long_id = "n".repeat(129);
        let too_long_node = V2_BASE_TOML.replace("mysql_main", &long_id);
        assert!(matches!(
            load_from_str(&too_long_node),
            Err(ConfigError::Validation(ref errs))
            if errs.errors().iter().any(|e| matches!(e, ValidationError::InvalidIdentifier { .. }))
        ));

        let utf8_id = "主库-01";
        let utf8_node = V2_BASE_TOML
            .replace("[nodes.mysql_main]", &format!("[nodes.\"{utf8_id}\"]"))
            .replace("\"mysql_main\"", &format!("\"{utf8_id}\""));
        let utf8_cfg =
            load_from_str(&utf8_node).expect("valid UTF-8 node ID <= 128 bytes must pass");
        assert!(utf8_cfg.nodes.contains_key(utf8_id));
    }

    #[test]
    fn v2_table_selection_wildcards_unmatched_empty_and_fk_closure() {
        // 1. Question mark wildcard & exclude wins
        assert!(matches_table_pattern("order_?", "order_1"));
        assert!(!matches_table_pattern("order_?", "order_12"));
        assert!(matches_table_pattern("order_*", "order_items"));

        // 2. Unmatched include/exclude pattern rejected (D-10)
        let typo_include = V2_BASE_TOML.replace(
            "include_tables = [\"users\", \"orders\", \"order_*\"]",
            "include_tables = [\"users\", \"nonexistent_tbl\"]",
        );
        assert!(matches!(
            load_from_str(&typo_include),
            Err(ConfigError::Validation(ref errs))
            if errs.errors().iter().any(|e| matches!(e, ValidationError::UnmatchedTablePattern { list: "include_tables", .. }))
        ));

        let typo_exclude = V2_BASE_TOML.replace(
            "exclude_tables = [\"audit_log\"]",
            "exclude_tables = [\"audit_log\", \"missing_*\"]",
        );
        assert!(matches!(
            load_from_str(&typo_exclude),
            Err(ConfigError::Validation(ref errs))
            if errs.errors().iter().any(|e| matches!(e, ValidationError::UnmatchedTablePattern { list: "exclude_tables", .. }))
        ));

        // 3. Enabled link with empty effective table set rejected
        let empty_effective = V2_BASE_TOML.replace(
            "include_tables = [\"users\", \"orders\", \"order_*\"]",
            "include_tables = [\"audit_log\"]",
        );
        assert!(matches!(
            load_from_str(&empty_effective),
            Err(ConfigError::Validation(ref errs))
            if errs.errors().iter().any(|e| matches!(e, ValidationError::EmptyLinkEffectiveTables { link } if link == "pg_to_mysql"))
        ));

        // 4. Static FK closure check on depends_on per link (D-4)
        let broken_fk = V2_BASE_TOML.replace(
            "include_tables = [\"users\", \"orders\", \"order_*\"]",
            "include_tables = [\"users\", \"order_items\"]",
        );
        assert!(matches!(
            load_from_str(&broken_fk),
            Err(ConfigError::Validation(ref errs))
            if errs.errors().iter().any(|e| matches!(
                e,
                ValidationError::MissingFkDependencyInLink { link, table, dependency }
                if link == "pg_to_mysql" && table == "order_items" && dependency == "orders"
            ))
        ));

        // Disabling the parent table while child remains enabled on a link also fails FK closure
        let disabled_parent =
            V2_BASE_TOML.replace("[tables.orders]", "[tables.orders]\nenabled = false");
        assert!(matches!(
            load_from_str(&disabled_parent),
            Err(ConfigError::Validation(ref errs))
            if errs.errors().iter().any(|e| matches!(
                e,
                ValidationError::MissingFkDependencyInLink { table, dependency, .. }
                if table == "order_items" && dependency == "orders"
            ))
        ));
    }

    #[test]
    fn v2_unused_conflict_warning_and_scoped_shared_pk_collision_risk() {
        let with_oneway_conflict =
            format!("{V2_BASE_TOML}\n[tables.price_list.conflict]\nresolve_type = \"manual\"\n");
        let loaded = load_from_str_with_warnings(&with_oneway_conflict)
            .expect("conflict override on one-way table should warn, not fail");
        assert!(
            loaded
                .warnings
                .iter()
                .any(|w| w.contains("price_list") && w.contains("one-way"))
        );
        let explain = loaded.config.explain();
        let price_explain = explain
            .tables
            .iter()
            .find(|t| t.logical_name == "price_list")
            .unwrap();
        assert!(price_explain.unused_conflict_config);

        // Shared PK collision risk: required on bidirectional `users`, NOT required on one-way `price_list`
        let generated = PrimaryKeyGeneration {
            generated_columns: vec!["id".into()],
        };
        assert!(matches!(
            loaded
                .config
                .check_shared_pk_collision_risk("users", &generated, &generated),
            Err(SyncError::ConfigurationError(_))
        ));
        loaded
            .config
            .check_shared_pk_collision_risk("price_list", &generated, &generated)
            .expect("one-way table must not require acknowledge_shared_pk_collision_risk");
    }
}
