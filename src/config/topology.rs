//! Topology model, table selection, wildcard matching, and `config explain`
//! projection for Bifrost (`SPEC.md` §§ 2.3, 2.4, 4.2, 12.1, 13).

use std::collections::BTreeSet;
use std::fmt::Write as _;

use serde::{Deserialize, Deserializer, Serialize};

use crate::config::{DbDriver, SyncConfig, TableConflictConfig};

/// Marker type used to detect V2-reserved options (such as `source_group`,
/// `target_group`, `relay`, `allow_relay`) during deserialization so the
/// validator can emit explicit diagnostics instead of generic parse errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ReservedV2Option;

impl<'de> Deserialize<'de> for ReservedV2Option {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let _ = serde::de::IgnoredAny::deserialize(deserializer)?;
        Ok(Self)
    }
}

/// Directed synchronization channel connecting a source node to a target node
/// (`[links.<link_id>]`, `SPEC.md` §§ 2.3, 13.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkConfig {
    /// Source node ID matching a key in `[nodes]`.
    pub source_node: String,
    /// Target node ID matching a key in `[nodes]`.
    pub target_node: String,
    /// Whether this directed link is active (`true` by default).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Logical table patterns included on this link (`["*"]` by default).
    #[serde(default = "default_include_tables")]
    pub include_tables: Vec<String>,
    /// Logical table patterns excluded from this link (exclude wins).
    #[serde(default)]
    pub exclude_tables: Vec<String>,
    /// Optional per-link batch size override (defaults to `[pipeline].batch_size`).
    #[serde(default)]
    pub batch_size: Option<usize>,
    /// Optional per-link poll interval override in ms (defaults to `[pipeline].poll_interval_ms`).
    #[serde(default)]
    pub poll_interval_ms: Option<u64>,
    /// Optional per-link max retry attempts override (defaults to `[pipeline].retry_max_attempts`).
    #[serde(default)]
    pub retry_max_attempts: Option<u32>,
    #[serde(default, skip_serializing)]
    pub(crate) source_group: Option<ReservedV2Option>,
    #[serde(default, skip_serializing)]
    pub(crate) target_group: Option<ReservedV2Option>,
    #[serde(default, skip_serializing)]
    pub(crate) relay: Option<ReservedV2Option>,
    #[serde(default, skip_serializing)]
    pub(crate) allow_relay: Option<ReservedV2Option>,
}

impl LinkConfig {
    /// Creates an enabled link with `include_tables = ["*"]` and no exclusions.
    pub fn new(source_node: impl Into<String>, target_node: impl Into<String>) -> Self {
        Self {
            source_node: source_node.into(),
            target_node: target_node.into(),
            enabled: true,
            include_tables: default_include_tables(),
            exclude_tables: Vec::new(),
            batch_size: None,
            poll_interval_ms: None,
            retry_max_attempts: None,
            source_group: None,
            target_group: None,
            relay: None,
            allow_relay: None,
        }
    }

    /// Returns any V2-reserved options present on this link.
    pub fn reserved_fields_present(&self) -> Vec<&'static str> {
        let mut fields = Vec::new();
        if self.source_group.is_some() {
            fields.push("source_group");
        }
        if self.target_group.is_some() {
            fields.push("target_group");
        }
        if self.relay.is_some() {
            fields.push("relay");
        }
        if self.allow_relay.is_some() {
            fields.push("allow_relay");
        }
        fields
    }
}

/// Derived synchronization shape for a declared logical table (`SPEC.md` §§ 2.3, 2.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "shape", rename_all = "snake_case")]
pub enum TableSyncShape {
    /// Enabled on both opposite-direction links.
    Bidirectional,
    /// Enabled on exactly one directed link.
    OneWay {
        link_id: String,
        source_node: String,
        target_node: String,
    },
    /// Globally disabled or not selected by any enabled link.
    Disabled,
}

impl TableSyncShape {
    /// Returns `true` if the table is synchronized bidirectionally.
    pub fn is_bidirectional(&self) -> bool {
        matches!(self, Self::Bidirectional)
    }

    /// Returns `true` if the table is synchronized in one direction only.
    pub fn is_one_way(&self) -> bool {
        matches!(self, Self::OneWay { .. })
    }

    /// Returns `true` if the table is disabled or unselected on all enabled links.
    pub fn is_disabled(&self) -> bool {
        matches!(self, Self::Disabled)
    }
}

/// Capture trigger installation expectation for a selected table on a source node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureTableExpectation {
    pub logical_name: String,
    pub schema: String,
    pub physical_table: String,
    pub link_id: String,
    pub target_node: String,
    pub sync_shape: TableSyncShape,
}

/// Declared table that must NOT have managed capture triggers on a node (`SPEC.md` §2.4 #6).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnselectedCaptureTable {
    pub logical_name: String,
    pub schema: String,
    pub physical_table: String,
    pub reason: String,
}

/// Node topology summary produced by [`SyncConfig::explain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeExplain {
    pub id: String,
    pub driver: DbDriver,
    pub group: String,
}

/// Per-link routing summary produced by [`SyncConfig::explain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkExplain {
    pub id: String,
    pub source_node: String,
    pub target_node: String,
    pub enabled: bool,
    pub effective_tables: Vec<String>,
    pub excluded_tables: Vec<String>,
    pub batch_size: usize,
    pub poll_interval_ms: u64,
    pub retry_max_attempts: u32,
}

/// Per-table routing and sync-shape summary produced by [`SyncConfig::explain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableExplain {
    pub logical_name: String,
    pub enabled: bool,
    pub mysql_schema: Option<String>,
    pub mysql_table: String,
    pub pg_schema: String,
    pub pg_table: String,
    pub sync_shape: TableSyncShape,
    pub unused_conflict_config: bool,
}

/// Per-node capture install/uninstall expectations produced by [`SyncConfig::explain`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeCaptureExpectation {
    pub node_id: String,
    pub driver: DbDriver,
    pub install: Vec<CaptureTableExpectation>,
    pub uninstall: Vec<UnselectedCaptureTable>,
}

/// Structured explanation of resolved v2 topology, table routing, capture expectations,
/// and configuration warnings (`SPEC.md` §§ 2.4, 12.1, 13.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigExplain {
    pub pipeline_id: String,
    pub config_version: u32,
    pub source_version: u32,
    pub audit_node: Option<String>,
    pub nodes: Vec<NodeExplain>,
    pub links: Vec<LinkExplain>,
    pub tables: Vec<TableExplain>,
    pub capture_expectations: Vec<NodeCaptureExpectation>,
    pub warnings: Vec<String>,
}

impl ConfigExplain {
    /// Renders a human-readable report suitable for `bifrost config explain`.
    pub fn format_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "Pipeline: {} (version={}, source_version={}, audit_node={})",
            self.pipeline_id,
            self.config_version,
            self.source_version,
            self.audit_node.as_deref().unwrap_or("<none>")
        );

        let _ = writeln!(out, "\nNodes:");
        for node in &self.nodes {
            let _ = writeln!(
                out,
                "  - {} (driver={}, group={})",
                node.id, node.driver, node.group
            );
        }

        let _ = writeln!(out, "\nLinks:");
        for link in &self.links {
            let status = if link.enabled { "enabled" } else { "disabled" };
            let effective = if link.effective_tables.is_empty() {
                "<none>".to_owned()
            } else {
                link.effective_tables.join(", ")
            };
            let _ = writeln!(
                out,
                "  - {} [{}]: {} -> {} | effective_tables=[{}] (batch_size={}, poll_interval_ms={}, retry_max_attempts={})",
                link.id,
                status,
                link.source_node,
                link.target_node,
                effective,
                link.batch_size,
                link.poll_interval_ms,
                link.retry_max_attempts,
            );
        }

        let _ = writeln!(out, "\nTables:");
        for table in &self.tables {
            let shape = match &table.sync_shape {
                TableSyncShape::Bidirectional => "bidirectional".to_owned(),
                TableSyncShape::OneWay {
                    link_id,
                    source_node,
                    target_node,
                } => format!("one_way ({link_id}: {source_node} -> {target_node})"),
                TableSyncShape::Disabled => "disabled".to_owned(),
            };
            let unused = if table.unused_conflict_config {
                " [unused: conflict override ignored]"
            } else {
                ""
            };
            let mysql_qual = table
                .mysql_schema
                .as_deref()
                .map(|s| format!("{s}.{}", table.mysql_table))
                .unwrap_or_else(|| table.mysql_table.clone());
            let _ = writeln!(
                out,
                "  - {} (enabled={}): {} <-> {}.{} | shape={}{}",
                table.logical_name,
                table.enabled,
                mysql_qual,
                table.pg_schema,
                table.pg_table,
                shape,
                unused,
            );
        }

        let _ = writeln!(out, "\nCapture Expectations:");
        for node_cap in &self.capture_expectations {
            let _ = writeln!(out, "  - {} ({}):", node_cap.node_id, node_cap.driver);
            if node_cap.install.is_empty() {
                let _ = writeln!(out, "      install: <none>");
            } else {
                let items: Vec<String> = node_cap
                    .install
                    .iter()
                    .map(|item| {
                        let mode = if item.sync_shape.is_bidirectional() {
                            "bidirectional"
                        } else {
                            "one_way"
                        };
                        format!("{}.{} ({mode})", item.schema, item.physical_table)
                    })
                    .collect();
                let _ = writeln!(out, "      install: {}", items.join(", "));
            }
            if node_cap.uninstall.is_empty() {
                let _ = writeln!(out, "      uninstall/unmanaged: <none>");
            } else {
                let items: Vec<String> = node_cap
                    .uninstall
                    .iter()
                    .map(|item| {
                        format!("{}.{} ({})", item.schema, item.physical_table, item.reason)
                    })
                    .collect();
                let _ = writeln!(out, "      uninstall/unmanaged: {}", items.join(", "));
            }
        }

        if !self.warnings.is_empty() {
            let _ = writeln!(out, "\nWarnings:");
            for warning in &self.warnings {
                let _ = writeln!(out, "  - {warning}");
            }
        }

        out
    }
}

/// Matches a logical table name against a `SPEC.md` §2.4 glob pattern supporting
/// only `*` (zero or more chars) and `?` (single char).
pub fn matches_table_pattern(pattern: &str, table: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = table.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut match_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            match_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            match_ti += 1;
            ti = match_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }

    pi == p.len()
}

/// Computes `declared ∩ enabled ∩ include − exclude` for a single link,
/// preserving declaration order from `[tables]`.
pub(crate) fn effective_tables_for_link(config: &SyncConfig, link: &LinkConfig) -> Vec<String> {
    if !link.enabled {
        return Vec::new();
    }
    config
        .tables
        .keys()
        .filter(|name| {
            config.is_table_enabled(name)
                && link
                    .include_tables
                    .iter()
                    .any(|pat| matches_table_pattern(pat, name))
                && !link
                    .exclude_tables
                    .iter()
                    .any(|pat| matches_table_pattern(pat, name))
        })
        .cloned()
        .collect()
}

/// Returns `true` if a table specifies any per-table `[tables.<t>.conflict]` override.
pub(crate) fn has_table_conflict_override(conflict: &TableConflictConfig) -> bool {
    conflict.detect_type.is_some()
        || conflict.resolve_type.is_some()
        || conflict.preferred_node.is_some()
        || conflict.max_clock_skew_ms.is_some()
}

/// Collects warnings for unused `[tables.<t>.conflict]` overrides on one-way or disabled tables.
pub(crate) fn collect_unused_conflict_warnings(config: &SyncConfig) -> Vec<String> {
    let mut warnings = Vec::new();
    for (name, table) in &config.tables {
        if has_table_conflict_override(&table.conflict) {
            let shape = config.table_sync_shape(name);
            if !shape.is_bidirectional() {
                let kind = if shape.is_one_way() {
                    "one-way"
                } else {
                    "disabled"
                };
                warnings.push(format!(
                    "[tables.{name}.conflict] is configured on {kind} table '{name}' and will be ignored"
                ));
            }
        }
    }
    warnings
}

/// Projects the full [`ConfigExplain`] summary from a validated [`SyncConfig`].
pub(crate) fn build_explain(config: &SyncConfig, mut warnings: Vec<String>) -> ConfigExplain {
    for w in collect_unused_conflict_warnings(config) {
        if !warnings.contains(&w) {
            warnings.push(w);
        }
    }

    let nodes = config
        .nodes
        .iter()
        .map(|(id, node)| NodeExplain {
            id: id.clone(),
            driver: node.driver.clone(),
            group: config.node_group(id).unwrap_or(id).to_owned(),
        })
        .collect();

    let links = config
        .links
        .iter()
        .map(|(id, link)| {
            let effective = effective_tables_for_link(config, link);
            let effective_set: BTreeSet<&str> = effective.iter().map(String::as_str).collect();
            let excluded = config
                .tables
                .keys()
                .filter(|name| !effective_set.contains(name.as_str()))
                .cloned()
                .collect();
            LinkExplain {
                id: id.clone(),
                source_node: link.source_node.clone(),
                target_node: link.target_node.clone(),
                enabled: link.enabled,
                effective_tables: effective,
                excluded_tables: excluded,
                batch_size: link.batch_size.unwrap_or(config.pipeline.batch_size),
                poll_interval_ms: link
                    .poll_interval_ms
                    .unwrap_or(config.pipeline.poll_interval_ms),
                retry_max_attempts: link
                    .retry_max_attempts
                    .unwrap_or(config.pipeline.retry_max_attempts),
            }
        })
        .collect();

    let tables = config
        .tables
        .iter()
        .map(|(name, table)| {
            let shape = config.table_sync_shape(name);
            let unused_conflict_config =
                has_table_conflict_override(&table.conflict) && !shape.is_bidirectional();
            TableExplain {
                logical_name: name.clone(),
                enabled: config.is_table_enabled(name),
                mysql_schema: config.effective_mysql_schema(table).map(str::to_owned),
                mysql_table: table.mysql_table().to_owned(),
                pg_schema: config.effective_pg_schema(table).to_owned(),
                pg_table: table.pg_table().to_owned(),
                sync_shape: shape,
                unused_conflict_config,
            }
        })
        .collect();

    let capture_expectations = config
        .nodes
        .iter()
        .map(|(node_id, node)| {
            let install = config.expected_capture_tables(node_id);
            let installed_names: BTreeSet<&str> =
                install.iter().map(|c| c.logical_name.as_str()).collect();
            let uninstall = config
                .tables
                .iter()
                .filter(|(name, _)| !installed_names.contains(name.as_str()))
                .filter_map(|(name, table)| {
                    let (schema, physical_table) = config.physical_table_for_node(name, node_id)?;
                    let reason = if !config.is_table_enabled(name) {
                        "table disabled".to_owned()
                    } else if config
                        .enabled_links()
                        .into_iter()
                        .all(|(_, l)| l.source_node != *node_id)
                    {
                        "no enabled outbound link from node".to_owned()
                    } else {
                        let _ = table;
                        "excluded from outbound link(s)".to_owned()
                    };
                    Some(UnselectedCaptureTable {
                        logical_name: name.clone(),
                        schema,
                        physical_table,
                        reason,
                    })
                })
                .collect();
            NodeCaptureExpectation {
                node_id: node_id.clone(),
                driver: node.driver.clone(),
                install,
                uninstall,
            }
        })
        .collect();

    ConfigExplain {
        pipeline_id: config.pipeline.id.clone(),
        config_version: config.version,
        source_version: config.loaded_version(),
        audit_node: config.audit_node_id().map(str::to_owned),
        nodes,
        links,
        tables,
        capture_expectations,
        warnings,
    }
}

const fn default_true() -> bool {
    true
}

fn default_include_tables() -> Vec<String> {
    vec!["*".to_owned()]
}
