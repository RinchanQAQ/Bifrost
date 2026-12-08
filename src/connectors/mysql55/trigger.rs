//! MySQL 5.5 capture trigger generation and lifecycle management.

use std::collections::{BTreeSet, HashSet};

use mysql_async::{Conn, prelude::Queryable};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::config::{DbDriver, SyncConfig};
use crate::core::errors::{SyncError, SyncResult, TransactionKind};
use crate::core::metadata::{
    ColumnSchema, TableSchema, TriggerFingerprint, TriggerInfo, TriggerTiming,
};
use crate::core::models::{EventScope, MAX_PK_CONTENT_BYTES, OpType, PkTypeTag};
use crate::core::row_payload::RowTypeTag;
use crate::core::traits::DdlDialect;

use super::dialect::{
    BIDIRECTIONAL_OUTBOX_COLUMNS, CAPTURE_VERSIONS_TABLE, MySql55Dialect, MySql55RowLayout,
    OUTBOX_META_TABLE, OUTBOX_TABLE, TRIGGER_REGISTRY_TABLE, TriggerRow,
};

const SQL_MODE: &str = "STRICT_ALL_TABLES,NO_BACKSLASH_ESCAPES";
const CLIENT_CHARSET: &str = "utf8mb4";
const CONNECTION_COLLATION: &str = "utf8mb4_bin";
const TRIGGER_COLUMNS: &str = "TRIGGER_SCHEMA, TRIGGER_NAME, EVENT_OBJECT_SCHEMA, \
    EVENT_OBJECT_TABLE, ACTION_TIMING, EVENT_MANIPULATION, ACTION_STATEMENT, DEFINER, \
    SQL_MODE, CHARACTER_SET_CLIENT, COLLATION_CONNECTION, DATABASE_COLLATION";

const UPGRADE_STATE_TABLE: &str = "sync_capture_upgrade_state";
const UPGRADE_PIPELINE_SENTINEL: &str = "*";
const TRIGGER_FINGERPRINT_ACTIVE_TAG: u8 = 1;
const TRIGGER_FINGERPRINT_PENDING_TAG: u8 = 2;
/// Locates engine-managed capture triggers; ownership still requires a registry fingerprint.
const TRIGGER_NAME_PREFIX: &str = "bifrost_";
/// Present only in bidirectional capture bodies (the replication-writer scope check).
const BIDIRECTIONAL_GUARD_MARKER: &str = "Bifrost writer scope mismatch";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerLifecycleAction {
    Inspect,
    Install,
    Verify,
    Uninstall,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureMode {
    OneWay,
    Bidirectional,
}

/// Strategy for handling pre-existing one-way Outbox rows during an upgrade to bidirectional.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyOutboxPolicy {
    /// Require all existing `sync_outbox` rows to be `ACKED` (`status = 1`) before switching.
    RequireDrained,
    /// Move any remaining un-ACKed legacy events into a dedicated generation-scoped archive
    /// table and advance `sync_outbox_meta.source_generation` to `new_scope.source_generation`.
    IsolateLegacyGeneration,
}

/// Reentrant upgrade plan from an existing one-way MySQL capture setup to bidirectional.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureUpgradePlan {
    pub old_scope: EventScope,
    pub new_scope: EventScope,
    pub outbox_policy: LegacyOutboxPolicy,
}

impl CaptureUpgradePlan {
    /// Validate generation invariants for the selected legacy outbox handling policy.
    pub fn validate(&self) -> TriggerResult<()> {
        if self.old_scope.pipeline_id != self.new_scope.pipeline_id
            || self.old_scope.source_node_id != self.new_scope.source_node_id
            || self.old_scope.source_generation == 0
            || self.new_scope.source_generation == 0
        {
            return Err(SyncError::ConfigurationError(
                "upgrade plan scopes must share pipeline_id and source_node_id".into(),
            )
            .into());
        }
        match self.outbox_policy {
            LegacyOutboxPolicy::RequireDrained
                if self.old_scope.source_generation != self.new_scope.source_generation =>
            {
                Err(SyncError::ConfigurationError(
                    "RequireDrained upgrade keeps the active source_generation".into(),
                )
                .into())
            }
            LegacyOutboxPolicy::IsolateLegacyGeneration
                if self.new_scope.source_generation <= self.old_scope.source_generation =>
            {
                Err(SyncError::ConfigurationError(
                    "IsolateLegacyGeneration upgrade requires a strictly newer source_generation"
                        .into(),
                )
                .into())
            }
            _ => Ok(()),
        }
    }
}

/// Every MySQL table one pipeline manages, derived from the complete configuration rather than
/// from a caller-chosen subset. Pipeline upgrades combine it with the trigger registry and a
/// live `bifrost_` prefix scan into the authoritative capture inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredCaptureTables {
    pipeline_id: String,
    source_node_id: String,
    tables: BTreeSet<(String, String)>,
}

impl ConfiguredCaptureTables {
    /// Collects the MySQL source table of every `[tables.*]` mapping.
    pub fn from_config(config: &SyncConfig) -> SyncResult<Self> {
        if let Some(node) = config.source_node()
            && node.driver != DbDriver::Mysql55
        {
            return Err(SyncError::ConfigurationError(
                "capture inventory requires a MySQL 5.5 source node".into(),
            ));
        }
        let mut tables = BTreeSet::new();
        for (name, table) in &config.tables {
            let schema = config.effective_source_schema(table).ok_or_else(|| {
                SyncError::ConfigurationError(format!(
                    "table mapping '{name}' has no resolvable MySQL source schema"
                ))
            })?;
            MySql55Dialect.quote_identifier(schema)?;
            MySql55Dialect.quote_identifier(&table.source)?;
            tables.insert((schema.to_owned(), table.source.clone()));
        }
        if config.pipeline.id.trim().is_empty()
            || config.pipeline.source.trim().is_empty()
            || tables.is_empty()
        {
            return Err(SyncError::ConfigurationError(
                "capture inventory requires a pipeline, source node, and at least one table".into(),
            ));
        }
        Ok(Self {
            pipeline_id: config.pipeline.id.clone(),
            source_node_id: config.pipeline.source.clone(),
            tables,
        })
    }

    pub fn pipeline_id(&self) -> &str {
        &self.pipeline_id
    }

    pub fn tables(&self) -> &BTreeSet<(String, String)> {
        &self.tables
    }

    fn require_plan(&self, plan: &CaptureUpgradePlan) -> SyncResult<()> {
        if self.pipeline_id != plan.new_scope.pipeline_id
            || self.source_node_id != plan.new_scope.source_node_id
        {
            return Err(SyncError::ConfigurationError(
                "configured capture inventory belongs to another pipeline or source node".into(),
            ));
        }
        Ok(())
    }
}

/// Fault-injection points for verifying reentrant trigger installation and upgrade convergence.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerLifecycleFault {
    AfterOwnershipVerified,
    AfterOldTriggerDropped(OpType),
    /// The legacy trigger is gone but its (pending) registry entry is not yet removed.
    AfterOldTriggerDroppedBeforeUnregister(OpType),
    AfterLegacyIsolated,
    AfterDdlMigrated,
    BeforeTriggerCreate(OpType),
    AfterTriggerCreateBeforeRegister(OpType),
    BeforeVerify,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedTrigger {
    pub name: String,
    pub event: OpType,
    pub action_statement: String,
    pub create_sql: String,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct TriggerGenerator;

/// Capture configuration for one mapping. The applying username is reserved for the
/// dedicated replication writer. Only that account may supply the opposite node's origin.
#[derive(Debug, Clone)]
pub struct BidirectionalCapture {
    pub layout: MySql55RowLayout,
    pub peer_node_id: String,
    pub apply_username: String,
    /// Read and write pools the capture runs on; the layout's packet budget must have been
    /// measured on exactly these pools.
    pub pools: super::CapturePools,
}

/// Bidirectional capture that was installed or verified on the server through the capture's own
/// write connector. Only [`TriggerManager::install_capture`] and
/// [`TriggerManager::verify_capture`] construct it; bidirectional readers are built from it, so
/// a reader is bound to the actual write pool and budget the live triggers were installed with.
#[derive(Debug, Clone)]
pub struct InstalledCapture {
    capture: BidirectionalCapture,
    table: TableSchema,
    scope: EventScope,
    trigger_names: Vec<String>,
}

impl InstalledCapture {
    pub fn capture(&self) -> &BidirectionalCapture {
        &self.capture
    }

    pub fn table(&self) -> &TableSchema {
        &self.table
    }

    pub fn scope(&self) -> &EventScope {
        &self.scope
    }

    pub fn trigger_names(&self) -> &[String] {
        &self.trigger_names
    }
}

impl BidirectionalCapture {
    fn validate(&self, table: &TableSchema, scope: &EventScope) -> SyncResult<()> {
        if &self.layout.table != table
            || scope.source_generation == 0
            || scope.source_node_id.trim().is_empty()
            || self.peer_node_id.trim().is_empty()
            || scope.source_node_id.chars().count() > 128
            || self.peer_node_id.chars().count() > 128
            || scope.source_node_id == self.peer_node_id
            || self.apply_username.is_empty()
            || self.apply_username.len() > 16
            || !self
                .apply_username
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        {
            return Err(SyncError::ConfigurationError(
                "invalid MySQL bidirectional capture layout, node IDs or writer account".into(),
            ));
        }
        // The capture packet cap must come from a preflight of this pipeline.
        self.layout
            .verified_packet_budget
            .binding()
            .require_pipeline(&scope.pipeline_id)?;
        self.pools
            .require_budget(&self.layout.verified_packet_budget)?;
        Ok(())
    }
}

impl TriggerGenerator {
    pub fn generate(
        &self,
        table: &TableSchema,
        outbox_schema: &str,
    ) -> SyncResult<[GeneratedTrigger; 3]> {
        self.generate_with_capture(table, outbox_schema, None)
    }

    pub fn generate_bidirectional(
        &self,
        table: &TableSchema,
        outbox_schema: &str,
        scope: &EventScope,
        capture: &BidirectionalCapture,
    ) -> SyncResult<[GeneratedTrigger; 3]> {
        capture.validate(table, scope)?;
        self.generate_with_capture(table, outbox_schema, Some((scope, capture)))
    }

    fn generate_with_capture(
        &self,
        table: &TableSchema,
        outbox_schema: &str,
        capture: Option<(&EventScope, &BidirectionalCapture)>,
    ) -> SyncResult<[GeneratedTrigger; 3]> {
        reject_system_table(table, outbox_schema)?;
        let dialect = MySql55Dialect;
        let source = dialect.qualified_name(&table.schema_name, &table.table_name)?;
        let outbox = dialect.qualified_name(outbox_schema, OUTBOX_TABLE)?;
        let pk_columns = table
            .primary_key
            .iter()
            .map(|name| {
                let column = table
                    .columns
                    .iter()
                    .find(|column| &column.name == name)
                    .ok_or_else(|| {
                        SyncError::SchemaMismatch(format!("missing primary key column {name:?}"))
                    })?;
                if column.nullable {
                    return Err(SyncError::SchemaMismatch(format!(
                        "nullable primary key column {name:?}"
                    )));
                }
                Ok((column, type_tag(column)?))
            })
            .collect::<SyncResult<Vec<_>>>()?;
        let pk = pk_columns
            .iter()
            .map(|(column, tag)| (column.name.as_str(), *tag))
            .collect::<Vec<_>>();
        let old = payload_statements(TriggerRow::Old, &pk_columns, &pk)?;
        let new = payload_statements(TriggerRow::New, &pk_columns, &pk)?;
        let table_literal = dialect.text_literal(&table.table_name);

        let generate = |event| -> SyncResult<GeneratedTrigger> {
            let name = trigger_name(&table.table_name, event);
            let qualified_trigger = dialect.qualified_name(&table.schema_name, &name)?;
            let old_var = dialect.quote_identifier("bifrost_old_pk")?;
            let new_var = dialect.quote_identifier("bifrost_new_pk")?;
            let (old_value, new_value, old_statements, new_statements) = match event {
                OpType::Insert => ("NULL", new_var.as_str(), "", new.as_str()),
                OpType::Update => (
                    old_var.as_str(),
                    new_var.as_str(),
                    old.as_str(),
                    new.as_str(),
                ),
                OpType::Delete => (old_var.as_str(), "NULL", old.as_str(), ""),
            };
            let capture_sql = if let Some((scope, capture)) = capture {
                let versions = dialect.qualified_name(outbox_schema, CAPTURE_VERSIONS_TABLE)?;
                bidirectional_action(
                    capture,
                    scope,
                    &versions,
                    &outbox,
                    &table_literal,
                    event,
                    (old_statements, new_statements),
                )?
            } else {
                format!(
                    "{old_statements}{new_statements}\
                 INSERT INTO {outbox} \
                 (`table_name`, `op_type`, `old_pk_payload`, `new_pk_payload`, `created_at`, `next_attempt_at`) \
                 VALUES ({table_literal}, '{}', {old_value}, {new_value}, NOW(), NOW());\n",
                    event_code(event)
                )
            };
            let action_statement = format!(
                "BEGIN\nDECLARE {old_var} MEDIUMBLOB;\nDECLARE {new_var} MEDIUMBLOB;\n{capture_sql}END"
            );
            let create_sql = format!(
                "CREATE DEFINER = CURRENT_USER TRIGGER {qualified_trigger} AFTER {} \
                 ON {source} FOR EACH ROW {action_statement}",
                event_name(event)
            );
            Ok(GeneratedTrigger {
                name,
                event,
                action_statement,
                create_sql,
            })
        };

        Ok([
            generate(OpType::Insert)?,
            generate(OpType::Update)?,
            generate(OpType::Delete)?,
        ])
    }
}

fn bidirectional_action(
    capture: &BidirectionalCapture,
    scope: &EventScope,
    versions: &str,
    outbox: &str,
    table: &str,
    event: OpType,
    (old_pk, new_pk): (&str, &str),
) -> SyncResult<String> {
    let dialect = MySql55Dialect;
    let username = dialect.text_literal(&capture.apply_username);
    let local = dialect.text_literal(&scope.source_node_id);
    let peer = dialect.text_literal(&capture.peer_node_id);
    let generation = scope.source_generation;
    // CURRENT_USER() inside a trigger identifies its definer. USER() identifies the client.
    // Strip only the final @host, so a username containing @ cannot match a writer prefix.
    let writer = format!(
        "BINARY LEFT(bifrost_client, CHAR_LENGTH(bifrost_client) - CHAR_LENGTH(SUBSTRING_INDEX(bifrost_client, '@', -1)) - 1) = BINARY {username}"
    );
    let mut images = String::new();
    let mut record_versions = String::new();
    let mut invalidate = String::new();
    for (row, side, present) in [
        (TriggerRow::Old, "old", event != OpType::Insert),
        (TriggerRow::New, "new", event != OpType::Delete),
    ] {
        if !present {
            continue;
        }
        let pk = format!("bifrost_{side}_pk");
        let row_image = format!("bifrost_{side}_row");
        let digest = format!("UNHEX(SHA2({pk}, 256))");
        let key_match = format!(
            "`table_name` = {table} AND `key_digest` = {digest} AND `key_payload` = {pk} AND `source_generation` = {generation}"
        );
        let expression = dialect.row_payload_sql(row, &capture.layout)?;
        images.push_str(&format!(
            "SET {row_image} = {expression};\n\
             IF {row_image} IS NULL THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Invalid or oversized Bifrost row payload'; END IF;\n\
             SET bifrost_{side}_base = COALESCE((SELECT `local_version` FROM {versions} WHERE {key_match} FOR UPDATE), 0);\n"
        ));
        images.push_str(&format!(
            "SET bifrost_{side}_peer = (SELECT `peer_baseline` FROM {versions} WHERE {key_match} FOR UPDATE);\n\
             SET bifrost_{side}_peer_row = (SELECT `peer_row_payload` FROM {versions} WHERE {key_match} FOR UPDATE);\n"
        ));
        for (column, tag) in &capture.layout.columns {
            let reference = dialect.row_column(row, &column.name)?;
            if *tag == RowTypeTag::Text
                && let Some(charset) = &column.character_set
            {
                let charset = dialect.quote_identifier(charset)?;
                images.push_str(&format!("IF NOT (BINARY CONVERT(CONVERT({reference} USING utf8mb4) USING {charset}) <=> BINARY {reference}) THEN SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Lossy Bifrost text payload'; END IF;\n"));
            }
        }
        let current = u8::from(row == TriggerRow::New);
        record_versions.push_str(&format!(
            "INSERT INTO {versions} (`table_name`, `key_digest`, `key_payload`, `source_generation`, `local_version`, `current_image`) \
             VALUES ({table}, {digest}, {pk}, {generation}, bifrost_event_id, {current}) \
             ON DUPLICATE KEY UPDATE `peer_baseline` = IF(`source_generation` = {generation} AND `key_payload` = {pk}, `peer_baseline`, NULL), \
             `peer_row_payload` = IF(`source_generation` = {generation} AND `key_payload` = {pk}, `peer_row_payload`, NULL), \
             `key_payload` = VALUES(`key_payload`), `source_generation` = VALUES(`source_generation`), \
             `local_version` = VALUES(`local_version`), `current_image` = VALUES(`current_image`);\n"
        ));
        let confirmed_peer = if row == TriggerRow::Old {
            "CONCAT(SUBSTRING(@bifrost_peer_baseline, 1, 48), UNHEX(SHA2('bifrost/tombstone/v1', 256)))"
        } else {
            "@bifrost_peer_baseline"
        };
        let peer_row = if row == TriggerRow::Old {
            "NULL"
        } else {
            "@bifrost_peer_row_payload"
        };
        invalidate.push_str(&format!(
            "INSERT INTO {versions} (`table_name`, `key_digest`, `key_payload`, `source_generation`, `local_version`, `current_image`, `peer_baseline`, `peer_row_payload`) \
             VALUES ({table}, {digest}, {pk}, {generation}, 0, 0, {confirmed_peer}, {peer_row}) \
             ON DUPLICATE KEY UPDATE `local_version` = IF(`source_generation` = {generation} AND `key_payload` = {pk}, `local_version`, 0), \
             `key_payload` = VALUES(`key_payload`), `source_generation` = {generation}, `current_image` = 0, \
             `peer_baseline` = VALUES(`peer_baseline`), `peer_row_payload` = VALUES(`peer_row_payload`);\n"
        ));
    }
    let qualified_scope = dialect.text_literal(&format!(
        "{}.{}",
        capture.layout.table.schema_name, capture.layout.table.table_name
    ));
    let fingerprint = capture
        .layout
        .fingerprint
        .0
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join("");
    let max_peer_row = capture.layout.payload.max_inline_row_bytes;
    let overhead = super::reader::POLL_PACKET_OVERHEAD;
    let image_count = super::reader::POLL_IMAGE_COUNT;
    let packet_sql = capture.layout.effective_packet_sql();
    Ok(format!(
        "DECLARE bifrost_old_row LONGBLOB DEFAULT NULL;\n\
         DECLARE bifrost_new_row LONGBLOB DEFAULT NULL;\n\
         DECLARE bifrost_old_base BIGINT UNSIGNED DEFAULT NULL;\n\
         DECLARE bifrost_new_base BIGINT UNSIGNED DEFAULT NULL;\n\
         DECLARE bifrost_old_peer VARBINARY(80) DEFAULT NULL;\n\
         DECLARE bifrost_new_peer VARBINARY(80) DEFAULT NULL;\n\
         DECLARE bifrost_old_peer_row LONGBLOB DEFAULT NULL;\n\
         DECLARE bifrost_new_peer_row LONGBLOB DEFAULT NULL;\n\
         DECLARE bifrost_event_id BIGINT UNSIGNED;\n\
         DECLARE bifrost_writer BOOLEAN;\n\
         DECLARE bifrost_scoped BOOLEAN;\n\
         DECLARE bifrost_scope_present BOOLEAN;\n\
         DECLARE bifrost_client VARCHAR(288) CHARACTER SET utf8mb4;\n\
         DECLARE bifrost_origin VARCHAR(128) CHARACTER SET utf8mb4;\n\
         SET bifrost_client = USER();\n\
         SET bifrost_writer = ({writer});\n\
         IF bifrost_writer THEN\n\
             IF NOT (BINARY @bifrost_origin_node <=> BINARY {peer}) THEN\n\
                 SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Missing or invalid Bifrost writer origin';\n\
             END IF;\n\
         END IF;\n\
         {old_pk}{new_pk}\
         SET bifrost_scoped = (BINARY @bifrost_apply_table <=> BINARY {qualified_scope})\n\
             AND (BINARY @bifrost_apply_op <=> BINARY '{op}')\n\
             AND (BINARY @bifrost_apply_old_pk <=> BINARY bifrost_old_pk)\n\
             AND (BINARY @bifrost_apply_new_pk <=> BINARY bifrost_new_pk);\n\
         SET bifrost_scope_present = (@bifrost_apply_table IS NOT NULL)\n\
             OR (@bifrost_apply_op IS NOT NULL)\n\
             OR (@bifrost_apply_old_pk IS NOT NULL)\n\
             OR (@bifrost_apply_new_pk IS NOT NULL);\n\
         IF bifrost_writer THEN\n\
             IF NOT bifrost_scoped THEN\n\
                 IF bifrost_scope_present OR NOT (BINARY @bifrost_applying <=> BINARY '0') THEN\n\
                     SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Bifrost writer scope mismatch';\n\
                 END IF;\n\
             ELSE\n\
                 IF NOT (BINARY @bifrost_applying <=> BINARY '0' OR BINARY @bifrost_applying <=> BINARY '1') THEN\n\
                     SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Invalid Bifrost applying flag for scoped write';\n\
                 END IF;\n\
             END IF;\n\
             SET bifrost_origin = @bifrost_origin_node;\n\
         ELSE\n\
             SET bifrost_origin = {local};\n\
         END IF;\n\
         IF COALESCE(@bifrost_applying, 0) = 0 OR NOT bifrost_writer OR NOT bifrost_scoped OR NOT (BINARY @bifrost_applying <=> BINARY '1') THEN\n\
             {images}\
             INSERT INTO {outbox} (`table_name`, `op_type`, `origin_node_id`, `peer_node_id`, `capture_generation`, `old_pk_payload`, `new_pk_payload`, `old_row_payload`, `new_row_payload`, `old_base_version`, `new_base_version`, `old_peer_baseline`, `new_peer_baseline`, `old_peer_row_payload`, `new_peer_row_payload`, `created_at`, `next_attempt_at`)\n\
             VALUES ({table}, '{op}', bifrost_origin, {peer}, {generation}, bifrost_old_pk, bifrost_new_pk, bifrost_old_row, bifrost_new_row, bifrost_old_base, bifrost_new_base, bifrost_old_peer, bifrost_new_peer, bifrost_old_peer_row, bifrost_new_peer_row, UTC_TIMESTAMP(), UTC_TIMESTAMP());\n\
             SET bifrost_event_id = LAST_INSERT_ID();\n\
             {record_versions}\
         ELSE\n\
             IF NOT (OCTET_LENGTH(@bifrost_peer_baseline) <=> 80) OR NOT (BINARY SUBSTRING(@bifrost_peer_baseline, 17, 32) <=> X'{fingerprint}')\n\
                OR NOT (('{op}' = 'D') <=> (@bifrost_peer_row_payload IS NULL))\n\
                OR NOT (SUBSTRING(@bifrost_peer_baseline, 49, 32) <=> UNHEX(SHA2(COALESCE(@bifrost_peer_row_payload, 'bifrost/tombstone/v1'), 256)))\n\
                OR COALESCE(OCTET_LENGTH(@bifrost_peer_row_payload), 0) > LEAST({max_peer_row}, GREATEST(0, FLOOR(({packet_sql} - {overhead}) / {image_count}))) THEN\n\
                 SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Missing or invalid Bifrost peer baseline';\n\
             END IF;\n\
             {invalidate}\
         END IF;\n",
        op = event_code(event)
    ))
}

fn reject_system_table(table: &TableSchema, outbox_schema: &str) -> SyncResult<()> {
    if table.schema_name.eq_ignore_ascii_case(outbox_schema)
        && [
            OUTBOX_TABLE,
            OUTBOX_META_TABLE,
            TRIGGER_REGISTRY_TABLE,
            CAPTURE_VERSIONS_TABLE,
        ]
        .iter()
        .any(|name| table.table_name.eq_ignore_ascii_case(name))
    {
        return Err(SyncError::ConfigurationError(
            "system tables cannot be capture sources".into(),
        ));
    }
    Ok(())
}

fn type_tag(column: &ColumnSchema) -> SyncResult<PkTypeTag> {
    use PkTypeTag::*;
    Ok(match column.data_type.to_ascii_lowercase().as_str() {
        "tinyint" | "smallint" | "mediumint" | "int" | "integer" | "bigint" => {
            if column.unsigned {
                U64
            } else {
                I64
            }
        }
        "char" | "varchar" => Utf8String,
        "binary" | "varbinary" => Bytes,
        "date" => Date,
        "datetime" => DateTime,
        "timestamp" => Timestamp,
        "decimal" | "numeric" => Decimal,
        _ => {
            return Err(SyncError::UnsupportedOperation(format!(
                "unsupported primary key type {} for {:?}",
                column.data_type, column.name
            )));
        }
    })
}

fn payload_statements(
    row: TriggerRow,
    columns: &[(&ColumnSchema, PkTypeTag)],
    pk: &[(&str, PkTypeTag)],
) -> SyncResult<String> {
    let dialect = MySql55Dialect;
    let variable = dialect.quote_identifier(match row {
        TriggerRow::Old => "bifrost_old_pk",
        TriggerRow::New => "bifrost_new_pk",
    })?;
    let expression = dialect.pk_payload_sql(row, pk)?;
    let limit = 2 + 5 * pk.len() + MAX_PK_CONTENT_BYTES;
    let mut invalid = vec![
        format!("{variable} IS NULL"),
        format!("OCTET_LENGTH({variable}) > {limit}"),
    ];

    for &(column, tag) in columns {
        if tag != PkTypeTag::Utf8String {
            continue;
        }
        let charset = column.character_set.as_deref().ok_or_else(|| {
            SyncError::SchemaMismatch(format!(
                "missing character set for primary key {:?}",
                column.name
            ))
        })?;
        let charset = dialect.quote_identifier(charset)?;
        let column = dialect.row_column(row, &column.name)?;
        // Compare original bytes with a UTF-8 round trip to catch lossy legacy conversions.
        invalid.push(format!(
            "NOT (CAST(CONVERT(CONVERT({column} USING utf8mb4) USING {charset}) AS BINARY) \
             <=> CAST({column} AS BINARY))"
        ));
    }

    Ok(format!(
        "SET {variable} = {expression};\n\
         IF {} THEN\n\
         SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'Invalid Bifrost primary key payload';\n\
         END IF;\n",
        invalid.join(" OR ")
    ))
}

fn event_name(event: OpType) -> &'static str {
    match event {
        OpType::Insert => "INSERT",
        OpType::Update => "UPDATE",
        OpType::Delete => "DELETE",
    }
}

fn event_code(event: OpType) -> char {
    match event {
        OpType::Insert => 'I',
        OpType::Update => 'U',
        OpType::Delete => 'D',
    }
}

fn trigger_name(table: &str, event: OpType) -> String {
    // Stable across processes and toolchains, including long or case-distinct table names.
    let mut hash = 0xcbf29ce484222325_u64;
    for byte in table.bytes() {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3);
    }
    let prefix: String = table.chars().take(37).collect();
    format!(
        "{TRIGGER_NAME_PREFIX}{prefix}_{hash:016x}_{}",
        event_code(event).to_ascii_lowercase()
    )
}

#[derive(Debug, Error)]
#[error(
    "AFTER {} capture conflicts with {}.{} on {}.{}\nOriginal definition:\n{}\n\
     Capture logic to merge manually into the existing slot:\n{}",
    event_name(*.event), .existing.schema_name, .existing.name,
    .existing.table_schema, .existing.table_name, .existing.definition, .merge_sql
)]
pub struct TriggerConflict {
    pub event: OpType,
    pub existing: TriggerInfo,
    pub merge_sql: String,
}

#[derive(Debug, Error)]
pub enum TriggerError {
    #[error(transparent)]
    Sync(#[from] SyncError),
    #[error(transparent)]
    Conflict(Box<TriggerConflict>),
    #[error("{operation}: {source}")]
    Database {
        operation: &'static str,
        #[source]
        source: mysql_async::Error,
    },
}

#[derive(Debug, Error)]
#[error("{cause}\nInstalled or reused triggers: {installed:?}")]
pub struct TriggerInstallError {
    pub installed: Vec<String>,
    #[source]
    pub cause: TriggerError,
}

type TriggerResult<T> = Result<T, TriggerError>;

/// Lifecycle operations use an exclusive, dedicated autocommit connection and an
/// Outbox assigned to this pipeline alone. Installation sets session creation options.
/// Callers must exclude concurrent external Trigger DDL during uninstall, and freeze writes
/// if capture coverage must be continuous. MySQL 5.5 has no conditional DROP by fingerprint.
#[derive(Debug, Clone)]
pub struct TriggerManager {
    outbox_schema: String,
    capture: Option<BidirectionalCapture>,
    allowed_side_effects: BTreeSet<(String, String)>,
    allowed_routines: BTreeSet<(String, String)>,
}

pub use TriggerManager as MySql55TriggerManager;

impl TriggerManager {
    pub fn new(outbox_schema: &str) -> SyncResult<Self> {
        MySql55Dialect.quote_identifier(outbox_schema)?;
        Ok(Self {
            outbox_schema: outbox_schema.into(),
            capture: None,
            allowed_side_effects: BTreeSet::new(),
            allowed_routines: BTreeSet::new(),
        })
    }

    pub fn with_bidirectional_capture(mut self, capture: BidirectionalCapture) -> Self {
        self.capture = Some(capture);
        self
    }

    /// Explicitly acknowledges a cross-table business trigger write to `(schema_name, table_name)`
    /// that does not carry its own Bifrost bidirectional guard.
    pub fn with_allowed_side_effect_table(
        mut self,
        schema_name: impl Into<String>,
        table_name: impl Into<String>,
    ) -> Self {
        self.allowed_side_effects
            .insert((schema_name.into(), table_name.into()));
        self
    }

    /// Explicitly acknowledges a stored function or procedure `(schema_name, routine_name)`
    /// invoked by a non-Bifrost trigger on a managed table.
    pub fn with_allowed_routine(
        mut self,
        schema_name: impl Into<String>,
        routine_name: impl Into<String>,
    ) -> Self {
        self.allowed_routines
            .insert((schema_name.into(), routine_name.into()));
        self
    }

    /// Run on a dedicated installation connection during a maintenance window with business
    /// writes, consumption, and other DDL paused on the pipeline. Keep the old Outbox rows,
    /// AUTO_INCREMENT, control row and indexes. MySQL 5.5 auto-commits DDL, so rollback
    /// restores the previous Trigger protocol and leaves the additive columns in place.
    pub async fn switch_capture_mode(
        &self,
        table: &TableSchema,
        scope: &EventScope,
        mode: CaptureMode,
    ) -> TriggerResult<Vec<String>> {
        let Some(capture) = self.capture.as_ref() else {
            return Err(SyncError::ConfigurationError(
                "capture migration requires a bidirectional mapping".into(),
            )
            .into());
        };
        // Bidirectional capture DDL runs only through the capture's own write connector.
        let mut install_conn = capture.pools.writer().installation_conn().await?;
        let conn = &mut install_conn;
        let legacy = Self::new(&self.outbox_schema)?;
        let (desired, previous) = match mode {
            CaptureMode::Bidirectional => (self, &legacy),
            CaptureMode::OneWay => (&legacy, self),
        };
        let old = previous.generate(table, scope)?;
        let new = desired.generate(table, scope)?;
        let live = self
            .inspect(conn, &table.schema_name, &table.table_name)
            .await?;
        let mut replace = false;
        let mut complete = true;
        let mut old_slots_to_drop = Vec::new();
        for (old_trig, new_trig) in old.iter().zip(&new) {
            if let Some(trigger) = occupant(&live, new_trig) {
                let registration = self.registration(conn, trigger).await?;
                if !matches_owned_registration(scope, trigger, registration.as_deref()) {
                    return Err(ownership_error(trigger));
                }
                if matches_definition(trigger, old_trig) {
                    replace = true;
                    old_slots_to_drop.push((trigger.clone(), registration.expect("checked")));
                } else if matches_definition(trigger, new_trig) {
                    if !matches_active_registration(scope, trigger, registration.as_deref()) {
                        complete = false;
                    }
                } else {
                    return Err(conflict(new_trig, trigger));
                }
            } else {
                complete = false;
            }
        }
        if !replace && complete {
            return desired
                .install_on(conn, table, scope, None)
                .await
                .map_err(|error| error.cause);
        }
        let outbox = self.system_table(OUTBOX_TABLE)?;
        let pending: Option<u8> = conn
            .query_first(format!(
                "SELECT 1 FROM {outbox} WHERE `status` <> 1 LIMIT 1"
            ))
            .await
            .map_err(|error| {
                database("verify the Outbox is drained for capture migration", error)
            })?;
        if pending.is_some() {
            return Err(SyncError::ConflictPending(
                "drain the Outbox before switching capture protocol".into(),
            )
            .into());
        }
        self.ensure_generation(conn, scope, false).await?;
        configure_install_session(conn).await?;
        if mode == CaptureMode::Bidirectional {
            self.migrate_bidirectional_ddl(conn, table).await?;
        }
        let switch = async {
            if !old_slots_to_drop.is_empty() {
                self.drop_verified_triggers(conn, scope, old_slots_to_drop)
                    .await?;
            }
            desired
                .install_on(conn, table, scope, None)
                .await
                .map_err(|error| error.cause)
        }
        .await;
        match switch {
            Ok(names) => Ok(names),
            Err(error) => {
                if let Err(rollback) = self
                    .restore_capture_mode(conn, table, scope, previous)
                    .await
                {
                    return Err(SyncError::SchemaMismatch(format!("capture switch failed ({error}); restoring prior triggers also failed ({rollback})")).into());
                }
                Err(error)
            }
        }
    }

    /// Reentrant 5-stage upgrade from an existing one-way MySQL capture setup (old `sync_outbox`
    /// lacking bidirectional columns and existing one-way triggers) to bidirectional capture:
    /// 1. Quiesce writes / validate maintenance preconditions
    /// 2. Verify ownership of existing one-way triggers
    /// 3. Drain or isolate the legacy generation
    /// 4. Migrate DDL (`sync_outbox` columns + `sync_capture_versions`) and pre-registered triggers
    /// 5. Verify final capture state and convergence.
    ///
    /// Interruptions at any intermediate stage converge cleanly when re-run with the same plan.
    pub async fn upgrade_one_way_to_bidirectional(
        &self,
        table: &TableSchema,
        plan: &CaptureUpgradePlan,
        configured: &ConfiguredCaptureTables,
    ) -> TriggerResult<Vec<String>> {
        self.upgrade_one_way_to_bidirectional_with_fault(table, plan, configured, None)
            .await
    }

    #[doc(hidden)]
    pub async fn upgrade_one_way_to_bidirectional_with_fault(
        &self,
        table: &TableSchema,
        plan: &CaptureUpgradePlan,
        configured: &ConfiguredCaptureTables,
        fault: Option<TriggerLifecycleFault>,
    ) -> TriggerResult<Vec<String>> {
        let capture = self.capture.as_ref().ok_or_else(|| {
            SyncError::ConfigurationError(
                "bidirectional upgrade requires a bidirectional capture configuration".into(),
            )
        })?;
        self.upgrade_pipeline_one_way_to_bidirectional_with_fault(
            &[(table, capture)],
            plan,
            configured,
            None,
            fault,
        )
        .await
    }

    /// Reentrant pipeline-wide 5-stage upgrade across one or more mapped tables sharing one Outbox.
    /// Drops all tables' legacy one-way triggers and switches the shared `source_generation`
    /// atomically once across the pipeline so any mid-upgrade interruption resumes cleanly.
    pub async fn upgrade_pipeline_one_way_to_bidirectional(
        &self,
        tables: &[(&TableSchema, &BidirectionalCapture)],
        plan: &CaptureUpgradePlan,
        configured: &ConfiguredCaptureTables,
    ) -> TriggerResult<Vec<String>> {
        self.upgrade_pipeline_one_way_to_bidirectional_with_fault(
            tables, plan, configured, None, None,
        )
        .await
    }

    #[doc(hidden)]
    pub async fn upgrade_pipeline_one_way_to_bidirectional_with_fault(
        &self,
        tables: &[(&TableSchema, &BidirectionalCapture)],
        plan: &CaptureUpgradePlan,
        configured: &ConfiguredCaptureTables,
        fault_table: Option<&str>,
        fault: Option<TriggerLifecycleFault>,
    ) -> TriggerResult<Vec<String>> {
        if tables.is_empty() {
            return Err(SyncError::ConfigurationError(
                "bidirectional pipeline upgrade requires at least one table".into(),
            )
            .into());
        }
        // The upgrade installs bidirectional capture, so it runs only through the captures'
        // shared write connector, never an external connection.
        let writer = tables[0].1.pools.writer().clone();
        if tables
            .iter()
            .any(|(_, capture)| !capture.pools.same_writer(&writer))
        {
            return Err(SyncError::ConfigurationError(
                "every capture in one pipeline upgrade must share the same write connector".into(),
            )
            .into());
        }
        let mut install_conn = writer.installation_conn().await?;
        let conn = &mut install_conn;
        plan.validate()?;
        configured.require_plan(plan)?;
        let mut seen_tables = HashSet::new();
        let mut batch_targets = BTreeSet::new();
        let mut caller_keys = BTreeSet::new();
        let mut caller_schemas = BTreeSet::new();
        caller_schemas.insert(self.outbox_schema.clone());
        caller_schemas.extend(configured.tables.iter().map(|(schema, _)| schema.clone()));
        for (table, _) in tables {
            if table.table_name == UPGRADE_PIPELINE_SENTINEL {
                return Err(SyncError::ConfigurationError(
                    "upgrade table name conflicts with pipeline manifest sentinel".into(),
                )
                .into());
            }
            if !seen_tables.insert((&table.schema_name, &table.table_name)) {
                return Err(SyncError::ConfigurationError(format!(
                    "duplicate table `{}`.`{}` in bidirectional pipeline upgrade",
                    table.schema_name, table.table_name
                ))
                .into());
            }
            batch_targets.insert((table.schema_name.clone(), table.table_name.clone()));
            caller_keys.insert((table.schema_name.clone(), table.table_name.clone()));
            caller_schemas.insert(table.schema_name.clone());
        }

        // Stage 1: Quiesce writes & validate prerequisites across all system + mapped tables.
        for system_table in [OUTBOX_TABLE, OUTBOX_META_TABLE, TRIGGER_REGISTRY_TABLE] {
            require_innodb(conn, &self.outbox_schema, system_table).await?;
        }
        configure_install_session(conn).await?;

        // Authoritative inventory = configured tables ∪ every registered trigger of this
        // pipeline ∪ every live `bifrost_` trigger. The caller must cover exactly that set, and a
        // registered trigger that cannot be seen fails closed BEFORE any generation switch or DDL.
        let inventory = self
            .discover_inventory(conn, plan, configured, &caller_schemas)
            .await?;
        self.check_inventory(conn, plan, &inventory, InventoryGate::Start, &[])
            .await?;
        if caller_keys != inventory.tables {
            let missing: Vec<_> = inventory.tables.difference(&caller_keys).cloned().collect();
            let unexpected: Vec<_> = caller_keys.difference(&inventory.tables).cloned().collect();
            return Err(SyncError::SchemaMismatch(format!(
                "bidirectional pipeline upgrade must cover exactly the configured, registered, and live Bifrost capture inventory; omitted: {missing:?}, unexpected: {unexpected:?}"
            ))
            .into());
        }

        let legacy = Self::new(&self.outbox_schema)?;
        let mut table_plans = Vec::with_capacity(tables.len());
        let mut definers = Vec::with_capacity(tables.len());
        for (table, capture) in tables {
            require_innodb(conn, &table.schema_name, &table.table_name).await?;
            let definer = require_install_privileges(conn, table).await?;
            require_live_primary_key(conn, table).await?;
            let mgr = self.clone().with_bidirectional_capture((*capture).clone());
            mgr.verify_bidirectional_writer_and_layout(conn, table)
                .await?;
            let mut allowed_for_upgrade = self.allowed_side_effects.clone();
            allowed_for_upgrade.extend(batch_targets.iter().cloned());
            check_cross_table_trigger_side_effects(
                conn,
                &self.outbox_schema,
                table,
                &allowed_for_upgrade,
                &self.allowed_routines,
                &[&plan.old_scope, &plan.new_scope],
                true,
            )
            .await?;
            let old_generated = legacy.generate(table, &plan.old_scope)?;
            let new_generated = mgr.generate(table, &plan.new_scope)?;
            table_plans.push((table, mgr, old_generated, new_generated));
            definers.push(definer);
        }

        let manifest = build_upgrade_manifest(
            tables,
            plan,
            configured,
            &self.allowed_side_effects,
            &self.allowed_routines,
        )?;
        let expected_new: Vec<((String, String), GeneratedTrigger)> = table_plans
            .iter()
            .flat_map(|(table, _, _, new_generated)| {
                new_generated.iter().map(|generated| {
                    (
                        (table.schema_name.clone(), table.table_name.clone()),
                        generated.clone(),
                    )
                })
            })
            .collect();
        self.ensure_upgrade_state_table(conn).await?;
        let upgrade_state = self.system_table(UPGRADE_STATE_TABLE)?;
        let pipeline_key = (
            &plan.new_scope.pipeline_id,
            &self.outbox_schema,
            UPGRADE_PIPELINE_SENTINEL,
        );
        type UpgradeStateRow = (u64, u64, String, Vec<u8>, u32, Vec<u8>);
        let existing_state: Option<UpgradeStateRow> = conn
            .exec_first(
                format!(
                    "SELECT `from_generation`, `to_generation`, `phase`, \
                     `manifest_digest`, `manifest_table_count`, `manifest_spec` \
                     FROM {upgrade_state} \
                     WHERE `pipeline_id` = ? AND `table_schema` = ? AND `table_name` = ?"
                ),
                pipeline_key,
            )
            .await
            .map_err(|e| database("read capture upgrade state", e))?;
        let mut phase = match existing_state {
            Some((
                from_gen,
                to_gen,
                ref saved_phase,
                ref saved_digest,
                saved_count,
                ref saved_spec,
            )) => {
                if saved_phase != "COMPLETED"
                    || (from_gen == plan.old_scope.source_generation
                        && to_gen == plan.new_scope.source_generation)
                {
                    if from_gen != plan.old_scope.source_generation
                        || to_gen != plan.new_scope.source_generation
                    {
                        return Err(SyncError::SchemaMismatch(format!(
                            "interrupted upgrade exists for generations {from_gen}->{to_gen}, cannot start {0}->{1}",
                            plan.old_scope.source_generation, plan.new_scope.source_generation
                        ))
                        .into());
                    }
                    if saved_digest.as_slice() != manifest.digest
                        || saved_count != manifest.table_count
                        || saved_spec != &manifest.spec_bytes
                    {
                        return Err(SyncError::SchemaMismatch(
                            "persisted capture upgrade manifest or policy does not match resume arguments; refusing partial or modified upgrade".into(),
                        )
                        .into());
                    }
                    self.verify_persisted_manifest_rows(conn, plan, &manifest)
                        .await?;
                }
                if saved_phase == "COMPLETED"
                    && from_gen == plan.old_scope.source_generation
                    && to_gen == plan.new_scope.source_generation
                {
                    let verified_rows = self
                        .count_verified_manifest_rows(conn, plan, &manifest)
                        .await?;
                    if verified_rows != u64::from(manifest.table_count) {
                        return Err(SyncError::SchemaMismatch(
                            "persisted capture upgrade is marked COMPLETED without every manifest table VERIFIED".into(),
                        )
                        .into());
                    }
                    let mut names = Vec::new();
                    for (table, mgr, _, new_generated) in &table_plans {
                        mgr.verify_with_extra_allowed(conn, table, &plan.new_scope, &batch_targets)
                            .await?;
                        names.extend(new_generated.iter().map(|t| t.name.clone()));
                    }
                    // A completed upgrade is reused only after a fresh full inventory rescan.
                    self.rescan_inventory_gate(
                        conn,
                        plan,
                        configured,
                        &caller_schemas,
                        &manifest,
                        InventoryGate::Completed,
                        &expected_new,
                    )
                    .await?;
                    return Ok(names);
                }
                if saved_phase == "COMPLETED" {
                    self.initialize_pipeline_upgrade_manifest(conn, plan, &manifest)
                        .await?;
                    "INITIAL".to_owned()
                } else {
                    saved_phase.clone()
                }
            }
            None => {
                self.initialize_pipeline_upgrade_manifest(conn, plan, &manifest)
                    .await?;
                "INITIAL".to_owned()
            }
        };

        // Shared pipeline generation changes ONLY once, at the end of Stage 3.
        let expected_gen = if phase_at_least(&phase, "GENERATION_SWITCHED") {
            &plan.new_scope
        } else {
            &plan.old_scope
        };
        self.ensure_generation(conn, expected_gen, false).await?;

        // Stage 2: Verify ownership of every live trigger slot across ALL tables before any DROP/DDL.
        let mut all_old_to_drop = Vec::new();
        for ((table, mgr, old_generated, new_generated), definer) in
            table_plans.iter().zip(&definers)
        {
            let live = mgr
                .inspect(conn, &table.schema_name, &table.table_name)
                .await?;
            let database_collation = database_collation(conn, &table.schema_name).await?;
            for (old_trig, new_trig) in old_generated.iter().zip(new_generated) {
                if let Some(trigger) = occupant(&live, new_trig) {
                    let registration = mgr.registration(conn, trigger).await?;
                    if matches_owned_registration(&plan.old_scope, trigger, registration.as_deref())
                        && matches_definition(trigger, old_trig)
                    {
                        all_old_to_drop.push((
                            table.table_name.as_str(),
                            trigger.clone(),
                            registration.expect("checked"),
                        ));
                    } else if matches_owned_registration(
                        &plan.new_scope,
                        trigger,
                        registration.as_deref(),
                    ) && matches_definition(trigger, new_trig)
                    {
                        check_creation_settings(trigger, Some(definer), &database_collation)?;
                    } else {
                        return Err(conflict(new_trig, trigger));
                    }
                }
            }
        }

        if !phase_at_least(&phase, "OWNERSHIP_VERIFIED") {
            self.set_pipeline_upgrade_phase(conn, plan, "OWNERSHIP_VERIFIED")
                .await?;
            phase = "OWNERSHIP_VERIFIED".into();
        }
        if fault == Some(TriggerLifecycleFault::AfterOwnershipVerified) {
            return Err(injected_upgrade_fault("after ownership verification"));
        }

        // Stage 3: Drain/validate legacy Outbox, drop ALL legacy triggers across all tables,
        // and switch the shared `source_generation` ONCE after every old trigger is gone.
        let outbox = self.system_table(OUTBOX_TABLE)?;
        if !phase_at_least(&phase, "GENERATION_SWITCHED") {
            if plan.outbox_policy == LegacyOutboxPolicy::RequireDrained {
                let pending: Option<u8> = conn
                    .query_first(format!(
                        "SELECT 1 FROM {outbox} WHERE `status` <> 1 LIMIT 1"
                    ))
                    .await
                    .map_err(|e| database("verify legacy Outbox drained", e))?;
                if pending.is_some() {
                    return Err(SyncError::ConflictPending(
                        "drain the legacy Outbox before upgrading capture protocol".into(),
                    )
                    .into());
                }
            }

            if !phase_at_least(&phase, "DROPPING_OLD_TRIGGERS") {
                self.set_pipeline_upgrade_phase(conn, plan, "DROPPING_OLD_TRIGGERS")
                    .await?;
            }
            for (tbl_name, trigger, registration) in all_old_to_drop {
                let event = trigger.events.first().copied();
                let unregister_fault = matches!(
                    (event, fault),
                    (
                        Some(op),
                        Some(TriggerLifecycleFault::AfterOldTriggerDroppedBeforeUnregister(target)),
                    ) if op == target && fault_table.is_none_or(|t| t == tbl_name)
                );
                self.drop_verified_triggers_with_fault(
                    conn,
                    &plan.old_scope,
                    vec![(trigger, registration)],
                    unregister_fault,
                )
                .await?;
                if let Some(op) = event
                    && fault == Some(TriggerLifecycleFault::AfterOldTriggerDropped(op))
                    && fault_table.is_none_or(|target| target == tbl_name)
                {
                    return Err(injected_upgrade_fault("after dropping old trigger"));
                }
            }

            // Full inventory rescan BEFORE switching the shared source_generation: the inventory
            // must still equal the manifest, every registered trigger must be visible and match
            // its fingerprint, and no legacy or unregistered Bifrost trigger may remain.
            self.rescan_inventory_gate(
                conn,
                plan,
                configured,
                &caller_schemas,
                &manifest,
                InventoryGate::GenerationSwitch,
                &expected_new,
            )
            .await?;

            if plan.outbox_policy == LegacyOutboxPolicy::IsolateLegacyGeneration {
                self.isolate_legacy_generation_tx(conn, plan).await?;
                phase = "GENERATION_SWITCHED".into();
                if fault == Some(TriggerLifecycleFault::AfterLegacyIsolated) {
                    return Err(injected_upgrade_fault("after isolating legacy generation"));
                }
            } else {
                self.set_pipeline_upgrade_phase(conn, plan, "GENERATION_SWITCHED")
                    .await?;
                phase = "GENERATION_SWITCHED".into();
            }
        }

        // Stage 4: Migrate shared Outbox DDL once, clear stale version baselines across all tables,
        // and install pre-registered bidirectional triggers on each table.
        if !phase_at_least(&phase, "DDL_MIGRATED") {
            self.migrate_shared_bidirectional_ddl(conn, tables).await?;
            self.set_pipeline_upgrade_phase(conn, plan, "DDL_MIGRATED")
                .await?;
        }
        if fault == Some(TriggerLifecycleFault::AfterDdlMigrated) {
            return Err(injected_upgrade_fault("after migrating DDL"));
        }

        let mut installed = Vec::new();
        for (table, mgr, _, _) in &table_plans {
            let table_fault = if fault_table.is_none_or(|target| target == table.table_name) {
                fault
            } else {
                None
            };
            mgr.install_inner_with_fault_skip_side_effects(
                conn,
                table,
                &plan.new_scope,
                &mut installed,
                table_fault,
                &batch_targets,
            )
            .await?;
            self.set_table_upgrade_phase(conn, plan, table, "TRIGGERS_INSTALLED", &manifest)
                .await?;
        }
        self.set_pipeline_upgrade_phase(conn, plan, "TRIGGERS_INSTALLED")
            .await?;

        // Stage 5: Final verification across ALL tables and completion marker.
        if fault == Some(TriggerLifecycleFault::BeforeVerify) {
            return Err(injected_upgrade_fault("before final upgrade verification"));
        }
        for (table, mgr, _, _) in &table_plans {
            mgr.verify_with_extra_allowed(conn, table, &plan.new_scope, &batch_targets)
                .await?;
            self.set_table_upgrade_phase(conn, plan, table, "VERIFIED", &manifest)
                .await?;
        }
        self.mark_pipeline_upgrade_completed(
            conn,
            plan,
            configured,
            &manifest,
            &caller_schemas,
            &expected_new,
        )
        .await?;
        Ok(installed)
    }

    async fn migrate_shared_bidirectional_ddl(
        &self,
        conn: &mut Conn,
        tables: &[(&TableSchema, &BidirectionalCapture)],
    ) -> TriggerResult<()> {
        let outbox = self.system_table(OUTBOX_TABLE)?;
        let existing: Vec<String> = conn
            .exec(
                "SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE BINARY TABLE_SCHEMA = BINARY ? AND TABLE_NAME = ?",
                (&self.outbox_schema, OUTBOX_TABLE),
            )
            .await
            .map_err(|error| database("inspect capture migration columns", error))?;
        let missing: Vec<_> = BIDIRECTIONAL_OUTBOX_COLUMNS
            .iter()
            .filter(|(name, _)| !existing.iter().any(|column| column == name))
            .map(|(name, ty)| format!("ADD COLUMN `{name}` {ty}"))
            .collect();
        if !missing.is_empty() {
            conn.query_drop(format!("ALTER TABLE {outbox} {}", missing.join(", ")))
                .await
                .map_err(|error| database("add bidirectional Outbox columns", error))?;
        }
        for ddl in MySql55Dialect.create_bidirectional_system_tables_sql(&self.outbox_schema)? {
            conn.query_drop(ddl)
                .await
                .map_err(|error| database("prepare bidirectional system tables", error))?;
        }
        // Intervening one-way triggers did not track peer images; clear baselines for every
        // table participating in this upgrade batch before new capture begins.
        let versions = self.system_table(CAPTURE_VERSIONS_TABLE)?;
        for (table, capture) in tables {
            self.clone()
                .with_bidirectional_capture((*capture).clone())
                .verify_bidirectional_writer_and_layout(conn, table)
                .await?;
            conn.exec_drop(
                format!("DELETE FROM {versions} WHERE `table_name` = ?"),
                (table.table_name.as_bytes(),),
            )
            .await
            .map_err(|error| {
                database("clear stale baselines before bidirectional capture", error)
            })?;
        }
        Ok(())
    }

    async fn migrate_bidirectional_ddl(
        &self,
        conn: &mut Conn,
        table: &TableSchema,
    ) -> TriggerResult<()> {
        let capture = self.capture.as_ref().ok_or_else(|| {
            SyncError::ConfigurationError(
                "bidirectional DDL migration requires a bidirectional capture configuration".into(),
            )
        })?;
        self.migrate_shared_bidirectional_ddl(conn, &[(table, capture)])
            .await
    }

    async fn ensure_upgrade_state_table(&self, conn: &mut Conn) -> TriggerResult<()> {
        let upgrade_state = self.system_table(UPGRADE_STATE_TABLE)?;
        conn.query_drop(format!(
            "CREATE TABLE IF NOT EXISTS {upgrade_state} (
                `pipeline_id` VARCHAR(128) NOT NULL,
                `table_schema` VARCHAR(64) NOT NULL,
                `table_name` VARCHAR(64) NOT NULL,
                `from_generation` BIGINT UNSIGNED NOT NULL,
                `to_generation` BIGINT UNSIGNED NOT NULL,
                `phase` VARCHAR(32) NOT NULL,
                `manifest_digest` BINARY(32) NOT NULL,
                `manifest_table_count` INT UNSIGNED NOT NULL,
                `manifest_spec` MEDIUMBLOB NOT NULL,
                `updated_at` DATETIME NOT NULL,
                PRIMARY KEY (`pipeline_id`, `table_schema`, `table_name`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
        ))
        .await
        .map_err(|e| database("create capture upgrade state table", e))?;
        let cols: Vec<String> = conn
            .exec(
                "SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS WHERE BINARY TABLE_SCHEMA = BINARY ? AND TABLE_NAME = ?",
                (&self.outbox_schema, UPGRADE_STATE_TABLE),
            )
            .await
            .map_err(|e| database("inspect capture upgrade state columns", e))?;
        let mut adds = Vec::new();
        if !cols.iter().any(|c| c == "manifest_digest") {
            adds.push("ADD COLUMN `manifest_digest` BINARY(32) NOT NULL".to_owned());
        }
        if !cols.iter().any(|c| c == "manifest_table_count") {
            adds.push(
                "ADD COLUMN `manifest_table_count` INT UNSIGNED NOT NULL DEFAULT 0".to_owned(),
            );
        }
        if !cols.iter().any(|c| c == "manifest_spec") {
            adds.push("ADD COLUMN `manifest_spec` MEDIUMBLOB NOT NULL".to_owned());
        }
        if !adds.is_empty() {
            conn.query_drop(format!("ALTER TABLE {upgrade_state} {}", adds.join(", ")))
                .await
                .map_err(|e| database("upgrade capture upgrade state schema", e))?;
        }
        Ok(())
    }

    async fn initialize_pipeline_upgrade_manifest(
        &self,
        conn: &mut Conn,
        plan: &CaptureUpgradePlan,
        manifest: &UpgradeManifest,
    ) -> TriggerResult<()> {
        let upgrade_state = self.system_table(UPGRADE_STATE_TABLE)?;
        conn.query_drop("START TRANSACTION")
            .await
            .map_err(|e| database("start capture upgrade manifest transaction", e))?;
        let tx_res: TriggerResult<()> = async {
            conn.exec_drop(
                format!(
                    "DELETE FROM {upgrade_state} WHERE `pipeline_id` = ? AND `table_name` <> ?"
                ),
                (&plan.new_scope.pipeline_id, UPGRADE_PIPELINE_SENTINEL),
            )
            .await
            .map_err(|e| database("clear stale per-table upgrade manifest rows", e))?;
            conn.exec_drop(
                format!(
                    "INSERT INTO {upgrade_state} \
                     (`pipeline_id`, `table_schema`, `table_name`, `from_generation`, `to_generation`, `phase`, `manifest_digest`, `manifest_table_count`, `manifest_spec`, `updated_at`) \
                     VALUES (?, ?, ?, ?, ?, 'INITIAL', ?, ?, ?, UTC_TIMESTAMP()) \
                     ON DUPLICATE KEY UPDATE \
                     `from_generation` = VALUES(`from_generation`), `to_generation` = VALUES(`to_generation`), \
                     `phase` = 'INITIAL', `manifest_digest` = VALUES(`manifest_digest`), \
                     `manifest_table_count` = VALUES(`manifest_table_count`), `manifest_spec` = VALUES(`manifest_spec`), \
                     `updated_at` = VALUES(`updated_at`)"
                ),
                (
                    &plan.new_scope.pipeline_id,
                    &self.outbox_schema,
                    UPGRADE_PIPELINE_SENTINEL,
                    plan.old_scope.source_generation,
                    plan.new_scope.source_generation,
                    manifest.digest.as_slice(),
                    manifest.table_count,
                    manifest.spec_bytes.as_slice(),
                ),
            )
            .await
            .map_err(|e| database("persist capture upgrade manifest sentinel", e))?;
            for (schema_name, table_name) in &manifest.table_keys {
                conn.exec_drop(
                    format!(
                        "INSERT INTO {upgrade_state} \
                         (`pipeline_id`, `table_schema`, `table_name`, `from_generation`, `to_generation`, `phase`, `manifest_digest`, `manifest_table_count`, `manifest_spec`, `updated_at`) \
                         VALUES (?, ?, ?, ?, ?, 'PENDING', ?, ?, ?, UTC_TIMESTAMP())"
                    ),
                    (
                        &plan.new_scope.pipeline_id,
                        schema_name,
                        table_name,
                        plan.old_scope.source_generation,
                        plan.new_scope.source_generation,
                        manifest.digest.as_slice(),
                        manifest.table_count,
                        &[][..],
                    ),
                )
                .await
                .map_err(|e| database("persist per-table capture upgrade manifest entry", e))?;
            }
            Ok(())
        }
        .await;
        match tx_res {
            Ok(()) => conn
                .query_drop("COMMIT")
                .await
                .map_err(|e| database("commit capture upgrade manifest transaction", e)),
            Err(err) => {
                let _ = conn.query_drop("ROLLBACK").await;
                Err(err)
            }
        }
    }

    async fn verify_persisted_manifest_rows(
        &self,
        conn: &mut Conn,
        plan: &CaptureUpgradePlan,
        manifest: &UpgradeManifest,
    ) -> TriggerResult<()> {
        let upgrade_state = self.system_table(UPGRADE_STATE_TABLE)?;
        let rows: Vec<(String, String, u64, u64, Vec<u8>)> = conn
            .exec(
                format!(
                    "SELECT `table_schema`, `table_name`, `from_generation`, `to_generation`, `manifest_digest` \
                     FROM {upgrade_state} WHERE `pipeline_id` = ? AND `table_name` <> ?"
                ),
                (&plan.new_scope.pipeline_id, UPGRADE_PIPELINE_SENTINEL),
            )
            .await
            .map_err(|e| database("read persisted upgrade manifest rows", e))?;
        let mut persisted = BTreeSet::new();
        for (schema_name, table_name, from_gen, to_gen, row_digest) in rows {
            if from_gen != plan.old_scope.source_generation
                || to_gen != plan.new_scope.source_generation
                || row_digest.as_slice() != manifest.digest
            {
                return Err(SyncError::SchemaMismatch(format!(
                    "upgrade manifest entry `{schema_name}`.`{table_name}` does not match persisted pipeline manifest"
                ))
                .into());
            }
            persisted.insert((schema_name, table_name));
        }
        if persisted != manifest.table_keys {
            return Err(SyncError::SchemaMismatch(format!(
                "upgrade table manifest mismatch: expected {:?}, resume provided {:?}",
                persisted, manifest.table_keys
            ))
            .into());
        }
        Ok(())
    }

    async fn count_verified_manifest_rows(
        &self,
        conn: &mut Conn,
        plan: &CaptureUpgradePlan,
        manifest: &UpgradeManifest,
    ) -> TriggerResult<u64> {
        let upgrade_state = self.system_table(UPGRADE_STATE_TABLE)?;
        let count: Option<u64> = conn
            .exec_first(
                format!(
                    "SELECT COUNT(*) FROM {upgrade_state} \
                     WHERE `pipeline_id` = ? AND `table_name` <> ? \
                     AND `from_generation` = ? AND `to_generation` = ? \
                     AND `manifest_digest` = ? AND `phase` = 'VERIFIED'"
                ),
                (
                    &plan.new_scope.pipeline_id,
                    UPGRADE_PIPELINE_SENTINEL,
                    plan.old_scope.source_generation,
                    plan.new_scope.source_generation,
                    manifest.digest.as_slice(),
                ),
            )
            .await
            .map_err(|e| database("count verified manifest tables", e))?;
        Ok(count.unwrap_or(0))
    }

    async fn set_table_upgrade_phase(
        &self,
        conn: &mut Conn,
        plan: &CaptureUpgradePlan,
        table: &TableSchema,
        phase: &str,
        manifest: &UpgradeManifest,
    ) -> TriggerResult<()> {
        let upgrade_state = self.system_table(UPGRADE_STATE_TABLE)?;
        conn.exec_drop(
            format!(
                "UPDATE {upgrade_state} SET `phase` = ?, `updated_at` = UTC_TIMESTAMP() \
                 WHERE `pipeline_id` = ? AND `table_schema` = ? AND `table_name` = ? \
                 AND `from_generation` = ? AND `to_generation` = ? AND `manifest_digest` = ?"
            ),
            (
                phase,
                &plan.new_scope.pipeline_id,
                &table.schema_name,
                &table.table_name,
                plan.old_scope.source_generation,
                plan.new_scope.source_generation,
                manifest.digest.as_slice(),
            ),
        )
        .await
        .map_err(|e| database("update per-table capture upgrade phase", e))?;
        let persisted_phase: Option<String> = conn
            .exec_first(
                format!(
                    "SELECT `phase` FROM {upgrade_state} \
                     WHERE `pipeline_id` = ? AND `table_schema` = ? AND `table_name` = ? \
                     AND `from_generation` = ? AND `to_generation` = ? AND `manifest_digest` = ?"
                ),
                (
                    &plan.new_scope.pipeline_id,
                    &table.schema_name,
                    &table.table_name,
                    plan.old_scope.source_generation,
                    plan.new_scope.source_generation,
                    manifest.digest.as_slice(),
                ),
            )
            .await
            .map_err(|e| database("verify updated per-table capture upgrade phase", e))?;
        if persisted_phase.as_deref() != Some(phase) {
            return Err(SyncError::SchemaMismatch(format!(
                "missing persisted manifest entry for `{}`.`{}`",
                table.schema_name, table.table_name
            ))
            .into());
        }
        Ok(())
    }

    /// Builds the authoritative capture inventory of this pipeline from three sources: the
    /// configured tables, every trigger registry entry of this pipeline and source node, and every
    /// live `bifrost_`-prefixed trigger in the relevant schemas. Unreadable registry entries fail
    /// closed; registered triggers are looked up by name so an invisible one is reported, never
    /// skipped.
    async fn discover_inventory(
        &self,
        conn: &mut Conn,
        plan: &CaptureUpgradePlan,
        configured: &ConfiguredCaptureTables,
        schemas: &BTreeSet<String>,
    ) -> TriggerResult<CaptureInventory> {
        require_complete_trigger_visibility(conn).await?;
        let registry = self.system_table(TRIGGER_REGISTRY_TABLE)?;
        let rows: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> = conn
            .query(format!(
                "SELECT `trigger_schema`, `trigger_name`, `fingerprint` FROM {registry}"
            ))
            .await
            .map_err(|e| database("scan trigger registry for capture inventory", e))?;
        let mut tables = configured.tables.clone();
        let mut scan_schemas = schemas.clone();
        scan_schemas.extend(configured.tables.iter().map(|(schema, _)| schema.clone()));
        let mut registered = Vec::new();
        let mut foreign = HashSet::new();
        for (schema_bytes, name_bytes, fingerprint) in rows {
            let (Ok(trigger_schema), Ok(trigger_name)) = (
                String::from_utf8(schema_bytes),
                String::from_utf8(name_bytes),
            ) else {
                return Err(SyncError::SchemaMismatch(
                    "trigger registry contains an unreadable entry; refusing to infer ownership"
                        .into(),
                )
                .into());
            };
            let Some(identity) = registration_identity(&fingerprint) else {
                return Err(SyncError::SchemaMismatch(format!(
                    "trigger registry entry `{trigger_schema}`.`{trigger_name}` has an unreadable fingerprint"
                ))
                .into());
            };
            if identity.trigger_schema != trigger_schema || identity.trigger_name != trigger_name {
                return Err(SyncError::SchemaMismatch(format!(
                    "trigger registry entry `{trigger_schema}`.`{trigger_name}` does not match its fingerprint identity"
                ))
                .into());
            }
            if identity.scope.pipeline_id != plan.old_scope.pipeline_id
                || identity.scope.source_node_id != plan.old_scope.source_node_id
            {
                foreign.insert((trigger_schema, trigger_name));
                continue;
            }
            let live = self
                .inspect_named(conn, &trigger_schema, &trigger_name)
                .await?;
            tables.insert(identity.table.clone());
            scan_schemas.insert(identity.table.0.clone());
            registered.push(RegisteredCapture {
                tag: identity.tag,
                scope: identity.scope,
                trigger_schema,
                trigger_name,
                table: identity.table,
                fingerprint,
                live,
            });
        }
        // Every schema on the server is scanned. Visibility was proven complete above, so a
        // trigger missing here really does not exist. Outside this pipeline's own schemas, a
        // `bifrost_` trigger belongs to this inventory when it writes this pipeline's Outbox;
        // other installations on a shared server keep their own Outbox.
        let mut unregistered = Vec::new();
        let live_triggers: Vec<TriggerInfo> = conn
            .exec_map(
                format!(
                    "SELECT {TRIGGER_COLUMNS} FROM INFORMATION_SCHEMA.TRIGGERS \
                     ORDER BY TRIGGER_SCHEMA, TRIGGER_NAME"
                ),
                (),
                trigger_from_row,
            )
            .await
            .map_err(|e| database("scan all live Bifrost triggers for capture inventory", e))?;
        for trigger in live_triggers {
            if !trigger.name.starts_with(TRIGGER_NAME_PREFIX) {
                continue;
            }
            let key = (trigger.schema_name.clone(), trigger.name.clone());
            if foreign.contains(&key)
                || registered
                    .iter()
                    .any(|r| r.trigger_schema == key.0 && r.trigger_name == key.1)
            {
                continue;
            }
            if !scan_schemas.contains(&trigger.schema_name)
                && !writes_outbox(
                    &trigger.schema_name,
                    &trigger.definition,
                    &self.outbox_schema,
                )
            {
                continue;
            }
            tables.insert((trigger.table_schema.clone(), trigger.table_name.clone()));
            unregistered.push(trigger);
        }
        let upgrade_state_exists: Option<u8> = conn
            .exec_first(
                "SELECT 1 FROM INFORMATION_SCHEMA.TABLES \
                 WHERE BINARY TABLE_SCHEMA = BINARY ? AND TABLE_NAME = ?",
                (&self.outbox_schema, UPGRADE_STATE_TABLE),
            )
            .await
            .map_err(|e| database("check capture upgrade state existence", e))?;
        if upgrade_state_exists.is_some() {
            let upgrade_state = self.system_table(UPGRADE_STATE_TABLE)?;
            let persisted: Vec<(String, String)> = conn
                .exec(
                    format!(
                        "SELECT `table_schema`, `table_name` FROM {upgrade_state} \
                         WHERE `pipeline_id` = ? AND `table_name` <> ?"
                    ),
                    (&plan.new_scope.pipeline_id, UPGRADE_PIPELINE_SENTINEL),
                )
                .await
                .map_err(|e| database("read persisted manifest tables for capture inventory", e))?;
            tables.extend(persisted);
        }
        Ok(CaptureInventory {
            tables,
            registered,
            unregistered,
        })
    }

    /// Checks registry/live consistency for `gate`. At `GenerationSwitch` dead pending intents
    /// (registered PENDING, trigger confirmed absent on a table whose TRIGGER privilege was
    /// verified) are removed; any other mismatch fails closed.
    async fn check_inventory(
        &self,
        conn: &mut Conn,
        plan: &CaptureUpgradePlan,
        inventory: &CaptureInventory,
        gate: InventoryGate,
        expected_new: &[((String, String), GeneratedTrigger)],
    ) -> TriggerResult<()> {
        if let Some(trigger) = inventory.unregistered.first() {
            return Err(SyncError::SchemaMismatch(format!(
                "unregistered Bifrost trigger `{}`.`{}` on `{}`.`{}` has no trusted ownership record",
                trigger.schema_name, trigger.name, trigger.table_schema, trigger.table_name
            ))
            .into());
        }
        let mut dead_intents = Vec::new();
        for entry in &inventory.registered {
            let Some(live) = entry.live.as_ref() else {
                match (entry.tag, gate) {
                    (TRIGGER_FINGERPRINT_PENDING_TAG, InventoryGate::Start) => continue,
                    (TRIGGER_FINGERPRINT_PENDING_TAG, InventoryGate::GenerationSwitch) => {
                        dead_intents.push(entry);
                        continue;
                    }
                    _ => {
                        return Err(SyncError::SchemaMismatch(format!(
                            "registered Bifrost trigger `{}`.`{}` on `{}`.`{}` is not visible (dropped or hidden by missing TRIGGER privilege)",
                            entry.trigger_schema, entry.trigger_name, entry.table.0, entry.table.1
                        ))
                        .into());
                    }
                }
            };
            if (live.table_schema.as_str(), live.table_name.as_str())
                != (entry.table.0.as_str(), entry.table.1.as_str())
                || !matches_owned_registration(&entry.scope, live, Some(&entry.fingerprint))
            {
                return Err(SyncError::SchemaMismatch(format!(
                    "live trigger `{}`.`{}` drifted from its registered fingerprint",
                    entry.trigger_schema, entry.trigger_name
                ))
                .into());
            }
            if gate != InventoryGate::Start
                && (entry.tag != TRIGGER_FINGERPRINT_ACTIVE_TAG
                    || !matches_active_registration(
                        &plan.new_scope,
                        live,
                        Some(&entry.fingerprint),
                    )
                    || !live.definition.contains(BIDIRECTIONAL_GUARD_MARKER))
            {
                return Err(SyncError::SchemaMismatch(format!(
                    "residual legacy or un-upgraded trigger `{}`.`{}` on `{}`.`{}` (gen {}) blocks pipeline completion",
                    entry.trigger_schema,
                    entry.trigger_name,
                    entry.table.0,
                    entry.table.1,
                    entry.scope.source_generation
                ))
                .into());
            }
        }
        if gate == InventoryGate::Completed {
            let visible_owned = inventory
                .registered
                .iter()
                .filter(|entry| entry.live.is_some())
                .count();
            for (table, generated) in expected_new {
                let installed = inventory.registered.iter().any(|entry| {
                    &entry.table == table
                        && entry.trigger_name == generated.name
                        && entry
                            .live
                            .as_ref()
                            .is_some_and(|live| matches_definition(live, generated))
                });
                if !installed {
                    return Err(SyncError::SchemaMismatch(format!(
                        "bidirectional trigger `{}` on `{}`.`{}` is missing or differs from its expected definition",
                        generated.name, table.0, table.1
                    ))
                    .into());
                }
            }
            if visible_owned != expected_new.len() {
                return Err(SyncError::SchemaMismatch(format!(
                    "pipeline owns {visible_owned} live trigger(s), expected exactly {}",
                    expected_new.len()
                ))
                .into());
            }
        }
        if !dead_intents.is_empty() {
            let registry = self.system_table(TRIGGER_REGISTRY_TABLE)?;
            for entry in dead_intents {
                conn.exec_drop(
                    format!(
                        "DELETE FROM {registry} WHERE `trigger_schema` = ? AND `trigger_name` = ? AND `fingerprint` = ?"
                    ),
                    (
                        entry.trigger_schema.as_bytes(),
                        entry.trigger_name.as_bytes(),
                        entry.fingerprint.as_slice(),
                    ),
                )
                .await
                .map_err(|e| database("remove dead pending trigger registration", e))?;
            }
        }
        Ok(())
    }

    /// Rescans the full inventory and requires it to equal the persisted manifest before a
    /// generation switch or a COMPLETED marker.
    #[allow(clippy::too_many_arguments)]
    async fn rescan_inventory_gate(
        &self,
        conn: &mut Conn,
        plan: &CaptureUpgradePlan,
        configured: &ConfiguredCaptureTables,
        schemas: &BTreeSet<String>,
        manifest: &UpgradeManifest,
        gate: InventoryGate,
        expected_new: &[((String, String), GeneratedTrigger)],
    ) -> TriggerResult<()> {
        let inventory = self
            .discover_inventory(conn, plan, configured, schemas)
            .await?;
        if inventory.tables != manifest.table_keys {
            return Err(SyncError::SchemaMismatch(format!(
                "capture inventory {:?} differs from the persisted manifest {:?}",
                inventory.tables, manifest.table_keys
            ))
            .into());
        }
        self.check_inventory(conn, plan, &inventory, gate, expected_new)
            .await
    }

    async fn mark_pipeline_upgrade_completed(
        &self,
        conn: &mut Conn,
        plan: &CaptureUpgradePlan,
        configured: &ConfiguredCaptureTables,
        manifest: &UpgradeManifest,
        schemas: &BTreeSet<String>,
        expected_new: &[((String, String), GeneratedTrigger)],
    ) -> TriggerResult<()> {
        self.rescan_inventory_gate(
            conn,
            plan,
            configured,
            schemas,
            manifest,
            InventoryGate::Completed,
            expected_new,
        )
        .await?;
        self.verify_persisted_manifest_rows(conn, plan, manifest)
            .await?;
        let verified_count = self
            .count_verified_manifest_rows(conn, plan, manifest)
            .await?;
        if verified_count != u64::from(manifest.table_count) {
            return Err(SyncError::SchemaMismatch(format!(
                "cannot mark capture upgrade COMPLETED: only {verified_count} of {} manifest table(s) reached VERIFIED",
                manifest.table_count
            ))
            .into());
        }
        self.set_pipeline_upgrade_phase(conn, plan, "COMPLETED")
            .await
    }

    async fn set_pipeline_upgrade_phase(
        &self,
        conn: &mut Conn,
        plan: &CaptureUpgradePlan,
        phase: &str,
    ) -> TriggerResult<()> {
        let upgrade_state = self.system_table(UPGRADE_STATE_TABLE)?;
        conn.exec_drop(
            format!(
                "UPDATE {upgrade_state} SET `phase` = ?, `updated_at` = UTC_TIMESTAMP() \
                 WHERE `pipeline_id` = ? AND `table_schema` = ? AND `table_name` = ? \
                 AND `from_generation` = ? AND `to_generation` = ?"
            ),
            (
                phase,
                &plan.new_scope.pipeline_id,
                &self.outbox_schema,
                UPGRADE_PIPELINE_SENTINEL,
                plan.old_scope.source_generation,
                plan.new_scope.source_generation,
            ),
        )
        .await
        .map_err(|e| database("persist capture upgrade phase", e))?;
        let persisted_phase: Option<String> = conn
            .exec_first(
                format!(
                    "SELECT `phase` FROM {upgrade_state} \
                     WHERE `pipeline_id` = ? AND `table_schema` = ? AND `table_name` = ? \
                     AND `from_generation` = ? AND `to_generation` = ?"
                ),
                (
                    &plan.new_scope.pipeline_id,
                    &self.outbox_schema,
                    UPGRADE_PIPELINE_SENTINEL,
                    plan.old_scope.source_generation,
                    plan.new_scope.source_generation,
                ),
            )
            .await
            .map_err(|e| database("verify updated capture upgrade sentinel phase", e))?;
        if persisted_phase.as_deref() != Some(phase) {
            return Err(SyncError::SchemaMismatch(
                "persisted capture upgrade manifest sentinel disappeared mid-upgrade".into(),
            )
            .into());
        }
        Ok(())
    }

    async fn isolate_legacy_generation_tx(
        &self,
        conn: &mut Conn,
        plan: &CaptureUpgradePlan,
    ) -> TriggerResult<()> {
        let legacy_table_name = format!(
            "sync_outbox_legacy_gen_{}",
            plan.old_scope.source_generation
        );
        let archive = self.system_table(&legacy_table_name)?;
        let outbox = self.system_table(OUTBOX_TABLE)?;
        let meta = self.system_table(OUTBOX_META_TABLE)?;

        conn.query_drop(format!(
            "CREATE TABLE IF NOT EXISTS {archive} (
                `id` BIGINT UNSIGNED NOT NULL,
                `table_name` VARCHAR(128) NOT NULL,
                `op_type` CHAR(1) CHARACTER SET ascii NOT NULL,
                `old_pk_payload` MEDIUMBLOB NULL,
                `new_pk_payload` MEDIUMBLOB NULL,
                `status` TINYINT UNSIGNED NOT NULL,
                `attempts` INT UNSIGNED NOT NULL,
                `created_at` DATETIME NOT NULL,
                `next_attempt_at` DATETIME NOT NULL,
                `acked_at` DATETIME NULL,
                `last_error` TEXT NULL,
                `isolated_at` DATETIME NOT NULL,
                PRIMARY KEY (`id`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
        ))
        .await
        .map_err(|e| database("create legacy generation archive table", e))?;

        conn.query_drop("START TRANSACTION")
            .await
            .map_err(|e| database("start legacy generation isolation transaction", e))?;
        let tx_res: TriggerResult<()> = async {
            conn.query_drop(format!(
                "INSERT IGNORE INTO {archive} \
                 (`id`, `table_name`, `op_type`, `old_pk_payload`, `new_pk_payload`, `status`, \
                  `attempts`, `created_at`, `next_attempt_at`, `acked_at`, `last_error`, `isolated_at`) \
                 SELECT `id`, `table_name`, `op_type`, `old_pk_payload`, `new_pk_payload`, `status`, \
                        `attempts`, `created_at`, `next_attempt_at`, `acked_at`, `last_error`, UTC_TIMESTAMP() \
                 FROM {outbox} WHERE `status` <> 1"
            ))
            .await
            .map_err(|e| database("archive legacy un-acked outbox events", e))?;
            conn.query_drop(format!("DELETE FROM {outbox} WHERE `status` <> 1"))
                .await
                .map_err(|e| database("remove isolated legacy un-acked outbox events", e))?;
            conn.exec_drop(
                format!(
                    "UPDATE {meta} SET `source_generation` = ?, \
                     `high_water_mark` = COALESCE((SELECT MAX(`id`) FROM {outbox}), 0) \
                     WHERE `id` = 1 AND `source_generation` = ?"
                ),
                (
                    plan.new_scope.source_generation,
                    plan.old_scope.source_generation,
                ),
            )
            .await
            .map_err(|e| database("advance Outbox source_generation during upgrade", e))?;
            if conn.affected_rows() == 0 {
                return Err(SyncError::SchemaMismatch(
                    "sync_outbox_meta source_generation changed concurrently during upgrade"
                        .into(),
                )
                .into());
            }
            self.set_pipeline_upgrade_phase(conn, plan, "GENERATION_SWITCHED")
                .await?;
            Ok(())
        }
        .await;

        match tx_res {
            Ok(()) => conn
                .query_drop("COMMIT")
                .await
                .map_err(|e| database("commit legacy generation isolation", e)),
            Err(err) => {
                let _ = conn.query_drop("ROLLBACK").await;
                Err(err)
            }
        }
    }

    async fn drop_verified_triggers(
        &self,
        conn: &mut Conn,
        scope: &EventScope,
        owned: Vec<(TriggerInfo, Vec<u8>)>,
    ) -> TriggerResult<Vec<String>> {
        self.drop_verified_triggers_with_fault(conn, scope, owned, false)
            .await
    }

    /// Demotes each registration to PENDING before `DROP TRIGGER` and removes it afterwards, so
    /// an interruption between the two leaves a dead intent (resumable) rather than an ACTIVE
    /// registration for a trigger that no longer exists (which fails closed).
    async fn drop_verified_triggers_with_fault(
        &self,
        conn: &mut Conn,
        scope: &EventScope,
        owned: Vec<(TriggerInfo, Vec<u8>)>,
        fail_before_unregister: bool,
    ) -> TriggerResult<Vec<String>> {
        let registry = self.system_table(TRIGGER_REGISTRY_TABLE)?;
        conn.query_drop("SET SESSION lock_wait_timeout = 5")
            .await
            .map_err(|e| database("bound Trigger DDL lock wait", e))?;
        let mut removed = Vec::new();
        for (trigger, registration) in owned {
            let latest = self
                .inspect_named(conn, &trigger.schema_name, &trigger.name)
                .await?;
            let current_registration = self.registration(conn, &trigger).await?;
            if current_registration.as_deref() != Some(registration.as_slice())
                || !latest.as_ref().is_some_and(|info| {
                    matches_owned_registration(scope, info, Some(&registration))
                })
            {
                return Err(ownership_error(&trigger));
            }
            let mut pending = registration.clone();
            pending[0] = TRIGGER_FINGERPRINT_PENDING_TAG;
            if pending != registration {
                conn.exec_drop(
                    format!("UPDATE {registry} SET `fingerprint` = ? WHERE `trigger_schema` = ? AND `trigger_name` = ? AND `fingerprint` = ?"),
                    (pending.as_slice(), trigger.schema_name.as_bytes(), trigger.name.as_bytes(), registration.as_slice()),
                )
                .await
                .map_err(|e| database("mark trigger registration pending before drop", e))?;
                if conn.affected_rows() != 1 {
                    return Err(ownership_error(&trigger));
                }
            }
            let name = MySql55Dialect.qualified_name(&trigger.schema_name, &trigger.name)?;
            conn.query_drop(format!("DROP TRIGGER {name}"))
                .await
                .map_err(|e| database("drop verified capture trigger", e))?;
            if fail_before_unregister {
                return Err(injected_upgrade_fault(
                    "after dropping old trigger before unregistering it",
                ));
            }
            conn.exec_drop(
                format!("DELETE FROM {registry} WHERE `trigger_schema` = ? AND `trigger_name` = ? AND `fingerprint` = ?"),
                (trigger.schema_name.as_bytes(), trigger.name.as_bytes(), pending),
            )
            .await
            .map_err(|e| database("remove dropped trigger from registry", e))?;
            removed.push(trigger.name);
        }
        Ok(removed)
    }

    async fn restore_capture_mode(
        &self,
        conn: &mut Conn,
        table: &TableSchema,
        scope: &EventScope,
        previous: &Self,
    ) -> TriggerResult<()> {
        self.uninstall(conn, &table.schema_name, &table.table_name, scope)
            .await?;
        previous
            .install_on(conn, table, scope, None)
            .await
            .map_err(|error| error.cause)?;
        Ok(())
    }

    fn generate(
        &self,
        table: &TableSchema,
        scope: &EventScope,
    ) -> SyncResult<[GeneratedTrigger; 3]> {
        match &self.capture {
            Some(capture) => {
                TriggerGenerator.generate_bidirectional(table, &self.outbox_schema, scope, capture)
            }
            None => TriggerGenerator.generate(table, &self.outbox_schema),
        }
    }

    pub async fn inspect(
        &self,
        conn: &mut Conn,
        schema: &str,
        table: &str,
    ) -> TriggerResult<Vec<TriggerInfo>> {
        MySql55Dialect.qualified_name(schema, table)?;
        let sql = format!(
            "SELECT {TRIGGER_COLUMNS} FROM INFORMATION_SCHEMA.TRIGGERS \
             WHERE EVENT_OBJECT_SCHEMA = ? AND EVENT_OBJECT_TABLE = ? \
             AND BINARY EVENT_OBJECT_SCHEMA = BINARY ? AND BINARY EVENT_OBJECT_TABLE = BINARY ? \
             ORDER BY TRIGGER_NAME"
        );
        conn.exec_map(sql, (schema, table, schema, table), trigger_from_row)
            .await
            .map_err(|e| database("inspect table triggers", e))
    }

    /// Installs one-way capture through `conn`. A bidirectional manager refuses an external
    /// connection; use [`Self::install_capture`].
    pub async fn install(
        &self,
        conn: &mut Conn,
        table: &TableSchema,
        scope: &EventScope,
    ) -> Result<Vec<String>, TriggerInstallError> {
        self.install_with_fault(conn, table, scope, None).await
    }

    #[doc(hidden)]
    pub async fn install_with_fault(
        &self,
        conn: &mut Conn,
        table: &TableSchema,
        scope: &EventScope,
        fault: Option<TriggerLifecycleFault>,
    ) -> Result<Vec<String>, TriggerInstallError> {
        if self.capture.is_some() {
            return Err(TriggerInstallError {
                installed: Vec::new(),
                cause: SyncError::ConfigurationError(
                    "bidirectional capture installs only through its CapturePools write connector (install_capture); an external connection is refused".into(),
                )
                .into(),
            });
        }
        self.install_on(conn, table, scope, fault).await
    }

    /// Installs bidirectional capture through the capture's own write connector and returns the
    /// handle a reader must be built from.
    pub async fn install_capture(
        &self,
        table: &TableSchema,
        scope: &EventScope,
    ) -> Result<InstalledCapture, TriggerInstallError> {
        self.install_capture_with_fault(table, scope, None).await
    }

    #[doc(hidden)]
    pub async fn install_capture_with_fault(
        &self,
        table: &TableSchema,
        scope: &EventScope,
        fault: Option<TriggerLifecycleFault>,
    ) -> Result<InstalledCapture, TriggerInstallError> {
        let failed = |cause: TriggerError| TriggerInstallError {
            installed: Vec::new(),
            cause,
        };
        let capture = self.capture.as_ref().ok_or_else(|| {
            failed(
                SyncError::ConfigurationError(
                    "install_capture requires a bidirectional capture".into(),
                )
                .into(),
            )
        })?;
        let mut conn = capture
            .pools
            .writer()
            .installation_conn()
            .await
            .map_err(|error| failed(error.into()))?;
        let names = self.install_on(&mut conn, table, scope, fault).await?;
        Ok(InstalledCapture {
            capture: capture.clone(),
            table: table.clone(),
            scope: scope.clone(),
            trigger_names: names,
        })
    }

    /// Verifies already-installed bidirectional capture through the capture's own write
    /// connector (for example after a restart or an upgrade) and returns the reader handle.
    pub async fn verify_capture(
        &self,
        table: &TableSchema,
        scope: &EventScope,
    ) -> TriggerResult<InstalledCapture> {
        let capture = self.capture.as_ref().ok_or_else(|| {
            SyncError::ConfigurationError("verify_capture requires a bidirectional capture".into())
        })?;
        let mut conn = capture.pools.writer().installation_conn().await?;
        let empty = BTreeSet::new();
        self.verify_with_extra_allowed(&mut conn, table, scope, &empty)
            .await?;
        let trigger_names = self
            .generate(table, scope)?
            .iter()
            .map(|trigger| trigger.name.clone())
            .collect();
        Ok(InstalledCapture {
            capture: capture.clone(),
            table: table.clone(),
            scope: scope.clone(),
            trigger_names,
        })
    }

    async fn install_on(
        &self,
        conn: &mut Conn,
        table: &TableSchema,
        scope: &EventScope,
        fault: Option<TriggerLifecycleFault>,
    ) -> Result<Vec<String>, TriggerInstallError> {
        let mut installed = Vec::new();
        match self
            .install_inner_with_fault(conn, table, scope, &mut installed, fault)
            .await
        {
            Ok(()) => Ok(installed),
            Err(cause) => Err(TriggerInstallError { installed, cause }),
        }
    }

    async fn install_inner_with_fault(
        &self,
        conn: &mut Conn,
        table: &TableSchema,
        scope: &EventScope,
        installed: &mut Vec<String>,
        fault: Option<TriggerLifecycleFault>,
    ) -> TriggerResult<()> {
        let empty_extra = BTreeSet::new();
        self.install_inner_with_fault_skip_side_effects(
            conn,
            table,
            scope,
            installed,
            fault,
            &empty_extra,
        )
        .await
    }

    async fn install_inner_with_fault_skip_side_effects(
        &self,
        conn: &mut Conn,
        table: &TableSchema,
        scope: &EventScope,
        installed: &mut Vec<String>,
        fault: Option<TriggerLifecycleFault>,
        extra_allowed_targets: &BTreeSet<(String, String)>,
    ) -> TriggerResult<()> {
        let generated = self.generate(table, scope)?;
        require_innodb(conn, &table.schema_name, &table.table_name).await?;
        let mut allowed_targets = self.allowed_side_effects.clone();
        allowed_targets.extend(extra_allowed_targets.iter().cloned());
        if self.capture.is_some() {
            check_cross_table_trigger_side_effects(
                conn,
                &self.outbox_schema,
                table,
                &allowed_targets,
                &self.allowed_routines,
                &[scope],
                true,
            )
            .await?;
        }
        let live = self
            .inspect(conn, &table.schema_name, &table.table_name)
            .await?;
        let mut existing_slots = Vec::new();
        let mut missing = Vec::new();

        // Examine every slot before executing any CREATE, including names on this table
        // that have drifted to another event or timing.
        for expected in &generated {
            if let Some(trigger) = occupant(&live, expected) {
                let registered = self.registration(conn, trigger).await?;
                check_owned_slot_with_pending(scope, expected, trigger, registered.as_deref())?;
                existing_slots.push((trigger, registered));
            } else {
                missing.push(expected);
            }
        }

        for system_table in [OUTBOX_TABLE, OUTBOX_META_TABLE, TRIGGER_REGISTRY_TABLE] {
            require_innodb(conn, &self.outbox_schema, system_table).await?;
        }
        configure_install_session(conn).await?;
        let definer = require_install_privileges(conn, table).await?;
        require_live_primary_key(conn, table).await?;
        self.verify_bidirectional_setup(conn, table).await?;
        let database_collation = database_collation(conn, &table.schema_name).await?;
        for (trigger, registered) in existing_slots {
            check_creation_settings(trigger, Some(&definer), &database_collation)?;
            if !matches_active_registration(scope, trigger, registered.as_deref()) {
                // Promote a pre-registered pending trigger left behind by an interrupted CREATE.
                self.register(conn, scope, trigger.clone()).await?;
            }
            installed.push(trigger.name.clone());
        }

        self.probe_outbox(conn).await?;
        if !missing.is_empty() {
            self.probe_registry(conn).await?;
        }
        self.ensure_generation(conn, scope, true).await?;

        for expected in missing {
            if let Some(foreign) = self
                .inspect_named(conn, &table.schema_name, &expected.name)
                .await?
            {
                return Err(conflict(expected, &foreign));
            }
            let expected_info = TriggerInfo {
                schema_name: table.schema_name.clone(),
                name: expected.name.clone(),
                table_schema: table.schema_name.clone(),
                table_name: table.table_name.clone(),
                timing: TriggerTiming::After,
                events: vec![expected.event],
                definition: expected.action_statement.clone(),
                definer: Some(definer.clone()),
                sql_mode: Some(SQL_MODE.into()),
                character_set_client: Some(CLIENT_CHARSET.into()),
                collation_connection: Some(CONNECTION_COLLATION.into()),
                database_collation: Some(database_collation.clone()),
            };
            // Persist pending intent in sync_trigger_registry BEFORE CREATE TRIGGER so a
            // crash after CREATE's implicit commit leaves a verifiable ownership trail.
            self.register_pending(conn, scope, &expected_info).await?;
            if fault == Some(TriggerLifecycleFault::BeforeTriggerCreate(expected.event)) {
                return Err(injected_upgrade_fault("before CREATE TRIGGER"));
            }

            if let Err(error) = conn.query_drop(&expected.create_sql).await {
                if matches!(&error, mysql_async::Error::Server(server) if matches!(server.code, 1235 | 1359))
                {
                    let live = self
                        .inspect(conn, &table.schema_name, &table.table_name)
                        .await?;
                    if let Some(trigger) = occupant(&live, expected) {
                        return Err(conflict(expected, trigger));
                    }
                    if let Some(trigger) = self
                        .inspect_named(conn, &table.schema_name, &expected.name)
                        .await?
                    {
                        return Err(conflict(expected, &trigger));
                    }
                }
                return Err(database("create capture trigger", error));
            }
            installed.push(expected.name.clone());
            if fault
                == Some(TriggerLifecycleFault::AfterTriggerCreateBeforeRegister(
                    expected.event,
                ))
            {
                return Err(injected_upgrade_fault(
                    "after CREATE TRIGGER before finalized registration",
                ));
            }
            let info = self
                .inspect_named(conn, &table.schema_name, &expected.name)
                .await?
                .ok_or_else(|| {
                    SyncError::SchemaMismatch(format!(
                        "created trigger {:?} is missing from INFORMATION_SCHEMA",
                        expected.name
                    ))
                })?;
            if info.schema_name != table.schema_name
                || info.table_schema != table.schema_name
                || info.table_name != table.table_name
                || !matches_definition(&info, expected)
            {
                return Err(conflict(expected, &info));
            }
            check_creation_settings(&info, Some(&definer), &database_collation)?;
            self.register(conn, scope, info).await?;
        }
        self.verify_with_extra_allowed(conn, table, scope, extra_allowed_targets)
            .await
    }

    /// Verifies one-way capture through `conn`. A bidirectional manager refuses an external
    /// connection; use [`Self::verify_capture`], which runs on the capture's write connector.
    pub async fn verify(
        &self,
        conn: &mut Conn,
        table: &TableSchema,
        scope: &EventScope,
    ) -> TriggerResult<()> {
        if self.capture.is_some() {
            return Err(SyncError::ConfigurationError(
                "bidirectional capture is verified only through its CapturePools write connector (verify_capture); an external connection is refused".into(),
            )
            .into());
        }
        let empty = BTreeSet::new();
        self.verify_with_extra_allowed(conn, table, scope, &empty)
            .await
    }

    async fn verify_with_extra_allowed(
        &self,
        conn: &mut Conn,
        table: &TableSchema,
        scope: &EventScope,
        extra_allowed_targets: &BTreeSet<(String, String)>,
    ) -> TriggerResult<()> {
        let generated = self.generate(table, scope)?;
        require_innodb(conn, &table.schema_name, &table.table_name).await?;
        require_live_primary_key(conn, table).await?;
        self.verify_bidirectional_setup(conn, table).await?;
        if self.capture.is_some() {
            let mut allowed = self.allowed_side_effects.clone();
            allowed.extend(extra_allowed_targets.iter().cloned());
            check_cross_table_trigger_side_effects(
                conn,
                &self.outbox_schema,
                table,
                &allowed,
                &self.allowed_routines,
                &[scope],
                false,
            )
            .await?;
        }
        let existing = self
            .inspect(conn, &table.schema_name, &table.table_name)
            .await?;
        let database_collation = database_collation(conn, &table.schema_name).await?;
        self.ensure_generation(conn, scope, false).await?;
        for expected in &generated {
            let trigger = occupant(&existing, expected).ok_or_else(|| {
                SyncError::SchemaMismatch(format!("missing capture trigger {:?}", expected.name))
            })?;
            let registered = self.registration(conn, trigger).await?;
            check_owned_slot(scope, expected, trigger, registered.as_deref())?;
            check_creation_settings(trigger, None, &database_collation)?;
        }
        Ok(())
    }

    /// Uninstall the registered triggers on a table. The caller must exclude concurrent
    /// external Trigger DDL until this operation returns.
    pub async fn uninstall(
        &self,
        conn: &mut Conn,
        schema: &str,
        table: &str,
        scope: &EventScope,
    ) -> TriggerResult<Vec<String>> {
        let mut owned = Vec::new();
        for trigger in self.inspect(conn, schema, table).await? {
            if let Some(registration) = self.registration(conn, &trigger).await? {
                if !matches_owned_registration(scope, &trigger, Some(&registration)) {
                    return Err(ownership_error(&trigger));
                }
                owned.push((trigger, registration));
            }
        }
        self.drop_verified_triggers(conn, scope, owned).await
    }

    async fn inspect_named(
        &self,
        conn: &mut Conn,
        schema: &str,
        name: &str,
    ) -> TriggerResult<Option<TriggerInfo>> {
        let sql = format!(
            "SELECT {TRIGGER_COLUMNS} FROM INFORMATION_SCHEMA.TRIGGERS \
             WHERE TRIGGER_SCHEMA = ? AND TRIGGER_NAME = ? \
             AND BINARY TRIGGER_SCHEMA = BINARY ?"
        );
        let info = conn
            .exec_first(sql, (schema, name, schema))
            .await
            .map_err(|e| database("inspect named trigger", e))?;
        Ok(info.map(trigger_from_row))
    }

    async fn registration(
        &self,
        conn: &mut Conn,
        info: &TriggerInfo,
    ) -> TriggerResult<Option<Vec<u8>>> {
        let registry = self.system_table(TRIGGER_REGISTRY_TABLE)?;
        conn.exec_first(
            format!("SELECT `fingerprint` FROM {registry} WHERE `trigger_schema` = ? AND `trigger_name` = ?"),
            (info.schema_name.as_bytes(), info.name.as_bytes()),
        ).await.map_err(|e| database("read trigger registry", e))
    }

    async fn register_pending(
        &self,
        conn: &mut Conn,
        scope: &EventScope,
        trigger: &TriggerInfo,
    ) -> TriggerResult<()> {
        let registry = self.system_table(TRIGGER_REGISTRY_TABLE)?;
        let fingerprint = TriggerFingerprint {
            scope: scope.clone(),
            trigger: trigger.clone(),
        };
        let bytes = pending_fingerprint_bytes(&fingerprint)
            .ok_or_else(|| ownership_error(&fingerprint.trigger))?;
        if let Some(existing) = self.registration(conn, trigger).await?
            && !registration_belongs_to_pipeline(scope, &existing)
        {
            return Err(ownership_error(trigger));
        }
        conn.exec_drop(
            format!(
                "INSERT INTO {registry} (`trigger_schema`, `trigger_name`, `fingerprint`) \
                 VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE `fingerprint` = VALUES(`fingerprint`)"
            ),
            (
                trigger.schema_name.as_bytes(),
                trigger.name.as_bytes(),
                bytes,
            ),
        )
        .await
        .map_err(|e| database("pre-register pending capture trigger", e))
    }

    async fn register(
        &self,
        conn: &mut Conn,
        scope: &EventScope,
        trigger: TriggerInfo,
    ) -> TriggerResult<()> {
        let registry = self.system_table(TRIGGER_REGISTRY_TABLE)?;
        let fingerprint = TriggerFingerprint {
            scope: scope.clone(),
            trigger,
        };
        let bytes =
            fingerprint_bytes(&fingerprint).ok_or_else(|| ownership_error(&fingerprint.trigger))?;
        // A successful CREATE proves the name was vacant. A stale entry left after a
        // confirmed DROP can be replaced only here, after checking the newly created object.
        conn.exec_drop(
            format!(
                "INSERT INTO {registry} (`trigger_schema`, `trigger_name`, `fingerprint`) \
                     VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE `fingerprint` = VALUES(`fingerprint`)"
            ),
            (
                fingerprint.trigger.schema_name.as_bytes(),
                fingerprint.trigger.name.as_bytes(),
                bytes,
            ),
        )
        .await
        .map_err(|e| database("register newly created trigger", e))
    }

    async fn probe_outbox(&self, conn: &mut Conn) -> TriggerResult<()> {
        let outbox = self.system_table(OUTBOX_TABLE)?;
        let (columns, values) = if self.capture.is_some() {
            (
                ", `origin_node_id`, `capture_generation`",
                ", 'bifrost_probe', 1",
            )
        } else {
            ("", "")
        };
        // Opening the INSERT path checks write privileges and required columns without
        // allocating an event ID or running any triggers on the Outbox itself.
        conn.query_drop(format!(
            "INSERT INTO {outbox} \
             (`table_name`, `op_type`, `old_pk_payload`, `new_pk_payload`, `created_at`, `next_attempt_at`{columns}) \
             SELECT 'bifrost_probe', 'I', NULL, UNHEX('01010400000000'), NOW(), NOW(){values} FROM DUAL WHERE FALSE"
        )).await.map_err(|e| database("check Outbox write access as trigger definer", e))
    }

    async fn verify_bidirectional_setup(
        &self,
        conn: &mut Conn,
        table: &TableSchema,
    ) -> TriggerResult<()> {
        let Some(_) = &self.capture else {
            return Ok(());
        };
        require_innodb(conn, &self.outbox_schema, CAPTURE_VERSIONS_TABLE).await?;
        let outbox = self.system_table(OUTBOX_TABLE)?;
        let legacy: Option<u8> = conn.query_first(format!(
            "SELECT 1 FROM {outbox} WHERE `status` <> 1 AND (`origin_node_id` = '' OR \
             (`op_type` <> 'I' AND `old_row_payload` IS NULL) OR (`op_type` <> 'D' AND `new_row_payload` IS NULL)) LIMIT 1"
        )).await.map_err(|e| database("verify bidirectional Outbox columns and drained legacy events", e))?;
        if legacy.is_some() {
            return Err(SyncError::SchemaMismatch(
                "drain the legacy Outbox before enabling bidirectional capture".into(),
            )
            .into());
        }
        self.verify_bidirectional_writer_and_layout(conn, table)
            .await
    }

    async fn verify_bidirectional_writer_and_layout(
        &self,
        conn: &mut Conn,
        table: &TableSchema,
    ) -> TriggerResult<()> {
        let Some(capture) = &self.capture else {
            return Ok(());
        };
        // USER() is the presented username. Exclude anonymous authentication and proxy
        // mappings for the writer. Inside a MySQL 5.5 DEFINER trigger @@proxy_user reflects
        // the switched security context and cannot establish the caller's identity.
        let users: Option<(bool, bool, bool)> = conn
            .exec_first(
                "SELECT EXISTS(SELECT 1 FROM mysql.user WHERE User = ''), \
                 EXISTS(SELECT 1 FROM mysql.user WHERE BINARY User = BINARY ?), \
                 EXISTS(SELECT 1 FROM mysql.proxies_priv WHERE BINARY User = BINARY ? OR BINARY Proxied_user = BINARY ?)",
                (&capture.apply_username, &capture.apply_username, &capture.apply_username),
            )
            .await
            .map_err(|e| {
                database(
                    "verify dedicated writer, anonymous and proxy accounts",
                    e,
                )
            })?;
        if users != Some((false, true, false)) {
            return Err(SyncError::AuthenticationError("bidirectional capture requires an existing non-proxied writer and no anonymous MySQL accounts".into()).into());
        }
        super::metadata::verify_capture_layout(conn, table).await?;
        Ok(())
    }

    async fn probe_registry(&self, conn: &mut Conn) -> TriggerResult<()> {
        let registry = self.system_table(TRIGGER_REGISTRY_TABLE)?;
        conn.query_drop(format!(
            "INSERT INTO {registry} (`trigger_schema`, `trigger_name`, `fingerprint`) \
             SELECT '', '', '' FROM DUAL WHERE FALSE \
             ON DUPLICATE KEY UPDATE `fingerprint` = VALUES(`fingerprint`)"
        ))
        .await
        .map_err(|e| database("check Trigger registry write access", e))
    }

    async fn ensure_generation(
        &self,
        conn: &mut Conn,
        scope: &EventScope,
        initialize: bool,
    ) -> TriggerResult<()> {
        let meta = self.system_table(OUTBOX_META_TABLE)?;
        let query = format!("SELECT `source_generation` FROM {meta} WHERE `id` = 1");
        let mut generation: Option<u64> = conn
            .query_first(&query)
            .await
            .map_err(|e| database("read Outbox generation", e))?;
        if generation.is_none() && initialize {
            let outbox = self.system_table(OUTBOX_TABLE)?;
            conn.exec_drop(
                format!(
                    "INSERT INTO {meta} (`id`, `source_generation`) SELECT 1, ? FROM DUAL \
                         WHERE NOT EXISTS (SELECT 1 FROM {outbox})"
                ),
                (scope.source_generation,),
            )
            .await
            .map_err(|e| database("initialize empty Outbox generation", e))?;
            generation = conn
                .query_first(&query)
                .await
                .map_err(|e| database("read new Outbox generation", e))?;
        }
        if generation != Some(scope.source_generation) {
            return Err(SyncError::SchemaMismatch(format!(
                "Outbox generation {generation:?} differs from expected {}",
                scope.source_generation
            ))
            .into());
        }
        Ok(())
    }

    fn system_table(&self, name: &str) -> SyncResult<String> {
        MySql55Dialect.qualified_name(&self.outbox_schema, name)
    }
}

fn database(operation: &'static str, source: mysql_async::Error) -> TriggerError {
    TriggerError::Database { operation, source }
}

type TriggerRowData = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn trigger_from_row(
    (
        schema_name,
        name,
        table_schema,
        table_name,
        timing,
        event,
        definition,
        definer,
        sql_mode,
        character_set_client,
        collation_connection,
        database_collation,
    ): TriggerRowData,
) -> TriggerInfo {
    // INFORMATION_SCHEMA supplies a fixed MySQL 5.5 vocabulary. Unknown values cannot
    // match a registered AFTER trigger.
    let timing = match timing.as_str() {
        "BEFORE" => TriggerTiming::Before,
        "AFTER" => TriggerTiming::After,
        _ => TriggerTiming::InsteadOf,
    };
    let events = match event.as_str() {
        "INSERT" => vec![OpType::Insert],
        "UPDATE" => vec![OpType::Update],
        "DELETE" => vec![OpType::Delete],
        _ => vec![],
    };
    TriggerInfo {
        schema_name,
        name,
        table_schema,
        table_name,
        timing,
        events,
        definition,
        definer,
        sql_mode,
        character_set_client,
        collation_connection,
        database_collation,
    }
}

async fn require_innodb(conn: &mut Conn, schema: &str, table: &str) -> TriggerResult<()> {
    let engine: Option<Option<String>> = conn.exec_first(
        "SELECT ENGINE FROM INFORMATION_SCHEMA.TABLES WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? \
         AND BINARY TABLE_SCHEMA = BINARY ? AND BINARY TABLE_NAME = BINARY ?",
        (schema, table, schema, table),
    ).await.map_err(|e| database("check source or system table storage engine", e))?;
    if !engine
        .flatten()
        .is_some_and(|engine| engine.eq_ignore_ascii_case("InnoDB"))
    {
        return Err(
            SyncError::SchemaMismatch(format!("{schema}.{table} must be an InnoDB table")).into(),
        );
    }
    Ok(())
}

async fn require_live_primary_key(conn: &mut Conn, table: &TableSchema) -> TriggerResult<()> {
    let columns: Vec<(String, String, String, Option<String>)> = conn
        .exec(
            "SELECT c.COLUMN_NAME, c.DATA_TYPE, c.COLUMN_TYPE, c.CHARACTER_SET_NAME \
         FROM INFORMATION_SCHEMA.KEY_COLUMN_USAGE AS k \
         JOIN INFORMATION_SCHEMA.COLUMNS AS c ON c.TABLE_SCHEMA = k.TABLE_SCHEMA \
          AND c.TABLE_NAME = k.TABLE_NAME AND c.COLUMN_NAME = k.COLUMN_NAME \
          AND BINARY c.TABLE_SCHEMA = BINARY k.TABLE_SCHEMA \
          AND BINARY c.TABLE_NAME = BINARY k.TABLE_NAME \
         WHERE k.TABLE_SCHEMA = ? AND k.TABLE_NAME = ? AND k.CONSTRAINT_NAME = 'PRIMARY' \
          AND BINARY k.TABLE_SCHEMA = BINARY ? AND BINARY k.TABLE_NAME = BINARY ? \
         ORDER BY k.ORDINAL_POSITION",
            (
                &table.schema_name,
                &table.table_name,
                &table.schema_name,
                &table.table_name,
            ),
        )
        .await
        .map_err(|e| database("check live primary key metadata", e))?;
    let matches = columns.len() == table.primary_key.len()
        && columns.iter().zip(&table.primary_key).all(
            |((name, data_type, column_type, charset), expected_name)| {
                name == expected_name
                    && table.columns.iter().any(|expected| {
                        &expected.name == name
                            && expected.data_type.eq_ignore_ascii_case(data_type)
                            && expected.unsigned
                                == column_type
                                    .split_ascii_whitespace()
                                    .any(|attribute| attribute == "unsigned")
                            && expected.character_set == *charset
                    })
            },
        );
    if !matches {
        return Err(SyncError::SchemaMismatch(format!(
            "primary key metadata changed for {}.{}",
            table.schema_name, table.table_name
        ))
        .into());
    }
    Ok(())
}

async fn configure_install_session(conn: &mut Conn) -> TriggerResult<()> {
    conn.query_drop(format!(
        "SET NAMES {CLIENT_CHARSET} COLLATE {CONNECTION_COLLATION}"
    ))
    .await
    .map_err(|e| database("configure Trigger creation character set", e))?;
    conn.query_drop(format!(
        "SET SESSION sql_mode = '{SQL_MODE}', SESSION lock_wait_timeout = 5"
    ))
    .await
    .map_err(|e| database("configure Trigger creation SQL mode and lock timeout", e))
}

async fn database_collation(conn: &mut Conn, schema: &str) -> TriggerResult<String> {
    conn.exec_first(
        "SELECT DEFAULT_COLLATION_NAME FROM INFORMATION_SCHEMA.SCHEMATA WHERE SCHEMA_NAME = ? \
         AND BINARY SCHEMA_NAME = BINARY ?",
        (schema, schema),
    )
    .await
    .map_err(|e| database("inspect Trigger schema collation", e))?
    .ok_or_else(|| SyncError::SchemaMismatch(format!("missing schema {schema:?}")).into())
}

async fn require_install_privileges(conn: &mut Conn, table: &TableSchema) -> TriggerResult<String> {
    let definer: String = conn
        .query_first("SELECT CURRENT_USER()")
        .await
        .map_err(|e| database("read effective trigger definer", e))?
        .ok_or_else(|| {
            SyncError::AuthenticationError("missing effective Trigger definer".into())
        })?;
    let (user, host) = definer
        .rsplit_once('@')
        .filter(|(_, host)| !host.is_empty())
        .ok_or_else(|| {
            SyncError::AuthenticationError(format!("invalid effective Trigger definer {definer:?}"))
        })?;
    let grantee = format!("'{user}'@'{host}'");
    let (can_trigger, can_create_with_binlog): (bool, bool) = conn.exec_first(
        "SELECT (
             EXISTS (SELECT 1 FROM INFORMATION_SCHEMA.USER_PRIVILEGES WHERE BINARY GRANTEE = BINARY ? AND PRIVILEGE_TYPE = 'TRIGGER')
             OR EXISTS (SELECT 1 FROM INFORMATION_SCHEMA.SCHEMA_PRIVILEGES WHERE BINARY GRANTEE = BINARY ? AND BINARY ? LIKE BINARY TABLE_SCHEMA AND PRIVILEGE_TYPE = 'TRIGGER')
             OR EXISTS (SELECT 1 FROM INFORMATION_SCHEMA.TABLE_PRIVILEGES WHERE BINARY GRANTEE = BINARY ? AND BINARY TABLE_SCHEMA = BINARY ? AND BINARY TABLE_NAME = BINARY ? AND PRIVILEGE_TYPE = 'TRIGGER')
         ), (
             NOT @@GLOBAL.log_bin OR @@GLOBAL.log_bin_trust_function_creators
             OR EXISTS (SELECT 1 FROM INFORMATION_SCHEMA.USER_PRIVILEGES WHERE BINARY GRANTEE = BINARY ? AND PRIVILEGE_TYPE = 'SUPER')
         )",
        (&grantee, &grantee, &table.schema_name, &grantee, &table.schema_name, &table.table_name, &grantee),
    ).await.map_err(|e| database("check effective definer's Trigger privileges", e))?
        .ok_or_else(|| SyncError::AuthenticationError("could not determine Trigger privileges".into()))?;
    if !can_trigger || !can_create_with_binlog {
        return Err(SyncError::AuthenticationError(format!(
            "definer {definer:?} needs TRIGGER on {}.{} and SUPER when required by binary logging",
            table.schema_name, table.table_name
        ))
        .into());
    }

    let dialect = MySql55Dialect;
    let columns = table
        .primary_key
        .iter()
        .map(|name| dialect.quote_identifier(name))
        .collect::<SyncResult<Vec<_>>>()?;
    let source = dialect.qualified_name(&table.schema_name, &table.table_name)?;
    conn.query_drop(format!(
        "SELECT {} FROM {source} LIMIT 0",
        columns.join(", ")
    ))
    .await
    .map_err(|e| database("check definer's read access to primary key", e))?;
    Ok(definer)
}

fn occupant<'a>(
    triggers: &'a [TriggerInfo],
    expected: &GeneratedTrigger,
) -> Option<&'a TriggerInfo> {
    triggers
        .iter()
        .find(|trigger| {
            trigger.timing == TriggerTiming::After && trigger.events.contains(&expected.event)
        })
        .or_else(|| {
            triggers
                .iter()
                .find(|trigger| trigger.name.eq_ignore_ascii_case(&expected.name))
        })
}

fn conflict(expected: &GeneratedTrigger, existing: &TriggerInfo) -> TriggerError {
    TriggerError::Conflict(Box::new(TriggerConflict {
        event: expected.event,
        existing: existing.clone(),
        merge_sql: expected.action_statement.clone(),
    }))
}

fn ownership_error(trigger: &TriggerInfo) -> TriggerError {
    SyncError::SchemaMismatch(format!(
        "unverified trigger ownership for {}.{}\nOriginal definition:\n{}",
        trigger.schema_name, trigger.name, trigger.definition
    ))
    .into()
}

fn matches_definition(trigger: &TriggerInfo, expected: &GeneratedTrigger) -> bool {
    trigger.name == expected.name
        && trigger.timing == TriggerTiming::After
        && trigger.events == [expected.event]
        && normalize_action(&trigger.definition) == normalize_action(&expected.action_statement)
}

fn check_owned_slot(
    scope: &EventScope,
    expected: &GeneratedTrigger,
    trigger: &TriggerInfo,
    registered: Option<&[u8]>,
) -> TriggerResult<()> {
    if !matches_registration(scope, trigger, registered) || !matches_definition(trigger, expected) {
        return Err(conflict(expected, trigger));
    }
    Ok(())
}

fn check_owned_slot_with_pending(
    scope: &EventScope,
    expected: &GeneratedTrigger,
    trigger: &TriggerInfo,
    registered: Option<&[u8]>,
) -> TriggerResult<()> {
    if !matches_owned_registration(scope, trigger, registered)
        || !matches_definition(trigger, expected)
    {
        return Err(conflict(expected, trigger));
    }
    Ok(())
}

fn check_creation_settings(
    trigger: &TriggerInfo,
    definer: Option<&str>,
    db_collation: &str,
) -> TriggerResult<()> {
    let correct_definer = trigger.definer.as_deref().is_some_and(|actual| {
        !actual.is_empty() && definer.is_none_or(|expected| expected == actual)
    });
    let correct_mode = trigger
        .sql_mode
        .as_deref()
        .is_some_and(|mode| normalized_mode(mode) == normalized_mode(SQL_MODE));
    let has_value = |actual: Option<&str>, expected: &str| {
        actual.is_some_and(|actual| actual.eq_ignore_ascii_case(expected))
    };
    if !correct_definer
        || !correct_mode
        || !has_value(trigger.character_set_client.as_deref(), CLIENT_CHARSET)
        || !has_value(
            trigger.collation_connection.as_deref(),
            CONNECTION_COLLATION,
        )
        || !has_value(trigger.database_collation.as_deref(), db_collation)
    {
        return Err(SyncError::SchemaMismatch(format!(
            "unexpected definer or creation settings for trigger {}.{}",
            trigger.schema_name, trigger.name
        ))
        .into());
    }
    Ok(())
}

fn matches_registration(
    scope: &EventScope,
    trigger: &TriggerInfo,
    registered: Option<&[u8]>,
) -> bool {
    matches_active_registration(scope, trigger, registered)
}

fn matches_active_registration(
    scope: &EventScope,
    trigger: &TriggerInfo,
    registered: Option<&[u8]>,
) -> bool {
    let fingerprint = TriggerFingerprint {
        scope: scope.clone(),
        trigger: trigger.clone(),
    };
    registered.is_some() && fingerprint_bytes(&fingerprint).as_deref() == registered
}

fn matches_owned_registration(
    scope: &EventScope,
    trigger: &TriggerInfo,
    registered: Option<&[u8]>,
) -> bool {
    let fingerprint = TriggerFingerprint {
        scope: scope.clone(),
        trigger: trigger.clone(),
    };
    registered.is_some()
        && (fingerprint_bytes(&fingerprint).as_deref() == registered
            || pending_fingerprint_bytes(&fingerprint).as_deref() == registered)
}

fn registration_scope_header(registered: &[u8]) -> Option<(u8, u64, &str, &str)> {
    let (&tag, rest) = registered.split_first()?;
    if tag != TRIGGER_FINGERPRINT_ACTIVE_TAG && tag != TRIGGER_FINGERPRINT_PENDING_TAG {
        return None;
    }
    let (gen_bytes, after_gen) = rest.split_first_chunk::<8>()?;
    let generation = u64::from_be_bytes(*gen_bytes);
    let (pipeline_bytes, after_pipeline) = read_part(after_gen)?;
    let (node_bytes, _) = read_part(after_pipeline)?;
    let pipeline = std::str::from_utf8(pipeline_bytes).ok()?;
    let node = std::str::from_utf8(node_bytes).ok()?;
    Some((tag, generation, pipeline, node))
}

fn registration_belongs_to_pipeline(scope: &EventScope, registered: &[u8]) -> bool {
    registration_scope_header(registered).is_some_and(|(_, _, pipeline, node)| {
        pipeline == scope.pipeline_id && node == scope.source_node_id
    })
}

/// MySQL shows a trigger in `INFORMATION_SCHEMA.TRIGGERS` only to accounts with TRIGGER on its
/// table. The inventory is complete only if the account provably sees every trigger on the
/// server: TRIGGER on `*.*`, or SHOW DATABASES on `*.*` plus schema-wide TRIGGER on every
/// listed schema. Anything less fails closed and names the missing privileges.
async fn require_complete_trigger_visibility(conn: &mut Conn) -> TriggerResult<()> {
    let grants: Vec<String> = conn
        .query("SHOW GRANTS")
        .await
        .map_err(|e| database("read installer grants for trigger visibility", e))?;
    let schemas: Vec<String> = conn
        .query("SHOW DATABASES")
        .await
        .map_err(|e| database("list schemas for trigger visibility", e))?;
    let lower_case_table_names: Option<u64> = conn
        .query_first("SELECT @@lower_case_table_names")
        .await
        .map_err(|e| database("read lower_case_table_names for trigger visibility", e))?;
    let lower_case_table_names = lower_case_table_names.ok_or_else(|| {
        SyncError::SchemaMismatch("MySQL did not report lower_case_table_names".into())
    })?;
    check_trigger_visibility(&grants, &schemas, lower_case_table_names).map_err(Into::into)
}

fn check_trigger_visibility(
    grants: &[String],
    schemas: &[String],
    lower_case_table_names: u64,
) -> SyncResult<()> {
    let mut parsed = Vec::with_capacity(grants.len());
    for line in grants {
        if let Some(grant) = parse_grant(line)? {
            parsed.push(grant);
        }
    }
    // Global privileges come only from a grant structurally parsed as ON *.* — a database
    // pattern, even one matching every name, is never global.
    let global = |privilege: &str| {
        parsed
            .iter()
            .any(|grant| grant.database.is_none() && grant.grants(privilege))
    };
    if global("TRIGGER") {
        return Ok(());
    }
    if !global("SHOW DATABASES") {
        return Err(SyncError::AuthenticationError(
            "the capture installer must see every trigger on the server: grant TRIGGER ON *.* (or SHOW DATABASES ON *.* plus TRIGGER on every schema)".into(),
        ));
    }
    // MySQL 5.5 database-level ACL (mysql.db): names are compared after lower_case_table_names
    // normalization, entries are ordered by get_sort (most specific first), and the FIRST
    // matching entry alone decides the schema's database privileges; entries are never merged.
    // Equally specific matches have no defined order, so all of them must carry TRIGGER.
    let mut database_grants = Vec::new();
    for grant in &parsed {
        if let Some(pattern) = grant.database.as_deref() {
            let pattern = normalize_acl_name(pattern, lower_case_table_names)?;
            let rank = grant_pattern_specificity(&pattern);
            database_grants.push((grant, pattern, rank));
        }
    }
    database_grants.sort_by_key(|grant| std::cmp::Reverse(grant.2));
    let mut hidden = Vec::new();
    for schema in schemas {
        if matches!(
            schema.as_str(),
            "information_schema" | "performance_schema" | "mysql"
        ) {
            continue;
        }
        let normalized = normalize_acl_name(schema, lower_case_table_names)?;
        let mut matching = database_grants
            .iter()
            .filter(|(_, pattern, _)| grant_schema_pattern_matches(pattern, &normalized));
        let visible = match matching.next() {
            None => false,
            Some((first, _, rank)) => {
                first.grants("TRIGGER")
                    && matching
                        .take_while(|(_, _, other)| other == rank)
                        .all(|(grant, _, _)| grant.grants("TRIGGER"))
            }
        };
        if !visible {
            hidden.push(schema);
        }
    }
    if !hidden.is_empty() {
        return Err(SyncError::AuthenticationError(format!(
            "the capture installer cannot see triggers in {hidden:?}: grant TRIGGER ON *.* or TRIGGER on each of these schemas"
        )));
    }
    Ok(())
}

/// Database names in grants and schema names compare as MySQL does: case-sensitively when
/// `lower_case_table_names` is 0, lowercased when it is 1 or 2. Any other value fails closed.
fn normalize_acl_name(name: &str, lower_case_table_names: u64) -> SyncResult<String> {
    match lower_case_table_names {
        0 => Ok(name.to_owned()),
        1 | 2 => Ok(name.to_lowercase()),
        other => Err(SyncError::SchemaMismatch(format!(
            "unsupported lower_case_table_names={other}; cannot evaluate grant visibility"
        ))),
    }
}

/// Sort key of a database pattern, exactly as MySQL 5.5.62 `get_sort` (sql/sql_acl.cc)
/// computes it over bytes: a name without wildcards scores 128; a lone `%` scores 1; any other
/// pattern scores the byte position of its first unescaped wildcard plus 2 (capped at 127).
/// A backslash escapes the following byte.
fn grant_pattern_specificity(pattern: &str) -> u32 {
    let bytes = pattern.as_bytes();
    let mut chars = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == BACKSLASH && i + 1 < bytes.len() {
            i += 1;
        } else if bytes[i] == b'%' || bytes[i] == b'_' {
            let mut wild_pos = i + 1;
            let lone_any = wild_pos == 1 && bytes[i] == b'%' && bytes.len() == 1;
            if !lone_any {
                wild_pos += 1;
            }
            return u32::try_from(wild_pos.min(127)).unwrap_or(127);
        }
        chars = 128;
        i += 1;
    }
    chars
}

const BACKSLASH: u8 = 0x5c;

/// One `SHOW GRANTS` line that applies to every table of a scope: `ON *.*` (database `None`)
/// or `ON \`pattern\`.*`. Table- and column-level grants never prove schema-wide visibility.
struct ParsedGrant {
    privileges: Vec<String>,
    database: Option<String>,
}

impl ParsedGrant {
    fn grants(&self, privilege: &str) -> bool {
        self.privileges
            .iter()
            .any(|name| name == privilege || name == "ALL PRIVILEGES" || name == "ALL")
    }
}

/// Parses one `SHOW GRANTS` line. Grants that cannot affect schema-wide visibility (table,
/// column, routine, and PROXY grants) yield `None`; a line that cannot be understood fails
/// closed instead of being dropped.
fn parse_grant(line: &str) -> SyncResult<Option<ParsedGrant>> {
    use super::metadata::{grant_identifier, split_grant_unquoted};
    let unreadable = || {
        SyncError::AuthenticationError(
            "cannot interpret a SHOW GRANTS line; refusing to assume trigger visibility".into(),
        )
    };
    let grant = line.strip_prefix("GRANT ").ok_or_else(unreadable)?;
    let (privileges, target) = split_grant_unquoted(grant, " ON ").ok_or_else(unreadable)?;
    if privileges.trim() == "PROXY" {
        return Ok(None);
    }
    let (scope, _) = split_grant_unquoted(target, " TO ").ok_or_else(unreadable)?;
    if scope.starts_with("PROCEDURE ") || scope.starts_with("FUNCTION ") {
        return Ok(None);
    }
    let (database, object) = split_grant_unquoted(scope, ".").ok_or_else(unreadable)?;
    if object != "*" {
        return Ok(None);
    }
    let database = if database == "*" {
        None
    } else {
        Some(grant_identifier(database).ok_or_else(unreadable)?)
    };
    Ok(Some(ParsedGrant {
        privileges: privileges
            .split(", ")
            .map(|name| name.trim().to_owned())
            .collect(),
        database,
    }))
}

/// MySQL database-name grant patterns: `_` matches one character, `%` any run, and a backslash
/// makes the next character literal (so `db\_%` requires a real underscore).
fn grant_schema_pattern_matches(pattern: &str, schema: &str) -> bool {
    enum Part {
        Literal(char),
        One,
        Any,
    }
    let mut parts = Vec::new();
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        parts.push(match c {
            '\\' => Part::Literal(chars.next().unwrap_or('\\')),
            '_' => Part::One,
            '%' => Part::Any,
            other => Part::Literal(other),
        });
    }
    let value: Vec<char> = schema.chars().collect();
    // matches[j]: the parts consumed so far match value[..j].
    let mut matches = vec![false; value.len() + 1];
    matches[0] = true;
    for part in &parts {
        let mut next = vec![false; value.len() + 1];
        match part {
            Part::Any => {
                let mut reachable = false;
                for j in 0..=value.len() {
                    reachable |= matches[j];
                    next[j] = reachable;
                }
            }
            Part::One => {
                next[1..].copy_from_slice(&matches[..value.len()]);
            }
            Part::Literal(expected) => {
                for j in 0..value.len() {
                    next[j + 1] = matches[j] && value[j] == *expected;
                }
            }
        }
        matches = next;
    }
    matches[value.len()]
}

/// Whether a trigger body writes `outbox_schema`.`sync_outbox`. Uses the comment- and
/// quote-aware SQL lexer, so comments between the parts of a qualified name cannot hide it;
/// unqualified names resolve to the trigger's own schema.
fn writes_outbox(trigger_schema: &str, definition: &str, outbox_schema: &str) -> bool {
    detect_trigger_side_effect_targets(trigger_schema, definition)
        .iter()
        .any(|target| {
            matches!(target, TriggerSideEffectTarget::Table { schema, table }
                if schema.eq_ignore_ascii_case(outbox_schema)
                    && table.eq_ignore_ascii_case(OUTBOX_TABLE))
        })
}

/// Identity recorded in a registry fingerprint (see [`fingerprint_bytes_with_tag`]).
struct RegistrationIdentity {
    tag: u8,
    scope: EventScope,
    trigger_schema: String,
    trigger_name: String,
    table: (String, String),
}

fn registration_identity(registered: &[u8]) -> Option<RegistrationIdentity> {
    let (tag, generation, pipeline, node) = registration_scope_header(registered)?;
    let mut rest = &registered[1 + 8..];
    let mut parts = Vec::with_capacity(6);
    for _ in 0..6 {
        let (part, next) = read_part(rest)?;
        parts.push(std::str::from_utf8(part).ok()?.to_owned());
        rest = next;
    }
    let table_name = parts.pop()?;
    let table_schema = parts.pop()?;
    let trigger_name = parts.pop()?;
    let trigger_schema = parts.pop()?;
    Some(RegistrationIdentity {
        tag,
        scope: EventScope {
            pipeline_id: pipeline.to_owned(),
            source_node_id: node.to_owned(),
            source_generation: generation,
        },
        trigger_schema,
        trigger_name,
        table: (table_schema, table_name),
    })
}

/// A registry entry of this pipeline and the live trigger it names, if visible.
struct RegisteredCapture {
    tag: u8,
    scope: EventScope,
    trigger_schema: String,
    trigger_name: String,
    table: (String, String),
    fingerprint: Vec<u8>,
    live: Option<TriggerInfo>,
}

/// Configured ∪ registered ∪ live-prefixed capture tables of one pipeline.
struct CaptureInventory {
    tables: BTreeSet<(String, String)>,
    registered: Vec<RegisteredCapture>,
    unregistered: Vec<TriggerInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InventoryGate {
    Start,
    GenerationSwitch,
    Completed,
}

fn read_part(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len_bytes, rest) = bytes.split_first_chunk::<8>()?;
    let len = usize::try_from(u64::from_be_bytes(*len_bytes)).ok()?;
    rest.split_at_checked(len)
}

fn phase_rank(phase: &str) -> u8 {
    match phase {
        "INITIAL" => 0,
        "OWNERSHIP_VERIFIED" => 1,
        "DROPPING_OLD_TRIGGERS" => 2,
        "GENERATION_SWITCHED" => 3,
        "DDL_MIGRATED" => 4,
        "TRIGGERS_INSTALLED" => 5,
        "COMPLETED" => 6,
        _ => 0,
    }
}

fn phase_at_least(current: &str, target: &str) -> bool {
    phase_rank(current) >= phase_rank(target)
}

fn injected_upgrade_fault(stage: &'static str) -> TriggerError {
    SyncError::TransactionError {
        kind: TransactionKind::Other,
        message: format!("injected capture lifecycle fault {stage}"),
    }
    .into()
}

fn pending_fingerprint_bytes(fingerprint: &TriggerFingerprint) -> Option<Vec<u8>> {
    fingerprint_bytes_with_tag(fingerprint, TRIGGER_FINGERPRINT_PENDING_TAG)
}

fn fingerprint_bytes(fingerprint: &TriggerFingerprint) -> Option<Vec<u8>> {
    fingerprint_bytes_with_tag(fingerprint, TRIGGER_FINGERPRINT_ACTIVE_TAG)
}

fn fingerprint_bytes_with_tag(fingerprint: &TriggerFingerprint, tag: u8) -> Option<Vec<u8>> {
    let trigger = &fingerprint.trigger;
    let scope = &fingerprint.scope;
    let [event] = trigger.events.as_slice() else {
        return None;
    };
    if trigger.timing != TriggerTiming::After || trigger.schema_name != trigger.table_schema {
        return None;
    }
    let mode = normalized_mode(trigger.sql_mode.as_deref()?);
    let charset = trigger
        .character_set_client
        .as_deref()?
        .to_ascii_lowercase();
    let connection = trigger
        .collation_connection
        .as_deref()?
        .to_ascii_lowercase();
    let database = trigger.database_collation.as_deref()?.to_ascii_lowercase();
    let definer = trigger.definer.as_deref()?;
    if [
        definer,
        &charset,
        &connection,
        &database,
        &trigger.definition,
    ]
    .iter()
    .any(|s| s.is_empty())
    {
        return None;
    }

    // Versioned, length-delimited canonical metadata. Store the full value so comparisons
    // involve neither hash collisions nor assumptions about the registry table's collation.
    let mut bytes = vec![tag];
    bytes.extend_from_slice(&scope.source_generation.to_be_bytes());
    for part in [
        &scope.pipeline_id,
        &scope.source_node_id,
        &trigger.schema_name,
        &trigger.name,
        &trigger.table_schema,
        &trigger.table_name,
        "AFTER",
        event_name(*event),
        definer,
        &mode,
        &charset,
        &connection,
        &database,
    ] {
        append_part(&mut bytes, part);
    }
    for part in normalize_action(&trigger.definition) {
        append_part(&mut bytes, &part);
    }
    Some(bytes)
}

fn append_part(bytes: &mut Vec<u8>, part: &str) {
    bytes.extend_from_slice(&(part.len() as u64).to_be_bytes());
    bytes.extend_from_slice(part.as_bytes());
}

fn normalized_mode(mode: &str) -> String {
    let mut modes = mode
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_ascii_uppercase)
        .collect::<Vec<_>>();
    modes.sort_unstable();
    modes.dedup();
    modes.join(",")
}

/// Preserve quoted identifiers and literal bytes. Compare the limited SQL syntax produced
/// by the generator with whitespace and ASCII keyword case normalized.
fn normalize_action(sql: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_ascii_whitespace() {
            continue;
        }
        let mut token = String::from(c);
        if matches!(c, '\'' | '"' | '`') {
            while let Some(next) = chars.next() {
                token.push(next);
                if next == c {
                    if chars.next_if_eq(&c).is_some() {
                        token.push(c);
                    } else {
                        break;
                    }
                }
            }
        } else if is_sql_word(c) {
            while let Some(next) = chars.next_if(|ch| is_sql_word(*ch)) {
                token.push(next);
            }
            token.make_ascii_uppercase();
        } else if let Some(next) = chars.next_if(|&next| {
            matches!(
                (c, next),
                ('<', '=' | '>' | '<')
                    | ('>' | '!' | ':' | '=', '=')
                    | ('>', '>')
                    | ('|', '|')
                    | ('&', '&')
                    | ('/', '*')
            )
        }) {
            token.push(next);
            if token == "<=" && chars.next_if_eq(&'>').is_some() {
                token.push('>');
            }
        }
        tokens.push(token);
    }
    tokens
}

fn is_sql_word(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '$')
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TriggerSideEffectTarget {
    Table { schema: String, table: String },
    Procedure { schema: String, name: String },
    Function { schema: String, name: String },
}

struct UpgradeManifest {
    table_keys: BTreeSet<(String, String)>,
    table_count: u32,
    spec_bytes: Vec<u8>,
    digest: [u8; 32],
}

fn append_manifest_part(buf: &mut Vec<u8>, part: &[u8]) {
    buf.extend_from_slice(&(part.len() as u64).to_be_bytes());
    buf.extend_from_slice(part);
}

fn build_upgrade_manifest(
    tables: &[(&TableSchema, &BidirectionalCapture)],
    plan: &CaptureUpgradePlan,
    configured: &ConfiguredCaptureTables,
    allowed_side_effects: &BTreeSet<(String, String)>,
    allowed_routines: &BTreeSet<(String, String)>,
) -> TriggerResult<UpgradeManifest> {
    let mut sorted: Vec<(&TableSchema, &BidirectionalCapture)> = tables.to_vec();
    sorted.sort_by(|(a, _), (b, _)| {
        (&a.schema_name, &a.table_name).cmp(&(&b.schema_name, &b.table_name))
    });
    let mut table_keys = BTreeSet::new();
    let mut spec = Vec::new();
    append_manifest_part(&mut spec, b"bifrost/capture-upgrade-manifest/v2");
    spec.extend_from_slice(&(configured.tables.len() as u64).to_be_bytes());
    for (schema, table) in &configured.tables {
        append_manifest_part(&mut spec, schema.as_bytes());
        append_manifest_part(&mut spec, table.as_bytes());
    }
    append_manifest_part(&mut spec, plan.old_scope.pipeline_id.as_bytes());
    append_manifest_part(&mut spec, plan.old_scope.source_node_id.as_bytes());
    spec.extend_from_slice(&plan.old_scope.source_generation.to_be_bytes());
    spec.extend_from_slice(&plan.new_scope.source_generation.to_be_bytes());
    spec.push(match plan.outbox_policy {
        LegacyOutboxPolicy::RequireDrained => 1,
        LegacyOutboxPolicy::IsolateLegacyGeneration => 2,
    });
    spec.extend_from_slice(&(allowed_side_effects.len() as u64).to_be_bytes());
    for (s, t) in allowed_side_effects {
        append_manifest_part(&mut spec, s.as_bytes());
        append_manifest_part(&mut spec, t.as_bytes());
    }
    spec.extend_from_slice(&(allowed_routines.len() as u64).to_be_bytes());
    for (s, r) in allowed_routines {
        append_manifest_part(&mut spec, s.as_bytes());
        append_manifest_part(&mut spec, r.as_bytes());
    }
    let table_count = u32::try_from(sorted.len()).map_err(|_| {
        SyncError::ConfigurationError("too many tables in bidirectional upgrade manifest".into())
    })?;
    spec.extend_from_slice(&table_count.to_be_bytes());
    for (table, capture) in sorted {
        table_keys.insert((table.schema_name.clone(), table.table_name.clone()));
        append_manifest_part(&mut spec, table.schema_name.as_bytes());
        append_manifest_part(&mut spec, table.table_name.as_bytes());
        spec.extend_from_slice(&(table.primary_key.len() as u64).to_be_bytes());
        for pk in &table.primary_key {
            append_manifest_part(&mut spec, pk.as_bytes());
        }
        append_manifest_part(&mut spec, capture.peer_node_id.as_bytes());
        append_manifest_part(&mut spec, capture.apply_username.as_bytes());
        spec.extend_from_slice(&capture.layout.fingerprint.0);
        spec.extend_from_slice(&(capture.layout.columns.len() as u64).to_be_bytes());
        for (col, tag) in &capture.layout.columns {
            append_manifest_part(&mut spec, col.name.as_bytes());
            spec.push(*tag as u8);
        }
        spec.push(match capture.layout.payload.large_columns {
            crate::config::LargeColumns::Inline => 0,
            crate::config::LargeColumns::ExternalDigest => 1,
        });
        spec.extend_from_slice(&(capture.layout.payload.max_inline_row_bytes as u64).to_be_bytes());
        spec.extend_from_slice(
            &(capture.layout.payload.external_read_chunk_bytes as u64).to_be_bytes(),
        );
        spec.extend_from_slice(
            &capture
                .layout
                .verified_packet_budget
                .shared_max_allowed_packet()
                .to_be_bytes(),
        );
    }
    let digest: [u8; 32] = Sha256::digest(&spec).into();
    Ok(UpgradeManifest {
        table_keys,
        table_count,
        spec_bytes: spec,
        digest,
    })
}

fn strip_sql_comments(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut i = 0;
    let bytes = sql.as_bytes();
    while i < bytes.len() {
        let ch = sql[i..].chars().next().expect("valid utf8 boundary");
        if matches!(ch, '\'' | '"' | '`') {
            let quote = ch;
            out.push(quote);
            i += quote.len_utf8();
            while i < bytes.len() {
                let next = sql[i..].chars().next().expect("valid utf8 boundary");
                out.push(next);
                i += next.len_utf8();
                if next == '\\' && quote != '`' {
                    if i < bytes.len() {
                        let escaped = sql[i..].chars().next().expect("valid utf8 boundary");
                        out.push(escaped);
                        i += escaped.len_utf8();
                    }
                    continue;
                }
                if next == quote {
                    if sql[i..].starts_with(quote) {
                        out.push(quote);
                        i += quote.len_utf8();
                    } else {
                        break;
                    }
                }
            }
        } else if sql[i..].starts_with("--") {
            let after = sql[i + 2..].chars().next();
            if after.is_none_or(|c| c.is_ascii_whitespace() || c.is_ascii_control()) {
                i += 2;
                while i < bytes.len() {
                    let next = sql[i..].chars().next().expect("valid utf8 boundary");
                    i += next.len_utf8();
                    if next == '\n' {
                        out.push('\n');
                        break;
                    }
                }
                if !out.ends_with('\n') {
                    out.push(' ');
                }
            } else {
                // MySQL only treats `--` as a comment when followed by whitespace/control or EOF.
                // `a--b` / `a--f()` is subtraction of a negated expression.
                out.push_str("--");
                i += 2;
            }
        } else if ch == '#' {
            i += 1;
            while i < bytes.len() {
                let next = sql[i..].chars().next().expect("valid utf8 boundary");
                i += next.len_utf8();
                if next == '\n' {
                    out.push('\n');
                    break;
                }
            }
            if !out.ends_with('\n') {
                out.push(' ');
            }
        } else if sql[i..].starts_with("/*") {
            if sql[i + 2..].starts_with('!') {
                // Executable conditional comment `/*!50000 ... */`: unwrap content so writes or
                // function calls inside it are analyzed instead of masked.
                i += 3;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
                out.push(' ');
                while i < bytes.len() {
                    if sql[i..].starts_with("*/") {
                        i += 2;
                        out.push(' ');
                        break;
                    }
                    let next = sql[i..].chars().next().expect("valid utf8 boundary");
                    out.push(next);
                    i += next.len_utf8();
                }
            } else {
                i += 2;
                while i < bytes.len() {
                    if sql[i..].starts_with("*/") {
                        i += 2;
                        break;
                    }
                    let next = sql[i..].chars().next().expect("valid utf8 boundary");
                    i += next.len_utf8();
                }
                out.push(' ');
            }
        } else {
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn unquote_mysql_token(token: &str) -> Option<(String, bool)> {
    if token.starts_with('\'') || token.starts_with('"') {
        return None;
    }
    if token.starts_with('`') && token.ends_with('`') && token.len() >= 2 {
        Some((token[1..token.len() - 1].replace("``", "`"), true))
    } else if token.chars().next().is_some_and(is_sql_word) {
        Some((token.to_ascii_lowercase(), false))
    } else {
        None
    }
}

fn parse_qualified_target(
    tokens: &[String],
    idx: &mut usize,
    default_schema: &str,
) -> Option<(String, String)> {
    let first = tokens.get(*idx)?;
    let (name_or_schema, _) = unquote_mysql_token(first)?;
    if tokens.get(*idx + 1).map(String::as_str) == Some(".")
        && let Some(second) = tokens.get(*idx + 2)
        && let Some((table_name, _)) = unquote_mysql_token(second)
    {
        *idx += 3;
        return Some((name_or_schema, table_name));
    }
    *idx += 1;
    Some((default_schema.to_owned(), name_or_schema))
}

fn is_stmt_boundary(prev: Option<&str>) -> bool {
    matches!(
        prev,
        None | Some(";" | "BEGIN" | "THEN" | "ELSE" | "DO" | "REPEAT" | "LOOP" | ":")
    )
}

fn is_safe_mysql_builtin_call(upper_name: &str) -> bool {
    matches!(
        upper_name,
        // SQL clauses, flow-control & syntax keywords followed by '('
        "IN" | "NOT" | "AND" | "OR" | "XOR" | "EXISTS" | "VALUES" | "SET" | "SELECT"
            | "FROM" | "INTO" | "WHERE" | "ON" | "USING" | "CASE" | "WHEN" | "IF"
            | "CAST" | "CONVERT" | "BINARY" | "MOD" | "DIV" | "LIKE" | "RLIKE"
            | "REGEXP" | "BETWEEN" | "IS" | "SIGNAL" | "RESIGNAL" | "WHILE"
            | "REPEAT" | "RETURN" | "DECLARE" | "HANDLER" | "CONDITION" | "ROW"
            | "DEFAULT" | "CHECK"
            // SQL type constructors
            | "CHAR" | "CHARACTER" | "VARCHAR" | "NVARCHAR" | "NCHAR" | "VARBINARY"
            | "BLOB" | "TEXT" | "DECIMAL" | "DEC" | "NUMERIC" | "FIXED" | "FLOAT"
            | "DOUBLE" | "REAL" | "INT" | "INTEGER" | "BIGINT" | "SMALLINT"
            | "TINYINT" | "MEDIUMINT" | "BIT" | "DATE" | "DATETIME" | "TIMESTAMP"
            | "TIME" | "YEAR" | "SIGNED" | "UNSIGNED" | "JSON"
            // Pure / non-table-mutating built-in functions
            | "COALESCE" | "IFNULL" | "NULLIF" | "ISNULL" | "CONCAT" | "CONCAT_WS"
            | "LENGTH" | "CHAR_LENGTH" | "CHARACTER_LENGTH" | "OCTET_LENGTH"
            | "BIT_LENGTH" | "LOWER" | "LCASE" | "UPPER" | "UCASE" | "TRIM"
            | "LTRIM" | "RTRIM" | "SUBSTRING" | "SUBSTR" | "SUBSTRING_INDEX"
            | "LEFT" | "RIGHT" | "MID" | "REVERSE" | "LOCATE" | "INSTR"
            | "POSITION" | "LPAD" | "RPAD" | "SPACE" | "ELT" | "FIELD"
            | "FIND_IN_SET" | "MAKE_SET" | "QUOTE" | "ASCII" | "ORD" | "BIN"
            | "OCT" | "HEX" | "UNHEX" | "SHA" | "SHA1" | "SHA2" | "MD5"
            | "CRC32" | "ABS" | "CEIL" | "CEILING" | "FLOOR" | "ROUND"
            | "TRUNCATE" | "GREATEST" | "LEAST" | "POW" | "POWER" | "SQRT"
            | "EXP" | "LN" | "LOG" | "LOG2" | "LOG10" | "SIN" | "COS" | "TAN"
            | "ASIN" | "ACOS" | "ATAN" | "ATAN2" | "RADIANS" | "DEGREES" | "PI"
            | "RAND" | "SIGN" | "CONV" | "NOW" | "UTC_TIMESTAMP" | "UTC_DATE"
            | "UTC_TIME" | "CURRENT_TIMESTAMP" | "CURRENT_DATE" | "CURRENT_TIME"
            | "LOCALTIME" | "LOCALTIMESTAMP" | "SYSDATE" | "UNIX_TIMESTAMP"
            | "FROM_UNIXTIME" | "MONTH" | "MONTHNAME" | "DAY" | "DAYOFMONTH"
            | "DAYOFWEEK" | "DAYOFYEAR" | "DAYNAME" | "WEEK" | "WEEKDAY"
            | "WEEKOFYEAR" | "QUARTER" | "HOUR" | "MINUTE" | "SECOND"
            | "MICROSECOND" | "DATEDIFF" | "TIMEDIFF" | "TIMESTAMPDIFF"
            | "TIMESTAMPADD" | "DATE_ADD" | "DATE_SUB" | "ADDDATE" | "SUBDATE"
            | "ADDTIME" | "SUBTIME" | "DATE_FORMAT" | "TIME_FORMAT"
            | "STR_TO_DATE" | "FROM_DAYS" | "TO_DAYS" | "LAST_DAY" | "MAKEDATE"
            | "MAKETIME" | "SEC_TO_TIME" | "TIME_TO_SEC" | "CONVERT_TZ" | "COUNT"
            | "SUM" | "AVG" | "MIN" | "MAX" | "GROUP_CONCAT" | "USER"
            | "CURRENT_USER" | "SESSION_USER" | "SYSTEM_USER" | "DATABASE"
            | "SCHEMA" | "VERSION" | "CONNECTION_ID" | "LAST_INSERT_ID"
            | "ROW_COUNT" | "FOUND_ROWS" | "UUID" | "UUID_SHORT" | "INET_ATON"
            | "INET_NTOA" | "CHARSET" | "COLLATION" | "COERCIBILITY" | "FORMAT"
            | "EXTRACT"
    )
}

fn try_consume_function_call(
    tokens: &[String],
    idx: &mut usize,
    default_schema: &str,
    targets: &mut Vec<TriggerSideEffectTarget>,
) -> bool {
    let i = *idx;
    if i.checked_sub(1)
        .and_then(|p| tokens.get(p).map(String::as_str))
        == Some(".")
    {
        return false;
    }
    let Some(first) = tokens.get(i) else {
        return false;
    };
    if tokens.get(i + 1).map(String::as_str) == Some(".")
        && tokens.get(i + 3).map(String::as_str) == Some("(")
        && let Some((schema, _)) = unquote_mysql_token(first)
        && let Some(second) = tokens.get(i + 2)
        && let Some((name, _)) = unquote_mysql_token(second)
    {
        targets.push(TriggerSideEffectTarget::Function { schema, name });
        *idx += 3;
        return true;
    }
    if tokens.get(i + 1).map(String::as_str) == Some("(")
        && let Some((name, quoted)) = unquote_mysql_token(first)
        && (quoted || !is_safe_mysql_builtin_call(first))
    {
        targets.push(TriggerSideEffectTarget::Function {
            schema: default_schema.to_owned(),
            name,
        });
        *idx += 1;
        return true;
    }
    false
}

fn collect_joined_table_targets(
    tokens: &[String],
    i: &mut usize,
    default_schema: &str,
    stop_tokens: &[&str],
    targets: &mut Vec<TriggerSideEffectTarget>,
) {
    let mut in_join_condition = false;
    let mut paren_depth: usize = 0;
    while *i < tokens.len() {
        let cur = tokens[*i].as_str();
        if cur == "(" {
            paren_depth += 1;
            *i += 1;
            continue;
        }
        if cur == ")" {
            paren_depth = paren_depth.saturating_sub(1);
            *i += 1;
            continue;
        }
        if paren_depth == 0 && stop_tokens.contains(&cur) {
            break;
        }
        if paren_depth == 0
            && matches!(
                cur,
                "," | "JOIN" | "INNER" | "LEFT" | "RIGHT" | "CROSS" | "STRAIGHT_JOIN" | "OUTER"
            )
        {
            in_join_condition = false;
            *i += 1;
            continue;
        }
        if paren_depth == 0 && matches!(cur, "ON" | "USING") {
            in_join_condition = true;
            *i += 1;
            continue;
        }
        if in_join_condition || paren_depth > 0 {
            if !try_consume_function_call(tokens, i, default_schema, targets) {
                *i += 1;
            }
            continue;
        }
        if let Some((schema, table)) = parse_qualified_target(tokens, i, default_schema) {
            targets.push(TriggerSideEffectTarget::Table { schema, table });
            if tokens.get(*i).map(String::as_str) == Some("AS") {
                *i += 2;
            } else if tokens.get(*i).map(String::as_str).is_some_and(|next| {
                !stop_tokens.contains(&next)
                    && !matches!(
                        next,
                        "," | "JOIN"
                            | "INNER"
                            | "LEFT"
                            | "RIGHT"
                            | "CROSS"
                            | "STRAIGHT_JOIN"
                            | "ON"
                            | "USING"
                    )
            }) {
                *i += 1;
            }
        } else {
            *i += 1;
        }
    }
}

/// Inspects a MySQL trigger definition (`ACTION_STATEMENT`) for writes (`INSERT`, `REPLACE`,
/// `UPDATE`, `DELETE`, `CALL`, or non-pure stored/UDF function calls) targeting other tables
/// or routines.
pub(crate) fn detect_trigger_side_effect_targets(
    default_schema: &str,
    sql: &str,
) -> Vec<TriggerSideEffectTarget> {
    let cleaned = strip_sql_comments(sql);
    let tokens = normalize_action(&cleaned);
    let mut targets = Vec::new();
    let mut i = 0;
    while i < tokens.len() {
        let prev = i
            .checked_sub(1)
            .and_then(|p| tokens.get(p).map(String::as_str));
        if is_stmt_boundary(prev) {
            match tokens[i].as_str() {
                "INSERT" | "REPLACE" => {
                    i += 1;
                    while let Some(tok) = tokens.get(i).map(String::as_str) {
                        if matches!(
                            tok,
                            "LOW_PRIORITY" | "DELAYED" | "HIGH_PRIORITY" | "IGNORE" | "INTO"
                        ) {
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    if let Some((schema, table)) =
                        parse_qualified_target(&tokens, &mut i, default_schema)
                    {
                        targets.push(TriggerSideEffectTarget::Table { schema, table });
                    }
                    continue;
                }
                "UPDATE" => {
                    i += 1;
                    while let Some(tok) = tokens.get(i).map(String::as_str) {
                        if matches!(tok, "LOW_PRIORITY" | "IGNORE") {
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    collect_joined_table_targets(
                        &tokens,
                        &mut i,
                        default_schema,
                        &["SET", ";"],
                        &mut targets,
                    );
                    continue;
                }
                "DELETE" => {
                    i += 1;
                    while let Some(tok) = tokens.get(i).map(String::as_str) {
                        if matches!(tok, "LOW_PRIORITY" | "QUICK" | "IGNORE") {
                            i += 1;
                        } else {
                            break;
                        }
                    }
                    if tokens.get(i).map(String::as_str) == Some("FROM") {
                        i += 1;
                        if tokens.get(i + 1).map(String::as_str) == Some("USING")
                            || tokens.get(i + 3).map(String::as_str) == Some("USING")
                        {
                            while i < tokens.len() && tokens[i] != "USING" {
                                i += 1;
                            }
                            if i < tokens.len() {
                                i += 1;
                            }
                        }
                    } else {
                        while i < tokens.len() && !matches!(tokens[i].as_str(), "FROM" | ";") {
                            i += 1;
                        }
                        if tokens.get(i).map(String::as_str) == Some("FROM") {
                            i += 1;
                        }
                    }
                    collect_joined_table_targets(
                        &tokens,
                        &mut i,
                        default_schema,
                        &["WHERE", "ORDER", "LIMIT", ";"],
                        &mut targets,
                    );
                    continue;
                }
                "CALL" => {
                    i += 1;
                    if let Some((schema, name)) =
                        parse_qualified_target(&tokens, &mut i, default_schema)
                    {
                        targets.push(TriggerSideEffectTarget::Procedure { schema, name });
                    }
                    continue;
                }
                _ => {}
            }
        }
        if !try_consume_function_call(&tokens, &mut i, default_schema, &mut targets) {
            i += 1;
        }
    }
    targets
}

fn target_matches_set(
    set: &BTreeSet<(String, String)>,
    target_schema: &str,
    target_table: &str,
) -> bool {
    set.iter()
        .any(|(s, t)| s.eq_ignore_ascii_case(target_schema) && t.eq_ignore_ascii_case(target_table))
}

async fn is_table_bidirectionally_guarded(
    conn: &mut Conn,
    outbox_schema: &str,
    target_schema: &str,
    target_table: &str,
    scopes: &[&EventScope],
) -> SyncResult<bool> {
    if scopes.is_empty() {
        return Ok(false);
    }
    super::metadata::ensure_table_trigger_privilege(
        conn,
        std::time::Duration::from_secs(10),
        target_schema,
        target_table,
    )
    .await?;
    let registry_exists: Option<u8> = conn
        .exec_first(
            "SELECT 1 FROM INFORMATION_SCHEMA.TABLES \
             WHERE BINARY TABLE_SCHEMA = BINARY ? AND TABLE_NAME = ?",
            (outbox_schema, TRIGGER_REGISTRY_TABLE),
        )
        .await
        .map_err(|e| SyncError::SchemaMismatch(format!("check trigger registry existence: {e}")))?;
    if registry_exists.is_none() {
        return Ok(false);
    }
    let sql = format!(
        "SELECT {TRIGGER_COLUMNS} FROM INFORMATION_SCHEMA.TRIGGERS \
         WHERE EVENT_OBJECT_SCHEMA = ? AND EVENT_OBJECT_TABLE = ? \
         ORDER BY TRIGGER_NAME"
    );
    let triggers: Vec<TriggerInfo> = conn
        .exec_map(sql, (target_schema, target_table), trigger_from_row)
        .await
        .map_err(|e| SyncError::SchemaMismatch(format!("inspect target trigger guard: {e}")))?;
    let registry = MySql55Dialect.qualified_name(outbox_schema, TRIGGER_REGISTRY_TABLE)?;
    let mut covered_ops = HashSet::new();
    for trig in triggers {
        if trig.timing != TriggerTiming::After || trig.events.len() != 1 {
            continue;
        }
        if !trig.definition.contains(BIDIRECTIONAL_GUARD_MARKER) {
            continue;
        }
        let reg: Option<Vec<u8>> = conn
            .exec_first(
                format!(
                    "SELECT `fingerprint` FROM {registry} WHERE `trigger_schema` = ? AND `trigger_name` = ?"
                ),
                (trig.schema_name.as_bytes(), trig.name.as_bytes()),
            )
            .await
            .map_err(|e| SyncError::SchemaMismatch(format!("read target trigger registry: {e}")))?;
        let active_owned = scopes
            .iter()
            .any(|sc| matches_active_registration(sc, &trig, reg.as_deref()));
        if active_owned {
            covered_ops.insert(trig.events[0]);
        }
    }
    Ok(covered_ops.len() == 3)
}

/// Checks every non-Bifrost trigger on `(table.schema_name, table.table_name)` for cross-table
/// writes or unanalyzed stored routine invocations. Only triggers whose full registered fingerprint
/// matches one of `scopes` are treated as Bifrost-owned (never tag-only bytes).
pub(crate) async fn check_cross_table_trigger_side_effects(
    conn: &mut Conn,
    outbox_schema: &str,
    table: &TableSchema,
    allowed_targets: &BTreeSet<(String, String)>,
    allowed_routines: &BTreeSet<(String, String)>,
    scopes: &[&EventScope],
    allow_pending: bool,
) -> SyncResult<()> {
    if scopes.is_empty() {
        return Err(SyncError::ConfigurationError(
            "trigger side-effect verification requires at least one pipeline scope".into(),
        ));
    }
    // Fail closed if the current MySQL account lacks TRIGGER privilege on the inspected table,
    // because MySQL hides INFORMATION_SCHEMA.TRIGGERS rows by returning an empty set instead of an error.
    super::metadata::ensure_table_trigger_privilege(
        conn,
        std::time::Duration::from_secs(10),
        &table.schema_name,
        &table.table_name,
    )
    .await?;
    let sql = format!(
        "SELECT {TRIGGER_COLUMNS} FROM INFORMATION_SCHEMA.TRIGGERS \
         WHERE BINARY EVENT_OBJECT_SCHEMA = BINARY ? AND BINARY EVENT_OBJECT_TABLE = BINARY ? \
         ORDER BY TRIGGER_NAME"
    );
    let triggers: Vec<TriggerInfo> = conn
        .exec_map(
            sql,
            (&table.schema_name, &table.table_name),
            trigger_from_row,
        )
        .await
        .map_err(|e| {
            SyncError::SchemaMismatch(format!(
                "inspect triggers for cross-table side effects: {e}"
            ))
        })?;
    if triggers.is_empty() {
        return Ok(());
    }
    let registry_exists: Option<u8> = conn
        .exec_first(
            "SELECT 1 FROM INFORMATION_SCHEMA.TABLES \
             WHERE BINARY TABLE_SCHEMA = BINARY ? AND TABLE_NAME = ?",
            (outbox_schema, TRIGGER_REGISTRY_TABLE),
        )
        .await
        .map_err(|e| SyncError::SchemaMismatch(format!("check trigger registry existence: {e}")))?;
    let registry = if registry_exists.is_some() {
        Some(MySql55Dialect.qualified_name(outbox_schema, TRIGGER_REGISTRY_TABLE)?)
    } else {
        None
    };

    for trig in triggers {
        if let Some(ref reg_tbl) = registry {
            let reg: Option<Vec<u8>> = conn
                .exec_first(
                    format!(
                        "SELECT `fingerprint` FROM {reg_tbl} WHERE `trigger_schema` = ? AND `trigger_name` = ?"
                    ),
                    (trig.schema_name.as_bytes(), trig.name.as_bytes()),
                )
                .await
                .map_err(|e| SyncError::SchemaMismatch(format!("check trigger ownership: {e}")))?;
            if let Some(bytes) = reg {
                let owned = scopes.iter().any(|sc| {
                    if allow_pending {
                        matches_owned_registration(sc, &trig, Some(&bytes))
                    } else {
                        matches_active_registration(sc, &trig, Some(&bytes))
                    }
                });
                if owned {
                    continue;
                }
            }
        }
        let detected = detect_trigger_side_effect_targets(&table.schema_name, &trig.definition);
        for target in detected {
            match target {
                TriggerSideEffectTarget::Table {
                    schema: ref target_schema,
                    table: ref target_table,
                } => {
                    if target_schema.eq_ignore_ascii_case(&table.schema_name)
                        && target_table.eq_ignore_ascii_case(&table.table_name)
                    {
                        continue;
                    }
                    if target_matches_set(allowed_targets, target_schema, target_table) {
                        continue;
                    }
                    if is_table_bidirectionally_guarded(
                        conn,
                        outbox_schema,
                        target_schema,
                        target_table,
                        scopes,
                    )
                    .await?
                    {
                        continue;
                    }
                    return Err(SyncError::SchemaMismatch(format!(
                        "business trigger `{}`.`{}` on `{}`.`{}` writes to unguarded target table `{target_schema}`.`{target_table}`; guard `{target_schema}`.`{target_table}` or explicitly register the cross-table side effect",
                        trig.schema_name, trig.name, table.schema_name, table.table_name
                    )));
                }
                TriggerSideEffectTarget::Procedure { schema, name } => {
                    if target_matches_set(allowed_routines, &schema, &name) {
                        continue;
                    }
                    return Err(SyncError::SchemaMismatch(format!(
                        "business trigger `{}`.`{}` on `{}`.`{}` invokes stored procedure `{schema}`.`{name}`, whose cross-table side effects cannot be proven safe without an explicit trigger exemption",
                        trig.schema_name, trig.name, table.schema_name, table.table_name
                    )));
                }
                TriggerSideEffectTarget::Function { schema, name } => {
                    if target_matches_set(allowed_routines, &schema, &name) {
                        continue;
                    }
                    return Err(SyncError::SchemaMismatch(format!(
                        "business trigger `{}`.`{}` on `{}`.`{}` invokes stored function or UDF `{schema}`.`{name}`, whose side effects cannot be proven absent without an explicit routine exemption",
                        trig.schema_name, trig.name, table.schema_name, table.table_name
                    )));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::models::{PkComponent, PkPayload};

    fn column(name: &str, data_type: &str, charset: Option<&str>, unsigned: bool) -> ColumnSchema {
        ColumnSchema {
            name: name.into(),
            data_type: data_type.into(),
            nullable: false,
            unsigned,
            max_length: None,
            precision: None,
            scale: None,
            character_set: charset.map(str::to_owned),
            collation: None,
            default_expression: None,
        }
    }

    fn table(schema: &str, name: &str, columns: Vec<ColumnSchema>) -> TableSchema {
        TableSchema {
            schema_name: schema.into(),
            table_name: name.into(),
            storage_engine: Some("InnoDB".into()),
            primary_key: columns.iter().map(|column| column.name.clone()).collect(),
            columns,
            unique_constraints: Vec::new(),
            foreign_keys: Vec::new(),
        }
    }

    fn scope() -> EventScope {
        EventScope {
            pipeline_id: "orders".into(),
            source_node_id: "mysql-a".into(),
            source_generation: 7,
        }
    }

    fn info(expected: &GeneratedTrigger) -> TriggerInfo {
        TriggerInfo {
            schema_name: "source".into(),
            name: expected.name.clone(),
            table_schema: "source".into(),
            table_name: "orders".into(),
            timing: TriggerTiming::After,
            events: vec![expected.event],
            definition: expected.action_statement.clone(),
            definer: Some("installer@localhost".into()),
            sql_mode: Some(SQL_MODE.into()),
            character_set_client: Some(CLIENT_CHARSET.into()),
            collation_connection: Some(CONNECTION_COLLATION.into()),
            database_collation: Some("latin1_swedish_ci".into()),
        }
    }

    #[test]
    fn captures_the_correct_row_images_in_key_order() {
        let mut source = table(
            "s`rc",
            "orders",
            vec![
                column("z", "int", None, true),
                column("a`k", "varbinary", None, false),
            ],
        );
        source.primary_key.swap(0, 1);
        let [insert, update, delete] = TriggerGenerator.generate(&source, "sink").unwrap();
        for (trigger, event) in [
            (&insert, "INSERT"),
            (&update, "UPDATE"),
            (&delete, "DELETE"),
        ] {
            assert!(
                trigger
                    .create_sql
                    .starts_with("CREATE DEFINER = CURRENT_USER TRIGGER `s``rc`.")
            );
            assert!(
                trigger
                    .create_sql
                    .contains(&format!(" AFTER {event} ON `s``rc`.`orders` "))
            );
            assert!(
                trigger
                    .action_statement
                    .contains("INSERT INTO `sink`.`sync_outbox`")
            );
            assert!(trigger.action_statement.contains("NOW(), NOW()"));
            assert!(trigger.action_statement.contains("'0102', '04'"));
            assert!(trigger.action_statement.contains("OCTET_LENGTH("));
        }
        assert!(
            insert
                .action_statement
                .contains("'I', NULL, `bifrost_new_pk`")
        );
        assert!(insert.action_statement.contains("NEW.`a``k`"));
        assert!(!insert.action_statement.contains("OLD."));
        assert!(
            update
                .action_statement
                .contains("'U', `bifrost_old_pk`, `bifrost_new_pk`")
        );
        assert!(update.action_statement.contains("OLD.`a``k`"));
        assert!(update.action_statement.contains("NEW.`a``k`"));
        assert!(
            delete
                .action_statement
                .contains("'D', `bifrost_old_pk`, NULL")
        );
        assert!(delete.action_statement.contains("OLD.`a``k`"));
        assert!(!delete.action_statement.contains("NEW."));

        let long = "键".repeat(64);
        let left = trigger_name(&long, OpType::Insert);
        let right = trigger_name(&format!("{}主", "键".repeat(63)), OpType::Insert);
        assert_ne!(left, right);
        assert!(MySql55Dialect.quote_identifier(&left).is_ok());
    }

    #[test]
    fn a_matching_name_and_body_without_registration_is_a_conflict() {
        let table = table("source", "orders", vec![column("id", "int", None, false)]);
        let [expected, ..] = TriggerGenerator.generate(&table, "sink").unwrap();
        let existing = info(&expected);
        assert!(occupant(std::slice::from_ref(&existing), &expected).is_some());
        let error = check_owned_slot(&scope(), &expected, &existing, None).unwrap_err();
        let TriggerError::Conflict(conflict) = error else {
            panic!("{error}")
        };
        assert_eq!(conflict.existing, existing);
        assert_eq!(conflict.merge_sql, expected.action_statement);
        let message = conflict.to_string();
        assert!(message.contains("Original definition:"));
        assert!(message.contains("Capture logic to merge manually"));
        assert!(message.contains(&existing.definition));

        let mut business = existing;
        business.name = "orders_audit".into();
        business.definition = "INSERT INTO audit VALUES (NEW.id)".into();
        assert_eq!(
            occupant(std::slice::from_ref(&business), &expected),
            Some(&business)
        );
        business.timing = TriggerTiming::Before;
        assert!(occupant(&[business], &expected).is_none());
    }

    #[test]
    fn fingerprints_bind_scope_action_and_creation_metadata() {
        let table = table("source", "orders", vec![column("id", "int", None, false)]);
        let [expected, ..] = TriggerGenerator.generate(&table, "sink").unwrap();
        let scope = scope();
        let mut actual = info(&expected);
        actual.definition = "begin   SET `key` = CONCAT ( 'x y', 'it''s' );\nEND".into();
        let registered = fingerprint_bytes(&TriggerFingerprint {
            scope: scope.clone(),
            trigger: actual.clone(),
        })
        .unwrap();
        let stored = Some(registered.as_slice());

        actual.definition = "BEGIN SET `key`=CONCAT('x y','it''s'); END".into();
        actual.sql_mode = Some("no_backslash_escapes, strict_all_tables".into());
        actual.character_set_client = Some("UTF8MB4".into());
        assert!(matches_registration(&scope, &actual, stored));

        let mutations: [fn(&mut TriggerInfo); 11] = [
            |trigger| trigger.schema_name = "other".into(),
            |trigger| trigger.name.push('x'),
            |trigger| trigger.table_name.push('x'),
            |trigger| trigger.timing = TriggerTiming::Before,
            |trigger| trigger.events = vec![OpType::Update],
            |trigger| trigger.definition = trigger.definition.replace("'x y'", "'x  y'"),
            |trigger| trigger.definer = Some("designer@localhost".into()),
            |trigger| trigger.sql_mode = None,
            |trigger| trigger.character_set_client = Some("latin1".into()),
            |trigger| trigger.collation_connection = Some("utf8mb4_general_ci".into()),
            |trigger| trigger.database_collation = None,
        ];
        for mutate in mutations {
            let mut drifted = actual.clone();
            mutate(&mut drifted);
            assert!(
                !matches_registration(&scope, &drifted, stored),
                "{drifted:?}"
            );
        }
        let mut wrong_scope = scope.clone();
        wrong_scope.source_generation += 1;
        assert!(!matches_registration(&wrong_scope, &actual, stored));
        wrong_scope = scope.clone();
        wrong_scope.pipeline_id.push('x');
        assert!(!matches_registration(&wrong_scope, &actual, stored));
        wrong_scope = scope.clone();
        wrong_scope.source_node_id.push('x');
        assert!(!matches_registration(&wrong_scope, &actual, stored));
    }

    #[test]
    fn installation_failure_exposes_progress_and_cause() {
        let error = TriggerInstallError {
            installed: vec!["bifrost_orders_insert".into()],
            cause: SyncError::SchemaMismatch("UPDATE slot unavailable".into()).into(),
        };
        assert_eq!(error.installed, ["bifrost_orders_insert"]);
        assert!(error.to_string().contains("UPDATE slot unavailable"));
        assert!(error.to_string().contains("bifrost_orders_insert"));
    }

    #[test]
    fn pending_fingerprint_tag_distinguishes_staged_from_active_registration() {
        let scope = scope();
        let manager = TriggerManager::new("app").expect("manager");
        let table = table("app", "orders", vec![column("id", "bigint", None, false)]);
        let [generated, ..] = manager.generate(&table, &scope).expect("triggers");
        let actual = info(&generated);
        let fp = TriggerFingerprint {
            scope: scope.clone(),
            trigger: actual.clone(),
        };
        let pending = pending_fingerprint_bytes(&fp).expect("pending tag");
        let active = fingerprint_bytes(&fp).expect("active tag");
        assert_ne!(pending, active);
        assert_eq!(pending[0], TRIGGER_FINGERPRINT_PENDING_TAG);
        assert_eq!(active[0], TRIGGER_FINGERPRINT_ACTIVE_TAG);
        assert!(!matches_registration(&scope, &actual, Some(&pending)));
        assert!(matches_owned_registration(&scope, &actual, Some(&pending)));
        assert!(matches_registration(&scope, &actual, Some(&active)));
        assert!(matches_owned_registration(&scope, &actual, Some(&active)));
    }

    #[test]
    fn trigger_visibility_requires_global_or_every_schema_trigger_grant() {
        let schemas: Vec<String> = ["information_schema", "mysql", "app", "other"]
            .map(str::to_owned)
            .to_vec();
        let grants = |lines: &[&str]| lines.iter().map(|l| (*l).to_owned()).collect::<Vec<_>>();
        check_trigger_visibility(
            &grants(&["GRANT ALL PRIVILEGES ON *.* TO 'root'@'%'"]),
            &schemas,
            0,
        )
        .unwrap();
        check_trigger_visibility(&grants(&["GRANT TRIGGER ON *.* TO 'i'@'%'"]), &schemas, 0)
            .unwrap();
        check_trigger_visibility(
            &grants(&[
                "GRANT SHOW DATABASES ON *.* TO 'i'@'%'",
                "GRANT TRIGGER ON `app`.* TO 'i'@'%'",
                "GRANT ALL PRIVILEGES ON `other`.* TO 'i'@'%'",
            ]),
            &schemas,
            0,
        )
        .unwrap();
        for lines in [
            // Schema-wide TRIGGER without SHOW DATABASES cannot prove there is no other schema.
            &[
                "GRANT TRIGGER ON `app`.* TO 'i'@'%'",
                "GRANT TRIGGER ON `other`.* TO 'i'@'%'",
            ][..],
            // A schema without TRIGGER hides its triggers.
            &[
                "GRANT SHOW DATABASES ON *.* TO 'i'@'%'",
                "GRANT TRIGGER ON `app`.* TO 'i'@'%'",
            ][..],
            // Table-level TRIGGER is not schema-wide visibility.
            &[
                "GRANT SHOW DATABASES ON *.* TO 'i'@'%'",
                "GRANT TRIGGER ON `app`.* TO 'i'@'%'",
                "GRANT TRIGGER ON `other`.`t` TO 'i'@'%'",
            ][..],
        ] {
            assert!(matches!(
                check_trigger_visibility(&grants(lines), &schemas, 0),
                Err(SyncError::AuthenticationError(_))
            ));
        }
    }

    #[test]
    fn grant_patterns_follow_wildcards_and_escapes_without_implying_global() {
        let schemas = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        let grants = |lines: &[&str]| lines.iter().map(|l| (*l).to_owned()).collect::<Vec<_>>();
        let show = "GRANT SHOW DATABASES ON *.* TO 'i'@'%'";
        // A wildcard schema grant is never global, even when it matches everything.
        assert!(
            check_trigger_visibility(
                &grants(&["GRANT ALL PRIVILEGES ON `%`.* TO 'i'@'%'"]),
                &schemas(&["app"]),
                0
            )
            .is_err()
        );
        // With SHOW DATABASES, `%` covers each listed schema individually.
        check_trigger_visibility(
            &grants(&[show, "GRANT TRIGGER ON `%`.* TO 'i'@'%'"]),
            &schemas(&["app", "other"]),
            0,
        )
        .unwrap();
        // `ap_` matches exactly one character.
        check_trigger_visibility(
            &grants(&[show, "GRANT TRIGGER ON `ap_`.* TO 'i'@'%'"]),
            &schemas(&["app", "apx"]),
            0,
        )
        .unwrap();
        assert!(
            check_trigger_visibility(
                &grants(&[show, "GRANT TRIGGER ON `ap_`.* TO 'i'@'%'"]),
                &schemas(&["apps"]),
                0
            )
            .is_err()
        );
        // The reviewed grant form GRANT ... ON `db\_%`.* : `\_` is a plain underscore.
        assert!(grant_schema_pattern_matches(r"db\_%", "db_"));
        assert!(!grant_schema_pattern_matches(r"db\_%", "dbx"));
        // An escaped underscore is a literal underscore.
        check_trigger_visibility(
            &grants(&[show, r"GRANT TRIGGER ON `db\_%`.* TO 'i'@'%'"]),
            &schemas(&["db_main"]),
            0,
        )
        .unwrap();
        assert!(
            check_trigger_visibility(
                &grants(&[show, r"GRANT TRIGGER ON `db\_%`.* TO 'i'@'%'"]),
                &schemas(&["dbXmain"]),
                0
            )
            .is_err()
        );
        // Overlapping grants are not merged: the schema needs ONE grant line carrying TRIGGER.
        assert!(
            check_trigger_visibility(
                &grants(&[
                    show,
                    "GRANT TRIGGER ON `a%`.* TO 'i'@'%'",
                    "GRANT SELECT ON `%b`.* TO 'i'@'%'",
                ]),
                &schemas(&["ab", "cb"]),
                0
            )
            .is_err()
        );
        check_trigger_visibility(
            &grants(&[
                show,
                "GRANT TRIGGER ON `a%`.* TO 'i'@'%'",
                "GRANT SELECT ON `%b`.* TO 'i'@'%'",
            ]),
            &schemas(&["ab"]),
            0,
        )
        .unwrap();
        assert!(grant_schema_pattern_matches("%", ""));
        assert!(grant_schema_pattern_matches(r"a\%b", "a%b"));
        assert!(!grant_schema_pattern_matches(r"a\%b", "axyb"));
    }

    #[test]
    fn database_acl_uses_the_first_most_specific_match_and_exact_global_scope() {
        let grants = |lines: &[&str]| lines.iter().map(|l| (*l).to_owned()).collect::<Vec<_>>();
        let schemas = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        let show = "GRANT SHOW DATABASES ON *.* TO 'i'@'%'";
        // Patterns that match any sentinel name (`%`, `#bifrost%`) are still not global.
        for pattern in ["%", "#bifrost%", "#bifrost no schema#"] {
            let line = format!("GRANT ALL PRIVILEGES ON `{pattern}`.* TO 'i'@'%'");
            assert!(matches!(
                check_trigger_visibility(&grants(&[&line]), &schemas(&["app"]), 0),
                Err(SyncError::AuthenticationError(_))
            ));
        }
        // The specific entry has no TRIGGER, the broader one does: the specific one decides.
        assert!(
            check_trigger_visibility(
                &grants(&[
                    show,
                    "GRANT SELECT ON `app`.* TO 'i'@'%'",
                    "GRANT TRIGGER ON `ap%`.* TO 'i'@'%'",
                ]),
                &schemas(&["app"]),
                0
            )
            .is_err()
        );
        assert!(
            check_trigger_visibility(
                &grants(&[
                    show,
                    "GRANT SELECT ON `ap%`.* TO 'i'@'%'",
                    "GRANT TRIGGER ON `%`.* TO 'i'@'%'",
                ]),
                &schemas(&["app"]),
                0
            )
            .is_err()
        );
        // The specific entry has TRIGGER: visible regardless of a broader entry without it.
        check_trigger_visibility(
            &grants(&[
                show,
                "GRANT TRIGGER ON `app`.* TO 'i'@'%'",
                "GRANT SELECT ON `%`.* TO 'i'@'%'",
            ]),
            &schemas(&["app"]),
            0,
        )
        .unwrap();
        // Equally specific matches have no defined order: all must carry TRIGGER.
        assert!(
            check_trigger_visibility(
                &grants(&[
                    show,
                    "GRANT TRIGGER ON `a_c`.* TO 'i'@'%'",
                    "GRANT SELECT ON `a%`.* TO 'i'@'%'",
                ]),
                &schemas(&["abc"]),
                0
            )
            .is_err()
        );
    }

    #[test]
    fn grant_sort_keys_match_mysql_5_5_62_get_sort() {
        // Byte-for-byte get_sort: lone % = 1, other patterns = first wildcard position + 2,
        // literal names = 128, escaped wildcards are literal.
        assert_eq!(grant_pattern_specificity("%"), 1);
        assert_eq!(grant_pattern_specificity("_%"), 2);
        assert_eq!(grant_pattern_specificity("%x"), 2);
        assert_eq!(grant_pattern_specificity("ap%"), 4);
        assert_eq!(grant_pattern_specificity("db_%"), 4);
        assert_eq!(grant_pattern_specificity(r"db\_%"), 6);
        assert_eq!(grant_pattern_specificity(r"db\_x"), 128);
        assert_eq!(grant_pattern_specificity("app"), 128);
        assert_eq!(grant_pattern_specificity(""), 0);
        // Total order: % < _% < db_% < db\_% < exact name (`_` in a grant is a wildcard,
        // so the exact name db_main is written db\_main).
        let ranks: Vec<u32> = ["%", "_%", "db_%", r"db\_%", r"db\_main"]
            .iter()
            .map(|pattern| grant_pattern_specificity(pattern))
            .collect();
        assert!(ranks.windows(2).all(|pair| pair[0] < pair[1]), "{ranks:?}");

        let grants = |lines: &[&str]| lines.iter().map(|l| (*l).to_owned()).collect::<Vec<_>>();
        let schemas = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        let show = "GRANT SHOW DATABASES ON *.* TO 'i'@'%'";
        // `_%` outranks `%`: it decides alone, so they are not tied.
        assert!(
            check_trigger_visibility(
                &grants(&[
                    show,
                    "GRANT TRIGGER ON `%`.* TO 'i'@'%'",
                    "GRANT SELECT ON `_%`.* TO 'i'@'%'",
                ]),
                &schemas(&["x"]),
                0
            )
            .is_err()
        );
        check_trigger_visibility(
            &grants(&[
                show,
                "GRANT SELECT ON `%`.* TO 'i'@'%'",
                "GRANT TRIGGER ON `_%`.* TO 'i'@'%'",
            ]),
            &schemas(&["x"]),
            0,
        )
        .unwrap();
        // `db\_%` outranks `db_%` for db_prod; the exact name `db\_prod` outranks both.
        check_trigger_visibility(
            &grants(&[
                show,
                "GRANT SELECT ON `db_%`.* TO 'i'@'%'",
                r"GRANT TRIGGER ON `db\_%`.* TO 'i'@'%'",
            ]),
            &schemas(&["db_prod"]),
            0,
        )
        .unwrap();
        assert!(
            check_trigger_visibility(
                &grants(&[
                    show,
                    r"GRANT TRIGGER ON `db\_%`.* TO 'i'@'%'",
                    r"GRANT SELECT ON `db\_prod`.* TO 'i'@'%'",
                ]),
                &schemas(&["db_prod"]),
                0
            )
            .is_err()
        );
        // db\_% matches db_ and db_prod but not dbXprod; an escaped % is literal.
        assert!(grant_schema_pattern_matches(r"db\_%", "db_"));
        assert!(grant_schema_pattern_matches(r"db\_%", "db_prod"));
        assert!(!grant_schema_pattern_matches(r"db\_%", "dbXprod"));
        assert!(grant_schema_pattern_matches(r"a\%", "a%"));
        assert!(!grant_schema_pattern_matches(r"a\%", "ab"));
    }

    #[test]
    fn grant_visibility_follows_lower_case_table_names_and_unquoted_grants() {
        let grants = |lines: &[&str]| lines.iter().map(|l| (*l).to_owned()).collect::<Vec<_>>();
        let schemas = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
        let show = "GRANT SHOW DATABASES ON *.* TO 'i'@'%'";
        let mixed_case = grants(&[show, "GRANT TRIGGER ON `App`.* TO 'i'@'%'"]);
        // 0: case-sensitive; 1 and 2: compared lowercased; anything else fails closed.
        assert!(check_trigger_visibility(&mixed_case, &schemas(&["app"]), 0).is_err());
        check_trigger_visibility(&mixed_case, &schemas(&["app"]), 1).unwrap();
        check_trigger_visibility(&mixed_case, &schemas(&["APP"]), 2).unwrap();
        assert!(matches!(
            check_trigger_visibility(&mixed_case, &schemas(&["app"]), 3),
            Err(SyncError::SchemaMismatch(_))
        ));
        check_trigger_visibility(
            &grants(&[show, r"GRANT TRIGGER ON `DB\_%`.* TO 'i'@'%'"]),
            &schemas(&["db_main"]),
            1,
        )
        .unwrap();
        // Unquoted database names are parsed, not dropped.
        check_trigger_visibility(
            &grants(&[show, "GRANT TRIGGER ON app.* TO 'i'@'%'"]),
            &schemas(&["app"]),
            0,
        )
        .unwrap();
        check_trigger_visibility(
            &grants(&[show, r"GRANT TRIGGER ON db\_%.* TO 'i'@'%'"]),
            &schemas(&["db_main"]),
            0,
        )
        .unwrap();
        // An unquoted, more specific entry without TRIGGER still decides first.
        assert!(
            check_trigger_visibility(
                &grants(&[
                    show,
                    "GRANT SELECT ON app.* TO 'i'@'%'",
                    "GRANT TRIGGER ON `%`.* TO 'i'@'%'",
                ]),
                &schemas(&["app"]),
                0
            )
            .is_err()
        );
        // PROXY and routine grants are irrelevant; unreadable lines fail closed.
        check_trigger_visibility(
            &grants(&[
                "GRANT ALL PRIVILEGES ON *.* TO 'root'@'%' WITH GRANT OPTION",
                "GRANT PROXY ON ''@'' TO 'root'@'%' WITH GRANT OPTION",
                "GRANT EXECUTE ON PROCEDURE `app`.`p` TO 'root'@'%'",
            ]),
            &schemas(&["app"]),
            0,
        )
        .unwrap();
        for unreadable in [
            "GRANT TRIGGER ON app x.* TO 'i'@'%'",
            "GRANT TRIGGER TO 'i'@'%'",
            "REVOKE TRIGGER ON *.* FROM 'i'@'%'",
        ] {
            assert!(matches!(
                check_trigger_visibility(&grants(&[show, unreadable]), &schemas(&["app"]), 0),
                Err(SyncError::AuthenticationError(_))
            ));
        }
    }

    #[test]
    fn outbox_writes_are_found_by_the_sql_lexer() {
        assert!(writes_outbox(
            "x",
            "BEGIN INSERT INTO `app`.`sync_outbox` (a) VALUES (1); END",
            "app"
        ));
        // Comments between the parts of the qualified name cannot hide the target.
        assert!(writes_outbox(
            "x",
            "INSERT INTO `app` /* hidden */ . -- note\n `sync_outbox` VALUES (1)",
            "app"
        ));
        assert!(writes_outbox(
            "x",
            "INSERT INTO app#c\n.sync_outbox VALUES (1)",
            "app"
        ));
        // The three reviewed forms: `db`.`tbl`, db.tbl, and `db` /* x */ . `tbl`.
        for body in [
            "INSERT INTO `app`.`sync_outbox` VALUES (1)",
            "INSERT INTO app.sync_outbox VALUES (1)",
            "INSERT INTO `app` /* x */ . `sync_outbox` VALUES (1)",
        ] {
            assert!(writes_outbox("x", body, "app"), "{body}");
        }
        // Unqualified names resolve to the trigger's own schema.
        assert!(writes_outbox(
            "app",
            "INSERT INTO sync_outbox VALUES (1)",
            "app"
        ));
        assert!(!writes_outbox(
            "x",
            "INSERT INTO sync_outbox VALUES (1)",
            "app"
        ));
        assert!(!writes_outbox(
            "x",
            "INSERT INTO `other`.`sync_outbox` VALUES (1)",
            "app"
        ));
        // A quoted string mentioning the name is not a write.
        assert!(!writes_outbox(
            "x",
            "INSERT INTO `other`.`log` VALUES ('app.sync_outbox')",
            "app"
        ));
    }

    #[test]
    fn registry_identity_round_trips_scope_trigger_and_table() {
        let scope = scope();
        let manager = TriggerManager::new("app").expect("manager");
        let table = table("app", "orders", vec![column("id", "bigint", None, false)]);
        let [generated, ..] = manager.generate(&table, &scope).expect("triggers");
        let actual = info(&generated);
        let fp = TriggerFingerprint {
            scope: scope.clone(),
            trigger: actual.clone(),
        };
        for bytes in [
            fingerprint_bytes(&fp).unwrap(),
            pending_fingerprint_bytes(&fp).unwrap(),
        ] {
            let identity = registration_identity(&bytes).expect("identity");
            assert_eq!(identity.tag, bytes[0]);
            assert_eq!(identity.scope, scope);
            assert_eq!(identity.trigger_schema, actual.schema_name);
            assert_eq!(identity.trigger_name, actual.name);
            assert_eq!(
                identity.table,
                (actual.table_schema.clone(), actual.table_name.clone())
            );
            assert!(actual.name.starts_with(TRIGGER_NAME_PREFIX));
            assert!(registration_identity(&bytes[..24]).is_none());
        }
        assert!(registration_identity(&[9, 0, 0]).is_none());
    }

    #[test]
    fn capture_upgrade_plan_validates_generation_by_policy() {
        let old_scope = scope();
        let mut same_gen_new = old_scope.clone();
        assert!(
            CaptureUpgradePlan {
                old_scope: old_scope.clone(),
                new_scope: same_gen_new.clone(),
                outbox_policy: LegacyOutboxPolicy::RequireDrained,
            }
            .validate()
            .is_ok()
        );
        assert!(
            CaptureUpgradePlan {
                old_scope: old_scope.clone(),
                new_scope: same_gen_new.clone(),
                outbox_policy: LegacyOutboxPolicy::IsolateLegacyGeneration,
            }
            .validate()
            .is_err()
        );
        same_gen_new.source_generation += 1;
        assert!(
            CaptureUpgradePlan {
                old_scope,
                new_scope: same_gen_new,
                outbox_policy: LegacyOutboxPolicy::IsolateLegacyGeneration,
            }
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn detects_cross_table_business_trigger_side_effects() {
        assert!(
            detect_trigger_side_effect_targets(
                "app",
                "SET NEW.id = CONCAT(COALESCE(NEW.name, ''), '_')"
            )
            .is_empty()
        );
        assert!(
            detect_trigger_side_effect_targets(
                "app",
                "BEGIN /* INSERT INTO secret_tbl VALUES (1); */ -- UPDATE ignored SET x = 1\n SET NEW.note = 'DELETE FROM fake_tbl'; END"
            )
            .is_empty()
        );
        let targets = detect_trigger_side_effect_targets(
            "app",
            "BEGIN \
                IF NEW.flag = 1 THEN \
                    INSERT INTO `audit_log` (id) VALUES (NEW.id) ON DUPLICATE KEY UPDATE count = count + 1; \
                END IF; \
                UPDATE `other``db`.summary AS s JOIN `extra_tbl` e ON s.id = e.id SET s.n = NEW.id; \
                DELETE FROM `archive_tbl` WHERE id = NEW.id; \
                CALL app.sync_helper(NEW.id); \
                SET NEW.tag = audit_write_fn(NEW.id); \
                SET NEW.extra = `other_db`.`side_fn`(NEW.id); \
             END",
        );
        assert_eq!(
            targets,
            vec![
                TriggerSideEffectTarget::Table {
                    schema: "app".into(),
                    table: "audit_log".into(),
                },
                TriggerSideEffectTarget::Table {
                    schema: "other`db".into(),
                    table: "summary".into(),
                },
                TriggerSideEffectTarget::Table {
                    schema: "app".into(),
                    table: "extra_tbl".into(),
                },
                TriggerSideEffectTarget::Table {
                    schema: "app".into(),
                    table: "archive_tbl".into(),
                },
                TriggerSideEffectTarget::Procedure {
                    schema: "app".into(),
                    name: "sync_helper".into(),
                },
                TriggerSideEffectTarget::Function {
                    schema: "app".into(),
                    name: "audit_write_fn".into(),
                },
                TriggerSideEffectTarget::Function {
                    schema: "other_db".into(),
                    name: "side_fn".into(),
                },
            ]
        );
    }

    #[test]
    fn strip_sql_comments_matches_mysql_dash_dash_and_quote_rules() {
        assert_eq!(
            detect_trigger_side_effect_targets("app", "SET NEW.x = a--f()"),
            vec![TriggerSideEffectTarget::Function {
                schema: "app".into(),
                name: "f".into(),
            }]
        );
        assert!(detect_trigger_side_effect_targets("app", "SET NEW.x = a-- f()").is_empty());
        assert_eq!(
            detect_trigger_side_effect_targets("app", "SET NEW.x = a --\nf()"),
            vec![TriggerSideEffectTarget::Function {
                schema: "app".into(),
                name: "f".into(),
            }]
        );
        assert!(
            detect_trigger_side_effect_targets(
                "app",
                "SET NEW.x = /* INSERT INTO bad VALUES (1); */ 1"
            )
            .is_empty()
        );
        assert!(
            detect_trigger_side_effect_targets(
                "app",
                "SET NEW.x = 1 # hidden f()\n; SET NEW.y = 2"
            )
            .is_empty()
        );
        assert_eq!(
            detect_trigger_side_effect_targets("app", "SET NEW.x = 1 # comment\nf()"),
            vec![TriggerSideEffectTarget::Function {
                schema: "app".into(),
                name: "f".into(),
            }]
        );
        assert!(
            detect_trigger_side_effect_targets(
                "app",
                "SET NEW.note = 'a-- f() /* keep */ # keep f() --'"
            )
            .is_empty()
        );
    }

    #[test]
    fn upgrade_manifest_binds_table_set_and_policy_deterministically() {
        let verified = crate::core::metadata::VerifiedMysqlPacketBudget::new_for_test(
            crate::core::metadata::MysqlPacketLimits {
                source_max_allowed_packet: 1_048_576,
                target_max_allowed_packet: 8_388_608,
            },
            crate::core::metadata::MysqlPayloadBudget {
                encoded_row_bytes: 256,
                trigger_intermediate_bytes: 4096,
                outbox_packet_bytes: 8192,
                external_read_packet_bytes: None,
                target_write_packet_bytes: 4096,
            },
        )
        .unwrap();
        let tbl_a = table("app", "items", vec![column("id", "bigint", None, false)]);
        let tbl_b = table("app", "items_b", vec![column("id", "bigint", None, false)]);
        let layout_a = MySql55RowLayout::new(
            &tbl_a,
            &["id"],
            crate::core::metadata::MappingFingerprint([0x11; 32]),
            crate::config::PayloadConfig::default(),
            verified,
        )
        .unwrap();
        let layout_b = MySql55RowLayout::new(
            &tbl_b,
            &["id"],
            crate::core::metadata::MappingFingerprint([0x22; 32]),
            crate::config::PayloadConfig::default(),
            verified,
        )
        .unwrap();
        let cap_a = BidirectionalCapture {
            layout: layout_a,
            peer_node_id: "pg".into(),
            apply_username: "writer".into(),
            pools: super::super::CapturePools::for_test(),
        };
        let cap_b = BidirectionalCapture {
            layout: layout_b,
            peer_node_id: "pg".into(),
            apply_username: "writer".into(),
            pools: super::super::CapturePools::for_test(),
        };
        let plan_isolate = CaptureUpgradePlan {
            old_scope: EventScope {
                pipeline_id: "p".into(),
                source_node_id: "mysql".into(),
                source_generation: 1,
            },
            new_scope: EventScope {
                pipeline_id: "p".into(),
                source_node_id: "mysql".into(),
                source_generation: 2,
            },
            outbox_policy: LegacyOutboxPolicy::IsolateLegacyGeneration,
        };
        let empty = BTreeSet::new();
        let configured = |tables: &[&str]| ConfiguredCaptureTables {
            pipeline_id: "p".into(),
            source_node_id: "mysql".into(),
            tables: tables
                .iter()
                .map(|table| (tbl_a.schema_name.clone(), (*table).to_owned()))
                .collect(),
        };
        let both = configured(&[&tbl_a.table_name, &tbl_b.table_name]);
        let m_ab = build_upgrade_manifest(
            &[(&tbl_a, &cap_a), (&tbl_b, &cap_b)],
            &plan_isolate,
            &both,
            &empty,
            &empty,
        )
        .unwrap();
        let m_ba = build_upgrade_manifest(
            &[(&tbl_b, &cap_b), (&tbl_a, &cap_a)],
            &plan_isolate,
            &both,
            &empty,
            &empty,
        )
        .unwrap();
        assert_eq!(m_ab.digest, m_ba.digest);
        let m_partial =
            build_upgrade_manifest(&[(&tbl_a, &cap_a)], &plan_isolate, &both, &empty, &empty)
                .unwrap();
        // The persisted manifest fingerprint also binds the configured inventory.
        let m_other_config = build_upgrade_manifest(
            &[(&tbl_a, &cap_a), (&tbl_b, &cap_b)],
            &plan_isolate,
            &configured(&[&tbl_a.table_name]),
            &empty,
            &empty,
        )
        .unwrap();
        assert_ne!(m_ab.digest, m_other_config.digest);
        assert_ne!(m_ab.digest, m_partial.digest);
    }

    #[tokio::test]
    #[ignore = "requires the localhost MySQL 5.5.62 PoC server"]
    async fn mysql55_capture_lifecycle_and_wire_bytes() -> anyhow::Result<()> {
        let config = crate::poc::PocDbConfig::from_env();
        let pool = config.mysql_root_pool();
        let mut conn = pool.get_conn().await?;
        let version: String = conn
            .query_first("SELECT VERSION()")
            .await?
            .unwrap_or_default();
        anyhow::ensure!(
            version.starts_with("5.5.62"),
            "expected MySQL 5.5.62, got {version}"
        );
        let schema = format!(
            "bifrost_m2_trigger_{}_{}",
            std::process::id(),
            chrono::Utc::now().timestamp_micros()
        );
        let schema_name = MySql55Dialect.quote_identifier(&schema)?;
        conn.query_drop(format!(
            "CREATE DATABASE {schema_name} DEFAULT CHARSET utf8mb4"
        ))
        .await?;
        let result = exercise_mysql55(&mut conn, &schema).await;
        let cleanup = conn
            .query_drop(format!("DROP DATABASE {schema_name}"))
            .await;
        drop(conn);
        pool.disconnect().await?;
        cleanup?;
        result
    }

    async fn exercise_mysql55(conn: &mut Conn, schema: &str) -> anyhow::Result<()> {
        use PkComponent::*;
        use anyhow::ensure;

        let dialect = MySql55Dialect;
        let source = dialect.qualified_name(schema, "order`items")?;
        let spare = dialect.qualified_name(schema, "business")?;
        let outbox = dialect.qualified_name(schema, OUTBOX_TABLE)?;
        for sql in dialect.create_system_tables_sql(schema)? {
            conn.query_drop(sql).await?;
        }
        conn.query_drop(format!(
            "CREATE TABLE {source} (
                s BIGINT NOT NULL, u BIGINT UNSIGNED NOT NULL,
                t VARCHAR(30) CHARACTER SET latin1 NOT NULL, b VARBINARY(8) NOT NULL,
                d DATE NOT NULL, dt DATETIME NOT NULL,
                ts TIMESTAMP NOT NULL DEFAULT 0, n DECIMAL(30,6) NOT NULL,
                PRIMARY KEY (s, u, t, b, d, dt, ts, n)
            ) ENGINE=InnoDB"
        ))
        .await?;
        conn.query_drop(format!(
            "CREATE TABLE {spare} (id INT PRIMARY KEY) ENGINE=InnoDB"
        ))
        .await?;
        let table = table(
            schema,
            "order`items",
            vec![
                column("s", "bigint", None, false),
                column("u", "bigint", None, true),
                column("t", "varchar", Some("latin1"), false),
                column("b", "varbinary", None, false),
                column("d", "date", None, false),
                column("dt", "datetime", None, false),
                column("ts", "timestamp", None, false),
                column("n", "decimal", None, false),
            ],
        );
        let scope = scope();
        let manager = TriggerManager::new(schema)?;
        let [insert, update, delete] = TriggerGenerator.generate(&table, schema)?;
        let update_name = dialect.qualified_name(schema, &update.name)?;

        // A duplicate schema-wide name on another table fails only after the first CREATE.
        let sql = format!(
            "CREATE TRIGGER {update_name} AFTER UPDATE ON {spare} FOR EACH ROW SET @m2_probe = 1"
        );
        conn.query_drop(sql).await?;
        let failure = manager
            .install(conn, &table, &scope)
            .await
            .expect_err("name occupied");
        ensure!(
            failure.installed == [insert.name.clone()],
            "unexpected partial result: {failure}"
        );
        ensure!(
            failure.to_string().contains("SET @m2_probe = 1"),
            "{failure}"
        );
        conn.query_drop(format!("DROP TRIGGER {update_name}"))
            .await?;

        let installed = manager.install(conn, &table, &scope).await?;
        ensure!(
            installed
                == [
                    insert.name.clone(),
                    update.name.clone(),
                    delete.name.clone()
                ]
        );
        manager.verify(conn, &table, &scope).await?;
        ensure!(manager.install(conn, &table, &scope).await? == installed);

        conn.query_drop(format!(
            "INSERT INTO {source} VALUES (
                -9223372036854775808, 18446744073709551615, _latin1 X'636166E9', X'FF0001',
                '0000-00-00', '0000-00-00 00:00:00', '0000-00-00 00:00:00',
                -12345678901234567890.123456
            )"
        ))
        .await?;
        conn.query_drop(format!("UPDATE {source} SET s = -1"))
            .await?;
        conn.query_drop(format!("DELETE FROM {source}")).await?;

        let key = PkPayload::new(vec![
            I64(i64::MIN),
            U64(u64::MAX),
            Utf8String("café".into()),
            Bytes(vec![0xff, 0, 1]),
            Date("0000-00-00".into()),
            DateTime("0000-00-00 00:00:00".into()),
            Timestamp(0),
            Decimal("-12345678901234567890.123456".into()),
        ]);
        let mut updated = key.clone();
        updated.components[0] = I64(-1);
        type OutboxRow = (String, Option<Vec<u8>>, Option<Vec<u8>>);
        let rows: Vec<OutboxRow> = conn
            .query(format!(
                "SELECT op_type, old_pk_payload, new_pk_payload FROM {outbox} ORDER BY id"
            ))
            .await?;
        ensure!(
            rows == [
                ("I".into(), None, Some(key.encode()?)),
                ("U".into(), Some(key.encode()?), Some(updated.encode()?)),
                ("D".into(), Some(updated.encode()?), None),
            ],
            "Outbox contents differ from the Rust wire codec: {rows:?}"
        );

        // Replacing one definition with a business body makes the old registry entry stale.
        conn.query_drop(format!("DROP TRIGGER {update_name}"))
            .await?;
        conn.query_drop(format!(
            "CREATE TRIGGER {update_name} AFTER UPDATE ON {source} FOR EACH ROW SET @m2_probe = 2"
        ))
        .await?;
        ensure!(manager.verify(conn, &table, &scope).await.is_err());
        ensure!(
            manager
                .uninstall(conn, schema, &table.table_name, &scope)
                .await
                .is_err()
        );
        ensure!(
            manager
                .inspect(conn, schema, &table.table_name)
                .await?
                .len()
                == 3
        );
        conn.query_drop(format!("DROP TRIGGER {update_name}"))
            .await?;
        manager.install(conn, &table, &scope).await?;
        ensure!(
            manager
                .uninstall(conn, schema, &table.table_name, &scope)
                .await?
                .len()
                == 3
        );
        ensure!(
            manager
                .inspect(conn, schema, &table.table_name)
                .await?
                .is_empty()
        );
        Ok(())
    }
}
