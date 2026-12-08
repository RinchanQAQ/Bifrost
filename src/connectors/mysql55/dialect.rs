//! MySQL 5.5 system tables and binary capture payload SQL encoding.

use std::fmt::Write;

use mysql_async::{Conn, prelude::Queryable};

use crate::config::{LargeColumns, PayloadConfig};
use crate::core::errors::{SyncError, SyncResult};
use crate::core::metadata::{
    ColumnSchema, MappingFingerprint, TableSchema, VerifiedMysqlPacketBudget,
};
use crate::core::models::{MAX_PK_COMPONENTS, PK_PAYLOAD_VERSION, PkTypeTag};
use crate::core::row_payload::{
    COLUMN_HEADER_BYTES, EXTERNAL_DIGEST_BYTES, ROW_HEADER_BYTES, ROW_PAYLOAD_VERSION,
    RowPayloadLimits, RowTypeTag,
};
use crate::core::traits::DdlDialect;

use super::{is_valid_node_id, run, validate_link_node_ids, validate_node_id};

pub const OUTBOX_TABLE: &str = "sync_outbox";
pub const OUTBOX_META_TABLE: &str = "sync_outbox_meta";
pub const TRIGGER_REGISTRY_TABLE: &str = "sync_trigger_registry";
pub const CAPTURE_VERSIONS_TABLE: &str = "sync_capture_versions";
pub const PIPELINE_STATE_TABLE: &str = "sync_pipeline_state";
pub const OUTBOX_META_LINK_COLUMNS: &[(&str, &str)] = &[
    ("pipeline_id", "VARCHAR(128) NOT NULL DEFAULT ''"),
    ("source_node_id", "VARCHAR(128) NOT NULL DEFAULT ''"),
    ("target_node_id", "VARCHAR(128) NOT NULL DEFAULT ''"),
];
pub const BIDIRECTIONAL_OUTBOX_COLUMNS: &[(&str, &str)] = &[
    ("origin_node_id", "VARCHAR(128) NOT NULL DEFAULT ''"),
    ("peer_node_id", "VARCHAR(128) NOT NULL DEFAULT ''"),
    ("capture_generation", "BIGINT UNSIGNED NOT NULL DEFAULT 0"),
    ("old_row_payload", "LONGBLOB NULL"),
    ("new_row_payload", "LONGBLOB NULL"),
    ("old_base_version", "BIGINT UNSIGNED NULL"),
    ("new_base_version", "BIGINT UNSIGNED NULL"),
    // SPEC §20 N-4 (D-5): frozen 80-byte big-endian layout:
    // peer_generation(8B BE) || peer_version(8B BE) || mapping_fingerprint(32B) || peer_image_digest(32B).
    ("old_peer_baseline", "VARBINARY(80) NULL"),
    ("new_peer_baseline", "VARBINARY(80) NULL"),
    ("old_peer_row_payload", "LONGBLOB NULL"),
    ("new_peer_row_payload", "LONGBLOB NULL"),
];

/// Stable ordered source columns and wire types for one mapped table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MySql55RowLayout {
    pub(crate) table: TableSchema,
    pub(crate) columns: Vec<(ColumnSchema, RowTypeTag)>,
    pub(crate) fingerprint: MappingFingerprint,
    pub(crate) payload: PayloadConfig,
    /// Preflight-verified `min(read, write)` packet budget required for capture and read bounds.
    pub(crate) verified_packet_budget: VerifiedMysqlPacketBudget,
}

impl MySql55RowLayout {
    pub fn new(
        table: &TableSchema,
        mapped_columns: &[&str],
        fingerprint: MappingFingerprint,
        payload: PayloadConfig,
        verified_packet_budget: VerifiedMysqlPacketBudget,
    ) -> SyncResult<Self> {
        if mapped_columns.is_empty()
            || mapped_columns.len() > usize::from(u16::MAX)
            || payload.max_inline_row_bytes == 0
            || payload.external_read_chunk_bytes == 0
            || u32::try_from(payload.max_inline_row_bytes).is_err()
            || u32::try_from(payload.external_read_chunk_bytes).is_err()
        {
            return Err(SyncError::ConfigurationError(
                "invalid MySQL row layout or payload budget".into(),
            ));
        }
        let mut columns = Vec::with_capacity(mapped_columns.len());
        let mut names = std::collections::HashSet::new();
        for name in mapped_columns {
            if !names.insert(*name) {
                return Err(SyncError::ConfigurationError(
                    "mapped MySQL column appears twice".into(),
                ));
            }
            let column = table
                .columns
                .iter()
                .find(|column| column.name == *name)
                .ok_or_else(|| {
                    SyncError::SchemaMismatch(format!("missing mapped MySQL column {name:?}"))
                })?;
            MySql55Dialect.quote_identifier(name)?;
            columns.push((column.clone(), row_type(column)?));
        }
        if table
            .primary_key
            .iter()
            .any(|key| !names.contains(key.as_str()))
        {
            return Err(SyncError::ConfigurationError(
                "row layout must contain all primary key columns".into(),
            ));
        }
        Ok(Self {
            table: table.clone(),
            columns,
            fingerprint,
            payload,
            verified_packet_budget,
        })
    }

    pub const fn verified_packet_budget(&self) -> VerifiedMysqlPacketBudget {
        self.verified_packet_budget
    }

    pub(crate) fn effective_packet_sql(&self) -> String {
        let session = "CAST(@@SESSION.max_allowed_packet AS SIGNED)";
        let global = "CAST(@@GLOBAL.max_allowed_packet AS SIGNED)";
        let capped = self
            .verified_packet_budget
            .shared_max_allowed_packet()
            .min(i64::MAX as u64);
        format!("LEAST({capped}, {session}, {global})")
    }

    pub(crate) fn limits(&self) -> RowPayloadLimits {
        RowPayloadLimits {
            max_columns: self.columns.len() as u16,
            max_column_bytes: self.payload.max_inline_row_bytes,
            max_row_bytes: self.payload.max_inline_row_bytes,
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct MySql55Dialect;

/// MySQL Trigger row references are keywords, never interpolated identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerRow {
    Old,
    New,
}

impl TriggerRow {
    pub(crate) const fn sql(self) -> &'static str {
        match self {
            Self::Old => "OLD",
            Self::New => "NEW",
        }
    }
}

impl DdlDialect for MySql55Dialect {
    fn quote_identifier(&self, identifier: &str) -> SyncResult<String> {
        // MySQL 5.5 object names have a 64-character limit and accept BMP characters.
        // Use a restricted alphabet for connector-generated SQL, including embedded backticks.
        if identifier.is_empty()
            || identifier.starts_with(' ')
            || identifier.ends_with(' ')
            || identifier.chars().count() > 64
            || !identifier.chars().all(|c| {
                (c <= '\u{ffff}' && c.is_alphanumeric()) || matches!(c, '_' | '$' | '`' | '-' | ' ')
            })
        {
            return Err(SyncError::ConfigurationError(format!(
                "invalid MySQL 5.5 identifier: {identifier:?}"
            )));
        }

        Ok(format!("`{}`", identifier.replace('`', "``")))
    }

    fn create_system_tables_sql(&self, schema_name: &str) -> SyncResult<Vec<String>> {
        self.system_tables(schema_name, false)
    }

    fn create_bidirectional_system_tables_sql(&self, schema_name: &str) -> SyncResult<Vec<String>> {
        self.system_tables(schema_name, true)
    }
}

impl MySql55Dialect {
    fn system_tables(&self, schema_name: &str, bidirectional: bool) -> SyncResult<Vec<String>> {
        let outbox = self.qualified_name(schema_name, OUTBOX_TABLE)?;
        let meta = self.qualified_name(schema_name, OUTBOX_META_TABLE)?;
        let registry = self.qualified_name(schema_name, TRIGGER_REGISTRY_TABLE)?;
        let capture_fields = if bidirectional {
            BIDIRECTIONAL_OUTBOX_COLUMNS
                .iter()
                .map(|(name, ty)| format!("   `{name}` {ty},\n"))
                .collect::<String>()
        } else {
            String::new()
        };

        let mut statements = vec![
            format!(
                "CREATE TABLE IF NOT EXISTS {outbox} (
   `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
   `table_name` VARCHAR(128) NOT NULL,
   `op_type` CHAR(1) CHARACTER SET ascii NOT NULL,
   `old_pk_payload` MEDIUMBLOB NULL,
   `new_pk_payload` MEDIUMBLOB NULL,
{capture_fields}   `status` TINYINT UNSIGNED NOT NULL DEFAULT 0,
   `attempts` INT UNSIGNED NOT NULL DEFAULT 0,
   `created_at` DATETIME NOT NULL,
   `next_attempt_at` DATETIME NOT NULL,
   `acked_at` DATETIME NULL,
   `last_error` TEXT NULL,
    PRIMARY KEY (`id`),
    KEY `idx_pending` (`status`, `next_attempt_at`, `id`),
    KEY `idx_acked` (`status`, `acked_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
            ),
            format!(
                "CREATE TABLE IF NOT EXISTS {meta} (
   `id` TINYINT UNSIGNED NOT NULL,
   `pipeline_id` VARCHAR(128) NOT NULL DEFAULT '',
   `source_node_id` VARCHAR(128) NOT NULL DEFAULT '',
   `target_node_id` VARCHAR(128) NOT NULL DEFAULT '',
   `source_generation` BIGINT UNSIGNED NOT NULL,
   `high_water_mark` BIGINT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
            ),
            // Each identifier key part occupies at most 256 bytes (512 bytes combined).
            format!(
                "CREATE TABLE IF NOT EXISTS {registry} (
   `trigger_schema` VARBINARY(256) NOT NULL,
   `trigger_name` VARBINARY(256) NOT NULL,
   `fingerprint` MEDIUMBLOB NOT NULL,
    PRIMARY KEY (`trigger_schema`, `trigger_name`)
) ENGINE=InnoDB"
            ),
        ];
        if bidirectional {
            let versions = self.qualified_name(schema_name, CAPTURE_VERSIONS_TABLE)?;
            let pipeline_state = self.qualified_name(schema_name, PIPELINE_STATE_TABLE)?;
            statements.push(format!(
                "CREATE TABLE IF NOT EXISTS {versions} (
   `table_name` VARBINARY(256) NOT NULL,
   `key_digest` BINARY(32) NOT NULL,
   `key_payload` VARBINARY(3154) NOT NULL,
   `source_generation` BIGINT UNSIGNED NOT NULL,
   `local_version` BIGINT UNSIGNED NOT NULL,
   `current_image` TINYINT UNSIGNED NOT NULL,
   -- SPEC §20 N-4 (D-5): frozen 80-byte peer_baseline layout for V1 single-peer link.
   `peer_baseline` VARBINARY(80) NULL,
   `peer_row_payload` LONGBLOB NULL,
   PRIMARY KEY (`table_name`, `key_digest`)
) ENGINE=InnoDB"
            ));
            statements.push(super::target_schema::pipeline_state_table_ddl(
                &pipeline_state,
            ));
        }
        Ok(statements)
    }

    pub fn qualified_name(&self, schema: &str, name: &str) -> SyncResult<String> {
        Ok(format!(
            "{}.{}",
            self.quote_identifier(schema)?,
            self.quote_identifier(name)?
        ))
    }

    /// Idempotently adds the N-1 link-binding columns (`pipeline_id`, `source_node_id`,
    /// `target_node_id`) to an existing `sync_outbox_meta` table when any of them is missing.
    pub async fn ensure_outbox_meta_link_columns(
        &self,
        conn: &mut Conn,
        schema_name: &str,
        meta_table: &str,
    ) -> SyncResult<bool> {
        let qualified_meta = self.qualified_name(schema_name, meta_table)?;
        let deadline = std::time::Duration::from_secs(10);
        let table_exists: Option<u8> = run(
            deadline,
            "check sync_outbox_meta existence",
            conn.exec_first(
                "SELECT 1 FROM INFORMATION_SCHEMA.TABLES \
                 WHERE BINARY TABLE_SCHEMA = BINARY ? AND BINARY TABLE_NAME = BINARY ?",
                (schema_name, meta_table),
            ),
        )
        .await?;
        if table_exists.is_none() {
            return Err(SyncError::SchemaMismatch(format!(
                "missing MySQL outbox metadata table `{schema_name}`.`{meta_table}`"
            )));
        }
        let existing: Vec<String> = run(
            deadline,
            "inspect sync_outbox_meta columns",
            conn.exec(
                "SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS \
                 WHERE BINARY TABLE_SCHEMA = BINARY ? AND BINARY TABLE_NAME = BINARY ?",
                (schema_name, meta_table),
            ),
        )
        .await?;
        let missing: Vec<String> = OUTBOX_META_LINK_COLUMNS
            .iter()
            .filter(|(col, _)| !existing.iter().any(|found| found == col))
            .map(|(col, ty)| format!("ADD COLUMN `{col}` {ty}"))
            .collect();
        if missing.is_empty() {
            return Ok(false);
        }
        run(
            deadline,
            "alter sync_outbox_meta link columns",
            conn.query_drop(format!("ALTER TABLE {qualified_meta} {}", missing.join(", "))),
        )
        .await?;
        Ok(true)
    }

    /// Safely migrates an existing `sync_outbox_meta` table to N-1 by adding any missing
    /// link-binding columns and backfilling an uninitialized singleton row (`id = 1`) whose
    /// `pipeline_id`, `source_node_id`, and `target_node_id` are all empty.
    ///
    /// Already-canonical rows matching the supplied binding are a no-op; any partially filled or
    /// mismatched binding fails closed with [`SyncError::ConfigurationError`].
    pub async fn backfill_outbox_meta_binding(
        &self,
        conn: &mut Conn,
        schema_name: &str,
        meta_table: &str,
        pipeline_id: &str,
        source_node_id: &str,
        target_node_id: &str,
    ) -> SyncResult<()> {
        validate_node_id(pipeline_id, "pipeline_id", SyncError::ConfigurationError)?;
        validate_link_node_ids(source_node_id, target_node_id, SyncError::ConfigurationError)?;
        self.ensure_outbox_meta_link_columns(conn, schema_name, meta_table)
            .await?;

        let qualified_meta = self.qualified_name(schema_name, meta_table)?;
        let deadline = std::time::Duration::from_secs(10);
        run(
            deadline,
            "start sync_outbox_meta backfill tx",
            conn.query_drop("START TRANSACTION"),
        )
        .await?;

        let tx_res: SyncResult<()> = async {
            let row: Option<(String, String, String)> = run(
                deadline,
                "lock sync_outbox_meta for N-1 backfill",
                conn.query_first(format!(
                    "SELECT `pipeline_id`, `source_node_id`, `target_node_id` \
                     FROM {qualified_meta} WHERE `id` = 1 FOR UPDATE"
                )),
            )
            .await?;
            let Some((existing_pipeline, existing_source, existing_target)) = row else {
                return Ok(());
            };
            if existing_pipeline.is_empty()
                && existing_source.is_empty()
                && existing_target.is_empty()
            {
                run(
                    deadline,
                    "backfill sync_outbox_meta link binding",
                    conn.exec_drop(
                        format!(
                            "UPDATE {qualified_meta} \
                             SET `pipeline_id` = ?, `source_node_id` = ?, `target_node_id` = ? \
                             WHERE `id` = 1"
                        ),
                        (pipeline_id, source_node_id, target_node_id),
                    ),
                )
                .await?;
                return Ok(());
            }
            if is_valid_node_id(&existing_pipeline)
                && is_valid_node_id(&existing_source)
                && is_valid_node_id(&existing_target)
                && existing_pipeline == pipeline_id
                && existing_source == source_node_id
                && existing_target == target_node_id
            {
                return Ok(());
            }
            Err(SyncError::ConfigurationError(format!(
                "sync_outbox_meta singleton binding mismatch: expected ({pipeline_id:?}, {source_node_id:?}, {target_node_id:?}), found ({existing_pipeline:?}, {existing_source:?}, {existing_target:?})"
            )))
        }
        .await;

        match tx_res {
            Ok(()) => {
                run(
                    deadline,
                    "commit sync_outbox_meta backfill tx",
                    conn.query_drop("COMMIT"),
                )
                .await
            }
            Err(err) => {
                let _ = run(
                    deadline,
                    "rollback sync_outbox_meta backfill tx",
                    conn.query_drop("ROLLBACK"),
                )
                .await;
                Err(err)
            }
        }
    }

    /// SQL expression for a single or composite primary key, supplied in key order.
    pub fn pk_payload_sql(
        &self,
        row: TriggerRow,
        columns: &[(&str, PkTypeTag)],
    ) -> SyncResult<String> {
        if !(1..=MAX_PK_COMPONENTS).contains(&columns.len()) {
            return Err(SyncError::SchemaMismatch(format!(
                "primary key must contain 1..={MAX_PK_COMPONENTS} columns"
            )));
        }
        let mut parts = vec![format!("'{PK_PAYLOAD_VERSION:02X}{:02X}'", columns.len())];
        for &(column, tag) in columns {
            let column = self.row_column(row, column)?;
            let value = match tag {
                PkTypeTag::Utf8String => format!("CONVERT({column} USING utf8mb4)"),
                PkTypeTag::Bytes => column,
                PkTypeTag::I64 => {
                    format!("CAST(CAST({column} AS SIGNED) AS CHAR CHARACTER SET ascii)")
                }
                PkTypeTag::U64 => {
                    format!("CAST(CAST({column} AS UNSIGNED) AS CHAR CHARACTER SET ascii)")
                }
                PkTypeTag::Timestamp => {
                    format!("CAST(UNIX_TIMESTAMP({column}) AS CHAR CHARACTER SET ascii)")
                }
                PkTypeTag::Decimal => format!("CAST(({column} + 0) AS CHAR CHARACTER SET ascii)"),
                PkTypeTag::Date | PkTypeTag::DateTime => {
                    format!("CAST({column} AS CHAR CHARACTER SET ascii)")
                }
            };
            parts.push(format!("'{:02X}'", tag as u8));
            parts.push(format!("LPAD(HEX(OCTET_LENGTH({value})), 8, '0')"));
            parts.push(format!("HEX({value})"));
        }

        Ok(format!("UNHEX(CONCAT({}))", parts.join(", ")))
    }

    pub(crate) fn row_column(&self, row: TriggerRow, name: &str) -> SyncResult<String> {
        Ok(format!("{}.{}", row.sql(), self.quote_identifier(name)?))
    }

    /// UTF-8 literal independent of the session's string escaping rules.
    pub(crate) fn text_literal(&self, value: &str) -> String {
        let mut sql = String::from("CONVERT(X'");
        for byte in value.bytes() {
            write!(sql, "{byte:02X}").expect("writing to a String cannot fail");
        }
        sql.push_str("' USING utf8mb4)");
        sql
    }

    /// Encode exactly RowPayload v1. A NULL result signals a value that cannot be framed
    /// within the configured budget. The capture trigger must reject the transaction.
    pub fn row_payload_sql(
        &self,
        row: TriggerRow,
        layout: &MySql55RowLayout,
    ) -> SyncResult<String> {
        let mut header = format!("X'{ROW_PAYLOAD_VERSION:02X}{:04X}", layout.columns.len());
        for byte in layout.fingerprint.0 {
            write!(header, "{byte:02X}").unwrap();
        }
        header.push('\'');
        let mut inline = vec![header.clone()];
        let mut external = vec![header];
        let mut inline_len = vec![ROW_HEADER_BYTES.to_string()];
        let mut external_len = inline_len.clone();
        for (column, tag) in &layout.columns {
            let reference = self.row_column(row, &column.name)?;
            let bytes = canonical_row_bytes(&reference, *tag);
            let len = format!("OCTET_LENGTH({bytes})");
            let null = format!("X'{:02X}0000000000'", *tag as u8);
            let body = format!(
                "CONCAT(X'{:02X}01', UNHEX(LPAD(HEX({len}), 8, '0')), {bytes})",
                *tag as u8
            );
            inline.push(format!("IF({reference} IS NULL, {null}, {body})"));
            inline_len.push(format!("{COLUMN_HEADER_BYTES} + COALESCE({len}, 0)"));
            if is_external_column(column) {
                let digest = format!(
                    "CONCAT(X'{:02X}02{EXTERNAL_DIGEST_BYTES:08X}', UNHEX(LPAD(HEX({len}), 16, '0')), UNHEX(SHA2({bytes}, 256)))",
                    *tag as u8
                );
                external.push(format!(
                    "IF({reference} IS NULL, {null}, IF({len} > {EXTERNAL_DIGEST_BYTES}, {digest}, {body}))"
                ));
                external_len.push(format!(
                    "{COLUMN_HEADER_BYTES} + LEAST(COALESCE({len}, 0), {EXTERNAL_DIGEST_BYTES})"
                ));
            } else {
                external.push(inline.last().unwrap().clone());
                external_len.push(inline_len.last().unwrap().clone());
            }
        }
        let configured_limit = layout.payload.max_inline_row_bytes;
        let overhead = super::reader::POLL_PACKET_OVERHEAD;
        let images = super::reader::POLL_IMAGE_COUNT;
        let packet_sql = layout.effective_packet_sql();
        let limit = format!(
            "LEAST({configured_limit}, GREATEST(0, FLOOR(({packet_sql} - {overhead}) / {images})))"
        );
        let fallback = match layout.payload.large_columns {
            LargeColumns::Inline => "NULL".into(),
            LargeColumns::ExternalDigest => format!(
                "IF({} <= {limit}, CONCAT({}), NULL)",
                external_len.join(" + "),
                external.join(", ")
            ),
        };
        Ok(format!(
            "IF({} <= {limit}, CONCAT({}), {fallback})",
            inline_len.join(" + "),
            inline.join(", ")
        ))
    }
}

pub(crate) fn is_external_column(column: &ColumnSchema) -> bool {
    matches!(
        column.data_type.as_str(),
        "tinytext"
            | "text"
            | "mediumtext"
            | "longtext"
            | "tinyblob"
            | "blob"
            | "mediumblob"
            | "longblob"
    )
}

pub(crate) fn canonical_row_bytes(reference: &str, tag: RowTypeTag) -> String {
    let expression = match tag {
        RowTypeTag::Text => format!("CONVERT({reference} USING utf8mb4)"),
        RowTypeTag::Bytes => reference.to_owned(),
        RowTypeTag::Timestamp => {
            format!("CAST(UNIX_TIMESTAMP({reference}) AS CHAR CHARACTER SET ascii)")
        }
        _ => format!("CAST({reference} AS CHAR CHARACTER SET ascii)"),
    };
    format!("CAST({expression} AS BINARY)")
}

fn row_type(column: &ColumnSchema) -> SyncResult<RowTypeTag> {
    use RowTypeTag::*;
    Ok(match column.data_type.as_str() {
        "tinyint" | "smallint" | "mediumint" | "int" | "integer" | "bigint" => {
            if column.unsigned {
                U64
            } else {
                I64
            }
        }
        "char" | "varchar" | "tinytext" | "text" | "mediumtext" | "longtext" | "enum" | "set"
        | "time" | "year" => Text,
        "binary" | "varbinary" | "tinyblob" | "blob" | "mediumblob" | "longblob" | "bit" => Bytes,
        "date" => Date,
        "datetime" => DateTime,
        "timestamp" => Timestamp,
        "decimal" | "numeric" => Decimal,
        "float" | "double" => F64,
        _ => {
            return Err(SyncError::UnsupportedOperation(format!(
                "unsupported MySQL row image type {}",
                column.data_type
            )));
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_one_identifier_and_escapes_backticks() {
        let dialect = MySql55Dialect;
        assert_eq!(dialect.quote_identifier("order").unwrap(), "`order`");
        assert_eq!(dialect.quote_identifier("主`键").unwrap(), "`主``键`");
        assert_eq!(
            dialect.qualified_name("source", "orders").unwrap(),
            "`source`.`orders`"
        );
        assert!(dialect.quote_identifier(&"表".repeat(64)).is_ok());
        assert!(dialect.quote_identifier(&"x".repeat(65)).is_err());
        for bad in ["", "s.t", "x\\y", "x/y", "x\0y", "x\ny", "x;y", "x ", "🚀"] {
            assert!(dialect.quote_identifier(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn creates_mysql55_tables_with_bounded_index_keys() {
        let ddl = MySql55Dialect.create_system_tables_sql("s`db").unwrap();
        assert_eq!(ddl.len(), 3);
        assert!(ddl[0].starts_with("CREATE TABLE IF NOT EXISTS `s``db`.`sync_outbox`"));
        assert!(ddl[0].contains("`old_pk_payload` MEDIUMBLOB NULL"));
        assert!(ddl[0].contains("`new_pk_payload` MEDIUMBLOB NULL"));
        assert!(ddl[0].contains("(`status`, `next_attempt_at`, `id`)"));
        assert!(ddl[0].contains("(`status`, `acked_at`)"));
        assert!(ddl[1].contains("`pipeline_id` VARCHAR(128) NOT NULL DEFAULT ''"));
        assert!(ddl[1].contains("`source_node_id` VARCHAR(128) NOT NULL DEFAULT ''"));
        assert!(ddl[1].contains("`target_node_id` VARCHAR(128) NOT NULL DEFAULT ''"));
        assert!(ddl[1].contains("`source_generation` BIGINT UNSIGNED NOT NULL"));
        assert!(ddl[1].contains("`high_water_mark` BIGINT UNSIGNED NOT NULL DEFAULT 0"));
        assert_eq!(ddl[2].matches("VARBINARY(256)").count(), 2);
        assert!(ddl[2].contains("PRIMARY KEY (`trigger_schema`, `trigger_name`)"));
        for sql in ddl {
            assert!(sql.contains("ENGINE=InnoDB"));
            assert!(!sql.contains("JSON"));
            assert!(!sql.contains("CURRENT_TIMESTAMP"));
        }
    }

    #[test]
    fn frames_all_wire_types_in_key_order() {
        use PkTypeTag::*;

        let cases = [
            (
                I64,
                "CAST(CAST(NEW.`k``y` AS SIGNED) AS CHAR CHARACTER SET ascii)",
            ),
            (
                U64,
                "CAST(CAST(NEW.`k``y` AS UNSIGNED) AS CHAR CHARACTER SET ascii)",
            ),
            (Utf8String, "CONVERT(NEW.`k``y` USING utf8mb4)"),
            (Bytes, "NEW.`k``y`"),
            (Date, "CAST(NEW.`k``y` AS CHAR CHARACTER SET ascii)"),
            (DateTime, "CAST(NEW.`k``y` AS CHAR CHARACTER SET ascii)"),
            (
                Timestamp,
                "CAST(UNIX_TIMESTAMP(NEW.`k``y`) AS CHAR CHARACTER SET ascii)",
            ),
            (
                Decimal,
                "CAST((NEW.`k``y` + 0) AS CHAR CHARACTER SET ascii)",
            ),
        ];
        for (i, (tag, value)) in cases.into_iter().enumerate() {
            assert_eq!(
                MySql55Dialect
                    .pk_payload_sql(TriggerRow::New, &[("k`y", tag)])
                    .unwrap(),
                format!(
                    "UNHEX(CONCAT('0101', '{:02X}', LPAD(HEX(OCTET_LENGTH({value})), 8, '0'), HEX({value})))",
                    i + 1
                )
            );
        }

        let sql = MySql55Dialect
            .pk_payload_sql(TriggerRow::Old, &[("z", Bytes), ("a", Utf8String)])
            .unwrap();
        assert_eq!(
            sql,
            "UNHEX(CONCAT('0102', '04', LPAD(HEX(OCTET_LENGTH(OLD.`z`)), 8, '0'), HEX(OLD.`z`), '03', LPAD(HEX(OCTET_LENGTH(CONVERT(OLD.`a` USING utf8mb4))), 8, '0'), HEX(CONVERT(OLD.`a` USING utf8mb4))))"
        );
        assert!(MySql55Dialect.pk_payload_sql(TriggerRow::New, &[]).is_err());
        assert!(
            MySql55Dialect
                .pk_payload_sql(TriggerRow::New, &[("k", Bytes); MAX_PK_COMPONENTS + 1])
                .is_err()
        );
    }

    #[test]
    fn row_payload_sql_bounds_both_read_and_write_packet_limits() {
        let table = TableSchema {
            schema_name: "app".into(),
            table_name: "items".into(),
            columns: vec![ColumnSchema {
                name: "id".into(),
                data_type: "bigint".into(),
                character_set: None,
                collation: None,
                max_length: None,
                precision: None,
                scale: None,
                nullable: false,
                unsigned: false,
                default_expression: None,
            }],
            primary_key: vec!["id".into()],
            unique_constraints: vec![],
            foreign_keys: vec![],
            storage_engine: Some("InnoDB".into()),
        };
        let baseline_budget = crate::core::metadata::VerifiedMysqlPacketBudget::new_for_test(
            crate::core::metadata::MysqlPacketLimits {
                source_max_allowed_packet: 4_194_304,
                target_max_allowed_packet: 4_194_304,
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
        let default_layout = MySql55RowLayout::new(
            &table,
            &["id"],
            MappingFingerprint([0x11; 32]),
            PayloadConfig::default(),
            baseline_budget,
        )
        .unwrap();
        let default_sql = MySql55Dialect
            .row_payload_sql(TriggerRow::New, &default_layout)
            .unwrap();
        assert!(default_sql.contains("LEAST(4194304, CAST(@@SESSION.max_allowed_packet AS SIGNED), CAST(@@GLOBAL.max_allowed_packet AS SIGNED))"));

        let asymmetric_budget = crate::core::metadata::VerifiedMysqlPacketBudget::new_for_test(
            crate::core::metadata::MysqlPacketLimits {
                source_max_allowed_packet: 1_048_576,
                target_max_allowed_packet: 8_388_608,
            },
            baseline_budget.budget(),
        )
        .unwrap();
        let paired_layout = MySql55RowLayout::new(
            &table,
            &["id"],
            MappingFingerprint([0x11; 32]),
            PayloadConfig::default(),
            asymmetric_budget,
        )
        .unwrap();
        let paired_sql = MySql55Dialect
            .row_payload_sql(TriggerRow::New, &paired_layout)
            .unwrap();
        assert!(paired_sql.contains("LEAST(1048576, CAST(@@SESSION.max_allowed_packet AS SIGNED), CAST(@@GLOBAL.max_allowed_packet AS SIGNED))"));
    }
}
