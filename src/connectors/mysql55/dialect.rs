//! MySQL 5.5 system tables and PkPayload v1 SQL encoding.

use crate::core::errors::{SyncError, SyncResult};
use crate::core::models::{MAX_PK_COMPONENTS, PK_PAYLOAD_VERSION, PkTypeTag};
use crate::core::traits::DdlDialect;

pub const OUTBOX_TABLE: &str = "sync_outbox";
pub const OUTBOX_META_TABLE: &str = "sync_outbox_meta";
pub const TRIGGER_REGISTRY_TABLE: &str = "sync_trigger_registry";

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
        let outbox = self.qualified_name(schema_name, OUTBOX_TABLE)?;
        let meta = self.qualified_name(schema_name, OUTBOX_META_TABLE)?;
        let registry = self.qualified_name(schema_name, TRIGGER_REGISTRY_TABLE)?;

        Ok(vec![
            format!(
                "CREATE TABLE IF NOT EXISTS {outbox} (
   `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
   `table_name` VARCHAR(128) NOT NULL,
   `op_type` CHAR(1) CHARACTER SET ascii NOT NULL,
   `old_pk_payload` MEDIUMBLOB NULL,
   `new_pk_payload` MEDIUMBLOB NULL,
   `status` TINYINT UNSIGNED NOT NULL DEFAULT 0,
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
   `source_generation` BIGINT UNSIGNED NOT NULL,
   `high_water_mark` BIGINT UNSIGNED NOT NULL DEFAULT 0,
    PRIMARY KEY (`id`)
) ENGINE=InnoDB"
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
        ])
    }
}

impl MySql55Dialect {
    pub fn qualified_name(&self, schema: &str, name: &str) -> SyncResult<String> {
        Ok(format!(
            "{}.{}",
            self.quote_identifier(schema)?,
            self.quote_identifier(name)?
        ))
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
        use std::fmt::Write;

        let mut sql = String::from("CONVERT(X'");
        for byte in value.bytes() {
            write!(sql, "{byte:02X}").expect("writing to a String cannot fail");
        }
        sql.push_str("' USING utf8mb4)");
        sql
    }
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
}
