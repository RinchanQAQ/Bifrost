//! Mapping and wire-format rules shared by PostgreSQL capture and consumption.

use std::collections::BTreeSet;

use crate::core::errors::{SyncError, SyncResult};
use crate::core::metadata::MappingFingerprint;
use crate::core::models::{MAX_PK_COMPONENTS, TableCaptureMode};
use crate::core::row_payload::RowTypeTag;

use super::schema::{
    quote_pg_identifier, quote_qualified_pg_table, validate_node_id_config,
    validate_scope_id_config,
};

pub(crate) const ROW_STATE_TABLE: &str = "sync_pg_row_state";
pub(crate) const MAX_INLINE_ROW: usize = 4 * 1024 * 1024;
pub(crate) const MAX_MAPPED_COLUMNS: u16 = 1600;
pub(crate) const MYSQL_DATE_YEARS: std::ops::RangeInclusive<i32> = 1000..=9999;
pub(crate) const MYSQL_TIMESTAMP_SECONDS: std::ops::RangeInclusive<i64> = 1..=i32::MAX as i64;
pub(crate) const MYSQL_DECIMAL_PRECISION: i32 = 28;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PgMappedColumn {
    pub name: String,
    pub wire_type: RowTypeTag,
}

/// A mapping in shared wire order. Primary key columns are listed in database PK order.
#[derive(Clone, Debug)]
pub struct PgCaptureTable {
    pub schema: String,
    pub table: String,
    pub mapping_name: String,
    pub fingerprint: MappingFingerprint,
    pub columns: Vec<PgMappedColumn>,
    pub primary_key: Vec<String>,
    pub external_threshold: usize,
    pub capture_mode: TableCaptureMode,
}

/// Fixed identity of the independently managed PG outbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PgSourceScope {
    pub pipeline_id: String,
    pub source_node_id: String,
    pub peer_node_id: String,
    pub source_generation: u64,
}

impl PgSourceScope {
    pub(crate) fn validate(&self) -> SyncResult<()> {
        validate_scope_id_config(&self.pipeline_id, "PgSourceScope.pipeline_id")?;
        validate_node_id_config(&self.source_node_id, "PgSourceScope.source_node_id")?;
        validate_node_id_config(&self.peer_node_id, "PgSourceScope.peer_node_id")?;
        if self.source_node_id == self.peer_node_id || self.source_generation == 0 {
            return Err(config_error(
                "capture requires distinct nodes and an active generation",
            ));
        }
        Ok(())
    }
}

impl PgCaptureTable {
    pub fn with_capture_mode(mut self, capture_mode: TableCaptureMode) -> Self {
        self.capture_mode = capture_mode;
        self
    }

    pub(crate) fn validate(&self) -> SyncResult<()> {
        self.qualified_table()?;
        validate_label(&self.mapping_name)?;
        if self.columns.is_empty()
            || self.columns.len() > usize::from(MAX_MAPPED_COLUMNS)
            || self.external_threshold == 0
            || self.external_threshold > MAX_INLINE_ROW
            || !(1..=MAX_PK_COMPONENTS).contains(&self.primary_key.len())
        {
            return Err(config_error(
                "invalid PostgreSQL capture column count, primary key or external threshold",
            ));
        }
        let mut columns = BTreeSet::new();
        for column in &self.columns {
            quote_pg_identifier(&column.name)?;
            if !columns.insert(column.name.as_str()) {
                return Err(config_error("duplicate PostgreSQL capture column"));
            }
        }
        let mut keys = BTreeSet::new();
        for key in self.key_columns()? {
            if !keys.insert(key.name.as_str()) || key.wire_type as u8 > RowTypeTag::Decimal as u8 {
                return Err(config_error(
                    "duplicate or unsupported PostgreSQL capture primary key",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn qualified_table(&self) -> SyncResult<String> {
        quote_qualified_pg_table(&self.schema, &self.table)
    }

    pub(crate) fn key_columns(&self) -> SyncResult<Vec<&PgMappedColumn>> {
        self.primary_key
            .iter()
            .map(|name| {
                self.columns
                    .iter()
                    .find(|column| &column.name == name)
                    .ok_or_else(|| {
                        config_error("PostgreSQL primary key is missing from capture columns")
                    })
            })
            .collect()
    }
}

impl PgMappedColumn {
    /// Converts a built-in PostgreSQL value to its shared wire representation.
    /// NULL input stays NULL. Invalid values have a separate predicate so capture
    /// never mistakes an unrepresentable value for SQL NULL.
    pub(crate) fn canonical_bytes(&self, value: &str) -> String {
        let text = match self.wire_type {
            RowTypeTag::Bytes => return value.to_owned(),
            RowTypeTag::Bool => format!("CASE {value} WHEN true THEN '1' WHEN false THEN '0' END"),
            RowTypeTag::Timestamp => format!("trunc(extract(epoch FROM {value}))::text"),
            _ => format!("{value}::text"),
        };
        format!("convert_to(({text}), 'UTF8')")
    }

    pub(crate) fn invalid_value(&self, value: &str) -> Option<String> {
        let invalid = match self.wire_type {
            RowTypeTag::U64 => format!(
                "{value}::text !~ '^(0|[1-9][0-9]*)$' OR {value}::numeric > 18446744073709551615"
            ),
            RowTypeTag::Decimal => format!(
                "{value}::text !~ '^-?[0-9]+(\\.[0-9]+)?$' \
                 OR length(ltrim(translate({value}::text, '-.', ''), '0')) > {MYSQL_DECIMAL_PRECISION} \
                 OR scale({value}) > {MYSQL_DECIMAL_PRECISION}"
            ),
            RowTypeTag::Date => format!(
                "NOT isfinite({value}) OR {value} NOT BETWEEN DATE '{}-01-01' AND DATE '{}-12-31'",
                MYSQL_DATE_YEARS.start(),
                MYSQL_DATE_YEARS.end(),
            ),
            RowTypeTag::DateTime => format!(
                "NOT isfinite({value}) OR {value} NOT BETWEEN TIMESTAMP '{}-01-01 00:00:00' AND TIMESTAMP '{}-12-31 23:59:59' \
                 OR date_trunc('second', {value}) <> {value}",
                MYSQL_DATE_YEARS.start(),
                MYSQL_DATE_YEARS.end(),
            ),
            RowTypeTag::Timestamp => format!(
                "NOT isfinite({value}) OR extract(epoch FROM {value}) NOT BETWEEN {} AND {} \
                 OR date_trunc('second', {value}) <> {value}",
                MYSQL_TIMESTAMP_SECONDS.start(),
                MYSQL_TIMESTAMP_SECONDS.end(),
            ),
            RowTypeTag::F64 => format!("{value}::text IN ('NaN', 'Infinity', '-Infinity')"),
            _ => return None,
        };
        Some(format!("{value} IS NOT NULL AND ({invalid})"))
    }

    pub(crate) fn accepts_pg_type(
        &self,
        pg_type: &str,
        numeric_precision: Option<i32>,
        numeric_scale: Option<i32>,
    ) -> bool {
        let numeric = numeric_precision.zip(numeric_scale);
        match self.wire_type {
            RowTypeTag::I64 => matches!(pg_type, "int2" | "int4" | "int8"),
            RowTypeTag::U64 => {
                matches!(pg_type, "int2" | "int4" | "int8")
                    || (pg_type == "numeric"
                        && numeric.is_some_and(|(p, s)| (1..=20).contains(&p) && s == 0))
            }
            RowTypeTag::Text => matches!(pg_type, "text" | "varchar"),
            RowTypeTag::Bytes => pg_type == "bytea",
            RowTypeTag::Date => pg_type == "date",
            RowTypeTag::DateTime => pg_type == "timestamp",
            RowTypeTag::Timestamp => pg_type == "timestamptz",
            RowTypeTag::Decimal => {
                pg_type == "numeric"
                    && numeric.is_some_and(|(p, s)| {
                        (1..=MYSQL_DECIMAL_PRECISION).contains(&p) && (0..=p).contains(&s)
                    })
            }
            RowTypeTag::Bool => pg_type == "bool",
            RowTypeTag::F64 => matches!(pg_type, "float4" | "float8"),
        }
    }
}

pub(crate) fn byte_literal(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(hex, "{byte:02x}").expect("writing to a String cannot fail");
    }
    format!("decode('{hex}', 'hex')")
}

pub(crate) fn text_literal(value: &str) -> String {
    format!("convert_from({}, 'UTF8')", byte_literal(value.as_bytes()))
}

pub(crate) fn config_error(message: &str) -> SyncError {
    SyncError::ConfigurationError(message.to_owned())
}

fn validate_label(label: &str) -> SyncResult<()> {
    if label.trim().is_empty() || label.len() > 512 || label.contains('\0') {
        return Err(config_error("invalid PostgreSQL capture identity"));
    }
    Ok(())
}
