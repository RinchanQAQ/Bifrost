use super::models::{EventScope, OpType};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableSchema {
    pub schema_name: String,
    pub table_name: String,
    pub storage_engine: Option<String>,
    /// In table ordinal order.
    pub columns: Vec<ColumnSchema>,
    /// In key order.
    pub primary_key: Vec<String>,
    pub unique_constraints: Vec<UniqueConstraint>,
    pub foreign_keys: Vec<ForeignKeySchema>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnSchema {
    pub name: String,
    /// SQL type name as reported by the database (e.g. `bigint` or `numeric`).
    pub data_type: String,
    pub nullable: bool,
    pub unsigned: bool,
    pub max_length: Option<u64>,
    pub precision: Option<u32>,
    pub scale: Option<i32>,
    pub character_set: Option<String>,
    pub collation: Option<String>,
    pub default_expression: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UniqueConstraint {
    pub name: String,
    pub columns: Vec<String>,
    pub deferrable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignKeySchema {
    pub name: String,
    /// Paired by position with `referenced_columns`.
    pub columns: Vec<String>,
    pub referenced_schema: String,
    pub referenced_table: String,
    pub referenced_columns: Vec<String>,
    pub on_update: ReferentialAction,
    pub on_delete: ReferentialAction,
    pub deferrable: bool,
    pub initially_deferred: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferentialAction {
    NoAction,
    Restrict,
    Cascade,
    SetNull,
    SetDefault,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerTiming {
    Before,
    After,
    InsteadOf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerInfo {
    pub schema_name: String,
    pub name: String,
    pub table_schema: String,
    pub table_name: String,
    pub timing: TriggerTiming,
    pub events: Vec<OpType>,
    pub definition: String,
    pub definer: Option<String>,
    pub sql_mode: Option<String>,
    pub character_set_client: Option<String>,
    pub collation_connection: Option<String>,
    pub database_collation: Option<String>,
}

/// Registered trigger identity and creation metadata (SPEC §7.3).
/// Compare normalized definitions and session settings. Missing required source metadata
/// cannot establish ownership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerFingerprint {
    pub scope: EventScope,
    pub trigger: TriggerInfo,
}

/// Stable comparison value produced by a schema inspector for the same database table.
/// Its representation can include an algorithm version for durable storage.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SchemaFingerprint(pub String);
