use super::errors::{SyncError, SyncResult};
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

/// Fingerprint of the shared mapped column layout, including column order and encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MappingFingerprint(pub [u8; 32]);

/// Generated key columns reported from actual schema metadata (AUTO_INCREMENT, identity or
/// a sequence-backed default). Empty indicates that the endpoint does not generate the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrimaryKeyGeneration {
    pub generated_columns: Vec<String>,
}

/// Effective MySQL packet ceilings from the capture/reader and target writer connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MysqlPacketLimits {
    pub source_max_allowed_packet: u64,
    pub target_max_allowed_packet: u64,
}

/// Calculated preflight upper bounds, with transport overhead included for packets. The
/// capture bounds reflect the selected inline or external-digest encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MysqlPayloadBudget {
    pub encoded_row_bytes: u64,
    pub trigger_intermediate_bytes: u64,
    pub outbox_packet_bytes: u64,
    pub external_read_packet_bytes: Option<u64>,
    pub target_write_packet_bytes: u64,
}

/// Preflight-verified MySQL packet ceiling across both read and write connections, plus server
/// global settings. Capture triggers and external readers require this object to bound payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedMysqlPacketBudget {
    limits: MysqlPacketLimits,
    shared_max_allowed_packet: u64,
    budget: MysqlPayloadBudget,
}

impl VerifiedMysqlPacketBudget {
    /// Internal preflight constructor: callable only after querying live read and write MySQL
    /// sessions and verifying payload and transport headroom.
    pub(crate) fn from_preflight(
        limits: MysqlPacketLimits,
        budget: MysqlPayloadBudget,
    ) -> SyncResult<Self> {
        let shared_max_allowed_packet = limits
            .source_max_allowed_packet
            .min(limits.target_max_allowed_packet);
        if shared_max_allowed_packet == 0 {
            return Err(SyncError::PayloadLimitExceeded(
                "MySQL paired max_allowed_packet must be greater than zero".into(),
            ));
        }
        Ok(Self {
            limits,
            shared_max_allowed_packet,
            budget,
        })
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(
        limits: MysqlPacketLimits,
        budget: MysqlPayloadBudget,
    ) -> SyncResult<Self> {
        Self::from_preflight(limits, budget)
    }

    pub const fn limits(&self) -> MysqlPacketLimits {
        self.limits
    }

    pub const fn shared_max_allowed_packet(&self) -> u64 {
        self.shared_max_allowed_packet
    }

    pub const fn budget(&self) -> MysqlPayloadBudget {
        self.budget
    }
}
