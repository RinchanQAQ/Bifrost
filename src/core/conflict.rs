use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use ring::hmac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::metadata::MappingFingerprint;
use super::models::{OpType, PkPayload, SourceGeneration};
use super::row_payload::RowPayload;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictDetectType {
    #[default]
    UseChangedData,
    UsePkData,
    UseOldData,
    UseTimestamp,
    UseVersion,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolveType {
    #[default]
    NodePriority,
    NewerWins,
    Manual,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct NodePriority {
    pub preferred_node: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ConflictPolicy {
    pub detect_type: ConflictDetectType,
    pub resolve_type: ConflictResolveType,
    pub node_priority: NodePriority,
    pub max_clock_skew_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RowVersion {
    pub generation: SourceGeneration,
    pub version: u64,
}

/// Per-key evidence captured within the source business transaction. A move has two entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyVersionEvidence {
    pub key: PkPayload,
    pub baseline: BTreeMap<String, RowVersion>,
    /// The confirmed peer image or tombstone that was incorporated for this key.
    pub peer_image: Option<PeerImageEvidence>,
    /// Local node's new version. Its generation is `OutboxEvent::source_generation`.
    pub new_version: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerImageEvidence {
    pub mapping_fingerprint: MappingFingerprint,
    pub image_digest: [u8; 32],
    pub row: Option<RowPayload>,
}

impl PeerImageEvidence {
    pub fn tombstone_digest() -> [u8; 32] {
        Sha256::digest(b"bifrost/tombstone/v1").into()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventCausality {
    pub keys: Vec<KeyVersionEvidence>,
    /// Zero-based ordinals in the mapped row image, unique and strictly increasing.
    pub changed_columns: Vec<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictType {
    ConcurrentInsert,
    ConcurrentUpdate,
    DeleteModify,
    PrimaryKeyChange,
    ReconcileDifference,
    MissingEvidence,
}

impl ConflictType {
    /// Mandatory row-level cases after concurrency is established. The caller handles PK moves
    /// as one unit and performs the configured detector for the remaining update cases.
    pub fn for_concurrent_operations(
        first: OpType,
        second: OpType,
        same_result: bool,
    ) -> Option<Self> {
        match (first, second) {
            (OpType::Delete, OpType::Delete) => None,
            (OpType::Delete, _) | (_, OpType::Delete) => Some(Self::DeleteModify),
            (OpType::Insert, _) | (_, OpType::Insert) if !same_result => {
                Some(Self::ConcurrentInsert)
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictResolution {
    /// Align both nodes to the verified winning row or tombstone.
    NodeWins { node_id: String },
    /// Incorporate compatible changes, retaining a tombstone for concurrent deletes.
    Merge,
    /// Persist the unresolved decision and hold the affected keys.
    PendingManual,
}

/// Maximum observed absolute offset and common precision, after checking both node clocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockEvidence {
    pub observed_skew_ms: u64,
    pub common_fractional_digits: u8,
}

impl ConflictPolicy {
    /// Decide a single disputed row or column. The caller preserves all compatible changes.
    pub fn resolve(
        &self,
        candidates: [(&str, Option<DateTime<Utc>>); 2],
        clock: Option<ClockEvidence>,
    ) -> ConflictResolution {
        let [(first, first_time), (second, second_time)] = candidates;
        let preferred = self.node_priority.preferred_node.as_str();
        if first.is_empty()
            || second.is_empty()
            || first == second
            || (preferred != first && preferred != second)
        {
            return ConflictResolution::PendingManual;
        }
        let winner = match self.resolve_type {
            ConflictResolveType::Manual => return ConflictResolution::PendingManual,
            ConflictResolveType::NodePriority => preferred,
            ConflictResolveType::NewerWins => {
                let (Some(first_time), Some(second_time), Some(clock), Some(max_skew)) =
                    (first_time, second_time, clock, self.max_clock_skew_ms)
                else {
                    return ConflictResolution::PendingManual;
                };
                if clock.observed_skew_ms > max_skew || clock.common_fractional_digits > 9 {
                    return ConflictResolution::PendingManual;
                }
                let quantum = 10_i128.pow(u32::from(9 - clock.common_fractional_digits));
                let at_precision = |time: DateTime<Utc>| {
                    let nanos = i128::from(time.timestamp()) * 1_000_000_000
                        + i128::from(time.timestamp_subsec_nanos());
                    nanos.div_euclid(quantum)
                };
                match at_precision(first_time).cmp(&at_precision(second_time)) {
                    std::cmp::Ordering::Greater => first,
                    std::cmp::Ordering::Less => second,
                    std::cmp::Ordering::Equal => preferred,
                }
            }
        };
        ConflictResolution::NodeWins {
            node_id: winner.to_owned(),
        }
    }
}

/// Durable audit input. `resolution_id` is derived by the coordinator from normalized keys,
/// both candidates' versions and the versioned effective policy, independent of direction.
/// The coordinator supplies redacted key identifiers and stores candidate row data separately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictAuditRecord {
    pub resolution_id: [u8; 32],
    pub pipeline_id: String,
    pub table_name: String,
    pub keys: Vec<ConflictAuditKey>,
    pub policy_version: u64,
    pub policy: ConflictPolicy,
    pub conflict_type: ConflictType,
    pub resolution: ConflictResolution,
    pub state: ConflictAuditState,
    pub operator: Option<String>,
    pub recorded_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictAuditKey {
    pub redacted_key_id: AuditKeyId,
    pub candidates: BTreeMap<String, RowVersion>,
}

/// Installations provision a private, stable key separately from their audit database.
/// Both directions use the same key so retries retain deterministic audit identifiers.
pub struct AuditKey(hmac::Key);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditKeyId([u8; 32]);

impl AuditKeyId {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl AuditKey {
    /// Use the same independently provisioned secret for both directions and recovery retries.
    pub fn new(secret: &[u8; 32]) -> Self {
        Self(hmac::Key::new(hmac::HMAC_SHA256, secret))
    }

    pub fn redact(&self, pipeline: &str, table: &str, canonical_key: &[u8]) -> AuditKeyId {
        AuditKeyId(self.sign(
            b"bifrost/conflict-key/v1",
            &[pipeline.as_bytes(), table.as_bytes(), canonical_key],
        ))
    }

    pub fn resolution_id(&self, canonical_decision: &[u8]) -> [u8; 32] {
        self.sign(b"bifrost/conflict-resolution/v1", &[canonical_decision])
    }

    fn sign(&self, domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        let mut ctx = hmac::Context::with_key(&self.0);
        ctx.update(domain);
        for part in parts {
            ctx.update(&(part.len() as u64).to_be_bytes());
            ctx.update(part);
        }
        ctx.sign()
            .as_ref()
            .try_into()
            .expect("SHA-256 tag is 32 bytes")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConflictAuditState {
    Pending,
    Repairing { repaired_node: Option<String> },
    Converged,
    Superseded,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_pseudonyms_are_stable_and_scoped_to_secret_pipeline_and_table() {
        let key = AuditKey::new(&[1; 32]);
        let other_key = AuditKey::new(&[2; 32]);
        let pk = 123_u64.to_be_bytes();
        let id = key.redact("orders", "receipts", &pk);
        assert_eq!(id, key.redact("orders", "receipts", &pk));
        assert_ne!(id, other_key.redact("orders", "receipts", &pk));
        assert_ne!(id, key.redact("payments", "receipts", &pk));
        assert_ne!(id, key.redact("orders", "refunds", &pk));
        assert_ne!(*id.as_bytes(), key.resolution_id(&pk));
    }

    #[test]
    fn concurrent_delete_modify_is_a_conflict_even_with_no_overlapping_columns() {
        for op in [OpType::Insert, OpType::Update] {
            for (first, second) in [(OpType::Delete, op), (op, OpType::Delete)] {
                assert_eq!(
                    ConflictType::for_concurrent_operations(first, second, true),
                    Some(ConflictType::DeleteModify)
                );
            }
        }
        assert_eq!(
            ConflictType::for_concurrent_operations(OpType::Delete, OpType::Delete, true),
            None
        );
        assert_eq!(
            ConflictType::for_concurrent_operations(OpType::Insert, OpType::Insert, true),
            None
        );
        assert_eq!(
            ConflictType::for_concurrent_operations(OpType::Insert, OpType::Insert, false),
            Some(ConflictType::ConcurrentInsert)
        );
    }

    #[test]
    fn resolution_is_symmetric_and_requires_trusted_clock_evidence() {
        let preferred = ConflictResolution::NodeWins {
            node_id: "mysql".into(),
        };
        let mut policy = ConflictPolicy {
            detect_type: ConflictDetectType::UseChangedData,
            resolve_type: ConflictResolveType::NodePriority,
            node_priority: NodePriority {
                preferred_node: "mysql".into(),
            },
            max_clock_skew_ms: Some(10),
        };
        let mysql = ("mysql", DateTime::from_timestamp(10, 0));
        let pg = ("pg", DateTime::from_timestamp(10, 10));
        assert_eq!(policy.resolve([mysql, pg], None), preferred);
        assert_eq!(policy.resolve([pg, mysql], None), preferred);

        policy.resolve_type = ConflictResolveType::NewerWins;
        let clock = ClockEvidence {
            observed_skew_ms: 10,
            common_fractional_digits: 6,
        };
        assert_eq!(policy.resolve([pg, mysql], Some(clock)), preferred);
        assert_eq!(policy.resolve([mysql, pg], Some(clock)), preferred);
        let precise = ClockEvidence {
            common_fractional_digits: 9,
            ..clock
        };
        assert_eq!(
            policy.resolve([pg, mysql], Some(precise)),
            ConflictResolution::NodeWins {
                node_id: "pg".into()
            }
        );
        let skewed = ClockEvidence {
            observed_skew_ms: 11,
            ..clock
        };
        assert_eq!(
            policy.resolve([mysql, pg], Some(skewed)),
            ConflictResolution::PendingManual
        );
        assert_eq!(
            policy.resolve([mysql, ("pg", None)], Some(clock)),
            ConflictResolution::PendingManual
        );
        assert_eq!(
            policy.resolve([mysql, pg], None),
            ConflictResolution::PendingManual
        );
        policy.resolve_type = ConflictResolveType::Manual;
        assert_eq!(
            policy.resolve([mysql, pg], Some(clock)),
            ConflictResolution::PendingManual
        );
    }
}
