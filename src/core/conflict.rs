use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use ring::{hkdf, hmac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::errors::{SyncError, SyncResult};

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

/// Proof constructed only after explicitly confirming against the target database that a key does
/// Guarded observation proving that zero rows exist for a key inside an active target fence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedAbsentObservation {
    pub target_generation: SourceGeneration,
    pub lease_epoch: u64,
    pub target_fence_token: String,
    pub observed_row_count: u64,
}

impl GuardedAbsentObservation {
    pub fn new(
        target_generation: SourceGeneration,
        lease_epoch: u64,
        target_fence_token: impl Into<String>,
        observed_row_count: u64,
    ) -> SyncResult<Self> {
        let target_fence_token = target_fence_token.into();
        if target_generation == 0
            || lease_epoch == 0
            || target_fence_token.trim().is_empty()
            || target_fence_token.len() > 256
        {
            return Err(SyncError::LeaseLost(
                "guarded absent observation requires active target generation, lease epoch, and fence token".into(),
            ));
        }
        if observed_row_count != 0 {
            return Err(SyncError::ConflictPending(format!(
                "target key is not absent (observed {observed_row_count} matching row(s))"
            )));
        }
        Ok(Self {
            target_generation,
            lease_epoch,
            target_fence_token,
            observed_row_count,
        })
    }
}

/// HMAC-authenticated proof constructed only after observing zero rows for a key under a fenced
/// target transaction (`RowVersion { generation: 0, version: 0 }`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmedAbsentProof {
    target_generation: SourceGeneration,
    lease_epoch: u64,
    target_fence_token: String,
    hmac_tag: [u8; 32],
}

impl ConfirmedAbsentProof {
    pub fn target_generation(&self) -> SourceGeneration {
        self.target_generation
    }

    pub fn lease_epoch(&self) -> u64 {
        self.lease_epoch
    }

    pub fn target_fence_token(&self) -> &str {
        &self.target_fence_token
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerImageEvidence {
    pub mapping_fingerprint: MappingFingerprint,
    pub image_digest: [u8; 32],
    pub row: Option<RowPayload>,
    pub absent_proof: Option<ConfirmedAbsentProof>,
}

impl PeerImageEvidence {
    pub fn tombstone_digest() -> [u8; 32] {
        Sha256::digest(b"bifrost/tombstone/v1").into()
    }

    pub fn absent_digest() -> [u8; 32] {
        Sha256::digest(b"bifrost/absent/v1").into()
    }

    /// Construct HMAC-authenticated confirmed-absent peer baseline evidence bound to a guarded
    /// target transaction's `target_generation`, `lease_epoch`, and lock/transaction fence token.
    pub fn confirmed_absent(
        proof_key: &AuditKey,
        target_node_id: &str,
        table: &str,
        key: &PkPayload,
        mapping_fingerprint: MappingFingerprint,
        observation: GuardedAbsentObservation,
    ) -> SyncResult<Self> {
        let validated = GuardedAbsentObservation::new(
            observation.target_generation,
            observation.lease_epoch,
            observation.target_fence_token,
            observation.observed_row_count,
        )?;
        let encoded_pk = key.encode()?;
        let gen_bytes = validated.target_generation.to_be_bytes();
        let epoch_bytes = validated.lease_epoch.to_be_bytes();
        let count_bytes = validated.observed_row_count.to_be_bytes();
        let hmac_tag = proof_key.sign(
            b"bifrost/absent-proof/v2",
            &[
                proof_key.pipeline().as_bytes(),
                target_node_id.as_bytes(),
                table.as_bytes(),
                encoded_pk.as_slice(),
                &mapping_fingerprint.0,
                &gen_bytes,
                &epoch_bytes,
                validated.target_fence_token.as_bytes(),
                &count_bytes,
            ],
        );
        Ok(Self {
            mapping_fingerprint,
            image_digest: Self::absent_digest(),
            row: None,
            absent_proof: Some(ConfirmedAbsentProof {
                target_generation: validated.target_generation,
                lease_epoch: validated.lease_epoch,
                target_fence_token: validated.target_fence_token,
                hmac_tag,
            }),
        })
    }

    pub fn verify_absent_proof(
        &self,
        proof_key: &AuditKey,
        target_node_id: &str,
        table: &str,
        key: &PkPayload,
        expected_target_generation: SourceGeneration,
        expected_lease_epoch: u64,
    ) -> SyncResult<()> {
        let Some(proof) = &self.absent_proof else {
            return Err(SyncError::ConflictPending(
                "absent peer baseline lacks target-verified absence proof".into(),
            ));
        };
        if expected_target_generation == 0
            || expected_lease_epoch == 0
            || proof.target_generation != expected_target_generation
            || proof.lease_epoch != expected_lease_epoch
        {
            return Err(SyncError::LeaseLost(format!(
                "confirmed peer absence proof belongs to stale target generation {} or epoch {} (expected gen={}, epoch={})",
                proof.target_generation,
                proof.lease_epoch,
                expected_target_generation,
                expected_lease_epoch
            )));
        }
        if proof.target_fence_token.trim().is_empty() || proof.target_fence_token.len() > 256 {
            return Err(SyncError::PayloadVerificationFailed(
                "confirmed peer absence proof lacks a valid guard fence token".into(),
            ));
        }
        let encoded_pk = key.encode()?;
        let gen_bytes = proof.target_generation.to_be_bytes();
        let epoch_bytes = proof.lease_epoch.to_be_bytes();
        let zero_count = 0_u64.to_be_bytes();
        let valid = proof_key.verify_signature(
            b"bifrost/absent-proof/v2",
            &[
                proof_key.pipeline().as_bytes(),
                target_node_id.as_bytes(),
                table.as_bytes(),
                encoded_pk.as_slice(),
                &self.mapping_fingerprint.0,
                &gen_bytes,
                &epoch_bytes,
                proof.target_fence_token.as_bytes(),
                &zero_count,
            ],
            &proof.hmac_tag,
        );
        if !valid {
            return Err(SyncError::PayloadVerificationFailed(
                "confirmed peer absence proof failed HMAC authentication".into(),
            ));
        }
        Ok(())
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

/// Installations provision a private, stable master secret separately from their audit database.
/// Each pipeline derives its own isolated HMAC subkey via HKDF-SHA256 so neither direction nor any
/// unrelated pipeline shares raw HMAC key material while retries remain deterministic.
#[derive(Clone)]
pub struct AuditKey {
    pipeline: String,
    key: hmac::Key,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuditKeyId([u8; 32]);

impl AuditKeyId {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

struct DerivedHmacLen;

impl hkdf::KeyType for DerivedHmacLen {
    fn len(&self) -> usize {
        32
    }
}

impl AuditKey {
    /// Derive a per-pipeline isolated HMAC-SHA256 key from the master secret.
    pub fn for_pipeline(secret: &[u8; 32], pipeline: impl Into<String>) -> SyncResult<Self> {
        let pipeline = pipeline.into();
        if pipeline.is_empty() {
            return Err(SyncError::ConfigurationError(
                "audit key derivation requires a non-empty pipeline id".into(),
            ));
        }
        let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, b"bifrost/audit-key-derivation/v1");
        let prk = salt.extract(secret);
        let pipeline_len = (pipeline.len() as u64).to_be_bytes();
        let info = [&pipeline_len[..], pipeline.as_bytes()];
        let okm = prk
            .expand(&info, DerivedHmacLen)
            .map_err(|_| SyncError::ConfigurationError("HKDF audit key expansion failed".into()))?;
        let mut derived = [0_u8; 32];
        okm.fill(&mut derived)
            .map_err(|_| SyncError::ConfigurationError("HKDF audit key fill failed".into()))?;
        Ok(Self {
            pipeline,
            key: hmac::Key::new(hmac::HMAC_SHA256, &derived),
        })
    }

    pub fn pipeline(&self) -> &str {
        &self.pipeline
    }

    pub fn redact(&self, table: &str, canonical_key: &[u8]) -> AuditKeyId {
        AuditKeyId(self.sign(
            b"bifrost/conflict-key/v1",
            &[self.pipeline.as_bytes(), table.as_bytes(), canonical_key],
        ))
    }

    pub fn resolution_id(&self, canonical_decision: &[u8]) -> [u8; 32] {
        self.sign(
            b"bifrost/conflict-resolution/v1",
            &[self.pipeline.as_bytes(), canonical_decision],
        )
    }

    fn build_hmac_message(domain: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(domain);
        for part in parts {
            msg.extend_from_slice(&(part.len() as u64).to_be_bytes());
            msg.extend_from_slice(part);
        }
        msg
    }

    fn sign(&self, domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
        let msg = Self::build_hmac_message(domain, parts);
        hmac::sign(&self.key, &msg)
            .as_ref()
            .try_into()
            .expect("SHA-256 tag is 32 bytes")
    }

    pub(crate) fn verify_signature(&self, domain: &[u8], parts: &[&[u8]], tag: &[u8; 32]) -> bool {
        let msg = Self::build_hmac_message(domain, parts);
        hmac::verify(&self.key, &msg, tag).is_ok()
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
        let orders_key = AuditKey::for_pipeline(&[1; 32], "orders").expect("orders audit key");
        let payments_key =
            AuditKey::for_pipeline(&[1; 32], "payments").expect("payments audit key");
        let other_secret_key =
            AuditKey::for_pipeline(&[2; 32], "orders").expect("other secret audit key");
        assert!(AuditKey::for_pipeline(&[1; 32], "").is_err());

        let pk = 123_u64.to_be_bytes();
        let id = orders_key.redact("receipts", &pk);
        assert_eq!(id, orders_key.redact("receipts", &pk));
        assert_ne!(id, other_secret_key.redact("receipts", &pk));
        assert_ne!(id, payments_key.redact("receipts", &pk));
        assert_ne!(id, orders_key.redact("refunds", &pk));
        assert_ne!(*id.as_bytes(), orders_key.resolution_id(&pk));
        assert_ne!(
            orders_key.resolution_id(&pk),
            payments_key.resolution_id(&pk)
        );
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
