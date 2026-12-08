use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use indexmap::IndexMap;
use rust_decimal::Decimal;

pub use super::conflict::{
    ConflictAuditRecord, ConflictDetectType, ConflictPolicy, ConflictResolution,
    ConflictResolveType, ConflictType, EventCausality, NodePriority, RowVersion,
};
use super::errors::{PkCodecError, SyncError, SyncResult};
pub use super::row_payload::RowPayload;
use super::row_payload::RowPayloadLimits;

pub const PK_PAYLOAD_VERSION: u8 = 1;
pub const MAX_PK_COMPONENTS: usize = 16;
pub const MAX_PK_CONTENT_BYTES: usize = 3072;
/// SPEC §6.1 envelope: header, component headers and encoded key bytes.
pub const MAX_PK_PAYLOAD_BYTES: usize = 2 + MAX_PK_COMPONENTS * 5 + MAX_PK_CONTENT_BYTES;

/// Distinguishes outbox incarnations when an event ID may be reused.
pub type SourceGeneration = u64;

/// Scoped to a single source node. The target dedup key also includes pipeline and node IDs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EventIdentity {
    pub source_generation: SourceGeneration,
    pub event_id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboxEvent {
    pub event_id: u64,
    pub source_generation: SourceGeneration,
    /// Immutable origin of a captured change. Legacy one-way outboxes omit it.
    pub origin_node_id: Option<String>,
    pub table_name: String,
    pub op_type: OpType,
    pub old_pk: Option<PkPayload>,
    pub new_pk: Option<PkPayload>,
    pub old_row_payload: Option<RowPayload>,
    pub new_row_payload: Option<RowPayload>,
    pub causality: Option<EventCausality>,
    pub created_at: DateTime<Utc>,
}

impl OutboxEvent {
    pub fn identity(&self) -> EventIdentity {
        EventIdentity {
            source_generation: self.source_generation,
            event_id: self.event_id,
        }
    }

    /// Checks the event shape and returns the source keys in old-to-new order.
    pub fn affected_keys(&self) -> SyncResult<impl Iterator<Item = &PkPayload>> {
        let old = self.old_pk.as_ref();
        let new = self.new_pk.as_ref();
        if !matches!(
            (self.op_type, old, new),
            (OpType::Insert, None, Some(_))
                | (OpType::Update, Some(_), Some(_))
                | (OpType::Delete, Some(_), None)
        ) {
            return Err(SyncError::DataConversionError(format!(
                "event {} has invalid old/new primary keys for {:?}",
                self.event_id, self.op_type
            )));
        }
        Ok(old.into_iter().chain(new.filter(|key| Some(*key) != old)))
    }

    fn validate_images(&self) -> SyncResult<()> {
        match (&self.op_type, &self.old_row_payload, &self.new_row_payload) {
            (OpType::Insert, None, Some(_)) | (OpType::Delete, Some(_), None) => Ok(()),
            (OpType::Update, Some(old), Some(new)) => {
                if old.mapping_fingerprint() != new.mapping_fingerprint()
                    || old.columns().len() != new.columns().len()
                    || old
                        .columns()
                        .iter()
                        .zip(new.columns())
                        .any(|(old, new)| old.type_tag != new.type_tag)
                {
                    return Err(SyncError::SchemaMismatch(
                        "old and new row images use different column layouts".into(),
                    ));
                }
                Ok(())
            }
            _ => Err(SyncError::DataConversionError(format!(
                "event {} has invalid old/new row images for {:?}",
                self.event_id, self.op_type
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpType {
    Insert,
    Update,
    Delete,
}

#[derive(Debug, Clone, PartialEq)]
pub enum SyncValue {
    Null,
    Bool(bool),
    I64(i64),
    U64(u64),
    F64(f64),
    Decimal(Decimal),
    String(String),
    Bytes(Vec<u8>),
    NaiveDate(NaiveDate),
    NaiveDateTime(NaiveDateTime),
    DateTime(DateTime<Utc>),
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PkTypeTag {
    I64 = 0x01,
    U64 = 0x02,
    Utf8String = 0x03,
    Bytes = 0x04,
    Date = 0x05,
    DateTime = 0x06,
    Timestamp = 0x07,
    Decimal = 0x08,
}

impl TryFrom<u8> for PkTypeTag {
    type Error = PkCodecError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::I64),
            0x02 => Ok(Self::U64),
            0x03 => Ok(Self::Utf8String),
            0x04 => Ok(Self::Bytes),
            0x05 => Ok(Self::Date),
            0x06 => Ok(Self::DateTime),
            0x07 => Ok(Self::Timestamp),
            0x08 => Ok(Self::Decimal),
            other => Err(PkCodecError::UnknownTypeTag(other)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PkComponent {
    I64(i64),
    U64(u64),
    Utf8String(String),
    Bytes(Vec<u8>),
    /// Fixed-width source text, including zero dates.
    Date(String),
    /// Fixed-width source text, including zero datetimes.
    DateTime(String),
    /// UTC Unix seconds. Zero represents the source's zero timestamp.
    Timestamp(u64),
    /// Fixed-point ASCII. Preserves scale and precision beyond `rust_decimal::Decimal`.
    Decimal(String),
}

impl PkComponent {
    fn wire_bytes(&self) -> (PkTypeTag, Cow<'_, [u8]>) {
        match self {
            Self::I64(value) => (PkTypeTag::I64, value.to_string().into_bytes().into()),
            Self::U64(value) => (PkTypeTag::U64, value.to_string().into_bytes().into()),
            Self::Utf8String(value) => (PkTypeTag::Utf8String, value.as_bytes().into()),
            Self::Bytes(value) => (PkTypeTag::Bytes, value.as_slice().into()),
            Self::Date(value) => (PkTypeTag::Date, value.as_bytes().into()),
            Self::DateTime(value) => (PkTypeTag::DateTime, value.as_bytes().into()),
            Self::Timestamp(value) => (PkTypeTag::Timestamp, value.to_string().into_bytes().into()),
            Self::Decimal(value) => (PkTypeTag::Decimal, value.as_bytes().into()),
        }
    }

    fn from_wire(tag: PkTypeTag, raw: &[u8]) -> Result<Self, PkCodecError> {
        if tag == PkTypeTag::Bytes {
            return Ok(Self::Bytes(raw.to_vec()));
        }
        let text = std::str::from_utf8(raw)?;
        validate_text_component(tag, raw)?;
        Ok(match tag {
            PkTypeTag::I64 => Self::I64(parse_canonical_integer(text, tag)?),
            PkTypeTag::U64 => Self::U64(parse_canonical_integer(text, tag)?),
            PkTypeTag::Timestamp => Self::Timestamp(parse_canonical_integer(text, tag)?),
            PkTypeTag::Utf8String => Self::Utf8String(text.to_owned()),
            PkTypeTag::Date => Self::Date(text.to_owned()),
            PkTypeTag::DateTime => Self::DateTime(text.to_owned()),
            PkTypeTag::Decimal => Self::Decimal(text.to_owned()),
            PkTypeTag::Bytes => unreachable!("handled before decoding text"),
        })
    }
}

fn parse_canonical_integer<T: std::str::FromStr + ToString>(
    text: &str,
    tag: PkTypeTag,
) -> Result<T, PkCodecError> {
    let value: T = text.parse().map_err(|_| PkCodecError::InvalidValue(tag))?;
    if value.to_string() != text {
        return Err(PkCodecError::InvalidValue(tag));
    }
    Ok(value)
}

fn validate_text_component(tag: PkTypeTag, raw: &[u8]) -> Result<(), PkCodecError> {
    let valid = match tag {
        PkTypeTag::Date => valid_date(raw),
        PkTypeTag::DateTime => match raw {
            [date @ .., b' ', h1, h2, b':', m1, m2, b':', s1, s2] => {
                valid_date(date)
                    && digit_pair_at_most([*h1, *h2], *b"23")
                    && digit_pair_at_most([*m1, *m2], *b"59")
                    && digit_pair_at_most([*s1, *s2], *b"59")
            }
            _ => false,
        },
        PkTypeTag::Decimal => {
            let unsigned = raw.strip_prefix(b"-").unwrap_or(raw);
            let mut parts = unsigned.splitn(2, |&byte| byte == b'.');
            parts.next().is_some_and(is_ascii_digits) && parts.next().is_none_or(is_ascii_digits)
        }
        _ => true,
    };
    if !valid {
        return Err(PkCodecError::InvalidValue(tag));
    }
    Ok(())
}

fn valid_date(raw: &[u8]) -> bool {
    // Source SQL modes may permit zero date fields and dates outside the Gregorian calendar.
    match raw {
        [year @ .., b'-', m1, m2, b'-', d1, d2] => {
            year.len() == 4
                && is_ascii_digits(year)
                && digit_pair_at_most([*m1, *m2], *b"12")
                && digit_pair_at_most([*d1, *d2], *b"31")
        }
        _ => false,
    }
}

fn digit_pair_at_most(pair: [u8; 2], max: [u8; 2]) -> bool {
    pair <= max && is_ascii_digits(&pair)
}

fn is_ascii_digits(raw: &[u8]) -> bool {
    !raw.is_empty() && raw.iter().all(u8::is_ascii_digit)
}

/// `[version: u8][count: u8]([tag: u8][length: u32 BE][body])*`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PkPayload {
    pub version: u8,
    pub components: Vec<PkComponent>,
}

impl PkPayload {
    pub fn new(components: Vec<PkComponent>) -> Self {
        Self {
            version: PK_PAYLOAD_VERSION,
            components,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, PkCodecError> {
        Self::validate_header(self.version, self.components.len())?;
        let mut out = vec![self.version, self.components.len() as u8];
        let mut content_size = 0usize;
        for component in &self.components {
            let (tag, bytes) = component.wire_bytes();
            content_size = content_size.saturating_add(bytes.len());
            Self::validate_content_size(content_size)?;
            validate_text_component(tag, &bytes)?;
            out.push(tag as u8);
            out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
            out.extend_from_slice(&bytes);
        }
        Ok(out)
    }

    pub fn decode(buf: &[u8]) -> Result<Self, PkCodecError> {
        Self::validate_size(buf.len())?;
        let [version, count, rest @ ..] = buf else {
            return Err(PkCodecError::Truncated("header"));
        };
        let count = usize::from(*count);
        Self::validate_header(*version, count)?;
        let mut components = Vec::with_capacity(count);
        let mut remaining = rest;
        let mut content_size = 0usize;
        for _ in 0..count {
            let [tag, a, b, c, d, rest @ ..] = remaining else {
                return Err(PkCodecError::Truncated("component header"));
            };
            let tag = PkTypeTag::try_from(*tag)?;
            let len = u32::from_be_bytes([*a, *b, *c, *d]) as usize;
            content_size = content_size.saturating_add(len);
            Self::validate_content_size(content_size)?;
            let Some((raw, rest)) = rest.split_at_checked(len) else {
                return Err(PkCodecError::Truncated("component body"));
            };
            components.push(PkComponent::from_wire(tag, raw)?);
            remaining = rest;
        }
        if !remaining.is_empty() {
            return Err(PkCodecError::TrailingBytes(remaining.len()));
        }
        Ok(Self::new(components))
    }

    fn validate_header(version: u8, count: usize) -> Result<(), PkCodecError> {
        if version != PK_PAYLOAD_VERSION {
            return Err(PkCodecError::UnsupportedVersion(version));
        }
        if !(1..=MAX_PK_COMPONENTS).contains(&count) {
            return Err(PkCodecError::InvalidComponentCount(count));
        }
        Ok(())
    }

    fn validate_size(size: usize) -> Result<(), PkCodecError> {
        if size > MAX_PK_PAYLOAD_BYTES {
            return Err(PkCodecError::PayloadTooLarge(size));
        }
        Ok(())
    }

    fn validate_content_size(size: usize) -> Result<(), PkCodecError> {
        if size > MAX_PK_CONTENT_BYTES {
            return Err(PkCodecError::ContentTooLarge(size));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ChangeRow {
    pub table_name: String,
    /// Insert and Update describe an upsert of the currently resolved state.
    pub op_type: OpType,
    pub pk_values: Vec<SyncValue>,
    pub values: IndexMap<String, SyncValue>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct EventChangeMapping {
    /// Source table and key before target column or table mapping.
    pub source_key: AffectedKey,
    pub change: ChangeRow,
    /// All events that contributed to this resolved row, within the batch's source generation.
    pub source_event_ids: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AffectedKey {
    pub table_name: String,
    pub pk: PkPayload,
}

impl EventChangeMapping {
    /// True when at least one contributing event was inserted into the dedup ledger in this transaction.
    pub fn has_new_event(&self, newly_applied: &HashSet<u64>) -> bool {
        self.source_event_ids
            .iter()
            .any(|id| newly_applied.contains(id))
    }
}

/// An atomic application unit for one pipeline, node and source generation.
#[derive(Debug, Clone, PartialEq)]
pub struct ApplyBatch {
    scope: EventScope,
    events: Vec<OutboxEvent>,
    changes: Vec<EventChangeMapping>,
}

impl ApplyBatch {
    /// Require exactly one mapped change per affected source key, with the full set of event IDs.
    /// Resolve absent source rows to explicit DELETEs before constructing the batch.
    pub fn new(
        scope: EventScope,
        events: Vec<OutboxEvent>,
        changes: Vec<EventChangeMapping>,
    ) -> SyncResult<Self> {
        if events.is_empty() || changes.is_empty() {
            return Err(SyncError::DataConversionError(
                "an apply batch requires events and resolved changes".into(),
            ));
        }
        validate_event_ids(events.iter().map(|event| event.event_id))?;
        let mut expected = HashMap::<_, HashSet<u64>>::new();
        for event in &events {
            if event.source_generation != scope.source_generation {
                return Err(SyncError::DataConversionError(format!(
                    "batch event {} belongs to a different source generation",
                    event.event_id
                )));
            }
            for pk in event.affected_keys()? {
                pk.encode()?;
                expected
                    .entry((event.table_name.as_str(), pk))
                    .or_default()
                    .insert(event.event_id);
            }
        }
        for mapping in &changes {
            let key = (
                mapping.source_key.table_name.as_str(),
                &mapping.source_key.pk,
            );
            let Some(event_ids) = expected.remove(&key) else {
                return Err(SyncError::DataConversionError(format!(
                    "unexpected or repeated source key in change for {}",
                    key.0
                )));
            };
            let actual_ids = validate_event_ids(mapping.source_event_ids.iter().copied())?;
            if actual_ids != event_ids {
                return Err(SyncError::DataConversionError(format!(
                    "change for {} must reference exactly the events touching its source key",
                    key.0
                )));
            }
            if mapping.change.pk_values.len() != key.1.components.len()
                || mapping.change.pk_values.contains(&SyncValue::Null)
            {
                return Err(SyncError::DataConversionError(format!(
                    "change for {} has an invalid mapped primary key",
                    mapping.change.table_name
                )));
            }
        }
        if !expected.is_empty() {
            return Err(SyncError::DataConversionError(
                "batch does not resolve every affected source key".into(),
            ));
        }
        Ok(Self {
            scope,
            events,
            changes,
        })
    }

    pub fn source_generation(&self) -> SourceGeneration {
        self.scope.source_generation
    }

    pub fn scope(&self) -> &EventScope {
        &self.scope
    }

    /// Check identity before writing any dedup records. The target also locks and verifies the
    /// actual persisted epoch in its transaction.
    pub fn validate_context(&self, context: &ApplyContext) -> SyncResult<()> {
        self.validate_fence(context)?;
        if self.events.iter().any(|event| {
            event.origin_node_id.is_some()
                || event.old_row_payload.is_some()
                || event.new_row_payload.is_some()
                || event.causality.is_some()
        }) {
            return Err(SyncError::LoopGuardViolation(
                "bidirectional events require a guarded apply context".into(),
            ));
        }
        Ok(())
    }

    fn validate_fence(&self, context: &ApplyContext) -> SyncResult<()> {
        if self.scope != context.scope || context.lease_epoch.0 == 0 {
            return Err(SyncError::ConfigurationError(
                "apply context must match the batch scope and contain an active lease epoch".into(),
            ));
        }
        Ok(())
    }

    pub fn events(&self) -> &[OutboxEvent] {
        &self.events
    }

    pub fn changes(&self) -> &[EventChangeMapping] {
        &self.changes
    }
}

/// Counters for a successfully committed batch. All included events may then be ACKed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ApplyStats {
    pub applied_events: u64,
    pub deduplicated_events: u64,
    pub upserted_rows: u64,
    pub deleted_rows: u64,
}

/// Target-issued fencing token, monotonically increasing per pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeaseEpoch(pub u64);

/// Shared prefix of every dedup, acknowledgement and cleanup identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EventScope {
    pub pipeline_id: String,
    pub source_node_id: String,
    pub source_generation: SourceGeneration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyContext {
    pub scope: EventScope,
    pub lease_epoch: LeaseEpoch,
}

/// Direction and fence for transaction-local capture suppression. The connector must also
/// authenticate the sync writer and confirm suppression on its target transaction.
#[derive(Clone)]
pub struct BidirectionalApplyContext {
    apply: ApplyContext,
    target_node_id: String,
    target_generation: Option<SourceGeneration>,
    absent_proof_key: Option<crate::core::conflict::AuditKey>,
}

impl BidirectionalApplyContext {
    pub fn new(apply: ApplyContext, target_node_id: String) -> SyncResult<Self> {
        if apply.scope.source_node_id.trim().is_empty()
            || target_node_id.trim().is_empty()
            || apply.scope.source_node_id == target_node_id
            || apply.lease_epoch.0 == 0
        {
            return Err(SyncError::ConfigurationError(
                "bidirectional apply requires two distinct nodes and an active lease epoch".into(),
            ));
        }
        Ok(Self {
            apply,
            target_node_id,
            target_generation: None,
            absent_proof_key: None,
        })
    }

    /// Configures target-side authority (`target_generation` + per-pipeline HMAC key) required to
    /// issue and verify [`crate::core::conflict::ConfirmedAbsentProof`] tokens.
    pub fn with_target_authority(
        mut self,
        target_generation: SourceGeneration,
        proof_key: crate::core::conflict::AuditKey,
    ) -> SyncResult<Self> {
        if target_generation == 0 || proof_key.pipeline() != self.apply.scope.pipeline_id {
            return Err(SyncError::ConfigurationError(
                "bidirectional target authority requires active generation and matching pipeline key"
                    .into(),
            ));
        }
        self.target_generation = Some(target_generation);
        self.absent_proof_key = Some(proof_key);
        Ok(self)
    }

    pub fn target_generation(&self) -> Option<SourceGeneration> {
        self.target_generation
    }

    pub fn absent_proof_key(&self) -> Option<&crate::core::conflict::AuditKey> {
        self.absent_proof_key.as_ref()
    }

    pub fn apply_context(&self) -> &ApplyContext {
        &self.apply
    }

    pub fn target_node_id(&self) -> &str {
        &self.target_node_id
    }

    /// For regular apply and bootstrap, a captured copy must keep this origin even if
    /// trigger suppression fails. Conflict repair verifies its persisted candidate instead.
    pub fn origin_node_id(&self) -> &str {
        &self.apply.scope.source_node_id
    }

    /// Validates an event outside any target transaction. A confirmed-absent peer baseline can
    /// only be proven inside the guarded target transaction that locked and observed the key, so
    /// such events always fail closed here.
    pub fn validate_event(&self, event: &OutboxEvent) -> SyncResult<()> {
        self.validate_event_inner(event, None)
    }

    /// Full validation inside (or for the committed receipt of) one guarded target transaction.
    /// The authority is mandatory and carries the live fence and transaction identity.
    pub(crate) fn validate_event_in_guarded_txn(
        &self,
        event: &OutboxEvent,
        authority: &GuardedAbsentAuthority<'_>,
    ) -> SyncResult<()> {
        self.validate_event_inner(event, Some(authority))
    }

    /// Validates a redelivered event whose committed write the guarded target transaction found in
    /// its applied-event ledger under the locked fence. Origin, generation, and images are still
    /// checked; causal baselines were verified by the transaction that wrote the event.
    pub(crate) fn validate_previously_applied_event(&self, event: &OutboxEvent) -> SyncResult<()> {
        self.validate_origin_and_generation(event)?;
        event.validate_images()
    }

    fn validate_origin_and_generation(&self, event: &OutboxEvent) -> SyncResult<()> {
        match event.origin_node_id.as_deref() {
            Some(origin) if origin == self.target_node_id => Err(SyncError::LoopGuardViolation(
                format!("event {} originated at the target", event.event_id),
            )),
            Some(origin) if origin == self.origin_node_id() => {
                if event.source_generation != self.apply.scope.source_generation {
                    return Err(SyncError::LeaseLost(
                        "event belongs to a stale source generation".into(),
                    ));
                }
                Ok(())
            }
            _ => Err(SyncError::InvalidEventOrigin(format!(
                "event {} lacks the expected source origin",
                event.event_id
            ))),
        }
    }

    fn validate_event_inner(
        &self,
        event: &OutboxEvent,
        absent: Option<&GuardedAbsentAuthority<'_>>,
    ) -> SyncResult<()> {
        match event.origin_node_id.as_deref() {
            Some(origin) if origin == self.target_node_id => {
                return Err(SyncError::LoopGuardViolation(format!(
                    "event {} originated at the target",
                    event.event_id
                )));
            }
            Some(origin) if origin == self.origin_node_id() => {}
            _ => {
                return Err(SyncError::InvalidEventOrigin(format!(
                    "event {} lacks the expected source origin",
                    event.event_id
                )));
            }
        }
        if event.source_generation != self.apply.scope.source_generation {
            return Err(SyncError::LeaseLost(
                "event belongs to a stale source generation".into(),
            ));
        }
        event.validate_images()?;
        let Some(causality) = event.causality.as_ref() else {
            return Err(SyncError::ConflictPending(
                "event lacks causal evidence".into(),
            ));
        };
        let keys: HashSet<_> = event.affected_keys()?.collect();
        let evidence_keys: HashSet<_> = causality
            .keys
            .iter()
            .map(|evidence| &evidence.key)
            .collect();
        if evidence_keys != keys || causality.keys.len() != keys.len() {
            return Err(SyncError::ConflictPending(
                "event causal evidence must cover each affected key exactly once".into(),
            ));
        }
        let image = event
            .new_row_payload
            .as_ref()
            .or(event.old_row_payload.as_ref())
            .expect("event row payload shape was checked");
        let column_count = image.columns().len();
        if column_count == 0
            || causality
                .changed_columns
                .iter()
                .any(|&column| usize::from(column) >= column_count)
            || causality
                .changed_columns
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err(SyncError::ConflictPending(
                "event has invalid column evidence".into(),
            ));
        }
        for evidence in &causality.keys {
            if evidence.baseline.len() != 2 {
                return Err(SyncError::ConflictPending(
                    "event lacks comparable per-key baseline versions".into(),
                ));
            }
            let Some(source_version) = evidence.baseline.get(self.origin_node_id()) else {
                return Err(SyncError::ConflictPending(
                    "event lacks the source baseline version".into(),
                ));
            };
            if source_version.generation != event.source_generation
                || source_version.version >= evidence.new_version
            {
                return Err(SyncError::ConflictPending(
                    "event lacks comparable per-key baseline versions".into(),
                ));
            }
            let Some(peer_version) = evidence.baseline.get(self.target_node_id()) else {
                return Err(SyncError::ConflictPending(
                    "event lacks the peer baseline version".into(),
                ));
            };
            let Some(peer) = evidence.peer_image.as_ref() else {
                return Err(SyncError::ConflictPending(
                    "event lacks peer image evidence".into(),
                ));
            };
            if peer.mapping_fingerprint != image.mapping_fingerprint() {
                return Err(SyncError::SchemaMismatch(
                    "peer baseline uses a different mapping fingerprint".into(),
                ));
            }
            match &peer.row {
                Some(row) => {
                    if peer_version.generation == 0 {
                        return Err(SyncError::ConflictPending(
                            "present peer row cannot carry an absent peer baseline generation"
                                .into(),
                        ));
                    }
                    if peer.absent_proof.is_some() {
                        return Err(SyncError::PayloadVerificationFailed(
                            "present peer row cannot carry an absent proof".into(),
                        ));
                    }
                    if row.mapping_fingerprint() != peer.mapping_fingerprint {
                        return Err(SyncError::SchemaMismatch(
                            "peer row does not match the peer baseline mapping".into(),
                        ));
                    }
                    if row.digest(RowPayloadLimits::UNBOUNDED)? != peer.image_digest {
                        return Err(SyncError::PayloadVerificationFailed(
                            "peer row digest does not match confirmed peer evidence".into(),
                        ));
                    }
                }
                None => {
                    if peer_version.generation == 0 {
                        if peer_version.version != 0 {
                            return Err(SyncError::ConflictPending(
                                "absent peer baseline must carry version 0".into(),
                            ));
                        }
                        if peer.image_digest
                            == crate::core::conflict::PeerImageEvidence::tombstone_digest()
                        {
                            return Err(SyncError::ConflictPending(
                                "unverified tombstone digest without peer generation cannot prove peer absence"
                                    .into(),
                            ));
                        }
                        if peer.image_digest
                            != crate::core::conflict::PeerImageEvidence::absent_digest()
                        {
                            return Err(SyncError::PayloadVerificationFailed(
                                "absent peer baseline must carry the absent digest".into(),
                            ));
                        }
                        let Some(authority) = absent else {
                            return Err(SyncError::ConflictPending(
                                "absent peer baseline can only be verified inside the guarded target transaction that observed it"
                                    .into(),
                            ));
                        };
                        self.verify_absent_in_txn(event, &evidence.key, peer, authority)?;
                    } else {
                        if peer.absent_proof.is_some() {
                            return Err(SyncError::PayloadVerificationFailed(
                                "replicated peer tombstone cannot carry an unseeded absent proof"
                                    .into(),
                            ));
                        }
                        if peer.image_digest
                            != crate::core::conflict::PeerImageEvidence::tombstone_digest()
                        {
                            return Err(SyncError::PayloadVerificationFailed(
                                "missing peer row must carry the tombstone digest".into(),
                            ));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn verify_absent_in_txn(
        &self,
        event: &OutboxEvent,
        key: &PkPayload,
        peer: &crate::core::conflict::PeerImageEvidence,
        authority: &GuardedAbsentAuthority<'_>,
    ) -> SyncResult<()> {
        let (Some(proof_key), Some(expected_target_gen)) =
            (self.absent_proof_key.as_ref(), self.target_generation)
        else {
            return Err(SyncError::ConflictPending(
                "absent peer baseline cannot be verified without target generation and HMAC proof key"
                    .into(),
            ));
        };
        if authority.fence.generation != expected_target_gen
            || authority.fence.lease_epoch != self.apply.lease_epoch.0
        {
            return Err(SyncError::LeaseLost(format!(
                "guarded target fence {:?} diverges from apply context ({expected_target_gen}, {})",
                authority.fence, self.apply.lease_epoch.0
            )));
        }
        peer.verify_absent_proof(
            proof_key,
            &crate::core::conflict::AbsentProofExpectation {
                target_node_id: self.target_node_id(),
                event_id: event.event_id,
                source_table: &event.table_name,
                target_table: authority.target_table,
                key,
                mapping_fingerprint: authority.mapping_fingerprint,
                fence: authority.fence,
                txn: authority.txn,
            },
        )
    }

    /// Records a freshly verified absent proof as the `(0, 0)` peer baseline of `key`. Only the
    /// guarded target transaction calls this, on its private copy of the event.
    pub(crate) fn attach_absent_peer(
        &self,
        event: &mut OutboxEvent,
        key: &PkPayload,
        proof: crate::core::conflict::PeerImageEvidence,
    ) -> SyncResult<()> {
        let evidence = event
            .causality
            .as_mut()
            .and_then(|causality| causality.keys.iter_mut().find(|entry| &entry.key == key))
            .ok_or_else(|| {
                SyncError::ConflictPending(
                    "absent peer key is not present in event causal evidence".into(),
                )
            })?;
        if evidence.baseline.contains_key(self.target_node_id()) || evidence.peer_image.is_some() {
            return Err(SyncError::ConflictPending(
                "cannot overwrite an existing peer baseline with an absent proof".into(),
            ));
        }
        evidence.baseline.insert(
            self.target_node_id().to_owned(),
            RowVersion {
                generation: 0,
                version: 0,
            },
        );
        evidence.peer_image = Some(proof);
        Ok(())
    }
}

/// Mandatory target binding for verifying confirmed-absent baselines: the mapped target table and
/// fingerprint, plus the locked fence and identity of the guarded transaction.
#[derive(Debug, Clone, Copy)]
pub(crate) struct GuardedAbsentAuthority<'a> {
    pub(crate) target_table: &'a str,
    pub(crate) mapping_fingerprint: crate::core::metadata::MappingFingerprint,
    pub(crate) fence: crate::core::conflict::TargetFence,
    pub(crate) txn: &'a crate::core::conflict::GuardedTxnIdentity,
}

/// One event verified and written inside a guarded target transaction.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct GuardedVerifiedEvent {
    pub(crate) event: OutboxEvent,
    pub(crate) target_table: String,
    pub(crate) mapping_fingerprint: crate::core::metadata::MappingFingerprint,
    /// Set only by a guarded target transaction that found this exact event's committed write in
    /// its own applied-event ledger under the locked fence (a redelivery after a lost ACK). Such an
    /// event is not re-observed: its absence proof belonged to the transaction that wrote it.
    pub(crate) previously_applied: bool,
}

/// Proof that a guarded target transaction committed. Produced only by the connector after its
/// `COMMIT` succeeded, it lists the exact events verified and written in that transaction.
#[derive(Debug, Clone)]
pub struct GuardedCommitReceipt {
    txn: crate::core::conflict::GuardedTxnIdentity,
    fence: crate::core::conflict::TargetFence,
    events: Vec<GuardedVerifiedEvent>,
}

impl GuardedCommitReceipt {
    pub(crate) fn new(
        txn: crate::core::conflict::GuardedTxnIdentity,
        fence: crate::core::conflict::TargetFence,
        events: Vec<GuardedVerifiedEvent>,
    ) -> Self {
        Self { txn, fence, events }
    }

    pub fn fence(&self) -> crate::core::conflict::TargetFence {
        self.fence
    }

    pub fn txn(&self) -> &crate::core::conflict::GuardedTxnIdentity {
        &self.txn
    }

    pub fn event_ids(&self) -> Vec<u64> {
        self.events
            .iter()
            .map(|entry| entry.event.event_id)
            .collect()
    }

    /// The verified copy of each event, including absent baselines attached inside the txn.
    pub fn events(&self) -> impl Iterator<Item = &OutboxEvent> {
        self.events.iter().map(|entry| &entry.event)
    }
}

/// Keeps per-event images and causal evidence beside the existing exact key-to-event mapping.
/// Even keys with a resolved no-op must stay in that mapping until convergence and audit.
#[derive(Debug, Clone, PartialEq)]
pub struct BidirectionalApplyBatch {
    pub batch: ApplyBatch,
    pub policy_version: u64,
    /// Effective shared policies, indexed by the direction's source table name.
    pub policies: BTreeMap<String, ConflictPolicy>,
}

impl BidirectionalApplyBatch {
    pub fn validate_context(&self, context: &BidirectionalApplyContext) -> SyncResult<()> {
        self.validate_with(context, |event| context.validate_event(event))
    }

    /// Validates a batch whose events were all verified and written inside the committed guarded
    /// transaction described by `receipt`, in the same order.
    pub fn validate_guarded_commit(
        &self,
        context: &BidirectionalApplyContext,
        receipt: &GuardedCommitReceipt,
    ) -> SyncResult<()> {
        if self.batch.events().len() != receipt.events.len() {
            return Err(SyncError::ConflictPending(
                "guarded commit receipt does not cover exactly the batch events".into(),
            ));
        }
        let mut verified = receipt.events.iter();
        self.validate_with(context, |event| {
            let entry = verified.next().expect("lengths checked");
            if &entry.event != event {
                return Err(SyncError::PayloadVerificationFailed(format!(
                    "event {} was not verified and written in the committed guarded transaction",
                    event.event_id
                )));
            }
            if entry.previously_applied {
                return context.validate_previously_applied_event(event);
            }
            context.validate_event_in_guarded_txn(
                event,
                &GuardedAbsentAuthority {
                    target_table: &entry.target_table,
                    mapping_fingerprint: entry.mapping_fingerprint,
                    fence: receipt.fence,
                    txn: &receipt.txn,
                },
            )
        })
    }

    fn validate_with(
        &self,
        context: &BidirectionalApplyContext,
        mut validate_event: impl FnMut(&OutboxEvent) -> SyncResult<()>,
    ) -> SyncResult<()> {
        self.batch.validate_fence(context.apply_context())?;
        for event in self.batch.events() {
            validate_event(event)?;
            let preferred = self
                .policies
                .get(&event.table_name)
                .map(|policy| policy.node_priority.preferred_node.as_str());
            if preferred != Some(context.origin_node_id())
                && preferred != Some(context.target_node_id())
            {
                return Err(SyncError::ConfigurationError(
                    "bidirectional batch requires a valid shared conflict policy for each event table".into(),
                ));
            }
        }
        Ok(())
    }
}

/// The exact events ACKable after a confirmed target commit, including duplicates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedEvents {
    context: ApplyContext,
    event_ids: Vec<u64>,
    stats: ApplyStats,
    /// Identity of the committed guarded target transaction. Required to ACK any bidirectional
    /// event; only [`Self::from_guarded_commit`] sets it.
    guarded: Option<crate::core::conflict::GuardedTxnIdentity>,
}

impl CommittedEvents {
    /// Construct only after confirmed target commit. Check the batch context before beginning it.
    pub fn from_committed_batch(
        context: &ApplyContext,
        batch: &ApplyBatch,
        stats: ApplyStats,
    ) -> SyncResult<Self> {
        batch.validate_context(context)?;
        Ok(Self::for_batch(context, batch, stats))
    }

    /// Construct after a guarded target transaction committed. Events whose peer baseline was
    /// proven absent are accepted only with the receipt of the transaction that proved it.
    pub fn from_guarded_commit(
        context: &BidirectionalApplyContext,
        batch: &BidirectionalApplyBatch,
        receipt: &GuardedCommitReceipt,
        stats: ApplyStats,
    ) -> SyncResult<Self> {
        batch.validate_guarded_commit(context, receipt)?;
        let mut committed = Self::for_batch(context.apply_context(), &batch.batch, stats);
        committed.guarded = Some(receipt.txn.clone());
        Ok(committed)
    }

    /// Crate-private constructor used only by a target applier after committing an InnoDB/PG
    /// fenced transaction and verifying that every listed event has `ack_ready = 1`.
    pub(crate) fn from_verified_ack_ready(
        context: ApplyContext,
        event_ids: Vec<u64>,
        stats: ApplyStats,
        guarded: Option<crate::core::conflict::GuardedTxnIdentity>,
    ) -> SyncResult<Self> {
        if context.scope.pipeline_id.trim().is_empty()
            || context.scope.source_node_id.trim().is_empty()
            || context.scope.source_generation == 0
            || context.lease_epoch.0 == 0
        {
            return Err(SyncError::LeaseLost(
                "ack-ready committed events require an active scoped apply context".into(),
            ));
        }
        validate_event_ids(event_ids.iter().copied())?;
        Ok(Self {
            context,
            event_ids,
            stats,
            guarded,
        })
    }

    fn for_batch(context: &ApplyContext, batch: &ApplyBatch, stats: ApplyStats) -> Self {
        Self {
            context: context.clone(),
            event_ids: batch.events().iter().map(|event| event.event_id).collect(),
            stats,
            guarded: None,
        }
    }

    /// Whether these events were written by a committed guarded target transaction. Every
    /// bidirectional event ACK requires it.
    pub fn is_guarded(&self) -> bool {
        self.guarded.is_some()
    }

    pub fn context(&self) -> &ApplyContext {
        &self.context
    }
    pub fn event_ids(&self) -> &[u64] {
        &self.event_ids
    }
    pub fn stats(&self) -> ApplyStats {
        self.stats
    }
}

const MAX_SCOPE_IDENTIFIER_BYTES: usize = 128;

fn is_valid_scope_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.trim() == value
        && value.len() <= MAX_SCOPE_IDENTIFIER_BYTES
        && !value.contains('\0')
}

/// Crate-private proof extracted from a committed target cleanup transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CommittedTargetCleanupProof {
    pub(crate) target_node_id: String,
    pub(crate) target_endpoint_fingerprint: [u8; 32],
    pub(crate) target_lease_epoch: u64,
    pub(crate) target_fence_seq: u64,
    pub(crate) deleted_rows: u64,
}

/// Opaque binding to a verified live target endpoint for cleanup verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetCleanupBinding {
    target_node_id: String,
    endpoint_fingerprint: [u8; 32],
}

impl TargetCleanupBinding {
    pub(crate) fn new(target_node_id: String, endpoint_fingerprint: [u8; 32]) -> SyncResult<Self> {
        if !is_valid_scope_identifier(&target_node_id) || endpoint_fingerprint == [0u8; 32] {
            return Err(SyncError::LeaseLost(
                "target cleanup binding requires valid target_node_id and non-zero endpoint_fingerprint"
                    .into(),
            ));
        }
        Ok(Self {
            target_node_id,
            endpoint_fingerprint,
        })
    }

    pub fn target_node_id(&self) -> &str {
        &self.target_node_id
    }

    pub(crate) fn endpoint_fingerprint(&self) -> [u8; 32] {
        self.endpoint_fingerprint
    }

    pub(crate) fn matches_cleaned(&self, cleaned: &CleanedEvents) -> bool {
        self.target_node_id == cleaned.target_node_id()
            && self.endpoint_fingerprint == cleaned.target_endpoint_fingerprint()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MySqlCleanupEndpoints {
    pub(crate) source: TargetCleanupBinding,
    pub(crate) target: TargetCleanupBinding,
    pub(crate) bidirectional: bool,
}

/// Exact cleanup candidates with existing source ACK records under the active lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AckedEvents {
    context: ApplyContext,
    retention_days: u32,
    event_ids: Vec<u64>,
    mysql_cleanup_endpoints: Option<MySqlCleanupEndpoints>,
}

impl AckedEvents {
    pub(crate) fn new(
        context: ApplyContext,
        retention_days: u32,
        event_ids: Vec<u64>,
    ) -> SyncResult<Self> {
        if !is_valid_scope_identifier(&context.scope.pipeline_id)
            || !is_valid_scope_identifier(&context.scope.source_node_id)
            || context.scope.source_generation == 0
            || context.lease_epoch.0 == 0
        {
            return Err(SyncError::LeaseLost(
                "acked events require valid scope identifiers, active source_generation (> 0), and lease_epoch (> 0)"
                    .into(),
            ));
        }
        validate_event_ids(event_ids.iter().copied())?;
        Ok(Self {
            context,
            retention_days,
            event_ids,
            mysql_cleanup_endpoints: None,
        })
    }

    pub(crate) fn bind_mysql_cleanup(
        mut self,
        source: TargetCleanupBinding,
        target: TargetCleanupBinding,
        bidirectional: bool,
    ) -> SyncResult<Self> {
        if source.target_node_id() != self.context.scope.source_node_id
            || source.target_node_id() == target.target_node_id()
        {
            return Err(SyncError::LeaseLost(
                "invalid MySQL cleanup direction".into(),
            ));
        }
        self.mysql_cleanup_endpoints = Some(MySqlCleanupEndpoints {
            source,
            target,
            bidirectional,
        });
        Ok(self)
    }

    pub(crate) fn mysql_cleanup_endpoints(&self) -> SyncResult<&MySqlCleanupEndpoints> {
        self.mysql_cleanup_endpoints.as_ref().ok_or_else(|| {
            SyncError::LeaseLost(
                "MySQL ACK candidates lack live source and configured target bindings".into(),
            )
        })
    }

    pub fn context(&self) -> &ApplyContext {
        &self.context
    }
    pub fn retention_days(&self) -> u32 {
        self.retention_days
    }
    pub fn event_ids(&self) -> &[u64] {
        &self.event_ids
    }
}

/// Receipt for the same exact ACK candidate set after confirmed target cleanup commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CleanedEvents {
    acked: AckedEvents,
    proof: CommittedTargetCleanupProof,
}

impl CleanedEvents {
    pub(crate) fn from_committed_target_cleanup(
        acked: &AckedEvents,
        proof: CommittedTargetCleanupProof,
    ) -> SyncResult<Self> {
        let scope = &acked.context().scope;
        if !is_valid_scope_identifier(&scope.pipeline_id)
            || !is_valid_scope_identifier(&scope.source_node_id)
            || !is_valid_scope_identifier(&proof.target_node_id)
            || proof.target_node_id == scope.source_node_id
            || scope.source_generation == 0
            || acked.context().lease_epoch.0 == 0
            || proof.target_lease_epoch != acked.context().lease_epoch.0
            || proof.target_fence_seq == 0
            || proof.target_endpoint_fingerprint == [0u8; 32]
        {
            return Err(SyncError::LeaseLost(
                "target cleanup receipt requires valid distinct scope/target identifiers, active lease epoch, non-zero target fence_seq, and non-zero target endpoint fingerprint"
                    .into(),
            ));
        }
        validate_event_ids(acked.event_ids().iter().copied())?;
        Ok(Self {
            acked: acked.clone(),
            proof,
        })
    }

    pub fn acked(&self) -> &AckedEvents {
        &self.acked
    }

    pub fn target_node_id(&self) -> &str {
        &self.proof.target_node_id
    }

    pub fn target_fence_seq(&self) -> u64 {
        self.proof.target_fence_seq
    }

    pub fn deleted_rows(&self) -> u64 {
        self.proof.deleted_rows
    }

    pub(crate) fn target_lease_epoch(&self) -> u64 {
        self.proof.target_lease_epoch
    }

    pub(crate) fn target_endpoint_fingerprint(&self) -> [u8; 32] {
        self.proof.target_endpoint_fingerprint
    }
}

fn validate_event_ids(ids: impl Iterator<Item = u64>) -> SyncResult<HashSet<u64>> {
    let mut seen = HashSet::new();
    for id in ids {
        if id == 0 || !seen.insert(id) {
            return Err(SyncError::DataConversionError(format!(
                "invalid or duplicate event ID {id}"
            )));
        }
    }
    Ok(seen)
}

/// Source-side ID state used for generation and startup monotonicity checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboxWatermark {
    pub source_generation: SourceGeneration,
    pub max_event_id: Option<u64>,
    /// `None` if the outbox ID space is exhausted.
    pub next_event_id: Option<u64>,
}

/// Durable target state. Ledger cleanup never decreases this value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetWatermark {
    pub scope: EventScope,
    /// Zero for an active generation with no applied events.
    pub event_id_high_watermark: u64,
}

/// A keyset page from the bound snapshot. `next_cursor` is the last returned PK when
/// another read is needed. `None` means the table has been exhausted.
#[derive(Debug, Clone, PartialEq)]
pub struct SnapshotPage {
    pub rows: Vec<ChangeRow>,
    pub next_cursor: Option<PkPayload>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionedSnapshotRow {
    pub key: PkPayload,
    /// An absent image represents a tombstone when the version evidence proves deletion.
    pub image: Option<RowPayload>,
    pub versions: BTreeMap<String, RowVersion>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionedSnapshotPage {
    pub rows: Vec<VersionedSnapshotRow>,
    pub next_after: Option<PkPayload>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BootstrapChange {
    pub row: ChangeRow,
    pub authoritative_versions: BTreeMap<String, RowVersion>,
    pub expected_target_versions: BTreeMap<String, RowVersion>,
}

/// Derived synchronization shape for a logical table across the V1 two-node topology (SPEC §2.3, §2.4).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TableSyncShape {
    Bidirectional,
    OneWay {
        source_node_id: String,
        target_node_id: String,
    },
    Disabled,
}

impl TableSyncShape {
    pub fn is_bidirectional(&self) -> bool {
        matches!(self, Self::Bidirectional)
    }

    pub fn is_one_way(&self) -> bool {
        matches!(self, Self::OneWay { .. })
    }

    pub fn is_enabled(&self) -> bool {
        !matches!(self, Self::Disabled)
    }
}

/// Source-side capture mode required for a routed table (SPEC §7.1, §7.2, §8.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TableCaptureMode {
    OneWay,
    Bidirectional,
}

/// Persisted table-level lifecycle phase in `sync_bootstrap_state` (SPEC §9.1, §9.7, §20 N-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TableRegistrationPhase {
    PendingAdd,
    Preflight,
    InstallCapture,
    SnapshotLoading,
    SnapshotComplete,
    CatchingUp,
    Verifying,
    Ready,
    Running,
    Draining,
    Removed,
    Failed,
}

impl TableRegistrationPhase {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PendingAdd => "PENDING_ADD",
            Self::Preflight => "PREFLIGHT",
            Self::InstallCapture => "INSTALL_CAPTURE",
            Self::SnapshotLoading => "SNAPSHOT_LOADING",
            Self::SnapshotComplete => "SNAPSHOT_COMPLETE",
            Self::CatchingUp => "CATCHING_UP",
            Self::Verifying => "VERIFYING",
            Self::Ready => "READY",
            Self::Running => "RUNNING",
            Self::Draining => "DRAINING",
            Self::Removed => "REMOVED",
            Self::Failed => "FAILED",
        }
    }

    /// Whether outbox events for a table in this phase may be polled and applied (SPEC §3.3, §9.7).
    pub const fn is_consumable(self) -> bool {
        matches!(
            self,
            Self::SnapshotComplete
                | Self::CatchingUp
                | Self::Verifying
                | Self::Ready
                | Self::Running
                | Self::Draining
        )
    }

    /// Whether this phase represents a table added to the link that is still pre-snapshot-complete.
    pub const fn is_deferred_add(self) -> bool {
        matches!(
            self,
            Self::PendingAdd | Self::Preflight | Self::InstallCapture | Self::SnapshotLoading
        )
    }
}

impl std::fmt::Display for TableRegistrationPhase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl TryFrom<&str> for TableRegistrationPhase {
    type Error = SyncError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        match value {
            "PENDING_ADD" => Ok(Self::PendingAdd),
            "PREFLIGHT" => Ok(Self::Preflight),
            "INSTALL_CAPTURE" => Ok(Self::InstallCapture),
            "SNAPSHOT_LOADING" => Ok(Self::SnapshotLoading),
            "SNAPSHOT_COMPLETE" => Ok(Self::SnapshotComplete),
            "CATCHING_UP" => Ok(Self::CatchingUp),
            "VERIFYING" => Ok(Self::Verifying),
            "READY" => Ok(Self::Ready),
            "RUNNING" => Ok(Self::Running),
            "DRAINING" => Ok(Self::Draining),
            "REMOVED" => Ok(Self::Removed),
            "FAILED" => Ok(Self::Failed),
            other => Err(SyncError::ConfigurationError(format!(
                "unknown table registration phase: {other:?}"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn single_component_frame(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut frame = vec![1, 1, tag, 0, 0, 0, u8::try_from(body.len()).unwrap()];
        frame.extend_from_slice(body);
        frame
    }

    #[test]
    fn pk_codec_matches_v1_wire_format_for_all_tags() {
        let cases: [(PkComponent, u8, &[u8]); 8] = [
            (PkComponent::I64(i64::MIN), 0x01, b"-9223372036854775808"),
            (PkComponent::U64(u64::MAX), 0x02, b"18446744073709551615"),
            (
                PkComponent::Utf8String("k|\0🚀".into()),
                0x03,
                "k|\0🚀".as_bytes(),
            ),
            (PkComponent::Bytes(vec![0xff, 0, 0xfe]), 0x04, b"\xff\0\xfe"),
            (PkComponent::Date("2024-02-29".into()), 0x05, b"2024-02-29"),
            (
                PkComponent::DateTime("2026-12-03 09:00:00".into()),
                0x06,
                b"2026-12-03 09:00:00",
            ),
            (PkComponent::Timestamp(1796288400), 0x07, b"1796288400"),
            (
                PkComponent::Decimal("999999999999999999999999.999999".into()),
                0x08,
                b"999999999999999999999999.999999",
            ),
        ];
        let mut composite = Vec::new();
        let mut composite_frame = vec![1, 8];
        for (component, tag, raw) in cases {
            let expected = single_component_frame(tag, raw);
            let single = PkPayload::new(vec![component.clone()]);
            assert_eq!(single.encode().unwrap(), expected);
            assert_eq!(PkPayload::decode(&expected).unwrap(), single);
            composite_frame.extend_from_slice(&expected[2..]);
            composite.push(component);
        }
        let composite = PkPayload::new(composite);
        assert_eq!(composite.encode().unwrap(), composite_frame);
        assert_eq!(PkPayload::decode(&composite_frame).unwrap(), composite);
    }

    #[test]
    fn pk_codec_preserves_zero_temporals_empty_values_and_decimal_scale() {
        for (tag, body) in [
            (0x03, ""),
            (0x04, ""),
            (0x05, "0000-00-00"),
            (0x05, "2001-00-31"),
            (0x06, "0000-00-00 00:00:00"),
            (0x07, "0"),
            (0x08, "-12345678901234567890.123450"),
            (0x08, "0.000000"),
        ] {
            let expected = single_component_frame(tag, body.as_bytes());
            assert_eq!(
                PkPayload::decode(&expected).unwrap().encode().unwrap(),
                expected
            );
        }
    }

    #[test]
    fn pk_codec_enforces_header_and_frame_bounds_in_both_directions() {
        let mut payload = PkPayload::new(vec![PkComponent::Bytes(vec![])]);
        payload.version = 2;
        assert!(matches!(
            payload.encode(),
            Err(PkCodecError::UnsupportedVersion(2))
        ));
        assert!(matches!(
            PkPayload::decode(&[2, 1]),
            Err(PkCodecError::UnsupportedVersion(2))
        ));

        for count in [0, MAX_PK_COMPONENTS + 1] {
            let payload = PkPayload::new(vec![PkComponent::Bytes(vec![]); count]);
            assert!(
                matches!(payload.encode(), Err(PkCodecError::InvalidComponentCount(n)) if n == count)
            );
            assert!(
                matches!(PkPayload::decode(&[1, count as u8]), Err(PkCodecError::InvalidComponentCount(n)) if n == count)
            );
        }

        let mut payload = PkPayload::new(vec![PkComponent::Bytes(vec![0; 192]); MAX_PK_COMPONENTS]);
        let bytes = payload.encode().unwrap();
        assert_eq!(bytes.len(), MAX_PK_PAYLOAD_BYTES);
        assert_eq!(PkPayload::decode(&bytes).unwrap(), payload);
        payload.components[0] = PkComponent::Bytes(vec![0; 193]);
        assert!(matches!(
            payload.encode(),
            Err(PkCodecError::ContentTooLarge(_))
        ));
        assert!(matches!(
            PkPayload::decode(&vec![0; MAX_PK_PAYLOAD_BYTES + 1]),
            Err(PkCodecError::PayloadTooLarge(_))
        ));
    }

    #[test]
    fn pk_codec_rejects_excess_contents_within_the_frame_limit() {
        let half = 1536u32;
        let mut frame = vec![1, 2, 4];
        frame.extend_from_slice(&half.to_be_bytes());
        frame.extend_from_slice(&vec![0; half as usize]);
        frame.push(4);
        frame.extend_from_slice(&(half + 1).to_be_bytes());
        frame.extend_from_slice(&vec![0; half as usize + 1]);
        assert!(frame.len() < MAX_PK_PAYLOAD_BYTES);
        assert!(matches!(
            PkPayload::decode(&frame),
            Err(PkCodecError::ContentTooLarge(3073))
        ));

        let component = PkComponent::Bytes(vec![0; MAX_PK_CONTENT_BYTES + 1]);
        assert!(matches!(
            PkPayload::new(vec![component]).encode(),
            Err(PkCodecError::ContentTooLarge(3073))
        ));
    }

    #[test]
    fn pk_codec_rejects_malformed_frames_and_values() {
        let expected = single_component_frame(0x04, &[1, 2]);
        for end in 0..expected.len() {
            assert!(matches!(
                PkPayload::decode(&expected[..end]),
                Err(PkCodecError::Truncated(_))
            ));
        }
        assert!(matches!(
            PkPayload::decode(&[1, 1, 4, 255, 255, 255, 255]),
            Err(PkCodecError::ContentTooLarge(_))
        ));
        assert!(matches!(
            PkPayload::decode(&[1, 1, 9, 0, 0, 0, 0]),
            Err(PkCodecError::UnknownTypeTag(9))
        ));
        assert!(matches!(
            PkPayload::decode(&[1, 1, 4, 0, 0, 0, 0, 255]),
            Err(PkCodecError::TrailingBytes(1))
        ));
        assert!(matches!(
            PkPayload::decode(&single_component_frame(3, &[255])),
            Err(PkCodecError::InvalidUtf8(_))
        ));

        for (tag, value) in [
            (1, "+1"),
            (1, "9223372036854775808"),
            (2, "-1"),
            (5, "2024-13-29"),
            (6, "2026-12-03 24:00:00"),
            (7, "1.5"),
            (8, "1e3"),
            (8, "1."),
        ] {
            assert!(matches!(
                PkPayload::decode(&single_component_frame(tag, value.as_bytes())),
                Err(PkCodecError::InvalidValue(_))
            ));
        }
        assert!(matches!(
            PkPayload::new(vec![PkComponent::Decimal("NaN".into())]).encode(),
            Err(PkCodecError::InvalidValue(PkTypeTag::Decimal))
        ));
    }

    fn outbox_event(source_generation: SourceGeneration, event_id: u64) -> OutboxEvent {
        OutboxEvent {
            event_id,
            source_generation,
            origin_node_id: None,
            old_row_payload: None,
            new_row_payload: None,
            causality: None,
            table_name: "items".into(),
            op_type: OpType::Update,
            old_pk: Some(PkPayload::new(vec![PkComponent::U64(7)])),
            new_pk: Some(PkPayload::new(vec![PkComponent::U64(8)])),
            created_at: DateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn bidirectional_batch_rejects_recirculation_and_incomplete_evidence() {
        use crate::core::conflict::KeyVersionEvidence;
        use crate::core::metadata::MappingFingerprint;
        use crate::core::row_payload::{RowColumn, RowColumnValue, RowTypeTag};

        let apply = ApplyContext {
            scope: EventScope {
                pipeline_id: "sync".into(),
                source_node_id: "pg".into(),
                source_generation: 7,
            },
            lease_epoch: LeaseEpoch(1),
        };
        let proof_secret = [0x5a_u8; 32];
        let proof_key =
            crate::core::conflict::AuditKey::for_pipeline(&proof_secret, "sync").unwrap();
        let context = BidirectionalApplyContext::new(apply.clone(), "mysql".into())
            .unwrap()
            .with_target_authority(4, proof_key.clone())
            .unwrap();
        let mut event = outbox_event(7, 1);
        let old_image = RowPayload::new(
            MappingFingerprint([0; 32]),
            vec![RowColumn {
                type_tag: RowTypeTag::U64,
                value: RowColumnValue::Inline(vec![7]),
            }],
        );
        let mut new_image = old_image.clone();
        new_image.columns_mut()[0].value = RowColumnValue::Inline(vec![8]);
        event.old_row_payload = Some(old_image);
        event.new_row_payload = Some(new_image);
        event.causality = Some(EventCausality {
            keys: event
                .affected_keys()
                .unwrap()
                .map(|key| KeyVersionEvidence {
                    key: key.clone(),
                    baseline: BTreeMap::from([
                        (
                            "pg".into(),
                            RowVersion {
                                generation: 7,
                                version: 1,
                            },
                        ),
                        (
                            "mysql".into(),
                            RowVersion {
                                generation: 9,
                                version: 0,
                            },
                        ),
                    ]),
                    peer_image: Some(crate::core::conflict::PeerImageEvidence {
                        mapping_fingerprint: MappingFingerprint([0; 32]),
                        image_digest: crate::core::conflict::PeerImageEvidence::tombstone_digest(),
                        row: None,
                        absent_proof: None,
                    }),
                    new_version: 2,
                })
                .collect(),
            changed_columns: vec![0],
        });
        for origin in [None, Some("unconfigured"), Some("")] {
            event.origin_node_id = origin.map(str::to_owned);
            assert!(matches!(
                context.validate_event(&event),
                Err(SyncError::InvalidEventOrigin(_))
            ));
        }
        event.origin_node_id = Some("mysql".into());
        assert!(matches!(
            context.validate_event(&event),
            Err(SyncError::LoopGuardViolation(_))
        ));
        event.origin_node_id = Some("pg".into());
        context.validate_event(&event).unwrap();
        let mut stale = event.clone();
        stale.source_generation = 6;
        assert!(matches!(
            context.validate_event(&stale),
            Err(SyncError::LeaseLost(_))
        ));
        let mut missing_image = event.clone();
        missing_image.old_row_payload = None;
        assert!(matches!(
            context.validate_event(&missing_image),
            Err(SyncError::DataConversionError(_))
        ));
        let mut missing_key = event.clone();
        missing_key.causality.as_mut().unwrap().keys.pop();
        assert!(matches!(
            context.validate_event(&missing_key),
            Err(SyncError::ConflictPending(_))
        ));

        // Unknown peer state (`peer_image: None`) and unverified (0,0) tombstone MUST fail closed.
        let mut unknown_peer = event.clone();
        let entry = &mut unknown_peer.causality.as_mut().unwrap().keys[0];
        let unknown_key = entry.key.clone();
        entry.baseline.remove("mysql");
        entry.peer_image = None;
        assert!(matches!(
            context.validate_event(&unknown_peer),
            Err(SyncError::ConflictPending(_))
        ));

        let mut fabricated_tombstone = unknown_peer.clone();
        let fabricated_entry = &mut fabricated_tombstone.causality.as_mut().unwrap().keys[0];
        fabricated_entry.baseline.insert(
            "mysql".into(),
            RowVersion {
                generation: 0,
                version: 0,
            },
        );
        fabricated_entry.peer_image = Some(crate::core::conflict::PeerImageEvidence {
            mapping_fingerprint: MappingFingerprint([0; 32]),
            image_digest: crate::core::conflict::PeerImageEvidence::tombstone_digest(),
            row: None,
            absent_proof: None,
        });
        assert!(matches!(
            context.validate_event(&fabricated_tombstone),
            Err(SyncError::ConflictPending(_))
        ));

        let mut unverified_absent_digest = fabricated_tombstone.clone();
        unverified_absent_digest.causality.as_mut().unwrap().keys[0]
            .peer_image
            .as_mut()
            .unwrap()
            .image_digest = crate::core::conflict::PeerImageEvidence::absent_digest();
        assert!(matches!(
            context.validate_event(&unverified_absent_digest),
            Err(SyncError::ConflictPending(_))
        ));

        // Absent proofs are bound to the event, source table, derived target table, key, mapping,
        // live fence, and the identity of the guarded transaction that observed them.
        use crate::core::conflict::{
            AbsentProofExpectation, GuardedTxnIdentity, PeerImageEvidence, TargetFence,
        };
        let txn = GuardedTxnIdentity::new(41, [0x11; 32]);
        let other_txn = GuardedTxnIdentity::new(41, [0x22; 32]);
        let fence = TargetFence {
            generation: 4,
            lease_epoch: apply.lease_epoch.0,
            fence_seq: 11,
        };
        let sign = |key: &crate::core::conflict::AuditKey,
                    event: &OutboxEvent,
                    target_table: &str,
                    fence: TargetFence,
                    txn: &GuardedTxnIdentity,
                    count: u64| {
            PeerImageEvidence::confirmed_absent(
                key,
                &AbsentProofExpectation {
                    target_node_id: "mysql",
                    event_id: event.event_id,
                    source_table: &event.table_name,
                    target_table,
                    key: &unknown_key,
                    mapping_fingerprint: MappingFingerprint([0; 32]),
                    fence,
                    txn,
                },
                count,
            )
        };
        let authority = |target_table, fence, txn| GuardedAbsentAuthority {
            target_table,
            mapping_fingerprint: MappingFingerprint([0; 32]),
            fence,
            txn,
        };
        assert!(matches!(
            sign(&proof_key, &unknown_peer, "tgt.items", fence, &txn, 1),
            Err(SyncError::ConflictPending(_))
        ));
        assert!(matches!(
            sign(
                &proof_key,
                &unknown_peer,
                "tgt.items",
                TargetFence {
                    fence_seq: 0,
                    ..fence
                },
                &txn,
                0
            ),
            Err(SyncError::LeaseLost(_))
        ));
        let mut proven = unknown_peer.clone();
        context
            .attach_absent_peer(
                &mut proven,
                &unknown_key,
                sign(&proof_key, &unknown_peer, "tgt.items", fence, &txn, 0).unwrap(),
            )
            .unwrap();
        assert!(matches!(
            context.attach_absent_peer(
                &mut proven.clone(),
                &unknown_key,
                sign(&proof_key, &unknown_peer, "tgt.items", fence, &txn, 0).unwrap(),
            ),
            Err(SyncError::ConflictPending(_))
        ));
        // Without the guarded transaction's authority there is no expectation: fail closed.
        assert!(matches!(
            context.validate_event(&proven),
            Err(SyncError::ConflictPending(_))
        ));
        context
            .validate_event_in_guarded_txn(&proven, &authority("tgt.items", fence, &txn))
            .unwrap();
        // Another transaction (same session, different nonce) cannot reuse the proof.
        assert!(matches!(
            context
                .validate_event_in_guarded_txn(&proven, &authority("tgt.items", fence, &other_txn)),
            Err(SyncError::PayloadVerificationFailed(_))
        ));
        // A proof observed on another target table cannot prove this event's target.
        assert!(matches!(
            context.validate_event_in_guarded_txn(&proven, &authority("tgt.other", fence, &txn)),
            Err(SyncError::PayloadVerificationFailed(_))
        ));
        let mut other_table_proof = unknown_peer.clone();
        context
            .attach_absent_peer(
                &mut other_table_proof,
                &unknown_key,
                sign(&proof_key, &unknown_peer, "tgt.other", fence, &txn, 0).unwrap(),
            )
            .unwrap();
        assert!(matches!(
            context.validate_event_in_guarded_txn(
                &other_table_proof,
                &authority("tgt.items", fence, &txn)
            ),
            Err(SyncError::PayloadVerificationFailed(_))
        ));
        // A proof for the same target under another source table fails its HMAC.
        let mut other_source = proven.clone();
        other_source.table_name = "other_items".into();
        assert!(matches!(
            context
                .validate_event_in_guarded_txn(&other_source, &authority("tgt.items", fence, &txn)),
            Err(SyncError::PayloadVerificationFailed(_))
        ));
        // Changed fence sequence, stale generation, or a different mapping are rejected.
        for changed in [
            TargetFence {
                fence_seq: 12,
                ..fence
            },
            TargetFence {
                generation: 3,
                ..fence
            },
        ] {
            assert!(matches!(
                context
                    .validate_event_in_guarded_txn(&proven, &authority("tgt.items", changed, &txn)),
                Err(SyncError::LeaseLost(_))
            ));
        }
        assert!(matches!(
            context.validate_event_in_guarded_txn(
                &proven,
                &GuardedAbsentAuthority {
                    mapping_fingerprint: MappingFingerprint([9; 32]),
                    ..authority("tgt.items", fence, &txn)
                }
            ),
            Err(SyncError::SchemaMismatch(_))
        ));
        // A proof signed with another pipeline key fails authentication.
        let forged_key =
            crate::core::conflict::AuditKey::for_pipeline(&[0x99_u8; 32], "sync").unwrap();
        let mut forged = unknown_peer.clone();
        context
            .attach_absent_peer(
                &mut forged,
                &unknown_key,
                sign(&forged_key, &unknown_peer, "tgt.items", fence, &txn, 0).unwrap(),
            )
            .unwrap();
        assert!(matches!(
            context.validate_event_in_guarded_txn(&forged, &authority("tgt.items", fence, &txn)),
            Err(SyncError::PayloadVerificationFailed(_))
        ));
        let context_without_key =
            BidirectionalApplyContext::new(apply.clone(), "mysql".into()).unwrap();
        assert!(matches!(
            context_without_key
                .validate_event_in_guarded_txn(&proven, &authority("tgt.items", fence, &txn)),
            Err(SyncError::ConflictPending(_))
        ));
        // Same fence and transaction, replayed onto a different event_id.
        let mut replayed_event = proven.clone();
        replayed_event.event_id += 1;
        replayed_event.causality.as_mut().unwrap().keys[0].new_version += 1;
        assert!(matches!(
            context.validate_event_in_guarded_txn(
                &replayed_event,
                &authority("tgt.items", fence, &txn)
            ),
            Err(SyncError::PayloadVerificationFailed(_))
        ));

        // ACK receipts for proven-absent events require the committed transaction's receipt.
        let absent_policy = BTreeMap::from([(
            "items".to_owned(),
            ConflictPolicy {
                detect_type: ConflictDetectType::UseChangedData,
                resolve_type: ConflictResolveType::NodePriority,
                node_priority: NodePriority {
                    preferred_node: "mysql".into(),
                },
                max_clock_skew_ms: None,
            },
        )]);
        let absent_batch = BidirectionalApplyBatch {
            batch: ApplyBatch::new(
                apply.scope.clone(),
                vec![proven.clone()],
                vec![
                    mapping(7, OpType::Delete, &[1]),
                    mapping(8, OpType::Insert, &[1]),
                ],
            )
            .unwrap(),
            policy_version: 1,
            policies: absent_policy,
        };
        assert!(matches!(
            absent_batch.validate_context(&context),
            Err(SyncError::ConflictPending(_))
        ));
        let verified = |event: &OutboxEvent| GuardedVerifiedEvent {
            previously_applied: false,
            event: event.clone(),
            target_table: "tgt.items".into(),
            mapping_fingerprint: MappingFingerprint([0; 32]),
        };
        let committed = GuardedCommitReceipt::new(txn.clone(), fence, vec![verified(&proven)]);
        let ack = CommittedEvents::from_guarded_commit(
            &context,
            &absent_batch,
            &committed,
            ApplyStats::default(),
        )
        .unwrap();
        assert_eq!(ack.event_ids(), &[1]);
        assert!(ack.is_guarded());
        for receipt in [
            GuardedCommitReceipt::new(other_txn.clone(), fence, vec![verified(&proven)]),
            GuardedCommitReceipt::new(txn.clone(), fence, Vec::new()),
            GuardedCommitReceipt::new(txn.clone(), fence, vec![verified(&replayed_event)]),
        ] {
            assert!(
                CommittedEvents::from_guarded_commit(
                    &context,
                    &absent_batch,
                    &receipt,
                    ApplyStats::default()
                )
                .is_err()
            );
        }
        let batch = ApplyBatch::new(
            apply.scope.clone(),
            vec![event],
            vec![
                mapping(7, OpType::Delete, &[1]),
                mapping(8, OpType::Insert, &[1]),
            ],
        )
        .unwrap();
        assert!(matches!(
            batch.validate_context(&apply),
            Err(SyncError::LoopGuardViolation(_))
        ));
        let mut guarded = BidirectionalApplyBatch {
            batch,
            policy_version: 1,
            policies: BTreeMap::new(),
        };
        assert!(matches!(
            guarded.validate_context(&context),
            Err(SyncError::ConfigurationError(_))
        ));
        guarded.policies.insert(
            "items".into(),
            ConflictPolicy {
                detect_type: ConflictDetectType::UseChangedData,
                resolve_type: ConflictResolveType::NodePriority,
                node_priority: NodePriority {
                    preferred_node: "mysql".into(),
                },
                max_clock_skew_ms: None,
            },
        );
        guarded.validate_context(&context).unwrap();
        // Even a fully valid bidirectional batch has no ACK receipt without a guarded commit.
        assert!(
            CommittedEvents::from_committed_batch(&apply, &guarded.batch, ApplyStats::default())
                .is_err()
        );
    }

    fn mapping(pk: u64, op_type: OpType, source_event_ids: &[u64]) -> EventChangeMapping {
        EventChangeMapping {
            source_key: AffectedKey {
                table_name: "items".into(),
                pk: PkPayload::new(vec![PkComponent::U64(pk)]),
            },
            change: ChangeRow {
                table_name: "items".into(),
                op_type,
                pk_values: vec![SyncValue::U64(pk)],
                values: IndexMap::new(),
            },
            source_event_ids: source_event_ids.to_vec(),
        }
    }

    fn scope() -> EventScope {
        EventScope {
            pipeline_id: "mirror".into(),
            source_node_id: "source".into(),
            source_generation: 3,
        }
    }

    #[test]
    fn apply_batch_keeps_changes_with_any_new_event() {
        let mut first = outbox_event(3, 1);
        first.old_pk = Some(PkPayload::new(vec![PkComponent::U64(6)]));
        first.new_pk = Some(PkPayload::new(vec![PkComponent::U64(7)]));
        let batch = ApplyBatch::new(
            scope(),
            vec![first, outbox_event(3, 2)],
            vec![
                mapping(6, OpType::Delete, &[1]),
                mapping(7, OpType::Delete, &[1, 2]),
                mapping(8, OpType::Update, &[2]),
            ],
        )
        .unwrap();

        let new_ids = HashSet::from([2]);
        assert!(!batch.changes()[0].has_new_event(&new_ids));
        assert!(batch.changes()[1].has_new_event(&new_ids));
        assert!(batch.changes()[2].has_new_event(&new_ids));
        assert!(
            batch
                .changes()
                .iter()
                .all(|change| !change.has_new_event(&HashSet::new()))
        );
        assert_eq!(
            batch.events()[1].identity(),
            EventIdentity {
                source_generation: 3,
                event_id: 2
            }
        );
    }

    #[test]
    fn apply_batch_rejects_mixed_generations_duplicate_events_and_unmapped_changes() {
        let changes = || {
            vec![
                mapping(7, OpType::Delete, &[1]),
                mapping(8, OpType::Update, &[1]),
            ]
        };
        assert!(ApplyBatch::new(scope(), vec![outbox_event(4, 1)], changes()).is_err());
        assert!(
            ApplyBatch::new(
                scope(),
                vec![outbox_event(3, 1), outbox_event(3, 1)],
                changes()
            )
            .is_err()
        );
        assert!(ApplyBatch::new(scope(), vec![outbox_event(3, 1)], vec![]).is_err());
        for ids in [&[][..], &[1, 2][..]] {
            assert!(
                ApplyBatch::new(
                    scope(),
                    vec![outbox_event(3, 1)],
                    vec![mapping(7, OpType::Update, ids)]
                )
                .is_err()
            );
        }

        assert!(
            ApplyBatch::new(
                scope(),
                vec![outbox_event(3, 1)],
                vec![mapping(7, OpType::Delete, &[1])]
            )
            .is_err()
        );
        let mut wrong_shape = outbox_event(3, 1);
        wrong_shape.op_type = OpType::Insert;
        assert!(ApplyBatch::new(scope(), vec![wrong_shape], changes()).is_err());
        let mut repeated = changes();
        repeated.push(repeated[0].clone());
        assert!(ApplyBatch::new(scope(), vec![outbox_event(3, 1)], repeated).is_err());
    }

    #[test]
    fn receipts_keep_exact_ids_scope_and_lease() {
        let mut event = outbox_event(3, u64::MAX);
        event.new_pk = event.old_pk.clone();
        let batch = ApplyBatch::new(
            scope(),
            vec![event],
            vec![mapping(7, OpType::Update, &[u64::MAX])],
        )
        .unwrap();
        let mut context = ApplyContext {
            scope: scope(),
            lease_epoch: LeaseEpoch(0),
        };
        assert!(batch.validate_context(&context).is_err());
        context.lease_epoch = LeaseEpoch(9);
        context.scope.source_generation += 1;
        assert!(batch.validate_context(&context).is_err());
        context.scope = scope();

        let committed = CommittedEvents::from_committed_batch(
            &context,
            &batch,
            ApplyStats {
                deduplicated_events: 1,
                ..ApplyStats::default()
            },
        )
        .unwrap();
        assert_eq!(committed.event_ids(), &[u64::MAX]);
        assert_eq!(committed.context(), &context);
        assert_eq!(committed.stats().deduplicated_events, 1);

        assert!(AckedEvents::new(context.clone(), 7, vec![0]).is_err());
        assert!(AckedEvents::new(context.clone(), 7, vec![1, 1]).is_err());

        // AckedEvents::new rejects invalid scope identifiers, zero generation, and zero lease_epoch.
        let max_len_id = "n".repeat(128);
        let too_long_id = "n".repeat(129);
        let too_long_utf8 = "🚀".repeat(33);
        let valid_utf8_128 = "🚀".repeat(32);
        for bad_id in [
            "",
            " ",
            " source",
            "source ",
            "src\0id",
            &too_long_id,
            &too_long_utf8,
        ] {
            let bad_pipeline = ApplyContext {
                scope: EventScope {
                    pipeline_id: bad_id.into(),
                    ..scope()
                },
                lease_epoch: context.lease_epoch,
            };
            assert!(matches!(
                AckedEvents::new(bad_pipeline, 7, vec![1]),
                Err(SyncError::LeaseLost(_))
            ));
            let bad_source = ApplyContext {
                scope: EventScope {
                    source_node_id: bad_id.into(),
                    ..scope()
                },
                lease_epoch: context.lease_epoch,
            };
            assert!(matches!(
                AckedEvents::new(bad_source, 7, vec![1]),
                Err(SyncError::LeaseLost(_))
            ));
        }
        let zero_gen = ApplyContext {
            scope: EventScope {
                source_generation: 0,
                ..scope()
            },
            lease_epoch: context.lease_epoch,
        };
        assert!(matches!(
            AckedEvents::new(zero_gen, 7, vec![1]),
            Err(SyncError::LeaseLost(_))
        ));
        let zero_epoch = ApplyContext {
            scope: scope(),
            lease_epoch: LeaseEpoch(0),
        };
        assert!(matches!(
            AckedEvents::new(zero_epoch, 7, vec![1]),
            Err(SyncError::LeaseLost(_))
        ));
        let boundary_ctx = ApplyContext {
            scope: EventScope {
                pipeline_id: max_len_id,
                source_node_id: valid_utf8_128,
                source_generation: 3,
            },
            lease_epoch: LeaseEpoch(9),
        };
        assert!(AckedEvents::new(boundary_ctx, 7, vec![1]).is_ok());

        let acked = AckedEvents::new(context.clone(), 7, vec![1, u64::MAX]).unwrap();
        let fp = [0xA5; 32];
        let binding = TargetCleanupBinding::new("target".into(), fp).unwrap();
        assert_eq!(binding.target_node_id(), "target");
        assert_eq!(binding.endpoint_fingerprint(), fp);

        // TargetCleanupBinding rejects zero fingerprint and invalid target_node_id.
        assert!(matches!(
            TargetCleanupBinding::new("target".into(), [0u8; 32]),
            Err(SyncError::LeaseLost(_))
        ));
        for bad_target in ["", " ", " target", "target ", "tgt\0id", &too_long_id] {
            assert!(matches!(
                TargetCleanupBinding::new(bad_target.into(), fp),
                Err(SyncError::LeaseLost(_))
            ));
        }

        let valid_proof = CommittedTargetCleanupProof {
            target_node_id: "target".into(),
            target_endpoint_fingerprint: fp,
            target_lease_epoch: context.lease_epoch.0,
            target_fence_seq: 42,
            deleted_rows: 2,
        };
        let cleaned =
            CleanedEvents::from_committed_target_cleanup(&acked, valid_proof.clone()).unwrap();
        assert_eq!(cleaned.acked(), &acked);
        assert_eq!(cleaned.target_node_id(), "target");
        assert_eq!(cleaned.target_fence_seq(), 42);
        assert_eq!(cleaned.deleted_rows(), 2);
        assert_eq!(cleaned.target_lease_epoch(), context.lease_epoch.0);
        assert_eq!(cleaned.target_endpoint_fingerprint(), fp);
        assert!(binding.matches_cleaned(&cleaned));

        let other_node_binding = TargetCleanupBinding::new("other".into(), fp).unwrap();
        assert!(!other_node_binding.matches_cleaned(&cleaned));
        let other_fp_binding = TargetCleanupBinding::new("target".into(), [0x5A; 32]).unwrap();
        assert!(!other_fp_binding.matches_cleaned(&cleaned));

        // CleanedEvents::from_committed_target_cleanup counterexamples.
        let mut zero_fp = valid_proof.clone();
        zero_fp.target_endpoint_fingerprint = [0u8; 32];
        assert!(matches!(
            CleanedEvents::from_committed_target_cleanup(&acked, zero_fp),
            Err(SyncError::LeaseLost(_))
        ));

        for bad_epoch in [0, context.lease_epoch.0 + 1] {
            let mut wrong_epoch = valid_proof.clone();
            wrong_epoch.target_lease_epoch = bad_epoch;
            assert!(matches!(
                CleanedEvents::from_committed_target_cleanup(&acked, wrong_epoch),
                Err(SyncError::LeaseLost(_))
            ));
        }

        let mut zero_fence = valid_proof.clone();
        zero_fence.target_fence_seq = 0;
        assert!(matches!(
            CleanedEvents::from_committed_target_cleanup(&acked, zero_fence),
            Err(SyncError::LeaseLost(_))
        ));

        for bad_target in [
            "",
            " ",
            " target",
            "target ",
            "tgt\0id",
            &too_long_id,
            &acked.context().scope.source_node_id,
        ] {
            let mut bad_proof = valid_proof.clone();
            bad_proof.target_node_id = bad_target.into();
            assert!(matches!(
                CleanedEvents::from_committed_target_cleanup(&acked, bad_proof),
                Err(SyncError::LeaseLost(_))
            ));
        }
    }

    #[test]
    fn table_registration_phase_round_trips_and_enforces_consumable_boundary() {
        use TableRegistrationPhase::*;

        let cases = [
            (PendingAdd, "PENDING_ADD", false, true),
            (Preflight, "PREFLIGHT", false, true),
            (InstallCapture, "INSTALL_CAPTURE", false, true),
            (SnapshotLoading, "SNAPSHOT_LOADING", false, true),
            (SnapshotComplete, "SNAPSHOT_COMPLETE", true, false),
            (CatchingUp, "CATCHING_UP", true, false),
            (Verifying, "VERIFYING", true, false),
            (Ready, "READY", true, false),
            (Running, "RUNNING", true, false),
            (Draining, "DRAINING", true, false),
            (Removed, "REMOVED", false, false),
            (Failed, "FAILED", false, false),
        ];

        for (phase, raw, consumable, deferred) in cases {
            assert_eq!(phase.as_str(), raw);
            assert_eq!(phase.to_string(), raw);
            assert_eq!(TableRegistrationPhase::try_from(raw).unwrap(), phase);
            assert_eq!(phase.is_consumable(), consumable);
            assert_eq!(phase.is_deferred_add(), deferred);
        }

        for invalid in ["", "running", "PENDING", "START_CONSISTENT_SNAPSHOT"] {
            assert!(matches!(
                TableRegistrationPhase::try_from(invalid),
                Err(SyncError::ConfigurationError(_))
            ));
        }

        assert!(TableSyncShape::Bidirectional.is_bidirectional());
        assert!(TableSyncShape::Bidirectional.is_enabled());
        let one_way = TableSyncShape::OneWay {
            source_node_id: "mysql_main".into(),
            target_node_id: "pg_main".into(),
        };
        assert!(one_way.is_one_way());
        assert!(one_way.is_enabled());
        assert!(!TableSyncShape::Disabled.is_enabled());
    }
}
