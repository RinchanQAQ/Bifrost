use std::borrow::Cow;
use std::collections::HashSet;

use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use indexmap::IndexMap;
use rust_decimal::Decimal;

use super::errors::{PkCodecError, SyncError, SyncResult};

pub const PK_PAYLOAD_VERSION: u8 = 1;
pub const MAX_PK_COMPONENTS: usize = 16;
/// V1 envelope from mysql55_compatibility.md §5.3: header, component headers and key bytes.
pub const MAX_PK_PAYLOAD_BYTES: usize = 2 + MAX_PK_COMPONENTS * 5 + 3072;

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
    pub table_name: String,
    pub op_type: OpType,
    pub old_pk: Option<PkPayload>,
    pub new_pk: Option<PkPayload>,
    pub created_at: DateTime<Utc>,
}

impl OutboxEvent {
    pub fn identity(&self) -> EventIdentity {
        EventIdentity {
            source_generation: self.source_generation,
            event_id: self.event_id,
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
        for component in &self.components {
            let (tag, bytes) = component.wire_bytes();
            let size = (out.len() + 5).saturating_add(bytes.len());
            Self::validate_size(size)?;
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
        for _ in 0..count {
            let [tag, a, b, c, d, rest @ ..] = remaining else {
                return Err(PkCodecError::Truncated("component header"));
            };
            let tag = PkTypeTag::try_from(*tag)?;
            let len = u32::from_be_bytes([*a, *b, *c, *d]) as usize;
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
    pub change: ChangeRow,
    /// All events that contributed to this resolved row, within the batch's source generation.
    pub source_event_ids: Vec<u64>,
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
    source_generation: SourceGeneration,
    events: Vec<OutboxEvent>,
    changes: Vec<EventChangeMapping>,
}

impl ApplyBatch {
    /// Every mapped change must reference at least one included event. An event can contribute
    /// to several changes (such as a PK move) or have no writes (such as an unmapped table).
    pub fn new(
        source_generation: SourceGeneration,
        events: Vec<OutboxEvent>,
        changes: Vec<EventChangeMapping>,
    ) -> SyncResult<Self> {
        let mut event_ids = HashSet::with_capacity(events.len());
        for event in &events {
            if event.source_generation != source_generation || !event_ids.insert(event.event_id) {
                return Err(SyncError::DataConversionError(format!(
                    "batch event {} belongs to a different source generation or repeats an event ID",
                    event.event_id
                )));
            }
        }
        for mapping in &changes {
            if mapping.source_event_ids.is_empty()
                || !mapping
                    .source_event_ids
                    .iter()
                    .all(|id| event_ids.contains(id))
            {
                return Err(SyncError::DataConversionError(format!(
                    "change for {} must reference one or more events in the batch",
                    mapping.change.table_name
                )));
            }
        }
        Ok(Self {
            source_generation,
            events,
            changes,
        })
    }

    pub fn source_generation(&self) -> SourceGeneration {
        self.source_generation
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

/// Source-side ID state used for generation and startup monotonicity checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboxWatermark {
    pub source_generation: SourceGeneration,
    pub max_event_id: Option<u64>,
    pub next_event_id: u64,
}

/// A keyset page from the bound snapshot. `next_cursor` is the last returned PK when
/// another read is needed. `None` means the table has been exhausted.
#[derive(Debug, Clone, PartialEq)]
pub struct SnapshotPage {
    pub rows: Vec<ChangeRow>,
    pub next_cursor: Option<PkPayload>,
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
            Err(PkCodecError::PayloadTooLarge(_))
        ));
        assert!(matches!(
            PkPayload::decode(&vec![0; MAX_PK_PAYLOAD_BYTES + 1]),
            Err(PkCodecError::PayloadTooLarge(_))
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
            Err(PkCodecError::Truncated("component body"))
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
            table_name: "items".into(),
            op_type: OpType::Update,
            old_pk: Some(PkPayload::new(vec![PkComponent::U64(7)])),
            new_pk: Some(PkPayload::new(vec![PkComponent::U64(8)])),
            created_at: DateTime::UNIX_EPOCH,
        }
    }

    fn mapping(pk: u64, op_type: OpType, source_event_ids: &[u64]) -> EventChangeMapping {
        EventChangeMapping {
            change: ChangeRow {
                table_name: "items".into(),
                op_type,
                pk_values: vec![SyncValue::U64(pk)],
                values: IndexMap::new(),
            },
            source_event_ids: source_event_ids.to_vec(),
        }
    }

    #[test]
    fn apply_batch_keeps_changes_with_any_new_event() {
        let batch = ApplyBatch::new(
            3,
            vec![outbox_event(3, 1), outbox_event(3, 2)],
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
        assert!(ApplyBatch::new(3, vec![outbox_event(4, 1)], vec![]).is_err());
        assert!(ApplyBatch::new(3, vec![outbox_event(3, 1), outbox_event(3, 1)], vec![]).is_err());
        for ids in [&[][..], &[1, 2][..]] {
            assert!(
                ApplyBatch::new(
                    3,
                    vec![outbox_event(3, 1)],
                    vec![mapping(7, OpType::Update, ids)]
                )
                .is_err()
            );
        }
    }
}
