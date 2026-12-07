use std::num::NonZeroUsize;

use sha2::{Digest, Sha256};

use super::conflict::RowVersion;
use super::errors::{SyncError, SyncResult};
use super::metadata::MappingFingerprint;
use super::models::{AffectedKey, EventIdentity, EventScope};

pub const ROW_PAYLOAD_VERSION: u8 = 1;
pub const ROW_HEADER_BYTES: usize = 1 + 2 + 32;
pub const COLUMN_HEADER_BYTES: usize = 1 + 1 + 4;
pub const EXTERNAL_DIGEST_BYTES: usize = 8 + 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RowTypeTag {
    I64 = 1,
    U64 = 2,
    Text = 3,
    Bytes = 4,
    Date = 5,
    DateTime = 6,
    Timestamp = 7,
    Decimal = 8,
    Bool = 9,
    F64 = 10,
}

impl TryFrom<u8> for RowTypeTag {
    type Error = SyncError;

    fn try_from(tag: u8) -> SyncResult<Self> {
        match tag {
            1 => Ok(Self::I64),
            2 => Ok(Self::U64),
            3 => Ok(Self::Text),
            4 => Ok(Self::Bytes),
            5 => Ok(Self::Date),
            6 => Ok(Self::DateTime),
            7 => Ok(Self::Timestamp),
            8 => Ok(Self::Decimal),
            9 => Ok(Self::Bool),
            10 => Ok(Self::F64),
            _ => Err(malformed("unknown column type tag")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowColumnValue {
    Null,
    /// Canonical column bytes in the mapping's agreed representation.
    Inline(Vec<u8>),
    ExternalDigest {
        byte_len: u64,
        sha256: [u8; 32],
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowColumn {
    pub type_tag: RowTypeTag,
    pub value: RowColumnValue,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RowPayloadLimits {
    pub max_columns: u16,
    pub max_column_bytes: usize,
    pub max_row_bytes: usize,
}

impl RowPayloadLimits {
    /// Verification limits for an image whose size was already bounded on the wire.
    pub const UNBOUNDED: Self = Self {
        max_columns: u16::MAX,
        max_column_bytes: u32::MAX as usize,
        max_row_bytes: u32::MAX as usize,
    };
}

/// Row image v1: version, big-endian u16 count, 32-byte mapping fingerprint, and columns
/// in mapping order. Each column has a type tag, representation tag (0=NULL, 1=inline,
/// 2=external), and a big-endian u32 encoded body length. External bodies contain a
/// big-endian u64 logical byte length followed by the 32-byte SHA-256 digest.
#[derive(Debug, Clone)]
pub struct RowPayload {
    mapping_fingerprint: MappingFingerprint,
    columns: Vec<RowColumn>,
    /// Exact bytes this image was decoded from, when it came from the wire. Keeping the
    /// original bytes lets capture and apply pass a peer image through without re-encoding
    /// it. Manually constructed or mutated images leave this unset and are encoded on demand.
    wire: Option<Vec<u8>>,
}

impl PartialEq for RowPayload {
    fn eq(&self, other: &Self) -> bool {
        self.mapping_fingerprint == other.mapping_fingerprint && self.columns == other.columns
    }
}

impl Eq for RowPayload {}

impl RowPayload {
    /// Construct a canonical image without wire provenance. Equality and encoding ignore
    /// provenance, so this behaves like a decoded image with identical columns.
    pub fn new(mapping_fingerprint: MappingFingerprint, columns: Vec<RowColumn>) -> Self {
        Self {
            mapping_fingerprint,
            columns,
            wire: None,
        }
    }

    pub fn mapping_fingerprint(&self) -> MappingFingerprint {
        self.mapping_fingerprint
    }

    pub fn columns(&self) -> &[RowColumn] {
        &self.columns
    }

    /// Mutable access to columns invalidates any retained wire provenance so stale capture
    /// bytes can never diverge from the current column values.
    pub fn columns_mut(&mut self) -> &mut [RowColumn] {
        self.wire = None;
        &mut self.columns
    }

    /// Bytes this image was decoded from, if any. Only populated by `RowPayload::decode` and
    /// automatically cleared on mutation.
    pub fn wire_bytes(&self) -> Option<&[u8]> {
        self.wire.as_deref()
    }

    /// Drop wire provenance, forcing the next digest/encode to derive from the current columns.
    pub fn detached(self) -> Self {
        Self {
            mapping_fingerprint: self.mapping_fingerprint,
            columns: self.columns,
            wire: None,
        }
    }

    /// Canonical SHA-256 of the image bytes. Reuses captured wire bytes when present so an
    /// unmodified decoded image is never re-encoded.
    pub fn digest(&self, limits: RowPayloadLimits) -> SyncResult<[u8; 32]> {
        match &self.wire {
            Some(wire) => Ok(Sha256::digest(wire).into()),
            None => Ok(Sha256::digest(self.encode(limits)?).into()),
        }
    }

    pub fn encode(&self, limits: RowPayloadLimits) -> SyncResult<Vec<u8>> {
        let count = check_column_count(self.columns.len(), limits)?;
        let mut size = ROW_HEADER_BYTES;
        for column in &self.columns {
            let len = match &column.value {
                RowColumnValue::Null => 0,
                RowColumnValue::Inline(bytes) => bytes.len(),
                RowColumnValue::ExternalDigest { .. } => {
                    check_external_type(column.type_tag)?;
                    EXTERNAL_DIGEST_BYTES
                }
            };
            check_column_size(len, limits)?;
            size = size.saturating_add(COLUMN_HEADER_BYTES).saturating_add(len);
        }
        check_row_size(size, limits)?;

        let mut bytes = Vec::with_capacity(size);
        bytes.push(ROW_PAYLOAD_VERSION);
        bytes.extend_from_slice(&count.to_be_bytes());
        bytes.extend_from_slice(&self.mapping_fingerprint.0);
        for column in &self.columns {
            bytes.push(column.type_tag as u8);
            match &column.value {
                RowColumnValue::Null => bytes.extend_from_slice(&[0; 5]),
                RowColumnValue::Inline(value) => {
                    bytes.push(1);
                    bytes.extend_from_slice(&(value.len() as u32).to_be_bytes());
                    bytes.extend_from_slice(value);
                }
                RowColumnValue::ExternalDigest { byte_len, sha256 } => {
                    bytes.push(2);
                    bytes.extend_from_slice(&(EXTERNAL_DIGEST_BYTES as u32).to_be_bytes());
                    bytes.extend_from_slice(&byte_len.to_be_bytes());
                    bytes.extend_from_slice(sha256);
                }
            }
        }
        Ok(bytes)
    }

    pub fn decode(
        bytes: &[u8],
        expected_fingerprint: &MappingFingerprint,
        limits: RowPayloadLimits,
    ) -> SyncResult<Self> {
        check_row_size(bytes.len(), limits)?;
        let [version, a, b, body @ ..] = bytes else {
            return Err(malformed("truncated row header"));
        };
        let Some((fingerprint, rest)) = body.split_first_chunk::<32>() else {
            return Err(malformed("truncated row header"));
        };
        if *version != ROW_PAYLOAD_VERSION {
            return Err(malformed("unsupported row version"));
        }
        if fingerprint != &expected_fingerprint.0 {
            return Err(SyncError::SchemaMismatch(
                "row payload has a different mapping fingerprint".into(),
            ));
        }
        let count = usize::from(u16::from_be_bytes([*a, *b]));
        check_column_count(count, limits)?;
        if rest.len() < count * COLUMN_HEADER_BYTES {
            return Err(malformed("truncated column headers"));
        }
        let mut remaining = rest;
        let mut columns = Vec::with_capacity(count);
        for _ in 0..count {
            let Some(([tag, representation, a, b, c, d], rest)) =
                remaining.split_first_chunk::<COLUMN_HEADER_BYTES>()
            else {
                return Err(malformed("truncated column header"));
            };
            let type_tag = RowTypeTag::try_from(*tag)?;
            let length = u32::from_be_bytes([*a, *b, *c, *d]) as usize;
            check_column_size(length, limits)?;
            let (body, rest) = rest
                .split_at_checked(length)
                .ok_or_else(|| malformed("truncated column body"))?;
            let value = match representation {
                0 if body.is_empty() => RowColumnValue::Null,
                1 => RowColumnValue::Inline(body.to_vec()),
                2 if length == EXTERNAL_DIGEST_BYTES => {
                    check_external_type(type_tag)?;
                    let (byte_len, sha256) = body
                        .split_first_chunk::<8>()
                        .ok_or_else(|| malformed("truncated external length"))?;
                    RowColumnValue::ExternalDigest {
                        byte_len: u64::from_be_bytes(*byte_len),
                        sha256: sha256
                            .try_into()
                            .map_err(|_| malformed("invalid digest size"))?,
                    }
                }
                _ => return Err(malformed("invalid column representation or length")),
            };
            columns.push(RowColumn { type_tag, value });
            remaining = rest;
        }
        if !remaining.is_empty() {
            return Err(malformed("trailing bytes"));
        }
        Ok(Self {
            mapping_fingerprint: *expected_fingerprint,
            columns,
            wire: Some(bytes.to_vec()),
        })
    }

    /// Check the column count and tags against the configured mapped column layout.
    pub fn validate_column_types(&self, expected: &[RowTypeTag]) -> SyncResult<()> {
        if self
            .columns
            .iter()
            .map(|column| column.type_tag)
            .eq(expected.iter().copied())
        {
            Ok(())
        } else {
            Err(SyncError::SchemaMismatch(
                "row payload has a different mapped column count or type order".into(),
            ))
        }
    }
}

fn malformed(reason: &str) -> SyncError {
    SyncError::SerializationError(anyhow::anyhow!("invalid row payload: {reason}"))
}

fn check_column_count(count: usize, limits: RowPayloadLimits) -> SyncResult<u16> {
    if count == 0 {
        return Err(malformed("empty row image"));
    }
    if count > usize::from(limits.max_columns) {
        return Err(SyncError::PayloadLimitExceeded(format!(
            "row column count {count} exceeds {}",
            limits.max_columns
        )));
    }
    Ok(count as u16)
}

fn check_column_size(size: usize, limits: RowPayloadLimits) -> SyncResult<()> {
    if size > limits.max_column_bytes || u32::try_from(size).is_err() {
        return Err(SyncError::PayloadLimitExceeded(format!(
            "encoded column body has {size} bytes"
        )));
    }
    Ok(())
}

fn check_row_size(size: usize, limits: RowPayloadLimits) -> SyncResult<()> {
    if size > limits.max_row_bytes || size > isize::MAX as usize {
        return Err(SyncError::PayloadLimitExceeded(format!(
            "encoded row has {size} bytes, budget is {}",
            limits.max_row_bytes
        )));
    }
    Ok(())
}

fn check_external_type(tag: RowTypeTag) -> SyncResult<()> {
    if !matches!(tag, RowTypeTag::Text | RowTypeTag::Bytes) {
        return Err(malformed(
            "only text and binary columns may hold an external digest",
        ));
    }
    Ok(())
}

/// Request for a new image's external column. A connector reads the bytes and source version
/// in the same consistent read view, then verifies both before declaring success.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalColumnRead {
    pub scope: EventScope,
    pub event: EventIdentity,
    pub key: AffectedKey,
    pub mapping_fingerprint: MappingFingerprint,
    pub column_ordinal: u16,
    pub expected_version: RowVersion,
    pub byte_len: u64,
    pub sha256: [u8; 32],
    pub chunk_bytes: NonZeroUsize,
}

impl ExternalColumnRead {
    pub fn verifier(&self) -> SyncResult<ExternalColumnVerifier<'_>> {
        if self.event.event_id == 0
            || self.event.source_generation != self.scope.source_generation
            || self.expected_version.generation != self.scope.source_generation
            || self.expected_version.version == 0
        {
            return Err(SyncError::PayloadVerificationFailed(
                "external column request has inconsistent event or version scope".into(),
            ));
        }
        Ok(ExternalColumnVerifier {
            request: self,
            digest: Sha256::new(),
            bytes_read: 0,
        })
    }
}

pub struct ExternalColumnVerifier<'a> {
    request: &'a ExternalColumnRead,
    digest: Sha256,
    bytes_read: u64,
}

impl ExternalColumnVerifier<'_> {
    pub fn update(&mut self, chunk: &[u8]) -> SyncResult<()> {
        if chunk.len() > self.request.chunk_bytes.get() {
            return Err(SyncError::PayloadLimitExceeded(
                "external column chunk exceeds its configured budget".into(),
            ));
        }
        self.bytes_read = self
            .bytes_read
            .checked_add(chunk.len() as u64)
            .filter(|&total| total <= self.request.byte_len)
            .ok_or_else(|| SyncError::PayloadVerificationFailed("external column grew".into()))?;
        self.digest.update(chunk);
        Ok(())
    }

    pub fn finish(self, observed_version: RowVersion) -> SyncResult<()> {
        let digest: [u8; 32] = self.digest.finalize().into();
        if observed_version != self.request.expected_version
            || self.bytes_read != self.request.byte_len
            || digest != self.request.sha256
        {
            return Err(SyncError::PayloadVerificationFailed(
                "external column version, length or digest did not match its event".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::models::{PkComponent, PkPayload};

    const LIMITS: RowPayloadLimits = RowPayloadLimits {
        max_columns: 3,
        max_column_bytes: 100,
        max_row_bytes: 200,
    };

    #[test]
    fn row_payload_distinguishes_null_empty_binary_and_external_values() {
        let fingerprint = MappingFingerprint([3; 32]);
        let row = RowPayload::new(
            fingerprint,
            vec![
                RowColumn {
                    type_tag: RowTypeTag::Text,
                    value: RowColumnValue::Null,
                },
                RowColumn {
                    type_tag: RowTypeTag::Bytes,
                    value: RowColumnValue::Inline(vec![]),
                },
                RowColumn {
                    type_tag: RowTypeTag::Bytes,
                    value: RowColumnValue::ExternalDigest {
                        byte_len: 0x100000000,
                        sha256: [0xff; 32],
                    },
                },
            ],
        );
        let mut expected = vec![1, 0, 3];
        expected.extend([3; 32]);
        expected.extend([3, 0, 0, 0, 0, 0, 4, 1, 0, 0, 0, 0]);
        expected.extend([4, 2, 0, 0, 0, 40, 0, 0, 0, 1, 0, 0, 0, 0]);
        expected.extend([0xff; 32]);
        assert_eq!(row.encode(LIMITS).unwrap(), expected);
        assert_eq!(
            RowPayload::decode(&expected, &fingerprint, LIMITS).unwrap(),
            row
        );
        assert!(
            row.validate_column_types(&[RowTypeTag::Text, RowTypeTag::Bytes])
                .is_err()
        );
    }

    #[test]
    fn row_payload_rejects_invalid_headers_bodies_and_budgets() {
        let fingerprint = MappingFingerprint([1; 32]);
        let row = RowPayload::new(
            fingerprint,
            vec![RowColumn {
                type_tag: RowTypeTag::Bytes,
                value: RowColumnValue::Inline(vec![0, 0xff]),
            }],
        );
        let encoded = row.encode(LIMITS).unwrap();
        assert_eq!(
            RowPayload::decode(&encoded, &fingerprint, LIMITS).unwrap(),
            row
        );
        for len in 0..encoded.len() {
            assert!(RowPayload::decode(&encoded[..len], &fingerprint, LIMITS).is_err());
        }
        for (index, byte) in [
            (0, 2),
            (2, 0),
            (ROW_HEADER_BYTES, 255),
            (ROW_HEADER_BYTES + 1, 7),
        ] {
            let mut invalid = encoded.clone();
            invalid[index] = byte;
            assert!(matches!(
                RowPayload::decode(&invalid, &fingerprint, LIMITS),
                Err(SyncError::SerializationError(_))
            ));
        }
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(RowPayload::decode(&trailing, &fingerprint, LIMITS).is_err());
        assert!(matches!(
            RowPayload::decode(&encoded, &MappingFingerprint([2; 32]), LIMITS),
            Err(SyncError::SchemaMismatch(_))
        ));
        for limits in [
            RowPayloadLimits {
                max_columns: 0,
                ..LIMITS
            },
            RowPayloadLimits {
                max_column_bytes: 1,
                ..LIMITS
            },
            RowPayloadLimits {
                max_row_bytes: encoded.len() - 1,
                ..LIMITS
            },
        ] {
            assert!(matches!(
                row.encode(limits),
                Err(SyncError::PayloadLimitExceeded(_))
            ));
            assert!(matches!(
                RowPayload::decode(&encoded, &fingerprint, limits),
                Err(SyncError::PayloadLimitExceeded(_))
            ));
        }
    }

    #[test]
    fn external_column_checks_chunk_bounds_length_hash_and_version() {
        let version = RowVersion {
            generation: 1,
            version: 2,
        };
        let request = ExternalColumnRead {
            scope: EventScope {
                pipeline_id: "sync".into(),
                source_node_id: "pg".into(),
                source_generation: 1,
            },
            event: EventIdentity {
                source_generation: 1,
                event_id: 1,
            },
            key: AffectedKey {
                table_name: "items".into(),
                pk: PkPayload::new(vec![PkComponent::U64(1)]),
            },
            mapping_fingerprint: MappingFingerprint([2; 32]),
            column_ordinal: 0,
            expected_version: version,
            byte_len: 3,
            sha256: Sha256::digest([0, 0xff, 0x80]).into(),
            chunk_bytes: NonZeroUsize::new(2).unwrap(),
        };
        let mut verifier = request.verifier().unwrap();
        verifier.update(&[0, 0xff]).unwrap();
        verifier.update(&[0x80]).unwrap();
        verifier.finish(version).unwrap();
        let mut verifier = request.verifier().unwrap();
        assert!(matches!(
            verifier.update(&[0, 0, 0]),
            Err(SyncError::PayloadLimitExceeded(_))
        ));
        verifier.update(&[0, 0]).unwrap();
        assert!(matches!(
            verifier.update(&[0, 0]),
            Err(SyncError::PayloadVerificationFailed(_))
        ));
        assert!(verifier.finish(version).is_err());
        let mut verifier = request.verifier().unwrap();
        verifier.update(&[0, 0xff]).unwrap();
        verifier.update(&[0]).unwrap();
        assert!(verifier.finish(version).is_err());
        let mut verifier = request.verifier().unwrap();
        verifier.update(&[0, 0xff]).unwrap();
        verifier.update(&[0x80]).unwrap();
        assert!(
            verifier
                .finish(RowVersion {
                    version: 3,
                    ..version
                })
                .is_err()
        );
    }

    #[test]
    fn row_payload_v1_matches_shared_golden_vector() {
        let golden = include_str!("fixtures/row_payload_v1.hex")
            .trim()
            .as_bytes();
        let bytes: Vec<u8> = golden
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let limits = RowPayloadLimits {
            max_columns: 10,
            ..LIMITS
        };
        let limits = RowPayloadLimits {
            max_row_bytes: 1024,
            ..limits
        };
        let row = RowPayload::decode(&bytes, &MappingFingerprint([0x42; 32]), limits).unwrap();
        row.validate_column_types(&[
            RowTypeTag::I64,
            RowTypeTag::U64,
            RowTypeTag::Decimal,
            RowTypeTag::Text,
            RowTypeTag::Bytes,
            RowTypeTag::Date,
            RowTypeTag::DateTime,
            RowTypeTag::Timestamp,
            RowTypeTag::Text,
            RowTypeTag::Bytes,
        ])
        .unwrap();
        assert_eq!(
            row.columns()[0].value,
            RowColumnValue::Inline(i64::MIN.to_string().into_bytes())
        );
        assert_eq!(row.columns()[8].value, RowColumnValue::Null);
        assert_eq!(row.columns()[9].value, RowColumnValue::Null);
        // The decoded image carries the exact capture bytes, and encoding is identical to them.
        assert_eq!(row.wire_bytes(), Some(bytes.as_slice()));
        assert_eq!(row.encode(limits).unwrap(), bytes);
        assert_eq!(
            row,
            RowPayload::decode(&bytes, &MappingFingerprint([0x42; 32]), limits).unwrap()
        );
        let mut mutated = row.clone();
        mutated.columns_mut()[8].value = RowColumnValue::Inline(b"edited".to_vec());
        assert_eq!(mutated.wire_bytes(), None);
        assert_ne!(mutated.digest(limits).unwrap(), row.digest(limits).unwrap());
    }
}
