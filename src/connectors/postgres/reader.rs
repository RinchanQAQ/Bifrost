//! Reads PostgreSQL events without replacing captured wire images with live data.

use std::{
    collections::{BTreeMap, HashMap},
    io::Write,
    num::NonZeroUsize,
    time::Duration,
};

use chrono::{DateTime, Datelike, NaiveDate, NaiveDateTime, Utc};
use indexmap::IndexMap;
use rust_decimal::Decimal;
use sha2::{Digest, Sha256};
use tokio_postgres::{IsolationLevel, Row, Transaction, types::ToSql};

use crate::core::{
    conflict::{EventCausality, KeyVersionEvidence, PeerImageEvidence, RowVersion},
    errors::{SyncError, SyncResult},
    models::{
        AffectedKey, ChangeRow, EventChangeMapping, EventIdentity, EventScope,
        MAX_PK_PAYLOAD_BYTES, OpType, OutboxEvent, PkComponent, PkPayload, SyncValue,
    },
    row_payload::{ExternalColumnRead, RowColumnValue, RowPayload, RowPayloadLimits, RowTypeTag},
};

use super::{
    lease::PgLease,
    outbox::{
        MAX_INLINE_ROW, MYSQL_DATE_YEARS, MYSQL_DECIMAL_PRECISION, MYSQL_TIMESTAMP_SECONDS,
        PgCaptureTable, PgSourceScope, ROW_STATE_TABLE, config_error,
    },
    pool::run_pg,
    schema::{
        OUTBOX_TABLE, is_valid_node_id, quote_pg_identifier, quote_qualified_pg_table,
        validate_node_id_origin,
    },
    trigger::PgVerifiedCapture,
};

const MAX_BATCH_BYTES: usize = 32 * 1024 * 1024;
const CHUNK_BYTES: usize = 64 * 1024;
const MATERIALIZE_BYTES: u64 = 64 * 1024 * 1024;
const WIRE_BOUNDS: &[(&str, usize)] = &[
    ("old_pk_payload", MAX_PK_PAYLOAD_BYTES),
    ("new_pk_payload", MAX_PK_PAYLOAD_BYTES),
    ("old_row_payload", MAX_INLINE_ROW),
    ("new_row_payload", MAX_INLINE_ROW),
    ("old_peer_baseline", 80),
    ("new_peer_baseline", 80),
    ("old_peer_row_payload", MAX_INLINE_ROW),
    ("new_peer_row_payload", MAX_INLINE_ROW),
];

#[derive(Clone)]
pub struct PgReader {
    schema: String,
    scope: PgSourceScope,
    tables: HashMap<String, PgVerifiedCapture>,
}

impl PgReader {
    pub fn new(lease: &PgLease, tables: Vec<PgVerifiedCapture>) -> SyncResult<Self> {
        let mut mappings = HashMap::new();
        for table in tables {
            if !table.matches_source(lease.managed_schema(), lease.scope()) {
                return Err(config_error(
                    "verified capture belongs to a different PostgreSQL source",
                ));
            }
            if mappings
                .insert(table.table().mapping_name.clone(), table)
                .is_some()
            {
                return Err(config_error("duplicate PostgreSQL source mapping"));
            }
        }
        if mappings.is_empty() {
            return Err(config_error(
                "PostgreSQL source reader requires a capture mapping",
            ));
        }
        Ok(Self {
            schema: lease.managed_schema().to_owned(),
            scope: lease.scope().clone(),
            tables: mappings,
        })
    }

    /// Reads visible pending events, including IDs lower than previously returned IDs.
    pub async fn poll_pending(
        &self,
        lease: &mut PgLease,
        limit: usize,
    ) -> SyncResult<Vec<OutboxEvent>> {
        self.verify_lease(lease)?;
        lease.heartbeat().await?;
        let (tx, timeout) = lease
            .source_transaction(IsolationLevel::ReadCommitted)
            .await?;
        for capture in self.tables.values() {
            capture.verify_in(&tx, timeout).await?;
        }
        let outbox = self.outbox()?;
        let size = WIRE_BOUNDS
            .iter()
            .map(|(column, _)| format!("coalesce(octet_length({column}), 0)::bigint"))
            .collect::<Vec<_>>()
            .join(" + ");
        let sql = format!(
            "WITH pending AS MATERIALIZED (
                 SELECT *, {size} AS wire_size FROM {outbox}
                 WHERE status = 0 AND next_attempt_at <= NOW() ORDER BY id LIMIT $1
             ), sized AS (
                 SELECT *, sum(least(wire_size, {MAX_BATCH_BYTES})) OVER (ORDER BY id) AS budget FROM pending
             )
             SELECT {} FROM sized WHERE budget <= {MAX_BATCH_BYTES} ORDER BY id", event_columns()
        );
        let result = run_pg(
            timeout,
            "poll pending PostgreSQL events",
            tx.query(&sql, &[&(limit.min(256) as i64)]),
        )
        .await?
        .iter()
        .map(|row| self.decode_event(row))
        .collect::<SyncResult<Vec<_>>>()?;
        run_pg(timeout, "finish PostgreSQL outbox poll", tx.commit()).await?;
        Ok(result)
    }

    /// Resolves the captured new image and, for a key move, the old key deletion.
    pub async fn resolve_event(
        &self,
        lease: &mut PgLease,
        requested: &OutboxEvent,
    ) -> SyncResult<Vec<EventChangeMapping>> {
        self.verify_lease(lease)?;
        lease.heartbeat().await?;
        let (tx, timeout) = lease
            .source_transaction(IsolationLevel::RepeatableRead)
            .await?;
        let event = self.load_event(&tx, timeout, requested.identity()).await?;
        if event.origin_node_id.as_deref() != Some(self.scope.source_node_id.as_str()) {
            return Err(SyncError::InvalidEventOrigin(format!(
                "PostgreSQL event {} origin {:?} does not match configured source {:?}",
                event.event_id, event.origin_node_id, self.scope.source_node_id
            )));
        }
        if &event != requested {
            return Err(invalid(
                "requested event differs from its persisted PostgreSQL capture",
            ));
        }
        let table = self.mapping(&event.table_name)?;
        let mut result = Vec::new();
        for key in event.affected_keys()? {
            let source_key = AffectedKey {
                table_name: event.table_name.clone(),
                pk: key.clone(),
            };
            let mut values = IndexMap::new();
            let mut remaining = MATERIALIZE_BYTES;
            let op_type = if event.new_pk.as_ref() == Some(key) {
                let image = event
                    .new_row_payload
                    .as_ref()
                    .ok_or_else(|| invalid("missing new PostgreSQL row image"))?;
                for (ordinal, (column, mapping)) in
                    image.columns().iter().zip(&table.columns).enumerate()
                {
                    let value = match &column.value {
                        RowColumnValue::Null => SyncValue::Null,
                        RowColumnValue::Inline(bytes) => decode_value(column.type_tag, bytes)?,
                        RowColumnValue::ExternalDigest { byte_len, sha256 } => {
                            remaining = remaining.checked_sub(*byte_len).ok_or_else(|| {
                                SyncError::PayloadLimitExceeded(
                                    "PostgreSQL external row exceeds materialization limit".into(),
                                )
                            })?;
                            let request = ExternalColumnRead {
                                scope: self.event_scope(),
                                event: event.identity(),
                                key: source_key.clone(),
                                mapping_fingerprint: table.fingerprint,
                                column_ordinal: ordinal as u16,
                                expected_version: RowVersion {
                                    generation: event.source_generation,
                                    version: event.event_id,
                                },
                                byte_len: *byte_len,
                                sha256: *sha256,
                                chunk_bytes: NonZeroUsize::new(CHUNK_BYTES).unwrap(),
                            };
                            let mut bytes = Vec::new();
                            self.read_external_in(&tx, timeout, &event, &request, &mut bytes)
                                .await?;
                            decode_value(column.type_tag, &bytes)?
                        }
                    };
                    values.insert(mapping.name.clone(), value);
                }
                event.op_type
            } else {
                OpType::Delete
            };
            let pk_values = key
                .components
                .iter()
                .map(|component| {
                    let (tag, bytes) = component_bytes(component);
                    decode_value(tag, &bytes)
                })
                .collect::<SyncResult<Vec<_>>>()?;
            result.push(EventChangeMapping {
                source_key,
                change: ChangeRow {
                    table_name: event.table_name.clone(),
                    op_type,
                    pk_values,
                    values,
                },
                source_event_ids: vec![event.event_id],
            });
        }
        run_pg(
            timeout,
            "finish consistent PostgreSQL event read",
            tx.commit(),
        )
        .await?;
        Ok(result)
    }

    /// Stages verified chunks. The caller discards staged bytes on any error.
    pub async fn read_external_column(
        &self,
        lease: &mut PgLease,
        request: &ExternalColumnRead,
        staging: &mut (dyn Write + Send),
    ) -> SyncResult<()> {
        self.verify_lease(lease)?;
        lease.heartbeat().await?;
        let (tx, timeout) = lease
            .source_transaction(IsolationLevel::RepeatableRead)
            .await?;
        let event = self.load_event(&tx, timeout, request.event).await?;
        if event.origin_node_id.as_deref() != Some(self.scope.source_node_id.as_str()) {
            return Err(SyncError::InvalidEventOrigin(format!(
                "PostgreSQL external read event {} origin {:?} does not match configured source {:?}",
                event.event_id, event.origin_node_id, self.scope.source_node_id
            )));
        }
        self.read_external_in(&tx, timeout, &event, request, staging)
            .await?;
        run_pg(
            timeout,
            "finish consistent PostgreSQL external read",
            tx.commit(),
        )
        .await
    }

    async fn read_external_in(
        &self,
        tx: &Transaction<'_>,
        timeout: Duration,
        event: &OutboxEvent,
        request: &ExternalColumnRead,
        staging: &mut (dyn Write + Send),
    ) -> SyncResult<()> {
        let table = self.mapping(&event.table_name)?;
        let image = event
            .new_row_payload
            .as_ref()
            .ok_or_else(|| invalid("external read requires a new image"))?;
        let index = usize::from(request.column_ordinal);
        let captured = image
            .columns()
            .get(index)
            .ok_or_else(|| invalid("external column ordinal is outside mapping"))?;
        if request.scope != self.event_scope()
            || request.event != event.identity()
            || request.key.table_name != event.table_name
            || event.new_pk.as_ref() != Some(&request.key.pk)
            || request.mapping_fingerprint != table.fingerprint
            || request.expected_version.version != event.event_id
            || captured.value
                != (RowColumnValue::ExternalDigest {
                    byte_len: request.byte_len,
                    sha256: request.sha256,
                })
            || request.chunk_bytes.get() > CHUNK_BYTES
        {
            return Err(invalid(
                "external column request differs from persisted PostgreSQL evidence",
            ));
        }
        let relation = table.qualified_table()?;
        let state = quote_qualified_pg_table(self.schema(), ROW_STATE_TABLE)?;
        let digest = image.digest(table_limits(table))?;
        let current = run_pg(timeout, "verify PostgreSQL row state version and image",
            tx.query_opt(&format!(
                "SELECT 1 FROM {state} WHERE pipeline_id = $1 AND table_name = $2 AND key_payload = $3
                    AND source_generation = $4::text::numeric AND local_version = $5 AND current_digest = $6"
            ), &[&self.scope.pipeline_id, &event.table_name, &request.key.pk.encode()?,
                &event.source_generation.to_string(), &pg_event_id(event.event_id)?, &&digest[..]])).await?;
        if current.is_none() {
            return Err(invalid(
                "historical PostgreSQL external row version was replaced or deleted",
            ));
        }
        let (filter, keys) = key_predicate(table, &request.key.pk)?;
        let raw =
            table.columns[index].canonical_bytes(&quote_pg_identifier(&table.columns[index].name)?);
        let params = keys
            .iter()
            .map(|value| value.as_ref() as &(dyn ToSql + Sync))
            .collect::<Vec<_>>();
        let length = run_pg(
            timeout,
            "read PostgreSQL external column length",
            tx.query_opt(
                &format!("SELECT octet_length({raw}) FROM ONLY {relation} WHERE {filter}"),
                &params,
            ),
        )
        .await?
        .and_then(|row| row.get::<_, Option<i32>>(0))
        .and_then(|size| u64::try_from(size).ok());
        if length != Some(request.byte_len) {
            return Err(invalid(
                "PostgreSQL external value is absent or changed length",
            ));
        }
        let chunk_sql = format!(
            "SELECT substring({raw} FROM {d}{} FOR {d}{}) FROM ONLY {relation} WHERE {filter}",
            keys.len() + 1,
            keys.len() + 2,
            d = '$'
        );
        let mut verifier = request.verifier()?;
        let chunk_size = request.chunk_bytes.get() as i32;
        let mut consumed = 0;
        while consumed < request.byte_len {
            let position = i32::try_from(consumed + 1)
                .map_err(|_| invalid("PG external column offset exceeds bytea range"))?;
            let mut chunk_params = params.clone();
            chunk_params.push(&position);
            chunk_params.push(&chunk_size);
            let chunk = run_pg(
                timeout,
                "read bounded PostgreSQL external chunk",
                tx.query_one(&chunk_sql, &chunk_params),
            )
            .await?
            .get::<_, Vec<u8>>(0);
            if chunk.is_empty() {
                return Err(invalid("unexpected end of PostgreSQL external column"));
            }
            verifier.update(&chunk)?;
            staging
                .write_all(&chunk)
                .map_err(|error| SyncError::DataConversionError(error.to_string()))?;
            consumed += chunk.len() as u64;
        }
        verifier.finish(RowVersion {
            generation: event.source_generation,
            version: event.event_id,
        })
    }

    async fn load_event(
        &self,
        tx: &Transaction<'_>,
        timeout: Duration,
        identity: EventIdentity,
    ) -> SyncResult<OutboxEvent> {
        if identity.source_generation != self.scope.source_generation {
            return Err(SyncError::LeaseLost(
                "event belongs to a stale PostgreSQL generation".into(),
            ));
        }
        let sql = format!(
            "SELECT {} FROM {} WHERE id = $1",
            event_columns(),
            self.outbox()?
        );
        let row = run_pg(
            timeout,
            "read exact PostgreSQL outbox event",
            tx.query_opt(&sql, &[&pg_event_id(identity.event_id)?]),
        )
        .await?
        .ok_or_else(|| invalid("requested PostgreSQL event was removed"))?;
        let capture = self.capture(row.get(4))?;
        capture.verify_in(tx, timeout).await?;
        self.decode_event(&row)
    }

    fn decode_event(&self, row: &Row) -> SyncResult<OutboxEvent> {
        let id = u64::try_from(row.get::<_, i64>(0))
            .map_err(|_| invalid("negative PostgreSQL outbox event ID"))?;
        let generation = parse::<u64>(row.get(1))?;
        let origin_node_id: &str = row.get(2);
        let peer_node_id: &str = row.get(3);
        validate_node_id_origin(origin_node_id, "sync_outbox.origin_node_id")?;
        if origin_node_id != self.scope.source_node_id && origin_node_id != self.scope.peer_node_id
        {
            return Err(SyncError::InvalidEventOrigin(format!(
                "PostgreSQL outbox event {id} has unknown origin_node_id {origin_node_id:?}"
            )));
        }
        if !is_valid_node_id(peer_node_id)
            || peer_node_id != self.scope.peer_node_id
            || generation != self.scope.source_generation
            || id == 0
        {
            return Err(SyncError::LeaseLost(
                "PostgreSQL event has stale capture scope".into(),
            ));
        }
        if !row.get::<_, bool>(17) {
            return Err(SyncError::PayloadLimitExceeded(
                "PostgreSQL outbox record exceeds wire bounds".into(),
            ));
        }
        let table_name: String = row.get(4);
        let table = self.mapping(&table_name)?;
        let op_type = match row.get::<_, &str>(5) {
            "I" => OpType::Insert,
            "U" => OpType::Update,
            "D" => OpType::Delete,
            _ => return Err(invalid("unknown PostgreSQL outbox operation")),
        };
        let old = decode_side(row, table, [9, 11, 6, 13, 15], id)?;
        let new = decode_side(row, table, [10, 12, 7, 14, 16], id)?;
        if !matches!(
            (op_type, &old, &new),
            (OpType::Insert, None, Some(_))
                | (OpType::Update, Some(_), Some(_))
                | (OpType::Delete, Some(_), None)
        ) {
            return Err(invalid(
                "invalid PostgreSQL operation and image combination",
            ));
        }
        let changed_columns = match (&old, &new) {
            (Some(old), Some(new)) => old
                .image
                .columns()
                .iter()
                .zip(new.image.columns())
                .enumerate()
                .filter_map(|(ordinal, (old, new))| (old != new).then_some(ordinal as u16))
                .collect(),
            _ => (0..table.columns.len() as u16).collect(),
        };
        let mut keys: Vec<KeyVersionEvidence> = Vec::new();
        for side in old.iter().chain(new.iter()) {
            let mut baseline = BTreeMap::new();
            if let Some(version) = side.base {
                baseline.insert(
                    self.scope.source_node_id.clone(),
                    RowVersion {
                        generation,
                        version,
                    },
                );
            }
            let peer_image = side.peer.as_ref().map(|(version, image)| {
                baseline.insert(self.scope.peer_node_id.clone(), *version);
                image.clone()
            });
            let evidence = KeyVersionEvidence {
                key: side.key.clone(),
                baseline,
                peer_image,
                new_version: id,
            };
            if let Some(previous) = keys.last().filter(|previous| previous.key == evidence.key) {
                if previous != &evidence {
                    return Err(invalid(
                        "same-key PostgreSQL event has divergent old and new evidence",
                    ));
                }
            } else {
                keys.push(evidence);
            }
        }
        Ok(OutboxEvent {
            event_id: id,
            source_generation: generation,
            origin_node_id: Some(origin_node_id.to_owned()),
            table_name,
            op_type,
            old_pk: old.as_ref().map(|side| side.key.clone()),
            new_pk: new.as_ref().map(|side| side.key.clone()),
            old_row_payload: old.map(|side| side.image),
            new_row_payload: new.map(|side| side.image),
            causality: Some(EventCausality {
                keys,
                changed_columns,
            }),
            created_at: row.get(8),
        })
    }

    fn mapping(&self, name: &str) -> SyncResult<&PgCaptureTable> {
        self.capture(name).map(PgVerifiedCapture::table)
    }

    fn capture(&self, name: &str) -> SyncResult<&PgVerifiedCapture> {
        self.tables.get(name).ok_or_else(|| {
            SyncError::SchemaMismatch(format!("unmapped PostgreSQL source table {name:?}"))
        })
    }

    fn schema(&self) -> &str {
        &self.schema
    }

    fn outbox(&self) -> SyncResult<String> {
        quote_qualified_pg_table(self.schema(), OUTBOX_TABLE)
    }

    fn event_scope(&self) -> EventScope {
        EventScope {
            pipeline_id: self.scope.pipeline_id.clone(),
            source_node_id: self.scope.source_node_id.clone(),
            source_generation: self.scope.source_generation,
        }
    }

    fn verify_lease(&self, lease: &PgLease) -> SyncResult<()> {
        if self.schema == lease.managed_schema() && &self.scope == lease.scope() {
            Ok(())
        } else {
            Err(SyncError::LeaseLost(
                "PostgreSQL reader has a different lease scope".into(),
            ))
        }
    }
}

fn table_limits(table: &PgCaptureTable) -> RowPayloadLimits {
    RowPayloadLimits {
        max_columns: table.columns.len() as u16,
        max_column_bytes: MAX_INLINE_ROW,
        max_row_bytes: MAX_INLINE_ROW,
    }
}

fn event_columns() -> String {
    let bounds = WIRE_BOUNDS
        .iter()
        .map(|(column, limit)| format!("coalesce(octet_length({column}), 0) <= {limit}"))
        .collect::<Vec<_>>()
        .join(" AND ");
    let wire = WIRE_BOUNDS
        .iter()
        .map(|(column, _)| format!("CASE WHEN {bounds} THEN {column} END"))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "id, capture_generation::text, origin_node_id, peer_node_id, table_name, op_type::text,
        old_base_version::text, new_base_version::text, created_at, {wire}, ({bounds})"
    )
}

struct CapturedSide {
    key: PkPayload,
    image: RowPayload,
    base: Option<u64>,
    peer: Option<(RowVersion, PeerImageEvidence)>,
}

fn decode_side(
    row: &Row,
    table: &PgCaptureTable,
    columns: [usize; 5],
    id: u64,
) -> SyncResult<Option<CapturedSide>> {
    let [key, image, base, peer, peer_row] = columns;
    let (key, image, base, peer, peer_row) = (
        row.get::<_, Option<&[u8]>>(key),
        row.get::<_, Option<&[u8]>>(image),
        row.get::<_, Option<&str>>(base),
        row.get::<_, Option<&[u8]>>(peer),
        row.get::<_, Option<&[u8]>>(peer_row),
    );
    let (key, image, peer) = match (key, image, base, peer, peer_row) {
        (None, None, None, None, None) => return Ok(None),
        (Some(key), Some(image), _, Some(peer), _) => (key, image, peer),
        _ => {
            return Err(invalid(
                "PostgreSQL event side is missing key, row or peer observation",
            ));
        }
    };
    let key = PkPayload::decode(key)?;
    let image = decode_image(table, image)?;
    validate_image_key(table, &key, &image)?;
    let base = base.map(parse::<u64>).transpose()?;
    if base.is_some_and(|version| version == 0 || version >= id) {
        return Err(invalid("invalid PostgreSQL local baseline version"));
    }
    let peer = decode_peer(table, peer, peer_row)?;
    if let Some((_, evidence)) = &peer
        && let Some(peer_row) = &evidence.row
    {
        validate_image_key(table, &key, peer_row)?;
    }
    Ok(Some(CapturedSide {
        key,
        image,
        base,
        peer,
    }))
}

fn decode_image(table: &PgCaptureTable, bytes: &[u8]) -> SyncResult<RowPayload> {
    let image = RowPayload::decode(bytes, &table.fingerprint, table_limits(table))?;
    image.validate_column_types(
        &table
            .columns
            .iter()
            .map(|column| column.wire_type)
            .collect::<Vec<_>>(),
    )?;
    Ok(image)
}

fn decode_peer(
    table: &PgCaptureTable,
    bytes: &[u8],
    row: Option<&[u8]>,
) -> SyncResult<Option<(RowVersion, PeerImageEvidence)>> {
    let bytes: &[u8; 80] = bytes
        .try_into()
        .map_err(|_| invalid("invalid PostgreSQL peer baseline length"))?;
    let generation = u64::from_be_bytes(bytes[..8].try_into().unwrap());
    let version = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
    if bytes[16..48] != table.fingerprint.0 {
        return Err(SyncError::SchemaMismatch(
            "PostgreSQL peer baseline has a different mapping".into(),
        ));
    }
    let wire_digest: [u8; 32] = bytes[48..].try_into().unwrap();
    if (generation, version) == (0, 0)
        && row.is_none()
        && wire_digest == PeerImageEvidence::absent_digest()
    {
        // Only the fenced target transaction may promote this unseeded key to confirmed absence.
        return Ok(None);
    }
    if generation == 0 || version == 0 {
        return Err(invalid(
            "PostgreSQL peer version lacks an active generation or version",
        ));
    }
    let digest = row.map_or_else(PeerImageEvidence::tombstone_digest, |wire| {
        Sha256::digest(wire).into()
    });
    if digest != wire_digest {
        return Err(invalid(
            "PostgreSQL peer digest does not match captured wire bytes",
        ));
    }
    Ok(Some((
        RowVersion {
            generation,
            version,
        },
        PeerImageEvidence {
            mapping_fingerprint: table.fingerprint,
            image_digest: digest,
            row: row.map(|wire| decode_image(table, wire)).transpose()?,
            absent_proof: None,
        },
    )))
}

fn validate_image_key(
    table: &PgCaptureTable,
    key: &PkPayload,
    image: &RowPayload,
) -> SyncResult<()> {
    if key.components.len() != table.primary_key.len() {
        return Err(invalid(
            "PostgreSQL primary key does not match mapping count",
        ));
    }
    for (name, component) in table.primary_key.iter().zip(&key.components) {
        let ordinal = table
            .columns
            .iter()
            .position(|column| &column.name == name)
            .ok_or_else(|| config_error("missing PostgreSQL primary key in mapping"))?;
        let column = &image.columns()[ordinal];
        let (tag, bytes) = component_bytes(component);
        let matches = match &column.value {
            RowColumnValue::Null => false,
            RowColumnValue::Inline(raw) => raw == &bytes,
            RowColumnValue::ExternalDigest { byte_len, sha256 } => {
                *byte_len == bytes.len() as u64 && sha256[..] == Sha256::digest(&bytes)[..]
            }
        };
        if tag != column.type_tag || !matches {
            return Err(invalid(
                "PostgreSQL row image does not contain its captured primary key",
            ));
        }
    }
    Ok(())
}

fn component_bytes(component: &PkComponent) -> (RowTypeTag, Vec<u8>) {
    use PkComponent::*;
    match component {
        I64(value) => (RowTypeTag::I64, value.to_string().into_bytes()),
        U64(value) => (RowTypeTag::U64, value.to_string().into_bytes()),
        Utf8String(value) => (RowTypeTag::Text, value.as_bytes().to_vec()),
        Bytes(value) => (RowTypeTag::Bytes, value.clone()),
        Date(value) => (RowTypeTag::Date, value.as_bytes().to_vec()),
        DateTime(value) => (RowTypeTag::DateTime, value.as_bytes().to_vec()),
        Timestamp(value) => (RowTypeTag::Timestamp, value.to_string().into_bytes()),
        Decimal(value) => (RowTypeTag::Decimal, value.as_bytes().to_vec()),
    }
}

type Parameter = Box<dyn ToSql + Sync + Send>;

fn key_predicate(table: &PgCaptureTable, key: &PkPayload) -> SyncResult<(String, Vec<Parameter>)> {
    let mut clauses = Vec::new();
    let mut parameters: Vec<Parameter> = Vec::new();
    for (idx, (name, key)) in table.primary_key.iter().zip(&key.components).enumerate() {
        let name = quote_pg_identifier(name)?;
        let parameter = format!("{d}{}", idx + 1, d = '$');
        let (tag, bytes) = component_bytes(key);
        if tag == RowTypeTag::Bytes {
            clauses.push(format!("{name} = {parameter}::bytea"));
            parameters.push(Box::new(bytes));
            continue;
        }
        let text = str::from_utf8(&bytes).map_err(|_| invalid("non-UTF8 PostgreSQL key"))?;
        let parameter = format!("{parameter}::text");
        let expr = match tag {
            RowTypeTag::I64 => format!("{parameter}::bigint"),
            RowTypeTag::U64 | RowTypeTag::Decimal => format!("{parameter}::numeric"),
            RowTypeTag::Date => format!("{parameter}::date"),
            RowTypeTag::DateTime => format!("{parameter}::timestamp"),
            RowTypeTag::Timestamp => format!("to_timestamp({parameter}::double precision)"),
            RowTypeTag::Text => {
                clauses.push(format!(
                    "convert_to({name}, 'UTF8') = convert_to({parameter}, 'UTF8')"
                ));
                parameter
            }
            _ => return Err(invalid("invalid PostgreSQL primary key tag")),
        };
        clauses.push(format!("{name} = {expr}"));
        parameters.push(Box::new(text.to_owned()));
    }
    Ok((clauses.join(" AND "), parameters))
}

fn decode_value(tag: RowTypeTag, raw: &[u8]) -> SyncResult<SyncValue> {
    if tag == RowTypeTag::Bytes {
        return Ok(SyncValue::Bytes(raw.to_vec()));
    }
    let text = str::from_utf8(raw).map_err(|_| invalid("invalid UTF-8 in PostgreSQL row image"))?;
    Ok(match tag {
        RowTypeTag::Text => SyncValue::String(text.to_owned()),
        RowTypeTag::I64 => SyncValue::I64(parse(text)?),
        RowTypeTag::U64 => SyncValue::U64(parse(text)?),
        RowTypeTag::Bool if raw == b"0" || raw == b"1" => SyncValue::Bool(raw == b"1"),
        RowTypeTag::F64 => {
            let value = parse::<f64>(text)?;
            if !value.is_finite() {
                return Err(invalid("nonfinite number in PostgreSQL row image"));
            }
            SyncValue::F64(value)
        }
        RowTypeTag::Decimal => {
            let decimal =
                Decimal::from_str_exact(text).map_err(|_| invalid("invalid PostgreSQL decimal"))?;
            let precision = MYSQL_DECIMAL_PRECISION as u32;
            if decimal.mantissa().unsigned_abs() >= 10_u128.pow(precision)
                || decimal.scale() > precision
            {
                return Err(invalid(
                    "PostgreSQL decimal exceeds MySQL mapping precision",
                ));
            }
            SyncValue::Decimal(decimal)
        }
        RowTypeTag::Date => {
            let date = NaiveDate::parse_from_str(text, "%Y-%m-%d")
                .map_err(|_| invalid("invalid PostgreSQL date"))?;
            if !MYSQL_DATE_YEARS.contains(&date.year()) {
                return Err(invalid("PostgreSQL date exceeds MySQL date range"));
            }
            SyncValue::NaiveDate(date)
        }
        RowTypeTag::DateTime => {
            let time = NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S")
                .map_err(|_| invalid("invalid PostgreSQL datetime"))?;
            if !MYSQL_DATE_YEARS.contains(&time.year()) {
                return Err(invalid("PostgreSQL datetime exceeds MySQL datetime range"));
            }
            SyncValue::NaiveDateTime(time)
        }
        RowTypeTag::Timestamp => {
            let seconds = parse(text)?;
            if !MYSQL_TIMESTAMP_SECONDS.contains(&seconds) {
                return Err(invalid(
                    "PostgreSQL timestamp exceeds MySQL timestamp range",
                ));
            }
            SyncValue::DateTime(
                DateTime::<Utc>::from_timestamp(seconds, 0)
                    .ok_or_else(|| invalid("invalid PostgreSQL timestamp"))?,
            )
        }
        _ => return Err(invalid("invalid PostgreSQL column representation")),
    })
}

fn parse<T: std::str::FromStr>(text: &str) -> SyncResult<T> {
    text.parse()
        .map_err(|_| invalid("invalid numeric representation in PostgreSQL outbox"))
}

pub(crate) fn pg_event_id(id: u64) -> SyncResult<i64> {
    i64::try_from(id)
        .ok()
        .filter(|&id| id > 0)
        .ok_or_else(|| invalid("event ID is outside PostgreSQL identity range"))
}

fn invalid(message: &str) -> SyncError {
    SyncError::PayloadVerificationFailed(message.to_owned())
}
