//! Session context for a single fenced MySQL write. The caller owns the transaction.

use mysql_async::{Conn, Params, Row, Value, prelude::Queryable};
use sha2::{Digest, Sha256};

use crate::core::conflict::PeerImageEvidence;
use crate::core::errors::{SyncError, SyncResult};
use crate::core::models::{OpType, PkPayload, RowVersion};
use crate::core::row_payload::RowPayloadLimits;
use crate::core::traits::DdlDialect;

use super::{dialect::MySql55Dialect, mysql_error};

const SELECT_CONTEXT: &str = "SELECT @bifrost_applying, @bifrost_origin_node, @bifrost_apply_table, \
    @bifrost_apply_op, @bifrost_apply_old_pk, @bifrost_apply_new_pk, @bifrost_peer_baseline, @bifrost_peer_row_payload";
const SET_CONTEXT: &str = "SET @bifrost_applying = ?, @bifrost_origin_node = ?, @bifrost_apply_table = ?, \
    @bifrost_apply_op = ?, @bifrost_apply_old_pk = ?, @bifrost_apply_new_pk = ?, @bifrost_peer_baseline = ?, @bifrost_peer_row_payload = ?";

/// Confirmed peer image and exact keys of the business statement that incorporates it.
pub struct ApplyStatement<'a> {
    pub schema: &'a str,
    pub table: &'a str,
    pub op: OpType,
    pub old_key: Option<&'a PkPayload>,
    pub new_key: Option<&'a PkPayload>,
    pub origin: &'a str,
    pub peer_version: RowVersion,
    pub peer_image: &'a PeerImageEvidence,
}

/// Restore the previous context even when the DML fails. Uncertain setup or restore consumes
/// the connection, so the caller abandons the transaction and cannot ACK its event.
pub async fn execute_guarded_statement(
    mut conn: Conn,
    statement: &ApplyStatement<'_>,
    sql: &str,
    params: Params,
) -> SyncResult<(Conn, SyncResult<u64>)> {
    let context = statement.parameters()?;
    let previous = read_context(&mut conn).await?;
    if let Err(error) = conn
        .exec_drop(SET_CONTEXT, Params::Positional(context))
        .await
    {
        let _ = conn.disconnect().await;
        return Err(mysql_error("set MySQL statement guard", error));
    }
    let write = conn.exec_drop(sql, params).await;
    let affected_rows = conn.affected_rows();
    if let Err(error) = conn
        .exec_drop(SET_CONTEXT, Params::Positional(previous.clone()))
        .await
    {
        let _ = conn.disconnect().await;
        return Err(mysql_error("restore MySQL statement guard", error));
    }
    if !matches!(read_context(&mut conn).await, Ok(current) if current == previous) {
        let _ = conn.disconnect().await;
        return Err(SyncError::LoopGuardViolation(
            "MySQL could not verify the restored statement guard".into(),
        ));
    }
    Ok((
        conn,
        write
            .map(|()| affected_rows)
            .map_err(|error| mysql_error("execute guarded MySQL write", error)),
    ))
}

impl ApplyStatement<'_> {
    fn parameters(&self) -> SyncResult<Vec<Value>> {
        MySql55Dialect.quote_identifier(self.schema)?;
        MySql55Dialect.quote_identifier(self.table)?;
        if self.origin.trim().is_empty()
            || self.peer_version.generation == 0
            || !matches!(
                (self.op, self.old_key, self.new_key),
                (OpType::Insert, None, Some(_))
                    | (OpType::Update, Some(_), Some(_))
                    | (OpType::Delete, Some(_), None)
            )
        {
            return Err(SyncError::InvalidEventOrigin(
                "invalid MySQL guarded statement scope or peer evidence".into(),
            ));
        }
        let op = match self.op {
            OpType::Insert => "I",
            OpType::Update => "U",
            OpType::Delete => "D",
        };
        let encode_key = |key: Option<&PkPayload>| -> SyncResult<Value> {
            Ok(key.map(PkPayload::encode).transpose()?.into())
        };
        let bytes = match (&self.peer_image.row, self.op) {
            (None, OpType::Delete) => None,
            (None, _) => {
                return Err(SyncError::PayloadVerificationFailed(
                    "guarded MySQL write is missing its confirmed peer row".into(),
                ));
            }
            (Some(_row), OpType::Delete) => {
                return Err(SyncError::PayloadVerificationFailed(
                    "guarded MySQL delete must not carry a peer row".into(),
                ));
            }
            (Some(row), _) => {
                if row.mapping_fingerprint != self.peer_image.mapping_fingerprint {
                    return Err(SyncError::SchemaMismatch(
                        "peer row does not match the guarded mapping".into(),
                    ));
                }
                // Prefer the exact captured bytes so a peer image read from the Outbox is
                // applied without a second encoding. A caller may have modified a decoded
                // image in place, which leaves its retained wire bytes stale, so only trust
                // them when they still hash to the confirmed peer evidence.
                let wire_matches = row.wire_bytes().is_some_and(|wire| {
                    let digest: [u8; 32] = Sha256::digest(wire).into();
                    digest == self.peer_image.image_digest
                });
                Some(if wire_matches {
                    row.wire_bytes().expect("checked wire bytes").to_vec()
                } else {
                    row.encode(RowPayloadLimits {
                        max_columns: u16::MAX,
                        max_column_bytes: u32::MAX as usize,
                        max_row_bytes: u32::MAX as usize,
                    })?
                })
            }
        };
        let digest = bytes
            .as_ref()
            .map_or_else(PeerImageEvidence::tombstone_digest, |bytes| {
                Sha256::digest(bytes).into()
            });
        if digest != self.peer_image.image_digest {
            return Err(SyncError::PayloadVerificationFailed(
                "guarded MySQL write has inconsistent peer row evidence".into(),
            ));
        }
        let mut peer = Vec::with_capacity(80);
        peer.extend(self.peer_version.generation.to_be_bytes());
        peer.extend(self.peer_version.version.to_be_bytes());
        peer.extend(self.peer_image.mapping_fingerprint.0);
        peer.extend(self.peer_image.image_digest);
        Ok(vec![
            Value::UInt(1),
            self.origin.into(),
            format!("{}.{}", self.schema, self.table).into(),
            op.into(),
            encode_key(self.old_key)?,
            encode_key(self.new_key)?,
            Value::Bytes(peer),
            bytes.into(),
        ])
    }
}

async fn read_context(conn: &mut Conn) -> SyncResult<Vec<Value>> {
    let row: Row = conn
        .exec_first(SELECT_CONTEXT, ())
        .await
        .map_err(|error| mysql_error("read MySQL statement guard", error))?
        .ok_or_else(|| {
            SyncError::LoopGuardViolation("MySQL did not return its statement guard".into())
        })?;
    Ok(row.unwrap())
}
