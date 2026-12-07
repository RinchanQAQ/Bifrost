//! Coordinated exact-ACK cleanup for PostgreSQL system ledgers (`SPEC.md` §8.1.1 / GAP-04,
//! `PLAN.md` Milestone 3.2).
//!
//! Receipts and ACK proofs carry private fields with strictly `pub(crate)` transaction-bound
//! constructors so callers outside the engine cannot forge ACK or target cleanup receipts.
//! Every source candidate selection, target dedup purge, and source outbox deletion locks and
//! checks the live `sync_pipeline_state` fence (`holder_id`, `lease_epoch`, `source_generation > 0`,
//! `fence_seq`) and `sync_outbox_meta` (`source_generation > 0`), preserving `event_id_high_watermark`.

use rust_decimal::Decimal;
use tokio_postgres::Transaction;

use crate::core::errors::{SyncError, SyncResult};
use crate::core::models::{AckedEvents, ApplyContext, CleanedEvents};

use super::pool::{PgPoolManager, run_pg};
use super::schema::{
    APPLIED_EVENTS_TABLE, OUTBOX_META_TABLE, OUTBOX_TABLE, PIPELINE_STATE_TABLE, parse_u64_numeric,
    quote_qualified_pg_table,
};

/// Unforgeable proof of verified, retention-eligible source ACK IDs bound to a locked transaction
/// fence. Cannot be constructed outside this crate (`pub(crate)` only for Acker/source bridge).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgSourceAckProof {
    acked: AckedEvents,
    holder_id: String,
    source_fence_seq: i64,
    protected_max_id: Option<i64>,
}

impl PgSourceAckProof {
    /// Issues a verified source ACK proof from inside a locked source ACK / candidate transaction.
    pub(crate) fn issue_from_acker_tx(
        acked: AckedEvents,
        holder_id: String,
        source_fence_seq: i64,
        protected_max_id: Option<i64>,
    ) -> SyncResult<Self> {
        let ctx = acked.context();
        if ctx.scope.pipeline_id.trim().is_empty()
            || ctx.scope.source_node_id.trim().is_empty()
            || ctx.scope.source_generation == 0
            || ctx.lease_epoch.0 == 0
            || holder_id.trim().is_empty()
            || source_fence_seq <= 0
        {
            return Err(SyncError::LeaseLost(
                "source ACK proof requires active generation (> 0), lease epoch, holder_id, and fence_seq"
                    .into(),
            ));
        }
        Ok(Self {
            acked,
            holder_id,
            source_fence_seq,
            protected_max_id,
        })
    }

    pub fn acked(&self) -> &AckedEvents {
        &self.acked
    }

    pub fn context(&self) -> &ApplyContext {
        self.acked.context()
    }

    pub fn holder_id(&self) -> &str {
        &self.holder_id
    }

    pub fn source_fence_seq(&self) -> i64 {
        self.source_fence_seq
    }

    pub fn retention_days(&self) -> u32 {
        self.acked.retention_days()
    }

    pub fn event_ids(&self) -> &[u64] {
        self.acked.event_ids()
    }

    pub fn protected_max_id(&self) -> Option<i64> {
        self.protected_max_id
    }
}

/// Result of one locked PG source-outbox candidate query under GAP-04 retention + max-ID sentinel rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgPurgeCandidates {
    proof: PgSourceAckProof,
}

impl PgPurgeCandidates {
    pub fn proof(&self) -> &PgSourceAckProof {
        &self.proof
    }

    pub fn event_ids(&self) -> &[u64] {
        self.proof.event_ids()
    }

    pub fn protected_max_id(&self) -> Option<i64> {
        self.proof.protected_max_id()
    }

    pub fn source_fence_seq(&self) -> i64 {
        self.proof.source_fence_seq()
    }
}

/// Unforgeable receipt proving target-side deduplication cleanup committed under a locked target
/// fence transaction. Cannot be constructed outside this crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgTargetCleanupReceipt {
    cleaned: CleanedEvents,
    holder_id: String,
    source_fence_seq: i64,
    target_fence_seq: i64,
    deleted_applied_rows: u64,
}

impl PgTargetCleanupReceipt {
    /// Issues a cleanup receipt strictly inside a committed target cleanup/applier transaction.
    pub(crate) fn from_committed_target_tx(
        source_proof: &PgSourceAckProof,
        target_fence_seq: i64,
        deleted_applied_rows: u64,
    ) -> SyncResult<Self> {
        if target_fence_seq <= 0 {
            return Err(SyncError::LeaseLost(
                "target cleanup receipt requires active target fence_seq".into(),
            ));
        }
        Ok(Self {
            cleaned: CleanedEvents::from_committed_cleanup(source_proof.acked()),
            holder_id: source_proof.holder_id.clone(),
            source_fence_seq: source_proof.source_fence_seq,
            target_fence_seq,
            deleted_applied_rows,
        })
    }

    pub fn cleaned(&self) -> &CleanedEvents {
        &self.cleaned
    }

    pub fn context(&self) -> &ApplyContext {
        self.cleaned.acked().context()
    }

    pub fn holder_id(&self) -> &str {
        &self.holder_id
    }

    pub fn source_fence_seq(&self) -> i64 {
        self.source_fence_seq
    }

    pub fn target_fence_seq(&self) -> i64 {
        self.target_fence_seq
    }

    pub fn event_ids(&self) -> &[u64] {
        self.cleaned.acked().event_ids()
    }

    pub fn deleted_applied_rows(&self) -> u64 {
        self.deleted_applied_rows
    }
}

/// Coordinates GAP-04 coordinated cleanup on PostgreSQL system tables.
#[derive(Clone)]
pub struct PgCoordinatedCleanup {
    pool: PgPoolManager,
}

impl PgCoordinatedCleanup {
    pub fn new(pool: PgPoolManager) -> Self {
        Self { pool }
    }

    /// Executes target-side exact deduplication cleanup in a fenced PostgreSQL transaction
    /// (`SPEC.md` §8.1.1):
    ///
    /// 1. Verifies `ack_proof` scope, `holder_id`, and non-zero `(source_generation, lease_epoch)`.
    /// 2. Locks `sync_pipeline_state` `(pipeline_id, source_node_id) FOR UPDATE` and verifies the
    ///    persisted `source_generation`, `lease_epoch`, and `holder_id` match `context` (else `LeaseLost`).
    /// 3. Deletes strictly the exact proven `(pipeline_id, source_node_id, source_generation,
    ///    event_id)` rows from `sync_applied_events` (idempotent if already removed).
    /// 4. Commits without modifying `event_id_high_watermark` and constructs [`PgTargetCleanupReceipt`]
    ///    strictly after commit succeeds.
    pub async fn purge_applied_events(
        &self,
        context: &ApplyContext,
        holder_id: &str,
        ack_proof: &PgSourceAckProof,
    ) -> SyncResult<PgTargetCleanupReceipt> {
        validate_context_and_holder(context, holder_id)?;
        if ack_proof.context() != context || ack_proof.holder_id() != holder_id {
            return Err(SyncError::LeaseLost(
                "source ACK proof scope or lease holder does not match target cleanup context"
                    .into(),
            ));
        }

        let schema = self.pool.managed_schema();
        let state_table = quote_qualified_pg_table(schema, PIPELINE_STATE_TABLE)?;
        let applied_table = quote_qualified_pg_table(schema, APPLIED_EVENTS_TABLE)?;
        let deadline = self.pool.query_timeout();
        let mut client = self.pool.get_client_with_reconnect().await?;

        let tx = run_pg(
            deadline,
            "begin PostgreSQL fenced cleanup transaction",
            client.transaction(),
        )
        .await?;

        let target_fence_seq =
            lock_and_verify_pipeline_fence(&tx, deadline, &state_table, context, holder_id, None)
                .await?;

        let deleted_applied_rows = if ack_proof.event_ids().is_empty() {
            0
        } else {
            let gen_dec = Decimal::from(context.scope.source_generation);
            let id_decimals: Vec<Decimal> = ack_proof
                .event_ids()
                .iter()
                .copied()
                .map(Decimal::from)
                .collect();
            let delete_sql = format!(
                "DELETE FROM {applied_table}
                 WHERE \"pipeline_id\" = $1
                   AND \"source_node_id\" = $2
                   AND \"source_generation\" = $3
                   AND \"event_id\" = ANY($4)"
            );
            let res = run_pg(
                deadline,
                "delete proven ACK events from sync_applied_events",
                tx.execute(
                    &delete_sql,
                    &[
                        &context.scope.pipeline_id,
                        &context.scope.source_node_id,
                        &gen_dec,
                        &id_decimals,
                    ],
                ),
            )
            .await;
            match res {
                Ok(n) => n,
                Err(err) => {
                    let _ = tx.rollback().await;
                    return Err(err);
                }
            }
        };

        run_pg(
            deadline,
            "commit PostgreSQL fenced cleanup transaction",
            tx.commit(),
        )
        .await?;

        PgTargetCleanupReceipt::from_committed_target_tx(
            ack_proof,
            target_fence_seq,
            deleted_applied_rows,
        )
    }

    /// Selects PG source outbox purge candidates inside a locked transaction that verifies BOTH
    /// `sync_pipeline_state` (`holder_id`, `lease_epoch`, `source_generation > 0`, `fence_seq`)
    /// and `sync_outbox_meta` (`source_generation == context > 0`), enforcing `status = 1`,
    /// `acked_at` retention, `capture_generation = context.scope.source_generation`, and
    /// `id < MAX(id)` sentinel (`SPEC.md` §7.1, §8.1.1).
    pub async fn select_pg_outbox_purge_candidates(
        &self,
        context: &ApplyContext,
        holder_id: &str,
        retention_days: u32,
        limit: usize,
    ) -> SyncResult<PgPurgeCandidates> {
        validate_context_and_holder(context, holder_id)?;

        let schema = self.pool.managed_schema();
        let state_table = quote_qualified_pg_table(schema, PIPELINE_STATE_TABLE)?;
        let meta_table = quote_qualified_pg_table(schema, OUTBOX_META_TABLE)?;
        let outbox_table = quote_qualified_pg_table(schema, OUTBOX_TABLE)?;
        let deadline = self.pool.query_timeout();
        let mut client = self.pool.get_client_with_reconnect().await?;

        let tx = run_pg(
            deadline,
            "begin PostgreSQL source candidate selection transaction",
            client.transaction(),
        )
        .await?;

        let source_fence_seq =
            lock_and_verify_pipeline_fence(&tx, deadline, &state_table, context, holder_id, None)
                .await?;
        lock_and_verify_outbox_meta_fence(
            &tx,
            deadline,
            &meta_table,
            context.scope.source_generation,
        )
        .await?;

        let max_sql = format!("SELECT MAX(\"id\") FROM {outbox_table}");
        let max_row = match run_pg(
            deadline,
            "read PG sync_outbox max sentinel ID",
            tx.query_one(&max_sql, &[]),
        )
        .await
        {
            Ok(row) => row,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err);
            }
        };
        let protected_max_id: Option<i64> = max_row.get(0);

        let ids = if let Some(max_id) = protected_max_id
            && limit > 0
        {
            let ret_days_i32 = i32::try_from(retention_days).map_err(|_| {
                SyncError::ConfigurationError(
                    "retention_days exceeds PostgreSQL interval range".into(),
                )
            })?;
            let limit_i64 = i64::try_from(limit).map_err(|_| {
                SyncError::ConfigurationError("purge batch limit exceeds PostgreSQL BIGINT".into())
            })?;
            let gen_dec = Decimal::from(context.scope.source_generation);

            let select_sql = format!(
                "SELECT \"id\"
                 FROM {outbox_table}
                 WHERE \"status\" = 1
                   AND \"acked_at\" IS NOT NULL
                   AND \"acked_at\" <= NOW() - make_interval(days => $1)
                   AND \"capture_generation\" = $2
                   AND \"id\" < $3
                 ORDER BY \"acked_at\", \"id\"
                 LIMIT $4"
            );
            let rows = match run_pg(
                deadline,
                "select PG sync_outbox purge candidates",
                tx.query(&select_sql, &[&ret_days_i32, &gen_dec, &max_id, &limit_i64]),
            )
            .await
            {
                Ok(rows) => rows,
                Err(err) => {
                    let _ = tx.rollback().await;
                    return Err(err);
                }
            };
            let mut ids = Vec::with_capacity(rows.len());
            for row in rows {
                let id_i64: i64 = row.get(0);
                let id_u64 = u64::try_from(id_i64).map_err(|_| {
                    SyncError::DataConversionError("negative sync_outbox.id observed".into())
                })?;
                ids.push(id_u64);
            }
            ids
        } else {
            Vec::new()
        };

        run_pg(
            deadline,
            "commit PostgreSQL source candidate selection transaction",
            tx.commit(),
        )
        .await?;

        let acked = AckedEvents::new(context.clone(), retention_days, ids)?;
        let proof = PgSourceAckProof::issue_from_acker_tx(
            acked,
            holder_id.to_owned(),
            source_fence_seq,
            protected_max_id,
        )?;
        Ok(PgPurgeCandidates { proof })
    }

    /// Removes only the exact IDs proven by a committed [`PgTargetCleanupReceipt`] from `sync_outbox`
    /// inside a fenced transaction locking `sync_pipeline_state` (including `source_fence_seq` and
    /// `holder_id`) and `sync_outbox_meta` (`source_generation > 0`), re-checking `status = 1`,
    /// retention, `capture_generation`, and `id < MAX(id)` sentinel.
    pub async fn purge_pg_outbox_acked(
        &self,
        context: &ApplyContext,
        holder_id: &str,
        receipt: &PgTargetCleanupReceipt,
    ) -> SyncResult<u64> {
        validate_context_and_holder(context, holder_id)?;
        if receipt.context() != context || receipt.holder_id() != holder_id {
            return Err(SyncError::LeaseLost(
                "target cleanup receipt scope or holder does not match PG source cleanup context"
                    .into(),
            ));
        }

        let schema = self.pool.managed_schema();
        let state_table = quote_qualified_pg_table(schema, PIPELINE_STATE_TABLE)?;
        let meta_table = quote_qualified_pg_table(schema, OUTBOX_META_TABLE)?;
        let outbox = quote_qualified_pg_table(schema, OUTBOX_TABLE)?;
        let deadline = self.pool.query_timeout();
        let mut client = self.pool.get_client_with_reconnect().await?;

        let tx = run_pg(
            deadline,
            "begin PG outbox purge transaction",
            client.transaction(),
        )
        .await?;

        lock_and_verify_pipeline_fence(
            &tx,
            deadline,
            &state_table,
            context,
            holder_id,
            Some(receipt.source_fence_seq()),
        )
        .await?;
        lock_and_verify_outbox_meta_fence(
            &tx,
            deadline,
            &meta_table,
            context.scope.source_generation,
        )
        .await?;

        if receipt.event_ids().is_empty() {
            run_pg(deadline, "commit empty PG outbox purge", tx.commit()).await?;
            return Ok(0);
        }

        let ids_i64: Vec<i64> = receipt
            .event_ids()
            .iter()
            .copied()
            .map(|id| {
                i64::try_from(id).map_err(|_| {
                    SyncError::DataConversionError("sync_outbox ID exceeds BIGINT".into())
                })
            })
            .collect::<SyncResult<Vec<_>>>()?;
        let ret_days_i32 =
            i32::try_from(receipt.cleaned().acked().retention_days()).map_err(|_| {
                SyncError::ConfigurationError(
                    "retention_days exceeds PostgreSQL interval range".into(),
                )
            })?;
        let gen_dec = Decimal::from(context.scope.source_generation);

        let max_sql = format!("SELECT MAX(\"id\") FROM {outbox}");
        let max_id: Option<i64> = run_pg(
            deadline,
            "re-check PG outbox max sentinel before purge",
            tx.query_one(&max_sql, &[]),
        )
        .await?
        .get(0);
        let Some(max_id) = max_id else {
            run_pg(deadline, "commit no-op PG outbox purge", tx.commit()).await?;
            return Ok(0);
        };

        let delete_sql = format!(
            "DELETE FROM {outbox}
             WHERE \"id\" = ANY($1)
               AND \"id\" < $2
               AND \"status\" = 1
               AND \"acked_at\" IS NOT NULL
               AND \"acked_at\" <= NOW() - make_interval(days => $3)
               AND \"capture_generation\" = $4"
        );
        let deleted = match run_pg(
            deadline,
            "delete cleaned ACK rows from PG sync_outbox",
            tx.execute(&delete_sql, &[&ids_i64, &max_id, &ret_days_i32, &gen_dec]),
        )
        .await
        {
            Ok(n) => n,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err);
            }
        };
        run_pg(deadline, "commit PG outbox purge", tx.commit()).await?;
        Ok(deleted)
    }
}

fn validate_context_and_holder(context: &ApplyContext, holder_id: &str) -> SyncResult<()> {
    if context.scope.pipeline_id.trim().is_empty()
        || context.scope.source_node_id.trim().is_empty()
        || context.scope.source_generation == 0
        || context.lease_epoch.0 == 0
        || holder_id.trim().is_empty()
    {
        return Err(SyncError::LeaseLost(
            "PostgreSQL coordinated cleanup requires active generation (> 0), lease epoch, and holder_id"
                .into(),
        ));
    }
    Ok(())
}

async fn lock_and_verify_pipeline_fence(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    state_table: &str,
    context: &ApplyContext,
    expected_holder_id: &str,
    expected_fence_seq: Option<i64>,
) -> SyncResult<i64> {
    let lock_sql = format!(
        "SELECT \"source_generation\"::text, \"lease_epoch\", \"holder_id\", \"fence_seq\"
         FROM {state_table}
         WHERE \"pipeline_id\" = $1 AND \"source_node_id\" = $2
         FOR UPDATE"
    );
    let state_row = run_pg(
        deadline,
        "lock PostgreSQL sync_pipeline_state fence for cleanup",
        tx.query_opt(
            &lock_sql,
            &[&context.scope.pipeline_id, &context.scope.source_node_id],
        ),
    )
    .await?;
    let Some(row) = state_row else {
        return Err(SyncError::LeaseLost(
            "sync_pipeline_state fence row is missing for cleanup".into(),
        ));
    };
    let live_gen = parse_u64_numeric(
        row.get::<_, String>(0).as_str(),
        "sync_pipeline_state.source_generation",
    )?;
    let live_epoch_i64: i64 = row.get(1);
    let live_epoch = u64::try_from(live_epoch_i64)
        .map_err(|_| SyncError::LeaseLost("negative lease_epoch in sync_pipeline_state".into()))?;
    let live_holder: String = row.get(2);
    let live_fence_seq: i64 = row.get(3);

    if live_gen == 0
        || live_gen != context.scope.source_generation
        || live_epoch == 0
        || live_epoch != context.lease_epoch.0
        || live_holder != expected_holder_id
        || live_fence_seq <= 0
    {
        return Err(SyncError::LeaseLost(format!(
            "PostgreSQL cleanup fence mismatch: expected (gen={}, epoch={}, holder={expected_holder_id:?}), observed (gen={live_gen}, epoch={live_epoch}, holder={live_holder:?}, fence_seq={live_fence_seq})",
            context.scope.source_generation, context.lease_epoch.0
        )));
    }
    if let Some(expected_seq) = expected_fence_seq
        && live_fence_seq != expected_seq
    {
        return Err(SyncError::LeaseLost(format!(
            "PostgreSQL cleanup fence_seq rotated mid-flight (expected {expected_seq}, observed {live_fence_seq})"
        )));
    }
    Ok(live_fence_seq)
}

async fn lock_and_verify_outbox_meta_fence(
    tx: &Transaction<'_>,
    deadline: std::time::Duration,
    meta_table: &str,
    expected_generation: u64,
) -> SyncResult<()> {
    let sql =
        format!("SELECT \"source_generation\"::text FROM {meta_table} WHERE \"id\" = 1 FOR UPDATE");
    let row = run_pg(
        deadline,
        "lock PostgreSQL sync_outbox_meta fence",
        tx.query_opt(&sql, &[]),
    )
    .await?;
    let Some(row) = row else {
        return Err(SyncError::LeaseLost(
            "sync_outbox_meta singleton fence row is missing".into(),
        ));
    };
    let live_gen = parse_u64_numeric(
        row.get::<_, String>(0).as_str(),
        "sync_outbox_meta.source_generation",
    )?;
    if live_gen == 0 || live_gen != expected_generation {
        return Err(SyncError::LeaseLost(format!(
            "sync_outbox_meta generation mismatch (expected {expected_generation}, observed {live_gen})"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::models::{EventScope, LeaseEpoch};

    #[test]
    fn ack_proof_and_target_receipt_reject_zero_gen_zero_fence_and_empty_holder() {
        let scope = EventScope {
            pipeline_id: "p1".into(),
            source_node_id: "pg".into(),
            source_generation: 2,
        };
        let valid_ctx = ApplyContext {
            scope: scope.clone(),
            lease_epoch: LeaseEpoch(1),
        };
        let acked = AckedEvents::new(valid_ctx.clone(), 7, vec![1, 2]).unwrap();
        assert!(matches!(
            PgSourceAckProof::issue_from_acker_tx(acked.clone(), "".into(), 1, Some(3)),
            Err(SyncError::LeaseLost(_))
        ));
        assert!(matches!(
            PgSourceAckProof::issue_from_acker_tx(acked.clone(), "holder".into(), 0, Some(3)),
            Err(SyncError::LeaseLost(_))
        ));

        let zero_gen_ctx = ApplyContext {
            scope: EventScope {
                source_generation: 0,
                ..scope
            },
            lease_epoch: LeaseEpoch(1),
        };
        let zero_acked = AckedEvents::new(zero_gen_ctx, 7, vec![1]).unwrap();
        assert!(matches!(
            PgSourceAckProof::issue_from_acker_tx(zero_acked, "holder".into(), 1, Some(3)),
            Err(SyncError::LeaseLost(_))
        ));

        let proof =
            PgSourceAckProof::issue_from_acker_tx(acked, "holder".into(), 4, Some(5)).unwrap();
        assert!(matches!(
            PgTargetCleanupReceipt::from_committed_target_tx(&proof, 0, 2),
            Err(SyncError::LeaseLost(_))
        ));
        let receipt = PgTargetCleanupReceipt::from_committed_target_tx(&proof, 9, 2).unwrap();
        assert_eq!(receipt.source_fence_seq(), 4);
        assert_eq!(receipt.target_fence_seq(), 9);
        assert_eq!(receipt.deleted_applied_rows(), 2);
    }
}
