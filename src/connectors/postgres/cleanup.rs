//! Coordinated exact-ACK cleanup for PostgreSQL system ledgers (`SPEC.md` §8.1.1 / GAP-04,
//! `PLAN.md` Milestone 3.2).
//!
//! Strictly forbids deriving cleanup sets from `MAX(id)`, `MAX(event_id)`, high-water marks,
//! or time ranges alone. Every target cleanup deletes only the proven `AckedEvents` IDs under
//! an active generation + lease_epoch fence on `sync_pipeline_state FOR UPDATE`, preserving
//! `event_id_high_watermark` monotonically.

use rust_decimal::Decimal;

use crate::core::errors::{SyncError, SyncResult};
use crate::core::models::{AckedEvents, ApplyContext, CleanedEvents};

use super::pool::{PgPoolManager, run_pg};
use super::schema::{
    APPLIED_EVENTS_TABLE, OUTBOX_TABLE, PIPELINE_STATE_TABLE, parse_u64_numeric,
    quote_qualified_pg_table,
};

/// Result of one PG source-outbox candidate query under GAP-04 retention + max-ID sentinel rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgPurgeCandidates {
    pub acked: AckedEvents,
    pub protected_max_id: Option<i64>,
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
    /// 1. Verifies `acked.context() == context` and non-zero `(source_generation, lease_epoch)`.
    /// 2. Locks `sync_pipeline_state` `(pipeline_id, source_node_id) FOR UPDATE` and verifies the
    ///    persisted `source_generation` and `lease_epoch` match `context` (else `LeaseLost`).
    /// 3. Deletes strictly the exact proven `(pipeline_id, source_node_id, source_generation,
    ///    event_id)` rows from `sync_applied_events` (idempotent if already removed).
    /// 4. Commits without modifying `event_id_high_watermark` and returns `CleanedEvents` only
    ///    after commit succeeds.
    pub async fn purge_applied_events(
        &self,
        context: &ApplyContext,
        acked: &AckedEvents,
    ) -> SyncResult<CleanedEvents> {
        if acked.context() != context {
            return Err(SyncError::LeaseLost(
                "cleanup candidate scope does not match active PostgreSQL apply context".into(),
            ));
        }
        if context.scope.pipeline_id.trim().is_empty()
            || context.scope.source_node_id.trim().is_empty()
            || context.scope.source_generation == 0
            || context.lease_epoch.0 == 0
        {
            return Err(SyncError::LeaseLost(
                "PostgreSQL coordinated cleanup requires active scope and lease epoch".into(),
            ));
        }
        if acked.event_ids().is_empty() {
            return Ok(CleanedEvents::from_committed_cleanup(acked));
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

        let lock_sql = format!(
            "SELECT \"source_generation\"::text, \"lease_epoch\"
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
            let _ = tx.rollback().await;
            return Err(SyncError::LeaseLost(
                "sync_pipeline_state fence row is missing for cleanup".into(),
            ));
        };
        let live_gen = parse_u64_numeric(
            row.get::<_, String>(0).as_str(),
            "sync_pipeline_state.source_generation",
        )?;
        let live_epoch_i64: i64 = row.get(1);
        let live_epoch = u64::try_from(live_epoch_i64).map_err(|_| {
            SyncError::LeaseLost("negative lease_epoch in sync_pipeline_state".into())
        })?;
        if live_gen != context.scope.source_generation || live_epoch != context.lease_epoch.0 {
            let _ = tx.rollback().await;
            return Err(SyncError::LeaseLost(format!(
                "PostgreSQL cleanup fence mismatch: expected (gen={}, epoch={}), observed (gen={live_gen}, epoch={live_epoch})",
                context.scope.source_generation, context.lease_epoch.0
            )));
        }

        let gen_dec = Decimal::from(context.scope.source_generation);
        let id_decimals: Vec<Decimal> = acked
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
        let delete_res = run_pg(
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
        if let Err(err) = delete_res {
            let _ = tx.rollback().await;
            return Err(err);
        }

        run_pg(
            deadline,
            "commit PostgreSQL fenced cleanup transaction",
            tx.commit(),
        )
        .await?;

        Ok(CleanedEvents::from_committed_cleanup(acked))
    }

    /// Selects PG source outbox purge candidates strictly satisfying `status = 1`, `acked_at`
    /// past `retention_days`, and strictly below `MAX(id)` sentinel (`SPEC.md` §7.1, §8.1.1).
    pub async fn select_pg_outbox_purge_candidates(
        &self,
        context: &ApplyContext,
        retention_days: u32,
        limit: usize,
    ) -> SyncResult<PgPurgeCandidates> {
        if context.scope.pipeline_id.trim().is_empty()
            || context.scope.source_node_id.trim().is_empty()
            || context.scope.source_generation == 0
            || context.lease_epoch.0 == 0
        {
            return Err(SyncError::LeaseLost(
                "PG outbox purge selection requires active scope and lease epoch".into(),
            ));
        }
        if limit == 0 {
            return Ok(PgPurgeCandidates {
                acked: AckedEvents::new(context.clone(), retention_days, Vec::new())?,
                protected_max_id: None,
            });
        }

        let outbox = quote_qualified_pg_table(self.pool.managed_schema(), OUTBOX_TABLE)?;
        let deadline = self.pool.query_timeout();
        let client = self.pool.get_client_with_reconnect().await?;

        let max_sql = format!("SELECT MAX(\"id\") FROM {outbox}");
        let max_row = run_pg(
            deadline,
            "read PG sync_outbox max sentinel ID",
            client.query_one(&max_sql, &[]),
        )
        .await?;
        let protected_max_id: Option<i64> = max_row.get(0);
        let Some(max_id) = protected_max_id else {
            return Ok(PgPurgeCandidates {
                acked: AckedEvents::new(context.clone(), retention_days, Vec::new())?,
                protected_max_id: None,
            });
        };

        let ret_days_i32 = i32::try_from(retention_days).map_err(|_| {
            SyncError::ConfigurationError("retention_days exceeds PostgreSQL interval range".into())
        })?;
        let limit_i64 = i64::try_from(limit).map_err(|_| {
            SyncError::ConfigurationError("purge batch limit exceeds PostgreSQL BIGINT".into())
        })?;
        let gen_dec = Decimal::from(context.scope.source_generation);

        let select_sql = format!(
            "SELECT \"id\"
             FROM {outbox}
             WHERE \"status\" = 1
               AND \"acked_at\" IS NOT NULL
               AND \"acked_at\" <= NOW() - make_interval(days => $1)
               AND (\"capture_generation\" = 0 OR \"capture_generation\" = $2)
               AND \"id\" < $3
             ORDER BY \"acked_at\", \"id\"
             LIMIT $4"
        );
        let rows = run_pg(
            deadline,
            "select PG sync_outbox purge candidates",
            client.query(&select_sql, &[&ret_days_i32, &gen_dec, &max_id, &limit_i64]),
        )
        .await?;
        let mut ids = Vec::with_capacity(rows.len());
        for row in rows {
            let id_i64: i64 = row.get(0);
            let id_u64 = u64::try_from(id_i64).map_err(|_| {
                SyncError::DataConversionError("negative sync_outbox.id observed".into())
            })?;
            ids.push(id_u64);
        }

        Ok(PgPurgeCandidates {
            acked: AckedEvents::new(context.clone(), retention_days, ids)?,
            protected_max_id: Some(max_id),
        })
    }

    /// Removes only the exact `CleanedEvents` IDs from `sync_outbox` on the PG source after the
    /// target side has committed deduplication cleanup, re-checking `status = 1`, retention, and
    /// `id < MAX(id)` sentinel.
    pub async fn purge_pg_outbox_acked(&self, cleaned: &CleanedEvents) -> SyncResult<u64> {
        let acked = cleaned.acked();
        if acked.event_ids().is_empty() {
            return Ok(0);
        }
        let outbox = quote_qualified_pg_table(self.pool.managed_schema(), OUTBOX_TABLE)?;
        let deadline = self.pool.query_timeout();
        let mut client = self.pool.get_client_with_reconnect().await?;

        let ids_i64: Vec<i64> = acked
            .event_ids()
            .iter()
            .copied()
            .map(|id| {
                i64::try_from(id).map_err(|_| {
                    SyncError::DataConversionError("sync_outbox ID exceeds BIGINT".into())
                })
            })
            .collect::<SyncResult<Vec<_>>>()?;
        let ret_days_i32 = i32::try_from(acked.retention_days()).map_err(|_| {
            SyncError::ConfigurationError("retention_days exceeds PostgreSQL interval range".into())
        })?;
        let gen_dec = Decimal::from(acked.context().scope.source_generation);

        let tx = run_pg(
            deadline,
            "begin PG outbox purge transaction",
            client.transaction(),
        )
        .await?;
        let max_sql = format!("SELECT MAX(\"id\") FROM {outbox}");
        let max_id: Option<i64> = run_pg(
            deadline,
            "re-check PG outbox max sentinel before purge",
            tx.query_one(&max_sql, &[]),
        )
        .await?
        .get(0);
        let Some(max_id) = max_id else {
            let _ = tx.rollback().await;
            return Ok(0);
        };

        let delete_sql = format!(
            "DELETE FROM {outbox}
             WHERE \"id\" = ANY($1)
               AND \"id\" < $2
               AND \"status\" = 1
               AND \"acked_at\" IS NOT NULL
               AND \"acked_at\" <= NOW() - make_interval(days => $3)
               AND (\"capture_generation\" = 0 OR \"capture_generation\" = $4)"
        );
        let deleted = run_pg(
            deadline,
            "delete cleaned ACK rows from PG sync_outbox",
            tx.execute(&delete_sql, &[&ids_i64, &max_id, &ret_days_i32, &gen_dec]),
        )
        .await?;
        run_pg(deadline, "commit PG outbox purge", tx.commit()).await?;
        Ok(deleted)
    }
}
