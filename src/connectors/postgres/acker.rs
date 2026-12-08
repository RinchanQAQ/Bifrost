//! Lease-bound source acknowledgements and exact PostgreSQL outbox state transitions.

use std::{collections::BTreeSet, time::Duration};

use mysql_async::{Params, Transaction as MySqlTransaction, TxOpts, Value, prelude::Queryable};
use tokio_postgres::{IsolationLevel, Transaction};

use crate::connectors::mysql55::run as run_mysql;
use crate::core::{
    errors::{SyncError, SyncResult},
    models::{EventIdentity, EventScope},
};

use super::{
    CleanupTargetEndpoint, PgPurgeCandidates, PgSourceAckProof, PgTargetCleanupReceipt,
    lease::PgLease,
    pool::run_pg,
    reader::pg_event_id,
    schema::{
        DEAD_LETTER_TABLE, OUTBOX_META_TABLE, OUTBOX_TABLE, PIPELINE_STATE_TABLE, is_valid_node_id,
        quote_qualified_pg_table, validate_node_id_lease, validate_scope_id_lease,
    },
};

const MAX_ACK_BATCH: usize = 256;
const MAX_RETRY_DELAY: Duration = Duration::from_secs(24 * 60 * 60);

/// Source writes borrow the active lease and use its dedicated PostgreSQL connection.
pub struct PgAcker<'lease> {
    lease: &'lease mut PgLease,
}

impl<'lease> PgAcker<'lease> {
    pub fn new(lease: &'lease mut PgLease) -> Self {
        Self { lease }
    }

    /// The caller selects IDs. Only durable, ACK-ready MySQL records under the active
    /// InnoDB fence authorize a first ACK. A dedup record alone can represent pending repair.
    pub async fn ack_events(&mut self, events: &[EventIdentity]) -> SyncResult<()> {
        if events.is_empty() {
            return Ok(());
        }
        let scope = self.lease.context().scope.clone();
        let expected_peer = self.lease.scope().peer_node_id.clone();
        let ids = exact_ids(events, &scope)?;
        let schema = self.lease.managed_schema().to_owned();
        let outbox = quote_qualified_pg_table(&schema, OUTBOX_TABLE)?;
        let meta = quote_qualified_pg_table(&schema, OUTBOX_META_TABLE)?;
        let epoch_timeout = self.lease.mysql_timeout();
        let mut target = self.lease.mysql_connection().await?;
        let mut target_tx = run_mysql(
            epoch_timeout,
            "begin MySQL ACK evidence transaction",
            target.start_transaction(TxOpts::default()),
        )
        .await?;
        self.lease.lock_mysql_fence(&mut target_tx).await?;

        let generation = scope.source_generation.to_string();
        let (source_tx, timeout) = self
            .lease
            .source_transaction(IsolationLevel::ReadCommitted)
            .await?;
        lock_meta_for_update(&source_tx, timeout, &meta, &scope, &expected_peer).await?;
        let pending =
            source_ack_pending(&source_tx, timeout, &outbox, &scope, &expected_peer, &ids).await?;
        let verified = verify_target_ack(&mut target_tx, epoch_timeout, &scope, &pending).await?;
        if !verified.ids.is_empty() {
            let updated = run_pg(
                timeout,
                "ACK precisely verified PostgreSQL outbox rows",
                source_tx.execute(
                    &format!(
                        "UPDATE {outbox} SET status = 1, acked_at = clock_timestamp()
                    WHERE capture_generation = $1::text::numeric AND status = 0 AND id = ANY($2)"
                    ),
                    &[&generation, &verified.ids],
                ),
            )
            .await?;
            if updated != verified.ids.len() as u64 {
                return Err(lost("PostgreSQL ACK set changed before update"));
            }
            let max = verified
                .ids
                .last()
                .expect("the verified exact ID set is nonempty");
            let meta_updated = run_pg(
                timeout,
                "advance PostgreSQL ACK high watermark",
                source_tx.execute(
                    &format!(
                        "UPDATE {meta} SET high_water_mark = greatest(high_water_mark, $2::bigint)
                    WHERE id = 1 AND source_generation = $1::text::numeric
                      AND pipeline_id = $3 AND source_node_id = $4 AND target_node_id = $5"
                    ),
                    &[
                        &generation,
                        max,
                        &scope.pipeline_id,
                        &scope.source_node_id,
                        &expected_peer,
                    ],
                ),
            )
            .await?;
            if meta_updated != 1 {
                return Err(lost(
                    "PostgreSQL sync_outbox_meta binding changed before watermark update",
                ));
            }
        }
        run_pg(timeout, "commit PostgreSQL ACK", source_tx.commit()).await?;
        self.release_after_source_commit(target_tx).await;
        Ok(())
    }

    /// Reuse the observed attempt count when replaying a retry with an uncertain outcome.
    pub async fn schedule_retry(
        &mut self,
        event: EventIdentity,
        expected_attempts: u32,
        delay: Duration,
        error: &SyncError,
    ) -> SyncResult<()> {
        if delay > MAX_RETRY_DELAY {
            return Err(SyncError::ConfigurationError(
                "PostgreSQL retry exceeds 24 hours".into(),
            ));
        }
        self.update_status(
            event,
            StatusUpdate::Retry {
                expected_attempts,
                delay,
                error,
            },
        )
        .await
    }

    pub async fn pending_attempts(&mut self, event: EventIdentity) -> SyncResult<u32> {
        let source_scope = self.lease.scope().clone();
        let id = exact_ids(&[event], &self.lease.context().scope)?[0];
        let outbox = quote_qualified_pg_table(self.lease.managed_schema(), OUTBOX_TABLE)?;
        self.lease.heartbeat().await?;
        let (tx, timeout) = self
            .lease
            .source_transaction(IsolationLevel::ReadCommitted)
            .await?;
        let row = run_pg(timeout, "read pending PostgreSQL retry version", tx.query_opt(
            &format!("SELECT attempts, origin_node_id, peer_node_id FROM {outbox} WHERE id = $1 AND status = 0 AND capture_generation = $2::text::numeric"),
            &[&id, &event.source_generation.to_string()],
        )).await?.ok_or_else(|| lost("PostgreSQL retry event is not pending in this generation"))?;
        let origin_node_id: &str = row.get(1);
        let peer_node_id: &str = row.get(2);
        if !is_valid_node_id(origin_node_id)
            || origin_node_id != source_scope.source_node_id
            || !is_valid_node_id(peer_node_id)
            || peer_node_id != source_scope.peer_node_id
        {
            return Err(SyncError::InvalidEventOrigin(
                "PostgreSQL retry event has empty or mismatched node identity".into(),
            ));
        }
        let attempts = u32::try_from(row.get::<_, i32>(0))
            .map_err(|_| lost("invalid PostgreSQL retry version"))?;
        run_pg(timeout, "finish PostgreSQL retry version read", tx.commit()).await?;
        Ok(attempts)
    }

    pub async fn pause(&mut self, event: EventIdentity, error: &SyncError) -> SyncResult<()> {
        self.update_status(event, StatusUpdate::Pause(error)).await
    }

    pub async fn resume(&mut self, event: EventIdentity) -> SyncResult<()> {
        self.update_status(event, StatusUpdate::Resume).await
    }

    pub async fn dead_letter(&mut self, event: EventIdentity, error: &SyncError) -> SyncResult<()> {
        self.update_status(event, StatusUpdate::DeadLetter(error))
            .await
    }

    async fn update_status(
        &mut self,
        event: EventIdentity,
        transition: StatusUpdate<'_>,
    ) -> SyncResult<()> {
        let scope = self.lease.context().scope.clone();
        let expected_peer = self.lease.scope().peer_node_id.clone();
        let schema = self.lease.managed_schema().to_owned();
        let [id] = exact_ids(&[event], &scope)?[..] else {
            return Err(lost(
                "PostgreSQL transition requires precisely one event ID",
            ));
        };
        let generation = scope.source_generation.to_string();
        let outbox = quote_qualified_pg_table(&schema, OUTBOX_TABLE)?;
        let target_timeout = self.lease.mysql_timeout();
        let mut target = self.lease.mysql_connection().await?;
        let mut target_tx = run_mysql(
            target_timeout,
            "start MySQL fence transaction for PostgreSQL transition",
            target.start_transaction(TxOpts::default()),
        )
        .await?;
        self.lease.lock_mysql_fence(&mut target_tx).await?;
        let (tx, timeout) = self
            .lease
            .source_transaction(IsolationLevel::ReadCommitted)
            .await?;

        let current = run_pg(timeout, "lock exact PostgreSQL outbox row",
            tx.query_opt(&format!(
                "SELECT status, attempts, origin_node_id, peer_node_id FROM {outbox} WHERE id = $1 AND capture_generation = $2::text::numeric FOR UPDATE"
            ), &[&id, &generation])).await?.ok_or_else(|| lost("PostgreSQL transition event is absent or stale"))?;
        let row_origin: &str = current.get(2);
        let row_peer: &str = current.get(3);
        if !is_valid_node_id(row_origin)
            || row_origin != scope.source_node_id
            || !is_valid_node_id(row_peer)
            || row_peer != expected_peer
        {
            return Err(SyncError::InvalidEventOrigin(
                "PostgreSQL outbox transition event has empty or mismatched node identity".into(),
            ));
        }
        let previous_attempts = current.get::<_, i32>(1);
        let current = current.get::<_, i16>(0);
        let expected = match transition {
            StatusUpdate::Resume => 3,
            _ => 0,
        };
        if current != expected {
            return Err(lost(
                "PostgreSQL outbox state does not permit the requested transition",
            ));
        }

        let (status, attempts, delay, error) = match transition {
            StatusUpdate::Retry {
                expected_attempts,
                delay,
                error,
            } => {
                if u32::try_from(previous_attempts).ok() != Some(expected_attempts) {
                    return Err(SyncError::ConflictPending(
                        "PostgreSQL retry version has already changed".into(),
                    ));
                }
                (0_i16, 1, delay, Some(error))
            }
            StatusUpdate::Pause(error) => (3, 0, Duration::ZERO, Some(error)),
            StatusUpdate::Resume => (0, 0, Duration::ZERO, None),
            StatusUpdate::DeadLetter(error) => {
                let dead = quote_qualified_pg_table(&schema, DEAD_LETTER_TABLE)?;
                write_dead_letter(&tx, timeout, &dead, &outbox, &scope, id, error).await?;
                (2, 1, Duration::ZERO, Some(error))
            }
        };
        let error = error.map(error_message);
        run_pg(
            timeout,
            "transition exactly one PostgreSQL outbox event",
            tx.execute(
                &format!(
                    "UPDATE {outbox} SET status = $3, attempts = attempts + $4,
                next_attempt_at = clock_timestamp() + $5 * INTERVAL '1 second', last_error = $6
                WHERE id = $1 AND capture_generation = $2::text::numeric"
                ),
                &[
                    &id,
                    &generation,
                    &status,
                    &attempts,
                    &delay.as_secs_f64(),
                    &error,
                ],
            ),
        )
        .await?;
        run_pg(timeout, "commit PostgreSQL outbox transition", tx.commit()).await?;
        self.release_after_source_commit(target_tx).await;
        Ok(())
    }

    async fn release_after_source_commit(&mut self, tx: MySqlTransaction<'_>) {
        let result = run_mysql(
            self.lease.mysql_timeout(),
            "release read-only MySQL fence after PostgreSQL commit",
            tx.rollback(),
        )
        .await;
        if let Err(error) = result {
            self.lease.invalidate();
            tracing::warn!(%error, "PostgreSQL source mutation committed before MySQL fence release failed");
        }
    }

    /// Selects exact ACKs on the PG lease connection while the live MySQL endpoint
    /// and epoch are locked. Shared cleanup protects the full-table maximum ID.
    pub async fn select_pg_mysql_purge_candidates(
        &mut self,
        retention_days: u32,
        limit: usize,
    ) -> SyncResult<PgPurgeCandidates> {
        let context = self.lease.context().clone();
        let holder = self.lease.holder_id().to_owned();
        let endpoint = CleanupTargetEndpoint::MySql(self.lease.mysql_endpoint().clone());
        let cleanup = self.lease.cleanup();
        let deadline = self.lease.mysql_timeout();
        let mut mysql = self.lease.mysql_connection().await?;
        let mut tx = run_mysql(
            deadline,
            "begin MySQL fence for PG cleanup candidates",
            mysql.start_transaction(TxOpts::default()),
        )
        .await?;
        self.lease.lock_mysql_fence(&mut tx).await?;
        let candidates = cleanup
            .select_pg_outbox_purge_candidates(
                self.lease.cleanup_connection().await?,
                &context,
                &endpoint,
                &holder,
                retention_days,
                limit.min(MAX_ACK_BATCH),
            )
            .await?;
        if let Err(error) = run_mysql(
            deadline,
            "release MySQL fence after PG cleanup selection",
            tx.rollback(),
        )
        .await
        {
            self.lease.invalidate();
            return Err(error);
        }
        Ok(candidates)
    }

    /// Commits exact MySQL dedup deletions before issuing the shared target receipt.
    /// Missing dedup rows are replay-safe. Present unready rows block the batch.
    pub async fn purge_mysql_applied_events(
        &mut self,
        proof: &PgSourceAckProof,
    ) -> SyncResult<PgTargetCleanupReceipt> {
        let endpoint = self.lease.mysql_endpoint().clone();
        if proof.target_endpoint() != &CleanupTargetEndpoint::MySql(endpoint.clone())
            || proof.context() != self.lease.context()
            || proof.holder_id() != self.lease.holder_id()
        {
            return Err(lost(
                "source ACK proof does not match the active PG to MySQL direction",
            ));
        }
        let schema = self.lease.managed_schema().to_owned();
        let deadline = self.lease.mysql_timeout();
        let mut mysql = self.lease.mysql_connection().await?;
        let mut tx = run_mysql(
            deadline,
            "begin MySQL deduplication purge",
            mysql.start_transaction(TxOpts::default()),
        )
        .await?;
        let fence = self.lease.lock_mysql_fence(&mut tx).await?;
        let (source_tx, source_timeout) = self
            .lease
            .source_transaction(IsolationLevel::ReadCommitted)
            .await?;
        verify_cleanup_source(&source_tx, source_timeout, &schema, proof).await?;
        let deleted =
            purge_target_ids(&mut tx, deadline, &proof.context().scope, proof.event_ids()).await?;
        run_mysql(deadline, "commit MySQL deduplication purge", tx.commit()).await?;
        run_pg(
            source_timeout,
            "release PostgreSQL source proof locks",
            source_tx.commit(),
        )
        .await?;
        PgTargetCleanupReceipt::from_committed_mysql_target_tx(
            proof,
            endpoint,
            fence,
            proof.context().scope.source_generation,
            deleted,
        )
    }

    /// Rechecks the target receipt and the original PG ACK, retention and sentinel
    /// predicates before deleting any source rows.
    pub async fn purge_pg_mysql_outbox_acked(
        &mut self,
        receipt: &PgTargetCleanupReceipt,
    ) -> SyncResult<u64> {
        let context = self.lease.context().clone();
        let holder = self.lease.holder_id().to_owned();
        let endpoint = CleanupTargetEndpoint::MySql(self.lease.mysql_endpoint().clone());
        if receipt.target_endpoint() != &endpoint {
            return Err(lost(
                "cleanup receipt has a different MySQL target endpoint identity",
            ));
        }
        let cleanup = self.lease.cleanup();
        let mysql_config = self.lease.mysql_config().clone();
        let mut mysql = self.lease.mysql_connection().await?;
        let outcome = cleanup
            .purge_pg_outbox_acked_with_mysql_target(
                self.lease.cleanup_connection().await?,
                &mut mysql,
                &mysql_config,
                None,
                &context,
                &endpoint,
                &holder,
                receipt,
            )
            .await;
        if matches!(outcome, Err(SyncError::LeaseLost(_))) {
            self.lease.invalidate();
        }
        outcome
    }
}

enum StatusUpdate<'a> {
    Retry {
        expected_attempts: u32,
        delay: Duration,
        error: &'a SyncError,
    },
    Pause(&'a SyncError),
    Resume,
    DeadLetter(&'a SyncError),
}

async fn verify_cleanup_source(
    tx: &Transaction<'_>,
    deadline: Duration,
    schema: &str,
    proof: &PgSourceAckProof,
) -> SyncResult<()> {
    let state = quote_qualified_pg_table(schema, PIPELINE_STATE_TABLE)?;
    let outbox = quote_qualified_pg_table(schema, OUTBOX_TABLE)?;
    let source = proof.source_endpoint();
    let context = proof.context();
    let epoch = i64::try_from(context.lease_epoch.0)
        .map_err(|_| lost("cleanup lease epoch exceeds PostgreSQL range"))?;
    let live = run_pg(deadline, "revalidate the PG source fence before MySQL deletion", tx.query_opt(
        &format!("SELECT s.system_identifier, current_database() FROM pg_control_system() s CROSS JOIN {state} f
            WHERE f.pipeline_id = $1 AND f.source_node_id = $2 AND f.target_node_id = $3
              AND f.source_generation = $4::text::numeric AND f.lease_epoch = $5
              AND f.holder_id = $6 AND f.fence_seq = $7 FOR SHARE OF f"),
        &[&context.scope.pipeline_id, &context.scope.source_node_id, &proof.target_node_id(),
            &context.scope.source_generation.to_string(), &epoch, &proof.holder_id(), &proof.source_fence_seq()],
    )).await?;
    if !live.is_some_and(|row| {
        row.get::<_, i64>(0) == source.system_identifier()
            && row.get::<_, &str>(1) == source.database_name()
            && source.managed_schema() == schema
            && source.node_id() == context.scope.source_node_id
    }) {
        return Err(lost(
            "cleanup proof no longer matches the locked PostgreSQL source endpoint",
        ));
    }
    if proof.event_ids().len() > MAX_ACK_BATCH {
        return Err(SyncError::PayloadLimitExceeded(
            "PostgreSQL cleanup exceeds the exact-ID batch limit".into(),
        ));
    }
    let ids = proof
        .event_ids()
        .iter()
        .copied()
        .map(pg_event_id)
        .collect::<SyncResult<Vec<_>>>()?;
    let retention = i32::try_from(proof.retention_days())
        .map_err(|_| lost("cleanup retention exceeds the PostgreSQL interval range"))?;
    let rows = run_pg(deadline, "lock and recheck each PG ACK before MySQL deletion", tx.query(
        &format!("SELECT id FROM {outbox} WHERE id = ANY($1) AND capture_generation = $2::text::numeric
             AND origin_node_id = $4 AND peer_node_id = $5
             AND status = 1 AND acked_at <= now() - make_interval(days => $3)
             AND id < (SELECT max(id) FROM {outbox}) ORDER BY id FOR SHARE"),
        &[&ids, &context.scope.source_generation.to_string(), &retention, &context.scope.source_node_id, &proof.target_node_id()],
    )).await?;
    if rows.len() != ids.len() {
        return Err(lost(
            "cleanup proof no longer has every exact eligible PostgreSQL ACK",
        ));
    }
    Ok(())
}

async fn purge_target_ids(
    tx: &mut MySqlTransaction<'_>,
    deadline: Duration,
    scope: &EventScope,
    ids: &[u64],
) -> SyncResult<u64> {
    if ids.is_empty() {
        return Ok(0);
    }
    let filter = mysql_exact_ids_filter(ids.len());
    let args = mysql_exact_ids_args(scope, ids.iter().copied());
    let existing = run_mysql(deadline, "lock exact MySQL dedup rows for purge", tx.exec::<(u64, u8), _, _>(
        format!("SELECT event_id, ack_ready FROM sync_applied_events WHERE {filter} ORDER BY event_id FOR UPDATE"), args.clone(),
    )).await?;
    verify_target_ledger_engine(tx, deadline).await?;
    if existing.iter().any(|&(_, ready)| ready != 1) {
        return Err(SyncError::ConflictPending(
            "MySQL cleanup found an unfinished target event".into(),
        ));
    }
    run_mysql(
        deadline,
        "delete exact committed MySQL dedup rows",
        tx.exec_drop(
            format!("DELETE FROM sync_applied_events WHERE {filter} AND ack_ready = 1"),
            args,
        ),
    )
    .await?;
    let deleted = tx.affected_rows();
    if deleted != existing.len() as u64 {
        return Err(lost("locked MySQL dedup rows changed during cleanup"));
    }
    Ok(deleted)
}

fn mysql_exact_ids_filter(count: usize) -> String {
    let placeholders = vec!["?"; count].join(", ");
    format!(
        "pipeline_id = ? AND source_node_id = ?
        AND BINARY pipeline_id = BINARY ? AND BINARY source_node_id = BINARY ?
        AND source_generation = ? AND event_id IN ({placeholders})"
    )
}

fn mysql_exact_ids_args(scope: &EventScope, ids: impl Iterator<Item = u64>) -> Params {
    let mut args = vec![
        Value::from(scope.pipeline_id.as_str()),
        Value::from(scope.source_node_id.as_str()),
        Value::from(scope.pipeline_id.as_str()),
        Value::from(scope.source_node_id.as_str()),
        Value::UInt(scope.source_generation),
    ];
    args.extend(ids.map(Value::UInt));
    Params::Positional(args)
}

async fn verify_target_ledger_engine(
    tx: &mut MySqlTransaction<'_>,
    deadline: Duration,
) -> SyncResult<()> {
    let engine = run_mysql(deadline, "verify MySQL ACK ledger storage engine", tx.query_first::<String, _>(
        "SELECT ENGINE FROM information_schema.TABLES WHERE BINARY TABLE_SCHEMA = BINARY DATABASE()
         AND BINARY TABLE_NAME = 'sync_applied_events' AND TABLE_TYPE = 'BASE TABLE'",
    )).await?;
    if engine.as_deref() != Some("InnoDB") {
        return Err(lost(
            "MySQL applied-event ledger must be an InnoDB base table",
        ));
    }
    Ok(())
}

fn exact_ids(events: &[EventIdentity], scope: &EventScope) -> SyncResult<Vec<i64>> {
    if events.len() > MAX_ACK_BATCH {
        return Err(SyncError::PayloadLimitExceeded(
            "PostgreSQL source transition batch exceeds 256 IDs".into(),
        ));
    }
    let ids = events
        .iter()
        .map(|event| {
            if event.source_generation != scope.source_generation {
                return Err(lost(
                    "PostgreSQL event belongs to a stale source generation",
                ));
            }
            pg_event_id(event.event_id)
        })
        .collect::<SyncResult<BTreeSet<_>>>()?;
    if ids.len() != events.len() {
        return Err(lost("PostgreSQL source transition contains repeated IDs"));
    }
    Ok(ids.into_iter().collect())
}

async fn lock_meta_for_update(
    tx: &Transaction<'_>,
    timeout: Duration,
    meta: &str,
    scope: &EventScope,
    expected_peer_node_id: &str,
) -> SyncResult<()> {
    validate_scope_id_lease(&scope.pipeline_id, "scope.pipeline_id")?;
    validate_node_id_lease(&scope.source_node_id, "scope.source_node_id")?;
    validate_node_id_lease(expected_peer_node_id, "expected_peer_node_id")?;
    let generation = scope.source_generation.to_string();
    let row = run_pg(
        timeout,
        "lock PostgreSQL high watermark for ACK",
        tx.query_opt(
            &format!(
                "SELECT \"pipeline_id\", \"source_node_id\", \"target_node_id\"
                 FROM {meta}
                 WHERE id = 1 AND source_generation = $1::text::numeric
                 FOR NO KEY UPDATE"
            ),
            &[&generation],
        ),
    )
    .await?
    .ok_or_else(|| lost("PostgreSQL ACK generation is unavailable"))?;
    let live_pipeline: &str = row.get(0);
    let live_source: &str = row.get(1);
    let live_target: &str = row.get(2);
    validate_scope_id_lease(live_pipeline, "sync_outbox_meta.pipeline_id")?;
    validate_node_id_lease(live_source, "sync_outbox_meta.source_node_id")?;
    validate_node_id_lease(live_target, "sync_outbox_meta.target_node_id")?;
    if live_pipeline != scope.pipeline_id
        || live_source != scope.source_node_id
        || live_target != expected_peer_node_id
    {
        return Err(lost(
            "PostgreSQL sync_outbox_meta link binding does not match active lease scope",
        ));
    }
    Ok(())
}

async fn source_ack_pending(
    tx: &Transaction<'_>,
    timeout: Duration,
    outbox: &str,
    scope: &EventScope,
    expected_peer_node_id: &str,
    ids: &[i64],
) -> SyncResult<Vec<i64>> {
    let rows = run_pg(
        timeout,
        "lock exact PostgreSQL ACK candidates",
        tx.query(
            &format!(
                "SELECT id, status, origin_node_id, peer_node_id FROM {outbox} WHERE id = ANY($1)
            AND capture_generation = $2::text::numeric ORDER BY id FOR UPDATE"
            ),
            &[&ids, &scope.source_generation.to_string()],
        ),
    )
    .await?;
    if rows.len() != ids.len() {
        return Err(lost("some PostgreSQL ACK events are absent or stale"));
    }
    let mut pending = Vec::new();
    for row in rows {
        let origin: &str = row.get(2);
        let peer: &str = row.get(3);
        if !is_valid_node_id(origin) || origin != scope.source_node_id {
            return Err(SyncError::InvalidEventOrigin(
                "cannot ACK a PostgreSQL event of empty or foreign origin".into(),
            ));
        }
        if !is_valid_node_id(peer) || peer != expected_peer_node_id {
            return Err(SyncError::InvalidEventOrigin(
                "cannot ACK a PostgreSQL event with empty or mismatched peer_node_id".into(),
            ));
        }
        match row.get::<_, i16>(1) {
            0 => pending.push(row.get(0)),
            1 => {}
            _ => {
                return Err(lost(
                    "only pending or already ACKed PostgreSQL events can be acknowledged",
                ));
            }
        }
    }
    Ok(pending)
}

/// The private proof borrows the MySQL transaction that locked the persisted readiness records.
struct LockedTargetAck<'tx, 'conn> {
    ids: &'tx [i64],
    _transaction: &'tx mut MySqlTransaction<'conn>,
}

async fn verify_target_ack<'tx, 'conn: 'tx>(
    tx: &'tx mut MySqlTransaction<'conn>,
    deadline: Duration,
    scope: &EventScope,
    ids: &'tx [i64],
) -> SyncResult<LockedTargetAck<'tx, 'conn>> {
    if !ids.is_empty() {
        let filter = mysql_exact_ids_filter(ids.len());
        let sql = format!(
            "SELECT event_id FROM sync_applied_events WHERE {filter}
            AND ack_ready = 1 ORDER BY event_id FOR UPDATE"
        );
        let params = mysql_exact_ids_args(scope, ids.iter().map(|&id| id as u64));
        let exact = run_mysql(
            deadline,
            "lock MySQL ACK-ready event records",
            tx.exec::<u64, _, _>(sql, params),
        )
        .await?;
        verify_target_ledger_engine(tx, deadline).await?;
        if !exact.into_iter().eq(ids.iter().map(|&id| id as u64)) {
            return Err(SyncError::ConflictPending(
                "target lacks exact committed MySQL ACK-ready rows".into(),
            ));
        }
    }
    Ok(LockedTargetAck {
        ids,
        _transaction: tx,
    })
}

async fn write_dead_letter(
    tx: &Transaction<'_>,
    timeout: Duration,
    dead: &str,
    outbox: &str,
    scope: &EventScope,
    id: i64,
    error: &SyncError,
) -> SyncResult<()> {
    let count = run_pg(timeout, "write PostgreSQL dead letter in the source transaction", tx.execute(
        &format!("INSERT INTO {dead} (pipeline_id, source_node_id, source_generation, event_id,
            origin_node_id, table_name, op_type, old_pk_payload, new_pk_payload, old_row_payload, new_row_payload,
            error_class, error_message, attempts)
          SELECT $1, $2, capture_generation, id, origin_node_id, table_name, op_type, old_pk_payload,
            new_pk_payload, old_row_payload, new_row_payload, $3, $4, attempts + 1
          FROM {outbox} WHERE id = $5 AND capture_generation = $6::text::numeric AND status = 0"),
        &[&scope.pipeline_id, &scope.source_node_id, &format!("{:?}", error.retry_disposition()),
            &error_message(error), &id, &scope.source_generation.to_string()],
    )).await?;
    if count != 1 {
        return Err(lost(
            "PostgreSQL dead letter could not persist its exact source event",
        ));
    }
    Ok(())
}

fn error_message(error: &SyncError) -> String {
    error
        .to_string()
        .chars()
        .filter(|&character| character != '\0')
        .take(2048)
        .collect()
}

fn lost(reason: &str) -> SyncError {
    SyncError::LeaseLost(reason.into())
}
