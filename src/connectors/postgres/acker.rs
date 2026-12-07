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
    lease::PgLease,
    pool::run_pg,
    reader::pg_event_id,
    schema::{DEAD_LETTER_TABLE, OUTBOX_META_TABLE, OUTBOX_TABLE, quote_qualified_pg_table},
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
        lock_meta_for_update(&source_tx, timeout, &meta, &generation).await?;
        let pending = source_ack_pending(&source_tx, timeout, &outbox, &scope, &ids).await?;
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
            run_pg(
                timeout,
                "advance PostgreSQL ACK high watermark",
                source_tx.execute(
                    &format!(
                        "UPDATE {meta} SET high_water_mark = greatest(high_water_mark, $2::bigint)
                    WHERE id = 1 AND source_generation = $1::text::numeric"
                    ),
                    &[&generation, max],
                ),
            )
            .await?;
        }
        run_pg(timeout, "commit PostgreSQL ACK", source_tx.commit()).await?;
        run_mysql(
            epoch_timeout,
            "release MySQL ACK evidence row locks",
            target_tx.commit(),
        )
        .await
    }

    pub async fn schedule_retry(
        &mut self,
        event: EventIdentity,
        delay: Duration,
        error: &SyncError,
    ) -> SyncResult<()> {
        if delay > MAX_RETRY_DELAY {
            return Err(SyncError::ConfigurationError(
                "PostgreSQL retry exceeds 24 hours".into(),
            ));
        }
        self.update_status(event, StatusUpdate::Retry { delay, error })
            .await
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
                "SELECT status FROM {outbox} WHERE id = $1 AND capture_generation = $2::text::numeric FOR UPDATE"
            ), &[&id, &generation])).await?.ok_or_else(|| lost("PostgreSQL transition event is absent or stale"))?;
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
            StatusUpdate::Retry { delay, error } => (0_i16, 1, delay, Some(error)),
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
        run_mysql(
            target_timeout,
            "release MySQL transition fence",
            target_tx.commit(),
        )
        .await
    }
}

enum StatusUpdate<'a> {
    Retry {
        delay: Duration,
        error: &'a SyncError,
    },
    Pause(&'a SyncError),
    Resume,
    DeadLetter(&'a SyncError),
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
    generation: &str,
) -> SyncResult<()> {
    let row = run_pg(timeout, "lock PostgreSQL high watermark for ACK", tx.query_opt(
        &format!("SELECT 1 FROM {meta} WHERE id = 1 AND source_generation = $1::text::numeric FOR NO KEY UPDATE"),
        &[&generation],
    )).await?;
    if row.is_none() {
        return Err(lost("PostgreSQL ACK generation is unavailable"));
    }
    Ok(())
}

async fn source_ack_pending(
    tx: &Transaction<'_>,
    timeout: Duration,
    outbox: &str,
    scope: &EventScope,
    ids: &[i64],
) -> SyncResult<Vec<i64>> {
    let rows = run_pg(
        timeout,
        "lock exact PostgreSQL ACK candidates",
        tx.query(
            &format!(
                "SELECT id, status, origin_node_id FROM {outbox} WHERE id = ANY($1)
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
        if row.get::<_, &str>(2) != scope.source_node_id {
            return Err(SyncError::InvalidEventOrigin(
                "cannot ACK a PostgreSQL event of foreign origin".into(),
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
        let placeholders = vec!["?"; ids.len()].join(", ");
        let sql = format!(
            "SELECT event_id FROM sync_applied_events
            WHERE BINARY pipeline_id = BINARY ? AND BINARY source_node_id = BINARY ?
              AND source_generation = ? AND ack_ready = 1 AND event_id IN ({placeholders})
            ORDER BY event_id FOR UPDATE"
        );
        let mut params = vec![
            Value::from(scope.pipeline_id.as_str()),
            Value::from(scope.source_node_id.as_str()),
            Value::UInt(scope.source_generation),
        ];
        params.extend(ids.iter().map(|&id| Value::UInt(id as u64)));
        let exact = run_mysql(
            deadline,
            "lock MySQL ACK-ready event records",
            tx.exec::<u64, _, _>(sql, Params::Positional(params)),
        )
        .await?;
        let engine = run_mysql(deadline, "verify MySQL ACK ledger storage engine", tx.query_first::<String, _>(
            "SELECT ENGINE FROM information_schema.TABLES WHERE BINARY TABLE_SCHEMA = BINARY DATABASE()
             AND BINARY TABLE_NAME = 'sync_applied_events' AND TABLE_TYPE = 'BASE TABLE'",
        )).await?;
        if engine.as_deref() != Some("InnoDB")
            || !exact.into_iter().eq(ids.iter().map(|&id| id as u64))
        {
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
