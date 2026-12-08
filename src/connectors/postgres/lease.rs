//! PostgreSQL session advisory lease and reverse-direction MySQL epoch fence.

use std::{fmt::Write, future::Future, time::Duration};

use mysql_async::{Transaction as MySqlTransaction, TxOpts, prelude::Queryable};
use ring::rand::{SecureRandom, SystemRandom};
use tokio_postgres::{GenericClient, IsolationLevel, Transaction};

use crate::connectors::mysql55::{MySql55Connector, run as run_mysql};
use crate::core::{
    errors::{SyncError, SyncResult},
    models::{ApplyContext, EventScope, LeaseEpoch, OutboxWatermark},
};

use super::{
    MySqlEndpointIdentity, PgCoordinatedCleanup, PgDedicatedConnection, PostgresConnector,
    outbox::PgSourceScope,
    pg_pipeline_advisory_lock_key,
    pool::run_pg,
    schema::{
        OUTBOX_META_TABLE, OUTBOX_TABLE, PIPELINE_STATE_TABLE, parse_u64_numeric,
        quote_qualified_pg_table,
    },
    trigger::verify_outbox_owner,
};

const LOCK_PRESENT: &str = "SELECT pg_backend_pid(), EXISTS (
        SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND mode = 'ExclusiveLock'
          AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
          AND pid = pg_backend_pid() AND granted AND classid = $1 AND objid = $2 AND objsubid = 1
    )";
const MYSQL_LOCK_FENCE: &str =
    "SELECT source_generation, lease_epoch, holder_id, event_id_high_watermark, fence_seq
     FROM sync_pipeline_state WHERE pipeline_id = ? AND source_node_id = ?
       AND BINARY pipeline_id = BINARY ? AND BINARY source_node_id = BINARY ?
       AND BINARY target_node_id = BINARY ? FOR UPDATE";

/// An active lease owns a single non-pooled backend. The connection is private and never reconnects.
pub struct PgLease {
    connection: Option<PgDedicatedConnection>,
    source: PostgresConnector,
    mysql: MySql55Connector,
    mysql_endpoint: MySqlEndpointIdentity,
    mysql_fence_seq: i64,
    schema: String,
    scope: PgSourceScope,
    context: ApplyContext,
    holder: String,
    key: i64,
    pid: i32,
}

impl PgLease {
    pub async fn acquire(
        source: &PostgresConnector,
        target: &MySql55Connector,
        scope: PgSourceScope,
    ) -> SyncResult<Self> {
        scope.validate()?;
        let key = pg_pipeline_advisory_lock_key(
            &scope.pipeline_id,
            &scope.source_node_id,
            &scope.peer_node_id,
        )?;
        let mut connection = source.connect_dedicated().await?;
        let deadline = connection.query_timeout();
        let lock = run_pg(
            deadline,
            "acquire PostgreSQL session advisory lease",
            connection.query_one("SELECT pg_backend_pid(), pg_try_advisory_lock($1)", &[&key]),
        )
        .await?;
        if !lock.get::<_, bool>(1) {
            return Err(lost("PostgreSQL source advisory lock is already held"));
        }
        let pid: i32 = lock.get(0);
        let schema = source.pool().managed_schema().to_owned();
        let holder = new_holder()?;
        let mut mysql = target.get_conn().await?;
        let mysql_deadline = target.query_timeout();
        let mut target_tx = run_mysql(
            mysql_deadline,
            "begin MySQL lease takeover",
            mysql.start_transaction(TxOpts::default()),
        )
        .await?;
        let existing = read_mysql_fence(&mut target_tx, mysql_deadline, &scope).await?;
        let mysql_endpoint =
            read_mysql_endpoint(&mut target_tx, mysql_deadline, &scope.peer_node_id).await?;
        if existing.generation != scope.source_generation {
            return Err(lost(
                "MySQL target and PostgreSQL source are in different generations",
            ));
        }
        let next = existing
            .epoch
            .checked_add(1)
            .ok_or_else(|| lost("MySQL lease epoch exhausted"))?;
        let source_tx = run_pg(
            deadline,
            "begin PostgreSQL lease continuity check",
            connection.transaction(),
        )
        .await?;
        verify_pg_lock(&source_tx, deadline, pid, key).await?;
        let watermark = verify_source_continuity(&source_tx, deadline, &schema, &scope).await?;
        if watermark.max_event_id.unwrap_or(0) < existing.high_watermark {
            return Err(lost(
                "PostgreSQL outbox maximum is below the MySQL committed high watermark",
            ));
        }
        mirror_source_fence(&source_tx, deadline, &schema, &scope, next, &holder).await?;
        run_mysql(
            mysql_deadline,
            "issue new MySQL lease epoch",
            target_tx.exec_drop(
                "UPDATE sync_pipeline_state SET lease_epoch = ?, holder_id = ?
             WHERE BINARY pipeline_id = BINARY ? AND BINARY source_node_id = BINARY ?
               AND BINARY target_node_id = BINARY ? AND source_generation = ? AND lease_epoch = ?",
                (
                    next,
                    &holder,
                    &scope.pipeline_id,
                    &scope.source_node_id,
                    &scope.peer_node_id,
                    scope.source_generation,
                    existing.epoch,
                ),
            ),
        )
        .await?;
        if target_tx.affected_rows() != 1 {
            return Err(lost(
                "MySQL lease takeover did not update the locked fence row",
            ));
        }
        verify_pg_lock(&source_tx, deadline, pid, key).await?;
        run_mysql(
            mysql_deadline,
            "commit new MySQL lease epoch",
            target_tx.commit(),
        )
        .await?;
        verify_pg_lock(&source_tx, deadline, pid, key).await?;
        run_pg(
            deadline,
            "commit PostgreSQL source lease fence",
            source_tx.commit(),
        )
        .await?;

        let context = ApplyContext {
            scope: EventScope {
                pipeline_id: scope.pipeline_id.clone(),
                source_node_id: scope.source_node_id.clone(),
                source_generation: scope.source_generation,
            },
            lease_epoch: LeaseEpoch(next),
        };
        Ok(Self {
            connection: Some(connection),
            source: source.clone(),
            mysql: target.clone(),
            mysql_endpoint,
            mysql_fence_seq: existing.fence_seq,
            schema,
            scope,
            context,
            holder,
            key,
            pid,
        })
    }

    pub fn context(&self) -> &ApplyContext {
        &self.context
    }

    pub fn scope(&self) -> &PgSourceScope {
        &self.scope
    }

    pub fn managed_schema(&self) -> &str {
        &self.schema
    }

    pub fn holder_id(&self) -> &str {
        &self.holder
    }

    /// Verifies both ends of the lease. pg_locks confirms the original session lock.
    pub async fn heartbeat(&mut self) -> SyncResult<()> {
        self.pg_heartbeat().await?;
        self.target_heartbeat().await?;
        self.pg_heartbeat().await
    }

    async fn pg_heartbeat(&mut self) -> SyncResult<()> {
        let connection = self
            .connection
            .as_ref()
            .ok_or_else(|| lost("PG lease was invalidated"))?;
        if let Err(error) = verify_pg_lock(
            &**connection,
            connection.query_timeout(),
            self.pid,
            self.key,
        )
        .await
        {
            self.invalidate();
            return Err(error);
        }
        Ok(())
    }

    /// Cancels a target operation if the PG lock is lost. The target operation must also
    /// hold its MySQL fence row through its transaction commit.
    pub async fn while_held<T>(
        &mut self,
        heartbeat_interval: Duration,
        operation: impl Future<Output = SyncResult<T>>,
    ) -> SyncResult<T> {
        if heartbeat_interval.is_zero() {
            return Err(SyncError::ConfigurationError(
                "PG heartbeat interval must be positive".into(),
            ));
        }
        self.heartbeat().await?;
        tokio::pin!(operation);
        loop {
            tokio::select! {
                result = &mut operation => {
                    if matches!(result, Err(SyncError::LeaseLost(_))) {
                        self.invalidate();
                        return result;
                    }
                    self.heartbeat().await?;
                    return result;
                }
                () = tokio::time::sleep(heartbeat_interval) => self.pg_heartbeat().await?,
            }
        }
    }

    async fn target_heartbeat(&mut self) -> SyncResult<()> {
        let result = async {
            let mut connection = self.mysql_connection().await?;
            let deadline = self.mysql_timeout();
            let mut tx = run_mysql(
                deadline,
                "start MySQL fence heartbeat",
                connection.start_transaction(TxOpts::default()),
            )
            .await?;
            self.lock_mysql_fence(&mut tx).await?;
            run_mysql(deadline, "finish MySQL fence heartbeat", tx.commit()).await
        }
        .await;
        if result.is_err() {
            self.invalidate();
        }
        result
    }

    pub async fn source_watermark(&mut self) -> SyncResult<OutboxWatermark> {
        self.heartbeat().await?;
        let scope = self.scope.clone();
        let schema = self.schema.clone();
        let (tx, deadline) = self
            .source_transaction(IsolationLevel::ReadCommitted)
            .await?;
        let watermark = verify_source_continuity(&tx, deadline, &schema, &scope).await?;
        run_pg(
            deadline,
            "commit PostgreSQL watermark observation",
            tx.commit(),
        )
        .await?;
        Ok(watermark)
    }

    pub(crate) async fn source_transaction(
        &mut self,
        isolation: IsolationLevel,
    ) -> SyncResult<(Transaction<'_>, Duration)> {
        // The reader checks both endpoints first. Source writers already hold the
        // MySQL row lock, and a second checkout of that fence would self-deadlock.
        self.pg_heartbeat().await?;
        let connection = self
            .connection
            .as_mut()
            .ok_or_else(|| lost("PG lease was invalidated"))?;
        let deadline = connection.query_timeout();
        let tx = run_pg(
            deadline,
            "begin lease-bound PostgreSQL transaction",
            connection
                .build_transaction()
                .isolation_level(isolation)
                .start(),
        )
        .await?;
        verify_pg_lock(&tx, deadline, self.pid, self.key).await?;
        verify_outbox_owner(&tx, deadline, &self.schema, &self.scope).await?;
        Ok((tx, deadline))
    }

    pub(crate) async fn mysql_connection(&mut self) -> SyncResult<mysql_async::Conn> {
        if self.connection.is_none() {
            return Err(lost("PG lease was invalidated"));
        }
        let result = self.mysql.get_conn().await;
        if result.is_err() {
            self.invalidate();
        }
        result
    }

    pub(crate) fn mysql_timeout(&self) -> Duration {
        self.mysql.query_timeout()
    }

    pub(crate) fn mysql_config(&self) -> &crate::config::NodeConfig {
        self.mysql.config()
    }

    /// Revalidates the exact persistent target fence on a system-owned transaction.
    pub(crate) async fn lock_mysql_fence(
        &mut self,
        tx: &mut MySqlTransaction<'_>,
    ) -> SyncResult<i64> {
        if self.connection.is_none() {
            return Err(lost("PG lease was invalidated"));
        }
        let result = async {
            let deadline = self.mysql_timeout();
            let row = read_mysql_fence(tx, deadline, &self.scope).await?;
            if row.generation != self.scope.source_generation
                || row.epoch != self.context.lease_epoch.0
                || row.holder != self.holder || row.fence_seq != self.mysql_fence_seq
            {
                return Err(lost("MySQL target transaction has a stale generation, epoch, holder or fence sequence"));
            }
            if read_mysql_endpoint(tx, deadline, &self.scope.peer_node_id).await? != self.mysql_endpoint {
                return Err(lost("MySQL target connection has a different physical endpoint"));
            }
            Ok(row.fence_seq)
        }.await;
        if result.is_err() {
            self.invalidate();
        }
        result
    }

    pub(crate) fn mysql_endpoint(&self) -> &MySqlEndpointIdentity {
        &self.mysql_endpoint
    }

    pub(crate) fn cleanup(&self) -> PgCoordinatedCleanup {
        self.source.cleanup()
    }

    pub(crate) async fn cleanup_connection(&mut self) -> SyncResult<&mut PgDedicatedConnection> {
        self.pg_heartbeat().await?;
        self.connection
            .as_mut()
            .ok_or_else(|| lost("PG lease was invalidated"))
    }

    pub(crate) fn invalidate(&mut self) {
        self.connection.take();
    }
}

async fn mirror_source_fence(
    tx: &Transaction<'_>,
    deadline: Duration,
    schema: &str,
    scope: &PgSourceScope,
    epoch: u64,
    holder: &str,
) -> SyncResult<()> {
    let epoch = i64::try_from(epoch)
        .map_err(|_| lost("MySQL lease epoch exceeds the PostgreSQL fence range"))?;
    let state = quote_qualified_pg_table(schema, PIPELINE_STATE_TABLE)?;
    let generation = scope.source_generation.to_string();
    let rows = run_pg(
        deadline,
        "mirror the MySQL epoch in the PostgreSQL source cleanup fence",
        tx.execute(
            &format!(
                "INSERT INTO {state} AS active
            (pipeline_id, source_node_id, target_node_id, source_generation, lease_epoch, holder_id)
            VALUES ($1,$2,$3,$4::text::numeric,$5,$6)
            ON CONFLICT (pipeline_id,source_node_id) DO UPDATE
                SET lease_epoch = EXCLUDED.lease_epoch, holder_id = EXCLUDED.holder_id,
                    fence_seq = active.fence_seq + 1, updated_at = clock_timestamp()
                WHERE active.source_generation = EXCLUDED.source_generation
                  AND active.target_node_id = EXCLUDED.target_node_id
                  AND active.lease_epoch < EXCLUDED.lease_epoch"
            ),
            &[
                &scope.pipeline_id,
                &scope.source_node_id,
                &scope.peer_node_id,
                &generation,
                &epoch,
                &holder,
            ],
        ),
    )
    .await?;
    if rows != 1 {
        return Err(lost(
            "PostgreSQL source cleanup fence disagrees with MySQL takeover",
        ));
    }
    Ok(())
}

async fn read_mysql_endpoint(
    tx: &mut MySqlTransaction<'_>,
    deadline: Duration,
    node: &str,
) -> SyncResult<MySqlEndpointIdentity> {
    let (database, server_id): (Option<String>, u64) = run_mysql(
        deadline,
        "observe the locked MySQL endpoint",
        tx.query_first("SELECT DATABASE(), CAST(@@GLOBAL.server_id AS UNSIGNED)"),
    )
    .await?
    .ok_or_else(|| lost("MySQL endpoint identity was unavailable"))?;
    let database = database
        .filter(|database| Some(database.as_str()) == tx.opts().db_name())
        .ok_or_else(|| lost("MySQL endpoint database differs from its connection configuration"))?;
    // MySQL's managed schema is the actual database used by its unqualified ledgers.
    MySqlEndpointIdentity::from_live_tx(
        server_id,
        tx.opts().ip_or_hostname().to_owned(),
        tx.opts().tcp_port(),
        database.clone(),
        database,
        node.to_owned(),
    )
}

struct MySqlFenceRow {
    generation: u64,
    epoch: u64,
    holder: String,
    high_watermark: u64,
    fence_seq: i64,
}

async fn read_mysql_fence(
    tx: &mut MySqlTransaction<'_>,
    deadline: Duration,
    scope: &PgSourceScope,
) -> SyncResult<MySqlFenceRow> {
    let (generation, epoch, holder, high_watermark, fence_seq) = run_mysql(
        deadline,
        "lock MySQL reverse-direction fence",
        tx.exec_first::<(u64, u64, String, u64, u64), _, _>(
            MYSQL_LOCK_FENCE,
            (
                &scope.pipeline_id,
                &scope.source_node_id,
                &scope.pipeline_id,
                &scope.source_node_id,
                &scope.peer_node_id,
            ),
        ),
    )
    .await?
    .ok_or_else(|| lost("MySQL target has no configured reverse-direction fence"))?;
    verify_innodb_fence(tx, deadline).await?;
    let fence_seq = i64::try_from(fence_seq)
        .ok()
        .filter(|&value| value > 0)
        .ok_or_else(|| lost("MySQL target has an invalid fence sequence"))?;
    Ok(MySqlFenceRow {
        generation,
        epoch,
        holder,
        high_watermark,
        fence_seq,
    })
}

async fn verify_innodb_fence(conn: &mut impl Queryable, deadline: Duration) -> SyncResult<()> {
    let engine = run_mysql(deadline, "verify MySQL fence storage engine", conn.query_first::<String, _>(
        "SELECT ENGINE FROM information_schema.TABLES WHERE BINARY TABLE_SCHEMA = BINARY DATABASE()
           AND BINARY TABLE_NAME = 'sync_pipeline_state' AND TABLE_TYPE = 'BASE TABLE'",
    )).await?;
    if engine.as_deref() != Some("InnoDB") {
        return Err(lost(
            "MySQL reverse pipeline fence must be an InnoDB base table",
        ));
    }
    Ok(())
}

async fn verify_pg_lock(
    client: &impl GenericClient,
    deadline: Duration,
    pid: i32,
    key: i64,
) -> SyncResult<()> {
    let key = key as u64;
    let lock = run_pg(
        deadline,
        "verify PostgreSQL advisory lease heartbeat",
        client.query_one(LOCK_PRESENT, &[&((key >> 32) as u32), &(key as u32)]),
    )
    .await
    .map_err(|error| SyncError::LeaseLost(format!("PostgreSQL lease heartbeat failed: {error}")))?;
    if lock.get::<_, i32>(0) != pid || !lock.get::<_, bool>(1) {
        return Err(lost(
            "PostgreSQL backend identity or advisory lock ownership changed",
        ));
    }
    Ok(())
}

async fn verify_source_continuity(
    tx: &Transaction<'_>,
    deadline: Duration,
    schema: &str,
    scope: &PgSourceScope,
) -> SyncResult<OutboxWatermark> {
    let outbox = quote_qualified_pg_table(schema, OUTBOX_TABLE)?;
    let meta = quote_qualified_pg_table(schema, OUTBOX_META_TABLE)?;
    run_pg(
        deadline,
        "pin PostgreSQL outbox during continuity check",
        tx.batch_execute(&format!("LOCK TABLE ONLY {outbox} IN SHARE MODE")),
    )
    .await?;
    verify_outbox_owner(tx, deadline, schema, scope).await?;
    let row = run_pg(deadline, "inspect PostgreSQL outbox maximum and identity sequence",
        tx.query_one(&format!(
            "SELECT (SELECT max(id) FROM {outbox}),
                (SELECT high_water_mark::text FROM {meta}
                 WHERE id = 1 AND pipeline_id = $2 AND source_node_id = $3 AND target_node_id = $4),
                n.nspname, c.relname,
                s.seqincrement = 1 AND s.seqmin = 1 AND s.seqstart = 1 AND s.seqcache = 1 AND NOT s.seqcycle,
                (SELECT attidentity = 'a' FROM pg_attribute WHERE attrelid = $1::text::regclass
                    AND attname = 'id' AND NOT attisdropped), s.seqmax
             FROM pg_sequence s JOIN pg_class c ON c.oid = s.seqrelid
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE s.seqrelid = pg_get_serial_sequence($1, 'id')::regclass",
        ), &[&outbox, &scope.pipeline_id, &scope.source_node_id, &scope.peer_node_id])).await?;
    let max_id = row.get::<_, Option<i64>>(0);
    let high_raw: Option<String> = row.get(1);
    let high_str = high_raw.ok_or_else(|| {
        lost("PostgreSQL sync_outbox_meta singleton row is missing or unbound to this link")
    })?;
    let high = parse_u64_numeric(&high_str, "high_water_mark")?;
    let max = max_id.map(|id| u64::try_from(id).unwrap_or(0));
    if max_id.is_some_and(|id| id <= 0)
        || max.unwrap_or(0) < high
        || !row.get::<_, bool>(4)
        || row.get::<_, Option<bool>>(5) != Some(true)
    {
        return Err(lost(
            "PostgreSQL outbox maximum or identity definition violates continuity",
        ));
    }
    let sequence = quote_qualified_pg_table(row.get(2), row.get(3))?;
    let seq = run_pg(
        deadline,
        "read PostgreSQL identity sequence position",
        tx.query_one(
            &format!("SELECT last_value, is_called FROM {sequence}"),
            &[],
        ),
    )
    .await?;
    let last = seq.get::<_, i64>(0);
    let called = seq.get::<_, bool>(1);
    let next = if called {
        last.checked_add(1)
    } else {
        Some(last)
    };
    let next = next
        .filter(|&next| next > max_id.unwrap_or(0) && next <= row.get::<_, i64>(6))
        .ok_or_else(|| lost("PostgreSQL identity is exhausted or would reuse an outbox ID"))?;
    Ok(OutboxWatermark {
        source_generation: scope.source_generation,
        max_event_id: max,
        next_event_id: Some(next as u64),
    })
}

fn new_holder() -> SyncResult<String> {
    let mut random = [0_u8; 16];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| lost("could not generate MySQL lease holder identity"))?;
    let mut holder = String::with_capacity(32);
    for byte in random {
        write!(holder, "{byte:02x}").expect("writing to a String cannot fail");
    }
    Ok(holder)
}

fn lost(reason: &str) -> SyncError {
    SyncError::LeaseLost(reason.into())
}
