//! PostgreSQL 18.7 connection pool management, health checks, dedicated connections,
//! and automatic reconnection (`SPEC.md` Section 8, `PLAN.md` Milestone 3.1).

use std::{
    fmt,
    future::Future,
    ops::{Deref, DerefMut},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use deadpool_postgres::{
    Hook, Manager, ManagerConfig, Object, Pool, PoolError, RecyclingMethod, Runtime, TimeoutType,
    Timeouts,
};
use tokio::sync::{Mutex, RwLock};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_postgres::{Client, NoTls};

use crate::config::{DbDriver, NodeConfig, SecretString, TlsConfig, TlsMode};
use crate::core::errors::{ConstraintKind, SyncError, SyncResult, TransactionKind};

const PG_HOST_ALLOWED_MAX_LEN: usize = 255;

/// Runtime metadata observed on an active PostgreSQL connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgServerInfo {
    pub version: String,
    pub major_version: u32,
    pub server_encoding: String,
    pub client_encoding: String,
    pub timezone: String,
    pub database_name: String,
    pub default_collation: String,
    pub current_user: String,
}

#[derive(Debug, Clone)]
struct SessionSettings {
    timezone: Option<String>,
    statement_timeout_ms: u64,
    query_timeout: Duration,
    connect_timeout: Duration,
    acquire_timeout: Duration,
    min_connections: usize,
    max_connections: usize,
}

#[derive(Clone)]
enum PoolState {
    Unconnected,
    Connected(Pool),
    Closed,
}

/// Dedicated non-pooled PostgreSQL client with a supervised background connection driver.
///
/// Used for session-scoped advisory locks (`pg_try_advisory_lock`) and elevated install
/// credentials (`SPEC.md` Section 16.2, `PLAN.md` Section 3.4).
pub struct PgDedicatedConnection {
    client: Option<Client>,
    driver_handle: Option<JoinHandle<()>>,
    query_timeout: Duration,
}

impl fmt::Debug for PgDedicatedConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgDedicatedConnection")
            .field("is_closed", &self.is_closed())
            .finish_non_exhaustive()
    }
}

impl Deref for PgDedicatedConnection {
    type Target = Client;

    fn deref(&self) -> &Self::Target {
        self.client
            .as_ref()
            .expect("PgDedicatedConnection client is active")
    }
}

impl DerefMut for PgDedicatedConnection {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.client
            .as_mut()
            .expect("PgDedicatedConnection client is active")
    }
}

impl PgDedicatedConnection {
    pub fn query_timeout(&self) -> Duration {
        self.query_timeout
    }

    pub fn is_closed(&self) -> bool {
        self.client.as_ref().is_none_or(Client::is_closed)
    }

    /// Explicitly shuts down the dedicated connection and waits briefly for its I/O task.
    pub async fn close(mut self) {
        drop(self.client.take());
        if let Some(handle) = self.driver_handle.take() {
            let _ = timeout(Duration::from_secs(2), handle).await;
        }
    }
}

impl Drop for PgDedicatedConnection {
    fn drop(&mut self) {
        drop(self.client.take());
        if let Some(handle) = self.driver_handle.take() {
            handle.abort();
        }
    }
}

/// Classified counts of idle connection recycle failures observed in `pre_recycle` hooks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PgRecycleFailureCounts {
    pub closed: u64,
    pub timeout: u64,
    pub backend: u64,
}

impl PgRecycleFailureCounts {
    pub fn total(&self) -> u64 {
        self.closed + self.timeout + self.backend
    }
}

/// Manages PostgreSQL pooled connections, health verification, and single-flight reconnection.
#[derive(Clone)]
pub struct PgPoolManager {
    config: Arc<NodeConfig>,
    managed_schema: String,
    runtime_pg_config: tokio_postgres::Config,
    install_pg_config: Option<tokio_postgres::Config>,
    session: SessionSettings,
    state: Arc<RwLock<PoolState>>,
    reconnect_lock: Arc<Mutex<()>>,
    pool_epoch: Arc<AtomicU64>,
    reconnect_count: Arc<AtomicU64>,
    evicted_count: Arc<AtomicU64>,
    recycle_closed_failures: Arc<AtomicU64>,
    recycle_timeout_failures: Arc<AtomicU64>,
    recycle_backend_failures: Arc<AtomicU64>,
    closed: Arc<AtomicBool>,
}

impl fmt::Debug for PgPoolManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PgPoolManager")
            .field("host", &self.config.host)
            .field("port", &self.config.port)
            .field("database", &self.config.database)
            .field("managed_schema", &self.managed_schema)
            .field("pool_epoch", &self.pool_epoch.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl PgPoolManager {
    /// Validates node configuration and builds a pool manager without opening network sockets yet.
    pub fn new(config: NodeConfig) -> SyncResult<Self> {
        if config.driver != DbDriver::Postgres {
            return Err(SyncError::ConfigurationError(
                "expected postgres driver".into(),
            ));
        }
        validate_node_basics(&config)?;
        validate_pg_tls(&config.tls)?;

        let managed_schema = match config.schema.as_deref() {
            Some(schema) => {
                super::schema::quote_pg_identifier(schema)?;
                schema.to_owned()
            }
            None => "public".to_owned(),
        };

        let session = validate_session_settings(&config)?;
        let runtime_password =
            resolve_credential(config.password.as_ref(), config.password_env.as_deref())?;
        let runtime_pg_config = build_tokio_pg_config(
            &config,
            &config.username,
            runtime_password.as_deref(),
            &session,
        )?;

        let install_pg_config = match &config.install_credentials {
            Some(creds) => {
                if creds.username.trim().is_empty() {
                    return Err(SyncError::ConfigurationError(
                        "PostgreSQL install_credentials username cannot be empty".into(),
                    ));
                }
                let install_password =
                    resolve_credential(creds.password.as_ref(), creds.password_env.as_deref())?;
                Some(build_tokio_pg_config(
                    &config,
                    &creds.username,
                    install_password.as_deref(),
                    &session,
                )?)
            }
            None => None,
        };

        Ok(Self {
            config: Arc::new(config),
            managed_schema,
            runtime_pg_config,
            install_pg_config,
            session,
            state: Arc::new(RwLock::new(PoolState::Unconnected)),
            reconnect_lock: Arc::new(Mutex::new(())),
            pool_epoch: Arc::new(AtomicU64::new(0)),
            reconnect_count: Arc::new(AtomicU64::new(0)),
            evicted_count: Arc::new(AtomicU64::new(0)),
            recycle_closed_failures: Arc::new(AtomicU64::new(0)),
            recycle_timeout_failures: Arc::new(AtomicU64::new(0)),
            recycle_backend_failures: Arc::new(AtomicU64::new(0)),
            closed: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn recycle_failure_counts(&self) -> PgRecycleFailureCounts {
        PgRecycleFailureCounts {
            closed: self.recycle_closed_failures.load(Ordering::Acquire),
            timeout: self.recycle_timeout_failures.load(Ordering::Acquire),
            backend: self.recycle_backend_failures.load(Ordering::Acquire),
        }
    }

    pub fn node_config(&self) -> &NodeConfig {
        &self.config
    }

    pub fn managed_schema(&self) -> &str {
        &self.managed_schema
    }

    pub fn query_timeout(&self) -> Duration {
        self.session.query_timeout
    }

    pub fn connect_timeout(&self) -> Duration {
        self.session.connect_timeout
    }

    pub fn acquire_timeout(&self) -> Duration {
        self.session.acquire_timeout
    }

    pub fn pool_epoch(&self) -> u64 {
        self.pool_epoch.load(Ordering::Acquire)
    }

    pub fn reconnect_count(&self) -> u64 {
        self.reconnect_count.load(Ordering::Acquire)
    }

    pub fn evicted_count(&self) -> u64 {
        self.evicted_count.load(Ordering::Acquire)
    }

    /// Returns `(total_size, available_idle)` for diagnostics when connected.
    pub async fn pool_status(&self) -> Option<(usize, usize)> {
        match &*self.state.read().await {
            PoolState::Connected(pool) => {
                let status = pool.status();
                Some((status.size, status.available))
            }
            PoolState::Unconnected | PoolState::Closed => None,
        }
    }

    /// Initializes the connection pool, warms minimum connections, and checks server health.
    pub async fn connect(&self) -> SyncResult<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(SyncError::ConnectionError(
                "PostgreSQL pool manager is closed".into(),
            ));
        }
        let _guard = self.reconnect_lock.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(SyncError::ConnectionError(
                "PostgreSQL pool manager is closed".into(),
            ));
        }
        if matches!(&*self.state.read().await, PoolState::Connected(_)) {
            drop(_guard);
            self.health_check().await?;
            return Ok(());
        }

        let pool = self.open_and_warm_pool().await?;
        *self.state.write().await = PoolState::Connected(pool);
        self.pool_epoch.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    /// Verifies connectivity, UTF8 server encoding, and PostgreSQL availability.
    pub async fn health_check(&self) -> SyncResult<PgServerInfo> {
        let client = self.get_client().await?;
        let info = query_server_info(&client, self.session.query_timeout).await?;
        validate_server_info(&info)?;
        Ok(info)
    }

    /// Returns a pooled connection without forcing pool replacement on transient failure.
    pub async fn get_client(&self) -> SyncResult<Object> {
        self.acquire_attempt()
            .await
            .map_err(PoolAcquireError::into_sync_error)
    }

    /// Acquires a verified pooled client, evicting broken connections immediately on first failure
    /// without ever returning a dead connection to the pool or misclassifying pool wait saturation
    /// (`PoolTimeout`) as a broken connection.
    pub async fn get_client_with_reconnect(&self) -> SyncResult<Object> {
        if !matches!(&*self.state.read().await, PoolState::Connected(_)) {
            return self.get_client().await;
        }
        let epoch_before = self.pool_epoch();
        let max_evictions = self.session.max_connections.saturating_add(1);
        for _ in 0..max_evictions {
            match self.acquire_attempt().await {
                Ok(client) => {
                    if let Ok(healthy) = self.verify_client_or_evict(client).await {
                        return Ok(healthy);
                    }
                }
                Err(PoolAcquireError::Saturated(err)) => {
                    // Pool saturation / wait timeout is NOT a broken connection: do not evict or rebuild.
                    return Err(err);
                }
                Err(PoolAcquireError::CreateFailure(err)) => {
                    return Err(err);
                }
                Err(PoolAcquireError::Fatal(err)) => return Err(err),
            }
        }
        self.reconnect_if_epoch(epoch_before).await?;
        let client = self
            .acquire_attempt()
            .await
            .map_err(PoolAcquireError::into_sync_error)?;
        self.verify_client_or_evict(client).await
    }

    /// Checks a checked-out connection and immediately evicts it via `Object::take` if dead so it
    /// is never returned to the pool.
    pub async fn verify_client_or_evict(&self, client: Object) -> SyncResult<Object> {
        if !client.is_closed()
            && timeout(self.session.query_timeout, client.simple_query("SELECT 1"))
                .await
                .is_ok_and(|res| res.is_ok())
        {
            return Ok(client);
        }
        let _taken = Object::take(client);
        self.evicted_count.fetch_add(1, Ordering::AcqRel);
        Err(SyncError::ConnectionError(
            "broken PostgreSQL connection evicted from pool".into(),
        ))
    }

    async fn acquire_attempt(&self) -> Result<Object, PoolAcquireError> {
        let pool = {
            let guard = self.state.read().await;
            match &*guard {
                PoolState::Unconnected => {
                    return Err(PoolAcquireError::Fatal(SyncError::ConnectionError(
                        "PostgreSQL pool is not connected".into(),
                    )));
                }
                PoolState::Closed => {
                    return Err(PoolAcquireError::Fatal(SyncError::ConnectionError(
                        "PostgreSQL pool is closed".into(),
                    )));
                }
                PoolState::Connected(pool) => pool.clone(),
            }
        };
        acquire_from_pool(&pool).await
    }

    /// Closes the current pool, creates a fresh pool, validates health, and bumps `pool_epoch`.
    pub async fn reconnect(&self) -> SyncResult<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(SyncError::ConnectionError(
                "PostgreSQL pool manager is closed".into(),
            ));
        }
        let _guard = self.reconnect_lock.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(SyncError::ConnectionError(
                "PostgreSQL pool manager is closed".into(),
            ));
        }
        self.replace_pool_locked().await
    }

    /// Single-flight reconnect that only rebuilds if another task has not already rotated `epoch`.
    pub async fn reconnect_if_epoch(&self, expected_epoch: u64) -> SyncResult<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(SyncError::ConnectionError(
                "PostgreSQL pool manager is closed".into(),
            ));
        }
        let _guard = self.reconnect_lock.lock().await;
        if self.closed.load(Ordering::Acquire) {
            return Err(SyncError::ConnectionError(
                "PostgreSQL pool manager is closed".into(),
            ));
        }
        if self.pool_epoch() != expected_epoch {
            return Ok(());
        }
        self.replace_pool_locked().await
    }

    /// Opens an unpooled dedicated connection using runtime credentials (e.g. advisory lease locks).
    pub async fn connect_dedicated(&self) -> SyncResult<PgDedicatedConnection> {
        if self.closed.load(Ordering::Acquire) {
            return Err(SyncError::ConnectionError(
                "PostgreSQL pool manager is closed".into(),
            ));
        }
        open_dedicated(&self.runtime_pg_config, &self.session).await
    }

    /// Opens an unpooled connection using configured `install_credentials`, falling back to runtime.
    pub async fn connect_install(&self) -> SyncResult<PgDedicatedConnection> {
        if self.closed.load(Ordering::Acquire) {
            return Err(SyncError::ConnectionError(
                "PostgreSQL pool manager is closed".into(),
            ));
        }
        let cfg = self
            .install_pg_config
            .as_ref()
            .unwrap_or(&self.runtime_pg_config);
        open_dedicated(cfg, &self.session).await
    }

    /// Closes the managed pool and rejects subsequent checkout or reconnect calls.
    pub async fn close(&self) -> SyncResult<()> {
        self.closed.store(true, Ordering::Release);
        let _guard = self.reconnect_lock.lock().await;
        let old = {
            let mut state = self.state.write().await;
            std::mem::replace(&mut *state, PoolState::Closed)
        };
        if let PoolState::Connected(pool) = old {
            pool.close();
        }
        Ok(())
    }

    async fn replace_pool_locked(&self) -> SyncResult<()> {
        let new_pool = self.open_and_warm_pool().await?;
        let old = {
            let mut state = self.state.write().await;
            std::mem::replace(&mut *state, PoolState::Connected(new_pool))
        };
        if let PoolState::Connected(old_pool) = old {
            old_pool.close();
        }
        self.pool_epoch.fetch_add(1, Ordering::AcqRel);
        self.reconnect_count.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    async fn open_and_warm_pool(&self) -> SyncResult<Pool> {
        let pool = self.build_pool()?;
        let warm_count = self
            .session
            .min_connections
            .min(self.session.max_connections);
        let mut warmed = Vec::with_capacity(warm_count);
        for _ in 0..warm_count.max(1) {
            let client = acquire_from_pool(&pool)
                .await
                .map_err(PoolAcquireError::into_sync_error)?;
            let info = query_server_info(&client, self.session.query_timeout).await?;
            validate_server_info(&info)?;
            warmed.push(client);
        }
        drop(warmed);
        Ok(pool)
    }

    fn build_pool(&self) -> SyncResult<Pool> {
        let manager = Manager::from_config(
            self.runtime_pg_config.clone(),
            NoTls,
            ManagerConfig {
                recycling_method: RecyclingMethod::Fast,
            },
        );
        let session = self.session.clone();
        let pre_recycle_timeout = self.session.query_timeout;
        let evicted_count = self.evicted_count.clone();
        let recycle_closed_failures = self.recycle_closed_failures.clone();
        let recycle_timeout_failures = self.recycle_timeout_failures.clone();
        let recycle_backend_failures = self.recycle_backend_failures.clone();
        Pool::builder(manager)
            .config(deadpool_postgres::PoolConfig {
                max_size: self.session.max_connections,
                timeouts: Timeouts {
                    wait: Some(self.session.acquire_timeout),
                    create: Some(self.session.connect_timeout),
                    recycle: Some(self.session.query_timeout),
                },
                ..Default::default()
            })
            .runtime(Runtime::Tokio1)
            .post_create(Hook::async_fn(move |client, _metrics| {
                let session = session.clone();
                Box::pin(async move {
                    apply_session_settings(client, &session)
                        .await
                        .map_err(|err| {
                            deadpool_postgres::HookError::Message(err.to_string().into())
                        })
                })
            }))
            .pre_recycle(Hook::async_fn(move |client, _metrics| {
                let evicted_count = evicted_count.clone();
                let recycle_closed_failures = recycle_closed_failures.clone();
                let recycle_timeout_failures = recycle_timeout_failures.clone();
                let recycle_backend_failures = recycle_backend_failures.clone();
                Box::pin(async move {
                    // deadpool 0.13.1::Pool::try_recycle swallows Manager::recycle errors and
                    // TimeoutType::Recycle internally and returns Ok(None), so pool.get() never
                    // exposes recycle failures to callers. Perform recycle ping/health checks here
                    // in pre_recycle so every broken/timed-out idle connection is classified and
                    // counted in evicted_count + recycle_*_failures before deadpool drops it.
                    if client.is_closed() {
                        evicted_count.fetch_add(1, Ordering::AcqRel);
                        recycle_closed_failures.fetch_add(1, Ordering::AcqRel);
                        tracing::warn!(
                            target: "bifrost.pg.pool",
                            "evicting closed idle PostgreSQL connection in pre_recycle"
                        );
                        return Err(deadpool_postgres::HookError::Message(
                            "closed idle PostgreSQL connection".into(),
                        ));
                    }
                    match timeout(pre_recycle_timeout, client.simple_query("")).await {
                        Ok(Ok(_)) => Ok(()),
                        Ok(Err(pg_err)) => {
                            let mapped = map_pg_error_for("PostgreSQL pool pre_recycle", &pg_err);
                            evicted_count.fetch_add(1, Ordering::AcqRel);
                            if pg_err.is_closed() {
                                recycle_closed_failures.fetch_add(1, Ordering::AcqRel);
                            } else {
                                recycle_backend_failures.fetch_add(1, Ordering::AcqRel);
                            }
                            tracing::warn!(
                                target: "bifrost.pg.pool",
                                error = %mapped,
                                "evicting unhealthy idle PostgreSQL connection in pre_recycle"
                            );
                            Err(deadpool_postgres::HookError::Message(
                                mapped.to_string().into(),
                            ))
                        }
                        Err(_) => {
                            evicted_count.fetch_add(1, Ordering::AcqRel);
                            recycle_timeout_failures.fetch_add(1, Ordering::AcqRel);
                            tracing::warn!(
                                target: "bifrost.pg.pool",
                                timeout_ms = pre_recycle_timeout.as_millis() as u64,
                                "evicting idle PostgreSQL connection after pre_recycle timeout"
                            );
                            Err(deadpool_postgres::HookError::Message(
                                "pre_recycle ping timed out".into(),
                            ))
                        }
                    }
                })
            }))
            .build()
            .map_err(|err| SyncError::ConnectionError(format!("build PostgreSQL pool: {err}")))
    }
}

/// Runs a PostgreSQL future under an explicit timeout, normalizing timeout and driver failures.
pub(crate) async fn run_pg<T, F>(
    deadline: Duration,
    operation: &'static str,
    future: F,
) -> SyncResult<T>
where
    F: Future<Output = Result<T, tokio_postgres::Error>>,
{
    match timeout(deadline, future).await {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(err)) => Err(map_pg_error_for(operation, &err)),
        Err(_) => Err(SyncError::ConnectionError(format!(
            "timed out during {operation}"
        ))),
    }
}

/// Maps a [`tokio_postgres::Error`] (and its SQLSTATE) to Bifrost's [`SyncError`].
pub fn map_pg_error(err: &tokio_postgres::Error) -> SyncError {
    map_pg_error_for("PostgreSQL operation", err)
}

fn map_pg_error_for(operation: &str, err: &tokio_postgres::Error) -> SyncError {
    if let Some(db) = err.as_db_error() {
        let code = db.code().code();
        let summary = sanitize_pg_message(db.message());
        return match code {
            "28000" | "28P01" | "42501" => {
                SyncError::AuthenticationError(format!("{operation} denied ({code}): {summary}"))
            }
            "23503" => SyncError::ConstraintViolation {
                kind: ConstraintKind::ForeignKey,
                message: format!("{operation} violated foreign key ({code}): {summary}"),
            },
            "23505" | "23502" | "23514" | "23P01" | "23000" => SyncError::ConstraintViolation {
                kind: ConstraintKind::Other,
                message: format!("{operation} violated constraint ({code}): {summary}"),
            },
            "40P01" => SyncError::TransactionError {
                kind: TransactionKind::Deadlock,
                message: format!("{operation} deadlocked ({code}): {summary}"),
            },
            "40001" | "55P03" => SyncError::TransactionError {
                kind: TransactionKind::LockConflict,
                message: format!("{operation} lock/serialization conflict ({code}): {summary}"),
            },
            "42P01" | "42703" | "42P07" | "42883" | "3F000" | "42704" => {
                SyncError::SchemaMismatch(format!("{operation} schema error ({code}): {summary}"))
            }
            c if c.starts_with("22") => SyncError::DataConversionError(format!(
                "{operation} data error ({code}): {summary}"
            )),
            c if c.starts_with("08") || matches!(c, "57P01" | "57P02" | "57P03" | "53300") => {
                SyncError::ConnectionError(format!(
                    "{operation} connection interrupted ({code}): {summary}"
                ))
            }
            _ => SyncError::TransactionError {
                kind: TransactionKind::Other,
                message: format!("{operation} failed ({code}): {summary}"),
            },
        };
    }
    if err.is_closed() {
        return SyncError::ConnectionError(format!("{operation}: PostgreSQL connection is closed"));
    }
    let sanitized = sanitize_pg_message(&err.to_string());
    if sanitized
        .to_ascii_lowercase()
        .contains("password authentication")
        || sanitized.to_ascii_lowercase().contains("authentication")
    {
        return SyncError::AuthenticationError(format!("{operation}: {sanitized}"));
    }
    SyncError::ConnectionError(format!("{operation}: {sanitized}"))
}

#[derive(Debug)]
enum PoolAcquireError {
    Saturated(SyncError),
    CreateFailure(SyncError),
    Fatal(SyncError),
}

impl PoolAcquireError {
    fn into_sync_error(self) -> SyncError {
        match self {
            Self::Saturated(err) | Self::CreateFailure(err) | Self::Fatal(err) => err,
        }
    }
}

/// Maps a [`deadpool_postgres::PoolError`] to [`SyncError`], distinguishing pool wait saturation
/// from connection creation timeouts/failures.
pub fn map_pool_error(err: PoolError) -> SyncError {
    classify_pool_error(err).into_sync_error()
}

fn classify_pool_error(err: PoolError) -> PoolAcquireError {
    match err {
        PoolError::Timeout(TimeoutType::Wait) => {
            PoolAcquireError::Saturated(SyncError::TransactionError {
                kind: TransactionKind::LockConflict,
                message: "PostgreSQL connection pool saturated waiting for an available slot"
                    .into(),
            })
        }
        PoolError::Timeout(TimeoutType::Create) => {
            PoolAcquireError::CreateFailure(SyncError::ConnectionError(
                "timed out establishing new PostgreSQL connection (create timeout)".into(),
            ))
        }
        PoolError::Timeout(TimeoutType::Recycle) => {
            // Note: deadpool 0.13.1::Pool::try_recycle internally swallows Manager::recycle
            // errors and TimeoutType::Recycle (returning Ok(None) and discarding the object),
            // so live recycle failures are tracked/classified inside build_pool()'s pre_recycle
            // hook and never surface from pool.get(). Keep an explicit ConnectionError mapping
            // for direct map_pool_error callers without pretending BrokenRecycle is reachable.
            PoolAcquireError::CreateFailure(SyncError::ConnectionError(
                "timed out verifying idle PostgreSQL connection during recycle".into(),
            ))
        }
        PoolError::Closed => PoolAcquireError::Fatal(SyncError::ConnectionError(
            "PostgreSQL pool is closed".into(),
        )),
        PoolError::NoRuntimeSpecified => PoolAcquireError::Fatal(SyncError::ConfigurationError(
            "PostgreSQL pool missing tokio runtime".into(),
        )),
        PoolError::Backend(pg_err) => {
            let mapped = map_pg_error_for("PostgreSQL pool backend", &pg_err);
            match &mapped {
                SyncError::AuthenticationError(_) => PoolAcquireError::Fatal(mapped),
                SyncError::ConnectionError(_) => PoolAcquireError::CreateFailure(mapped),
                _ => PoolAcquireError::Fatal(mapped),
            }
        }
        PoolError::PostCreateHook(hook_err) => PoolAcquireError::CreateFailure(
            SyncError::ConnectionError(format!("PostgreSQL pool session setup failed: {hook_err}")),
        ),
    }
}

async fn acquire_from_pool(pool: &Pool) -> Result<Object, PoolAcquireError> {
    // Rely on deadpool's granular Timeouts { wait, create, recycle } instead of a single outer
    // timeout wrapper so slow connection creation or recycle never gets mislabeled as Wait saturation.
    pool.get().await.map_err(classify_pool_error)
}

async fn open_dedicated(
    pg_config: &tokio_postgres::Config,
    session: &SessionSettings,
) -> SyncResult<PgDedicatedConnection> {
    let (client, connection) =
        match timeout(session.connect_timeout, pg_config.connect(NoTls)).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => return Err(map_pg_error_for("connect dedicated PostgreSQL", &err)),
            Err(_) => {
                return Err(SyncError::ConnectionError(
                    "timed out opening dedicated PostgreSQL connection".into(),
                ));
            }
        };
    let driver_handle = tokio::spawn(async move {
        let _ = connection.await;
    });
    let dedicated = PgDedicatedConnection {
        client: Some(client),
        driver_handle: Some(driver_handle),
        query_timeout: session.query_timeout,
    };
    if let Err(err) = apply_session_settings(&dedicated, session).await {
        dedicated.close().await;
        return Err(err);
    }
    let info = match query_server_info(&dedicated, session.query_timeout).await {
        Ok(info) => info,
        Err(err) => {
            dedicated.close().await;
            return Err(err);
        }
    };
    if let Err(err) = validate_server_info(&info) {
        dedicated.close().await;
        return Err(err);
    }
    Ok(dedicated)
}

async fn apply_session_settings(
    client: &tokio_postgres::Client,
    session: &SessionSettings,
) -> SyncResult<()> {
    let stmt_timeout = format!("{}ms", session.statement_timeout_ms);
    let tz = session.timezone.as_deref();
    run_pg(
        session.query_timeout,
        "configure PostgreSQL session",
        async {
            client
                .query_one(
                    "SELECT set_config('client_encoding', 'UTF8', false), \
                            set_config('statement_timeout', $1, false), \
                            set_config('application_name', 'bifrost', false), \
                            CASE WHEN $2::text IS NOT NULL \
                                 THEN set_config('TimeZone', $2, false) \
                                 ELSE current_setting('TimeZone') END",
                    &[&stmt_timeout, &tz],
                )
                .await
        },
    )
    .await?;
    Ok(())
}

async fn query_server_info(
    client: &tokio_postgres::Client,
    query_timeout: Duration,
) -> SyncResult<PgServerInfo> {
    let row = run_pg(
        query_timeout,
        "check PostgreSQL health and server metadata",
        client.query_one(
            "SELECT version(), \
                    current_setting('server_encoding'), \
                    current_setting('client_encoding'), \
                    current_setting('TimeZone'), \
                    current_database(), \
                    (SELECT datcollate FROM pg_database WHERE datname = current_database()), \
                    current_user",
            &[],
        ),
    )
    .await?;

    let version: String = row.get(0);
    let major_version = parse_pg_major_version(&version).ok_or_else(|| {
        SyncError::SchemaMismatch(format!("unexpected PostgreSQL version string: {version}"))
    })?;
    Ok(PgServerInfo {
        version,
        major_version,
        server_encoding: row.get(1),
        client_encoding: row.get(2),
        timezone: row.get(3),
        database_name: row.get(4),
        default_collation: row.get(5),
        current_user: row.get(6),
    })
}

fn validate_server_info(info: &PgServerInfo) -> SyncResult<()> {
    if info.major_version < 18 {
        return Err(SyncError::UnsupportedOperation(format!(
            "PostgreSQL major version {} is below required PostgreSQL 18",
            info.major_version
        )));
    }
    if !info.server_encoding.eq_ignore_ascii_case("UTF8")
        || !info.client_encoding.eq_ignore_ascii_case("UTF8")
    {
        return Err(SyncError::SchemaMismatch(format!(
            "PostgreSQL requires UTF8 encoding (server={}, client={})",
            info.server_encoding, info.client_encoding
        )));
    }
    Ok(())
}

fn parse_pg_major_version(version: &str) -> Option<u32> {
    let rest = version.strip_prefix("PostgreSQL ")?.trim_start();
    let major: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if major.is_empty() {
        None
    } else {
        major.parse().ok()
    }
}

fn validate_node_basics(config: &NodeConfig) -> SyncResult<()> {
    if config.host.trim().is_empty() || config.host.len() > PG_HOST_ALLOWED_MAX_LEN {
        return Err(SyncError::ConfigurationError(
            "invalid PostgreSQL host".into(),
        ));
    }
    if config.port == 0 {
        return Err(SyncError::ConfigurationError(
            "invalid PostgreSQL port 0".into(),
        ));
    }
    if config.database.trim().is_empty() || config.username.trim().is_empty() {
        return Err(SyncError::ConfigurationError(
            "PostgreSQL database and username must be non-empty".into(),
        ));
    }
    if let Some(charset) = config.charset.as_deref()
        && !charset.eq_ignore_ascii_case("utf8")
        && !charset.eq_ignore_ascii_case("utf-8")
        && !charset.eq_ignore_ascii_case("utf8mb4")
    {
        return Err(SyncError::ConfigurationError(format!(
            "PostgreSQL requires UTF8 client encoding, got {charset:?}"
        )));
    }
    Ok(())
}

fn validate_session_settings(config: &NodeConfig) -> SyncResult<SessionSettings> {
    if config.pool.max_connections == 0
        || config.pool.min_connections > config.pool.max_connections
        || config.pool.acquire_timeout_ms == 0
        || config.timeouts.connect_timeout_ms == 0
        || config.timeouts.query_timeout_ms == 0
        || config.timeouts.statement_timeout_ms == 0
    {
        return Err(SyncError::ConfigurationError(
            "invalid PostgreSQL pool or timeout bounds".into(),
        ));
    }
    if let Some(tz) = &config.timezone
        && (tz.is_empty()
            || tz.len() > 64
            || !tz
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_/+-:".contains(&b)))
    {
        return Err(SyncError::ConfigurationError(
            "invalid PostgreSQL session time zone".into(),
        ));
    }
    let query_ms = config
        .timeouts
        .query_timeout_ms
        .min(config.timeouts.statement_timeout_ms);
    Ok(SessionSettings {
        timezone: config.timezone.clone(),
        statement_timeout_ms: config.timeouts.statement_timeout_ms,
        query_timeout: Duration::from_millis(query_ms),
        connect_timeout: Duration::from_millis(config.timeouts.connect_timeout_ms),
        acquire_timeout: Duration::from_millis(config.pool.acquire_timeout_ms),
        min_connections: config.pool.min_connections as usize,
        max_connections: config.pool.max_connections as usize,
    })
}

fn validate_pg_tls(tls: &TlsConfig) -> SyncResult<()> {
    let has_cert_paths = tls.ca_cert_path.is_some()
        || tls.client_cert_path.is_some()
        || tls.client_key_path.is_some();
    match tls.mode {
        TlsMode::Disable => {
            if has_cert_paths || tls.use_system_roots {
                return Err(SyncError::ConfigurationError(
                    "PostgreSQL TLS disable mode cannot specify certificate paths or system roots"
                        .into(),
                ));
            }
            Ok(())
        }
        TlsMode::Prefer => {
            if has_cert_paths || tls.use_system_roots {
                return Err(SyncError::UnsupportedOperation(
                    "PostgreSQL TLS certificate verification requires an enabled TLS transport"
                        .into(),
                ));
            }
            Ok(())
        }
        TlsMode::Require | TlsMode::VerifyCa | TlsMode::VerifyFull => {
            Err(SyncError::UnsupportedOperation(format!(
                "PostgreSQL TLS mode {:?} is not supported without configured PostgreSQL TLS driver",
                tls.mode
            )))
        }
    }
}

fn build_tokio_pg_config(
    config: &NodeConfig,
    username: &str,
    password: Option<&str>,
    session: &SessionSettings,
) -> SyncResult<tokio_postgres::Config> {
    let mut cfg = tokio_postgres::Config::new();
    cfg.host(&config.host);
    cfg.port(config.port);
    cfg.dbname(&config.database);
    cfg.user(username);
    if let Some(pw) = password {
        cfg.password(pw);
    }
    cfg.application_name("bifrost");
    cfg.connect_timeout(session.connect_timeout);
    cfg.keepalives(true);
    cfg.keepalives_idle(Duration::from_secs(30));
    Ok(cfg)
}

fn resolve_credential(
    direct: Option<&SecretString>,
    env_name: Option<&str>,
) -> SyncResult<Option<String>> {
    if let Some(secret) = direct {
        return Ok(Some(secret.expose_secret().to_owned()));
    }
    if let Some(var) = env_name {
        let val = std::env::var(var).map_err(|_| {
            SyncError::ConfigurationError(format!(
                "missing PostgreSQL password environment variable {var}"
            ))
        })?;
        return Ok(Some(val));
    }
    Ok(None)
}

fn sanitize_pg_message(raw: &str) -> String {
    let single_line: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(240)
        .collect();
    single_line.trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PoolConfig, TimeoutConfig};

    fn base_pg_node() -> NodeConfig {
        NodeConfig {
            driver: DbDriver::Postgres,
            host: "127.0.0.1".into(),
            port: 5432,
            database: "bifrost_dst".into(),
            username: "bifrost_sync".into(),
            password: Some(SecretString::new("secret")),
            password_env: None,
            schema: Some("mirror".into()),
            timezone: Some("UTC".into()),
            charset: None,
            pool: PoolConfig::default(),
            tls: TlsConfig::default(),
            timeouts: TimeoutConfig::default(),
            install_credentials: None,
        }
    }

    #[test]
    fn pool_manager_rejects_wrong_driver_invalid_bounds_and_unbacked_tls() {
        let mut wrong_driver = base_pg_node();
        wrong_driver.driver = DbDriver::Mysql55;
        assert!(matches!(
            PgPoolManager::new(wrong_driver),
            Err(SyncError::ConfigurationError(_))
        ));

        let mut bad_pool = base_pg_node();
        bad_pool.pool.min_connections = 10;
        bad_pool.pool.max_connections = 4;
        assert!(matches!(
            PgPoolManager::new(bad_pool),
            Err(SyncError::ConfigurationError(_))
        ));

        let mut bad_tls = base_pg_node();
        bad_tls.tls.mode = TlsMode::VerifyFull;
        assert!(matches!(
            PgPoolManager::new(bad_tls),
            Err(SyncError::UnsupportedOperation(_))
        ));

        let mut prefer_with_ca = base_pg_node();
        prefer_with_ca.tls.mode = TlsMode::Prefer;
        prefer_with_ca.tls.ca_cert_path = Some("/tmp/ca.pem".into());
        assert!(matches!(
            PgPoolManager::new(prefer_with_ca),
            Err(SyncError::UnsupportedOperation(_))
        ));

        let mgr = PgPoolManager::new(base_pg_node()).unwrap();
        assert_eq!(mgr.managed_schema(), "mirror");
        let debug_str = format!("{mgr:?}");
        assert!(!debug_str.contains("secret"));
    }

    #[test]
    fn parse_pg_major_version_accepts_pg18_and_rejects_older() {
        assert_eq!(
            parse_pg_major_version("PostgreSQL 18.7 (Debian 18.7-1.pgdg13+5)"),
            Some(18)
        );
        let ok = PgServerInfo {
            version: "PostgreSQL 18.7".into(),
            major_version: 18,
            server_encoding: "UTF8".into(),
            client_encoding: "UTF8".into(),
            timezone: "UTC".into(),
            database_name: "bifrost_dst".into(),
            default_collation: "C.UTF-8".into(),
            current_user: "bifrost_sync".into(),
        };
        assert!(validate_server_info(&ok).is_ok());

        let old = PgServerInfo {
            major_version: 16,
            ..ok
        };
        assert!(matches!(
            validate_server_info(&old),
            Err(SyncError::UnsupportedOperation(_))
        ));
    }

    #[test]
    fn pool_error_classification_separates_wait_create_and_recycle() {
        let wait = classify_pool_error(PoolError::Timeout(TimeoutType::Wait));
        assert!(matches!(
            wait,
            PoolAcquireError::Saturated(SyncError::TransactionError {
                kind: TransactionKind::LockConflict,
                ..
            })
        ));

        let create = classify_pool_error(PoolError::Timeout(TimeoutType::Create));
        assert!(matches!(
            create,
            PoolAcquireError::CreateFailure(SyncError::ConnectionError(ref msg))
                if msg.contains("create timeout")
        ));

        let recycle = classify_pool_error(PoolError::Timeout(TimeoutType::Recycle));
        assert!(matches!(
            recycle,
            PoolAcquireError::CreateFailure(SyncError::ConnectionError(ref msg))
                if msg.contains("recycle")
        ));
    }
}
