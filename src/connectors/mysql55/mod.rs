//! MySQL 5.5 source connectivity and connection-bound pipeline leases.

pub mod acker;
pub mod applier;
pub mod apply_guard;
pub mod dialect;
pub mod metadata;
pub mod reader;
pub mod target_schema;
pub mod trigger;

use std::{
    collections::BTreeSet,
    fmt,
    future::Future,
    io::Write,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;
use mysql_async::prelude::Queryable;
use mysql_async::{
    ClientIdentity, Conn, DriverError, Opts, OptsBuilder, Pool, PoolConstraints, PoolOpts, SslOpts,
};
use sha2::{Digest, Sha256};
use tokio::{sync::Mutex, time::timeout};

use crate::config::{DbDriver, NodeConfig, SecretString, TlsConfig, TlsMode};
use crate::core::errors::{ConstraintKind, SyncError, SyncResult, TransactionKind};
use crate::core::models::{
    AckedEvents, ApplyContext, BidirectionalApplyContext, CleanedEvents, CommittedEvents,
    EventChangeMapping, EventIdentity, OutboxEvent, OutboxWatermark, TargetCleanupBinding,
};
use crate::core::row_payload::ExternalColumnRead;
use crate::core::traits::{DbConnector, SourceReader};

use self::acker::{AckerConfig, MAX_RETRY_DELAY_SECS, MySql55Acker, TransitionOutcome};
use self::metadata::MySql55MetadataInspector;
use self::reader::{MySql55Reader, MySql55ReaderConfig};

#[derive(Clone)]
pub struct MySql55Connector {
    config: Arc<NodeConfig>,
    opts: Opts,
    pool: Arc<Mutex<Option<Pool>>>,
    pool_epoch: Arc<AtomicU64>,
    /// Random identity of this connector's connection pool (shared by clones). Packet budgets
    /// record it so a budget measured on another pool cannot be used here.
    instance_id: u64,
}

/// The actual read and write connectors a bidirectional capture and its reader run on. It holds
/// the connectors themselves: capture DDL is executed only through the write connector, and
/// readers must be the read connector. The packet budget must have been measured on exactly
/// these two connectors.
#[derive(Debug, Clone)]
pub struct CapturePools {
    reader: MySql55Connector,
    writer: MySql55Connector,
}

impl CapturePools {
    pub fn new(reader: &MySql55Connector, writer: &MySql55Connector) -> Self {
        Self {
            reader: reader.clone(),
            writer: writer.clone(),
        }
    }

    /// Unconnected connector pair for pure unit tests.
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        let config: NodeConfig = toml::from_str(
            "driver = \"mysql55\"
host = \"127.0.0.1\"
port = 3306
database = \"app\"
username = \"u\"
password = \"p\"",
        )
        .expect("unit-test node config");
        let connector = MySql55Connector::new(config).expect("unit-test connector");
        Self::new(&connector, &connector)
    }

    pub(crate) fn reader(&self) -> &MySql55Connector {
        &self.reader
    }

    pub(crate) fn writer(&self) -> &MySql55Connector {
        &self.writer
    }

    pub(crate) fn same_writer(&self, writer: &MySql55Connector) -> bool {
        self.writer.instance_id() == writer.instance_id()
    }

    /// Both pool identities recorded in the budget must equal these connectors.
    pub(crate) fn require_budget(
        &self,
        budget: &crate::core::metadata::VerifiedMysqlPacketBudget,
    ) -> SyncResult<()> {
        let binding = budget.binding();
        binding.require_read_pool(self.reader.instance_id())?;
        binding.require_write_pool(self.writer.instance_id())
    }
}

impl fmt::Debug for MySql55Connector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MySql55Connector").finish_non_exhaustive()
    }
}

impl MySql55Connector {
    /// Build from node configuration with passwords resolved by the configuration loader.
    pub fn new(config: NodeConfig) -> SyncResult<Self> {
        if config.driver != DbDriver::Mysql55 {
            return Err(SyncError::ConfigurationError(
                "expected mysql55 driver".into(),
            ));
        }
        let constraints = PoolConstraints::new(
            config.pool.min_connections as usize,
            config.pool.max_connections as usize,
        )
        .filter(|_| config.pool.max_connections > 0)
        .ok_or_else(|| SyncError::ConfigurationError("invalid MySQL pool bounds".into()))?;
        let pool_opts = PoolOpts::default()
            .with_constraints(constraints)
            .with_inactive_connection_ttl(Duration::from_secs(config.pool.idle_timeout_secs))
            .with_abs_conn_ttl(Some(Duration::from_secs(config.pool.max_lifetime_secs)));
        let charset = config.charset.as_deref().unwrap_or("utf8mb4");
        if charset.is_empty()
            || !charset
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(SyncError::ConfigurationError(
                "invalid MySQL connection character set".into(),
            ));
        }
        let mut setup = vec![
            format!("SET NAMES {charset}"),
            "SET character_set_results = utf8mb4".into(),
        ];
        if let Some(timezone) = &config.timezone {
            if timezone.is_empty()
                || !timezone
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_/+-:".contains(&b))
            {
                return Err(SyncError::ConfigurationError(
                    "invalid MySQL session time zone".into(),
                ));
            }
            setup.push(format!("SET time_zone = '{timezone}'"));
        }
        let opts = OptsBuilder::default()
            .ip_or_hostname(config.host.clone())
            .tcp_port(config.port)
            .user(Some(config.username.clone()))
            .pass(credential(
                config.password.as_ref(),
                config.password_env.as_deref(),
            )?)
            .db_name(Some(config.database.clone()))
            .prefer_socket(false)
            .tcp_keepalive(Some(30_000_u32))
            .pool_opts(pool_opts)
            .setup(setup)
            .ssl_opts(tls_options(&config.tls)?)
            .into();
        let mut instance = [0_u8; 8];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut instance).map_err(
            |_| SyncError::ConfigurationError("could not draw MySQL connector identity".into()),
        )?;
        Ok(Self {
            config: Arc::new(config),
            opts,
            pool: Arc::default(),
            pool_epoch: Arc::new(AtomicU64::new(0)),
            instance_id: u64::from_be_bytes(instance),
        })
    }

    pub(crate) fn pool_epoch(&self) -> u64 {
        self.pool_epoch.load(Ordering::Acquire)
    }

    pub(crate) fn instance_id(&self) -> u64 {
        self.instance_id
    }

    pub(crate) fn config(&self) -> &NodeConfig {
        &self.config
    }

    pub fn metadata(&self) -> MySql55MetadataInspector {
        MySql55MetadataInspector::new(self.clone())
    }

    /// Create a reader that follows this connector across pool replacements. Bidirectional
    /// layouts must carry packet budgets measured on this connector's pool; each poll also
    /// requires them to belong to the polled pipeline.
    pub fn reader(&self, config: MySql55ReaderConfig) -> SyncResult<MySql55Reader> {
        MySql55Reader::from_connector(self.clone(), config)
    }

    /// Bind a reader to a dedicated lease and its confirmed target epoch.
    pub async fn source_reader(
        &self,
        mut config: MySql55ReaderConfig,
        context: ApplyContext,
        mut lease: MySql55Lease,
        retry_delay_secs: u64,
    ) -> SyncResult<MySql55SourceReader> {
        let expected_lock = lock_name(
            &context.scope.pipeline_id,
            &context.scope.source_node_id,
            lease.target_node_id(),
        )?;
        if !Arc::ptr_eq(&self.config, &lease.node)
            || lease.pipeline_id() != context.scope.pipeline_id
            || lease.source_node_id() != context.scope.source_node_id
            || lease.name != expected_lock
            || config.source_generation != context.scope.source_generation
        {
            return Err(lease_lost(
                "MySQL lease, reader and apply context must match",
            ));
        }
        if let Some((cfg_pipeline, cfg_source, cfg_target)) = config.link_scope() {
            if cfg_pipeline != context.scope.pipeline_id
                || cfg_source != context.scope.source_node_id
                || cfg_target != lease.target_node_id()
            {
                return Err(lease_lost(
                    "MySQL reader link scope does not match lease and apply context",
                ));
            }
        } else {
            config = config.with_link_scope(
                &context.scope.pipeline_id,
                &context.scope.source_node_id,
                lease.target_node_id(),
            );
        }
        if retry_delay_secs > MAX_RETRY_DELAY_SECS {
            return Err(SyncError::ConfigurationError(
                "MySQL outbox retry delay is too large".into(),
            ));
        }
        // Every capture layout's packet budget must have been measured on this pool for this
        // pipeline; the reader never accepts a budget from anywhere else.
        for layout in config.row_layouts.values() {
            let binding = layout.verified_packet_budget().binding();
            binding.require_read_pool(self.instance_id)?;
            binding.require_pipeline(&context.scope.pipeline_id)?;
        }
        let capture_peer = config
            .installed_captures()
            .next()
            .map(|capture| capture.capture().peer_node_id.clone());
        if config.installed_captures().any(|capture| {
            capture.scope() != &context.scope
                || Some(&capture.capture().peer_node_id) != capture_peer.as_ref()
        }) {
            return Err(SyncError::ConfigurationError(
                "installed captures must match the source reader scope and share a peer".into(),
            ));
        }
        if let Some(peer) = capture_peer.as_deref()
            && peer != lease.target_node_id()
        {
            return Err(lease_lost(
                "installed capture peer_node_id does not match lease target_node_id",
            ));
        }
        let one_way_tables: BTreeSet<String> = config
            .table_schemas
            .keys()
            .filter(|name| !config.row_layouts.contains_key(*name))
            .cloned()
            .collect();
        let mut acker = AckerConfig::new(context)?
            .with_schema(&config.schema_name)
            .with_target_node_id(lease.target_node_id())
            .with_lock_name(lease.lock_name())
            .with_one_way_tables(one_way_tables);
        if let Some(peer) = capture_peer {
            acker = acker.with_expected_peer_node_id(peer);
        }
        acker.outbox_table.clone_from(&config.outbox_table);
        acker.meta_table.clone_from(&config.outbox_meta_table);
        acker.validate()?;
        let reader = MySql55Reader::from_connector(self.clone(), config)?;
        lease.check().await?;
        if reader.is_bidirectional() {
            let conn = lease
                .conn
                .as_mut()
                .ok_or_else(|| lease_lost("MySQL lease is closed"))?;
            run(
                lease.deadline,
                "set UTC scheduling on MySQL bidirectional lease",
                conn.query_drop("SET SESSION time_zone = '+00:00'"),
            )
            .await?;
        }
        reader.outbox_watermark().await?;
        lease.check().await?;
        Ok(MySql55SourceReader {
            reader,
            acker,
            lease: Mutex::new(lease),
            retry_delay_secs,
        })
    }

    pub async fn get_conn(&self) -> SyncResult<Conn> {
        let pool = self
            .pool
            .lock()
            .await
            .clone()
            .ok_or_else(|| SyncError::ConnectionError("MySQL pool is closed".into()))?;
        run(
            self.acquire_timeout(),
            "acquire MySQL connection",
            pool.get_conn(),
        )
        .await
    }

    pub fn query_timeout(&self) -> Duration {
        Duration::from_millis(
            self.config
                .timeouts
                .query_timeout_ms
                .min(self.config.timeouts.statement_timeout_ms),
        )
    }

    /// Retire the old pool and validate its replacement. Leases have their own connections.
    pub async fn reconnect(&self) -> SyncResult<()> {
        let mut pool = self.pool.lock().await;
        if let Some(old) = pool.take() {
            // The driver closes checkout immediately, even if draining exceeds the deadline.
            let _ = self.disconnect_pool(old).await;
        }
        *pool = Some(self.open_pool().await?);
        self.pool_epoch.fetch_add(1, Ordering::Release);
        Ok(())
    }

    pub async fn server_info(&self) -> SyncResult<MySql55ServerInfo> {
        let mut conn = self.get_conn().await?;
        read_server_info(&mut conn, self.query_timeout()).await
    }

    async fn direct_server_info(&self) -> SyncResult<MySql55ServerInfo> {
        let mut conn = self.direct_conn(self.opts.clone()).await?;
        read_server_info(&mut conn, self.query_timeout()).await
    }

    pub async fn acquire_lease(
        &self,
        pipeline_id: &str,
        source_node_id: &str,
        target_node_id: &str,
    ) -> SyncResult<MySql55Lease> {
        let name = lock_name(pipeline_id, source_node_id, target_node_id)?;
        let mut conn = self.direct_conn(self.opts.clone()).await?;
        let deadline = self.query_timeout();
        read_server_info(&mut conn, deadline).await?;
        let acquired: Option<Option<u8>> = run(
            deadline,
            "acquire MySQL named lock",
            conn.exec_first("SELECT GET_LOCK(?, 0)", (&name,)),
        )
        .await?;
        match acquired {
            Some(Some(1)) => Ok(MySql55Lease {
                conn: Some(conn),
                name,
                pipeline_id: pipeline_id.to_owned(),
                source_node_id: source_node_id.to_owned(),
                target_node_id: target_node_id.to_owned(),
                deadline,
                node: self.config.clone(),
            }),
            Some(Some(0)) => Err(SyncError::TransactionError {
                kind: TransactionKind::LockConflict,
                message: "MySQL pipeline named lock is held by another session".into(),
            }),
            _ => Err(lease_lost("MySQL did not confirm named lock acquisition")),
        }
    }

    /// Open an exclusive, non-pooled connection for explicitly authorized DDL.
    pub async fn installation_conn(&self) -> SyncResult<Conn> {
        let mut opts = self.opts.clone();
        if let Some(install) = &self.config.install_credentials {
            opts = OptsBuilder::from_opts(opts)
                .user(Some(install.username.clone()))
                .pass(credential(
                    install.password.as_ref(),
                    install.password_env.as_deref(),
                )?)
                .into();
        }
        self.direct_conn(opts).await
    }

    async fn direct_conn(&self, opts: Opts) -> SyncResult<Conn> {
        let connect = async {
            match Conn::new(opts.clone()).await {
                Err(error) if self.can_fallback(&error) => Conn::new(without_tls(opts)).await,
                result => result,
            }
        };
        run(self.connect_timeout(), "connect to MySQL", connect).await
    }

    async fn open_pool(&self) -> SyncResult<Pool> {
        let connect = async {
            let pool = Pool::new(self.opts.clone());
            match pool.get_conn().await {
                Ok(conn) => Ok((pool, conn)),
                Err(error) if self.can_fallback(&error) => {
                    let fallback = Pool::new(without_tls(self.opts.clone()));
                    let conn = fallback.get_conn().await?;
                    Ok((fallback, conn))
                }
                Err(error) => Err(error),
            }
        };
        let (pool, mut conn) = run(
            self.acquire_timeout().min(self.connect_timeout()),
            "open MySQL pool",
            connect,
        )
        .await?;
        read_server_info(&mut conn, self.query_timeout()).await?;
        Ok(pool)
    }

    fn can_fallback(&self, error: &mysql_async::Error) -> bool {
        self.config.tls.mode == TlsMode::Prefer
            && self.config.tls.client_cert_path.is_none()
            && matches!(
                error,
                mysql_async::Error::Driver(DriverError::NoClientSslFlagFromServer)
            )
    }

    fn connect_timeout(&self) -> Duration {
        Duration::from_millis(self.config.timeouts.connect_timeout_ms)
    }

    fn acquire_timeout(&self) -> Duration {
        Duration::from_millis(self.config.pool.acquire_timeout_ms)
    }

    async fn disconnect_pool(&self, pool: Pool) -> SyncResult<()> {
        run(
            self.connect_timeout(),
            "close MySQL pool",
            pool.disconnect(),
        )
        .await
    }
}

#[async_trait]
impl DbConnector for MySql55Connector {
    async fn connect(&self) -> SyncResult<()> {
        let mut pool = self.pool.lock().await;
        if pool.is_none() {
            *pool = Some(self.open_pool().await?);
        }
        Ok(())
    }

    async fn health_check(&self) -> SyncResult<()> {
        let mut conn = self.get_conn().await?;
        run(self.query_timeout(), "ping MySQL", conn.ping()).await
    }

    async fn close(&self) -> SyncResult<()> {
        let mut pool = self.pool.lock().await;
        if let Some(pool) = pool.take() {
            self.disconnect_pool(pool).await?;
        }
        Ok(())
    }
}

fn credential(
    password: Option<&SecretString>,
    password_env: Option<&str>,
) -> SyncResult<Option<String>> {
    if password.is_none() && password_env.is_some() {
        return Err(SyncError::ConfigurationError(
            "resolve the MySQL password with the configuration loader first".into(),
        ));
    }
    Ok(password.map(|secret| secret.expose_secret().to_owned()))
}

fn tls_options(config: &TlsConfig) -> SyncResult<Option<SslOpts>> {
    if config.mode == TlsMode::Disable {
        return Ok(None);
    }
    let mut roots = Vec::new();
    if let Some(path) = &config.ca_cert_path {
        roots.push(PathBuf::from(path).into());
    }
    if config.use_system_roots {
        let native = rustls_native_certs::load_native_certs();
        if native.certs.is_empty() {
            return Err(SyncError::ConfigurationError(
                "no MySQL TLS system trust roots available".into(),
            ));
        }
        for cert in native.certs {
            roots.push(cert.to_vec().into());
        }
    }
    if matches!(config.mode, TlsMode::VerifyCa | TlsMode::VerifyFull) && roots.is_empty() {
        return Err(SyncError::ConfigurationError(
            "MySQL TLS verification requires a CA or system roots".into(),
        ));
    }
    let identity = match (&config.client_cert_path, &config.client_key_path) {
        (Some(cert), Some(key)) => Some(ClientIdentity::new(
            PathBuf::from(cert).into(),
            PathBuf::from(key).into(),
        )),
        (None, None) => None,
        _ => {
            return Err(SyncError::ConfigurationError(
                "MySQL TLS requires both client certificate and key".into(),
            ));
        }
    };
    let explicit_roots = !roots.is_empty();
    Ok(Some(
        SslOpts::default()
            .with_disable_built_in_roots(explicit_roots)
            .with_root_certs(roots)
            .with_client_identity(identity)
            .with_danger_accept_invalid_certs(config.mode == TlsMode::Prefer && !explicit_roots)
            .with_danger_skip_domain_validation(config.mode != TlsMode::VerifyFull),
    ))
}

fn without_tls(opts: Opts) -> Opts {
    OptsBuilder::from_opts(opts).ssl_opts(None).into()
}

#[derive(Debug, PartialEq, Eq)]
pub struct MySql55ServerInfo {
    pub version: String,
    pub tx_isolation: String,
    pub sql_mode: String,
    pub innodb_file_format: String,
    pub innodb_large_prefix: bool,
    pub max_allowed_packet: u64,
}

async fn read_server_info(conn: &mut Conn, deadline: Duration) -> SyncResult<MySql55ServerInfo> {
    let version: String = run(
        deadline,
        "read MySQL version",
        conn.query_first("SELECT VERSION()"),
    )
    .await?
    .ok_or_else(|| SyncError::SchemaMismatch("missing MySQL server version".into()))?;
    validate_version(&version)?;
    let settings: Option<(String, String, String, u8, u64)> = run(
        deadline,
        "read MySQL 5.5 settings",
        conn.query_first(
            "SELECT @@SESSION.tx_isolation, @@SESSION.sql_mode, \
                          @@GLOBAL.innodb_file_format, @@GLOBAL.innodb_large_prefix, \
                          @@SESSION.max_allowed_packet",
        ),
    )
    .await?;
    let Some((tx_isolation, sql_mode, innodb_file_format, large_prefix, max_allowed_packet)) =
        settings
    else {
        return Err(SyncError::SchemaMismatch(
            "missing MySQL 5.5 server settings".into(),
        ));
    };
    let info = MySql55ServerInfo {
        version,
        tx_isolation,
        sql_mode,
        innodb_file_format,
        innodb_large_prefix: large_prefix == 1,
        max_allowed_packet,
    };
    validate_settings(&info, large_prefix)?;
    Ok(info)
}

fn validate_version(version: &str) -> SyncResult<()> {
    let base = version.split_once('-').map_or(version, |(base, _)| base);
    if version.to_ascii_lowercase().contains("mariadb")
        || !base
            .strip_prefix("5.5.")
            .is_some_and(|patch| patch.parse::<u32>().is_ok())
    {
        return Err(SyncError::UnsupportedOperation(
            "the source server must be MySQL 5.5.x".into(),
        ));
    }
    Ok(())
}

fn validate_settings(info: &MySql55ServerInfo, large_prefix: u8) -> SyncResult<()> {
    if !matches!(
        info.tx_isolation.as_str(),
        "READ-COMMITTED" | "REPEATABLE-READ" | "SERIALIZABLE"
    ) {
        return Err(SyncError::ConfigurationError(
            "MySQL tx_isolation must be READ COMMITTED or stronger".into(),
        ));
    }
    if !info.sql_mode.is_empty()
        && !info.sql_mode.split(',').all(|mode| {
            !mode.is_empty()
                && mode
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        })
    {
        return Err(SyncError::ConfigurationError(
            "unrecognized MySQL sql_mode format".into(),
        ));
    }
    if !matches!(info.innodb_file_format.as_str(), "Antelope" | "Barracuda") || large_prefix > 1 {
        return Err(SyncError::ConfigurationError(
            "unrecognized MySQL InnoDB file format or large-prefix setting".into(),
        ));
    }
    Ok(())
}

/// Derives the <=64-character MySQL named lock from `(pipeline_id, source_node_id, target_node_id)`
/// using length-prefixed SHA-256 (`SPEC.md` §4.2 #4, §7.5, §20 N-5).
pub fn lock_name(
    pipeline_id: &str,
    source_node_id: &str,
    target_node_id: &str,
) -> SyncResult<String> {
    validate_node_id(pipeline_id, "pipeline_id", SyncError::ConfigurationError)?;
    validate_link_node_ids(source_node_id, target_node_id, SyncError::ConfigurationError)?;
    let mut hasher = Sha256::new();
    hasher.update(b"bifrost/mysql-lease/v2");
    for part in [pipeline_id, source_node_id, target_node_id] {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    let hash = format!("{:x}", hasher.finalize());
    Ok(format!("bifrost:{}", &hash[..56]))
}

/// Exclusive MySQL 5.5 named-lock session. A lost lease must be acquired anew.
pub struct MySql55Lease {
    conn: Option<Conn>,
    name: String,
    pipeline_id: String,
    source_node_id: String,
    target_node_id: String,
    deadline: Duration,
    node: Arc<NodeConfig>,
}

impl MySql55Lease {
    pub fn lock_name(&self) -> &str {
        &self.name
    }

    pub fn pipeline_id(&self) -> &str {
        &self.pipeline_id
    }

    pub fn source_node_id(&self) -> &str {
        &self.source_node_id
    }

    pub fn target_node_id(&self) -> &str {
        &self.target_node_id
    }

    pub async fn check(&mut self) -> SyncResult<()> {
        // Taking the connection also invalidates the lease if the caller cancels this future.
        let mut conn = self
            .conn
            .take()
            .ok_or_else(|| lease_lost("MySQL lease is closed"))?;
        let owner: SyncResult<Option<(Option<u64>, u64)>> = run(
            self.deadline,
            "check MySQL named lock",
            conn.exec_first("SELECT IS_USED_LOCK(?), CONNECTION_ID()", (&self.name,)),
        )
        .await;
        if matches!(owner, Ok(Some((Some(owner), connection))) if owner == connection) {
            self.conn = Some(conn);
            return Ok(());
        }
        let _ = timeout(self.deadline, conn.disconnect()).await;
        Err(lease_lost(
            "MySQL connection or named lock ownership was lost",
        ))
    }

    pub async fn release(mut self) -> SyncResult<()> {
        let mut conn = self
            .conn
            .take()
            .ok_or_else(|| lease_lost("MySQL lease is closed"))?;
        let released: SyncResult<Option<Option<u8>>> = run(
            self.deadline,
            "release MySQL named lock",
            conn.exec_first("SELECT RELEASE_LOCK(?)", (&self.name,)),
        )
        .await;
        let _ = timeout(self.deadline, conn.disconnect()).await;
        match released {
            Ok(Some(Some(1))) => Ok(()),
            _ => Err(lease_lost("MySQL did not confirm named lock release")),
        }
    }
}

/// A complete source reader bound to one pipeline, generation and target lease epoch.
pub struct MySql55SourceReader {
    reader: MySql55Reader,
    acker: AckerConfig,
    lease: Mutex<MySql55Lease>,
    retry_delay_secs: u64,
}

impl MySql55SourceReader {
    /// Binds this source reader's acker to a verified live target endpoint for GAP-04 `purge_acked`.
    pub fn with_target_cleanup_binding(mut self, binding: TargetCleanupBinding) -> Self {
        self.acker = self.acker.with_target_cleanup_binding(binding);
        self
    }

    pub async fn check_lease(&self) -> SyncResult<()> {
        self.lease.lock().await.check().await
    }

    pub fn bidirectional_changes(
        &self,
        event: &OutboxEvent,
    ) -> SyncResult<Vec<EventChangeMapping>> {
        self.reader.bidirectional_changes(event)
    }

    pub async fn refresh_packet_limit(&self) -> SyncResult<u64> {
        self.reader.refresh_packet_limit().await
    }

    pub fn reconnect_requery_count(&self) -> u64 {
        self.reader.reconnect_requery_count()
    }

    pub async fn release(self) -> SyncResult<()> {
        self.lease.into_inner().release().await
    }

    pub async fn mark_dead_letter(
        &self,
        context: &ApplyContext,
        event: EventIdentity,
        error: &SyncError,
    ) -> SyncResult<TransitionOutcome> {
        self.with_acker(|acker| async move { acker.mark_dead_letter(context, event, error).await })
            .await
    }

    pub async fn mark_paused(
        &self,
        context: &ApplyContext,
        event: EventIdentity,
        error: &SyncError,
    ) -> SyncResult<TransitionOutcome> {
        self.with_acker(|acker| async move { acker.mark_paused(context, event, error).await })
            .await
    }

    pub async fn poll_routed(
        &self,
        limit: usize,
        routed_tables: &BTreeSet<String>,
        consumable_tables: Option<&BTreeSet<String>>,
    ) -> SyncResult<Vec<OutboxEvent>> {
        self.check_lease().await?;
        self.reader
            .poll_routed(limit, routed_tables, consumable_tables)
            .await
    }

    pub async fn poll_bidirectional_filtered(
        &self,
        context: &BidirectionalApplyContext,
        limit: usize,
        allowed_tables: Option<&BTreeSet<String>>,
    ) -> SyncResult<Vec<OutboxEvent>> {
        if context.apply_context() != &self.acker.active_context {
            return Err(lease_lost(
                "MySQL bidirectional poll scope or epoch changed",
            ));
        }
        let mut lease = self.lease.lock().await;
        lease.check().await?;
        let events = timeout(
            lease.deadline,
            self.reader.poll_bidirectional_filtered(
                &self.acker.active_context.scope,
                context.target_node_id(),
                limit,
                allowed_tables,
            ),
        )
        .await
        .map_err(|_| SyncError::ConnectionError("MySQL bidirectional poll timed out".into()))??;
        lease.check().await?;
        Ok(events)
    }

    async fn with_acker<T, F>(&self, operation: impl FnOnce(MySql55Acker) -> F) -> SyncResult<T>
    where
        F: Future<Output = SyncResult<T>> + Send,
    {
        let mut lease = self.lease.lock().await;
        // Leave the lease without a connection until the transaction has completed.
        // Cancellation drops the temporary session instead of reusing an in-flight transaction.
        let conn = lease
            .conn
            .take()
            .ok_or_else(|| lease_lost("MySQL lease is closed"))?;
        let session = Arc::new(Mutex::new(conn));
        let acker = MySql55Acker::from_shared_conn(session.clone(), self.acker.clone())?;
        let result = timeout(lease.deadline, operation(acker))
            .await
            .unwrap_or_else(|_| Err(lease_lost("MySQL lease operation timed out")));
        let conn = Arc::into_inner(session)
            .ok_or_else(|| lease_lost("MySQL lease connection is still in use"))?
            .into_inner();
        if matches!(
            &result,
            Err(SyncError::ConnectionError(_)
                | SyncError::TransactionError {
                    kind: TransactionKind::LeaseLost,
                    ..
                })
        ) {
            let _ = timeout(lease.deadline, conn.disconnect()).await;
        } else {
            lease.conn = Some(conn);
        }
        result
    }
}

#[async_trait]
impl SourceReader for MySql55SourceReader {
    async fn poll_pending(&self, limit: usize) -> SyncResult<Vec<OutboxEvent>> {
        self.check_lease().await?;
        self.reader.poll_pending(limit).await
    }

    async fn poll_pending_filtered(
        &self,
        limit: usize,
        allowed_tables: Option<&BTreeSet<String>>,
    ) -> SyncResult<Vec<OutboxEvent>> {
        self.check_lease().await?;
        self.reader
            .poll_pending_filtered(limit, allowed_tables)
            .await
    }

    async fn resolve_event(&self, event: &OutboxEvent) -> SyncResult<Vec<EventChangeMapping>> {
        self.check_lease().await?;
        self.reader.resolve_event(event).await
    }

    async fn poll_bidirectional(
        &self,
        context: &BidirectionalApplyContext,
        limit: usize,
    ) -> SyncResult<Vec<OutboxEvent>> {
        if context.apply_context() != &self.acker.active_context {
            return Err(lease_lost(
                "MySQL bidirectional poll scope or epoch changed",
            ));
        }
        let mut lease = self.lease.lock().await;
        lease.check().await?;
        let events = timeout(
            lease.deadline,
            self.reader.poll_bidirectional(
                &self.acker.active_context.scope,
                context.target_node_id(),
                limit,
            ),
        )
        .await
        .map_err(|_| SyncError::ConnectionError("MySQL bidirectional poll timed out".into()))??;
        lease.check().await?;
        Ok(events)
    }

    async fn read_external_column(
        &self,
        request: &ExternalColumnRead,
        staging: &mut (dyn Write + Send),
    ) -> SyncResult<()> {
        if request.scope != self.acker.active_context.scope {
            return Err(lease_lost("MySQL external column read scope changed"));
        }
        let mut lease = self.lease.lock().await;
        lease.check().await?;
        timeout(
            lease.deadline,
            self.reader.read_external_column(request, staging),
        )
        .await
        .map_err(|_| SyncError::ConnectionError("MySQL external column read timed out".into()))??;
        lease.check().await
    }

    async fn ack_events(&self, committed: &CommittedEvents) -> SyncResult<()> {
        if self.reader.is_bidirectional()
            && self.reader.one_way_tables().is_empty()
            && !committed.is_guarded()
        {
            return Err(SyncError::LoopGuardViolation(
                "a bidirectional source ACKs only committed guarded target transaction receipts"
                    .into(),
            ));
        }
        self.with_acker(|acker| async move { acker.ack_events(committed).await.map(|_| ()) })
            .await
    }

    async fn schedule_retry(
        &self,
        context: &ApplyContext,
        event: EventIdentity,
        error: &SyncError,
    ) -> SyncResult<()> {
        self.with_acker(|acker| async move {
            acker
                .schedule_retry(context, event, error, self.retry_delay_secs)
                .await
                .map(|_| ())
        })
        .await
    }

    async fn list_purge_candidates(
        &self,
        context: &ApplyContext,
        retention_days: u32,
        limit: usize,
    ) -> SyncResult<AckedEvents> {
        self.with_acker(|acker| async move {
            acker
                .list_purge_candidates(context, retention_days, limit)
                .await
        })
        .await
    }

    async fn purge_acked(&self, cleaned: &CleanedEvents) -> SyncResult<u64> {
        self.with_acker(|acker| async move { acker.purge_acked(cleaned).await })
            .await
    }

    async fn outbox_watermark(&self) -> SyncResult<OutboxWatermark> {
        self.check_lease().await?;
        self.reader.outbox_watermark().await
    }
}

pub(crate) const MAX_NODE_ID_BYTES: usize = 128;

/// Returns `true` iff `value` is a valid SPEC §4.2 #3 node identifier:
/// non-empty, no leading/trailing whitespace, no NUL bytes, and at most 128 UTF-8 bytes.
pub(crate) fn is_valid_node_id(value: &str) -> bool {
    !value.is_empty()
        && value.trim() == value
        && value.len() <= MAX_NODE_ID_BYTES
        && !value.contains('\0')
}

/// Validates a node identifier against SPEC §4.2 #3 (non-empty UTF-8, no surrounding whitespace,
/// no NUL bytes, max 128 bytes).
pub(crate) fn validate_node_id(
    value: &str,
    field: &str,
    make_err: impl FnOnce(String) -> SyncError,
) -> SyncResult<()> {
    if value.is_empty() {
        return Err(make_err(format!("{field} must not be empty")));
    }
    if value.trim() != value {
        return Err(make_err(format!(
            "{field} must not have leading or trailing whitespace"
        )));
    }
    if value.contains('\0') {
        return Err(make_err(format!("{field} must not contain NUL bytes")));
    }
    if value.len() > MAX_NODE_ID_BYTES {
        return Err(make_err(format!(
            "{field} exceeds {MAX_NODE_ID_BYTES} UTF-8 bytes (got {} bytes)",
            value.len()
        )));
    }
    Ok(())
}

/// Validates a directed link's `(source_node_id, target_node_id)` pair (SPEC §4.2 #1, #3).
pub(crate) fn validate_link_node_ids(
    source_node_id: &str,
    target_node_id: &str,
    make_err: impl Fn(String) -> SyncError,
) -> SyncResult<()> {
    validate_node_id(source_node_id, "source_node_id", &make_err)?;
    validate_node_id(target_node_id, "target_node_id", &make_err)?;
    if source_node_id == target_node_id {
        return Err(make_err(format!(
            "source_node_id and target_node_id must be distinct (got {source_node_id:?})"
        )));
    }
    Ok(())
}

/// Validates persisted `sync_outbox_meta` `(pipeline_id, source_node_id, target_node_id)`
/// against SPEC §4.2 #3 and an optional active link scope (N-1).
pub(crate) fn validate_outbox_meta_binding(
    actual_pipeline_id: &str,
    actual_source_node_id: &str,
    actual_target_node_id: &str,
    expected: Option<(&str, &str, &str)>,
    make_err: impl Fn(String) -> SyncError,
) -> SyncResult<()> {
    validate_node_id(
        actual_pipeline_id,
        "sync_outbox_meta.pipeline_id",
        &make_err,
    )?;
    validate_node_id(
        actual_source_node_id,
        "sync_outbox_meta.source_node_id",
        &make_err,
    )?;
    validate_node_id(
        actual_target_node_id,
        "sync_outbox_meta.target_node_id",
        &make_err,
    )?;
    if actual_source_node_id == actual_target_node_id {
        return Err(make_err(format!(
            "sync_outbox_meta source_node_id and target_node_id must be distinct (got {actual_source_node_id:?})"
        )));
    }
    if let Some((exp_pipeline, exp_source, exp_target)) = expected
        && (actual_pipeline_id != exp_pipeline
            || actual_source_node_id != exp_source
            || actual_target_node_id != exp_target)
    {
        return Err(make_err(format!(
            "sync_outbox_meta link binding mismatch: expected ({exp_pipeline:?}, {exp_source:?}, {exp_target:?}), got ({actual_pipeline_id:?}, {actual_source_node_id:?}, {actual_target_node_id:?})"
        )));
    }
    Ok(())
}

fn lease_lost(message: &str) -> SyncError {
    SyncError::TransactionError {
        kind: TransactionKind::LeaseLost,
        message: message.into(),
    }
}

pub(super) async fn run<T>(
    deadline: Duration,
    operation: &'static str,
    future: impl Future<Output = mysql_async::Result<T>>,
) -> SyncResult<T> {
    timeout(deadline, future)
        .await
        .map_err(|_| SyncError::ConnectionError(format!("{operation} timed out")))?
        .map_err(|error| mysql_error(operation, error))
}

fn mysql_error(operation: &str, error: mysql_async::Error) -> SyncError {
    // Driver and server descriptions may contain credentials, SQL, or row values.
    use mysql_async::Error;
    match error {
        Error::Server(server) => {
            let message = format!("{operation} failed (MySQL error {})", server.code);
            match server.code {
                1044 | 1045 | 1142 | 1143 | 1227 | 1370 => SyncError::AuthenticationError(message),
                1049 | 1054 | 1146 | 1193 => SyncError::SchemaMismatch(message),
                1205 => SyncError::TransactionError {
                    kind: TransactionKind::LockConflict,
                    message,
                },
                1213 => SyncError::TransactionError {
                    kind: TransactionKind::Deadlock,
                    message,
                },
                1451 | 1452 => SyncError::ConstraintViolation {
                    kind: ConstraintKind::ForeignKey,
                    message,
                },
                1062 | 1048 | 1264 | 1366 | 1406 => SyncError::DataConversionError(message),
                _ => SyncError::TransactionError {
                    kind: TransactionKind::Other,
                    message,
                },
            }
        }
        Error::Driver(DriverError::NoClientSslFlagFromServer) => {
            SyncError::ConfigurationError("the MySQL server does not advertise TLS".into())
        }
        _ => SyncError::ConnectionError(format!("{operation} failed")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> NodeConfig {
        toml::from_str(
            r#"
            driver = "mysql55"
            host = "127.0.0.1"
            port = 3306
            database = "source"
            username = "runtime"
            password = "database-test-secret"
            charset = "utf8"
            timezone = "+00:00"
            [pool]
            min_connections = 2
            max_connections = 4
            acquire_timeout_ms = 150
            idle_timeout_secs = 3
            max_lifetime_secs = 30
            [timeouts]
            connect_timeout_ms = 100
            query_timeout_ms = 1000
            statement_timeout_ms = 500
            "#,
        )
        .unwrap()
    }

    #[test]
    fn builds_a_tcp_pool_with_session_settings_and_timeouts() {
        let connector = MySql55Connector::new(config()).unwrap();
        let pool = connector.opts.pool_opts();
        assert_eq!(pool.constraints(), PoolConstraints::new(2, 4).unwrap());
        assert_eq!(pool.inactive_connection_ttl(), Duration::from_secs(3));
        assert_eq!(pool.abs_conn_ttl(), Some(Duration::from_secs(30)));
        assert!(!connector.opts.prefer_socket());
        assert!(connector.opts.tcp_keepalive().is_some());
        assert_eq!(connector.opts.setup()[0], "SET NAMES utf8");
        assert_eq!(connector.opts.setup()[2], "SET time_zone = '+00:00'");
        assert_eq!(connector.connect_timeout(), Duration::from_millis(100));
        assert_eq!(connector.acquire_timeout(), Duration::from_millis(150));
        assert_eq!(connector.query_timeout(), Duration::from_millis(500));

        let mut invalid = config();
        invalid.charset = Some("utf8; SELECT 1".into());
        assert!(matches!(
            MySql55Connector::new(invalid),
            Err(SyncError::ConfigurationError(_))
        ));
    }

    #[test]
    fn tls_fallback_requires_explicit_no_ssl_capability_and_prefer_mode() {
        let unsupported = DriverError::NoClientSslFlagFromServer.into();
        let handshake_failure = mysql_async::Error::from(std::io::Error::other("TLS failure"));
        for mode in [
            TlsMode::Disable,
            TlsMode::Prefer,
            TlsMode::Require,
            TlsMode::VerifyCa,
            TlsMode::VerifyFull,
        ] {
            let mut config = config();
            config.tls.mode = mode;
            if matches!(mode, TlsMode::VerifyCa | TlsMode::VerifyFull) {
                config.tls.ca_cert_path = Some("ca.pem".into());
            }
            let connector = MySql55Connector::new(config).unwrap();
            assert_eq!(
                connector.opts.ssl_opts().is_some(),
                mode != TlsMode::Disable
            );
            assert_eq!(
                connector.can_fallback(&unsupported),
                mode == TlsMode::Prefer
            );
            assert!(!connector.can_fallback(&handshake_failure));
        }
        assert!(
            tls_options(&TlsConfig {
                mode: TlsMode::VerifyFull,
                ..TlsConfig::default()
            })
            .is_err()
        );
    }

    #[test]
    fn named_locks_are_stable_bounded_and_pipeline_scoped() {
        let long_id = "源".repeat(100);
        let lock = lock_name(&long_id, "mysql_src", "pg_tgt").unwrap();
        assert_eq!(lock.len(), 64);
        assert!(lock.starts_with("bifrost:"));
        assert!(lock.is_ascii());
        assert_eq!(lock, lock_name(&long_id, "mysql_src", "pg_tgt").unwrap());
        // Distinguishes different pipelines, source nodes, target nodes, and length boundaries.
        assert_ne!(
            lock,
            lock_name("different", "mysql_src", "pg_tgt").unwrap()
        );
        assert_ne!(
            lock,
            lock_name(&long_id, "mysql_other", "pg_tgt").unwrap()
        );
        assert_ne!(
            lock,
            lock_name(&long_id, "mysql_src", "pg_other").unwrap()
        );
        assert_ne!(
            lock_name("ab", "c", "d").unwrap(),
            lock_name("a", "bc", "d").unwrap()
        );
        // Rejects empty IDs, whitespace/NUL/>128B IDs, and self-loops.
        assert!(lock_name("", "mysql_src", "pg_tgt").is_err());
        assert!(lock_name("pipe", "", "pg_tgt").is_err());
        assert!(lock_name("pipe", "mysql_src", "").is_err());
        assert!(lock_name("pipe", "same", "same").is_err());
    }

    #[test]
    fn validate_node_id_rejects_empty_whitespace_nul_and_oversized() {
        for valid in ["mysql", "pg_1", "a", &"x".repeat(128), &"🚀".repeat(32)] {
            assert!(is_valid_node_id(valid), "expected valid: {valid:?}");
            validate_node_id(valid, "node_id", SyncError::ConfigurationError).unwrap();
        }
        let too_long_ascii = "x".repeat(129);
        let too_long_utf8 = "节".repeat(43);
        for invalid in [
            "",
            " ",
            "\t",
            " node",
            "node ",
            "\nnode",
            "node\r",
            "no\0de",
            "\0",
            too_long_ascii.as_str(),
            too_long_utf8.as_str(),
        ] {
            assert!(!is_valid_node_id(invalid), "expected invalid: {invalid:?}");
            assert!(
                validate_node_id(invalid, "node_id", SyncError::ConfigurationError).is_err(),
                "expected validate_node_id err for {invalid:?}"
            );
        }
    }

    #[test]
    fn validates_55_version_and_legacy_settings() {
        for version in ["5.5.3", "5.5.62-log", "5.5.62"] {
            validate_version(version).unwrap();
        }
        for version in ["5.5", "5.5.62.1", "5.6.1", "5.5.5-10.5.2-MariaDB"] {
            assert!(matches!(
                validate_version(version),
                Err(SyncError::UnsupportedOperation(_))
            ));
        }
        let mut info = MySql55ServerInfo {
            version: "5.5.62".into(),
            tx_isolation: "REPEATABLE-READ".into(),
            sql_mode: String::new(),
            innodb_file_format: "Antelope".into(),
            innodb_large_prefix: false,
            max_allowed_packet: 1024,
        };
        validate_settings(&info, 0).unwrap();
        info.sql_mode = "STRICT_TRANS_TABLES,NO_ZERO_DATE".into();
        info.innodb_file_format = "Barracuda".into();
        validate_settings(&info, 1).unwrap();
        assert!(validate_settings(&info, 2).is_err());
        info.tx_isolation = "READ-UNCOMMITTED".into();
        assert!(validate_settings(&info, 1).is_err());
    }

    #[test]
    fn driver_error_details_never_enter_diagnostics() {
        let error = mysql_async::Error::Server(mysql_async::ServerError {
            code: 1045,
            state: "28000".into(),
            message: "database-test-secret".into(),
        });
        let mapped = mysql_error("connect to MySQL", error);
        assert!(matches!(mapped, SyncError::AuthenticationError(_)));
        assert!(!format!("{mapped:?} {mapped}").contains("database-test-secret"));
    }

    #[tokio::test]
    async fn closed_lease_fails_closed_and_closed_pool_is_reported() {
        let connector = MySql55Connector::new(config()).unwrap();
        assert!(matches!(
            connector.health_check().await,
            Err(SyncError::ConnectionError(_))
        ));
        connector.close().await.unwrap();

        let mut lease = MySql55Lease {
            conn: None,
            name: lock_name("pipeline", "mysql_src", "pg_tgt").unwrap(),
            pipeline_id: "pipeline".into(),
            source_node_id: "mysql_src".into(),
            target_node_id: "pg_tgt".into(),
            deadline: Duration::ZERO,
            node: connector.config.clone(),
        };
        for failed in [lease.check().await, lease.release().await] {
            assert!(matches!(
                failed,
                Err(SyncError::TransactionError {
                    kind: TransactionKind::LeaseLost,
                    ..
                })
            ));
        }
    }

    #[tokio::test]
    #[ignore = "requires the local Milestone 0 MySQL 5.5.62 container with SSL disabled"]
    async fn local_mysql55_smoke() -> anyhow::Result<()> {
        use crate::core::traits::SchemaInspector;
        use crate::poc::PocDbConfig;

        let poc = PocDbConfig::from_env();
        let mut config = config();
        config.host = poc.mysql_host;
        config.port = poc.mysql_port;
        config.database = poc.mysql_database.clone();
        config.username = poc.mysql_user;
        config.password = Some(SecretString::new(poc.mysql_password));
        config.pool = Default::default();
        config.timeouts = Default::default();
        config.charset = None;
        config.tls.mode = TlsMode::Disable;
        let plaintext = MySql55Connector::new(config.clone())?;
        plaintext.connect().await?;
        plaintext.close().await?;

        config.tls.mode = TlsMode::Prefer;
        let connector = MySql55Connector::new(config.clone())?;
        connector.connect().await?;
        connector.health_check().await?;
        assert_eq!(connector.server_info().await?.version, "5.5.62");

        let inspector = connector.metadata();
        let schema = &poc.mysql_database;
        let table = inspector.inspect_table(schema, "poc_items").await?;
        assert_eq!(table.primary_key, ["id"]);
        assert!(table.columns[0].unsigned);
        assert_eq!(table.columns[2].precision, Some(18));
        assert_eq!(table.columns[2].scale, Some(4));
        let child = inspector
            .inspect_table(schema, "poc_children_cascade")
            .await?;
        assert_eq!(
            child.foreign_keys[0].on_delete,
            crate::core::metadata::ReferentialAction::Cascade
        );
        assert!(matches!(
            inspector.preflight_table(schema, "poc_parents").await,
            Err(SyncError::SchemaMismatch(_))
        ));
        assert!(matches!(
            inspector
                .preflight_table(schema, "poc_composite_items")
                .await,
            Err(SyncError::SchemaMismatch(_))
        ));
        inspector.preflight_table(schema, "poc_items").await?;
        inspector.inspect_triggers(schema, "poc_items").await?;
        let fingerprint = inspector.schema_fingerprint(schema, "poc_items").await?;
        assert_eq!(
            fingerprint,
            inspector.schema_fingerprint(schema, "poc_items").await?
        );
        inspector
            .check_runtime_permissions(schema, "sync_outbox", &["poc_items"])
            .await?;
        inspector
            .check_install_permissions(schema, "sync_outbox", &["poc_items"])
            .await?;

        let pipeline = format!("bifrost-m2-meta-smoke-{}", std::process::id());
        let mut lease = connector
            .acquire_lease(&pipeline, "mysql_smoke", "pg_smoke")
            .await?;
        assert!(matches!(
            connector
                .acquire_lease(&pipeline, "mysql_smoke", "pg_smoke")
                .await,
            Err(SyncError::TransactionError {
                kind: TransactionKind::LockConflict,
                ..
            })
        ));
        connector.reconnect().await?;
        lease.check().await?;
        lease.release().await?;
        let mut lease = connector
            .acquire_lease(&pipeline, "mysql_smoke", "pg_smoke")
            .await?;
        let mut other = connector.get_conn().await?;
        let owner: Option<u64> = other
            .exec_first("SELECT IS_USED_LOCK(?)", (&lease.name,))
            .await?;
        other
            .query_drop(format!(
                "KILL CONNECTION {}",
                owner.expect("held by this test")
            ))
            .await?;
        assert!(matches!(
            lease.check().await,
            Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                ..
            })
        ));
        assert!(lease.conn.is_none());
        connector
            .acquire_lease(&pipeline, "mysql_smoke", "pg_smoke")
            .await?
            .release()
            .await?;
        drop(other);
        connector.close().await?;

        for mode in [TlsMode::Require, TlsMode::VerifyCa, TlsMode::VerifyFull] {
            config.tls.mode = mode;
            config.tls.use_system_roots = mode != TlsMode::Require;
            let connector = MySql55Connector::new(config.clone())?;
            assert!(matches!(
                connector.connect().await,
                Err(SyncError::ConfigurationError(_))
            ));
        }
        Ok(())
    }
}
