//! Milestone 3 PostgreSQL 18.7 connector & system-table real-DB acceptance tests
//! (`PLAN.md` §§3.1–3.2, `SPEC.md` §§3.8.3, 7.4, 8.1, 8.1.1, 11.1).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use bifrost::config::{
    ColumnMappingConfig, DbDriver, InstallCredentialsConfig, NodeConfig, PoolConfig, SecretString,
    SyncConfig, SyncMode, TableConfig, TimeoutConfig, TlsConfig, TlsMode,
};
use bifrost::connectors::postgres::metadata::{
    PgPreflightOptions, StringPkEquivalenceOptions, check_string_pk_equivalence,
    validate_string_pk_collation,
};
use bifrost::connectors::postgres::schema::{
    ALL_PG_SYSTEM_TABLES, APPLIED_EVENTS_TABLE, BOOTSTRAP_STATE_TABLE, CONFLICT_AUDIT_TABLE,
    OUTBOX_META_TABLE, OUTBOX_TABLE, PIPELINE_STATE_TABLE, U64_MAX_STR, quote_pg_identifier,
    quote_qualified_pg_table,
};
use bifrost::connectors::postgres::{
    CleanupTargetEndpoint, PgCoordinatedCleanup, PgDedicatedConnection, PostgresConnector,
    VerifiedSourceTableSchema, pg_pipeline_advisory_lock_key,
};
use bifrost::core::errors::{SyncError, TransactionKind};
use bifrost::core::metadata::{ColumnSchema, ReferentialAction, TriggerTiming};
use bifrost::core::models::{ApplyContext, EventScope, LeaseEpoch, OpType, SourceGeneration};
use bifrost::core::traits::{DbConnector, SchemaInspector};
use bifrost::poc::PocDbConfig;
use mysql_async::prelude::Queryable;
use rust_decimal::Decimal;

static NEXT_PG_SCHEMA_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_token() -> Result<String> {
    let seq = NEXT_PG_SCHEMA_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis();
    Ok(format!("{}_{}_{}", std::process::id(), nanos, seq))
}

fn pg_node_config(
    local: &PocDbConfig,
    schema: &str,
    username: String,
    password: String,
    install_admin: Option<(String, String)>,
) -> NodeConfig {
    NodeConfig {
        driver: DbDriver::Postgres,
        host: local.pg_host.clone(),
        port: local.pg_port,
        database: local.pg_database.clone(),
        username,
        password: Some(SecretString::new(password)),
        password_env: None,
        schema: Some(schema.to_owned()),
        timezone: Some("UTC".into()),
        charset: Some("utf8".into()),
        pool: PoolConfig {
            min_connections: 1,
            max_connections: 4,
            acquire_timeout_ms: 5_000,
            idle_timeout_secs: 60,
            max_lifetime_secs: 300,
        },
        tls: TlsConfig {
            mode: TlsMode::Prefer,
            ..Default::default()
        },
        timeouts: TimeoutConfig {
            connect_timeout_ms: 5_000,
            query_timeout_ms: 5_000,
            statement_timeout_ms: 5_000,
        },
        install_credentials: install_admin.map(|(u, p)| InstallCredentialsConfig {
            username: u,
            password: Some(SecretString::new(p)),
            password_env: None,
        }),
    }
}

struct IsolatedPgFixture {
    local: PocDbConfig,
    schema: String,
    admin: PostgresConnector,
    roles_to_drop: Vec<String>,
}

impl IsolatedPgFixture {
    async fn new(prefix: &str) -> Result<Self> {
        let local = PocDbConfig::from_env();
        let token = unique_token()?;
        let schema = format!("bifrost_m3_pgcore_{prefix}_{token}");
        let cfg = pg_node_config(
            &local,
            &schema,
            local.pg_user.clone(),
            local.pg_password.clone(),
            None,
        );
        let admin = PostgresConnector::new(cfg)?;
        admin.connect().await?;
        let client = admin.get_client().await?;
        let schema_q = quote_pg_identifier(&schema)?;
        client
            .batch_execute(&format!("CREATE SCHEMA {schema_q}"))
            .await
            .context("create isolated PG acceptance schema")?;
        drop(client);
        Ok(Self {
            local,
            schema,
            admin,
            roles_to_drop: Vec::new(),
        })
    }

    async fn create_role(&mut self, suffix: &str, password: &str) -> Result<String> {
        let role = format!("bf_m3_{suffix}_{}", unique_token()?);
        let role_q = quote_pg_identifier(&role)?;
        let client = self.admin.get_client().await?;
        client
            .batch_execute(&format!(
                "CREATE ROLE {role_q} LOGIN PASSWORD '{}'",
                password.replace('\'', "''")
            ))
            .await
            .context("create isolated PG test role")?;
        self.roles_to_drop.push(role.clone());
        Ok(role)
    }

    async fn finish(self, outcome: Result<()>) -> Result<()> {
        let cleanup_res: Result<()> = async {
            let client = self.admin.get_client().await?;
            let schema_q = quote_pg_identifier(&self.schema)?;
            client
                .batch_execute(&format!("DROP SCHEMA IF EXISTS {schema_q} CASCADE"))
                .await?;
            for role in &self.roles_to_drop {
                let role_q = quote_pg_identifier(role)?;
                let _ = client
                    .batch_execute(&format!("DROP OWNED BY {role_q} CASCADE"))
                    .await;
                client
                    .batch_execute(&format!("DROP ROLE IF EXISTS {role_q}"))
                    .await?;
            }
            drop(client);
            self.admin.close().await?;
            Ok(())
        }
        .await;
        match (outcome, cleanup_res) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(err), Ok(())) => Err(err),
            (Ok(()), Err(clean)) => Err(clean),
            (Err(err), Err(clean)) => Err(err.context(format!("cleanup also failed: {clean:#}"))),
        }
    }
}

#[tokio::test]
async fn pg_pool_health_eviction_timeout_single_conn_and_dedicated() -> Result<()> {
    let mut fixture = IsolatedPgFixture::new("pool").await?;
    let runtime_pw = "RuntimePass_2026";
    let runtime_role = fixture.create_role("rt", runtime_pw).await?;

    let outcome: Result<()> = async {
        // Separated install_credentials vs minimal runtime credentials
        let admin_client = fixture.admin.get_client().await?;
        let schema_q = quote_pg_identifier(&fixture.schema)?;
        let rt_q = quote_pg_identifier(&runtime_role)?;
        admin_client
            .batch_execute(&format!(
                "GRANT USAGE ON SCHEMA {schema_q} TO {rt_q}; \
                 REVOKE CREATE ON SCHEMA {schema_q} FROM {rt_q};"
            ))
            .await?;
        drop(admin_client);

        let mut rt_cfg = pg_node_config(
            &fixture.local,
            &fixture.schema,
            runtime_role.clone(),
            runtime_pw.to_owned(),
            Some((
                fixture.local.pg_user.clone(),
                fixture.local.pg_password.clone(),
            )),
        );
        // Explicitly constrain max_connections = 1 to verify single-slot eviction,
        // PoolTimeout separation, and zero nested connection checkout deadlocks.
        rt_cfg.pool.min_connections = 1;
        rt_cfg.pool.max_connections = 1;
        rt_cfg.pool.acquire_timeout_ms = 250;
        rt_cfg.timeouts.statement_timeout_ms = 800;
        rt_cfg.timeouts.query_timeout_ms = 5_000;

        let connector = PostgresConnector::new(rt_cfg)?;
        // Unconnected checkout must fail closed without triggering auto-connect.
        ensure!(matches!(
            connector.get_client().await,
            Err(SyncError::ConnectionError(_))
        ));

        connector.connect().await?;
        connector.health_check().await?;
        let info = connector.server_info().await?;
        ensure!(info.major_version >= 18);
        ensure!(info.server_encoding.eq_ignore_ascii_case("UTF8"));
        ensure!(info.client_encoding.eq_ignore_ascii_case("UTF8"));
        ensure!(info.timezone == "UTC");
        ensure!(info.current_user == runtime_role);

        // Install credentials create and verify all 8 system tables even when runtime lacks CREATE.
        connector.ensure_system_tables().await?;
        let created = connector
            .schema_manager()
            .inspect_existing_system_tables()
            .await?;
        ensure!(created.len() == ALL_PG_SYSTEM_TABLES.len());

        // Grant runtime role DML on managed system tables and test non-nested single-conn ensure_pipeline_state_row!
        {
            let admin_c = fixture.admin.get_client().await?;
            admin_c
                .batch_execute(&format!(
                    "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {schema_q} TO {rt_q}"
                ))
                .await?;
        }
        let seeded = connector
            .schema_manager()
            .ensure_pipeline_state_row("single_conn_pipe", "mysql", "pg", 1, 1, "holder-1")
            .await?;
        ensure!(seeded.holder_id == "holder-1" && seeded.fence_seq == 1);

        // Verify configured statement_timeout applies on pooled connections.
        {
            let pooled = connector.get_client().await?;
            let sleep_res = pooled.query_one("SELECT pg_sleep(1.5)", &[]).await;
            ensure!(
                sleep_res.is_err(),
                "expected statement_timeout to cancel pg_sleep(1.5)"
            );
        }

        // Verify PoolTimeout (saturation) is NOT misclassified as a broken connection and does NOT rebuild/evict.
        let epoch_before_sat = connector.pool().pool_epoch();
        let reconnect_before_sat = connector.pool().reconnect_count();
        let evicted_before_sat = connector.pool().evicted_count();
        {
            let held = connector.get_client().await?;
            let held_pid: i32 = held
                .query_one("SELECT pg_backend_pid()", &[])
                .await?
                .get(0);
            let sat_err = connector.get_client().await;
            ensure!(
                matches!(
                    sat_err,
                    Err(SyncError::TransactionError {
                        kind: TransactionKind::LockConflict,
                        ..
                    })
                ),
                "pool wait saturation must map to LockConflict instead of broken ConnectionError, got {sat_err:?}"
            );
            ensure!(connector.pool().pool_epoch() == epoch_before_sat);
            ensure!(connector.pool().reconnect_count() == reconnect_before_sat);
            ensure!(connector.pool().evicted_count() == evicted_before_sat);
            let after_sat_pid: i32 = held
                .query_one("SELECT pg_backend_pid()", &[])
                .await?
                .get(0);
            ensure!(after_sat_pid == held_pid);
        }

        // Verify CreateFailure against an unreachable closed port is NOT misclassified as Wait LockConflict.
        {
            let closed_port = {
                let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
                listener.local_addr()?.port()
            };
            let mut bad_cfg = pg_node_config(
                &fixture.local,
                &fixture.schema,
                fixture.local.pg_user.clone(),
                fixture.local.pg_password.clone(),
                None,
            );
            bad_cfg.host = "127.0.0.1".into();
            bad_cfg.port = closed_port;
            bad_cfg.pool.min_connections = 0;
            bad_cfg.timeouts.connect_timeout_ms = 250;
            bad_cfg.pool.acquire_timeout_ms = 5_000;
            let dead_conn = PostgresConnector::new(bad_cfg)?;
            let create_err = dead_conn.connect().await;
            ensure!(
                matches!(create_err, Err(SyncError::ConnectionError(_))),
                "closed-port connect failure must map to ConnectionError (not LockConflict saturation), got {create_err:?}"
            );
        }

        // Verify explicit pool reconnect increments epoch & reconnect_count.
        let epoch_before = connector.pool().pool_epoch();
        connector.reconnect().await?;
        ensure!(connector.pool().pool_epoch() == epoch_before + 1);
        ensure!(connector.pool().reconnect_count() >= 1);

        // Kill the sole pooled backend PID, then prove that the VERY FIRST call to get_client()
        // evicts the dead connection immediately (without returning it to the pool and without
        // needing any caller retry loop) and returns a healthy replacement connection.
        let dead_pid: i32 = {
            let client = connector.get_client().await?;
            client
                .query_one("SELECT pg_backend_pid()", &[])
                .await?
                .get(0)
        };
        {
            let killer = fixture.admin.get_client().await?;
            let terminated: bool = killer
                .query_one("SELECT pg_terminate_backend($1)", &[&dead_pid])
                .await?
                .get(0);
            ensure!(
                terminated,
                "expected pg_terminate_backend to kill idle pool backend"
            );
        }
        let evicted_before_kill = connector.pool().evicted_count();
        let failures_before_kill = connector.pool().recycle_failure_counts();
        let first_attempt_client = connector.get_client().await?;
        let new_pid: i32 = first_attempt_client
            .query_one("SELECT pg_backend_pid()", &[])
            .await?
            .get(0);
        ensure!(
            new_pid != dead_pid,
            "very first get_client() after backend kill must return fresh PID (dead={dead_pid}, got={new_pid})"
        );
        ensure!(
            connector.pool().evicted_count() == evicted_before_kill + 1
                && connector.pool().recycle_failure_counts().total()
                    == failures_before_kill.total() + 1,
            "pre_recycle hook must classify and count dead idle connection recycle eviction"
        );
        // Kill the checked-out connection and prove verify_client_or_evict() evicts it via Object::take
        // on the first check without returning it to the pool (`pool_status() == (0, 0)`).
        {
            let killer = fixture.admin.get_client().await?;
            let killed: bool = killer
                .query_one("SELECT pg_terminate_backend($1)", &[&new_pid])
                .await?
                .get(0);
            ensure!(killed);
        }
        let evict_res = connector
            .pool()
            .verify_client_or_evict(first_attempt_client)
            .await;
        ensure!(matches!(evict_res, Err(SyncError::ConnectionError(_))));
        ensure!(
            connector.pool().evicted_count() == evicted_before_kill + 2,
            "broken checked-out connection must be evicted via Object::take immediately"
        );
        let status_after_evict = connector
            .pool()
            .pool_status()
            .await
            .context("expected active pool status after eviction")?;
        ensure!(
            status_after_evict == (0, 0),
            "evicted connection must not be returned to pool, got status {status_after_evict:?}"
        );
        let recovered_client = connector.get_client().await?;
        let recovered_pid: i32 = recovered_client
            .query_one("SELECT pg_backend_pid()", &[])
            .await?
            .get(0);
        ensure!(recovered_pid != new_pid);
        drop(recovered_client);
        let status = connector
            .pool()
            .pool_status()
            .await
            .context("expected active pool status")?;
        ensure!(status == (1, 1));

        // Verify dedicated unpooled connection semantics & advisory lock exclusivity.
        let ded1: PgDedicatedConnection = connector.connect_dedicated().await?;
        let ded2: PgDedicatedConnection = connector.connect_dedicated().await?;
        let lock_key: i64 = 0x4249_4652_0001_i64;
        let got1: bool = ded1
            .query_one("SELECT pg_try_advisory_lock($1)", &[&lock_key])
            .await?
            .get(0);
        let got2: bool = ded2
            .query_one("SELECT pg_try_advisory_lock($1)", &[&lock_key])
            .await?
            .get(0);
        ensure!(
            got1 && !got2,
            "dedicated connections must enforce mutual advisory lock exclusion"
        );
        ded1.close().await;
        let mut acquired_after_close = false;
        for _ in 0..20 {
            if ded2
                .query_one("SELECT pg_try_advisory_lock($1)", &[&lock_key])
                .await?
                .get::<_, bool>(0)
            {
                acquired_after_close = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        ensure!(
            acquired_after_close,
            "second dedicated connection must acquire advisory lock after first closes"
        );
        ded2.close().await;

        connector.close().await?;
        ensure!(matches!(
            connector.get_client().await,
            Err(SyncError::ConnectionError(_))
        ));
        Ok(())
    }
    .await;

    fixture.finish(outcome).await
}

#[tokio::test]
async fn pg_metadata_inheritance_fks_gap07_partial_expr_and_collation() -> Result<()> {
    let mut fixture = IsolatedPgFixture::new("meta").await?;
    let low_priv_pw = "LowPriv_2026";
    let low_priv_role = fixture.create_role("ro", low_priv_pw).await?;

    let outcome: Result<()> = async {
        let client = fixture.admin.get_client().await?;
        let s = quote_pg_identifier(&fixture.schema)?;
        let ro_q = quote_pg_identifier(&low_priv_role)?;

        client
            .batch_execute(&format!(
                "CREATE COLLATION {s}.\"nondet_icu\" (provider = icu, locale = 'und-u-ks-level2', deterministic = false);

                 CREATE TABLE {s}.\"parents_safe\" (
                     \"tenant_id\" INTEGER NOT NULL,
                     \"id\" BIGINT GENERATED ALWAYS AS IDENTITY NOT NULL,
                     \"code\" VARCHAR(32) COLLATE \"C.utf8\" NOT NULL,
                     \"amount\" NUMERIC(20, 0) NOT NULL,
                     PRIMARY KEY (\"code\", \"tenant_id\")
                 );
                 CREATE TABLE {s}.\"child_safe\" (
                     \"id\" SERIAL PRIMARY KEY,
                     \"parent_code\" VARCHAR(32) COLLATE \"C.utf8\" NOT NULL,
                     \"parent_tenant\" INTEGER NOT NULL,
                     FOREIGN KEY (\"parent_code\", \"parent_tenant\")
                         REFERENCES {s}.\"parents_safe\" (\"code\", \"tenant_id\")
                         ON UPDATE RESTRICT ON DELETE NO ACTION
                 );

                 -- Partitioned table & inherited child FKs (SPEC §7.4 + recursive pg_inherits scan)
                 CREATE TABLE {s}.\"part_ref_target\" (\"id\" BIGINT PRIMARY KEY);
                 CREATE TABLE {s}.\"part_orders\" (
                     \"id\" BIGINT NOT NULL,
                     \"region\" INTEGER NOT NULL,
                     \"ref_id\" BIGINT,
                     PRIMARY KEY (\"id\", \"region\")
                 ) PARTITION BY RANGE (\"region\");
                 CREATE TABLE {s}.\"part_orders_p1\"
                     PARTITION OF {s}.\"part_orders\" FOR VALUES FROM (0) TO (100);
                 -- Leaf-only cascading outgoing FK!
                 ALTER TABLE {s}.\"part_orders_p1\"
                     ADD CONSTRAINT \"fk_leaf_cascade\"
                     FOREIGN KEY (\"ref_id\") REFERENCES {s}.\"part_ref_target\"(\"id\")
                     ON DELETE CASCADE;

                 -- Separate partitioned parent where an external child table references a leaf partition with ON DELETE CASCADE
                 CREATE TABLE {s}.\"part_parent\" (
                     \"id\" BIGINT NOT NULL,
                     \"bucket\" INTEGER NOT NULL,
                     PRIMARY KEY (\"id\", \"bucket\")
                 ) PARTITION BY RANGE (\"bucket\");
                 CREATE TABLE {s}.\"part_parent_b1\"
                     PARTITION OF {s}.\"part_parent\" FOR VALUES FROM (0) TO (10);
                 CREATE TABLE {s}.\"ext_child_of_leaf\" (
                     \"id\" BIGINT PRIMARY KEY,
                     \"parent_id\" BIGINT NOT NULL,
                     \"bucket\" INTEGER NOT NULL,
                     FOREIGN KEY (\"parent_id\", \"bucket\")
                         REFERENCES {s}.\"part_parent_b1\" (\"id\", \"bucket\")
                         ON DELETE CASCADE
                 );

                 -- Legacy INHERITS table with child cascading FK
                 CREATE TABLE {s}.\"inh_base\" (\"id\" BIGINT PRIMARY KEY);
                 CREATE TABLE {s}.\"inh_leaf\" (
                     \"ref_id\" BIGINT REFERENCES {s}.\"part_ref_target\"(\"id\") ON UPDATE CASCADE
                 ) INHERITS ({s}.\"inh_base\");

                 -- Partitioned table without cascading FKs, with a leaf-only standalone unique index (GAP-07 check)
                 CREATE TABLE {s}.\"part_uq_parent\" (
                     \"id\" BIGINT NOT NULL,
                     \"bucket\" INTEGER NOT NULL,
                     \"code\" VARCHAR(32) COLLATE \"C\" NOT NULL,
                     PRIMARY KEY (\"id\", \"bucket\")
                 ) PARTITION BY RANGE (\"bucket\");
                 CREATE TABLE {s}.\"part_uq_p1\"
                     PARTITION OF {s}.\"part_uq_parent\" FOR VALUES FROM (0) TO (10);
                 CREATE UNIQUE INDEX \"uq_leaf_only_code\"
                     ON {s}.\"part_uq_p1\" (\"code\");

                 -- Partitioned table with parent-level partitioned UNIQUE INDEX attached onto leaf (`part_attached_p1`)
                 CREATE TABLE {s}.\"part_attached_parent\" (
                     \"id\" BIGINT NOT NULL,
                     \"bucket\" INTEGER NOT NULL,
                     \"code\" VARCHAR(32) COLLATE \"C\" NOT NULL,
                     PRIMARY KEY (\"id\", \"bucket\")
                 ) PARTITION BY RANGE (\"bucket\");
                 CREATE TABLE {s}.\"part_attached_p1\"
                     PARTITION OF {s}.\"part_attached_parent\" FOR VALUES FROM (0) TO (10);
                 CREATE UNIQUE INDEX \"uq_parent_attached\"
                     ON {s}.\"part_attached_parent\" (\"bucket\", \"code\");

                 -- Standalone unique index backing an incoming FK (`contype = 'f'` must NOT hide it from GAP-07!)
                 CREATE TABLE {s}.\"fk_uq_parent\" (
                     \"id\" BIGINT PRIMARY KEY,
                     \"code\" VARCHAR(32) COLLATE \"C\" NOT NULL
                 );
                 CREATE UNIQUE INDEX \"uq_fk_backing\"
                     ON {s}.\"fk_uq_parent\" (\"code\");
                 CREATE TABLE {s}.\"fk_uq_child\" (
                     \"id\" BIGINT PRIMARY KEY,
                     \"parent_code\" VARCHAR(32) COLLATE \"C\" NOT NULL,
                     FOREIGN KEY (\"parent_code\")
                         REFERENCES {s}.\"fk_uq_parent\" (\"code\")
                         ON UPDATE RESTRICT ON DELETE NO ACTION
                 );

                 -- Views, no-PK, deferrable PK
                 CREATE TABLE {s}.\"no_pk\" (\"v\" TEXT);
                 CREATE VIEW {s}.\"safe_view\" AS SELECT \"id\" FROM {s}.\"parents_safe\";
                 CREATE TABLE {s}.\"deferrable_pk\" (
                     \"id\" BIGINT NOT NULL,
                     CONSTRAINT \"pk_def\" PRIMARY KEY (\"id\") DEFERRABLE INITIALLY DEFERRED
                 );

                 -- GAP-07 secondary unique, partial unique index, expression unique index
                 CREATE TABLE {s}.\"swap_immediate\" (
                     \"id\" BIGINT PRIMARY KEY,
                     \"slot\" INTEGER NOT NULL,
                     CONSTRAINT \"uq_imm\" UNIQUE (\"slot\")
                 );
                 CREATE TABLE {s}.\"swap_unique_index\" (
                     \"id\" BIGINT PRIMARY KEY,
                     \"slot\" INTEGER NOT NULL
                 );
                 CREATE UNIQUE INDEX \"idx_swap_uq\" ON {s}.\"swap_unique_index\" (\"slot\");
                 CREATE TABLE {s}.\"swap_partial\" (
                     \"id\" BIGINT PRIMARY KEY,
                     \"code\" VARCHAR(32) COLLATE \"C\" NOT NULL,
                     \"active\" BOOLEAN NOT NULL
                 );
                 CREATE UNIQUE INDEX \"uq_partial_active_code\"
                     ON {s}.\"swap_partial\" (\"code\") WHERE \"active\";
                 CREATE TABLE {s}.\"swap_expr\" (
                     \"id\" BIGINT PRIMARY KEY,
                     \"code\" VARCHAR(32) COLLATE \"C\" NOT NULL
                 );
                 CREATE UNIQUE INDEX \"uq_expr_lower_code\"
                     ON {s}.\"swap_expr\" (LOWER(\"code\"));
                 CREATE TABLE {s}.\"swap_deferrable\" (
                     \"id\" BIGINT PRIMARY KEY,
                     \"slot\" INTEGER NOT NULL,
                     CONSTRAINT \"uq_def\" UNIQUE (\"slot\") DEFERRABLE INITIALLY IMMEDIATE
                 );

                 -- String PK collation variants
                 CREATE TABLE {s}.\"pk_c_ok\" (
                     \"id\" VARCHAR(32) COLLATE \"C\" PRIMARY KEY
                 );
                 CREATE TABLE {s}.\"pk_posix_ok\" (
                     \"id\" TEXT COLLATE \"POSIX\" PRIMARY KEY
                 );
                 CREATE TABLE {s}.\"pk_locale\" (
                     \"id\" VARCHAR(32) COLLATE \"en_US.utf8\" PRIMARY KEY
                 );
                 CREATE TABLE {s}.\"pk_icu_locale\" (
                     \"id\" VARCHAR(32) COLLATE \"und-x-icu\" PRIMARY KEY
                 );
                 CREATE TABLE {s}.\"pk_nondet\" (
                     \"id\" VARCHAR(32) COLLATE {s}.\"nondet_icu\" PRIMARY KEY
                 );
                 CREATE TABLE {s}.\"pk_bpchar\" (
                     \"id\" CHAR(8) COLLATE \"C\" PRIMARY KEY
                 );
                 CREATE TABLE {s}.\"pk_c_utf8_ok\" (
                     \"id\" VARCHAR(32) COLLATE \"C.utf8\" PRIMARY KEY
                 );
                 CREATE TABLE {s}.\"pk_bytea_ok\" (
                     \"id\" BYTEA PRIMARY KEY
                 );
                 CREATE TABLE {s}.\"pk_bypass_pg\" (
                     \"id\" BIGINT NOT NULL UNIQUE,
                     \"code\" VARCHAR(32) COLLATE \"C\" NOT NULL PRIMARY KEY
                 );
                 CREATE TABLE {s}.\"pk_id_only_pg\" (
                     \"id\" BIGINT NOT NULL PRIMARY KEY,
                     \"code\" VARCHAR(32) COLLATE \"C\" NOT NULL UNIQUE
                 );

                 -- Business triggers
                 CREATE FUNCTION {s}.\"audit_fn\"() RETURNS TRIGGER LANGUAGE plpgsql AS $$
                 BEGIN
                     RETURN COALESCE(NEW, OLD);
                 END;
                 $$;
                 CREATE TRIGGER \"trg_before_ins\"
                     BEFORE INSERT ON {s}.\"parents_safe\"
                     FOR EACH ROW EXECUTE FUNCTION {s}.\"audit_fn\"();
                 CREATE TRIGGER \"trg_after_ud\"
                     AFTER UPDATE OR DELETE ON {s}.\"parents_safe\"
                     FOR EACH ROW EXECUTE FUNCTION {s}.\"audit_fn\"();

                 GRANT USAGE ON SCHEMA {s} TO {ro_q};
                 GRANT SELECT ON {s}.\"parents_safe\" TO {ro_q};"
            ))
            .await
            .context("create PG metadata test tables")?;
        drop(client);

        let inspector = fixture.admin.metadata();
        let schema = &fixture.schema;

        // 1. Physical column order, composite PK order, FK & trigger metadata
        let parent_meta = inspector
            .preflight_table(
                schema,
                "parents_safe",
                PgPreflightOptions {
                    allow_secondary_unique_swap: false,
                    strict_string_pk_collation: true,
                    allowed_nonstandard_unique_indexes: BTreeSet::new(),
                },
            )
            .await?;
        let col_names: Vec<&str> = parent_meta
            .schema
            .columns
            .iter()
            .map(|c| c.name.as_str())
            .collect();
        ensure!(col_names == ["tenant_id", "id", "code", "amount"]);
        ensure!(parent_meta.schema.primary_key == ["code", "tenant_id"]);
        ensure!(
            inspector
                .inspect_primary_key_generation(schema, "parents_safe")
                .await?
                .generated_columns
                .is_empty()
        );
        let child_safe_meta = inspector
            .preflight_table(schema, "child_safe", PgPreflightOptions::default())
            .await?;
        ensure!(
            inspector
                .inspect_primary_key_generation(schema, "child_safe")
                .await?
                .generated_columns
                == ["id"]
        );
        ensure!(child_safe_meta.schema.foreign_keys.len() == 1);
        ensure!(
            child_safe_meta.schema.foreign_keys[0].on_update == ReferentialAction::Restrict
                && child_safe_meta.schema.foreign_keys[0].on_delete == ReferentialAction::NoAction
        );

        let triggers = inspector.inspect_triggers(schema, "parents_safe").await?;
        ensure!(triggers.len() == 2);
        ensure!(
            triggers[0].name == "trg_after_ud"
                && triggers[0].timing == TriggerTiming::After
                && triggers[0].events == [OpType::Update, OpType::Delete]
        );
        ensure!(
            triggers[1].name == "trg_before_ins"
                && triggers[1].timing == TriggerTiming::Before
                && triggers[1].events == [OpType::Insert]
        );

        let fp1 = inspector.schema_fingerprint(schema, "parents_safe").await?;
        let fp2 = inspector.schema_fingerprint(schema, "parents_safe").await?;
        ensure!(fp1 == fp2 && fp1.0.starts_with("pg18:v1:sha256:"));
        ensure!(fp1 != inspector.schema_fingerprint(schema, "child_safe").await?);

        // 2. Recursive partition & pg_inherits FK cascade rejections (both outgoing leaf + reverse incoming)
        for bad_inh_tbl in ["part_orders", "part_parent", "inh_base", "part_ref_target"] {
            let err = inspector
                .preflight_table(schema, bad_inh_tbl, PgPreflightOptions::default())
                .await;
            ensure!(
                matches!(err, Err(SyncError::SchemaMismatch(_))),
                "partition/inheritance relation {bad_inh_tbl} with cascading descendant/incoming FK must fail preflight, got {err:?}"
            );
        }

        // Views, no-PK, deferrable PK rejections
        for invalid in ["no_pk", "safe_view", "deferrable_pk"] {
            let err = inspector
                .preflight_table(schema, invalid, PgPreflightOptions::default())
                .await;
            ensure!(
                matches!(err, Err(SyncError::SchemaMismatch(_))),
                "invalid relation {invalid} must fail preflight, got {err:?}"
            );
        }

        // 3. GAP-07: Partial (`WHERE`) and expression unique indexes are captured, rejected by default,
        // rejected even if registered when GAP-07 swap is enabled, and allowed only under explicit registration when non-swap.
        let partial_meta = inspector.inspect_table_detail(schema, "swap_partial").await?;
        ensure!(partial_meta.unique_details.len() == 1 && partial_meta.unique_details[0].is_partial);
        let expr_meta = inspector.inspect_table_detail(schema, "swap_expr").await?;
        ensure!(expr_meta.unique_details.len() == 1 && expr_meta.unique_details[0].is_expression);

        for (tbl, idx_name) in [
            ("swap_partial", "uq_partial_active_code"),
            ("swap_expr", "uq_expr_lower_code"),
        ] {
            ensure!(matches!(
                inspector
                    .preflight_table(schema, tbl, PgPreflightOptions::default())
                    .await,
                Err(SyncError::SchemaMismatch(_))
            ));
            let mut reg = BTreeSet::new();
            reg.insert(idx_name.to_owned());
            ensure!(matches!(
                inspector
                    .preflight_table(
                        schema,
                        tbl,
                        PgPreflightOptions {
                            allow_secondary_unique_swap: true,
                            strict_string_pk_collation: false,
                            allowed_nonstandard_unique_indexes: reg.clone(),
                        },
                    )
                    .await,
                Err(SyncError::SchemaMismatch(_))
            ));
            inspector
                .preflight_table(
                    schema,
                    tbl,
                    PgPreflightOptions {
                        allow_secondary_unique_swap: false,
                        strict_string_pk_collation: false,
                        allowed_nonstandard_unique_indexes: reg,
                    },
                )
                .await?;
        }

        for non_def in ["swap_immediate", "swap_unique_index"] {
            ensure!(matches!(
                inspector
                    .preflight_table(
                        schema,
                        non_def,
                        PgPreflightOptions {
                            allow_secondary_unique_swap: true,
                            strict_string_pk_collation: false,
                            allowed_nonstandard_unique_indexes: BTreeSet::new(),
                        },
                    )
                    .await,
                Err(SyncError::SchemaMismatch(_))
            ));
        }
        let swap_ok = inspector
            .preflight_table(
                schema,
                "swap_deferrable",
                PgPreflightOptions {
                    allow_secondary_unique_swap: true,
                    strict_string_pk_collation: false,
                    allowed_nonstandard_unique_indexes: BTreeSet::new(),
                },
            )
            .await?;
        ensure!(swap_ok.unique_details.len() == 1 && swap_ok.unique_details[0].deferrable);

        // GAP-07 must also discover & reject non-deferrable unique indexes on leaf partitions
        // (`part_uq_p1`), parent-attached partition unique indexes when inspecting a leaf
        // directly (`part_attached_p1`), and standalone unique indexes that back incoming FKs (`fk_uq_parent`).
        for gap07_leaf_or_fk_tbl in [
            "part_uq_parent",
            "part_attached_parent",
            "part_attached_p1",
            "fk_uq_parent",
        ] {
            let meta = inspector
                .inspect_table_detail(schema, gap07_leaf_or_fk_tbl)
                .await?;
            ensure!(
                !meta.unique_details.is_empty(),
                "expected unique_details populated for {gap07_leaf_or_fk_tbl}"
            );
            if gap07_leaf_or_fk_tbl == "part_attached_parent"
                || gap07_leaf_or_fk_tbl == "part_attached_p1"
            {
                ensure!(
                    meta.unique_details.len() == 1,
                    "expected exactly 1 attached/partition unique index on {gap07_leaf_or_fk_tbl}, got {:?}",
                    meta.unique_details
                );
            }
            let gap_err = inspector
                .preflight_table(
                    schema,
                    gap07_leaf_or_fk_tbl,
                    PgPreflightOptions {
                        allow_secondary_unique_swap: true,
                        strict_string_pk_collation: false,
                        allowed_nonstandard_unique_indexes: BTreeSet::new(),
                    },
                )
                .await;
            ensure!(
                matches!(gap_err, Err(SyncError::SchemaMismatch(_))),
                "GAP-07 must inspect and reject non-deferrable unique index on {gap07_leaf_or_fk_tbl}, got {gap_err:?}"
            );
        }

        {
            let mut c = fixture.admin.get_client().await?;
            c.batch_execute(&format!(
                "INSERT INTO {s}.\"swap_deferrable\" (\"id\", \"slot\") VALUES (1, 10), (2, 20)"
            ))
            .await?;
            let tx = c.transaction().await?;
            tx.batch_execute(&format!(
                "SET CONSTRAINTS {s}.\"uq_def\" DEFERRED; \
                 UPDATE {s}.\"swap_deferrable\" SET \"slot\" = 20 WHERE \"id\" = 1; \
                 UPDATE {s}.\"swap_deferrable\" SET \"slot\" = 10 WHERE \"id\" = 2;"
            ))
            .await?;
            tx.commit().await?;
        }

        // 4. Cross-engine string PK collation equivalence:
        //    - MySQL PAD SPACE (`utf8mb4_bin`) and `*_ci` collations MUST fail ALWAYS (even with opt-in).
        //    - Distinct compatible NO PAD byte-order aliases (`C` <-> `C.UTF-8`) require opt-in
        //      (`allow_compatible_no_pad_aliases = true`); matching NO PAD (`C` <-> `C` or `POSIX`)
        //      succeeds by default subject to length bounds.
        let mut sync_cfg = SyncConfig::load_from_str(include_str!("../config.example.toml"))?;
        sync_cfg.pipeline.mode = SyncMode::Bidirectional;
        for ok_tbl in ["pk_c_ok", "pk_posix_ok"] {
            let ok_meta = inspector.inspect_table_detail(schema, ok_tbl).await?;
            // Without queried peer source metadata, preflight_table_for_config MUST fail closed
            // (never synthesize or skip string PK verification).
            ensure!(matches!(
                inspector
                    .preflight_table_for_config(&sync_cfg, schema, ok_tbl, false)
                    .await,
                Err(SyncError::SchemaMismatch(_))
            ));
            let mysql_pad_space_src = ColumnSchema {
                name: "id".into(),
                data_type: "varchar".into(),
                nullable: false,
                unsigned: false,
                max_length: Some(32),
                precision: None,
                scale: None,
                character_set: Some("utf8mb4".into()),
                collation: Some("utf8mb4_bin".into()),
                default_expression: None,
            };
            // Reject PAD SPACE utf8mb4_bin vs PG NO PAD even when opt-in is enabled!
            for opts in [
                StringPkEquivalenceOptions::default(),
                StringPkEquivalenceOptions {
                    allow_compatible_no_pad_aliases: true,
                },
            ] {
                ensure!(
                    matches!(
                        check_string_pk_equivalence(
                            &mysql_pad_space_src,
                            &ok_meta.column_details[0],
                            opts,
                        ),
                        Err(SyncError::SchemaMismatch(_))
                    ),
                    "MySQL PAD SPACE utf8mb4_bin must be rejected even under opt-in {opts:?}"
                );
            }

            // Case-insensitive source rejected even under opt-in
            let ci_src = ColumnSchema {
                collation: Some("utf8mb4_general_ci".into()),
                ..mysql_pad_space_src.clone()
            };
            ensure!(matches!(
                check_string_pk_equivalence(
                    &ci_src,
                    &ok_meta.column_details[0],
                    StringPkEquivalenceOptions {
                        allow_compatible_no_pad_aliases: true,
                    }
                ),
                Err(SyncError::SchemaMismatch(_))
            ));

            // Cross-alias NO PAD (`C.UTF-8` vs `C`/`POSIX`) rejected without opt-in, allowed with opt-in!
            let alias_no_pad_src = ColumnSchema {
                collation: Some("C.UTF-8".into()),
                ..mysql_pad_space_src
            };
            ensure!(matches!(
                check_string_pk_equivalence(
                    &alias_no_pad_src,
                    &ok_meta.column_details[0],
                    StringPkEquivalenceOptions::default(),
                ),
                Err(SyncError::SchemaMismatch(_))
            ));
            check_string_pk_equivalence(
                &alias_no_pad_src,
                &ok_meta.column_details[0],
                StringPkEquivalenceOptions {
                    allow_compatible_no_pad_aliases: true,
                },
            )?;
            let too_long_src = ColumnSchema {
                max_length: Some(64),
                ..alias_no_pad_src
            };
            if ok_tbl == "pk_c_ok" {
                ensure!(matches!(
                    check_string_pk_equivalence(
                        &too_long_src,
                        &ok_meta.column_details[0],
                        StringPkEquivalenceOptions {
                            allow_compatible_no_pad_aliases: true,
                        },
                    ),
                    Err(SyncError::SchemaMismatch(_))
                ));
            } else {
                check_string_pk_equivalence(
                    &too_long_src,
                    &ok_meta.column_details[0],
                    StringPkEquivalenceOptions {
                        allow_compatible_no_pad_aliases: true,
                    },
                )?;
            }
        }

        // preflight_config must bind real queried source metadata (via VerifiedSourceTableSchema),
        // enforce matching source driver & qualified `(schema, table, column)` keys, verify PK
        // alignment before checking string PK collations, and reject forged/wrong-engine schemas.
        {
            let mysql_db = format!("bifrost_m3_pgcore_mysql_{}", unique_token()?);
            let mysql_db_other = format!("bifrost_m3_pgcore_mysql_other_{}", unique_token()?);
            let mysql_root = fixture.local.mysql_root_pool();
            {
                let mut mc = mysql_root.get_conn().await?;
                mc.query_drop(format!("CREATE DATABASE `{mysql_db}`"))
                    .await?;
                mc.query_drop(format!("CREATE DATABASE `{mysql_db_other}`"))
                    .await?;
                mc.query_drop(format!(
                    "CREATE TABLE `{mysql_db}`.`pk_mysql_bin` (
                        `id` VARCHAR(32) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL PRIMARY KEY
                     ) ENGINE=InnoDB"
                ))
                .await?;
                mc.query_drop(format!(
                    "CREATE TABLE `{mysql_db}`.`pk_mysql_rawbin` (
                        `id` VARBINARY(32) NOT NULL PRIMARY KEY
                     ) ENGINE=InnoDB"
                ))
                .await?;
                mc.query_drop(format!(
                    "CREATE TABLE `{mysql_db_other}`.`pk_mysql_rawbin` (
                        `id` VARBINARY(32) NOT NULL PRIMARY KEY
                     ) ENGINE=InnoDB"
                ))
                .await?;
                mc.query_drop(format!(
                    "CREATE TABLE `{mysql_db}`.`pk_bypass_src` (
                        `id` BIGINT NOT NULL,
                        `code` VARCHAR(32) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
                        UNIQUE KEY `uq_bypass_id` (`id`),
                        PRIMARY KEY (`code`)
                     ) ENGINE=InnoDB"
                ))
                .await?;
                mc.query_drop(format!(
                    "CREATE TABLE `{mysql_db}`.`pk_id_only_src` (
                        `id` BIGINT NOT NULL PRIMARY KEY,
                        `code` VARCHAR(32) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
                        UNIQUE KEY `uq_id_only_code` (`code`)
                     ) ENGINE=InnoDB"
                ))
                .await?;
            }

            let mysql_outcome: Result<()> = async {
                let mut pk_cfg = SyncConfig::load_from_str(include_str!("../config.example.toml"))?;
                {
                    let mysql_node = pk_cfg.nodes.get_mut("mysql_source").unwrap();
                    mysql_node.driver = DbDriver::Mysql55;
                    mysql_node.host = fixture.local.mysql_host.clone();
                    mysql_node.port = fixture.local.mysql_port;
                    mysql_node.database = mysql_db.clone();
                    mysql_node.username = "root".into();
                    mysql_node.password =
                        Some(SecretString::new(fixture.local.mysql_root_password.clone()));
                    mysql_node.password_env = None;
                }
                let mysql_source_node = pk_cfg.nodes.get("mysql_source").unwrap().clone();

                let mut cols = indexmap::IndexMap::new();
                cols.insert(
                    "id".into(),
                    ColumnMappingConfig {
                        target: None,
                        source_type: Some("varchar(32)".into()),
                        target_type: "varchar(32)".into(),
                        nullable: Some(false),
                        default_value: None,
                        tinyint_as_bool: None,
                        zero_date_policy: None,
                        charset_policy: None,
                        decimal_overflow_policy: None,
                        timezone: None,
                    },
                );
                let base_tbl_cfg = TableConfig {
                    source_schema: Some(mysql_db.clone()),
                    source: "pk_mysql_bin".into(),
                    target_schema: Some(schema.to_owned()),
                    target: "pk_c_ok".into(),
                    primary_key: vec!["id".into()],
                    conflict_key: None,
                    columns: cols.clone(),
                    ignore_columns: vec![],
                    depends_on: vec![],
                    deferrable_fk: false,
                    require_explicit_columns: false,
                    type_policy: None,
                    conflict: Default::default(),
                };

                // 1. Source schemas omitted (`None`) -> MUST fail closed (never synthesize)!
                pk_cfg.tables.clear();
                pk_cfg.tables.insert("t".into(), base_tbl_cfg.clone());
                ensure!(matches!(
                    inspector
                        .preflight_config(
                            &pk_cfg,
                            None,
                            &PgPreflightOptions::default(),
                            StringPkEquivalenceOptions::default(),
                        )
                        .await,
                    Err(SyncError::SchemaMismatch(_))
                ));

                // 2. Feeding PG-queried metadata (`DbDriver::Postgres`) into MySQL source config MUST reject!
                let pg_c_verified =
                    VerifiedSourceTableSchema::inspect_postgres(&inspector, schema, "pk_c_ok")
                        .await?;
                let mut wrong_engine_map = BTreeMap::new();
                wrong_engine_map
                    .insert((mysql_db.clone(), "pk_mysql_bin".into()), pg_c_verified.clone());
                let engine_err = inspector
                    .preflight_config(
                        &pk_cfg,
                        Some(&wrong_engine_map),
                        &PgPreflightOptions::default(),
                        StringPkEquivalenceOptions {
                            allow_compatible_no_pad_aliases: true,
                        },
                    )
                    .await;
                ensure!(
                    matches!(engine_err, Err(SyncError::SchemaMismatch(_))),
                    "MySQL source config must reject PG-queried VerifiedSourceTableSchema, got {engine_err:?}"
                );

                // 3. Real MySQL query of `utf8mb4_bin` (`PAD SPACE`) MUST reject against PG `C` even with opt-in!
                let mysql_bin_verified = VerifiedSourceTableSchema::inspect_mysql55(
                    &mysql_source_node,
                    &mysql_db,
                    "pk_mysql_bin",
                )
                .await?;
                let mut mysql_bin_map = BTreeMap::new();
                mysql_bin_map.insert(
                    (mysql_db.clone(), "pk_mysql_bin".into()),
                    mysql_bin_verified.clone(),
                );
                let mysql_str_err = inspector
                    .preflight_config(
                        &pk_cfg,
                        Some(&mysql_bin_map),
                        &PgPreflightOptions::default(),
                        StringPkEquivalenceOptions {
                            allow_compatible_no_pad_aliases: true,
                        },
                    )
                    .await;
                ensure!(
                    matches!(mysql_str_err, Err(SyncError::SchemaMismatch(_))),
                    "real MySQL PAD SPACE utf8mb4_bin PK must reject against PG NO PAD, got {mysql_str_err:?}"
                );

                // 4. Separate single-endpoint PK deviation checks:
                //    4a) Source-only PK deviation: PG target & config both have `["id"]`, while MySQL source has `["code"]`.
                //    4b) Target-only PK deviation: MySQL source & config both have `["id"]`, while PG target has `["code"]`.
                let mysql_bypass_verified = VerifiedSourceTableSchema::inspect_mysql55(
                    &mysql_source_node,
                    &mysql_db,
                    "pk_bypass_src",
                )
                .await?;
                let mysql_id_only_verified = VerifiedSourceTableSchema::inspect_mysql55(
                    &mysql_source_node,
                    &mysql_db,
                    "pk_id_only_src",
                )
                .await?;
                let mut bypass_map = BTreeMap::new();
                bypass_map.insert(
                    (mysql_db.clone(), "pk_bypass_src".into()),
                    mysql_bypass_verified,
                );
                bypass_map.insert(
                    (mysql_db.clone(), "pk_id_only_src".into()),
                    mysql_id_only_verified,
                );
                let mut bypass_cols = indexmap::IndexMap::new();
                bypass_cols.insert(
                    "id".into(),
                    ColumnMappingConfig {
                        target: None,
                        source_type: Some("bigint".into()),
                        target_type: "bigint".into(),
                        nullable: Some(false),
                        default_value: None,
                        tinyint_as_bool: None,
                        zero_date_policy: None,
                        charset_policy: None,
                        decimal_overflow_policy: None,
                        timezone: None,
                    },
                );

                // 4a) Source-only PK deviation
                pk_cfg.tables.clear();
                pk_cfg.tables.insert(
                    "src_pk_drift".into(),
                    TableConfig {
                        source: "pk_bypass_src".into(),
                        target: "pk_id_only_pg".into(),
                        primary_key: vec!["id".into()],
                        columns: bypass_cols.clone(),
                        ..base_tbl_cfg.clone()
                    },
                );
                let src_drift_err = inspector
                    .preflight_config(
                        &pk_cfg,
                        Some(&bypass_map),
                        &PgPreflightOptions::default(),
                        StringPkEquivalenceOptions::default(),
                    )
                    .await;
                ensure!(
                    matches!(
                        src_drift_err,
                        Err(SyncError::SchemaMismatch(ref msg))
                            if msg.contains("configured source primary key")
                    ),
                    "source-only PK deviation must explain source PK mismatch, got {src_drift_err:?}"
                );

                // 4b) Target-only PK deviation
                pk_cfg.tables.clear();
                pk_cfg.tables.insert(
                    "dst_pk_drift".into(),
                    TableConfig {
                        source: "pk_id_only_src".into(),
                        target: "pk_bypass_pg".into(),
                        primary_key: vec!["id".into()],
                        columns: bypass_cols,
                        ..base_tbl_cfg.clone()
                    },
                );
                let dst_drift_err = inspector
                    .preflight_config(
                        &pk_cfg,
                        Some(&bypass_map),
                        &PgPreflightOptions::default(),
                        StringPkEquivalenceOptions::default(),
                    )
                    .await;
                ensure!(
                    matches!(
                        dst_drift_err,
                        Err(SyncError::SchemaMismatch(ref msg))
                            if msg.contains("actual PostgreSQL primary key")
                    ),
                    "target-only PK deviation must explain PG PK mismatch, got {dst_drift_err:?}"
                );

                // 5. Endpoint & inner-table binding tests on real MySQL `VARBINARY(32)` PK (`pk_mysql_rawbin`):
                let mysql_rawbin_verified = VerifiedSourceTableSchema::inspect_mysql55(
                    &mysql_source_node,
                    &mysql_db,
                    "pk_mysql_rawbin",
                )
                .await?;
                let mut rawbin_cols = indexmap::IndexMap::new();
                rawbin_cols.insert(
                    "id".into(),
                    ColumnMappingConfig {
                        target: None,
                        source_type: Some("varbinary(32)".into()),
                        target_type: "bytea".into(),
                        nullable: Some(false),
                        default_value: None,
                        tinyint_as_bool: None,
                        zero_date_policy: None,
                        charset_policy: None,
                        decimal_overflow_policy: None,
                        timezone: None,
                    },
                );
                pk_cfg.tables.clear();
                pk_cfg.tables.insert(
                    "rawbin".into(),
                    TableConfig {
                        source: "pk_mysql_rawbin".into(),
                        target: "pk_bytea_ok".into(),
                        columns: rawbin_cols,
                        ..base_tbl_cfg.clone()
                    },
                );

                // 5a) Wrong map key MUST reject.
                let mut wrong_key_map = BTreeMap::new();
                wrong_key_map.insert(
                    ("wrong_db".into(), "pk_mysql_rawbin".into()),
                    mysql_rawbin_verified.clone(),
                );
                ensure!(matches!(
                    inspector
                        .preflight_config(
                            &pk_cfg,
                            Some(&wrong_key_map),
                            &PgPreflightOptions::default(),
                            StringPkEquivalenceOptions::default(),
                        )
                        .await,
                    Err(SyncError::SchemaMismatch(_))
                ));

                // 5b) Map key matches `(mysql_db, "pk_mysql_rawbin")`, BUT inner VerifiedSourceTableSchema
                //     was queried for `(mysql_db, "pk_mysql_bin")` -> MUST reject with qualified table mismatch!
                let mut inner_mismatch_map = BTreeMap::new();
                inner_mismatch_map.insert(
                    (mysql_db.clone(), "pk_mysql_rawbin".into()),
                    mysql_bin_verified,
                );
                let inner_err = inspector
                    .preflight_config(
                        &pk_cfg,
                        Some(&inner_mismatch_map),
                        &PgPreflightOptions::default(),
                        StringPkEquivalenceOptions::default(),
                    )
                    .await;
                ensure!(
                    matches!(
                        inner_err,
                        Err(SyncError::SchemaMismatch(ref msg))
                            if msg.contains("does not match expected qualified table")
                    ),
                    "inner table name mismatch must report qualified table reason, got {inner_err:?}"
                );

                // 5c) Same engine (`Mysql55`) & same `pk_mysql_rawbin` table, BUT inspected from a
                //     different MySQL endpoint/database (`mysql_db_other`) -> MUST reject!
                let mut other_mysql_node = mysql_source_node.clone();
                other_mysql_node.database = mysql_db_other.clone();
                let other_db_verified = VerifiedSourceTableSchema::inspect_mysql55(
                    &other_mysql_node,
                    &mysql_db,
                    "pk_mysql_rawbin",
                )
                .await?;
                let mut wrong_db_ep_map = BTreeMap::new();
                wrong_db_ep_map
                    .insert((mysql_db.clone(), "pk_mysql_rawbin".into()), other_db_verified);
                ensure!(matches!(
                    inspector
                        .preflight_config(
                            &pk_cfg,
                            Some(&wrong_db_ep_map),
                            &PgPreflightOptions::default(),
                            StringPkEquivalenceOptions::default(),
                        )
                        .await,
                    Err(SyncError::SchemaMismatch(_))
                ));

                // 5d) Exact endpoint + `(mysql_db, "pk_mysql_rawbin")` PASSES!
                let mut rawbin_map = BTreeMap::new();
                rawbin_map.insert(
                    (mysql_db.clone(), "pk_mysql_rawbin".into()),
                    mysql_rawbin_verified,
                );
                let ok_mysql_res = inspector
                    .preflight_config(
                        &pk_cfg,
                        Some(&rawbin_map),
                        &PgPreflightOptions::default(),
                        StringPkEquivalenceOptions::default(),
                    )
                    .await?;
                ensure!(ok_mysql_res.contains_key("rawbin"));

                // 6. Bidirectional PG -> PG (`driver = Postgres`) with genuine PG endpoint (`host`, `port`, `database`):
                //    - Wrong port or host or database rejects even for the same PG schema/table!
                //    - Matching PG endpoint rejects under default options and PASSES under `allow_compatible_no_pad_aliases = true`.
                let mut pg_peer_cfg = pk_cfg.clone();
                {
                    let src_node = pg_peer_cfg.nodes.get_mut("mysql_source").unwrap();
                    src_node.driver = DbDriver::Postgres;
                    src_node.host = fixture.local.pg_host.clone();
                    src_node.port = fixture.local.pg_port;
                    src_node.database = fixture.local.pg_database.clone();
                    src_node.schema = Some(schema.to_owned());
                }
                pg_peer_cfg.tables.clear();
                pg_peer_cfg.tables.insert(
                    "pg_str".into(),
                    TableConfig {
                        source_schema: Some(schema.to_owned()),
                        source: "pk_c_ok".into(),
                        target_schema: Some(schema.to_owned()),
                        target: "pk_c_utf8_ok".into(),
                        primary_key: vec!["id".into()],
                        conflict_key: None,
                        columns: cols,
                        ignore_columns: vec![],
                        depends_on: vec![],
                        deferrable_fk: false,
                        require_explicit_columns: false,
                        type_policy: None,
                        conflict: Default::default(),
                    },
                );
                let mut pg_src_map = BTreeMap::new();
                pg_src_map.insert((schema.to_owned(), "pk_c_ok".into()), pg_c_verified);

                let mut wrong_port_pg_cfg = pg_peer_cfg.clone();
                wrong_port_pg_cfg.nodes.get_mut("mysql_source").unwrap().port =
                    fixture.local.pg_port.saturating_add(1);
                ensure!(matches!(
                    inspector
                        .preflight_config(
                            &wrong_port_pg_cfg,
                            Some(&pg_src_map),
                            &PgPreflightOptions::default(),
                            StringPkEquivalenceOptions {
                                allow_compatible_no_pad_aliases: true,
                            },
                        )
                        .await,
                    Err(SyncError::SchemaMismatch(_))
                ));

                let mut wrong_host_pg_cfg = pg_peer_cfg.clone();
                wrong_host_pg_cfg.nodes.get_mut("mysql_source").unwrap().host =
                    "127.0.0.2".into();
                ensure!(matches!(
                    inspector
                        .preflight_config(
                            &wrong_host_pg_cfg,
                            Some(&pg_src_map),
                            &PgPreflightOptions::default(),
                            StringPkEquivalenceOptions {
                                allow_compatible_no_pad_aliases: true,
                            },
                        )
                        .await,
                    Err(SyncError::SchemaMismatch(ref msg)) if msg.contains("endpoint")
                ));

                ensure!(matches!(
                    inspector
                        .preflight_config(
                            &pg_peer_cfg,
                            Some(&pg_src_map),
                            &PgPreflightOptions::default(),
                            StringPkEquivalenceOptions::default(),
                        )
                        .await,
                    Err(SyncError::SchemaMismatch(_))
                ));
                let ok_pg_res = inspector
                    .preflight_config(
                        &pg_peer_cfg,
                        Some(&pg_src_map),
                        &PgPreflightOptions::default(),
                        StringPkEquivalenceOptions {
                            allow_compatible_no_pad_aliases: true,
                        },
                    )
                    .await?;
                ensure!(ok_pg_res.contains_key("pg_str"));
                Ok(())
            }
            .await;

            {
                let mut mc = mysql_root.get_conn().await?;
                mc.query_drop(format!("DROP DATABASE IF EXISTS `{mysql_db}`"))
                    .await?;
                mc.query_drop(format!("DROP DATABASE IF EXISTS `{mysql_db_other}`"))
                    .await?;
            }
            mysql_root.disconnect().await?;
            mysql_outcome?;
        }

        for bad_coll_tbl in ["pk_locale", "pk_icu_locale", "pk_nondet", "pk_bpchar"] {
            let err = inspector
                .preflight_table_for_config(&sync_cfg, schema, bad_coll_tbl, false)
                .await;
            ensure!(
                matches!(err, Err(SyncError::SchemaMismatch(_))),
                "string PK table {bad_coll_tbl} must fail collation check, got {err:?}"
            );
        }
        let nondet_meta = inspector.inspect_table_detail(schema, "pk_nondet").await?;
        ensure!(matches!(
            validate_string_pk_collation(&nondet_meta.column_details[0], false),
            Err(SyncError::SchemaMismatch(_))
        ));

        // 5. Runtime and DDL privilege checks
        inspector
            .check_permissions(schema, schema, &["parents_safe", "child_safe"], true)
            .await?;

        let ro_cfg = pg_node_config(
            &fixture.local,
            schema,
            low_priv_role.clone(),
            low_priv_pw.to_owned(),
            None,
        );
        let ro_conn = PostgresConnector::new(ro_cfg)?;
        ro_conn.connect().await?;
        let priv_err = ro_conn
            .metadata()
            .check_permissions(schema, schema, &["parents_safe"], true)
            .await;
        ensure!(
            matches!(priv_err, Err(SyncError::AuthenticationError(_))),
            "low-privilege role must fail permission check, got {priv_err:?}"
        );
        ro_conn.close().await?;

        Ok(())
    }
    .await;

    fixture.finish(outcome).await
}

#[tokio::test]
async fn pg_system_tables_constraints_drift_and_unforgeable_gap04_cleanup() -> Result<()> {
    let fixture = IsolatedPgFixture::new("sys").await?;

    let outcome: Result<()> = async {
        let schema = &fixture.schema;
        let schema_q = quote_pg_identifier(schema)?;
        let mgr = fixture.admin.schema_manager();

        // 1. Idempotent creation + full structural verification of all 8 system tables.
        mgr.ensure_system_tables().await?;
        mgr.verify_system_tables().await?;
        let existing = mgr.inspect_existing_system_tables().await?;
        ensure!(existing.len() == ALL_PG_SYSTEM_TABLES.len());

        let applied_q = quote_qualified_pg_table(schema, APPLIED_EVENTS_TABLE)?;
        let state_q = quote_qualified_pg_table(schema, PIPELINE_STATE_TABLE)?;
        let outbox_q = quote_qualified_pg_table(schema, OUTBOX_TABLE)?;
        let meta_q = quote_qualified_pg_table(schema, OUTBOX_META_TABLE)?;
        let audit_q = quote_qualified_pg_table(schema, CONFLICT_AUDIT_TABLE)?;

        let pipeline_id = format!("pipe_{schema}");
        let source_node = "pg";
        let target_node = "mysql";
        let active_gen: SourceGeneration = 2;
        let lease_epoch: u64 = 5;
        let holder_id = "holder-pg-01";

        let seeded_state = mgr
            .ensure_pipeline_state_row(
                &pipeline_id,
                source_node,
                target_node,
                active_gen,
                lease_epoch,
                holder_id,
            )
            .await?;
        ensure!(seeded_state.lease_epoch == lease_epoch && seeded_state.source_generation == active_gen);

        // 2. Verify u64::MAX CHECK constraints and GENERATED ALWAYS AS IDENTITY enforcement on sync_outbox.id.
        let mut seeded_outbox_ids: Vec<i64> = Vec::new();
        {
            let client = fixture.admin.get_client().await?;
            // Reject u64::MAX + 1 (18446744073709551616) on event_id!
            let over_u64_sql = format!(
                "INSERT INTO {applied_q} \
                 (\"pipeline_id\", \"source_node_id\", \"source_generation\", \"event_id\", \"table_name\") \
                 VALUES ($1, $2, 2, 18446744073709551616, 'orders')"
            );
            ensure!(
                client
                    .execute(&over_u64_sql, &[&pipeline_id, &source_node])
                    .await
                    .is_err(),
                "CHECK constraint must reject event_id > u64::MAX"
            );

            // Reject explicit ID override on sync_outbox (must use GENERATED ALWAYS).
            ensure!(
                client
                    .execute(
                        &format!(
                            "INSERT INTO {outbox_q} (\"id\", \"table_name\", \"op_type\", \"origin_node_id\", \"capture_generation\") \
                             VALUES (999, 'orders', 'I', 'pg', 2)"
                        ),
                        &[],
                    )
                    .await
                    .is_err(),
                "GENERATED ALWAYS AS IDENTITY must forbid manual id insertion"
            );

            let gen_dec = Decimal::from(active_gen);
            let hwm_dec = Decimal::from(105_u64);
            client
                .execute(
                    &format!(
                        "UPDATE {state_q} SET \"event_id_high_watermark\" = $1 \
                         WHERE \"pipeline_id\" = $2 AND \"source_node_id\" = $3"
                    ),
                    &[&hwm_dec, &pipeline_id, &source_node],
                )
                .await?;

            // Seed real outbox rows:
            // row[0]: ACKed 10d ago, gen=2 (eligible)
            // row[1]: PENDING (ineligible)
            // row[2]: ACKed 10d ago, gen=2 (eligible)
            // row[3]: ACKed 1d ago within 7d retention (ineligible)
            // row[4]: ACKed 10d ago, gen=1 stale generation (ineligible!)
            // row[5] (MAX id): ACKed 20d ago, gen=2 -> MUST remain protected as MAX(id) sentinel!
            let inserted = client
                .query(
                    &format!(
                        "INSERT INTO {outbox_q} (\"table_name\", \"op_type\", \"origin_node_id\", \"peer_node_id\", \"capture_generation\", \"status\", \"acked_at\") VALUES
                         ('orders', 'I', 'pg', 'mysql', $1, 1, NOW() - INTERVAL '10 days'),
                         ('orders', 'U', 'pg', 'mysql', $1, 0, NULL),
                         ('orders', 'U', 'pg', 'mysql', $1, 1, NOW() - INTERVAL '10 days'),
                         ('orders', 'I', 'pg', 'mysql', $1, 1, NOW() - INTERVAL '1 day'),
                         ('orders', 'U', 'pg', 'mysql', 1,  1, NOW() - INTERVAL '10 days'),
                         ('orders', 'D', 'pg', 'mysql', $1, 1, NOW() - INTERVAL '20 days')
                         RETURNING \"id\""
                    ),
                    &[&gen_dec],
                )
                .await?;
            for row in inserted {
                seeded_outbox_ids.push(row.get(0));
            }
            ensure!(seeded_outbox_ids.len() == 6);

            // Seed matching applied events for ids + un-ACKed gap/sentinel + u64::MAX
            for eid in [
                seeded_outbox_ids[0] as u64,
                seeded_outbox_ids[1] as u64,
                seeded_outbox_ids[2] as u64,
                seeded_outbox_ids[3] as u64,
                u64::MAX,
            ] {
                client
                    .execute(
                        &format!(
                            "INSERT INTO {applied_q} \
                             (\"pipeline_id\", \"source_node_id\", \"source_generation\", \"event_id\", \"table_name\", \"write_committed\", \"ack_ready\") \
                             VALUES ($1, $2, $3, $4, 'orders', TRUE, 1)"
                        ),
                        &[&pipeline_id, &source_node, &gen_dec, &Decimal::from(eid)],
                    )
                    .await?;
            }

            let res_id = [0x11_u8; 32];
            let redacted_pk = [0x22_u8; 32];
            client
                .execute(
                    &format!(
                        "INSERT INTO {audit_q} (
                            \"pipeline_id\", \"resolution_id\", \"table_name\", \"redacted_pk_id\",
                            \"source_node_id\", \"source_generation\", \"source_event_id\", \"source_version\",
                            \"peer_node_id\", \"peer_generation\", \"peer_version\",
                            \"detect_type\", \"resolve_type\", \"conflict_type\", \"resolution_outcome\",
                            \"winner_node_id\", \"audit_state\"
                         ) VALUES ($1, $2, 'orders', $3, 'pg', $4, $5, $5, 'mysql', 1, 9,
                                   'use_changed_data', 'node_priority', 'ConcurrentUpdate', 'NodeWins',
                                   'mysql', 'Pending')"
                    ),
                    &[
                        &pipeline_id,
                        &res_id.as_slice(),
                        &redacted_pk.as_slice(),
                        &gen_dec,
                        &Decimal::from(u64::MAX),
                    ],
                )
                .await?;
        }

        // Re-running ensure_system_tables must remain 100% re-entrant and preserve rows.
        mgr.ensure_system_tables().await?;
        ensure!(
            mgr.ensure_pipeline_state_row(&pipeline_id, source_node, target_node, active_gen, 99, "ignored")
                .await?
                .lease_epoch
                == lease_epoch
        );

        let scope = EventScope {
            pipeline_id: pipeline_id.clone(),
            source_node_id: source_node.into(),
            source_generation: active_gen,
        };
        let valid_ctx = ApplyContext {
            scope: scope.clone(),
            lease_epoch: LeaseEpoch(lease_epoch),
        };
        let cleanup = fixture.admin.cleanup();
        let target_ep =
            CleanupTargetEndpoint::Postgres(fixture.admin.inspect_endpoint_identity(target_node).await?);

        // Acquire a real EXCLUSIVE advisory lease on a dedicated PG connection, plus keep an
        // unlocked dedicated connection and test a SHARED advisory lock connection (`ShareLock`).
        let mut lease_conn = fixture.admin.connect_dedicated().await?;
        let mut unlocked_conn = fixture.admin.connect_dedicated().await?;
        let mut shared_conn = fixture.admin.connect_dedicated().await?;
        let lock_key = pg_pipeline_advisory_lock_key(&pipeline_id, source_node);

        // Shared advisory lock (`mode = 'ShareLock'`) MUST NOT satisfy ExclusiveLock ownership!
        let got_shared: bool = shared_conn
            .query_one("SELECT pg_try_advisory_lock_shared($1)", &[&lock_key])
            .await?
            .get(0);
        ensure!(got_shared, "expected shared advisory lock acquisition");

        let acquired_lease: bool = lease_conn
            .query_one("SELECT pg_try_advisory_lock($1)", &[&lock_key])
            .await?
            .get(0);
        ensure!(!acquired_lease, "exclusive lock blocked while shared lock is held");

        // 3. Before sync_outbox_meta exists or with only ShareLock held -> MUST fail closed (`LeaseLost`).
        ensure!(matches!(
            cleanup
                .select_pg_outbox_purge_candidates(
                    &mut shared_conn,
                    &valid_ctx,
                    &target_ep,
                    holder_id,
                    7,
                    100
                )
                .await,
            Err(SyncError::LeaseLost(_))
        ));

        // Seed sync_outbox_meta with wrong generation = 1, still under ShareLock -> MUST reject,
        // then switch to real ExclusiveLock on lease_conn.
        {
            let client = fixture.admin.get_client().await?;
            client
                .execute(
                    &format!(
                        "INSERT INTO {meta_q} (\"id\", \"source_generation\", \"high_water_mark\") \
                         VALUES (1, 1, 42)"
                    ),
                    &[],
                )
                .await?;
        }
        ensure!(matches!(
            cleanup
                .select_pg_outbox_purge_candidates(
                    &mut shared_conn,
                    &valid_ctx,
                    &target_ep,
                    holder_id,
                    7,
                    100
                )
                .await,
            Err(SyncError::LeaseLost(_))
        ));
        let unlocked_shared: bool = shared_conn
            .query_one("SELECT pg_advisory_unlock_shared($1)", &[&lock_key])
            .await?
            .get(0);
        ensure!(unlocked_shared);
        let acquired_lease: bool = lease_conn
            .query_one("SELECT pg_try_advisory_lock($1)", &[&lock_key])
            .await?
            .get(0);
        ensure!(acquired_lease, "expected dedicated connection to acquire exclusive pipeline advisory lock");

        // Reject gen = 0 context directly.
        let zero_gen_ctx = ApplyContext {
            scope: EventScope {
                source_generation: 0,
                ..scope.clone()
            },
            lease_epoch: LeaseEpoch(lease_epoch),
        };
        ensure!(matches!(
            cleanup
                .select_pg_outbox_purge_candidates(
                    &mut lease_conn,
                    &zero_gen_ctx,
                    &target_ep,
                    holder_id,
                    7,
                    100
                )
                .await,
            Err(SyncError::LeaseLost(_))
        ));

        // Update sync_outbox_meta to active_gen = 2; wrong holder, stale epoch, unlocked connection,
        // or shared-lock connection MUST reject.
        {
            let client = fixture.admin.get_client().await?;
            client
                .execute(
                    &format!("UPDATE {meta_q} SET \"source_generation\" = $1 WHERE \"id\" = 1"),
                    &[&Decimal::from(active_gen)],
                )
                .await?;
        }
        ensure!(matches!(
            cleanup
                .select_pg_outbox_purge_candidates(
                    &mut lease_conn,
                    &valid_ctx,
                    &target_ep,
                    "wrong-holder",
                    7,
                    100
                )
                .await,
            Err(SyncError::LeaseLost(_))
        ));
        let stale_epoch_ctx = ApplyContext {
            scope: scope.clone(),
            lease_epoch: LeaseEpoch(lease_epoch - 1),
        };
        ensure!(matches!(
            cleanup
                .select_pg_outbox_purge_candidates(
                    &mut lease_conn,
                    &stale_epoch_ctx,
                    &target_ep,
                    holder_id,
                    7,
                    100
                )
                .await,
            Err(SyncError::LeaseLost(_))
        ));
        ensure!(matches!(
            cleanup
                .select_pg_outbox_purge_candidates(
                    &mut unlocked_conn,
                    &valid_ctx,
                    &target_ep,
                    holder_id,
                    7,
                    100
                )
                .await,
            Err(SyncError::LeaseLost(_))
        ));

        // Temporarily release exclusive lock to prove shared lock alone STILL fails with valid meta!
        ensure!(lease_conn.query_one("SELECT pg_advisory_unlock($1)", &[&lock_key]).await?.get::<_, bool>(0));
        ensure!(shared_conn.query_one("SELECT pg_try_advisory_lock_shared($1)", &[&lock_key]).await?.get::<_, bool>(0));
        ensure!(matches!(
            cleanup
                .select_pg_outbox_purge_candidates(
                    &mut shared_conn,
                    &valid_ctx,
                    &target_ep,
                    holder_id,
                    7,
                    100
                )
                .await,
            Err(SyncError::LeaseLost(_))
        ));
        ensure!(shared_conn.query_one("SELECT pg_advisory_unlock_shared($1)", &[&lock_key]).await?.get::<_, bool>(0));
        ensure!(lease_conn.query_one("SELECT pg_try_advisory_lock($1)", &[&lock_key]).await?.get::<_, bool>(0));

        // 4. Real locked source transaction on lease_conn generates unforgeable PgPurgeCandidates + PgSourceAckProof.
        // External callers have NO constructor for PgSourceAckProof or PgTargetCleanupReceipt!
        let candidates = cleanup
            .select_pg_outbox_purge_candidates(
                &mut lease_conn,
                &valid_ctx,
                &target_ep,
                holder_id,
                7,
                100,
            )
            .await?;
        ensure!(candidates.protected_max_id() == Some(seeded_outbox_ids[5]));
        ensure!(
            candidates.event_ids()
                == [seeded_outbox_ids[0] as u64, seeded_outbox_ids[2] as u64],
            "expected exact eligible IDs {:?}, got {:?}",
            [seeded_outbox_ids[0], seeded_outbox_ids[2]],
            candidates.event_ids()
        );

        // Wrong holder OR wrong target node on target cleanup fails closed.
        ensure!(matches!(
            fixture
                .admin
                .purge_applied_events(&valid_ctx, target_node, "other-holder", candidates.proof())
                .await,
            Err(SyncError::LeaseLost(_))
        ));
        ensure!(matches!(
            fixture
                .admin
                .purge_applied_events(&valid_ctx, "wrong-target-node", holder_id, candidates.proof())
                .await,
            Err(SyncError::LeaseLost(_))
        ));

        // Same `node_id` ("mysql") but DIFFERENT target database/schema endpoint MUST be rejected:
        // 1) wrong target endpoint cannot consume `candidates.proof()` to mint a receipt;
        // 2) a genuine receipt minted by the wrong target endpoint under the same `node_id` cannot
        //    be consumed by source when `expected_target` is `target_ep`!
        {
            let wrong_target = IsolatedPgFixture::new("wrong_target").await?;
            let wrong_target_res: Result<()> = async {
                let wt_mgr = wrong_target.admin.schema_manager();
                wt_mgr.ensure_system_tables().await?;
                wt_mgr
                    .ensure_pipeline_state_row(
                        &pipeline_id,
                        source_node,
                        target_node,
                        active_gen,
                        lease_epoch,
                        holder_id,
                    )
                    .await?;
                // Same target_node_id ("mysql"), different managed_schema -> purge_applied_events MUST reject!
                ensure!(matches!(
                    wrong_target
                        .admin
                        .purge_applied_events(&valid_ctx, target_node, holder_id, candidates.proof())
                        .await,
                    Err(SyncError::LeaseLost(_))
                ));

                // Mint a NON-EMPTY valid receipt against wrong_target_ep (same node_id = "mysql"),
                // then try to consume it on source expecting `target_ep` -> MUST fail with LeaseLost
                // AND preserve all seeded source outbox rows untouched!
                let wrong_target_ep = CleanupTargetEndpoint::Postgres(
                    wrong_target
                        .admin
                        .inspect_endpoint_identity(target_node)
                        .await?,
                );
                let wrong_candidates = cleanup
                    .select_pg_outbox_purge_candidates(
                        &mut lease_conn,
                        &valid_ctx,
                        &wrong_target_ep,
                        holder_id,
                        7,
                        100,
                    )
                    .await?;
                ensure!(
                    !wrong_candidates.event_ids().is_empty(),
                    "wrong-target negative test requires non-empty event_ids"
                );
                let wrong_receipt = wrong_target
                    .admin
                    .purge_applied_events(
                        &valid_ctx,
                        target_node,
                        holder_id,
                        wrong_candidates.proof(),
                    )
                    .await?;
                ensure!(!wrong_receipt.event_ids().is_empty());
                ensure!(matches!(
                    cleanup
                        .purge_pg_outbox_acked(
                            &mut lease_conn,
                            &valid_ctx,
                            &target_ep,
                            holder_id,
                            &wrong_receipt,
                        )
                        .await,
                    Err(SyncError::LeaseLost(_))
                ));
                let outbox_rows_after_reject: Vec<i64> = {
                    let c = fixture.admin.get_client().await?;
                    c.query(&format!("SELECT \"id\" FROM {outbox_q} ORDER BY \"id\""), &[])
                        .await?
                        .into_iter()
                        .map(|r| r.get(0))
                        .collect()
                };
                ensure!(
                    outbox_rows_after_reject == seeded_outbox_ids,
                    "rejected non-empty wrong-target receipt must preserve all source outbox rows: {outbox_rows_after_reject:?}"
                );
                Ok(())
            }
            .await;
            wrong_target.finish(wrong_target_res).await?;
        }

        // Real target cleanup tx consumes PgSourceAckProof, locks sync_pipeline_state FOR UPDATE,
        // deletes proven applied rows, preserves gaps + u64::MAX + high_watermark, and returns real PgTargetCleanupReceipt.
        let receipt = fixture
            .admin
            .purge_applied_events(&valid_ctx, target_node, holder_id, candidates.proof())
            .await?;
        ensure!(receipt.deleted_applied_rows() == 2);
        ensure!(receipt.event_ids() == candidates.event_ids());

        // Cross-engine PG -> MySQL target endpoint binding:
        // inspect real MySQL target endpoint in a MySQL transaction, bind to candidates, verify
        // PG's purge_applied_events rejects MySQL-targeted proof, verify distinct MySQL DBs
        // produce unequal CleanupTargetEndpoint::MySql values, and verify source cleanup expecting
        // MySQL target rejects a PG-bound receipt even with matching node_id ("mysql").
        {
            let mysql_ep_db_a = format!("bifrost_m3_pgcore_ep_a_{}", unique_token()?);
            let mysql_ep_db_b = format!("bifrost_m3_pgcore_ep_b_{}", unique_token()?);
            let mysql_root = fixture.local.mysql_root_pool();
            {
                let mut mc = mysql_root.get_conn().await?;
                mc.query_drop(format!("CREATE DATABASE `{mysql_ep_db_a}`"))
                    .await?;
                mc.query_drop(format!("CREATE DATABASE `{mysql_ep_db_b}`"))
                    .await?;
            }
            let cross_res: Result<()> = async {
                let mut mysql_node_a = NodeConfig {
                    driver: DbDriver::Mysql55,
                    host: fixture.local.mysql_host.clone(),
                    port: fixture.local.mysql_port,
                    database: mysql_ep_db_a.clone(),
                    username: "root".into(),
                    password: Some(SecretString::new(
                        fixture.local.mysql_root_password.clone(),
                    )),
                    password_env: None,
                    schema: None,
                    timezone: Some("+00:00".into()),
                    charset: Some("utf8mb4".into()),
                    pool: PoolConfig::default(),
                    tls: TlsConfig::default(),
                    timeouts: TimeoutConfig::default(),
                    install_credentials: None,
                };
                let mysql_target_a = PgCoordinatedCleanup::inspect_mysql_target_endpoint(
                    &mysql_node_a,
                    &mysql_ep_db_a,
                    target_node,
                )
                .await?;
                mysql_node_a.database = mysql_ep_db_b.clone();
                let mysql_target_b = PgCoordinatedCleanup::inspect_mysql_target_endpoint(
                    &mysql_node_a,
                    &mysql_ep_db_b,
                    target_node,
                )
                .await?;
                ensure!(
                    mysql_target_a != mysql_target_b
                        && matches!(mysql_target_a, CleanupTargetEndpoint::MySql(_))
                        && matches!(mysql_target_b, CleanupTargetEndpoint::MySql(_))
                );

                let mysql_candidates = cleanup
                    .select_pg_outbox_purge_candidates(
                        &mut lease_conn,
                        &valid_ctx,
                        &mysql_target_a,
                        holder_id,
                        7,
                        100,
                    )
                    .await?;
                ensure!(mysql_candidates.target_endpoint() == &mysql_target_a);
                ensure!(matches!(
                    fixture
                        .admin
                        .purge_applied_events(
                            &valid_ctx,
                            target_node,
                            holder_id,
                            mysql_candidates.proof(),
                        )
                        .await,
                    Err(SyncError::LeaseLost(_))
                ));
                ensure!(matches!(
                    cleanup
                        .purge_pg_outbox_acked(
                            &mut lease_conn,
                            &valid_ctx,
                            &mysql_target_b,
                            holder_id,
                            &receipt,
                        )
                        .await,
                    Err(SyncError::LeaseLost(_))
                ));
                Ok(())
            }
            .await;
            {
                let mut mc = mysql_root.get_conn().await?;
                mc.query_drop(format!("DROP DATABASE IF EXISTS `{mysql_ep_db_a}`"))
                    .await?;
                mc.query_drop(format!("DROP DATABASE IF EXISTS `{mysql_ep_db_b}`"))
                    .await?;
            }
            mysql_root.disconnect().await?;
            cross_res?;
        }

        let remaining_eids: Vec<String> = {
            let client = fixture.admin.get_client().await?;
            client
                .query(
                    &format!(
                        "SELECT \"event_id\"::text AS eid_txt FROM {applied_q} \
                         WHERE \"pipeline_id\" = $1 ORDER BY \"event_id\""
                    ),
                    &[&pipeline_id],
                )
                .await?
                .into_iter()
                .map(|r| r.get(0))
                .collect()
        };
        let expected_remaining = vec![
            seeded_outbox_ids[1].to_string(),
            seeded_outbox_ids[3].to_string(),
            U64_MAX_STR.to_owned(),
        ];
        ensure!(
            remaining_eids == expected_remaining,
            "remaining_eids={remaining_eids:?} != expected_remaining={expected_remaining:?}"
        );
        ensure!(
            mgr.read_pipeline_state(&pipeline_id, source_node)
                .await?
                .context("state")?
                .event_id_high_watermark
                == 105
        );

        // Endpoint identity binding test: an impostor schema with identical scope/holder/epoch
        // MUST be rejected when trying to consume a receipt minted by another endpoint!
        {
            let impostor = IsolatedPgFixture::new("impostor").await?;
            let impostor_res: Result<()> = async {
                let imp_mgr = impostor.admin.schema_manager();
                imp_mgr.ensure_system_tables().await?;
                imp_mgr
                    .ensure_pipeline_state_row(
                        &pipeline_id,
                        source_node,
                        target_node,
                        active_gen,
                        lease_epoch,
                        holder_id,
                    )
                    .await?;
                let imp_meta_q = quote_qualified_pg_table(&impostor.schema, OUTBOX_META_TABLE)?;
                let imp_client = impostor.admin.get_client().await?;
                imp_client
                    .execute(
                        &format!(
                            "INSERT INTO {imp_meta_q} (\"id\", \"source_generation\", \"high_water_mark\") \
                             VALUES (1, $1, 105)"
                        ),
                        &[&Decimal::from(active_gen)],
                    )
                    .await?;
                let mut imp_lease_conn = impostor.admin.connect_dedicated().await?;
                // Hand the advisory lease genuinely to the impostor endpoint connection so we isolate
                // endpoint identity binding (even WITH a live advisory lock, wrong managed_schema fails closed!).
                let unlocked: bool = lease_conn
                    .query_one("SELECT pg_advisory_unlock($1)", &[&lock_key])
                    .await?
                    .get(0);
                ensure!(unlocked);
                let imp_got_lock: bool = imp_lease_conn
                    .query_one("SELECT pg_try_advisory_lock($1)", &[&lock_key])
                    .await?
                    .get(0);
                ensure!(imp_got_lock);

                let imp_err = impostor
                    .admin
                    .cleanup()
                    .purge_pg_outbox_acked(
                        &mut imp_lease_conn,
                        &valid_ctx,
                        &target_ep,
                        holder_id,
                        &receipt,
                    )
                    .await;
                ensure!(
                    matches!(imp_err, Err(SyncError::LeaseLost(ref msg)) if msg.contains("endpoint")),
                    "expected endpoint-identity LeaseLost when impostor holds live advisory lock, got {imp_err:?}"
                );

                let imp_unlocked: bool = imp_lease_conn
                    .query_one("SELECT pg_advisory_unlock($1)", &[&lock_key])
                    .await?
                    .get(0);
                ensure!(imp_unlocked);
                let restored_lock: bool = lease_conn
                    .query_one("SELECT pg_try_advisory_lock($1)", &[&lock_key])
                    .await?
                    .get(0);
                ensure!(restored_lock);
                Ok(())
            }
            .await;
            impostor.finish(impostor_res).await?;
        }

        // Consuming valid receipt on an unlocked dedicated connection OR shared-lock connection MUST fail closed (`LeaseLost`).
        ensure!(matches!(
            cleanup
                .purge_pg_outbox_acked(&mut unlocked_conn, &valid_ctx, &target_ep, holder_id, &receipt)
                .await,
            Err(SyncError::LeaseLost(_))
        ));

        // Simulate fence_seq rotation between target cleanup and source purge -> MUST reject!
        {
            let client = fixture.admin.get_client().await?;
            client
                .execute(
                    &format!(
                        "UPDATE {state_q} SET \"fence_seq\" = \"fence_seq\" + 1 \
                         WHERE \"pipeline_id\" = $1 AND \"source_node_id\" = $2"
                    ),
                    &[&pipeline_id, &source_node],
                )
                .await?;
        }
        ensure!(matches!(
            cleanup
                .purge_pg_outbox_acked(&mut lease_conn, &valid_ctx, &target_ep, holder_id, &receipt)
                .await,
            Err(SyncError::LeaseLost(_))
        ));

        // Re-run clean candidate selection + idempotent target cleanup under the new fence_seq -> now succeeds!
        let fresh_candidates = cleanup
            .select_pg_outbox_purge_candidates(
                &mut lease_conn,
                &valid_ctx,
                &target_ep,
                holder_id,
                7,
                100,
            )
            .await?;
        let fresh_receipt = fixture
            .admin
            .purge_applied_events(&valid_ctx, target_node, holder_id, fresh_candidates.proof())
            .await?;
        ensure!(fresh_receipt.deleted_applied_rows() == 0); // already deleted on target (idempotent)
        let purged_outbox = cleanup
            .purge_pg_outbox_acked(
                &mut lease_conn,
                &valid_ctx,
                &target_ep,
                holder_id,
                &fresh_receipt,
            )
            .await?;
        ensure!(purged_outbox == 2);

        let surviving_outbox: Vec<i64> = {
            let client = fixture.admin.get_client().await?;
            client
                .query(&format!("SELECT \"id\" FROM {outbox_q} ORDER BY \"id\""), &[])
                .await?
                .into_iter()
                .map(|r| r.get(0))
                .collect()
        };
        ensure!(
            surviving_outbox
                == [
                    seeded_outbox_ids[1],
                    seeded_outbox_ids[3],
                    seeded_outbox_ids[4],
                    seeded_outbox_ids[5]
                ],
            "must preserve pending, recent ACK, stale-gen row, and MAX(id) sentinel: {surviving_outbox:?}"
        );

        // 5. Structural & CHECK constraint drift detection on pre-existing system tables:
        //    NOT VALID, NOT ENFORCED (PG 18), and weaker CHECK predicates MUST all fail closed!
        {
            let client = fixture.admin.get_client().await?;
            client
                .batch_execute(&format!(
                    "ALTER TABLE {applied_q} DROP CONSTRAINT \"sync_applied_events_event_id_check\"; \
                     ALTER TABLE {applied_q} ADD CONSTRAINT \"sync_applied_events_event_id_check\" \
                         CHECK (\"event_id\" > 0 AND \"event_id\" <= 18446744073709551615) NOT VALID;"
                ))
                .await?;
        }
        ensure!(matches!(
            mgr.verify_system_tables().await,
            Err(SyncError::SchemaMismatch(_))
        ));

        {
            let client = fixture.admin.get_client().await?;
            client
                .batch_execute(&format!(
                    "ALTER TABLE {applied_q} DROP CONSTRAINT \"sync_applied_events_event_id_check\"; \
                     ALTER TABLE {applied_q} ADD CONSTRAINT \"sync_applied_events_event_id_check\" \
                         CHECK (\"event_id\" > 0 AND \"event_id\" <= 18446744073709551615) NOT ENFORCED;"
                ))
                .await?;
        }
        ensure!(matches!(
            mgr.verify_system_tables().await,
            Err(SyncError::SchemaMismatch(_))
        ));

        {
            let client = fixture.admin.get_client().await?;
            client
                .batch_execute(&format!(
                    "ALTER TABLE {applied_q} DROP CONSTRAINT \"sync_applied_events_event_id_check\"; \
                     ALTER TABLE {applied_q} ADD CONSTRAINT \"sync_applied_events_event_id_check\" \
                         CHECK (\"event_id\" >= 0 AND \"event_id\" <= 18446744073709551615);"
                ))
                .await?;
        }
        ensure!(matches!(
            mgr.ensure_system_tables().await,
            Err(SyncError::SchemaMismatch(_))
        ));

        // Quoted spoofed column named `"event_id"` (`"\"event_id\""`) MUST be rejected via both
        // `pg_constraint.conkey -> pg_attribute.attname` and quote-preserving `pg_get_constraintdef`!
        {
            let client = fixture.admin.get_client().await?;
            client
                .batch_execute(&format!(
                    "ALTER TABLE {applied_q} ADD COLUMN \"\"\"event_id\"\"\" NUMERIC(20, 0) NOT NULL DEFAULT 1; \
                     ALTER TABLE {applied_q} DROP CONSTRAINT \"sync_applied_events_event_id_check\"; \
                     ALTER TABLE {applied_q} ADD CONSTRAINT \"sync_applied_events_event_id_check\" \
                         CHECK (\"\"\"event_id\"\"\" > 0 AND \"\"\"event_id\"\"\" <= 18446744073709551615);"
                ))
                .await?;
        }
        ensure!(matches!(
            mgr.verify_system_tables().await,
            Err(SyncError::SchemaMismatch(_))
        ));

        // Restore canonical CHECK constraint on the genuine `event_id` column -> verify passes again.
        {
            let client = fixture.admin.get_client().await?;
            client
                .batch_execute(&format!(
                    "ALTER TABLE {applied_q} DROP CONSTRAINT \"sync_applied_events_event_id_check\"; \
                     ALTER TABLE {applied_q} DROP COLUMN \"\"\"event_id\"\"\"; \
                     ALTER TABLE {applied_q} ADD CONSTRAINT \"sync_applied_events_event_id_check\" \
                         CHECK (\"event_id\" > 0 AND \"event_id\" <= 18446744073709551615);"
                ))
                .await?;
        }
        mgr.verify_system_tables().await?;

        {
            let client = fixture.admin.get_client().await?;
            client
                .batch_execute(&format!(
                    "DROP INDEX {schema_q}.\"idx_sync_outbox_pending\""
                ))
                .await?;
        }
        ensure!(matches!(
            mgr.verify_system_tables().await,
            Err(SyncError::SchemaMismatch(_))
        ));
        // Re-running ensure_system_tables repairs missing index, then passes check.
        mgr.ensure_system_tables().await?;

        // Drop a column from an existing system table -> ensure_system_tables MUST fail closed!
        {
            let client = fixture.admin.get_client().await?;
            client
                .batch_execute(&format!(
                    "ALTER TABLE {applied_q} DROP COLUMN \"table_name\""
                ))
                .await?;
        }
        ensure!(matches!(
            mgr.ensure_system_tables().await,
            Err(SyncError::SchemaMismatch(_))
        ));

        Ok(())
    }
    .await;

    fixture.finish(outcome).await
}

#[tokio::test]
async fn pg_to_mysql_live_fence_cleanup_and_rotation_rejection() -> Result<()> {
    let fixture = IsolatedPgFixture::new("pgmysql_gap04").await?;
    let token = unique_token()?;
    let mysql_db = format!("bifrost_m3_pgmysql_{token}");
    let mysql_root = fixture.local.mysql_root_pool();
    {
        let mut mc = mysql_root.get_conn().await?;
        mc.query_drop(format!("CREATE DATABASE `{mysql_db}`"))
            .await?;
    }

    let outcome: Result<()> = async {
        let mgr = fixture.admin.schema_manager();
        mgr.ensure_system_tables().await?;

        let pipeline_id = "pg_mysql_gap04";
        let source_node = "pg";
        let target_node = "mysql";
        let holder_id = "pg-mysql-worker";
        let active_gen = 3_u64;
        let lease_epoch = 2_u64;

        mgr.ensure_pipeline_state_row(
            pipeline_id,
            source_node,
            target_node,
            active_gen,
            lease_epoch,
            holder_id,
        )
        .await?;

        let schema_q = quote_pg_identifier(&fixture.schema)?;
        let outbox_q = quote_qualified_pg_table(&fixture.schema, OUTBOX_TABLE)?;
        let meta_q = quote_qualified_pg_table(&fixture.schema, OUTBOX_META_TABLE)?;

        {
            let client = fixture.admin.get_client().await?;
            client
                .batch_execute(&format!(
                    "INSERT INTO {meta_q} (\"id\", \"source_generation\", \"high_water_mark\")
                     VALUES (1, {active_gen}, 0);
                     INSERT INTO {outbox_q} (
                        \"table_name\", \"op_type\", \"origin_node_id\", \"peer_node_id\",
                        \"capture_generation\", \"status\", \"created_at\", \"acked_at\"
                     ) VALUES
                        ('items', 'I', '{source_node}', '{target_node}', {active_gen}, 1, NOW() - INTERVAL '10 days', NOW() - INTERVAL '10 days'),
                        ('items', 'U', '{source_node}', '{target_node}', {active_gen}, 1, NOW() - INTERVAL '10 days', NOW() - INTERVAL '10 days'),
                        ('items', 'D', '{source_node}', '{target_node}', {active_gen}, 1, NOW() - INTERVAL '10 days', NOW() - INTERVAL '10 days');"
                ))
                .await?;
        }

        let mysql_cfg = NodeConfig {
            driver: DbDriver::Mysql55,
            host: fixture.local.mysql_host.clone(),
            port: fixture.local.mysql_port,
            database: mysql_db.clone(),
            username: "root".into(),
            password: Some(SecretString::new(fixture.local.mysql_root_password.clone())),
            password_env: None,
            schema: None,
            timezone: Some("+00:00".into()),
            charset: Some("utf8mb4".into()),
            pool: PoolConfig::default(),
            tls: TlsConfig::default(),
            timeouts: TimeoutConfig::default(),
            install_credentials: None,
        };
        let mysql_target_ep =
            PgCoordinatedCleanup::inspect_mysql_target_endpoint(&mysql_cfg, &mysql_db, target_node)
                .await?;

        // Seed MySQL sync_pipeline_state (fence_seq = 5) and sync_applied_events (events 1, 2).
        let mut mysql_conn = mysql_root.get_conn().await?;
        mysql_conn
            .query_drop(format!("USE `{mysql_db}`"))
            .await?;
        mysql_conn
            .query_drop(format!(
                "CREATE TABLE `{mysql_db}`.`sync_pipeline_state` (
                    `pipeline_id` VARCHAR(128) NOT NULL,
                    `source_node_id` VARCHAR(128) NOT NULL,
                    `target_node_id` VARCHAR(128) NOT NULL,
                    `source_generation` BIGINT UNSIGNED NOT NULL,
                    `event_id_high_watermark` BIGINT UNSIGNED NOT NULL DEFAULT 0,
                    `lease_epoch` BIGINT UNSIGNED NOT NULL DEFAULT 0,
                    `holder_id` VARCHAR(128) NOT NULL DEFAULT '',
                    `fence_seq` BIGINT UNSIGNED NOT NULL DEFAULT 1,
                    `updated_at` DATETIME NOT NULL,
                    PRIMARY KEY (`pipeline_id`, `source_node_id`)
                 ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
            ))
            .await?;
        mysql_conn
            .query_drop(format!(
                // Same ledger DDL as the MySQL target applier (`target_schema.rs`), including `ack_ready`.
                "CREATE TABLE `{mysql_db}`.`sync_applied_events` (
                    `pipeline_id` VARCHAR(128) NOT NULL,
                    `source_node_id` VARCHAR(128) NOT NULL,
                    `source_generation` BIGINT UNSIGNED NOT NULL,
                    `event_id` BIGINT UNSIGNED NOT NULL,
                    `table_name` VARCHAR(128) NOT NULL,
                    `ack_ready` TINYINT(1) NOT NULL DEFAULT 0,
                    `resolution_id` BINARY(32) NULL,
                    `applied_at` DATETIME NOT NULL,
                    PRIMARY KEY (`pipeline_id`, `source_node_id`, `source_generation`, `event_id`),
                    KEY `idx_applied_ack_ready` (`pipeline_id`, `source_node_id`, `source_generation`, `ack_ready`, `event_id`)
                 ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
            ))
            .await?;
        mysql_conn
            .exec_drop(
                format!(
                    "INSERT INTO `{mysql_db}`.`sync_pipeline_state`
                     (`pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, `lease_epoch`, `holder_id`, `fence_seq`, `updated_at`)
                     VALUES (?, ?, ?, ?, ?, ?, 5, UTC_TIMESTAMP())"
                ),
                (pipeline_id, source_node, target_node, active_gen, lease_epoch, holder_id),
            )
            .await?;
        mysql_conn
            .exec_drop(
                format!(
                    "INSERT INTO `{mysql_db}`.`sync_applied_events`
                     (`pipeline_id`, `source_node_id`, `source_generation`, `event_id`, `table_name`, `ack_ready`, `applied_at`)
                     VALUES (?, ?, ?, 1, 'items', 1, UTC_TIMESTAMP()), (?, ?, ?, 2, 'items', 0, UTC_TIMESTAMP())"
                ),
                (
                    pipeline_id,
                    source_node,
                    active_gen,
                    pipeline_id,
                    source_node,
                    active_gen,
                ),
            )
            .await?;

        let mysql_lock = format!("bifrost_gap04_{token}");
        let lock_acquired: Option<u64> = mysql_conn
            .exec_first("SELECT GET_LOCK(?, 5)", (&mysql_lock,))
            .await?;
        ensure!(lock_acquired == Some(1), "failed acquiring MySQL cleanup session lock");

        // Acquire PG dedicated advisory lease connection.
        let mut lease_conn = fixture.admin.connect_dedicated().await?;
        let ctx = ApplyContext {
            scope: EventScope {
                pipeline_id: pipeline_id.into(),
                source_node_id: source_node.into(),
                source_generation: active_gen,
            },
            lease_epoch: LeaseEpoch(lease_epoch),
        };
        let lock_key = pg_pipeline_advisory_lock_key(pipeline_id, source_node);
        let acquired: bool = lease_conn
            .query_one("SELECT pg_try_advisory_lock($1)", &[&lock_key])
            .await?
            .get(0);
        ensure!(acquired);

        let cleanup = fixture.admin.cleanup();
        let candidates = cleanup
            .select_pg_outbox_purge_candidates(
                &mut lease_conn,
                &ctx,
                &mysql_target_ep,
                holder_id,
                7,
                100,
            )
            .await?;
        ensure!(candidates.event_ids() == [1, 2]);

        // B1 (round 2): event 2 is still `ack_ready = 0` on the MySQL target (held conflict). The
        // target cleanup must refuse under lock, issue NO receipt, and keep every dedup row.
        let unready = cleanup
            .purge_mysql_applied_with_proof(
                &mut mysql_conn,
                &mysql_cfg,
                Some(&mysql_lock),
                &ctx,
                target_node,
                holder_id,
                candidates.proof(),
            )
            .await;
        ensure!(
            matches!(unready, Err(SyncError::ConflictPending(_))),
            "unready MySQL dedup row must block cleanup, got {unready:?}"
        );
        let remaining: Vec<u64> = mysql_conn
            .exec(
                format!("SELECT `event_id` FROM `{mysql_db}`.`sync_applied_events` ORDER BY `event_id`"),
                (),
            )
            .await?;
        ensure!(remaining == vec![1, 2], "unready cleanup must keep all dedup rows");

        // A non-InnoDB fence table cannot provide `FOR UPDATE` locking -> fail closed.
        mysql_conn
            .query_drop(format!("ALTER TABLE `{mysql_db}`.`sync_pipeline_state` ENGINE=MEMORY"))
            .await?;
        mysql_conn
            .query_drop(format!(
                "UPDATE `{mysql_db}`.`sync_applied_events` SET `ack_ready` = 1 WHERE `event_id` = 2"
            ))
            .await?;
        let myisam = cleanup
            .purge_mysql_applied_with_proof(
                &mut mysql_conn,
                &mysql_cfg,
                Some(&mysql_lock),
                &ctx,
                target_node,
                holder_id,
                candidates.proof(),
            )
            .await;
        ensure!(myisam.is_err(), "MyISAM fence table must be rejected");
        mysql_conn
            .query_drop(format!("ALTER TABLE `{mysql_db}`.`sync_pipeline_state` ENGINE=InnoDB"))
            .await?;

        // Counterexample: MySQL sync_pipeline_state with empty or mismatched target_node_id MUST fail closed!
        mysql_conn
            .exec_drop(
                format!(
                    "UPDATE `{mysql_db}`.`sync_pipeline_state` SET `target_node_id` = ''
                     WHERE BINARY `pipeline_id` = BINARY ? AND BINARY `source_node_id` = BINARY ?"
                ),
                (pipeline_id, source_node),
            )
            .await?;
        ensure!(matches!(
            cleanup
                .purge_mysql_applied_with_proof(
                    &mut mysql_conn,
                    &mysql_cfg,
                    Some(&mysql_lock),
                    &ctx,
                    target_node,
                    holder_id,
                    candidates.proof(),
                )
                .await,
            Err(SyncError::LeaseLost(_))
        ));
        mysql_conn
            .exec_drop(
                format!(
                    "UPDATE `{mysql_db}`.`sync_pipeline_state` SET `target_node_id` = 'other_mysql'
                     WHERE BINARY `pipeline_id` = BINARY ? AND BINARY `source_node_id` = BINARY ?"
                ),
                (pipeline_id, source_node),
            )
            .await?;
        ensure!(matches!(
            cleanup
                .purge_mysql_applied_with_proof(
                    &mut mysql_conn,
                    &mysql_cfg,
                    Some(&mysql_lock),
                    &ctx,
                    target_node,
                    holder_id,
                    candidates.proof(),
                )
                .await,
            Err(SyncError::LeaseLost(_))
        ));
        mysql_conn
            .exec_drop(
                format!(
                    "UPDATE `{mysql_db}`.`sync_pipeline_state` SET `target_node_id` = ?
                     WHERE BINARY `pipeline_id` = BINARY ? AND BINARY `source_node_id` = BINARY ?"
                ),
                (target_node, pipeline_id, source_node),
            )
            .await?;

        // Commit real MySQL target cleanup -> non-empty PgTargetCleanupReceipt bound to target_fence_seq = 5.
        let mysql_receipt = cleanup
            .purge_mysql_applied_with_proof(
                &mut mysql_conn,
                &mysql_cfg,
                Some(&mysql_lock),
                &ctx,
                target_node,
                holder_id,
                candidates.proof(),
            )
            .await?;
        ensure!(!mysql_receipt.event_ids().is_empty() && mysql_receipt.deleted_applied_rows() == 2);

        // 1) PG-only purge_pg_outbox_acked MUST reject CleanupTargetEndpoint::MySql.
        ensure!(matches!(
            cleanup
                .purge_pg_outbox_acked(&mut lease_conn, &ctx, &mysql_target_ep, holder_id, &mysql_receipt)
                .await,
            Err(SyncError::LeaseLost(_))
        ));

        // 2) Rotate MySQL target fence_seq (5 -> 6): live MySQL cleanup verifier MUST reject stale receipt
        //    and preserve ALL PG source outbox rows!
        mysql_conn
            .exec_drop(
                format!(
                    "UPDATE `{mysql_db}`.`sync_pipeline_state` SET `fence_seq` = 6
                     WHERE BINARY `pipeline_id` = BINARY ? AND BINARY `source_node_id` = BINARY ?"
                ),
                (pipeline_id, source_node),
            )
            .await?;
        ensure!(matches!(
            cleanup
                .purge_pg_outbox_acked_with_mysql_target(
                    &mut lease_conn,
                    &mut mysql_conn,
                    &mysql_cfg,
                    Some(&mysql_lock),
                    &ctx,
                    &mysql_target_ep,
                    holder_id,
                    &mysql_receipt,
                )
                .await,
            Err(SyncError::LeaseLost(_))
        ));

        let outbox_rows_before: Vec<i64> = fixture
            .admin
            .get_client()
            .await?
            .query(&format!("SELECT \"id\" FROM {outbox_q} ORDER BY \"id\""), &[])
            .await?
            .into_iter()
            .map(|r| r.get(0))
            .collect();
        ensure!(outbox_rows_before == vec![1, 2, 3]);

        // 3) Re-issue receipt under fresh MySQL fence_seq=6 -> purge_pg_outbox_acked_with_mysql_target succeeds
        //    and removes only [1, 2], preserving sentinel id=3!
        let fresh_receipt = cleanup
            .purge_mysql_applied_with_proof(
                &mut mysql_conn,
                &mysql_cfg,
                Some(&mysql_lock),
                &ctx,
                target_node,
                holder_id,
                candidates.proof(),
            )
            .await?;
        let deleted_pg = cleanup
            .purge_pg_outbox_acked_with_mysql_target(
                &mut lease_conn,
                &mut mysql_conn,
                &mysql_cfg,
                Some(&mysql_lock),
                &ctx,
                &mysql_target_ep,
                holder_id,
                &fresh_receipt,
            )
            .await?;
        ensure!(deleted_pg == 2);

        let outbox_rows_after: Vec<i64> = fixture
            .admin
            .get_client()
            .await?
            .query(&format!("SELECT \"id\" FROM {outbox_q} ORDER BY \"id\""), &[])
            .await?
            .into_iter()
            .map(|r| r.get(0))
            .collect();
        ensure!(outbox_rows_after == vec![3]);

        let _ = schema_q;
        drop(mysql_conn);
        Ok(())
    }
    .await;

    {
        let mut mc = mysql_root.get_conn().await?;
        mc.query_drop(format!("DROP DATABASE IF EXISTS `{mysql_db}`"))
            .await?;
    }
    mysql_root.disconnect().await?;
    fixture.finish(outcome).await
}

#[tokio::test]
async fn pg_n3_n10_schema_and_empty_or_mismatched_node_id_fail_closed_cleanup() -> Result<()> {
    let fixture = IsolatedPgFixture::new("node_id_guard").await?;
    let outcome: Result<()> = async {
        let mgr = fixture.admin.schema_manager();
        mgr.ensure_system_tables().await?;

        let client = fixture.admin.get_client().await?;
        let state_q = quote_qualified_pg_table(&fixture.schema, PIPELINE_STATE_TABLE)?;
        let applied_q = quote_qualified_pg_table(&fixture.schema, APPLIED_EVENTS_TABLE)?;
        let outbox_q = quote_qualified_pg_table(&fixture.schema, OUTBOX_TABLE)?;
        let meta_q = quote_qualified_pg_table(&fixture.schema, OUTBOX_META_TABLE)?;
        let bootstrap_q = quote_qualified_pg_table(&fixture.schema, BOOTSTRAP_STATE_TABLE)?;

        // 1. Verify N-3 and N-10 live PG primary keys via pg_constraint.
        let pk_cols = |table: &'static str| {
            let client = &client;
            let schema = &fixture.schema;
            async move {
                let rows = client
                    .query(
                        "SELECT a.attname
                         FROM pg_constraint con
                         JOIN pg_class c ON c.oid = con.conrelid
                         JOIN pg_namespace n ON n.oid = c.relnamespace
                         CROSS JOIN LATERAL UNNEST(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                         JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum
                         WHERE n.nspname = $1 AND c.relname = $2 AND con.contype = 'p'
                         ORDER BY k.ord",
                        &[schema, &table],
                    )
                    .await?;
                Ok::<Vec<String>, anyhow::Error>(rows.into_iter().map(|r| r.get(0)).collect())
            }
        };
        ensure!(pk_cols(PIPELINE_STATE_TABLE).await? == vec!["pipeline_id", "source_node_id"]);
        ensure!(
            pk_cols(BOOTSTRAP_STATE_TABLE).await?
                == vec!["pipeline_id", "source_node_id", "target_node_id", "table_name"]
        );

        // N-10: verify multiple tables can coexist per (pipeline_id, source_node_id, target_node_id) link.
        client
            .execute(
                &format!(
                    "INSERT INTO {bootstrap_q}
                     (\"pipeline_id\", \"source_node_id\", \"target_node_id\", \"source_generation\",
                      \"table_name\", \"phase\", \"bootstrap_strategy\")
                     VALUES
                        ('p_n10', 'mysql_a', 'pg_b', 1, 'orders', 'READY', 'empty_target'),
                        ('p_n10', 'mysql_a', 'pg_b', 1, 'items', 'SNAPSHOT_LOADING', 'empty_target')"
                ),
                &[],
            )
            .await?;
        let boot_cnt: i64 = client
            .query_one(
                &format!("SELECT COUNT(*) FROM {bootstrap_q} WHERE \"pipeline_id\" = 'p_n10'"),
                &[],
            )
            .await?
            .get(0);
        ensure!(boot_cnt == 2);

        // 2. Reject invalid caller node_ids (empty, whitespace, >128 bytes UTF-8, NUL, self-loop) before any DB write.
        let over_128 = "a".repeat(129);
        let over_128_utf8 = "节".repeat(43); // 129 bytes
        for bad in ["", "   ", " pg", "pg ", "pg\0x", over_128.as_str(), over_128_utf8.as_str()] {
            ensure!(matches!(
                mgr.ensure_pipeline_state_row("p1", "mysql", bad, 1, 1, "h1").await,
                Err(SyncError::ConfigurationError(_))
            ));
            ensure!(matches!(
                mgr.ensure_pipeline_state_row("p1", bad, "pg", 1, 1, "h1").await,
                Err(SyncError::ConfigurationError(_))
            ));
            ensure!(matches!(
                mgr.read_pipeline_state("p1", bad).await,
                Err(SyncError::ConfigurationError(_))
            ));
        }
        ensure!(matches!(
            mgr.ensure_pipeline_state_row("p1", "pg", "pg", 1, 1, "h1").await,
            Err(SyncError::ConfigurationError(_))
        ));

        // 3. Seed a sync_pipeline_state row with DEFAULT '' for target_node_id and prove read/ensure/cleanup fail closed.
        let pipeline_empty = "pipe_empty_tgt";
        let source_node = "pg";
        let target_node = "pg_tgt";
        let holder_id = "holder-empty";
        let active_gen = 2_u64;
        let lease_epoch = 4_u64;

        client
            .execute(
                &format!(
                    "INSERT INTO {state_q}
                     (\"pipeline_id\", \"source_node_id\", \"source_generation\", \"lease_epoch\", \"holder_id\")
                     VALUES ($1, $2, 2, 4, $3)"
                ),
                &[&pipeline_empty, &source_node, &holder_id],
            )
            .await?;
        client
            .execute(
                &format!(
                    "INSERT INTO {meta_q} (\"id\", \"source_generation\", \"high_water_mark\")
                     VALUES (1, 2, 0)"
                ),
                &[],
            )
            .await?;
        let seeded_rows = client
            .query(
                &format!(
                    "INSERT INTO {outbox_q}
                     (\"table_name\", \"op_type\", \"origin_node_id\", \"peer_node_id\", \"capture_generation\", \"status\", \"acked_at\")
                     VALUES
                        ('orders', 'I', $1, $2, 2, 1, NOW() - INTERVAL '10 days'),
                        ('orders', 'I', $1, $2, 2, 0, NULL)
                     RETURNING \"id\""
                ),
                &[&source_node, &target_node],
            )
            .await?;
        ensure!(seeded_rows.len() == 2);
        let seeded_id: i64 = seeded_rows[0].get(0);

        let ctx_empty = ApplyContext {
            scope: EventScope {
                pipeline_id: pipeline_empty.into(),
                source_node_id: source_node.into(),
                source_generation: active_gen,
            },
            lease_epoch: LeaseEpoch(lease_epoch),
        };
        ensure!(matches!(
            mgr.read_pipeline_state(pipeline_empty, source_node).await,
            Err(SyncError::SchemaMismatch(_))
        ));
        ensure!(matches!(
            mgr.read_pipeline_state_for_target(pipeline_empty, source_node, target_node)
                .await,
            Err(SyncError::SchemaMismatch(_))
        ));
        ensure!(matches!(
            mgr.ensure_pipeline_state_row(
                pipeline_empty,
                source_node,
                target_node,
                active_gen,
                lease_epoch,
                holder_id,
            )
            .await,
            Err(SyncError::SchemaMismatch(_))
        ));
        // Confirm ensure_pipeline_state_row did NOT overwrite DEFAULT ''!
        let persisted_tgt: String = client
            .query_one(
                &format!(
                    "SELECT \"target_node_id\" FROM {state_q} WHERE \"pipeline_id\" = $1 AND \"source_node_id\" = $2"
                ),
                &[&pipeline_empty, &source_node],
            )
            .await?
            .get(0);
        ensure!(persisted_tgt.is_empty());

        let mut lease_conn = fixture.admin.connect_dedicated().await?;
        let lock_key = pg_pipeline_advisory_lock_key(pipeline_empty, source_node);
        let locked: bool = lease_conn
            .query_one("SELECT pg_try_advisory_lock($1)", &[&lock_key])
            .await?
            .get(0);
        ensure!(locked);
        let cleanup = fixture.admin.cleanup();
        let target_ep = CleanupTargetEndpoint::Postgres(
            cleanup.inspect_endpoint_identity(target_node).await?,
        );
        ensure!(matches!(
            cleanup
                .select_pg_outbox_purge_candidates(
                    &mut lease_conn,
                    &ctx_empty,
                    &target_ep,
                    holder_id,
                    7,
                    100,
                )
                .await,
            Err(SyncError::LeaseLost(_))
        ));

        // 4. Seed mismatched target_node_id = 'other_pg' and prove read/ensure/cleanup fail closed.
        client
            .execute(
                &format!(
                    "UPDATE {state_q} SET \"target_node_id\" = 'other_pg'
                     WHERE \"pipeline_id\" = $1 AND \"source_node_id\" = $2"
                ),
                &[&pipeline_empty, &source_node],
            )
            .await?;
        ensure!(matches!(
            mgr.read_pipeline_state_for_target(pipeline_empty, source_node, target_node)
                .await,
            Err(SyncError::SchemaMismatch(_))
        ));
        ensure!(matches!(
            mgr.ensure_pipeline_state_row(
                pipeline_empty,
                source_node,
                target_node,
                active_gen,
                lease_epoch,
                holder_id,
            )
            .await,
            Err(SyncError::SchemaMismatch(_))
        ));
        ensure!(matches!(
            cleanup
                .select_pg_outbox_purge_candidates(
                    &mut lease_conn,
                    &ctx_empty,
                    &target_ep,
                    holder_id,
                    7,
                    100,
                )
                .await,
            Err(SyncError::LeaseLost(_))
        ));

        // 5. Fix target_node_id to 'pg_tgt', then prove empty/mismatched origin_node_id / peer_node_id
        //    in sync_outbox is rejected by BOTH select_pg_outbox_purge_candidates AND purge_pg_outbox_acked!
        client
            .execute(
                &format!(
                    "UPDATE {state_q} SET \"target_node_id\" = $3
                     WHERE \"pipeline_id\" = $1 AND \"source_node_id\" = $2"
                ),
                &[&pipeline_empty, &source_node, &target_node],
            )
            .await?;
        client
            .execute(
                &format!(
                    "INSERT INTO {applied_q}
                     (\"pipeline_id\", \"source_node_id\", \"source_generation\", \"event_id\", \"table_name\", \"write_committed\", \"ack_ready\")
                     VALUES ($1, $2, 2, $3, 'orders', TRUE, 1)"
                ),
                &[&pipeline_empty, &source_node, &Decimal::from(seeded_id as u64)],
            )
            .await?;

        // Valid candidate selection & proof minting first, BEFORE corrupting sync_outbox node IDs:
        let valid_candidates = cleanup
            .select_pg_outbox_purge_candidates(
                &mut lease_conn,
                &ctx_empty,
                &target_ep,
                holder_id,
                7,
                100,
            )
            .await?;
        ensure!(valid_candidates.event_ids() == [seeded_id as u64]);

        // Corrupt outbox row origin_node_id to DEFAULT '' -> selection AND target-checked outbox purge reject!
        client
            .execute(
                &format!("UPDATE {outbox_q} SET \"origin_node_id\" = DEFAULT WHERE \"id\" = $1"),
                &[&seeded_id],
            )
            .await?;
        ensure!(matches!(
            cleanup
                .select_pg_outbox_purge_candidates(
                    &mut lease_conn,
                    &ctx_empty,
                    &target_ep,
                    holder_id,
                    7,
                    100,
                )
                .await,
            Err(SyncError::InvalidEventOrigin(_))
        ));

        // Mint target receipt from valid_candidates (target side deletes dedup row), then prove
        // purge_pg_outbox_acked STILL refuses to delete the outbox row whose origin_node_id = ''!
        let receipt = cleanup
            .purge_applied_events(&ctx_empty, target_node, holder_id, valid_candidates.proof())
            .await?;
        ensure!(receipt.deleted_applied_rows() == 1);
        ensure!(matches!(
            cleanup
                .purge_pg_outbox_acked(&mut lease_conn, &ctx_empty, &target_ep, holder_id, &receipt)
                .await,
            Err(SyncError::InvalidEventOrigin(_))
        ));
        let outbox_cnt: i64 = client
            .query_one(&format!("SELECT COUNT(*) FROM {outbox_q}"), &[])
            .await?
            .get(0);
        ensure!(outbox_cnt == 2, "rejected purge must preserve all outbox rows");

        // Also test mismatched peer_node_id in sync_outbox -> rejected fail-closed!
        client
            .execute(
                &format!(
                    "UPDATE {outbox_q} SET \"origin_node_id\" = $1, \"peer_node_id\" = 'wrong_peer' WHERE \"id\" = $2"
                ),
                &[&source_node, &seeded_id],
            )
            .await?;
        ensure!(matches!(
            cleanup
                .select_pg_outbox_purge_candidates(
                    &mut lease_conn,
                    &ctx_empty,
                    &target_ep,
                    holder_id,
                    7,
                    100,
                )
                .await,
            Err(SyncError::InvalidEventOrigin(_))
        ));
        ensure!(matches!(
            cleanup
                .purge_pg_outbox_acked(&mut lease_conn, &ctx_empty, &target_ep, holder_id, &receipt)
                .await,
            Err(SyncError::InvalidEventOrigin(_))
        ));

        // Also prove purge_applied_events rejects empty/mismatched target_node_id in sync_pipeline_state
        // with zero deletions from sync_applied_events!
        client
            .execute(
                &format!(
                    "INSERT INTO {applied_q}
                     (\"pipeline_id\", \"source_node_id\", \"source_generation\", \"event_id\", \"table_name\", \"write_committed\", \"ack_ready\")
                     VALUES ($1, $2, 2, $3, 'orders', TRUE, 1)"
                ),
                &[&pipeline_empty, &source_node, &Decimal::from(seeded_id as u64)],
            )
            .await?;
        client
            .execute(
                &format!(
                    "UPDATE {state_q} SET \"target_node_id\" = '' WHERE \"pipeline_id\" = $1 AND \"source_node_id\" = $2"
                ),
                &[&pipeline_empty, &source_node],
            )
            .await?;
        ensure!(matches!(
            cleanup
                .purge_applied_events(&ctx_empty, target_node, holder_id, valid_candidates.proof())
                .await,
            Err(SyncError::LeaseLost(_))
        ));
        let applied_cnt: i64 = client
            .query_one(&format!("SELECT COUNT(*) FROM {applied_q}"), &[])
            .await?
            .get(0);
        ensure!(applied_cnt == 1, "rejected target cleanup must preserve sync_applied_events");

        Ok(())
    }
    .await;
    fixture.finish(outcome).await
}
