//! Milestone 3 PostgreSQL 18.7 connector & system-table real-DB acceptance tests
//! (`PLAN.md` §§3.1–3.2, `SPEC.md` §§3.8.3, 7.4, 8.1, 8.1.1, 11.1).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use bifrost::config::{
    DbDriver, InstallCredentialsConfig, NodeConfig, PoolConfig, SecretString, SyncConfig, SyncMode,
    TimeoutConfig, TlsConfig, TlsMode,
};
use bifrost::connectors::postgres::metadata::{
    PgPreflightOptions, check_string_pk_equivalence, validate_string_pk_collation,
};
use bifrost::connectors::postgres::schema::{
    ALL_PG_SYSTEM_TABLES, APPLIED_EVENTS_TABLE, CONFLICT_AUDIT_TABLE, OUTBOX_META_TABLE,
    OUTBOX_TABLE, quote_pg_identifier, quote_qualified_pg_table,
};
use bifrost::connectors::postgres::{PgDedicatedConnection, PostgresConnector};
use bifrost::core::errors::SyncError;
use bifrost::core::metadata::{ColumnSchema, ReferentialAction, TriggerTiming};
use bifrost::core::models::{
    AckedEvents, ApplyContext, EventScope, LeaseEpoch, OpType, SourceGeneration,
};
use bifrost::core::traits::{DbConnector, SchemaInspector};
use bifrost::poc::PocDbConfig;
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
async fn pg_pool_health_reconnect_and_dedicated_connections() -> Result<()> {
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
        rt_cfg.timeouts.statement_timeout_ms = 800;
        rt_cfg.timeouts.query_timeout_ms = 5_000;

        let connector = PostgresConnector::new(rt_cfg)?;
        // Unconnected checkout must fail closed.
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

        // Install credentials succeed in creating system tables even though runtime lacks CREATE.
        connector.ensure_system_tables().await?;
        let created = connector
            .schema_manager()
            .inspect_existing_system_tables()
            .await?;
        ensure!(created.len() == ALL_PG_SYSTEM_TABLES.len());

        // Verify configured statement_timeout applies on pooled connections.
        {
            let pooled = connector.get_client().await?;
            let sleep_res = pooled.query_one("SELECT pg_sleep(1.5)", &[]).await;
            ensure!(
                sleep_res.is_err(),
                "expected statement_timeout to cancel pg_sleep(1.5)"
            );
        }

        // Verify explicit pool reconnect increments epoch & reconnect_count.
        let epoch_before = connector.pool().pool_epoch();
        connector.reconnect().await?;
        ensure!(connector.pool().pool_epoch() == epoch_before + 1);
        ensure!(connector.pool().reconnect_count() >= 1);

        // Verify automatic reconnect after backend termination (killed pooled backend PID).
        let backend_pid: i32 = {
            let client = connector.get_client().await?;
            client
                .query_one("SELECT pg_backend_pid()", &[])
                .await?
                .get(0)
        };
        {
            let killer = fixture.admin.get_client().await?;
            let terminated: bool = killer
                .query_one("SELECT pg_terminate_backend($1)", &[&backend_pid])
                .await?
                .get(0);
            ensure!(
                terminated,
                "expected pg_terminate_backend to kill idle pool backend"
            );
        }
        // Pool must recover seamlessly on subsequent get_client call without manual reconnect.
        let recovered_pid: i32 = {
            let mut last_err = None;
            let mut pid = None;
            for _ in 0..3 {
                match connector.get_client().await {
                    Ok(c) => match c.query_one("SELECT pg_backend_pid()", &[]).await {
                        Ok(row) => {
                            pid = Some(row.get(0));
                            break;
                        }
                        Err(e) => last_err = Some(e.into()),
                    },
                    Err(e) => last_err = Some(e.into()),
                }
            }
            match pid {
                Some(p) => p,
                None => {
                    return Err(last_err.unwrap_or_else(|| anyhow::anyhow!("pool recovery failed")));
                }
            }
        };
        ensure!(
            recovered_pid != backend_pid,
            "expected a fresh backend PID after pg_terminate_backend"
        );

        // Verify dedicated unpooled connection semantics & advisory lock exclusivity (B-track lease prereq).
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
        // Wait briefly for backend termination cleanup of ded1's advisory lock.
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
async fn pg_metadata_constraints_fks_gap07_collations_and_triggers() -> Result<()> {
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
                     \"id\" BIGINT GENERATED BY DEFAULT AS IDENTITY NOT NULL,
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

                 -- Parent with a cascading child (incoming FK violation per SPEC §7.4)
                 CREATE TABLE {s}.\"parent_danger\" (
                     \"id\" BIGINT PRIMARY KEY
                 );
                 CREATE TABLE {s}.\"child_del_cascade\" (
                     \"id\" BIGINT PRIMARY KEY,
                     \"parent_id\" BIGINT NOT NULL REFERENCES {s}.\"parent_danger\"(\"id\") ON DELETE CASCADE
                 );
                 CREATE TABLE {s}.\"child_set_null\" (
                     \"id\" BIGINT PRIMARY KEY,
                     \"parent_id\" BIGINT REFERENCES {s}.\"parent_danger\"(\"id\") ON DELETE SET NULL
                 );
                 CREATE TABLE {s}.\"parent_upd_cascade_host\" (
                     \"id\" BIGINT PRIMARY KEY
                 );
                 CREATE TABLE {s}.\"child_upd_cascade\" (
                     \"id\" BIGINT PRIMARY KEY,
                     \"parent_id\" BIGINT NOT NULL REFERENCES {s}.\"parent_upd_cascade_host\"(\"id\") ON UPDATE CASCADE
                 );

                 -- Views & no-PK tables must fail preflight
                 CREATE TABLE {s}.\"no_pk\" (\"v\" TEXT);
                 CREATE VIEW {s}.\"safe_view\" AS SELECT \"id\" FROM {s}.\"parents_safe\";

                 -- Deferrable PK must fail preflight
                 CREATE TABLE {s}.\"deferrable_pk\" (
                     \"id\" BIGINT NOT NULL,
                     CONSTRAINT \"pk_def\" PRIMARY KEY (\"id\") DEFERRABLE INITIALLY DEFERRED
                 );

                 -- GAP-07 secondary unique swap tables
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

                 -- Business triggers on parents_safe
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
                .is_empty(),
            "id is not part of PK, so PK generation must be empty"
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
                && child_safe_meta.schema.foreign_keys[0].referenced_columns
                    == ["code", "tenant_id"]
        );

        // Triggers inspection: BEFORE INSERT + AFTER UPDATE OR DELETE
        let triggers = inspector.inspect_triggers(schema, "parents_safe").await?;
        ensure!(triggers.len() == 2);
        ensure!(triggers[0].name == "trg_after_ud");
        ensure!(triggers[0].timing == TriggerTiming::After);
        ensure!(triggers[0].events == [OpType::Update, OpType::Delete]);
        ensure!(triggers[0].definition.contains("audit_fn"));
        ensure!(triggers[1].name == "trg_before_ins");
        ensure!(triggers[1].timing == TriggerTiming::Before);
        ensure!(triggers[1].events == [OpType::Insert]);

        // Deterministic fingerprint stability and drift detection
        let fp1 = inspector.schema_fingerprint(schema, "parents_safe").await?;
        let fp2 = inspector.schema_fingerprint(schema, "parents_safe").await?;
        ensure!(fp1 == fp2 && fp1.0.starts_with("pg18:v1:sha256:"));
        let fp_child = inspector.schema_fingerprint(schema, "child_safe").await?;
        ensure!(fp1 != fp_child);

        // 2. Outgoing and incoming cascading FK rejections (SPEC §7.4)
        for bad_fk_table in [
            "child_del_cascade",
            "child_set_null",
            "parent_danger",
            "child_upd_cascade",
            "parent_upd_cascade_host",
        ] {
            let err = inspector
                .preflight_table(schema, bad_fk_table, PgPreflightOptions::default())
                .await;
            ensure!(
                matches!(err, Err(SyncError::SchemaMismatch(_))),
                "table {bad_fk_table} must be rejected due to cascading FK, got {err:?}"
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

        // 3. GAP-07 secondary unique constraint deferrable check & real deferred swap transaction
        for non_def in ["swap_immediate", "swap_unique_index"] {
            let err = inspector
                .preflight_table(
                    schema,
                    non_def,
                    PgPreflightOptions {
                        allow_secondary_unique_swap: true,
                        strict_string_pk_collation: false,
                    },
                )
                .await;
            ensure!(
                matches!(err, Err(SyncError::SchemaMismatch(_))),
                "non-deferrable unique {non_def} must be rejected when swap enabled, got {err:?}"
            );
        }
        let swap_ok = inspector
            .preflight_table(
                schema,
                "swap_deferrable",
                PgPreflightOptions {
                    allow_secondary_unique_swap: true,
                    strict_string_pk_collation: false,
                },
            )
            .await?;
        ensure!(swap_ok.unique_details.len() == 1 && swap_ok.unique_details[0].deferrable);

        // Prove swapped secondary unique values commit cleanly under SET CONSTRAINTS ... DEFERRED.
        {
            let mut client = fixture.admin.get_client().await?;
            client
                .batch_execute(&format!(
                    "INSERT INTO {s}.\"swap_deferrable\" (\"id\", \"slot\") VALUES (1, 10), (2, 20)"
                ))
                .await?;
            let tx = client.transaction().await?;
            tx.batch_execute(&format!(
                "SET CONSTRAINTS {s}.\"uq_def\" DEFERRED; \
                 UPDATE {s}.\"swap_deferrable\" SET \"slot\" = 20 WHERE \"id\" = 1; \
                 UPDATE {s}.\"swap_deferrable\" SET \"slot\" = 10 WHERE \"id\" = 2;"
            ))
            .await?;
            tx.commit().await?;
        }

        // 4. String PK collations & cross-engine equivalence checks
        let mut sync_cfg = SyncConfig::load_from_str(include_str!("../config.example.toml"))?;
        sync_cfg.pipeline.mode = SyncMode::Bidirectional;
        for ok_tbl in ["pk_c_ok", "pk_posix_ok"] {
            let ok_meta = inspector
                .preflight_table_for_config(&sync_cfg, schema, ok_tbl, false)
                .await?;
            let src_col = ColumnSchema {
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
            check_string_pk_equivalence(&src_col, &ok_meta.column_details[0])?;

            let too_long_src = ColumnSchema {
                max_length: Some(64),
                ..src_col
            };
            if ok_tbl == "pk_c_ok" {
                ensure!(matches!(
                    check_string_pk_equivalence(&too_long_src, &ok_meta.column_details[0]),
                    Err(SyncError::SchemaMismatch(_))
                ));
            } else {
                check_string_pk_equivalence(&too_long_src, &ok_meta.column_details[0])?;
            }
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
        // Nondeterministic collation must also fail even when strict=false.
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
async fn pg_system_tables_reentrant_and_gap04_coordinated_cleanup() -> Result<()> {
    let fixture = IsolatedPgFixture::new("sys").await?;

    let outcome: Result<()> = async {
        let schema = &fixture.schema;
        let mgr = fixture.admin.schema_manager();

        // 1. Idempotent creation of all 8 PG managed system tables + re-entry with existing rows.
        mgr.ensure_system_tables().await?;
        let existing = mgr.inspect_existing_system_tables().await?;
        for required in ALL_PG_SYSTEM_TABLES {
            ensure!(
                existing.contains(*required),
                "missing managed system table {required}"
            );
        }

        let applied_q = quote_qualified_pg_table(schema, APPLIED_EVENTS_TABLE)?;
        let outbox_q = quote_qualified_pg_table(schema, OUTBOX_TABLE)?;
        let meta_q = quote_qualified_pg_table(schema, OUTBOX_META_TABLE)?;
        let audit_q = quote_qualified_pg_table(schema, CONFLICT_AUDIT_TABLE)?;

        let pipeline_id = format!("pipe_{schema}");
        let source_node = "mysql_src";
        let target_node = "pg_dst";
        let active_gen: SourceGeneration = 2;
        let lease_epoch: u64 = 5;

        let seeded_state = mgr
            .ensure_pipeline_state_row(
                &pipeline_id,
                source_node,
                target_node,
                active_gen,
                lease_epoch,
                "holder-01",
            )
            .await?;
        ensure!(seeded_state.lease_epoch == lease_epoch && seeded_state.source_generation == active_gen);

        // Seed lossless u64 event IDs (including u64::MAX), watermark, audit row, and outbox_meta.
        {
            let client = fixture.admin.get_client().await?;
            let state_q = quote_qualified_pg_table(schema, "sync_pipeline_state")?;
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

            for eid in [101_u64, 102, 103, 104, 105, u64::MAX] {
                let eid_dec = Decimal::from(eid);
                client
                    .execute(
                        &format!(
                            "INSERT INTO {applied_q} \
                             (\"pipeline_id\", \"source_node_id\", \"source_generation\", \"event_id\", \"table_name\") \
                             VALUES ($1, $2, $3, $4, 'orders')"
                        ),
                        &[&pipeline_id, &source_node, &gen_dec, &eid_dec],
                    )
                    .await?;
            }

            client
                .execute(
                    &format!(
                        "INSERT INTO {meta_q} (\"id\", \"source_generation\", \"high_water_mark\") \
                         VALUES (1, $1, 42)"
                    ),
                    &[&gen_dec],
                )
                .await?;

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
                         ) VALUES ($1, $2, 'orders', $3, 'mysql', $4, $5, $5, 'pg', 1, 9,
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

        // Re-running ensure_system_tables must be 100% re-entrant and preserve existing state.
        mgr.ensure_system_tables().await?;
        let state_after_reentry = mgr
            .ensure_pipeline_state_row(&pipeline_id, source_node, target_node, active_gen, 99, "ignored")
            .await?;
        ensure!(
            state_after_reentry.lease_epoch == lease_epoch
                && state_after_reentry.event_id_high_watermark == 105,
            "re-entrant DDL or DO NOTHING seed must preserve persisted fence and watermark"
        );

        // 2. GAP-04 target cleanup (MySQL -> PG direction): exact ID deletion under fence.
        let scope = EventScope {
            pipeline_id: pipeline_id.clone(),
            source_node_id: source_node.into(),
            source_generation: active_gen,
        };
        let valid_ctx = ApplyContext {
            scope: scope.clone(),
            lease_epoch: LeaseEpoch(lease_epoch),
        };
        let stale_ctx = ApplyContext {
            scope: scope.clone(),
            lease_epoch: LeaseEpoch(lease_epoch - 1),
        };
        let stale_gen_ctx = ApplyContext {
            scope: EventScope {
                source_generation: active_gen + 1,
                ..scope.clone()
            },
            lease_epoch: LeaseEpoch(lease_epoch),
        };

        // Stale epoch / stale generation / mismatched context must fail closed with LeaseLost.
        let acked_101_103 = AckedEvents::new(valid_ctx.clone(), 7, vec![101, 103])?;
        ensure!(matches!(
            fixture
                .admin
                .purge_applied_events(&stale_ctx, &acked_101_103)
                .await,
            Err(SyncError::LeaseLost(_))
        ));
        let stale_gen_acked = AckedEvents::new(stale_gen_ctx.clone(), 7, vec![101])?;
        ensure!(matches!(
            fixture
                .admin
                .purge_applied_events(&stale_gen_ctx, &stale_gen_acked)
                .await,
            Err(SyncError::LeaseLost(_))
        ));

        // Exact deletion of non-contiguous proven IDs [101, 103]: preserves un-ACKed 102, 104, 105, u64::MAX!
        let cleaned = fixture
            .admin
            .purge_applied_events(&valid_ctx, &acked_101_103)
            .await?;
        ensure!(cleaned.acked() == &acked_101_103);

        // Idempotent retry after simulated crash before source ACK purge: still succeeds.
        let cleaned_retry = fixture
            .admin
            .purge_applied_events(&valid_ctx, &acked_101_103)
            .await?;
        ensure!(cleaned_retry.acked() == &acked_101_103);

        let remaining_eids: Vec<String> = {
            let client = fixture.admin.get_client().await?;
            client
                .query(
                    &format!(
                        "SELECT \"event_id\"::text FROM {applied_q} \
                         WHERE \"pipeline_id\" = $1 ORDER BY \"event_id\""
                    ),
                    &[&pipeline_id],
                )
                .await?
                .into_iter()
                .map(|r| r.get(0))
                .collect()
        };
        ensure!(
            remaining_eids == ["102", "104", "105", &u64::MAX.to_string()],
            "cleanup must delete strictly proven ACK IDs and retain gaps & u64::MAX: {remaining_eids:?}"
        );
        let state_after_purge = mgr
            .read_pipeline_state(&pipeline_id, source_node)
            .await?
            .context("pipeline state row")?;
        ensure!(
            state_after_purge.event_id_high_watermark == 105,
            "GAP-04 cleanup must never alter durable event_id_high_watermark"
        );

        // 3. GAP-04 PG source-outbox selection + sentinel protection + exact cleanup (PG -> MySQL direction).
        let pg_gen_dec = Decimal::from(active_gen);
        {
            let client = fixture.admin.get_client().await?;
            // Row 1: ACKed 10 days ago (eligible)
            // Row 2: PENDING (ineligible)
            // Row 3: ACKed 10 days ago (eligible)
            // Row 4: ACKed 1 day ago within 7-day retention (ineligible)
            // Row 5 (MAX id): ACKed 20 days ago -> MUST remain protected as MAX(id) sentinel!
            client
                .execute(
                    &format!(
                        "INSERT INTO {outbox_q} (\"table_name\", \"op_type\", \"origin_node_id\", \"capture_generation\", \"status\", \"acked_at\") VALUES
                         ('orders', 'I', 'pg', $1, 1, NOW() - INTERVAL '10 days'),
                         ('orders', 'U', 'pg', $1, 0, NULL),
                         ('orders', 'U', 'pg', $1, 1, NOW() - INTERVAL '10 days'),
                         ('orders', 'I', 'pg', $1, 1, NOW() - INTERVAL '1 day'),
                         ('orders', 'D', 'pg', $1, 1, NOW() - INTERVAL '20 days')"
                    ),
                    &[&pg_gen_dec],
                )
                .await?;
        }

        let pg_src_ctx = ApplyContext {
            scope: EventScope {
                pipeline_id: pipeline_id.clone(),
                source_node_id: "pg".into(),
                source_generation: active_gen,
            },
            lease_epoch: LeaseEpoch(1),
        };
        let cleanup = fixture.admin.cleanup();
        let candidates = cleanup
            .select_pg_outbox_purge_candidates(&pg_src_ctx, 7, 100)
            .await?;
        ensure!(candidates.protected_max_id == Some(5));
        ensure!(
            candidates.acked.event_ids() == [1, 3],
            "expected strictly [1, 3] excluding pending=2, recent=4, sentinel=5; got {:?}",
            candidates.acked.event_ids()
        );

        let cleaned_pg_src = bifrost::core::models::CleanedEvents::from_committed_cleanup(&candidates.acked);
        let purged_rows = cleanup.purge_pg_outbox_acked(&cleaned_pg_src).await?;
        ensure!(purged_rows == 2);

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
            surviving_outbox == [2, 4, 5],
            "PG source cleanup must keep pending, fresh ACK, and MAX(id) sentinel; got {surviving_outbox:?}"
        );

        Ok(())
    }
    .await;

    fixture.finish(outcome).await
}
