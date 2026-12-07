//! PostgreSQL 18.7 source connector acceptance tests against an isolated database and roles.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Result, ensure};
use bifrost::config::{
    DbDriver, NodeConfig, PoolConfig, SecretString, TimeoutConfig, TlsConfig, TlsMode,
};
use bifrost::connectors::mysql55::MySql55Connector;
use bifrost::connectors::postgres::PostgresConnector;
use bifrost::connectors::postgres::acker::PgAcker;
use bifrost::connectors::postgres::lease::PgLease;
use bifrost::connectors::postgres::outbox::{PgCaptureTable, PgMappedColumn, PgSourceScope};
use bifrost::connectors::postgres::reader::PgReader;
use bifrost::connectors::postgres::trigger::{PgTriggerManager, PgTriggerStatus};
use bifrost::core::conflict::RowVersion;
use bifrost::core::errors::SyncError;
use bifrost::core::metadata::MappingFingerprint;
use bifrost::core::models::{EventIdentity, OpType, PkComponent, PkPayload, SyncValue};
use bifrost::core::row_payload::{
    ExternalColumnRead, RowColumn, RowColumnValue, RowPayload, RowPayloadLimits, RowTypeTag,
};
use bifrost::core::traits::DbConnector;
use bifrost::poc::PocDbConfig;
use mysql_async::prelude::Queryable;
use sha2::{Digest, Sha256};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);
const APP_PASSWORD: &str = "bifrost-local-m3b-test";
const APPLY_CONTEXT: &str = "
    SET LOCAL bifrost.origin_node_id = 'my';
    SET LOCAL bifrost.apply_generation = '11';
    SET LOCAL bifrost.apply_epoch = '1';
    SET LOCAL bifrost.apply_holder_id = 'fixture-peer';
    SELECT set_config('bifrost.apply_txid', pg_current_xact_id()::text, true);";

#[tokio::test]
async fn lease_heartbeat_fails_closed_and_takeover_advances_mysql_epoch() -> Result<()> {
    let mut f = Fixture::new().await?;
    let outcome = async {
        let table = f.simple_table("item").await?;
        f.triggers()?.install(&table).await?;
        let target = f.mysql().await?;
        let mut old = PgLease::acquire(&f.source, &target, f.scope()).await?;
        let reader = PgReader::new(&old, vec![table])?;
        let old_epoch = old.context().lease_epoch.0;
        ensure!(PgLease::acquire(&f.source, &target, f.scope()).await.is_err());
        old.heartbeat().await?;
        old.heartbeat().await?;
        let db = f.source.connect_dedicated().await?;
        let key = bifrost::connectors::postgres::pg_pipeline_advisory_lock_key(&f.database, "pg") as u64;
        let pid: i32 = db.query_one(
            "SELECT pid FROM pg_locks WHERE locktype = 'advisory' AND classid = $1
               AND objid = $2 AND objsubid = 1 AND mode = 'ExclusiveLock' AND granted",
            &[&((key >> 32) as u32), &(key as u32)],
        ).await?.get(0);
        let in_flight = old.while_held(
            std::time::Duration::from_millis(10),
            std::future::pending::<Result<(), SyncError>>(),
        );
        let terminate = async {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            db.query_one("SELECT pg_terminate_backend($1, 5000)", &[&pid]).await
        };
        let (cancelled, terminated) = tokio::time::timeout(
            std::time::Duration::from_secs(8),
            async { tokio::join!(in_flight, terminate) },
        ).await?;
        ensure!(terminated?.get::<_, bool>(0));
        ensure!(cancelled.is_err());
        ensure!(old.heartbeat().await.is_err());
        ensure!(reader.poll_pending(&mut old, 10).await.is_err());
        let mut new = PgLease::acquire(&f.source, &target, f.scope()).await?;
        ensure!(new.context().lease_epoch.0 == old_epoch + 1);
        ensure!(new.holder_id() != old.holder_id());
        let mut mysql = target.get_conn().await?;
        let actual: (u64, String) = mysql.query_first("SELECT lease_epoch, holder_id FROM sync_pipeline_state").await?.unwrap();
        ensure!(actual == (new.context().lease_epoch.0, new.holder_id().to_owned()));
        let watermark = new.source_watermark().await?;
        ensure!(watermark.max_event_id.is_none() && watermark.next_event_id == Some(1));
        drop(new);
        mysql.query_drop("UPDATE sync_pipeline_state SET event_id_high_watermark = 1").await?;
        ensure!(matches!(
            PgLease::acquire(&f.source, &target, f.scope()).await,
            Err(SyncError::LeaseLost(message)) if message.contains("below the MySQL committed high watermark")
        ));
        mysql.query_drop("UPDATE sync_pipeline_state SET event_id_high_watermark = 0, source_generation = 8").await?;
        ensure!(matches!(
            PgLease::acquire(&f.source, &target, f.scope()).await,
            Err(SyncError::LeaseLost(message)) if message.contains("different generations")
        ));
        mysql.query_drop("UPDATE sync_pipeline_state SET source_generation = 7").await?;
        db.batch_execute(&format!(
            "INSERT INTO public.item (id) VALUES (1); ALTER TABLE {}.sync_outbox ALTER COLUMN id RESTART WITH 1",
            f.schema,
        )).await?;
        ensure!(PgLease::acquire(&f.source, &target, f.scope()).await.is_err());
        Ok(())
    }.await;
    f.finish(outcome).await
}

fn node(local: &PocDbConfig, database: &str, schema: &str, role: Option<&str>) -> NodeConfig {
    NodeConfig {
        driver: DbDriver::Postgres,
        host: local.pg_host.clone(),
        port: local.pg_port,
        database: database.into(),
        username: role.unwrap_or(&local.pg_user).into(),
        password: Some(SecretString::new(
            role.map_or(local.pg_password.as_str(), |_| APP_PASSWORD),
        )),
        password_env: None,
        schema: Some(schema.into()),
        timezone: Some("UTC".into()),
        charset: Some("utf8".into()),
        tls: TlsConfig {
            mode: TlsMode::Prefer,
            ..Default::default()
        },
        pool: PoolConfig::default(),
        timeouts: TimeoutConfig::default(),
        install_credentials: None,
    }
}

struct Fixture {
    admin: PostgresConnector,
    source: PostgresConnector,
    local: PocDbConfig,
    database: String,
    schema: String,
    apply_role: String,
    business_role: String,
    mysql_role: String,
    mysql_started: bool,
}

impl Fixture {
    async fn new() -> Result<Self> {
        let local = PocDbConfig::from_env();
        let milliseconds = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis();
        let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let database = format!(
            "bifrost_m3b_{}_{}_{}",
            std::process::id(),
            milliseconds,
            seq
        );
        let schema = format!("{database}_sys");
        let apply_role = format!("{database}_apply");
        let business_role = format!("{database}_biz");
        let mysql_role = format!(
            "m3b{:013x}",
            (milliseconds as u64 * 8192 + seq + u64::from(std::process::id())) & 0xf_ffff_ffff_ffff
        );
        let admin = PostgresConnector::new(node(&local, &local.pg_database, &schema, None))?;
        let source = PostgresConnector::new(node(&local, &database, &schema, None))?;
        let fixture = Self {
            admin,
            source,
            local,
            database,
            schema,
            apply_role,
            business_role,
            mysql_role,
            mysql_started: false,
        };
        if let Err(error) = fixture.setup().await {
            return fixture.finish(Err(error)).await;
        }
        Ok(fixture)
    }

    async fn setup(&self) -> Result<()> {
        let bootstrap = self.admin.connect_dedicated().await?;
        let pg_version: String = bootstrap
            .query_one("SHOW server_version_num", &[])
            .await?
            .get(0);
        ensure!(
            pg_version == "180007",
            "expected PG 18.7, found {pg_version}"
        );
        bootstrap
            .batch_execute(&format!("CREATE DATABASE {}", self.database))
            .await?;
        bootstrap
            .batch_execute(&format!(
                "CREATE ROLE {} LOGIN PASSWORD '{APP_PASSWORD}';
             CREATE ROLE {} LOGIN PASSWORD '{APP_PASSWORD}';",
                self.apply_role, self.business_role,
            ))
            .await?;
        self.source.ensure_system_tables().await?;
        self.source.connect().await?;
        let db = self.source.connect_dedicated().await?;
        db.batch_execute(&format!(
            "INSERT INTO {}.sync_outbox_meta (id, source_generation) VALUES (1, 7)",
            self.schema,
        ))
        .await?;
        db.execute(
            &format!("INSERT INTO {}.sync_pipeline_state
                (pipeline_id, source_node_id, target_node_id, source_generation, lease_epoch, holder_id)
                VALUES ($1, 'my', 'pg', 11, 1, 'fixture-peer')", self.schema),
            &[&self.database],
        ).await?;
        Ok(())
    }

    async fn finish<T>(self, outcome: Result<T>) -> Result<T> {
        let mysql_cleanup = self.drop_mysql().await;
        let cleanup: Result<()> = async {
            self.source.close().await?;
            let bootstrap = self.admin.connect_dedicated().await?;
            bootstrap
                .batch_execute(&format!(
                    "DROP DATABASE IF EXISTS {} WITH (FORCE)",
                    self.database
                ))
                .await?;
            bootstrap
                .batch_execute(&format!(
                    "DROP ROLE IF EXISTS {}, {}",
                    self.apply_role, self.business_role
                ))
                .await?;
            Ok(())
        }
        .await;
        match (outcome, cleanup.and(mysql_cleanup)) {
            (Ok(value), Ok(())) => Ok(value),
            (Err(error), Ok(())) | (Ok(_), Err(error)) => Err(error),
            (Err(error), Err(cleanup)) => {
                Err(error.context(format!("cleanup also failed: {cleanup:#}")))
            }
        }
    }

    fn scope(&self) -> PgSourceScope {
        PgSourceScope {
            pipeline_id: self.database.clone(),
            source_node_id: "pg".into(),
            peer_node_id: "my".into(),
            source_generation: 7,
        }
    }

    async fn mysql(&mut self) -> Result<MySql55Connector> {
        let root = self.local.mysql_root_pool();
        let setup = async {
            let mut conn = root.get_conn().await?;
            let version: String = conn.query_first("SELECT VERSION()").await?.unwrap();
            ensure!(version.starts_with("5.5.62"), "expected MySQL 5.5.62, found {version}");
            self.mysql_started = true;
            conn.query_drop(format!("CREATE DATABASE {}", self.database)).await?;
            conn.query_drop(format!("CREATE USER '{}'@'%' IDENTIFIED BY '{APP_PASSWORD}'", self.mysql_role)).await?;
            conn.query_drop(format!("GRANT SELECT, UPDATE ON {}.* TO '{}'@'%'", self.database, self.mysql_role)).await?;
            conn.query_drop(format!(
                "CREATE TABLE {}.sync_pipeline_state (
                    pipeline_id VARBINARY(128) NOT NULL, source_node_id VARBINARY(128) NOT NULL,
                    target_node_id VARBINARY(128) NOT NULL, source_generation BIGINT UNSIGNED NOT NULL,
                    lease_epoch BIGINT UNSIGNED NOT NULL, holder_id VARBINARY(128) NOT NULL,
                    event_id_high_watermark BIGINT UNSIGNED NOT NULL,
                    PRIMARY KEY (pipeline_id, source_node_id)
                ) ENGINE=InnoDB", self.database
            )).await?;
            conn.query_drop(format!(
                "CREATE TABLE {}.sync_applied_events (
                    pipeline_id VARBINARY(128) NOT NULL, source_node_id VARBINARY(128) NOT NULL,
                    source_generation BIGINT UNSIGNED NOT NULL, event_id BIGINT UNSIGNED NOT NULL,
                    ack_ready TINYINT UNSIGNED NOT NULL,
                    PRIMARY KEY (pipeline_id, source_node_id, source_generation, event_id)
                ) ENGINE=InnoDB", self.database
            )).await?;
            conn.exec_drop(format!("INSERT INTO {}.sync_pipeline_state VALUES (?, 'pg', 'my', 7, 0, '', 0)", self.database),
                (&self.database,)).await?;
            Ok::<_, anyhow::Error>(())
        }.await;
        let disconnected = root.disconnect().await;
        setup?;
        disconnected?;
        let mut config = node(
            &self.local,
            &self.database,
            &self.schema,
            Some(&self.mysql_role),
        );
        config.driver = DbDriver::Mysql55;
        config.host.clone_from(&self.local.mysql_host);
        config.port = self.local.mysql_port;
        config.schema = None;
        config.timezone = Some("+00:00".into());
        config.charset = Some("utf8mb4".into());
        config.tls.mode = TlsMode::Disable;
        let target = MySql55Connector::new(config)?;
        target.connect().await?;
        Ok(target)
    }

    async fn drop_mysql(&self) -> Result<()> {
        if !self.mysql_started {
            return Ok(());
        }
        let root = self.local.mysql_root_pool();
        let cleanup = async {
            let mut conn = root.get_conn().await?;
            conn.query_drop(format!("DROP DATABASE IF EXISTS {}", self.database))
                .await?;
            let users: Option<u64> = conn
                .exec_first(
                    "SELECT COUNT(*) FROM mysql.user WHERE User = ? AND Host = '%'",
                    (&self.mysql_role,),
                )
                .await?;
            if users == Some(1) {
                conn.query_drop(format!("DROP USER '{}'@'%'", self.mysql_role))
                    .await?;
            }
            Ok::<_, anyhow::Error>(())
        }
        .await;
        let disconnected = root.disconnect().await;
        cleanup?;
        disconnected?;
        Ok(())
    }

    async fn committed_mysql_event(&self, id: u64, ready: bool) -> Result<()> {
        let root = self.local.mysql_root_pool();
        let mut connection = root.get_conn().await?;
        let inserted = connection
            .exec_drop(
                format!(
                    "INSERT INTO {}.sync_applied_events VALUES (?, 'pg', 7, ?, ?)
                    ON DUPLICATE KEY UPDATE ack_ready = VALUES(ack_ready)",
                    self.database,
                ),
                (&self.database, id, ready),
            )
            .await;
        drop(connection);
        root.disconnect().await?;
        inserted?;
        Ok(())
    }

    fn triggers(&self) -> Result<PgTriggerManager> {
        Ok(PgTriggerManager::new(
            self.source.clone(),
            self.scope(),
            self.apply_role.clone(),
        )?)
    }

    fn app_connector(&self, role: &str) -> Result<PostgresConnector> {
        Ok(PostgresConnector::new(node(
            &self.local,
            &self.database,
            &self.schema,
            Some(role),
        ))?)
    }

    async fn simple_table(&self, table: &str) -> Result<PgCaptureTable> {
        let db = self.source.connect_dedicated().await?;
        db.batch_execute(&format!(
            "CREATE TABLE public.{table} (id bigint PRIMARY KEY, data bytea);
             GRANT SELECT, INSERT, UPDATE, DELETE ON public.{table} TO {}, {}",
            self.business_role, self.apply_role,
        ))
        .await?;
        Ok(mapping(
            table,
            &[("id", RowTypeTag::I64), ("data", RowTypeTag::Bytes)],
            &["id"],
            8,
        ))
    }
}

#[tokio::test]
async fn acker_requires_exact_target_completion_and_locked_active_epoch() -> Result<()> {
    let mut f = Fixture::new().await?;
    let outcome = async {
        let table = f.simple_table("item").await?;
        f.triggers()?.install(&table).await?;
        let target = f.mysql().await?;
        let mut lease = PgLease::acquire(&f.source, &target, f.scope()).await?;
        let reader = PgReader::new(&lease, vec![table])?;
        let db = f.source.connect_dedicated().await?;
        db.batch_execute("INSERT INTO public.item (id) VALUES (1), (2), (3), (4)")
            .await?;
        let events = reader.poll_pending(&mut lease, 4).await?;
        let ids = events
            .iter()
            .map(|event| event.identity())
            .collect::<Vec<_>>();
        let source_status = format!(
            "SELECT status, attempts, acked_at IS NOT NULL FROM {}.sync_outbox ORDER BY id",
            f.schema
        );
        let pipeline_failure = SyncError::ConflictPending("fixture pending repair".into());
        let mut acker = PgAcker::new(&mut lease);
        ensure!(acker.ack_events(&ids[..1]).await.is_err());
        f.committed_mysql_event(1, false).await?;
        ensure!(acker.ack_events(&ids[..1]).await.is_err());
        f.committed_mysql_event(1, true).await?;
        ensure!(acker.ack_events(&ids[..2]).await.is_err());
        ensure!(db.query(&source_status, &[]).await?[0].get::<_, i16>(0) == 0);
        ensure!(acker.ack_events(&[ids[0], ids[0]]).await.is_err());
        ensure!(
            acker
                .ack_events(&[EventIdentity {
                    source_generation: 8,
                    event_id: 1
                }])
                .await
                .is_err()
        );
        acker.ack_events(&ids[..1]).await?;
        acker.ack_events(&ids[..1]).await?;
        ensure!(acker.pause(ids[0], &pipeline_failure).await.is_err());
        acker
            .schedule_retry(
                ids[1],
                std::time::Duration::from_secs(60),
                &pipeline_failure,
            )
            .await?;
        acker.pause(ids[2], &pipeline_failure).await?;
        f.committed_mysql_event(3, true).await?;
        ensure!(acker.ack_events(&ids[2..3]).await.is_err());
        acker.resume(ids[2]).await?;
        acker.dead_letter(ids[3], &pipeline_failure).await?;
        ensure!(acker.resume(ids[3]).await.is_err());
        let states = db.query(&source_status, &[]).await?;
        let observed = states.iter().map(|row| {
            (
                row.get::<_, i16>(0),
                row.get::<_, i32>(1),
                row.get::<_, bool>(2),
            )
        });
        ensure!(observed.eq([(1, 0, true), (0, 1, false), (0, 0, false), (2, 1, false)]));
        let last: String = db
            .query_one(
                &format!(
                    "SELECT high_water_mark::text FROM {}.sync_outbox_meta",
                    f.schema
                ),
                &[],
            )
            .await?
            .get(0);
        ensure!(last == "1");
        let dead: String = db
            .query_one(
                &format!("SELECT event_id::text FROM {}.sync_dead_letter", f.schema),
                &[],
            )
            .await?
            .get(0);
        ensure!(dead == "4");
        db.batch_execute(&format!(
            "UPDATE {}.sync_outbox SET origin_node_id = 'my' WHERE id = 3",
            f.schema
        ))
        .await?;
        ensure!(acker.ack_events(&ids[2..3]).await.is_err());
        let mut mysql = target.get_conn().await?;
        mysql
            .query_drop("UPDATE sync_pipeline_state SET lease_epoch = lease_epoch + 1")
            .await?;
        ensure!(acker.pause(ids[2], &pipeline_failure).await.is_err());
        Ok(())
    }
    .await;
    f.finish(outcome).await
}

fn mapping(
    table: &str,
    columns: &[(&str, RowTypeTag)],
    keys: &[&str],
    threshold: usize,
) -> PgCaptureTable {
    PgCaptureTable {
        schema: "public".into(),
        table: table.into(),
        mapping_name: table.into(),
        fingerprint: MappingFingerprint([0x42; 32]),
        columns: columns
            .iter()
            .map(|&(name, wire_type)| PgMappedColumn {
                name: name.into(),
                wire_type,
            })
            .collect(),
        primary_key: keys.iter().map(|&key| key.to_owned()).collect(),
        external_threshold: threshold,
    }
}

#[tokio::test]
async fn trigger_emits_exact_golden_v1_and_composite_key() -> Result<()> {
    let f = Fixture::new().await?;
    let outcome = async {
        let db = f.source.connect_dedicated().await?;
        db.batch_execute(
            "CREATE TABLE public.golden (
                i bigint, u numeric(20,0), d numeric(28,8), t text, b bytea,
                da date, dt timestamp, ts timestamptz, nt text, nb bytea,
                PRIMARY KEY (u,i)
             )",
        ).await?;
        use RowTypeTag::*;
        let table = mapping("golden", &[
            ("i", I64), ("u", U64), ("d", Decimal), ("t", Text), ("b", Bytes),
            ("da", Date), ("dt", DateTime), ("ts", Timestamp), ("nt", Text), ("nb", Bytes),
        ], &["u","i"], 1024);
        let manager = f.triggers()?;
        ensure!(manager.inspect(&table).await? == PgTriggerStatus::Absent);
        manager.install(&table).await?;
        manager.install(&table).await?;
        manager.verify(&table).await?;
        db.execute(
            "INSERT INTO public.golden VALUES (
                -9223372036854775808, 18446744073709551615, 12345678901234567890.12345678,
                $1, $2, '2026-12-04', '2026-12-04 08:09:10', to_timestamp(1796371750), NULL, NULL
             )",
            &[&"🚀🔥\u{20000}|中文'quote\"semi;back\\slash", &&[0_u8,1,127,128,254,255,0,65,195,40][..]],
        ).await?;
        let row = db.query_one(&format!(
            "SELECT encode(new_row_payload, 'hex'), new_pk_payload, origin_node_id, new_peer_baseline
             FROM {}.sync_outbox", f.schema
        ), &[]).await?;
        ensure!(row.get::<_, String>(0) == include_str!("../src/core/fixtures/row_payload_v1.hex").trim());
        let expected = PkPayload::new(vec![PkComponent::U64(u64::MAX), PkComponent::I64(i64::MIN)]);
        ensure!(row.get::<_, Vec<u8>>(1) == expected.encode()?);
        ensure!(row.get::<_, &str>(2) == "pg");
        let baseline: Vec<u8> = row.get(3);
        ensure!(baseline[..16] == [0; 16]);
        ensure!(baseline[48..] == Sha256::digest(b"bifrost/absent/v1")[..]);
        manager.uninstall(&table).await?;
        manager.uninstall(&table).await?;
        ensure!(manager.inspect(&table).await? == PgTriggerStatus::Absent);
        Ok(())
    }.await;
    f.finish(outcome).await
}

#[tokio::test]
async fn trigger_external_digest_origin_and_rollback() -> Result<()> {
    let f = Fixture::new().await?;
    let outcome = async {
        let table = f.simple_table("item").await?;
        f.triggers()?.install(&table).await?;
        let db = f.source.connect_dedicated().await?;
        let mut business = f
            .app_connector(&f.business_role)?
            .connect_dedicated()
            .await?;
        let mut writer = f.app_connector(&f.apply_role)?.connect_dedicated().await?;
        let bytes = [0xff_u8; 9];
        let tx = business.transaction().await?;
        tx.batch_execute(
            "SET LOCAL bifrost.applying = 'on'; SET LOCAL bifrost.origin_node_id = 'my'",
        )
        .await?;
        tx.execute("INSERT INTO public.item VALUES (1, $1)", &[&&bytes[..]])
            .await?;
        tx.commit().await?;
        ensure!(
            writer
                .batch_execute("INSERT INTO public.item VALUES (2, NULL)")
                .await
                .is_err()
        );
        let tx = writer.transaction().await?;
        tx.batch_execute(
            "SET LOCAL bifrost.origin_node_id = 'my'; SET LOCAL bifrost.apply_txid = '0'",
        )
        .await?;
        ensure!(
            tx.batch_execute("INSERT INTO public.item VALUES (2, NULL)")
                .await
                .is_err()
        );
        tx.rollback().await?;
        let tx = writer.transaction().await?;
        tx.batch_execute(APPLY_CONTEXT).await?;
        ensure!(
            tx.batch_execute(
                "SET LOCAL bifrost.apply_epoch = '2'; INSERT INTO public.item VALUES (2, NULL)"
            )
            .await
            .is_err()
        );
        tx.rollback().await?;
        let tx = writer.transaction().await?;
        tx.batch_execute(APPLY_CONTEXT).await?;
        tx.batch_execute("INSERT INTO public.item VALUES (2, NULL)")
            .await?;
        tx.commit().await?;
        let tx = writer.transaction().await?;
        tx.batch_execute(APPLY_CONTEXT).await?;
        tx.batch_execute(
            "SET LOCAL bifrost.applying = 'on';
             INSERT INTO public.item VALUES (3, NULL)",
        )
        .await?;
        tx.commit().await?;
        ensure!(
            writer
                .batch_execute("INSERT INTO public.item VALUES (4, NULL)")
                .await
                .is_err()
        );
        let tx = business.transaction().await?;
        tx.batch_execute("UPDATE public.item SET id = 4 WHERE id = 1")
            .await?;
        tx.rollback().await?;
        let rows = db
            .query(
                &format!(
                    "SELECT origin_node_id, new_row_payload FROM {}.sync_outbox ORDER BY id",
                    f.schema
                ),
                &[],
            )
            .await?;
        ensure!(rows.len() == 2);
        ensure!(rows[0].get::<_, &str>(0) == "pg" && rows[1].get::<_, &str>(0) == "my");
        let expected = RowPayload::new(
            table.fingerprint,
            vec![
                RowColumn {
                    type_tag: RowTypeTag::I64,
                    value: RowColumnValue::Inline(b"1".to_vec()),
                },
                RowColumn {
                    type_tag: RowTypeTag::Bytes,
                    value: RowColumnValue::ExternalDigest {
                        byte_len: 9,
                        sha256: Sha256::digest(bytes).into(),
                    },
                },
            ],
        );
        ensure!(rows[0].get::<_, Vec<u8>>(1) == expected.encode(RowPayloadLimits::UNBOUNDED)?);
        Ok(())
    }
    .await;
    f.finish(outcome).await
}

#[tokio::test]
async fn trigger_protects_unknown_and_drifted_objects() -> Result<()> {
    let f = Fixture::new().await?;
    let outcome = async {
        let table = f.simple_table("item").await?;
        let manager = f.triggers()?;
        let db = f.source.connect_dedicated().await?;
        db.batch_execute(
            "CREATE FUNCTION public.business() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NULL; END';
             CREATE TRIGGER other_capture AFTER UPDATE ON public.item FOR EACH ROW EXECUTE FUNCTION public.business()",
        ).await?;
        ensure!(matches!(manager.inspect(&table).await?, PgTriggerStatus::Conflict(reason) if reason.contains("other_capture")));
        ensure!(manager.install(&table).await.is_err());
        ensure!(manager.uninstall(&table).await.is_err());
        db.batch_execute("ALTER TRIGGER other_capture ON public.item RENAME TO bifrost_capture_v1").await?;
        ensure!(manager.uninstall(&table).await.is_err());
        db.batch_execute("DROP TRIGGER bifrost_capture_v1 ON public.item").await?;
        manager.install(&table).await?;
        db.batch_execute("ALTER TABLE public.item DISABLE TRIGGER bifrost_capture_v1").await?;
        ensure!(manager.verify(&table).await.is_err());
        ensure!(manager.uninstall(&table).await.is_err());
        db.batch_execute("ALTER TABLE public.item ENABLE ALWAYS TRIGGER bifrost_capture_v1").await?;
        manager.verify(&table).await?;
        db.batch_execute("ALTER TABLE public.item ALTER COLUMN data SET NOT NULL").await?;
        ensure!(manager.verify(&table).await.is_err());
        ensure!(manager.uninstall(&table).await.is_err());
        Ok(())
    }.await;
    f.finish(outcome).await
}

#[tokio::test]
async fn reader_revisits_late_ids_and_retries_and_resolves_primary_key_moves() -> Result<()> {
    let mut f = Fixture::new().await?;
    let outcome =
        async {
            let table = f.simple_table("item").await?;
            f.triggers()?.install(&table).await?;
            let target = f.mysql().await?;
            let mut lease = PgLease::acquire(&f.source, &target, f.scope()).await?;
            let reader = PgReader::new(&lease, vec![table])?;
            let mut slow = f.source.connect_dedicated().await?;
            let fast = f.source.connect_dedicated().await?;
            let tx = slow.transaction().await?;
            tx.batch_execute("INSERT INTO public.item VALUES (1, '\\x0102')")
                .await?;
            fast.batch_execute("INSERT INTO public.item VALUES (2, '\\x03')")
                .await?;
            let visible = reader.poll_pending(&mut lease, 10).await?;
            ensure!(visible.len() == 1 && visible[0].event_id == 2);
            tx.commit().await?;
            fast.batch_execute(&format!(
            "UPDATE {}.sync_outbox SET next_attempt_at = NOW() + INTERVAL '1 day' WHERE id = 2; \
             UPDATE public.item SET id = 3 WHERE id = 1", f.schema,
        )).await?;
            let events = reader.poll_pending(&mut lease, 10).await?;
            ensure!(events.iter().map(|event| event.event_id).eq([1, 3]));
            let original = reader.resolve_event(&mut lease, &events[0]).await?;
            ensure!(original[0].change.pk_values == [SyncValue::I64(1)]);
            ensure!(original[0].change.values["data"] == SyncValue::Bytes(vec![1, 2]));
            let changes = reader.resolve_event(&mut lease, &events[1]).await?;
            ensure!(changes.len() == 2 && changes[0].change.op_type == OpType::Delete);
            ensure!(changes[0].change.pk_values == [SyncValue::I64(1)]);
            ensure!(changes[1].change.pk_values == [SyncValue::I64(3)]);
            ensure!(events[1].causality.as_ref().unwrap().changed_columns == [0]);
            ensure!(events[1].causality.as_ref().unwrap().keys[0].baseline["pg"].version == 1);
            let mut forged = events[0].clone();
            forged.origin_node_id = Some("my".into());
            ensure!(reader.resolve_event(&mut lease, &forged).await.is_err());
            Ok(())
        }
        .await;
    f.finish(outcome).await
}

#[tokio::test]
async fn reader_verifies_external_bytes_and_rejects_replacement_or_corrupt_evidence() -> Result<()>
{
    let mut f = Fixture::new().await?;
    let outcome = async {
        let table = f.simple_table("item").await?;
        f.triggers()?.install(&table).await?;
        let target = f.mysql().await?;
        let mut lease = PgLease::acquire(&f.source, &target, f.scope()).await?;
        let reader = PgReader::new(&lease, vec![table])?;
        let db = f.source.connect_dedicated().await?;
        let bytes = vec![0xf0_u8; 70_000];
        db.execute("INSERT INTO public.item VALUES (1, $1)", &[&bytes]).await?;
        let events = reader.poll_pending(&mut lease, 1).await?;
        let changes = reader.resolve_event(&mut lease, &events[0]).await?;
        ensure!(changes[0].change.values["data"] == SyncValue::Bytes(bytes.clone()));
        let mut request = ExternalColumnRead {
            scope: lease.context().scope.clone(),
            event: events[0].identity(),
            key: changes[0].source_key.clone(),
            mapping_fingerprint: events[0].new_row_payload.as_ref().unwrap().mapping_fingerprint(),
            column_ordinal: 1,
            expected_version: RowVersion { generation: 7, version: 1 },
            byte_len: bytes.len() as u64,
            sha256: Sha256::digest(&bytes).into(),
            chunk_bytes: NonZeroUsize::new(17_000).unwrap(),
        };
        let mut staging = Vec::new();
        reader.read_external_column(&mut lease, &request, &mut staging).await?;
        ensure!(staging == bytes);
        staging.clear();
        let digest = request.sha256;
        request.sha256[0] ^= 1;
        ensure!(reader.read_external_column(&mut lease, &request, &mut staging).await.is_err());
        request.sha256 = digest;
        request.chunk_bytes = NonZeroUsize::new(65_537).unwrap();
        ensure!(reader.read_external_column(&mut lease, &request, &mut staging).await.is_err());
        ensure!(staging.is_empty());
        let mut writer = f.app_connector(&f.apply_role)?.connect_dedicated().await?;
        let tx = writer.transaction().await?;
        tx.batch_execute(APPLY_CONTEXT).await?;
        tx.batch_execute("SET LOCAL bifrost.applying = 'on'; UPDATE public.item SET data = data WHERE id = 1").await?;
        tx.commit().await?;
        ensure!(reader.poll_pending(&mut lease, 5).await?.len() == 1);
        ensure!(reader.resolve_event(&mut lease, &events[0]).await.is_err());
        db.batch_execute("UPDATE public.item SET data = data WHERE id = 1").await?;
        ensure!(reader.resolve_event(&mut lease, &events[0]).await.is_err());
        let current = reader.poll_pending(&mut lease, 2).await?.pop().unwrap();
        db.batch_execute(
            "ALTER TABLE public.item DISABLE TRIGGER bifrost_capture_v1;
             UPDATE public.item SET data = set_byte(data, 105, 5) WHERE id = 1;
             ALTER TABLE public.item ENABLE ALWAYS TRIGGER bifrost_capture_v1",
        ).await?;
        ensure!(reader.resolve_event(&mut lease, &current).await.is_err());
        db.batch_execute(&format!(
            "UPDATE {}.sync_outbox SET new_peer_baseline = set_byte(new_peer_baseline, 79, 0) WHERE id = 1",
            f.schema,
        )).await?;
        ensure!(reader.poll_pending(&mut lease, 1).await.is_err());
        Ok(())
    }.await;
    f.finish(outcome).await
}

#[tokio::test]
async fn reader_preserves_distinct_peer_wire_images_for_both_keys() -> Result<()> {
    let mut f = Fixture::new().await?;
    let outcome = async {
        let table = f.simple_table("item").await?;
        f.triggers()?.install(&table).await?;
        let mysql = f.mysql().await?;
        let mut lease = PgLease::acquire(&f.source, &mysql, f.scope()).await?;
        let reader = PgReader::new(&lease, vec![table.clone()])?;
        let db = f.source.connect_dedicated().await?;
        db.batch_execute("INSERT INTO public.item (id) VALUES (1)").await?;
        let mut expected = Vec::new();
        for id in [1_i64, 2] {
            let key = PkPayload::new(vec![PkComponent::I64(id)]).encode()?;
            let wire = RowPayload::new(table.fingerprint, vec![
                RowColumn { type_tag: RowTypeTag::I64, value: RowColumnValue::Inline(id.to_string().into_bytes()) },
                RowColumn { type_tag: RowTypeTag::Bytes, value: RowColumnValue::Inline(vec![id as u8, 0xff]) },
            ]).encode(RowPayloadLimits::UNBOUNDED)?;
            let mut baseline = 11_u64.to_be_bytes().to_vec();
            baseline.extend((40 + id as u64).to_be_bytes());
            baseline.extend(table.fingerprint.0);
            baseline.extend(Sha256::digest(&wire));
            // Model the peer state persisted by the inbound apply transaction.
            db.execute(&format!(
                "INSERT INTO {}.sync_pg_row_state (pipeline_id, table_name, key_payload, source_generation,
                    peer_baseline, peer_row_payload) VALUES ($1, 'item', $2, 7, $3, $4)
                 ON CONFLICT (pipeline_id, table_name, key_payload)
                 DO UPDATE SET peer_baseline = EXCLUDED.peer_baseline, peer_row_payload = EXCLUDED.peer_row_payload",
                f.schema,
            ), &[&f.database, &key, &baseline, &wire]).await?;
            expected.push(wire);
        }
        db.batch_execute("UPDATE public.item SET id = 2 WHERE id = 1").await?;
        let event = reader.poll_pending(&mut lease, 2).await?.pop().unwrap();
        let keys = event.causality.as_ref().unwrap().keys.as_slice();
        ensure!(keys.len() == 2);
        for (index, (evidence, bytes)) in keys.iter().zip(&expected).enumerate() {
            ensure!(evidence.baseline["my"].generation == 11);
            ensure!(evidence.baseline["my"].version == 41 + index as u64);
            let payload = evidence.peer_image.as_ref().unwrap().row.as_ref().unwrap();
            ensure!(payload.wire_bytes() == Some(bytes.as_slice()));
        }
        db.batch_execute(&format!(
            "UPDATE {}.sync_outbox SET new_peer_baseline = old_peer_baseline,
                new_peer_row_payload = old_peer_row_payload WHERE id = 2", f.schema,
        )).await?;
        let wrong_key = reader.poll_pending(&mut lease, 2).await.unwrap_err();
        ensure!(wrong_key.to_string().contains("does not contain its captured primary key"));
        db.batch_execute(&format!("UPDATE {}.sync_outbox SET new_peer_row_payload = '\\x00' WHERE id = 2", f.schema)).await?;
        let wrong_digest = reader.poll_pending(&mut lease, 2).await.unwrap_err();
        ensure!(wrong_digest.to_string().contains("peer digest does not match"));
        Ok(())
    }.await;
    f.finish(outcome).await
}
