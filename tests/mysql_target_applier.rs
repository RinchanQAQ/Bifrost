//! Milestone 3 C-track integration tests against real MySQL 5.5.62 (and PostgreSQL 18.7 for
//! unified conflict audit verification).
//!
//! Covers PLAN §3.5, Cross-track Contracts 1 & 2, and M2.5 carry-over items (a, b, c).

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use bifrost::config::{
    DbDriver, InstallCredentialsConfig, NodeConfig, PayloadConfig, SecretString, SyncConfig,
    SyncMode, TlsMode,
};
use bifrost::connectors::mysql55::{
    CapturePools, MySql55Connector,
    acker::{AckerConfig, MySql55Acker},
    applier::{
        ApplierFault, BidirectionalApplyOptions, MySql55TargetApplier, MySqlTargetTableSpec,
        PgCommittedConflictProof, PgRepairRowExpectation, compute_resolution_id,
        compute_topological_order, primary_key_move_repair_images, read_target_row_version,
    },
    apply_guard::{
        GuardedApplyTxn, GuardedTargetMapping, GuardedWrite, ResolvedExternalColumns,
        build_non_key_columns_from_row_payload,
    },
    dialect::{MySql55Dialect, MySql55RowLayout},
    metadata::BidirectionalPreflightOptions,
    target_schema::{
        APPLIED_EVENTS_TABLE, BOOTSTRAP_STATE_TABLE, CONFLICT_HANDOFF_TABLE, ConflictHandoffRecord,
        DEAD_LETTER_TABLE, LegacyPipelineStateMigration, LegacyPipelineStateMigrationReport,
        MySql55TargetSchemaManager, MySqlBootstrapStateRow, TARGET_PIPELINE_STATE_TABLE,
        TARGET_ROW_VERSIONS_TABLE,
    },
    trigger::{BidirectionalCapture, TriggerManager},
};
use bifrost::connectors::postgres::cleanup::PgEndpointIdentity;
use bifrost::core::conflict::{
    AuditKey, ClockEvidence, ConflictDetectType, ConflictPolicy, ConflictResolveType,
    EventCausality, KeyVersionEvidence, NodePriority, PeerImageEvidence, RowVersion,
};
use bifrost::core::errors::SyncError;
use bifrost::core::metadata::{MappingFingerprint, MysqlPayloadBudget, PrimaryKeyGeneration};
use bifrost::core::models::{
    AffectedKey, ApplyBatch, ApplyContext, BidirectionalApplyBatch, BidirectionalApplyContext,
    ChangeRow, EventChangeMapping, EventScope, LeaseEpoch, OpType, OutboxEvent, PkComponent,
    PkPayload, SyncValue,
};
use bifrost::core::row_payload::{
    RowColumn, RowColumnValue, RowPayload, RowPayloadLimits, RowTypeTag,
};
use bifrost::core::traits::{DbConnector, DdlDialect, TargetApplier};
use bifrost::poc::PocDbConfig;
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use indexmap::IndexMap;
use mysql_async::{Conn, OptsBuilder, Params, Value, prelude::Queryable};
use rust_decimal::Decimal;
use sha2::{Digest, Sha256};
use tokio::sync::oneshot;

struct IsolatedMySqlDb {
    admin_opts: mysql_async::Opts,
    db_name: String,
    node_config: NodeConfig,
    writer_name: Option<String>,
}

impl IsolatedMySqlDb {
    async fn create(tag: &str) -> Result<Self> {
        let local = PocDbConfig::from_env();
        ensure!(
            matches!(local.mysql_host.as_str(), "127.0.0.1" | "localhost" | "::1"),
            "acceptance requires a loopback MySQL server"
        );
        let ts = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let db_name = format!(
            "bifrost_m3c_{tag}_{:x}_{:x}",
            std::process::id(),
            ts & 0xffff_ffff
        );
        let admin_opts: mysql_async::Opts = OptsBuilder::default()
            .ip_or_hostname(local.mysql_host.clone())
            .tcp_port(local.mysql_port)
            .prefer_socket(false)
            .user(Some("root"))
            .pass(Some(local.mysql_root_password.clone()))
            .into();
        let mut admin = Conn::new(admin_opts.clone())
            .await
            .context("connect to MySQL 5.5 as root")?;
        admin
            .query_drop(format!(
                "CREATE DATABASE `{db_name}` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin"
            ))
            .await?;
        admin.disconnect().await?;

        let mut node_config: NodeConfig = toml::from_str(&format!(
            "driver = \"mysql55\"
host = \"{}\"
port = {}
database = \"{}\"
username = \"root\"
password = \"placeholder\"
charset = \"utf8mb4\"
timezone = \"+00:00\"",
            local.mysql_host, local.mysql_port, db_name
        ))?;
        node_config.driver = DbDriver::Mysql55;
        node_config.password = Some(SecretString::new(local.mysql_root_password.clone()));
        node_config.tls.mode = TlsMode::Disable;
        node_config.pool.min_connections = 1;
        node_config.pool.max_connections = 8;

        Ok(Self {
            admin_opts,
            db_name,
            node_config,
            writer_name: None,
        })
    }

    async fn connector(&self) -> Result<MySql55Connector> {
        let conn = MySql55Connector::new(self.node_config.clone())?;
        conn.connect().await?;
        Ok(conn)
    }

    async fn capture(
        &mut self,
        table_name: &str,
        columns: &[&str],
        pipeline: &str,
        generation: u64,
    ) -> Result<(MySql55Connector, MySqlTargetTableSpec, MappingFingerprint)> {
        let suffix = self
            .db_name
            .rsplit('_')
            .next()
            .context("missing fixture suffix")?;
        let writer_name = format!("m3c{suffix}");
        let mut install = self.connector().await?.installation_conn().await?;
        let writer_password = format!("{writer_name}_fixture");
        install
            .query_drop(format!(
                "CREATE USER '{writer_name}'@'%' IDENTIFIED BY '{writer_password}'",
            ))
            .await?;
        self.writer_name = Some(writer_name.clone());
        install
            .query_drop(format!(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON {}.* TO '{writer_name}'@'%'",
                MySql55Dialect.quote_identifier(&self.db_name)?,
            ))
            .await?;
        let mut writer_cfg = self.node_config.clone();
        writer_cfg.username = writer_name.clone();
        writer_cfg.password = Some(SecretString::new(writer_password));
        writer_cfg.install_credentials = Some(InstallCredentialsConfig {
            username: "root".into(),
            password: self.node_config.password.clone(),
            password_env: None,
        });
        let writer = MySql55Connector::new(writer_cfg)?;
        writer.connect().await?;
        for ddl in MySql55Dialect.create_bidirectional_system_tables_sql(&self.db_name)? {
            install.query_drop(ddl).await?;
        }
        install
            .exec_drop(
                "UPDATE sync_outbox_meta SET source_generation = ? WHERE id = 1",
                (generation,),
            )
            .await?;
        install.disconnect().await?;
        let (mapping, _) = GuardedTargetMapping::inspect_ordered(
            &writer.metadata(),
            table_name,
            &self.db_name,
            table_name,
            columns.iter().map(|column| (*column).to_owned()).collect(),
        )
        .await?;
        let fingerprint = mapping.fingerprint();
        let mut config = SyncConfig::load_from_str(include_str!("../config.example.toml"))?;
        config.pipeline.id = pipeline.into();
        config.pipeline.mode = SyncMode::Bidirectional;
        config.pipeline.acknowledge_shared_pk_collision_risk = true;
        let payload = PayloadConfig::default();
        config.payload = payload.clone();
        let budget = writer
            .metadata()
            .check_bidirectional_preflight_with_side_effects(
                &config,
                mapping.target(),
                &PrimaryKeyGeneration {
                    generated_columns: Vec::new(),
                },
                MysqlPayloadBudget {
                    encoded_row_bytes: 4096,
                    trigger_intermediate_bytes: 4096,
                    outbox_packet_bytes: 8192,
                    external_read_packet_bytes: None,
                    target_write_packet_bytes: 4096,
                },
                BidirectionalPreflightOptions {
                    outbox_schema: &self.db_name,
                    allowed_side_effect_tables: &Default::default(),
                    allowed_routines: &Default::default(),
                    write_connector: None,
                    source_generation: None,
                },
            )
            .await?;
        let layout =
            MySql55RowLayout::new(mapping.target(), columns, fingerprint, payload, budget)?;
        let installed = TriggerManager::new(&self.db_name)?
            .with_bidirectional_capture(BidirectionalCapture {
                layout,
                peer_node_id: "pg".into(),
                apply_username: writer_name,
                pools: CapturePools::new(&writer, &writer),
            })
            .install_capture(
                mapping.target(),
                &EventScope {
                    pipeline_id: pipeline.into(),
                    source_node_id: "mysql".into(),
                    source_generation: generation,
                },
            )
            .await?;
        let spec = MySqlTargetTableSpec::from_installed_capture(mapping, installed, vec![])?;
        Ok((writer, spec, fingerprint))
    }

    async fn exec_ddl(&self, sql: &str) -> Result<()> {
        let opts: mysql_async::Opts = OptsBuilder::from_opts(self.admin_opts.clone())
            .db_name(Some(self.db_name.clone()))
            .into();
        let mut conn = Conn::new(opts).await?;
        conn.query_drop(sql).await?;
        conn.disconnect().await?;
        Ok(())
    }

    async fn cleanup(self) -> Result<()> {
        let mut admin = Conn::new(self.admin_opts).await?;
        admin
            .query_drop(format!("DROP DATABASE IF EXISTS `{}`", self.db_name))
            .await?;
        if let Some(writer) = self.writer_name {
            admin
                .query_drop(format!("DROP USER '{writer}'@'%'"))
                .await?;
        }
        admin.disconnect().await?;
        Ok(())
    }
}

fn default_policy(preferred_node: &str) -> ConflictPolicy {
    ConflictPolicy {
        detect_type: ConflictDetectType::UseChangedData,
        resolve_type: ConflictResolveType::NodePriority,
        node_priority: NodePriority {
            preferred_node: preferred_node.to_owned(),
        },
        max_clock_skew_ms: Some(500),
    }
}

fn make_row_payload(fp: MappingFingerprint, cols: Vec<(RowTypeTag, RowColumnValue)>) -> RowPayload {
    RowPayload::new(
        fp,
        cols.into_iter()
            .map(|(type_tag, value)| RowColumn { type_tag, value })
            .collect(),
    )
}

fn make_bidi_batch(
    scope: &EventScope,
    events: Vec<OutboxEvent>,
    changes: Vec<EventChangeMapping>,
    policies: BTreeMap<String, ConflictPolicy>,
) -> BidirectionalApplyBatch {
    BidirectionalApplyBatch {
        batch: ApplyBatch::new(scope.clone(), events, changes).expect("valid ApplyBatch"),
        policy_version: 1,
        policies,
    }
}

fn pk_i64(id: i64) -> PkPayload {
    PkPayload::new(vec![PkComponent::I64(id)])
}

fn dummy_change(table: &str, op: OpType, id: i64, event_ids: Vec<u64>) -> EventChangeMapping {
    EventChangeMapping {
        source_key: AffectedKey {
            table_name: table.to_owned(),
            pk: pk_i64(id),
        },
        change: ChangeRow {
            table_name: table.to_owned(),
            op_type: op,
            pk_values: vec![SyncValue::I64(id)],
            values: IndexMap::new(),
        },
        source_event_ids: event_ids,
    }
}

fn make_context(
    pipeline_id: &str,
    source_node: &str,
    target_node: &str,
    source_gen: u64,
    target_gen: u64,
    lease_epoch: u64,
    secret: &[u8; 32],
) -> (ApplyContext, BidirectionalApplyContext, AuditKey) {
    let apply_ctx = ApplyContext {
        scope: EventScope {
            pipeline_id: pipeline_id.to_owned(),
            source_node_id: source_node.to_owned(),
            source_generation: source_gen,
        },
        lease_epoch: LeaseEpoch(lease_epoch),
    };
    let key = AuditKey::for_pipeline(secret, pipeline_id).unwrap();
    let bidi_ctx = BidirectionalApplyContext::new(apply_ctx.clone(), target_node.to_owned())
        .unwrap()
        .with_target_authority(target_gen, key.clone())
        .unwrap();
    (apply_ctx, bidi_ctx, key)
}

/// Runs the exact B-track `PgAcker` verification query on MySQL.
async fn b_track_query_ack_ready(
    conn: &mut Conn,
    scope: &EventScope,
    ids: &[u64],
) -> Result<Vec<u64>> {
    let placeholders = vec!["?"; ids.len()].join(", ");
    let sql = format!(
        "SELECT event_id FROM sync_applied_events \
         WHERE BINARY pipeline_id = BINARY ? AND BINARY source_node_id = BINARY ? \
           AND source_generation = ? AND ack_ready = 1 AND event_id IN ({placeholders}) \
         ORDER BY event_id FOR UPDATE"
    );
    let mut params = vec![
        Value::from(scope.pipeline_id.as_str()),
        Value::from(scope.source_node_id.as_str()),
        Value::UInt(scope.source_generation),
    ];
    params.extend(ids.iter().map(|&id| Value::UInt(id)));
    let rows: Vec<u64> = conn.exec(sql, Params::Positional(params)).await?;
    let engine: Option<String> = conn
        .query_first(
            "SELECT ENGINE FROM information_schema.TABLES \
             WHERE BINARY TABLE_SCHEMA = BINARY DATABASE() \
               AND BINARY TABLE_NAME = 'sync_applied_events' \
               AND TABLE_TYPE = 'BASE TABLE'",
        )
        .await?;
    ensure!(engine.as_deref() == Some("InnoDB"));
    Ok(rows)
}

#[tokio::test]
async fn target_system_tables_idempotent_install_and_fail_closed_drift() -> Result<()> {
    let db = IsolatedMySqlDb::create("schema").await?;
    let test_res = async {
        let connector = db.connector().await?;
        let mgr = MySql55TargetSchemaManager::new(connector.clone(), &db.db_name)?;

        // Idempotent installation twice.
        mgr.ensure_system_tables().await?;
        let mut conn = connector.get_conn().await?;
        let identifier_mode: u64 = conn.query_first("SELECT @@lower_case_table_names")
            .await?.context("missing MySQL identifier mode")?;
        drop(conn);
        let alternate_schema = db.db_name.to_ascii_uppercase();
        let alternate = MySql55TargetSchemaManager::new(connector.clone(), &alternate_schema)?;
        let observed = alternate.verify_system_tables().await;
        if identifier_mode == 0 {
            ensure!(matches!(observed, Err(SyncError::SchemaMismatch(_))));
        } else {
            observed?;
        }

        mgr.ensure_system_tables().await?;
        mgr.verify_system_tables().await?;

        // Seed pipeline state idempotently.
        let scope = EventScope {
            pipeline_id: "p_schema".into(),
            source_node_id: "pg".into(),
            source_generation: 3,
        };
        let row1 = mgr.ensure_pipeline_state_row(&scope, "mysql", 1, "h1").await?;
        let row2 = mgr.ensure_pipeline_state_row(&scope, "mysql", 99, "h2").await?;
        ensure!(row1 == row2, "seed must not overwrite existing fence row");
        ensure!(row1.lease_epoch == 1 && row1.holder_id == "h1" && row1.fence_seq == 1);

        // Fail-closed 1: pre-existing non-InnoDB (MyISAM) sync_applied_events must fail closed.
        // (Use compact VARCHAR(64) key so MyISAM's 1000-byte limit accepts the drifted DDL itself.)
        db.exec_ddl(&format!("DROP TABLE `{APPLIED_EVENTS_TABLE}`"))
            .await?;
        db.exec_ddl(&format!(
            "CREATE TABLE `{APPLIED_EVENTS_TABLE}` (
                `pipeline_id` VARCHAR(64) NOT NULL,
                `source_node_id` VARCHAR(64) NOT NULL,
                `source_generation` BIGINT UNSIGNED NOT NULL,
                `event_id` BIGINT UNSIGNED NOT NULL,
                `table_name` VARCHAR(128) NOT NULL,
                `ack_ready` TINYINT(1) NOT NULL DEFAULT 0,
                `resolution_id` BINARY(32) NULL,
                `applied_at` DATETIME NOT NULL,
                PRIMARY KEY (`pipeline_id`, `source_node_id`, `source_generation`, `event_id`)
            ) ENGINE=MyISAM DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
        ))
        .await?;
        ensure!(matches!(
            mgr.verify_system_tables().await,
            Err(SyncError::SchemaMismatch(_))
        ));
        ensure!(matches!(
            mgr.ensure_system_tables().await,
            Err(SyncError::SchemaMismatch(_))
        ));
        db.exec_ddl(&format!("DROP TABLE `{APPLIED_EVENTS_TABLE}`"))
            .await?;
        mgr.ensure_system_tables().await?;
        mgr.verify_system_tables().await?;

        // Fail-closed 2: missing ack_ready column on sync_applied_events.
        db.exec_ddl(&format!(
            "ALTER TABLE `{APPLIED_EVENTS_TABLE}` DROP COLUMN `ack_ready`"
        ))
        .await?;
        ensure!(matches!(
            mgr.verify_system_tables().await,
            Err(SyncError::SchemaMismatch(_))
        ));
        db.exec_ddl(&format!(
            "ALTER TABLE `{APPLIED_EVENTS_TABLE}` ADD COLUMN `ack_ready` TINYINT(1) NOT NULL DEFAULT 0"
        ))
        .await?;
        mgr.verify_system_tables().await?;

        // Fail-closed 3: broken PRIMARY KEY on sync_pipeline_state.
        db.exec_ddl(&format!(
            "ALTER TABLE `{TARGET_PIPELINE_STATE_TABLE}` DROP PRIMARY KEY, ADD PRIMARY KEY (`pipeline_id`)"
        ))
        .await?;
        ensure!(matches!(
            mgr.verify_system_tables().await,
            Err(SyncError::SchemaMismatch(_))
        ));

        connector.close().await?;
        Ok(())
    }
    .await;
    db.cleanup().await?;
    test_res
}

#[tokio::test]
async fn fenced_idempotent_apply_dedup_gap02_gap03_watermark_and_loop_suppression() -> Result<()> {
    let mut db = IsolatedMySqlDb::create("idemp").await?;
    let test_res = async {
        db.exec_ddl(
            "CREATE TABLE items (
                id BIGINT NOT NULL,
                val VARCHAR(128) NOT NULL,
                PRIMARY KEY (id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;
        let admin = db.connector().await?;
        let mgr = MySql55TargetSchemaManager::new(admin.clone(), &db.db_name)?;
        mgr.ensure_system_tables().await?;
        let (connector, spec, fp) = db.capture("items", &["id", "val"], "pipe-bi", 2).await?;
        let wrong_writer = MySql55TargetApplier::new(
            admin.clone(),
            &db.db_name,
            "mysql",
            "holder-a",
            vec![spec.clone()],
        )?;
        let applier = MySql55TargetApplier::new(
            connector.clone(),
            &db.db_name,
            "mysql",
            "holder-a",
            vec![spec],
        )?;

        let (apply_ctx, bidi_ctx, _key) =
            make_context("pipe-bi", "pg", "mysql", 5, 2, 1, &[0x42; 32]);
        mgr.ensure_pipeline_state_row(&apply_ctx.scope, "mysql", 0, "")
            .await?;
        let epoch = applier
            .advance_lease_epoch(&apply_ctx.scope, "holder-a")
            .await?;
        ensure!(epoch == LeaseEpoch(1));

        let make_ins_event = |event_id: u64, id: i64, val: &str, origin: Option<&str>| {
            let row = make_row_payload(
                fp,
                vec![
                    (
                        RowTypeTag::I64,
                        RowColumnValue::Inline(id.to_string().into_bytes()),
                    ),
                    (
                        RowTypeTag::Text,
                        RowColumnValue::Inline(val.as_bytes().to_vec()),
                    ),
                ],
            );
            OutboxEvent {
                event_id,
                source_generation: 5,
                origin_node_id: origin.map(str::to_owned),
                table_name: "items".into(),
                op_type: OpType::Insert,
                old_pk: None,
                new_pk: Some(pk_i64(id)),
                old_row_payload: None,
                new_row_payload: Some(row),
                causality: Some(EventCausality {
                    keys: vec![KeyVersionEvidence {
                        key: pk_i64(id),
                        baseline: BTreeMap::from([(
                            "pg".into(),
                            RowVersion {
                                generation: 5,
                                version: 0,
                            },
                        )]),
                        peer_image: None,
                        new_version: event_id,
                    }],
                    changed_columns: vec![0, 1],
                }),
                created_at: Utc::now(),
            }
        };

        let policies = BTreeMap::from([("items".into(), default_policy("mysql"))]);

        // Fail-closed origin checks: target loopback & missing/unknown origin rejected.
        let loopback_batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![make_ins_event(1, 100, "loop", Some("mysql"))],
            vec![dummy_change("items", OpType::Insert, 100, vec![1])],
            policies.clone(),
        );
        ensure!(matches!(
            applier
                .apply_bidirectional_batch_detailed(
                    &bidi_ctx,
                    &loopback_batch,
                    &BidirectionalApplyOptions::default(),
                )
                .await,
            Err(SyncError::LoopGuardViolation(_))
        ));
        let bad_origin_batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![make_ins_event(2, 101, "unknown", Some("third-node"))],
            vec![dummy_change("items", OpType::Insert, 101, vec![2])],
            policies.clone(),
        );
        ensure!(matches!(
            applier
                .apply_bidirectional_batch_detailed(
                    &bidi_ctx,
                    &bad_origin_batch,
                    &BidirectionalApplyOptions::default(),
                )
                .await,
            Err(SyncError::InvalidEventOrigin(_))
        ));

        // Fail-closed GAP-02 fence mismatch (stale lease_epoch).
        let (_stale_apply, stale_bidi, _) =
            make_context("pipe-bi", "pg", "mysql", 5, 2, 99, &[0x42; 32]);
        let normal_batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![
                make_ins_event(10, 1, "alpha", Some("pg")),
                make_ins_event(20, 2, "beta", Some("pg")),
            ],
            vec![
                dummy_change("items", OpType::Insert, 1, vec![10]),
                dummy_change("items", OpType::Insert, 2, vec![20]),
            ],
            policies.clone(),
        );
        ensure!(matches!(
            applier
                .apply_bidirectional_batch_detailed(
                    &stale_bidi,
                    &normal_batch,
                    &BidirectionalApplyOptions::default(),
                )
                .await,
            Err(SyncError::LeaseLost(_))
        ));

        // Fail-closed injected rollback before commit -> zero side effects.
        ensure!(
            applier
                .apply_bidirectional_batch_with_fault(
                    &bidi_ctx,
                    &normal_batch,
                    &BidirectionalApplyOptions::default(),
                    Some(ApplierFault::FailAfterBusinessDmlBeforeCommit),
                )
                .await
                .is_err()
        );
        let mut check_conn = admin.get_conn().await?;
        let count_after_rb: Option<u64> =
            check_conn.query_first("SELECT COUNT(*) FROM items").await?;
        ensure!(count_after_rb == Some(0));

        // Happy path: apply [10, 20].
        let outcome = applier
            .apply_bidirectional_batch_detailed(
                &bidi_ctx,
                &normal_batch,
                &BidirectionalApplyOptions::default(),
            )
            .await?;
        ensure!(outcome.newly_applied_event_ids == vec![10, 20]);
        ensure!(outcome.deduplicated_event_ids.is_empty());
        ensure!(outcome.pending_handoffs.is_empty());
        let receipt = outcome.ack_ready_receipt.expect("clean events ack_ready");
        ensure!(receipt.ack_ready_event_ids() == [10, 20]);
        ensure!(receipt.committed_events().is_guarded());

        let rejected_batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![make_ins_event(21, 21, "wrong writer", Some("pg"))],
            vec![dummy_change("items", OpType::Insert, 21, vec![21])],
            policies.clone(),
        );
        ensure!(matches!(
            wrong_writer
                .apply_bidirectional_batch_detailed(
                    &bidi_ctx,
                    &rejected_batch,
                    &BidirectionalApplyOptions::default()
                )
                .await,
            Err(SyncError::LoopGuardViolation(_))
        ));

        // Loop suppression proof: sync_outbox must have 0 rows!
        let cap_count: Option<u64> = check_conn
            .query_first("SELECT COUNT(*) FROM sync_outbox")
            .await?;
        ensure!(
            cap_count == Some(0),
            "loop guard must suppress local trigger"
        );

        // Verify B-track ack_ready SQL contract directly.
        let b_ready = b_track_query_ack_ready(&mut check_conn, &apply_ctx.scope, &[10, 20]).await?;
        ensure!(b_ready == vec![10, 20]);

        // Verify event_id_high_watermark == 20.
        let wm = applier.event_watermark("pipe-bi").await?.unwrap();
        ensure!(wm.event_id_high_watermark == 20);

        // Verify post-commit reset allows normal business DML to trigger local capture!
        check_conn
            .query_drop("INSERT INTO items (id, val) VALUES (999, 'local_biz')")
            .await?;
        let cap_after_local: Option<u64> = check_conn
            .query_first("SELECT COUNT(*) FROM sync_outbox")
            .await?;
        ensure!(
            cap_after_local == Some(1),
            "ordinary local DML must fire trigger after session reset"
        );

        // GAP-03 all-duplicate batch: mutate item 1 locally, redeliver [10, 20] -> ZERO business DML!
        check_conn
            .query_drop("UPDATE items SET val = 'local_override' WHERE id = 1")
            .await?;
        let dup_outcome = applier
            .apply_bidirectional_batch_detailed(
                &bidi_ctx,
                &normal_batch,
                &BidirectionalApplyOptions::default(),
            )
            .await?;
        ensure!(dup_outcome.newly_applied_event_ids.is_empty());
        ensure!(dup_outcome.deduplicated_event_ids == vec![10, 20]);
        ensure!(dup_outcome.stats.upserted_rows == 0 && dup_outcome.stats.deleted_rows == 0);
        ensure!(dup_outcome.ack_ready_receipt.unwrap().ack_ready_event_ids() == [10, 20]);
        let item1_val: Option<String> = check_conn
            .query_first("SELECT val FROM items WHERE id = 1")
            .await?;
        ensure!(
            item1_val.as_deref() == Some("local_override"),
            "all-duplicate batch must perform zero business DML"
        );

        // GAP-03 mixed batch: [20 (dup), 30 (new)] -> only item 3 written; watermark advances to 30.
        let mixed_batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![
                make_ins_event(20, 2, "should_not_overwrite", Some("pg")),
                make_ins_event(30, 3, "gamma", Some("pg")),
            ],
            vec![
                dummy_change("items", OpType::Insert, 2, vec![20]),
                dummy_change("items", OpType::Insert, 3, vec![30]),
            ],
            policies.clone(),
        );
        let mixed_out = applier
            .apply_bidirectional_batch_detailed(
                &bidi_ctx,
                &mixed_batch,
                &BidirectionalApplyOptions::default(),
            )
            .await?;
        ensure!(mixed_out.newly_applied_event_ids == vec![30]);
        ensure!(mixed_out.deduplicated_event_ids == vec![20]);
        ensure!(mixed_out.stats.upserted_rows == 1);
        let item2_val: Option<String> = check_conn
            .query_first("SELECT val FROM items WHERE id = 2")
            .await?;
        ensure!(item2_val.as_deref() == Some("beta"));
        let item3_val: Option<String> = check_conn
            .query_first("SELECT val FROM items WHERE id = 3")
            .await?;
        ensure!(item3_val.as_deref() == Some("gamma"));

        // Out-of-order low event_id (15 < 30) still applies cleanly without lowering watermark!
        let low_batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![make_ins_event(15, 4, "delta", Some("pg"))],
            vec![dummy_change("items", OpType::Insert, 4, vec![15])],
            policies.clone(),
        );
        applier
            .apply_bidirectional_batch_detailed(
                &bidi_ctx,
                &low_batch,
                &BidirectionalApplyOptions::default(),
            )
            .await?;
        let wm_after_low = applier.event_watermark("pipe-bi").await?.unwrap();
        ensure!(
            wm_after_low.event_id_high_watermark == 30,
            "watermark must stay monotonic at 30"
        );

        // Fault injection on reset verification & uncertain commit must fail closed and evict conn.
        let fault_batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![make_ins_event(40, 5, "fault_reset", Some("pg"))],
            vec![dummy_change("items", OpType::Insert, 5, vec![40])],
            policies.clone(),
        );
        ensure!(matches!(
            applier
                .apply_bidirectional_batch_with_fault(
                    &bidi_ctx,
                    &fault_batch,
                    &BidirectionalApplyOptions::default(),
                    Some(ApplierFault::FailBeforeReset),
                )
                .await,
            Err(SyncError::LoopGuardViolation(_))
        ));
        let item5_count: Option<u64> = check_conn
            .query_first("SELECT COUNT(*) FROM items WHERE id = 5")
            .await?;
        ensure!(
            item5_count == Some(0),
            "reset fault during DML must roll back"
        );

        let uncertain_batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![make_ins_event(41, 6, "uncertain", Some("pg"))],
            vec![dummy_change("items", OpType::Insert, 6, vec![41])],
            policies.clone(),
        );
        ensure!(matches!(
            applier
                .apply_bidirectional_batch_with_fault(
                    &bidi_ctx,
                    &uncertain_batch,
                    &BidirectionalApplyOptions::default(),
                    Some(ApplierFault::UncertainCommit),
                )
                .await,
            Err(SyncError::TransactionError { .. })
        ));
        // Redelivering uncertain commit hits dedup without duplicating business DML and yields receipt.
        let recovered = applier
            .apply_bidirectional_batch_detailed(
                &bidi_ctx,
                &uncertain_batch,
                &BidirectionalApplyOptions::default(),
            )
            .await?;
        ensure!(recovered.deduplicated_event_ids == vec![41]);
        ensure!(recovered.ack_ready_receipt.unwrap().ack_ready_event_ids() == [41]);

        let item_row = |id: i64, value: &str| {
            make_row_payload(
                fp,
                vec![
                    (
                        RowTypeTag::I64,
                        RowColumnValue::Inline(id.to_string().into_bytes()),
                    ),
                    (
                        RowTypeTag::Text,
                        RowColumnValue::Inline(value.as_bytes().to_vec()),
                    ),
                ],
            )
        };
        let change_event = |event_id,
                            op,
                            before: (i64, &str, u64),
                            after: Option<(i64, &str)>|
         -> Result<OutboxEvent> {
            let (id, value, prior) = before;
            let old = item_row(id, value);
            let mut keys = vec![KeyVersionEvidence {
                key: pk_i64(id),
                baseline: BTreeMap::from([
                    (
                        "pg".into(),
                        RowVersion {
                            generation: 5,
                            version: prior,
                        },
                    ),
                    (
                        "mysql".into(),
                        RowVersion {
                            generation: 2,
                            version: 0,
                        },
                    ),
                ]),
                peer_image: Some(PeerImageEvidence {
                    mapping_fingerprint: fp,
                    image_digest: old.digest(RowPayloadLimits::UNBOUNDED)?,
                    row: Some(old.clone()),
                    absent_proof: None,
                }),
                new_version: event_id,
            }];
            if let Some((new_id, _)) = after
                && new_id != id
            {
                keys.push(KeyVersionEvidence {
                    key: pk_i64(new_id),
                    baseline: BTreeMap::from([(
                        "pg".into(),
                        RowVersion {
                            generation: 5,
                            version: 0,
                        },
                    )]),
                    peer_image: None,
                    new_version: event_id,
                });
            }
            Ok(OutboxEvent {
                event_id,
                source_generation: 5,
                origin_node_id: Some("pg".into()),
                table_name: "items".into(),
                op_type: op,
                old_pk: Some(pk_i64(id)),
                new_pk: after.map(|(id, _)| pk_i64(id)),
                old_row_payload: Some(old),
                new_row_payload: after.map(|(id, value)| item_row(id, value)),
                causality: Some(EventCausality {
                    keys,
                    changed_columns: vec![0, 1],
                }),
                created_at: Utc::now(),
            })
        };

        let mut malformed = change_event(49, OpType::Update, (2, "beta", 20), Some((2, "bad")))?;
        let evidence = &mut malformed.causality.as_mut().unwrap().keys[0];
        evidence.baseline.clear();
        evidence.peer_image = None;
        let malformed = make_bidi_batch(
            &apply_ctx.scope,
            vec![malformed],
            vec![dummy_change("items", OpType::Update, 2, vec![49])],
            policies.clone(),
        );
        ensure!(matches!(
            applier
                .apply_bidirectional_batch_detailed(&bidi_ctx, &malformed, &Default::default())
                .await,
            Err(SyncError::ConflictPending(_))
        ));
        let malformed_applied: Option<u64> = check_conn
            .query_first("SELECT COUNT(*) FROM sync_applied_events WHERE event_id = 49")
            .await?;
        ensure!(malformed_applied == Some(0));

        let outbox_before: Option<u64> = check_conn
            .query_first("SELECT COUNT(*) FROM sync_outbox")
            .await?;
        let update = change_event(50, OpType::Update, (2, "beta", 20), Some((2, "new beta")))?;
        let delete = change_event(51, OpType::Delete, (2, "new beta", 50), None)?;
        let successor_only = make_bidi_batch(
            &apply_ctx.scope, vec![delete.clone()],
            vec![dummy_change("items", OpType::Delete, 2, vec![51])], policies.clone(),
        );
        ensure!(matches!(
            applier.apply_bidirectional_batch_detailed(&bidi_ctx, &successor_only, &Default::default()).await,
            Err(SyncError::ConflictPending(_))
        ));
        let premature: Option<u64> = check_conn.query_first(
            "SELECT COUNT(*) FROM sync_applied_events WHERE event_id = 51"
        ).await?;
        ensure!(premature == Some(0));
        let update_delete = make_bidi_batch(
            &apply_ctx.scope,
            vec![delete.clone(), update.clone()],
            vec![dummy_change("items", OpType::Delete, 2, vec![50, 51])],
            policies.clone(),
        );
        let result = applier
            .apply_bidirectional_batch_detailed(&bidi_ctx, &update_delete, &Default::default())
            .await?;
        ensure!(result.stats.deleted_rows == 1 && result.stats.upserted_rows == 0);
        ensure!(result.ack_ready_receipt.unwrap().ack_ready_event_ids() == [50, 51]);

        let insert = make_ins_event(52, 52, "transient", Some("pg"));
        let remove = change_event(53, OpType::Delete, (52, "transient", 52), None)?;
        let batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![insert, remove],
            vec![dummy_change("items", OpType::Delete, 52, vec![52, 53])],
            policies.clone(),
        );
        let result = applier
            .apply_bidirectional_batch_detailed(&bidi_ctx, &batch, &Default::default())
            .await?;
        ensure!(result.stats.deleted_rows == 0 && result.stats.upserted_rows == 0);
        ensure!(result.ack_ready_receipt.unwrap().ack_ready_event_ids() == [52, 53]);

        let first_move = change_event(
            54,
            OpType::Update,
            (3, "gamma", 30),
            Some((54, "intermediate")),
        )?;
        let second_move = change_event(
            55,
            OpType::Update,
            (54, "intermediate", 54),
            Some((55, "final")),
        )?;
        let batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![first_move, second_move],
            vec![
                dummy_change("items", OpType::Delete, 3, vec![54]),
                dummy_change("items", OpType::Delete, 54, vec![54, 55]),
                dummy_change("items", OpType::Insert, 55, vec![55]),
            ],
            policies.clone(),
        );
        let result = applier
            .apply_bidirectional_batch_detailed(&bidi_ctx, &batch, &Default::default())
            .await?;
        ensure!(result.stats.deleted_rows == 1 && result.stats.upserted_rows == 1);
        ensure!(result.ack_ready_receipt.unwrap().ack_ready_event_ids() == [54, 55]);

        let mut reinstall = make_ins_event(56, 2, "recreated", Some("pg"));
        reinstall.causality.as_mut().unwrap().keys[0].baseline.get_mut("pg").unwrap().version = 51;
        let batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![update, delete, reinstall],
            vec![dummy_change("items", OpType::Insert, 2, vec![50, 51, 56])],
            policies,
        );
        let result = applier
            .apply_bidirectional_batch_detailed(&bidi_ctx, &batch, &Default::default())
            .await?;
        ensure!(
            result.deduplicated_event_ids == [50, 51] && result.newly_applied_event_ids == [56]
        );
        ensure!(result.ack_ready_receipt.unwrap().ack_ready_event_ids() == [50, 51, 56]);

        let rows: Vec<(i64, String)> = check_conn
            .query("SELECT id, val FROM items WHERE id IN (2, 3, 52, 54, 55) ORDER BY id")
            .await?;
        ensure!(rows == vec![(2, "recreated".into()), (55, "final".into())]);
        for id in [3, 52, 54] {
            ensure!(
                read_target_row_version(&connector, &db.db_name, "pipe-bi", "items", &pk_i64(id))
                    .await?
                    .context("missing coalesced key version")?
                    .is_tombstone
            );
        }
        let outbox_after: Option<u64> = check_conn
            .query_first("SELECT COUNT(*) FROM sync_outbox")
            .await?;
        ensure!(outbox_after == outbox_before);
        let ddl_batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![change_event(57, OpType::Update, (55, "final", 55), Some((55, "rollback")))?],
            vec![dummy_change("items", OpType::Update, 55, vec![57])],
            BTreeMap::from([("items".into(), default_policy("mysql"))]),
        );
        let mut ddl_conn = admin.get_conn().await?;
        ddl_conn.query_drop("SET SESSION lock_wait_timeout = 1").await?;
        let apply_options = BidirectionalApplyOptions::default();
        let apply = applier.apply_bidirectional_batch_with_fault(
            &bidi_ctx, &ddl_batch, &apply_options, Some(ApplierFault::PauseThenFailBeforeCommit),
        );
        let observe_ddl = async {
            tokio::time::timeout(std::time::Duration::from_secs(4), async {
                loop {
                    let waiting: Option<bool> = ddl_conn.exec_first(
                        "SELECT EXISTS(SELECT 1 FROM information_schema.PROCESSLIST \
                         WHERE USER = ? AND DB = ? AND INFO = 'SELECT SLEEP(3) AS bifrost_mdl_probe')",
                        (db.writer_name.as_deref(), &db.db_name),
                    ).await?;
                    if waiting == Some(true) {
                        return Ok::<_, mysql_async::Error>(());
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                }
            }).await.context("apply did not pause with pending business DML")??;
            let altered = ddl_conn.query_drop(
                "ALTER TABLE sync_target_row_versions ADD COLUMN mdl_probe INT NULL",
            ).await;
            ensure!(matches!(altered, Err(mysql_async::Error::Server(server)) if server.code == 1205),
                "concurrent DDL must time out while the apply transaction holds MDL");
            Ok::<_, anyhow::Error>(())
        };
        let (apply_result, ddl_result) = tokio::join!(apply, observe_ddl);
        ddl_result.with_context(|| format!("apply result during DDL check: {apply_result:?}"))?;
        ensure!(matches!(apply_result, Err(SyncError::TransactionError { .. })));
        let row: Option<String> = check_conn.query_first("SELECT val FROM items WHERE id = 55").await?;
        ensure!(row.as_deref() == Some("final"));
        ensure!(b_track_query_ack_ready(&mut check_conn, &apply_ctx.scope, &[57]).await?.is_empty());
        drop(ddl_conn);

        check_conn.query_drop("UPDATE items SET val = 'locally edited' WHERE id = 55").await?;
        let old_key_drift = make_bidi_batch(
            &apply_ctx.scope,
            vec![change_event(58, OpType::Update, (55, "final", 55), Some((58, "moved")))?],
            vec![
                dummy_change("items", OpType::Delete, 55, vec![58]),
                dummy_change("items", OpType::Insert, 58, vec![58]),
            ],
            BTreeMap::from([("items".into(), default_policy("mysql"))]),
        );
        let result = applier.apply_bidirectional_batch_detailed(
            &bidi_ctx, &old_key_drift, &Default::default(),
        ).await?;
        ensure!(result.ack_ready_receipt.is_none());
        ensure!(result.pending_handoffs.len() == 1);
        ensure!(result.pending_handoffs[0].conflict_type == "primary_key_change");
        ensure!(result.pending_handoffs[0].handoff_state == "REPAIRING");
        let [new_key, old_key] = primary_key_move_repair_images(&result.pending_handoffs[0])?;
        ensure!(new_key.key == pk_i64(58) && new_key.row_payload.is_none());
        ensure!(old_key.key == pk_i64(55));
        let old_image = RowPayload::decode(&old_key.row_payload.context("missing old key image")?,
            &fp, RowPayloadLimits::UNBOUNDED)?;
        ensure!(old_image == item_row(55, "locally edited"));
        let rows: Vec<(i64, String)> = check_conn.query(
            "SELECT id, val FROM items WHERE id IN (55, 58) ORDER BY id",
        ).await?;
        ensure!(rows == vec![(55, "locally edited".into())]);


        check_conn.query_drop("DELETE FROM items WHERE id = 4").await?;
        let before_restore: Option<u64> = check_conn.query_first("SELECT COUNT(*) FROM sync_outbox").await?;
        let restore = make_bidi_batch(
            &apply_ctx.scope,
            vec![change_event(59, OpType::Update, (4, "delta", 15), Some((4, "restored")))?],
            vec![dummy_change("items", OpType::Update, 4, vec![59])],
            BTreeMap::from([("items".into(), default_policy("pg"))]),
        );
        let result = applier.apply_bidirectional_batch_detailed(&bidi_ctx, &restore, &Default::default()).await?;
        ensure!(result.stats.upserted_rows == 1 && result.ack_ready_receipt.is_none());
        let restored: Option<String> = check_conn.query_first("SELECT val FROM items WHERE id = 4").await?;
        ensure!(restored.as_deref() == Some("restored"));
        let after_restore: Option<u64> = check_conn.query_first("SELECT COUNT(*) FROM sync_outbox").await?;
        ensure!(after_restore == before_restore);
        drop(check_conn);
        connector.close().await?;
        Ok(())
    }
    .await;
    db.cleanup().await?;
    test_res
}

#[tokio::test]
async fn topological_order_pk_move_and_secondary_unique_violation() -> Result<()> {
    let db = IsolatedMySqlDb::create("topo").await?;
    let test_res = async {
        db.exec_ddl(
            "CREATE TABLE parents (
                id BIGINT NOT NULL,
                code VARCHAR(64) NOT NULL,
                PRIMARY KEY (id),
                UNIQUE KEY uk_parent_code (code)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;
        db.exec_ddl(
            "CREATE TABLE children (
                id BIGINT NOT NULL,
                parent_id BIGINT NOT NULL,
                label VARCHAR(64) NOT NULL,
                PRIMARY KEY (id),
                CONSTRAINT fk_child_parent FOREIGN KEY (parent_id)
                    REFERENCES parents (id) ON DELETE RESTRICT ON UPDATE RESTRICT
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;
        db.exec_ddl(
            "CREATE TABLE bad_cascade_children (
                id BIGINT NOT NULL PRIMARY KEY,
                parent_id BIGINT NOT NULL,
                CONSTRAINT fk_bad_cascade FOREIGN KEY (parent_id)
                    REFERENCES parents (id) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;

        let connector = db.connector().await?;
        let mgr = MySql55TargetSchemaManager::new(connector.clone(), &db.db_name)?;
        mgr.ensure_system_tables().await?;

        let inspector = connector.metadata();
        let fp_p = MappingFingerprint([0x21; 32]);
        let fp_bad = MappingFingerprint([0x23; 32]);

        // Fail-closed: CASCADE FK table (outbound) AND its referenced parent (inbound) are both
        // rejected at preflight inspection (SPEC §7.4 / §11).
        ensure!(matches!(
            GuardedTargetMapping::inspect(
                &inspector,
                "bad_cascade_children",
                &db.db_name,
                "bad_cascade_children",
                fp_bad,
            )
            .await,
            Err(SyncError::SchemaMismatch(_))
        ));
        ensure!(matches!(
            GuardedTargetMapping::inspect(&inspector, "parents", &db.db_name, "parents", fp_p)
                .await,
            Err(SyncError::SchemaMismatch(_))
        ));
        // Drop the invalid cascading child table before testing valid RESTRICT parent/child topology.
        db.exec_ddl("DROP TABLE bad_cascade_children").await?;

        let (p_map, p_columns) = GuardedTargetMapping::inspect_ordered(
            &inspector,
            "parents",
            &db.db_name,
            "parents",
            vec!["id".into(), "code".into()],
        )
        .await?;
        let (c_map, c_columns) = GuardedTargetMapping::inspect_ordered(
            &inspector,
            "children",
            &db.db_name,
            "children",
            vec!["id".into(), "parent_id".into(), "label".into()],
        )
        .await?;
        let fp_p = p_map.fingerprint();
        let fp_c = c_map.fingerprint();
        let p_spec = MySqlTargetTableSpec::new(p_map.clone(), p_columns, vec![])?;
        let c_spec = MySqlTargetTableSpec::new(c_map, c_columns, vec!["parents".into()])?;

        // Fail-closed: cyclic FK rejected.
        let cyclic_p = MySqlTargetTableSpec::new(
            p_map,
            vec!["id".into(), "code".into()],
            vec!["children".into()],
        )?;
        ensure!(matches!(
            compute_topological_order(&[cyclic_p, c_spec.clone()]),
            Err(SyncError::UnsupportedOperation(_))
        ));

        // Pass child BEFORE parent in registration order -> applier must sort parent before child.
        let applier = MySql55TargetApplier::new(
            connector.clone(),
            &db.db_name,
            "mysql",
            "holder-topo",
            vec![c_spec, p_spec],
        )?;
        ensure!(applier.topological_order() == ["parents", "children"]);

        let (apply_ctx, bidi_ctx, _) =
            make_context("pipe-topo", "pg", "mysql", 1, 1, 1, &[0x77; 32]);
        mgr.ensure_pipeline_state_row(&apply_ctx.scope, "mysql", 0, "")
            .await?;
        applier
            .advance_lease_epoch(&apply_ctx.scope, "holder-topo")
            .await?;

        let policies = BTreeMap::from([
            ("parents".into(), default_policy("mysql")),
            ("children".into(), default_policy("mysql")),
        ]);

        // Batch 1: child event listed BEFORE parent event -> forward topological order inserts parent first!
        let ev_child_ins = OutboxEvent {
            event_id: 1,
            source_generation: 1,
            origin_node_id: Some("pg".into()),
            table_name: "children".into(),
            op_type: OpType::Insert,
            old_pk: None,
            new_pk: Some(pk_i64(100)),
            old_row_payload: None,
            new_row_payload: Some(make_row_payload(
                fp_c,
                vec![
                    (RowTypeTag::I64, RowColumnValue::Inline(b"100".to_vec())),
                    (RowTypeTag::I64, RowColumnValue::Inline(b"10".to_vec())),
                    (RowTypeTag::Text, RowColumnValue::Inline(b"c100".to_vec())),
                ],
            )),
            causality: Some(EventCausality {
                keys: vec![KeyVersionEvidence {
                    key: pk_i64(100),
                    baseline: BTreeMap::from([(
                        "pg".into(),
                        RowVersion {
                            generation: 1,
                            version: 0,
                        },
                    )]),
                    peer_image: None,
                    new_version: 1,
                }],
                changed_columns: vec![0, 1, 2],
            }),
            created_at: Utc::now(),
        };
        let ev_parent_ins = OutboxEvent {
            event_id: 2,
            source_generation: 1,
            origin_node_id: Some("pg".into()),
            table_name: "parents".into(),
            op_type: OpType::Insert,
            old_pk: None,
            new_pk: Some(pk_i64(10)),
            old_row_payload: None,
            new_row_payload: Some(make_row_payload(
                fp_p,
                vec![
                    (RowTypeTag::I64, RowColumnValue::Inline(b"10".to_vec())),
                    (
                        RowTypeTag::Text,
                        RowColumnValue::Inline(b"CODE-10".to_vec()),
                    ),
                ],
            )),
            causality: Some(EventCausality {
                keys: vec![KeyVersionEvidence {
                    key: pk_i64(10),
                    baseline: BTreeMap::from([(
                        "pg".into(),
                        RowVersion {
                            generation: 1,
                            version: 0,
                        },
                    )]),
                    peer_image: None,
                    new_version: 1,
                }],
                changed_columns: vec![0, 1],
            }),
            created_at: Utc::now(),
        };
        let batch1 = make_bidi_batch(
            &apply_ctx.scope,
            vec![ev_child_ins, ev_parent_ins],
            vec![
                dummy_change("children", OpType::Insert, 100, vec![1]),
                dummy_change("parents", OpType::Insert, 10, vec![2]),
            ],
            policies.clone(),
        );
        let out1 = applier
            .apply_bidirectional_batch_detailed(
                &bidi_ctx,
                &batch1,
                &BidirectionalApplyOptions::default(),
            )
            .await?;
        ensure!(out1.ack_ready_receipt.unwrap().ack_ready_event_ids() == [1, 2]);

        // Secondary unique key collision (SPEC §7.6: must NEVER overwrite parent id=10 via REPLACE/ODKU!).
        let ev_dup_code = OutboxEvent {
            event_id: 3,
            source_generation: 1,
            origin_node_id: Some("pg".into()),
            table_name: "parents".into(),
            op_type: OpType::Insert,
            old_pk: None,
            new_pk: Some(pk_i64(99)),
            old_row_payload: None,
            new_row_payload: Some(make_row_payload(
                fp_p,
                vec![
                    (RowTypeTag::I64, RowColumnValue::Inline(b"99".to_vec())),
                    (
                        RowTypeTag::Text,
                        RowColumnValue::Inline(b"CODE-10".to_vec()),
                    ),
                ],
            )),
            causality: Some(EventCausality {
                keys: vec![KeyVersionEvidence {
                    key: pk_i64(99),
                    baseline: BTreeMap::from([(
                        "pg".into(),
                        RowVersion {
                            generation: 1,
                            version: 0,
                        },
                    )]),
                    peer_image: None,
                    new_version: 1,
                }],
                changed_columns: vec![0, 1],
            }),
            created_at: Utc::now(),
        };
        let dup_uk_batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![ev_dup_code],
            vec![dummy_change("parents", OpType::Insert, 99, vec![3])],
            policies.clone(),
        );
        ensure!(matches!(
            applier
                .apply_bidirectional_batch_detailed(
                    &bidi_ctx,
                    &dup_uk_batch,
                    &BidirectionalApplyOptions::default(),
                )
                .await,
            Err(SyncError::ConstraintViolation { .. })
        ));
        let mut conn = connector.get_conn().await?;
        let p_ids: Vec<i64> = conn.query("SELECT id FROM parents ORDER BY id").await?;
        ensure!(p_ids == vec![10], "existing row id=10 must stay untouched");
        let applied_3: Option<u64> = conn
            .query_first("SELECT event_id FROM sync_applied_events WHERE event_id = 3")
            .await?;
        ensure!(
            applied_3.is_none(),
            "rolled-back event 3 must not be in dedup ledger"
        );

        // Batch 2: reverse topological DELETE (parent listed BEFORE child -> child deleted first!)
        // + PK move of child if we first test child PK move (100 -> 101) then delete both.
        let child_old_row = make_row_payload(
            fp_c,
            vec![
                (RowTypeTag::I64, RowColumnValue::Inline(b"100".to_vec())),
                (RowTypeTag::I64, RowColumnValue::Inline(b"10".to_vec())),
                (RowTypeTag::Text, RowColumnValue::Inline(b"c100".to_vec())),
            ],
        );
        let child_new_row = make_row_payload(
            fp_c,
            vec![
                (RowTypeTag::I64, RowColumnValue::Inline(b"101".to_vec())),
                (RowTypeTag::I64, RowColumnValue::Inline(b"10".to_vec())),
                (
                    RowTypeTag::Text,
                    RowColumnValue::Inline(b"c101-moved".to_vec()),
                ),
            ],
        );
        let child_old_digest = child_old_row.digest(RowPayloadLimits::UNBOUNDED)?;
        let ev_pk_move = OutboxEvent {
            event_id: 4,
            source_generation: 1,
            origin_node_id: Some("pg".into()),
            table_name: "children".into(),
            op_type: OpType::Update,
            old_pk: Some(pk_i64(100)),
            new_pk: Some(pk_i64(101)),
            old_row_payload: Some(child_old_row.clone()),
            new_row_payload: Some(child_new_row.clone()),
            causality: Some(EventCausality {
                keys: vec![
                    KeyVersionEvidence {
                        key: pk_i64(100),
                        baseline: BTreeMap::from([
                            (
                                "pg".into(),
                                RowVersion {
                                    generation: 1,
                                    version: 1,
                                },
                            ),
                            (
                                "mysql".into(),
                                RowVersion {
                                    generation: 1,
                                    version: 0,
                                },
                            ),
                        ]),
                        peer_image: Some(PeerImageEvidence {
                            mapping_fingerprint: fp_c,
                            image_digest: child_old_digest,
                            row: Some(child_old_row),
                            absent_proof: None,
                        }),
                        new_version: 2,
                    },
                    KeyVersionEvidence {
                        key: pk_i64(101),
                        baseline: BTreeMap::from([(
                            "pg".into(),
                            RowVersion {
                                generation: 1,
                                version: 0,
                            },
                        )]),
                        peer_image: None,
                        new_version: 2,
                    },
                ],
                changed_columns: vec![0, 2],
            }),
            created_at: Utc::now(),
        };
        let move_batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![ev_pk_move],
            vec![
                dummy_change("children", OpType::Delete, 100, vec![4]),
                dummy_change("children", OpType::Insert, 101, vec![4]),
            ],
            policies.clone(),
        );
        let out_move = applier
            .apply_bidirectional_batch_detailed(
                &bidi_ctx,
                &move_batch,
                &BidirectionalApplyOptions::default(),
            )
            .await?;
        ensure!(out_move.ack_ready_receipt.unwrap().ack_ready_event_ids() == [4]);
        let child_rows: Vec<(i64, String)> = conn
            .query("SELECT id, label FROM children ORDER BY id")
            .await?;
        ensure!(child_rows == vec![(101, "c101-moved".into())]);

        // Now reverse-topological DELETE of parent (10) & child (101) in same batch.
        let parent_row = make_row_payload(
            fp_p,
            vec![
                (RowTypeTag::I64, RowColumnValue::Inline(b"10".to_vec())),
                (
                    RowTypeTag::Text,
                    RowColumnValue::Inline(b"CODE-10".to_vec()),
                ),
            ],
        );
        let p_digest = parent_row.digest(RowPayloadLimits::UNBOUNDED)?;
        let c_digest = child_new_row.digest(RowPayloadLimits::UNBOUNDED)?;
        let ev_del_parent = OutboxEvent {
            event_id: 5,
            source_generation: 1,
            origin_node_id: Some("pg".into()),
            table_name: "parents".into(),
            op_type: OpType::Delete,
            old_pk: Some(pk_i64(10)),
            new_pk: None,
            old_row_payload: Some(parent_row.clone()),
            new_row_payload: None,
            causality: Some(EventCausality {
                keys: vec![KeyVersionEvidence {
                    key: pk_i64(10),
                    baseline: BTreeMap::from([
                        (
                            "pg".into(),
                            RowVersion {
                                generation: 1,
                                version: 1,
                            },
                        ),
                        (
                            "mysql".into(),
                            RowVersion {
                                generation: 1,
                                version: 0,
                            },
                        ),
                    ]),
                    peer_image: Some(PeerImageEvidence {
                        mapping_fingerprint: fp_p,
                        image_digest: p_digest,
                        row: Some(parent_row),
                        absent_proof: None,
                    }),
                    new_version: 2,
                }],
                changed_columns: vec![0],
            }),
            created_at: Utc::now(),
        };
        let ev_del_child = OutboxEvent {
            event_id: 6,
            source_generation: 1,
            origin_node_id: Some("pg".into()),
            table_name: "children".into(),
            op_type: OpType::Delete,
            old_pk: Some(pk_i64(101)),
            new_pk: None,
            old_row_payload: Some(child_new_row.clone()),
            new_row_payload: None,
            causality: Some(EventCausality {
                keys: vec![KeyVersionEvidence {
                    key: pk_i64(101),
                    baseline: BTreeMap::from([
                        (
                            "pg".into(),
                            RowVersion {
                                generation: 1,
                                version: 2,
                            },
                        ),
                        (
                            "mysql".into(),
                            RowVersion {
                                generation: 1,
                                version: 0,
                            },
                        ),
                    ]),
                    peer_image: Some(PeerImageEvidence {
                        mapping_fingerprint: fp_c,
                        image_digest: c_digest,
                        row: Some(child_new_row),
                        absent_proof: None,
                    }),
                    new_version: 3,
                }],
                changed_columns: vec![0],
            }),
            created_at: Utc::now(),
        };
        let del_batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![ev_del_parent, ev_del_child],
            vec![
                dummy_change("parents", OpType::Delete, 10, vec![5]),
                dummy_change("children", OpType::Delete, 101, vec![6]),
            ],
            policies,
        );
        let out_del = applier
            .apply_bidirectional_batch_detailed(
                &bidi_ctx,
                &del_batch,
                &BidirectionalApplyOptions::default(),
            )
            .await?;
        ensure!(out_del.ack_ready_receipt.unwrap().ack_ready_event_ids() == [5, 6]);
        let rem_p: Option<u64> = conn.query_first("SELECT COUNT(*) FROM parents").await?;
        let rem_c: Option<u64> = conn.query_first("SELECT COUNT(*) FROM children").await?;
        ensure!(rem_p == Some(0) && rem_c == Some(0));

        drop(conn);
        connector.close().await?;
        Ok(())
    }
    .await;
    db.cleanup().await?;
    test_res
}

/// M2.5 carry-over item (a): Full business-column parameterized SQL generation covering all
/// supported types, NULL, raw binary (`0x00`, non-UTF-8), and verified external large columns.
#[tokio::test]
async fn full_business_columns_and_external_large_column_roundtrip() -> Result<()> {
    let mut db = IsolatedMySqlDb::create("cols").await?;
    db.node_config.timezone = Some("+08:00".into());
    let test_res = async {
        db.exec_ddl(
            "CREATE TABLE rich_rows (
                id BIGINT NOT NULL,
                u_max BIGINT UNSIGNED NOT NULL,
                active TINYINT(1) NOT NULL,
                amount DECIMAL(28, 6) NOT NULL,
                ratio DOUBLE NULL,
                note VARCHAR(255) NULL,
                raw_bin BLOB NULL,
                big_doc LONGBLOB NULL,
                d_val DATE NOT NULL,
                dt_val DATETIME NOT NULL,
                ts_val TIMESTAMP NOT NULL,
                PRIMARY KEY (id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;

        let connector = db.connector().await?;
        let mgr = MySql55TargetSchemaManager::new(connector.clone(), &db.db_name)?;
        mgr.ensure_system_tables().await?;

        let mapped_cols: Vec<String> = vec![
            "id", "u_max", "active", "amount", "ratio", "note", "raw_bin", "big_doc", "d_val",
            "dt_val", "ts_val",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let (mapping, mapped_cols) = GuardedTargetMapping::inspect_ordered(
            &connector.metadata(),
            "rich_rows",
            &db.db_name,
            "rich_rows",
            mapped_cols,
        )
        .await?;
        let fp = mapping.fingerprint();
        let spec = MySqlTargetTableSpec::new(mapping.clone(), mapped_cols.clone(), vec![])?;
        let applier = MySql55TargetApplier::new(
            connector.clone(),
            &db.db_name,
            "mysql",
            "holder-cols",
            vec![spec],
        )?;
        let (apply_ctx, bidi_ctx, _) =
            make_context("pipe-cols", "pg", "mysql", 2, 2, 1, &[0x99; 32]);
        mgr.ensure_pipeline_state_row(&apply_ctx.scope, "mysql", 0, "")
            .await?;
        applier
            .advance_lease_epoch(&apply_ctx.scope, "holder-cols")
            .await?;

        let raw_bin = vec![0x00, 0xff, 0x00, 0xfe, 0x80, b'X'];
        // 128 KiB binary payload staged via ExternalDigest.
        let mut big_doc = Vec::with_capacity(128 * 1024);
        for i in 0..(128 * 1024) {
            big_doc.push(((i * 31) % 256) as u8);
        }
        let big_sha: [u8; 32] = Sha256::digest(&big_doc).into();
        let note_text = "SQL'inject\"\\; DROP TABLE rich_rows; 🚀🔥";

        let payload = make_row_payload(
            fp,
            vec![
                (RowTypeTag::I64, RowColumnValue::Inline(b"77".to_vec())),
                (
                    RowTypeTag::U64,
                    RowColumnValue::Inline(u64::MAX.to_string().into_bytes()),
                ),
                (RowTypeTag::Bool, RowColumnValue::Inline(b"1".to_vec())),
                (
                    RowTypeTag::Decimal,
                    RowColumnValue::Inline(b"1234567890123456789012.123456".to_vec()),
                ),
                (RowTypeTag::F64, RowColumnValue::Null),
                (
                    RowTypeTag::Text,
                    RowColumnValue::Inline(note_text.as_bytes().to_vec()),
                ),
                (RowTypeTag::Bytes, RowColumnValue::Inline(raw_bin.clone())),
                (
                    RowTypeTag::Bytes,
                    RowColumnValue::ExternalDigest {
                        byte_len: big_doc.len() as u64,
                        sha256: big_sha,
                    },
                ),
                (
                    RowTypeTag::Date,
                    RowColumnValue::Inline(b"2026-12-07".to_vec()),
                ),
                (
                    RowTypeTag::DateTime,
                    RowColumnValue::Inline(b"2026-12-07 18:30:45".to_vec()),
                ),
                (
                    RowTypeTag::Timestamp,
                    RowColumnValue::Inline(b"1796668245".to_vec()),
                ),
            ],
        );

        let ev = OutboxEvent {
            event_id: 500,
            source_generation: 2,
            origin_node_id: Some("pg".into()),
            table_name: "rich_rows".into(),
            op_type: OpType::Insert,
            old_pk: None,
            new_pk: Some(pk_i64(77)),
            old_row_payload: None,
            new_row_payload: Some(payload.clone()),
            causality: Some(EventCausality {
                keys: vec![KeyVersionEvidence {
                    key: pk_i64(77),
                    baseline: BTreeMap::from([(
                        "pg".into(),
                        RowVersion {
                            generation: 2,
                            version: 0,
                        },
                    )]),
                    peer_image: None,
                    new_version: 1,
                }],
                changed_columns: (0..11).collect(),
            }),
            created_at: Utc::now(),
        };
        let policies = BTreeMap::from([("rich_rows".into(), default_policy("mysql"))]);
        let batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![ev],
            vec![dummy_change("rich_rows", OpType::Insert, 77, vec![500])],
            policies,
        );

        // Fail-closed 1: missing external column bytes -> rejected, zero rows written.
        ensure!(matches!(
            applier
                .apply_bidirectional_batch_detailed(
                    &bidi_ctx,
                    &batch,
                    &BidirectionalApplyOptions::default(),
                )
                .await,
            Err(SyncError::PayloadVerificationFailed(_))
        ));

        // Fail-closed 2: tampered external bytes -> rejected.
        let mut bad_doc = big_doc.clone();
        bad_doc[42] ^= 0xff;
        let mut bad_ext = ResolvedExternalColumns::new();
        bad_ext.insert(7, bad_doc);
        let bad_opts = BidirectionalApplyOptions {
            external_columns: BTreeMap::from([(500, bad_ext)]),
            ..Default::default()
        };
        ensure!(matches!(
            applier
                .apply_bidirectional_batch_detailed(&bidi_ctx, &batch, &bad_opts)
                .await,
            Err(SyncError::PayloadVerificationFailed(_))
        ));

        // Fail-closed 3: packet budget exceeded -> PayloadLimitExceeded.
        let mut good_ext = ResolvedExternalColumns::new();
        good_ext.insert(7, big_doc.clone());
        let tight_opts = BidirectionalApplyOptions {
            external_columns: BTreeMap::from([(500, good_ext.clone())]),
            max_allowed_packet_override: Some(32 * 1024),
            ..Default::default()
        };
        ensure!(matches!(
            applier
                .apply_bidirectional_batch_detailed(&bidi_ctx, &batch, &tight_opts)
                .await,
            Err(SyncError::PayloadLimitExceeded(_))
        ));

        // Happy path: verified external large column + all business column types written atomically!
        let ok_opts = BidirectionalApplyOptions {
            external_columns: BTreeMap::from([(500, good_ext.clone())]),
            ..Default::default()
        };
        for table in [
            "rich_rows",
            "sync_target_row_versions",
            "sync_conflict_handoff",
        ] {
            if table != "rich_rows" {
                db.exec_ddl(&format!(
                    "ALTER TABLE {table} CONVERT TO CHARACTER SET latin1"
                ))
                .await?;
            }
            db.exec_ddl(&format!("ALTER TABLE {table} ENGINE=MyISAM"))
                .await?;
            ensure!(
                matches!(
                    applier
                        .apply_bidirectional_batch_detailed(&bidi_ctx, &batch, &ok_opts)
                        .await,
                    Err(SyncError::SchemaMismatch(_))
                ),
                "engine drift must fail closed for {table}"
            );
            let mut conn = connector.get_conn().await?;
            let business: Option<u64> = conn.query_first("SELECT COUNT(*) FROM rich_rows").await?;
            let applied: Option<u64> = conn
                .query_first("SELECT COUNT(*) FROM sync_applied_events")
                .await?;
            ensure!(business == Some(0) && applied == Some(0));
            drop(conn);
            if table == "rich_rows" {
                db.exec_ddl("ALTER TABLE rich_rows ENGINE=InnoDB").await?;
            } else {
                db.exec_ddl(&format!("DROP TABLE {table}")).await?;
                mgr.ensure_system_tables().await?;
            }
        }
        let out = applier
            .apply_bidirectional_batch_detailed(&bidi_ctx, &batch, &ok_opts)
            .await?;
        ensure!(out.ack_ready_receipt.unwrap().ack_ready_event_ids() == [500]);

        // Read back from real MySQL 5.5 and verify every single column losslessly!
        let mut conn = connector.get_conn().await?;
        let row: mysql_async::Row = conn
            .query_first(
                "SELECT id, u_max, active, CAST(amount AS CHAR), ratio, note, raw_bin, big_doc, \
                        CAST(d_val AS CHAR), CAST(dt_val AS CHAR), UNIX_TIMESTAMP(ts_val) \
                 FROM rich_rows WHERE id = 77",
            )
            .await?
            .context("row 77 must exist")?;
        type RichRowTuple = (
            i64,
            u64,
            i8,
            String,
            Option<f64>,
            Option<String>,
            Option<Vec<u8>>,
            Option<Vec<u8>>,
            String,
            String,
            i64,
        );
        let (
            id,
            u_max,
            active,
            amount_str,
            ratio,
            note,
            got_raw,
            got_big,
            d_str,
            dt_str,
            ts_epoch,
        ): RichRowTuple = mysql_async::from_row(row);
        ensure!(id == 77);
        ensure!(u_max == u64::MAX);
        ensure!(active == 1);
        ensure!(amount_str == "1234567890123456789012.123456");
        ensure!(ratio.is_none());
        ensure!(note.as_deref() == Some(note_text));
        ensure!(got_raw.as_deref() == Some(raw_bin.as_slice()));
        ensure!(got_big.as_deref() == Some(big_doc.as_slice()));
        ensure!(d_str == "2026-12-07");
        ensure!(dt_str == "2026-12-07 18:30:45");
        ensure!(ts_epoch == 1796668245);

        // Also verify one-way `TargetApplier::apply_batch` full SyncValue column binding.
        let mut one_way_vals = IndexMap::new();
        one_way_vals.insert("u_max".into(), SyncValue::U64(42));
        one_way_vals.insert("active".into(), SyncValue::Bool(false));
        one_way_vals.insert(
            "amount".into(),
            SyncValue::Decimal(Decimal::from_str_exact("-99.500000")?),
        );
        one_way_vals.insert("ratio".into(), SyncValue::F64(3.25));
        one_way_vals.insert("note".into(), SyncValue::Null);
        one_way_vals.insert("raw_bin".into(), SyncValue::Bytes(vec![0, 1, 2]));
        one_way_vals.insert("big_doc".into(), SyncValue::Null);
        one_way_vals.insert(
            "d_val".into(),
            SyncValue::NaiveDate(NaiveDate::from_ymd_opt(2025, 1, 2).unwrap()),
        );
        one_way_vals.insert(
            "dt_val".into(),
            SyncValue::NaiveDateTime(
                NaiveDateTime::parse_from_str("2025-01-02 03:04:05", "%Y-%m-%d %H:%M:%S").unwrap(),
            ),
        );
        one_way_vals.insert(
            "ts_val".into(),
            SyncValue::DateTime(DateTime::from_timestamp(1735787045, 0).unwrap()),
        );
        let ow_ev = OutboxEvent {
            event_id: 501,
            source_generation: 2,
            origin_node_id: None,
            table_name: "rich_rows".into(),
            op_type: OpType::Insert,
            old_pk: None,
            new_pk: Some(pk_i64(78)),
            old_row_payload: None,
            new_row_payload: None,
            causality: None,
            created_at: Utc::now(),
        };
        let ow_batch = ApplyBatch::new(
            apply_ctx.scope.clone(),
            vec![ow_ev],
            vec![EventChangeMapping {
                source_key: AffectedKey {
                    table_name: "rich_rows".into(),
                    pk: pk_i64(78),
                },
                change: ChangeRow {
                    table_name: "rich_rows".into(),
                    op_type: OpType::Insert,
                    pk_values: vec![SyncValue::I64(78)],
                    values: one_way_vals,
                },
                source_event_ids: vec![501],
            }],
        )?;
        let committed_ow = applier.apply_batch(&apply_ctx, &ow_batch).await?;
        ensure!(committed_ow.event_ids() == [501]);

        // Also directly test GuardedWrite via `build_non_key_columns_from_row_payload` helper.
        let bindings = build_non_key_columns_from_row_payload(
            mapping.target(),
            &mapped_cols,
            &payload,
            &good_ext,
            Some(1_048_576),
        )?;
        ensure!(bindings.len() == 10);

        drop(conn);
        connector.close().await?;
        Ok(())
    }
    .await;
    db.cleanup().await?;
    test_res
}

async fn persist_pg_audit(
    tx: &tokio_postgres::Transaction<'_>,
    schema: &str,
    handoff: &ConflictHandoffRecord,
) -> Result<()> {
    tx.execute(
        &format!(
            "INSERT INTO \"{schema}\".sync_conflict_audit \
             (pipeline_id, resolution_id, table_name, redacted_pk_id, source_node_id, \
              source_generation, source_event_id, source_version, peer_node_id, peer_generation, \
              peer_version, detect_type, resolve_type, conflict_type, resolution_outcome, \
              winner_node_id, audit_state, repaired_node) \
             VALUES ($1,$2,$3,$4,$5,$6::text::numeric,$7::text::numeric,$8::text::numeric, \
                     'mysql',$9::text::numeric,$10::text::numeric,$11,$12,$13,$14,$15,'converged',$5) \
             ON CONFLICT (pipeline_id, resolution_id) DO UPDATE SET audit_state = EXCLUDED.audit_state"
        ),
        &[
            &handoff.pipeline_id, &handoff.resolution_id.as_slice(), &handoff.table_name,
            &handoff.redacted_key_id.as_slice(), &handoff.source_node_id,
            &handoff.source_generation.to_string(), &handoff.event_id.to_string(),
            &handoff.peer_version.to_string(), &handoff.local_generation.to_string(),
            &handoff.local_version.to_string(), &handoff.detect_type, &handoff.resolve_type,
            &handoff.conflict_type, &handoff.resolution_outcome, &handoff.winner_node_id,
        ],
    ).await?;
    Ok(())
}

/// M2.5 carry-over item (b) M4 + Cross-track Contract 1:
/// MySQL commits conflict resolution with `ack_ready = 0`, process crashes (all in-memory state
/// dropped), restarts from durable tables only, finishes peer repair + real PostgreSQL 18.7
/// `sync_conflict_audit` write, then marks `ack_ready = 1` under the locked InnoDB fence and
/// passes the exact B-track `PgAcker` `ack_ready = 1` query.
#[tokio::test]
async fn conflict_resolution_crash_recovery_m4_and_pg_unified_audit() -> Result<()> {
    let mut db = IsolatedMySqlDb::create("m4").await?;
    let local = PocDbConfig::from_env();
    let pg_schema = format!("{}_pg", db.db_name);

    // Connect to real PostgreSQL 18.7 to persist unified `sync_conflict_audit`.
    let pg_dsn = format!(
        "host={} port={} dbname={} user={} password={}",
        local.pg_host, local.pg_port, local.pg_database, local.pg_user, local.pg_password
    );
    let (mut pg_client, pg_conn) = tokio_postgres::connect(&pg_dsn, tokio_postgres::NoTls)
        .await
        .context("connect to PostgreSQL 18.7 for unified conflict audit")?;
    let pg_task = tokio::spawn(async move {
        let _ = pg_conn.await;
    });
    pg_client
        .batch_execute(&format!(
            "CREATE SCHEMA \"{pg_schema}\";
             CREATE TABLE \"{pg_schema}\".accounts (id BIGINT PRIMARY KEY, col_a TEXT, col_b TEXT);
             INSERT INTO \"{pg_schema}\".accounts VALUES (1, 'pg_a', 'orig_b');
             CREATE TABLE \"{pg_schema}\".sync_pg_row_state (
                 pipeline_id TEXT NOT NULL, table_name TEXT NOT NULL, key_payload BYTEA NOT NULL,
                 source_generation NUMERIC(20,0) NOT NULL, current_digest BYTEA,
                 PRIMARY KEY (pipeline_id, table_name, key_payload)
             );
             CREATE TABLE \"{pg_schema}\".sync_conflict_audit (
                 pipeline_id TEXT NOT NULL, resolution_id BYTEA NOT NULL,
                 table_name TEXT NOT NULL, redacted_pk_id BYTEA NOT NULL,
                 source_node_id TEXT NOT NULL, source_generation NUMERIC(20,0) NOT NULL,
                 source_event_id NUMERIC(20,0) NOT NULL, source_version NUMERIC(20,0) NOT NULL,
                 peer_node_id TEXT NOT NULL, peer_generation NUMERIC(20,0) NOT NULL,
                 peer_version NUMERIC(20,0) NOT NULL, detect_type TEXT NOT NULL,
                 resolve_type TEXT NOT NULL, conflict_type TEXT NOT NULL,
                 resolution_outcome TEXT NOT NULL, winner_node_id TEXT,
                 audit_state TEXT NOT NULL, repaired_node TEXT, operator_id TEXT,
                 PRIMARY KEY (pipeline_id, resolution_id)
             );"
        ))
        .await?;

    let test_res = async {
        db.exec_ddl(
            "CREATE TABLE accounts (
                id BIGINT NOT NULL,
                col_a VARCHAR(64) NOT NULL,
                col_b VARCHAR(64) NOT NULL,
                PRIMARY KEY (id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;
        let admin = db.connector().await?;
        let mgr = MySql55TargetSchemaManager::new(admin.clone(), &db.db_name)?;
        mgr.ensure_system_tables().await?;

        let (mapping, mut columns) = GuardedTargetMapping::inspect_ordered(
            &admin.metadata(), "accounts", &db.db_name, "accounts",
            vec!["id".into(), "col_a".into(), "col_b".into()],
        ).await?;
        columns.swap(1, 2);
        ensure!(MySqlTargetTableSpec::new(mapping, columns, vec![]).is_err());

        let (connector, spec, fp) = db.capture("accounts", &["id", "col_a", "col_b"], "pipe-m4", 4).await?;
        let applier_before_crash = MySql55TargetApplier::new(
            connector.clone(),
            &db.db_name,
            "mysql",
            "holder-m4",
            vec![spec.clone()],
        )?;

        let secret = [0x88_u8; 32];
        let (apply_ctx, bidi_ctx, audit_key) =
            make_context("pipe-m4", "pg", "mysql", 3, 4, 1, &secret);
        mgr.ensure_pipeline_state_row(&apply_ctx.scope, "mysql", 0, "")
            .await?;
        applier_before_crash
            .advance_lease_epoch(&apply_ctx.scope, "holder-m4")
            .await?;

        // Apply a real PG predecessor before the local capture advances to version 2.
        let orig_row = make_row_payload(
            fp,
            vec![
                (RowTypeTag::I64, RowColumnValue::Inline(b"1".to_vec())),
                (RowTypeTag::Text, RowColumnValue::Inline(b"orig_a".to_vec())),
                (RowTypeTag::Text, RowColumnValue::Inline(b"orig_b".to_vec())),
            ],
        );
        let anchor = OutboxEvent {
            event_id: 699, source_generation: 3, origin_node_id: Some("pg".into()),
            table_name: "accounts".into(), op_type: OpType::Insert,
            old_pk: None, new_pk: Some(pk_i64(1)), old_row_payload: None,
            new_row_payload: Some(orig_row.clone()),
            causality: Some(EventCausality {
                keys: vec![KeyVersionEvidence {
                    key: pk_i64(1),
                    baseline: BTreeMap::from([("pg".into(), RowVersion { generation: 3, version: 0 })]),
                    peer_image: None, new_version: 1,
                }],
                changed_columns: vec![0, 1, 2],
            }),
            created_at: Utc::now(),
        };
        let anchor = make_bidi_batch(
            &apply_ctx.scope, vec![anchor], vec![dummy_change("accounts", OpType::Insert, 1, vec![699])],
            BTreeMap::from([("accounts".into(), default_policy("mysql"))]),
        );
        let anchored = applier_before_crash.apply_bidirectional_batch_detailed(
            &bidi_ctx, &anchor, &Default::default(),
        ).await?;
        ensure!(anchored.ack_ready_receipt.unwrap().ack_ready_event_ids() == [699]);
        db.exec_ddl("UPDATE accounts SET col_a = col_a WHERE id = 1").await?;
        db.exec_ddl("UPDATE accounts SET col_b = 'mysql_b' WHERE id = 1").await?;
        let mysql_cur_row = make_row_payload(
            fp,
            vec![
                (RowTypeTag::I64, RowColumnValue::Inline(b"1".to_vec())),
                (RowTypeTag::Text, RowColumnValue::Inline(b"orig_a".to_vec())),
                (RowTypeTag::Text, RowColumnValue::Inline(b"mysql_b".to_vec())),
            ],
        );
        let pk1_bytes = pk_i64(1).encode()?;

        // Incoming PG event modified col_a -> 'pg_a' from baseline (pg=1, mysql=1) -> independent column merge!
        let pg_new_row = make_row_payload(
            fp,
            vec![
                (RowTypeTag::I64, RowColumnValue::Inline(b"1".to_vec())),
                (RowTypeTag::Text, RowColumnValue::Inline(b"pg_a".to_vec())),
                (RowTypeTag::Text, RowColumnValue::Inline(b"orig_b".to_vec())),
            ],
        );
        let orig_digest = orig_row.digest(RowPayloadLimits::UNBOUNDED)?;
        let ev_conflict = OutboxEvent {
            event_id: 700,
            source_generation: 3,
            origin_node_id: Some("pg".into()),
            table_name: "accounts".into(),
            op_type: OpType::Update,
            old_pk: Some(pk_i64(1)),
            new_pk: Some(pk_i64(1)),
            old_row_payload: Some(orig_row.clone()),
            new_row_payload: Some(pg_new_row),
            causality: Some(EventCausality {
                keys: vec![KeyVersionEvidence {
                    key: pk_i64(1),
                    baseline: BTreeMap::from([
                        ("pg".into(), RowVersion { generation: 3, version: 1 }),
                        ("mysql".into(), RowVersion { generation: 4, version: 1 }),
                    ]),
                    peer_image: Some(PeerImageEvidence {
                        mapping_fingerprint: fp,
                        image_digest: orig_digest,
                        row: Some(orig_row),
                        absent_proof: None,
                    }),
                    new_version: 2,
                }],
                changed_columns: vec![1],
            }),
            created_at: DateTime::from_timestamp_millis(1_700_000_005_000).unwrap(),
        };

        let policies = BTreeMap::from([("accounts".into(), default_policy("mysql"))]);
        let batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![ev_conflict],
            vec![dummy_change("accounts", OpType::Update, 1, vec![700])],
            policies,
        );

        let out = applier_before_crash
            .apply_bidirectional_batch_detailed(
                &bidi_ctx,
                &batch,
                &BidirectionalApplyOptions {
                    clock_evidence: Some(ClockEvidence {
                        observed_skew_ms: 5,
                        common_fractional_digits: 0,
                    }),
                    ..Default::default()
                },
            )
            .await?;

        // MySQL applied the merged row (pg_a + mysql_b), persisted handoff, and kept ack_ready = 0!
        ensure!(out.ack_ready_receipt.is_none(), "conflict event must NOT be ACK-ready yet");
        ensure!(out.pending_handoffs.len() == 1);
        ensure!(out.pending_handoffs[0].peer_repair_required);
        ensure!(applier_before_crash.event_watermark("pipe-m4").await?.unwrap().event_id_high_watermark == 699);
        ensure!(out.pending_handoffs[0].mysql_applied);

        // Verify MySQL row already has merged columns (col_a='pg_a', col_b='mysql_b').
        let mut check_conn = admin.get_conn().await?;
        let merged: Option<(String, String)> = check_conn
            .query_first("SELECT col_a, col_b FROM accounts WHERE id = 1")
            .await?;
        ensure!(merged == Some(("pg_a".into(), "mysql_b".into())));

        // SIMULATE CRASH AFTER MYSQL COMMIT: drop entire applier instance (zero in-memory state)!
        drop(applier_before_crash);

        // Immediately verify B-track PgAcker query sees ZERO ack_ready rows!
        let ready_before = b_track_query_ack_ready(&mut check_conn, &apply_ctx.scope, &[700]).await?;
        ensure!(
            ready_before.is_empty(),
            "B-track PgAcker must see 0 ack_ready rows while repair/audit is pending"
        );

        // Restart with a brand-new applier instance reading ONLY durable tables.
        let applier_restarted = MySql55TargetApplier::new(
            connector.clone(),
            &db.db_name,
            "mysql",
            "holder-m4",
            vec![spec.clone()],
        )?;

        // Redelivery after crash: deduplicates, skips business DML, still returns ack_ready_receipt = None!
        check_conn
            .query_drop("UPDATE accounts SET col_a = 'post_crash_check' WHERE id = 1")
            .await?;
        let redelivered = applier_restarted
            .apply_bidirectional_batch_detailed(
                &bidi_ctx,
                &batch,
                &BidirectionalApplyOptions::default(),
            )
            .await?;
        ensure!(redelivered.deduplicated_event_ids == vec![700]);
        ensure!(redelivered.stats.upserted_rows == 0);
        ensure!(redelivered.ack_ready_receipt.is_none());
        let after_redeliv: Option<String> = check_conn
            .query_first("SELECT col_a FROM accounts WHERE id = 1")
            .await?;
        ensure!(after_redeliv.as_deref() == Some("post_crash_check"));

        // Reconstruct pending handoff solely from durable tables.
        let pending = applier_restarted
            .load_pending_conflict_handoffs(&apply_ctx)
            .await?;
        ensure!(pending.len() == 1);
        let handoff = &pending[0];
        let expected_res_id = compute_resolution_id(
            &audit_key,
            "accounts",
            &pk1_bytes,
            1,
            "pg",
            RowVersion { generation: 3, version: 2 },
            "mysql",
            RowVersion { generation: 4, version: 2 },
        );
        ensure!(handoff.resolution_id == expected_res_id);
        ensure!(handoff.repair_payload.is_some());

        let expectation = PgRepairRowExpectation {
            pg_business_schema: pg_schema.clone(),
            key: pk_i64(1),
        };
        for (repair, commit) in [(true, false), (false, true), (true, true)] {
            let pg_tx = pg_client.transaction().await?;
            if repair {
            pg_tx.execute(
                &format!("UPDATE \"{pg_schema}\".accounts SET col_b = 'mysql_b' WHERE id = 1"),
                &[],
            ).await?;
            }
            persist_pg_audit(&pg_tx, &pg_schema, handoff).await?;
            if commit {
                pg_tx.commit().await?;
            } else {
                pg_tx.rollback().await?;
            }
            if !repair || !commit {
                ensure!(matches!(
                    PgCommittedConflictProof::inspect_committed_pg(
                        &mut pg_client, &pg_schema, handoff, &spec, &audit_key, Some(&expectation),
                    ).await,
                    Err(SyncError::ConflictPending(_))
                ));
                ensure!(b_track_query_ack_ready(&mut check_conn, &apply_ctx.scope, &[700]).await?.is_empty());
            }
        }
        let expected_pg = PgEndpointIdentity::inspect_live(
            &pg_client,
            std::time::Duration::from_secs(5),
            &pg_schema,
            "pg",
        )
        .await?;
        let bound_applier = applier_restarted.clone().with_pg_conflict_source(
            expected_pg, BTreeMap::from([("accounts".into(), pg_schema.clone())]),
        )?;
        let proof = PgCommittedConflictProof::inspect_committed_pg(
            &mut pg_client, &pg_schema, handoff, &spec, &audit_key, Some(&expectation),
        ).await?;
        ensure!(matches!(
            applier_restarted.complete_handoff_and_mark_ack_ready(&apply_ctx, 4, std::slice::from_ref(&proof)).await,
            Err(SyncError::LeaseLost(_))
        ));
        ensure!(matches!(
            bound_applier.complete_handoff_and_mark_ack_ready(&apply_ctx, 5, std::slice::from_ref(&proof)).await,
            Err(SyncError::ConflictPending(_))
        ));
        ensure!(b_track_query_ack_ready(&mut check_conn, &apply_ctx.scope, &[700]).await?.is_empty());
        let final_receipt = bound_applier
            .complete_handoff_and_mark_ack_ready(&apply_ctx, 4, &[proof])
            .await?;
        ensure!(final_receipt.ack_ready_event_ids() == [700]);
        ensure!(applier_restarted.event_watermark("pipe-m4").await?.unwrap().event_id_high_watermark == 700);
        ensure!(final_receipt.committed_events().is_guarded());

        // B-track PgAcker query now observes exact [700] with ack_ready = 1!
        let ready_final = b_track_query_ack_ready(&mut check_conn, &apply_ctx.scope, &[700]).await?;
        ensure!(ready_final == vec![700]);

        // Pending handoffs list is now empty.
        ensure!(
            applier_restarted
                .load_pending_conflict_handoffs(&apply_ctx)
                .await?
                .is_empty()
        );

        // Verify persisted target row version reflects incorporated peer version 2.
        let rv = read_target_row_version(&connector, &db.db_name, "pipe-m4", "accounts", &pk_i64(1))
            .await?
            .unwrap();
        ensure!(rv.peer_version == 2 && rv.local_version == 2);

        // Also test Manual conflict policy: keeps ack_ready = 0 and rejects completion.
        let manual_policy = ConflictPolicy {
            detect_type: ConflictDetectType::UsePkData,
            resolve_type: ConflictResolveType::Manual,
            node_priority: NodePriority {
                preferred_node: "mysql".into(),
            },
            max_clock_skew_ms: None,
        };
        let ev_manual = OutboxEvent {
            event_id: 701,
            source_generation: 3,
            origin_node_id: Some("pg".into()),
            table_name: "accounts".into(),
            op_type: OpType::Delete,
            old_pk: Some(pk_i64(1)),
            new_pk: None,
            old_row_payload: Some(mysql_cur_row.clone()),
            new_row_payload: None,
            causality: Some(EventCausality {
                keys: vec![KeyVersionEvidence {
                    key: pk_i64(1),
                    baseline: BTreeMap::from([
                        ("pg".into(), RowVersion { generation: 3, version: 2 }),
                        ("mysql".into(), RowVersion { generation: 4, version: 1 }),
                    ]),
                    peer_image: Some(PeerImageEvidence {
                        mapping_fingerprint: fp,
                        image_digest: mysql_cur_row.digest(RowPayloadLimits::UNBOUNDED)?,
                        row: Some(mysql_cur_row.clone()),
                        absent_proof: None,
                    }),
                    new_version: 3,
                }],
                changed_columns: vec![0],
            }),
            created_at: Utc::now(),
        };
        let manual_batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![ev_manual],
            vec![dummy_change("accounts", OpType::Delete, 1, vec![701])],
            BTreeMap::from([("accounts".into(), manual_policy)]),
        );
        let manual_out = applier_restarted
            .apply_bidirectional_batch_detailed(
                &bidi_ctx,
                &manual_batch,
                &BidirectionalApplyOptions::default(),
            )
            .await?;
        ensure!(manual_out.ack_ready_receipt.is_none());
        ensure!(manual_out.pending_handoffs.len() == 1);
        ensure!(manual_out.pending_handoffs[0].handoff_state == "PENDING_MANUAL");
        let handoff_cnt: Option<u64> = check_conn
            .query_first(format!(
                "SELECT COUNT(*) FROM `{CONFLICT_HANDOFF_TABLE}` WHERE event_id = 701 AND handoff_state = 'PENDING_MANUAL'"
            ))
            .await?;
        ensure!(handoff_cnt == Some(1));

        // Also test DeleteModify conflict with PG-preferred NodePriority (source DELETE wins on MySQL)
        // and NewerWins tie-breaking (equal timestamps break tie via preferred_node).
        let pg_wins_policy = ConflictPolicy {
            detect_type: ConflictDetectType::UseChangedData,
            resolve_type: ConflictResolveType::NodePriority,
            node_priority: NodePriority {
                preferred_node: "pg".into(),
            },
            max_clock_skew_ms: None,
        };
        let ev_del_pg_wins = OutboxEvent {
            event_id: 702,
            source_generation: 3,
            origin_node_id: Some("pg".into()),
            table_name: "accounts".into(),
            op_type: OpType::Delete,
            old_pk: Some(pk_i64(1)),
            new_pk: None,
            old_row_payload: Some(mysql_cur_row.clone()),
            new_row_payload: None,
            causality: Some(EventCausality {
                keys: vec![KeyVersionEvidence {
                    key: pk_i64(1),
                    baseline: BTreeMap::from([
                        ("pg".into(), RowVersion { generation: 3, version: 2 }),
                        ("mysql".into(), RowVersion { generation: 4, version: 1 }),
                    ]),
                    peer_image: Some(PeerImageEvidence {
                        mapping_fingerprint: fp,
                        image_digest: mysql_cur_row.digest(RowPayloadLimits::UNBOUNDED)?,
                        row: Some(mysql_cur_row),
                        absent_proof: None,
                    }),
                    new_version: 3,
                }],
                changed_columns: vec![0],
            }),
            created_at: Utc::now(),
        };
        let del_wins_batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![ev_del_pg_wins],
            vec![dummy_change("accounts", OpType::Delete, 1, vec![702])],
            BTreeMap::from([("accounts".into(), pg_wins_policy)]),
        );
        let del_wins_out = applier_restarted
            .apply_bidirectional_batch_detailed(
                &bidi_ctx,
                &del_wins_batch,
                &BidirectionalApplyOptions::default(),
            )
            .await?;
        ensure!(del_wins_out.ack_ready_receipt.is_none());
        ensure!(del_wins_out.pending_handoffs.len() == 1);
        ensure!(del_wins_out.pending_handoffs[0].conflict_type == "delete_modify");
        ensure!(del_wins_out.pending_handoffs[0].winner_node_id.as_deref() == Some("pg"));
        ensure!(!del_wins_out.pending_handoffs[0].peer_repair_required);
        ensure!(del_wins_out.pending_handoffs[0].handoff_state == "AWAITING_AUDIT");
        let rem_acc: Option<u64> = check_conn
            .query_first("SELECT COUNT(*) FROM accounts WHERE id = 1")
            .await?;
        ensure!(
            rem_acc == Some(0),
            "when PG DELETE wins DeleteModify, MySQL row must be deleted and tombstoned"
        );
        let tomb = read_target_row_version(&connector, &db.db_name, "pipe-m4", "accounts", &pk_i64(1))
            .await?
            .unwrap();
        ensure!(tomb.is_tombstone);

        check_conn.query_drop("INSERT INTO accounts VALUES (10, 'mysql_a', 'mysql_b')").await?;
        pg_client.batch_execute(&format!(
            "INSERT INTO \"{pg_schema}\".accounts VALUES (11, 'pg_a', 'orig_b')"
        )).await?;
        let image = |id: i64, a: &str, b: &str| make_row_payload(fp, vec![
            (RowTypeTag::I64, RowColumnValue::Inline(id.to_string().into_bytes())),
            (RowTypeTag::Text, RowColumnValue::Inline(a.as_bytes().to_vec())),
            (RowTypeTag::Text, RowColumnValue::Inline(b.as_bytes().to_vec())),
        ]);
        let pk_move = OutboxEvent {
            event_id: 703, source_generation: 3, origin_node_id: Some("pg".into()),
            table_name: "accounts".into(), op_type: OpType::Update,
            old_pk: Some(pk_i64(10)), new_pk: Some(pk_i64(11)),
            old_row_payload: Some(image(10, "orig_a", "orig_b")),
            new_row_payload: Some(image(11, "pg_a", "orig_b")),
            causality: Some(EventCausality {
                keys: [10, 11].into_iter().map(|id| KeyVersionEvidence {
                    key: pk_i64(id),
                    baseline: BTreeMap::from([("pg".into(), RowVersion { generation: 3, version: 0 })]),
                    peer_image: None, new_version: 703,
                }).collect(),
                changed_columns: vec![0, 1],
            }),
            created_at: Utc::now(),
        };
        let moved = make_bidi_batch(
            &apply_ctx.scope, vec![pk_move], vec![
                dummy_change("accounts", OpType::Delete, 10, vec![703]),
                dummy_change("accounts", OpType::Insert, 11, vec![703]),
            ], BTreeMap::from([("accounts".into(), default_policy("mysql"))]),
        );
        let result = applier_restarted.apply_bidirectional_batch_detailed(&bidi_ctx, &moved, &Default::default()).await?;
        ensure!(result.ack_ready_receipt.is_none());
        let [handoff] = result.pending_handoffs.as_slice() else {
            anyhow::bail!("expected one PK move handoff");
        };
        ensure!(handoff.conflict_type == "primary_key_change" && handoff.peer_repair_required);
        let expectation = PgRepairRowExpectation { pg_business_schema: pg_schema.clone(), key: pk_i64(11) };
        for both_keys in [false, true] {
            let pg_tx = pg_client.transaction().await?;
            pg_tx.batch_execute(&format!(
                "INSERT INTO \"{pg_schema}\".accounts VALUES (10, 'mysql_a', 'mysql_b') \
                 ON CONFLICT (id) DO UPDATE SET col_b = EXCLUDED.col_b"
            )).await?;
            if both_keys {
                pg_tx.batch_execute(&format!("DELETE FROM \"{pg_schema}\".accounts WHERE id = 11")).await?;
                pg_tx.execute(
                    &format!("INSERT INTO \"{pg_schema}\".sync_pg_row_state \
                         (pipeline_id, table_name, key_payload, source_generation) VALUES ('pipe-m4', 'accounts', $1, 3)"),
                    &[&pk_i64(11).encode()?],
                ).await?;
            }
            persist_pg_audit(&pg_tx, &pg_schema, handoff).await?;
            pg_tx.commit().await?;
            let proof = PgCommittedConflictProof::inspect_committed_pg(
                &mut pg_client, &pg_schema, handoff, &spec, &audit_key, Some(&expectation),
            ).await;
            if both_keys {
                let receipt = bound_applier.complete_handoff_and_mark_ack_ready(&apply_ctx, 4, &[proof?]).await?;
                ensure!(receipt.ack_ready_event_ids() == [703]);
                ensure!(applier_restarted.event_watermark("pipe-m4").await?.unwrap().event_id_high_watermark == 700);
            } else {
                ensure!(matches!(proof, Err(SyncError::ConflictPending(_))));
                ensure!(b_track_query_ack_ready(&mut check_conn, &apply_ctx.scope, &[703]).await?.is_empty());
            }
        }

        drop(check_conn);
        connector.close().await?;
        Ok(())
    }
    .await;

    let _ = pg_client
        .batch_execute(&format!("DROP SCHEMA IF EXISTS \"{pg_schema}\" CASCADE"))
        .await;
    drop(pg_client);
    let _ = pg_task.await;
    db.cleanup().await?;
    test_res
}

#[tokio::test]
async fn timestamp_keys_and_values_roundtrip_in_non_utc_session() -> Result<()> {
    let mut db = IsolatedMySqlDb::create("timestamp").await?;
    db.node_config.timezone = Some("+08:00".into());
    let result = async {
        db.exec_ddl(
            "CREATE TABLE timed (id TIMESTAMP NOT NULL DEFAULT 0 PRIMARY KEY, \
             observed TIMESTAMP NULL DEFAULT NULL) ENGINE=InnoDB",
        )
        .await?;
        let connector = db.connector().await?;
        let mgr = MySql55TargetSchemaManager::new(connector.clone(), &db.db_name)?;
        mgr.ensure_system_tables().await?;
        let (mapping, columns) = GuardedTargetMapping::inspect_ordered(
            &connector.metadata(),
            "timed",
            &db.db_name,
            "timed",
            vec!["id".into(), "observed".into()],
        )
        .await?;
        let spec = MySqlTargetTableSpec::new(mapping, columns, vec![])?;
        let applier = MySql55TargetApplier::new(
            connector.clone(),
            &db.db_name,
            "mysql",
            "holder-timed",
            vec![spec],
        )?;
        let scope = EventScope {
            pipeline_id: "pipe-timed".into(),
            source_node_id: "pg".into(),
            source_generation: 1,
        };
        mgr.ensure_pipeline_state_row(&scope, "mysql", 0, "")
            .await?;
        let lease_epoch = applier.advance_lease_epoch(&scope, "holder-timed").await?;
        let context = ApplyContext { scope, lease_epoch };
        let mut conn = connector.get_conn().await?;
        for (index, epoch) in [0_u64, 1_700_000_000, 2_147_483_647]
            .into_iter()
            .enumerate()
        {
            let pk = PkPayload::new(vec![PkComponent::Timestamp(epoch)]);
            for (step, op) in [OpType::Insert, OpType::Delete].into_iter().enumerate() {
                let event_id = (index * 2 + step + 1) as u64;
                let event = OutboxEvent {
                    event_id,
                    source_generation: 1,
                    origin_node_id: None,
                    table_name: "timed".into(),
                    op_type: op,
                    old_pk: (op == OpType::Delete).then_some(pk.clone()),
                    new_pk: (op == OpType::Insert).then_some(pk.clone()),
                    old_row_payload: None,
                    new_row_payload: None,
                    causality: None,
                    created_at: Utc::now(),
                };
                let value = DateTime::from_timestamp(epoch as i64, 0).unwrap();
                let mut values = IndexMap::new();
                if op == OpType::Insert {
                    values.insert("observed".into(), SyncValue::DateTime(value));
                }
                let batch = ApplyBatch::new(
                    context.scope.clone(),
                    vec![event],
                    vec![EventChangeMapping {
                        source_key: AffectedKey {
                            table_name: "timed".into(),
                            pk: pk.clone(),
                        },
                        change: ChangeRow {
                            table_name: "timed".into(),
                            op_type: op,
                            pk_values: vec![SyncValue::DateTime(value)],
                            values,
                        },
                        source_event_ids: vec![event_id],
                    }],
                )?;
                ensure!(applier.apply_batch(&context, &batch).await?.event_ids() == [event_id]);
                let row: Option<(u64, u64)> = conn
                    .query_first("SELECT UNIX_TIMESTAMP(id), UNIX_TIMESTAMP(observed) FROM timed")
                    .await?;
                ensure!(row == (op == OpType::Insert).then_some((epoch, epoch)));
            }
        }
        drop(conn);
        connector.close().await?;
        Ok(())
    }
    .await;
    db.cleanup().await?;
    result
}

/// Reject unfenced cleanup through the generic target trait and verify dead-letter fencing.
#[tokio::test]
async fn gap04_fenced_cleanup_and_high_watermark_preservation() -> Result<()> {
    let db = IsolatedMySqlDb::create("gap04").await?;
    let test_res = async {
        db.exec_ddl(
            "CREATE TABLE ledger (
                id BIGINT NOT NULL PRIMARY KEY,
                note VARCHAR(64) NOT NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;

        let connector = db.connector().await?;
        let mgr = MySql55TargetSchemaManager::new(connector.clone(), &db.db_name)?;
        mgr.ensure_system_tables().await?;

        let (mapping, columns) = GuardedTargetMapping::inspect_ordered(
            &connector.metadata(), "ledger", &db.db_name, "ledger", vec!["id".into(), "note".into()],
        ).await?;
        let spec = MySqlTargetTableSpec::new(mapping, columns, vec![])?;
        let applier = MySql55TargetApplier::new(
            connector.clone(),
            &db.db_name,
            "mysql",
            "holder-clean",
            vec![spec],
        )?;

        let scope = EventScope {
            pipeline_id: "pipe-clean".into(),
            source_node_id: "pg".into(),
            source_generation: 9,
        };
        mgr.ensure_pipeline_state_row(&scope, "mysql", 0, "").await?;
        let epoch = applier.advance_lease_epoch(&scope, "holder-clean").await?;
        let ctx = ApplyContext {
            scope: scope.clone(),
            lease_epoch: epoch,
        };

        // Seed sync_applied_events: 100 (ready), 200 (ready), 300 (NOT ready) and watermark = 300.
        let mut conn = connector.get_conn().await?;
        for (eid, ready) in [(100_u64, 1_u8), (200, 1), (300, 0)] {
            conn.exec_drop(
                "INSERT INTO sync_applied_events \
                 (pipeline_id, source_node_id, source_generation, event_id, table_name, ack_ready, applied_at) \
                 VALUES ('pipe-clean', 'pg', 9, ?, 'ledger', ?, UTC_TIMESTAMP())",
                (eid, ready),
            )
            .await?;
        }
        conn.query_drop(
            "UPDATE sync_pipeline_state SET event_id_high_watermark = 300 \
             WHERE pipeline_id = 'pipe-clean' AND source_node_id = 'pg'",
        )
        .await?;
        for ddl in MySql55Dialect.create_system_tables_sql(&db.db_name)? {
            conn.query_drop(ddl).await?;
        }
        conn.query_drop(
            "INSERT INTO sync_outbox_meta (`id`, `source_generation`, `high_water_mark`) \
             VALUES (1, 9, 300) ON DUPLICATE KEY UPDATE `source_generation` = 9, `high_water_mark` = 300",
        )
        .await?;
        for (eid, days_ago) in [(100_u64, 10_i64), (200, 10), (300, 0)] {
            conn.exec_drop(
                "INSERT INTO sync_outbox \
                 (`id`, `table_name`, `op_type`, `status`, `created_at`, `next_attempt_at`, `acked_at`) \
                 VALUES (?, 'ledger', 'I', 1, UTC_TIMESTAMP(), UTC_TIMESTAMP(), DATE_SUB(NOW(), INTERVAL ? DAY))",
                (eid, days_ago),
            )
            .await?;
        }
        let source_acker = MySql55Acker::from_conn(
            connector.get_conn().await?,
            AckerConfig::new(ctx.clone())?.with_schema(&db.db_name),
        )?;
        let acked = source_acker.list_purge_candidates(&ctx, 7, 100).await?;
        ensure!(acked.event_ids() == [100, 200]);
        drop(source_acker);
        ensure!(matches!(
            applier.purge_applied(&ctx, &acked).await,
            Err(SyncError::UnsupportedOperation(_))
        ));
        let rem: Vec<u64> = conn
            .query("SELECT event_id FROM sync_applied_events ORDER BY event_id")
            .await?;
        ensure!(rem == vec![100, 200, 300]);
        let wm = applier.event_watermark("pipe-clean").await?.unwrap();
        ensure!(
            wm.event_id_high_watermark == 300,
            "GAP-04 cleanup must NEVER lower event_id_high_watermark"
        );

        let stale_ctx = ApplyContext {
            scope: scope.clone(),
            lease_epoch: LeaseEpoch(epoch.0 + 5),
        };
        let dlq_ev = OutboxEvent {
            event_id: 999,
            source_generation: 9,
            origin_node_id: Some("pg".into()),
            table_name: "ledger".into(),
            op_type: OpType::Insert,
            old_pk: None,
            new_pk: Some(pk_i64(999)),
            old_row_payload: None,
            new_row_payload: None,
            causality: None,
            created_at: Utc::now(),
        };
        let err = SyncError::DataConversionError("bad decimal".into());
        ensure!(matches!(
            applier.write_dead_letter(&stale_ctx, &dlq_ev, &err).await,
            Err(SyncError::LeaseLost(_))
        ));
        applier.write_dead_letter(&ctx, &dlq_ev, &err).await?;
        applier.write_dead_letter(&ctx, &dlq_ev, &err).await?;
        let attempts: Option<u32> = conn
            .query_first("SELECT attempts FROM sync_dead_letter WHERE event_id = 999")
            .await?;
        ensure!(attempts == Some(2));

        drop(conn);
        connector.close().await?;
        Ok(())
    }
    .await;
    db.cleanup().await?;
    test_res
}

/// M2.5 carry-over item (c): Real dual-connection MySQL 5.5 PK-move two-step write interleaving
/// & concurrency test. Explicitly proves real interleaving via channels + InnoDB lock waits.
#[tokio::test]
async fn pk_move_two_step_interleaving_real_dual_connections() -> Result<()> {
    let db = IsolatedMySqlDb::create("pkmove").await?;
    let test_res = async {
        db.exec_ddl(
            "CREATE TABLE pk_move_items (
                id BIGINT NOT NULL,
                val VARCHAR(64) NOT NULL,
                PRIMARY KEY (id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;
        db.exec_ddl("INSERT INTO pk_move_items (id, val) VALUES (10, 'initial')")
            .await?;
        // GuardedApplyTxn uses the 4-column fence lookup by pipeline_id; our full target table
        // has all those columns (plus source_node_id etc.) so GuardedApplyTxn works seamlessly on it!
        let connector = db.connector().await?;
        let mgr = MySql55TargetSchemaManager::new(connector.clone(), &db.db_name)?;
        mgr.ensure_system_tables().await?;

        let (apply_ctx, bidi_ctx, _) =
            make_context("pipe-pkmove", "pg", "mysql", 1, 1, 1, &[0x5c; 32]);
        mgr.ensure_pipeline_state_row(&apply_ctx.scope, "mysql", 1, "holder-pk")
            .await?;

        let fp = MappingFingerprint([0x7a; 32]);
        let mapping = GuardedTargetMapping::inspect(
            &connector.metadata(),
            "pk_move_items",
            &db.db_name,
            "pk_move_items",
            fp,
        )
        .await?;

        let old_row = make_row_payload(
            fp,
            vec![
                (RowTypeTag::I64, RowColumnValue::Inline(b"10".to_vec())),
                (RowTypeTag::Text, RowColumnValue::Inline(b"initial".to_vec())),
            ],
        );
        let new_row = make_row_payload(
            fp,
            vec![
                (RowTypeTag::I64, RowColumnValue::Inline(b"20".to_vec())),
                (RowTypeTag::Text, RowColumnValue::Inline(b"moved".to_vec())),
            ],
        );
        let old_digest = old_row.digest(RowPayloadLimits::UNBOUNDED)?;
        let pk_move_event = OutboxEvent {
            event_id: 88,
            source_generation: 1,
            origin_node_id: Some("pg".into()),
            table_name: "pk_move_items".into(),
            op_type: OpType::Update,
            old_pk: Some(pk_i64(10)),
            new_pk: Some(pk_i64(20)),
            old_row_payload: Some(old_row.clone()),
            new_row_payload: Some(new_row.clone()),
            causality: Some(EventCausality {
                keys: vec![
                    KeyVersionEvidence {
                        key: pk_i64(10),
                        baseline: BTreeMap::from([
                            ("pg".into(), RowVersion { generation: 1, version: 1 }),
                            ("mysql".into(), RowVersion { generation: 1, version: 0 }),
                        ]),
                        peer_image: Some(PeerImageEvidence {
                            mapping_fingerprint: fp,
                            image_digest: old_digest,
                            row: Some(old_row),
                            absent_proof: None,
                        }),
                        new_version: 2,
                    },
                    KeyVersionEvidence {
                        key: pk_i64(20),
                        baseline: BTreeMap::from([(
                            "pg".into(),
                            RowVersion { generation: 1, version: 0 },
                        )]),
                        peer_image: None,
                        new_version: 2,
                    },
                ],
                changed_columns: vec![0, 1],
            }),
            created_at: Utc::now(),
        };

        // --- Scenario 1: Interleave between Step 1 (DELETE old_pk=10) and abort/half-commit ---
        // Conn1 executes DELETE(10) and pauses BEFORE INSERT(20).
        // Conn2 concurrently inspects snapshot (must still see 10 and NOT half-deleted state) AND
        // tries to UPDATE(10) (must block on InnoDB lock and hit 1205, proving real interleaving!).
        // Then Conn1 attempts to commit WITHOUT Step 2 -> GuardedApplyTxn MUST reject & roll back!
        {
            let (tx_after_delete, rx_after_delete) = oneshot::channel::<()>();
            let (tx_conn2_done, rx_conn2_done) = oneshot::channel::<(Vec<i64>, u16)>();

            let conn2_connector = connector.clone();
            let conn2_task = tokio::spawn(async move {
                rx_after_delete.await.expect("conn1 signaled after delete");
                let mut conn2 = conn2_connector.get_conn().await.expect("conn2 checkout");
                conn2
                    .query_drop("SET SESSION innodb_lock_wait_timeout = 1")
                    .await
                    .expect("set short lock wait timeout");
                // Consistent external read must still see old_pk = 10 (no torn half-move visible).
                let visible_ids: Vec<i64> = conn2
                    .query("SELECT id FROM pk_move_items ORDER BY id")
                    .await
                    .expect("snapshot read");
                // Concurrent write against old_pk=10 MUST hit InnoDB lock wait timeout (1205),
                // explicitly proving Conn2 interleaved while Conn1 held the uncommitted DELETE lock.
                let race_err = conn2
                    .query_drop("UPDATE pk_move_items SET val = 'conn2_race' WHERE id = 10")
                    .await
                    .expect_err("concurrent UPDATE on old_pk must block and time out");
                let err_code = match race_err {
                    mysql_async::Error::Server(se) => se.code,
                    other => panic!("expected MySQL server error 1205, got {other:?}"),
                };
                let _ = conn2.disconnect().await;
                let _ = tx_conn2_done.send((visible_ids, err_code));
            });

            let txn_half = GuardedApplyTxn::begin(
                connector.get_conn().await?,
                &db.db_name,
                &bidi_ctx,
                [mapping.clone()],
            )
            .await?;
            let proofs = txn_half.observe_absent(&pk_move_event).await?;
            let verified = txn_half.verify(&pk_move_event, proofs).await?;
            // Step 1 ONLY: DELETE old_pk = 10.
            txn_half.execute(&verified, GuardedWrite::Delete).await?;
            // Hand off to Conn2 while holding the uncommitted DELETE lock!
            let _ = tx_after_delete.send(());
            let (visible_during_interleave, lock_wait_code) = rx_conn2_done.await?;
            conn2_task.await?;
            ensure!(
                visible_during_interleave == vec![10],
                "external reader must never observe torn half-move"
            );
            ensure!(
                lock_wait_code == 1205,
                "explicitly proved dual-connection interleaving via InnoDB lock wait 1205, got {lock_wait_code}"
            );

            // Attempting to commit after ONLY Step 1 must fail closed & roll back!
            ensure!(matches!(
                txn_half.commit().await,
                Err(SyncError::ConflictPending(_))
            ));
            let mut verify_conn = connector.get_conn().await?;
            let after_abort: Vec<(i64, String)> = verify_conn
                .query("SELECT id, val FROM pk_move_items ORDER BY id")
                .await?;
            ensure!(
                after_abort == vec![(10, "initial".into())],
                "aborted half PK-move must roll back cleanly"
            );
            drop(verify_conn);
        }

        // --- Scenario 2: Interleave racing on new_pk=20 between Step 1 and Step 2, then COMMIT ---
        {
            let (tx_between_steps, rx_between_steps) = oneshot::channel::<()>();
            let (tx_race_done, rx_race_done) = oneshot::channel::<u16>();

            let conn2_connector = connector.clone();
            let conn2_task = tokio::spawn(async move {
                rx_between_steps.await.expect("conn1 paused between steps");
                let mut conn2 = conn2_connector.get_conn().await.expect("conn2 checkout");
                conn2
                    .query_drop("SET SESSION innodb_lock_wait_timeout = 1")
                    .await
                    .expect("set short lock wait timeout");
                // Conn2 tries to sneak an INSERT of new_pk=20 between Conn1's DELETE(10) and INSERT(20).
                // Because Conn1 locked new_pk=20's absence under REPEATABLE READ gap lock, Conn2 MUST block (1205)!
                let intruder_err = conn2
                    .query_drop("INSERT INTO pk_move_items (id, val) VALUES (20, 'intruder')")
                    .await
                    .expect_err("concurrent INSERT on locked new_pk=20 must block");
                let code = match intruder_err {
                    mysql_async::Error::Server(se) => se.code,
                    other => panic!("expected MySQL server error 1205, got {other:?}"),
                };
                let _ = conn2.disconnect().await;
                let _ = tx_race_done.send(code);
            });

            let txn_full = GuardedApplyTxn::begin(
                connector.get_conn().await?,
                &db.db_name,
                &bidi_ctx,
                [mapping.clone()],
            )
            .await?;
            let proofs = txn_full.observe_absent(&pk_move_event).await?;
            let verified = txn_full.verify(&pk_move_event, proofs).await?;
            // Step 1: DELETE old_pk = 10.
            txn_full.execute(&verified, GuardedWrite::Delete).await?;
            // Pause and let Conn2 race on new_pk = 20!
            let _ = tx_between_steps.send(());
            let intruder_code = rx_race_done.await?;
            conn2_task.await?;
            ensure!(
                intruder_code == 1205,
                "expected 1205 gap-lock protection against interleaved new_pk intruder, got {intruder_code}"
            );

            // Step 2: INSERT new_pk = 20 with full non-key columns, then COMMIT!
            let cols = [("val", Value::from("moved"))];
            txn_full
                .execute(&verified, GuardedWrite::Insert { columns: &cols })
                .await?;
            let (mut conn_after, receipt) = txn_full.commit().await?;
            ensure!(receipt.event_ids() == vec![88]);

            let final_rows: Vec<(i64, String)> = conn_after
                .query("SELECT id, val FROM pk_move_items ORDER BY id")
                .await?;
            ensure!(
                final_rows == vec![(20, "moved".into())],
                "atomic two-step PK move must end with only new_pk=20 and zero orphan keys"
            );
            drop(conn_after);
        }

        connector.close().await?;
        Ok(())
    }
    .await;
    db.cleanup().await?;
    test_res
}

#[tokio::test]
async fn n3_unified_sync_pipeline_state_and_n10_multi_table_bootstrap_state() -> Result<()> {
    let db = IsolatedMySqlDb::create("n3n10").await?;
    let test_res = async {
        let connector = db.connector().await?;
        let mut conn = connector.get_conn().await?;

        // N-3: Running MySql55Dialect bidirectional DDL FIRST must create the exact unified
        // sync_pipeline_state table so MySql55TargetSchemaManager::ensure_system_tables +
        // verify_system_tables succeed without PK/column conflict.
        for ddl in MySql55Dialect.create_bidirectional_system_tables_sql(&db.db_name)? {
            conn.query_drop(ddl).await?;
        }
        let mgr = MySql55TargetSchemaManager::new(connector.clone(), &db.db_name)?;
        mgr.ensure_system_tables().await?;
        mgr.verify_system_tables().await?;

        // N-3: Multiple inbound links for the SAME pipeline_id coexist under PK (pipeline_id, source_node_id).
        let scope_a = EventScope {
            pipeline_id: "pipe-n3".into(),
            source_node_id: "pg_alpha".into(),
            source_generation: 3,
        };
        let scope_b = EventScope {
            pipeline_id: "pipe-n3".into(),
            source_node_id: "pg_beta".into(),
            source_generation: 7,
        };
        let row_a = mgr
            .ensure_pipeline_state_row(&scope_a, "mysql_hub", 1, "h-a")
            .await?;
        let row_b = mgr
            .ensure_pipeline_state_row(&scope_b, "mysql_hub", 2, "h-b")
            .await?;
        ensure!(row_a.source_node_id == "pg_alpha" && row_a.target_node_id == "mysql_hub");
        ensure!(row_b.source_node_id == "pg_beta" && row_b.target_node_id == "mysql_hub");

        // GuardedApplyTxn locks strictly the matching (pipeline_id, source_node_id) row.
        db.exec_ddl(
            "CREATE TABLE n3_items (id BIGINT NOT NULL PRIMARY KEY, val VARCHAR(64) NOT NULL) ENGINE=InnoDB",
        )
        .await?;
        let fp = MappingFingerprint([0x33; 32]);
        let mapping = GuardedTargetMapping::inspect(
            &connector.metadata(),
            "n3_items",
            &db.db_name,
            "n3_items",
            fp,
        )
        .await?;
        let audit_key = AuditKey::for_pipeline(&[0x33; 32], "pipe-n3")?;
        let bidi_b = BidirectionalApplyContext::new(
            ApplyContext {
                scope: scope_b.clone(),
                lease_epoch: LeaseEpoch(2),
            },
            "mysql_hub".into(),
        )?
        .with_target_authority(9, audit_key)?;
        let txn = GuardedApplyTxn::begin(connector.get_conn().await?, &db.db_name, &bidi_b, [mapping])
            .await?;
        ensure!(txn.fence().lease_epoch == 2 && txn.fence().generation == 9);
        txn.rollback().await?;

        // N-10: sync_bootstrap_state supports multiple table rows per link AND multiple links.
        let bs_orders = MySqlBootstrapStateRow {
            pipeline_id: "pipe-n3".into(),
            source_node_id: "pg_alpha".into(),
            target_node_id: "mysql_hub".into(),
            source_generation: 3,
            table_name: "orders".into(),
            strategy: "reconcile_from_authoritative".into(),
            phase: "SNAPSHOT".into(),
            schema_fingerprint: Some([0x11; 32]),
            last_table_name: Some("orders".into()),
            last_pk_cursor: Some(vec![1, 2, 3]),
            rows_processed: 42,
            last_error: None,
        };
        let bs_items = MySqlBootstrapStateRow {
            table_name: "items".into(),
            phase: "CATCHUP".into(),
            rows_processed: 100,
            last_table_name: Some("items".into()),
            ..bs_orders.clone()
        };
        let bs_beta_orders = MySqlBootstrapStateRow {
            source_node_id: "pg_beta".into(),
            source_generation: 7,
            phase: "READY".into(),
            rows_processed: 7,
            ..bs_orders.clone()
        };
        mgr.upsert_bootstrap_state(&bs_orders).await?;
        mgr.upsert_bootstrap_state(&bs_items).await?;
        mgr.upsert_bootstrap_state(&bs_beta_orders).await?;

        // Update only `orders` on link `pg_alpha -> mysql_hub`; `items` and `pg_beta` stay intact.
        let bs_orders_v2 = MySqlBootstrapStateRow {
            phase: "READY".into(),
            rows_processed: 99,
            ..bs_orders.clone()
        };
        mgr.upsert_bootstrap_state(&bs_orders_v2).await?;

        let got_orders = mgr
            .read_bootstrap_state("pipe-n3", "pg_alpha", "mysql_hub", "orders")
            .await?
            .context("orders bootstrap row")?;
        let got_items = mgr
            .read_bootstrap_state("pipe-n3", "pg_alpha", "mysql_hub", "items")
            .await?
            .context("items bootstrap row")?;
        let got_beta = mgr
            .read_bootstrap_state("pipe-n3", "pg_beta", "mysql_hub", "orders")
            .await?
            .context("beta orders bootstrap row")?;
        ensure!(got_orders == bs_orders_v2);
        ensure!(got_items == bs_items);
        ensure!(got_beta == bs_beta_orders);

        let alpha_rows = mgr
            .list_bootstrap_states("pipe-n3", "pg_alpha", "mysql_hub")
            .await?;
        ensure!(alpha_rows == vec![bs_items, bs_orders_v2]);

        // Fail-closed: drifted sync_bootstrap_state PK missing table_name is rejected.
        conn.query_drop("DELETE FROM sync_bootstrap_state").await?;
        drop(conn);
        db.exec_ddl(&format!(
            "ALTER TABLE `{BOOTSTRAP_STATE_TABLE}` DROP PRIMARY KEY, ADD PRIMARY KEY (`pipeline_id`, `source_node_id`)"
        ))
        .await?;
        ensure!(matches!(
            mgr.verify_system_tables().await,
            Err(SyncError::SchemaMismatch(_))
        ));

        connector.close().await?;
        Ok(())
    }
    .await;
    db.cleanup().await?;
    test_res
}

#[tokio::test]
async fn node_id_non_empty_and_mismatch_fail_closed_zero_side_effects() -> Result<()> {
    let db = IsolatedMySqlDb::create("nodeid_tgt").await?;
    let test_res = async {
        db.exec_ddl(
            "CREATE TABLE items (
                id BIGINT NOT NULL,
                val VARCHAR(128) NOT NULL,
                PRIMARY KEY (id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;
        let connector = db.connector().await?;
        let mgr = MySql55TargetSchemaManager::new(connector.clone(), &db.db_name)?;
        mgr.ensure_system_tables().await?;

        let (mapping, cols) = GuardedTargetMapping::inspect_ordered(
            &connector.metadata(),
            "items",
            &db.db_name,
            "items",
            vec!["id".into(), "val".into()],
        )
        .await?;
        let fp = mapping.fingerprint();
        let spec = MySqlTargetTableSpec::new(mapping.clone(), cols, vec![])?;
        let over_utf8 = "节".repeat(43); // 129 UTF-8 bytes

        // 1. Constructor & schema manager reject empty / whitespace / >128B node IDs.
        for bad in ["", "   ", over_utf8.as_str()] {
            ensure!(matches!(
                MySql55TargetApplier::new(connector.clone(), &db.db_name, bad, "holder", vec![spec.clone()]),
                Err(SyncError::ConfigurationError(_))
            ));
            let bad_scope = EventScope {
                pipeline_id: "pipe-nid".into(),
                source_node_id: bad.into(),
                source_generation: 1,
            };
            ensure!(matches!(
                mgr.ensure_pipeline_state_row(&bad_scope, "mysql", 1, "h").await,
                Err(SyncError::ConfigurationError(_))
            ));
            let bad_bs = MySqlBootstrapStateRow {
                pipeline_id: "pipe-nid".into(),
                source_node_id: "pg".into(),
                target_node_id: bad.into(),
                source_generation: 1,
                table_name: "items".into(),
                strategy: "empty_target".into(),
                phase: "INIT".into(),
                schema_fingerprint: None,
                last_table_name: None,
                last_pk_cursor: None,
                rows_processed: 0,
                last_error: None,
            };
            ensure!(matches!(
                mgr.upsert_bootstrap_state(&bad_bs).await,
                Err(SyncError::ConfigurationError(_))
            ));
            ensure!(matches!(
                mgr.read_bootstrap_state("pipe-nid", "pg", bad, "items").await,
                Err(SyncError::ConfigurationError(_))
            ));
            ensure!(matches!(
                mgr.list_bootstrap_states("pipe-nid", bad, "mysql").await,
                Err(SyncError::ConfigurationError(_))
            ));
        }

        let applier = MySql55TargetApplier::new(
            connector.clone(),
            &db.db_name,
            "mysql",
            "holder-nid",
            vec![spec],
        )?;
        let (apply_ctx, bidi_ctx, _) =
            make_context("pipe-nid", "pg", "mysql", 4, 2, 1, &[0x44; 32]);

        let mut conn = connector.get_conn().await?;

        // 2. Corrupted sync_pipeline_state with target_node_id = '' -> ALL paths fail closed
        //    with ZERO side effects in business table, sync_applied_events, sync_dead_letter, etc.
        conn.query_drop(
            "INSERT INTO sync_pipeline_state \
             (`pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, \
              `event_id_high_watermark`, `lease_epoch`, `holder_id`, `fence_seq`, `updated_at`) \
             VALUES ('pipe-nid', 'pg', '', 4, 0, 1, 'holder-nid', 1, UTC_TIMESTAMP())",
        )
        .await?;

        ensure!(matches!(
            mgr.read_pipeline_state("pipe-nid", "pg").await,
            Err(SyncError::LeaseLost(_))
        ));
        ensure!(matches!(
            mgr.ensure_pipeline_state_row(&apply_ctx.scope, "mysql", 1, "holder-nid").await,
            Err(SyncError::LeaseLost(_))
        ));
        ensure!(matches!(
            applier.advance_lease_epoch(&apply_ctx.scope, "holder-nid").await,
            Err(SyncError::LeaseLost(_))
        ));
        ensure!(matches!(
            GuardedApplyTxn::begin(connector.get_conn().await?, &db.db_name, &bidi_ctx, [mapping.clone()]).await,
            Err(SyncError::LeaseLost(_))
        ));

        let valid_row = make_row_payload(
            fp,
            vec![
                (RowTypeTag::I64, RowColumnValue::Inline(b"10".to_vec())),
                (RowTypeTag::Text, RowColumnValue::Inline(b"v".to_vec())),
            ],
        );
        let valid_ev = OutboxEvent {
            event_id: 1,
            source_generation: 4,
            origin_node_id: Some("pg".into()),
            table_name: "items".into(),
            op_type: OpType::Insert,
            old_pk: None,
            new_pk: Some(pk_i64(10)),
            old_row_payload: None,
            new_row_payload: Some(valid_row),
            causality: Some(EventCausality {
                keys: vec![KeyVersionEvidence {
                    key: pk_i64(10),
                    baseline: BTreeMap::from([(
                        "pg".into(),
                        RowVersion { generation: 4, version: 0 },
                    )]),
                    peer_image: None,
                    new_version: 1,
                }],
                changed_columns: vec![0, 1],
            }),
            created_at: Utc::now(),
        };
        let policies = BTreeMap::from([("items".into(), default_policy("mysql"))]);
        let valid_bidi_batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![valid_ev.clone()],
            vec![dummy_change("items", OpType::Insert, 10, vec![1])],
            policies.clone(),
        );
        let valid_ow_ev = OutboxEvent {
            origin_node_id: None,
            old_row_payload: None,
            new_row_payload: None,
            causality: None,
            ..valid_ev.clone()
        };
        let ow_batch = ApplyBatch::new(
            apply_ctx.scope.clone(),
            vec![valid_ow_ev],
            vec![dummy_change("items", OpType::Insert, 10, vec![1])],
        )?;
        ensure!(matches!(
            applier.apply_bidirectional_batch_detailed(&bidi_ctx, &valid_bidi_batch, &BidirectionalApplyOptions::default()).await,
            Err(SyncError::LeaseLost(_))
        ));
        ensure!(matches!(
            applier.apply_batch(&apply_ctx, &ow_batch).await,
            Err(SyncError::LeaseLost(_))
        ));
        ensure!(matches!(
            applier.write_dead_letter(&apply_ctx, &valid_ev, &SyncError::DataConversionError("x".into())).await,
            Err(SyncError::LeaseLost(_))
        ));

        // Repeat with mismatched target_node_id = 'other_mysql'.
        conn.query_drop(
            "UPDATE sync_pipeline_state SET `target_node_id` = 'other_mysql' \
             WHERE BINARY `pipeline_id` = BINARY 'pipe-nid' AND BINARY `source_node_id` = BINARY 'pg'",
        )
        .await?;
        ensure!(matches!(
            applier.apply_bidirectional_batch_detailed(&bidi_ctx, &valid_bidi_batch, &BidirectionalApplyOptions::default()).await,
            Err(SyncError::LeaseLost(_))
        ));
        ensure!(matches!(
            applier.advance_lease_epoch(&apply_ctx.scope, "holder-nid").await,
            Err(SyncError::LeaseLost(_))
        ));
        ensure!(matches!(
            GuardedApplyTxn::begin(connector.get_conn().await?, &db.db_name, &bidi_ctx, [mapping]).await,
            Err(SyncError::LeaseLost(_))
        ));

        // Verify ZERO side effects across all tables.
        for tbl in ["items", APPLIED_EVENTS_TABLE, DEAD_LETTER_TABLE, TARGET_ROW_VERSIONS_TABLE, CONFLICT_HANDOFF_TABLE] {
            let cnt: Option<u64> = conn.query_first(format!("SELECT COUNT(*) FROM `{tbl}`")).await?;
            ensure!(cnt == Some(0), "expected 0 rows in `{tbl}`, got {cnt:?}");
        }

        // Fix sync_pipeline_state target_node_id = 'mysql' and test other *_node_id counterexamples.
        conn.query_drop(
            "UPDATE sync_pipeline_state SET `target_node_id` = 'mysql' \
             WHERE BINARY `pipeline_id` = BINARY 'pipe-nid' AND BINARY `source_node_id` = BINARY 'pg'",
        )
        .await?;

        // 3. Empty origin_node_id in apply_batch, apply_bidirectional_batch, and write_dead_letter -> zero side effects.
        for bad_origin in ["", "   ", over_utf8.as_str()] {
            let bad_ev = OutboxEvent {
                origin_node_id: Some(bad_origin.into()),
                ..valid_ev.clone()
            };
            let bad_bidi_batch = make_bidi_batch(
                &apply_ctx.scope,
                vec![bad_ev.clone()],
                vec![dummy_change("items", OpType::Insert, 10, vec![1])],
                policies.clone(),
            );
            let bad_ow_batch = ApplyBatch::new(
                apply_ctx.scope.clone(),
                vec![bad_ev.clone()],
                vec![dummy_change("items", OpType::Insert, 10, vec![1])],
            )?;
            ensure!(matches!(
                applier.apply_bidirectional_batch_detailed(&bidi_ctx, &bad_bidi_batch, &BidirectionalApplyOptions::default()).await,
                Err(SyncError::InvalidEventOrigin(_))
            ));
            ensure!(matches!(
                applier.apply_batch(&apply_ctx, &bad_ow_batch).await,
                Err(SyncError::InvalidEventOrigin(_))
            ));
            ensure!(matches!(
                applier.write_dead_letter(&apply_ctx, &bad_ev, &SyncError::DataConversionError("x".into())).await,
                Err(SyncError::InvalidEventOrigin(_))
            ));
        }

        // 4. Corrupted sync_target_row_versions row with last_origin_node_id = '' -> fail-closed with zero side effects.
        let pk10 = pk_i64(10).encode()?;
        let pk10_digest: [u8; 32] = Sha256::digest(&pk10).into();
        conn.exec_drop(
            "INSERT INTO sync_target_row_versions \
             (`pipeline_id`, `table_name`, `key_digest`, `key_payload`, `local_generation`, \
              `local_version`, `peer_generation`, `peer_version`, `is_tombstone`, \
              `mapping_fingerprint`, `row_digest`, `row_payload`, `last_origin_node_id`, \
              `last_event_timestamp_ms`, `updated_at`) \
             VALUES ('pipe-nid', 'items', ?, ?, 2, 1, 0, 0, 0, ?, ?, NULL, '', 0, UTC_TIMESTAMP())",
            (pk10_digest.as_slice(), &pk10, fp.0.as_slice(), [0_u8; 32].as_slice()),
        )
        .await?;
        ensure!(matches!(
            applier.apply_bidirectional_batch_detailed(&bidi_ctx, &valid_bidi_batch, &BidirectionalApplyOptions::default()).await,
            Err(SyncError::InvalidEventOrigin(_))
        ));
        let applied_cnt: Option<u64> = conn
            .query_first(format!("SELECT COUNT(*) FROM `{APPLIED_EVENTS_TABLE}`"))
            .await?;
        let item_cnt: Option<u64> = conn.query_first("SELECT COUNT(*) FROM `items`").await?;
        ensure!(applied_cnt == Some(0) && item_cnt == Some(0));

        // 5. Corrupted sync_conflict_handoff row with winner_node_id = '' -> load_pending_conflict_handoffs fails closed.
        conn.exec_drop(
            "INSERT INTO sync_applied_events \
             (`pipeline_id`, `source_node_id`, `source_generation`, `event_id`, `table_name`, `ack_ready`, `applied_at`) \
             VALUES ('pipe-nid', 'pg', 4, 1, 'items', 0, UTC_TIMESTAMP())",
            (),
        )
        .await?;
        conn.exec_drop(
            "INSERT INTO sync_conflict_handoff \
             (`pipeline_id`, `source_node_id`, `source_generation`, `event_id`, `resolution_id`, \
              `table_name`, `redacted_key_id`, `policy_version`, `detect_type`, `resolve_type`, \
              `preferred_node`, `conflict_type`, `resolution_outcome`, `winner_node_id`, \
              `local_generation`, `local_version`, `peer_generation`, `peer_version`, \
              `mysql_applied`, `peer_repair_required`, `peer_repaired`, `pg_audit_synced`, \
              `handoff_state`, `created_at`, `updated_at`) \
             VALUES ('pipe-nid', 'pg', 4, 1, ?, 'items', ?, 1, 'use_changed_data', 'node_priority', \
                     'mysql', 'concurrent_update', 'node_wins', '', 2, 1, 4, 1, 1, 0, 0, 0, \
                     'AWAITING_AUDIT', UTC_TIMESTAMP(), UTC_TIMESTAMP())",
            ([0x11_u8; 32].as_slice(), [0x22_u8; 32].as_slice()),
        )
        .await?;
        ensure!(matches!(
            applier.load_pending_conflict_handoffs(&apply_ctx).await,
            Err(SyncError::InvalidEventOrigin(_))
        ));

        drop(conn);
        connector.close().await?;
        Ok(())
    }
    .await;
    db.cleanup().await?;
    test_res
}

/// P1-4 real-DB counterexamples: conflict proofs inspected from a second PG schema in the same
/// database or from a second PG database in the same cluster MUST be rejected fail-closed by
/// `complete_handoff_and_mark_ack_ready`, leaving `ack_ready = 0`, `handoff_state` unchanged,
/// and `event_id_high_watermark` unchanged.
#[tokio::test]
async fn p1_4_rejects_proof_from_different_pg_schema_or_database() -> Result<()> {
    let mut db = IsolatedMySqlDb::create("p1_4").await?;
    let local = PocDbConfig::from_env();
    let pg_schema_a = format!("{}_pga", db.db_name);
    let pg_schema_b = format!("{}_pgb", db.db_name);
    let pg_db_2 = format!("{}_db2", db.db_name);
    let pg_schema_c = format!("{}_pgc", db.db_name);

    let pg_dsn = format!(
        "host={} port={} dbname={} user={} password={}",
        local.pg_host, local.pg_port, local.pg_database, local.pg_user, local.pg_password
    );
    let (mut pg_a, pg_conn_a) = tokio_postgres::connect(&pg_dsn, tokio_postgres::NoTls)
        .await
        .context("connect to primary PG database")?;
    let pg_task_a = tokio::spawn(async move {
        let _ = pg_conn_a.await;
    });

    let init_pg_schema = |schema: &str| {
        format!(
            "CREATE SCHEMA \"{schema}\";
             CREATE TABLE \"{schema}\".accounts (id BIGINT PRIMARY KEY, col_a TEXT, col_b TEXT);
             INSERT INTO \"{schema}\".accounts VALUES (1, 'pg_a', 'mysql_b');
             CREATE TABLE \"{schema}\".sync_pg_row_state (
                 pipeline_id TEXT NOT NULL, table_name TEXT NOT NULL, key_payload BYTEA NOT NULL,
                 source_generation NUMERIC(20,0) NOT NULL, current_digest BYTEA,
                 PRIMARY KEY (pipeline_id, table_name, key_payload)
             );
             CREATE TABLE \"{schema}\".sync_conflict_audit (
                 pipeline_id TEXT NOT NULL, resolution_id BYTEA NOT NULL,
                 table_name TEXT NOT NULL, redacted_pk_id BYTEA NOT NULL,
                 source_node_id TEXT NOT NULL, source_generation NUMERIC(20,0) NOT NULL,
                 source_event_id NUMERIC(20,0) NOT NULL, source_version NUMERIC(20,0) NOT NULL,
                 peer_node_id TEXT NOT NULL, peer_generation NUMERIC(20,0) NOT NULL,
                 peer_version NUMERIC(20,0) NOT NULL, detect_type TEXT NOT NULL,
                 resolve_type TEXT NOT NULL, conflict_type TEXT NOT NULL,
                 resolution_outcome TEXT NOT NULL, winner_node_id TEXT,
                 audit_state TEXT NOT NULL, repaired_node TEXT, operator_id TEXT,
                 PRIMARY KEY (pipeline_id, resolution_id)
             );"
        )
    };

    pg_a.batch_execute(&init_pg_schema(&pg_schema_a)).await?;
    pg_a.batch_execute(&init_pg_schema(&pg_schema_b)).await?;
    pg_a.batch_execute(&format!("CREATE DATABASE \"{pg_db_2}\""))
        .await?;

    let pg_dsn_2 = format!(
        "host={} port={} dbname={} user={} password={}",
        local.pg_host, local.pg_port, pg_db_2, local.pg_user, local.pg_password
    );
    let (mut pg_c, pg_conn_c) = tokio_postgres::connect(&pg_dsn_2, tokio_postgres::NoTls)
        .await
        .context("connect to second PG database")?;
    let pg_task_c = tokio::spawn(async move {
        let _ = pg_conn_c.await;
    });
    pg_c.batch_execute(&init_pg_schema(&pg_schema_c)).await?;

    let test_res = async {
        db.exec_ddl(
            "CREATE TABLE accounts (
                id BIGINT NOT NULL,
                col_a VARCHAR(64) NOT NULL,
                col_b VARCHAR(64) NOT NULL,
                PRIMARY KEY (id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;
        let admin = db.connector().await?;
        let mgr = MySql55TargetSchemaManager::new(admin.clone(), &db.db_name)?;
        mgr.ensure_system_tables().await?;
        let (connector, spec, fp) = db
            .capture("accounts", &["id", "col_a", "col_b"], "pipe-p14", 4)
            .await?;
        let applier = MySql55TargetApplier::new(
            connector.clone(),
            &db.db_name,
            "mysql",
            "holder-p14",
            vec![spec.clone()],
        )?;
        let secret = [0x91_u8; 32];
        let (apply_ctx, bidi_ctx, audit_key) =
            make_context("pipe-p14", "pg", "mysql", 3, 4, 1, &secret);
        mgr.ensure_pipeline_state_row(&apply_ctx.scope, "mysql", 0, "")
            .await?;
        applier
            .advance_lease_epoch(&apply_ctx.scope, "holder-p14")
            .await?;

        let orig_row = make_row_payload(
            fp,
            vec![
                (RowTypeTag::I64, RowColumnValue::Inline(b"1".to_vec())),
                (RowTypeTag::Text, RowColumnValue::Inline(b"orig_a".to_vec())),
                (RowTypeTag::Text, RowColumnValue::Inline(b"orig_b".to_vec())),
            ],
        );
        let anchor = OutboxEvent {
            event_id: 699,
            source_generation: 3,
            origin_node_id: Some("pg".into()),
            table_name: "accounts".into(),
            op_type: OpType::Insert,
            old_pk: None,
            new_pk: Some(pk_i64(1)),
            old_row_payload: None,
            new_row_payload: Some(orig_row.clone()),
            causality: Some(EventCausality {
                keys: vec![KeyVersionEvidence {
                    key: pk_i64(1),
                    baseline: BTreeMap::from([(
                        "pg".into(),
                        RowVersion {
                            generation: 3,
                            version: 0,
                        },
                    )]),
                    peer_image: None,
                    new_version: 1,
                }],
                changed_columns: vec![0, 1, 2],
            }),
            created_at: Utc::now(),
        };
        let anchor_batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![anchor],
            vec![dummy_change("accounts", OpType::Insert, 1, vec![699])],
            BTreeMap::from([("accounts".into(), default_policy("mysql"))]),
        );
        applier
            .apply_bidirectional_batch_detailed(&bidi_ctx, &anchor_batch, &Default::default())
            .await?;

        db.exec_ddl("UPDATE accounts SET col_b = 'mysql_b' WHERE id = 1")
            .await?;
        let pg_new_row = make_row_payload(
            fp,
            vec![
                (RowTypeTag::I64, RowColumnValue::Inline(b"1".to_vec())),
                (RowTypeTag::Text, RowColumnValue::Inline(b"pg_a".to_vec())),
                (RowTypeTag::Text, RowColumnValue::Inline(b"orig_b".to_vec())),
            ],
        );
        let ev_conflict = OutboxEvent {
            event_id: 700,
            source_generation: 3,
            origin_node_id: Some("pg".into()),
            table_name: "accounts".into(),
            op_type: OpType::Update,
            old_pk: Some(pk_i64(1)),
            new_pk: Some(pk_i64(1)),
            old_row_payload: Some(orig_row.clone()),
            new_row_payload: Some(pg_new_row),
            causality: Some(EventCausality {
                keys: vec![KeyVersionEvidence {
                    key: pk_i64(1),
                    baseline: BTreeMap::from([
                        (
                            "pg".into(),
                            RowVersion {
                                generation: 3,
                                version: 1,
                            },
                        ),
                        (
                            "mysql".into(),
                            RowVersion {
                                generation: 4,
                                version: 1,
                            },
                        ),
                    ]),
                    peer_image: Some(PeerImageEvidence {
                        mapping_fingerprint: fp,
                        image_digest: orig_row.digest(RowPayloadLimits::UNBOUNDED)?,
                        row: Some(orig_row),
                        absent_proof: None,
                    }),
                    new_version: 2,
                }],
                changed_columns: vec![1],
            }),
            created_at: DateTime::from_timestamp_millis(1_700_000_005_000).unwrap(),
        };
        let conflict_batch = make_bidi_batch(
            &apply_ctx.scope,
            vec![ev_conflict],
            vec![dummy_change("accounts", OpType::Update, 1, vec![700])],
            BTreeMap::from([("accounts".into(), default_policy("mysql"))]),
        );
        let out = applier
            .apply_bidirectional_batch_detailed(&bidi_ctx, &conflict_batch, &Default::default())
            .await?;
        let [handoff] = out.pending_handoffs.as_slice() else {
            anyhow::bail!("expected 1 pending handoff");
        };

        let expected_pg_a = PgEndpointIdentity::inspect_live(
            &pg_a,
            std::time::Duration::from_secs(5),
            &pg_schema_a,
            "pg",
        )
        .await?;

        let applier = applier.with_pg_conflict_source(
            expected_pg_a, BTreeMap::from([("accounts".into(), pg_schema_a.clone())]),
        )?;

        // Counterexample 1: proof from a second PG schema in the SAME database.
        {
            let pg_tx = pg_a.transaction().await?;
            pg_tx
                .execute(
                    &format!("UPDATE \"{pg_schema_b}\".accounts SET col_b = 'mysql_b' WHERE id = 1"),
                    &[],
                )
                .await?;
            persist_pg_audit(&pg_tx, &pg_schema_b, handoff).await?;
            pg_tx.commit().await?;
        }
        let proof_b = PgCommittedConflictProof::inspect_committed_pg(
            &mut pg_a,
            &pg_schema_b,
            handoff,
            &spec,
            &audit_key,
            Some(&PgRepairRowExpectation {
                pg_business_schema: pg_schema_b.clone(),
                key: pk_i64(1),
            }),
        )
        .await?;
        ensure!(matches!(
            applier
                .complete_handoff_and_mark_ack_ready(&apply_ctx, 4, &[proof_b])
                .await,
            Err(SyncError::ConflictPending(_))
        ));

        // Counterexample 2: proof from a second PG database in the SAME cluster.
        {
            let pg_tx = pg_c.transaction().await?;
            pg_tx
                .execute(
                    &format!("UPDATE \"{pg_schema_c}\".accounts SET col_b = 'mysql_b' WHERE id = 1"),
                    &[],
                )
                .await?;
            persist_pg_audit(&pg_tx, &pg_schema_c, handoff).await?;
            pg_tx.commit().await?;
        }
        let proof_c = PgCommittedConflictProof::inspect_committed_pg(
            &mut pg_c,
            &pg_schema_c,
            handoff,
            &spec,
            &audit_key,
            Some(&PgRepairRowExpectation {
                pg_business_schema: pg_schema_c.clone(),
                key: pk_i64(1),
            }),
        )
        .await?;
        ensure!(matches!(
            applier
                .complete_handoff_and_mark_ack_ready(&apply_ctx, 4, &[proof_c])
                .await,
            Err(SyncError::ConflictPending(_))
        ));

        // The managed schema and endpoint are correct, but the audit transaction repaired
        // the business table in the other schema. The configured business mapping must win.
        {
            let pg_tx = pg_a.transaction().await?;
            pg_tx.execute(
                &format!(r#"UPDATE "{pg_schema_b}".accounts SET col_b = 'mysql_b' WHERE id = 1"#),
                &[],
            ).await?;
            persist_pg_audit(&pg_tx, &pg_schema_a, handoff).await?;
            pg_tx.commit().await?;
        }
        let wrong_table_proof = PgCommittedConflictProof::inspect_committed_pg(
            &mut pg_a, &pg_schema_a, handoff, &spec, &audit_key,
            Some(&PgRepairRowExpectation { pg_business_schema: pg_schema_b.clone(), key: pk_i64(1) }),
        ).await?;
        ensure!(matches!(
            applier.complete_handoff_and_mark_ack_ready(&apply_ctx, 4, &[wrong_table_proof]).await,
            Err(SyncError::ConflictPending(_))
        ));

        // Verify MySQL rolled back completely on all mismatches: ack_ready=0, handoff_state unchanged, HWM=699.
        let mut check_conn = admin.get_conn().await?;
        ensure!(b_track_query_ack_ready(&mut check_conn, &apply_ctx.scope, &[700]).await?.is_empty());
        let state_row: Option<(String, u8)> = check_conn
            .exec_first(
                "SELECT handoff_state, pg_audit_synced FROM sync_conflict_handoff WHERE event_id = 700",
                (),
            )
            .await?;
        ensure!(state_row == Some(("REPAIRING".into(), 0)));
        ensure!(handoff.handoff_state == "REPAIRING");
        ensure!(applier.event_watermark("pipe-p14").await?.unwrap().event_id_high_watermark == 699);

        // Now complete using the authentic expected PG schema A.
        {
            let pg_tx = pg_a.transaction().await?;
            pg_tx
                .execute(
                    &format!("UPDATE \"{pg_schema_a}\".accounts SET col_b = 'mysql_b' WHERE id = 1"),
                    &[],
                )
                .await?;
            persist_pg_audit(&pg_tx, &pg_schema_a, handoff).await?;
            pg_tx.commit().await?;
        }
        let proof_a = PgCommittedConflictProof::inspect_committed_pg(
            &mut pg_a,
            &pg_schema_a,
            handoff,
            &spec,
            &audit_key,
            Some(&PgRepairRowExpectation {
                pg_business_schema: pg_schema_a.clone(),
                key: pk_i64(1),
            }),
        )
        .await?;
        let receipt = applier
            .complete_handoff_and_mark_ack_ready(&apply_ctx, 4, &[proof_a])
            .await?;
        ensure!(receipt.ack_ready_event_ids() == [700]);
        ensure!(applier.event_watermark("pipe-p14").await?.unwrap().event_id_high_watermark == 700);
        ensure!(b_track_query_ack_ready(&mut check_conn, &apply_ctx.scope, &[700]).await? == vec![700]);

        drop(check_conn);
        connector.close().await?;
        admin.close().await?;
        Ok(())
    }
    .await;

    drop(pg_c);
    let _ = pg_task_c.await;
    let _ = pg_a
        .batch_execute(&format!("DROP DATABASE IF EXISTS \"{pg_db_2}\""))
        .await;
    let _ = pg_a
        .batch_execute(&format!(
            "DROP SCHEMA IF EXISTS \"{pg_schema_a}\", \"{pg_schema_b}\" CASCADE"
        ))
        .await;
    drop(pg_a);
    let _ = pg_task_a.await;
    db.cleanup().await?;
    test_res
}

/// P1-1 real-DB test: legacy M2.5 4-column `sync_pipeline_state` upgrade path & counterexamples.
#[tokio::test]
async fn p1_1_legacy_4col_pipeline_state_migration_and_counterexamples() -> Result<()> {
    let db = IsolatedMySqlDb::create("p1_1").await?;
    let test_res = async {
        db.exec_ddl(
            "CREATE TABLE items (
                id BIGINT NOT NULL,
                val VARCHAR(128) NOT NULL,
                PRIMARY KEY (id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;
        let connector = db.connector().await?;
        let mgr = MySql55TargetSchemaManager::new(connector.clone(), &db.db_name)?;
        mgr.ensure_system_tables().await?;

        // Replace sync_pipeline_state with the exact legacy M2.5 4-column DDL and seed rows.
        db.exec_ddl(&format!("DROP TABLE `{TARGET_PIPELINE_STATE_TABLE}`"))
            .await?;
        db.exec_ddl(&format!(
            "CREATE TABLE `{TARGET_PIPELINE_STATE_TABLE}` (
                `pipeline_id` VARCHAR(128) NOT NULL,
                `source_generation` BIGINT UNSIGNED NOT NULL,
                `lease_epoch` BIGINT UNSIGNED NOT NULL,
                `fence_seq` BIGINT UNSIGNED NOT NULL DEFAULT 1,
                PRIMARY KEY (`pipeline_id`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
        ))
        .await?;
        let mut conn = connector.get_conn().await?;
        conn.query_drop(format!(
            "INSERT INTO `{TARGET_PIPELINE_STATE_TABLE}` \
             (`pipeline_id`, `source_generation`, `lease_epoch`, `fence_seq`) \
             VALUES ('pipe-leg-a', 4, 7, 12), ('pipe-leg-b', 0, 2, 5)"
        ))
        .await?;

        // 1. verify_system_tables & ensure_system_tables reject unmigrated legacy table with explicit message.
        for res in [mgr.verify_system_tables().await, mgr.ensure_system_tables().await] {
            ensure!(
                matches!(
                    &res,
                    Err(SyncError::SchemaMismatch(msg)) if msg.contains("migrate_legacy_pipeline_state")
                ),
                "expected explicit migrate_legacy_pipeline_state SchemaMismatch, got {res:?}"
            );
        }

        // 2. Counterexamples fail closed BEFORE any DDL and leave legacy table untouched:
        //    (a) invalid node IDs / same src==tgt / zero inbound_source_generation / duplicate pipeline_id
        for bad_spec in [
            LegacyPipelineStateMigration {
                pipeline_id: "pipe-leg-a".into(),
                source_node_id: " pg".into(),
                target_node_id: "mysql".into(),
                inbound_source_generation: 6,
            },
            LegacyPipelineStateMigration {
                pipeline_id: "pipe-leg-a".into(),
                source_node_id: "pg".into(),
                target_node_id: "mysql\0".into(),
                inbound_source_generation: 6,
            },
            LegacyPipelineStateMigration {
                pipeline_id: "pipe-leg-a".into(),
                source_node_id: "pg".into(),
                target_node_id: "pg".into(),
                inbound_source_generation: 6,
            },
            LegacyPipelineStateMigration {
                pipeline_id: "pipe-leg-a".into(),
                source_node_id: "pg".into(),
                target_node_id: "mysql".into(),
                inbound_source_generation: 0,
            },
        ] {
            ensure!(matches!(
                mgr.migrate_legacy_pipeline_state(&[bad_spec]).await,
                Err(SyncError::ConfigurationError(_))
            ));
        }
        let dup_a = LegacyPipelineStateMigration {
            pipeline_id: "pipe-leg-a".into(),
            source_node_id: "pg".into(),
            target_node_id: "mysql".into(),
            inbound_source_generation: 6,
        };
        ensure!(matches!(
            mgr.migrate_legacy_pipeline_state(&[dup_a.clone(), dup_a.clone()]).await,
            Err(SyncError::ConfigurationError(_))
        ));

        //    (b) unmapped legacy row ('pipe-leg-b' omitted)
        ensure!(matches!(
            mgr.migrate_legacy_pipeline_state(std::slice::from_ref(&dup_a)).await,
            Err(SyncError::SchemaMismatch(_))
        ));

        //    (c) pre-existing staging/backup table fails closed without modifying anything.
        let valid_b = LegacyPipelineStateMigration {
            pipeline_id: "pipe-leg-b".into(),
            source_node_id: "pg_b".into(),
            target_node_id: "mysql".into(),
            inbound_source_generation: 9,
        };
        db.exec_ddl("CREATE TABLE `sync_pipeline_state__n3_new` (id INT PRIMARY KEY) ENGINE=InnoDB")
            .await?;
        ensure!(matches!(
            mgr.migrate_legacy_pipeline_state(&[dup_a.clone(), valid_b.clone()]).await,
            Err(SyncError::SchemaMismatch(_))
        ));
        db.exec_ddl("DROP TABLE `sync_pipeline_state__n3_new`").await?;

        // Verify legacy table still has 4 columns and untouched 2 rows.
        let legacy_cols: Option<u64> = conn
            .query_first(
                "SELECT COUNT(*) FROM information_schema.COLUMNS \
                 WHERE BINARY TABLE_SCHEMA = BINARY DATABASE() \
                   AND BINARY TABLE_NAME = 'sync_pipeline_state'",
            )
            .await?;
        ensure!(legacy_cols == Some(4));

        // 3. Valid migration preserves lease_epoch, fence_seq, and effective source_generation.
        let report = mgr
            .migrate_legacy_pipeline_state(&[dup_a.clone(), valid_b.clone()])
            .await?;
        ensure!(report == LegacyPipelineStateMigrationReport::Migrated { rows_migrated: 2 });

        let temp_leftovers: Option<u64> = conn
            .query_first(
                "SELECT COUNT(*) FROM information_schema.TABLES \
                 WHERE BINARY TABLE_SCHEMA = BINARY DATABASE() \
                   AND TABLE_NAME IN ('sync_pipeline_state__n3_new', 'sync_pipeline_state__n3_bak')",
            )
            .await?;
        ensure!(temp_leftovers == Some(0));

        mgr.verify_system_tables().await?;
        mgr.ensure_system_tables().await?;

        let row_a = mgr
            .read_pipeline_state("pipe-leg-a", "pg")
            .await?
            .context("migrated pipe-leg-a")?;
        ensure!(
            row_a.target_node_id == "mysql"
                && row_a.source_generation == 6
                && row_a.lease_epoch == 7
                && row_a.fence_seq == 12
                && row_a.event_id_high_watermark == 0
                && row_a.holder_id.is_empty()
        );
        let row_b = mgr
            .read_pipeline_state("pipe-leg-b", "pg_b")
            .await?
            .context("migrated pipe-leg-b")?;
        ensure!(
            row_b.target_node_id == "mysql"
                && row_b.source_generation == 9
                && row_b.lease_epoch == 2
                && row_b.fence_seq == 5
                && row_b.event_id_high_watermark == 0
                && row_b.holder_id.is_empty()
        );

        // 4. Idempotent re-run returns AlreadyCanonical; conflicting target_node_id fails closed.
        let rerun = mgr
            .migrate_legacy_pipeline_state(&[dup_a, valid_b])
            .await?;
        ensure!(rerun == LegacyPipelineStateMigrationReport::AlreadyCanonical);
        ensure!(matches!(
            mgr.migrate_legacy_pipeline_state(&[LegacyPipelineStateMigration {
                pipeline_id: "pipe-leg-a".into(),
                source_node_id: "pg".into(),
                target_node_id: "other_mysql".into(),
                inbound_source_generation: 6,
            }])
            .await,
            Err(SyncError::SchemaMismatch(_))
        ));

        // 5. Live MySql55TargetApplier works seamlessly after migration.
        let (mapping, cols) = GuardedTargetMapping::inspect_ordered(
            &connector.metadata(),
            "items",
            &db.db_name,
            "items",
            vec!["id".into(), "val".into()],
        )
        .await?;
        let spec = MySqlTargetTableSpec::new(mapping, cols, vec![])?;
        let applier = MySql55TargetApplier::new(
            connector.clone(),
            &db.db_name,
            "mysql",
            "holder-migrated",
            vec![spec],
        )?;
        let scope = EventScope {
            pipeline_id: "pipe-leg-a".into(),
            source_node_id: "pg".into(),
            source_generation: 6,
        };
        let next_epoch = applier.advance_lease_epoch(&scope, "holder-migrated").await?;
        ensure!(next_epoch == LeaseEpoch(8));
        let apply_ctx = ApplyContext {
            scope: scope.clone(),
            lease_epoch: next_epoch,
        };
        let ev = OutboxEvent {
            event_id: 55,
            source_generation: 6,
            origin_node_id: None,
            table_name: "items".into(),
            op_type: OpType::Insert,
            old_pk: None,
            new_pk: Some(pk_i64(55)),
            old_row_payload: None,
            new_row_payload: None,
            causality: None,
            created_at: Utc::now(),
        };
        let mut values = IndexMap::new();
        values.insert("val".into(), SyncValue::String("migrated_ok".into()));
        let batch = ApplyBatch::new(
            scope,
            vec![ev],
            vec![EventChangeMapping {
                source_key: AffectedKey {
                    table_name: "items".into(),
                    pk: pk_i64(55),
                },
                change: ChangeRow {
                    table_name: "items".into(),
                    op_type: OpType::Insert,
                    pk_values: vec![SyncValue::I64(55)],
                    values,
                },
                source_event_ids: vec![55],
            }],
        )?;
        let committed = applier.apply_batch(&apply_ctx, &batch).await?;
        ensure!(committed.event_ids() == [55]);
        let item_val: Option<String> = conn
            .query_first("SELECT val FROM items WHERE id = 55")
            .await?;
        ensure!(item_val.as_deref() == Some("migrated_ok"));
        ensure!(
            applier
                .event_watermark("pipe-leg-a")
                .await?
                .unwrap()
                .event_id_high_watermark
                == 55
        );

        let latest_a = mgr.read_pipeline_state("pipe-leg-a", "pg").await?.unwrap();
        ensure!(latest_a.lease_epoch == 8);
        ensure!(matches!(
            mgr.rollback_legacy_pipeline_state(&BTreeMap::from([("pipe-leg-a".into(), 5)])).await,
            Err(SyncError::SchemaMismatch(_))
        ));
        let local_generations = BTreeMap::from([("pipe-leg-a".into(), 5), ("pipe-leg-b".into(), 7)]);
        ensure!(mgr.rollback_legacy_pipeline_state(&local_generations).await? == 2);
        let legacy: Vec<(String, u64, u64, u64)> = conn.query(
            "SELECT pipeline_id, source_generation, lease_epoch, fence_seq FROM sync_pipeline_state ORDER BY pipeline_id",
        ).await?;
        ensure!(legacy == vec![
            ("pipe-leg-a".into(), 5, latest_a.lease_epoch, latest_a.fence_seq),
            ("pipe-leg-b".into(), 7, 2, 5),
        ]);
        let archived: Option<(u64, u64)> = conn.query_first(
            "SELECT source_generation, event_id_high_watermark FROM sync_pipeline_state__n3_rollback WHERE pipeline_id = 'pipe-leg-a'",
        ).await?;
        ensure!(archived == Some((6, 55)));

        drop(conn);
        connector.close().await?;
        Ok(())
    }
    .await;
    db.cleanup().await?;
    test_res
}
