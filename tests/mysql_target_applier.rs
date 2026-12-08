//! Milestone 3 C-track integration tests against real MySQL 5.5.62 (and PostgreSQL 18.7 for
//! unified conflict audit verification).
//!
//! Covers PLAN §3.5, Cross-track Contracts 1 & 2, and M2.5 carry-over items (a, b, c).

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use bifrost::config::{DbDriver, NodeConfig, SecretString, TlsMode};
use bifrost::connectors::mysql55::{
    MySql55Connector,
    applier::{
        ApplierFault, BidirectionalApplyOptions, MySql55TargetApplier, MySqlTargetTableSpec,
        compute_resolution_id, compute_topological_order, read_target_row_version,
        seed_target_row_version,
    },
    apply_guard::{
        GuardedApplyTxn, GuardedTargetMapping, GuardedWrite, ResolvedExternalColumns,
        build_non_key_columns_from_row_payload,
    },
    target_schema::{
        APPLIED_EVENTS_TABLE, CONFLICT_HANDOFF_TABLE, MySql55TargetSchemaManager,
        TARGET_PIPELINE_STATE_TABLE, TargetRowVersionRecord,
    },
};
use bifrost::core::conflict::{
    AuditKey, ClockEvidence, ConflictAuditKey, ConflictAuditRecord, ConflictAuditState,
    ConflictDetectType, ConflictPolicy, ConflictResolution, ConflictResolveType, ConflictType,
    EventCausality, KeyVersionEvidence, NodePriority, PeerImageEvidence, RowVersion,
};
use bifrost::core::errors::SyncError;
use bifrost::core::metadata::MappingFingerprint;
use bifrost::core::models::{
    AckedEvents, AffectedKey, ApplyBatch, ApplyContext, BidirectionalApplyBatch,
    BidirectionalApplyContext, ChangeRow, EventChangeMapping, EventScope, LeaseEpoch, OpType,
    OutboxEvent, PkComponent, PkPayload, SyncValue,
};
use bifrost::core::row_payload::{
    RowColumn, RowColumnValue, RowPayload, RowPayloadLimits, RowTypeTag,
};
use bifrost::core::traits::{DbConnector, TargetApplier};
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
        })
    }

    async fn connector(&self) -> Result<MySql55Connector> {
        let conn = MySql55Connector::new(self.node_config.clone())?;
        conn.connect().await?;
        Ok(conn)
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
    let db = IsolatedMySqlDb::create("idemp").await?;
    let test_res = async {
        db.exec_ddl(
            "CREATE TABLE items (
                id BIGINT NOT NULL,
                val VARCHAR(128) NOT NULL,
                PRIMARY KEY (id)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;
        db.exec_ddl(
            "CREATE TABLE local_capture_log (
                seq BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
                item_id BIGINT NOT NULL,
                op CHAR(1) NOT NULL,
                origin VARCHAR(64) NULL
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin",
        )
        .await?;
        // Local business trigger that suppresses when @bifrost_applying = 1.
        db.exec_ddl(
            "CREATE TRIGGER trg_items_ai AFTER INSERT ON items FOR EACH ROW
             BEGIN
                IF COALESCE(@bifrost_applying, 0) = 0 THEN
                    INSERT INTO local_capture_log (item_id, op, origin)
                    VALUES (NEW.id, 'I', @bifrost_origin_node);
                END IF;
             END",
        )
        .await?;
        db.exec_ddl(
            "CREATE TRIGGER trg_items_au AFTER UPDATE ON items FOR EACH ROW
             BEGIN
                IF COALESCE(@bifrost_applying, 0) = 0 THEN
                    INSERT INTO local_capture_log (item_id, op, origin)
                    VALUES (NEW.id, 'U', @bifrost_origin_node);
                END IF;
             END",
        )
        .await?;

        let connector = db.connector().await?;
        let mgr = MySql55TargetSchemaManager::new(connector.clone(), &db.db_name)?;
        mgr.ensure_system_tables().await?;

        let fp = MappingFingerprint([0x11; 32]);
        let inspector = connector.metadata();
        let mapping =
            GuardedTargetMapping::inspect(&inspector, "items", &db.db_name, "items", fp).await?;
        let spec = MySqlTargetTableSpec::new(mapping, vec!["id".into(), "val".into()], vec![])?;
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
                        new_version: 1,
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
        let mut check_conn = connector.get_conn().await?;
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

        // Loop suppression proof: local_capture_log must have 0 rows!
        let cap_count: Option<u64> = check_conn
            .query_first("SELECT COUNT(*) FROM local_capture_log")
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
            .query_first("SELECT COUNT(*) FROM local_capture_log WHERE item_id = 999")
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
            policies,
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
        let fp_c = MappingFingerprint([0x22; 32]);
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

        let p_map =
            GuardedTargetMapping::inspect(&inspector, "parents", &db.db_name, "parents", fp_p)
                .await?;
        let c_map =
            GuardedTargetMapping::inspect(&inspector, "children", &db.db_name, "children", fp_c)
                .await?;
        let p_spec =
            MySqlTargetTableSpec::new(p_map.clone(), vec!["id".into(), "code".into()], vec![])?;
        let c_spec = MySqlTargetTableSpec::new(
            c_map.clone(),
            vec!["id".into(), "parent_id".into(), "label".into()],
            vec!["parents".into()],
        )?;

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
    let db = IsolatedMySqlDb::create("cols").await?;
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

        let fp = MappingFingerprint([0x55; 32]);
        let inspector = connector.metadata();
        let mapping =
            GuardedTargetMapping::inspect(&inspector, "rich_rows", &db.db_name, "rich_rows", fp)
                .await?;
        let mapped_cols: Vec<String> = vec![
            "id", "u_max", "active", "amount", "ratio", "note", "raw_bin", "big_doc", "d_val",
            "dt_val", "ts_val",
        ]
        .into_iter()
        .map(String::from)
        .collect();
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

/// M2.5 carry-over item (b) M4 + Cross-track Contract 1:
/// MySQL commits conflict resolution with `ack_ready = 0`, process crashes (all in-memory state
/// dropped), restarts from durable tables only, finishes peer repair + real PostgreSQL 18.7
/// `sync_conflict_audit` write, then marks `ack_ready = 1` under the locked InnoDB fence and
/// passes the exact B-track `PgAcker` `ack_ready = 1` query.
#[tokio::test]
async fn conflict_resolution_crash_recovery_m4_and_pg_unified_audit() -> Result<()> {
    let db = IsolatedMySqlDb::create("m4").await?;
    let local = PocDbConfig::from_env();
    let pg_schema = format!("{}_pg", db.db_name);

    // Connect to real PostgreSQL 18.7 to persist unified `sync_conflict_audit`.
    let pg_dsn = format!(
        "host={} port={} dbname={} user={} password={}",
        local.pg_host, local.pg_port, local.pg_database, local.pg_user, local.pg_password
    );
    let (pg_client, pg_conn) = tokio_postgres::connect(&pg_dsn, tokio_postgres::NoTls)
        .await
        .context("connect to PostgreSQL 18.7 for unified conflict audit")?;
    let pg_task = tokio::spawn(async move {
        let _ = pg_conn.await;
    });
    pg_client
        .batch_execute(&format!(
            "CREATE SCHEMA \"{pg_schema}\";
             CREATE TABLE \"{pg_schema}\".sync_conflict_audit (
                 resolution_id BYTEA PRIMARY KEY,
                 pipeline_id TEXT NOT NULL,
                 table_name TEXT NOT NULL,
                 policy_version BIGINT NOT NULL,
                 audit_state TEXT NOT NULL,
                 recorded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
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
        db.exec_ddl("INSERT INTO accounts (id, col_a, col_b) VALUES (1, 'orig_a', 'mysql_b')")
            .await?;

        let connector = db.connector().await?;
        let mgr = MySql55TargetSchemaManager::new(connector.clone(), &db.db_name)?;
        mgr.ensure_system_tables().await?;

        let fp = MappingFingerprint([0x66; 32]);
        let inspector = connector.metadata();
        let mapping =
            GuardedTargetMapping::inspect(&inspector, "accounts", &db.db_name, "accounts", fp)
                .await?;
        let spec = MySqlTargetTableSpec::new(
            mapping,
            vec!["id".into(), "col_a".into(), "col_b".into()],
            vec![],
        )?;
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

        // Seed MySQL target row version: local_version = 2 (MySQL concurrently modified col_b -> 'mysql_b').
        let orig_row = make_row_payload(
            fp,
            vec![
                (RowTypeTag::I64, RowColumnValue::Inline(b"1".to_vec())),
                (RowTypeTag::Text, RowColumnValue::Inline(b"orig_a".to_vec())),
                (RowTypeTag::Text, RowColumnValue::Inline(b"orig_b".to_vec())),
            ],
        );
        let mysql_cur_row = make_row_payload(
            fp,
            vec![
                (RowTypeTag::I64, RowColumnValue::Inline(b"1".to_vec())),
                (RowTypeTag::Text, RowColumnValue::Inline(b"orig_a".to_vec())),
                (RowTypeTag::Text, RowColumnValue::Inline(b"mysql_b".to_vec())),
            ],
        );
        let mysql_cur_bytes = mysql_cur_row.encode(RowPayloadLimits::UNBOUNDED)?;
        let pk1_bytes = pk_i64(1).encode()?;
        seed_target_row_version(
            &connector,
            &db.db_name,
            &TargetRowVersionRecord {
                pipeline_id: "pipe-m4".into(),
                table_name: "accounts".into(),
                key_digest: Sha256::digest(&pk1_bytes).into(),
                key_payload: pk1_bytes.clone(),
                local_generation: 4,
                local_version: 2,
                peer_generation: 3,
                peer_version: 1,
                is_tombstone: false,
                mapping_fingerprint: fp.0,
                row_digest: Sha256::digest(&mysql_cur_bytes).into(),
                row_payload: Some(mysql_cur_bytes),
                last_origin_node_id: "mysql".into(),
                last_event_timestamp_ms: 1_700_000_000_000,
            },
        )
        .await?;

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
        ensure!(out.pending_handoffs[0].mysql_applied);

        // Verify MySQL row already has merged columns (col_a='pg_a', col_b='mysql_b').
        let mut check_conn = connector.get_conn().await?;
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
            vec![spec],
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

        // Construct Converged PG conflict audit record.
        let audit_rec = ConflictAuditRecord {
            resolution_id: handoff.resolution_id,
            pipeline_id: "pipe-m4".into(),
            table_name: "accounts".into(),
            keys: vec![ConflictAuditKey {
                redacted_key_id: audit_key.redact("accounts", &pk1_bytes),
                candidates: BTreeMap::from([
                    ("pg".into(), RowVersion { generation: 3, version: 2 }),
                    ("mysql".into(), RowVersion { generation: 4, version: 2 }),
                ]),
            }],
            policy_version: 1,
            policy: default_policy("mysql"),
            conflict_type: ConflictType::ConcurrentUpdate,
            resolution: ConflictResolution::Merge,
            state: ConflictAuditState::Converged,
            operator: None,
            recorded_at: Utc::now(),
            updated_at: Utc::now(),
        };

        // Fail-closed: cannot mark ack_ready = 1 before peer repair is recorded!
        ensure!(matches!(
            applier_restarted
                .complete_handoff_and_mark_ack_ready(
                    &apply_ctx,
                    4,
                    &[700],
                    std::slice::from_ref(&audit_rec),
                )
                .await,
            Err(SyncError::ConflictPending(_))
        ));

        // Step 1 of recovery: peer (PG) repair completes; ack_ready must STILL be 0.
        applier_restarted
            .record_peer_repair_completed(&apply_ctx, 700, handoff.resolution_id)
            .await?;
        let ready_mid = b_track_query_ack_ready(&mut check_conn, &apply_ctx.scope, &[700]).await?;
        ensure!(ready_mid.is_empty(), "ack_ready must remain 0 until PG audit completes");

        // Fail-closed: non-Converged PG audit record must be rejected!
        let mut non_converged = audit_rec.clone();
        non_converged.state = ConflictAuditState::Repairing {
            repaired_node: Some("mysql".into()),
        };
        ensure!(matches!(
            applier_restarted
                .complete_handoff_and_mark_ack_ready(&apply_ctx, 4, &[700], &[non_converged])
                .await,
            Err(SyncError::ConflictPending(_))
        ));

        // Step 2 of recovery: persist unified conflict audit in real PostgreSQL 18.7!
        pg_client
            .execute(
                &format!(
                    "INSERT INTO \"{pg_schema}\".sync_conflict_audit \
                     (resolution_id, pipeline_id, table_name, policy_version, audit_state) \
                     VALUES ($1, $2, $3, $4, 'converged')"
                ),
                &[
                    &handoff.resolution_id.as_slice(),
                    &audit_rec.pipeline_id,
                    &audit_rec.table_name,
                    &(audit_rec.policy_version as i64),
                ],
            )
            .await?;
        let pg_state: String = pg_client
            .query_one(
                &format!(
                    "SELECT audit_state FROM \"{pg_schema}\".sync_conflict_audit WHERE resolution_id = $1"
                ),
                &[&handoff.resolution_id.as_slice()],
            )
            .await?
            .get(0);
        ensure!(pg_state == "converged");

        // Step 3 of recovery: complete handoff under MySQL fence -> sets ack_ready = 1 and issues receipt!
        let final_receipt = applier_restarted
            .complete_handoff_and_mark_ack_ready(&apply_ctx, 4, &[700], &[audit_rec])
            .await?;
        ensure!(final_receipt.ack_ready_event_ids() == [700]);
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

/// Cross-track Contract 2 (GAP-04): MySQL target fenced cleanup + unforgeable receipt isomorphic
/// with A-track `ff18477` `cleanup.rs`, plus dead-letter persistence under the same fence.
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

        let fp = MappingFingerprint([0x33; 32]);
        let mapping = GuardedTargetMapping::inspect(
            &connector.metadata(),
            "ledger",
            &db.db_name,
            "ledger",
            fp,
        )
        .await?;
        let spec =
            MySqlTargetTableSpec::new(mapping, vec!["id".into(), "note".into()], vec![])?;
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
        let live_server_id: u64 = conn
            .query_first("SELECT CAST(@@GLOBAL.server_id AS UNSIGNED)")
            .await?
            .context("missing @@GLOBAL.server_id")?;

        // Fail-closed 1: attempting to purge event 300 (ack_ready = 0) MUST fail!
        let bad_acked = AckedEvents::new(ctx.clone(), 7, vec![100, 300])?;
        ensure!(matches!(
            applier.purge_applied_events(&ctx, &bad_acked).await,
            Err(SyncError::ConflictPending(_))
        ));
        let count_still_3: Option<u64> = conn
            .query_first("SELECT COUNT(*) FROM sync_applied_events")
            .await?;
        ensure!(count_still_3 == Some(3), "failed purge must roll back completely");

        // Fail-closed 2: stale lease_epoch MUST fail with LeaseLost!
        let stale_ctx = ApplyContext {
            scope: scope.clone(),
            lease_epoch: LeaseEpoch(epoch.0 + 5),
        };
        let stale_acked = AckedEvents::new(stale_ctx.clone(), 7, vec![100, 200])?;
        ensure!(matches!(
            applier.purge_applied_events(&stale_ctx, &stale_acked).await,
            Err(SyncError::LeaseLost(_))
        ));

        // Happy path: purge exact proven ack_ready=1 IDs [100, 200].
        let acked = AckedEvents::new(ctx.clone(), 7, vec![100, 200])?;
        let receipt = applier.purge_applied_events(&ctx, &acked).await?;
        ensure!(receipt.context() == &ctx);
        ensure!(receipt.server_id() == live_server_id);
        ensure!(receipt.host() == db.node_config.host);
        ensure!(receipt.port() == db.node_config.port);
        ensure!(receipt.database_name() == db.db_name);
        ensure!(receipt.managed_schema() == db.db_name);
        ensure!(receipt.node_id() == "mysql");
        ensure!(receipt.target_fence_seq() > 0);
        ensure!(receipt.deleted_applied_rows() == 2);
        ensure!(receipt.cleaned_event_ids() == [100, 200]);

        // Remaining dedup ledger contains ONLY 300, and high watermark is STILL 300!
        let rem: Vec<u64> = conn
            .query("SELECT event_id FROM sync_applied_events ORDER BY event_id")
            .await?;
        ensure!(rem == vec![300]);
        let wm = applier.event_watermark("pipe-clean").await?.unwrap();
        ensure!(
            wm.event_id_high_watermark == 300,
            "GAP-04 cleanup must NEVER lower event_id_high_watermark"
        );

        // Idempotent retry of cleanup returns deleted_applied_rows = 0 and succeeds.
        let retry_receipt = applier.purge_applied_events(&ctx, &acked).await?;
        ensure!(retry_receipt.deleted_applied_rows() == 0);
        ensure!(retry_receipt.cleaned_event_ids() == [100, 200]);

        // Fenced dead-letter write + retry attempt increment + stale-fence rejection.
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
