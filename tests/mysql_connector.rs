//! Milestone 2 acceptance against the local MySQL 5.5.62 PoC container.

use std::{
    collections::BTreeMap,
    num::NonZeroUsize,
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

static NEXT_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_test_token() -> Result<u128> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let seq = NEXT_TEST_SEQ.fetch_add(1, Ordering::Relaxed) as u128;
    Ok((now & !0xffff) ^ (seq << 20) ^ seq)
}

use anyhow::{Context, Result, ensure};
use bifrost::config::{
    DbDriver, InstallCredentialsConfig, LargeColumns, NodeConfig, PayloadConfig, SecretString,
    SyncConfig, SyncMode, TableConfig, TlsMode,
};
use bifrost::connectors::mysql55::{
    CapturePools, MySql55Connector,
    acker::{AckerConfig, MySql55Acker, OutboxStatus},
    apply_guard::{
        ApplyStatement, GuardFault, GuardedApplyTxn, GuardedTargetMapping, GuardedWrite,
        execute_guarded_statement, execute_guarded_statement_with_fault,
        execute_guarded_transaction_with_fault,
    },
    dialect::{
        BIDIRECTIONAL_OUTBOX_COLUMNS, CAPTURE_VERSIONS_TABLE, MySql55Dialect, MySql55RowLayout,
        OUTBOX_META_TABLE, OUTBOX_TABLE, PIPELINE_STATE_TABLE, TRIGGER_REGISTRY_TABLE,
    },
    reader::{MySql55Reader, MySql55ReaderConfig},
    trigger::{
        BidirectionalCapture, CaptureMode, CaptureUpgradePlan, ConfiguredCaptureTables,
        InstalledCapture, LegacyOutboxPolicy, TriggerError, TriggerLifecycleFault, TriggerManager,
    },
};
use bifrost::connectors::postgres::{
    MySqlEndpointIdentity, PgApplierTableSpec, PgEndpointIdentity, PgPoolManager, PgTargetApplier,
    PostgresConnector,
    schema::{
        APPLIED_EVENTS_TABLE as PG_APPLIED_EVENTS_TABLE,
        PIPELINE_STATE_TABLE as PG_PIPELINE_STATE_TABLE, quote_pg_identifier,
        quote_qualified_pg_table,
    },
};
use bifrost::core::conflict::{
    AuditKey, ConflictDetectType, ConflictPolicy, ConflictResolveType, EventCausality,
    KeyVersionEvidence, NodePriority, PeerImageEvidence,
};
use bifrost::core::errors::{SyncError, TransactionKind};
use bifrost::core::metadata::{
    MappingFingerprint, MysqlPayloadBudget, PrimaryKeyGeneration, TableSchema,
    VerifiedMysqlPacketBudget,
};
use bifrost::core::models::{
    AffectedKey, ApplyBatch, ApplyContext, ApplyStats, BidirectionalApplyBatch,
    BidirectionalApplyContext, ChangeRow, CommittedEvents, EventChangeMapping, EventIdentity,
    EventScope, LeaseEpoch, OpType, OutboxEvent, PkComponent, PkPayload, RowPayload, RowVersion,
    SyncValue,
};
use bifrost::core::row_payload::{
    ExternalColumnRead, RowColumn, RowColumnValue, RowPayloadLimits, RowTypeTag,
};
use bifrost::core::traits::{DbConnector, DdlDialect, SchemaInspector, SourceReader};
use bifrost::poc::PocDbConfig;
use mysql_async::{Conn, OptsBuilder, Params, Pool, PoolConstraints, PoolOpts, prelude::Queryable};
use sha2::{Digest, Sha256};

const GENERATION: u64 = 7;

#[tokio::test]
async fn mysql55_connector() -> Result<()> {
    mysql_fixture(false).await
}

#[tokio::test]
async fn mysql55_bidirectional_connector() -> Result<()> {
    mysql_fixture(true).await
}

#[tokio::test]
async fn mysql55_capture_lifecycle_crash_recovery() -> Result<()> {
    exercise_capture_lifecycle_crash_recovery().await
}

#[tokio::test]
async fn mysql55_packet_budget_and_large_payloads() -> Result<()> {
    exercise_packet_budget_and_large_payloads().await
}

async fn mysql_fixture(bidirectional: bool) -> Result<()> {
    let local = PocDbConfig::from_env();
    ensure!(
        matches!(local.mysql_host.as_str(), "127.0.0.1" | "localhost" | "::1"),
        "acceptance requires a loopback MySQL server"
    );
    let mut admin = Conn::new(
        OptsBuilder::default()
            .ip_or_hostname(local.mysql_host.clone())
            .tcp_port(local.mysql_port)
            .prefer_socket(false)
            .user(Some("root"))
            .pass(Some(local.mysql_root_password.clone())),
    )
    .await
    .map_err(|_| anyhow::anyhow!("connect to the local MySQL admin account"))?;
    let version: Option<String> = admin.query_first("SELECT VERSION()").await?;
    ensure!(
        version.as_deref() == Some("5.5.62"),
        "expected the MySQL 5.5.62 fixture"
    );

    let timestamp = unique_test_token()?;
    let schema = format!(
        "bifrost_m25_connector_{:x}{timestamp:x}",
        std::process::id()
    );
    let quoted = MySql55Dialect.quote_identifier(&schema)?;
    admin
        .query_drop(format!("CREATE DATABASE {quoted} CHARACTER SET utf8mb4"))
        .await?;
    let result = with_runtime_account(
        &mut admin,
        &local,
        &schema,
        &quoted,
        timestamp,
        bidirectional,
    )
    .await;
    let cleanup = admin.query_drop(format!("DROP DATABASE {quoted}")).await;
    finish_fixture(
        result,
        cleanup.context("drop dedicated MySQL acceptance schema"),
    )
}

async fn with_runtime_account(
    admin: &mut Conn,
    local: &PocDbConfig,
    schema: &str,
    quoted_schema: &str,
    timestamp: u128,
    bidirectional: bool,
) -> Result<()> {
    let username = format!("bf{:014x}", timestamp & 0x00ff_ffff_ffff_ffff);
    let password: String = admin
        .query_first("SELECT REPLACE(UUID(), '-', '')")
        .await?
        .context("generate fixture credential")?;
    ensure!(
        password.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid fixture credential"
    );
    let account = format!("'{username}'@'%'");
    admin
        .query_drop(format!("CREATE USER {account} IDENTIFIED BY '{password}'"))
        .await
        .map_err(|_| anyhow::anyhow!("create dedicated MySQL acceptance account"))?;

    let config = node_config(local, schema, username, password);
    let result = async {
        admin
            .query_drop(format!(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON {quoted_schema}.* TO {account}"
            ))
            .await?;
        if bidirectional {
            exercise_bidirectional_fixture(config, admin, local, schema, quoted_schema, timestamp)
                .await
        } else {
            exercise_connector(config, schema).await
        }
    }
    .await;
    let cleanup = admin.query_drop(format!("DROP USER {account}")).await;
    finish_fixture(
        result,
        cleanup.context("drop dedicated MySQL acceptance account"),
    )
}

async fn exercise_bidirectional_fixture(
    config: NodeConfig,
    admin: &mut Conn,
    local: &PocDbConfig,
    schema: &str,
    quoted_schema: &str,
    timestamp: u128,
) -> Result<()> {
    let writer = format!("bw{:014x}", timestamp & 0x00ff_ffff_ffff_ffff);
    let password: String = admin
        .query_first("SELECT REPLACE(UUID(), '-', '')")
        .await?
        .context("generate writer fixture credential")?;
    ensure!(password.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let account = format!("'{writer}'@'%'");
    admin
        .query_drop(format!("CREATE USER {account} IDENTIFIED BY '{password}'"))
        .await
        .map_err(|_| anyhow::anyhow!("create dedicated writer fixture account"))?;
    let other_pool_config = config.clone();
    let result = async {
        let connector = MySql55Connector::new(config)?;
        connector.connect().await?;
        let mut install = connector.installation_conn().await?;
        for ddl in MySql55Dialect.create_system_tables_sql(schema)? {
            install.query_drop(ddl).await?;
        }
        let inspector = connector.metadata();
        for table in [OUTBOX_TABLE, OUTBOX_META_TABLE, TRIGGER_REGISTRY_TABLE] {
            ensure!(inspector.inspect_table(schema, table).await?.storage_engine.as_deref() == Some("InnoDB"));
        }
        install.query_drop("CREATE TABLE items (id BIGINT AUTO_INCREMENT PRIMARY KEY, label VARCHAR(20), note VARCHAR(20), body LONGBLOB) ENGINE=InnoDB").await?;
        install.query_drop("CREATE TABLE peer_items (id BIGINT NOT NULL PRIMARY KEY, label VARCHAR(20), note VARCHAR(20)) ENGINE=InnoDB").await?;
        admin.query_drop(format!("GRANT SELECT, INSERT, UPDATE, DELETE ON {quoted_schema}.items TO {account}")).await?;

        let table = inspector.preflight_table(schema, "items").await?;
        let payload = PayloadConfig { large_columns: LargeColumns::ExternalDigest, max_inline_row_bytes: 140, external_read_chunk_bytes: 37 };
        let fingerprint = MappingFingerprint([0xb5; 32]);
        let mut sync = SyncConfig::load_from_str(include_str!("../config.example.toml"))?;
        sync.pipeline.id = schema.into();
        sync.pipeline.source = "mysql".into();
        sync.pipeline.mode = SyncMode::Bidirectional;
        sync.payload = payload.clone();
        ensure!(inspector.inspect_primary_key_generation(schema, "items").await?.generated_columns == ["id"]);
        let peer_key = PrimaryKeyGeneration { generated_columns: vec!["id".into()] };
        let budget = MysqlPayloadBudget { encoded_row_bytes: 140, trigger_intermediate_bytes: 4096, outbox_packet_bytes: 8192, external_read_packet_bytes: Some(101), target_write_packet_bytes: 4096 };
        ensure!(matches!(inspector.check_bidirectional_preflight(&sync, &table, &peer_key, budget).await, Err(SyncError::ConfigurationError(_))));
        sync.pipeline.acknowledge_shared_pk_collision_risk = true;
        let verified_budget = inspector.check_bidirectional_preflight(&sync, &table, &peer_key, budget).await?;
        let layout = MySql55RowLayout::new(&table, &["id", "label", "note", "body"], fingerprint, payload, verified_budget)?;
        ensure!(matches!(inspector.check_bidirectional_preflight(&sync, &table, &peer_key, MysqlPayloadBudget { target_write_packet_bytes: u64::MAX, ..budget }).await, Err(SyncError::PayloadLimitExceeded(_))));

        let scope = EventScope { pipeline_id: schema.into(), source_node_id: "mysql".into(), source_generation: GENERATION };
        let capture = BidirectionalCapture { layout: layout.clone(), peer_node_id: "pg".into(), apply_username: writer.clone(), pools: CapturePools::new(&connector, &connector) };
        let manager = TriggerManager::new(schema)?.with_bidirectional_capture(capture.clone());
        let installed = exercise_capture_migration(&manager, &mut install, &table, &scope).await?;
        install
            .exec_drop(
                format!(
                    "INSERT INTO {PIPELINE_STATE_TABLE} \
                     (`pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, \
                      `event_id_high_watermark`, `lease_epoch`, `holder_id`, `fence_seq`, `updated_at`) \
                     VALUES (?, ?, ?, ?, 0, 1, 'test-holder', 1, UTC_TIMESTAMP()) \
                     ON DUPLICATE KEY UPDATE `target_node_id` = VALUES(`target_node_id`), \
                     `source_generation` = VALUES(`source_generation`), `lease_epoch` = VALUES(`lease_epoch`), \
                     `updated_at` = UTC_TIMESTAMP()"
                ),
                (schema, &scope.source_node_id, "pg", scope.source_generation),
            )
            .await?;
        ensure!(inspector.inspect_table(schema, CAPTURE_VERSIONS_TABLE).await?.storage_engine.as_deref() == Some("InnoDB"));
        // M6: a bidirectional manager refuses an external connection; capture DDL runs only
        // through the capture's own write connector and yields the reader handle.
        ensure!(matches!(
            manager.install(&mut install, &table, &scope).await,
            Err(error) if matches!(error.cause, TriggerError::Sync(SyncError::ConfigurationError(_)))
        ));
        let items_installed = manager.install_capture(&table, &scope).await?;
        ensure!(installed.len() == 3 && items_installed.trigger_names() == installed.as_slice());
        let incompatible = TriggerManager::new(schema)?.with_bidirectional_capture(BidirectionalCapture { peer_node_id: "other".into(), ..capture.clone() });
        ensure!(matches!(incompatible.verify_capture(&table, &scope).await, Err(TriggerError::Conflict(_))));
        install.query_drop("CREATE TABLE nested_items (id BIGINT PRIMARY KEY) ENGINE=InnoDB").await?;
        let nested_table = inspector.preflight_table(schema, "nested_items").await?;
        let nested_payload = PayloadConfig { max_inline_row_bytes: 64 * 1024 * 1024, ..PayloadConfig::default() };
        let nested_layout = MySql55RowLayout::new(&nested_table, &["id"], fingerprint, nested_payload, verified_budget)?;
        let nested_installed = TriggerManager::new(schema)?.with_bidirectional_capture(BidirectionalCapture { layout: nested_layout.clone(), ..capture.clone() })
            .install_capture(&nested_table, &scope).await?;
        verify_packet_budget_binding(&connector, other_pool_config, schema, &table, &items_installed, (&sync, &peer_key, budget, fingerprint)).await?;
        install.query_drop("CREATE TRIGGER fixture_nested BEFORE UPDATE ON items FOR EACH ROW BEGIN IF NEW.note = 'nested' THEN INSERT INTO nested_items VALUES (NEW.id); END IF; END").await?;

        let absent_key = AuditKey::for_pipeline(&[0x42_u8; 32], schema)?;
        let context = BidirectionalApplyContext::new(ApplyContext { scope: scope.clone(), lease_epoch: LeaseEpoch(1) }, "pg".into())?
            .with_target_authority(4, absent_key)?;
        let lease = connector.acquire_lease(schema).await?;
        let source = connector.source_reader(MySql55ReaderConfig::new(schema, GENERATION).with_installed_capture(&items_installed).with_installed_capture(&nested_installed), context.apply_context().clone(), lease, 1).await?;
        let mut business = connector.get_conn().await?;
        let target_table_schema = inspector.preflight_table(schema, "peer_items").await?;
        let writer_options = OptsBuilder::default().ip_or_hostname(&local.mysql_host).tcp_port(local.mysql_port)
            .prefer_socket(false).db_name(Some(schema)).user(Some(writer)).pass(Some(password));
        verify_paired_packet_budget(&source, &context, &mut business).await?;
        let writer_pool = Pool::new(writer_options.pool_opts(PoolOpts::new().with_constraints(PoolConstraints::new(1, 1).unwrap())));
        let outcome = exercise_bidirectional_capture(
            &source,
            &context,
            (&mut *admin, &connector, &target_table_schema),
            &mut business,
            &writer_pool,
            fingerprint,
        )
        .await;
        drop(business);
        drop(install);
        writer_pool.disconnect().await?;
        let released = source.release().await;
        finish_fixture(outcome, released.context("release the fixture source lease"))?;
        connector.close().await?;
        println!("verified MySQL 5.5 bidirectional binary capture, origin guard, lease and external version proof");
        Ok(())
    }.await;
    let cleanup = admin.query_drop(format!("DROP USER {account}")).await;
    finish_fixture(
        result,
        cleanup.context("drop dedicated writer fixture account"),
    )
}

/// M6: budgets are bound to the pipeline and to the actual read/write connectors. Capture DDL runs
/// only through the capture's write connector, and readers are built only from installed captures
/// whose read connector is the reader itself.
async fn verify_packet_budget_binding(
    connector: &MySql55Connector,
    other_pool_config: NodeConfig,
    schema: &str,
    table: &TableSchema,
    installed: &InstalledCapture,
    swap: (
        &SyncConfig,
        &PrimaryKeyGeneration,
        MysqlPayloadBudget,
        MappingFingerprint,
    ),
) -> Result<()> {
    let (sync, peer_key, budget, fingerprint) = swap;
    let layout = installed.capture().layout.clone();
    let scope = installed.scope().clone();
    let reader_config =
        || MySql55ReaderConfig::new(schema, GENERATION).with_installed_capture(installed);
    let context_for = |pipeline_id: &str| ApplyContext {
        scope: EventScope {
            pipeline_id: pipeline_id.into(),
            source_node_id: "mysql".into(),
            source_generation: GENERATION,
        },
        lease_epoch: LeaseEpoch(1),
    };
    // Same server, same credentials, but another connection pool: rejected.
    let other = MySql55Connector::new(other_pool_config)?;
    other.connect().await?;
    let foreign_pool_pipeline = format!("{schema}_foreign_pool");
    let lease = other.acquire_lease(&foreign_pool_pipeline).await?;
    let foreign_pool = other
        .source_reader(
            reader_config(),
            context_for(&foreign_pool_pipeline),
            lease,
            1,
        )
        .await;
    ensure!(
        matches!(&foreign_pool, Err(SyncError::ConfigurationError(message)) if message.contains("another read connection pool")),
        "a budget measured on another pool must be rejected, got {:?}",
        foreign_pool.err()
    );
    // Same pool, another pipeline: rejected.
    let foreign_pipeline = format!("{schema}_foreign_pipe");
    let lease = connector.acquire_lease(&foreign_pipeline).await?;
    let wrong_pipeline = connector
        .source_reader(reader_config(), context_for(&foreign_pipeline), lease, 1)
        .await;
    ensure!(
        matches!(&wrong_pipeline, Err(SyncError::ConfigurationError(message)) if message.contains("another pipeline")),
        "a budget verified for another pipeline must be rejected, got {:?}",
        wrong_pipeline.err()
    );
    ensure!(matches!(
        other.reader(reader_config()),
        Err(SyncError::ConfigurationError(_))
    ));
    let plain = connector.reader(reader_config())?;
    let polled = plain
        .poll_bidirectional(&context_for(&foreign_pipeline).scope, "pg", 1)
        .await;
    ensure!(
        matches!(&polled, Err(SyncError::ConfigurationError(message)) if message.contains("another pipeline")),
        "polling another pipeline with this budget must be rejected, got {polled:?}"
    );
    // A layout that did not come from an installed capture cannot build a reader.
    ensure!(
        matches!(
            connector.reader(
                MySql55ReaderConfig::new(schema, GENERATION).with_row_layout(layout.clone())
            ),
            Err(SyncError::ConfigurationError(_))
        ),
        "a bidirectional layout without its installed capture must be rejected"
    );

    // Same pipeline, other pools with the original budget: the capture cannot be installed (or
    // verified) through those connectors.
    let capture_with = |layout: MySql55RowLayout, pools| BidirectionalCapture {
        layout,
        peer_node_id: "pg".into(),
        apply_username: installed.capture().apply_username.clone(),
        pools,
    };
    for (pools, label) in [
        (
            CapturePools::new(&other, &other),
            "other read and write connectors",
        ),
        (
            CapturePools::new(connector, &other),
            "other write connector",
        ),
        (CapturePools::new(&other, connector), "other read connector"),
    ] {
        let manager = TriggerManager::new(schema)?
            .with_bidirectional_capture(capture_with(layout.clone(), pools));
        let installed_elsewhere = manager.install_capture(table, &scope).await;
        ensure!(
            matches!(&installed_elsewhere, Err(error) if matches!(error.cause, TriggerError::Sync(SyncError::ConfigurationError(_)))),
            "capture with {label} must be rejected for the same pipeline, got {:?}",
            installed_elsewhere.err()
        );
        ensure!(
            manager.verify_capture(table, &scope).await.is_err(),
            "verifying a capture with {label} must be rejected"
        );
    }

    // Replace the budget AND the pools together: a fresh preflight on another connector, installed
    // through that connector. The handle is genuine, but it belongs to the other read connector,
    // so this reader still refuses it.
    let swapped_budget = other
        .metadata()
        .check_bidirectional_preflight(sync, table, peer_key, budget)
        .await?;
    let swapped_layout = MySql55RowLayout::new(
        table,
        &["id", "label", "note", "body"],
        fingerprint,
        sync.payload.clone(),
        swapped_budget,
    )?;
    let swapped_installed = TriggerManager::new(schema)?
        .with_bidirectional_capture(capture_with(
            swapped_layout,
            CapturePools::new(&other, &other),
        ))
        .install_capture(table, &scope)
        .await?;
    let swapped_reader = connector.reader(
        MySql55ReaderConfig::new(schema, GENERATION).with_installed_capture(&swapped_installed),
    );
    ensure!(
        matches!(&swapped_reader, Err(SyncError::ConfigurationError(message)) if message.contains("read connector")),
        "a reader must refuse a capture installed for another read connector"
    );
    // Splicing the swapped budget's layout into the genuine handle is rejected too.
    let mut spliced = reader_config();
    spliced.row_layouts.insert(
        table.table_name.clone(),
        swapped_installed.capture().layout.clone(),
    );
    ensure!(
        matches!(
            connector.reader(spliced),
            Err(SyncError::ConfigurationError(_))
        ),
        "a layout that differs from the installed capture must be rejected"
    );
    other.close().await?;
    Ok(())
}

async fn exercise_bidirectional_capture(
    source: &bifrost::connectors::mysql55::MySql55SourceReader,
    context: &BidirectionalApplyContext,
    target_guard: (&mut Conn, &MySql55Connector, &TableSchema),
    business: &mut Conn,
    writer_pool: &Pool,
    fingerprint: MappingFingerprint,
) -> Result<()> {
    let (admin, target, target_table) = target_guard;
    let mut applying = writer_pool.get_conn().await?;
    applying.query_drop("SET @bifrost_applying = 1").await?;
    let bytes: Vec<u8> = (0..770).map(|n| n as u8).collect();
    business
        .query_drop("SET @bifrost_applying = 1, @bifrost_origin_node = 'pg'")
        .await?;
    business
        .exec_drop(
            "INSERT INTO items (id, label, note, body) VALUES (1, ?, NULL, ?)",
            ("hé", &bytes),
        )
        .await?;
    let events = source.poll_bidirectional(context, 10).await?;
    ensure!(events.len() == 1);
    let event = &events[0];
    ensure!(
        event.op_type == OpType::Insert
            && event.origin_node_id.as_deref() == Some("mysql")
            && event.old_row_payload.is_none()
    );
    // First local INSERT has no peer baseline yet: Reader MUST keep peer state explicitly unknown
    // (`peer_image: None`) rather than fabricating a `(0, 0)` tombstone, and core apply MUST fail
    // closed with `ConflictPending` until target absence is verified and proven.
    let insert_evidence = &event.causality.as_ref().context("insert causality")?.keys[0];
    ensure!(
        !insert_evidence.baseline.contains_key("pg") && insert_evidence.peer_image.is_none(),
        "unknown peer state must stay None instead of fabricating a tombstone"
    );
    ensure!(matches!(
        context.validate_event(event),
        Err(SyncError::ConflictPending(_))
    ));
    validate_reader_output(source, context, target, Some(admin), target_table, event).await?;
    let sha256 = Sha256::digest(&bytes).into();
    let expected = RowPayload::new(
        fingerprint,
        vec![
            RowColumn {
                type_tag: RowTypeTag::I64,
                value: RowColumnValue::Inline(b"1".to_vec()),
            },
            RowColumn {
                type_tag: RowTypeTag::Text,
                value: RowColumnValue::Inline("hé".as_bytes().to_vec()),
            },
            RowColumn {
                type_tag: RowTypeTag::Text,
                value: RowColumnValue::Null,
            },
            RowColumn {
                type_tag: RowTypeTag::Bytes,
                value: RowColumnValue::ExternalDigest {
                    byte_len: bytes.len() as u64,
                    sha256,
                },
            },
        ],
    );
    ensure!(event.new_row_payload.as_ref() == Some(&expected));
    let raw: Vec<u8> = business
        .exec_first(
            "SELECT new_row_payload FROM sync_outbox WHERE id = ?",
            (event.event_id,),
        )
        .await?
        .context("read binary wire sample")?;
    ensure!(
        raw == expected.encode(RowPayloadLimits {
            max_columns: 4,
            max_column_bytes: 140,
            max_row_bytes: 140
        })?
    );
    let mut request = ExternalColumnRead {
        scope: context.apply_context().scope.clone(),
        event: event.identity(),
        key: AffectedKey {
            table_name: event.table_name.clone(),
            pk: event.new_pk.clone().context("INSERT key")?,
        },
        mapping_fingerprint: fingerprint,
        column_ordinal: 3,
        expected_version: RowVersion {
            generation: GENERATION,
            version: event.event_id,
        },
        byte_len: bytes.len() as u64,
        sha256,
        chunk_bytes: NonZeroUsize::new(37).unwrap(),
    };
    let mut staged = Vec::new();
    source.read_external_column(&request, &mut staged).await?;
    ensure!(staged == bytes);
    staged.clear();
    request.sha256 = [0; 32];
    ensure!(
        matches!(
            source.read_external_column(&request, &mut staged).await,
            Err(SyncError::PayloadVerificationFailed(_))
        ) && staged.is_empty()
    );
    request.sha256 = sha256;

    ensure!(
        matches!(applying.query_drop("UPDATE items SET note = 'missing origin' WHERE id = 1").await,
        Err(mysql_async::Error::Server(error)) if error.code == 1644)
    );
    applying
        .query_drop("SET @bifrost_applying = 1, @bifrost_origin_node = 'wrong'")
        .await?;
    ensure!(
        applying
            .query_drop("UPDATE items SET note = 'wrong origin' WHERE id = 1")
            .await
            .is_err()
    );
    applying
        .query_drop("SET @bifrost_applying = 0, @bifrost_origin_node = 'pg'")
        .await?;
    let limits = RowPayloadLimits {
        max_columns: 4,
        max_column_bytes: 140,
        max_row_bytes: 140,
    };
    let mut peer_row = expected.clone();
    peer_row.columns_mut()[2].value = RowColumnValue::Inline(Vec::new());
    let peer_bytes = peer_row.encode(limits)?;
    let peer_image = confirmed_peer_image(peer_row.clone(), &peer_bytes);
    let bad_wire_image = PeerImageEvidence {
        mapping_fingerprint: fingerprint,
        image_digest: [0x5a; 32],
        row: Some(
            RowPayload::decode(&peer_bytes, &fingerprint, limits)
                .context("decode peer row with wire provenance")?,
        ),
        absent_proof: None,
    };
    let bad_guard = ApplyStatement {
        schema: &context.apply_context().scope.pipeline_id,
        table: "items",
        op: OpType::Update,
        old_key: event.new_pk.as_ref(),
        new_key: event.new_pk.as_ref(),
        origin: "pg",
        peer_version: RowVersion {
            generation: 13,
            version: 21,
        },
        peer_image: &bad_wire_image,
    };
    ensure!(matches!(
        execute_guarded_statement(
            applying,
            &bad_guard,
            "UPDATE items SET note = '' WHERE id = 1 AND note IS NULL",
            Params::Empty,
        )
        .await,
        Err(SyncError::PayloadVerificationFailed(_))
    ));
    let bad_detached_image = PeerImageEvidence {
        row: bad_wire_image.row.clone().map(RowPayload::detached),
        ..bad_wire_image.clone()
    };
    let bad_detached_guard = ApplyStatement {
        peer_image: &bad_detached_image,
        ..bad_guard
    };
    let mut applying = writer_pool.get_conn().await?;
    applying
        .query_drop("SET @bifrost_applying = 0, @bifrost_origin_node = 'pg'")
        .await?;
    ensure!(matches!(
        execute_guarded_statement(
            applying,
            &bad_detached_guard,
            "UPDATE items SET note = '' WHERE id = 1 AND note IS NULL",
            Params::Empty,
        )
        .await,
        Err(SyncError::PayloadVerificationFailed(_))
    ));
    let mut applying = writer_pool.get_conn().await?;
    applying
        .query_drop("SET @bifrost_applying = 0, @bifrost_origin_node = 'pg'")
        .await?;
    let guard = ApplyStatement {
        schema: &context.apply_context().scope.pipeline_id,
        table: "items",
        op: OpType::Update,
        old_key: event.new_pk.as_ref(),
        new_key: event.new_pk.as_ref(),
        origin: "pg",
        peer_version: RowVersion {
            generation: 13,
            version: 21,
        },
        peer_image: &peer_image,
    };
    let update = "UPDATE items SET note = '' WHERE id = 1 AND note IS NULL";
    applying.query_drop("START TRANSACTION").await?;
    let (mut applying, changed) =
        execute_guarded_statement(applying, &guard, update, Params::Empty).await?;
    ensure!(changed? == 1);
    applying.query_drop("ROLLBACK").await?;
    source.read_external_column(&request, &mut staged).await?;
    ensure!(staged == bytes);
    let (applying, changed) =
        execute_guarded_statement(applying, &guard, update, Params::Empty).await?;
    ensure!(changed? == 1);
    staged.clear();
    ensure!(source.poll_bidirectional(context, 10).await?.len() == 1);
    ensure!(
        matches!(
            source.read_external_column(&request, &mut staged).await,
            Err(SyncError::PayloadVerificationFailed(_))
        ) && staged.is_empty()
    );

    business
        .query_drop("UPDATE items SET label = 'local' WHERE id = 1")
        .await?;
    let captured = source
        .poll_bidirectional(context, 10)
        .await?
        .pop()
        .context("read event with confirmed peer baseline")?;
    context.validate_event(&captured)?;
    let evidence = &captured.causality.as_ref().context("causal evidence")?.keys[0];
    ensure!(
        evidence.baseline["pg"] == guard.peer_version
            && evidence.peer_image.as_ref() == Some(&peer_image)
    );
    validate_reader_output(source, context, target, None, target_table, &captured).await?;
    let mut tampered_digest = captured.clone();
    tampered_digest.causality.as_mut().unwrap().keys[0]
        .peer_image
        .as_mut()
        .unwrap()
        .image_digest = [0x99; 32];
    ensure!(matches!(
        context.validate_event(&tampered_digest),
        Err(SyncError::PayloadVerificationFailed(_))
    ));
    let mut unverified_absent = event.clone();
    let unverified_entry = &mut unverified_absent.causality.as_mut().unwrap().keys[0];
    unverified_entry.baseline.insert(
        "pg".into(),
        RowVersion {
            generation: 0,
            version: 0,
        },
    );
    unverified_entry.peer_image = Some(PeerImageEvidence {
        mapping_fingerprint: fingerprint,
        image_digest: PeerImageEvidence::tombstone_digest(),
        row: None,
        absent_proof: None,
    });
    ensure!(matches!(
        context.validate_event(&unverified_absent),
        Err(SyncError::ConflictPending(_))
    ));
    let (old_peer, new_peer, old_peer_row, new_peer_row): (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) = business
        .exec_first(
            "SELECT old_peer_baseline, new_peer_baseline, old_peer_row_payload, new_peer_row_payload FROM sync_outbox WHERE id = ?",
            (captured.event_id,),
        )
        .await?
        .context("stored peer baseline")?;
    let mut peer_wire = Vec::new();
    peer_wire.extend(guard.peer_version.generation.to_be_bytes());
    peer_wire.extend(guard.peer_version.version.to_be_bytes());
    peer_wire.extend(fingerprint.0);
    peer_wire.extend(peer_image.image_digest);
    ensure!(old_peer == peer_wire && new_peer == peer_wire);
    ensure!(old_peer_row == peer_bytes && new_peer_row == peer_bytes);
    let batch = ApplyBatch::new(
        context.apply_context().scope.clone(),
        vec![captured.clone()],
        vec![EventChangeMapping {
            source_key: request.key.clone(),
            change: ChangeRow {
                table_name: "items".into(),
                op_type: OpType::Update,
                pk_values: vec![SyncValue::I64(1)],
                values: Default::default(),
            },
            source_event_ids: vec![captured.event_id],
        }],
    )?;
    let guarded_batch = BidirectionalApplyBatch {
        batch,
        policy_version: 1,
        policies: [(
            "items".into(),
            ConflictPolicy {
                detect_type: ConflictDetectType::UseChangedData,
                resolve_type: ConflictResolveType::NodePriority,
                node_priority: NodePriority {
                    preferred_node: "mysql".into(),
                },
                max_clock_skew_ms: None,
            },
        )]
        .into(),
    };
    guarded_batch.validate_context(context)?;
    let pending: Option<u8> = business
        .exec_first(
            "SELECT status FROM sync_outbox WHERE id = ?",
            (captured.event_id,),
        )
        .await?;
    ensure!(pending == Some(0));

    peer_row.columns_mut()[1].value = RowColumnValue::Inline(b"peer-next".to_vec());
    let refreshed_bytes = peer_row.encode(limits)?;
    let refreshed_image = confirmed_peer_image(peer_row, &refreshed_bytes);
    let refreshed_guard = ApplyStatement {
        peer_version: RowVersion {
            generation: 13,
            version: 22,
        },
        peer_image: &refreshed_image,
        ..guard
    };
    let (applying, changed) = execute_guarded_statement(
        applying,
        &refreshed_guard,
        "UPDATE items SET label = 'peer-next' WHERE id = 1",
        Params::Empty,
    )
    .await?;
    ensure!(changed? == 1);
    let replay = source
        .poll_bidirectional(context, 10)
        .await?
        .pop()
        .context("reread the original captured event")?;
    ensure!(
        replay == captured,
        "rereading the Outbox must not rebuild the peer proof"
    );
    let mut stale = captured.clone();
    stale.source_generation = GENERATION + 1;
    ensure!(matches!(
        context.validate_event(&stale),
        Err(SyncError::LeaseLost(_))
    ));
    ensure!(matches!(
        source.bidirectional_changes(&stale),
        Err(SyncError::ConfigurationError(_))
    ));

    business
        .query_drop("UPDATE items SET id = 2 WHERE id = 1")
        .await?;
    let events = source.poll_bidirectional(context, 10).await?;
    let moved = events.last().context("capture primary-key move")?;
    validate_reader_output(source, context, target, None, target_table, moved).await?;
    ensure!(
        moved.affected_keys()?.count() == 2
            && moved
                .causality
                .as_ref()
                .context("move evidence")?
                .keys
                .len()
                == 2
    );
    ensure!(
        moved
            .new_row_payload
            .as_ref()
            .context("new UPDATE image")?
            .columns()[2]
            .value
            == RowColumnValue::Inline(vec![])
    );
    request.event = moved.identity();
    request.expected_version.version = moved.event_id;
    request.key.pk = moved.new_pk.clone().context("moved key")?;
    source.read_external_column(&request, &mut staged).await?;
    ensure!(staged == bytes);
    business
        .query_drop("DELETE FROM items WHERE id = 2")
        .await?;
    let events = source.poll_bidirectional(context, 10).await?;
    ensure!(
        events
            .last()
            .is_some_and(|event| event.op_type == OpType::Delete
                && event.old_row_payload.is_some()
                && event.new_row_payload.is_none())
    );
    ensure!(
        source
            .read_external_column(&request, &mut Vec::new())
            .await
            .is_err()
    );

    let applying = applying;
    // Verify a guarded peer DELETE on an existing row creates a tombstone baseline, and a
    // subsequent local INSERT on that key passes core apply with that peer tombstone evidence.
    business
        .query_drop("INSERT INTO items (id, label, note, body) VALUES (4, 'to-delete', NULL, NULL)")
        .await?;
    let tombstone_key = PkPayload::new(vec![PkComponent::I64(4)]);
    let tombstone_evidence = PeerImageEvidence {
        mapping_fingerprint: fingerprint,
        image_digest: PeerImageEvidence::tombstone_digest(),
        row: None,
        absent_proof: None,
    };
    let delete_guard = ApplyStatement {
        schema: &context.apply_context().scope.pipeline_id,
        table: "items",
        op: OpType::Delete,
        old_key: Some(&tombstone_key),
        new_key: None,
        origin: "pg",
        peer_version: RowVersion {
            generation: 13,
            version: 23,
        },
        peer_image: &tombstone_evidence,
    };
    let (mut applying, deleted_rows) = execute_guarded_statement(
        applying,
        &delete_guard,
        "DELETE FROM items WHERE id = 4",
        Params::Empty,
    )
    .await?;
    ensure!(deleted_rows? == 1);
    business
        .query_drop("INSERT INTO items (id, label, note, body) VALUES (4, 'reborn', NULL, NULL)")
        .await?;
    let reborn_events = source.poll_bidirectional(context, 10).await?;
    let reborn = reborn_events
        .iter()
        .rfind(|ev| ev.new_pk.as_ref() == Some(&tombstone_key))
        .context("capture re-INSERT after peer tombstone")?;
    let reborn_ev = &reborn.causality.as_ref().context("reborn causality")?.keys[0];
    ensure!(
        reborn_ev.baseline.get("pg") == Some(&delete_guard.peer_version)
            && reborn_ev.peer_image.as_ref() == Some(&tombstone_evidence)
    );
    validate_reader_output(source, context, target, None, target_table, reborn).await?;

    applying.query_drop("SET @bifrost_applying = 0").await?;
    let origin: Option<String> = applying.query_first("SELECT @bifrost_origin_node").await?;
    ensure!(origin.as_deref() == Some("pg"));
    applying
        .query_drop("INSERT INTO items (id, body) VALUES (3, X'00FF')")
        .await?;
    let events = source.poll_bidirectional(context, 10).await?;
    let key = PkPayload::new(vec![PkComponent::I64(3)]);
    let replica = events
        .iter()
        .find(|event| event.new_pk.as_ref() == Some(&key))
        .context("read the reflected INSERT by its primary key")?;
    ensure!(replica.origin_node_id.as_deref() == Some("pg"));
    ensure!(matches!(
        context.validate_event(replica),
        Err(SyncError::LoopGuardViolation(_))
    ));
    ensure!(
        replica
            .new_row_payload
            .as_ref()
            .context("inline INSERT image")?
            .columns()[3]
            .value
            == RowColumnValue::Inline(vec![0, 255])
    );
    let mut clean_row = replica
        .new_row_payload
        .clone()
        .context("replica row for clean scoped proof")?;
    clean_row.columns_mut()[2].value = RowColumnValue::Inline(b"clean".to_vec());
    let clean_bytes = clean_row.encode(limits)?;
    let clean_image = confirmed_peer_image(clean_row, &clean_bytes);
    let clean_guard = ApplyStatement {
        old_key: Some(&key),
        new_key: Some(&key),
        peer_image: &clean_image,
        ..guard
    };
    let (applying, stale) = execute_guarded_statement(
        applying,
        &clean_guard,
        "UPDATE items SET note = 'clean' WHERE id = 3 AND note = 'stale'",
        Params::Empty,
    )
    .await?;
    ensure!(stale? == 0);

    // Direct replay DML with a scope mismatch (wrong PK, wrong op, wrong table, or
    // @bifrost_applying = 1 without scope) must fail closed and NEVER be logged as local!
    let pending_before_mismatch = source.poll_bidirectional(context, 50).await?.len();
    let (applying, wrong_pk) = execute_guarded_statement(
        applying,
        &clean_guard,
        "UPDATE items SET note = 'wrong-pk' WHERE id = 4",
        Params::Empty,
    )
    .await?;
    ensure!(wrong_pk.is_err());
    let (mut applying, wrong_op) = execute_guarded_statement(
        applying,
        &clean_guard,
        "INSERT INTO items (id, note) VALUES (5, 'wrong-op')",
        Params::Empty,
    )
    .await?;
    ensure!(wrong_op.is_err());
    applying
        .query_drop("SET @bifrost_applying = 1, @bifrost_origin_node = 'pg'")
        .await?;
    ensure!(
        applying
            .query_drop("INSERT INTO items (id, note) VALUES (5, 'unscoped-suppress')")
            .await
            .is_err()
    );
    applying
        .exec_drop(
            "SET @bifrost_applying = 1, @bifrost_origin_node = 'pg', @bifrost_apply_table = ?, @bifrost_apply_op = 'I', @bifrost_apply_old_pk = NULL, @bifrost_apply_new_pk = ?",
            (format!("{}.nested_items", context.apply_context().scope.pipeline_id), PkPayload::new(vec![PkComponent::I64(3)]).encode()?),
        )
        .await?;
    ensure!(
        applying
            .query_drop("UPDATE items SET note = 'wrong-table' WHERE id = 3")
            .await
            .is_err()
    );
    applying
        .query_drop("SET @bifrost_applying = 0, @bifrost_origin_node = 'pg', @bifrost_apply_table = NULL, @bifrost_apply_op = NULL, @bifrost_apply_old_pk = NULL, @bifrost_apply_new_pk = NULL")
        .await?;

    // Unregistered cross-table side effect (items BEFORE UPDATE trigger inserting into
    // nested_items) must fail closed on scope mismatch and roll back both tables cleanly.
    let mut nested_row = replica
        .new_row_payload
        .clone()
        .context("replica row for nested proof")?;
    nested_row.columns_mut()[2].value = RowColumnValue::Inline(b"nested".to_vec());
    ensure!(nested_row.wire_bytes().is_none());
    let nested_bytes = nested_row.encode(limits)?;
    let nested_image = confirmed_peer_image(nested_row, &nested_bytes);
    let nested_guard = ApplyStatement {
        old_key: Some(&key),
        new_key: Some(&key),
        peer_image: &nested_image,
        ..guard
    };
    applying.query_drop("START TRANSACTION").await?;
    let (mut applying, nested_err) = execute_guarded_statement(
        applying,
        &nested_guard,
        "UPDATE items SET note = 'nested' WHERE id = 3",
        Params::Empty,
    )
    .await?;
    ensure!(nested_err.is_err());
    applying.query_drop("ROLLBACK").await?;
    let nested_rows: Option<u64> = business
        .query_first("SELECT COUNT(*) FROM nested_items")
        .await?;
    ensure!(nested_rows == Some(0));

    // Clean scoped apply succeeds without firing the cross-table trigger or emitting events.
    let (mut conn, changed) = execute_guarded_statement(
        applying,
        &clean_guard,
        "UPDATE items SET note = 'clean' WHERE id = 3",
        Params::Empty,
    )
    .await?;
    ensure!(changed? == 1);
    let restored: Option<(u8, String, Option<String>)> = conn
        .query_first("SELECT @bifrost_applying, @bifrost_origin_node, @bifrost_apply_table")
        .await?;
    ensure!(restored == Some((0, "pg".into(), None)));
    let after_events = source.poll_bidirectional(context, 50).await?;
    ensure!(after_events.len() == pending_before_mismatch);
    ensure!(
        !after_events
            .iter()
            .any(|event| event.table_name == "nested_items")
    );
    let physical_id: Option<u32> = conn.query_first("SELECT CONNECTION_ID()").await?;
    drop(conn);
    let mut reused = writer_pool.get_conn().await?;
    assert_clean_guard(&mut reused).await?;
    let reused_id: Option<u32> = reused.query_first("SELECT CONNECTION_ID()").await?;
    ensure!(physical_id.is_some() && physical_id == reused_id);
    reused.query_drop("SET @bifrost_applying = 1, @bifrost_origin_node = 'pg', @bifrost_apply_table = 'items', @bifrost_peer_baseline = X'01'").await?;
    reused.disconnect().await?;
    let mut reconnected = writer_pool.get_conn().await?;
    assert_clean_guard(&mut reconnected).await?;
    let reconnected_id: Option<u32> = reconnected.query_first("SELECT CONNECTION_ID()").await?;
    ensure!(reconnected_id.is_some() && reconnected_id != physical_id);
    drop(reconnected);

    // Group 3 (MAJOR-4): fault-injection on apply_guard (pre-read failure, set failure,
    // restore/reset failure, verification mismatch, uncertain commit, and rollback with
    // reset failure) must evict the connection from the pool so dirty session markers
    // can never leak to subsequent callers.
    for fault in [
        GuardFault::FailReadBefore,
        GuardFault::FailSetContext,
        GuardFault::FailRestoreReset,
        GuardFault::CorruptRestoreVerify,
        GuardFault::UncertainCommit,
    ] {
        let mut conn = writer_pool.get_conn().await?;
        assert_clean_guard(&mut conn).await?;
        let faulty_id: u32 = conn
            .query_first("SELECT CONNECTION_ID()")
            .await?
            .context("faulty connection id")?;
        let note_val = if fault == GuardFault::UncertainCommit {
            "uncertain-commit"
        } else {
            "fault-inject"
        };
        let outcome = execute_guarded_transaction_with_fault(
            conn,
            &clean_guard,
            "UPDATE items SET note = ? WHERE id = 3",
            vec![mysql_async::Value::from(note_val)].into(),
            Some(fault),
        )
        .await;
        ensure!(outcome.is_err(), "fault {fault:?} must fail closed");
        let mut replacement = writer_pool.get_conn().await?;
        let replacement_id: u32 = replacement
            .query_first("SELECT CONNECTION_ID()")
            .await?
            .context("replacement connection id")?;
        ensure!(
            replacement_id != faulty_id,
            "fault {fault:?} must evict connection {faulty_id} instead of returning it to the pool"
        );
        if fault == GuardFault::UncertainCommit {
            let committed_note: Option<Option<String>> = replacement
                .query_first("SELECT note FROM items WHERE id = 3")
                .await?;
            ensure!(
                committed_note.flatten().as_deref() == Some("uncertain-commit"),
                "UncertainCommit fault must fire after COMMIT was dispatched to MySQL"
            );
        }
        assert_clean_guard(&mut replacement).await?;
    }
    // Also verify DML failure + reset failure (rollback path) evicts the connection, while a
    // clean DML failure + clean rollback preserves clean pool hygiene.
    {
        let mut conn = writer_pool.get_conn().await?;
        let rollback_id: u32 = conn
            .query_first("SELECT CONNECTION_ID()")
            .await?
            .context("rollback connection id")?;
        let (mut conn, dml_err) = execute_guarded_transaction_with_fault(
            conn,
            &clean_guard,
            "UPDATE items SET id = NULL WHERE id = 3",
            Params::Empty,
            None,
        )
        .await?;
        ensure!(dml_err.is_err());
        assert_clean_guard(&mut conn).await?;
        drop(conn);

        let mut dirty_conn = writer_pool.get_conn().await?;
        let dirty_id: u32 = dirty_conn
            .query_first("SELECT CONNECTION_ID()")
            .await?
            .context("dirty connection id")?;
        ensure!(dirty_id == rollback_id);
        let outcome = execute_guarded_statement_with_fault(
            dirty_conn,
            &clean_guard,
            "UPDATE items SET id = NULL WHERE id = 3",
            Params::Empty,
            Some(GuardFault::FailRestoreReset),
        )
        .await;
        ensure!(outcome.is_err());
        let mut fresh = writer_pool.get_conn().await?;
        let fresh_id: u32 = fresh
            .query_first("SELECT CONNECTION_ID()")
            .await?
            .context("fresh connection id")?;
        ensure!(fresh_id != dirty_id);
        assert_clean_guard(&mut fresh).await?;
    }
    // Verify real KILL CONNECTION during guarded commit evicts the connection cleanly.
    {
        let mut conn = writer_pool.get_conn().await?;
        let victim_id: u32 = conn
            .query_first("SELECT CONNECTION_ID()")
            .await?
            .context("victim connection id")?;
        conn.query_drop("START TRANSACTION").await?;
        let (mut conn, changed) = execute_guarded_statement(
            conn,
            &clean_guard,
            "UPDATE items SET note = 'kill-commit' WHERE id = 3",
            Params::Empty,
        )
        .await?;
        ensure!(changed? == 1);
        admin
            .query_drop(format!("KILL CONNECTION {victim_id}"))
            .await?;
        let commit_res = conn.query_drop("COMMIT").await;
        ensure!(commit_res.is_err());
        let _ = conn.disconnect().await;
        let mut fresh = writer_pool.get_conn().await?;
        let fresh_id: u32 = fresh
            .query_first("SELECT CONNECTION_ID()")
            .await?
            .context("post-kill connection id")?;
        ensure!(fresh_id != victim_id);
        assert_clean_guard(&mut fresh).await?;
    }
    business
        .exec_drop(
            "UPDATE sync_outbox SET capture_generation = ? WHERE id = ?",
            (GENERATION + 1, replica.event_id),
        )
        .await?;
    let stale_generation = source.poll_bidirectional(context, 10).await;
    ensure!(
        matches!(stale_generation, Err(SyncError::LeaseLost(_))),
        "an event from another capture generation must stop polling, got {stale_generation:?}"
    );
    Ok(())
}

async fn assert_clean_guard(conn: &mut Conn) -> Result<()> {
    let clean: Option<u8> = conn.query_first("SELECT @bifrost_applying IS NULL AND @bifrost_origin_node IS NULL AND @bifrost_apply_table IS NULL AND @bifrost_peer_baseline IS NULL AND @bifrost_peer_row_payload IS NULL").await?;
    ensure!(
        clean == Some(1),
        "guard state leaked into a reused or reconnected session"
    );
    Ok(())
}

fn confirmed_peer_image(row: RowPayload, encoded: &[u8]) -> PeerImageEvidence {
    PeerImageEvidence {
        mapping_fingerprint: row.mapping_fingerprint(),
        image_digest: Sha256::digest(encoded).into(),
        row: Some(row),
        absent_proof: None,
    }
}

/// Runs a real Reader bidirectional event directly through the core apply contract:
/// 1. Refuses unknown peer baselines until the target table is actually checked and proven absent.
/// 2. Builds [`ApplyBatch`] + [`BidirectionalApplyBatch`] and validates causality/policy.
/// 3. Executes and commits a real target transaction on `target_table` BEFORE constructing a
///    [`CommittedEvents`] ACK receipt.
async fn preflight_budget_for(
    connector: &MySql55Connector,
    write_connector: Option<&MySql55Connector>,
    table: &TableSchema,
    payload: &PayloadConfig,
    encoded_row_bytes: u64,
    outbox_schema: &str,
    pipeline_id: &str,
) -> Result<VerifiedMysqlPacketBudget> {
    let mut cfg = SyncConfig::load_from_str(include_str!("../config.example.toml"))?;
    cfg.pipeline.id = pipeline_id.into();
    cfg.pipeline.mode = SyncMode::Bidirectional;
    cfg.pipeline.acknowledge_shared_pk_collision_risk = true;
    cfg.payload = payload.clone();
    let empty = std::collections::BTreeSet::new();
    Ok(connector
        .metadata()
        .check_bidirectional_preflight_with_side_effects(
            &cfg,
            table,
            &PrimaryKeyGeneration {
                generated_columns: Vec::new(),
            },
            MysqlPayloadBudget {
                encoded_row_bytes,
                trigger_intermediate_bytes: 4096,
                outbox_packet_bytes: 8192,
                external_read_packet_bytes: (payload.large_columns == LargeColumns::ExternalDigest)
                    .then_some(payload.external_read_chunk_bytes as u64 + 64),
                target_write_packet_bytes: 4096,
            },
            bifrost::connectors::mysql55::metadata::BidirectionalPreflightOptions {
                outbox_schema,
                allowed_side_effect_tables: &empty,
                allowed_routines: &empty,
                write_connector,
                source_generation: None,
            },
        )
        .await?)
}

async fn validate_reader_output(
    source: &bifrost::connectors::mysql55::MySql55SourceReader,
    context: &BidirectionalApplyContext,
    target: &MySql55Connector,
    mut admin_for_fence_test: Option<&mut Conn>,
    target_table: &TableSchema,
    event: &OutboxEvent,
) -> Result<()> {
    let pipeline_schema = &target_table.schema_name;
    let quoted_target = MySql55Dialect.quote_identifier(&target_table.table_name)?;
    let target_changes = source.bidirectional_changes(event)?;
    let needs_absence_check = event.causality.as_ref().is_some_and(|causality| {
        causality
            .keys
            .iter()
            .any(|e| e.peer_image.is_none() || !e.baseline.contains_key(context.target_node_id()))
    });
    let fp = event
        .new_row_payload
        .as_ref()
        .or(event.old_row_payload.as_ref())
        .context("event row image for fingerprint")?
        .mapping_fingerprint();
    // The target table and fingerprint are bound once in a verified mapping; every guarded
    // transaction derives the per-event target from it.
    let mapping = GuardedTargetMapping::inspect(
        &target.metadata(),
        &event.table_name,
        pipeline_schema,
        &target_table.table_name,
        fp,
    )
    .await?;
    let first_pk = |changes: &[EventChangeMapping]| -> Result<i64> {
        match changes.first().map(|change| &change.change.pk_values[0]) {
            Some(SyncValue::I64(pk)) => Ok(*pk),
            other => anyhow::bail!("expected i64 PK in target apply, got {other:?}"),
        }
    };

    if needs_absence_check && let Some(admin) = admin_for_fence_test.as_deref_mut() {
        // No expectation outside the guarded transaction: an unknown or carried absent baseline
        // fails closed in core validation.
        ensure!(matches!(
            context.validate_event(event),
            Err(SyncError::ConflictPending(_))
        ));

        // Transaction A proves absence; its verified event copy is carried out as plain data.
        let txn_a = GuardedApplyTxn::begin(
            target.get_conn().await?,
            pipeline_schema,
            context,
            [mapping.clone()],
        )
        .await?;
        let proofs = txn_a.observe_absent(event).await?;
        ensure!(!proofs.is_empty());
        let carried = txn_a.verify(event, proofs).await?.event().clone();
        // Missing proof: an empty proof set for an event that needs absence is rejected.
        let empty = txn_a.observe_absent(&carried).await?;
        ensure!(empty.is_empty());
        ensure!(matches!(
            txn_a.verify(event, empty).await,
            Err(SyncError::ConflictPending(_))
        ));
        txn_a.rollback().await?;
        ensure!(matches!(
            context.validate_event(&carried),
            Err(SyncError::ConflictPending(_))
        ));

        // Transaction B (same fence) must reject transaction A's proof.
        let txn_b = GuardedApplyTxn::begin(
            target.get_conn().await?,
            pipeline_schema,
            context,
            [mapping.clone()],
        )
        .await?;
        let none = txn_b.observe_absent(&carried).await?;
        let other_txn = txn_b.verify(&carried, none).await;
        ensure!(
            matches!(other_txn, Err(SyncError::PayloadVerificationFailed(_))),
            "a proof from another guarded transaction must be rejected, got {other_txn:?}"
        );
        // Replaying the carried proof onto another event id is rejected as well.
        let mut replay = carried.clone();
        replay.event_id += 1;
        replay.causality.as_mut().unwrap().keys[0].new_version += 1;
        let none = txn_b.observe_absent(&replay).await?;
        ensure!(matches!(
            txn_b.verify(&replay, none).await,
            Err(SyncError::PayloadVerificationFailed(_))
        ));
        txn_b.rollback().await?;

        // A proof observed on one target table cannot prove another mapped target table.
        admin
            .query_drop(format!(
                "CREATE TABLE IF NOT EXISTS `{pipeline_schema}`.`peer_items_alt` \
                 (id BIGINT NOT NULL PRIMARY KEY) ENGINE=InnoDB"
            ))
            .await?;
        let alt_mapping = GuardedTargetMapping::inspect(
            &target.metadata(),
            "items_alt",
            pipeline_schema,
            "peer_items_alt",
            fp,
        )
        .await?;
        let txn_c = GuardedApplyTxn::begin(
            target.get_conn().await?,
            pipeline_schema,
            context,
            [mapping.clone(), alt_mapping],
        )
        .await?;
        let mut other_table = carried.clone();
        other_table.table_name = "items_alt".into();
        let none = txn_c.observe_absent(&other_table).await?;
        let wrong_table = txn_c.verify(&other_table, none).await;
        ensure!(
            matches!(wrong_table, Err(SyncError::PayloadVerificationFailed(_))),
            "a proof from another target table must be rejected, got {wrong_table:?}"
        );
        txn_c.rollback().await?;

        // Same generation and epoch with a changed fence_seq invalidates the carried proof.
        admin
            .exec_drop(
                format!(
                    "UPDATE `{pipeline_schema}`.`{PIPELINE_STATE_TABLE}` \
                     SET `fence_seq` = `fence_seq` + 1 \
                     WHERE BINARY `pipeline_id` = BINARY ? AND BINARY `source_node_id` = BINARY ?"
                ),
                (
                    &context.apply_context().scope.pipeline_id,
                    &context.apply_context().scope.source_node_id,
                ),
            )
            .await?;
        let txn_d = GuardedApplyTxn::begin(
            target.get_conn().await?,
            pipeline_schema,
            context,
            [mapping.clone()],
        )
        .await?;
        let none = txn_d.observe_absent(&carried).await?;
        let fence_mismatch = txn_d.verify(&carried, none).await;
        ensure!(
            matches!(fence_mismatch, Err(SyncError::LeaseLost(_))),
            "apply tx must reject proof from previous fence_seq even in same generation/epoch, got {fence_mismatch:?}"
        );
        txn_d.rollback().await?;

        // Receipts must be real: a write that touches no row discards the transaction, and an
        // event without its required write never enters the commit receipt.
        let txn_e = GuardedApplyTxn::begin(
            target.get_conn().await?,
            pipeline_schema,
            context,
            [mapping.clone()],
        )
        .await?;
        let proofs = txn_e.observe_absent(event).await?;
        let verified_e = txn_e.verify(event, proofs).await?;
        let zero_rows = txn_e
            .execute(&verified_e, GuardedWrite::Update { columns: &[] })
            .await;
        ensure!(
            matches!(zero_rows, Err(SyncError::ConflictPending(_))),
            "an UPDATE matching 0 rows must fail, got {zero_rows:?}"
        );
        drop(verified_e);
        ensure!(
            txn_e.commit().await.is_err(),
            "a discarded transaction cannot commit"
        );

        let txn_f = GuardedApplyTxn::begin(
            target.get_conn().await?,
            pipeline_schema,
            context,
            [mapping.clone()],
        )
        .await?;
        let proofs = txn_f.observe_absent(event).await?;
        let verified_f = txn_f.verify(event, proofs).await?;
        // Wrong key: an INSERT event has no old key to delete; the key column is not writable.
        ensure!(matches!(
            txn_f.execute(&verified_f, GuardedWrite::Delete).await,
            Err(SyncError::UnsupportedOperation(_))
        ));
        let wrong_key = [("id", mysql_async::Value::Int(424_242))];
        ensure!(matches!(
            txn_f
                .execute(
                    &verified_f,
                    GuardedWrite::Insert {
                        columns: &wrong_key
                    }
                )
                .await,
            Err(SyncError::SchemaMismatch(_))
        ));
        drop(verified_f);
        let (_conn, unwritten) = txn_f.commit().await?;
        ensure!(
            unwritten.event_ids().is_empty(),
            "an event without its target write must not be in the commit receipt"
        );
    }

    // Real guarded target transaction: lock the fence row, lock and prove the target PK absent,
    // verify against this transaction's identity, write the business row, and COMMIT.
    let txn = GuardedApplyTxn::begin(
        target.get_conn().await?,
        pipeline_schema,
        context,
        [mapping.clone()],
    )
    .await?;
    let proofs = txn.observe_absent(event).await?;
    if needs_absence_check && let Some(admin) = admin_for_fence_test {
        // A concurrent writer on a second real connection cannot insert the proven-absent key
        // while the guarded transaction holds its primary-key gap lock.
        let pk = first_pk(&target_changes)?;
        admin
            .query_drop("SET SESSION innodb_lock_wait_timeout = 1")
            .await?;
        let concurrent = admin
            .exec_drop(
                format!("INSERT INTO `{pipeline_schema}`.{quoted_target} (`id`) VALUES (?)"),
                (pk,),
            )
            .await;
        ensure!(
            matches!(&concurrent, Err(mysql_async::Error::Server(error)) if error.code == 1205),
            "concurrent insert of the locked absent key must wait for the guarded transaction, got {concurrent:?}"
        );
    }
    let verified = txn.verify(event, proofs).await?;
    let validated_event = verified.event().clone();
    let batch = ApplyBatch::new(
        context.apply_context().scope.clone(),
        vec![validated_event.clone()],
        target_changes.clone(),
    )?;
    let guarded = BidirectionalApplyBatch {
        batch,
        policy_version: 1,
        policies: [(
            validated_event.table_name.clone(),
            ConflictPolicy {
                detect_type: ConflictDetectType::UseChangedData,
                resolve_type: ConflictResolveType::NodePriority,
                node_priority: NodePriority {
                    preferred_node: "mysql".into(),
                },
                max_clock_skew_ms: None,
            },
        )]
        .into(),
    };
    if !needs_absence_check {
        // A fully valid bidirectional batch is still not ACKable outside a guarded commit.
        guarded.validate_context(context)?;
    }
    // Structured writes: the table and key come from the verified event and mapping.
    let same_key = validated_event.old_pk == validated_event.new_pk;
    let writes: Vec<GuardedWrite<'_>> = target_changes
        .iter()
        .map(
            |change| match (change.change.op_type, validated_event.op_type) {
                (OpType::Delete, _) => GuardedWrite::Delete,
                (_, OpType::Update) if same_key => GuardedWrite::Update { columns: &[] },
                _ => GuardedWrite::Insert { columns: &[] },
            },
        )
        .collect();
    if let [first, second] = writes.as_slice() {
        // B2: both halves of a primary-key move issued concurrently on the same transaction
        // are serialized under its single state lock and both recorded for the commit check.
        let (a, b) = tokio::join!(
            txn.execute(&verified, *first),
            txn.execute(&verified, *second)
        );
        a?;
        b?;
    } else {
        for write in writes {
            txn.execute(&verified, write).await?;
        }
    }
    drop(verified);
    let (_conn, committed) = txn.commit().await?;
    ensure!(committed.event_ids() == [validated_event.event_id]);
    if needs_absence_check {
        // Without the committed transaction's receipt there is no authority for the proof.
        ensure!(matches!(
            guarded.validate_context(context),
            Err(SyncError::ConflictPending(_))
        ));
    }

    // Only construct ACK receipt AFTER target transaction commit succeeded.
    let receipt = CommittedEvents::from_guarded_commit(
        context,
        &guarded,
        &committed,
        ApplyStats {
            applied_events: 1,
            ..Default::default()
        },
    )?;
    ensure!(receipt.event_ids() == [validated_event.event_id]);
    ensure!(receipt.is_guarded());

    // An ordinary receipt can never ACK the bidirectional event: neither through the source
    // reader nor through an acker deciding from the stored outbox row.
    let mut stripped = validated_event.clone();
    stripped.origin_node_id = None;
    stripped.old_row_payload = None;
    stripped.new_row_payload = None;
    stripped.causality = None;
    let one_way = CommittedEvents::from_committed_batch(
        context.apply_context(),
        &ApplyBatch::new(
            context.apply_context().scope.clone(),
            vec![stripped],
            target_changes.clone(),
        )?,
        ApplyStats::default(),
    )?;
    ensure!(!one_way.is_guarded());
    ensure!(matches!(
        source.ack_events(&one_way).await,
        Err(SyncError::LoopGuardViolation(_))
    ));
    let acker = MySql55Acker::from_conn(
        target.get_conn().await?,
        AckerConfig::new(context.apply_context().clone())?.with_schema(pipeline_schema),
    )?;
    let unguarded_ack = acker.ack_events(&one_way).await;
    ensure!(
        matches!(unguarded_ack, Err(SyncError::LoopGuardViolation(_))),
        "the acker must refuse an unguarded ACK of a stored bidirectional event, got {unguarded_ack:?}"
    );
    Ok(())
}

async fn exercise_capture_migration(
    manager: &TriggerManager,
    install: &mut Conn,
    table: &TableSchema,
    scope: &EventScope,
) -> Result<Vec<String>> {
    let legacy = TriggerManager::new(&table.schema_name)?;
    install.query_drop("CREATE TRIGGER fixture_preserve BEFORE INSERT ON items FOR EACH ROW SET NEW.id = NEW.id").await?;
    let original = legacy.install(install, table, scope).await?;
    install
        .query_drop("INSERT INTO items (id) VALUES (99)")
        .await?;
    let legacy_id: u64 = install
        .query_first("SELECT MAX(id) FROM sync_outbox")
        .await?
        .context("legacy event")?;
    ensure!(matches!(
        manager
            .switch_capture_mode(table, scope, CaptureMode::Bidirectional)
            .await,
        Err(TriggerError::Sync(SyncError::ConflictPending(_)))
    ));
    install
        .exec_drop(
            "UPDATE sync_outbox SET status = 1 WHERE id = ?",
            (legacy_id,),
        )
        .await?;
    let fence: Option<(u64, u64)> = install
        .query_first("SELECT source_generation, high_water_mark FROM sync_outbox_meta WHERE id = 1")
        .await?;
    let upgraded = manager
        .switch_capture_mode(table, scope, CaptureMode::Bidirectional)
        .await?;
    ensure!(
        manager
            .switch_capture_mode(table, scope, CaptureMode::Bidirectional)
            .await?
            == upgraded
    );
    ensure!(
        manager
            .switch_capture_mode(table, scope, CaptureMode::OneWay)
            .await?
            == original
    );
    ensure!(
        manager
            .switch_capture_mode(table, scope, CaptureMode::OneWay)
            .await?
            == original
    );
    install
        .query_drop("UPDATE items SET label = 'legacy again' WHERE id = 99")
        .await?;
    let after: Option<(u64, String, Option<Vec<u8>>)> = install
        .query_first(
            "SELECT id, origin_node_id, new_row_payload FROM sync_outbox ORDER BY id DESC LIMIT 1",
        )
        .await?;
    let (next_id, origin, image) = after.context("event after reversing capture migration")?;
    ensure!(next_id > legacy_id && origin.is_empty() && image.is_none());
    install
        .exec_drop("UPDATE sync_outbox SET status = 1 WHERE id = ?", (next_id,))
        .await?;
    ensure!(
        manager
            .switch_capture_mode(table, scope, CaptureMode::Bidirectional)
            .await?
            == upgraded
    );
    let recovered_fence: Option<(u64, u64)> = install
        .query_first("SELECT source_generation, high_water_mark FROM sync_outbox_meta WHERE id = 1")
        .await?;
    ensure!(fence == recovered_fence);
    let history_count: Option<u64> = install
        .query_first("SELECT COUNT(*) FROM sync_outbox WHERE status = 1")
        .await?;
    ensure!(history_count == Some(2));
    let business_trigger: Option<u8> = install.query_first("SELECT 1 FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE() AND TRIGGER_NAME = 'fixture_preserve'").await?;
    ensure!(business_trigger == Some(1));
    Ok(upgraded)
}

async fn verify_paired_packet_budget(
    source: &bifrost::connectors::mysql55::MySql55SourceReader,
    context: &BidirectionalApplyContext,
    conn: &mut Conn,
) -> Result<()> {
    let packet: u64 = conn
        .query_first("SELECT @@SESSION.max_allowed_packet")
        .await?
        .context("session packet limit")?;
    let each = packet / 4 + 1;
    conn.exec_drop("INSERT INTO sync_outbox (table_name, op_type, origin_node_id, peer_node_id, capture_generation, old_row_payload, new_row_payload, old_peer_row_payload, new_peer_row_payload, created_at, next_attempt_at) VALUES ('nested_items', 'U', 'mysql', 'pg', ?, REPEAT(X'41', ?), REPEAT(X'42', ?), REPEAT(X'43', ?), REPEAT(X'44', ?), UTC_TIMESTAMP(), UTC_TIMESTAMP())", (GENERATION, each, each, each, each)).await?;
    let id = conn.last_insert_id().context("oversized fixture ID")?;
    let stored: Option<(u64, u64, u64, u64, u8)> = conn.exec_first("SELECT OCTET_LENGTH(old_row_payload), OCTET_LENGTH(new_row_payload), OCTET_LENGTH(old_peer_row_payload), OCTET_LENGTH(new_peer_row_payload), status FROM sync_outbox WHERE id = ?", (id,)).await?;
    ensure!(stored == Some((each, each, each, each, 0)));
    let result = source.poll_bidirectional(context, 10).await;
    conn.exec_drop(
        "UPDATE sync_outbox SET status = 1 WHERE id = ? AND status = 0",
        (id,),
    )
    .await?;
    ensure!(
        conn.affected_rows() == 1,
        "reader must leave the over-budget event pending"
    );
    ensure!(matches!(result, Err(SyncError::PayloadLimitExceeded(_))));
    Ok(())
}

fn finish_fixture(result: Result<()>, cleanup: Result<()>) -> Result<()> {
    match (result, cleanup) {
        (Err(error), Err(cleanup)) => {
            Err(error.context(format!("fixture cleanup failed: {cleanup:#}")))
        }
        (result, cleanup) => result.and(cleanup),
    }
}

fn node_config(
    local: &PocDbConfig,
    schema: &str,
    username: String,
    password: String,
) -> NodeConfig {
    NodeConfig {
        driver: DbDriver::Mysql55,
        host: local.mysql_host.clone(),
        port: local.mysql_port,
        database: schema.to_owned(),
        username,
        password: Some(SecretString::new(password)),
        password_env: None,
        schema: None,
        timezone: Some("+00:00".into()),
        charset: Some("utf8mb4".into()),
        pool: Default::default(),
        tls: bifrost::config::TlsConfig {
            mode: TlsMode::Prefer,
            ..Default::default()
        },
        timeouts: Default::default(),
        install_credentials: Some(InstallCredentialsConfig {
            username: "root".into(),
            password: Some(SecretString::new(local.mysql_root_password.clone())),
            password_env: None,
        }),
    }
}

async fn exercise_connector(config: NodeConfig, schema: &str) -> Result<()> {
    let connector = MySql55Connector::new(config.clone())?;
    let mut runtime_only = config.clone();
    runtime_only.install_credentials = None;

    connector.connect().await?;
    connector.health_check().await?;
    let info = connector.server_info().await?;
    ensure!(info.version == "5.5.62");
    ensure!(info.max_allowed_packet >= 1024);
    let inspector = connector.metadata();
    let mut install = connector.installation_conn().await?;
    for ddl in MySql55Dialect.create_system_tables_sql(schema)? {
        install.query_drop(ddl).await?;
    }
    for name in [OUTBOX_TABLE, OUTBOX_META_TABLE, TRIGGER_REGISTRY_TABLE] {
        let table = inspector.inspect_table(schema, name).await?;
        ensure!(table.storage_engine.as_deref() == Some("InnoDB"));
        ensure!(!table.primary_key.is_empty());
    }
    println!("connected, validated MySQL settings and created the three system tables");

    install
        .query_drop(
            "CREATE TABLE items (id BIGINT NOT NULL PRIMARY KEY, label VARCHAR(40)) ENGINE=InnoDB",
        )
        .await?;
    install
        .query_drop("CREATE TABLE conflict_items (id INT NOT NULL PRIMARY KEY) ENGINE=InnoDB")
        .await?;
    install
        .query_drop("CREATE TABLE no_key (id INT) ENGINE=InnoDB")
        .await?;
    install
        .query_drop("CREATE TABLE non_transactional (id INT PRIMARY KEY) ENGINE=MyISAM")
        .await?;
    install
        .query_drop(
            "CREATE TABLE lossy_decimal (id INT PRIMARY KEY, amount DECIMAL(29, 3)) ENGINE=InnoDB",
        )
        .await?;
    install.query_drop("CREATE TABLE collation_key (id VARCHAR(10) COLLATE utf8mb4_bin PRIMARY KEY) ENGINE=InnoDB").await?;
    install
        .query_drop("CREATE TABLE parent_items (id INT PRIMARY KEY) ENGINE=InnoDB")
        .await?;
    install.query_drop("CREATE TABLE child_items (id INT PRIMARY KEY, parent_id INT, \
        FOREIGN KEY (parent_id) REFERENCES parent_items(id) ON UPDATE CASCADE ON DELETE SET NULL) ENGINE=InnoDB").await?;

    inspector
        .check_runtime_permissions(schema, OUTBOX_TABLE, &["items"])
        .await?;
    inspector
        .check_install_permissions(schema, OUTBOX_TABLE, &["items"])
        .await?;
    let unprivileged = MySql55Connector::new(runtime_only)?;
    ensure!(matches!(
        unprivileged
            .metadata()
            .check_install_permissions(schema, OUTBOX_TABLE, &["items"])
            .await,
        Err(SyncError::AuthenticationError(_))
    ));
    let items = inspector.preflight_table(schema, "items").await?;
    for table in [
        "no_key",
        "non_transactional",
        "lossy_decimal",
        "collation_key",
        "parent_items",
        "child_items",
    ] {
        ensure!(
            matches!(
                inspector.preflight_table(schema, table).await,
                Err(SyncError::SchemaMismatch(_))
            ),
            "preflight should reject {table}"
        );
    }

    let scope = EventScope {
        pipeline_id: schema.into(),
        source_node_id: "mysql55-acceptance".into(),
        source_generation: GENERATION,
    };
    lease_lifecycle(&connector, &mut install, &scope.pipeline_id).await?;
    let manager = TriggerManager::new(schema)?;
    trigger_lifecycle(&manager, &mut install, &connector, &items, &scope).await?;
    capture_and_resolve(&connector, &mut install, &manager, &items, &scope).await?;
    verify_outbox_state_machine(&connector, &config, &mut install, &items, &scope).await?;
    install.disconnect().await?;
    connector.close().await?;
    Ok(())
}

async fn setup_pg_target_for_mysql_cleanup(
    local: &PocDbConfig,
    pg_schema: &str,
    scope: &EventScope,
    target_node_id: &str,
    holder_id: &str,
    applied_ids: &[u64],
) -> Result<(PostgresConnector, PgTargetApplier, PgEndpointIdentity)> {
    let pg_cfg = NodeConfig {
        driver: DbDriver::Postgres,
        host: local.pg_host.clone(),
        port: local.pg_port,
        database: local.pg_database.clone(),
        username: local.pg_user.clone(),
        password: Some(SecretString::new(local.pg_password.clone())),
        password_env: None,
        schema: Some(pg_schema.to_owned()),
        timezone: Some("UTC".into()),
        charset: None,
        pool: Default::default(),
        tls: bifrost::config::TlsConfig {
            mode: TlsMode::Disable,
            ..Default::default()
        },
        timeouts: Default::default(),
        install_credentials: None,
    };
    let pg_conn_mgr = PostgresConnector::new(pg_cfg.clone())?;
    pg_conn_mgr.connect().await?;
    let qschema = quote_pg_identifier(pg_schema)?;
    {
        let client = pg_conn_mgr.pool().get_client_with_reconnect().await?;
        client
            .batch_execute(&format!(
                "CREATE SCHEMA {qschema};
                 CREATE TABLE {qschema}.\"items\" (id BIGINT PRIMARY KEY, label TEXT);"
            ))
            .await?;
    }
    pg_conn_mgr.ensure_system_tables().await?;

    let pool = PgPoolManager::new(pg_cfg)?;
    pool.connect().await?;
    let items_meta = pg_conn_mgr
        .metadata()
        .inspect_table_detail(pg_schema, "items")
        .await?;
    let mut tags = std::collections::HashMap::new();
    tags.insert("id".into(), RowTypeTag::I64);
    tags.insert("label".into(), RowTypeTag::Text);
    let spec = PgApplierTableSpec::from_pg_metadata(
        "items",
        &items_meta,
        &tags,
        MappingFingerprint([0x11; 32]),
        vec![],
    )?;
    let applier = PgTargetApplier::new(pool.clone(), target_node_id, holder_id, vec![spec])?;

    let state_q = quote_qualified_pg_table(pg_schema, PG_PIPELINE_STATE_TABLE)?;
    let applied_q = quote_qualified_pg_table(pg_schema, PG_APPLIED_EVENTS_TABLE)?;
    let client = pool.get_client_with_reconnect().await?;
    client
        .execute(
            &format!(
                "INSERT INTO {state_q} \
                 (\"pipeline_id\", \"source_node_id\", \"target_node_id\", \"source_generation\", \
                  \"event_id_high_watermark\", \"lease_epoch\", \"holder_id\", \"fence_seq\") \
                 VALUES ($1, $2, $3, $4::text::numeric, 0, 1, $5, 1)"
            ),
            &[
                &scope.pipeline_id,
                &scope.source_node_id,
                &target_node_id,
                &scope.source_generation.to_string(),
                &holder_id,
            ],
        )
        .await?;
    for &eid in applied_ids {
        client
            .execute(
                &format!(
                    "INSERT INTO {applied_q} \
                     (\"pipeline_id\", \"source_node_id\", \"source_generation\", \"event_id\", \
                      \"table_name\", \"write_committed\", \"ack_ready\") \
                     VALUES ($1, $2, $3::text::numeric, $4::text::numeric, 'items', TRUE, 1)"
                ),
                &[
                    &scope.pipeline_id,
                    &scope.source_node_id,
                    &scope.source_generation.to_string(),
                    &eid.to_string(),
                ],
            )
            .await?;
    }
    let endpoint = PgEndpointIdentity::inspect_live(
        &client,
        std::time::Duration::from_secs(5),
        pg_schema,
        target_node_id,
    )
    .await?;
    Ok((pg_conn_mgr, applier, endpoint))
}

async fn drop_pg_schema(pg: &PostgresConnector, schema: &str) -> Result<()> {
    let qschema = quote_pg_identifier(schema)?;
    let client = pg.pool().get_client_with_reconnect().await?;
    client
        .batch_execute(&format!("DROP SCHEMA IF EXISTS {qschema} CASCADE"))
        .await?;
    Ok(())
}

async fn verify_outbox_state_machine(
    connector: &MySql55Connector,
    mysql_cfg: &NodeConfig,
    admin: &mut Conn,
    items: &TableSchema,
    scope: &EventScope,
) -> Result<()> {
    let context = ApplyContext {
        scope: scope.clone(),
        lease_epoch: LeaseEpoch(1),
    };
    let lease = connector.acquire_lease(&scope.pipeline_id).await?;
    let source = connector
        .source_reader(
            MySql55ReaderConfig::new(&items.schema_name, GENERATION)
                .with_table_schema(items.clone()),
            context.clone(),
            lease,
            60,
        )
        .await?;
    let pipeline: &dyn SourceReader = &source;
    let mut writer = connector.get_conn().await?;
    writer
        .query_drop(
            "INSERT INTO items (id, label) VALUES (201, 'expired'), (202, 'retry'), \
         (203, 'dead'), (204, 'paused'), (205, 'recent'), (206, 'sentinel')",
        )
        .await?;
    let mut events = Vec::new();
    let pending = pipeline.poll_pending(100).await?;
    for id in 201..=206 {
        let key = PkPayload::new(vec![PkComponent::I64(id)]);
        events.push(
            pending
                .iter()
                .find(|event| event.table_name == "items" && event.new_pk.as_ref() == Some(&key))
                .cloned()
                .with_context(|| format!("capture fixture event for primary key {id}"))?,
        );
    }
    let receipt = |index: usize| committed_fixture(pipeline, &context, events[index].clone());
    let expired = receipt(0).await?;
    let retry = receipt(1).await?;
    let recent = receipt(4).await?;
    let sentinel = receipt(5).await?;
    let max_id = sentinel.event_ids()[0];
    ensure!(pipeline.outbox_watermark().await?.max_event_id == Some(max_id));
    // Commit receipts stand in for target transactions in this MySQL-only acceptance.
    pipeline.ack_events(&sentinel).await?;
    pipeline.ack_events(&expired).await?;
    pipeline.ack_events(&recent).await?;
    pipeline.ack_events(&expired).await?;
    let watermark: Option<u64> = writer
        .query_first("SELECT high_water_mark FROM sync_outbox_meta WHERE id = 1")
        .await?;
    ensure!(watermark == Some(max_id));

    let retry_error =
        SyncError::ConnectionError("database disconnected password=fixture-secret".into());
    pipeline
        .schedule_retry(&context, events[1].identity(), &retry_error)
        .await?;
    pipeline
        .schedule_retry(&context, events[0].identity(), &retry_error)
        .await?;
    let retry_state: (u8, u32, String, bool) = writer.exec_first(
        "SELECT status, attempts, last_error, next_attempt_at > NOW() FROM sync_outbox WHERE id = ?",
        (events[1].event_id,),
    ).await?.context("read rescheduled event")?;
    ensure!(retry_state.0 == OutboxStatus::Pending.as_u8() && retry_state.1 == 1 && retry_state.3);
    ensure!(retry_state.2.contains("[REDACTED]") && !retry_state.2.contains("fixture-secret"));

    ensure!(
        source
            .mark_dead_letter(
                &context,
                events[2].identity(),
                &SyncError::DataConversionError("bad fixture row".into()),
            )
            .await?
            .was_updated()
    );
    ensure!(
        source
            .mark_paused(
                &context,
                events[3].identity(),
                &SyncError::SchemaMismatch("fixture drift".into()),
            )
            .await?
            .was_updated()
    );
    for (index, status, attempts) in [
        (0, OutboxStatus::Acked, 0),
        (1, OutboxStatus::Pending, 1),
        (2, OutboxStatus::DeadLetter, 0),
        (3, OutboxStatus::Paused, 0),
        (4, OutboxStatus::Acked, 0),
        (5, OutboxStatus::Acked, 0),
    ] {
        let row: Option<(u8, u32)> = writer
            .exec_first(
                "SELECT status, attempts FROM sync_outbox WHERE id = ?",
                (events[index].event_id,),
            )
            .await?;
        ensure!(
            row == Some((status.as_u8(), attempts)),
            "unexpected Outbox status or attempts for {status}"
        );
    }
    let eligible = pipeline.poll_pending(100).await?;
    ensure!(eligible.iter().all(|event| {
        !events
            .iter()
            .any(|fixture| fixture.event_id == event.event_id)
    }));
    println!("validated exact idempotent ACK, retry delay and redaction, DEAD_LETTER and PAUSED");

    admin
        .exec_drop(
            "UPDATE sync_outbox SET acked_at = DATE_SUB(NOW(), INTERVAL 8 DAY) WHERE id IN (?, ?)",
            (events[0].event_id, max_id),
        )
        .await?;
    let selected = pipeline.list_purge_candidates(&context, 7, 100).await?;
    ensure!(selected.event_ids() == [events[0].event_id]);

    // Real dual-DB cleanup on MySQL 5.5.62 + PostgreSQL 18.7 (P1-3):
    // 1. Setup primary PG target schema and a second ("wrong") PG target schema.
    let local = PocDbConfig::from_env();
    let tok = unique_test_token()?;
    let pg_schema_ok = format!("bifrost_m25_pg_ok_{:x}_{:x}", std::process::id(), tok);
    let pg_schema_wrong = format!("bifrost_m25_pg_bad_{:x}_{:x}", std::process::id(), tok);
    let (pg_ok, pg_applier_ok, pg_ep_ok) = setup_pg_target_for_mysql_cleanup(
        &local,
        &pg_schema_ok,
        scope,
        "pg_target",
        "pg-holder-ok",
        &[events[0].event_id],
    )
    .await?;
    let (pg_wrong, pg_applier_wrong, _pg_ep_wrong) = setup_pg_target_for_mysql_cleanup(
        &local,
        &pg_schema_wrong,
        scope,
        "pg_target",
        "pg-holder-wrong",
        &[events[0].event_id],
    )
    .await?;

    let cleanup_res = async {
        let mysql_ep =
            MySqlEndpointIdentity::inspect_live(mysql_cfg, &items.schema_name, &scope.source_node_id)
                .await?;
        let mut purge_mysql_conn = connector.get_conn().await?;

        // Real PG cleanup on the primary schema produces a genuine sealed CleanedEvents.
        let cleaned_ok = pg_applier_ok
            .purge_applied_with_mysql_source(
                &context,
                &mut purge_mysql_conn,
                mysql_cfg,
                &mysql_ep,
                None,
                &selected,
            )
            .await?;

        // Counterexample 1: unbound MySql55SourceReader / MySql55Acker MUST fail closed with 0 rows deleted!
        let unbound_err = source.purge_acked(&cleaned_ok).await;
        ensure!(
            matches!(unbound_err, Err(SyncError::LeaseLost(_))),
            "unbound purge_acked must fail closed, got {unbound_err:?}"
        );
        let remaining_before: Option<u64> = writer
            .exec_first(
                "SELECT COUNT(*) FROM sync_outbox WHERE id = ?",
                (events[0].event_id,),
            )
            .await?;
        ensure!(remaining_before == Some(1));

        // Counterexample 2: CleanedEvents from a DIFFERENT PG schema MUST fail closed on a bound acker with 0 rows deleted!
        let cleaned_wrong = pg_applier_wrong
            .purge_applied_with_mysql_source(
                &context,
                &mut purge_mysql_conn,
                mysql_cfg,
                &mysql_ep,
                None,
                &selected,
            )
            .await?;

        drop(writer);
        source.release().await?;
        let bound_lease = connector.acquire_lease(&scope.pipeline_id).await?;
        let bound_source = connector
            .source_reader(
                MySql55ReaderConfig::new(&items.schema_name, GENERATION)
                    .with_table_schema(items.clone()),
                context.clone(),
                bound_lease,
                60,
            )
            .await?
            .with_target_cleanup_binding(pg_ep_ok.cleanup_binding()?);

        let wrong_schema_err = bound_source.purge_acked(&cleaned_wrong).await;
        ensure!(
            matches!(wrong_schema_err, Err(SyncError::LeaseLost(_))),
            "wrong-PG-schema CleanedEvents must fail closed, got {wrong_schema_err:?}"
        );

        let mut writer2 = connector.get_conn().await?;
        let still_present: Option<u64> = writer2
            .exec_first(
                "SELECT COUNT(*) FROM sync_outbox WHERE id = ?",
                (events[0].event_id,),
            )
            .await?;
        ensure!(still_present == Some(1));

        // Re-seed events[0] in pg_schema_ok (consumed during unbound test) and execute real end-to-end cleanup!
        {
            let applied_q = quote_qualified_pg_table(&pg_schema_ok, PG_APPLIED_EVENTS_TABLE)?;
            let c = pg_ok.pool().get_client_with_reconnect().await?;
            c.execute(
                &format!(
                    "INSERT INTO {applied_q} \
                     (\"pipeline_id\", \"source_node_id\", \"source_generation\", \"event_id\", \
                      \"table_name\", \"write_committed\", \"ack_ready\") \
                     VALUES ($1, $2, $3::text::numeric, $4::text::numeric, 'items', TRUE, 1)"
                ),
                &[
                    &scope.pipeline_id,
                    &scope.source_node_id,
                    &scope.source_generation.to_string(),
                    &events[0].event_id.to_string(),
                ],
            )
            .await?;
        }
        let selected_2 = bound_source.list_purge_candidates(&context, 7, 100).await?;
        ensure!(selected_2.event_ids() == [events[0].event_id]);
        let cleaned_2 = pg_applier_ok
            .purge_applied_with_mysql_source(
                &context,
                &mut purge_mysql_conn,
                mysql_cfg,
                &mysql_ep,
                None,
                &selected_2,
            )
            .await?;
        ensure!(bound_source.purge_acked(&cleaned_2).await? == 1);
        ensure!(bound_source.purge_acked(&cleaned_2).await? == 0);

        let rows: Vec<u64> = writer2
            .exec(
                "SELECT id FROM sync_outbox WHERE id BETWEEN ? AND ? ORDER BY id",
                (events[0].event_id, max_id),
            )
            .await?;
        ensure!(
            rows == events[1..]
                .iter()
                .map(|event| event.event_id)
                .collect::<Vec<_>>()
        );
        ensure!(bound_source.outbox_watermark().await?.max_event_id == Some(max_id));
        println!(
            "validated real dual-DB retention purge, endpoint binding counterexamples, and retained the maximum ID"
        );

        // Simulate a changed generation in the disposable schema while the old process still holds its lock.
        admin
            .exec_drop(
                "UPDATE sync_outbox_meta SET source_generation = ? WHERE id = 1",
                (GENERATION + 1,),
            )
            .await?;
        ensure!(matches!(
            bound_source.ack_events(&retry).await,
            Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                ..
            })
        ));
        let retry_status: Option<u8> = writer2
            .exec_first(
                "SELECT status FROM sync_outbox WHERE id = ?",
                (events[1].event_id,),
            )
            .await?;
        ensure!(retry_status == Some(OutboxStatus::Pending.as_u8()));
        ensure!(matches!(
            bound_source.poll_pending(100).await,
            Err(SyncError::TransactionError {
                kind: TransactionKind::LeaseLost,
                ..
            })
        ));
        drop(bound_source);
        connector
            .acquire_lease(&scope.pipeline_id)
            .await?
            .release()
            .await?;
        println!("validated stale generation rejection and failure closed");
        Ok(())
    }
    .await;

    let _ = drop_pg_schema(&pg_ok, &pg_schema_ok).await;
    let _ = drop_pg_schema(&pg_wrong, &pg_schema_wrong).await;
    let _ = pg_ok.close().await;
    let _ = pg_wrong.close().await;
    cleanup_res
}

async fn committed_fixture(
    source: &dyn SourceReader,
    context: &ApplyContext,
    event: OutboxEvent,
) -> Result<CommittedEvents> {
    let changes = source.resolve_event(&event).await?;
    let batch = ApplyBatch::new(context.scope.clone(), vec![event], changes)?;
    Ok(CommittedEvents::from_committed_batch(
        context,
        &batch,
        ApplyStats {
            applied_events: 1,
            upserted_rows: 1,
            ..Default::default()
        },
    )?)
}

async fn lease_lifecycle(
    connector: &MySql55Connector,
    admin: &mut Conn,
    pipeline: &str,
) -> Result<()> {
    let mut lease = connector.acquire_lease(pipeline).await?;
    ensure!(matches!(
        connector.acquire_lease(pipeline).await,
        Err(SyncError::TransactionError {
            kind: TransactionKind::LockConflict,
            ..
        })
    ));
    connector.reconnect().await?;
    connector.health_check().await?;
    lease.check().await?;
    lease.release().await?;

    let mut lease = connector.acquire_lease(pipeline).await?;
    let owner: u64 = admin
        .exec_first("SELECT IS_USED_LOCK(?)", (lease.lock_name(),))
        .await?
        .context("test lease should be held")?;
    admin.query_drop(format!("KILL CONNECTION {owner}")).await?;
    ensure!(matches!(
        lease.check().await,
        Err(SyncError::TransactionError {
            kind: TransactionKind::LeaseLost,
            ..
        })
    ));
    connector.acquire_lease(pipeline).await?.release().await?;
    println!("validated lease contention, pool reconnect, release and connection loss");
    Ok(())
}

async fn trigger_lifecycle(
    manager: &TriggerManager,
    install: &mut Conn,
    connector: &MySql55Connector,
    items: &TableSchema,
    scope: &EventScope,
) -> Result<()> {
    let schema = &items.schema_name;
    ensure!(manager.inspect(install, schema, "items").await?.is_empty());
    let installed = manager.install(install, items, scope).await?;
    ensure!(installed.len() == 3);
    manager.verify(install, items, scope).await?;
    let repeated = manager.install(install, items, scope).await?;
    ensure!(repeated == installed);
    let metadata = connector
        .metadata()
        .inspect_triggers(schema, "items")
        .await?;
    ensure!(metadata.len() == 3);
    ensure!(metadata.iter().all(|t| t.definer.is_some()
        && t.sql_mode.is_some()
        && t.character_set_client.as_deref() == Some("utf8mb4")
        && t.collation_connection.as_deref() == Some("utf8mb4_bin")
        && t.database_collation.is_some()));

    install
        .query_drop(
            "CREATE TRIGGER business_after_insert AFTER INSERT ON conflict_items \
         FOR EACH ROW SET @business_trigger_ran = 1",
        )
        .await?;
    let conflict = connector
        .metadata()
        .inspect_table(schema, "conflict_items")
        .await?;
    let error = manager
        .install(install, &conflict, scope)
        .await
        .err()
        .context("a business AFTER INSERT trigger should occupy the capture slot")?;
    ensure!(matches!(error.cause, TriggerError::Conflict(_)));
    ensure!(error.installed.is_empty());
    ensure!(
        manager
            .uninstall(install, schema, "conflict_items", scope)
            .await?
            .is_empty()
    );
    let live = manager.inspect(install, schema, "conflict_items").await?;
    ensure!(live.len() == 1 && live[0].name == "business_after_insert");

    let removed = manager.uninstall(install, schema, "items", scope).await?;
    ensure!(removed.len() == 3);
    ensure!(manager.inspect(install, schema, "items").await?.is_empty());
    ensure!(manager.verify(install, items, scope).await.is_err());
    println!("validated trigger inspection, registration, reuse, conflict refusal and uninstall");
    Ok(())
}

async fn capture_and_resolve(
    connector: &MySql55Connector,
    install: &mut Conn,
    manager: &TriggerManager,
    items: &TableSchema,
    scope: &EventScope,
) -> Result<()> {
    let schema = &items.schema_name;
    install.query_drop(
        "CREATE TABLE pairs (tenant INT NOT NULL, code VARBINARY(16) NOT NULL, label VARCHAR(40), \
         PRIMARY KEY (tenant, code)) ENGINE=InnoDB",
    ).await?;
    install.query_drop(
        "CREATE TABLE wire_keys (signed_id BIGINT NOT NULL, unsigned_id BIGINT UNSIGNED NOT NULL, \
         string_id VARCHAR(32) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL, \
         binary_id VARBINARY(16) NOT NULL, date_id DATE NOT NULL, datetime_id DATETIME NOT NULL, \
         timestamp_id TIMESTAMP NOT NULL DEFAULT '1970-01-02 00:00:00', decimal_id DECIMAL(12,4) NOT NULL, \
         PRIMARY KEY (signed_id, unsigned_id, string_id, binary_id, date_id, datetime_id, timestamp_id, decimal_id)) \
         ENGINE=InnoDB",
    ).await?;
    let inspector = connector.metadata();
    let pairs = inspector.preflight_table(schema, "pairs").await?;
    ensure!(matches!(
        inspector.preflight_table(schema, "wire_keys").await,
        Err(SyncError::SchemaMismatch(_))
    ));
    // Exercise the UTF-8 wire tag directly. The normal preflight rejects this collation.
    let wire = inspector.inspect_table(schema, "wire_keys").await?;
    for table in [items, &pairs, &wire] {
        manager.install(install, table, scope).await?;
    }
    let reader = connector.reader(
        MySql55ReaderConfig::new(schema, GENERATION).with_table_schemas([
            items.clone(),
            pairs,
            wire,
        ]),
    )?;

    verify_out_of_order(connector, &reader).await?;
    let mut writer = connector.get_conn().await?;
    verify_composite_key(&mut writer, &reader).await?;
    verify_wire_tags(&mut writer, &reader).await?;
    println!(
        "validated out-of-order polling across reconnect, current-state resolution and all eight wire tags"
    );
    Ok(())
}

async fn verify_out_of_order(connector: &MySql55Connector, reader: &MySql55Reader) -> Result<()> {
    let mut first = connector.get_conn().await?;
    let mut second = connector.get_conn().await?;
    first
        .query_drop("SET SESSION innodb_lock_wait_timeout = 5")
        .await?;
    second
        .query_drop("SET SESSION innodb_lock_wait_timeout = 5")
        .await?;
    let mut first_tx = first.start_transaction(Default::default()).await?;
    first_tx
        .query_drop("INSERT INTO items (id, label) VALUES (101, 'first')")
        .await?;
    let mut second_tx = second.start_transaction(Default::default()).await?;
    second_tx
        .query_drop("INSERT INTO items (id, label) VALUES (102, 'second')")
        .await?;
    second_tx.commit().await?;
    let late = reader.poll_pending(10).await?;
    ensure!(late.len() == 1 && late[0].new_pk == Some(PkPayload::new(vec![PkComponent::I64(102)])));
    first_tx.commit().await?;
    drop(first);
    drop(second);
    connector.reconnect().await?;
    let arrived = reader.poll_pending(10).await?;
    ensure!(arrived.len() == 2 && arrived[0].event_id < late[0].event_id && arrived[1] == late[0]);
    let single = reader.resolve_event(&arrived[0]).await?;
    ensure!(single.len() == 1 && single[0].change.op_type == OpType::Update);
    ensure!(single[0].change.values["label"] == SyncValue::String("first".into()));
    ensure!(single[0].source_event_ids == [arrived[0].event_id]);

    Ok(())
}

async fn verify_composite_key(writer: &mut Conn, reader: &MySql55Reader) -> Result<()> {
    let bytes = vec![0, 255, b'X'];
    writer
        .exec_drop(
            "INSERT INTO pairs VALUES (?, ?, ?)",
            (1, bytes.as_slice(), "pair"),
        )
        .await?;
    let pair = PkPayload::new(vec![PkComponent::I64(1), PkComponent::Bytes(bytes.clone())]);
    let inserted = reader
        .poll_pending(20)
        .await?
        .into_iter()
        .find(|event| event.table_name == "pairs")
        .context("capture composite insert")?;
    ensure!(inserted.new_pk.as_ref() == Some(&pair) && inserted.old_pk.is_none());
    let resolved = reader.resolve_event(&inserted).await?;
    ensure!(
        resolved.len() == 1
            && resolved[0].change.pk_values == [SyncValue::I64(1), SyncValue::Bytes(bytes.clone())]
    );
    writer
        .exec_drop(
            "UPDATE pairs SET tenant = 2 WHERE tenant = 1 AND code = ?",
            (bytes.as_slice(),),
        )
        .await?;
    let moved = reader
        .poll_pending(20)
        .await?
        .into_iter()
        .find(|event| event.table_name == "pairs" && event.op_type == OpType::Update)
        .context("capture composite primary-key move")?;
    let new_key = PkPayload::new(vec![PkComponent::I64(2), PkComponent::Bytes(bytes.clone())]);
    ensure!(moved.old_pk == Some(pair.clone()) && moved.new_pk == Some(new_key.clone()));
    let changes = reader.resolve_event(&moved).await?;
    ensure!(changes.len() == 2);
    ensure!(changes[0].source_key.pk == pair && changes[0].change.op_type == OpType::Delete);
    ensure!(changes[1].source_key.pk == new_key && changes[1].change.op_type == OpType::Update);
    writer
        .exec_drop(
            "DELETE FROM pairs WHERE tenant = 2 AND code = ?",
            (bytes.as_slice(),),
        )
        .await?;
    let deleted = reader
        .poll_pending(20)
        .await?
        .into_iter()
        .find(|event| event.table_name == "pairs" && event.op_type == OpType::Delete)
        .context("capture composite delete")?;
    ensure!(deleted.old_pk == Some(new_key.clone()) && deleted.new_pk.is_none());
    let changes = reader.resolve_event(&deleted).await?;
    ensure!(
        changes.len() == 1
            && changes[0].source_key.pk == new_key
            && changes[0].change.op_type == OpType::Delete
    );
    let stale = reader.resolve_event(&inserted).await?;
    ensure!(stale.len() == 1 && stale[0].change.op_type == OpType::Delete);

    Ok(())
}

async fn verify_wire_tags(writer: &mut Conn, reader: &MySql55Reader) -> Result<()> {
    let bytes = vec![0, 255, b'X'];
    writer
        .exec_drop(
            "INSERT INTO wire_keys VALUES (?, ?, ?, ?, '2024-01-01', '2024-01-01 02:03:04', \
         '2024-01-01 00:00:00', -42.7500)",
            (i64::MIN, u64::MAX, "混🚀", bytes.as_slice()),
        )
        .await?;
    let expected = PkPayload::new(vec![
        PkComponent::I64(i64::MIN),
        PkComponent::U64(u64::MAX),
        PkComponent::Utf8String("混🚀".into()),
        PkComponent::Bytes(bytes),
        PkComponent::Date("2024-01-01".into()),
        PkComponent::DateTime("2024-01-01 02:03:04".into()),
        PkComponent::Timestamp(1_704_067_200),
        PkComponent::Decimal("-42.7500".into()),
    ]);
    let actual: Vec<u8> = writer
        .query_first("SELECT new_pk_payload FROM sync_outbox WHERE table_name = 'wire_keys'")
        .await?
        .context("capture eight wire tags")?;
    ensure!(actual == expected.encode()?);
    let event = reader
        .poll_pending(20)
        .await?
        .into_iter()
        .find(|event| event.table_name == "wire_keys")
        .context("poll the eight-tag envelope")?;
    ensure!(event.new_pk == Some(expected.clone()));
    let changes = reader.resolve_event(&event).await?;
    ensure!(changes.len() == 1 && changes[0].source_key.pk == expected);
    let watermark = reader.outbox_watermark().await?;
    ensure!(
        watermark.source_generation == GENERATION && watermark.max_event_id == Some(event.event_id)
    );
    ensure!(
        watermark
            .next_event_id
            .is_some_and(|next| next > event.event_id)
    );
    Ok(())
}

async fn open_mysql_admin(local: &PocDbConfig) -> Result<Conn> {
    ensure!(
        matches!(local.mysql_host.as_str(), "127.0.0.1" | "localhost" | "::1"),
        "acceptance requires a loopback MySQL server"
    );
    Conn::new(
        OptsBuilder::default()
            .ip_or_hostname(local.mysql_host.clone())
            .tcp_port(local.mysql_port)
            .prefer_socket(false)
            .user(Some("root"))
            .pass(Some(local.mysql_root_password.clone())),
    )
    .await
    .map_err(|_| anyhow::anyhow!("connect to the local MySQL admin account"))
}

struct IsolatedMysqlDb {
    admin: Conn,
    local: PocDbConfig,
    schema: String,
    quoted: String,
    timestamp: u128,
}

impl IsolatedMysqlDb {
    async fn new(label: &str) -> Result<Self> {
        let local = PocDbConfig::from_env();
        let mut admin = open_mysql_admin(&local).await?;
        let timestamp = unique_test_token()?;
        let schema = format!("bifrost_m25_{label}_{:x}{timestamp:x}", std::process::id());
        let quoted = MySql55Dialect.quote_identifier(&schema)?;
        admin
            .query_drop(format!("CREATE DATABASE {quoted} CHARACTER SET utf8mb4"))
            .await?;
        Ok(Self {
            admin,
            local,
            schema,
            quoted,
            timestamp,
        })
    }

    async fn finish(mut self, result: Result<()>, drop_users_list: &[&str]) -> Result<()> {
        let user_cleanup = drop_test_users(&mut self.admin, drop_users_list).await;
        let db_cleanup = self
            .admin
            .query_drop(format!("DROP DATABASE IF EXISTS {}", self.quoted))
            .await
            .context("drop isolated MySQL test schema");
        let _ = self.admin.disconnect().await;
        finish_fixture(finish_fixture(result, user_cleanup), db_cleanup)
    }
}

#[allow(clippy::too_many_arguments)]
async fn setup_one_way_upgrade_fixture(
    admin: &mut Conn,
    local: &PocDbConfig,
    schema: &str,
    quoted_schema: &str,
    writer_user: &str,
    writer_password: &str,
    generation: u64,
    pipeline_id: &str,
) -> Result<(MySql55Connector, Conn, TableSchema, BidirectionalCapture)> {
    let runtime_user = format!("ru_{writer_user}");
    let runtime_pass = writer_password.to_owned();
    let account = format!("'{runtime_user}'@'%'");
    admin
        .query_drop(format!(
            "CREATE USER {account} IDENTIFIED BY '{runtime_pass}'"
        ))
        .await?;
    admin
        .query_drop(format!(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON {quoted_schema}.* TO {account}"
        ))
        .await?;
    let writer_account = format!("'{writer_user}'@'%'");
    admin
        .query_drop(format!(
            "CREATE USER {writer_account} IDENTIFIED BY '{writer_password}'"
        ))
        .await?;

    let config = node_config(local, schema, runtime_user, runtime_pass);
    let connector = MySql55Connector::new(config)?;
    connector.connect().await?;
    let mut install = connector.installation_conn().await?;
    for ddl in MySql55Dialect.create_system_tables_sql(schema)? {
        install.query_drop(ddl).await?;
    }
    install
        .exec_drop(
            "UPDATE sync_outbox_meta SET source_generation = ? WHERE id = 1",
            (generation,),
        )
        .await?;
    install
        .query_drop(
            "CREATE TABLE items (id BIGINT NOT NULL PRIMARY KEY, label VARCHAR(32)) ENGINE=InnoDB",
        )
        .await?;
    install
        .query_drop(
            "CREATE TRIGGER fixture_preserve BEFORE INSERT ON items FOR EACH ROW SET NEW.id = NEW.id",
        )
        .await?;
    admin
        .query_drop(format!(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON {quoted_schema}.items TO {writer_account}"
        ))
        .await?;

    let table = connector
        .metadata()
        .preflight_table(schema, "items")
        .await?;
    let payload = PayloadConfig::default();
    let verified_budget = preflight_budget_for(
        &connector,
        None,
        &table,
        &payload,
        payload.max_inline_row_bytes.min(4_096) as u64,
        schema,
        pipeline_id,
    )
    .await?;
    let layout = MySql55RowLayout::new(
        &table,
        &["id", "label"],
        MappingFingerprint([0xc4; 32]),
        payload,
        verified_budget,
    )?;
    let capture = BidirectionalCapture {
        layout,
        peer_node_id: "pg".into(),
        apply_username: writer_user.to_owned(),
        pools: CapturePools::new(&connector, &connector),
    };
    Ok((connector, install, table, capture))
}

/// The configured MySQL capture tables of a test pipeline, derived through `SyncConfig`.
fn configured_tables(
    pipeline_id: &str,
    schema: &str,
    tables: &[&str],
) -> Result<ConfiguredCaptureTables> {
    let mut cfg = SyncConfig::load_from_str(include_str!("../config.example.toml"))?;
    cfg.pipeline.id = pipeline_id.into();
    cfg.pipeline.source = "mysql".into();
    cfg.tables = tables
        .iter()
        .map(|table| {
            let mapping: TableConfig = toml::from_str(&format!(
                "source = \"{table}\"\nsource_schema = \"{schema}\"\ntarget = \"{table}\"\nprimary_key = [\"id\"]"
            ))?;
            Ok(((*table).to_owned(), mapping))
        })
        .collect::<Result<_>>()?;
    Ok(ConfiguredCaptureTables::from_config(&cfg)?)
}

async fn drop_test_users(admin: &mut Conn, users: &[&str]) -> Result<()> {
    let mut first_err: Option<anyhow::Error> = None;
    for user in users {
        let sql = format!("DROP USER '{user}'@'%'");
        if let Err(err) = admin.query_drop(sql).await
            && first_err.is_none()
        {
            first_err = Some(err.into());
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

async fn exercise_capture_lifecycle_crash_recovery() -> Result<()> {
    // 1. Test pending-intent trigger registration + install_with_fault convergence on retry.
    {
        let mut db = IsolatedMysqlDb::new("install_fault").await?;
        let writer = format!("wi{:010x}", db.timestamp & 0x00_ffff_ffff);
        let runtime = format!("ru_{writer}");
        let password = "LifecyclePass_123".to_owned();
        let res = async {
            let (connector, mut install, table, capture) = setup_one_way_upgrade_fixture(
                &mut db.admin,
                &db.local,
                &db.schema,
                &db.quoted,
                &writer,
                &password,
                1,
                &format!("{}_install", db.schema),
            )
            .await?;
            let add_cols: Vec<String> = BIDIRECTIONAL_OUTBOX_COLUMNS
                .iter()
                .map(|(name, col)| format!("ADD COLUMN `{name}` {col}"))
                .collect();
            install
                .query_drop(format!("ALTER TABLE sync_outbox {}", add_cols.join(", ")))
                .await?;
            for ddl in MySql55Dialect.create_bidirectional_system_tables_sql(&db.schema)? {
                install.query_drop(ddl).await?;
            }
            let manager = TriggerManager::new(&db.schema)?.with_bidirectional_capture(capture);
            let scope = EventScope {
                pipeline_id: format!("{}_install", db.schema),
                source_node_id: "mysql".into(),
                source_generation: 1,
            };

            let before_err = manager
                .install_capture_with_fault(
                    &table,
                    &scope,
                    Some(TriggerLifecycleFault::BeforeTriggerCreate(OpType::Update)),
                )
                .await;
            ensure!(before_err.is_err());
            ensure!(manager.verify_capture(&table, &scope).await.is_err());

            let after_err = manager
                .install_capture_with_fault(
                    &table,
                    &scope,
                    Some(TriggerLifecycleFault::AfterTriggerCreateBeforeRegister(
                        OpType::Update,
                    )),
                )
                .await;
            ensure!(after_err.is_err());
            let pending_tags: Vec<Option<Vec<u8>>> = install
                .query(format!(
                    "SELECT SUBSTRING(fingerprint, 1, 1) FROM {TRIGGER_REGISTRY_TABLE} ORDER BY trigger_name"
                ))
                .await?;
            ensure!(pending_tags.iter().any(|tag| tag.as_deref() == Some(&[2u8])));
            ensure!(
                manager.verify_capture(&table, &scope).await.is_err(),
                "verify must reject unpromoted pending trigger registrations"
            );

            let installed = manager.install_capture(&table, &scope).await?;
            ensure!(installed.trigger_names().len() == 3);
            manager.verify_capture(&table, &scope).await?;
            let active_tags: Vec<Option<Vec<u8>>> = install
                .query(format!(
                    "SELECT SUBSTRING(fingerprint, 1, 1) FROM {TRIGGER_REGISTRY_TABLE} ORDER BY trigger_name"
                ))
                .await?;
            ensure!(
                active_tags.len() == 3
                    && active_tags
                        .iter()
                        .all(|tag| tag.as_deref() == Some(&[1u8]))
            );
            drop(install);
            connector.close().await?;
            Ok(())
        }
        .await;
        db.finish(res, &[&writer, &runtime]).await?;
    }

    // 2. Test reentrant upgrade_one_way_to_bidirectional with RequireDrained policy.
    {
        let mut db = IsolatedMysqlDb::new("upg_drained").await?;
        let writer = format!("wd{:010x}", db.timestamp & 0x00_ffff_ffff);
        let runtime = format!("ru_{writer}");
        let password = "LifecyclePass_123".to_owned();
        let res = async {
            let (connector, mut install, table, capture) = setup_one_way_upgrade_fixture(
                &mut db.admin,
                &db.local,
                &db.schema,
                &db.quoted,
                &writer,
                &password,
                1,
                &format!("{}_pipe", db.schema),
            )
            .await?;
            let legacy_mgr = TriggerManager::new(&db.schema)?;
            let bi_mgr = TriggerManager::new(&db.schema)?.with_bidirectional_capture(capture);
            let old_scope = EventScope {
                pipeline_id: format!("{}_pipe", db.schema),
                source_node_id: "mysql".into(),
                source_generation: 1,
            };
            let plan = CaptureUpgradePlan {
                old_scope: old_scope.clone(),
                new_scope: old_scope.clone(),
                outbox_policy: LegacyOutboxPolicy::RequireDrained,
            };
            let configured = configured_tables(&old_scope.pipeline_id, &db.schema, &["items"])?;
            let old_triggers = legacy_mgr.install(&mut install, &table, &old_scope).await?;
            ensure!(old_triggers.len() == 3);

            install
                .query_drop("INSERT INTO items (id, label) VALUES (99, 'pending')")
                .await?;
            let blocked = bi_mgr
                .upgrade_one_way_to_bidirectional(&table, &plan, &configured)
                .await;
            ensure!(matches!(
                blocked,
                Err(TriggerError::Sync(SyncError::ConflictPending(_)))
            ));
            legacy_mgr.verify(&mut install, &table, &old_scope).await?;

            install
                .query_drop("UPDATE sync_outbox SET status = 1")
                .await?;
            for fault in [
                TriggerLifecycleFault::AfterOwnershipVerified,
                TriggerLifecycleFault::AfterOldTriggerDropped(OpType::Insert),
                TriggerLifecycleFault::AfterDdlMigrated,
                TriggerLifecycleFault::BeforeTriggerCreate(OpType::Update),
                TriggerLifecycleFault::AfterTriggerCreateBeforeRegister(OpType::Update),
                TriggerLifecycleFault::BeforeVerify,
            ] {
                let err = bi_mgr
                    .upgrade_one_way_to_bidirectional_with_fault(
                        &table,
                        &plan,
                        &configured,
                        Some(fault),
                    )
                    .await;
                ensure!(err.is_err(), "expected fault {fault:?} to abort mid-upgrade");
            }

            let installed = bi_mgr
                .upgrade_one_way_to_bidirectional(&table, &plan, &configured)
                .await?;
            ensure!(installed.len() == 3);
            ensure!(
                bi_mgr
                    .upgrade_one_way_to_bidirectional(&table, &plan, &configured)
                    .await?
                    == installed
            );
            // M6: a bidirectional verify through an external connection is refused; it runs
            // only through the capture's write connector.
            ensure!(matches!(
                bi_mgr.verify(&mut install, &table, &plan.new_scope).await,
                Err(TriggerError::Sync(SyncError::ConfigurationError(_)))
            ));
            bi_mgr.verify_capture(&table, &plan.new_scope).await?;
            let business_trigger: Option<u8> = install
                .query_first("SELECT 1 FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE() AND TRIGGER_NAME = 'fixture_preserve'")
                .await?;
            ensure!(business_trigger == Some(1));
            let acked_history: Option<u64> = install
                .query_first("SELECT COUNT(*) FROM sync_outbox WHERE status = 1")
                .await?;
            ensure!(acked_history == Some(1));

            install
                .query_drop("INSERT INTO items (id, label) VALUES (100, 'bi-ready')")
                .await?;
            let origin: Option<String> = install
                .query_first("SELECT origin_node_id FROM sync_outbox WHERE status = 0 ORDER BY id DESC LIMIT 1")
                .await?;
            ensure!(origin.as_deref() == Some("mysql"));
            drop(install);
            connector.close().await?;
            Ok(())
        }
        .await;
        db.finish(res, &[&writer, &runtime]).await?;
    }

    // 3. Test reentrant upgrade_one_way_to_bidirectional with IsolateLegacyGeneration (gen 1 -> gen 2).
    let mut db = IsolatedMysqlDb::new("upg_isolate").await?;
    let writer = format!("wl{:010x}", db.timestamp & 0x00_ffff_ffff);
    let runtime = format!("ru_{writer}");
    let password = "LifecyclePass_123".to_owned();
    let res = async {
        let (connector, mut install, table, capture) = setup_one_way_upgrade_fixture(
            &mut db.admin,
            &db.local,
            &db.schema,
            &db.quoted,
            &writer,
            &password,
            1,
            &format!("{}_pipe", db.schema),
        )
        .await?;
        let legacy_mgr = TriggerManager::new(&db.schema)?;
        let bi_mgr = TriggerManager::new(&db.schema)?.with_bidirectional_capture(capture.clone());
        let old_scope = EventScope {
            pipeline_id: format!("{}_pipe", db.schema),
            source_node_id: "mysql".into(),
            source_generation: 1,
        };
        let new_scope = EventScope {
            pipeline_id: old_scope.pipeline_id.clone(),
            source_node_id: old_scope.source_node_id.clone(),
            source_generation: 2,
        };
        let plan = CaptureUpgradePlan {
            old_scope: old_scope.clone(),
            new_scope: new_scope.clone(),
            outbox_policy: LegacyOutboxPolicy::IsolateLegacyGeneration,
        };
        let configured = configured_tables(&old_scope.pipeline_id, &db.schema, &["items"])?;
        legacy_mgr.install(&mut install, &table, &old_scope).await?;
        install
            .query_drop("INSERT INTO items (id, label) VALUES (501, 'acked'), (502, 'pending')")
            .await?;
        install
            .query_drop("UPDATE sync_outbox SET status = 1 WHERE id = (SELECT min_id FROM (SELECT MIN(id) AS min_id FROM sync_outbox) AS t)")
            .await?;

        for fault in [
            TriggerLifecycleFault::AfterOwnershipVerified,
            TriggerLifecycleFault::AfterOldTriggerDropped(OpType::Update),
            TriggerLifecycleFault::AfterLegacyIsolated,
            TriggerLifecycleFault::AfterDdlMigrated,
            TriggerLifecycleFault::BeforeTriggerCreate(OpType::Delete),
            TriggerLifecycleFault::AfterTriggerCreateBeforeRegister(OpType::Delete),
            TriggerLifecycleFault::BeforeVerify,
        ] {
            let err = bi_mgr
                .upgrade_one_way_to_bidirectional_with_fault(
                    &table,
                    &plan,
                    &configured,
                    Some(fault),
                )
                .await;
            ensure!(err.is_err(), "expected fault {fault:?} to abort mid-upgrade");
        }

        let installed = bi_mgr
            .upgrade_one_way_to_bidirectional(&table, &plan, &configured)
            .await?;
        ensure!(installed.len() == 3);
        ensure!(
            bi_mgr
                .upgrade_one_way_to_bidirectional(&table, &plan, &configured)
                .await?
                == installed
        );
        bi_mgr.verify_capture(&table, &new_scope).await?;

        let meta_gen: Option<u64> = install
            .query_first("SELECT source_generation FROM sync_outbox_meta WHERE id = 1")
            .await?;
        ensure!(meta_gen == Some(2));
        let archived: Option<(String, String, u8)> = install
            .query_first("SELECT table_name, op_type, status FROM sync_outbox_legacy_gen_1")
            .await?;
        ensure!(archived == Some(("items".into(), "I".into(), 0)));
        let pending_after_isolate: Option<u64> = install
            .query_first("SELECT COUNT(*) FROM sync_outbox WHERE status <> 1")
            .await?;
        ensure!(pending_after_isolate == Some(0));
        ensure!(
            connector
                .metadata()
                .inspect_table(&db.schema, CAPTURE_VERSIONS_TABLE)
                .await?
                .storage_engine
                .as_deref()
                == Some("InnoDB")
        );
        let outbox_meta_cols = connector
            .metadata()
            .inspect_table(&db.schema, OUTBOX_TABLE)
            .await?;
        for (col, _) in BIDIRECTIONAL_OUTBOX_COLUMNS {
            ensure!(
                outbox_meta_cols.columns.iter().any(|c| c.name == *col),
                "missing upgraded outbox column {col}"
            );
        }
        let business_trigger: Option<u8> = install
            .query_first("SELECT 1 FROM information_schema.TRIGGERS WHERE TRIGGER_SCHEMA = DATABASE() AND TRIGGER_NAME = 'fixture_preserve'")
            .await?;
        ensure!(business_trigger == Some(1));

        install
            .query_drop("CREATE TABLE peer_items (id BIGINT NOT NULL PRIMARY KEY) ENGINE=InnoDB")
            .await?;
        let target_table = connector.metadata().preflight_table(&db.schema, "peer_items").await?;
        install
            .exec_drop(
                format!(
                    "INSERT INTO {PIPELINE_STATE_TABLE} \
                     (`pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, \
                      `event_id_high_watermark`, `lease_epoch`, `holder_id`, `fence_seq`, `updated_at`) \
                     VALUES (?, ?, ?, ?, 0, 1, 'test-holder', 1, UTC_TIMESTAMP()) \
                     ON DUPLICATE KEY UPDATE `target_node_id` = VALUES(`target_node_id`), \
                     `source_generation` = VALUES(`source_generation`), `lease_epoch` = VALUES(`lease_epoch`), \
                     `updated_at` = UTC_TIMESTAMP()"
                ),
                (&new_scope.pipeline_id, &new_scope.source_node_id, "pg", new_scope.source_generation),
            )
            .await?;
        let mut business = connector.get_conn().await?;
        business
            .query_drop("INSERT INTO items (id, label) VALUES (503, 'gen2-bi')")
            .await?;
        let absent_key = AuditKey::for_pipeline(&[0x55_u8; 32], &new_scope.pipeline_id)?;
        let context = BidirectionalApplyContext::new(
            ApplyContext {
                scope: new_scope.clone(),
                lease_epoch: LeaseEpoch(1),
            },
            "pg".into(),
        )?
        .with_target_authority(3, absent_key)?;
        let lease = connector.acquire_lease(&new_scope.pipeline_id).await?;
        let source = connector
            .source_reader(
                MySql55ReaderConfig::new(&db.schema, 2)
                    .with_installed_capture(&bi_mgr.verify_capture(&table, &new_scope).await?),
                context.apply_context().clone(),
                lease,
                1,
            )
            .await?;
        let events = source.poll_bidirectional(&context, 10).await?;
        ensure!(events.len() == 1);
        ensure!(events[0].source_generation == new_scope.source_generation);
        ensure!(events[0].origin_node_id.as_deref() == Some(new_scope.source_node_id.as_str()));
        validate_reader_output(&source, &context, &connector, Some(&mut db.admin), &target_table, &events[0]).await?;
        drop(source);
        drop(business);
        drop(install);
        connector.close().await?;
        Ok(())
    }
    .await;
    db.finish(res, &[&writer, &runtime]).await?;

    // 4. Test M5 multi-table upgrade_pipeline_one_way_to_bidirectional_with_fault (gen 1 -> gen 2):
    //    shared source_generation must switch ONCE after ALL tables drop legacy triggers so crash
    //    during table 2's upgrade resumes cleanly from old_gen -> new_gen without LeaseLost.
    {
        let mut db = IsolatedMysqlDb::new("upg_multi").await?;
        let writer = format!("wm{:010x}", db.timestamp & 0x00_ffff_ffff);
        let runtime = format!("ru_{writer}");
        let password = "LifecyclePass_123".to_owned();
        let res = async {
            let (connector, mut install, table_a, capture_a) = setup_one_way_upgrade_fixture(
                &mut db.admin,
                &db.local,
                &db.schema,
                &db.quoted,
                &writer,
                &password,
                1,
                &format!("{}_multipipe", db.schema),
            )
            .await?;
            install
                .query_drop(
                    "CREATE TABLE items_b (id BIGINT NOT NULL PRIMARY KEY, title VARCHAR(32)) ENGINE=InnoDB",
                )
                .await?;
            db.admin
                .query_drop(format!(
                    "GRANT SELECT, INSERT, UPDATE, DELETE ON {}.items_b TO '{writer}'@'%'",
                    db.quoted
                ))
                .await?;
            let table_b = connector
                .metadata()
                .preflight_table(&db.schema, "items_b")
                .await?;
            let layout_b = MySql55RowLayout::new(
                &table_b,
                &["id", "title"],
                MappingFingerprint([0xe5; 32]),
                PayloadConfig::default(),
                capture_a.layout.verified_packet_budget(),
            )?;
            let capture_b = BidirectionalCapture {
                layout: layout_b,
                peer_node_id: "pg".into(),
                apply_username: writer.clone(),
                pools: capture_a.pools.clone(),
            };

            let legacy_mgr = TriggerManager::new(&db.schema)?;
            let bi_mgr = TriggerManager::new(&db.schema)?;
            let old_scope = EventScope {
                pipeline_id: format!("{}_multipipe", db.schema),
                source_node_id: "mysql".into(),
                source_generation: 1,
            };
            let new_scope = EventScope {
                source_generation: 2,
                ..old_scope.clone()
            };
            let plan = CaptureUpgradePlan {
                old_scope: old_scope.clone(),
                new_scope: new_scope.clone(),
                outbox_policy: LegacyOutboxPolicy::IsolateLegacyGeneration,
            };
            legacy_mgr.install(&mut install, &table_a, &old_scope).await?;
            legacy_mgr.install(&mut install, &table_b, &old_scope).await?;
            install
                .query_drop("INSERT INTO items (id, label) VALUES (11, 'acked-a'), (12, 'pend-a')")
                .await?;
            install
                .query_drop("INSERT INTO items_b (id, title) VALUES (21, 'pend-b')")
                .await?;
            install
                .query_drop("UPDATE sync_outbox SET status = 1 WHERE table_name = 'items' AND id = (SELECT min_id FROM (SELECT MIN(id) AS min_id FROM sync_outbox) AS t)")
                .await?;

            let targets = [(&table_a, &capture_a), (&table_b, &capture_b)];
            let configured =
                configured_tables(&old_scope.pipeline_id, &db.schema, &["items", "items_b"])?;

            // M5: the configuration is authoritative. A configured table the caller omits is
            // rejected even when it has no trigger yet, before any generation switch.
            let configured_extra = configured_tables(
                &old_scope.pipeline_id,
                &db.schema,
                &["items", "items_b", "items_d"],
            )?;
            let config_omitted = bi_mgr
                .upgrade_pipeline_one_way_to_bidirectional(
                    &targets,
                    &plan,
                    &configured_extra,
                )
                .await;
            ensure!(
                matches!(&config_omitted, Err(TriggerError::Sync(SyncError::SchemaMismatch(message))) if message.contains("items_d")),
                "a configured table missing from the upgrade must fail closed, got {config_omitted:?}"
            );

            // M5: the inventory is only complete if the installer provably sees every trigger on
            // the server. Accounts that might miss triggers in some schema fail closed.
            let low = format!("lp{:010x}", db.timestamp & 0x00_ffff_ffff);
            db.admin
                .query_drop(format!("CREATE USER '{low}'@'%' IDENTIFIED BY '{password}'"))
                .await?;
            let low_result: Result<()> = async {
                db.admin
                    .query_drop(format!(
                        "GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, DROP, ALTER, INDEX ON {}.* TO '{low}'@'%'",
                        db.quoted
                    ))
                    .await?;
                // The upgrade installs through the captures' write connector, so the
                // low-privilege account is that connector's (installation) identity.
                let low_mgr = MySql55Connector::new(NodeConfig {
                    install_credentials: None,
                    ..node_config(&db.local, &db.schema, low.clone(), password.clone())
                })?;
                let low_pools = CapturePools::new(&low_mgr, &low_mgr);
                let low_a = BidirectionalCapture {
                    pools: low_pools.clone(),
                    ..capture_a.clone()
                };
                let low_b = BidirectionalCapture {
                    pools: low_pools,
                    ..capture_b.clone()
                };
                let low_targets = [(&table_a, &low_a), (&table_b, &low_b)];
                db.admin
                    .query_drop(format!(
                        "CREATE TABLE {}.`col_grant_spoof` (`x), TRIGGER ON *.* TO '{low}'@'%'` INT, `y` INT) ENGINE=InnoDB",
                        db.quoted
                    ))
                    .await?;
                for (grant, expected) in [
                    // Column-level SELECT on a column whose unquoted name in SHOW GRANTS looks like
                    // `GRANT SELECT (y, x), TRIGGER ON *.* TO '<low>'@'%') ON ...` must be rejected.
                    (
                        format!(
                            "GRANT SELECT (`x), TRIGGER ON *.* TO '{low}'@'%'`, `y`) ON {}.`col_grant_spoof` TO '{low}'@'%'",
                            db.quoted
                        ),
                        "TRIGGER ON *.*",
                    ),
                    // Table-level TRIGGER only: items_b's registered triggers would be hidden.
                    (format!("GRANT TRIGGER ON {}.items TO '{low}'@'%'", db.quoted), "TRIGGER ON *.*"),
                    // Schema-wide TRIGGER without global TRIGGER cannot prove server-wide visibility.
                    (format!("GRANT TRIGGER ON {}.* TO '{low}'@'%'", db.quoted), "TRIGGER ON *.*"),
                    // SHOW DATABASES alone still does not grant global TRIGGER ON *.*.
                    (format!("GRANT SHOW DATABASES ON *.* TO '{low}'@'%'"), "TRIGGER ON *.*"),
                    // Even wildcard database-level TRIGGER (`%`.*) cannot substitute for TRIGGER ON *.*.
                    (format!("GRANT TRIGGER ON `%`.* TO '{low}'@'%'"), "TRIGGER ON *.*"),
                ] {
                    db.admin.query_drop(grant).await?;
                    let hidden = bi_mgr
                        .upgrade_pipeline_one_way_to_bidirectional(&low_targets, &plan, &configured)
                        .await;
                    ensure!(
                        matches!(&hidden, Err(TriggerError::Sync(SyncError::AuthenticationError(message))) if message.contains(expected)),
                        "an installer with incomplete trigger visibility must fail closed ({expected}), got {hidden:?}"
                    );
                }
                db.admin
                    .query_drop(format!("DROP TABLE {}.`col_grant_spoof`", db.quoted))
                    .await?;
                Ok(())
            }
            .await;
            let low_cleanup = db
                .admin
                .query_drop(format!("DROP USER '{low}'@'%'"))
                .await
                .context("drop low-privilege installer");
            finish_fixture(low_result, low_cleanup)?;

            // M5: an unregistered legacy `bifrost_` trigger in ANY other schema that writes this
            // pipeline's Outbox is found by the server-wide scan.
            let stray_schema = format!("{}_x", db.schema);
            let stray_quoted = MySql55Dialect.quote_identifier(&stray_schema)?;
            db.admin
                .query_drop(format!("CREATE DATABASE {stray_quoted}"))
                .await?;
            let stray_result: Result<()> = async {
                db.admin
                    .query_drop(format!(
                        "CREATE TABLE {stray_quoted}.`stray_items` (id BIGINT NOT NULL PRIMARY KEY) ENGINE=InnoDB"
                    ))
                    .await?;
                db.admin
                    .query_drop(format!(
                        "CREATE TRIGGER {stray_quoted}.`bifrost_stray_items_legacy_i` AFTER INSERT ON {stray_quoted}.`stray_items` \
                         FOR EACH ROW INSERT INTO {}.`sync_outbox` (`table_name`, `op_type`) VALUES ('stray_items', 'I')",
                        db.quoted
                    ))
                    .await?;
                let stray = bi_mgr
                    .upgrade_pipeline_one_way_to_bidirectional(
                        &targets,
                        &plan,
                        &configured,
                    )
                    .await;
                ensure!(
                    matches!(&stray, Err(TriggerError::Sync(SyncError::SchemaMismatch(message))) if message.contains("bifrost_stray_items_legacy_i")),
                    "a hidden legacy trigger in another schema must be detected, got {stray:?}"
                );
                Ok(())
            }
            .await;
            let stray_cleanup = db
                .admin
                .query_drop(format!("DROP DATABASE {stray_quoted}"))
                .await
                .context("drop stray trigger schema");
            finish_fixture(stray_result, stray_cleanup)?;
            let no_switch: Option<u64> = install
                .query_first("SELECT source_generation FROM sync_outbox_meta WHERE id = 1")
                .await?;
            ensure!(no_switch == Some(1), "fail-closed inventory checks must not switch generation");

            // Fresh DB-derived manifest rejection: even before any interrupted upgrade exists,
            // calling upgrade with only `[table_a]` while `[table_a, table_b]` both have legacy
            // one-way triggers in DB MUST fail closed BEFORE switching generation or mutating state!
            let fresh_partial_err = bi_mgr
                .upgrade_pipeline_one_way_to_bidirectional(
                    &[(&table_a, &capture_a)],
                    &plan,
                    &configured,
                )
                .await;
            ensure!(
                fresh_partial_err.is_err(),
                "passing partial table subset when DB has legacy triggers on both items and items_b must fail"
            );
            let pre_gen: Option<u64> = install
                .query_first("SELECT source_generation FROM sync_outbox_meta WHERE id = 1")
                .await?;
            ensure!(pre_gen == Some(1), "fresh partial rejection must keep generation at 1");

            for (fault_tbl, fault) in [
                (None, TriggerLifecycleFault::AfterOwnershipVerified),
                (
                    Some("items"),
                    TriggerLifecycleFault::AfterOldTriggerDropped(OpType::Insert),
                ),
                (
                    Some("items_b"),
                    TriggerLifecycleFault::AfterOldTriggerDropped(OpType::Update),
                ),
                (
                    Some("items_b"),
                    TriggerLifecycleFault::AfterOldTriggerDroppedBeforeUnregister(OpType::Delete),
                ),
                (None, TriggerLifecycleFault::AfterLegacyIsolated),
                (None, TriggerLifecycleFault::AfterDdlMigrated),
                (
                    Some("items_b"),
                    TriggerLifecycleFault::BeforeTriggerCreate(OpType::Insert),
                ),
                (
                    Some("items_b"),
                    TriggerLifecycleFault::AfterTriggerCreateBeforeRegister(OpType::Update),
                ),
                (None, TriggerLifecycleFault::BeforeVerify),
            ] {
                let err = bi_mgr
                    .upgrade_pipeline_one_way_to_bidirectional_with_fault(
                        &targets,
                        &plan,
                        &configured,
                        fault_tbl,
                        Some(fault),
                    )
                    .await;
                ensure!(
                    err.is_err(),
                    "expected multi-table fault ({fault_tbl:?}, {fault:?}) to abort"
                );
            }

            // Partial subset resume or changed policy MUST be rejected and NEVER mark COMPLETED.
            let partial_err = bi_mgr
                .upgrade_pipeline_one_way_to_bidirectional(
                    &[(&table_a, &capture_a)],
                    &plan,
                    &configured,
                )
                .await;
            ensure!(
                partial_err.is_err(),
                "resuming multi-table upgrade with only a subset of manifest tables must fail"
            );
            let sentinel_phase: Option<String> = install
                .exec_first(
                    "SELECT `phase` FROM sync_capture_upgrade_state WHERE `pipeline_id` = ? AND `table_name` = '*'",
                    (&plan.new_scope.pipeline_id,),
                )
                .await?;
            ensure!(
                sentinel_phase.as_deref() != Some("COMPLETED") && sentinel_phase.is_some(),
                "partial resume must NOT mark upgrade COMPLETED, got {sentinel_phase:?}"
            );

            let altered_policy_plan = CaptureUpgradePlan {
                new_scope: old_scope.clone(),
                outbox_policy: LegacyOutboxPolicy::RequireDrained,
                ..plan.clone()
            };
            let policy_err = bi_mgr
                .upgrade_pipeline_one_way_to_bidirectional(
                    &targets,
                    &altered_policy_plan,
                    &configured,
                )
                .await;
            ensure!(
                policy_err.is_err(),
                "resuming interrupted upgrade with changed policy must fail"
            );

            let installed = bi_mgr
                .upgrade_pipeline_one_way_to_bidirectional(&targets, &plan, &configured)
                .await?;
            ensure!(installed.len() == 6);
            let final_sentinel_phase: Option<String> = install
                .exec_first(
                    "SELECT `phase` FROM sync_capture_upgrade_state WHERE `pipeline_id` = ? AND `table_name` = '*'",
                    (&plan.new_scope.pipeline_id,),
                )
                .await?;
            ensure!(final_sentinel_phase.as_deref() == Some("COMPLETED"));
            let verified_table_count: Option<u64> = install
                .exec_first(
                    "SELECT COUNT(*) FROM sync_capture_upgrade_state WHERE `pipeline_id` = ? AND `table_name` <> '*' AND `phase` = 'VERIFIED'",
                    (&plan.new_scope.pipeline_id,),
                )
                .await?;
            ensure!(verified_table_count == Some(2));
            let partial_after_done = bi_mgr
                .upgrade_pipeline_one_way_to_bidirectional(
                    &[(&table_a, &capture_a)],
                    &plan,
                    &configured,
                )
                .await;
            ensure!(
                partial_after_done.is_err(),
                "even after COMPLETED, mismatched table subset must fail"
            );

            // Residual old one-way trigger check: create another table with a legacy one-way
            // trigger in the schema and verify any gen2->gen3 completion attempt refuses to mark COMPLETED.
            install
                .query_drop(
                    "CREATE TABLE items_c (id BIGINT NOT NULL PRIMARY KEY, code VARCHAR(16)) ENGINE=InnoDB",
                )
                .await?;
            let table_c = connector
                .metadata()
                .preflight_table(&db.schema, "items_c")
                .await?;
            let extra_scope = EventScope {
                source_generation: 3,
                ..plan.new_scope.clone()
            };
            legacy_mgr.install(&mut install, &table_c, &plan.new_scope).await?;
            let gen3_plan = CaptureUpgradePlan {
                old_scope: plan.new_scope.clone(),
                new_scope: extra_scope,
                outbox_policy: LegacyOutboxPolicy::IsolateLegacyGeneration,
            };
            let residual_err = bi_mgr
                .upgrade_pipeline_one_way_to_bidirectional(&targets, &gen3_plan, &configured)
                .await;
            ensure!(
                residual_err.is_err(),
                "residual legacy one-way trigger on items_c must prevent COMPLETED"
            );
            let gen3_phase: Option<String> = install
                .exec_first(
                    "SELECT `phase` FROM sync_capture_upgrade_state WHERE `pipeline_id` = ? AND `table_name` = '*' AND `to_generation` = 3",
                    (&gen3_plan.new_scope.pipeline_id,),
                )
                .await?;
            ensure!(
                gen3_phase.as_deref() != Some("COMPLETED"),
                "residual legacy trigger must block COMPLETED, got {gen3_phase:?}"
            );
            legacy_mgr
                .uninstall(&mut install, &db.schema, "items_c", &plan.new_scope)
                .await?;
            install.query_drop("DROP TABLE items_c").await?;
            ensure!(installed.len() == 6);
            ensure!(
                bi_mgr
                    .upgrade_pipeline_one_way_to_bidirectional(&targets, &plan, &configured)
                    .await?
                    == installed
            );
            let meta_gen: Option<u64> = install
                .query_first("SELECT source_generation FROM sync_outbox_meta WHERE id = 1")
                .await?;
            ensure!(meta_gen == Some(2));
            let archived_cnt: Option<u64> = install
                .query_first("SELECT COUNT(*) FROM sync_outbox_legacy_gen_1")
                .await?;
            ensure!(archived_cnt == Some(2));

            let mut biz = connector.get_conn().await?;
            biz.query_drop("INSERT INTO items (id, label) VALUES (13, 'bi-a')")
                .await?;
            biz.query_drop("INSERT INTO items_b (id, title) VALUES (22, 'bi-b')")
                .await?;
            let gen2_rows: Vec<(String, u64)> = biz
                .query("SELECT table_name, capture_generation FROM sync_outbox WHERE status = 0 ORDER BY id")
                .await?;
            ensure!(
                gen2_rows == vec![("items".into(), 2), ("items_b".into(), 2)],
                "expected gen-2 events for both upgraded tables, got {gen2_rows:?}"
            );

            // M5: a registered bidirectional trigger dropped outside Bifrost must fail closed on
            // the next (even COMPLETED) run instead of being skipped; reinstalling it converges.
            let dropped = installed
                .iter()
                .find(|name| name.starts_with("bifrost_items_b_"))
                .context("installed items_b trigger")?
                .clone();
            install
                .query_drop(format!("DROP TRIGGER `{dropped}`"))
                .await?;
            let missing = bi_mgr
                .upgrade_pipeline_one_way_to_bidirectional(&targets, &plan, &configured)
                .await;
            ensure!(
                matches!(&missing, Err(TriggerError::Sync(SyncError::SchemaMismatch(message))) if message.contains("not visible")),
                "a dropped registered trigger must fail closed, got {missing:?}"
            );
            TriggerManager::new(&db.schema)?
                .with_bidirectional_capture(capture_b.clone())
                .install_capture(&table_b, &plan.new_scope)
                .await?;
            ensure!(
                bi_mgr
                    .upgrade_pipeline_one_way_to_bidirectional(&targets, &plan, &configured)
                    .await?
                    == installed
            );
            drop(biz);
            drop(install);
            connector.close().await?;
            Ok(())
        }
        .await;
        db.finish(res, &[&writer, &runtime]).await?;
    }

    // 5. Test M3 cross-table unguarded side-effect detection at preflight, install, and explicit opt-in.
    let mut db = IsolatedMysqlDb::new("side_effect").await?;
    let writer = format!("ws{:010x}", db.timestamp & 0x00_ffff_ffff);
    let runtime = format!("ru_{writer}");
    let password = "LifecyclePass_123".to_owned();
    let res = async {
        let (connector, mut install, table, capture) = setup_one_way_upgrade_fixture(
            &mut db.admin,
            &db.local,
            &db.schema,
            &db.quoted,
            &writer,
            &password,
            1,
            &format!("{}_m3", db.schema),
        )
        .await?;
        let add_cols: Vec<String> = BIDIRECTIONAL_OUTBOX_COLUMNS
            .iter()
            .map(|(name, col)| format!("ADD COLUMN `{name}` {col}"))
            .collect();
        install
            .query_drop(format!("ALTER TABLE sync_outbox {}", add_cols.join(", ")))
            .await?;
        for ddl in MySql55Dialect.create_bidirectional_system_tables_sql(&db.schema)? {
            install.query_drop(ddl).await?;
        }
        install
            .query_drop("CREATE TABLE unguarded_audit (id BIGINT NOT NULL PRIMARY KEY, note VARCHAR(32)) ENGINE=InnoDB")
            .await?;
        install
            .query_drop("CREATE TRIGGER fixture_unguarded_audit BEFORE UPDATE ON items FOR EACH ROW INSERT INTO unguarded_audit (id, note) VALUES (NEW.id, 'leak')")
            .await?;

        let mut sync_cfg = SyncConfig::load_from_str(include_str!("../config.example.toml"))?;
        sync_cfg.pipeline.mode = SyncMode::Bidirectional;
        sync_cfg.pipeline.acknowledge_shared_pk_collision_risk = true;
        let peer_key = PrimaryKeyGeneration { generated_columns: vec![] };
        let budget = MysqlPayloadBudget {
            encoded_row_bytes: 256,
            trigger_intermediate_bytes: 4096,
            outbox_packet_bytes: 8192,
            external_read_packet_bytes: None,
            target_write_packet_bytes: 4096,
        };
        let preflight_err = connector
            .metadata()
            .check_bidirectional_preflight(&sync_cfg, &table, &peer_key, budget)
            .await;
        ensure!(
            matches!(preflight_err, Err(SyncError::SchemaMismatch(_))),
            "preflight must reject unguarded cross-table trigger write by default, got {preflight_err:?}"
        );

        let default_mgr = TriggerManager::new(&db.schema)?.with_bidirectional_capture(capture.clone());
        let scope = EventScope {
            pipeline_id: format!("{}_m3", db.schema),
            source_node_id: "mysql".into(),
            source_generation: 1,
        };
        let install_err = default_mgr.install_capture(&table, &scope).await;
        ensure!(
            matches!(
                install_err,
                Err(bifrost::connectors::mysql55::trigger::TriggerInstallError {
                    cause: TriggerError::Sync(SyncError::SchemaMismatch(_)),
                    ..
                })
            ),
            "install must reject unguarded cross-table trigger write by default, got {install_err:?}"
        );

        // Explicit registration allows the acknowledged cross-table side effect in both preflight and install.
        let allowed: std::collections::BTreeSet<(String, String)> =
            [(db.schema.clone(), "unguarded_audit".into())].into();
        let allowed_routines = std::collections::BTreeSet::new();
        let _verified_preflight = connector
            .metadata()
            .check_bidirectional_preflight_with_side_effects(
                &sync_cfg,
                &table,
                &peer_key,
                budget,
                bifrost::connectors::mysql55::metadata::BidirectionalPreflightOptions {
                    outbox_schema: &db.schema,
                    allowed_side_effect_tables: &allowed,
                    allowed_routines: &allowed_routines,
                    write_connector: None,
                    source_generation: Some(1),
                },
            )
            .await?;
        let registered_mgr = default_mgr.with_allowed_side_effect_table(&db.schema, "unguarded_audit");
        let installed = registered_mgr.install_capture(&table, &scope).await?;
        ensure!(installed.trigger_names().len() == 3);
        registered_mgr.verify_capture(&table, &scope).await?;

        // M3 (stored function + forged tag-only registry check):
        // 1. A forged active-tag registry row for a business trigger MUST NOT bypass inspection.
        let mut forged_fp = vec![1_u8];
        forged_fp.extend_from_slice(&1_u64.to_be_bytes());
        forged_fp.extend_from_slice(b"forged_wrong_pipeline");
        install
            .exec_drop(
                "INSERT INTO sync_trigger_registry (trigger_schema, trigger_name, fingerprint) VALUES (?, ?, ?)",
                (
                    db.schema.as_bytes(),
                    b"fixture_unguarded_audit".as_slice(),
                    forged_fp.as_slice(),
                ),
            )
            .await?;
        let empty_allowed = std::collections::BTreeSet::new();
        let forged_check_err = connector
            .metadata()
            .check_trigger_side_effects(
                &db.schema,
                &table,
                &empty_allowed,
                &empty_allowed,
                &scope,
            )
            .await;
        ensure!(
            matches!(forged_check_err, Err(SyncError::SchemaMismatch(_))),
            "tag-only registry entry from wrong pipeline must NOT skip side-effect detection, got {forged_check_err:?}"
        );
        install
            .exec_drop(
                "DELETE FROM sync_trigger_registry WHERE trigger_schema = ? AND trigger_name = ?",
                (db.schema.as_bytes(), b"fixture_unguarded_audit".as_slice()),
            )
            .await?;

        // 2. Stored function invocation inside a business trigger fails closed unless explicitly registered.
        install
            .query_drop("CREATE TABLE fn_side_target (id BIGINT PRIMARY KEY) ENGINE=InnoDB")
            .await?;
        install
            .query_drop("DROP TRIGGER fixture_unguarded_audit")
            .await?;
        install
            .query_drop(
                "CREATE TRIGGER fixture_fn_audit BEFORE UPDATE ON items \
                 FOR EACH ROW SET @fn_res = side_effect_fn(NEW.id)",
            )
            .await?;
        let fn_preflight_err = connector
            .metadata()
            .check_trigger_side_effects(
                &db.schema,
                &table,
                &allowed,
                &empty_allowed,
                &scope,
            )
            .await;
        ensure!(
            matches!(fn_preflight_err, Err(SyncError::SchemaMismatch(_))),
            "stored function invocation in business trigger must fail closed by default, got {fn_preflight_err:?}"
        );
        let allowed_fn_set: std::collections::BTreeSet<(String, String)> =
            [(db.schema.clone(), "side_effect_fn".into())].into();
        connector
            .metadata()
            .check_trigger_side_effects(&db.schema, &table, &allowed, &allowed_fn_set, &scope)
            .await?;
        let fn_mgr = registered_mgr.with_allowed_routine(&db.schema, "side_effect_fn");
        fn_mgr.verify_capture(&table, &scope).await?;

        // M3 (low-privilege account lacking TRIGGER privilege must fail closed instead of trusting empty INFORMATION_SCHEMA.TRIGGERS):
        let low_priv = format!("lp_{writer}");
        db.admin
            .query_drop(format!("CREATE USER '{low_priv}'@'%' IDENTIFIED BY '{password}'"))
            .await?;
        db.admin
            .query_drop(format!(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON {}.* TO '{low_priv}'@'%'",
                db.quoted
            ))
            .await?;
        let mut low_priv_cfg = node_config(
            &db.local,
            &db.schema,
            low_priv.clone(),
            password.clone(),
        );
        low_priv_cfg.install_credentials = None;
        let low_priv_conn = MySql55Connector::new(low_priv_cfg)?;
        low_priv_conn.connect().await?;
        let low_priv_side_effect = low_priv_conn
            .metadata()
            .check_trigger_side_effects(&db.schema, &table, &allowed, &allowed_fn_set, &scope)
            .await;
        ensure!(
            matches!(low_priv_side_effect, Err(SyncError::AuthenticationError(_))),
            "account lacking TRIGGER privilege must fail closed instead of returning Ok on empty metadata, got {low_priv_side_effect:?}"
        );
        let low_priv_preflight = low_priv_conn
            .metadata()
            .check_bidirectional_preflight(&sync_cfg, &table, &peer_key, budget)
            .await;
        ensure!(
            matches!(low_priv_preflight, Err(SyncError::AuthenticationError(_))),
            "preflight without TRIGGER privilege must fail closed, got {low_priv_preflight:?}"
        );
        low_priv_conn.close().await?;
        drop_test_users(&mut db.admin, &[&low_priv]).await?;

        drop(install);
        connector.close().await?;
        Ok(())
    }
    .await;
    db.finish(res, &[&writer, &runtime]).await
}

fn allow_global_packet_mutation() -> bool {
    std::env::var("BIFROST_POC_ALLOW_GLOBAL").ok().as_deref() == Some("1")
}

async fn with_global_packet_lock<F, Fut>(
    admin: &mut Conn,
    temporary_packet: u64,
    f: F,
) -> Result<()>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<()>>,
{
    let acquired: Option<u64> = admin
        .query_first("SELECT GET_LOCK('bifrost_test_global_packet_lock', 30)")
        .await?;
    ensure!(
        acquired == Some(1),
        "failed to acquire MySQL global packet test lock"
    );
    let orig_packet: u64 = admin
        .query_first("SELECT @@GLOBAL.max_allowed_packet")
        .await?
        .context("original GLOBAL max_allowed_packet")?;
    let set_res = admin
        .query_drop(format!(
            "SET GLOBAL max_allowed_packet = {temporary_packet}"
        ))
        .await;
    let body_res = match set_res {
        Ok(()) => f().await,
        Err(err) => Err(err.into()),
    };
    let restore_res = admin
        .query_drop(format!("SET GLOBAL max_allowed_packet = {orig_packet}"))
        .await
        .context("restore GLOBAL max_allowed_packet");
    let unlock_res = admin
        .query_drop("SELECT RELEASE_LOCK('bifrost_test_global_packet_lock')")
        .await
        .context("release MySQL global packet test lock");
    finish_fixture(finish_fixture(body_res, restore_res), unlock_res)
}

async fn exercise_packet_budget_and_large_payloads() -> Result<()> {
    let mut db = IsolatedMysqlDb::new("pkt_large").await?;
    let writer = format!("wp{:010x}", db.timestamp & 0x00_ffff_ffff);
    let reader_user = format!("rp{:010x}", db.timestamp & 0x00_ffff_ffff);
    let password = "PacketPass_123".to_owned();

    for user in [&writer, &reader_user] {
        let account = format!("'{user}'@'%'");
        db.admin
            .query_drop(format!("CREATE USER {account} IDENTIFIED BY '{password}'"))
            .await?;
        db.admin
            .query_drop(format!(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON {}.* TO {account}",
                db.quoted
            ))
            .await?;
    }

    // Part 1 (no SET GLOBAL): verify M6 paired session packet queries + dialect min(read, write) +
    // external-read pre-query budget enforcement under existing server limits.
    let base_res: Result<()> = async {
        let read_conn_mgr = MySql55Connector::new(node_config(
            &db.local,
            &db.schema,
            reader_user.clone(),
            password.clone(),
        ))?;
        let write_conn_mgr = MySql55Connector::new(node_config(
            &db.local,
            &db.schema,
            writer.clone(),
            password.clone(),
        ))?;
        read_conn_mgr.connect().await?;
        write_conn_mgr.connect().await?;

        let paired_limits = read_conn_mgr
            .metadata()
            .inspect_paired_packet_limits(&write_conn_mgr)
            .await?;
        ensure!(paired_limits.source_max_allowed_packet == paired_limits.target_max_allowed_packet);

        let mut install = write_conn_mgr.installation_conn().await?;
        for ddl in MySql55Dialect.create_system_tables_sql(&db.schema)? {
            install.query_drop(ddl).await?;
        }
        install
            .query_drop(
                "INSERT IGNORE INTO sync_outbox_meta (id, source_generation, high_water_mark) VALUES (1, 1, 0)",
            )
            .await?;
        let add_cols: Vec<String> = BIDIRECTIONAL_OUTBOX_COLUMNS
            .iter()
            .map(|(name, col)| format!("ADD COLUMN `{name}` {col}"))
            .collect();
        install
            .query_drop(format!("ALTER TABLE sync_outbox {}", add_cols.join(", ")))
            .await?;
        for ddl in MySql55Dialect.create_bidirectional_system_tables_sql(&db.schema)? {
            install.query_drop(ddl).await?;
        }
        install
            .query_drop(
                "CREATE TABLE big_docs (
                    id BIGINT NOT NULL PRIMARY KEY,
                    doc_blob LONGBLOB NOT NULL,
                    doc_text LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL
                ) ENGINE=InnoDB",
            )
            .await?;
        install
            .query_drop(
                "CREATE TABLE big_docs_over (
                    id BIGINT NOT NULL PRIMARY KEY,
                    doc_blob LONGBLOB NOT NULL,
                    doc_text LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL
                ) ENGINE=InnoDB",
            )
            .await?;
        let table = write_conn_mgr
            .metadata()
            .preflight_table(&db.schema, "big_docs")
            .await?;
        let payload = PayloadConfig {
            large_columns: LargeColumns::ExternalDigest,
            max_inline_row_bytes: 16_384,
            external_read_chunk_bytes: 524_288,
        };
        let verified_budget = preflight_budget_for(
            &read_conn_mgr,
            Some(&write_conn_mgr),
            &table,
            &payload,
            16_384,
            &db.schema,
            &format!("{}_big", db.schema),
        )
        .await?;
        // The oversized-chunk reader polls its own pipeline, so it needs its own preflight.
        let over_budget = preflight_budget_for(
            &read_conn_mgr,
            Some(&write_conn_mgr),
            &table,
            &payload,
            16_384,
            &db.schema,
            &format!("{}_big_over", db.schema),
        )
        .await?;
        let layout = MySql55RowLayout::new(
            &table,
            &["id", "doc_blob", "doc_text"],
            MappingFingerprint([0xd7; 32]),
            payload,
            verified_budget,
        )?;
        let row_sql = MySql55Dialect.row_payload_sql(
            bifrost::connectors::mysql55::dialect::TriggerRow::New,
            &layout,
        )?;
        let expected_limit = verified_budget.shared_max_allowed_packet();
        ensure!(
            row_sql.contains(&format!(
                "LEAST({expected_limit}, CAST(@@SESSION.max_allowed_packet AS SIGNED), CAST(@@GLOBAL.max_allowed_packet AS SIGNED))"
            )),
            "dialect row_payload_sql must enforce preflight verified min(read, write, session, global), got {row_sql}"
        );

        let scope = EventScope {
            pipeline_id: format!("{}_big", db.schema),
            source_node_id: "mysql".into(),
            source_generation: 1,
        };
        let context = BidirectionalApplyContext::new(
            ApplyContext {
                scope: scope.clone(),
                lease_epoch: LeaseEpoch(1),
            },
            "pg".into(),
        )?;
        // The reader consumes the capture installed through its own write connector.
        let big_mgr = TriggerManager::new(&db.schema)?.with_bidirectional_capture(BidirectionalCapture {
            layout: layout.clone(),
            peer_node_id: "pg".into(),
            apply_username: writer.clone(),
            pools: CapturePools::new(&read_conn_mgr, &write_conn_mgr),
        });
        let big_installed = big_mgr.install_capture(&table, &scope).await?;
        let constrained_lease = read_conn_mgr.acquire_lease(&scope.pipeline_id).await?;
        let constrained_source = read_conn_mgr
            .source_reader(
                MySql55ReaderConfig::new(&db.schema, 1).with_installed_capture(&big_installed),
                context.apply_context().clone(),
                constrained_lease,
                1,
            )
            .await?;
        let mut absent_identity = OutboxEvent {
            event_id: 999_999,
            source_generation: 1,
            origin_node_id: Some("mysql".into()),
            table_name: "big_docs_over".into(),
            op_type: OpType::Insert,
            old_pk: None,
            new_pk: Some(PkPayload::new(vec![PkComponent::I64(1)])),
            old_row_payload: None,
            new_row_payload: None,
            causality: None,
            created_at: chrono::DateTime::UNIX_EPOCH,
        }
        .identity();
        absent_identity.event_id = 999_999;
        // Request chunk = expected_limit - 32 (so chunk + 64 overhead > live max_allowed_packet) to prove
        // pre-query PayloadLimitExceeded without any separate write_max_allowed_packet override.
        let over_table = write_conn_mgr
            .metadata()
            .preflight_table(&db.schema, "big_docs_over")
            .await?;
        let oversized_layout = MySql55RowLayout::new(
            &over_table,
            &["id", "doc_blob", "doc_text"],
            MappingFingerprint([0xd7; 32]),
            PayloadConfig {
                large_columns: LargeColumns::ExternalDigest,
                max_inline_row_bytes: 16_384,
                external_read_chunk_bytes: expected_limit as usize,
            },
            over_budget,
        )?;
        let over_scope = EventScope {
            pipeline_id: format!("{}_big_over", db.schema),
            source_node_id: "mysql".into(),
            source_generation: 1,
        };
        let over_installed = TriggerManager::new(&db.schema)?
            .with_bidirectional_capture(BidirectionalCapture {
                layout: oversized_layout,
                peer_node_id: "pg".into(),
                apply_username: writer.clone(),
                pools: CapturePools::new(&read_conn_mgr, &write_conn_mgr),
            })
            .install_capture(&over_table, &over_scope)
            .await?;
        let oversized_lease = read_conn_mgr.acquire_lease(&format!("{}_big_over", db.schema)).await?;
        let oversized_reader = read_conn_mgr
            .source_reader(
                MySql55ReaderConfig::new(&db.schema, 1).with_installed_capture(&over_installed),
                ApplyContext {
                    scope: EventScope {
                        pipeline_id: format!("{}_big_over", db.schema),
                        source_node_id: "mysql".into(),
                        source_generation: 1,
                    },
                    lease_epoch: LeaseEpoch(1),
                },
                oversized_lease,
                1,
            )
            .await?;
        let absent_over_budget = ExternalColumnRead {
            scope: EventScope {
                pipeline_id: format!("{}_big_over", db.schema),
                source_node_id: "mysql".into(),
                source_generation: 1,
            },
            key: AffectedKey {
                table_name: "big_docs_over".into(),
                pk: PkPayload::new(vec![PkComponent::I64(1)]),
            },
            mapping_fingerprint: MappingFingerprint([0xd7; 32]),
            event: absent_identity,
            column_ordinal: 1,
            expected_version: RowVersion {
                generation: 1,
                version: 999_999,
            },
            byte_len: expected_limit + 4096,
            sha256: [0; 32],
            chunk_bytes: NonZeroUsize::new((expected_limit - 32) as usize).unwrap(),
        };
        let mut sink = Vec::new();
        let pre_err = oversized_reader
            .read_external_column(&absent_over_budget, &mut sink)
            .await;
        ensure!(
            matches!(pre_err, Err(SyncError::PayloadLimitExceeded(_))),
            "expected PayloadLimitExceeded before querying sync_outbox, got {pre_err:?}"
        );
        drop(oversized_reader);
        drop(constrained_source);
        // Part 2 installs its own capture on big_docs; remove Part 1's.
        big_mgr
            .uninstall(&mut install, &db.schema, "big_docs", &scope)
            .await?;
        drop(install);
        read_conn_mgr.close().await?;
        write_conn_mgr.close().await?;
        Ok(())
    }
    .await;
    if let Err(err) = base_res {
        return db.finish(Err(err), &[&writer, &reader_user]).await;
    }

    // Part 2 (requires explicit BIFROST_POC_ALLOW_GLOBAL=1): temporary SET GLOBAL max_allowed_packet
    // mutation to prove asymmetric 1 MiB vs 8 MiB session behavior and > 1 MiB BLOB/TEXT capture.
    if !allow_global_packet_mutation() {
        println!(
            "[packet-budget] Skipping temporary SET GLOBAL max_allowed_packet tests; set BIFROST_POC_ALLOW_GLOBAL=1 to enable"
        );
        return db.finish(Ok(()), &[&writer, &reader_user]).await;
    }

    let mut lock_conn = open_mysql_admin(&db.local).await?;
    let res = with_global_packet_lock(&mut lock_conn, 8 * 1024 * 1024, || async {
        // Phase A: Hold an active `low_conn` opened at 1 MiB, then bump GLOBAL to 8 MiB and open `high_connector`.
        db.admin
            .query_drop("SET GLOBAL max_allowed_packet = 1048576")
            .await?;
        let low_cfg = node_config(&db.local, &db.schema, reader_user.clone(), password.clone());
        let low_connector = MySql55Connector::new(low_cfg)?;
        low_connector.connect().await?;
        let mut low_conn = low_connector.get_conn().await?;
        let low_p: Option<u64> = low_conn
            .query_first("SELECT @@SESSION.max_allowed_packet")
            .await?;
        ensure!(low_p == Some(1_048_576));

        db.admin
            .query_drop("SET GLOBAL max_allowed_packet = 8388608")
            .await?;
        let high_cfg = node_config(&db.local, &db.schema, writer.clone(), password.clone());
        let high_connector = MySql55Connector::new(high_cfg)?;
        high_connector.connect().await?;
        let mut high_conn = high_connector.get_conn().await?;
        let high_p: Option<u64> = high_conn
            .query_first("SELECT @@SESSION.max_allowed_packet")
            .await?;
        ensure!(high_p == Some(8_388_608));

        let session_rw = bifrost::connectors::mysql55::metadata::MySql55MetadataInspector::inspect_session_packet_limits(
            &mut low_conn,
            &mut high_conn,
            low_connector.query_timeout(),
        )
        .await?;
        ensure!(session_rw.source_max_allowed_packet == 1_048_576);
        ensure!(session_rw.target_max_allowed_packet == 1_048_576);

        let session_wr = bifrost::connectors::mysql55::metadata::MySql55MetadataInspector::inspect_session_packet_limits(
            &mut high_conn,
            &mut low_conn,
            high_connector.query_timeout(),
        )
        .await?;
        ensure!(session_wr.source_max_allowed_packet == 1_048_576);
        ensure!(session_wr.target_max_allowed_packet == 1_048_576);

        drop(low_conn);
        drop(high_conn);

        db.admin
            .query_drop("SET GLOBAL max_allowed_packet = 1048576")
            .await?;
        let limits_rw = low_connector
            .metadata()
            .inspect_paired_packet_limits(&high_connector)
            .await?;
        ensure!(limits_rw.source_max_allowed_packet == 1_048_576);
        ensure!(limits_rw.target_max_allowed_packet == 1_048_576);

        let limits_wr = high_connector
            .metadata()
            .inspect_paired_packet_limits(&low_connector)
            .await?;
        ensure!(limits_wr.source_max_allowed_packet == 1_048_576);
        ensure!(limits_wr.target_max_allowed_packet == 1_048_576);

        // Phase A2 (live asymmetric read 1 MiB < write 8 MiB capture + preflight):
        // Preflight between `low_connector` (1 MiB) and `high_connector` (8 MiB) must return
        // VerifiedMysqlPacketBudget == 1 MiB, and triggers installed via high_connector must spill a
        // 350 KiB column (smaller than max_inline 512 KiB & 8 MiB write, yet > 260 KiB read limit)
        // to ExternalDigest so low_connector never gets an oversized inline packet!
        let mut asym_cfg = SyncConfig::load_from_str(include_str!("../config.example.toml"))?;
        asym_cfg.pipeline.mode = SyncMode::Bidirectional;
        asym_cfg.pipeline.id = format!("{}_asym", db.schema);
        asym_cfg.pipeline.acknowledge_shared_pk_collision_risk = true;
        asym_cfg.payload = PayloadConfig {
            large_columns: LargeColumns::ExternalDigest,
            max_inline_row_bytes: 524_288,
            external_read_chunk_bytes: 65_536,
        };
        let asym_table = high_connector.metadata().preflight_table(&db.schema, "big_docs").await?;
        let asym_empty = std::collections::BTreeSet::new();
        let asym_preflight = low_connector
            .metadata()
            .check_bidirectional_preflight_with_side_effects(
                &asym_cfg,
                &asym_table,
                &PrimaryKeyGeneration { generated_columns: vec![] },
                MysqlPayloadBudget {
                    encoded_row_bytes: 200_000,
                    trigger_intermediate_bytes: 4_096,
                    outbox_packet_bytes: 8_192,
                    external_read_packet_bytes: Some(65_536 + 64),
                    target_write_packet_bytes: 4_096,
                },
                bifrost::connectors::mysql55::metadata::BidirectionalPreflightOptions {
                    outbox_schema: &db.schema,
                    allowed_side_effect_tables: &asym_empty,
                    allowed_routines: &asym_empty,
                    write_connector: Some(&high_connector),
                    source_generation: None,
                },
            )
            .await?;
        ensure!(asym_preflight.shared_max_allowed_packet() == 1_048_576);
        let asym_layout = MySql55RowLayout::new(
            &asym_table,
            &["id", "doc_blob", "doc_text"],
            MappingFingerprint([0xd7; 32]),
            asym_cfg.payload.clone(),
            asym_preflight,
        )?;
        let asym_scope = EventScope {
            pipeline_id: format!("{}_asym", db.schema),
            source_node_id: "mysql".into(),
            source_generation: 1,
        };
        let asym_mgr = TriggerManager::new(&db.schema)?.with_bidirectional_capture(BidirectionalCapture {
            layout: asym_layout,
            peer_node_id: "pg".into(),
            apply_username: reader_user.clone(),
            pools: CapturePools::new(&low_connector, &high_connector),
        });
        let mut install_asym = high_connector.installation_conn().await?;
        asym_mgr.install_capture(&asym_table, &asym_scope).await?;
        let mut high_write = high_connector.get_conn().await?;
        let mid_blob_350k = vec![0xcd_u8; 358_400];
        high_write
            .exec_drop(
                "INSERT INTO big_docs (id, doc_blob, doc_text) VALUES (88, ?, 'asym')",
                (mid_blob_350k.as_slice(),),
            )
            .await?;
        let outbox_asym: Option<Vec<u8>> = low_connector
            .get_conn()
            .await?
            .exec_first(
                "SELECT `new_row_payload` FROM `sync_outbox` WHERE `table_name` = 'big_docs' ORDER BY id DESC LIMIT 1",
                (),
            )
            .await?;
        ensure!(
            outbox_asym.context("asym outbox payload")?.len() < 1_024,
            "when read (1 MiB) < write (8 MiB), capture must spill 350 KiB column to ExternalDigest"
        );
        asym_mgr
            .uninstall(&mut install_asym, &db.schema, "big_docs", &asym_scope)
            .await?;
        install_asym.query_drop("DELETE FROM big_docs WHERE id = 88").await?;
        install_asym.query_drop("DELETE FROM sync_outbox WHERE table_name = 'big_docs'").await?;
        drop(high_write);
        drop(install_asym);

        db.admin
            .query_drop("SET GLOBAL max_allowed_packet = 8388608")
            .await?;
        high_connector.reconnect().await?;
        low_connector.close().await?;

        // Phase B: Prepare bidirectional triggers on `big_docs` and write > 1 MiB BLOB + TEXT.
        let install = high_connector.installation_conn().await?;
        let table = high_connector
            .metadata()
            .preflight_table(&db.schema, "big_docs")
            .await?;
        let payload_part2 = PayloadConfig {
            large_columns: LargeColumns::ExternalDigest,
            max_inline_row_bytes: 16_384,
            external_read_chunk_bytes: 524_288,
        };
        let part2_budget = preflight_budget_for(
            &high_connector,
            None,
            &table,
            &payload_part2,
            16_384,
            &db.schema,
            &format!("{}_big", db.schema),
        )
        .await?;
        ensure!(part2_budget.shared_max_allowed_packet() == 8_388_608);
        let layout = MySql55RowLayout::new(
            &table,
            &["id", "doc_blob", "doc_text"],
            MappingFingerprint([0xd7; 32]),
            payload_part2,
            part2_budget,
        )?;
        let scope = EventScope {
            pipeline_id: format!("{}_big", db.schema),
            source_node_id: "mysql".into(),
            source_generation: 1,
        };
        let capture = BidirectionalCapture {
            layout: layout.clone(),
            peer_node_id: "pg".into(),
            apply_username: writer.clone(),
            pools: CapturePools::new(&high_connector, &high_connector),
        };
        let manager = TriggerManager::new(&db.schema)?.with_bidirectional_capture(capture);
        let big_installed = manager.install_capture(&table, &scope).await?;
        drop(install);

        let big_blob: Vec<u8> = (0..1_572_864usize)
            .map(|i| ((i * 31 + 7) & 0xff) as u8)
            .collect();
        let big_text: String = "🚀".repeat(300_000);
        let big_text_bytes = big_text.as_bytes().to_vec();
        ensure!(big_blob.len() > 1_048_576);
        ensure!(big_text_bytes.len() == 1_200_000 && big_text_bytes.len() > 1_048_576);

        let biz_cfg = node_config(&db.local, &db.schema, reader_user.clone(), password.clone());
        let biz_connector = MySql55Connector::new(biz_cfg)?;
        biz_connector.connect().await?;
        let mut biz = biz_connector.get_conn().await?;
        biz.exec_drop(
            "INSERT INTO big_docs (id, doc_blob, doc_text) VALUES (1, ?, ?)",
            (big_blob.as_slice(), big_text.as_str()),
        )
        .await?;
        drop(biz);
        biz_connector.close().await?;

        let context = BidirectionalApplyContext::new(
            ApplyContext {
                scope: scope.clone(),
                lease_epoch: LeaseEpoch(1),
            },
            "pg".into(),
        )?;
        let lease = high_connector.acquire_lease(&scope.pipeline_id).await?;
        let source = high_connector
            .source_reader(
                MySql55ReaderConfig::new(&db.schema, 1).with_installed_capture(&big_installed),
                context.apply_context().clone(),
                lease,
                1,
            )
            .await?;

        let events = source.poll_bidirectional(&context, 10).await?;
        ensure!(events.len() == 1);
        let event = &events[0];
        let image = event
            .new_row_payload
            .as_ref()
            .context("expected bidirectional new_row_payload")?;
        let expected_blob_digest: [u8; 32] = Sha256::digest(&big_blob).into();
        let expected_text_digest: [u8; 32] = Sha256::digest(&big_text_bytes).into();
        ensure!(
            image.columns()[1].value
                == RowColumnValue::ExternalDigest {
                    byte_len: big_blob.len() as u64,
                    sha256: expected_blob_digest,
                }
        );
        ensure!(
            image.columns()[2].value
                == RowColumnValue::ExternalDigest {
                    byte_len: big_text_bytes.len() as u64,
                    sha256: expected_text_digest,
                }
        );

        let blob_req = ExternalColumnRead {
            scope: scope.clone(),
            key: AffectedKey {
                table_name: "big_docs".into(),
                pk: PkPayload::new(vec![PkComponent::I64(1)]),
            },
            mapping_fingerprint: MappingFingerprint([0xd7; 32]),
            event: event.identity(),
            column_ordinal: 1,
            expected_version: RowVersion {
                generation: 1,
                version: event.event_id,
            },
            byte_len: big_blob.len() as u64,
            sha256: expected_blob_digest,
            chunk_bytes: NonZeroUsize::new(524_288).unwrap(),
        };
        let text_req = ExternalColumnRead {
            column_ordinal: 2,
            byte_len: big_text_bytes.len() as u64,
            sha256: expected_text_digest,
            ..blob_req.clone()
        };

        let mut streamed_blob = Vec::new();
        source
            .read_external_column(&blob_req, &mut streamed_blob)
            .await?;
        ensure!(streamed_blob == big_blob);

        let mut streamed_text = Vec::new();
        source
            .read_external_column(&text_req, &mut streamed_text)
            .await?;
        ensure!(streamed_text == big_text_bytes);

        // Verify reconnect re-query: while connected at 8 MiB, drop GLOBAL max_allowed_packet to
        // 1 MiB and call high_connector.reconnect(). Next reader query must re-query the new
        // session limit (1 MiB) and advance reconnect_requery_count.
        let before_limit = source.refresh_packet_limit().await?;
        ensure!(before_limit == 8_388_608);
        db.admin
            .query_drop("SET GLOBAL max_allowed_packet = 1048576")
            .await?;
        high_connector.reconnect().await?;
        let after_limit = source.refresh_packet_limit().await?;
        ensure!(
            after_limit == 1_048_576 && source.reconnect_requery_count() >= 1,
            "after reconnect under 1 MiB GLOBAL, reader must re-query and tighten to 1_048_576 (got {after_limit}, count={})",
            source.reconnect_requery_count()
        );

    drop(source);
        high_connector.close().await?;
        Ok(())
    })
    .await;
    let _ = lock_conn.disconnect().await;
    db.finish(res, &[&writer, &reader_user]).await
}

#[tokio::test]
async fn mysql_source_and_guard_node_id_and_n3_fence_counterexamples() -> Result<()> {
    let mut db = IsolatedMysqlDb::new("nodeid_src").await?;
    let writer = format!("wn{:010x}", db.timestamp & 0x00_ffff_ffff);
    let password = "NodeIdPass_123";
    let res = async {
        db.admin
            .query_drop(format!(
                "CREATE USER '{writer}'@'%' IDENTIFIED BY '{password}'"
            ))
            .await?;
        let mut cfg = node_config(
            &db.local,
            &db.schema,
            "root".into(),
            db.local.mysql_root_password.clone(),
        );
        cfg.install_credentials = Some(InstallCredentialsConfig {
            username: "root".into(),
            password: Some(SecretString::new(db.local.mysql_root_password.clone())),
            password_env: None,
        });
        let connector = MySql55Connector::new(cfg)?;
        connector.connect().await?;
        let mut install = connector.installation_conn().await?;
        for ddl in MySql55Dialect.create_bidirectional_system_tables_sql(&db.schema)? {
            install.query_drop(ddl).await?;
        }
        install
            .query_drop("INSERT INTO sync_outbox_meta (id, source_generation, high_water_mark) VALUES (1, 2, 0)")
            .await?;
        install
            .query_drop("CREATE TABLE items (id BIGINT NOT NULL PRIMARY KEY, label VARCHAR(32)) ENGINE=InnoDB")
            .await?;
        install
            .query_drop("CREATE TABLE peer_items (id BIGINT NOT NULL PRIMARY KEY) ENGINE=InnoDB")
            .await?;
        db.admin
            .query_drop(format!(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON {}.items TO '{writer}'@'%'",
                db.quoted
            ))
            .await?;

        let table = connector.metadata().preflight_table(&db.schema, "items").await?;
        let peer_table = connector.metadata().preflight_table(&db.schema, "peer_items").await?;
        let payload = PayloadConfig::default();
        let fp = MappingFingerprint([0x71; 32]);
        let mut sync_cfg = SyncConfig::load_from_str(include_str!("../config.example.toml"))?;
        sync_cfg.pipeline.id = db.schema.clone();
        sync_cfg.pipeline.source = "mysql_src".into();
        sync_cfg.pipeline.mode = SyncMode::Bidirectional;
        sync_cfg.pipeline.acknowledge_shared_pk_collision_risk = true;
        let budget = connector
            .metadata()
            .check_bidirectional_preflight(
                &sync_cfg,
                &table,
                &PrimaryKeyGeneration { generated_columns: vec![] },
                MysqlPayloadBudget {
                    encoded_row_bytes: 512,
                    trigger_intermediate_bytes: 4096,
                    outbox_packet_bytes: 8192,
                    external_read_packet_bytes: None,
                    target_write_packet_bytes: 4096,
                },
            )
            .await?;
        let layout = MySql55RowLayout::new(&table, &["id", "label"], fp, payload, budget)?;
        let capture = BidirectionalCapture {
            layout: layout.clone(),
            peer_node_id: "pg_tgt".into(),
            apply_username: writer.clone(),
            pools: CapturePools::new(&connector, &connector),
        };

        // 1. TriggerManager / BidirectionalCapture rejects >128 UTF-8 byte node IDs (even <=128 chars).
        let over_utf8_node = "节".repeat(43); // 43 chars, 129 UTF-8 bytes
        let bad_capture = BidirectionalCapture {
            peer_node_id: over_utf8_node.clone(),
            ..capture.clone()
        };
        let scope = EventScope {
            pipeline_id: db.schema.clone(),
            source_node_id: "mysql_src".into(),
            source_generation: 2,
        };
        ensure!(matches!(
            TriggerManager::new(&db.schema)?
                .with_bidirectional_capture(bad_capture)
                .install_capture(&table, &scope)
                .await,
            Err(bifrost::connectors::mysql55::trigger::TriggerInstallError {
                cause: TriggerError::Sync(SyncError::ConfigurationError(_)),
                ..
            })
        ));
        let empty_scope = EventScope {
            source_node_id: "   ".into(),
            ..scope.clone()
        };
        ensure!(matches!(
            TriggerManager::new(&db.schema)?
                .with_bidirectional_capture(capture.clone())
                .install_capture(&table, &empty_scope)
                .await,
            Err(bifrost::connectors::mysql55::trigger::TriggerInstallError {
                cause: TriggerError::Sync(SyncError::ConfigurationError(_)),
                ..
            })
        ));

        // Install valid capture and verify N-3 GuardedApplyTxn fence checks.
        let installed = TriggerManager::new(&db.schema)?
            .with_bidirectional_capture(capture)
            .install_capture(&table, &scope)
            .await?;
        let absent_key = AuditKey::for_pipeline(&[0x66_u8; 32], &scope.pipeline_id)?;
        let ctx = BidirectionalApplyContext::new(
            ApplyContext {
                scope: scope.clone(),
                lease_epoch: LeaseEpoch(1),
            },
            "pg_tgt".into(),
        )?
        .with_target_authority(9, absent_key)?;
        let mapping = GuardedTargetMapping::inspect(
            &connector.metadata(),
            "peer_items",
            &db.schema,
            "peer_items",
            fp,
        )
        .await?;

        // 2a. Missing row in sync_pipeline_state -> GuardedApplyTxn::begin fails closed.
        ensure!(matches!(
            GuardedApplyTxn::begin(connector.get_conn().await?, &db.schema, &ctx, [mapping.clone()]).await,
            Err(SyncError::LeaseLost(_))
        ));

        // 2b. Empty target_node_id = '' in sync_pipeline_state -> rejected fail-closed!
        install
            .exec_drop(
                format!(
                    "INSERT INTO {PIPELINE_STATE_TABLE} \
                     (`pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, \
                      `event_id_high_watermark`, `lease_epoch`, `holder_id`, `fence_seq`, `updated_at`) \
                     VALUES (?, ?, '', 2, 0, 1, 'h', 1, UTC_TIMESTAMP())"
                ),
                (&scope.pipeline_id, &scope.source_node_id),
            )
            .await?;
        ensure!(matches!(
            GuardedApplyTxn::begin(connector.get_conn().await?, &db.schema, &ctx, [mapping.clone()]).await,
            Err(SyncError::LeaseLost(_))
        ));

        // 2c. Mismatched target_node_id -> rejected fail-closed!
        install
            .exec_drop(
                format!(
                    "UPDATE {PIPELINE_STATE_TABLE} SET `target_node_id` = 'other_target' \
                     WHERE BINARY `pipeline_id` = BINARY ? AND BINARY `source_node_id` = BINARY ?"
                ),
                (&scope.pipeline_id, &scope.source_node_id),
            )
            .await?;
        ensure!(matches!(
            GuardedApplyTxn::begin(connector.get_conn().await?, &db.schema, &ctx, [mapping.clone()]).await,
            Err(SyncError::LeaseLost(_))
        ));

        // 2d. Valid unified row (source_generation = 2 != target_generation = 9) succeeds!
        install
            .exec_drop(
                format!(
                    "UPDATE {PIPELINE_STATE_TABLE} SET `target_node_id` = 'pg_tgt' \
                     WHERE BINARY `pipeline_id` = BINARY ? AND BINARY `source_node_id` = BINARY ?"
                ),
                (&scope.pipeline_id, &scope.source_node_id),
            )
            .await?;
        let txn = GuardedApplyTxn::begin(connector.get_conn().await?, &db.schema, &ctx, [mapping])
            .await?;
        txn.rollback().await?;

        // 3. Reader & source counterexamples for empty/mismatched origin_node_id & peer_node_id.
        let lease = connector.acquire_lease(&scope.pipeline_id).await?;
        let source = connector
            .source_reader(
                MySql55ReaderConfig::new(&db.schema, 2).with_installed_capture(&installed),
                ctx.apply_context().clone(),
                lease,
                1,
            )
            .await?;
        let reader = connector.reader(
            MySql55ReaderConfig::new(&db.schema, 2).with_installed_capture(&installed),
        )?;
        ensure!(matches!(
            reader.poll_bidirectional(&scope, "", 10).await,
            Err(SyncError::LeaseLost(_))
        ));
        ensure!(matches!(
            reader.poll_bidirectional(&scope, &over_utf8_node, 10).await,
            Err(SyncError::LeaseLost(_))
        ));

        // Insert a corrupted sync_outbox row with origin_node_id = '' -> poll_bidirectional fails closed.
        let pk_bytes = PkPayload::new(vec![PkComponent::I64(1)]).encode()?;
        install
            .exec_drop(
                "INSERT INTO sync_outbox \
                 (`table_name`, `op_type`, `new_pk_payload`, `origin_node_id`, `peer_node_id`, \
                  `capture_generation`, `status`, `created_at`, `next_attempt_at`) \
                 VALUES ('items', 'I', ?, '', 'pg_tgt', 2, 0, UTC_TIMESTAMP(), UTC_TIMESTAMP())",
                (&pk_bytes,),
            )
            .await?;
        ensure!(matches!(
            source.poll_bidirectional(&ctx, 10).await,
            Err(SyncError::InvalidEventOrigin(_))
        ));
        let unacked: Option<u64> = install
            .query_first("SELECT COUNT(*) FROM sync_outbox WHERE status = 0")
            .await?;
        ensure!(unacked == Some(1));

        // Corrupt peer_node_id -> poll_bidirectional fails closed as well.
        install
            .query_drop("UPDATE sync_outbox SET origin_node_id = 'mysql_src', peer_node_id = ''")
            .await?;
        ensure!(matches!(
            source.poll_bidirectional(&ctx, 10).await,
            Err(SyncError::InvalidEventOrigin(_))
        ));

        // read_external_column with empty source_node_id -> rejected fail-closed.
        let bad_ext_req = ExternalColumnRead {
            scope: EventScope {
                source_node_id: "".into(),
                ..scope.clone()
            },
            key: AffectedKey {
                table_name: "items".into(),
                pk: PkPayload::new(vec![PkComponent::I64(1)]),
            },
            mapping_fingerprint: fp,
            event: EventIdentity {
                source_generation: 2,
                event_id: 1,
            },
            column_ordinal: 1,
            expected_version: RowVersion {
                generation: 2,
                version: 1,
            },
            byte_len: 10,
            sha256: [0; 32],
            chunk_bytes: NonZeroUsize::new(64).unwrap(),
        };
        let mut sink = Vec::new();
        ensure!(matches!(
            reader.read_external_column(&bad_ext_req, &mut sink).await,
            Err(SyncError::InvalidEventOrigin(_))
        ));

        drop(source);
        drop(install);
        connector.close().await?;
        let _ = peer_table;
        Ok(())
    }
    .await;
    db.finish(res, &[&writer]).await
}

/// P1-2 real-DB counterexamples: persisted `sync_outbox.origin_node_id` = `''`, `NULL`, and
/// `'foreign_node'` MUST be rejected with `SyncError::InvalidEventOrigin` on `ack_events` (even
/// with a real committed `GuardedCommitReceipt`), `schedule_retry`, `mark_dead_letter`,
/// `mark_paused`, and `purge_acked`, leaving `status` and `high_water_mark` unchanged.
#[tokio::test]
async fn p1_2_acker_origin_identity_audit_real_db_counterexamples() -> Result<()> {
    let mut db = IsolatedMysqlDb::new("p1_2_audit").await?;
    let local = PocDbConfig::from_env();
    let tok = unique_test_token()?;
    let pg_schema = format!("bifrost_m25_p1_2_{:x}_{:x}", std::process::id(), tok);
    let pipeline_id = format!("{}_p12", db.schema);
    let scope = EventScope {
        pipeline_id: pipeline_id.clone(),
        source_node_id: "mysql_src".into(),
        source_generation: 7,
    };
    let apply_ctx = ApplyContext {
        scope: scope.clone(),
        lease_epoch: LeaseEpoch(1),
    };

    let (pg_conn_mgr, pg_applier, pg_endpoint) = setup_pg_target_for_mysql_cleanup(
        &local,
        &pg_schema,
        &scope,
        "pg_tgt",
        "pg-holder-p12",
        &[24],
    )
    .await?;

    let mut cfg = node_config(
        &db.local,
        &db.schema,
        "root".into(),
        db.local.mysql_root_password.clone(),
    );
    cfg.install_credentials = None;

    let res = async {
        db.admin.query_drop(format!("USE {}", db.quoted)).await?;
        let connector = MySql55Connector::new(cfg.clone())?;
        connector.connect().await?;
        for ddl in MySql55Dialect.create_bidirectional_system_tables_sql(&db.schema)? {
            db.admin.query_drop(ddl).await?;
        }
        // Allow NULL origin_node_id in this schema to test NULL origin counterexamples directly.
        db.admin
            .query_drop("ALTER TABLE sync_outbox MODIFY COLUMN `origin_node_id` VARCHAR(128) NULL")
            .await?;
        db.admin
            .query_drop("CREATE TABLE items (id BIGINT NOT NULL PRIMARY KEY) ENGINE=InnoDB")
            .await?;
        db.admin
            .exec_drop(
                "INSERT INTO sync_outbox_meta (`id`, `source_generation`, `high_water_mark`) \
                 VALUES (1, 7, 10) ON DUPLICATE KEY UPDATE `source_generation` = 7, `high_water_mark` = 10",
                (),
            )
            .await?;
        db.admin
            .exec_drop(
                format!(
                    "INSERT INTO {PIPELINE_STATE_TABLE} \
                     (`pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, \
                      `event_id_high_watermark`, `lease_epoch`, `holder_id`, `fence_seq`, `updated_at`) \
                     VALUES (?, 'mysql_src', 'pg_tgt', 7, 0, 1, 'h-p12', 1, UTC_TIMESTAMP())"
                ),
                (pipeline_id.as_str(),),
            )
            .await?;

        // Seed PENDING rows 11 (''), 12 (NULL), 13 ('foreign_node'), 14 ('mysql_src'),
        // and ACKED rows 21 (''), 22 (NULL), 23 ('foreign_node'), 24 ('mysql_src'), 25 (sentinel).
        let pk_for = |id: i64| PkPayload::new(vec![PkComponent::I64(id)]).encode().unwrap();
        for (id, origin) in [
            (11_u64, Some("")),
            (12, None),
            (13, Some("foreign_node")),
            (14, Some("mysql_src")),
        ] {
            db.admin
                .exec_drop(
                    "INSERT INTO sync_outbox \
                     (`id`, `table_name`, `op_type`, `new_pk_payload`, `origin_node_id`, `peer_node_id`, \
                      `capture_generation`, `status`, `created_at`, `next_attempt_at`) \
                     VALUES (?, 'items', 'I', ?, ?, 'pg_tgt', 7, 0, UTC_TIMESTAMP(), UTC_TIMESTAMP())",
                    (id, pk_for(id as i64), origin),
                )
                .await?;
        }
        for (id, origin) in [
            (21_u64, Some("")),
            (22, None),
            (23, Some("foreign_node")),
            (24, Some("mysql_src")),
            (25, Some("mysql_src")),
        ] {
            db.admin
                .exec_drop(
                    "INSERT INTO sync_outbox \
                     (`id`, `table_name`, `op_type`, `new_pk_payload`, `origin_node_id`, `peer_node_id`, \
                      `capture_generation`, `status`, `created_at`, `next_attempt_at`, `acked_at`) \
                     VALUES (?, 'items', 'I', ?, ?, 'pg_tgt', 7, 1, UTC_TIMESTAMP(), UTC_TIMESTAMP(), DATE_SUB(NOW(), INTERVAL 10 DAY))",
                    (id, pk_for(id as i64), origin),
                )
                .await?;
        }

        // Build real committed GuardedCommitReceipt -> CommittedEvents (is_guarded() == true)
        // for IDs 11, 12, 13, 14 via GuardedApplyTxn.
        let (mapping, _) = GuardedTargetMapping::inspect_ordered(
            &connector.metadata(),
            "items",
            &db.schema,
            "items",
            vec!["id".into()],
        )
        .await?;
        let fp = mapping.fingerprint();
        let audit_key = AuditKey::for_pipeline(&[0x55_u8; 32], &pipeline_id)?;
        let bidi_ctx = BidirectionalApplyContext::new(apply_ctx.clone(), "pg_tgt".into())?
            .with_target_authority(7, audit_key)?;

        let build_real_guarded_committed = |event_id: u64| {
            let connector = connector.clone();
            let schema = db.schema.clone();
            let scope = scope.clone();
            let bidi_ctx = bidi_ctx.clone();
            let mapping = mapping.clone();
            async move {
                let row_img = RowPayload::new(
                    fp,
                    vec![RowColumn {
                        type_tag: RowTypeTag::I64,
                        value: RowColumnValue::Inline(event_id.to_string().into_bytes()),
                    }],
                );
                let pk = PkPayload::new(vec![PkComponent::I64(event_id as i64)]);
                let ev = OutboxEvent {
                    event_id,
                    source_generation: 7,
                    origin_node_id: Some("mysql_src".into()),
                    table_name: "items".into(),
                    op_type: OpType::Insert,
                    old_pk: None,
                    new_pk: Some(pk.clone()),
                    old_row_payload: None,
                    new_row_payload: Some(row_img),
                    causality: Some(EventCausality {
                        keys: vec![KeyVersionEvidence {
                            key: pk.clone(),
                            baseline: BTreeMap::from([(
                                "mysql_src".into(),
                                RowVersion {
                                    generation: 7,
                                    version: 0,
                                },
                            )]),
                            peer_image: None,
                            new_version: 1,
                        }],
                        changed_columns: vec![0],
                    }),
                    created_at: chrono::Utc::now(),
                };
                let changes = vec![EventChangeMapping {
                    source_key: AffectedKey {
                        table_name: "items".into(),
                        pk,
                    },
                    change: ChangeRow {
                        table_name: "items".into(),
                        op_type: OpType::Insert,
                        pk_values: vec![SyncValue::I64(event_id as i64)],
                        values: indexmap::IndexMap::new(),
                    },
                    source_event_ids: vec![event_id],
                }];
                let txn = GuardedApplyTxn::begin(
                    connector.get_conn().await?,
                    &schema,
                    &bidi_ctx,
                    [mapping],
                )
                .await?;
                let proofs = txn.observe_absent(&ev).await?;
                let verified = txn.verify(&ev, proofs).await?;
                let batch = BidirectionalApplyBatch {
                    batch: ApplyBatch::new(
                        scope,
                        vec![verified.event().clone()],
                        changes,
                    )?,
                    policy_version: 1,
                    policies: [(
                        "items".into(),
                        ConflictPolicy {
                            detect_type: ConflictDetectType::UseChangedData,
                            resolve_type: ConflictResolveType::NodePriority,
                            node_priority: NodePriority {
                                preferred_node: "mysql_src".into(),
                            },
                            max_clock_skew_ms: None,
                        },
                    )]
                    .into(),
                };
                txn.execute(&verified, GuardedWrite::Insert { columns: &[] })
                    .await?;
                drop(verified);
                let (_c, receipt) = txn.commit().await?;
                let committed = CommittedEvents::from_guarded_commit(
                    &bidi_ctx,
                    &batch,
                    &receipt,
                    ApplyStats {
                        applied_events: 1,
                        ..Default::default()
                    },
                )?;
                ensure!(committed.is_guarded());
                Ok::<CommittedEvents, anyhow::Error>(committed)
            }
        };

        let acker_cfg = AckerConfig::new(apply_ctx.clone())?
            .with_schema(&db.schema)
            .with_target_cleanup_binding(pg_endpoint.cleanup_binding()?);
        let acker = MySql55Acker::from_conn(connector.get_conn().await?, acker_cfg)?;

        for bad_id in [11_u64, 12, 13] {
            let guarded_committed = build_real_guarded_committed(bad_id).await?;
            ensure!(matches!(
                acker.ack_events(&guarded_committed).await,
                Err(SyncError::InvalidEventOrigin(_))
            ));
            let ident = EventIdentity {
                source_generation: 7,
                event_id: bad_id,
            };
            let err = SyncError::ConnectionError("test err".into());
            ensure!(matches!(
                acker.schedule_retry(&apply_ctx, ident, &err, 10).await,
                Err(SyncError::InvalidEventOrigin(_))
            ));
            ensure!(matches!(
                acker.mark_dead_letter(&apply_ctx, ident, &err).await,
                Err(SyncError::InvalidEventOrigin(_))
            ));
            ensure!(matches!(
                acker.mark_paused(&apply_ctx, ident, &err).await,
                Err(SyncError::InvalidEventOrigin(_))
            ));

            let row_state: Option<(u8, u32)> = db
                .admin
                .exec_first(
                    "SELECT status, attempts FROM sync_outbox WHERE id = ?",
                    (bad_id,),
                )
                .await?;
            ensure!(row_state == Some((OutboxStatus::Pending.as_u8(), 0)));
        }
        let hwm_before: Option<u64> = db
            .admin
            .query_first("SELECT high_water_mark FROM sync_outbox_meta WHERE id = 1")
            .await?;
        ensure!(hwm_before == Some(10));

        // Valid origin row 14 succeeds and advances HWM to 14.
        let valid_committed = build_real_guarded_committed(14).await?;
        let ack_report = acker.ack_events(&valid_committed).await?;
        ensure!(ack_report.newly_acked == 1 && ack_report.high_water_mark == 14);

        // list_purge_candidates skips 21 (''), 22 (NULL), 23 ('foreign_node') and returns only [24].
        let candidates = acker.list_purge_candidates(&apply_ctx, 7, 100).await?;
        ensure!(candidates.event_ids() == [24]);

        let mysql_ep = MySqlEndpointIdentity::inspect_live(&cfg, &db.schema, "mysql_src").await?;
        let mut mysql_proof_conn = connector.get_conn().await?;
        let cleaned = pg_applier
            .purge_applied_with_mysql_source(
                &apply_ctx,
                &mut mysql_proof_conn,
                &cfg,
                &mysql_ep,
                None,
                &candidates,
            )
            .await?;

        // Corrupt row 24's origin_node_id in MySQL to '', NULL, 'foreign_node' -> purge_acked fails closed!
        for bad_origin in [Some(""), None, Some("foreign_node")] {
            db.admin
                .exec_drop(
                    "UPDATE sync_outbox SET origin_node_id = ? WHERE id = 24",
                    (bad_origin,),
                )
                .await?;
            ensure!(matches!(
                acker.purge_acked(&cleaned).await,
                Err(SyncError::InvalidEventOrigin(_))
            ));
            let cnt: Option<u64> = db
                .admin
                .query_first("SELECT COUNT(*) FROM sync_outbox WHERE id = 24")
                .await?;
            ensure!(cnt == Some(1), "failed purge_acked must delete 0 rows");
        }

        // Restore valid origin on 24 -> purge_acked deletes only 24 while 21, 22, 23, 25 remain.
        db.admin
            .query_drop("UPDATE sync_outbox SET origin_node_id = 'mysql_src' WHERE id = 24")
            .await?;
        ensure!(acker.purge_acked(&cleaned).await? == 1);
        let remaining_purge_ids: Vec<u64> = db
            .admin
            .query("SELECT id FROM sync_outbox WHERE id >= 21 ORDER BY id")
            .await?;
        ensure!(remaining_purge_ids == vec![21, 22, 23, 25]);

        drop(mysql_proof_conn);
        drop(acker);
        connector.close().await?;
        Ok(())
    }
    .await;

    let _ = drop_pg_schema(&pg_conn_mgr, &pg_schema).await;
    let _ = pg_conn_mgr.close().await;
    db.finish(res, &[]).await
}
