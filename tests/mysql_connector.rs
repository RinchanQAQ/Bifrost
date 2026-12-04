//! Milestone 2 acceptance against the local MySQL 5.5.62 PoC container.

use std::{
    num::NonZeroUsize,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use bifrost::config::{
    DbDriver, InstallCredentialsConfig, LargeColumns, NodeConfig, PayloadConfig, SecretString,
    SyncConfig, SyncMode, TlsMode,
};
use bifrost::connectors::mysql55::{
    MySql55Connector,
    acker::OutboxStatus,
    apply_guard::{ApplyStatement, execute_guarded_statement},
    dialect::{
        CAPTURE_VERSIONS_TABLE, MySql55Dialect, MySql55RowLayout, OUTBOX_META_TABLE, OUTBOX_TABLE,
        TRIGGER_REGISTRY_TABLE,
    },
    reader::{MySql55Reader, MySql55ReaderConfig},
    trigger::{BidirectionalCapture, CaptureMode, TriggerError, TriggerManager},
};
use bifrost::core::conflict::{
    ConflictDetectType, ConflictPolicy, ConflictResolveType, NodePriority, PeerImageEvidence,
};
use bifrost::core::errors::{SyncError, TransactionKind};
use bifrost::core::metadata::{
    MappingFingerprint, MysqlPayloadBudget, PrimaryKeyGeneration, TableSchema,
};
use bifrost::core::models::{
    AckedEvents, AffectedKey, ApplyBatch, ApplyContext, ApplyStats, BidirectionalApplyBatch,
    BidirectionalApplyContext, ChangeRow, CleanedEvents, CommittedEvents, EventChangeMapping,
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

    let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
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
        admin.query_drop(format!("GRANT SELECT, INSERT, UPDATE, DELETE ON {quoted_schema}.items TO {account}")).await?;

        let table = inspector.preflight_table(schema, "items").await?;
        let payload = PayloadConfig { large_columns: LargeColumns::ExternalDigest, max_inline_row_bytes: 140, external_read_chunk_bytes: 37 };
        let fingerprint = MappingFingerprint([0xb5; 32]);
        let layout = MySql55RowLayout::new(&table, &["id", "label", "note", "body"], fingerprint, payload.clone())?;
        let mut sync = SyncConfig::load_from_str(include_str!("../config.example.toml"))?;
        sync.pipeline.mode = SyncMode::Bidirectional;
        sync.payload = payload;
        ensure!(inspector.inspect_primary_key_generation(schema, "items").await?.generated_columns == ["id"]);
        let peer_key = PrimaryKeyGeneration { generated_columns: vec!["id".into()] };
        let budget = MysqlPayloadBudget { encoded_row_bytes: 140, trigger_intermediate_bytes: 4096, outbox_packet_bytes: 8192, external_read_packet_bytes: Some(101), target_write_packet_bytes: 4096 };
        ensure!(matches!(inspector.check_bidirectional_preflight(&sync, &table, &peer_key, budget).await, Err(SyncError::ConfigurationError(_))));
        sync.pipeline.acknowledge_shared_pk_collision_risk = true;
        inspector.check_bidirectional_preflight(&sync, &table, &peer_key, budget).await?;
        ensure!(matches!(inspector.check_bidirectional_preflight(&sync, &table, &peer_key, MysqlPayloadBudget { target_write_packet_bytes: u64::MAX, ..budget }).await, Err(SyncError::PayloadLimitExceeded(_))));

        let scope = EventScope { pipeline_id: schema.into(), source_node_id: "mysql".into(), source_generation: GENERATION };
        let capture = BidirectionalCapture { layout: layout.clone(), peer_node_id: "pg".into(), apply_username: writer.clone() };
        let manager = TriggerManager::new(schema)?.with_bidirectional_capture(capture.clone());
        let installed = exercise_capture_migration(&manager, &mut install, &table, &scope).await?;
        ensure!(inspector.inspect_table(schema, CAPTURE_VERSIONS_TABLE).await?.storage_engine.as_deref() == Some("InnoDB"));
        ensure!(installed.len() == 3 && manager.install(&mut install, &table, &scope).await? == installed);
        let incompatible = TriggerManager::new(schema)?.with_bidirectional_capture(BidirectionalCapture { peer_node_id: "other".into(), ..capture.clone() });
        ensure!(matches!(incompatible.verify(&mut install, &table, &scope).await, Err(TriggerError::Conflict(_))));
        install.query_drop("CREATE TABLE nested_items (id BIGINT PRIMARY KEY) ENGINE=InnoDB").await?;
        let nested_table = inspector.preflight_table(schema, "nested_items").await?;
        let nested_payload = PayloadConfig { max_inline_row_bytes: 64 * 1024 * 1024, ..PayloadConfig::default() };
        let nested_layout = MySql55RowLayout::new(&nested_table, &["id"], fingerprint, nested_payload)?;
        TriggerManager::new(schema)?.with_bidirectional_capture(BidirectionalCapture { layout: nested_layout.clone(), ..capture })
            .install(&mut install, &nested_table, &scope).await?;
        install.query_drop("CREATE TRIGGER fixture_nested BEFORE UPDATE ON items FOR EACH ROW BEGIN IF NEW.note = 'nested' THEN INSERT INTO nested_items VALUES (NEW.id); END IF; END").await?;



        let context = BidirectionalApplyContext::new(ApplyContext { scope: scope.clone(), lease_epoch: LeaseEpoch(1) }, "pg".into())?;
        let lease = connector.acquire_lease(schema).await?;
        let source = connector.source_reader(MySql55ReaderConfig::new(schema, GENERATION).with_row_layout(layout).with_row_layout(nested_layout), context.apply_context().clone(), lease, 1).await?;
        let mut business = connector.get_conn().await?;
        let writer_options = OptsBuilder::default().ip_or_hostname(&local.mysql_host).tcp_port(local.mysql_port)
            .prefer_socket(false).db_name(Some(schema)).user(Some(writer)).pass(Some(password));
        verify_paired_packet_budget(&source, &context, &mut business).await?;
        let writer_pool = Pool::new(writer_options.pool_opts(PoolOpts::new().with_constraints(PoolConstraints::new(1, 1).unwrap())));
        let outcome = exercise_bidirectional_capture(&source, &context, &mut business, &writer_pool, fingerprint).await;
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

async fn exercise_bidirectional_capture(
    source: &bifrost::connectors::mysql55::MySql55SourceReader,
    context: &BidirectionalApplyContext,
    business: &mut Conn,
    writer_pool: &Pool,
    fingerprint: MappingFingerprint,
) -> Result<()> {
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
    peer_row.columns[2].value = RowColumnValue::Inline(Vec::new());
    let peer_bytes = peer_row.encode(limits)?;
    let peer_image = confirmed_peer_image(peer_row.clone(), &peer_bytes);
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

    peer_row.columns[1].value = RowColumnValue::Inline(b"peer-next".to_vec());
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

    business
        .query_drop("UPDATE items SET id = 2 WHERE id = 1")
        .await?;
    let events = source.poll_bidirectional(context, 10).await?;
    let moved = events.last().context("capture primary-key move")?;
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
            .columns[2]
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

    let mut applying = applying;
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
            .columns[3]
            .value
            == RowColumnValue::Inline(vec![0, 255])
    );
    let mut nested_row = replica
        .new_row_payload
        .clone()
        .context("replica row for nested proof")?;
    nested_row.columns[2].value = RowColumnValue::Inline(b"nested".to_vec());
    let nested_bytes = nested_row.encode(limits)?;
    let nested_image = confirmed_peer_image(nested_row, &nested_bytes);
    let nested_guard = ApplyStatement {
        old_key: Some(&key),
        new_key: Some(&key),
        peer_image: &nested_image,
        ..guard
    };
    let (mut applying, stale) = execute_guarded_statement(
        applying,
        &nested_guard,
        "UPDATE items SET note = 'nested' WHERE id = 3 AND note = 'stale'",
        Params::Empty,
    )
    .await?;
    ensure!(stale? == 0);
    applying.query_drop("START TRANSACTION").await?;
    let (mut applying, changed) = execute_guarded_statement(
        applying,
        &nested_guard,
        "UPDATE items SET note = 'nested' WHERE id = 3",
        Params::Empty,
    )
    .await?;
    ensure!(changed? == 1);
    applying.query_drop("ROLLBACK").await?;
    ensure!(
        !source
            .poll_bidirectional(context, 10)
            .await?
            .iter()
            .any(|event| event.table_name == "nested_items")
    );
    let (applying, changed) = execute_guarded_statement(
        applying,
        &nested_guard,
        "UPDATE items SET note = 'nested' WHERE id = 3",
        Params::Empty,
    )
    .await?;
    ensure!(changed? == 1);
    let (mut conn, failed) = execute_guarded_statement(
        applying,
        &nested_guard,
        "UPDATE items SET note = 'nested' WHERE id = 3",
        Params::Empty,
    )
    .await?;
    ensure!(failed.is_err()); // Duplicate nested key rolls back the outer write.
    let restored: Option<(u8, String, Option<String>)> = conn
        .query_first("SELECT @bifrost_applying, @bifrost_origin_node, @bifrost_apply_table")
        .await?;
    ensure!(restored == Some((0, "pg".into(), None)));
    let nested = source.poll_bidirectional(context, 10).await?;
    ensure!(
        nested
            .iter()
            .filter(|event| event.table_name == "nested_items"
                && event.origin_node_id.as_deref() == Some("mysql"))
            .count()
            == 1
    );
    ensure!(
        nested
            .iter()
            .filter(|event| event.table_name == "items" && event.new_pk.as_ref() == Some(&key))
            .count()
            == 1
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
    business
        .exec_drop(
            "UPDATE sync_outbox SET capture_generation = ? WHERE id = ?",
            (GENERATION + 1, replica.event_id),
        )
        .await?;
    ensure!(matches!(
        source.poll_bidirectional(context, 10).await,
        Err(SyncError::LeaseLost(_))
    ));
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
        mapping_fingerprint: row.mapping_fingerprint,
        image_digest: Sha256::digest(encoded).into(),
        row: Some(row),
    }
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
            .switch_capture_mode(install, table, scope, CaptureMode::Bidirectional)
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
        .switch_capture_mode(install, table, scope, CaptureMode::Bidirectional)
        .await?;
    ensure!(
        manager
            .switch_capture_mode(install, table, scope, CaptureMode::Bidirectional)
            .await?
            == upgraded
    );
    ensure!(
        manager
            .switch_capture_mode(install, table, scope, CaptureMode::OneWay)
            .await?
            == original
    );
    ensure!(
        manager
            .switch_capture_mode(install, table, scope, CaptureMode::OneWay)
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
            .switch_capture_mode(install, table, scope, CaptureMode::Bidirectional)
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
    let mut runtime_only = config;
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
    verify_outbox_state_machine(&connector, &mut install, &items, &scope).await?;
    install.disconnect().await?;
    connector.close().await?;
    Ok(())
}

async fn verify_outbox_state_machine(
    connector: &MySql55Connector,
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
    let mixed = AckedEvents::new(
        context.clone(),
        7,
        events.iter().map(|event| event.event_id).collect(),
    )?;
    ensure!(
        pipeline
            .purge_acked(&CleanedEvents::from_committed_cleanup(&mixed))
            .await?
            == 1
    );
    ensure!(
        pipeline
            .purge_acked(&CleanedEvents::from_committed_cleanup(&selected))
            .await?
            == 0
    );
    let rows: Vec<u64> = writer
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
    ensure!(pipeline.outbox_watermark().await?.max_event_id == Some(max_id));
    println!(
        "validated exact retention purge, rechecked statuses/age, and retained the maximum ID"
    );

    // Simulate a changed generation in the disposable schema while the old process still holds its lock.
    admin
        .exec_drop(
            "UPDATE sync_outbox_meta SET source_generation = ? WHERE id = 1",
            (GENERATION + 1,),
        )
        .await?;
    ensure!(matches!(
        pipeline.ack_events(&retry).await,
        Err(SyncError::TransactionError {
            kind: TransactionKind::LeaseLost,
            ..
        })
    ));
    let retry_status: Option<u8> = writer
        .exec_first(
            "SELECT status FROM sync_outbox WHERE id = ?",
            (events[1].event_id,),
        )
        .await?;
    ensure!(retry_status == Some(OutboxStatus::Pending.as_u8()));
    ensure!(matches!(
        pipeline.poll_pending(100).await,
        Err(SyncError::TransactionError {
            kind: TransactionKind::LeaseLost,
            ..
        })
    ));
    connector
        .acquire_lease(&scope.pipeline_id)
        .await?
        .release()
        .await?;
    println!("validated stale generation rejection and failure closed");
    Ok(())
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
