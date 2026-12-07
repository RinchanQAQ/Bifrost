//! Milestone 3 §3.3 PostgreSQL 18.7 Target Applier real-DB acceptance tests
//! (`PLAN.md` §3.3, `SPEC.md` §§3.8, 8.1, 8.5, and B-track `trigger.rs` loop-guard contract).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, ensure};
use bifrost::config::{
    DbDriver, InstallCredentialsConfig, NodeConfig, PoolConfig, SecretString, TimeoutConfig,
    TlsConfig, TlsMode,
};
use bifrost::connectors::postgres::schema::{
    APPLIED_EVENTS_TABLE, CONFLICT_AUDIT_TABLE, DEAD_LETTER_TABLE, PIPELINE_STATE_TABLE,
    quote_pg_identifier, quote_qualified_pg_table,
};
use bifrost::connectors::postgres::{
    PEER_BASELINE_BYTES, PgApplierTableSpec, PgPoolManager, PgTargetApplier, PostgresConnector,
    ROW_STATE_TABLE, decode_peer_baseline, encode_peer_baseline, encode_pk_hex,
};
use bifrost::core::conflict::{
    AuditKey, ConflictDetectType, ConflictPolicy, ConflictResolveType, EventCausality,
    KeyVersionEvidence, NodePriority, PeerImageEvidence, RowVersion,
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
use chrono::Utc;
use indexmap::IndexMap;

static NEXT_PG_APPLY_SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_token() -> Result<String> {
    let seq = NEXT_PG_APPLY_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_millis();
    Ok(format!("{}_{}_{}", std::process::id(), nanos, seq))
}

fn pg_node_config(local: &PocDbConfig, schema: &str) -> NodeConfig {
    NodeConfig {
        driver: DbDriver::Postgres,
        host: local.pg_host.clone(),
        port: local.pg_port,
        database: local.pg_database.clone(),
        username: local.pg_user.clone(),
        password: Some(SecretString::new(local.pg_password.clone())),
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
        install_credentials: Some(InstallCredentialsConfig {
            username: local.pg_user.clone(),
            password: Some(SecretString::new(local.pg_password.clone())),
            password_env: None,
        }),
    }
}

struct IsolatedPgApplierFixture {
    schema: String,
    admin: PostgresConnector,
    pool: PgPoolManager,
}

impl IsolatedPgApplierFixture {
    async fn new(prefix: &str) -> Result<Self> {
        let local = PocDbConfig::from_env();
        let token = unique_token()?;
        let schema = format!("bifrost_m3_pgapply_{prefix}_{token}");
        let cfg = pg_node_config(&local, &schema);
        let admin = PostgresConnector::new(cfg.clone())?;
        admin.connect().await?;
        {
            let schema_q = quote_pg_identifier(&schema)?;
            let client = admin.pool().get_client_with_reconnect().await?;
            client
                .batch_execute(&format!("CREATE SCHEMA {schema_q}"))
                .await
                .context("create isolated PG applier schema")?;
        }
        admin.ensure_system_tables().await?;

        let pool = PgPoolManager::new(cfg)?;
        pool.connect().await?;
        let fixture = Self {
            schema,
            admin,
            pool,
        };
        fixture.create_business_tables().await?;
        Ok(fixture)
    }

    async fn create_business_tables(&self) -> Result<()> {
        let qschema = quote_pg_identifier(&self.schema)?;
        let sql = format!(
            r#"
            CREATE TABLE {qschema}."parents" (
                "id" bigint PRIMARY KEY,
                "name" text COLLATE "C.utf8" NOT NULL,
                "score" bigint NOT NULL
            );
            CREATE TABLE {qschema}."children" (
                "id" bigint PRIMARY KEY,
                "parent_id" bigint NOT NULL REFERENCES {qschema}."parents"("id"),
                "note" text COLLATE "C.utf8" NOT NULL,
                "tag" text COLLATE "C.utf8" NOT NULL
            );
            CREATE TABLE {qschema}."comp_items" (
                "tenant_id" bigint NOT NULL,
                "item_id" bigint NOT NULL,
                "payload" text COLLATE "C.utf8" NOT NULL,
                "updated_note" text COLLATE "C.utf8" NOT NULL,
                PRIMARY KEY ("tenant_id", "item_id")
            );
            CREATE TABLE {qschema}."capture_log" (
                "seq" bigserial PRIMARY KEY,
                "op" text NOT NULL,
                "row_id" bigint NOT NULL
            );
            "#
        );
        let client = self.pool.get_client_with_reconnect().await?;
        client.batch_execute(&sql).await?;
        Ok(())
    }

    async fn seed_pipeline_fence(
        &self,
        pipeline_id: &str,
        source_node_id: &str,
        target_node_id: &str,
        source_generation: u64,
        lease_epoch: u64,
        holder_id: &str,
    ) -> Result<()> {
        let pstate = quote_qualified_pg_table(&self.schema, PIPELINE_STATE_TABLE)?;
        let client = self.pool.get_client_with_reconnect().await?;
        let gen_s = source_generation.to_string();
        let epoch_i64 = i64::try_from(lease_epoch)?;
        client
            .execute(
                &format!(
                    "INSERT INTO {pstate} (
                        \"pipeline_id\", \"source_node_id\", \"target_node_id\", \"source_generation\",
                        \"lease_epoch\", \"holder_id\", \"fence_seq\", \"event_id_high_watermark\"
                     ) VALUES ($1, $2, $3, $4::text::numeric(20,0), $5, $6, 1, 0)
                     ON CONFLICT (\"pipeline_id\", \"source_node_id\") DO UPDATE SET
                        \"target_node_id\" = EXCLUDED.\"target_node_id\",
                        \"source_generation\" = EXCLUDED.\"source_generation\",
                        \"lease_epoch\" = EXCLUDED.\"lease_epoch\",
                        \"holder_id\" = EXCLUDED.\"holder_id\",
                        \"fence_seq\" = {pstate}.\"fence_seq\" + 1"
                ),
                &[
                    &pipeline_id,
                    &source_node_id,
                    &target_node_id,
                    &gen_s,
                    &epoch_i64,
                    &holder_id,
                ],
            )
            .await?;
        Ok(())
    }

    async fn build_applier(
        &self,
        pipeline_id: &str,
        target_node_id: &str,
        holder_id: &str,
    ) -> Result<PgTargetApplier> {
        let inspector = self.admin.metadata();
        let parents_meta = inspector
            .inspect_table_detail(&self.schema, "parents")
            .await?;
        let children_meta = inspector
            .inspect_table_detail(&self.schema, "children")
            .await?;
        let comp_meta = inspector
            .inspect_table_detail(&self.schema, "comp_items")
            .await?;

        let mut p_tags = HashMap::new();
        p_tags.insert("id".into(), RowTypeTag::I64);
        p_tags.insert("name".into(), RowTypeTag::Text);
        p_tags.insert("score".into(), RowTypeTag::I64);

        let mut c_tags = HashMap::new();
        c_tags.insert("id".into(), RowTypeTag::I64);
        c_tags.insert("parent_id".into(), RowTypeTag::I64);
        c_tags.insert("note".into(), RowTypeTag::Text);
        c_tags.insert("tag".into(), RowTypeTag::Text);

        let mut comp_tags = HashMap::new();
        comp_tags.insert("tenant_id".into(), RowTypeTag::I64);
        comp_tags.insert("item_id".into(), RowTypeTag::I64);
        comp_tags.insert("payload".into(), RowTypeTag::Text);
        comp_tags.insert("updated_note".into(), RowTypeTag::Text);

        let specs = vec![
            PgApplierTableSpec::from_pg_metadata(
                "children",
                &children_meta,
                &c_tags,
                MappingFingerprint([0x22; 32]),
                vec!["parents".into()],
            )?,
            PgApplierTableSpec::from_pg_metadata(
                "comp_items",
                &comp_meta,
                &comp_tags,
                MappingFingerprint([0x33; 32]),
                vec![],
            )?,
            PgApplierTableSpec::from_pg_metadata(
                "parents",
                &parents_meta,
                &p_tags,
                MappingFingerprint([0x11; 32]),
                vec![],
            )?,
        ];

        let mut key_bytes = [0_u8; 32];
        key_bytes.copy_from_slice(b"bifrost-m3-pg-applier-audit-key!");
        let applier = PgTargetApplier::new(self.pool.clone(), target_node_id, holder_id, specs)?
            .with_audit_key(AuditKey::for_pipeline(&key_bytes, pipeline_id)?);
        Ok(applier)
    }

    async fn cleanup(self) -> Result<()> {
        let qschema = quote_pg_identifier(&self.schema)?;
        let client = self.admin.pool().get_client_with_reconnect().await?;
        client
            .batch_execute(&format!("DROP SCHEMA IF EXISTS {qschema} CASCADE"))
            .await?;
        drop(client);
        self.admin.close().await?;
        Ok(())
    }
}

fn single_pk(id: i64) -> PkPayload {
    PkPayload::new(vec![PkComponent::I64(id)])
}

fn comp_pk(tenant_id: i64, item_id: i64) -> PkPayload {
    PkPayload::new(vec![PkComponent::I64(tenant_id), PkComponent::I64(item_id)])
}

fn mapping(
    table: &str,
    pk: PkPayload,
    change: ChangeRow,
    event_ids: Vec<u64>,
) -> EventChangeMapping {
    EventChangeMapping {
        source_key: AffectedKey {
            table_name: table.into(),
            pk,
        },
        change,
        source_event_ids: event_ids,
    }
}

fn parent_change(op: OpType, id: i64, name: &str, score: i64) -> ChangeRow {
    let mut values = IndexMap::new();
    values.insert("id".into(), SyncValue::I64(id));
    values.insert("name".into(), SyncValue::String(name.into()));
    values.insert("score".into(), SyncValue::I64(score));
    ChangeRow {
        table_name: "parents".into(),
        op_type: op,
        pk_values: vec![SyncValue::I64(id)],
        values,
    }
}

fn parent_row_payload(id: i64, name: &str, score: i64) -> Result<RowPayload> {
    let fp = MappingFingerprint([0x11; 32]);
    let rp = RowPayload::new(
        fp,
        vec![
            RowColumn {
                type_tag: RowTypeTag::I64,
                value: RowColumnValue::Inline(id.to_string().into_bytes()),
            },
            RowColumn {
                type_tag: RowTypeTag::Text,
                value: RowColumnValue::Inline(name.as_bytes().to_vec()),
            },
            RowColumn {
                type_tag: RowTypeTag::I64,
                value: RowColumnValue::Inline(score.to_string().into_bytes()),
            },
        ],
    );
    let wire = rp.encode(RowPayloadLimits::UNBOUNDED)?;
    Ok(RowPayload::decode(&wire, &fp, RowPayloadLimits::UNBOUNDED)?)
}

fn child_change(op: OpType, id: i64, parent_id: i64, note: &str, tag: &str) -> ChangeRow {
    let mut values = IndexMap::new();
    values.insert("id".into(), SyncValue::I64(id));
    values.insert("parent_id".into(), SyncValue::I64(parent_id));
    values.insert("note".into(), SyncValue::String(note.into()));
    values.insert("tag".into(), SyncValue::String(tag.into()));
    ChangeRow {
        table_name: "children".into(),
        op_type: op,
        pk_values: vec![SyncValue::I64(id)],
        values,
    }
}

fn comp_change(op: OpType, tenant_id: i64, item_id: i64, payload: &str, note: &str) -> ChangeRow {
    let mut values = IndexMap::new();
    values.insert("tenant_id".into(), SyncValue::I64(tenant_id));
    values.insert("item_id".into(), SyncValue::I64(item_id));
    values.insert("payload".into(), SyncValue::String(payload.into()));
    values.insert("updated_note".into(), SyncValue::String(note.into()));
    ChangeRow {
        table_name: "comp_items".into(),
        op_type: op,
        pk_values: vec![SyncValue::I64(tenant_id), SyncValue::I64(item_id)],
        values,
    }
}

fn make_one_way_event(
    scope: &EventScope,
    event_id: u64,
    table: &str,
    op_type: OpType,
    old_pk: Option<PkPayload>,
    new_pk: Option<PkPayload>,
) -> OutboxEvent {
    OutboxEvent {
        event_id,
        source_generation: scope.source_generation,
        origin_node_id: None,
        table_name: table.into(),
        op_type,
        old_pk,
        new_pk,
        old_row_payload: None,
        new_row_payload: None,
        causality: None,
        created_at: Utc::now(),
    }
}

#[tokio::test]
async fn one_way_fencing_fk_topological_composite_pk_and_dedup() -> Result<()> {
    let fixture = IsolatedPgApplierFixture::new("oneway").await?;
    let pipeline_id = "pipe_oneway";
    let source_node = "mysql_src";
    let target_node = "pg_tgt";
    let holder_id = "worker-a";

    fixture
        .seed_pipeline_fence(pipeline_id, source_node, target_node, 7, 3, holder_id)
        .await?;
    let applier = fixture
        .build_applier(pipeline_id, target_node, holder_id)
        .await?;
    assert_eq!(applier.topo_order(), &["comp_items", "parents", "children"]);

    let scope = EventScope {
        pipeline_id: pipeline_id.into(),
        source_node_id: source_node.into(),
        source_generation: 7,
    };
    let good_ctx = ApplyContext {
        scope: scope.clone(),
        lease_epoch: LeaseEpoch(3),
    };

    // GAP-02 negative checks: stale generation, stale epoch, wrong holder, origin==target.
    let dummy_ev = make_one_way_event(
        &scope,
        1,
        "parents",
        OpType::Insert,
        None,
        Some(single_pk(10)),
    );
    let dummy_batch = ApplyBatch::new(
        scope.clone(),
        vec![dummy_ev],
        vec![mapping(
            "parents",
            single_pk(10),
            parent_change(OpType::Insert, 10, "p10", 1),
            vec![1],
        )],
    )?;

    let stale_epoch_ctx = ApplyContext {
        scope: scope.clone(),
        lease_epoch: LeaseEpoch(2),
    };
    assert!(matches!(
        applier
            .apply_one_way_fenced(&stale_epoch_ctx, &dummy_batch)
            .await,
        Err(SyncError::LeaseLost(_))
    ));

    let wrong_gen_scope = EventScope {
        source_generation: 6,
        ..scope.clone()
    };
    let wrong_gen_ev = make_one_way_event(
        &wrong_gen_scope,
        1,
        "parents",
        OpType::Insert,
        None,
        Some(single_pk(10)),
    );
    let wrong_gen_batch = ApplyBatch::new(
        wrong_gen_scope.clone(),
        vec![wrong_gen_ev],
        vec![mapping(
            "parents",
            single_pk(10),
            parent_change(OpType::Insert, 10, "p10", 1),
            vec![1],
        )],
    )?;
    assert!(matches!(
        applier
            .apply_one_way_fenced(
                &ApplyContext {
                    scope: wrong_gen_scope,
                    lease_epoch: LeaseEpoch(3),
                },
                &wrong_gen_batch
            )
            .await,
        Err(SyncError::LeaseLost(_))
    ));

    let wrong_holder_applier = fixture
        .build_applier(pipeline_id, target_node, "other-holder")
        .await?;
    assert!(matches!(
        wrong_holder_applier
            .apply_one_way_fenced(&good_ctx, &dummy_batch)
            .await,
        Err(SyncError::LeaseLost(_))
    ));

    let loop_applier = fixture
        .build_applier(pipeline_id, source_node, holder_id)
        .await?;
    assert!(matches!(
        loop_applier
            .apply_one_way_fenced(&good_ctx, &dummy_batch)
            .await,
        Err(SyncError::LoopGuardViolation(_))
    ));

    // Happy batch: deliberately supply child INSERT BEFORE parent INSERT in both events and changes,
    // plus composite PK insert + update coalescing on (7, 42).
    let ev_child = make_one_way_event(
        &scope,
        1,
        "children",
        OpType::Insert,
        None,
        Some(single_pk(500)),
    );
    let ev_parent = make_one_way_event(
        &scope,
        2,
        "parents",
        OpType::Insert,
        None,
        Some(single_pk(10)),
    );
    let ev_comp_ins = make_one_way_event(
        &scope,
        3,
        "comp_items",
        OpType::Insert,
        None,
        Some(comp_pk(7, 42)),
    );
    let ev_comp_upd = make_one_way_event(
        &scope,
        4,
        "comp_items",
        OpType::Update,
        Some(comp_pk(7, 42)),
        Some(comp_pk(7, 42)),
    );

    let batch1 = ApplyBatch::new(
        scope.clone(),
        vec![ev_child, ev_parent, ev_comp_ins, ev_comp_upd],
        vec![
            mapping(
                "children",
                single_pk(500),
                child_change(OpType::Insert, 500, 10, "first-child", "v1"),
                vec![1],
            ),
            mapping(
                "parents",
                single_pk(10),
                parent_change(OpType::Insert, 10, "root-parent", 88),
                vec![2],
            ),
            mapping(
                "comp_items",
                comp_pk(7, 42),
                comp_change(OpType::Update, 7, 42, "coalesced-val", "from-3-4"),
                vec![3, 4],
            ),
        ],
    )?;

    let r1 = applier.apply_one_way_fenced(&good_ctx, &batch1).await?;
    assert_eq!(r1.high_watermark(), 4);
    assert_eq!(r1.stats().applied_events, 4);
    assert_eq!(r1.stats().deduplicated_events, 0);
    assert_eq!(r1.stats().upserted_rows, 3);
    assert_eq!(r1.ackable_event_ids(), &[1, 2, 3, 4]);
    assert!(r1.committed_events().is_some());

    // Mutate PostgreSQL row manually, then replay batch1: GAP-03 E_new == empty must do ZERO business DML!
    let qparents = quote_qualified_pg_table(&fixture.schema, "parents")?;
    let qchildren = quote_qualified_pg_table(&fixture.schema, "children")?;
    let qcomp = quote_qualified_pg_table(&fixture.schema, "comp_items")?;
    let pg_client = fixture.pool.get_client_with_reconnect().await?;
    pg_client
        .execute(
            &format!("UPDATE {qparents} SET \"name\" = 'local-sentinel' WHERE \"id\" = 10"),
            &[],
        )
        .await?;

    let replay = applier.apply_one_way_fenced(&good_ctx, &batch1).await?;
    assert_eq!(replay.stats().applied_events, 0);
    assert_eq!(replay.stats().deduplicated_events, 4);
    assert_eq!(replay.stats().upserted_rows, 0);
    assert_eq!(replay.stats().deleted_rows, 0);

    let live_name: String = pg_client
        .query_one(
            &format!("SELECT \"name\" FROM {qparents} WHERE \"id\" = 10"),
            &[],
        )
        .await?
        .get(0);
    assert_eq!(
        live_name, "local-sentinel",
        "all-duplicate replay executed business DML!"
    );

    // Delete parent BEFORE child in event list + composite PK move (7,42) -> (7,99).
    let ev_del_parent = make_one_way_event(
        &scope,
        5,
        "parents",
        OpType::Delete,
        Some(single_pk(10)),
        None,
    );
    let ev_del_child = make_one_way_event(
        &scope,
        6,
        "children",
        OpType::Delete,
        Some(single_pk(500)),
        None,
    );
    let ev_comp_move = make_one_way_event(
        &scope,
        7,
        "comp_items",
        OpType::Update,
        Some(comp_pk(7, 42)),
        Some(comp_pk(7, 99)),
    );
    let batch2 = ApplyBatch::new(
        scope.clone(),
        vec![ev_del_parent, ev_del_child, ev_comp_move],
        vec![
            mapping(
                "parents",
                single_pk(10),
                parent_change(OpType::Delete, 10, "", 0),
                vec![5],
            ),
            mapping(
                "children",
                single_pk(500),
                child_change(OpType::Delete, 500, 10, "", ""),
                vec![6],
            ),
            mapping(
                "comp_items",
                comp_pk(7, 42),
                comp_change(OpType::Delete, 7, 42, "", ""),
                vec![7],
            ),
            mapping(
                "comp_items",
                comp_pk(7, 99),
                comp_change(OpType::Insert, 7, 99, "moved-val", "pk-changed"),
                vec![7],
            ),
        ],
    )?;

    let r2 = applier.apply_one_way_fenced(&good_ctx, &batch2).await?;
    assert_eq!(r2.high_watermark(), 7);
    assert_eq!(r2.stats().deleted_rows, 3);
    assert_eq!(r2.stats().upserted_rows, 1);

    let rem_p: i64 = pg_client
        .query_one(&format!("SELECT COUNT(*) FROM {qparents}"), &[])
        .await?
        .get(0);
    let rem_c: i64 = pg_client
        .query_one(&format!("SELECT COUNT(*) FROM {qchildren}"), &[])
        .await?
        .get(0);
    let moved_payload: String = pg_client
        .query_one(
            &format!(
                "SELECT \"payload\" FROM {qcomp} WHERE \"tenant_id\" = 7 AND \"item_id\" = 99"
            ),
            &[],
        )
        .await?
        .get(0);
    let old_comp_cnt: i64 = pg_client
        .query_one(
            &format!("SELECT COUNT(*) FROM {qcomp} WHERE \"tenant_id\" = 7 AND \"item_id\" = 42"),
            &[],
        )
        .await?
        .get(0);
    assert_eq!((rem_p, rem_c, old_comp_cnt), (0, 0, 0));
    assert_eq!(moved_payload, "moved-val");

    let wm = applier
        .event_watermark(pipeline_id)
        .await?
        .context("expected target watermark")?;
    assert_eq!(wm.event_id_high_watermark, 7);

    // Advance lease epoch via TargetApplier trait and verify stale epoch fails immediately.
    let new_epoch = applier.advance_lease_epoch(&scope, holder_id).await?;
    assert_eq!(new_epoch, LeaseEpoch(4));
    assert!(matches!(
        applier.apply_one_way_fenced(&good_ctx, &batch2).await,
        Err(SyncError::LeaseLost(_))
    ));

    // Confirm purge_applied clears sync_applied_events up to event_ids [1..=5].
    let purge_ctx = ApplyContext {
        scope: scope.clone(),
        lease_epoch: LeaseEpoch(4),
    };
    let acked = AckedEvents::new(purge_ctx.clone(), 0, vec![1, 2, 3, 4, 5])?;
    applier.purge_applied(&purge_ctx, &acked).await?;
    let qapplied = quote_qualified_pg_table(&fixture.schema, APPLIED_EVENTS_TABLE)?;
    let min_left: Option<i64> = pg_client
        .query_one(
            &format!("SELECT MIN(\"event_id\")::bigint FROM {qapplied}"),
            &[],
        )
        .await?
        .get(0);
    assert_eq!(min_left, Some(6));

    fixture.cleanup().await?;
    Ok(())
}

#[tokio::test]
async fn set_local_trigger_loop_suppression_atomic_rollback_and_dead_letter() -> Result<()> {
    let fixture = IsolatedPgApplierFixture::new("guards").await?;
    let pipeline_id = "pipe_guards";
    let source_node = "mysql_src";
    let target_node = "pg_tgt";
    let holder_id = "holder-1";

    fixture
        .seed_pipeline_fence(pipeline_id, source_node, target_node, 9, 2, holder_id)
        .await?;
    let applier = fixture
        .build_applier(pipeline_id, target_node, holder_id)
        .await?;

    // Install a real AFTER INSERT OR UPDATE OR DELETE trigger mirroring B-track's trigger.rs contract:
    // verifies all 6 tx-level SET LOCAL variables + sync_pipeline_state FOR SHARE + all 4 row-level GUCs
    // (apply_relation_oid, apply_op, apply_old_pk, apply_new_pk as exact PkPayload v1 lowercase hex),
    // records observed per-DML GUC values, AND verifies cross-table/nested writes remain un-suppressed.
    let qschema = quote_pg_identifier(&fixture.schema)?;
    let qparents = quote_qualified_pg_table(&fixture.schema, "parents")?;
    let qpstate = quote_qualified_pg_table(&fixture.schema, PIPELINE_STATE_TABLE)?;
    let qlog = quote_qualified_pg_table(&fixture.schema, "capture_log")?;
    let qtrace = quote_qualified_pg_table(&fixture.schema, "row_guc_trace")?;

    let trigger_ddl = format!(
        r#"
        CREATE TABLE {qtrace} (
            "seq" bigserial PRIMARY KEY,
            "tg_op" text NOT NULL,
            "rel_oid" text NOT NULL,
            "apply_op" text NOT NULL,
            "apply_old_pk" text NOT NULL,
            "apply_new_pk" text NOT NULL
        );

        CREATE OR REPLACE FUNCTION {qschema}."encode_i64_pk_hex"(p_id bigint)
        RETURNS text
        LANGUAGE sql
        IMMUTABLE
        AS $$
            SELECT encode(
                '\x010101'::bytea
                || int4send(octet_length(convert_to(p_id::text, 'UTF8')))
                || convert_to(p_id::text, 'UTF8'),
                'hex'
            );
        $$;

        CREATE OR REPLACE FUNCTION {qschema}."test_capture_parents"()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        DECLARE
            v_applying text := NULLIF(current_setting('bifrost.applying', true), '');
            v_origin text := NULLIF(current_setting('bifrost.origin_node_id', true), '');
            v_txid text := NULLIF(current_setting('bifrost.apply_txid', true), '');
            v_gen text := NULLIF(current_setting('bifrost.apply_generation', true), '');
            v_epoch text := NULLIF(current_setting('bifrost.apply_epoch', true), '');
            v_holder text := NULLIF(current_setting('bifrost.apply_holder_id', true), '');
            v_cur_xid text := pg_current_xact_id_if_assigned()::text;
            v_rel_oid text := COALESCE(current_setting('bifrost.apply_relation_oid', true), '');
            v_apply_op text := COALESCE(current_setting('bifrost.apply_op', true), '');
            v_old_pk text := COALESCE(current_setting('bifrost.apply_old_pk', true), '');
            v_new_pk text := COALESCE(current_setting('bifrost.apply_new_pk', true), '');
            v_exp_old text := CASE WHEN TG_OP = 'INSERT' THEN '' ELSE {qschema}."encode_i64_pk_hex"(OLD."id") END;
            v_exp_new text := CASE WHEN TG_OP = 'DELETE' THEN '' ELSE {qschema}."encode_i64_pk_hex"(NEW."id") END;
        BEGIN
            IF v_applying = 'on' AND v_rel_oid = (TG_RELID::bigint::text) THEN
                IF v_origin IS NULL OR v_txid IS NULL OR v_gen IS NULL OR v_epoch IS NULL OR v_holder IS NULL THEN
                    RAISE EXCEPTION 'incomplete bifrost tx SET LOCAL guard during apply';
                END IF;
                IF v_txid IS DISTINCT FROM v_cur_xid THEN
                    RAISE EXCEPTION 'apply_txid mismatch: % vs %', v_txid, v_cur_xid;
                END IF;
                PERFORM 1
                FROM {qpstate}
                WHERE "pipeline_id" = 'pipe_guards'
                  AND "source_node_id" = v_origin
                  AND "source_generation"::text = v_gen
                  AND "lease_epoch"::text = v_epoch
                  AND "holder_id" = v_holder
                FOR SHARE;
                IF NOT FOUND THEN
                    RAISE EXCEPTION 'sync_pipeline_state fence mismatch inside trigger';
                END IF;
                IF v_apply_op IS DISTINCT FROM TG_OP THEN
                    RAISE EXCEPTION 'bifrost.apply_op mismatch: % vs %', v_apply_op, TG_OP;
                END IF;
                IF v_old_pk IS DISTINCT FROM v_exp_old THEN
                    RAISE EXCEPTION 'bifrost.apply_old_pk mismatch: % vs %', v_old_pk, v_exp_old;
                END IF;
                IF v_new_pk IS DISTINCT FROM v_exp_new THEN
                    RAISE EXCEPTION 'bifrost.apply_new_pk mismatch: % vs %', v_new_pk, v_exp_new;
                END IF;
                INSERT INTO {qtrace} ("tg_op", "rel_oid", "apply_op", "apply_old_pk", "apply_new_pk")
                VALUES (TG_OP, v_rel_oid, v_apply_op, v_old_pk, v_new_pk);
                IF TG_TABLE_NAME = 'parents' AND TG_OP = 'INSERT' AND NEW."id" = 2 THEN
                    -- Nested cross-table write while `bifrost.apply_relation_oid` authorizes `parents`:
                    -- `children`'s trigger MUST NOT suppress this side-effect because TG_RELID <> apply_relation_oid.
                    INSERT INTO {qschema}."children" ("id", "parent_id", "note", "tag")
                    VALUES (888, 2, 'nested-side-effect', 'must-capture');
                END IF;
                RETURN NULL;
            END IF;
            INSERT INTO {qlog} ("op", "row_id")
            VALUES (TG_OP, COALESCE(NEW."id", OLD."id"));
            RETURN NULL;
        END;
        $$;

        CREATE TRIGGER "tr_capture_parents"
        AFTER INSERT OR UPDATE OR DELETE ON {qparents}
        FOR EACH ROW
        EXECUTE FUNCTION {qschema}."test_capture_parents"();
        "#
    );
    let pg_client = fixture.pool.get_client_with_reconnect().await?;
    pg_client.batch_execute(&trigger_ddl).await?;

    // Cross-table/nested guard check: attach trigger onto `children` too, asserting a child write
    // invoked while parents row GUC is active would NOT be suppressed (relation_oid mismatch).
    let qchildren = quote_qualified_pg_table(&fixture.schema, "children")?;
    pg_client
        .batch_execute(&format!(
            r#"
            CREATE TRIGGER "tr_capture_children"
            AFTER INSERT OR UPDATE OR DELETE ON {qchildren}
            FOR EACH ROW
            EXECUTE FUNCTION {qschema}."test_capture_parents"();
            "#
        ))
        .await?;

    // Normal business write fires local capture trigger (+1).
    pg_client
        .execute(
            &format!(
                "INSERT INTO {qparents} (\"id\", \"name\", \"score\") VALUES (1, 'local-row', 10)"
            ),
            &[],
        )
        .await?;
    let log_cnt_before: i64 = pg_client
        .query_one(&format!("SELECT COUNT(*) FROM {qlog}"), &[])
        .await?
        .get(0);
    assert_eq!(log_cnt_before, 1);

    // Inbound batch exercises INSERT(id=2), UPDATE(id=1), and DELETE(id=2),
    // verifying exact row-level GUC values at each step.
    let scope = EventScope {
        pipeline_id: pipeline_id.into(),
        source_node_id: source_node.into(),
        source_generation: 9,
    };
    let ctx = ApplyContext {
        scope: scope.clone(),
        lease_epoch: LeaseEpoch(2),
    };
    let ev_ins_p2 = make_one_way_event(
        &scope,
        10,
        "parents",
        OpType::Insert,
        None,
        Some(single_pk(2)),
    );
    let ev_upd_p1 = make_one_way_event(
        &scope,
        11,
        "parents",
        OpType::Update,
        Some(single_pk(1)),
        Some(single_pk(1)),
    );
    let b1 = ApplyBatch::new(
        scope.clone(),
        vec![ev_ins_p2, ev_upd_p1],
        vec![
            mapping(
                "parents",
                single_pk(2),
                parent_change(OpType::Insert, 2, "replicated-row", 20),
                vec![10],
            ),
            mapping(
                "parents",
                single_pk(1),
                parent_change(OpType::Update, 1, "updated-local-row", 99),
                vec![11],
            ),
        ],
    )?;
    let r1 = applier.apply_one_way_fenced(&ctx, &b1).await?;
    assert_eq!(r1.high_watermark(), 11);

    // Confirm nested child write during parents INSERT was captured (not suppressed) and clean it before deleting parent 2.
    let captured_rows: Vec<i64> = pg_client
        .query(
            &format!("SELECT \"row_id\" FROM {qlog} ORDER BY \"seq\" ASC"),
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(
        captured_rows,
        vec![1, 888],
        "expected initial normal SQL (1) plus nested cross-table side effect (888), with parents (2, 1) suppressed"
    );
    pg_client
        .execute(&format!("DELETE FROM {qchildren} WHERE \"id\" = 888"), &[])
        .await?;

    let ev_del_p2 = make_one_way_event(
        &scope,
        12,
        "parents",
        OpType::Delete,
        Some(single_pk(2)),
        None,
    );
    let b_del = ApplyBatch::new(
        scope.clone(),
        vec![ev_del_p2],
        vec![mapping(
            "parents",
            single_pk(2),
            parent_change(OpType::Delete, 2, "", 0),
            vec![12],
        )],
    )?;
    let r_del = applier.apply_one_way_fenced(&ctx, &b_del).await?;
    assert_eq!(r_del.high_watermark(), 12);

    let captured_after: Vec<i64> = pg_client
        .query(
            &format!("SELECT \"row_id\" FROM {qlog} ORDER BY \"seq\" ASC"),
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    assert_eq!(
        captured_after,
        vec![1, 888, 888],
        "inbound DELETE(2) must be suppressed while manual child cleanup (888) is captured!"
    );

    let parent_oid: String = pg_client
        .query_one(
            "SELECT c.oid::bigint::text
             FROM pg_catalog.pg_class c
             JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = $1 AND c.relname = 'parents'",
            &[&fixture.schema],
        )
        .await?
        .get(0);
    let trace_rows = pg_client
        .query(
            &format!(
                "SELECT \"tg_op\", \"rel_oid\", \"apply_op\", \"apply_old_pk\", \"apply_new_pk\"
                 FROM {qtrace} ORDER BY \"seq\" ASC"
            ),
            &[],
        )
        .await?;
    let hex1 = encode_pk_hex(&single_pk(1).encode()?);
    let hex2 = encode_pk_hex(&single_pk(2).encode()?);
    let observed: Vec<(String, String, String, String, String)> = trace_rows
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4)))
        .collect();
    assert_eq!(
        observed,
        vec![
            (
                "UPDATE".into(),
                parent_oid.clone(),
                "UPDATE".into(),
                hex1.clone(),
                hex1
            ),
            (
                "INSERT".into(),
                parent_oid.clone(),
                "INSERT".into(),
                "".into(),
                hex2.clone()
            ),
            (
                "DELETE".into(),
                parent_oid,
                "DELETE".into(),
                hex2,
                "".into()
            ),
        ]
    );

    // Confirm none of the 10 tx/row GUCs leak across pooled connection reuse.
    let reused = fixture.pool.get_client_with_reconnect().await?;
    let leaked_row = reused
        .query_one(
            "SELECT
                NULLIF(current_setting('bifrost.applying', true), ''),
                NULLIF(current_setting('bifrost.apply_relation_oid', true), ''),
                NULLIF(current_setting('bifrost.apply_op', true), ''),
                NULLIF(current_setting('bifrost.apply_old_pk', true), ''),
                NULLIF(current_setting('bifrost.apply_new_pk', true), '')",
            &[],
        )
        .await?;
    for idx in 0..5 {
        let leaked: Option<String> = leaked_row.get(idx);
        assert!(
            leaked.is_none(),
            "SET LOCAL guard column {idx} leaked onto pool connection: {leaked:?}"
        );
    }

    // Atomic mid-batch rollback test: event 20 inserts parent 3 (valid), event 21 inserts child referencing
    // non-existent parent 99999 (FK failure). Entire tx must roll back cleanly.
    let ev_ok = make_one_way_event(
        &scope,
        20,
        "parents",
        OpType::Insert,
        None,
        Some(single_pk(3)),
    );
    let ev_bad_fk = make_one_way_event(
        &scope,
        21,
        "children",
        OpType::Insert,
        None,
        Some(single_pk(900)),
    );
    let bad_batch = ApplyBatch::new(
        scope.clone(),
        vec![ev_ok.clone(), ev_bad_fk],
        vec![
            mapping(
                "parents",
                single_pk(3),
                parent_change(OpType::Insert, 3, "must-rollback", 33),
                vec![20],
            ),
            mapping(
                "children",
                single_pk(900),
                child_change(OpType::Insert, 900, 99_999, "orphan", "bad-fk"),
                vec![21],
            ),
        ],
    )?;
    let err = applier
        .apply_one_way_fenced(&ctx, &bad_batch)
        .await
        .expect_err("mid-batch FK failure must abort");
    ensure!(
        matches!(
            err,
            SyncError::ConstraintViolation { .. } | SyncError::TransactionError { .. }
        ),
        "unexpected error for FK failure: {err:?}"
    );

    let parent3_cnt: i64 = pg_client
        .query_one(
            &format!("SELECT COUNT(*) FROM {qparents} WHERE \"id\" = 3"),
            &[],
        )
        .await?
        .get(0);
    let qapplied = quote_qualified_pg_table(&fixture.schema, APPLIED_EVENTS_TABLE)?;
    let applied20_cnt: i64 = pg_client
        .query_one(
            &format!("SELECT COUNT(*) FROM {qapplied} WHERE \"event_id\" IN (20, 21)"),
            &[],
        )
        .await?
        .get(0);
    assert_eq!((parent3_cnt, applied20_cnt), (0, 0));
    assert_eq!(
        applier
            .event_watermark(pipeline_id)
            .await?
            .unwrap()
            .event_id_high_watermark,
        12
    );

    // Dead-letter persistence and retry increment on same event.
    applier.write_dead_letter(&ctx, &ev_ok, &err).await?;
    applier.write_dead_letter(&ctx, &ev_ok, &err).await?;
    let qdlq = quote_qualified_pg_table(&fixture.schema, DEAD_LETTER_TABLE)?;
    let attempts: i32 = pg_client
        .query_one(
            &format!(
                "SELECT \"attempts\" FROM {qdlq} WHERE \"pipeline_id\" = $1 AND \"event_id\" = 20"
            ),
            &[&pipeline_id],
        )
        .await?
        .get(0);
    assert_eq!(attempts, 2);

    fixture.cleanup().await?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn make_bidi_event(
    scope: &EventScope,
    target_node_id: &str,
    target_gen: u64,
    event_id: u64,
    id: i64,
    name: &str,
    score: i64,
    peer_base_version: u64,
    new_src_version: u64,
    changed_columns: Vec<u16>,
) -> Result<OutboxEvent> {
    let pk = single_pk(id);
    let base_row = parent_row_payload(id, "shared_base", 10)?;
    let base_digest = base_row.digest(RowPayloadLimits::UNBOUNDED)?;
    let row = parent_row_payload(id, name, score)?;
    let src_prev_ver = new_src_version.saturating_sub(1);
    let baseline = BTreeMap::from([
        (
            scope.source_node_id.clone(),
            RowVersion {
                generation: scope.source_generation,
                version: src_prev_ver,
            },
        ),
        (
            target_node_id.to_owned(),
            RowVersion {
                generation: target_gen,
                version: peer_base_version,
            },
        ),
    ]);
    Ok(OutboxEvent {
        event_id,
        source_generation: scope.source_generation,
        origin_node_id: Some(scope.source_node_id.clone()),
        table_name: "parents".into(),
        op_type: OpType::Update,
        old_pk: Some(pk.clone()),
        new_pk: Some(pk.clone()),
        old_row_payload: Some(base_row.clone()),
        new_row_payload: Some(row),
        causality: Some(EventCausality {
            keys: vec![KeyVersionEvidence {
                key: pk,
                baseline,
                peer_image: Some(PeerImageEvidence {
                    mapping_fingerprint: MappingFingerprint([0x11; 32]),
                    image_digest: base_digest,
                    row: Some(base_row),
                    absent_proof: None,
                }),
                new_version: new_src_version,
            }],
            changed_columns,
        }),
        created_at: Utc::now(),
    })
}

#[tokio::test]
async fn bidirectional_row_state_and_conflict_policies() -> Result<()> {
    let fixture = IsolatedPgApplierFixture::new("bidi").await?;
    let pipeline_id = "pipe_bidi";
    let mysql_node = "mysql_a";
    let pg_node = "pg_b";
    let holder_id = "bidi-worker";
    let mysql_gen = 5_u64;
    let pg_gen = 11_u64;

    fixture
        .seed_pipeline_fence(pipeline_id, mysql_node, pg_node, mysql_gen, 1, holder_id)
        .await?;
    let applier = fixture
        .build_applier(pipeline_id, pg_node, holder_id)
        .await?;
    applier.ensure_row_state_table().await?;

    let scope = EventScope {
        pipeline_id: pipeline_id.into(),
        source_node_id: mysql_node.into(),
        source_generation: mysql_gen,
    };
    let mut key_bytes = [0_u8; 32];
    key_bytes.copy_from_slice(b"bifrost-m3-pg-applier-audit-key!");
    let proof_key = AuditKey::for_pipeline(&key_bytes, pipeline_id)?;

    let base_ctx = ApplyContext {
        scope: scope.clone(),
        lease_epoch: LeaseEpoch(1),
    };
    let bidi_ctx = BidirectionalApplyContext::new(base_ctx, pg_node.into())?
        .with_target_authority(pg_gen, proof_key)?;

    let pg_client = fixture.pool.get_client_with_reconnect().await?;
    let qparents = quote_qualified_pg_table(&fixture.schema, "parents")?;
    let qrow_state = quote_qualified_pg_table(&fixture.schema, ROW_STATE_TABLE)?;
    let qaudit = quote_qualified_pg_table(&fixture.schema, CONFLICT_AUDIT_TABLE)?;
    let fp = MappingFingerprint([0x11; 32]);

    // Helper to seed PG business row + sync_pg_row_state row at (pg_gen, local_ver).
    let seed_row = |id: i64, name: &str, score: i64, local_ver: i64| {
        let client = &pg_client;
        let qparents = qparents.clone();
        let qrow_state = qrow_state.clone();
        let name = name.to_owned();
        async move {
            client
                .execute(
                    &format!(
                        "INSERT INTO {qparents} (\"id\", \"name\", \"score\") VALUES ($1, $2, $3)"
                    ),
                    &[&id, &name, &score],
                )
                .await?;
            let pk_bytes = single_pk(id).encode()?;
            let base_row = parent_row_payload(id, "shared_base", 10)?;
            let base_digest = base_row.digest(RowPayloadLimits::UNBOUNDED)?;
            let peer_baseline = encode_peer_baseline(mysql_gen, 1, fp, base_digest).to_vec();
            let peer_wire = base_row.wire_bytes().unwrap().to_vec();
            let pg_gen_s = pg_gen.to_string();
            client
                .execute(
                    &format!(
                        "INSERT INTO {qrow_state} (
                            \"pipeline_id\", \"table_name\", \"key_payload\", \"source_generation\",
                            \"local_version\", \"current_digest\", \"peer_baseline\", \"peer_row_payload\"
                         ) VALUES ($1, 'parents', $2, $3::text::numeric(20,0), $4, NULL, $5, $6)"
                    ),
                    &[
                        &pipeline_id,
                        &pk_bytes.as_slice(),
                        &pg_gen_s,
                        &local_ver,
                        &peer_baseline.as_slice(),
                        &peer_wire.as_slice(),
                    ],
                )
                .await?;
            Ok::<_, anyhow::Error>(())
        }
    };

    // Subcase A: No local divergence (local_version == 1 == peer_base_version) -> fast-path apply,
    // current_digest stays NULL, local_version remains 1, peer_baseline updated to (mysql_gen, 2).
    seed_row(1, "shared_base", 10, 1).await?;
    let ev_101 = make_bidi_event(
        &scope,
        pg_node,
        pg_gen,
        101,
        1,
        "mysql_v2",
        20,
        1,
        2,
        vec![1, 2],
    )?;
    let fast_policy = ConflictPolicy {
        detect_type: ConflictDetectType::UseChangedData,
        resolve_type: ConflictResolveType::NodePriority,
        node_priority: NodePriority {
            preferred_node: mysql_node.into(),
        },
        max_clock_skew_ms: None,
    };
    let batch_a = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope.clone(),
            vec![ev_101],
            vec![mapping(
                "parents",
                single_pk(1),
                parent_change(OpType::Update, 1, "mysql_v2", 20),
                vec![101],
            )],
        )?,
        policy_version: 1,
        policies: BTreeMap::from([("parents".into(), fast_policy.clone())]),
    };
    let ra = applier
        .apply_bidirectional_fenced(&bidi_ctx, &batch_a, None)
        .await?;
    assert_eq!(ra.ackable_event_ids(), &[101]);
    assert!(ra.held_conflict_event_ids().is_empty());
    assert!(ra.committed_events().is_some());

    let rs_a = pg_client
        .query_one(
            &format!(
                "SELECT \"local_version\", \"current_digest\", \"peer_baseline\", octet_length(\"peer_row_payload\")
                 FROM {qrow_state} WHERE \"pipeline_id\" = $1 AND \"key_payload\" = $2"
            ),
            &[&pipeline_id, &single_pk(1).encode()?.as_slice()],
        )
        .await?;
    assert_eq!(rs_a.get::<_, Option<i64>>(0), Some(1));
    assert!(
        rs_a.get::<_, Option<Vec<u8>>>(1).is_none(),
        "inbound apply must set current_digest = NULL"
    );
    let baseline_a = rs_a.get::<_, Vec<u8>>(2);
    assert_eq!(baseline_a.len(), PEER_BASELINE_BYTES);
    assert_eq!(decode_peer_baseline(&baseline_a)?.1, 2);
    assert!(rs_a.get::<_, Option<i32>>(3).unwrap_or(0) > 0);

    // Subcase B: Disjoint column Merge under UseChangedData:
    // PG changed ONLY `score` locally (score = 99, local_version = 2), MySQL changed ONLY `name = 'mysql_merged'`.
    pg_client
        .execute(
            &format!(
                "UPDATE {qparents} SET \"name\" = 'shared_base', \"score\" = 99 WHERE \"id\" = 1"
            ),
            &[],
        )
        .await?;
    pg_client
        .execute(
            &format!("UPDATE {qrow_state} SET \"local_version\" = 2 WHERE \"pipeline_id\" = $1 AND \"key_payload\" = $2"),
            &[&pipeline_id, &single_pk(1).encode()?.as_slice()],
        )
        .await?;
    let ev_102 = make_bidi_event(
        &scope,
        pg_node,
        pg_gen,
        102,
        1,
        "mysql_merged",
        10,
        1,
        3,
        vec![1], // ONLY column index 1 ("name") changed by MySQL!
    )?;
    let batch_b = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope.clone(),
            vec![ev_102],
            vec![mapping(
                "parents",
                single_pk(1),
                parent_change(OpType::Update, 1, "mysql_merged", 10),
                vec![102],
            )],
        )?,
        policy_version: 2,
        policies: BTreeMap::from([("parents".into(), fast_policy.clone())]),
    };
    let rb = applier
        .apply_bidirectional_fenced(&bidi_ctx, &batch_b, None)
        .await?;
    assert_eq!(rb.ackable_event_ids(), &[102]);
    let merged_row = pg_client
        .query_one(
            &format!("SELECT \"name\", \"score\" FROM {qparents} WHERE \"id\" = 1"),
            &[],
        )
        .await?;
    assert_eq!(merged_row.get::<_, String>(0), "mysql_merged");
    assert_eq!(
        merged_row.get::<_, i64>(1),
        99,
        "PG concurrent column change must be preserved in Merge"
    );

    // Subcase C: Conflicting column under NodePriority(preferred = pg_b) -> PG row kept,
    // `Repairing` written to sync_conflict_audit, event held out of ackable_event_ids & HWM!
    seed_row(2, "pg_winner_val", 55, 2).await?;
    let ev_103 = make_bidi_event(
        &scope,
        pg_node,
        pg_gen,
        103,
        2,
        "mysql_loser_val",
        77,
        1,
        2,
        vec![1, 2],
    )?;
    let pg_wins_policy = ConflictPolicy {
        detect_type: ConflictDetectType::UseVersion,
        resolve_type: ConflictResolveType::NodePriority,
        node_priority: NodePriority {
            preferred_node: pg_node.into(),
        },
        max_clock_skew_ms: None,
    };
    let batch_c = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope.clone(),
            vec![ev_103],
            vec![mapping(
                "parents",
                single_pk(2),
                parent_change(OpType::Update, 2, "mysql_loser_val", 77),
                vec![103],
            )],
        )?,
        policy_version: 3,
        policies: BTreeMap::from([("parents".into(), pg_wins_policy)]),
    };
    let rc = applier
        .apply_bidirectional_fenced(&bidi_ctx, &batch_c, None)
        .await?;
    assert!(rc.ackable_event_ids().is_empty());
    assert_eq!(rc.held_conflict_event_ids(), &[103]);
    assert!(rc.committed_events().is_none());
    assert_eq!(
        rc.high_watermark(),
        102,
        "HWM must NOT advance across held Repairing event"
    );

    let pg_row2: String = pg_client
        .query_one(
            &format!("SELECT \"name\" FROM {qparents} WHERE \"id\" = 2"),
            &[],
        )
        .await?
        .get(0);
    assert_eq!(pg_row2, "pg_winner_val");

    let audit_c_state: String = pg_client
        .query_one(
            &format!(
                "SELECT \"audit_state\" FROM {qaudit} WHERE \"pipeline_id\" = $1 AND \"source_event_id\" = 103"
            ),
            &[&pipeline_id],
        )
        .await?
        .get(0);
    assert_eq!(audit_c_state, "Repairing");

    // Replaying duplicate batch_c must STILL hold 103 out of ACK!
    let rc_replay = applier
        .apply_bidirectional_fenced(&bidi_ctx, &batch_c, None)
        .await?;
    assert_eq!(rc_replay.held_conflict_event_ids(), &[103]);
    assert!(rc_replay.committed_events().is_none());

    // Subcase D: ResolveType::Manual -> `Pending` audit & held out of ACK, TargetApplier rejects commit wrapper.
    seed_row(3, "pg_manual_keep", 11, 2).await?;
    let ev_104 = make_bidi_event(
        &scope,
        pg_node,
        pg_gen,
        104,
        3,
        "mysql_manual_blocked",
        22,
        1,
        2,
        vec![1],
    )?;
    let manual_policy = ConflictPolicy {
        detect_type: ConflictDetectType::UseVersion,
        resolve_type: ConflictResolveType::Manual,
        node_priority: NodePriority {
            preferred_node: mysql_node.into(),
        },
        max_clock_skew_ms: None,
    };
    let batch_d = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope.clone(),
            vec![ev_104],
            vec![mapping(
                "parents",
                single_pk(3),
                parent_change(OpType::Update, 3, "mysql_manual_blocked", 22),
                vec![104],
            )],
        )?,
        policy_version: 4,
        policies: BTreeMap::from([("parents".into(), manual_policy)]),
    };
    let rd = applier
        .apply_bidirectional_fenced(&bidi_ctx, &batch_d, None)
        .await?;
    assert_eq!(rd.held_conflict_event_ids(), &[104]);
    let audit_d_state: String = pg_client
        .query_one(
            &format!(
                "SELECT \"audit_state\" FROM {qaudit} WHERE \"pipeline_id\" = $1 AND \"source_event_id\" = 104"
            ),
            &[&pipeline_id],
        )
        .await?
        .get(0);
    assert_eq!(audit_d_state, "Pending");

    let trait_res = applier.apply_bidirectional_batch(&bidi_ctx, &batch_d).await;
    assert!(matches!(trait_res, Err(SyncError::ConflictPending(_))));

    // Subcase E: Bidirectional DELETE writes tombstone peer_baseline and sets peer_row_payload = NULL.
    seed_row(4, "to_delete", 40, 1).await?;
    let base_row_4 = parent_row_payload(4, "to_delete", 40)?;
    let del_ev = OutboxEvent {
        event_id: 105,
        source_generation: scope.source_generation,
        origin_node_id: Some(scope.source_node_id.clone()),
        table_name: "parents".into(),
        op_type: OpType::Delete,
        old_pk: Some(single_pk(4)),
        new_pk: None,
        old_row_payload: Some(base_row_4.clone()),
        new_row_payload: None,
        causality: Some(EventCausality {
            keys: vec![KeyVersionEvidence {
                key: single_pk(4),
                baseline: BTreeMap::from([
                    (
                        scope.source_node_id.clone(),
                        RowVersion {
                            generation: scope.source_generation,
                            version: 1,
                        },
                    ),
                    (
                        pg_node.to_owned(),
                        RowVersion {
                            generation: pg_gen,
                            version: 1,
                        },
                    ),
                ]),
                peer_image: Some(PeerImageEvidence {
                    mapping_fingerprint: fp,
                    image_digest: base_row_4.digest(RowPayloadLimits::UNBOUNDED)?,
                    row: Some(base_row_4),
                    absent_proof: None,
                }),
                new_version: 2,
            }],
            changed_columns: vec![],
        }),
        created_at: Utc::now(),
    };
    let batch_e = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope.clone(),
            vec![del_ev],
            vec![mapping(
                "parents",
                single_pk(4),
                parent_change(OpType::Delete, 4, "", 0),
                vec![105],
            )],
        )?,
        policy_version: 5,
        policies: BTreeMap::from([("parents".into(), fast_policy.clone())]),
    };
    let re = applier
        .apply_bidirectional_fenced(&bidi_ctx, &batch_e, None)
        .await?;
    assert_eq!(re.ackable_event_ids(), &[105]);
    let rs_e = pg_client
        .query_one(
            &format!(
                "SELECT \"current_digest\", \"peer_baseline\", \"peer_row_payload\"
                 FROM {qrow_state} WHERE \"pipeline_id\" = $1 AND \"key_payload\" = $2"
            ),
            &[&pipeline_id, &single_pk(4).encode()?.as_slice()],
        )
        .await?;
    assert!(rs_e.get::<_, Option<Vec<u8>>>(0).is_none());
    let dec_e = decode_peer_baseline(&rs_e.get::<_, Vec<u8>>(1))?;
    assert_eq!(dec_e.1, 2);
    assert_eq!(dec_e.3, PeerImageEvidence::tombstone_digest());
    assert!(rs_e.get::<_, Option<Vec<u8>>>(2).is_none());

    // Subcase F: Bidirectional PK migration 10 -> 20 cleanly converges with tombstone on old key.
    seed_row(10, "before_move", 30, 1).await?;

    // Install intra-transaction check triggers on sync_pg_row_state + parents to prove:
    // 1) per-row GUCs are strictly cleared to '' before sync_pg_row_state upsert runs, AND
    // 2) bidirectional PK migration (old_pk=10 -> new_pk=20) sets DELETE then INSERT row GUCs,
    //    writes peer tombstone + NULL wire for old_pk (preserving local_version=1), and writes peer image for new_pk!
    let qschema = quote_pg_identifier(&fixture.schema)?;
    pg_client
        .batch_execute(&format!(
            r#"
            CREATE OR REPLACE FUNCTION {qschema}."assert_row_gucs_cleared_after_dml"()
            RETURNS trigger
            LANGUAGE plpgsql
            AS $$
            BEGIN
                IF COALESCE(current_setting('bifrost.apply_relation_oid', true), '') <> ''
                   OR COALESCE(current_setting('bifrost.apply_op', true), '') <> ''
                   OR COALESCE(current_setting('bifrost.apply_old_pk', true), '') <> ''
                   OR COALESCE(current_setting('bifrost.apply_new_pk', true), '') <> '' THEN
                    RAISE EXCEPTION 'row-level SET LOCAL apply GUCs were not cleared to empty string after DML!';
                END IF;
                RETURN NEW;
            END;
            $$;

            CREATE TRIGGER "tr_assert_row_gucs_cleared"
            BEFORE INSERT OR UPDATE ON {qrow_state}
            FOR EACH ROW
            EXECUTE FUNCTION {qschema}."assert_row_gucs_cleared_after_dml"();

            CREATE TABLE {qschema}."bidi_pk_move_guc_trace" (
                "seq" bigserial PRIMARY KEY,
                "tg_op" text NOT NULL,
                "old_pk" text NOT NULL,
                "new_pk" text NOT NULL
            );

            CREATE OR REPLACE FUNCTION {qschema}."record_bidi_pk_move_guc"()
            RETURNS trigger
            LANGUAGE plpgsql
            AS $$
            BEGIN
                INSERT INTO {qschema}."bidi_pk_move_guc_trace" ("tg_op", "old_pk", "new_pk")
                VALUES (
                    TG_OP,
                    COALESCE(current_setting('bifrost.apply_old_pk', true), ''),
                    COALESCE(current_setting('bifrost.apply_new_pk', true), '')
                );
                RETURN NULL;
            END;
            $$;

            CREATE TRIGGER "tr_record_bidi_pk_move_guc"
            AFTER INSERT OR UPDATE OR DELETE ON {qparents}
            FOR EACH ROW
            EXECUTE FUNCTION {qschema}."record_bidi_pk_move_guc"();
            "#
        ))
        .await?;
    let old_row_10 = parent_row_payload(10, "shared_base", 10)?;
    let new_row_20 = parent_row_payload(20, "after_move", 31)?;
    let expected_new_digest = new_row_20.digest(RowPayloadLimits::UNBOUNDED)?;
    let move_ev = OutboxEvent {
        event_id: 106,
        source_generation: scope.source_generation,
        origin_node_id: Some(scope.source_node_id.clone()),
        table_name: "parents".into(),
        op_type: OpType::Update,
        old_pk: Some(single_pk(10)),
        new_pk: Some(single_pk(20)),
        old_row_payload: Some(old_row_10.clone()),
        new_row_payload: Some(new_row_20),
        causality: Some(EventCausality {
            keys: vec![
                KeyVersionEvidence {
                    key: single_pk(10),
                    baseline: BTreeMap::from([
                        (
                            scope.source_node_id.clone(),
                            RowVersion {
                                generation: scope.source_generation,
                                version: 1,
                            },
                        ),
                        (
                            pg_node.to_owned(),
                            RowVersion {
                                generation: pg_gen,
                                version: 1,
                            },
                        ),
                    ]),
                    peer_image: Some(PeerImageEvidence {
                        mapping_fingerprint: fp,
                        image_digest: old_row_10.digest(RowPayloadLimits::UNBOUNDED)?,
                        row: Some(old_row_10),
                        absent_proof: None,
                    }),
                    new_version: 2,
                },
                KeyVersionEvidence {
                    key: single_pk(20),
                    baseline: BTreeMap::from([
                        (
                            scope.source_node_id.clone(),
                            RowVersion {
                                generation: scope.source_generation,
                                version: 1,
                            },
                        ),
                        (
                            pg_node.to_owned(),
                            RowVersion {
                                generation: pg_gen,
                                version: 1,
                            },
                        ),
                    ]),
                    peer_image: Some(PeerImageEvidence {
                        mapping_fingerprint: fp,
                        image_digest: PeerImageEvidence::tombstone_digest(),
                        row: None,
                        absent_proof: None,
                    }),
                    new_version: 2,
                },
            ],
            changed_columns: vec![0, 1, 2],
        }),
        created_at: Utc::now(),
    };
    let batch_f = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope.clone(),
            vec![move_ev],
            vec![
                mapping(
                    "parents",
                    single_pk(10),
                    parent_change(OpType::Delete, 10, "", 0),
                    vec![106],
                ),
                mapping(
                    "parents",
                    single_pk(20),
                    parent_change(OpType::Insert, 20, "after_move", 31),
                    vec![106],
                ),
            ],
        )?,
        policy_version: 6,
        policies: BTreeMap::from([("parents".into(), fast_policy)]),
    };
    let rf = applier
        .apply_bidirectional_fenced(&bidi_ctx, &batch_f, None)
        .await?;
    assert_eq!(rf.ackable_event_ids(), &[106]);
    assert!(rf.held_conflict_event_ids().is_empty());

    let old_cnt: i64 = pg_client
        .query_one(
            &format!("SELECT COUNT(*) FROM {qparents} WHERE \"id\" = 10"),
            &[],
        )
        .await?
        .get(0);
    let new_name: String = pg_client
        .query_one(
            &format!("SELECT \"name\" FROM {qparents} WHERE \"id\" = 20"),
            &[],
        )
        .await?
        .get(0);
    assert_eq!(old_cnt, 0);
    assert_eq!(new_name, "after_move");

    let rs_old = pg_client
        .query_one(
            &format!(
                "SELECT \"local_version\", \"current_digest\", \"peer_baseline\", \"peer_row_payload\"
                 FROM {qrow_state} WHERE \"pipeline_id\" = $1 AND \"key_payload\" = $2"
            ),
            &[&pipeline_id, &single_pk(10).encode()?.as_slice()],
        )
        .await?;
    assert_eq!(
        rs_old.get::<_, Option<i64>>(0),
        Some(1),
        "PK move old key must preserve local_version"
    );
    assert!(rs_old.get::<_, Option<Vec<u8>>>(1).is_none());
    let dec_old = decode_peer_baseline(&rs_old.get::<_, Vec<u8>>(2))?;
    assert_eq!(dec_old.3, PeerImageEvidence::tombstone_digest());
    assert!(rs_old.get::<_, Option<Vec<u8>>>(3).is_none());

    let rs_new = pg_client
        .query_one(
            &format!(
                "SELECT \"current_digest\", \"peer_baseline\", \"peer_row_payload\"
                 FROM {qrow_state} WHERE \"pipeline_id\" = $1 AND \"key_payload\" = $2"
            ),
            &[&pipeline_id, &single_pk(20).encode()?.as_slice()],
        )
        .await?;
    assert!(rs_new.get::<_, Option<Vec<u8>>>(0).is_none());
    let dec_new = decode_peer_baseline(&rs_new.get::<_, Vec<u8>>(1))?;
    assert_eq!((dec_new.1, dec_new.3), (2, expected_new_digest));
    assert!(rs_new.get::<_, Option<Vec<u8>>>(2).is_some());

    let move_traces = pg_client
        .query(
            &format!(
                "SELECT \"tg_op\", \"old_pk\", \"new_pk\" FROM {qschema}.\"bidi_pk_move_guc_trace\" ORDER BY \"seq\" ASC"
            ),
            &[],
        )
        .await?;
    let move_obs: Vec<(String, String, String)> = move_traces
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2)))
        .collect();
    assert_eq!(
        move_obs,
        vec![
            (
                "DELETE".into(),
                encode_pk_hex(&single_pk(10).encode()?),
                "".into()
            ),
            (
                "INSERT".into(),
                "".into(),
                encode_pk_hex(&single_pk(20).encode()?)
            ),
        ]
    );

    fixture.cleanup().await?;
    Ok(())
}
