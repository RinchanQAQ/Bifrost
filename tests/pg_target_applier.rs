//! Milestone 3 §3.3 PostgreSQL 18.7 Target Applier real-DB acceptance tests
//! (`PLAN.md` §3.3, `SPEC.md` §§3.8, 8.1, 8.5, and B-track `trigger.rs` loop-guard contract).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, ensure};
use bifrost::config::{
    DbDriver, InstallCredentialsConfig, NodeConfig, PoolConfig, SecretString, TimeoutConfig,
    TlsConfig, TlsMode,
};
use bifrost::connectors::mysql55::MySql55Connector;
use bifrost::connectors::mysql55::acker::{AckerConfig, MySql55Acker};
use bifrost::connectors::mysql55::apply_guard::{
    GuardedApplyTxn, GuardedTargetMapping, GuardedWrite,
};
use bifrost::connectors::mysql55::dialect::MySql55Dialect;
use bifrost::connectors::mysql55::target_schema::create_target_system_tables_sql;
use bifrost::connectors::postgres::PgEndpointIdentity;
use bifrost::connectors::postgres::acker::PgAcker;
use bifrost::connectors::postgres::lease::PgLease;
use bifrost::connectors::postgres::outbox::PgSourceScope;
use bifrost::connectors::postgres::schema::{
    APPLIED_EVENTS_TABLE, CONFLICT_AUDIT_TABLE, DEAD_LETTER_TABLE, OUTBOX_META_TABLE, OUTBOX_TABLE,
    PIPELINE_STATE_TABLE, quote_pg_identifier, quote_qualified_pg_table,
};
use bifrost::connectors::postgres::{
    CONFLICT_CANDIDATES_TABLE, CleanupTargetEndpoint, MySqlEndpointIdentity, PEER_BASELINE_BYTES,
    PgApplierTableSpec, PgPoolManager, PgTargetApplier, PostgresConnector, ROW_STATE_TABLE,
    decode_peer_baseline, encode_peer_baseline, encode_pk_hex, pg_pipeline_advisory_lock_key,
};
use bifrost::core::conflict::{
    AuditKey, ClockEvidence, ConflictAuditKey, ConflictAuditRecord, ConflictAuditState,
    ConflictDetectType, ConflictPolicy, ConflictResolution, ConflictResolveType, ConflictType,
    EventCausality, KeyVersionEvidence, NodePriority, PeerImageEvidence, RowVersion,
};
use bifrost::core::errors::SyncError;
use bifrost::core::metadata::MappingFingerprint;
use bifrost::core::models::{
    AffectedKey, ApplyBatch, ApplyContext, BidirectionalApplyBatch, BidirectionalApplyContext,
    ChangeRow, EventChangeMapping, EventIdentity, EventScope, LeaseEpoch, OpType, OutboxEvent,
    PkComponent, PkPayload, SyncValue,
};
use bifrost::core::row_payload::{
    RowColumn, RowColumnValue, RowPayload, RowPayloadLimits, RowTypeTag,
};
use bifrost::core::traits::DdlDialect;
use bifrost::core::traits::{DbConnector, TargetApplier};
use bifrost::poc::PocDbConfig;
use chrono::{Duration as ChronoDuration, Utc};
use indexmap::IndexMap;
use mysql_async::prelude::Queryable;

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

/// Caps concurrently live fixtures in this binary: every fixture opens several pools against the
/// shared PG/MySQL containers, and an 11-way simultaneous connect burst fails client-side.
static FIXTURE_SLOTS: std::sync::LazyLock<std::sync::Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| std::sync::Arc::new(tokio::sync::Semaphore::new(6)));

struct IsolatedPgApplierFixture {
    schema: String,
    admin: PostgresConnector,
    pool: PgPoolManager,
    _slot: tokio::sync::OwnedSemaphorePermit,
}

impl IsolatedPgApplierFixture {
    async fn new(prefix: &str) -> Result<Self> {
        let slot = FIXTURE_SLOTS.clone().acquire_owned().await?;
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
            _slot: slot,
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
            CREATE TABLE {qschema}."swap_imm" (
                "id" bigint PRIMARY KEY,
                "slot" bigint NOT NULL,
                CONSTRAINT "uq_swap_imm_slot" UNIQUE ("slot") DEFERRABLE INITIALLY IMMEDIATE
            );
            CREATE TABLE {qschema}."skip_target" (
                "id" bigint PRIMARY KEY,
                "val" text COLLATE "C.utf8" NOT NULL
            );
            CREATE OR REPLACE FUNCTION {qschema}."skip_before_row_noop"()
            RETURNS trigger
            LANGUAGE plpgsql
            AS $$
            BEGIN
                RETURN NULL;
            END;
            $$;
            CREATE TRIGGER "tr_skip_before_row"
            BEFORE INSERT ON {qschema}."skip_target"
            FOR EACH ROW
            EXECUTE FUNCTION {qschema}."skip_before_row_noop"();
            CREATE TABLE {qschema}."opt_items" (
                "id" bigint PRIMARY KEY,
                "label" text COLLATE "C.utf8" NOT NULL,
                "note" text COLLATE "C.utf8" NULL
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

    async fn seed_outbox_meta(&self, target_gen: u64) -> Result<()> {
        let meta_q = quote_qualified_pg_table(&self.schema, OUTBOX_META_TABLE)?;
        let client = self.pool.get_client_with_reconnect().await?;
        let gen_s = target_gen.to_string();
        client
            .execute(
                &format!(
                    "INSERT INTO {meta_q} (\"id\", \"source_generation\", \"high_water_mark\")
                     VALUES (1, $1::text::numeric(20,0), 0)
                     ON CONFLICT (\"id\") DO UPDATE SET
                        \"source_generation\" = EXCLUDED.\"source_generation\""
                ),
                &[&gen_s],
            )
            .await?;
        Ok(())
    }

    /// Registers every managed business table in B-track's generation-bound capture layout ledger
    /// (`sync_pg_capture_layout`, DDL copied from the B-track trigger installer) under its own
    /// relation name as `mapping_name`, as the B-track capture trigger installer does.
    async fn register_capture_layouts(&self, capture_generation: u64) -> Result<()> {
        let layout_q = quote_qualified_pg_table(&self.schema, "sync_pg_capture_layout")?;
        let client = self.pool.get_client_with_reconnect().await?;
        client
            .batch_execute(&format!(
                "CREATE TABLE IF NOT EXISTS {layout_q} (
                    source_generation numeric(20,0) NOT NULL,
                    mapping_name text NOT NULL, table_schema text NOT NULL, table_name text NOT NULL,
                    layout_digest bytea NOT NULL CHECK (octet_length(layout_digest) = 32),
                    PRIMARY KEY (source_generation, mapping_name),
                    UNIQUE (source_generation, table_schema, table_name)
                 )"
            ))
            .await?;
        for table in [
            "parents",
            "children",
            "comp_items",
            "swap_imm",
            "skip_target",
            "opt_items",
        ] {
            client
                .execute(
                    &format!(
                        "INSERT INTO {layout_q} (source_generation, mapping_name, table_schema, table_name, layout_digest)
                         VALUES ($1::text::numeric, $2, $3, $2, $4)
                         ON CONFLICT DO NOTHING"
                    ),
                    &[
                        &capture_generation.to_string(),
                        &table,
                        &self.schema,
                        &vec![0_u8; 32],
                    ],
                )
                .await?;
        }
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
                        \"fence_seq\" = {pstate}.\"fence_seq\" + 1,
                        \"event_id_high_watermark\" = CASE
                            WHEN {pstate}.\"source_generation\" <> EXCLUDED.\"source_generation\" THEN 0
                            ELSE {pstate}.\"event_id_high_watermark\"
                        END"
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
        let swap_meta = inspector
            .inspect_table_detail(&self.schema, "swap_imm")
            .await?;
        let skip_meta = inspector
            .inspect_table_detail(&self.schema, "skip_target")
            .await?;
        let opt_meta = inspector
            .inspect_table_detail(&self.schema, "opt_items")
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

        let mut swap_tags = HashMap::new();
        swap_tags.insert("id".into(), RowTypeTag::I64);
        swap_tags.insert("slot".into(), RowTypeTag::I64);

        let mut skip_tags = HashMap::new();
        skip_tags.insert("id".into(), RowTypeTag::I64);
        skip_tags.insert("val".into(), RowTypeTag::Text);

        let mut opt_tags = HashMap::new();
        opt_tags.insert("id".into(), RowTypeTag::I64);
        opt_tags.insert("label".into(), RowTypeTag::Text);
        opt_tags.insert("note".into(), RowTypeTag::Text);

        let specs = vec![
            PgApplierTableSpec::from_pg_metadata(
                "opt_items",
                &opt_meta,
                &opt_tags,
                MappingFingerprint([0x66; 32]),
                vec![],
            )?,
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
            PgApplierTableSpec::from_pg_metadata(
                "skip_target",
                &skip_meta,
                &skip_tags,
                MappingFingerprint([0x44; 32]),
                vec![],
            )?,
            PgApplierTableSpec::from_pg_metadata(
                "swap_imm",
                &swap_meta,
                &swap_tags,
                MappingFingerprint([0x55; 32]),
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
    let order = applier.topo_order();
    assert!(order.contains(&"comp_items".to_owned()));
    assert!(order.contains(&"swap_imm".to_owned()));
    assert!(order.contains(&"skip_target".to_owned()));
    let p_idx = order.iter().position(|t| t == "parents").unwrap();
    let c_idx = order.iter().position(|t| t == "children").unwrap();
    assert!(
        p_idx < c_idx,
        "parents must precede children in topological order"
    );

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

    // GAP-07: DEFERRABLE INITIALLY IMMEDIATE secondary unique constraint swap in one batch!
    let qswap = quote_qualified_pg_table(&fixture.schema, "swap_imm")?;
    pg_client
        .batch_execute(&format!(
            "INSERT INTO {qswap} (\"id\", \"slot\") VALUES (1, 10), (2, 20)"
        ))
        .await?;
    let swap_ev = make_one_way_event(
        &scope,
        8,
        "swap_imm",
        OpType::Update,
        Some(single_pk(1)),
        Some(single_pk(1)),
    );
    let swap_ev2 = make_one_way_event(
        &scope,
        9,
        "swap_imm",
        OpType::Update,
        Some(single_pk(2)),
        Some(single_pk(2)),
    );
    let swap_batch = ApplyBatch::new(
        scope.clone(),
        vec![swap_ev, swap_ev2],
        vec![
            mapping(
                "swap_imm",
                single_pk(1),
                ChangeRow {
                    table_name: "swap_imm".into(),
                    op_type: OpType::Update,
                    pk_values: vec![SyncValue::I64(1)],
                    values: IndexMap::from([
                        ("id".into(), SyncValue::I64(1)),
                        ("slot".into(), SyncValue::I64(20)),
                    ]),
                },
                vec![8],
            ),
            mapping(
                "swap_imm",
                single_pk(2),
                ChangeRow {
                    table_name: "swap_imm".into(),
                    op_type: OpType::Update,
                    pk_values: vec![SyncValue::I64(2)],
                    values: IndexMap::from([
                        ("id".into(), SyncValue::I64(2)),
                        ("slot".into(), SyncValue::I64(10)),
                    ]),
                },
                vec![9],
            ),
        ],
    )?;
    let r_swap = applier.apply_one_way_fenced(&good_ctx, &swap_batch).await?;
    assert_eq!(r_swap.high_watermark(), 9);
    let slots: Vec<(i64, i64)> = pg_client
        .query(
            &format!("SELECT \"id\", \"slot\" FROM {qswap} ORDER BY \"id\""),
            &[],
        )
        .await?
        .into_iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect();
    assert_eq!(slots, vec![(1, 20), (2, 10)]);

    // BLOCKER 6: BEFORE INSERT trigger returning NULL (0 rows affected) MUST abort tx and roll back dedup/HWM!
    let skip_ev = make_one_way_event(
        &scope,
        10,
        "skip_target",
        OpType::Insert,
        None,
        Some(single_pk(1)),
    );
    let skip_batch = ApplyBatch::new(
        scope.clone(),
        vec![skip_ev],
        vec![mapping(
            "skip_target",
            single_pk(1),
            ChangeRow {
                table_name: "skip_target".into(),
                op_type: OpType::Insert,
                pk_values: vec![SyncValue::I64(1)],
                values: IndexMap::from([
                    ("id".into(), SyncValue::I64(1)),
                    ("val".into(), SyncValue::String("must-abort".into())),
                ]),
            },
            vec![10],
        )],
    )?;
    assert!(matches!(
        applier.apply_one_way_fenced(&good_ctx, &skip_batch).await,
        Err(SyncError::TransactionError { .. })
    ));
    let qapplied = quote_qualified_pg_table(&fixture.schema, APPLIED_EVENTS_TABLE)?;
    let skip_dedup: i64 = pg_client
        .query_one(
            &format!("SELECT COUNT(*) FROM {qapplied} WHERE \"event_id\" = 10"),
            &[],
        )
        .await?
        .get(0);
    assert_eq!(
        skip_dedup, 0,
        "zero-row BEFORE trigger DML must roll back sync_applied_events"
    );

    let wm = applier
        .event_watermark(pipeline_id)
        .await?
        .context("expected target watermark")?;
    assert_eq!(wm.event_id_high_watermark, 9);

    // Advance lease epoch via TargetApplier trait and verify stale epoch fails immediately.
    let new_epoch = applier.advance_lease_epoch(&scope, holder_id).await?;
    assert_eq!(new_epoch, LeaseEpoch(4));
    assert!(matches!(
        applier.apply_one_way_fenced(&good_ctx, &batch2).await,
        Err(SyncError::LeaseLost(_))
    ));

    // MAJOR 1: Direct TargetApplier::purge_applied with naked AckedEvents MUST be rejected!
    let purge_ctx = ApplyContext {
        scope: scope.clone(),
        lease_epoch: LeaseEpoch(4),
    };

    // Purge via endpoint-bound PgSourceAckProof (`purge_applied_with_proof`).
    fixture.seed_outbox_meta(scope.source_generation).await?;
    let qoutbox = quote_qualified_pg_table(&fixture.schema, OUTBOX_TABLE)?;
    pg_client
        .batch_execute(&format!(
            "INSERT INTO {qoutbox} (\"table_name\", \"op_type\", \"origin_node_id\", \"peer_node_id\", \"capture_generation\", \"status\", \"created_at\", \"acked_at\")
             VALUES
                ('parents', 'I', '{source_node}', '{target_node}', 7, 1, NOW() - INTERVAL '10 days', NOW() - INTERVAL '10 days'),
                ('parents', 'I', '{source_node}', '{target_node}', 7, 1, NOW() - INTERVAL '10 days', NOW() - INTERVAL '10 days'),
                ('comp_items', 'I', '{source_node}', '{target_node}', 7, 1, NOW() - INTERVAL '10 days', NOW() - INTERVAL '10 days'),
                ('comp_items', 'U', '{source_node}', '{target_node}', 7, 1, NOW() - INTERVAL '10 days', NOW() - INTERVAL '10 days'),
                ('parents', 'D', '{source_node}', '{target_node}', 7, 1, NOW() - INTERVAL '10 days', NOW() - INTERVAL '10 days'),
                ('parents', 'I', '{source_node}', '{target_node}', 7, 0, NOW(), NULL);"
        ))
        .await?;
    let mut lease_conn = fixture.admin.connect_dedicated().await?;
    let lock_key = pg_pipeline_advisory_lock_key(pipeline_id, source_node);
    let locked: bool = lease_conn
        .query_one("SELECT pg_try_advisory_lock($1)", &[&lock_key])
        .await?
        .get(0);
    assert!(locked);

    let tgt_ep = CleanupTargetEndpoint::Postgres(
        fixture.admin.inspect_endpoint_identity(target_node).await?,
    );
    let candidates = fixture
        .admin
        .cleanup()
        .select_pg_outbox_purge_candidates(&mut lease_conn, &purge_ctx, &tgt_ep, holder_id, 7, 100)
        .await?;
    assert_eq!(candidates.event_ids(), &[1, 2, 3, 4, 5]);
    assert!(matches!(
        applier
            .purge_applied(&purge_ctx, candidates.proof().acked())
            .await,
        Err(SyncError::UnsupportedOperation(_))
    ));
    let cleanup_receipt = applier
        .purge_applied_with_proof(&purge_ctx, candidates.proof())
        .await?;
    assert_eq!(cleanup_receipt.deleted_applied_rows(), 5);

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

/// Seeds MySQL `sync_capture_versions` for `parents(key)` as the MySQL capture triggers maintain it.
async fn seed_mysql_capture_version(
    conn: &mut mysql_async::Conn,
    db: &str,
    key: &PkPayload,
    mysql_gen: u64,
    local_version: u64,
    peer_baseline: [u8; PEER_BASELINE_BYTES],
) -> Result<()> {
    use sha2::{Digest, Sha256};
    let key_payload = key.encode()?;
    let key_digest: [u8; 32] = Sha256::digest(&key_payload).into();
    conn.exec_drop(
        format!(
            "INSERT INTO `{db}`.`sync_capture_versions`
             (`table_name`, `key_digest`, `key_payload`, `source_generation`, `local_version`, `current_image`, `peer_baseline`)
             VALUES ('parents', ?, ?, ?, ?, 0, ?)
             ON DUPLICATE KEY UPDATE `source_generation` = VALUES(`source_generation`),
                `local_version` = VALUES(`local_version`), `peer_baseline` = VALUES(`peer_baseline`)"
        ),
        (
            key_digest.to_vec(),
            key_payload,
            mysql_gen,
            local_version,
            peer_baseline.to_vec(),
        ),
    )
    .await?;
    Ok(())
}

/// Builds a MySQL-origin PK-move event `old_id -> new_id` where both keys carry a shared
/// `(source v1, PG v1)` baseline with a `shared_base` peer image.
#[allow(clippy::too_many_arguments)]
fn make_pk_move_event(
    scope: &EventScope,
    target_node_id: &str,
    target_gen: u64,
    event_id: u64,
    old_id: i64,
    new_id: i64,
    new_name: &str,
    new_score: i64,
) -> Result<OutboxEvent> {
    let old_base = parent_row_payload(old_id, "shared_base", 10)?;
    let new_base = parent_row_payload(new_id, "shared_base", 10)?;
    let new_row = parent_row_payload(new_id, new_name, new_score)?;
    let key_evidence = |id: i64, base: &RowPayload| -> Result<KeyVersionEvidence> {
        Ok(KeyVersionEvidence {
            key: single_pk(id),
            baseline: BTreeMap::from([
                (
                    scope.source_node_id.clone(),
                    RowVersion {
                        generation: scope.source_generation,
                        version: 1,
                    },
                ),
                (
                    target_node_id.to_owned(),
                    RowVersion {
                        generation: target_gen,
                        version: 1,
                    },
                ),
            ]),
            peer_image: Some(PeerImageEvidence {
                mapping_fingerprint: MappingFingerprint([0x11; 32]),
                image_digest: base.digest(RowPayloadLimits::UNBOUNDED)?,
                row: Some(base.clone()),
                absent_proof: None,
            }),
            new_version: 2,
        })
    };
    Ok(OutboxEvent {
        event_id,
        source_generation: scope.source_generation,
        origin_node_id: Some(scope.source_node_id.clone()),
        table_name: "parents".into(),
        op_type: OpType::Update,
        old_pk: Some(single_pk(old_id)),
        new_pk: Some(single_pk(new_id)),
        old_row_payload: Some(old_base.clone()),
        new_row_payload: Some(new_row),
        causality: Some(EventCausality {
            keys: vec![
                key_evidence(old_id, &old_base)?,
                key_evidence(new_id, &new_base)?,
            ],
            changed_columns: vec![0, 1, 2],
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
    fixture.seed_outbox_meta(pg_gen).await?;
    fixture.register_capture_layouts(pg_gen).await?;
    let applier = fixture
        .build_applier(pipeline_id, pg_node, holder_id)
        .await?;
    applier.ensure_applier_tables().await?;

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
    let bidi_ctx = BidirectionalApplyContext::new(base_ctx.clone(), pg_node.into())?
        .with_target_authority(pg_gen, proof_key.clone())?;

    // MAJOR 4: PgTargetApplier WITHOUT AuditKey must reject bidirectional apply (no fallback!).
    let keyless_specs = vec![PgApplierTableSpec::from_pg_metadata(
        "parents",
        &fixture
            .admin
            .metadata()
            .inspect_table_detail(&fixture.schema, "parents")
            .await?,
        &HashMap::from([
            ("id".into(), RowTypeTag::I64),
            ("name".into(), RowTypeTag::Text),
            ("score".into(), RowTypeTag::I64),
        ]),
        MappingFingerprint([0x11; 32]),
        vec![],
    )?];
    let keyless_applier =
        PgTargetApplier::new(fixture.pool.clone(), pg_node, holder_id, keyless_specs)?;
    let dummy_probe = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope.clone(),
            vec![make_bidi_event(
                &scope,
                pg_node,
                pg_gen,
                999,
                999,
                "x",
                1,
                1,
                2,
                vec![1],
            )?],
            vec![mapping(
                "parents",
                single_pk(999),
                parent_change(OpType::Update, 999, "x", 1),
                vec![999],
            )],
        )?,
        policy_version: 1,
        policies: BTreeMap::from([(
            "parents".into(),
            ConflictPolicy {
                detect_type: ConflictDetectType::UseVersion,
                resolve_type: ConflictResolveType::NodePriority,
                node_priority: NodePriority {
                    preferred_node: mysql_node.into(),
                },
                max_clock_skew_ms: None,
            },
        )]),
    };
    assert!(matches!(
        keyless_applier
            .apply_bidirectional_fenced(&bidi_ctx, &dummy_probe, None)
            .await,
        Err(SyncError::ConfigurationError(_))
    ));

    // BLOCKER 3: external write_conflict_audit CANNOT directly assert Converged!
    let forged_audit = ConflictAuditRecord {
        resolution_id: [0xEE; 32],
        pipeline_id: pipeline_id.into(),
        table_name: "parents".into(),
        keys: vec![ConflictAuditKey {
            redacted_key_id: proof_key.redact("parents", &single_pk(1).encode()?),
            candidates: BTreeMap::new(),
        }],
        policy_version: 1,
        policy: ConflictPolicy {
            detect_type: ConflictDetectType::UseVersion,
            resolve_type: ConflictResolveType::NodePriority,
            node_priority: NodePriority {
                preferred_node: mysql_node.into(),
            },
            max_clock_skew_ms: None,
        },
        conflict_type: ConflictType::ConcurrentUpdate,
        resolution: ConflictResolution::Merge,
        state: ConflictAuditState::Converged,
        operator: None,
        recorded_at: Utc::now(),
        updated_at: Utc::now(),
    };
    assert!(matches!(
        applier.write_conflict_audit(&bidi_ctx, &forged_audit).await,
        Err(SyncError::UnsupportedOperation(_))
    ));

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
    let committed_a = ra
        .committed_events()
        .context("expected guarded committed events")?;
    assert!(
        committed_a.is_guarded(),
        "PG bidirectional receipt CommittedEvents MUST carry GuardedTxnIdentity (MAJOR 7)"
    );
    assert!(ra.guarded_commit_receipt().is_some());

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
    // BLOCKER 3: Disjoint Merge updated PG to include score=99, but MySQL does not yet have score=99,
    // so PG records Repairing + persistent candidate and holds 102 until peer commits!
    assert!(rb.ackable_event_ids().is_empty());
    assert_eq!(rb.held_conflict_event_ids(), &[102]);
    assert!(rb.committed_events().is_none());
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

    // MAJOR 5: Per-column conflict resolution on `children`:
    // MySQL changed `note` (col 2), PG changed BOTH `note` (conflict) AND `tag` (independent).
    // Under UseChangedData + NodePriority(mysql_a): `note` takes MySQL's winner while `tag` keeps PG's independent edit!
    let child_fp = MappingFingerprint([0x22; 32]);
    let child_base_row = RowPayload::new(
        child_fp,
        vec![
            RowColumn {
                type_tag: RowTypeTag::I64,
                value: RowColumnValue::Inline(b"1".to_vec()),
            },
            RowColumn {
                type_tag: RowTypeTag::I64,
                value: RowColumnValue::Inline(b"1".to_vec()),
            },
            RowColumn {
                type_tag: RowTypeTag::Text,
                value: RowColumnValue::Inline(b"c_base".to_vec()),
            },
            RowColumn {
                type_tag: RowTypeTag::Text,
                value: RowColumnValue::Inline(b"tag_base".to_vec()),
            },
        ],
    );
    let child_base_wire = child_base_row.encode(RowPayloadLimits::UNBOUNDED)?;
    let child_base_decoded =
        RowPayload::decode(&child_base_wire, &child_fp, RowPayloadLimits::UNBOUNDED)?;
    let child_new_row = RowPayload::new(
        child_fp,
        vec![
            RowColumn {
                type_tag: RowTypeTag::I64,
                value: RowColumnValue::Inline(b"1".to_vec()),
            },
            RowColumn {
                type_tag: RowTypeTag::I64,
                value: RowColumnValue::Inline(b"1".to_vec()),
            },
            RowColumn {
                type_tag: RowTypeTag::Text,
                value: RowColumnValue::Inline(b"mysql_win_note".to_vec()),
            },
            RowColumn {
                type_tag: RowTypeTag::Text,
                value: RowColumnValue::Inline(b"tag_base".to_vec()),
            },
        ],
    );
    let child_new_wire = child_new_row.encode(RowPayloadLimits::UNBOUNDED)?;
    let child_new_decoded =
        RowPayload::decode(&child_new_wire, &child_fp, RowPayloadLimits::UNBOUNDED)?;
    let qchildren = quote_qualified_pg_table(&fixture.schema, "children")?;
    pg_client
        .execute(
            &format!("INSERT INTO {qchildren} (\"id\", \"parent_id\", \"note\", \"tag\") VALUES (1, 1, 'pg_lose_note', 'pg_keep_indep_tag')"),
            &[],
        )
        .await?;
    pg_client
        .execute(
            &format!(
                "INSERT INTO {qrow_state} (\"pipeline_id\", \"table_name\", \"key_payload\", \"source_generation\", \"local_version\", \"current_digest\", \"peer_baseline\", \"peer_row_payload\")
                 VALUES ($1, 'children', $2, $3::text::numeric(20,0), 2, NULL, $4, $5)"
            ),
            &[
                &pipeline_id,
                &single_pk(1).encode()?.as_slice(),
                &pg_gen.to_string(),
                &encode_peer_baseline(mysql_gen, 1, child_fp, child_base_decoded.digest(RowPayloadLimits::UNBOUNDED)?).as_slice(),
                &child_base_wire.as_slice(),
            ],
        )
        .await?;
    let ev_child_col = OutboxEvent {
        event_id: 1020,
        source_generation: mysql_gen,
        origin_node_id: Some(mysql_node.into()),
        table_name: "children".into(),
        op_type: OpType::Update,
        old_pk: Some(single_pk(1)),
        new_pk: Some(single_pk(1)),
        old_row_payload: Some(child_base_decoded.clone()),
        new_row_payload: Some(child_new_decoded),
        causality: Some(EventCausality {
            keys: vec![KeyVersionEvidence {
                key: single_pk(1),
                baseline: BTreeMap::from([
                    (
                        mysql_node.into(),
                        RowVersion {
                            generation: mysql_gen,
                            version: 1,
                        },
                    ),
                    (
                        pg_node.into(),
                        RowVersion {
                            generation: pg_gen,
                            version: 1,
                        },
                    ),
                ]),
                peer_image: Some(PeerImageEvidence {
                    mapping_fingerprint: child_fp,
                    image_digest: child_base_decoded.digest(RowPayloadLimits::UNBOUNDED)?,
                    row: Some(child_base_decoded),
                    absent_proof: None,
                }),
                new_version: 2,
            }],
            changed_columns: vec![2], // MySQL modified ONLY `note`
        }),
        created_at: Utc::now(),
    };
    let batch_col = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope.clone(),
            vec![ev_child_col],
            vec![mapping(
                "children",
                single_pk(1),
                child_change(OpType::Update, 1, 1, "mysql_win_note", "tag_base"),
                vec![1020],
            )],
        )?,
        policy_version: 2,
        policies: BTreeMap::from([("children".into(), fast_policy.clone())]),
    };
    let r_col = applier
        .apply_bidirectional_fenced(&bidi_ctx, &batch_col, None)
        .await?;
    assert_eq!(r_col.held_conflict_event_ids(), &[1020]);
    let child_after = pg_client
        .query_one(
            &format!("SELECT \"note\", \"tag\" FROM {qchildren} WHERE \"id\" = 1"),
            &[],
        )
        .await?;
    assert_eq!(child_after.get::<_, String>(0), "mysql_win_note");
    assert_eq!(
        child_after.get::<_, String>(1),
        "pg_keep_indep_tag",
        "UseChangedData per-column conflict MUST preserve PG independent column!"
    );

    // Subcase C: Conflicting column under NodePriority(preferred = pg_b) -> PG kept,
    // `Repairing` persisted in audit + candidate ledger, event held out of ACK & HWM;
    // AND conflicting column under NodePriority(preferred = mysql_a) ALSO writes `Repairing`
    // and holds ACK (NEVER immediately Converged without peer proof! BLOCKER 3).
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
            vec![ev_103.clone()],
            vec![mapping(
                "parents",
                single_pk(2),
                parent_change(OpType::Update, 2, "mysql_loser_val", 77),
                vec![103],
            )],
        )?,
        policy_version: 3,
        policies: BTreeMap::from([("parents".into(), pg_wins_policy.clone())]),
    };
    let rc = applier
        .apply_bidirectional_fenced(&bidi_ctx, &batch_c, None)
        .await?;
    assert!(rc.ackable_event_ids().is_empty());
    assert_eq!(rc.held_conflict_event_ids(), &[103]);
    assert!(rc.committed_events().is_none());
    assert_eq!(
        rc.high_watermark(),
        101,
        "HWM must NOT advance across earlier held Repairing event 102"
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

    // Verify NodeWins(mysql_a) on parents(5) ALSO writes `Repairing` and holds ACK (BLOCKER 3)!
    seed_row(5, "pg_overwritten", 10, 2).await?;
    let ev_109 = make_bidi_event(
        &scope,
        pg_node,
        pg_gen,
        109,
        5,
        "mysql_wins_name",
        88,
        1,
        2,
        vec![1, 2],
    )?;
    let mysql_wins_policy = ConflictPolicy {
        detect_type: ConflictDetectType::UseVersion,
        resolve_type: ConflictResolveType::NodePriority,
        node_priority: NodePriority {
            preferred_node: mysql_node.into(),
        },
        max_clock_skew_ms: None,
    };
    let batch_mysql_wins = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope.clone(),
            vec![ev_109],
            vec![mapping(
                "parents",
                single_pk(5),
                parent_change(OpType::Update, 5, "mysql_wins_name", 88),
                vec![109],
            )],
        )?,
        policy_version: 3,
        policies: BTreeMap::from([("parents".into(), mysql_wins_policy)]),
    };
    let r_mw = applier
        .apply_bidirectional_fenced(&bidi_ctx, &batch_mysql_wins, None)
        .await?;
    assert_eq!(r_mw.held_conflict_event_ids(), &[109]);
    let mw_state: String = pg_client
        .query_one(
            &format!("SELECT \"audit_state\" FROM {qaudit} WHERE \"pipeline_id\" = $1 AND \"source_event_id\" = 109"),
            &[&pipeline_id],
        )
        .await?
        .get(0);
    assert_eq!(
        mw_state, "Repairing",
        "MySQL-wins conflict MUST NOT self-mark Converged before peer commits"
    );

    // BLOCKER 2: Mixed replay [103 (duplicate unresolved Repairing), 107 (fresh clean row)]
    // MUST STILL hold 103 out of ACK, return committed_events = None, and keep HWM < 102!
    let ev_107 = make_bidi_event(
        &scope,
        pg_node,
        pg_gen,
        107,
        70,
        "clean_107",
        70,
        1,
        1,
        vec![1, 2],
    )?;
    let mixed_batch = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope.clone(),
            vec![ev_103.clone(), ev_107],
            vec![
                mapping(
                    "parents",
                    single_pk(2),
                    parent_change(OpType::Update, 2, "mysql_loser_val", 77),
                    vec![103],
                ),
                mapping(
                    "parents",
                    single_pk(70),
                    parent_change(OpType::Update, 70, "clean_107", 70),
                    vec![107],
                ),
            ],
        )?,
        policy_version: 3,
        // Same policy_version as event 103's first delivery -> same policy.
        policies: BTreeMap::from([("parents".into(), pg_wins_policy.clone())]),
    };
    let r_mix = applier
        .apply_bidirectional_fenced(&bidi_ctx, &mixed_batch, None)
        .await?;
    assert_eq!(r_mix.held_conflict_event_ids(), &[103]);
    assert_eq!(r_mix.ackable_event_ids(), &[107]);
    assert!(r_mix.committed_events().is_none());
    assert_eq!(
        r_mix.high_watermark(),
        101,
        "mixed replay MUST NOT push HWM over held conflict 102/103"
    );

    // BLOCKER 2: Un-replayed clean batch [108] CANNOT push HWM past persisted held conflict 102!
    let ev_108 = make_bidi_event(
        &scope,
        pg_node,
        pg_gen,
        108,
        71,
        "clean_108",
        71,
        1,
        1,
        vec![1, 2],
    )?;
    let clean_108 = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope.clone(),
            vec![ev_108],
            vec![mapping(
                "parents",
                single_pk(71),
                parent_change(OpType::Update, 71, "clean_108", 71),
                vec![108],
            )],
        )?,
        policy_version: 3,
        // Same policy_version as event 103's first delivery -> same policy.
        policies: BTreeMap::from([("parents".into(), pg_wins_policy.clone())]),
    };
    let r_108 = applier
        .apply_bidirectional_fenced(&bidi_ctx, &clean_108, None)
        .await?;
    assert_eq!(r_108.high_watermark(), 101);

    // BLOCKER 2: Cross-generation isolation: switching source_generation=6 must NOT be blocked by gen=5's held conflicts!
    {
        let gen6_scope = EventScope {
            pipeline_id: pipeline_id.into(),
            source_node_id: mysql_node.into(),
            source_generation: 6,
        };
        fixture
            .seed_pipeline_fence(pipeline_id, mysql_node, pg_node, 6, 1, holder_id)
            .await?;
        let gen6_ctx = BidirectionalApplyContext::new(
            ApplyContext {
                scope: gen6_scope.clone(),
                lease_epoch: LeaseEpoch(1),
            },
            pg_node.into(),
        )?
        .with_target_authority(pg_gen, proof_key.clone())?;
        let ev_g6 = make_bidi_event(
            &gen6_scope,
            pg_node,
            pg_gen,
            1,
            80,
            "gen6_clean",
            80,
            1,
            1,
            vec![1, 2],
        )?;
        let g6_batch = BidirectionalApplyBatch {
            batch: ApplyBatch::new(
                gen6_scope,
                vec![ev_g6],
                vec![mapping(
                    "parents",
                    single_pk(80),
                    parent_change(OpType::Update, 80, "gen6_clean", 80),
                    vec![1],
                )],
            )?,
            policy_version: 3,
            policies: BTreeMap::from([("parents".into(), fast_policy.clone())]),
        };
        let rg6 = applier
            .apply_bidirectional_fenced(&gen6_ctx, &g6_batch, None)
            .await?;
        assert_eq!(rg6.ackable_event_ids(), &[1]);
        assert!(rg6.held_conflict_event_ids().is_empty());
        assert!(rg6.committed_events().unwrap().is_guarded());
        assert_eq!(rg6.high_watermark(), 1);
        // Restore fence back to gen=5 with preserved HWM=101 for the remaining tests.
        let qpstate = quote_qualified_pg_table(&fixture.schema, PIPELINE_STATE_TABLE)?;
        pg_client
            .execute(
                &format!(
                    "UPDATE {qpstate} SET \"source_generation\" = 5, \"event_id_high_watermark\" = 101
                     WHERE \"pipeline_id\" = $1 AND \"source_node_id\" = $2"
                ),
                &[&pipeline_id, &mysql_node],
            )
            .await?;
    }

    // BLOCKER 3: Inspect persistent candidate for event 103 (`parents(2)`), execute REAL MySQL
    // GuardedApplyTxn repair commit on MySQL, then complete repair in PG -> promotes Repairing -> Converged
    // and unblocks replayed event 103 for ACK!
    {
        let open_cands = applier.inspect_pending_repairs(pipeline_id).await?;
        let cand_103 = open_cands
            .iter()
            .find(|c| c.source_event_id == 103 && c.table_name == "parents")
            .context("expected persisted Repairing candidate for event 103")?
            .clone();
        assert!(cand_103.target_committed && !cand_103.source_committed);
        assert!(cand_103.winning_row_payload.is_some());
        let cand_109 = open_cands
            .iter()
            .find(|c| c.source_event_id == 109 && c.table_name == "parents")
            .context("expected persisted Repairing candidate for event 109")?
            .clone();

        let token = unique_token()?;
        let repair_mysql_db = format!("bifrost_m3_pgrepair_{token}");
        let local = PocDbConfig::from_env();
        let mysql_root = local.mysql_root_pool();
        // The reverse (PG -> MySQL) direction holds its OWN lease epoch (7), independent of this
        // direction's epoch (1).
        let reverse_epoch = 7_u64;
        {
            let mut mc = mysql_root.get_conn().await?;
            mc.query_drop(format!("CREATE DATABASE `{repair_mysql_db}`"))
                .await?;
            for stmt in create_target_system_tables_sql(&repair_mysql_db)? {
                mc.query_drop(stmt).await?;
            }
            for stmt in MySql55Dialect.create_bidirectional_system_tables_sql(&repair_mysql_db)? {
                mc.query_drop(stmt).await?;
            }
            mc.query_drop(format!(
                "CREATE TABLE `{repair_mysql_db}`.`parents` (
                    `id` BIGINT NOT NULL PRIMARY KEY,
                    `name` VARCHAR(128) NOT NULL,
                    `score` BIGINT NOT NULL
                 ) ENGINE=InnoDB"
            ))
            .await?;
            mc.exec_drop(
                format!(
                    "INSERT INTO `{repair_mysql_db}`.`sync_pipeline_state`
                     (`pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, `lease_epoch`, `holder_id`, `fence_seq`, `updated_at`)
                     VALUES (?, ?, ?, ?, ?, '', 1, UTC_TIMESTAMP())"
                ),
                (pipeline_id, pg_node, mysql_node, pg_gen, reverse_epoch),
            )
            .await?;
            mc.query_drop(format!(
                "INSERT INTO `{repair_mysql_db}`.`parents` (`id`, `name`, `score`)
                 VALUES (2, 'mysql_loser_val', 77), (5, 'stale_mysql_row', 1)"
            ))
            .await?;
        }

        let mysql_node_cfg = NodeConfig {
            driver: DbDriver::Mysql55,
            host: local.mysql_host.clone(),
            port: local.mysql_port,
            database: repair_mysql_db.clone(),
            username: "root".into(),
            password: Some(SecretString::new(local.mysql_root_password.clone())),
            password_env: None,
            schema: None,
            timezone: Some("+00:00".into()),
            charset: Some("utf8mb4".into()),
            pool: PoolConfig::default(),
            tls: TlsConfig::default(),
            timeouts: TimeoutConfig::default(),
            install_credentials: None,
        };
        let expected_mysql =
            MySqlEndpointIdentity::inspect_live(&mysql_node_cfg, &repair_mysql_db, mysql_node)
                .await?;
        let reverse_ctx = ApplyContext {
            scope: EventScope {
                pipeline_id: pipeline_id.into(),
                source_node_id: pg_node.into(),
                source_generation: pg_gen,
            },
            lease_epoch: LeaseEpoch(reverse_epoch),
        };
        let mut mconn = mysql_root.get_conn().await?;
        mconn.query_drop(format!("USE `{repair_mysql_db}`")).await?;
        let pg_win_payload = parent_row_payload(2, "pg_winner_val", 55)?;
        let pg_win_digest = pg_win_payload.digest(RowPayloadLimits::UNBOUNDED)?;

        // (a) MySQL still holds its losing row and recorded no PG baseline -> NOT converged.
        let not_yet = applier
            .complete_repair_with_live_mysql(
                &bidi_ctx,
                cand_103.resolution_id,
                &mut mconn,
                &mysql_node_cfg,
                &expected_mysql,
                &reverse_ctx,
            )
            .await;
        assert!(
            matches!(not_yet, Err(SyncError::ConflictPending(_))),
            "{not_yet:?}"
        );

        // Real guarded MySQL repair (PG -> MySQL direction, epoch 7) writes PG's winning image.
        let mysql_conn_mgr = MySql55Connector::new(mysql_node_cfg.clone())?;
        mysql_conn_mgr.connect().await?;
        let target_mapping = GuardedTargetMapping::inspect(
            &mysql_conn_mgr.metadata(),
            "parents",
            &repair_mysql_db,
            "parents",
            fp,
        )
        .await?;
        let pg_to_mysql_ctx =
            BidirectionalApplyContext::new(reverse_ctx.clone(), mysql_node.into())?
                .with_target_authority(mysql_gen, proof_key.clone())?;
        let guarded_txn = GuardedApplyTxn::begin(
            mysql_root.get_conn().await?,
            &repair_mysql_db,
            &pg_to_mysql_ctx,
            [target_mapping],
        )
        .await?;
        let mysql_base_payload = parent_row_payload(2, "mysql_loser_val", 77)?;
        let repair_ev = OutboxEvent {
            event_id: 2,
            source_generation: pg_gen,
            origin_node_id: Some(pg_node.into()),
            table_name: "parents".into(),
            op_type: OpType::Update,
            old_pk: Some(single_pk(2)),
            new_pk: Some(single_pk(2)),
            old_row_payload: Some(mysql_base_payload.clone()),
            new_row_payload: Some(pg_win_payload),
            causality: Some(EventCausality {
                keys: vec![KeyVersionEvidence {
                    key: single_pk(2),
                    baseline: BTreeMap::from([
                        (
                            pg_node.into(),
                            RowVersion {
                                generation: pg_gen,
                                version: 1,
                            },
                        ),
                        (
                            mysql_node.into(),
                            RowVersion {
                                generation: mysql_gen,
                                version: 2,
                            },
                        ),
                    ]),
                    peer_image: Some(PeerImageEvidence {
                        mapping_fingerprint: fp,
                        image_digest: mysql_base_payload.digest(RowPayloadLimits::UNBOUNDED)?,
                        row: Some(mysql_base_payload),
                        absent_proof: None,
                    }),
                    new_version: 2,
                }],
                changed_columns: vec![1, 2],
            }),
            created_at: Utc::now(),
        };
        let proofs = guarded_txn.observe_absent(&repair_ev).await?;
        let verified_ev = guarded_txn.verify(&repair_ev, proofs).await?;
        guarded_txn
            .execute(
                &verified_ev,
                GuardedWrite::Update {
                    columns: &[
                        ("name", mysql_async::Value::from("pg_winner_val")),
                        ("score", mysql_async::Value::Int(55)),
                    ],
                },
            )
            .await?;
        let (repaired_conn, _receipt) = guarded_txn.commit().await?;
        drop(repaired_conn);
        mysql_conn_mgr.close().await?;

        // (b) MySQL recorded a STALE PG version (1) instead of PG's current local version (2).
        seed_mysql_capture_version(
            &mut mconn,
            &repair_mysql_db,
            &single_pk(2),
            mysql_gen,
            2,
            encode_peer_baseline(pg_gen, 1, fp, pg_win_digest),
        )
        .await?;
        let stale = applier
            .complete_repair_with_live_mysql(
                &bidi_ctx,
                cand_103.resolution_id,
                &mut mconn,
                &mysql_node_cfg,
                &expected_mysql,
                &reverse_ctx,
            )
            .await;
        assert!(
            matches!(stale, Err(SyncError::ConflictPending(_))),
            "{stale:?}"
        );

        // (c) Versions are mutually incorporated but the live MySQL row is NOT PG's winning image.
        seed_mysql_capture_version(
            &mut mconn,
            &repair_mysql_db,
            &single_pk(2),
            mysql_gen,
            2,
            encode_peer_baseline(pg_gen, 2, fp, pg_win_digest),
        )
        .await?;
        mconn
            .query_drop(format!(
                "UPDATE `{repair_mysql_db}`.`parents` SET `name` = 'not_the_pg_winner', `score` = 56 WHERE `id` = 2"
            ))
            .await?;
        let differs = applier
            .complete_repair_with_live_mysql(
                &bidi_ctx,
                cand_103.resolution_id,
                &mut mconn,
                &mysql_node_cfg,
                &expected_mysql,
                &reverse_ctx,
            )
            .await;
        assert!(
            matches!(differs, Err(SyncError::ConflictPending(_))),
            "{differs:?}"
        );
        mconn
            .query_drop(format!(
                "UPDATE `{repair_mysql_db}`.`parents` SET `name` = 'pg_winner_val', `score` = 55 WHERE `id` = 2"
            ))
            .await?;

        // (d) The reverse fence is checked with the reverse direction's OWN epoch: claiming this
        //     direction's epoch (1) for the PG -> MySQL lease is rejected.
        let wrong_epoch = ApplyContext {
            lease_epoch: LeaseEpoch(1),
            ..reverse_ctx.clone()
        };
        assert!(matches!(
            applier
                .complete_repair_with_live_mysql(
                    &bidi_ctx,
                    cand_103.resolution_id,
                    &mut mconn,
                    &mysql_node_cfg,
                    &expected_mysql,
                    &wrong_epoch,
                )
                .await,
            Err(SyncError::LeaseLost(_))
        ));
        assert!(
            applier
                .inspect_pending_repairs(pipeline_id)
                .await?
                .iter()
                .any(|c| c.resolution_id == cand_103.resolution_id),
            "rejected convergence checks must leave the decision open"
        );

        // Positive: live rows equal, both versions mutually incorporated, independent epochs.
        applier
            .complete_repair_with_live_mysql(
                &bidi_ctx,
                cand_103.resolution_id,
                &mut mconn,
                &mysql_node_cfg,
                &expected_mysql,
                &reverse_ctx,
            )
            .await
            .context("event 103 converges once both ends are proven equal")?;
        let rs2 = pg_client
            .query_one(
                &format!(
                    "SELECT \"peer_baseline\" FROM {qrow_state} WHERE \"pipeline_id\" = $1 AND \"key_payload\" = $2"
                ),
                &[&pipeline_id, &single_pk(2).encode()?.as_slice()],
            )
            .await?;
        let d2 = decode_peer_baseline(&rs2.get::<_, Vec<u8>>(0))?;
        assert_eq!(
            (d2.0, d2.1),
            (mysql_gen, 2),
            "PG incorporates MySQL's current version"
        );

        // MySQL-wins decision (event 109, PG already holds the MySQL image): MySQL's live row must
        // equal it; a stale MySQL row is NOT converged even with matching versions.
        let pg5_digest =
            parent_row_payload(5, "mysql_wins_name", 88)?.digest(RowPayloadLimits::UNBOUNDED)?;
        seed_mysql_capture_version(
            &mut mconn,
            &repair_mysql_db,
            &single_pk(5),
            mysql_gen,
            2,
            encode_peer_baseline(pg_gen, 2, fp, pg5_digest),
        )
        .await?;
        let stale_row = applier
            .complete_repair_with_live_mysql(
                &bidi_ctx,
                cand_109.resolution_id,
                &mut mconn,
                &mysql_node_cfg,
                &expected_mysql,
                &reverse_ctx,
            )
            .await;
        assert!(
            matches!(stale_row, Err(SyncError::ConflictPending(_))),
            "{stale_row:?}"
        );
        mconn
            .query_drop(format!(
                "UPDATE `{repair_mysql_db}`.`parents` SET `name` = 'mysql_wins_name', `score` = 88 WHERE `id` = 5"
            ))
            .await?;
        // Checklist 1: the unified audit row is not in `Repairing` (inconsistent / not persisted as the
        // decision) -> completion is refused, nothing converges, and the events stay un-ACK-ready.
        pg_client
            .execute(
                &format!(
                    "UPDATE {qaudit} SET \"audit_state\" = 'Pending' WHERE \"pipeline_id\" = $1 AND \"source_event_id\" = 109"
                ),
                &[&pipeline_id],
            )
            .await?;
        assert!(
            applier
                .complete_repair_with_live_mysql(
                    &bidi_ctx,
                    cand_109.resolution_id,
                    &mut mconn,
                    &mysql_node_cfg,
                    &expected_mysql,
                    &reverse_ctx,
                )
                .await
                .is_err(),
            "audit row not Repairing must block completion"
        );
        assert!(
            applier
                .inspect_pending_repairs(pipeline_id)
                .await?
                .iter()
                .any(|c| c.resolution_id == cand_109.resolution_id),
            "candidate must stay open when the audit row cannot be promoted"
        );
        pg_client
            .execute(
                &format!(
                    "UPDATE {qaudit} SET \"audit_state\" = 'Repairing' WHERE \"pipeline_id\" = $1 AND \"source_event_id\" = 109"
                ),
                &[&pipeline_id],
            )
            .await?;
        applier
            .complete_repair_with_live_mysql(
                &bidi_ctx,
                cand_109.resolution_id,
                &mut mconn,
                &mysql_node_cfg,
                &expected_mysql,
                &reverse_ctx,
            )
            .await
            .context("event 109 converges once MySQL holds the winning row")?;

        drop(mconn);
        {
            let mut mc = mysql_root.get_conn().await?;
            mc.query_drop(format!("DROP DATABASE IF EXISTS `{repair_mysql_db}`"))
                .await?;
        }
        mysql_root.disconnect().await?;

        for eid in [103_i64, 109] {
            let state: String = pg_client
                .query_one(
                    &format!(
                        "SELECT \"audit_state\" FROM {qaudit} WHERE \"pipeline_id\" = $1 AND \"source_event_id\" = $2::bigint::numeric"
                    ),
                    &[&pipeline_id, &eid],
                )
                .await?
                .get(0);
            assert_eq!(state, "Converged", "event {eid}");
        }

        // Replaying event 103 now ACKs: its ledger row became ACK-ready on convergence.
        let rc_converged = applier
            .apply_bidirectional_fenced(&bidi_ctx, &batch_c, None)
            .await?;
        assert_eq!(rc_converged.ackable_event_ids(), &[103]);
        assert!(rc_converged.held_conflict_event_ids().is_empty());
        assert!(rc_converged.committed_events().unwrap().is_guarded());
    }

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
                                version: 0,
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
                    new_version: 1,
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
        policies: BTreeMap::from([("parents".into(), fast_policy.clone())]),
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
    assert_eq!((dec_new.1, dec_new.3), (1, expected_new_digest));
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

    // Subcase E2 (MAJOR 3): Mutual concurrent DELETE (`same_result` under `diverged`) executes NO
    // business DML yet MUST persist updated tombstone peer_baseline + NULL wire while preserving local_version!
    {
        let pk6_bytes = single_pk(6).encode()?;
        let base6 = parent_row_payload(6, "shared_base", 10)?;
        pg_client
            .execute(
                &format!(
                    "INSERT INTO {qrow_state} (\"pipeline_id\", \"table_name\", \"key_payload\", \"source_generation\", \"local_version\", \"current_digest\", \"peer_baseline\", \"peer_row_payload\")
                     VALUES ($1, 'parents', $2, $3::text::numeric(20,0), 2, NULL, $4, $5)"
                ),
                &[
                    &pipeline_id,
                    &pk6_bytes.as_slice(),
                    &pg_gen.to_string(),
                    &encode_peer_baseline(mysql_gen, 1, fp, base6.digest(RowPayloadLimits::UNBOUNDED)?).as_slice(),
                    &base6.wire_bytes().unwrap().to_vec().as_slice(),
                ],
            )
            .await?;
        let ev_mutual_del = OutboxEvent {
            event_id: 110,
            source_generation: mysql_gen,
            origin_node_id: Some(mysql_node.into()),
            table_name: "parents".into(),
            op_type: OpType::Delete,
            old_pk: Some(single_pk(6)),
            new_pk: None,
            old_row_payload: Some(base6.clone()),
            new_row_payload: None,
            causality: Some(EventCausality {
                keys: vec![KeyVersionEvidence {
                    key: single_pk(6),
                    baseline: BTreeMap::from([
                        (
                            mysql_node.into(),
                            RowVersion {
                                generation: mysql_gen,
                                version: 1,
                            },
                        ),
                        (
                            pg_node.into(),
                            RowVersion {
                                generation: pg_gen,
                                version: 1,
                            },
                        ),
                    ]),
                    peer_image: Some(PeerImageEvidence {
                        mapping_fingerprint: fp,
                        image_digest: base6.digest(RowPayloadLimits::UNBOUNDED)?,
                        row: Some(base6),
                        absent_proof: None,
                    }),
                    new_version: 2,
                }],
                changed_columns: vec![],
            }),
            created_at: Utc::now(),
        };
        let mut del_p = fast_policy.clone();
        del_p.detect_type = ConflictDetectType::UseVersion;
        let batch_e2 = BidirectionalApplyBatch {
            batch: ApplyBatch::new(
                scope.clone(),
                vec![ev_mutual_del],
                vec![mapping(
                    "parents",
                    single_pk(6),
                    parent_change(OpType::Delete, 6, "", 0),
                    vec![110],
                )],
            )?,
            policy_version: 7,
            policies: BTreeMap::from([("parents".into(), del_p)]),
        };
        let re2 = applier
            .apply_bidirectional_fenced(&bidi_ctx, &batch_e2, None)
            .await?;
        // B3 (round 2): an equal result is NOT converged until MySQL has durably incorporated PG's
        // concurrent version, so the event stays held in `Repairing` (PG committed, peer not).
        assert_eq!(re2.held_conflict_event_ids(), &[110]);
        let qcand_e2 = quote_qualified_pg_table(&fixture.schema, CONFLICT_CANDIDATES_TABLE)?;
        let cand_e2 = pg_client
            .query_one(
                &format!(
                    "SELECT \"audit_state\", \"target_committed\", \"source_committed\" FROM {qcand_e2}
                     WHERE \"pipeline_id\" = $1 AND \"source_event_id\" = 110"
                ),
                &[&pipeline_id],
            )
            .await?;
        assert_eq!(cand_e2.get::<_, String>(0), "Repairing");
        assert!(cand_e2.get::<_, bool>(1) && !cand_e2.get::<_, bool>(2));
        let rs6 = pg_client
            .query_one(
                &format!(
                    "SELECT \"local_version\", \"current_digest\", \"peer_baseline\", \"peer_row_payload\"
                     FROM {qrow_state} WHERE \"pipeline_id\" = $1 AND \"key_payload\" = $2"
                ),
                &[&pipeline_id, &pk6_bytes.as_slice()],
            )
            .await?;
        assert_eq!(rs6.get::<_, Option<i64>>(0), Some(2));
        assert!(rs6.get::<_, Option<Vec<u8>>>(1).is_none());
        let d6 = decode_peer_baseline(&rs6.get::<_, Vec<u8>>(2))?;
        assert_eq!(d6.1, 2);
        assert_eq!(d6.3, PeerImageEvidence::tombstone_digest());
        assert!(rs6.get::<_, Option<Vec<u8>>>(3).is_none());
    }

    // BLOCKER 4: Conflicted PK migration (`old_pk=30 -> new_pk=31` where 31 has local conflict)
    // acts as ONE atomic decision unit: old_pk=30 MUST NOT be deleted when new_pk=31 holds!
    {
        seed_row(30, "pk30_untouched", 30, 1).await?;
        seed_row(31, "pk31_pg_conflict", 31, 2).await?;
        let r30 = parent_row_payload(30, "shared_base", 10)?;
        let r31_new = parent_row_payload(31, "mysql_move_into_31", 99)?;
        let r31_base = parent_row_payload(31, "shared_base", 10)?;
        let move_conflict_ev = OutboxEvent {
            event_id: 111,
            source_generation: mysql_gen,
            origin_node_id: Some(mysql_node.into()),
            table_name: "parents".into(),
            op_type: OpType::Update,
            old_pk: Some(single_pk(30)),
            new_pk: Some(single_pk(31)),
            old_row_payload: Some(r30.clone()),
            new_row_payload: Some(r31_new),
            causality: Some(EventCausality {
                keys: vec![
                    KeyVersionEvidence {
                        key: single_pk(30),
                        baseline: BTreeMap::from([
                            (
                                mysql_node.into(),
                                RowVersion {
                                    generation: mysql_gen,
                                    version: 1,
                                },
                            ),
                            (
                                pg_node.into(),
                                RowVersion {
                                    generation: pg_gen,
                                    version: 1,
                                },
                            ),
                        ]),
                        peer_image: Some(PeerImageEvidence {
                            mapping_fingerprint: fp,
                            image_digest: r30.digest(RowPayloadLimits::UNBOUNDED)?,
                            row: Some(r30),
                            absent_proof: None,
                        }),
                        new_version: 2,
                    },
                    KeyVersionEvidence {
                        key: single_pk(31),
                        baseline: BTreeMap::from([
                            (
                                mysql_node.into(),
                                RowVersion {
                                    generation: mysql_gen,
                                    version: 1,
                                },
                            ),
                            (
                                pg_node.into(),
                                RowVersion {
                                    generation: pg_gen,
                                    version: 1,
                                },
                            ),
                        ]),
                        peer_image: Some(PeerImageEvidence {
                            mapping_fingerprint: fp,
                            image_digest: r31_base.digest(RowPayloadLimits::UNBOUNDED)?,
                            row: Some(r31_base),
                            absent_proof: None,
                        }),
                        new_version: 2,
                    },
                ],
                changed_columns: vec![0, 1, 2],
            }),
            created_at: Utc::now(),
        };
        let batch_half_guard = BidirectionalApplyBatch {
            batch: ApplyBatch::new(
                scope.clone(),
                vec![move_conflict_ev],
                vec![
                    mapping(
                        "parents",
                        single_pk(30),
                        parent_change(OpType::Delete, 30, "", 0),
                        vec![111],
                    ),
                    mapping(
                        "parents",
                        single_pk(31),
                        parent_change(OpType::Insert, 31, "mysql_move_into_31", 99),
                        vec![111],
                    ),
                ],
            )?,
            policy_version: 8,
            policies: BTreeMap::from([(
                "parents".into(),
                ConflictPolicy {
                    detect_type: ConflictDetectType::UseVersion,
                    resolve_type: ConflictResolveType::Manual,
                    node_priority: NodePriority {
                        preferred_node: mysql_node.into(),
                    },
                    max_clock_skew_ms: None,
                },
            )]),
        };
        let r_hg = applier
            .apply_bidirectional_fenced(&bidi_ctx, &batch_half_guard, None)
            .await?;
        assert_eq!(r_hg.held_conflict_event_ids(), &[111]);
        assert!(r_hg.committed_events().is_none());

        let old30_name: String = pg_client
            .query_one(
                &format!("SELECT \"name\" FROM {qparents} WHERE \"id\" = 30"),
                &[],
            )
            .await?
            .get(0);
        let new31_name: String = pg_client
            .query_one(
                &format!("SELECT \"name\" FROM {qparents} WHERE \"id\" = 31"),
                &[],
            )
            .await?
            .get(0);
        assert_eq!(
            old30_name, "pk30_untouched",
            "conflicted PK move MUST NOT delete old key"
        );
        assert_eq!(
            new31_name, "pk31_pg_conflict",
            "conflicted PK move MUST preserve new key"
        );
    }

    let qcand = quote_qualified_pg_table(&fixture.schema, CONFLICT_CANDIDATES_TABLE)?;
    // Asserts that BOTH legs of a blocked PK-move unit are recorded as one held
    // `PrimaryKeyChange` decision (`Pending`) and that NO candidate claims `target_committed`.
    let assert_unit_held_pending = |event_id: i64| {
        let client = &pg_client;
        let qaudit = qaudit.clone();
        let qcand = qcand.clone();
        async move {
            let audit_rows = client
                .query(
                    &format!(
                        "SELECT \"audit_state\", \"conflict_type\" FROM {qaudit}
                         WHERE \"pipeline_id\" = $1 AND \"source_event_id\" = $2::bigint::numeric"
                    ),
                    &[&pipeline_id, &event_id],
                )
                .await?;
            ensure!(
                audit_rows.len() == 2,
                "both PK-move legs must be audited (got {})",
                audit_rows.len()
            );
            for r in &audit_rows {
                ensure!(r.get::<_, String>(0) == "Pending");
                ensure!(r.get::<_, String>(1) == "PrimaryKeyChange");
            }
            let cand = client
                .query_one(
                    &format!(
                        "SELECT count(*), bool_or(\"target_committed\"), bool_or(\"source_committed\"),
                                bool_and(\"audit_state\" = 'Pending')
                         FROM {qcand} WHERE \"pipeline_id\" = $1 AND \"source_event_id\" = $2::bigint::numeric"
                    ),
                    &[&pipeline_id, &event_id],
                )
                .await?;
            ensure!(cand.get::<_, i64>(0) == 2);
            ensure!(
                !cand.get::<_, bool>(1),
                "blocked unit leg must not claim target_committed"
            );
            ensure!(!cand.get::<_, bool>(2));
            ensure!(cand.get::<_, bool>(3));
            Ok::<_, anyhow::Error>(())
        }
    };
    assert_unit_held_pending(111).await?;

    let read_parent = |id: i64| {
        let client = &pg_client;
        let qparents = qparents.clone();
        async move {
            let row = client
                .query_opt(
                    &format!("SELECT \"name\", \"score\" FROM {qparents} WHERE \"id\" = $1"),
                    &[&id],
                )
                .await?;
            Ok::<_, anyhow::Error>(row.map(|r| (r.get::<_, String>(0), r.get::<_, i64>(1))))
        }
    };
    let pk_move_batch = |ev: OutboxEvent, old_id: i64, new_id: i64, preferred: &str| {
        let new_name = "mysql_move";
        let eid = ev.event_id;
        Ok::<_, anyhow::Error>(BidirectionalApplyBatch {
            batch: ApplyBatch::new(
                scope.clone(),
                vec![ev],
                vec![
                    mapping(
                        "parents",
                        single_pk(old_id),
                        parent_change(OpType::Delete, old_id, "", 0),
                        vec![eid],
                    ),
                    mapping(
                        "parents",
                        single_pk(new_id),
                        parent_change(OpType::Insert, new_id, new_name, 99),
                        vec![eid],
                    ),
                ],
            )?,
            policy_version: 9,
            policies: BTreeMap::from([(
                "parents".into(),
                ConflictPolicy {
                    detect_type: ConflictDetectType::UseVersion,
                    resolve_type: ConflictResolveType::NodePriority,
                    node_priority: NodePriority {
                        preferred_node: preferred.into(),
                    },
                    max_clock_skew_ms: None,
                },
            )]),
        })
    };

    // BLOCKER 4 (PG wins a leg): key 41 diverged locally and PG wins -> PG keeps its row WITHOUT DML,
    // so the whole move 40 -> 41 is held: 40 is NOT deleted, 41 untouched, both legs Pending and no
    // candidate claims a PG commit that never ran.
    {
        seed_row(40, "pk40_untouched", 40, 1).await?;
        seed_row(41, "pk41_pg_winner", 41, 2).await?;
        let ev = make_pk_move_event(&scope, pg_node, pg_gen, 112, 40, 41, "mysql_move", 99)?;
        let r = applier
            .apply_bidirectional_fenced(&bidi_ctx, &pk_move_batch(ev, 40, 41, pg_node)?, None)
            .await?;
        assert_eq!(r.held_conflict_event_ids(), &[112]);
        assert!(r.committed_events().is_none());
        assert_eq!(
            read_parent(40).await?,
            Some(("pk40_untouched".into(), 40)),
            "PG-won PK move leg MUST NOT let the old key be deleted"
        );
        assert_eq!(read_parent(41).await?, Some(("pk41_pg_winner".into(), 41)));
        assert_unit_held_pending(112).await?;
        let rs40 = pg_client
            .query_one(
                &format!(
                    "SELECT \"peer_baseline\" FROM {qrow_state} WHERE \"pipeline_id\" = $1 AND \"key_payload\" = $2"
                ),
                &[&pipeline_id, &single_pk(40).encode()?.as_slice()],
            )
            .await?;
        assert_eq!(
            decode_peer_baseline(&rs40.get::<_, Vec<u8>>(0))?.1,
            1,
            "held unit must not advance the old key's peer baseline"
        );
    }

    // BLOCKER 4 (origin wins a leg): key 51 diverged locally but MySQL wins -> the conflicted leg
    // carries the winning DML, so the WHOLE move 50 -> 51 is applied atomically (50 deleted, 51 holds
    // the MySQL image) while ACK stays held in `Repairing` until MySQL proves incorporation.
    {
        seed_row(50, "pk50_clean", 50, 1).await?;
        seed_row(51, "pk51_pg_loser", 51, 2).await?;
        let ev = make_pk_move_event(&scope, pg_node, pg_gen, 113, 50, 51, "mysql_move", 99)?;
        let r = applier
            .apply_bidirectional_fenced(&bidi_ctx, &pk_move_batch(ev, 50, 51, mysql_node)?, None)
            .await?;
        assert_eq!(r.held_conflict_event_ids(), &[113]);
        assert!(r.committed_events().is_none());
        assert_eq!(
            read_parent(50).await?,
            None,
            "origin-won PK move must delete old key"
        );
        assert_eq!(read_parent(51).await?, Some(("mysql_move".into(), 99)));
        let cand51 = pg_client
            .query_one(
                &format!(
                    "SELECT \"audit_state\", \"target_committed\", \"source_committed\", \"winner_node_id\"
                     FROM {qcand} WHERE \"pipeline_id\" = $1 AND \"source_event_id\" = 113 AND \"key_payload\" = $2"
                ),
                &[&pipeline_id, &single_pk(51).encode()?.as_slice()],
            )
            .await?;
        assert_eq!(cand51.get::<_, String>(0), "Repairing");
        assert!(cand51.get::<_, bool>(1), "PG DML actually ran for key 51");
        assert!(!cand51.get::<_, bool>(2));
        assert_eq!(
            cand51.get::<_, Option<String>>(3).as_deref(),
            Some(mysql_node)
        );
        let rs50 = pg_client
            .query_one(
                &format!(
                    "SELECT \"peer_baseline\", \"peer_row_payload\" IS NULL FROM {qrow_state}
                     WHERE \"pipeline_id\" = $1 AND \"key_payload\" = $2"
                ),
                &[&pipeline_id, &single_pk(50).encode()?.as_slice()],
            )
            .await?;
        let d50 = decode_peer_baseline(&rs50.get::<_, Vec<u8>>(0))?;
        assert_eq!(d50.1, 2);
        assert_eq!(d50.3, PeerImageEvidence::tombstone_digest());
        assert!(rs50.get::<_, bool>(1));
    }

    fixture.cleanup().await?;
    Ok(())
}

#[tokio::test]
async fn bidirectional_predecessor_chain_live_absent_and_newer_wins() -> Result<()> {
    let fixture = IsolatedPgApplierFixture::new("bidi2").await?;
    let pipeline_id = "pipe_bidi2";
    let mysql_node = "mysql_src";
    let pg_node = "pg_dst";
    let holder_id = "bidi2-worker";
    let mysql_gen = 5_u64;
    let pg_gen = 11_u64;

    fixture
        .seed_pipeline_fence(pipeline_id, mysql_node, pg_node, mysql_gen, 1, holder_id)
        .await?;
    fixture.seed_outbox_meta(pg_gen).await?;
    fixture.register_capture_layouts(pg_gen).await?;
    let applier = fixture
        .build_applier(pipeline_id, pg_node, holder_id)
        .await?;
    applier.ensure_applier_tables().await?;

    let scope = EventScope {
        pipeline_id: pipeline_id.into(),
        source_node_id: mysql_node.into(),
        source_generation: mysql_gen,
    };
    let mut key_bytes = [0_u8; 32];
    key_bytes.copy_from_slice(b"bifrost-m3-pg-applier-audit-key!");
    let proof_key = AuditKey::for_pipeline(&key_bytes, pipeline_id)?;
    let bidi_ctx = BidirectionalApplyContext::new(
        ApplyContext {
            scope: scope.clone(),
            lease_epoch: LeaseEpoch(1),
        },
        pg_node.into(),
    )?
    .with_target_authority(pg_gen, proof_key.clone())?;

    let pg_client = fixture.pool.get_client_with_reconnect().await?;
    let qparents = quote_qualified_pg_table(&fixture.schema, "parents")?;
    let qchildren = quote_qualified_pg_table(&fixture.schema, "children")?;
    let qrow_state = quote_qualified_pg_table(&fixture.schema, ROW_STATE_TABLE)?;
    let qaudit = quote_qualified_pg_table(&fixture.schema, CONFLICT_AUDIT_TABLE)?;
    let qoutbox = quote_qualified_pg_table(&fixture.schema, OUTBOX_TABLE)?;
    let _fp = MappingFingerprint([0x11; 32]);
    let child_fp = MappingFingerprint([0x22; 32]);

    // 1. BLOCKER 5: Missing predecessor (event arrives claiming origin base 1 -> 2 when PG has no row_state v1)
    //    MUST NOT apply business DML, MUST write MissingEvidence / Pending audit and hold ACK!
    let ev_gap = make_bidi_event(
        &scope,
        pg_node,
        pg_gen,
        1,
        1,
        "skipped_v1_gap",
        99,
        1,
        2, // base_ver = 1 -> 2 when PG has NO row_state!
        vec![1, 2],
    )?;
    let policy_ver = ConflictPolicy {
        detect_type: ConflictDetectType::UseChangedData,
        resolve_type: ConflictResolveType::NodePriority,
        node_priority: NodePriority {
            preferred_node: mysql_node.into(),
        },
        max_clock_skew_ms: None,
    };
    let gap_batch = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope.clone(),
            vec![ev_gap],
            vec![mapping(
                "parents",
                single_pk(1),
                parent_change(OpType::Update, 1, "skipped_v1_gap", 99),
                vec![1],
            )],
        )?,
        policy_version: 1,
        policies: BTreeMap::from([("parents".into(), policy_ver.clone())]),
    };
    let rg = applier
        .apply_bidirectional_fenced(&bidi_ctx, &gap_batch, None)
        .await?;
    assert_eq!(rg.held_conflict_event_ids(), &[1]);
    assert!(rg.committed_events().is_none());
    let gap_cnt: i64 = pg_client
        .query_one(
            &format!("SELECT COUNT(*) FROM {qparents} WHERE \"id\" = 1"),
            &[],
        )
        .await?
        .get(0);
    assert_eq!(
        gap_cnt, 0,
        "missing predecessor event MUST NOT execute INSERT/UPDATE"
    );
    let gap_ctype: String = pg_client
        .query_one(
            &format!("SELECT \"conflict_type\" FROM {qaudit} WHERE \"pipeline_id\" = $1 AND \"source_event_id\" = 1"),
            &[&pipeline_id],
        )
        .await?
        .get(0);
    assert_eq!(gap_ctype, "MissingEvidence");

    // 2. MAJOR 2: Real PG live `(0, 0)` absent observation inside SERIALIZABLE PG tx:
    //    When key `parents(50)` is absent, `apply_bidirectional_with_live_observation` signs `(0,0)`
    //    proof in the exact same transaction and returns a GuardedCommitReceipt!
    //    When key `parents(50)` already exists, live observation FAILS CLOSED with ConflictPending!
    let p50_row = parent_row_payload(50, "fresh_absent_50", 500)?;
    let raw_absent_ev = OutboxEvent {
        event_id: 2,
        source_generation: mysql_gen,
        origin_node_id: Some(mysql_node.into()),
        table_name: "parents".into(),
        op_type: OpType::Insert,
        old_pk: None,
        new_pk: Some(single_pk(50)),
        old_row_payload: None,
        new_row_payload: Some(p50_row),
        causality: Some(EventCausality {
            keys: vec![KeyVersionEvidence {
                key: single_pk(50),
                baseline: BTreeMap::from([(
                    mysql_node.into(),
                    RowVersion {
                        generation: mysql_gen,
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
    let live_absent_batch = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope.clone(),
            vec![raw_absent_ev],
            vec![mapping(
                "parents",
                single_pk(50),
                parent_change(OpType::Insert, 50, "fresh_absent_50", 500),
                vec![2],
            )],
        )?,
        policy_version: 1,
        policies: BTreeMap::from([("parents".into(), policy_ver.clone())]),
    };
    let r_abs = applier
        .apply_bidirectional_with_live_observation(&bidi_ctx, &live_absent_batch, None)
        .await?;
    assert_eq!(r_abs.ackable_event_ids(), &[2]);
    assert!(r_abs.committed_events().unwrap().is_guarded());

    // Now test `(0, 0)` against ALREADY PRESENT row `parents(50)` (event 3): MUST fail closed with ConflictPending!
    let mut dup_absent_ev = live_absent_batch.batch.events()[0].clone();
    dup_absent_ev.event_id = 3;
    let present_absent_batch = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope.clone(),
            vec![dup_absent_ev],
            vec![mapping(
                "parents",
                single_pk(50),
                parent_change(OpType::Insert, 50, "must_not_bypass", 999),
                vec![3],
            )],
        )?,
        policy_version: 1,
        policies: BTreeMap::from([("parents".into(), policy_ver.clone())]),
    };
    assert!(matches!(
        applier
            .apply_bidirectional_with_live_observation(&bidi_ctx, &present_absent_batch, None)
            .await,
        Err(SyncError::ConflictPending(_))
    ));

    // 3. BLOCKER 5: Multi-event coalesced mapping on `children(1)` `[ev_4 (changed col 2: note), ev_5 (changed col 3: tag)]`
    //    while PG concurrently edited ONLY `note` (col 2)! Even though ev_5 only lists col 3, unioning all
    //    contributing events MUST catch the conflict on `note` instead of silently overwriting PG's `note`!
    let child_base = RowPayload::decode(
        &RowPayload::new(
            child_fp,
            vec![
                RowColumn {
                    type_tag: RowTypeTag::I64,
                    value: RowColumnValue::Inline(b"1".to_vec()),
                },
                RowColumn {
                    type_tag: RowTypeTag::I64,
                    value: RowColumnValue::Inline(b"50".to_vec()),
                },
                RowColumn {
                    type_tag: RowTypeTag::Text,
                    value: RowColumnValue::Inline(b"n0".to_vec()),
                },
                RowColumn {
                    type_tag: RowTypeTag::Text,
                    value: RowColumnValue::Inline(b"t0".to_vec()),
                },
            ],
        )
        .encode(RowPayloadLimits::UNBOUNDED)?,
        &child_fp,
        RowPayloadLimits::UNBOUNDED,
    )?;
    let child_after_e4 = RowPayload::decode(
        &RowPayload::new(
            child_fp,
            vec![
                RowColumn {
                    type_tag: RowTypeTag::I64,
                    value: RowColumnValue::Inline(b"1".to_vec()),
                },
                RowColumn {
                    type_tag: RowTypeTag::I64,
                    value: RowColumnValue::Inline(b"50".to_vec()),
                },
                RowColumn {
                    type_tag: RowTypeTag::Text,
                    value: RowColumnValue::Inline(b"n1_mysql".to_vec()),
                },
                RowColumn {
                    type_tag: RowTypeTag::Text,
                    value: RowColumnValue::Inline(b"t0".to_vec()),
                },
            ],
        )
        .encode(RowPayloadLimits::UNBOUNDED)?,
        &child_fp,
        RowPayloadLimits::UNBOUNDED,
    )?;
    let child_after_e5 = RowPayload::decode(
        &RowPayload::new(
            child_fp,
            vec![
                RowColumn {
                    type_tag: RowTypeTag::I64,
                    value: RowColumnValue::Inline(b"1".to_vec()),
                },
                RowColumn {
                    type_tag: RowTypeTag::I64,
                    value: RowColumnValue::Inline(b"50".to_vec()),
                },
                RowColumn {
                    type_tag: RowTypeTag::Text,
                    value: RowColumnValue::Inline(b"n1_mysql".to_vec()),
                },
                RowColumn {
                    type_tag: RowTypeTag::Text,
                    value: RowColumnValue::Inline(b"t1_mysql".to_vec()),
                },
            ],
        )
        .encode(RowPayloadLimits::UNBOUNDED)?,
        &child_fp,
        RowPayloadLimits::UNBOUNDED,
    )?;
    pg_client
        .execute(
            &format!("INSERT INTO {qchildren} (\"id\", \"parent_id\", \"note\", \"tag\") VALUES (1, 50, 'pg_edited_note', 't0')"),
            &[],
        )
        .await?;
    pg_client
        .execute(
            &format!(
                "INSERT INTO {qrow_state} (\"pipeline_id\", \"table_name\", \"key_payload\", \"source_generation\", \"local_version\", \"current_digest\", \"peer_baseline\", \"peer_row_payload\")
                 VALUES ($1, 'children', $2, $3::text::numeric(20,0), 2, NULL, $4, $5)"
            ),
            &[
                &pipeline_id,
                &single_pk(1).encode()?.as_slice(),
                &pg_gen.to_string(),
                &encode_peer_baseline(mysql_gen, 1, child_fp, child_base.digest(RowPayloadLimits::UNBOUNDED)?).as_slice(),
                &child_base.wire_bytes().unwrap().to_vec().as_slice(),
            ],
        )
        .await?;
    let ev_4 = OutboxEvent {
        event_id: 4,
        source_generation: mysql_gen,
        origin_node_id: Some(mysql_node.into()),
        table_name: "children".into(),
        op_type: OpType::Update,
        old_pk: Some(single_pk(1)),
        new_pk: Some(single_pk(1)),
        old_row_payload: Some(child_base.clone()),
        new_row_payload: Some(child_after_e4.clone()),
        causality: Some(EventCausality {
            keys: vec![KeyVersionEvidence {
                key: single_pk(1),
                baseline: BTreeMap::from([
                    (
                        mysql_node.into(),
                        RowVersion {
                            generation: mysql_gen,
                            version: 1,
                        },
                    ),
                    (
                        pg_node.into(),
                        RowVersion {
                            generation: pg_gen,
                            version: 1,
                        },
                    ),
                ]),
                peer_image: Some(PeerImageEvidence {
                    mapping_fingerprint: child_fp,
                    image_digest: child_base.digest(RowPayloadLimits::UNBOUNDED)?,
                    row: Some(child_base),
                    absent_proof: None,
                }),
                new_version: 2,
            }],
            changed_columns: vec![2], // e4 changed `note`
        }),
        created_at: Utc::now(),
    };
    let ev_5 = OutboxEvent {
        event_id: 5,
        source_generation: mysql_gen,
        origin_node_id: Some(mysql_node.into()),
        table_name: "children".into(),
        op_type: OpType::Update,
        old_pk: Some(single_pk(1)),
        new_pk: Some(single_pk(1)),
        old_row_payload: Some(child_after_e4.clone()),
        new_row_payload: Some(child_after_e5),
        causality: Some(EventCausality {
            keys: vec![KeyVersionEvidence {
                key: single_pk(1),
                baseline: BTreeMap::from([
                    (
                        mysql_node.into(),
                        RowVersion {
                            generation: mysql_gen,
                            version: 2,
                        },
                    ),
                    (
                        pg_node.into(),
                        RowVersion {
                            generation: pg_gen,
                            version: 1,
                        },
                    ),
                ]),
                peer_image: Some(PeerImageEvidence {
                    mapping_fingerprint: child_fp,
                    image_digest: child_after_e4.digest(RowPayloadLimits::UNBOUNDED)?,
                    row: Some(child_after_e4),
                    absent_proof: None,
                }),
                new_version: 3,
            }],
            changed_columns: vec![3], // e5 only changed `tag`
        }),
        created_at: Utc::now(),
    };
    let coalesced_batch = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope.clone(),
            vec![ev_4, ev_5],
            vec![mapping(
                "children",
                single_pk(1),
                child_change(OpType::Update, 1, 50, "n1_mysql", "t1_mysql"),
                vec![4, 5],
            )],
        )?,
        policy_version: 2,
        policies: BTreeMap::from([("children".into(), policy_ver.clone())]),
    };
    let r_coal = applier
        .apply_bidirectional_fenced(&bidi_ctx, &coalesced_batch, None)
        .await?;
    assert_eq!(r_coal.held_conflict_event_ids(), &[4, 5]);
    let coal_cands = applier.inspect_pending_repairs(pipeline_id).await?;
    assert!(
        coal_cands
            .iter()
            .any(|c| c.table_name == "children" && c.source_event_id == 5),
        "coalesced multi-event conflict on ev_4's column MUST produce candidate/Repairing rather than silent overwrite"
    );

    // 4. MAJOR 5: UseTimestamp + NewerWins reading real PG `sync_outbox.created_at`:
    //    Seed `sync_outbox` row for local_version matching parents(50) with NOW() timestamp,
    //    while incoming MySQL event carries timestamp 30s in the past -> PG wins cleanly under NewerWins!
    let outbox_id: i64 = pg_client
        .query_one(
            &format!(
                "INSERT INTO {qoutbox} (\"table_name\", \"op_type\", \"origin_node_id\", \"peer_node_id\", \"capture_generation\", \"created_at\")
                 VALUES ('parents', 'U', $1, $2, $3::text::numeric(20,0), NOW()) RETURNING \"id\""
            ),
            &[&pg_node, &mysql_node, &pg_gen.to_string()],
        )
        .await?
        .get(0);
    pg_client
        .execute(
            &format!("UPDATE {qparents} SET \"name\" = 'pg_newer_ts' WHERE \"id\" = 50"),
            &[],
        )
        .await?;
    pg_client
        .execute(
            &format!(
                "UPDATE {qrow_state} SET \"local_version\" = $1 WHERE \"pipeline_id\" = $2 AND \"table_name\" = 'parents' AND \"key_payload\" = $3"
            ),
            &[&outbox_id, &pipeline_id, &single_pk(50).encode()?.as_slice()],
        )
        .await?;
    let mut ev_nw = make_bidi_event(
        &scope,
        pg_node,
        pg_gen,
        6,
        50,
        "mysql_older_ts",
        111,
        0,
        2,
        vec![1, 2],
    )?;
    // Correct baseline[mysql] version to chain on parents(50)'s persisted v1 (from step 2 live observation).
    ev_nw.causality.as_mut().unwrap().keys[0].baseline.insert(
        mysql_node.into(),
        RowVersion {
            generation: mysql_gen,
            version: 1,
        },
    );
    ev_nw.created_at = Utc::now() - ChronoDuration::seconds(30);
    let newer_wins_policy = ConflictPolicy {
        detect_type: ConflictDetectType::UseTimestamp,
        resolve_type: ConflictResolveType::NewerWins,
        node_priority: NodePriority {
            preferred_node: mysql_node.into(),
        },
        max_clock_skew_ms: Some(1_000),
    };
    let nw_batch = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope.clone(),
            vec![ev_nw],
            vec![mapping(
                "parents",
                single_pk(50),
                parent_change(OpType::Update, 50, "mysql_older_ts", 111),
                vec![6],
            )],
        )?,
        policy_version: 3,
        policies: BTreeMap::from([("parents".into(), newer_wins_policy)]),
    };
    let clock = ClockEvidence {
        observed_skew_ms: 100,
        common_fractional_digits: 0,
    };
    let r_nw = applier
        .apply_bidirectional_fenced(&bidi_ctx, &nw_batch, Some(clock))
        .await?;
    assert_eq!(r_nw.held_conflict_event_ids(), &[6]);
    let p50_live_name: String = pg_client
        .query_one(
            &format!("SELECT \"name\" FROM {qparents} WHERE \"id\" = 50"),
            &[],
        )
        .await?
        .get(0);
    assert_eq!(
        p50_live_name, "pg_newer_ts",
        "PG newer timestamp MUST beat older MySQL event under NewerWins (even with preferred_node=mysql)"
    );

    fixture.cleanup().await?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Round-2 review counterexamples (4f3f050). Each test reproduces a failure scenario reported by
// the second independent review and asserts the fail-closed / recoverable behaviour.
// ---------------------------------------------------------------------------------------------

const R2_MYSQL: &str = "mysql_r2";
const R2_PG: &str = "pg_r2";
const R2_MYSQL_GEN: u64 = 5;
const R2_PG_GEN: u64 = 11;
const R2_HOLDER: &str = "r2-worker";

struct R2Env {
    fixture: IsolatedPgApplierFixture,
    applier: PgTargetApplier,
    scope: EventScope,
    ctx: BidirectionalApplyContext,
    pipeline_id: &'static str,
}

async fn r2_env(prefix: &str, pipeline_id: &'static str) -> Result<R2Env> {
    let fixture = IsolatedPgApplierFixture::new(prefix).await?;
    fixture
        .seed_pipeline_fence(pipeline_id, R2_MYSQL, R2_PG, R2_MYSQL_GEN, 1, R2_HOLDER)
        .await?;
    fixture.seed_outbox_meta(R2_PG_GEN).await?;
    fixture.register_capture_layouts(R2_PG_GEN).await?;
    let applier = fixture.build_applier(pipeline_id, R2_PG, R2_HOLDER).await?;
    applier.ensure_applier_tables().await?;
    let scope = EventScope {
        pipeline_id: pipeline_id.into(),
        source_node_id: R2_MYSQL.into(),
        source_generation: R2_MYSQL_GEN,
    };
    let mut key_bytes = [0_u8; 32];
    key_bytes.copy_from_slice(b"bifrost-m3-pg-applier-audit-key!");
    let ctx = BidirectionalApplyContext::new(
        ApplyContext {
            scope: scope.clone(),
            lease_epoch: LeaseEpoch(1),
        },
        R2_PG.into(),
    )?
    .with_target_authority(R2_PG_GEN, AuditKey::for_pipeline(&key_bytes, pipeline_id)?)?;
    Ok(R2Env {
        fixture,
        applier,
        scope,
        ctx,
        pipeline_id,
    })
}

impl R2Env {
    async fn client(&self) -> Result<deadpool_postgres::Object> {
        Ok(self.fixture.pool.get_client_with_reconnect().await?)
    }

    /// Seeds PG `parents(id)` plus `sync_pg_row_state` with a `shared_base` peer image at
    /// `(mysql_gen, peer_ver)` and PG `local_version = local_ver` in the PG generation.
    async fn seed_parent(
        &self,
        id: i64,
        name: &str,
        score: i64,
        local_ver: i64,
        peer_ver: u64,
    ) -> Result<()> {
        let client = self.client().await?;
        let qparents = quote_qualified_pg_table(&self.fixture.schema, "parents")?;
        let qrow_state = quote_qualified_pg_table(&self.fixture.schema, ROW_STATE_TABLE)?;
        client
            .execute(
                &format!(
                    "INSERT INTO {qparents} (\"id\", \"name\", \"score\") VALUES ($1, $2, $3)"
                ),
                &[&id, &name, &score],
            )
            .await?;
        let base_row = parent_row_payload(id, "shared_base", 10)?;
        let peer_baseline = encode_peer_baseline(
            R2_MYSQL_GEN,
            peer_ver,
            MappingFingerprint([0x11; 32]),
            base_row.digest(RowPayloadLimits::UNBOUNDED)?,
        );
        client
            .execute(
                &format!(
                    "INSERT INTO {qrow_state} (\"pipeline_id\", \"table_name\", \"key_payload\", \"source_generation\",
                        \"local_version\", \"current_digest\", \"peer_baseline\", \"peer_row_payload\")
                     VALUES ($1, 'parents', $2, $3::text::numeric(20,0), $4, NULL, $5, $6)"
                ),
                &[
                    &self.pipeline_id,
                    &single_pk(id).encode()?.as_slice(),
                    &R2_PG_GEN.to_string(),
                    &local_ver,
                    &peer_baseline.as_slice(),
                    &base_row.wire_bytes().unwrap().to_vec().as_slice(),
                ],
            )
            .await?;
        Ok(())
    }

    async fn parent(&self, id: i64) -> Result<Option<(String, i64)>> {
        let qparents = quote_qualified_pg_table(&self.fixture.schema, "parents")?;
        let row = self
            .client()
            .await?
            .query_opt(
                &format!("SELECT \"name\", \"score\" FROM {qparents} WHERE \"id\" = $1"),
                &[&id],
            )
            .await?;
        Ok(row.map(|r| (r.get(0), r.get(1))))
    }

    /// `(event_id, ack_ready)` rows of the PG applied-event ledger for the active scope.
    async fn ledger(&self) -> Result<Vec<(i64, i16)>> {
        let qapplied = quote_qualified_pg_table(&self.fixture.schema, APPLIED_EVENTS_TABLE)?;
        let rows = self
            .client()
            .await?
            .query(
                &format!(
                    "SELECT \"event_id\"::bigint, \"ack_ready\" FROM {qapplied}
                     WHERE \"pipeline_id\" = $1 AND \"source_node_id\" = $2 ORDER BY \"event_id\""
                ),
                &[&self.pipeline_id, &R2_MYSQL],
            )
            .await?;
        Ok(rows.into_iter().map(|r| (r.get(0), r.get(1))).collect())
    }

    async fn watermark(&self) -> Result<u64> {
        Ok(self
            .applier
            .event_watermark(self.pipeline_id)
            .await?
            .map_or(0, |w| w.event_id_high_watermark))
    }

    async fn audit_state(&self, event_id: i64) -> Result<Vec<(String, String)>> {
        let qaudit = quote_qualified_pg_table(&self.fixture.schema, CONFLICT_AUDIT_TABLE)?;
        let rows = self
            .client()
            .await?
            .query(
                &format!(
                    "SELECT \"audit_state\", \"conflict_type\" FROM {qaudit}
                     WHERE \"pipeline_id\" = $1 AND \"source_event_id\" = $2::bigint::numeric"
                ),
                &[&self.pipeline_id, &event_id],
            )
            .await?;
        Ok(rows.into_iter().map(|r| (r.get(0), r.get(1))).collect())
    }
}

fn r2_policy(
    detect: ConflictDetectType,
    resolve: ConflictResolveType,
    preferred: &str,
) -> ConflictPolicy {
    ConflictPolicy {
        detect_type: detect,
        resolve_type: resolve,
        node_priority: NodePriority {
            preferred_node: preferred.into(),
        },
        max_clock_skew_ms: Some(1_000),
    }
}

fn r2_batch(
    scope: &EventScope,
    events: Vec<OutboxEvent>,
    mappings: Vec<EventChangeMapping>,
    table: &str,
    policy: ConflictPolicy,
) -> Result<BidirectionalApplyBatch> {
    Ok(BidirectionalApplyBatch {
        batch: ApplyBatch::new(scope.clone(), events, mappings)?,
        policy_version: 1,
        policies: BTreeMap::from([(table.to_owned(), policy)]),
    })
}

fn r2_first_touch_insert(
    scope: &EventScope,
    event_id: u64,
    id: i64,
    name: &str,
    score: i64,
) -> Result<OutboxEvent> {
    Ok(OutboxEvent {
        event_id,
        source_generation: scope.source_generation,
        origin_node_id: Some(scope.source_node_id.clone()),
        table_name: "parents".into(),
        op_type: OpType::Insert,
        old_pk: None,
        new_pk: Some(single_pk(id)),
        old_row_payload: None,
        new_row_payload: Some(parent_row_payload(id, name, score)?),
        causality: Some(EventCausality {
            keys: vec![KeyVersionEvidence {
                key: single_pk(id),
                baseline: BTreeMap::from([(
                    scope.source_node_id.clone(),
                    RowVersion {
                        generation: scope.source_generation,
                        version: 0,
                    },
                )]),
                peer_image: None,
                new_version: 1,
            }],
            changed_columns: vec![0, 1, 2],
        }),
        created_at: Utc::now(),
    })
}

/// B5: a successor that arrives before its predecessor is held WITHOUT being marked applied, so
/// after the predecessor lands, redelivering the successor re-verifies it and applies it atomically.
#[tokio::test]
async fn r2_b5_successor_first_then_predecessor_then_successor_replay() -> Result<()> {
    let env = r2_env("r2b5", "pipe_r2b5").await?;
    env.seed_parent(70, "shared_base", 10, 1, 1).await?;
    let policy = r2_policy(
        ConflictDetectType::UseVersion,
        ConflictResolveType::NodePriority,
        R2_MYSQL,
    );
    let pred = make_bidi_event(
        &env.scope,
        R2_PG,
        R2_PG_GEN,
        11,
        70,
        "p_v2",
        20,
        1,
        2,
        vec![1, 2],
    )?;
    let succ = make_bidi_event(
        &env.scope,
        R2_PG,
        R2_PG_GEN,
        12,
        70,
        "s_v3",
        30,
        1,
        3,
        vec![1, 2],
    )?;
    let succ_batch = r2_batch(
        &env.scope,
        vec![succ],
        vec![mapping(
            "parents",
            single_pk(70),
            parent_change(OpType::Update, 70, "s_v3", 30),
            vec![12],
        )],
        "parents",
        policy.clone(),
    )?;

    // Successor first: missing predecessor -> held, NOT applied.
    let r1 = env
        .applier
        .apply_bidirectional_fenced(&env.ctx, &succ_batch, None)
        .await?;
    assert_eq!(r1.held_conflict_event_ids(), &[12]);
    assert_eq!(env.parent(70).await?, Some(("shared_base".into(), 10)));
    assert_eq!(
        env.ledger().await?,
        vec![(12, 0)],
        "held successor is seen but not ACK-ready"
    );

    // Predecessor lands cleanly.
    let pred_batch = r2_batch(
        &env.scope,
        vec![pred],
        vec![mapping(
            "parents",
            single_pk(70),
            parent_change(OpType::Update, 70, "p_v2", 20),
            vec![11],
        )],
        "parents",
        policy,
    )?;
    let r2 = env
        .applier
        .apply_bidirectional_fenced(&env.ctx, &pred_batch, None)
        .await?;
    assert_eq!(r2.ackable_event_ids(), &[11]);
    assert_eq!(env.parent(70).await?, Some(("p_v2".into(), 20)));

    // Successor redelivered alone: re-verified against the now-present predecessor and applied.
    let r3 = env
        .applier
        .apply_bidirectional_fenced(&env.ctx, &succ_batch, None)
        .await?;
    assert_eq!(
        r3.ackable_event_ids(),
        &[12],
        "redelivered successor must be re-adjudicated, not skipped"
    );
    assert!(r3.held_conflict_event_ids().is_empty());
    assert!(
        r3.committed_events()
            .context("successor receipt")?
            .is_guarded()
    );
    assert_eq!(env.parent(70).await?, Some(("s_v3".into(), 30)));
    assert_eq!(env.ledger().await?, vec![(11, 1), (12, 1)]);
    let states = env.audit_state(12).await?;
    assert!(
        states.iter().all(|(s, _)| s == "Superseded"),
        "MissingEvidence decision must be closed by the covering re-adjudication: {states:?}"
    );
    assert_eq!(env.watermark().await?, 12);
    env.fixture.cleanup().await
}

/// B2: every contributing event of a held key is tracked individually, so an early contributor caps
/// the high watermark even when a later clean event from another key is ACKed.
#[tokio::test]
async fn r2_b2_held_contributors_cap_watermark_individually() -> Result<()> {
    let env = r2_env("r2b2", "pipe_r2b2").await?;
    env.seed_parent(71, "pg_local_edit", 11, 2, 1).await?;
    env.seed_parent(72, "shared_base", 10, 1, 1).await?;
    let manual = r2_policy(
        ConflictDetectType::UseVersion,
        ConflictResolveType::Manual,
        R2_MYSQL,
    );
    let e30 = make_bidi_event(
        &env.scope,
        R2_PG,
        R2_PG_GEN,
        30,
        71,
        "m_v2",
        20,
        1,
        2,
        vec![1],
    )?;
    let e32 = make_bidi_event(
        &env.scope,
        R2_PG,
        R2_PG_GEN,
        32,
        71,
        "m_v3",
        30,
        1,
        3,
        vec![2],
    )?;
    let held = r2_batch(
        &env.scope,
        vec![e30, e32],
        vec![mapping(
            "parents",
            single_pk(71),
            parent_change(OpType::Update, 71, "m_v3", 30),
            vec![30, 32],
        )],
        "parents",
        manual.clone(),
    )?;
    let r1 = env
        .applier
        .apply_bidirectional_fenced(&env.ctx, &held, None)
        .await?;
    assert_eq!(r1.held_conflict_event_ids(), &[30, 32]);
    assert_eq!(env.ledger().await?, vec![(30, 0), (32, 0)]);

    let e31 = make_bidi_event(
        &env.scope,
        R2_PG,
        R2_PG_GEN,
        31,
        72,
        "clean_v2",
        22,
        1,
        2,
        vec![1],
    )?;
    let clean = r2_batch(
        &env.scope,
        vec![e31],
        vec![mapping(
            "parents",
            single_pk(72),
            parent_change(OpType::Update, 72, "clean_v2", 22),
            vec![31],
        )],
        "parents",
        manual,
    )?;
    let r2 = env
        .applier
        .apply_bidirectional_fenced(&env.ctx, &clean, None)
        .await?;
    assert_eq!(r2.ackable_event_ids(), &[31]);
    assert!(
        env.watermark().await? < 30,
        "high watermark must not pass the earliest held contributor (event 30)"
    );
    assert_eq!(env.ledger().await?, vec![(30, 0), (31, 1), (32, 0)]);

    // Pure replay of the held batch re-adjudicates (still Pending) and stays held.
    let r3 = env
        .applier
        .apply_bidirectional_fenced(&env.ctx, &held, None)
        .await?;
    assert_eq!(r3.held_conflict_event_ids(), &[30, 32]);
    assert!(r3.committed_events().is_none());
    assert_eq!(env.parent(71).await?, Some(("pg_local_edit".into(), 11)));

    // A decision whose audit/candidate rows are marked `Superseded` (e.g. by a later local write)
    // does NOT release its events: only the persisted ACK-ready ledger does.
    for table in [CONFLICT_AUDIT_TABLE, CONFLICT_CANDIDATES_TABLE] {
        let q = quote_qualified_pg_table(&env.fixture.schema, table)?;
        env.client()
            .await?
            .execute(
                &format!(
                    "UPDATE {q} SET \"audit_state\" = 'Superseded' WHERE \"pipeline_id\" = $1"
                ),
                &[&env.pipeline_id],
            )
            .await?;
    }
    let r4 = env
        .applier
        .apply_bidirectional_fenced(&env.ctx, &held, None)
        .await?;
    assert_eq!(
        r4.held_conflict_event_ids(),
        &[30, 32],
        "a superseded decision must not release ACK"
    );
    assert!(env.watermark().await? < 30);

    // Checklist 5: only the early contributor (30) of the held key is redelivered -> still held,
    // and the watermark still does not pass it.
    let e30_only = r2_batch(
        &env.scope,
        vec![make_bidi_event(
            &env.scope,
            R2_PG,
            R2_PG_GEN,
            30,
            71,
            "m_v2",
            20,
            1,
            2,
            vec![1],
        )?],
        vec![mapping(
            "parents",
            single_pk(71),
            parent_change(OpType::Update, 71, "m_v2", 20),
            vec![30],
        )],
        "parents",
        r2_policy(
            ConflictDetectType::UseVersion,
            ConflictResolveType::Manual,
            R2_MYSQL,
        ),
    )?;
    let r5 = env
        .applier
        .apply_bidirectional_fenced(&env.ctx, &e30_only, None)
        .await?;
    assert_eq!(r5.held_conflict_event_ids(), &[30]);
    assert!(env.watermark().await? < 30);
    assert_eq!(env.parent(71).await?, Some(("pg_local_edit".into(), 11)));
    env.fixture.cleanup().await
}

/// M2: the default trait entry observes first-touch absence inside its own guarded transaction,
/// and a redelivery after a committed-but-unacknowledged first apply is recognised as persistently
/// applied BEFORE any absence observation, so it ACKs instead of failing on the now-present row.
#[tokio::test]
async fn r2_m2_default_entry_first_touch_and_lost_ack_replay() -> Result<()> {
    let env = r2_env("r2m2", "pipe_r2m2").await?;
    let policy = r2_policy(
        ConflictDetectType::UseVersion,
        ConflictResolveType::NodePriority,
        R2_MYSQL,
    );
    let batch = r2_batch(
        &env.scope,
        vec![r2_first_touch_insert(&env.scope, 41, 90, "first_touch", 9)?],
        vec![mapping(
            "parents",
            single_pk(90),
            parent_change(OpType::Insert, 90, "first_touch", 9),
            vec![41],
        )],
        "parents",
        policy,
    )?;
    let first = env
        .applier
        .apply_bidirectional_batch(&env.ctx, &batch)
        .await?;
    assert!(first.is_guarded());
    assert_eq!(first.event_ids(), &[41]);
    assert_eq!(env.parent(90).await?, Some(("first_touch".into(), 9)));

    // ACK lost: the identical batch is redelivered.
    let replay = env
        .applier
        .apply_bidirectional_batch(&env.ctx, &batch)
        .await?;
    assert!(replay.is_guarded());
    assert_eq!(replay.event_ids(), &[41]);
    assert_eq!(env.parent(90).await?, Some(("first_touch".into(), 9)));
    assert_eq!(env.ledger().await?, vec![(41, 1)]);
    env.fixture.cleanup().await
}

/// M3: business SQL derives the key only from the verified mapping: `ChangeRow.values` can neither
/// override the primary key nor silently omit a mapped column (which would be written as NULL).
#[tokio::test]
async fn r2_m3_change_values_cannot_override_pk_or_omit_columns() -> Result<()> {
    let env = r2_env("r2m3", "pipe_r2m3").await?;
    let policy = r2_policy(
        ConflictDetectType::UseVersion,
        ConflictResolveType::NodePriority,
        R2_MYSQL,
    );
    // Values carry id = 96 while the verified key is 95.
    let mut forged = parent_change(OpType::Insert, 95, "forged", 1);
    forged.values.insert("id".into(), SyncValue::I64(96));
    let batch = r2_batch(
        &env.scope,
        vec![r2_first_touch_insert(&env.scope, 51, 95, "forged", 1)?],
        vec![mapping("parents", single_pk(95), forged, vec![51])],
        "parents",
        policy,
    )?;
    assert!(
        env.applier
            .apply_bidirectional_with_live_observation(&env.ctx, &batch, None)
            .await
            .is_err(),
        "a value for a key column that disagrees with the verified key must be rejected"
    );
    assert_eq!(env.parent(95).await?, None);
    assert_eq!(env.parent(96).await?, None);

    // One-way insert that omits the nullable `note` column must not write NULL silently.
    let one_way_ctx = env.ctx.apply_context().clone();
    let mut values = IndexMap::new();
    values.insert("id".into(), SyncValue::I64(1));
    values.insert("label".into(), SyncValue::String("no_note".into()));
    let missing = ChangeRow {
        table_name: "opt_items".into(),
        op_type: OpType::Insert,
        pk_values: vec![SyncValue::I64(1)],
        values,
    };
    let one_way = ApplyBatch::new(
        env.scope.clone(),
        vec![make_one_way_event(
            &env.scope,
            52,
            "opt_items",
            OpType::Insert,
            None,
            Some(single_pk(1)),
        )],
        vec![mapping("opt_items", single_pk(1), missing, vec![52])],
    )?;
    assert!(
        env.applier
            .apply_one_way_fenced(&one_way_ctx, &one_way)
            .await
            .is_err(),
        "a mapped column missing from ChangeRow must be rejected, not written as NULL"
    );
    let qopt = quote_qualified_pg_table(&env.fixture.schema, "opt_items")?;
    let n: i64 = env
        .client()
        .await?
        .query_one(&format!("SELECT count(*) FROM {qopt}"), &[])
        .await?
        .get(0);
    assert_eq!(n, 0);
    env.fixture.cleanup().await
}

fn r2_mysql_probe_config() -> NodeConfig {
    let local = PocDbConfig::from_env();
    NodeConfig {
        driver: DbDriver::Mysql55,
        host: local.mysql_host.clone(),
        port: local.mysql_port,
        database: local.mysql_database.clone(),
        username: "root".into(),
        password: Some(SecretString::new(local.mysql_root_password.clone())),
        password_env: None,
        schema: None,
        timezone: Some("+00:00".into()),
        charset: Some("utf8mb4".into()),
        pool: PoolConfig::default(),
        tls: TlsConfig::default(),
        timeouts: TimeoutConfig::default(),
        install_credentials: None,
    }
}

/// M3: the row-state key used by inbound writes must be the `mapping_name` the B-track capture trigger
/// registered for this exact relation in the live PG generation; otherwise the apply fails closed.
#[tokio::test]
async fn r2_m3_unbound_capture_mapping_fails_closed() -> Result<()> {
    let env = r2_env("r2m3b", "pipe_r2m3b").await?;
    env.seed_parent(73, "shared_base", 10, 1, 1).await?;
    let policy = r2_policy(
        ConflictDetectType::UseVersion,
        ConflictResolveType::NodePriority,
        R2_MYSQL,
    );
    let ev = make_bidi_event(
        &env.scope,
        R2_PG,
        R2_PG_GEN,
        61,
        73,
        "bound_v2",
        20,
        1,
        2,
        vec![1, 2],
    )?;
    let batch = r2_batch(
        &env.scope,
        vec![ev],
        vec![mapping(
            "parents",
            single_pk(73),
            parent_change(OpType::Update, 73, "bound_v2", 20),
            vec![61],
        )],
        "parents",
        policy,
    )?;
    let layout_q = quote_qualified_pg_table(&env.fixture.schema, "sync_pg_capture_layout")?;
    // The capture trigger keys `parents` under another logical mapping name.
    env.client()
        .await?
        .execute(
            &format!(
                "UPDATE {layout_q} SET mapping_name = 'parents_v2' WHERE mapping_name = 'parents'"
            ),
            &[],
        )
        .await?;
    let unbound = env
        .applier
        .apply_bidirectional_fenced(&env.ctx, &batch, None)
        .await;
    assert!(
        matches!(unbound, Err(SyncError::SchemaMismatch(_))),
        "{unbound:?}"
    );
    assert_eq!(env.parent(73).await?, Some(("shared_base".into(), 10)));
    assert!(
        env.ledger().await?.is_empty(),
        "rejected apply must not record ledger rows"
    );

    env.client()
        .await?
        .execute(
            &format!(
                "UPDATE {layout_q} SET mapping_name = 'parents' WHERE mapping_name = 'parents_v2'"
            ),
            &[],
        )
        .await?;
    let bound = env
        .applier
        .apply_bidirectional_fenced(&env.ctx, &batch, None)
        .await?;
    assert_eq!(bound.ackable_event_ids(), &[61]);
    assert_eq!(env.parent(73).await?, Some(("bound_v2".into(), 20)));
    env.fixture.cleanup().await
}

/// M5: the default trait entry feeds LIVE measured clock evidence into timestamp policies. With a
/// probe, an older MySQL write loses to a newer PG write under NewerWins; without one the same
/// conflict fails closed to a Pending manual decision.
#[tokio::test]
async fn r2_m5_default_entry_newer_wins_uses_measured_clock() -> Result<()> {
    let env = r2_env("r2m5", "pipe_r2m5").await?;
    let qoutbox = quote_qualified_pg_table(&env.fixture.schema, OUTBOX_TABLE)?;
    let qrow_state = quote_qualified_pg_table(&env.fixture.schema, ROW_STATE_TABLE)?;
    let newer_wins = r2_policy(
        ConflictDetectType::UseTimestamp,
        ConflictResolveType::NewerWins,
        R2_MYSQL,
    );
    // Two keys, each with a fresh LOCAL PG write (local_version = PG outbox id stamped NOW()).
    for id in [74_i64, 75] {
        env.seed_parent(id, "pg_newer_local", 1, 1, 1).await?;
        let client = env.client().await?;
        let outbox_id: i64 = client
            .query_one(
                &format!(
                    "INSERT INTO {qoutbox} (\"table_name\", \"op_type\", \"origin_node_id\", \"peer_node_id\", \"capture_generation\", \"created_at\")
                     VALUES ('parents', 'U', $1, $2, $3::text::numeric(20,0), NOW()) RETURNING \"id\""
                ),
                &[&R2_PG, &R2_MYSQL, &R2_PG_GEN.to_string()],
            )
            .await?
            .get(0);
        client
            .execute(
                &format!(
                    "UPDATE {qrow_state} SET \"local_version\" = $1
                     WHERE \"pipeline_id\" = $2 AND \"key_payload\" = $3"
                ),
                &[
                    &outbox_id,
                    &env.pipeline_id,
                    &single_pk(id).encode()?.as_slice(),
                ],
            )
            .await?;
    }
    let older_mysql = |eid: u64, id: i64| -> Result<BidirectionalApplyBatch> {
        let mut ev = make_bidi_event(
            &env.scope,
            R2_PG,
            R2_PG_GEN,
            eid,
            id,
            "mysql_older",
            2,
            1,
            2,
            vec![1, 2],
        )?;
        ev.created_at = Utc::now() - ChronoDuration::seconds(30);
        r2_batch(
            &env.scope,
            vec![ev],
            vec![mapping(
                "parents",
                single_pk(id),
                parent_change(OpType::Update, id, "mysql_older", 2),
                vec![eid],
            )],
            "parents",
            newer_wins.clone(),
        )
    };

    // No clock probe configured: timestamps are not comparable -> Pending manual, nothing written.
    let no_clock = env
        .applier
        .apply_bidirectional_batch(&env.ctx, &older_mysql(71, 74)?)
        .await;
    assert!(
        matches!(no_clock, Err(SyncError::ConflictPending(_))),
        "{no_clock:?}"
    );
    assert_eq!(
        env.audit_state(71).await?,
        vec![("Pending".into(), "ConcurrentUpdate".into())]
    );

    // Measured clock evidence through the default entry: PG's newer write wins.
    let probed = env
        .fixture
        .build_applier(env.pipeline_id, R2_PG, R2_HOLDER)
        .await?
        .with_peer_clock_probe(r2_mysql_probe_config())?;
    let evidence = probed
        .peer_clock_evidence()
        .await?
        .context("measured clock evidence")?;
    assert!(evidence.observed_skew_ms <= 1_000, "{evidence:?}");
    let with_clock = probed
        .apply_bidirectional_batch(&env.ctx, &older_mysql(72, 75)?)
        .await;
    assert!(
        matches!(with_clock, Err(SyncError::ConflictPending(_))),
        "{with_clock:?}"
    );
    let states = env.audit_state(72).await?;
    assert_eq!(states.len(), 1);
    assert_eq!(
        states[0].0, "Repairing",
        "NewerWins must resolve with measured clock: {states:?}"
    );
    assert_eq!(env.parent(75).await?, Some(("pg_newer_local".into(), 1)));
    env.fixture.cleanup().await
}

/// M1: MySQL -> PG target dedup cleanup is proven by the LIVE MySQL source (ACKed, past retention,
/// below the `MAX(id)` sentinel, active generation) instead of a caller-built `AckedEvents`, and a
/// held PG ledger row refuses the cleanup.
#[tokio::test]
async fn r2_m1_mysql_source_proof_gates_target_dedup_purge() -> Result<()> {
    let env = r2_env("r2m1", "pipe_r2m1").await?;
    let ctx = env.ctx.apply_context().clone();
    let qapplied = quote_qualified_pg_table(&env.fixture.schema, APPLIED_EVENTS_TABLE)?;
    for (eid, ready) in [(1_i64, 1_i16), (2, 1), (3, 1), (4, 0), (5, 1)] {
        env.client()
            .await?
            .execute(
                &format!(
                    "INSERT INTO {qapplied} (\"pipeline_id\", \"source_node_id\", \"source_generation\", \"event_id\",
                        \"table_name\", \"write_committed\", \"ack_ready\")
                     VALUES ($1, $2, $3::text::numeric, $4::bigint::numeric, 'parents', TRUE, $5)"
                ),
                &[&env.pipeline_id, &R2_MYSQL, &R2_MYSQL_GEN.to_string(), &eid, &ready],
            )
            .await?;
    }

    let token = unique_token()?;
    let db = format!("bifrost_m3_r2m1_{token}");
    let wrong_db = format!("{db}_other");
    let local = PocDbConfig::from_env();
    let root = local.mysql_root_pool();
    let outcome: Result<()> = async {
        let mut mc = root.get_conn().await?;
        mc.query_drop(format!("CREATE DATABASE `{db}`")).await?;
        for stmt in MySql55Dialect.create_bidirectional_system_tables_sql(&db)? {
            mc.query_drop(stmt).await?;
        }
        mc.query_drop(format!(
            "INSERT INTO `{db}`.`sync_outbox_meta` (`id`, `source_generation`, `high_water_mark`) VALUES (1, {R2_MYSQL_GEN}, 0)"
        ))
        .await?;
        // 1: ACKed 10 days ago; 2: still pending; 3: ACKed 1 day ago; 4: ACKed 10 days ago (PG still
        // holds it); 5: ACKed 10 days ago; 6: newest row = sentinel.
        for (id, status, acked_days) in [(1, 1, Some(10)), (2, 0, None), (3, 1, Some(1)), (4, 1, Some(10)), (5, 1, Some(10)), (6, 1, Some(10))] {
            let acked = acked_days.map_or("NULL".to_owned(), |d| format!("DATE_SUB(NOW(), INTERVAL {d} DAY)"));
            mc.query_drop(format!(
                "INSERT INTO `{db}`.`sync_outbox` (`id`, `table_name`, `op_type`, `origin_node_id`, `peer_node_id`, `capture_generation`, `status`, `created_at`, `next_attempt_at`, `acked_at`)
                 VALUES ({id}, 'parents', 'U', '{R2_MYSQL}', '{R2_PG}', {R2_MYSQL_GEN}, {status}, NOW(), NOW(), {acked})"
            ))
            .await?;
        }
        mc.query_drop(format!("USE `{db}`")).await?;
        let mut cfg = r2_mysql_probe_config();
        cfg.database = db.clone();
        let expected = MySqlEndpointIdentity::inspect_live(&cfg, &db, R2_MYSQL).await?;
        let target_binding = PgEndpointIdentity::inspect_live(
            &*env.client().await?, env.fixture.pool.query_timeout(),
            &env.fixture.schema, R2_PG,
        ).await?.cleanup_binding()?;

        let mut wrong_conn = root.get_conn().await?;
        wrong_conn.query_drop(format!("CREATE DATABASE `{wrong_db}`")).await?;
        for table in ["sync_outbox", "sync_outbox_meta"] {
            wrong_conn.query_drop(format!(
                "CREATE TABLE `{wrong_db}`.`{table}` LIKE `{db}`.`{table}`"
            )).await?;
            wrong_conn.query_drop(format!(
                "INSERT INTO `{wrong_db}`.`{table}` SELECT * FROM `{db}`.`{table}`"
            )).await?;
        }
        wrong_conn.query_drop(format!("USE `{wrong_db}`")).await?;
        let mut wrong_cfg = cfg.clone();
        wrong_cfg.database.clone_from(&wrong_db);
        let wrong_identity = MySqlEndpointIdentity::inspect_live(&wrong_cfg, &wrong_db, R2_MYSQL).await?;

        // Obtain genuine `AckedEvents` from `MySql55Acker::list_purge_candidates` on real MySQL 5.5.62.
        let mut acker_conn = root.get_conn().await?;
        acker_conn.query_drop(format!("USE `{db}`")).await?;
        let acker = MySql55Acker::from_conn(
            acker_conn,
            AckerConfig::new(ctx.clone())?
                .with_schema(&db)
                .with_expected_peer_node_id(R2_PG)
                .with_target_cleanup_binding(target_binding.clone()),
        )?;

        // 1. With rows 1, 4, 5 past retention, event 4 is held (ack_ready = 0) on PG -> PG rolls back,
        //    no CleanedEvents is issued, and zero PG or MySQL rows are deleted!
        let acked_1_4_5 = acker.list_purge_candidates(&ctx, 7, 100).await?;
        ensure!(acked_1_4_5.event_ids() == [1, 4, 5]);
        ensure!(matches!(
            env.applier.purge_applied_with_mysql_source(
                &ctx, &mut wrong_conn, &wrong_cfg, &wrong_identity, None, &acked_1_4_5,
            ).await,
            Err(SyncError::LeaseLost(_))
        ));
        ensure!(env.ledger().await?.len() == 5);
        let held_res = env
            .applier
            .purge_applied_with_mysql_source(&ctx, &mut mc, &cfg, &expected, None, &acked_1_4_5)
            .await;
        ensure!(
            matches!(held_res, Err(SyncError::ConflictPending(_))),
            "held PG row (ack_ready = 0) must fail closed: {held_res:?}"
        );
        ensure!(env.ledger().await?.len() == 5, "PG ledger must remain intact");
        let mysql_count: u64 = mc
            .query_first(format!("SELECT COUNT(*) FROM `{db}`.`sync_outbox`"))
            .await?
            .unwrap_or(0);
        ensure!(mysql_count == 6, "MySQL outbox must remain intact");

        // 2. Even when `ids.is_empty()` (retention_days = 30), PG fence verification STILL executes!
        let empty_acked = acker.list_purge_candidates(&ctx, 30, 100).await?;
        ensure!(empty_acked.event_ids().is_empty());
        let wrong_holder_applier = env
            .fixture
            .build_applier(env.pipeline_id, R2_PG, "wrong-holder")
            .await?;
        let empty_bad_fence = wrong_holder_applier
            .purge_applied_with_mysql_source(&ctx, &mut mc, &cfg, &expected, None, &empty_acked)
            .await;
        ensure!(
            matches!(empty_bad_fence, Err(SyncError::LeaseLost(_))),
            "empty AckedEvents must still enforce PG fence: {empty_bad_fence:?}"
        );
        let empty_ok = env
            .applier
            .purge_applied_with_mysql_source(&ctx, &mut mc, &cfg, &expected, None, &empty_acked)
            .await?;
        ensure!(empty_ok.target_node_id() == R2_PG);
        ensure!(empty_ok.target_fence_seq() > 0);
        ensure!(empty_ok.deleted_rows() == 0);

        // 3. Narrow MySQL retention window on event 4 so `list_purge_candidates` returns `[1, 5]`.
        mc.query_drop(format!(
            "UPDATE `{db}`.`sync_outbox` SET `acked_at` = DATE_SUB(NOW(), INTERVAL 1 DAY) WHERE `id` = 4"
        ))
        .await?;
        let acked_1_5 = acker.list_purge_candidates(&ctx, 7, 100).await?;
        ensure!(acked_1_5.event_ids() == [1, 5]);

        // 3a. PG fence mismatch on non-empty `AckedEvents` rejects cleanup with zero PG/MySQL deletions.
        let bad_fence = wrong_holder_applier
            .purge_applied_with_mysql_source(&ctx, &mut mc, &cfg, &expected, None, &acked_1_5)
            .await;
        ensure!(
            matches!(bad_fence, Err(SyncError::LeaseLost(_))),
            "PG fence mismatch must fail closed: {bad_fence:?}"
        );
        ensure!(env.ledger().await?.len() == 5);

        // 3b. Empty or mismatched `origin_node_id` on MySQL source fails closed.
        for bad_origin in ["", "foreign_node"] {
            mc.exec_drop(
                format!("UPDATE `{db}`.`sync_outbox` SET `origin_node_id` = ? WHERE `id` = 1"),
                (bad_origin,),
            )
            .await?;
            let bad_origin_res = env
                .applier
                .purge_applied_with_mysql_source(&ctx, &mut mc, &cfg, &expected, None, &acked_1_5)
                .await;
            ensure!(
                matches!(bad_origin_res, Err(SyncError::InvalidEventOrigin(_))),
                "bad origin_node_id {bad_origin:?} must fail closed: {bad_origin_res:?}"
            );
            ensure!(env.ledger().await?.len() == 5);
        }
        mc.exec_drop(
            format!("UPDATE `{db}`.`sync_outbox` SET `origin_node_id` = ? WHERE `id` = 1"),
            (R2_MYSQL,),
        )
        .await?;

        // 3c. If row 1 reverts to status=0 after candidate listing, MySQL proof rejects cleanup.
        mc.query_drop(format!(
            "UPDATE `{db}`.`sync_outbox` SET `status` = 0, `acked_at` = NULL WHERE `id` = 1"
        ))
        .await?;
        let unacked_res = env
            .applier
            .purge_applied_with_mysql_source(&ctx, &mut mc, &cfg, &expected, None, &acked_1_5)
            .await;
        ensure!(
            matches!(unacked_res, Err(SyncError::ConflictPending(_))),
            "un-ACKed MySQL source row must fail closed: {unacked_res:?}"
        );
        ensure!(env.ledger().await?.len() == 5);
        mc.query_drop(format!(
            "UPDATE `{db}`.`sync_outbox` SET `status` = 1, `acked_at` = DATE_SUB(NOW(), INTERVAL 10 DAY) WHERE `id` = 1"
        ))
        .await?;

        // The unverified trait entry stays closed even with a genuine `AckedEvents`.
        ensure!(matches!(
            env.applier.purge_applied(&ctx, &acked_1_5).await,
            Err(SyncError::UnsupportedOperation(_))
        ));

        let cleaned = env
            .applier
            .purge_applied_with_mysql_source(&ctx, &mut mc, &cfg, &expected, None, &acked_1_5)
            .await?;
        ensure!(cleaned.acked().event_ids() == [1, 5]);
        ensure!(cleaned.target_node_id() == R2_PG);
        ensure!(cleaned.target_fence_seq() > 0);
        ensure!(cleaned.deleted_rows() == 2);
        ensure!(env.ledger().await?.iter().map(|(id, _)| *id).collect::<Vec<_>>() == vec![2, 3, 4]);

        let wrong_acker = MySql55Acker::from_conn(
            wrong_conn,
            AckerConfig::new(ctx.clone())?
                .with_schema(&wrong_db)
                .with_expected_peer_node_id(R2_PG)
                .with_target_cleanup_binding(target_binding),
        )?;
        ensure!(matches!(wrong_acker.purge_acked(&cleaned).await, Err(SyncError::LeaseLost(_))));
        let wrong_count: Option<u64> = mc.query_first(format!(
            "SELECT COUNT(*) FROM `{wrong_db}`.sync_outbox"
        )).await?;
        ensure!(wrong_count == Some(6));
        ensure!(acker.purge_acked(&cleaned).await? == 2);
        ensure!(acker.purge_acked(&cleaned).await? == 0);
        Ok(())
    }
    .await;
    {
        let mut mc = root.get_conn().await?;
        mc.query_drop(format!("DROP DATABASE IF EXISTS `{wrong_db}`"))
            .await?;
        mc.query_drop(format!("DROP DATABASE IF EXISTS `{db}`"))
            .await?;
    }
    root.disconnect().await?;
    outcome?;
    env.fixture.cleanup().await
}

/// Checklist 2: a business UPDATE that a BEFORE ROW trigger silently skips (0 rows affected) rolls
/// back the whole batch: no ledger row, no watermark advance, no receipt.
#[tokio::test]
async fn r2_c2_zero_row_update_rolls_back_batch() -> Result<()> {
    let env = r2_env("r2c2", "pipe_r2c2").await?;
    let qopt = quote_qualified_pg_table(&env.fixture.schema, "opt_items")?;
    let schema_q = quote_pg_identifier(&env.fixture.schema)?;
    env.client()
        .await?
        .batch_execute(&format!(
            "INSERT INTO {qopt} (\"id\", \"label\", \"note\") VALUES (1, 'before', 'n');
             CREATE FUNCTION {schema_q}.\"skip_update\"() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END; $$;
             CREATE TRIGGER \"tr_skip_update\" BEFORE UPDATE ON {qopt} FOR EACH ROW EXECUTE FUNCTION {schema_q}.\"skip_update\"();"
        ))
        .await?;
    let mut values = IndexMap::new();
    values.insert("id".into(), SyncValue::I64(1));
    values.insert("label".into(), SyncValue::String("after".into()));
    values.insert("note".into(), SyncValue::String("n2".into()));
    let change = ChangeRow {
        table_name: "opt_items".into(),
        op_type: OpType::Update,
        pk_values: vec![SyncValue::I64(1)],
        values,
    };
    let batch = ApplyBatch::new(
        env.scope.clone(),
        vec![make_one_way_event(
            &env.scope,
            81,
            "opt_items",
            OpType::Update,
            Some(single_pk(1)),
            Some(single_pk(1)),
        )],
        vec![mapping("opt_items", single_pk(1), change, vec![81])],
    )?;
    let ctx = env.ctx.apply_context().clone();
    assert!(
        env.applier
            .apply_one_way_fenced(&ctx, &batch)
            .await
            .is_err()
    );
    assert!(
        env.ledger().await?.is_empty(),
        "skipped UPDATE must not record dedup"
    );
    assert_eq!(env.watermark().await?, 0);
    let label: String = env
        .client()
        .await?
        .query_one(
            &format!("SELECT \"label\" FROM {qopt} WHERE \"id\" = 1"),
            &[],
        )
        .await?
        .get(0);
    assert_eq!(label, "before");
    env.fixture.cleanup().await
}

/// Checklist 4: absence is observed and written in ONE serializable transaction. A second real
/// connection inserting the same key concurrently makes the apply wait on the key and then fail as
/// a whole: no ledger row, the concurrent row survives.
#[tokio::test]
async fn r2_c4_concurrent_same_key_insert_during_first_touch_rolls_back() -> Result<()> {
    let env = r2_env("r2c4", "pipe_r2c4").await?;
    let qparents = quote_qualified_pg_table(&env.fixture.schema, "parents")?;
    let policy = r2_policy(
        ConflictDetectType::UseVersion,
        ConflictResolveType::NodePriority,
        R2_MYSQL,
    );
    let batch = r2_batch(
        &env.scope,
        vec![r2_first_touch_insert(&env.scope, 91, 97, "inbound", 1)?],
        vec![mapping(
            "parents",
            single_pk(97),
            parent_change(OpType::Insert, 97, "inbound", 1),
            vec![91],
        )],
        "parents",
        policy,
    )?;
    let mut other = env.fixture.pool.get_client_with_reconnect().await?;
    let other_tx = other.transaction().await?;
    other_tx
        .execute(
            &format!(
                "INSERT INTO {qparents} (\"id\", \"name\", \"score\") VALUES (97, 'concurrent', 7)"
            ),
            &[],
        )
        .await?;

    let applier = env.applier.clone();
    let ctx = env.ctx.clone();
    let apply = tokio::spawn(async move { applier.apply_bidirectional_batch(&ctx, &batch).await });
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    assert!(
        !apply.is_finished(),
        "inbound insert must wait on the concurrently inserted key"
    );
    other_tx.commit().await?;
    let res = apply.await?;
    assert!(
        res.is_err(),
        "apply must fail once the concurrent key commits: {res:?}"
    );
    assert!(env.ledger().await?.is_empty());
    assert_eq!(env.parent(97).await?, Some(("concurrent".into(), 7)));
    env.fixture.cleanup().await
}

#[tokio::test]
async fn pg_target_applier_rejects_empty_and_mismatched_node_ids_fail_closed() -> Result<()> {
    let fixture = IsolatedPgApplierFixture::new("node_id_reject").await?;
    let pipeline_id = "pipe_node_id_reject";
    let mysql_node = "mysql_src";
    let pg_node = "pg_tgt";
    let holder_id = "holder-node-id";
    let mysql_gen = 5_u64;
    let pg_gen = 11_u64;
    let lease_epoch = 1_u64;

    fixture.seed_outbox_meta(pg_gen).await?;
    fixture.register_capture_layouts(pg_gen).await?;

    let pg_client = fixture.pool.get_client_with_reconnect().await?;
    let qstate = quote_qualified_pg_table(&fixture.schema, PIPELINE_STATE_TABLE)?;
    let qapplied = quote_qualified_pg_table(&fixture.schema, APPLIED_EVENTS_TABLE)?;
    let qdlq = quote_qualified_pg_table(&fixture.schema, DEAD_LETTER_TABLE)?;
    let qaudit = quote_qualified_pg_table(&fixture.schema, CONFLICT_AUDIT_TABLE)?;
    let qparents = quote_qualified_pg_table(&fixture.schema, "parents")?;
    let qcand = quote_qualified_pg_table(&fixture.schema, CONFLICT_CANDIDATES_TABLE)?;
    let qoutbox = quote_qualified_pg_table(&fixture.schema, OUTBOX_TABLE)?;
    let qrow_state = quote_qualified_pg_table(&fixture.schema, ROW_STATE_TABLE)?;

    // 1. Constructor rejects empty / whitespace / >128-byte UTF-8 / NUL target_node_id.
    let over_128 = "a".repeat(129);
    let over_128_utf8 = "节".repeat(43);
    for bad in [
        "",
        "   ",
        " pg",
        "pg ",
        "pg\0x",
        over_128.as_str(),
        over_128_utf8.as_str(),
    ] {
        assert!(matches!(
            PgTargetApplier::new(fixture.pool.clone(), bad, holder_id, vec![]),
            Err(SyncError::ConfigurationError(_))
        ));
    }

    let applier = fixture
        .build_applier(pipeline_id, pg_node, holder_id)
        .await?;
    applier.ensure_applier_tables().await?;

    let scope = EventScope {
        pipeline_id: pipeline_id.into(),
        source_node_id: mysql_node.into(),
        source_generation: mysql_gen,
    };
    let ctx = ApplyContext {
        scope: scope.clone(),
        lease_epoch: LeaseEpoch(lease_epoch),
    };
    let proof_key = AuditKey::for_pipeline(b"0123456789abcdef0123456789abcdef", pipeline_id)?;
    let bidi_ctx = BidirectionalApplyContext::new(ctx.clone(), pg_node.into())?
        .with_target_authority(pg_gen, proof_key.clone())?;
    let policy = ConflictPolicy {
        detect_type: ConflictDetectType::UseChangedData,
        resolve_type: ConflictResolveType::NodePriority,
        node_priority: NodePriority {
            preferred_node: mysql_node.into(),
        },
        max_clock_skew_ms: None,
    };

    let one_way_ev = OutboxEvent {
        event_id: 1,
        source_generation: mysql_gen,
        origin_node_id: None,
        table_name: "parents".into(),
        op_type: OpType::Insert,
        old_pk: None,
        new_pk: Some(single_pk(10)),
        old_row_payload: None,
        new_row_payload: None,
        causality: None,
        created_at: Utc::now(),
    };
    let one_way_batch = ApplyBatch::new(
        scope.clone(),
        vec![one_way_ev.clone()],
        vec![mapping(
            "parents",
            single_pk(10),
            parent_change(OpType::Insert, 10, "p10", 10),
            vec![1],
        )],
    )?;
    let bidi_ev = make_bidi_event(
        &scope,
        pg_node,
        pg_gen,
        2,
        20,
        "p20",
        20,
        0,
        1,
        vec![0, 1, 2],
    )?;
    let bidi_batch = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope.clone(),
            vec![bidi_ev.clone()],
            vec![mapping(
                "parents",
                single_pk(20),
                parent_change(OpType::Update, 20, "p20", 20),
                vec![2],
            )],
        )?,
        policy_version: 1,
        policies: BTreeMap::from([("parents".into(), policy.clone())]),
    };

    // 2. Insert sync_pipeline_state using DEFAULT '' for target_node_id and test all target paths fail closed.
    pg_client
        .execute(
            &format!(
                "INSERT INTO {qstate} (\"pipeline_id\", \"source_node_id\", \"source_generation\", \"lease_epoch\", \"holder_id\")
                 VALUES ($1, $2, $3::text::numeric, $4, $5)"
            ),
            &[&pipeline_id, &mysql_node, &mysql_gen.to_string(), &(lease_epoch as i64), &holder_id],
        )
        .await?;

    for bad_label in ["DEFAULT ''", "mismatched 'other_pg'"] {
        if bad_label.starts_with("mismatched") {
            pg_client
                .execute(
                    &format!(
                        "UPDATE {qstate} SET \"target_node_id\" = 'other_pg'
                         WHERE \"pipeline_id\" = $1 AND \"source_node_id\" = $2"
                    ),
                    &[&pipeline_id, &mysql_node],
                )
                .await?;
        }

        assert!(
            matches!(
                applier.apply_one_way_fenced(&ctx, &one_way_batch).await,
                Err(SyncError::LeaseLost(_))
            ),
            "{bad_label}: apply_one_way_fenced must reject"
        );
        assert!(
            matches!(
                applier
                    .apply_bidirectional_with_live_observation(&bidi_ctx, &bidi_batch, None)
                    .await,
                Err(SyncError::LeaseLost(_))
            ),
            "{bad_label}: apply_bidirectional_with_live_observation must reject"
        );
        assert!(
            matches!(
                applier.advance_lease_epoch(&scope, holder_id).await,
                Err(SyncError::LeaseLost(_))
            ),
            "{bad_label}: advance_lease_epoch must reject without overwriting target_node_id"
        );
        assert!(
            matches!(
                applier.event_watermark(pipeline_id).await,
                Err(SyncError::LeaseLost(_))
            ),
            "{bad_label}: event_watermark must reject"
        );
        assert!(
            matches!(
                applier
                    .write_dead_letter(&ctx, &bidi_ev, &SyncError::ConflictPending("dlq".into()))
                    .await,
                Err(SyncError::LeaseLost(_))
            ),
            "{bad_label}: write_dead_letter must reject"
        );
        let audit_rec = ConflictAuditRecord {
            resolution_id: [0x55; 32],
            pipeline_id: pipeline_id.into(),
            table_name: "parents".into(),
            keys: vec![ConflictAuditKey {
                redacted_key_id: proof_key.redact("parents", &single_pk(20).encode()?),
                candidates: BTreeMap::from([(
                    mysql_node.into(),
                    RowVersion {
                        generation: mysql_gen,
                        version: 2,
                    },
                )]),
            }],
            policy_version: 1,
            policy: policy.clone(),
            conflict_type: ConflictType::ConcurrentUpdate,
            resolution: ConflictResolution::PendingManual,
            state: ConflictAuditState::Pending,
            operator: None,
            recorded_at: Utc::now(),
            updated_at: Utc::now(),
        };
        assert!(
            matches!(
                applier.write_conflict_audit(&bidi_ctx, &audit_rec).await,
                Err(SyncError::LeaseLost(_))
            ),
            "{bad_label}: write_conflict_audit must reject"
        );

        let p_cnt: i64 = pg_client
            .query_one(&format!("SELECT COUNT(*) FROM {qparents}"), &[])
            .await?
            .get(0);
        let a_cnt: i64 = pg_client
            .query_one(&format!("SELECT COUNT(*) FROM {qapplied}"), &[])
            .await?
            .get(0);
        let d_cnt: i64 = pg_client
            .query_one(&format!("SELECT COUNT(*) FROM {qdlq}"), &[])
            .await?
            .get(0);
        let au_cnt: i64 = pg_client
            .query_one(&format!("SELECT COUNT(*) FROM {qaudit}"), &[])
            .await?
            .get(0);
        assert_eq!(
            (p_cnt, a_cnt, d_cnt, au_cnt),
            (0, 0, 0, 0),
            "{bad_label} must leave zero side effects"
        );
    }

    // 3. Seed valid target_node_id, then test empty / mismatched origin_node_id & candidate / outbox rejections.
    fixture
        .seed_pipeline_fence(
            pipeline_id,
            mysql_node,
            pg_node,
            mysql_gen,
            lease_epoch,
            holder_id,
        )
        .await?;

    // Empty / loopback / rogue origin_node_id on bidirectional apply must fail closed with zero side effects.
    for bad_origin in [
        None,
        Some("".to_owned()),
        Some(pg_node.to_owned()),
        Some("rogue_node".to_owned()),
    ] {
        let mut ev = bidi_ev.clone();
        ev.origin_node_id = bad_origin.clone();
        let batch = BidirectionalApplyBatch {
            batch: ApplyBatch::new(scope.clone(), vec![ev], bidi_batch.batch.changes().to_vec())?,
            policy_version: 1,
            policies: BTreeMap::from([("parents".into(), policy.clone())]),
        };
        let res = applier
            .apply_bidirectional_with_live_observation(&bidi_ctx, &batch, None)
            .await;
        assert!(res.is_err(), "origin {bad_origin:?} must fail closed");
    }

    // write_dead_letter rejects Some("") and >128-byte origin_node_id with zero DLQ side effects.
    for bad_origin in [Some("".to_owned()), Some("x".repeat(129))] {
        let mut ev = bidi_ev.clone();
        ev.origin_node_id = bad_origin;
        assert!(matches!(
            applier
                .write_dead_letter(&ctx, &ev, &SyncError::ConflictPending("bad origin".into()))
                .await,
            Err(SyncError::InvalidEventOrigin(_))
        ));
    }
    assert_eq!(
        pg_client
            .query_one(&format!("SELECT COUNT(*) FROM {qdlq}"), &[])
            .await?
            .get::<_, i64>(0),
        0
    );

    // write_conflict_audit rejects mismatched context target_node_id.
    let wrong_target_ctx = BidirectionalApplyContext::new(ctx.clone(), "other_pg".into())?
        .with_target_authority(pg_gen, proof_key.clone())?;
    let audit_rec = ConflictAuditRecord {
        resolution_id: [0x66; 32],
        pipeline_id: pipeline_id.into(),
        table_name: "parents".into(),
        keys: vec![ConflictAuditKey {
            redacted_key_id: proof_key.redact("parents", &single_pk(20).encode()?),
            candidates: BTreeMap::from([(
                mysql_node.into(),
                RowVersion {
                    generation: mysql_gen,
                    version: 2,
                },
            )]),
        }],
        policy_version: 1,
        policy: policy.clone(),
        conflict_type: ConflictType::ConcurrentUpdate,
        resolution: ConflictResolution::PendingManual,
        state: ConflictAuditState::Pending,
        operator: None,
        recorded_at: Utc::now(),
        updated_at: Utc::now(),
    };
    assert!(matches!(
        applier
            .write_conflict_audit(&wrong_target_ctx, &audit_rec)
            .await,
        Err(SyncError::LeaseLost(_))
    ));
    assert_eq!(
        pg_client
            .query_one(&format!("SELECT COUNT(*) FROM {qaudit}"), &[])
            .await?
            .get::<_, i64>(0),
        0
    );

    // inspect_pending_repairs rejects candidate row with empty target_node_id / mismatched target_node_id.
    let fp = MappingFingerprint([0x11; 32]);
    let zero_bl = encode_peer_baseline(0, 0, fp, PeerImageEvidence::absent_digest());
    pg_client
        .execute(
            &format!(
                "INSERT INTO {qcand} (
                    \"pipeline_id\", \"resolution_id\", \"table_name\", \"key_payload\",
                    \"source_node_id\", \"source_generation\", \"source_event_id\", \"source_version\",
                    \"target_node_id\", \"target_generation\", \"target_version\", \"policy_version\",
                    \"resolution_outcome\", \"winning_peer_baseline\", \"audit_state\"
                 ) VALUES ($1, $2, 'parents', $3, $4, 5, 1, 1, '', 11, 1, 1, 'PendingManual', $5, 'Pending')"
            ),
            &[
                &pipeline_id,
                &[0x77_u8; 32].as_slice(),
                &single_pk(20).encode()?.as_slice(),
                &mysql_node,
                &zero_bl.as_slice(),
            ],
        )
        .await?;
    assert!(matches!(
        applier.inspect_pending_repairs(pipeline_id).await,
        Err(SyncError::LeaseLost(_))
    ));
    pg_client
        .execute(&format!("DELETE FROM {qcand}"), &[])
        .await?;

    // UseTimestamp + NewerWins rejects sync_outbox row with DEFAULT '' origin_node_id / peer_node_id.
    let bad_outbox_id: i64 = pg_client
        .query_one(
            &format!(
                "INSERT INTO {qoutbox} (\"table_name\", \"op_type\", \"capture_generation\", \"created_at\")
                 VALUES ('parents', 'U', $1::text::numeric(20,0), NOW()) RETURNING \"id\""
            ),
            &[&pg_gen.to_string()],
        )
        .await?
        .get(0);
    pg_client
        .execute(
            &format!(
                "INSERT INTO {qparents} (\"id\", \"name\", \"score\") VALUES (50, 'pg_ts', 50)"
            ),
            &[],
        )
        .await?;
    let shared_base = parent_row_payload(50, "shared_base", 10)?;
    let shared_digest = shared_base.digest(RowPayloadLimits::UNBOUNDED)?;
    pg_client
        .execute(
            &format!(
                "INSERT INTO {qrow_state} (\"pipeline_id\", \"table_name\", \"key_payload\", \"source_generation\", \"local_version\", \"peer_baseline\")
                 VALUES ($1, 'parents', $2, $3::text::numeric(20,0), $4, $5)"
            ),
            &[
                &pipeline_id,
                &single_pk(50).encode()?.as_slice(),
                &pg_gen.to_string(),
                &bad_outbox_id,
                &encode_peer_baseline(mysql_gen, 1, fp, shared_digest).as_slice(),
            ],
        )
        .await?;
    let ts_policy = ConflictPolicy {
        detect_type: ConflictDetectType::UseTimestamp,
        resolve_type: ConflictResolveType::NewerWins,
        node_priority: NodePriority {
            preferred_node: mysql_node.into(),
        },
        max_clock_skew_ms: Some(5_000),
    };
    let ts_ev = make_bidi_event(
        &scope,
        pg_node,
        pg_gen,
        51,
        50,
        "mysql_ts",
        50,
        1,
        2,
        vec![1],
    )?;
    let ts_batch = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope,
            vec![ts_ev],
            vec![mapping(
                "parents",
                single_pk(50),
                parent_change(OpType::Update, 50, "mysql_ts", 50),
                vec![51],
            )],
        )?,
        policy_version: 1,
        policies: BTreeMap::from([("parents".into(), ts_policy)]),
    };
    let ts_res = applier
        .apply_bidirectional_with_live_observation(
            &bidi_ctx,
            &ts_batch,
            Some(ClockEvidence {
                observed_skew_ms: 10,
                common_fractional_digits: 0,
            }),
        )
        .await;
    assert!(
        matches!(ts_res, Err(SyncError::InvalidEventOrigin(_))),
        "UseTimestamp lookup on empty-origin outbox row must fail closed: {ts_res:?}"
    );
    assert_eq!(
        pg_client
            .query_one(&format!("SELECT COUNT(*) FROM {qapplied}"), &[])
            .await?
            .get::<_, i64>(0),
        0
    );

    fixture.cleanup().await?;
    Ok(())
}

/// P2-1 Test 1: Holding MySQL `sync_pipeline_state FOR UPDATE` on a second MySQL connection must
/// NOT cause `complete_repair_with_live_mysql` to hold PG `sync_outbox_meta` or
/// `sync_pipeline_state` locks while waiting on MySQL.
#[tokio::test]
async fn p2_1_complete_repair_does_not_hold_pg_locks_while_waiting_on_mysql() -> Result<()> {
    let fixture = IsolatedPgApplierFixture::new("p21lock").await?;
    let pipeline_id = "pipe_p21_lock";
    let mysql_node = "mysql_src";
    let pg_node = "pg_tgt";
    let holder_id = "holder_p21_lock";
    let mysql_gen = 5_u64;
    let pg_gen = 9_u64;
    let reverse_epoch = 7_u64;

    fixture
        .seed_pipeline_fence(pipeline_id, mysql_node, pg_node, mysql_gen, 1, holder_id)
        .await?;
    fixture.seed_outbox_meta(pg_gen).await?;
    fixture.register_capture_layouts(pg_gen).await?;

    let audit_key = AuditKey::for_pipeline(b"p21_lock_audit_key_0000000000001", pipeline_id)?;
    let applier = fixture
        .build_applier(pipeline_id, pg_node, holder_id)
        .await?
        .with_audit_key(audit_key.clone());
    applier.ensure_applier_tables().await?;
    let scope = EventScope {
        pipeline_id: pipeline_id.into(),
        source_node_id: mysql_node.into(),
        source_generation: mysql_gen,
    };
    let bidi_ctx = BidirectionalApplyContext::new(
        ApplyContext {
            scope: scope.clone(),
            lease_epoch: LeaseEpoch(1),
        },
        pg_node.into(),
    )?
    .with_target_authority(pg_gen, audit_key.clone())?;

    let pg_client = fixture.pool.get_client_with_reconnect().await?;
    let qparents = quote_qualified_pg_table(&fixture.schema, "parents")?;
    let qrow_state = quote_qualified_pg_table(&fixture.schema, ROW_STATE_TABLE)?;
    let qstate = quote_qualified_pg_table(&fixture.schema, PIPELINE_STATE_TABLE)?;
    let qmeta = quote_qualified_pg_table(&fixture.schema, OUTBOX_META_TABLE)?;
    let qcand = quote_qualified_pg_table(&fixture.schema, CONFLICT_CANDIDATES_TABLE)?;
    let qaudit = quote_qualified_pg_table(&fixture.schema, CONFLICT_AUDIT_TABLE)?;
    let fp = MappingFingerprint([0x11; 32]);

    let base_payload = parent_row_payload(2, "shared_base", 10)?;
    let base_digest = base_payload.digest(RowPayloadLimits::UNBOUNDED)?;
    pg_client
        .execute(
            &format!("INSERT INTO {qparents} (\"id\", \"name\", \"score\") VALUES (2, 'pg_winner_val', 55)"),
            &[],
        )
        .await?;
    pg_client
        .execute(
            &format!(
                "INSERT INTO {qrow_state} (\"pipeline_id\", \"table_name\", \"key_payload\", \"source_generation\", \"local_version\", \"peer_baseline\")
                 VALUES ($1, 'parents', $2, $3::text::numeric(20,0), 2, $4)"
            ),
            &[
                &pipeline_id,
                &single_pk(2).encode()?.as_slice(),
                &pg_gen.to_string(),
                &encode_peer_baseline(mysql_gen, 1, fp, base_digest).as_slice(),
            ],
        )
        .await?;

    let policy = ConflictPolicy {
        detect_type: ConflictDetectType::UseVersion,
        resolve_type: ConflictResolveType::NodePriority,
        node_priority: NodePriority {
            preferred_node: pg_node.into(),
        },
        max_clock_skew_ms: None,
    };
    let ev = make_bidi_event(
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
    let batch = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope.clone(),
            vec![ev],
            vec![mapping(
                "parents",
                single_pk(2),
                parent_change(OpType::Update, 2, "mysql_loser_val", 77),
                vec![103],
            )],
        )?,
        policy_version: 1,
        policies: BTreeMap::from([("parents".into(), policy)]),
    };
    let apply_res = applier
        .apply_bidirectional_fenced(&bidi_ctx, &batch, None)
        .await?;
    assert_eq!(apply_res.held_conflict_event_ids(), &[103]);
    let cand = applier
        .inspect_pending_repairs(pipeline_id)
        .await?
        .into_iter()
        .find(|c| c.source_event_id == 103)
        .context("expected Repairing candidate for event 103")?;

    let token = unique_token()?;
    let repair_mysql_db = format!("bifrost_m3_p21lock_{token}");
    let local = PocDbConfig::from_env();
    let mysql_root = local.mysql_root_pool();
    let outcome: Result<()> = async {
        {
            let mut mc = mysql_root.get_conn().await?;
            mc.query_drop(format!("CREATE DATABASE `{repair_mysql_db}`"))
                .await?;
            for stmt in create_target_system_tables_sql(&repair_mysql_db)? {
                mc.query_drop(stmt).await?;
            }
            for stmt in MySql55Dialect.create_bidirectional_system_tables_sql(&repair_mysql_db)? {
                mc.query_drop(stmt).await?;
            }
            mc.query_drop(format!(
                "CREATE TABLE `{repair_mysql_db}`.`parents` (
                    `id` BIGINT NOT NULL PRIMARY KEY,
                    `name` VARCHAR(128) NOT NULL,
                    `score` BIGINT NOT NULL
                 ) ENGINE=InnoDB"
            ))
            .await?;
            mc.exec_drop(
                format!(
                    "INSERT INTO `{repair_mysql_db}`.`sync_pipeline_state`
                     (`pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, `lease_epoch`, `holder_id`, `fence_seq`, `updated_at`)
                     VALUES (?, ?, ?, ?, ?, '', 1, UTC_TIMESTAMP())"
                ),
                (pipeline_id, pg_node, mysql_node, pg_gen, reverse_epoch),
            )
            .await?;
            mc.query_drop(format!(
                "INSERT INTO `{repair_mysql_db}`.`parents` (`id`, `name`, `score`)
                 VALUES (2, 'pg_winner_val', 55)"
            ))
            .await?;
        }

        let mut mysql_node_cfg = r2_mysql_probe_config();
        mysql_node_cfg.database = repair_mysql_db.clone();
        let expected_mysql =
            MySqlEndpointIdentity::inspect_live(&mysql_node_cfg, &repair_mysql_db, mysql_node)
                .await?;
        let reverse_ctx = ApplyContext {
            scope: EventScope {
                pipeline_id: pipeline_id.into(),
                source_node_id: pg_node.into(),
                source_generation: pg_gen,
            },
            lease_epoch: LeaseEpoch(reverse_epoch),
        };
        let pg_win_digest =
            parent_row_payload(2, "pg_winner_val", 55)?.digest(RowPayloadLimits::UNBOUNDED)?;
        {
            let mut mconn = mysql_root.get_conn().await?;
            mconn.query_drop(format!("USE `{repair_mysql_db}`")).await?;
            seed_mysql_capture_version(
                &mut mconn,
                &repair_mysql_db,
                &single_pk(2),
                mysql_gen,
                2,
                encode_peer_baseline(pg_gen, 2, fp, pg_win_digest),
            )
            .await?;
        }

        // Hold MySQL `sync_pipeline_state FOR UPDATE` on a second MySQL connection.
        let mut mconn_blocker = mysql_root.get_conn().await?;
        mconn_blocker
            .query_drop(format!("USE `{repair_mysql_db}`"))
            .await?;
        mconn_blocker.query_drop("START TRANSACTION").await?;
        let locked_seq: Option<u64> = mconn_blocker
            .exec_first(
                format!(
                    "SELECT `fence_seq` FROM `{repair_mysql_db}`.`sync_pipeline_state`
                     WHERE BINARY `pipeline_id` = BINARY ? AND BINARY `source_node_id` = BINARY ?
                     FOR UPDATE"
                ),
                (pipeline_id, pg_node),
            )
            .await?;
        ensure!(locked_seq == Some(1));

        let mut mconn_repair = mysql_root.get_conn().await?;
        mconn_repair
            .query_drop(format!("USE `{repair_mysql_db}`"))
            .await?;
        let repair_conn_id: u64 = mconn_repair
            .query_first("SELECT CONNECTION_ID()")
            .await?
            .context("expected MySQL CONNECTION_ID()")?;
        let applier_task = applier.clone();
        let bidi_task = bidi_ctx.clone();
        let cfg_task = mysql_node_cfg.clone();
        let expected_task = expected_mysql.clone();
        let reverse_task = reverse_ctx.clone();
        let res_id = cand.resolution_id;
        let repair_handle = tokio::spawn(async move {
            applier_task
                .complete_repair_with_live_mysql(
                    &bidi_task,
                    res_id,
                    &mut mconn_repair,
                    &cfg_task,
                    &expected_task,
                    &reverse_task,
                )
                .await
        });

        // Wait until `repair_handle` is genuinely blocked waiting on MySQL's `sync_pipeline_state` lock.
        let mut probe_mysql = mysql_root.get_conn().await?;
        let mut blocked = false;
        let mut last_proc: Option<(String, Option<String>, Option<String>)> = None;
        for _ in 0..80 {
            if repair_handle.is_finished() {
                let res = repair_handle.await.context("join repair task")?;
                anyhow::bail!(
                    "expected complete_repair_with_live_mysql to block on MySQL sync_pipeline_state FOR UPDATE, but it finished early with: {res:?}"
                );
            }
            let proc_row: Option<(String, Option<String>, Option<String>)> = probe_mysql
                .exec_first(
                    "SELECT COMMAND, STATE, INFO FROM INFORMATION_SCHEMA.PROCESSLIST WHERE ID = ?",
                    (repair_conn_id,),
                )
                .await?;
            if let Some((ref cmd, _, Some(ref info))) = proc_row
                && (cmd == "Execute" || cmd == "Query")
                && info.contains("sync_pipeline_state")
                && info.contains("FOR UPDATE")
            {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                ensure!(
                    !repair_handle.is_finished(),
                    "expected complete_repair_with_live_mysql to remain blocked on MySQL lock"
                );
                blocked = true;
                break;
            }
            last_proc = proc_row;
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        ensure!(
            blocked,
            "expected complete_repair_with_live_mysql to block on MySQL sync_pipeline_state FOR UPDATE (last PROCESSLIST={last_proc:?})"
        );

        // Prove PG locks (`sync_pipeline_state`, `sync_outbox_meta`, `sync_pg_conflict_candidates`)
        // are NOT held while waiting on MySQL!
        let mut pg_probe = fixture.pool.get_client_with_reconnect().await?;
        let pg_tx = pg_probe.transaction().await?;
        let pg_state_seq: i64 = pg_tx
            .query_one(
                &format!(
                    "SELECT \"fence_seq\" FROM {qstate}
                     WHERE \"pipeline_id\" = $1 AND \"source_node_id\" = $2
                     FOR UPDATE NOWAIT"
                ),
                &[&pipeline_id, &mysql_node],
            )
            .await
            .context("PG sync_pipeline_state FOR UPDATE NOWAIT must succeed immediately while MySQL lock is held")?
            .get(0);
        ensure!(pg_state_seq > 0);
        let pg_meta_gen: String = pg_tx
            .query_one(
                &format!("SELECT \"source_generation\"::text FROM {qmeta} WHERE \"id\" = 1 FOR UPDATE NOWAIT"),
                &[],
            )
            .await
            .context("PG sync_outbox_meta FOR UPDATE NOWAIT must succeed immediately while MySQL lock is held")?
            .get(0);
        ensure!(pg_meta_gen == pg_gen.to_string());
        let pg_cand_state: String = pg_tx
            .query_one(
                &format!(
                    "SELECT \"audit_state\" FROM {qcand}
                     WHERE \"pipeline_id\" = $1 AND \"resolution_id\" = $2
                     FOR UPDATE NOWAIT"
                ),
                &[&pipeline_id, &cand.resolution_id.as_slice()],
            )
            .await
            .context("PG sync_pg_conflict_candidates FOR UPDATE NOWAIT must succeed immediately")?
            .get(0);
        ensure!(pg_cand_state == "Repairing");
        pg_tx.rollback().await?;

        // Release MySQL lock and verify `complete_repair_with_live_mysql` completes cleanly.
        mconn_blocker.query_drop("COMMIT").await?;
        repair_handle
            .await
            .context("join repair task")?
            .context("complete_repair_with_live_mysql should succeed once MySQL lock is released")?;

        let audit_state: String = pg_client
            .query_one(
                &format!(
                    "SELECT \"audit_state\" FROM {qaudit} WHERE \"pipeline_id\" = $1 AND \"source_event_id\" = 103"
                ),
                &[&pipeline_id],
            )
            .await?
            .get(0);
        ensure!(audit_state == "Converged");
        Ok(())
    }
    .await;

    {
        let mut mc = mysql_root.get_conn().await?;
        mc.query_drop(format!("DROP DATABASE IF EXISTS `{repair_mysql_db}`"))
            .await?;
    }
    mysql_root.disconnect().await?;
    outcome?;
    fixture.cleanup().await
}

/// P2-1 Test 2: Concurrent `complete_repair_with_live_mysql` and `PgAcker::ack_events` against the
/// same live MySQL + PG instances both follow `MySQL -> PostgreSQL` lock order and complete cleanly
/// with zero deadlock.
#[tokio::test]
async fn p2_1_concurrent_complete_repair_and_pg_acker_zero_deadlock() -> Result<()> {
    let fixture = IsolatedPgApplierFixture::new("p21ack").await?;
    let pipeline_id = "pipe_p21_ack";
    let mysql_node = "mysql_src";
    let pg_node = "pg_tgt";
    let holder_id = "holder_p21_ack";
    let mysql_gen = 5_u64;
    let pg_gen = 9_u64;

    fixture
        .seed_pipeline_fence(pipeline_id, mysql_node, pg_node, mysql_gen, 1, holder_id)
        .await?;
    fixture.seed_outbox_meta(pg_gen).await?;
    fixture.register_capture_layouts(pg_gen).await?;

    let audit_key = AuditKey::for_pipeline(b"p21_ack_audit_key_00000000000001", pipeline_id)?;
    let applier = fixture
        .build_applier(pipeline_id, pg_node, holder_id)
        .await?
        .with_audit_key(audit_key.clone());
    applier.ensure_applier_tables().await?;
    let scope = EventScope {
        pipeline_id: pipeline_id.into(),
        source_node_id: mysql_node.into(),
        source_generation: mysql_gen,
    };
    let bidi_ctx = BidirectionalApplyContext::new(
        ApplyContext {
            scope: scope.clone(),
            lease_epoch: LeaseEpoch(1),
        },
        pg_node.into(),
    )?
    .with_target_authority(pg_gen, audit_key.clone())?;

    let pg_client = fixture.pool.get_client_with_reconnect().await?;
    let qparents = quote_qualified_pg_table(&fixture.schema, "parents")?;
    let qrow_state = quote_qualified_pg_table(&fixture.schema, ROW_STATE_TABLE)?;
    let qoutbox = quote_qualified_pg_table(&fixture.schema, OUTBOX_TABLE)?;
    let qaudit = quote_qualified_pg_table(&fixture.schema, CONFLICT_AUDIT_TABLE)?;
    let qapplied = quote_qualified_pg_table(&fixture.schema, APPLIED_EVENTS_TABLE)?;
    let qschema = quote_pg_identifier(&fixture.schema)?;
    let fp = MappingFingerprint([0x11; 32]);

    let base_payload = parent_row_payload(2, "shared_base", 10)?;
    let base_digest = base_payload.digest(RowPayloadLimits::UNBOUNDED)?;
    pg_client
        .execute(
            &format!("INSERT INTO {qparents} (\"id\", \"name\", \"score\") VALUES (2, 'pg_winner_val', 55)"),
            &[],
        )
        .await?;
    pg_client
        .execute(
            &format!(
                "INSERT INTO {qrow_state} (\"pipeline_id\", \"table_name\", \"key_payload\", \"source_generation\", \"local_version\", \"peer_baseline\")
                 VALUES ($1, 'parents', $2, $3::text::numeric(20,0), 2, $4)"
            ),
            &[
                &pipeline_id,
                &single_pk(2).encode()?.as_slice(),
                &pg_gen.to_string(),
                &encode_peer_baseline(mysql_gen, 1, fp, base_digest).as_slice(),
            ],
        )
        .await?;

    // Seed `sync_pg_outbox_owner` and pending PG outbox rows so `PgLease` + `PgAcker::ack_events`
    // execute on real PG source tables.
    pg_client
        .batch_execute(&format!(
            "CREATE TABLE IF NOT EXISTS {qschema}.\"sync_pg_outbox_owner\" (
                \"id\" smallint PRIMARY KEY CHECK (\"id\" = 1),
                \"pipeline_id\" text NOT NULL,
                \"source_node_id\" text NOT NULL,
                \"peer_node_id\" text NOT NULL,
                \"source_generation\" numeric(20,0) NOT NULL
             );"
        ))
        .await?;
    pg_client
        .execute(
            &format!(
                "INSERT INTO {qschema}.\"sync_pg_outbox_owner\" (\"id\", \"pipeline_id\", \"source_node_id\", \"peer_node_id\", \"source_generation\")
                 VALUES (1, $1, $2, $3, $4::text::numeric(20,0))"
            ),
            &[&pipeline_id, &pg_node, &mysql_node, &pg_gen.to_string()],
        )
        .await?;
    for _ in 0..3 {
        pg_client
            .execute(
                &format!(
                    "INSERT INTO {qoutbox} (\"table_name\", \"op_type\", \"origin_node_id\", \"peer_node_id\", \"capture_generation\", \"status\", \"created_at\")
                     VALUES ('parents', 'I', $1, $2, $3::text::numeric(20,0), 0, NOW())"
                ),
                &[&pg_node, &mysql_node, &pg_gen.to_string()],
            )
            .await?;
    }

    let policy = ConflictPolicy {
        detect_type: ConflictDetectType::UseVersion,
        resolve_type: ConflictResolveType::NodePriority,
        node_priority: NodePriority {
            preferred_node: pg_node.into(),
        },
        max_clock_skew_ms: None,
    };
    let ev = make_bidi_event(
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
    let batch = BidirectionalApplyBatch {
        batch: ApplyBatch::new(
            scope.clone(),
            vec![ev],
            vec![mapping(
                "parents",
                single_pk(2),
                parent_change(OpType::Update, 2, "mysql_loser_val", 77),
                vec![103],
            )],
        )?,
        policy_version: 1,
        policies: BTreeMap::from([("parents".into(), policy)]),
    };
    let apply_res = applier
        .apply_bidirectional_fenced(&bidi_ctx, &batch, None)
        .await?;
    assert_eq!(apply_res.held_conflict_event_ids(), &[103]);
    let cand = applier
        .inspect_pending_repairs(pipeline_id)
        .await?
        .into_iter()
        .find(|c| c.source_event_id == 103)
        .context("expected Repairing candidate for event 103")?;

    let token = unique_token()?;
    let repair_mysql_db = format!("bifrost_m3_p21ack_{token}");
    let local = PocDbConfig::from_env();
    let mysql_root = local.mysql_root_pool();
    let outcome: Result<()> = async {
        {
            let mut mc = mysql_root.get_conn().await?;
            mc.query_drop(format!("CREATE DATABASE `{repair_mysql_db}`"))
                .await?;
            for stmt in create_target_system_tables_sql(&repair_mysql_db)? {
                mc.query_drop(stmt).await?;
            }
            for stmt in MySql55Dialect.create_bidirectional_system_tables_sql(&repair_mysql_db)? {
                mc.query_drop(stmt).await?;
            }
            mc.query_drop(format!(
                "CREATE TABLE `{repair_mysql_db}`.`parents` (
                    `id` BIGINT NOT NULL PRIMARY KEY,
                    `name` VARCHAR(128) NOT NULL,
                    `score` BIGINT NOT NULL
                 ) ENGINE=InnoDB"
            ))
            .await?;
            mc.exec_drop(
                format!(
                    "INSERT INTO `{repair_mysql_db}`.`sync_pipeline_state`
                     (`pipeline_id`, `source_node_id`, `target_node_id`, `source_generation`, `lease_epoch`, `holder_id`, `fence_seq`, `updated_at`)
                     VALUES (?, ?, ?, ?, 0, '', 1, UTC_TIMESTAMP())"
                ),
                (pipeline_id, pg_node, mysql_node, pg_gen),
            )
            .await?;
            mc.query_drop(format!(
                "INSERT INTO `{repair_mysql_db}`.`parents` (`id`, `name`, `score`)
                 VALUES (2, 'pg_winner_val', 55)"
            ))
            .await?;
            for eid in [1_u64, 2, 3] {
                mc.exec_drop(
                    format!(
                        "INSERT INTO `{repair_mysql_db}`.`sync_applied_events`
                         (`pipeline_id`, `source_node_id`, `source_generation`, `event_id`, `ack_ready`)
                         VALUES (?, ?, ?, ?, 1)"
                    ),
                    (pipeline_id, pg_node, pg_gen, eid),
                )
                .await?;
            }
        }

        let mut mysql_node_cfg = r2_mysql_probe_config();
        mysql_node_cfg.database = repair_mysql_db.clone();
        let mysql_connector = MySql55Connector::new(mysql_node_cfg.clone())?;
        mysql_connector.connect().await?;
        let expected_mysql =
            MySqlEndpointIdentity::inspect_live(&mysql_node_cfg, &repair_mysql_db, mysql_node)
                .await?;
        let pg_win_digest =
            parent_row_payload(2, "pg_winner_val", 55)?.digest(RowPayloadLimits::UNBOUNDED)?;
        {
            let mut mconn = mysql_root.get_conn().await?;
            mconn.query_drop(format!("USE `{repair_mysql_db}`")).await?;
            seed_mysql_capture_version(
                &mut mconn,
                &repair_mysql_db,
                &single_pk(2),
                mysql_gen,
                2,
                encode_peer_baseline(pg_gen, 2, fp, pg_win_digest),
            )
            .await?;
        }

        let reverse_scope = PgSourceScope {
            pipeline_id: pipeline_id.into(),
            source_node_id: pg_node.into(),
            peer_node_id: mysql_node.into(),
            source_generation: pg_gen,
        };
        let mut pg_lease =
            PgLease::acquire(&fixture.admin, &mysql_connector, reverse_scope).await?;
        let reverse_ctx = pg_lease.context().clone();

        let mut mconn_repair = mysql_root.get_conn().await?;
        mconn_repair
            .query_drop(format!("USE `{repair_mysql_db}`"))
            .await?;

        let events = [1_u64, 2, 3].map(|event_id| EventIdentity {
            source_generation: pg_gen,
            event_id,
        });
        let repair_fut = applier.complete_repair_with_live_mysql(
            &bidi_ctx,
            cand.resolution_id,
            &mut mconn_repair,
            &mysql_node_cfg,
            &expected_mysql,
            &reverse_ctx,
        );
        let ack_fut = async {
            let mut acker = PgAcker::new(&mut pg_lease);
            acker.ack_events(&events).await
        };
        let (repair_res, ack_res) = tokio::join!(repair_fut, ack_fut);
        repair_res.context("concurrent complete_repair_with_live_mysql must succeed")?;
        ack_res.context("concurrent PgAcker::ack_events must succeed")?;

        mysql_connector.close().await?;

        let audit_state: String = pg_client
            .query_one(
                &format!(
                    "SELECT \"audit_state\" FROM {qaudit} WHERE \"pipeline_id\" = $1 AND \"source_event_id\" = 103"
                ),
                &[&pipeline_id],
            )
            .await?
            .get(0);
        ensure!(audit_state == "Converged");

        let ack_ready: i16 = pg_client
            .query_one(
                &format!(
                    "SELECT \"ack_ready\" FROM {qapplied}
                     WHERE \"pipeline_id\" = $1 AND \"source_node_id\" = $2 AND \"event_id\" = 103"
                ),
                &[&pipeline_id, &mysql_node],
            )
            .await?
            .get(0);
        ensure!(ack_ready == 1);

        let acked_count: i64 = pg_client
            .query_one(
                &format!("SELECT COUNT(*) FROM {qoutbox} WHERE \"status\" = 1 AND \"id\" IN (1, 2, 3)"),
                &[],
            )
            .await?
            .get(0);
        ensure!(acked_count == 3);
        Ok(())
    }
    .await;

    {
        let mut mc = mysql_root.get_conn().await?;
        mc.query_drop(format!("DROP DATABASE IF EXISTS `{repair_mysql_db}`"))
            .await?;
    }
    mysql_root.disconnect().await?;
    outcome?;
    fixture.cleanup().await
}
