//! Milestone 0 MySQL 5.5.62 real-database PoC tests:
//! - Environment verification (version 5.5.62, InnoDB, utf8mb4, GET_LOCK single-lock semantics)
//! - Test A: Transaction consistency (ROLLBACK rolls back both business row and sync_outbox)
//! - Test B: Commit order vs AUTO_INCREMENT outbox ID visibility
//! - Test D: MySQL 5.5 Trigger conflict detection without overwriting business triggers
//! - Test E: Normal DML, ON DELETE/UPDATE CASCADE, ON DELETE SET NULL, TRUNCATE, LOAD DATA LOCAL INFILE

use std::path::PathBuf;
use std::sync::OnceLock;

use anyhow::{Context, Result};
use chrono::NaiveDate;
use mysql_async::prelude::*;
use mysql_async::{OptsBuilder, Pool, PoolConstraints, PoolOpts, WhiteListFsHandler};
use rust_decimal::Decimal;
use tokio::sync::Mutex;

use bifrost::poc::{
    PkComponent, PkPayload, PkTypeTag, PocDbConfig, TriggerInstallError, ack_outbox_events,
    inspect_table_triggers, install_outbox_triggers, poll_pending_outbox,
    uninstall_engine_triggers,
};

fn db_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

async fn reset_mysql_poc_tables(conn: &mut mysql_async::Conn) -> Result<()> {
    for table in [
        "poc_items",
        "poc_composite_items",
        "poc_parents",
        "poc_children_cascade",
        "poc_children_set_null",
        "poc_trigger_conflict",
    ] {
        uninstall_engine_triggers(conn, table).await?;
    }
    conn.query_drop("DELETE FROM poc_children_cascade").await?;
    conn.query_drop("DELETE FROM poc_children_set_null").await?;
    conn.query_drop("DELETE FROM poc_parents").await?;
    conn.query_drop("DELETE FROM poc_items").await?;
    conn.query_drop("DELETE FROM poc_composite_items").await?;
    conn.query_drop("DELETE FROM poc_trigger_conflict").await?;
    conn.query_drop("DELETE FROM sync_outbox").await?;
    Ok(())
}

#[tokio::test]
async fn poc_mysql55_env_version_utf8mb4_and_get_lock() -> Result<()> {
    let _guard = db_lock().lock().await;
    let cfg = PocDbConfig::from_env();
    let pool = cfg.mysql_pool();
    let mut conn = pool.get_conn().await.context("connect to MySQL 5.5.62")?;
    reset_mysql_poc_tables(&mut conn).await?;

    let (version, ping, cs_server, cs_db, engine, isolation): (
        String,
        i64,
        String,
        String,
        String,
        String,
    ) = conn
        .query_first(
            "SELECT VERSION(), 1, @@character_set_server, @@character_set_database, \
             @@default_storage_engine, @@tx_isolation",
        )
        .await?
        .context("empty version query")?;

    println!(
        "[MYSQL ENV] version={version} ping={ping} cs_server={cs_server} cs_db={cs_db} engine={engine} isolation={isolation}"
    );
    assert!(
        version.starts_with("5.5.62"),
        "expected MySQL 5.5.62, got {version}"
    );
    assert_eq!(ping, 1);
    assert_eq!(cs_server, "utf8mb4");
    assert_eq!(cs_db, "utf8mb4");
    assert_eq!(engine, "InnoDB");

    // Verify utf8mb4 4-byte characters round-trip from fixture file.
    let fixture_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/utf8mb4_samples.txt");
    let content = std::fs::read_to_string(&fixture_path)?;
    let ts = NaiveDate::from_ymd_opt(2026, 12, 3)
        .unwrap()
        .and_hms_opt(12, 0, 0)
        .unwrap();
    for (idx, line) in content.lines().enumerate() {
        let id = 90001u64 + idx as u64;
        conn.exec_drop(
            "INSERT INTO poc_items (id, name, amount, updated_at) VALUES (?, ?, ?, ?)",
            (id, line, Decimal::new(100, 2), ts),
        )
        .await?;
        let fetched: Option<String> = conn
            .exec_first("SELECT name FROM poc_items WHERE id = ?", (id,))
            .await?;
        assert_eq!(
            fetched.as_deref(),
            Some(line),
            "utf8mb4 round-trip mismatch for {line:?}"
        );
    }
    println!("[MYSQL ENV] utf8mb4 3-byte & 4-byte emoji fixture round-trip passed");

    // Empirically verify MySQL 5.5 GET_LOCK single-lock-per-connection caveat (SPEC Section 7.5).
    let mut lock_conn1 = pool.get_conn().await?;
    let mut lock_conn2 = pool.get_conn().await?;
    let g1: Option<i64> = lock_conn1
        .query_first("SELECT GET_LOCK('bifrost_poc_lock_1', 0)")
        .await?;
    assert_eq!(g1, Some(1), "conn1 should acquire lock_1");
    let g2_blocked: Option<i64> = lock_conn2
        .query_first("SELECT GET_LOCK('bifrost_poc_lock_1', 0)")
        .await?;
    assert_eq!(
        g2_blocked,
        Some(0),
        "conn2 must be blocked while conn1 holds lock_1"
    );

    // Acquiring a second named lock on the SAME connection in MySQL 5.5 silently releases lock_1!
    let g1_second: Option<i64> = lock_conn1
        .query_first("SELECT GET_LOCK('bifrost_poc_lock_2', 0)")
        .await?;
    assert_eq!(g1_second, Some(1));
    let g2_after_second: Option<i64> = lock_conn2
        .query_first("SELECT GET_LOCK('bifrost_poc_lock_1', 0)")
        .await?;
    println!(
        "[MYSQL ENV] GET_LOCK caveat verified: after conn1 acquired lock_2, conn2 acquiring lock_1 returned {g2_after_second:?} (1 = silently released in MySQL 5.5)"
    );
    assert_eq!(
        g2_after_second,
        Some(1),
        "MySQL 5.5 releases prior named lock when same connection calls GET_LOCK again"
    );

    let _: Option<i64> = lock_conn1
        .query_first("SELECT RELEASE_LOCK('bifrost_poc_lock_2')")
        .await?;
    let _: Option<i64> = lock_conn2
        .query_first("SELECT RELEASE_LOCK('bifrost_poc_lock_1')")
        .await?;

    drop(lock_conn1);
    drop(lock_conn2);
    drop(conn);
    pool.disconnect().await?;
    Ok(())
}

#[tokio::test]
async fn test_a_transaction_consistency_rollback() -> Result<()> {
    let _guard = db_lock().lock().await;
    let cfg = PocDbConfig::from_env();
    let pool = cfg.mysql_pool();
    let mut conn = pool.get_conn().await?;
    reset_mysql_poc_tables(&mut conn).await?;

    install_outbox_triggers(
        &mut conn,
        &cfg.mysql_database,
        "poc_items",
        &[("id", PkTypeTag::U64)],
    )
    .await?;

    let ts = NaiveDate::from_ymd_opt(2026, 12, 3)
        .unwrap()
        .and_hms_opt(12, 10, 0)
        .unwrap();

    // BEGIN -> INSERT business row (fires trigger -> INSERT sync_outbox) -> ROLLBACK
    let mut tx = conn
        .start_transaction(mysql_async::TxOpts::default())
        .await?;
    tx.exec_drop(
        "INSERT INTO poc_items (id, name, amount, updated_at) VALUES (?, ?, ?, ?)",
        (10001u64, "rolled-back-item", Decimal::new(4250, 2), ts),
    )
    .await?;
    let in_tx_outbox: u64 = tx
        .query_first("SELECT COUNT(*) FROM sync_outbox")
        .await?
        .unwrap_or(0);
    assert_eq!(
        in_tx_outbox, 1,
        "outbox row should be visible inside uncommitted transaction"
    );
    tx.rollback().await?;

    let biz_count: u64 = conn
        .exec_first("SELECT COUNT(*) FROM poc_items WHERE id = ?", (10001u64,))
        .await?
        .unwrap_or(0);
    let outbox_count: u64 = conn
        .query_first("SELECT COUNT(*) FROM sync_outbox")
        .await?
        .unwrap_or(0);
    assert_eq!(biz_count, 0, "business row must not exist after ROLLBACK");
    assert_eq!(
        outbox_count, 0,
        "outbox event must not exist after ROLLBACK"
    );

    // Control: COMMIT persists both atomically.
    let mut tx2 = conn
        .start_transaction(mysql_async::TxOpts::default())
        .await?;
    tx2.exec_drop(
        "INSERT INTO poc_items (id, name, amount, updated_at) VALUES (?, ?, ?, ?)",
        (10002u64, "committed-item", Decimal::new(9900, 2), ts),
    )
    .await?;
    tx2.commit().await?;

    let pending = poll_pending_outbox(&mut conn, 10).await?;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].table_name, "poc_items");
    assert_eq!(pending[0].op_type, "I");
    assert_eq!(
        pending[0].new_pk,
        Some(PkPayload::new(vec![PkComponent::U64(10002)]))
    );
    println!(
        "[TEST A PASS] ROLLBACK left biz_count=0 & outbox_count=0; COMMIT produced outbox event id={} pk=10002",
        pending[0].id
    );

    drop(conn);
    pool.disconnect().await?;
    Ok(())
}

#[tokio::test]
async fn test_b_commit_order_and_outbox_id_visibility() -> Result<()> {
    let _guard = db_lock().lock().await;
    let cfg = PocDbConfig::from_env();
    let pool = cfg.mysql_pool();
    let mut admin_conn = pool.get_conn().await?;
    reset_mysql_poc_tables(&mut admin_conn).await?;

    install_outbox_triggers(
        &mut admin_conn,
        &cfg.mysql_database,
        "poc_items",
        &[("id", PkTypeTag::U64)],
    )
    .await?;

    let ts = NaiveDate::from_ymd_opt(2026, 12, 3)
        .unwrap()
        .and_hms_opt(12, 20, 0)
        .unwrap();

    // Transaction A: starts first, allocates LOWER outbox AUTO_INCREMENT id, does NOT commit yet.
    let mut conn_a = pool.get_conn().await?;
    let mut tx_a = conn_a
        .start_transaction(mysql_async::TxOpts::default())
        .await?;
    tx_a.exec_drop(
        "INSERT INTO poc_items (id, name, amount, updated_at) VALUES (?, ?, ?, ?)",
        (20001u64, "tx-a-late-commit", Decimal::new(1000, 2), ts),
    )
    .await?;

    // Transaction B: starts second, allocates HIGHER outbox AUTO_INCREMENT id, COMMITS immediately.
    let mut conn_b = pool.get_conn().await?;
    let mut tx_b = conn_b
        .start_transaction(mysql_async::TxOpts::default())
        .await?;
    tx_b.exec_drop(
        "INSERT INTO poc_items (id, name, amount, updated_at) VALUES (?, ?, ?, ?)",
        (20002u64, "tx-b-early-commit", Decimal::new(2000, 2), ts),
    )
    .await?;
    tx_b.commit().await?;

    // Consumer polls pending queue while Transaction A is still uncommitted.
    let mut consumer = pool.get_conn().await?;
    let batch1 = poll_pending_outbox(&mut consumer, 50).await?;
    assert_eq!(
        batch1.len(),
        1,
        "only committed Transaction B must be visible"
    );
    assert_eq!(
        batch1[0].new_pk,
        Some(PkPayload::new(vec![PkComponent::U64(20002)]))
    );
    let id_b = batch1[0].id;
    ack_outbox_events(&mut consumer, &[id_b]).await?;

    // Now Transaction A finally commits.
    tx_a.commit().await?;

    // Consumer polls pending queue again using status=0 scan (NOT id > last_id).
    let batch2 = poll_pending_outbox(&mut consumer, 50).await?;
    assert_eq!(
        batch2.len(),
        1,
        "late-committing Transaction A must still be polled"
    );
    assert_eq!(
        batch2[0].new_pk,
        Some(PkPayload::new(vec![PkComponent::U64(20001)]))
    );
    let id_a = batch2[0].id;
    assert!(
        id_a < id_b,
        "expected Tx A outbox id ({id_a}) < Tx B outbox id ({id_b}) to prove out-of-order commit visibility"
    );
    ack_outbox_events(&mut consumer, &[id_a]).await?;

    let remaining = poll_pending_outbox(&mut consumer, 50).await?;
    assert!(remaining.is_empty());

    println!(
        "[TEST B PASS] Tx B (outbox id={id_b}) committed & ACKed first; Tx A (lower outbox id={id_a}) committed later and was still captured via status=0 scan"
    );

    drop(consumer);
    drop(conn_b);
    drop(conn_a);
    drop(admin_conn);
    pool.disconnect().await?;
    Ok(())
}

#[tokio::test]
async fn test_d_mysql_trigger_conflict_detection() -> Result<()> {
    let _guard = db_lock().lock().await;
    let cfg = PocDbConfig::from_env();
    let pool = cfg.mysql_pool();
    let mut conn = pool.get_conn().await?;
    reset_mysql_poc_tables(&mut conn).await?;

    let biz_trigger = "biz_existing_after_update";
    conn.query_drop(format!("DROP TRIGGER IF EXISTS `{biz_trigger}`"))
        .await?;
    conn.query_drop(format!(
        "CREATE TRIGGER `{biz_trigger}` AFTER UPDATE ON `poc_trigger_conflict` \
         FOR EACH ROW SET @biz_trigger_fired = NEW.id"
    ))
    .await?;

    let err = install_outbox_triggers(
        &mut conn,
        &cfg.mysql_database,
        "poc_trigger_conflict",
        &[("id", PkTypeTag::U64)],
    )
    .await
    .expect_err("installer must refuse to overwrite existing business AFTER UPDATE trigger");

    match &err {
        TriggerInstallError::BusinessTriggerConflict(info) => {
            assert_eq!(info.table, "poc_trigger_conflict");
            assert_eq!(info.timing, "AFTER");
            assert_eq!(info.event, "UPDATE");
            assert_eq!(info.existing_name, biz_trigger);
            assert!(info.existing_statement.contains("@biz_trigger_fired"));
            assert!(info.required_sync_sql.contains("INSERT INTO `sync_outbox`"));
            println!("[TEST D PASS] Conflict detected with diagnostic:\n{err}");
        }
        other => panic!("unexpected error variant: {other:?}"),
    }

    // Verify original business trigger is intact and NO engine triggers were partially installed.
    let triggers =
        inspect_table_triggers(&mut conn, &cfg.mysql_database, "poc_trigger_conflict").await?;
    assert_eq!(triggers.len(), 1);
    assert_eq!(triggers[0].trigger_name, biz_trigger);

    // Verify original business trigger still executes properly.
    conn.query_drop("SET @biz_trigger_fired = 0").await?;
    conn.query_drop("INSERT INTO poc_trigger_conflict (id, val) VALUES (1, 'v1')")
        .await?;
    conn.query_drop("UPDATE poc_trigger_conflict SET val = 'v2' WHERE id = 1")
        .await?;
    let fired_val: Option<i64> = conn.query_first("SELECT @biz_trigger_fired").await?;
    assert_eq!(
        fired_val,
        Some(1),
        "original business trigger must still execute"
    );

    conn.query_drop(format!("DROP TRIGGER IF EXISTS `{biz_trigger}`"))
        .await?;
    drop(conn);
    pool.disconnect().await?;
    Ok(())
}

#[tokio::test]
async fn test_e_fk_cascades_truncate_and_load_data() -> Result<()> {
    let _guard = db_lock().lock().await;
    let cfg = PocDbConfig::from_env();

    // Build a pool with WhiteListFsHandler allowing our fixture CSV for LOAD DATA LOCAL INFILE.
    let fixture_csv =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/load_data_sample.csv");
    let fixture_csv_str = fixture_csv
        .to_str()
        .context("fixture path is not valid UTF-8")?
        .to_string();
    let handler = WhiteListFsHandler::new([fixture_csv.clone()]);

    let constraints = PoolConstraints::new(1, 8).expect("valid constraints");
    let pool_opts = PoolOpts::default().with_constraints(constraints);
    let opts = OptsBuilder::default()
        .ip_or_hostname(&cfg.mysql_host)
        .tcp_port(cfg.mysql_port)
        .db_name(Some(&cfg.mysql_database))
        .user(Some(&cfg.mysql_user))
        .pass(Some(&cfg.mysql_password))
        .local_infile_handler(Some(handler))
        .pool_opts(pool_opts);
    let pool = Pool::new(opts);
    let mut conn = pool.get_conn().await?;
    reset_mysql_poc_tables(&mut conn).await?;

    install_outbox_triggers(
        &mut conn,
        &cfg.mysql_database,
        "poc_parents",
        &[("id", PkTypeTag::U64)],
    )
    .await?;
    install_outbox_triggers(
        &mut conn,
        &cfg.mysql_database,
        "poc_children_cascade",
        &[("id", PkTypeTag::U64)],
    )
    .await?;
    install_outbox_triggers(
        &mut conn,
        &cfg.mysql_database,
        "poc_children_set_null",
        &[("id", PkTypeTag::U64)],
    )
    .await?;
    install_outbox_triggers(
        &mut conn,
        &cfg.mysql_database,
        "poc_items",
        &[("id", PkTypeTag::U64)],
    )
    .await?;

    // 1. Normal INSERT / UPDATE / DELETE triggers
    conn.query_drop("INSERT INTO poc_parents (id, code, title) VALUES (500, 'P500', 'initial')")
        .await?;
    conn.query_drop("UPDATE poc_parents SET title = 'updated' WHERE id = 500")
        .await?;
    conn.query_drop("DELETE FROM poc_parents WHERE id = 500")
        .await?;
    let normal_ops: Vec<String> = conn
        .query("SELECT op_type FROM sync_outbox WHERE table_name = 'poc_parents' ORDER BY id")
        .await?;
    assert_eq!(normal_ops, vec!["I", "U", "D"]);
    conn.query_drop("DELETE FROM sync_outbox").await?;

    // 2. ON UPDATE CASCADE
    conn.query_drop(
        "INSERT INTO poc_parents (id, code, title) VALUES (501, 'P501', 'parent-cascade')",
    )
    .await?;
    conn.query_drop(
        "INSERT INTO poc_children_cascade (id, parent_id, note) VALUES (601, 501, 'child-1')",
    )
    .await?;
    conn.query_drop("DELETE FROM sync_outbox").await?;

    conn.query_drop("UPDATE poc_parents SET id = 511 WHERE id = 501")
        .await?;
    let cascaded_parent_id: Option<u32> = conn
        .query_first("SELECT parent_id FROM poc_children_cascade WHERE id = 601")
        .await?;
    assert_eq!(
        cascaded_parent_id,
        Some(511),
        "InnoDB ON UPDATE CASCADE must update child"
    );
    let on_update_cascade_parent_events: u64 = conn
        .query_first("SELECT COUNT(*) FROM sync_outbox WHERE table_name = 'poc_parents'")
        .await?
        .unwrap_or(0);
    let on_update_cascade_child_events: u64 = conn
        .query_first("SELECT COUNT(*) FROM sync_outbox WHERE table_name = 'poc_children_cascade'")
        .await?
        .unwrap_or(0);
    assert_eq!(on_update_cascade_parent_events, 1);
    assert_eq!(
        on_update_cascade_child_events, 0,
        "MySQL 5.5 ON UPDATE CASCADE does NOT fire child table triggers"
    );
    conn.query_drop("DELETE FROM sync_outbox").await?;

    // 3. ON DELETE CASCADE
    conn.query_drop("DELETE FROM poc_parents WHERE id = 511")
        .await?;
    let child_remaining: u64 = conn
        .query_first("SELECT COUNT(*) FROM poc_children_cascade WHERE id = 601")
        .await?
        .unwrap_or(0);
    assert_eq!(
        child_remaining, 0,
        "InnoDB ON DELETE CASCADE must delete child"
    );
    let on_delete_cascade_parent_events: u64 = conn
        .query_first("SELECT COUNT(*) FROM sync_outbox WHERE table_name = 'poc_parents'")
        .await?
        .unwrap_or(0);
    let on_delete_cascade_child_events: u64 = conn
        .query_first("SELECT COUNT(*) FROM sync_outbox WHERE table_name = 'poc_children_cascade'")
        .await?
        .unwrap_or(0);
    assert_eq!(on_delete_cascade_parent_events, 1);
    assert_eq!(
        on_delete_cascade_child_events, 0,
        "MySQL 5.5 ON DELETE CASCADE does NOT fire child table triggers"
    );
    conn.query_drop("DELETE FROM sync_outbox").await?;

    // 4. ON DELETE SET NULL
    conn.query_drop(
        "INSERT INTO poc_parents (id, code, title) VALUES (502, 'P502', 'parent-setnull')",
    )
    .await?;
    conn.query_drop(
        "INSERT INTO poc_children_set_null (id, parent_id, note) VALUES (602, 502, 'child-null')",
    )
    .await?;
    conn.query_drop("DELETE FROM sync_outbox").await?;

    conn.query_drop("DELETE FROM poc_parents WHERE id = 502")
        .await?;
    let child_parent_after_delete: Option<Option<u32>> = conn
        .query_first("SELECT parent_id FROM poc_children_set_null WHERE id = 602")
        .await?;
    assert_eq!(
        child_parent_after_delete,
        Some(None),
        "InnoDB ON DELETE SET NULL must null parent_id"
    );
    let on_delete_set_null_parent_events: u64 = conn
        .query_first("SELECT COUNT(*) FROM sync_outbox WHERE table_name = 'poc_parents'")
        .await?
        .unwrap_or(0);
    let on_delete_set_null_child_events: u64 = conn
        .query_first("SELECT COUNT(*) FROM sync_outbox WHERE table_name = 'poc_children_set_null'")
        .await?
        .unwrap_or(0);
    assert_eq!(on_delete_set_null_parent_events, 1);
    assert_eq!(
        on_delete_set_null_child_events, 0,
        "MySQL 5.5 ON DELETE SET NULL does NOT fire child table triggers"
    );
    conn.query_drop("DELETE FROM sync_outbox").await?;

    // 5. TRUNCATE TABLE
    conn.query_drop(
        "INSERT INTO poc_items (id, name, amount, updated_at) VALUES \
         (701, 'trunc-a', 1.0000, '2026-12-03 10:00:00'), \
         (702, 'trunc-b', 2.0000, '2026-12-03 10:00:00')",
    )
    .await?;
    conn.query_drop("DELETE FROM sync_outbox").await?;
    conn.query_drop("TRUNCATE TABLE poc_items").await?;
    let items_after_truncate: u64 = conn
        .query_first("SELECT COUNT(*) FROM poc_items")
        .await?
        .unwrap_or(0);
    let truncate_events: u64 = conn
        .query_first("SELECT COUNT(*) FROM sync_outbox WHERE table_name = 'poc_items'")
        .await?
        .unwrap_or(0);
    assert_eq!(items_after_truncate, 0);
    assert_eq!(
        truncate_events, 0,
        "MySQL 5.5 TRUNCATE TABLE does NOT fire DELETE triggers"
    );

    // 6. LOAD DATA LOCAL INFILE
    let escaped_path = fixture_csv_str.replace('\\', "\\\\").replace('\'', "\\'");
    conn.query_drop(format!(
        "LOAD DATA LOCAL INFILE '{escaped_path}' INTO TABLE poc_items \
         FIELDS TERMINATED BY ',' LINES TERMINATED BY '\\n' (id, name, amount, updated_at)"
    ))
    .await
    .context("LOAD DATA LOCAL INFILE failed")?;
    let loaded_rows: u64 = conn
        .query_first("SELECT COUNT(*) FROM poc_items")
        .await?
        .unwrap_or(0);
    let load_data_events: u64 = conn
        .query_first(
            "SELECT COUNT(*) FROM sync_outbox WHERE table_name = 'poc_items' AND op_type = 'I'",
        )
        .await?
        .unwrap_or(0);
    assert_eq!(loaded_rows, 3);
    assert_eq!(
        load_data_events, 3,
        "MySQL 5.5 LOAD DATA LOCAL INFILE MUST fire AFTER INSERT triggers per row"
    );

    println!(
        "[TEST E PASS] Trigger Matrix on MySQL 5.5.62:\n\
         - Normal INSERT/UPDATE/DELETE : FIRES (3/3)\n\
         - ON UPDATE CASCADE           : parent fires ({on_update_cascade_parent_events}), child DOES NOT FIRE ({on_update_cascade_child_events})\n\
         - ON DELETE CASCADE           : parent fires ({on_delete_cascade_parent_events}), child DOES NOT FIRE ({on_delete_cascade_child_events})\n\
         - ON DELETE SET NULL          : parent fires ({on_delete_set_null_parent_events}), child DOES NOT FIRE ({on_delete_set_null_child_events})\n\
         - TRUNCATE TABLE              : DOES NOT FIRE ({truncate_events})\n\
         - LOAD DATA LOCAL INFILE      : FIRES per row ({load_data_events}/3)"
    );

    drop(conn);
    pool.disconnect().await?;
    Ok(())
}
