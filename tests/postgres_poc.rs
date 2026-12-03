//! Milestone 0 PostgreSQL 18.7 & Dual-DB real-database PoC tests:
//! - Environment verification (PostgreSQL 18.7, UTF8, mirror schema, unique/FK parity, BIGINT UNSIGNED -> NUMERIC(20,0))
//! - Test C: Crash after target PG commit before source MySQL ACK (idempotent deduplication)
//! - Test F: Primary key changes (single PK, composite PK, unchanged update, PK change, delete+re-insert)
//! - Test G: Consistent InnoDB snapshot + concurrent INSERT/UPDATE/DELETE + incremental catch-up equivalence
//! - Test H: Connection recovery (killed connections/pool invalidation, abnormal exit, MySQL & PG restarts)

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::NaiveDate;
use mysql_async::prelude::*;
use rust_decimal::Decimal;
use tokio::sync::Mutex;

use bifrost::poc::{
    PkTypeTag, PocDbConfig, PocItemRow, ack_outbox_events, apply_composite_event_to_pg,
    apply_poc_item_event_to_pg, install_outbox_triggers, poll_pending_outbox,
    uninstall_engine_triggers,
};

fn db_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

async fn reset_both_dbs(
    mysql_conn: &mut mysql_async::Conn,
    pg_client: &mut deadpool_postgres::Object,
) -> Result<()> {
    for table in ["poc_items", "poc_composite_items", "poc_parents"] {
        uninstall_engine_triggers(mysql_conn, table).await?;
    }
    mysql_conn
        .query_drop("DELETE FROM poc_children_cascade")
        .await?;
    mysql_conn
        .query_drop("DELETE FROM poc_children_set_null")
        .await?;
    mysql_conn.query_drop("DELETE FROM poc_parents").await?;
    mysql_conn.query_drop("DELETE FROM poc_items").await?;
    mysql_conn
        .query_drop("DELETE FROM poc_composite_items")
        .await?;
    mysql_conn.query_drop("DELETE FROM sync_outbox").await?;

    pg_client
        .batch_execute(
            "DELETE FROM mirror.poc_children_cascade; \
             DELETE FROM mirror.poc_children_set_null; \
             DELETE FROM mirror.poc_parents; \
             DELETE FROM mirror.poc_items; \
             DELETE FROM mirror.poc_composite_items; \
             DELETE FROM mirror.sync_applied_events;",
        )
        .await?;
    Ok(())
}

async fn drain_poc_items_outbox(
    mysql_conn: &mut mysql_async::Conn,
    pg_client: &mut deadpool_postgres::Object,
    pipeline_id: &str,
    source_node_id: &str,
) -> Result<(usize, usize)> {
    let mut applied = 0usize;
    let mut deduped = 0usize;
    loop {
        let events = poll_pending_outbox(mysql_conn, 100).await?;
        if events.is_empty() {
            break;
        }
        for ev in &events {
            let newly_applied = match ev.table_name.as_str() {
                "poc_items" => {
                    apply_poc_item_event_to_pg(
                        mysql_conn,
                        pg_client,
                        pipeline_id,
                        source_node_id,
                        ev,
                    )
                    .await?
                }
                "poc_composite_items" => {
                    apply_composite_event_to_pg(
                        mysql_conn,
                        pg_client,
                        pipeline_id,
                        source_node_id,
                        ev,
                    )
                    .await?
                }
                other => bail!("unexpected table in outbox: {other}"),
            };
            if newly_applied {
                applied += 1;
            } else {
                deduped += 1;
            }
            ack_outbox_events(mysql_conn, &[ev.id]).await?;
        }
    }
    Ok((applied, deduped))
}

fn restart_docker_container(container_name: &str) -> Result<()> {
    let output = if cfg!(target_os = "windows") {
        Command::new("wsl.exe")
            .args([
                "-d",
                "Ubuntu-24.04",
                "-u",
                "root",
                "--",
                "docker",
                "restart",
                container_name,
            ])
            .output()
            .with_context(|| format!("failed to invoke wsl docker restart {container_name}"))?
    } else {
        Command::new("docker")
            .args(["restart", container_name])
            .output()
            .with_context(|| format!("failed to invoke docker restart {container_name}"))?
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("docker restart {container_name} failed: {stderr}");
    }
    Ok(())
}

async fn wait_for_mysql_ready(cfg: &PocDbConfig) -> Result<()> {
    let mut delay = Duration::from_millis(250);
    for _attempt in 0..30 {
        let pool = cfg.mysql_pool();
        if let Ok(mut conn) = pool.get_conn().await
            && let Ok(Some(1i64)) = conn.query_first("SELECT 1").await
        {
            drop(conn);
            let _ = pool.disconnect().await;
            return Ok(());
        }
        let _ = pool.disconnect().await;
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(2));
    }
    bail!("MySQL 5.5.62 did not recover within retry budget")
}

async fn wait_for_pg_ready(cfg: &PocDbConfig) -> Result<()> {
    let mut delay = Duration::from_millis(250);
    for _attempt in 0..30 {
        if let Ok(pool) = cfg.pg_pool()
            && let Ok(client) = pool.get().await
            && let Ok(row) = client.query_one("SELECT 1::int", &[]).await
            && row.get::<_, i32>(0) == 1
        {
            return Ok(());
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(2));
    }
    bail!("PostgreSQL 18.7 did not recover within retry budget")
}

#[tokio::test]
async fn poc_postgres18_env_version_constraints_and_bigint_unsigned() -> Result<()> {
    let _guard = db_lock().lock().await;
    let cfg = PocDbConfig::from_env();
    let mysql_pool = cfg.mysql_pool();
    let pg_pool = cfg.pg_pool()?;
    let mut mysql_conn = mysql_pool.get_conn().await?;
    let mut pg_client = pg_pool.get().await?;
    reset_both_dbs(&mut mysql_conn, &mut pg_client).await?;

    let row = pg_client
        .query_one(
            "SELECT version(), 1::int, current_setting('server_encoding'), current_database()",
            &[],
        )
        .await?;
    let version: String = row.get(0);
    let ping: i32 = row.get(1);
    let encoding: String = row.get(2);
    let db_name: String = row.get(3);
    println!("[PG ENV] version={version} ping={ping} encoding={encoding} db={db_name}");
    assert!(
        version.contains("PostgreSQL 18.7"),
        "expected PostgreSQL 18.7, got {version}"
    );
    assert_eq!(ping, 1);
    assert_eq!(encoding, "UTF8");

    // Verify unique constraint and FK cascade/set-null parity in mirror schema.
    pg_client
        .execute(
            "INSERT INTO mirror.poc_parents (id, code, title) VALUES ($1, $2, $3)",
            &[&1i64, &"U001", &"parent-cascade"],
        )
        .await?;
    let dup_err = pg_client
        .execute(
            "INSERT INTO mirror.poc_parents (id, code, title) VALUES ($1, $2, $3)",
            &[&2i64, &"U001", &"dup-code"],
        )
        .await;
    assert!(
        dup_err.is_err(),
        "unique constraint uq_poc_parents_code must reject duplicate code"
    );

    // Parent 1 -> poc_children_cascade (ON UPDATE CASCADE + ON DELETE CASCADE)
    pg_client
        .execute(
            "INSERT INTO mirror.poc_children_cascade (id, parent_id, note) VALUES ($1, $2, $3)",
            &[&11i64, &1i64, &"casc"],
        )
        .await?;
    pg_client
        .execute("UPDATE mirror.poc_parents SET id = 10 WHERE id = 1", &[])
        .await?;
    let casc_pid: i64 = pg_client
        .query_one(
            "SELECT parent_id FROM mirror.poc_children_cascade WHERE id = 11",
            &[],
        )
        .await?
        .get(0);
    assert_eq!(casc_pid, 10, "PG ON UPDATE CASCADE must match MySQL");
    pg_client
        .execute("DELETE FROM mirror.poc_parents WHERE id = 10", &[])
        .await?;
    let casc_count: i64 = pg_client
        .query_one(
            "SELECT COUNT(*) FROM mirror.poc_children_cascade WHERE id = 11",
            &[],
        )
        .await?
        .get(0);
    assert_eq!(casc_count, 0, "PG ON DELETE CASCADE must match MySQL");

    // Parent 2 -> poc_children_set_null (ON DELETE SET NULL)
    pg_client
        .execute(
            "INSERT INTO mirror.poc_parents (id, code, title) VALUES ($1, $2, $3)",
            &[&2i64, &"U002", &"parent-setnull"],
        )
        .await?;
    pg_client
        .execute(
            "INSERT INTO mirror.poc_children_set_null (id, parent_id, note) VALUES ($1, $2, $3)",
            &[&21i64, &2i64, &"setnull"],
        )
        .await?;
    pg_client
        .execute("DELETE FROM mirror.poc_parents WHERE id = 2", &[])
        .await?;
    let setnull_pid: Option<i64> = pg_client
        .query_one(
            "SELECT parent_id FROM mirror.poc_children_set_null WHERE id = 21",
            &[],
        )
        .await?
        .get(0);
    assert_eq!(setnull_pid, None, "PG ON DELETE SET NULL must match MySQL");

    // Verify lossless BIGINT UNSIGNED max (u64::MAX = 18446744073709551615) via NUMERIC(20,0).
    install_outbox_triggers(
        &mut mysql_conn,
        &cfg.mysql_database,
        "poc_items",
        &[("id", PkTypeTag::U64)],
    )
    .await?;
    let ts = NaiveDate::from_ymd_opt(2026, 12, 3)
        .unwrap()
        .and_hms_opt(13, 0, 0)
        .unwrap();
    mysql_conn
        .exec_drop(
            "INSERT INTO poc_items (id, name, amount, updated_at) VALUES (?, ?, ?, ?)",
            (
                u64::MAX,
                "u64-max-test",
                Decimal::new(99999999999999, 4),
                ts,
            ),
        )
        .await?;
    let (applied, _) =
        drain_poc_items_outbox(&mut mysql_conn, &mut pg_client, "poc-env", "mysql55").await?;
    assert_eq!(applied, 1);

    let pg_id: Decimal = pg_client
        .query_one(
            "SELECT id FROM mirror.poc_items WHERE name = 'u64-max-test'",
            &[],
        )
        .await?
        .get(0);
    assert_eq!(pg_id.to_string(), "18446744073709551615");
    println!(
        "[PG ENV] Unique/FK parity and BIGINT UNSIGNED max ({pg_id}) -> NUMERIC(20,0) verified"
    );

    drop(mysql_conn);
    mysql_pool.disconnect().await?;
    Ok(())
}

#[tokio::test]
async fn test_c_crash_after_target_commit_before_source_ack() -> Result<()> {
    let _guard = db_lock().lock().await;
    let cfg = PocDbConfig::from_env();
    let mysql_pool = cfg.mysql_pool();
    let pg_pool = cfg.pg_pool()?;
    let mut mysql_conn = mysql_pool.get_conn().await?;
    let mut pg_client = pg_pool.get().await?;
    reset_both_dbs(&mut mysql_conn, &mut pg_client).await?;

    install_outbox_triggers(
        &mut mysql_conn,
        &cfg.mysql_database,
        "poc_items",
        &[("id", PkTypeTag::U64)],
    )
    .await?;

    let ts = NaiveDate::from_ymd_opt(2026, 12, 3)
        .unwrap()
        .and_hms_opt(13, 10, 0)
        .unwrap();
    mysql_conn
        .exec_drop(
            "INSERT INTO poc_items (id, name, amount, updated_at) VALUES (?, ?, ?, ?)",
            (30001u64, "crash-before-ack", Decimal::new(12345, 2), ts),
        )
        .await?;

    // Attempt 1: poll event -> commit to PG -> SIMULATE PROCESS CRASH BEFORE MYSQL ACK!
    let batch1 = poll_pending_outbox(&mut mysql_conn, 10).await?;
    assert_eq!(batch1.len(), 1);
    let ev1 = &batch1[0];
    let applied_first =
        apply_poc_item_event_to_pg(&mut mysql_conn, &mut pg_client, "poc-c", "mysql55", ev1)
            .await?;
    assert!(
        applied_first,
        "first apply must commit business row and sync_applied_events"
    );

    // Simulate crash: drop active connections without calling ack_outbox_events!
    drop(mysql_conn);
    drop(pg_client);

    // Plant a direct audit marker in PG to prove replay genuinely skips data mutation.
    let mut pg_client2 = pg_pool.get().await?;
    pg_client2
        .execute(
            "UPDATE mirror.poc_items SET name = 'already-applied-sentinel' WHERE id = 30001",
            &[],
        )
        .await?;

    // Attempt 2 (after restart): fresh connection re-polls the un-ACKed event from MySQL.
    let mut mysql_conn2 = mysql_pool.get_conn().await?;
    let batch2 = poll_pending_outbox(&mut mysql_conn2, 10).await?;
    assert_eq!(
        batch2.len(),
        1,
        "un-ACKed event must be redelivered after restart"
    );
    assert_eq!(batch2[0].id, ev1.id);

    let applied_second = apply_poc_item_event_to_pg(
        &mut mysql_conn2,
        &mut pg_client2,
        "poc-c",
        "mysql55",
        &batch2[0],
    )
    .await?;
    assert!(
        !applied_second,
        "replayed event must be deduplicated by mirror.sync_applied_events"
    );

    // Now complete MySQL ACK after verifying idempotency.
    ack_outbox_events(&mut mysql_conn2, &[batch2[0].id]).await?;

    let sentinel: String = pg_client2
        .query_one("SELECT name FROM mirror.poc_items WHERE id = 30001", &[])
        .await?
        .get(0);
    assert_eq!(
        sentinel, "already-applied-sentinel",
        "deduplicated event must NOT re-execute business mutation"
    );
    let pg_row_count: i64 = pg_client2
        .query_one("SELECT COUNT(*) FROM mirror.poc_items", &[])
        .await?
        .get(0);
    let applied_count: i64 = pg_client2
        .query_one(
            "SELECT COUNT(*) FROM mirror.sync_applied_events WHERE pipeline_id = 'poc-c'",
            &[],
        )
        .await?
        .get(0);
    let mysql_status: Option<u8> = mysql_conn2
        .exec_first("SELECT status FROM sync_outbox WHERE id = ?", (ev1.id,))
        .await?;
    assert_eq!(pg_row_count, 1);
    assert_eq!(applied_count, 1);
    assert_eq!(
        mysql_status,
        Some(1),
        "source outbox must eventually be ACKED (status=1)"
    );

    println!(
        "[TEST C PASS] Event id={} committed to PG, survived crash before ACK, redelivered & deduplicated without duplicate mutation, then ACKed on MySQL",
        ev1.id
    );

    drop(mysql_conn2);
    mysql_pool.disconnect().await?;
    Ok(())
}

#[tokio::test]
async fn test_f_primary_key_changes_single_and_composite() -> Result<()> {
    let _guard = db_lock().lock().await;
    let cfg = PocDbConfig::from_env();
    let mysql_pool = cfg.mysql_pool();
    let pg_pool = cfg.pg_pool()?;
    let mut mysql_conn = mysql_pool.get_conn().await?;
    let mut pg_client = pg_pool.get().await?;
    reset_both_dbs(&mut mysql_conn, &mut pg_client).await?;

    install_outbox_triggers(
        &mut mysql_conn,
        &cfg.mysql_database,
        "poc_items",
        &[("id", PkTypeTag::U64)],
    )
    .await?;
    install_outbox_triggers(
        &mut mysql_conn,
        &cfg.mysql_database,
        "poc_composite_items",
        &[
            ("tenant_id", PkTypeTag::U64),
            ("item_code", PkTypeTag::Utf8String),
        ],
    )
    .await?;

    let ts1 = NaiveDate::from_ymd_opt(2026, 12, 3)
        .unwrap()
        .and_hms_opt(13, 30, 0)
        .unwrap();
    let ts2 = NaiveDate::from_ymd_opt(2026, 12, 3)
        .unwrap()
        .and_hms_opt(13, 31, 0)
        .unwrap();

    // 1. Single PK insert + update without PK change
    mysql_conn
        .exec_drop(
            "INSERT INTO poc_items (id, name, amount, updated_at) VALUES (?, ?, ?, ?)",
            (60001u64, "single-v1", Decimal::new(1000, 2), ts1),
        )
        .await?;
    mysql_conn
        .exec_drop(
            "UPDATE poc_items SET name = ?, amount = ?, updated_at = ? WHERE id = ?",
            ("single-v2", Decimal::new(2500, 2), ts2, 60001u64),
        )
        .await?;
    drain_poc_items_outbox(&mut mysql_conn, &mut pg_client, "poc-f", "mysql55").await?;
    let name_v2: String = pg_client
        .query_one("SELECT name FROM mirror.poc_items WHERE id = 60001", &[])
        .await?
        .get(0);
    assert_eq!(name_v2, "single-v2");

    // 2. Single PK UPDATE WITH PK CHANGE (60001 -> 60002)
    mysql_conn
        .exec_drop(
            "UPDATE poc_items SET id = 60002, name = 'pk-moved' WHERE id = 60001",
            (),
        )
        .await?;
    drain_poc_items_outbox(&mut mysql_conn, &mut pg_client, "poc-f", "mysql55").await?;
    let old_exists: i64 = pg_client
        .query_one(
            "SELECT COUNT(*) FROM mirror.poc_items WHERE id = 60001",
            &[],
        )
        .await?
        .get(0);
    let new_name: String = pg_client
        .query_one("SELECT name FROM mirror.poc_items WHERE id = 60002", &[])
        .await?
        .get(0);
    assert_eq!(
        old_exists, 0,
        "old single PK 60001 must be deleted on PK change"
    );
    assert_eq!(new_name, "pk-moved");

    // 3. DELETE followed by re-INSERT of the SAME PK (60002)
    mysql_conn
        .exec_drop("DELETE FROM poc_items WHERE id = 60002", ())
        .await?;
    mysql_conn
        .exec_drop(
            "INSERT INTO poc_items (id, name, amount, updated_at) VALUES (?, ?, ?, ?)",
            (60002u64, "reborn-after-delete", Decimal::new(7777, 2), ts2),
        )
        .await?;
    drain_poc_items_outbox(&mut mysql_conn, &mut pg_client, "poc-f", "mysql55").await?;
    let reborn: (String, Decimal) = {
        let r = pg_client
            .query_one(
                "SELECT name, amount FROM mirror.poc_items WHERE id = 60002",
                &[],
            )
            .await?;
        (r.get(0), r.get(1))
    };
    assert_eq!(reborn.0, "reborn-after-delete");
    assert_eq!(reborn.1, Decimal::new(7777, 2));

    // 4. Composite PK insert, unchanged-PK update, and composite-PK change (with special chars & binary)
    let tricky_code = "k|1,a'b\\🚀";
    let moved_code = "k|2,moved\\✨";
    let bin_payload: Vec<u8> = vec![0x00, 0xde, 0xad, 0xbe, 0xef, 0x7f];
    mysql_conn
        .exec_drop(
            "INSERT INTO poc_composite_items (tenant_id, item_code, label, payload) VALUES (?, ?, ?, ?)",
            (10u32, tricky_code, "comp-v1", &bin_payload),
        )
        .await?;
    mysql_conn
        .exec_drop(
            "UPDATE poc_composite_items SET label = ? WHERE tenant_id = ? AND item_code = ?",
            ("comp-v2", 10u32, tricky_code),
        )
        .await?;
    drain_poc_items_outbox(&mut mysql_conn, &mut pg_client, "poc-f", "mysql55").await?;
    let (comp_label, comp_bytes): (String, Option<Vec<u8>>) = {
        let r = pg_client
            .query_one(
                "SELECT label, payload FROM mirror.poc_composite_items WHERE tenant_id = 10 AND item_code = $1",
                &[&tricky_code],
            )
            .await?;
        (r.get(0), r.get(1))
    };
    assert_eq!(comp_label, "comp-v2");
    assert_eq!(comp_bytes.as_deref(), Some(bin_payload.as_slice()));

    // Composite PK change: (10, tricky_code) -> (20, moved_code)
    mysql_conn
        .exec_drop(
            "UPDATE poc_composite_items SET tenant_id = ?, item_code = ?, label = ? \
             WHERE tenant_id = ? AND item_code = ?",
            (20u32, moved_code, "comp-moved", 10u32, tricky_code),
        )
        .await?;
    drain_poc_items_outbox(&mut mysql_conn, &mut pg_client, "poc-f", "mysql55").await?;

    let old_comp_count: i64 = pg_client
        .query_one(
            "SELECT COUNT(*) FROM mirror.poc_composite_items WHERE tenant_id = 10 AND item_code = $1",
            &[&tricky_code],
        )
        .await?
        .get(0);
    let new_comp_label: String = pg_client
        .query_one(
            "SELECT label FROM mirror.poc_composite_items WHERE tenant_id = 20 AND item_code = $1",
            &[&moved_code],
        )
        .await?
        .get(0);
    assert_eq!(
        old_comp_count, 0,
        "old composite PK must be removed after PK change"
    );
    assert_eq!(new_comp_label, "comp-moved");

    println!(
        "[TEST F PASS] Single PK, composite PK (with delimiter/quote/backslash/emoji), unchanged update, PK change, and DELETE+re-INSERT all converged identically on PG 18.7"
    );

    drop(mysql_conn);
    mysql_pool.disconnect().await?;
    Ok(())
}

#[tokio::test]
async fn test_g_snapshot_and_incremental_handoff() -> Result<()> {
    let _guard = db_lock().lock().await;
    let cfg = PocDbConfig::from_env();
    let mysql_pool = cfg.mysql_pool();
    let pg_pool = cfg.pg_pool()?;
    let mut setup_conn = mysql_pool.get_conn().await?;
    let mut pg_client = pg_pool.get().await?;
    reset_both_dbs(&mut setup_conn, &mut pg_client).await?;

    let ts_init = NaiveDate::from_ymd_opt(2026, 12, 3)
        .unwrap()
        .and_hms_opt(14, 0, 0)
        .unwrap();
    let ts_mut = NaiveDate::from_ymd_opt(2026, 12, 3)
        .unwrap()
        .and_hms_opt(14, 5, 0)
        .unwrap();

    // Seed 40 historical rows BEFORE triggers are installed.
    for id in 70001u64..=70040 {
        setup_conn
            .exec_drop(
                "INSERT INTO poc_items (id, name, amount, updated_at) VALUES (?, ?, ?, ?)",
                (
                    id,
                    format!("hist-{id}"),
                    Decimal::new(id as i64, 2),
                    ts_init,
                ),
            )
            .await?;
    }

    // SPEC Section 9.2 critical ordering:
    // Step 1: Install capture triggers FIRST.
    install_outbox_triggers(
        &mut setup_conn,
        &cfg.mysql_database,
        "poc_items",
        &[("id", PkTypeTag::U64)],
    )
    .await?;

    // Step 2: Open dedicated snapshot connection in REPEATABLE READ + CONSISTENT SNAPSHOT.
    let mut snap_conn = mysql_pool.get_conn().await?;
    snap_conn
        .query_drop("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        .await?;
    snap_conn
        .query_drop("START TRANSACTION WITH CONSISTENT SNAPSHOT")
        .await?;

    // Step 3: Read first 20 rows via Keyset Pagination (no OFFSET).
    let mut snapshot_rows: Vec<PocItemRow> = Vec::new();
    let mut last_pk = 0u64;
    for _chunk in 0..2 {
        let rows: Vec<(u64, String, Decimal, chrono::NaiveDateTime)> = snap_conn
            .exec(
                "SELECT id, name, amount, updated_at FROM poc_items WHERE id > ? ORDER BY id ASC LIMIT 10",
                (last_pk,),
            )
            .await?;
        for (id, name, amount, updated_at) in rows {
            last_pk = id;
            snapshot_rows.push(PocItemRow {
                id,
                name,
                amount,
                updated_at,
            });
        }
    }
    assert_eq!(snapshot_rows.len(), 20);

    // Step 4: While snapshot transaction is STILL OPEN, execute concurrent INSERT/UPDATE/DELETE
    // touching BOTH already-read rows (70001..70010) and unread rows (70031..70040) plus new rows (70041..70050).
    let mut writer_conn = mysql_pool.get_conn().await?;
    for id in 70041u64..=70050 {
        writer_conn
            .exec_drop(
                "INSERT INTO poc_items (id, name, amount, updated_at) VALUES (?, ?, ?, ?)",
                (
                    id,
                    format!("concurrent-ins-{id}"),
                    Decimal::new(50000 + id as i64, 2),
                    ts_mut,
                ),
            )
            .await?;
    }
    for id in (70001u64..=70005).chain(70031u64..=70035) {
        writer_conn
            .exec_drop(
                "UPDATE poc_items SET name = ?, amount = ?, updated_at = ? WHERE id = ?",
                (
                    format!("concurrent-upd-{id}"),
                    Decimal::new(88888, 2),
                    ts_mut,
                    id,
                ),
            )
            .await?;
    }
    for id in (70006u64..=70010).chain(70036u64..=70040) {
        writer_conn
            .exec_drop("DELETE FROM poc_items WHERE id = ?", (id,))
            .await?;
    }

    // Step 5: Finish reading remaining snapshot pages on the SAME consistent snapshot connection.
    loop {
        let rows: Vec<(u64, String, Decimal, chrono::NaiveDateTime)> = snap_conn
            .exec(
                "SELECT id, name, amount, updated_at FROM poc_items WHERE id > ? ORDER BY id ASC LIMIT 10",
                (last_pk,),
            )
            .await?;
        if rows.is_empty() {
            break;
        }
        for (id, name, amount, updated_at) in rows {
            last_pk = id;
            snapshot_rows.push(PocItemRow {
                id,
                name,
                amount,
                updated_at,
            });
        }
    }
    snap_conn.query_drop("COMMIT").await?;
    // Consistent snapshot MUST see exact 40 pre-mutation historical rows (none of the concurrent mutations).
    assert_eq!(snapshot_rows.len(), 40);
    assert!(snapshot_rows.iter().all(|r| r.name.starts_with("hist-")));

    // Load snapshot batch into PostgreSQL via idempotent UPSERT.
    {
        let tx = pg_client.transaction().await?;
        for row in &snapshot_rows {
            let id_dec = Decimal::from(row.id);
            tx.execute(
                "INSERT INTO mirror.poc_items (id, name, amount, updated_at) \
                 VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (id) DO UPDATE SET \
                     name = EXCLUDED.name, amount = EXCLUDED.amount, updated_at = EXCLUDED.updated_at",
                &[&id_dec, &row.name, &row.amount, &row.updated_at],
            )
            .await?;
        }
        tx.commit().await?;
    }

    // Step 6: Catch up ALL outbox events generated during snapshot.
    let (applied, _deduped) =
        drain_poc_items_outbox(&mut setup_conn, &mut pg_client, "poc-g", "mysql55").await?;
    assert_eq!(
        applied, 30,
        "expected 10 INSERT + 10 UPDATE + 10 DELETE outbox events"
    );

    // Step 7: Full dataset comparison between MySQL 5.5.62 and PostgreSQL 18.7.
    let mysql_final_rows: Vec<(u64, String, Decimal, chrono::NaiveDateTime)> = setup_conn
        .query("SELECT id, name, amount, updated_at FROM poc_items ORDER BY id ASC")
        .await?;
    let mysql_map: BTreeMap<u64, PocItemRow> = mysql_final_rows
        .into_iter()
        .map(|(id, name, amount, updated_at)| {
            (
                id,
                PocItemRow {
                    id,
                    name,
                    amount,
                    updated_at,
                },
            )
        })
        .collect();

    let pg_final_rows = pg_client
        .query(
            "SELECT id, name, amount, updated_at FROM mirror.poc_items ORDER BY id ASC",
            &[],
        )
        .await?;
    let mut pg_map: BTreeMap<u64, PocItemRow> = BTreeMap::new();
    for r in pg_final_rows {
        let id_dec: Decimal = r.get(0);
        let id: u64 = id_dec.to_string().parse()?;
        pg_map.insert(
            id,
            PocItemRow {
                id,
                name: r.get(1),
                amount: r.get(2),
                updated_at: r.get(3),
            },
        );
    }

    assert_eq!(mysql_map.len(), 40); // 40 initial + 10 inserted - 10 deleted = 40
    assert_eq!(
        mysql_map, pg_map,
        "MySQL and PostgreSQL datasets must match 100% after snapshot+catchup"
    );

    println!(
        "[TEST G PASS] Consistent snapshot (40 rows) + 30 concurrent mutations (10 INS / 10 UPD / 10 DEL) caught up cleanly; MySQL and PG match 100% ({} rows)",
        pg_map.len()
    );

    drop(writer_conn);
    drop(snap_conn);
    drop(setup_conn);
    mysql_pool.disconnect().await?;
    Ok(())
}

#[tokio::test]
async fn test_h_connection_recovery_and_restarts() -> Result<()> {
    let _guard = db_lock().lock().await;
    let cfg = PocDbConfig::from_env();
    let mysql_pool = cfg.mysql_pool();
    let root_pool = cfg.mysql_root_pool();
    let pg_pool = cfg.pg_pool()?;
    let mut mysql_conn = mysql_pool.get_conn().await?;
    let mut pg_client = pg_pool.get().await?;
    reset_both_dbs(&mut mysql_conn, &mut pg_client).await?;

    install_outbox_triggers(
        &mut mysql_conn,
        &cfg.mysql_database,
        "poc_items",
        &[("id", PkTypeTag::U64)],
    )
    .await?;

    let ts = NaiveDate::from_ymd_opt(2026, 12, 3)
        .unwrap()
        .and_hms_opt(15, 0, 0)
        .unwrap();

    // 1. Connection pool invalidation / abrupt disconnect on BOTH MySQL and PostgreSQL.
    mysql_conn
        .exec_drop(
            "INSERT INTO poc_items (id, name, amount, updated_at) VALUES (?, ?, ?, ?)",
            (80001u64, "recover-conn-kill", Decimal::new(1111, 2), ts),
        )
        .await?;

    let mysql_conn_id: u64 = mysql_conn
        .query_first("SELECT CONNECTION_ID()")
        .await?
        .context("missing CONNECTION_ID")?;
    {
        let mut root_conn = root_pool.get_conn().await?;
        root_conn
            .query_drop(format!("KILL {mysql_conn_id}"))
            .await?;
    }
    let broken_mysql_res: std::result::Result<Option<i64>, _> =
        mysql_conn.query_first("SELECT 1").await;
    assert!(
        broken_mysql_res.is_err(),
        "killed MySQL connection must fail"
    );
    drop(mysql_conn);

    let pg_pid: i32 = pg_client
        .query_one("SELECT pg_backend_pid()", &[])
        .await?
        .get(0);
    {
        let killer = pg_pool.get().await?;
        let _: bool = killer
            .query_one("SELECT pg_terminate_backend($1)", &[&pg_pid])
            .await?
            .get(0);
    }
    let broken_pg_res = pg_client.query_one("SELECT 1", &[]).await;
    assert!(broken_pg_res.is_err(), "terminated PG connection must fail");
    drop(pg_client);

    // Recover fresh connections from pools and sync pending event 80001.
    let mut mysql_conn = mysql_pool.get_conn().await?;
    let mut pg_client = pg_pool.get().await?;
    let (applied1, _) =
        drain_poc_items_outbox(&mut mysql_conn, &mut pg_client, "poc-h", "mysql55").await?;
    assert_eq!(applied1, 1);
    println!("[TEST H.1 PASS] Recovered from killed MySQL/PG connections and pool invalidation");

    // 2. Simulated abnormal sync process exit (pending event survives un-ACKed, new pools resume).
    mysql_conn
        .exec_drop(
            "INSERT INTO poc_items (id, name, amount, updated_at) VALUES (?, ?, ?, ?)",
            (80002u64, "recover-process-exit", Decimal::new(2222, 2), ts),
        )
        .await?;
    drop(mysql_conn);
    drop(pg_client);
    mysql_pool.disconnect().await?;
    root_pool.disconnect().await?;

    // Fresh pools simulate restarted sync process.
    let mysql_pool2 = cfg.mysql_pool();
    let pg_pool2 = cfg.pg_pool()?;
    {
        let mut m2 = mysql_pool2.get_conn().await?;
        let mut p2 = pg_pool2.get().await?;
        let (applied2, _) = drain_poc_items_outbox(&mut m2, &mut p2, "poc-h", "mysql55").await?;
        assert_eq!(applied2, 1);
    }
    println!("[TEST H.2 PASS] Recovered cleanly after simulated process exit");

    // 3. Real MySQL 5.5.62 container restart while event 80003 is pending.
    {
        let mut m2 = mysql_pool2.get_conn().await?;
        m2.exec_drop(
            "INSERT INTO poc_items (id, name, amount, updated_at) VALUES (?, ?, ?, ?)",
            (80003u64, "recover-mysql-restart", Decimal::new(3333, 2), ts),
        )
        .await?;
    }
    mysql_pool2.disconnect().await?;

    restart_docker_container("bifrost-mysql55")?;
    wait_for_mysql_ready(&cfg).await?;

    let mysql_pool3 = cfg.mysql_pool();
    {
        let mut m3 = mysql_pool3.get_conn().await?;
        let mut p3 = pg_pool2.get().await?;
        let (applied3, _) = drain_poc_items_outbox(&mut m3, &mut p3, "poc-h", "mysql55").await?;
        assert_eq!(
            applied3, 1,
            "pending event 80003 must survive real MySQL container restart"
        );
    }
    println!("[TEST H.3 PASS] Recovered cleanly after real bifrost-mysql55 container restart");

    // 4. Real PostgreSQL 18.7 container restart while event 80004 is pending.
    {
        let mut m3 = mysql_pool3.get_conn().await?;
        m3.exec_drop(
            "INSERT INTO poc_items (id, name, amount, updated_at) VALUES (?, ?, ?, ?)",
            (80004u64, "recover-pg-restart", Decimal::new(4444, 2), ts),
        )
        .await?;
    }
    drop(pg_pool2);

    restart_docker_container("bifrost-postgres18")?;
    wait_for_pg_ready(&cfg).await?;

    let pg_pool3 = cfg.pg_pool()?;
    {
        let mut m3 = mysql_pool3.get_conn().await?;
        let mut p3 = pg_pool3.get().await?;
        let (applied4, _) = drain_poc_items_outbox(&mut m3, &mut p3, "poc-h", "mysql55").await?;
        assert_eq!(
            applied4, 1,
            "pending event 80004 must sync cleanly after real PG container restart"
        );

        let total_pg: i64 = p3
            .query_one(
                "SELECT COUNT(*) FROM mirror.poc_items WHERE id BETWEEN 80001 AND 80004",
                &[],
            )
            .await?
            .get(0);
        let pending_left: u64 = m3
            .query_first("SELECT COUNT(*) FROM sync_outbox WHERE status = 0")
            .await?
            .unwrap_or(0);
        assert_eq!(total_pg, 4);
        assert_eq!(pending_left, 0);
    }
    println!(
        "[TEST H.4 PASS] Recovered cleanly after real bifrost-postgres18 container restart; all 4 rows verified & pending=0"
    );

    mysql_pool3.disconnect().await?;
    Ok(())
}
