//! Runs only when `TEST_DATABASE_URL` points at a throwaway Postgres.
use sfos_store::Store;
use std::io::Read;

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn expired_hourly_rows_are_exported_then_deleted() {
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL not set; skipping");
        return;
    };
    let _guard = LOCK.lock().await;
    let store = Store::connect(&url, 4).expect("connect");
    store.migrate().await.expect("migrate");
    let tenant = store
        .ensure_tenant("archive-test", "Archive test")
        .await
        .expect("tenant");
    let c = store.pool().get().await.expect("client");
    c.execute(
        "DELETE FROM hourly_activity WHERE tenant_id = $1",
        &[&tenant.id],
    )
    .await
    .expect("clean");
    c.execute(
        "INSERT INTO hourly_activity (tenant_id, hour, dimension, key, events)
         VALUES ($1, date_trunc('hour', now()) - interval '500 days', 'users', 'old,\"user\"', 7),
                ($1, date_trunc('hour', now()), 'users', 'fresh', 1)",
        &[&tenant.id],
    )
    .await
    .expect("seed");

    let dir = std::env::temp_dir().join(format!("kira-archive-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    store.set_archive_dir(Some(dir.clone()));
    store.drop_old_hourly().await.expect("archive + drop");

    let left: i64 = c
        .query_one(
            "SELECT count(*) FROM hourly_activity WHERE tenant_id = $1",
            &[&tenant.id],
        )
        .await
        .expect("count")
        .get(0);
    assert_eq!(left, 1, "only the fresh row stays");

    let mut text = String::new();
    let mut found = false;
    for e in std::fs::read_dir(&dir).expect("dir") {
        let p = e.expect("entry").path();
        if p.extension().is_some_and(|x| x == "gz") {
            let mut s = String::new();
            flate2::read::GzDecoder::new(std::fs::File::open(&p).expect("open"))
                .read_to_string(&mut s)
                .expect("gunzip");
            if s.contains("archive-test") {
                text = s;
                found = true;
            }
        }
    }
    assert!(found, "export file with our tenant exists");
    assert!(text.starts_with("tenant,hour,dimension"));
    assert!(text.contains("\"old,\"\"user\"\"\""), "csv quoting: {text}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn only_one_collector_can_hold_leadership() {
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        return;
    };
    let a = Store::connect(&url, 4).expect("connect");
    let b = Store::connect(&url, 4).expect("connect");
    let first = a.try_leadership().await.expect("lock a");
    if first.is_none() {
        // another test run holds the lock: nothing to assert reliably
        return;
    }
    assert!(b.try_leadership().await.expect("lock b").is_none());
    drop(first);
    // the lock is released once the connection closes
    for _ in 0..20 {
        if b.try_leadership().await.expect("lock b").is_some() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
    panic!("standby never took over");
}

#[tokio::test]
async fn per_firewall_history_and_restore_round_trip() {
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        return;
    };
    let _guard = LOCK.lock().await;
    let store = Store::connect(&url, 4).expect("connect");
    store.migrate().await.expect("migrate");
    let t = store
        .ensure_tenant("restore-test", "Restore test")
        .await
        .expect("tenant");
    let c = store.pool().get().await.expect("client");
    c.execute("DELETE FROM hourly_activity WHERE tenant_id = $1", &[&t.id])
        .await
        .expect("clean");
    c.execute(
        "UPDATE tenants SET history_days = 30 WHERE id = $1",
        &[&t.id],
    )
    .await
    .expect("limit");
    c.execute(
        "INSERT INTO hourly_activity (tenant_id, hour, dimension, key, events)
         VALUES ($1, date_trunc('hour', now()) - interval '60 days', 'users', E'multi\\nline,\"q\"', 7)",
        &[&t.id],
    )
    .await
    .expect("seed");
    let dir = std::env::temp_dir().join(format!("kira-restore-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    store.set_archive_dir(Some(dir.clone()));
    store.drop_old_hourly().await.expect("archive");
    let count = || async {
        c.query_one("SELECT count(*), coalesce(sum(events), 0)::bigint FROM hourly_activity WHERE tenant_id = $1", &[&t.id])
            .await
            .map(|r| (r.get::<_, i64>(0), r.get::<_, i64>(1)))
            .expect("count")
    };
    assert_eq!(count().await, (0, 0));
    let files: Vec<_> = std::fs::read_dir(&dir)
        .expect("dir")
        .map(|e| e.expect("entry").path())
        .collect();
    assert_eq!(files.len(), 1);
    assert!(store.restore_hourly_archive(&files[0]).await.is_err());
    c.execute(
        "UPDATE tenants SET history_days = 90 WHERE id = $1",
        &[&t.id],
    )
    .await
    .expect("raise");
    store
        .restore_hourly_archive(&files[0])
        .await
        .expect("restore");
    assert_eq!(count().await, (1, 7));
    let _ = std::fs::remove_dir_all(&dir);
}
