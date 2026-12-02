//! Runs only when `TEST_DATABASE_URL` points at a throwaway Postgres.
use sfos_store::Store;

#[tokio::test]
async fn labels_learn_from_web_and_report_destinations() {
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL not set; skipping");
        return;
    };
    let store = Store::connect(&url, 4).expect("connect");
    store.migrate().await.expect("migrate");
    store.ensure_partitions(2).await.expect("partitions");
    let t = store
        .ensure_tenant("labels-test", "Labels test")
        .await
        .expect("tenant");
    let c = store.pool().get().await.expect("client");
    c.execute("DELETE FROM ip_labels", &[])
        .await
        .expect("clean");
    c.execute("DELETE FROM events WHERE tenant_id = $1", &[&t.id])
        .await
        .expect("clean events");
    c.execute(
        "INSERT INTO events (tenant_id, ts, log_type, category_group, dst_ip, dst_port, protocol,
                             domain, category, sent_bytes, recv_bytes, user_name)
         VALUES
          ($1, now(), 'Content Filtering', 'web', '203.0.113.7', 443, 'TCP', 'rr1.googlevideo.com', NULL, 0, 0, 'alice'),
          ($1, now(), 'Content Filtering', 'web', '198.51.100.9', 443, 'TCP', 'www.shop.example.co.uk', 'Shopping', 0, 0, 'bob'),
          ($1, now(), 'Content Filtering', 'web', '10.0.0.8', 80, 'TCP', 'intranet.local', NULL, 0, 0, 'bob'),
          ($1, now(), 'Firewall', 'firewall', '203.0.113.7', 443, 'TCP', NULL, NULL, 100, 900, 'alice'),
          ($1, now(), 'Firewall', 'firewall', '192.0.2.50', 4443, 'TCP', NULL, NULL, 10, 20, 'alice'),
          ($1, now(), 'Firewall', 'firewall', '192.0.2.50', 4443, 'TCP', NULL, NULL, 10, 20, 'bob')",
        &[&t.id],
    )
    .await
    .expect("seed events");

    c.execute(
        "UPDATE events SET src_ip = (CASE user_name WHEN 'alice' THEN '10.0.0.1' ELSE '10.0.0.2' END)::inet
         WHERE tenant_id = $1",
        &[&t.id],
    )
    .await
    .expect("sources");

    let learned = store.learn_ip_labels_from_web(20).await.expect("learn");
    assert_eq!(learned, 2, "private destinations are skipped");
    let labels = store.load_ip_labels().await.expect("labels");
    let get = |ip: &str| labels.iter().find(|l| l.0 == ip).cloned();
    assert_eq!(
        get("203.0.113.7").map(|l| (l.1, l.2)),
        Some(("YouTube".into(), "Streaming Media".into()))
    );
    // Unknown host: registrable domain as the application, the firewall's web category kept.
    assert_eq!(
        get("198.51.100.9").map(|l| (l.1, l.2)),
        Some(("example.co.uk".into(), "Shopping".into()))
    );

    // Only the still-unlabelled address is queued for lookup.
    let todo = store.unlabelled_destinations(30, 10).await.expect("todo");
    assert!(todo.contains(&"192.0.2.50".to_string()));
    assert!(
        !todo.contains(&"203.0.113.7".to_string()),
        "already labelled"
    );

    // Manual labels win over learners.
    store
        .save_ip_label("192.0.2.50", None, "Payroll", "Business", "manual")
        .await
        .expect("manual");
    store
        .save_ip_label("192.0.2.50", Some("x.test"), "Other", "Other", "ptr")
        .await
        .expect("learner");
    let labels = store.load_ip_labels().await.expect("labels");
    assert_eq!(
        labels
            .iter()
            .find(|l| l.0 == "192.0.2.50")
            .map(|l| l.1.clone()),
        Some("Payroll".to_string())
    );

    let all = store
        .top_destinations(t.id, 60, 50, false)
        .await
        .expect("all");
    assert_eq!(all.len(), 2);
    assert_eq!(all[0].ip, "203.0.113.7");
    assert_eq!(all[0].bytes, 1000);
    assert_eq!(all[1].users, 2);
    assert_eq!(all[1].service, None);
    assert_eq!(all[1].sources, 2);
    assert_eq!(all[1].top_src_ip.as_deref(), Some("10.0.0.1"));
    assert_eq!(all[0].top_user.as_deref(), Some("alice"));
    let who = store
        .destination_sources(t.id, "192.0.2.50", 60, 10)
        .await
        .expect("sources");
    assert_eq!(who.len(), 2);
    assert_eq!(who[0].ports, vec![4443]);
    let unknown = store
        .top_destinations(t.id, 60, 50, true)
        .await
        .expect("unknown");
    assert!(unknown.is_empty(), "everything is labelled now");
    assert_eq!(store.delete_ip_label("192.0.2.50").await.expect("del"), 1);
    let unknown = store
        .top_destinations(t.id, 60, 50, true)
        .await
        .expect("unknown");
    assert_eq!(unknown.len(), 1);
    assert_eq!(unknown[0].ip, "192.0.2.50");
}

#[tokio::test]
async fn default_custom_reports_are_seeded_once() {
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL not set; skipping");
        return;
    };
    let store = Store::connect(&url, 4).expect("connect");
    store.migrate().await.expect("migrate");
    let slug = format!("seed-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let t = store
        .ensure_tenant(&slug, "Seed test")
        .await
        .expect("tenant");
    let c = store.pool().get().await.expect("client");
    let templates: i64 = c
        .query_one(
            "SELECT count(*)::bigint FROM report_templates WHERE tenant_id = $1",
            &[&t.id],
        )
        .await
        .expect("templates")
        .get(0);
    assert!(templates > 0);
    assert_eq!(count(&c, t.id).await, templates);
    // Re-running ensure_tenant must not duplicate them, and deleting one must not bring it back.
    store
        .ensure_tenant("seed-test", "Seed test")
        .await
        .expect("again");
    assert_eq!(count(&c, t.id).await, templates);
    let disabled: i64 = c
        .query_one(
            "SELECT count(*)::bigint FROM report_schedules
             WHERE tenant_id = $1 AND report_type = 'custom' AND enabled = false AND cron_schedule = ''",
            &[&t.id],
        )
        .await
        .expect("disabled")
        .get(0);
    assert_eq!(
        disabled, templates,
        "seeded reports never schedule themselves"
    );
    c.execute(
        "DELETE FROM report_schedules WHERE id = (SELECT id FROM report_schedules
         WHERE tenant_id = $1 AND report_type = 'custom' LIMIT 1)",
        &[&t.id],
    )
    .await
    .expect("delete one");
    store
        .ensure_tenant("seed-test", "Seed test")
        .await
        .expect("again 2");
    assert_eq!(count(&c, t.id).await, templates - 1);
}

async fn count(c: &deadpool_postgres::Client, tenant: uuid::Uuid) -> i64 {
    c.query_one(
        "SELECT count(*)::bigint FROM report_schedules
         WHERE tenant_id = $1 AND report_type = 'custom'",
        &[&tenant],
    )
    .await
    .expect("count")
    .get(0)
}

#[tokio::test]
async fn api_tokens_authenticate_expire_and_revoke() {
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL not set; skipping");
        return;
    };
    let store = Store::connect(&url, 4).expect("connect");
    store.migrate().await.expect("migrate");
    let name = format!("tok-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
    let live_hash = format!("hash-live-{name}");
    let old_hash = format!("hash-old-{name}");
    let user = store
        .create_user(&name, "hash", "viewer")
        .await
        .expect("user");
    let live = store
        .create_api_token(user.id, "ci", "read", "kira_abcdef", &live_hash, None)
        .await
        .expect("create");
    store
        .create_api_token(
            user.id,
            "old",
            "write",
            "kira_old",
            &old_hash,
            Some(chrono::Utc::now() - chrono::Duration::days(1)),
        )
        .await
        .expect("expired");
    let (who, scope) = store
        .token_user(&live_hash)
        .await
        .expect("q")
        .expect("found");
    assert_eq!(
        (who.username.as_str(), scope.as_str()),
        (name.as_str(), "read")
    );
    assert!(
        store.token_user(&old_hash).await.expect("q").is_none(),
        "expired"
    );
    assert!(store.token_user("nope").await.expect("q").is_none());
    assert_eq!(
        store.list_api_tokens(Some(user.id)).await.expect("l").len(),
        2
    );
    assert_eq!(
        store
            .delete_api_token(live.id, Some(uuid::Uuid::new_v4()))
            .await
            .expect("d"),
        0
    );
    assert_eq!(
        store
            .delete_api_token(live.id, Some(user.id))
            .await
            .expect("d"),
        1
    );
    assert!(store.token_user(&live_hash).await.expect("q").is_none());
}

#[tokio::test]
async fn firewall_sources_and_user_tenant_access() {
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL not set; skipping");
        return;
    };
    let store = Store::connect(&url, 4).expect("connect");
    store.migrate().await.expect("migrate");
    let sfx = uuid::Uuid::new_v4().simple().to_string()[..8].to_string();
    let a = store
        .create_tenant(&format!("fw-a-{sfx}"), "A")
        .await
        .expect("a");
    let b = store
        .create_tenant(&format!("fw-b-{sfx}"), "B")
        .await
        .expect("b");
    let cidr = format!("198.51.{}.0/24", u8::from_str_radix(&sfx[..2], 16).unwrap());
    let src = store
        .add_firewall_source(a.id, &cidr, "edge")
        .await
        .expect("source");
    assert!(
        store.add_firewall_source(b.id, &cidr, "dup").await.is_err(),
        "an address belongs to one firewall"
    );
    assert!(store
        .list_firewall_sources()
        .await
        .expect("list")
        .iter()
        .any(|s| s.id == src.id));
    assert_eq!(store.delete_firewall_source(src.id).await.expect("del"), 1);

    let user = store
        .create_user(&format!("acc-{sfx}"), "hash", "viewer")
        .await
        .expect("user");
    assert!(store
        .user_tenant_slugs(user.id)
        .await
        .expect("t")
        .is_empty());
    store
        .set_user_tenants(user.id, &[a.slug.clone(), "no-such-slug".into()])
        .await
        .expect("set");
    assert_eq!(
        store.user_tenant_slugs(user.id).await.expect("t"),
        vec![a.slug.clone()]
    );
    store.set_user_tenants(user.id, &[]).await.expect("lift");
    assert!(store
        .user_tenant_slugs(user.id)
        .await
        .expect("t")
        .is_empty());
    let st = store.tenant_statuses().await.expect("status");
    assert!(st
        .iter()
        .any(|t| t.slug == a.slug && t.last_event_at.is_none()));
}

#[tokio::test]
async fn classified_firewall_traffic_gets_category_rollups() {
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        eprintln!("TEST_DATABASE_URL not set; skipping");
        return;
    };
    let store = Store::connect(&url, 4).expect("connect");
    store.migrate().await.expect("migrate");
    store.ensure_partitions(2).await.expect("partitions");
    let slug = format!("cat-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let t = store
        .ensure_tenant(&slug, "Cat test")
        .await
        .expect("tenant");
    let mk = |group, app: Option<&str>, cat: Option<&str>, bytes| sfos_core::Event {
        ts: chrono::Utc::now(),
        category_group: group,
        action: Some(sfos_core::Action::Allowed),
        application: app.map(Into::into),
        application_category: cat.map(Into::into),
        sent_bytes: Some(bytes),
        recv_bytes: Some(0),
        ..Default::default()
    };
    use sfos_core::CategoryGroup::{Firewall, Web};
    store
        .copy_events(
            t.id,
            &[
                mk(Firewall, Some("YouTube"), Some("Streaming Media"), 700),
                mk(Firewall, Some("RDP"), Some("Remote Access"), 100),
                mk(Firewall, None, None, 50),
                mk(Web, Some("Facebook"), Some("Social Networking"), 10),
            ],
        )
        .await
        .expect("copy");
    let c = store.pool().get().await.expect("client");
    let rows = c
        .query(
            "SELECT key, sum(bytes_up)::bigint FROM minute_rollups
             WHERE tenant_id = $1 AND dimension = 'traffic_categories' GROUP BY key ORDER BY 1",
            &[&t.id],
        )
        .await
        .expect("rollups");
    let got: Vec<(String, i64)> = rows.iter().map(|r| (r.get(0), r.get(1))).collect();
    assert_eq!(
        got,
        vec![
            ("Remote Access".to_string(), 100),
            ("Streaming Media".to_string(), 700)
        ],
        "web events and unnamed traffic are not counted as traffic categories"
    );
}
