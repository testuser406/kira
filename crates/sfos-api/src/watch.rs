//! Devices (by MAC address) and watchlists (users, domains, search keywords to keep an eye on).

use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::api::{resolve_tenant, ApiError, AppState};
use crate::auth::CurrentUser;
use crate::security::{upsert, Finding};

const MAC_RE: &str = "^[0-9a-f]{2}(:[0-9a-f]{2}){5}$";

/// Remember every MAC seen in the last 15 minutes and flag devices that are new to a network
/// that has been observed for at least a day.
pub async fn detect_devices(
    client: &deadpool_postgres::Client,
    tenant: Uuid,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    let since = now - Duration::minutes(15);
    client
        .execute(
            "INSERT INTO devices (tenant_id, mac, first_seen, last_seen, last_ip, last_user)
             SELECT $1, lower(attrs->>'src_mac'), min(ts), max(ts),
                    (array_agg(host(src_ip) ORDER BY ts DESC) FILTER (WHERE src_ip IS NOT NULL))[1],
                    (array_agg(user_name ORDER BY ts DESC) FILTER (WHERE user_name <> ''))[1]
             FROM events
             WHERE tenant_id = $1 AND ts >= $2 AND attrs ? 'src_mac'
               AND lower(attrs->>'src_mac') ~ $3 AND attrs->>'src_mac' <> '00:00:00:00:00:00'
             GROUP BY 2
             ON CONFLICT (tenant_id, mac) DO UPDATE SET
                 last_seen = GREATEST(devices.last_seen, EXCLUDED.last_seen),
                 last_ip = COALESCE(EXCLUDED.last_ip, devices.last_ip),
                 last_user = COALESCE(EXCLUDED.last_user, devices.last_user)",
            &[&tenant, &since, &MAC_RE],
        )
        .await?;
    let baseline: Option<DateTime<Utc>> = client
        .query_one(
            "SELECT min(first_seen) FROM devices WHERE tenant_id = $1",
            &[&tenant],
        )
        .await?
        .get(0);
    if baseline.is_none_or(|b| now - b < Duration::hours(24)) {
        return Ok(());
    }
    let rows = client
        .query(
            "SELECT mac, first_seen, last_ip FROM devices
             WHERE tenant_id = $1 AND first_seen >= $2 LIMIT 200",
            &[&tenant, &(now - Duration::hours(1))],
        )
        .await?;
    for r in rows {
        let (mac, first, ip): (String, DateTime<Utc>, Option<String>) =
            (r.get(0), r.get(1), r.get(2));
        let f = Finding {
            kind: "new_device",
            severity: "low",
            detail: format!(
                "New device first seen {} UTC{}",
                first.format("%Y-%m-%d %H:%M"),
                ip.map(|i| format!(" on {i}")).unwrap_or_default()
            ),
            subject: mac,
            count: 1,
        };
        upsert(client, tenant, now, &f).await?;
    }
    Ok(())
}

fn like_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

/// Raise a finding when a watched user, domain or search keyword appears in the last 15 minutes.
pub async fn detect_watchlist(
    client: &deadpool_postgres::Client,
    tenant: Uuid,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    let since = now - Duration::minutes(15);
    let items = client
        .query(
            "SELECT kind, value, note, severity FROM watchlist_items WHERE tenant_id = $1 LIMIT 500",
            &[&tenant],
        )
        .await?;
    for it in items {
        let (kind, value, note, sev): (String, String, String, String) =
            (it.get(0), it.get(1), it.get(2), it.get(3));
        let n: i64 = match kind.as_str() {
            "user" => client
                .query_one(
                    "SELECT COALESCE(sum(events), 0)::bigint FROM minute_rollups
                     WHERE tenant_id = $1 AND dimension = 'users' AND bucket >= $2 AND lower(key) = $3",
                    &[&tenant, &since, &value],
                )
                .await?
                .get(0),
            "domain" => client
                .query_one(
                    "SELECT COALESCE(sum(events), 0)::bigint FROM minute_rollups
                     WHERE tenant_id = $1 AND dimension = 'domains' AND bucket >= $2
                       AND (lower(key) = $3 OR lower(key) LIKE '%.' || $4)",
                    &[&tenant, &since, &value, &like_escape(&value)],
                )
                .await?
                .get(0),
            _ => client
                .query_one(
                    "SELECT count(*)::bigint FROM web_searches
                     WHERE tenant_id = $1 AND ts >= $2 AND lower(term) LIKE '%' || $3 || '%'",
                    &[&tenant, &since, &like_escape(&value)],
                )
                .await?
                .get(0),
        };
        if n == 0 {
            continue;
        }
        let what = match kind.as_str() {
            "user" => format!("Watched user active: {n} events in the last 15 minutes"),
            "domain" => format!("Watched domain visited: {n} requests in the last 15 minutes"),
            _ => format!("Watched keyword searched {n} time(s) in the last 15 minutes"),
        };
        let f = Finding {
            kind: "watchlist",
            severity: match sev.as_str() {
                "high" => "high",
                "low" => "low",
                _ => "medium",
            },
            detail: if note.is_empty() {
                what
            } else {
                format!("{what} - {note}")
            },
            subject: format!("{kind}:{value}"),
            count: n,
        };
        upsert(client, tenant, now, &f).await?;
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct TenantQuery {
    pub tenant: Option<String>,
    pub search: Option<String>,
    pub limit: Option<i64>,
    pub id: Option<Uuid>,
    /// `seen` (default), `ip` (numeric, so pools stay together) or `mac`.
    pub sort: Option<String>,
}

/// GET /api/v1/devices?search=&sort=seen|ip|mac
/// IP pool of an address: the /24 for IPv4 (`10.1.2.0/24`), the /64 for IPv6.
pub fn ip_pool(ip: &str) -> String {
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => {
            let o = a.octets();
            format!("{}.{}.{}.0/24", o[0], o[1], o[2])
        }
        Ok(std::net::IpAddr::V6(a)) => {
            let s = a.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        Err(_) => String::new(),
    }
}

pub async fn devices(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Query(q): Query<TenantQuery>,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, q.tenant.as_deref()).await?;
    let masked = crate::settings::masks_for(&state, &cu).await;
    let client = state.store.pool().get().await?;
    let search = q
        .search
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .to_ascii_lowercase();
    let rows = client
        .query(
            "SELECT d.mac, d.first_seen, d.last_seen, d.last_ip, d.last_user, d.label, d.owner,
                    COALESCE(du.department, ''), m.username
             FROM devices d LEFT JOIN directory_users du ON du.username = lower(d.owner)
             LEFT JOIN ip_user_map m ON m.tenant_id = d.tenant_id AND m.ip = d.last_ip
             WHERE d.tenant_id = $1
               AND ($2 = '' OR d.mac LIKE '%' || $3 || '%' OR lower(d.label) LIKE '%' || $3 || '%'
                    OR d.last_ip LIKE '%' || $3 || '%' OR lower(coalesce(d.last_user, '')) LIKE '%' || $3 || '%'
                    OR lower(d.owner) LIKE '%' || $3 || '%')
             ORDER BY CASE $5::text
                        WHEN 'ip' THEN CASE WHEN d.last_ip ~ '^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$' THEN d.last_ip::inet END
                      END NULLS LAST,
                      CASE WHEN $5::text = 'mac' THEN d.mac END,
                      d.last_seen DESC LIMIT $4",
            &[
                &tenant.id,
                &search,
                &like_escape(&search),
                &q.limit.unwrap_or(500).clamp(1, 2000),
                &q.sort.as_deref().unwrap_or("seen"),
            ],
        )
        .await?;
    let baseline: Option<DateTime<Utc>> = client
        .query_one(
            "SELECT min(first_seen) FROM devices WHERE tenant_id = $1",
            &[&tenant.id],
        )
        .await?
        .get(0);
    let now = Utc::now();
    let established = baseline.is_some_and(|b| now - b >= Duration::hours(24));
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            let first: DateTime<Utc> = r.get(1);
            let user: Option<String> = r.get(4);
            json!({
                "mac": r.get::<_, String>(0),
                "first_seen": first,
                "last_seen": r.get::<_, DateTime<Utc>>(2),
                "last_ip": r.get::<_, Option<String>>(3),
                "last_user": if masked { user.as_deref().map(crate::settings::alias) } else { user },
                "label": r.get::<_, String>(5),
                "pool": r.get::<_, Option<String>>(3).as_deref().map(ip_pool),
                "mapped_user": if masked { Value::Null } else { json!(r.get::<_, Option<String>>(8)) },
                "owner": if masked { Value::Null } else { json!(r.get::<_, String>(6)) },
                "owner_department": if masked { Value::Null } else { json!(r.get::<_, String>(7)) },
                "is_new": established && now - first < Duration::hours(24),
            })
        })
        .collect();
    Ok(Json(
        json!({ "items": items, "tracking": baseline.is_some() }),
    ))
}

#[derive(Debug, Deserialize)]
pub struct LabelBody {
    pub label: String,
    pub tenant: Option<String>,
}

/// PUT /api/v1/devices/{mac}/label (admin)
pub async fn set_device_label(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Path(mac): Path<String>,
    Json(body): Json<LabelBody>,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, body.tenant.as_deref()).await?;
    let label = body.label.trim();
    if label.len() > 100 {
        return Err(ApiError::bad_request("label is too long (max 100)"));
    }
    let client = state.store.pool().get().await?;
    let n = client
        .execute(
            "UPDATE devices SET label = $3 WHERE tenant_id = $1 AND mac = $2",
            &[&tenant.id, &mac.to_ascii_lowercase(), &label],
        )
        .await?;
    if n == 0 {
        return Err(ApiError::not_found("unknown device"));
    }
    state
        .store
        .audit(
            Some(&cu.0.username),
            "device_label",
            &format!("{mac} = {label}"),
            None,
        )
        .await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Debug, Deserialize)]
pub struct OwnerBody {
    pub owner: String,
    pub tenant: Option<String>,
}

/// PUT /api/v1/devices/{mac}/owner (admin): who a device belongs to (Wi-Fi and BYOD devices without a login).
pub async fn set_device_owner(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Path(mac): Path<String>,
    Json(body): Json<OwnerBody>,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, body.tenant.as_deref()).await?;
    let owner = crate::directory::normalise_user(&body.owner);
    if owner.len() > 100 {
        return Err(ApiError::bad_request("owner is too long (max 100)"));
    }
    let client = state.store.pool().get().await?;
    let n = client
        .execute(
            "UPDATE devices SET owner = $3 WHERE tenant_id = $1 AND mac = $2",
            &[&tenant.id, &mac.to_ascii_lowercase(), &owner],
        )
        .await?;
    if n == 0 {
        return Err(ApiError::not_found("unknown device"));
    }
    state
        .store
        .audit(
            Some(&cu.0.username),
            "device_owner",
            &format!("{mac} = {owner}"),
            None,
        )
        .await;
    Ok(Json(json!({ "ok": true })))
}

/// GET /api/v1/watchlist
pub async fn list_watch(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Query(q): Query<TenantQuery>,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, q.tenant.as_deref()).await?;
    let masked = crate::settings::masks_for(&state, &cu).await;
    let client = state.store.pool().get().await?;
    let rows = client
        .query(
            "SELECT id, kind, value, note, severity, created_at FROM watchlist_items
             WHERE tenant_id = $1 ORDER BY created_at DESC",
            &[&tenant.id],
        )
        .await?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            let kind: String = r.get(1);
            let value: String = r.get(2);
            json!({
                "id": r.get::<_, Uuid>(0),
                "kind": kind,
                "value": if masked && kind == "user" { crate::settings::alias(&value) } else { value },
                "note": r.get::<_, String>(3),
                "severity": r.get::<_, String>(4),
                "created_at": r.get::<_, DateTime<Utc>>(5),
            })
        })
        .collect();
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
pub struct WatchBody {
    pub tenant: Option<String>,
    pub kind: String,
    pub value: String,
    pub note: Option<String>,
    pub severity: Option<String>,
}

/// POST /api/v1/watchlist (admin)
pub async fn add_watch(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Json(body): Json<WatchBody>,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, body.tenant.as_deref()).await?;
    if !["user", "domain", "keyword"].contains(&body.kind.as_str()) {
        return Err(ApiError::bad_request(
            "kind must be user, domain or keyword",
        ));
    }
    let mut value = body.value.trim().to_ascii_lowercase();
    if body.kind == "domain" {
        value = value
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_start_matches("*.")
            .split('/')
            .next()
            .unwrap_or("")
            .to_string();
    }
    let min = if body.kind == "keyword" { 3 } else { 1 };
    if value.len() < min || value.len() > 120 {
        return Err(ApiError::bad_request(if body.kind == "keyword" {
            "keyword must be 3-120 characters"
        } else {
            "value is required (max 120 characters)"
        }));
    }
    let severity = body.severity.as_deref().unwrap_or("medium");
    if !["low", "medium", "high"].contains(&severity) {
        return Err(ApiError::bad_request(
            "severity must be low, medium or high",
        ));
    }
    let note = body.note.as_deref().unwrap_or("").trim();
    if note.len() > 200 {
        return Err(ApiError::bad_request("note is too long (max 200)"));
    }
    let client = state.store.pool().get().await?;
    let n = client
        .execute(
            "INSERT INTO watchlist_items (tenant_id, kind, value, note, severity)
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (tenant_id, kind, value) DO NOTHING",
            &[&tenant.id, &body.kind, &value, &note, &severity],
        )
        .await?;
    if n == 0 {
        return Err(ApiError::bad_request("already on the watchlist"));
    }
    state
        .store
        .audit(
            Some(&cu.0.username),
            "watchlist_add",
            &format!("{}:{}", body.kind, value),
            None,
        )
        .await;
    Ok(Json(json!({ "ok": true })))
}

/// DELETE /api/v1/watchlist?id=... (admin)
pub async fn delete_watch(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Query(q): Query<TenantQuery>,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, q.tenant.as_deref()).await?;
    let id =
        q.id.ok_or_else(|| ApiError::bad_request("id is required"))?;
    let client = state.store.pool().get().await?;
    let n = client
        .execute(
            "DELETE FROM watchlist_items WHERE tenant_id = $1 AND id = $2",
            &[&tenant.id, &id],
        )
        .await?;
    state
        .store
        .audit(
            Some(&cu.0.username),
            "watchlist_delete",
            &id.to_string(),
            None,
        )
        .await;
    Ok(Json(json!({ "deleted": n })))
}

#[cfg(test)]
mod tests {
    #[test]
    fn ip_pools_group_addresses() {
        assert_eq!(super::ip_pool("10.1.2.77"), "10.1.2.0/24");
        assert_eq!(super::ip_pool("2001:db8:1:2:3::9"), "2001:db8:1:2::/64");
        assert_eq!(super::ip_pool("garbage"), "");
    }

    use super::*;

    #[test]
    fn like_patterns_are_escaped() {
        assert_eq!(like_escape("50%_off\\"), "50\\%\\_off\\\\");
    }

    /// Runs only when TEST_DATABASE_URL points at a throwaway Postgres (CI provides one).
    #[tokio::test]
    async fn devices_and_watchlist_raise_findings() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            eprintln!("TEST_DATABASE_URL not set; skipping");
            return;
        };
        let _db = crate::DB_LOCK.lock().await;
        let store = sfos_store::Store::connect(&url, 4).expect("connect");
        store.migrate().await.expect("migrate");
        store.ensure_partitions(2).await.expect("partitions");
        let slug = format!("watch-{}", &Uuid::new_v4().simple().to_string()[..8]);
        let t = store
            .ensure_tenant(&slug, "Watch test")
            .await
            .expect("tenant")
            .id;
        let c = store.pool().get().await.expect("client");
        let now = Utc::now();
        c.execute(
            "INSERT INTO events (tenant_id, ts, log_type, category_group, src_ip, user_name, attrs) VALUES
             ($1, $2, 'Firewall', 'firewall', '10.0.0.5', 'alice', '{\"src_mac\": \"AA:BB:CC:00:11:22\"}'),
             ($1, $2, 'Firewall', 'firewall', '10.0.0.6', 'bob', '{\"src_mac\": \"00:00:00:00:00:00\"}'),
             ($1, $2, 'Firewall', 'firewall', '10.0.0.7', 'carol', '{\"src_mac\": \"not-a-mac\"}')",
            &[&t, &now],
        )
        .await
        .expect("seed events");

        // First sighting: only the valid MAC is learned and nothing is "new" yet (no baseline).
        detect_devices(&c, t, now).await.expect("devices");
        let macs: Vec<String> = c
            .query("SELECT mac FROM devices WHERE tenant_id = $1", &[&t])
            .await
            .expect("macs")
            .iter()
            .map(|r| r.get(0))
            .collect();
        assert_eq!(macs, vec!["aa:bb:cc:00:11:22".to_string()]);
        let findings = |kind: &'static str| {
            let c = &c;
            async move {
                c.query_one(
                    "SELECT count(*)::bigint FROM security_findings WHERE tenant_id = $1 AND kind = $2",
                    &[&t, &kind],
                )
                .await
                .expect("count")
                .get::<_, i64>(0)
            }
        };
        assert_eq!(findings("new_device").await, 0);

        // Age the baseline, then a second device appears: flagged as new.
        c.execute(
            "UPDATE devices SET first_seen = first_seen - interval '3 days' WHERE tenant_id = $1",
            &[&t],
        )
        .await
        .expect("age");
        c.execute(
            "INSERT INTO events (tenant_id, ts, log_type, category_group, src_ip, attrs)
             VALUES ($1, $2, 'Firewall', 'firewall', '10.0.0.9', '{\"src_mac\": \"de:ad:be:ef:00:01\"}')",
            &[&t, &now],
        )
        .await
        .expect("seed new device");
        detect_devices(&c, t, now).await.expect("devices 2");
        assert_eq!(findings("new_device").await, 1);

        // Watchlist: user, domain (suffix) and keyword hits; a miss raises nothing.
        c.execute(
            "INSERT INTO minute_rollups (tenant_id, bucket, dimension, key, events) VALUES
             ($1, date_trunc('minute', $2::timestamptz), 'users', 'Alice', 7),
             ($1, date_trunc('minute', $2::timestamptz), 'domains', 'cdn.bad.test', 3)",
            &[&t, &now],
        )
        .await
        .expect("rollups");
        c.execute(
            "INSERT INTO web_searches (tenant_id, ts, user_key, engine, term) VALUES ($1, $2, 'alice', 'g', 'How to Bypass the filter')",
            &[&t, &now],
        )
        .await
        .expect("search");
        c.execute(
            "INSERT INTO watchlist_items (tenant_id, kind, value, severity) VALUES
             ($1, 'user', 'alice', 'high'), ($1, 'domain', 'bad.test', 'medium'),
             ($1, 'keyword', 'bypass', 'low'), ($1, 'user', 'nobody', 'low'), ($1, 'keyword', 'zzzzzz', 'low')",
            &[&t],
        )
        .await
        .expect("items");
        detect_watchlist(&c, t, now).await.expect("watchlist");
        let subjects: Vec<String> = c
            .query(
                "SELECT subject FROM security_findings WHERE tenant_id = $1 AND kind = 'watchlist' ORDER BY subject",
                &[&t],
            )
            .await
            .expect("subjects")
            .iter()
            .map(|r| r.get(0))
            .collect();
        assert_eq!(
            subjects,
            vec!["domain:bad.test", "keyword:bypass", "user:alice"]
        );
    }
}
