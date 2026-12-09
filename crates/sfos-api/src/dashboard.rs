//! Charts dashboard: snapshots computed in the background (every N minutes, or once a day at a set
//! time) so the page opens at once, without generating a report.
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use axum::extract::{Query, State};
use axum::{Extension, Json};
use chrono::{DateTime, Local, NaiveDateTime, NaiveTime, Offset, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::api::{resolve_tenant, ApiError, AppState};
use crate::auth::CurrentUser;

pub const PERIODS: [&str; 3] = ["today", "7d", "30d"];
const DEFAULT_MINUTES: i64 = 10;

type Key = (Uuid, &'static str);
type Cache = Mutex<HashMap<Key, (DateTime<Utc>, Arc<Value>)>>;

fn cache() -> &'static Cache {
    static C: OnceLock<Cache> = OnceLock::new();
    C.get_or_init(Default::default)
}

#[derive(Debug, Clone, Copy)]
pub struct Schedule {
    pub minutes: i64,
    /// When set, refresh once a day at this server-local time instead of every `minutes`.
    pub at: Option<NaiveTime>,
}

pub fn parse_at(text: &str) -> Option<NaiveTime> {
    NaiveTime::parse_from_str(text.trim(), "%H:%M").ok()
}

/// Both times are server-local.
fn due(generated: NaiveDateTime, now: NaiveDateTime, s: Schedule) -> bool {
    match s.at {
        Some(at) => {
            let today = now.date().and_time(at);
            let last = if now >= today {
                today
            } else {
                today - chrono::Duration::days(1)
            };
            generated < last
        }
        None => now - generated >= chrono::Duration::minutes(s.minutes),
    }
}

pub async fn schedule(client: &tokio_postgres::Client) -> Schedule {
    let rows = client
        .query(
            "SELECT key, value FROM app_settings WHERE key IN ('dashboard_refresh_minutes', 'dashboard_refresh_at')",
            &[],
        )
        .await
        .unwrap_or_default();
    let mut s = Schedule {
        minutes: DEFAULT_MINUTES,
        at: None,
    };
    for r in rows {
        let (key, value): (String, String) = (r.get(0), r.get(1));
        if key == "dashboard_refresh_at" {
            s.at = parse_at(&value);
        } else if let Ok(m) = value.parse::<i64>() {
            s.minutes = m.clamp(1, 1440);
        }
    }
    s
}

/// All the chart data for one firewall and period.
pub async fn compute(
    client: &tokio_postgres::Client,
    tenant: Uuid,
    period: &str,
    now: DateTime<Utc>,
) -> Result<Value, tokio_postgres::Error> {
    let offset = i64::from(Local::now().offset().fix().local_minus_utc());
    let midnight = (now.timestamp() + offset).div_euclid(86_400) * 86_400 - offset;
    let (from, step) = match period {
        "7d" => (midnight - 6 * 86_400, 86_400_i64),
        "30d" => (midnight - 29 * 86_400, 86_400),
        _ => (midnight, 3600),
    };
    let from = DateTime::from_timestamp(from, 0).unwrap_or(now);
    let series: Vec<Value> = client
        .query(
            "SELECT to_timestamp(floor((extract(epoch FROM hour)::float8 + $3) / $4) * $4 - $3) AS t,
                    sum(allowed)::bigint, sum(blocked)::bigint, sum(bytes_up)::bigint, sum(bytes_down)::bigint
             FROM hourly_activity
             WHERE tenant_id = $1 AND dimension = 'overview' AND hour >= date_trunc('hour', $2::timestamptz)
             GROUP BY 1 ORDER BY 1",
            &[&tenant, &from, &(offset as f64), &(step as f64)],
        )
        .await?
        .iter()
        .map(|r| {
            json!({"t": r.get::<_, DateTime<Utc>>(0), "allowed": r.get::<_, i64>(1), "blocked": r.get::<_, i64>(2),
                   "up": r.get::<_, i64>(3), "down": r.get::<_, i64>(4)})
        })
        .collect();
    let mut out = json!({"period": period, "from": from, "generated": now, "series": series});
    for (name, dimension, order) in [
        ("users", "users", "bytes"),
        ("sites", "sites", "events"),
        ("categories", "categories", "events"),
        ("applications", "applications", "bytes"),
        ("blocked_sites", "sites", "blocked"),
        ("threats", "threats", "events"),
    ] {
        let sql = format!(
            "SELECT key, sum(events)::bigint AS events, sum(bytes_up + bytes_down)::bigint AS bytes, sum(blocked)::bigint AS blocked
             FROM sfos_activity($1, $3::timestamptz, now() + interval '1 hour', $2)
             WHERE tenant_id = $1 AND dimension = $2 AND hour >= date_trunc('hour', $3::timestamptz)
             GROUP BY key HAVING sum({}) > 0 ORDER BY {order} DESC, key LIMIT 10",
            match order {
                "bytes" => "bytes_up + bytes_down",
                other => other,
            }
        );
        let rows: Vec<Value> = client
            .query(&sql, &[&tenant, &dimension, &from])
            .await?
            .iter()
            .map(|r| {
                json!({"key": r.get::<_, String>(0), "events": r.get::<_, i64>(1),
                       "bytes": r.get::<_, i64>(2), "blocked": r.get::<_, i64>(3)})
            })
            .collect();
        out[name] = rows.into();
    }
    let productivity: Vec<Value> = client
        .query(
            "SELECT coalesce(g.class, 'unrated') AS class, sum(h.events)::bigint
             FROM sfos_activity($1, $2::timestamptz, now() + interval '1 hour', 'categories') h
             LEFT JOIN productivity_guidelines g
                    ON g.tenant_id = h.tenant_id AND g.kind = 'category' AND g.key = h.key
             WHERE h.tenant_id = $1 AND h.dimension = 'categories' AND h.hour >= date_trunc('hour', $2::timestamptz)
             GROUP BY 1 ORDER BY 2 DESC",
            &[&tenant, &from],
        )
        .await?
        .iter()
        .map(|r| json!({"key": r.get::<_, String>(0), "events": r.get::<_, i64>(1)}))
        .collect();
    out["productivity"] = productivity.into();
    Ok(out)
}

async fn refresh(
    state: &AppState,
    tenant: Uuid,
    period: &'static str,
) -> Result<Arc<Value>, ApiError> {
    let client = state.store.pool().get().await?;
    let now = Utc::now();
    let value = Arc::new(compute(&client, tenant, period, now).await?);
    // An empty snapshot is not kept, so a new install shows data as soon as the first logs arrive.
    let has_data = value["series"].as_array().is_some_and(|s| !s.is_empty());
    if let (true, Ok(mut c)) = (has_data, cache().lock()) {
        c.insert((tenant, period), (now, value.clone()));
    }
    Ok(value)
}

fn cached(tenant: Uuid, period: &str) -> Option<(DateTime<Utc>, Arc<Value>)> {
    let c = cache().lock().ok()?;
    c.iter()
        .find(|((t, p), _)| *t == tenant && *p == period)
        .map(|(_, v)| v.clone())
}

/// Keeps every firewall's snapshots up to date.
pub fn spawn(state: AppState) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let Ok(client) = state.store.pool().get().await else {
                continue;
            };
            let s = schedule(&client).await;
            drop(client);
            let Ok(tenants) = state.store.list_tenants().await else {
                continue;
            };
            scheduled_email(&state).await;
            let now = Local::now().naive_local();
            let mut rolled = false;
            for tenant in tenants {
                for period in PERIODS {
                    let stale = cached(tenant.id, period)
                        .is_none_or(|(g, _)| due(g.with_timezone(&Local).naive_local(), now, s));
                    if !stale {
                        continue;
                    }
                    if !rolled {
                        rolled = true;
                        if let Err(err) = state.store.roll_hourly(2).await {
                            tracing::warn!(%err, "hourly rollup before dashboard refresh failed");
                        }
                    }
                    if let Err(err) = refresh(&state, tenant.id, period).await {
                        tracing::warn!(%err, tenant = %tenant.id, period, "dashboard refresh failed");
                    }
                }
            }
        }
    });
}

#[derive(Debug, Deserialize)]
pub struct DashboardQuery {
    pub tenant: Option<String>,
    pub period: Option<String>,
    pub refresh: Option<bool>,
}

/// GET /api/v1/dashboard?period=today|7d|30d[&refresh=true]
pub async fn get(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Query(q): Query<DashboardQuery>,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, q.tenant.as_deref()).await?;
    let wanted = q.period.as_deref().unwrap_or("today");
    let period = PERIODS
        .into_iter()
        .find(|p| *p == wanted)
        .ok_or_else(|| ApiError::bad_request("period must be today, 7d or 30d"))?;
    // "Refresh now" is honoured at most every 30 seconds.
    let hit = cached(tenant.id, period).filter(|(g, _)| {
        !q.refresh.unwrap_or(false) || Utc::now() - *g < chrono::Duration::seconds(30)
    });
    let value = match hit {
        Some((_, v)) => v,
        None => {
            if let Err(err) = state.store.roll_hourly(2).await {
                tracing::warn!(%err, "on-demand hourly rollup failed");
            }
            refresh(&state, tenant.id, period).await?
        }
    };
    let mut out = (*value).clone();
    if crate::settings::masks_for(&state, &cu).await {
        if let Some(users) = out["users"].as_array_mut() {
            crate::settings::mask_ranked(users);
        }
    }
    let client = state.store.pool().get().await?;
    let s = schedule(&client).await;
    out["refresh_minutes"] = s.minutes.into();
    out["refresh_at"] = s.at.map(|t| t.format("%H:%M").to_string()).into();
    Ok(Json(out))
}

/// Charts that can be shown, in the default order.
pub const CHART_IDS: [&str; 9] = [
    "traffic",
    "requests",
    "users",
    "sites",
    "categories",
    "applications",
    "productivity",
    "blocked_sites",
    "threats",
];

#[derive(Debug, Deserialize, serde::Serialize)]
pub struct Layout {
    #[serde(default)]
    pub order: Vec<String>,
    #[serde(default)]
    pub hidden: Vec<String>,
}

fn clean_layout(l: Layout) -> Layout {
    let known = |ids: Vec<String>| {
        let mut seen = Vec::<String>::new();
        for id in ids {
            if CHART_IDS.contains(&id.as_str()) && !seen.contains(&id) {
                seen.push(id);
            }
        }
        seen
    };
    Layout {
        order: known(l.order),
        hidden: known(l.hidden),
    }
}

/// GET /api/v1/charts/layout: this user's chart order and hidden charts (empty = default).
pub async fn get_layout(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
) -> Result<Json<Value>, ApiError> {
    let client = state.store.pool().get().await?;
    let saved = client
        .query_opt(
            "SELECT value FROM app_settings WHERE key = $1",
            &[&format!("charts_layout:{}", cu.0.id)],
        )
        .await?
        .and_then(|r| serde_json::from_str::<Layout>(&r.get::<_, String>(0)).ok())
        .map(clean_layout)
        .unwrap_or(Layout {
            order: vec![],
            hidden: vec![],
        });
    Ok(Json(
        json!({ "order": saved.order, "hidden": saved.hidden, "all": CHART_IDS }),
    ))
}

/// PUT /api/v1/charts/layout: any signed-in user saves their own layout.
pub async fn put_layout(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Json(body): Json<Layout>,
) -> Result<Json<Value>, ApiError> {
    let layout = clean_layout(body);
    let client = state.store.pool().get().await?;
    client
        .execute(
            "INSERT INTO app_settings (key, value) VALUES ($1, $2)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
            &[
                &format!("charts_layout:{}", cu.0.id),
                &serde_json::to_string(&layout).unwrap_or_default(),
            ],
        )
        .await?;
    Ok(Json(
        json!({ "order": layout.order, "hidden": layout.hidden }),
    ))
}

fn bar(value: i64, max: i64) -> String {
    let n = if max > 0 {
        ((value as f64 / max as f64) * 20.0).round() as usize
    } else {
        0
    };
    "#".repeat(n.min(20))
}

/// Plain-text version of a snapshot for e-mail: totals and the top lists with bars.
pub fn snapshot_text(site: &str, v: &Value) -> String {
    let period = match v["period"].as_str() {
        Some("7d") => "last 7 days",
        Some("30d") => "last 30 days",
        _ => "today",
    };
    let sum = |k: &str| -> i64 {
        v["series"]
            .as_array()
            .map(|s| s.iter().map(|p| p[k].as_i64().unwrap_or(0)).sum())
            .unwrap_or(0)
    };
    let mut out = format!(
        "Kira snapshot for {site} ({period})\nGenerated {}\n\nRequests allowed: {}   blocked: {}\nDownload: {}   Upload: {}\n",
        v["generated"].as_str().unwrap_or(""),
        sum("allowed"),
        sum("blocked"),
        crate::summary::fmt_bytes(sum("down") as f64),
        crate::summary::fmt_bytes(sum("up") as f64),
    );
    for (key, title, metric) in [
        ("users", "Top users (traffic)", "bytes"),
        ("sites", "Top sites (requests)", "events"),
        ("categories", "Web categories (requests)", "events"),
        ("applications", "Applications (traffic)", "bytes"),
        ("blocked_sites", "Blocked sites", "blocked"),
        ("threats", "Threats", "events"),
    ] {
        let rows = v[key].as_array().cloned().unwrap_or_default();
        if rows.is_empty() {
            continue;
        }
        let max = rows
            .iter()
            .map(|r| r[metric].as_i64().unwrap_or(0))
            .max()
            .unwrap_or(0);
        out.push_str(&format!("\n{title}\n"));
        for r in rows.iter().take(10) {
            let n = r[metric].as_i64().unwrap_or(0);
            let shown = if metric == "bytes" {
                crate::summary::fmt_bytes(n as f64)
            } else {
                n.to_string()
            };
            out.push_str(&format!(
                "  {:<28} {:>10}  {}\n",
                r["key"]
                    .as_str()
                    .unwrap_or("")
                    .chars()
                    .take(28)
                    .collect::<String>(),
                shown,
                bar(n, max)
            ));
        }
    }
    out
}

async fn email_setting(client: &tokio_postgres::Client, key: &str) -> Option<String> {
    client
        .query_opt("SELECT value FROM app_settings WHERE key = $1", &[&key])
        .await
        .ok()
        .flatten()
        .map(|r| r.get::<_, String>(0))
        .filter(|v| !v.trim().is_empty())
}

fn recipients(text: &str) -> Vec<String> {
    text.split([',', ';', ' ', '\n'])
        .map(str::trim)
        .filter(|s| s.contains('@'))
        .map(String::from)
        .collect()
}

async fn send_snapshot(
    state: &AppState,
    tenant: Uuid,
    name: &str,
) -> Result<Vec<String>, ApiError> {
    let client = state.store.pool().get().await?;
    let to = recipients(
        &email_setting(&client, "dashboard_email_to")
            .await
            .unwrap_or_default(),
    );
    if to.is_empty() {
        return Err(ApiError::bad_request(
            "no snapshot e-mail recipients are set",
        ));
    }
    let wanted = email_setting(&client, "dashboard_email_period")
        .await
        .unwrap_or_default();
    let period = PERIODS.into_iter().find(|p| *p == wanted).unwrap_or("7d");
    drop(client);
    let value = match cached(tenant, period) {
        Some((_, v)) => v,
        None => refresh(state, tenant, period).await?,
    };
    let mut v = (*value).clone();
    if crate::settings::get_bool(state, "mask_users").await {
        if let Some(users) = v["users"].as_array_mut() {
            crate::settings::mask_ranked(users);
        }
    }
    let text = snapshot_text(name, &v);
    let (st, list, subject) = (state.clone(), to.clone(), format!("Kira snapshot: {name}"));
    tokio::task::spawn_blocking(move || crate::api::send_email(&st, &list, &subject, &text, None))
        .await
        .map_err(|e| ApiError::internal(anyhow::anyhow!("e-mail task failed: {e}")))??;
    Ok(to)
}

/// POST /api/v1/dashboard/email: send the snapshot to the saved recipients now.
pub async fn email_now(
    State(state): State<AppState>,
    Query(q): Query<DashboardQuery>,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, q.tenant.as_deref()).await?;
    let to = send_snapshot(&state, tenant.id, &tenant.name).await?;
    Ok(Json(json!({ "sent_to": to })))
}

/// Once a day at the saved time, e-mail the snapshot of the default firewall.
async fn scheduled_email(state: &AppState) {
    let Ok(client) = state.store.pool().get().await else {
        return;
    };
    let (Some(at), Some(_)) = (
        email_setting(&client, "dashboard_email_at")
            .await
            .and_then(|t| parse_at(&t)),
        email_setting(&client, "dashboard_email_to").await,
    ) else {
        return;
    };
    let now = Local::now();
    let today = now.format("%Y-%m-%d").to_string();
    if now.time() < at
        || email_setting(&client, "dashboard_email_last")
            .await
            .as_deref()
            == Some(&today)
    {
        return;
    }
    // Mark first: a failing SMTP server must not be retried every 30 seconds.
    let _ = client
        .execute(
            "INSERT INTO app_settings (key, value) VALUES ('dashboard_email_last', $1)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
            &[&today],
        )
        .await;
    drop(client);
    let tenant = match state.default_slug.as_deref() {
        Some(slug) => state.store.tenant_by_slug(slug).await.ok().flatten(),
        None => state.store.default_tenant().await.ok().flatten(),
    };
    if let Some(t) = tenant {
        match send_snapshot(state, t.id, &t.name).await {
            Ok(to) => tracing::info!(?to, "dashboard snapshot e-mailed"),
            Err(err) => tracing::warn!(%err, "dashboard snapshot e-mail failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(text: &str) -> NaiveDateTime {
        NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M").expect("time")
    }

    #[test]
    fn snapshot_text_lists_totals_and_bars() {
        let v = json!({"period": "7d", "generated": "2026-12-07T00:00:00Z",
            "series": [{"allowed": 3, "blocked": 1, "up": 10, "down": 2048}],
            "users": [{"key": "amy", "events": 1, "bytes": 2000, "blocked": 0}],
            "sites": [{"key": "example.com", "events": 4, "bytes": 0, "blocked": 0}]});
        let t = snapshot_text("Head office", &v);
        assert!(
            t.contains("last 7 days") && t.contains("allowed: 3   blocked: 1"),
            "{t}"
        );
        assert!(
            t.contains("amy") && t.contains("####################"),
            "{t}"
        );
        assert_eq!(
            recipients("a@x.com; b@y.org nope"),
            vec!["a@x.com", "b@y.org"]
        );
    }

    #[test]
    fn layout_keeps_only_known_unique_charts() {
        let l = clean_layout(Layout {
            order: vec![
                "users".into(),
                "bogus".into(),
                "users".into(),
                "traffic".into(),
            ],
            hidden: vec!["threats".into(), "x".into()],
        });
        assert_eq!(
            (l.order, l.hidden),
            (
                vec!["users".to_string(), "traffic".to_string()],
                vec!["threats".to_string()]
            )
        );
    }

    #[test]
    fn refresh_by_interval_or_time_of_day() {
        let every = Schedule {
            minutes: 10,
            at: None,
        };
        assert!(!due(at("2026-01-02 10:00"), at("2026-01-02 10:09"), every));
        assert!(due(at("2026-01-02 10:00"), at("2026-01-02 10:10"), every));
        let daily = Schedule {
            minutes: 10,
            at: parse_at("07:00"),
        };
        assert!(!due(at("2026-01-02 07:00"), at("2026-01-03 06:59"), daily));
        assert!(due(at("2026-01-02 07:00"), at("2026-01-03 07:00"), daily));
        assert!(due(at("2026-01-02 06:00"), at("2026-01-02 08:00"), daily));
        assert!(parse_at("25:00").is_none());
    }

    #[tokio::test]
    async fn snapshot_sums_the_hourly_history() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let _guard = crate::DB_LOCK.lock().await;
        let store = sfos_store::Store::connect(&url, 2).expect("connect");
        store.migrate().await.expect("migrate");
        let slug = format!("dash-{}", Uuid::new_v4().simple());
        let tenant = store.ensure_tenant(&slug, &slug).await.expect("tenant").id;
        let client = store.pool().get().await.expect("client");
        client
            .execute(
                "INSERT INTO hourly_activity (tenant_id, hour, dimension, key, events, allowed, blocked, bytes_up, bytes_down, minutes)
                 SELECT $1, date_trunc('hour', now()), d, k, 5, 4, 1, 10, 20, 1
                 FROM (VALUES ('overview', ''), ('users', 'amy'), ('sites', 'example.com'), ('categories', 'games')) v(d, k)",
                &[&tenant],
            )
            .await
            .expect("seed");
        for period in PERIODS {
            let v = compute(&client, tenant, period, Utc::now())
                .await
                .expect("compute");
            assert_eq!(v["series"][0]["blocked"], 1, "{period}");
            assert_eq!(v["users"][0]["bytes"], 30);
            assert_eq!(v["blocked_sites"][0]["key"], "example.com");
            assert_eq!(v["productivity"][0]["events"], 5);
        }
        client
            .execute("DELETE FROM tenants WHERE id = $1", &[&tenant])
            .await
            .expect("clean");
    }
}
