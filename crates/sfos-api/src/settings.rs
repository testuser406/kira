//! Runtime settings (admin-editable) and privacy masking of user names for non-admin viewers.

use axum::extract::State;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::{ApiError, AppState};
use crate::auth::CurrentUser;
use crate::summary::Summary;

pub async fn get_bool(state: &AppState, key: &str) -> bool {
    let Ok(client) = state.store.pool().get().await else {
        return false;
    };
    client
        .query_opt("SELECT value FROM app_settings WHERE key = $1", &[&key])
        .await
        .ok()
        .flatten()
        .is_some_and(|r| r.get::<_, String>(0) == "true")
}

/// True when this viewer must not see real user names.
pub async fn masks_for(state: &AppState, user: &CurrentUser) -> bool {
    !matches!(user.0.role.as_str(), "admin" | "safeguarding") && get_bool(state, "mask_users").await
}

/// Stable pseudonym (same name -> same alias) so rankings stay meaningful.
pub fn alias(name: &str) -> String {
    let mut h: u32 = 0x811c_9dc5;
    for b in name.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    format!("user-{h:08x}")
}

pub fn mask_summary(s: &mut Summary) {
    if s.user.is_some() {
        s.user = s.user.as_deref().map(alias);
    }
    if s.report_type == "user_overview" {
        s.title = "User Overview".into();
    }
    for sec in &mut s.sections {
        let cols: Vec<usize> = sec
            .columns
            .iter()
            .enumerate()
            .filter(|(_, c)| c.name == "User" || c.name == "Source IP")
            .map(|(i, _)| i)
            .collect();
        for row in &mut sec.rows {
            for &i in &cols {
                if let Some(v) = row.get_mut(i).and_then(|v| v.as_str().map(alias)) {
                    row[i] = Value::String(v);
                }
            }
        }
    }
}

pub fn mask_ranked(items: &mut [Value]) {
    for it in items {
        if let Some(k) = it["key"].as_str().map(alias) {
            it["key"] = Value::String(k);
        }
    }
}

/// URL archive days and "drop query strings": the saved setting, else `kira.env`, else the default.
pub async fn url_archive_settings(state: &AppState) -> (i64, bool) {
    let saved = async {
        let client = state.store.pool().get().await.ok()?;
        let rows = client
            .query(
                "SELECT key, value FROM app_settings
                 WHERE key IN ('url_archive_days', 'url_archive_strip_query')",
                &[],
            )
            .await
            .ok()?;
        Some(
            rows.iter()
                .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1)))
                .collect::<Vec<_>>(),
        )
    }
    .await
    .unwrap_or_default();
    let get = |k: &str| {
        saved
            .iter()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.clone())
    };
    let days = get("url_archive_days")
        .or_else(|| std::env::var("URL_ARCHIVE_DAYS").ok())
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(30)
        .clamp(0, 365);
    let strip = get("url_archive_strip_query")
        .or_else(|| std::env::var("URL_ARCHIVE_STRIP_QUERY").ok())
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false);
    (days, strip)
}

pub async fn get_settings(
    State(state): State<AppState>,
    axum::Extension(cu): axum::Extension<CurrentUser>,
) -> Result<Json<Value>, ApiError> {
    let (days, strip) = url_archive_settings(&state).await;
    let mut email = json!({});
    if cu.0.role == "admin" {
        if let Ok(client) = state.store.pool().get().await {
            for key in [
                "dashboard_email_to",
                "dashboard_email_at",
                "dashboard_email_period",
            ] {
                if let Ok(Some(r)) = client
                    .query_opt("SELECT value FROM app_settings WHERE key = $1", &[&key])
                    .await
                {
                    email[key] = r.get::<_, String>(0).into();
                }
            }
        }
    }
    Ok(Json(json!({
        "dashboard_email": email,
        "mask_users": get_bool(&state, "mask_users").await,
        "url_archive_days": days,
        "url_archive_strip_query": strip,
    })))
}

#[derive(Debug, Deserialize)]
pub struct SettingsBody {
    pub mask_users: Option<bool>,
    pub dashboard_refresh_minutes: Option<i64>,
    /// Comma separated recipients of the daily chart snapshot e-mail (empty = off).
    pub dashboard_email_to: Option<String>,
    /// "HH:MM" server time to send it; empty = off.
    pub dashboard_email_at: Option<String>,
    /// today, 7d or 30d.
    pub dashboard_email_period: Option<String>,
    /// Days of URL archive kept (0 turns it off); applied by the collector within a few minutes.
    pub url_archive_days: Option<i64>,
    /// Drop everything after `?` or `#` before archiving (smaller, fewer duplicates).
    pub url_archive_strip_query: Option<bool>,
    /// "HH:MM" (server time) to refresh once a day; empty to go back to every N minutes.
    pub dashboard_refresh_at: Option<String>,
}

pub async fn put_settings(
    State(state): State<AppState>,
    Json(b): Json<SettingsBody>,
) -> Result<Json<Value>, ApiError> {
    // Non-GET requests already require the administrator role (auth middleware).
    let mut values: Vec<(&str, String)> = Vec::new();
    if let Some(to) = b.dashboard_email_to.as_deref().map(str::trim) {
        let list: Vec<&str> = to
            .split([',', ';', ' '])
            .filter(|s| !s.is_empty())
            .collect();
        if list.len() > 20 || list.iter().any(|a| !a.contains('@') || a.len() > 200) {
            return Err(ApiError::bad_request(
                "recipients must be e-mail addresses (at most 20)",
            ));
        }
        values.push(("dashboard_email_to", list.join(",")));
    }
    if let Some(at) = b.dashboard_email_at.as_deref().map(str::trim) {
        if !at.is_empty() && crate::dashboard::parse_at(at).is_none() {
            return Err(ApiError::bad_request("e-mail time must be HH:MM"));
        }
        values.push(("dashboard_email_at", at.to_string()));
    }
    if let Some(p) = b.dashboard_email_period.as_deref() {
        if !crate::dashboard::PERIODS.contains(&p) {
            return Err(ApiError::bad_request("period must be today, 7d or 30d"));
        }
        values.push(("dashboard_email_period", p.to_string()));
    }
    if let Some(d) = b.url_archive_days {
        if !(0..=365).contains(&d) {
            return Err(ApiError::bad_request("URL archive days must be 0 to 365"));
        }
        values.push(("url_archive_days", d.to_string()));
    }
    if let Some(s) = b.url_archive_strip_query {
        values.push(("url_archive_strip_query", s.to_string()));
    }
    if let Some(m) = b.dashboard_refresh_minutes {
        if !(1..=1440).contains(&m) {
            return Err(ApiError::bad_request("refresh minutes must be 1 to 1440"));
        }
        values.push(("dashboard_refresh_minutes", m.to_string()));
    }
    if let Some(at) = b.dashboard_refresh_at.as_deref().map(str::trim) {
        if !at.is_empty() && crate::dashboard::parse_at(at).is_none() {
            return Err(ApiError::bad_request("refresh time must be HH:MM"));
        }
        values.push(("dashboard_refresh_at", at.to_string()));
    }
    let client = state.store.pool().get().await?;
    for (key, value) in values {
        client
            .execute(
                "INSERT INTO app_settings (key, value) VALUES ($1, $2)
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                &[&key, &value],
            )
            .await?;
    }
    if let Some(m) = b.mask_users {
        client
            .execute(
                "INSERT INTO app_settings (key, value) VALUES ('mask_users', $1)
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                &[&if m { "true" } else { "false" }],
            )
            .await?;
    }
    Ok(Json(json!({ "ok": true })))
}

/// Log API requests slower than `SLOW_REQUEST_MS` (default 2000) so slow reports are easy to find.
pub async fn slow_log(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    static LIMIT_MS: std::sync::OnceLock<u128> = std::sync::OnceLock::new();
    let limit = *LIMIT_MS.get_or_init(|| {
        std::env::var("SLOW_REQUEST_MS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(2000)
    });
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let start = std::time::Instant::now();
    let res = next.run(req).await;
    let ms = start.elapsed().as_millis();
    if ms >= limit {
        tracing::warn!(%method, %path, status = res.status().as_u16(), elapsed_ms = ms as u64, "slow request");
    }
    res
}

/// Baseline browser hardening for every response.
pub async fn security_headers(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    for (k, v) in [
        ("content-security-policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        ("permissions-policy", "camera=(), microphone=(), geolocation=()"),
    ] {
        h.insert(k, axum::http::HeaderValue::from_static(v));
    }
    res
}

#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    pub limit: Option<i64>,
    pub format: Option<String>,
}

/// Recent audit entries (administrators only; JSON or CSV).
pub async fn audit(
    State(state): State<AppState>,
    axum::Extension(cu): axum::Extension<CurrentUser>,
    axum::extract::Query(q): axum::extract::Query<AuditQuery>,
) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse;
    if cu.0.role != "admin" {
        return Ok((
            axum::http::StatusCode::FORBIDDEN,
            Json(json!({"error": "administrator role required"})),
        )
            .into_response());
    }
    let limit = q.limit.unwrap_or(200).clamp(1, 5000);
    let client = state.store.pool().get().await?;
    let rows = client
        .query(
            "SELECT ts, username, action, detail, ip FROM audit_log ORDER BY ts DESC LIMIT $1",
            &[&limit],
        )
        .await?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| json!({"ts": r.get::<_, chrono::DateTime<chrono::Utc>>(0), "user": r.get::<_, Option<String>>(1), "action": r.get::<_, String>(2), "detail": r.get::<_, Option<String>>(3), "ip": r.get::<_, Option<String>>(4)}))
        .collect();
    if q.format.as_deref() == Some("csv") {
        let esc = |s: &str| {
            let s = if s.starts_with(['=', '+', '-', '@']) {
                format!("'{s}")
            } else {
                s.to_string()
            };
            format!("\"{}\"", s.replace('"', "\"\""))
        };
        let mut out = String::from("time,user,action,detail,ip\n");
        for i in &items {
            out.push_str(&format!(
                "{},{},{},{},{}\n",
                esc(i["ts"].as_str().unwrap_or("")),
                esc(i["user"].as_str().unwrap_or("")),
                esc(i["action"].as_str().unwrap_or("")),
                esc(i["detail"].as_str().unwrap_or("")),
                esc(i["ip"].as_str().unwrap_or(""))
            ));
        }
        return Ok((
            axum::http::StatusCode::OK,
            [
                ("content-type", "text/csv; charset=utf-8"),
                (
                    "content-disposition",
                    "attachment; filename=\"kira-audit.csv\"",
                ),
            ],
            out,
        )
            .into_response());
    }
    Ok(Json(json!({ "items": items })).into_response())
}
