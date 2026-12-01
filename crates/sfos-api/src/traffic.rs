//! Where does unclassified traffic go? Destination view and manual labels for networks where
//! DPI is off. Only counts are returned (never user names), so masking does not apply.

use axum::extract::{Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use sfos_core::classify;

use crate::api::{resolve_tenant, ApiError, AppState};

#[derive(Debug, Deserialize)]
pub struct DestQuery {
    pub tenant: Option<String>,
    pub minutes: Option<i64>,
    pub limit: Option<i64>,
    pub unclassified: Option<bool>,
}

/// GET /api/v1/traffic/destinations
pub async fn destinations(
    State(state): State<AppState>,
    axum::Extension(cu): axum::Extension<crate::auth::CurrentUser>,
    Query(q): Query<DestQuery>,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, q.tenant.as_deref()).await?;
    let minutes = q.minutes.unwrap_or(60).clamp(1, 360);
    let masked = crate::settings::masks_for(&state, &cu).await;
    let mut items = state
        .store
        .top_destinations(
            tenant.id,
            minutes,
            q.limit.unwrap_or(100),
            q.unclassified.unwrap_or(false),
        )
        .await?;
    if masked {
        for d in &mut items {
            d.top_user = d.top_user.as_deref().map(crate::settings::alias);
        }
    }
    Ok(Json(json!({ "minutes": minutes, "items": items })))
}

#[derive(Debug, Deserialize)]
pub struct SourcesQuery {
    pub tenant: Option<String>,
    pub ip: String,
    pub minutes: Option<i64>,
}

/// GET /api/v1/traffic/destinations/sources?ip=x - who talked to one destination.
pub async fn sources(
    State(state): State<AppState>,
    axum::Extension(cu): axum::Extension<crate::auth::CurrentUser>,
    Query(q): Query<SourcesQuery>,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, q.tenant.as_deref()).await?;
    let masked = crate::settings::masks_for(&state, &cu).await;
    let mut items = state
        .store
        .destination_sources(tenant.id, q.ip.trim(), q.minutes.unwrap_or(60), 50)
        .await?;
    if masked {
        for s in &mut items {
            s.user = s.user.as_deref().map(crate::settings::alias);
        }
    }
    Ok(Json(json!({ "ip": q.ip.trim(), "items": items })))
}

#[derive(Debug, Deserialize)]
pub struct LabelBody {
    pub ip: String,
    pub app: String,
    pub category: Option<String>,
}

/// POST /api/v1/traffic/labels - name a destination address by hand (admin).
pub async fn set_label(
    State(state): State<AppState>,
    axum::Extension(cu): axum::Extension<crate::auth::CurrentUser>,
    Json(body): Json<LabelBody>,
) -> Result<Json<Value>, ApiError> {
    let ip = body.ip.trim().to_string();
    if ip.parse::<std::net::IpAddr>().is_err() {
        return Err(ApiError::bad_request("ip must be a valid address"));
    }
    if !classify::is_public_ip(&ip) {
        return Err(ApiError::bad_request(
            "only public addresses can be labelled",
        ));
    }
    let app = body.app.trim();
    if app.is_empty() || app.len() > 80 {
        return Err(ApiError::bad_request(
            "app name is required (max 80 characters)",
        ));
    }
    let category = body
        .category
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .unwrap_or("Custom");
    state
        .store
        .save_ip_label(&ip, None, app, category, "manual")
        .await?;
    state
        .store
        .audit(
            Some(&cu.0.username),
            "traffic_label_set",
            &format!("{ip} = {app}"),
            None,
        )
        .await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Debug, Deserialize)]
pub struct LabelDelete {
    pub ip: String,
}

/// DELETE /api/v1/traffic/labels?ip=x (admin).
pub async fn delete_label(
    State(state): State<AppState>,
    axum::Extension(cu): axum::Extension<crate::auth::CurrentUser>,
    Query(q): Query<LabelDelete>,
) -> Result<Json<Value>, ApiError> {
    let n = state.store.delete_ip_label(q.ip.trim()).await?;
    state
        .store
        .audit(
            Some(&cu.0.username),
            "traffic_label_delete",
            q.ip.trim(),
            None,
        )
        .await;
    Ok(Json(json!({ "deleted": n })))
}

#[derive(Debug, Deserialize)]
pub struct CategoriesQuery {
    pub tenant: Option<String>,
    pub hours: Option<i64>,
}

/// GET /api/v1/traffic/categories?hours=24 - firewall traffic by category and application
/// (named by the firewall, or inferred without DPI), by volume. Counts only, no user names.
pub async fn categories(
    State(state): State<AppState>,
    Query(q): Query<CategoriesQuery>,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, q.tenant.as_deref()).await?;
    let hours = q.hours.unwrap_or(24).clamp(1, 168);
    let client = state.store.pool().get().await?;
    let rank = |dim: &'static str, limit: i64| {
        let client = &client;
        let tid = tenant.id;
        async move {
            client
                .query(
                    "SELECT key, sum(events)::bigint, sum(bytes_up + bytes_down)::bigint
                     FROM minute_rollups
                     WHERE tenant_id = $1 AND dimension = $2
                       AND bucket >= now() - make_interval(hours => $3::int)
                     GROUP BY key ORDER BY 3 DESC NULLS LAST, 2 DESC LIMIT $4",
                    &[&tid, &dim, &(hours as i32), &limit],
                )
                .await
        }
    };
    let to_json = |rows: Vec<tokio_postgres::Row>| -> Vec<Value> {
        rows.iter()
            .map(|r| {
                json!({
                    "key": r.get::<_, String>(0),
                    "events": r.get::<_, i64>(1),
                    "bytes": r.get::<_, Option<i64>>(2).unwrap_or(0),
                })
            })
            .collect()
    };
    let categories = to_json(rank("traffic_categories", 30).await?);
    let applications = to_json(rank("applications", 30).await?);
    Ok(Json(
        json!({ "hours": hours, "categories": categories, "applications": applications }),
    ))
}
