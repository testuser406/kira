//! Firewalls (tenants and the addresses their logs come from) and per-user tenant access.
//! Administrators only: source addresses and user lists are not for viewers.

use axum::extract::{Path, State};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::api::{ApiError, AppState};
use crate::auth::CurrentUser;

fn admin_only(cu: &CurrentUser) -> Result<(), ApiError> {
    if cu.0.role == "admin" {
        Ok(())
    } else {
        Err(ApiError::forbidden("administrator role required"))
    }
}

fn valid_slug(slug: &str) -> bool {
    let mut chars = slug.chars();
    slug.len() <= 63
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// `10.0.0.0/24`, `10.0.0.7` (becomes /32) or an IPv6 address/prefix; returns the normalised text.
pub fn normalise_cidr(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.contains('/') {
        raw.parse::<ipnet::IpNet>()
            .ok()
            .map(|n| n.trunc().to_string())
    } else {
        raw.parse::<std::net::IpAddr>().ok().map(|ip| match ip {
            std::net::IpAddr::V4(_) => format!("{ip}/32"),
            std::net::IpAddr::V6(_) => format!("{ip}/128"),
        })
    }
}

/// GET /api/v1/firewalls
pub async fn list(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
) -> Result<Json<Value>, ApiError> {
    admin_only(&cu)?;
    let tenants = state.store.tenant_statuses().await?;
    let sources = state.store.list_firewall_sources().await?;
    Ok(Json(json!({ "tenants": tenants, "sources": sources })))
}

#[derive(Debug, Deserialize)]
pub struct CreateBody {
    pub slug: String,
    pub name: Option<String>,
}

/// POST /api/v1/firewalls - add a firewall / site (tenant).
pub async fn create(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Json(body): Json<CreateBody>,
) -> Result<Json<Value>, ApiError> {
    admin_only(&cu)?;
    let slug = body.slug.trim().to_ascii_lowercase();
    if !valid_slug(&slug) {
        return Err(ApiError::bad_request(
            "slug must be lower-case letters, digits and dashes (max 63)",
        ));
    }
    let name = body
        .name
        .as_deref()
        .map(str::trim)
        .filter(|n| !n.is_empty())
        .unwrap_or(&slug);
    let tenant = state.store.create_tenant(&slug, name).await?;
    state
        .store
        .audit(Some(&cu.0.username), "firewall_create", &slug, None)
        .await;
    Ok(Json(
        json!({ "id": tenant.id, "slug": tenant.slug, "name": tenant.name }),
    ))
}

#[derive(Debug, Deserialize)]
pub struct RenameBody {
    pub name: String,
}

/// PUT /api/v1/firewalls/{slug}
pub async fn rename(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Path(slug): Path<String>,
    Json(body): Json<RenameBody>,
) -> Result<Json<Value>, ApiError> {
    admin_only(&cu)?;
    let name = body.name.trim();
    if name.is_empty() || name.len() > 100 {
        return Err(ApiError::bad_request(
            "name is required (max 100 characters)",
        ));
    }
    if state.store.rename_tenant(&slug, name).await? == 0 {
        return Err(ApiError::not_found("unknown firewall"));
    }
    Ok(Json(json!({ "ok": true })))
}

#[derive(Debug, Deserialize)]
pub struct SourceBody {
    pub cidr: String,
    pub label: Option<String>,
}

/// POST /api/v1/firewalls/{slug}/sources - logs from this address/network go to the firewall.
pub async fn add_source(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Path(slug): Path<String>,
    Json(body): Json<SourceBody>,
) -> Result<Json<Value>, ApiError> {
    admin_only(&cu)?;
    let cidr = normalise_cidr(&body.cidr).ok_or_else(|| {
        ApiError::bad_request("enter an IP address or a network like 10.0.0.0/24")
    })?;
    let tenant = state
        .store
        .tenant_by_slug(&slug)
        .await?
        .ok_or_else(|| ApiError::not_found("unknown firewall"))?;
    let label = body.label.unwrap_or_default();
    let source = state
        .store
        .add_firewall_source(tenant.id, &cidr, label.trim())
        .await
        .map_err(|e| {
            if e.to_string().contains("firewall_sources_cidr_key")
                || format!("{e:#}").contains("duplicate key")
            {
                ApiError::bad_request("that address is already assigned to a firewall")
            } else {
                ApiError::internal(e)
            }
        })?;
    state
        .store
        .audit(
            Some(&cu.0.username),
            "firewall_source_add",
            &format!("{cidr} -> {slug}"),
            None,
        )
        .await;
    Ok(Json(json!({ "source": source })))
}

/// DELETE /api/v1/firewalls/sources/{id}
pub async fn delete_source(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    admin_only(&cu)?;
    let n = state.store.delete_firewall_source(id).await?;
    state
        .store
        .audit(
            Some(&cu.0.username),
            "firewall_source_delete",
            &id.to_string(),
            None,
        )
        .await;
    Ok(Json(json!({ "deleted": n })))
}

/// GET /api/v1/access - users with the tenants they are limited to (none listed = all).
pub async fn access(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
) -> Result<Json<Value>, ApiError> {
    admin_only(&cu)?;
    let users = state.store.list_users().await?;
    let links = state.store.all_user_tenants().await?;
    let rows: Vec<Value> = users
        .iter()
        .map(|u| {
            let tenants: Vec<&String> = links.iter().filter(|(id, _)| *id == u.id).map(|(_, s)| s).collect();
            json!({ "id": u.id, "username": u.username, "role": u.role, "disabled": u.disabled, "tenants": tenants })
        })
        .collect();
    Ok(Json(json!({ "users": rows })))
}

#[derive(Debug, Deserialize)]
pub struct TenantsBody {
    pub slugs: Vec<String>,
}

/// PUT /api/v1/users/{id}/tenants - limit a viewer to some firewalls (empty list = all).
pub async fn set_user_tenants(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
    Json(body): Json<TenantsBody>,
) -> Result<Json<Value>, ApiError> {
    admin_only(&cu)?;
    state.store.set_user_tenants(id, &body.slugs).await?;
    state
        .store
        .audit(
            Some(&cu.0.username),
            "user_tenants_set",
            &format!("{id}: {}", body.slugs.join(",")),
            None,
        )
        .await;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Debug, serde::Deserialize)]
pub struct HistoryBody {
    /// Days of hourly history to keep (30-3650); null = the default of 400.
    pub days: Option<i32>,
}

/// PUT /api/v1/firewalls/{slug}/history (admin)
pub async fn set_history(
    axum::extract::State(state): axum::extract::State<crate::api::AppState>,
    axum::Extension(cu): axum::Extension<crate::auth::CurrentUser>,
    axum::extract::Path(slug): axum::extract::Path<String>,
    axum::Json(body): axum::Json<HistoryBody>,
) -> Result<axum::Json<serde_json::Value>, crate::api::ApiError> {
    if body.days.is_some_and(|d| !(30..=3650).contains(&d)) {
        return Err(crate::api::ApiError::bad_request(
            "days must be between 30 and 3650",
        ));
    }
    let client = state.store.pool().get().await?;
    let n = client
        .execute(
            "UPDATE tenants SET history_days = $2 WHERE slug = $1",
            &[&slug, &body.days],
        )
        .await?;
    if n == 0 {
        return Err(crate::api::ApiError::not_found("firewall not found"));
    }
    state
        .store
        .audit(
            Some(&cu.0.username),
            "history_days",
            &format!("{slug}: {:?}", body.days),
            None,
        )
        .await;
    Ok(axum::Json(
        serde_json::json!({ "slug": slug, "days": body.days }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_and_slug_validation() {
        assert_eq!(normalise_cidr("10.0.0.7").as_deref(), Some("10.0.0.7/32"));
        assert_eq!(
            normalise_cidr("10.0.0.9/24").as_deref(),
            Some("10.0.0.0/24")
        );
        assert_eq!(
            normalise_cidr("2001:db8::1").as_deref(),
            Some("2001:db8::1/128")
        );
        assert_eq!(normalise_cidr("10.0.0.0/33"), None);
        assert_eq!(normalise_cidr("nope"), None);
        assert!(valid_slug("branch-1"));
        assert!(!valid_slug("Branch"));
        assert!(!valid_slug("-x"));
        assert!(!valid_slug(""));
    }
}
