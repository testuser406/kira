//! API tokens for scripts and integrations: `Authorization: Bearer kira_...`.
//! A `read` token is a viewer (GET only); a `write` token has its owner's role.

use axum::extract::{Path, State};
use axum::{Extension, Json};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::api::{ApiError, AppState};
use crate::auth::{new_token, token_hash, CurrentUser};

/// GET /api/v1/tokens - administrators see every token, viewers their own.
pub async fn list(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
) -> Result<Json<Value>, ApiError> {
    let owner = (cu.0.role != "admin").then_some(cu.0.id);
    let items = state.store.list_api_tokens(owner).await?;
    Ok(Json(json!({ "items": items })))
}

#[derive(Debug, Deserialize)]
pub struct CreateBody {
    pub name: String,
    pub scope: Option<String>,
    pub expires_days: Option<i64>,
}

/// POST /api/v1/tokens - the secret is returned once and never stored.
pub async fn create(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Json(body): Json<CreateBody>,
) -> Result<Json<Value>, ApiError> {
    let name = body.name.trim();
    if name.is_empty() || name.len() > 80 {
        return Err(ApiError::bad_request(
            "name is required (max 80 characters)",
        ));
    }
    let scope = body.scope.as_deref().unwrap_or("read");
    if scope != "read" && scope != "write" {
        return Err(ApiError::bad_request("scope must be read or write"));
    }
    let expires = match body.expires_days {
        None | Some(0) => None,
        Some(d) if (1..=3650).contains(&d) => Some(Utc::now() + Duration::days(d)),
        Some(_) => return Err(ApiError::bad_request("expires_days must be 1-3650")),
    };
    let secret = format!("kira_{}", new_token());
    let prefix = secret[..12].to_string();
    let token = state
        .store
        .create_api_token(cu.0.id, name, scope, &prefix, &token_hash(&secret), expires)
        .await?;
    state
        .store
        .audit(
            Some(&cu.0.username),
            "api_token_create",
            &format!("{name} ({scope})"),
            None,
        )
        .await;
    Ok(Json(json!({ "token": secret, "item": token })))
}

/// DELETE /api/v1/tokens/{id}
pub async fn delete(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let owner = (cu.0.role != "admin").then_some(cu.0.id);
    let n = state.store.delete_api_token(id, owner).await?;
    if n == 0 {
        return Err(ApiError::not_found("token not found"));
    }
    state
        .store
        .audit(
            Some(&cu.0.username),
            "api_token_delete",
            &id.to_string(),
            None,
        )
        .await;
    Ok(Json(json!({ "deleted": n })))
}
