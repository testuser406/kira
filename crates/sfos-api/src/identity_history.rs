//! GET /api/v1/identity/history?user= : a user's address/device sessions and department changes.

use axum::extract::{Query, State};
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::{resolve_tenant, ApiError, AppState};
use crate::auth::CurrentUser;

#[derive(Debug, Deserialize)]
pub struct HistoryQuery {
    pub tenant: Option<String>,
    pub user: String,
}

pub async fn history(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Query(q): Query<HistoryQuery>,
) -> Result<Json<Value>, ApiError> {
    if crate::settings::masks_for(&state, &cu).await {
        return Err(ApiError::bad_request(
            "identity history is hidden while user names are masked",
        ));
    }
    let tenant = resolve_tenant(&state, q.tenant.as_deref()).await?;
    let user = crate::directory::normalise_user(&q.user);
    let client = state.store.pool().get().await?;
    let sessions = client
        .query(
            "SELECT ip, mac, source, started_at, last_seen, ended_at FROM identity_sessions
             WHERE tenant_id = $1 AND username = $2 ORDER BY started_at DESC, id DESC LIMIT 200",
            &[&tenant.id, &user],
        )
        .await?;
    let departments = client
        .query(
            "SELECT department, office, changed_at FROM directory_user_history WHERE username = $1 ORDER BY id DESC LIMIT 100",
            &[&user],
        )
        .await?;
    Ok(Json(json!({
        "user": user,
        "sessions": sessions.iter().map(|r| json!({"ip": r.get::<_, String>(0), "mac": r.get::<_, String>(1),
            "source": r.get::<_, String>(2), "started_at": r.get::<_, DateTime<Utc>>(3),
            "last_seen": r.get::<_, DateTime<Utc>>(4), "ended_at": r.get::<_, Option<DateTime<Utc>>>(5)})).collect::<Vec<_>>(),
        "departments": departments.iter().map(|r| json!({"department": r.get::<_, String>(0),
            "office": r.get::<_, String>(1), "changed_at": r.get::<_, DateTime<Utc>>(2)})).collect::<Vec<_>>(),
    })))
}
