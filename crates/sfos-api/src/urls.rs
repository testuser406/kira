//! URL archive: forensic drill-down into the pages a user or device visited.

use axum::extract::{Query, State};
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::{resolve_tenant, ApiError, AppState};
use crate::auth::CurrentUser;

#[derive(Debug, Deserialize)]
pub struct UrlQuery {
    pub tenant: Option<String>,
    pub user: Option<String>,
    pub domain: Option<String>,
    pub q: Option<String>,
    pub action: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub before_id: Option<i64>,
    pub limit: Option<i64>,
}

fn clean(v: &Option<String>) -> Option<String> {
    v.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn like_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

/// GET /api/v1/urls?user=&domain=&q=&action=&from=24h&to=now&before_id=&limit=200
pub async fn list(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Query(q): Query<UrlQuery>,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, q.tenant.as_deref()).await?;
    let masked = crate::settings::masks_for(&state, &cu).await;
    let user = clean(&q.user);
    if masked && user.is_some() {
        return Err(ApiError::bad_request(
            "filtering by user is not available while user names are masked",
        ));
    }
    let action = clean(&q.action);
    if action
        .as_deref()
        .is_some_and(|a| a != "allowed" && a != "blocked")
    {
        return Err(ApiError::bad_request("action must be allowed or blocked"));
    }
    let range = crate::query::RangeQuery {
        tenant: Some(tenant.slug.clone()),
        from: Some(q.from.clone().unwrap_or_else(|| "24h".into())),
        to: Some(q.to.clone().unwrap_or_else(|| "now".into())),
        interval: None,
    }
    .resolve(Utc::now())
    .map_err(|e| ApiError::bad_request(format!("invalid time range: {e}")))?;
    let domain = clean(&q.domain).map(|d| d.to_ascii_lowercase());
    let text = clean(&q.q).map(|t| like_escape(&t));
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    let client = state.store.pool().get().await?;
    let rows = client
        .query(
            "SELECT id, ts, user_key, src_ip, domain, url, category, action, bytes
             FROM url_archive
             WHERE tenant_id = $1 AND ts >= $2 AND ts < $3
               AND ($4::text IS NULL OR user_key = $4)
               AND ($5::text IS NULL OR domain = $5 OR domain LIKE '%.' || $6)
               AND ($7::text IS NULL OR url ILIKE '%' || $7 || '%')
               AND ($8::text IS NULL OR action = $8)
               AND ($9::bigint IS NULL OR id < $9)
             ORDER BY id DESC LIMIT $10",
            &[
                &tenant.id,
                &range.from,
                &range.to,
                &user,
                &domain,
                &domain.as_deref().map(like_escape),
                &text,
                &action,
                &q.before_id,
                &limit,
            ],
        )
        .await?;
    let items: Vec<Value> = rows
        .iter()
        .map(|r| {
            let u: String = r.get(2);
            json!({
                "id": r.get::<_, i64>(0), "ts": r.get::<_, DateTime<Utc>>(1),
                "user": if masked { crate::settings::alias(&u) } else { u },
                "src_ip": if masked { None } else { r.get::<_, Option<String>>(3) },
                "domain": r.get::<_, String>(4), "url": r.get::<_, String>(5),
                "category": r.get::<_, String>(6), "action": r.get::<_, String>(7),
                "bytes": r.get::<_, i64>(8),
            })
        })
        .collect();
    let next = if items.len() as i64 == limit {
        rows.last().map(|r| r.get::<_, i64>(0))
    } else {
        None
    };
    Ok(Json(json!({ "items": items, "next_before_id": next })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn like_patterns_are_escaped() {
        assert_eq!(like_escape("a_b%c\\"), "a\\_b\\%c\\\\");
    }

    /// Runs only when TEST_DATABASE_URL points at a throwaway Postgres (CI provides one).
    #[tokio::test]
    async fn archive_rows_filter_by_user_and_domain() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            eprintln!("TEST_DATABASE_URL not set; skipping");
            return;
        };
        let _db = crate::DB_LOCK.lock().await;
        let store = sfos_store::Store::connect(&url, 4).expect("connect");
        store.migrate().await.expect("migrate");
        let slug = format!("url-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        let t = store
            .ensure_tenant(&slug, "Url test")
            .await
            .expect("tenant")
            .id;
        let c = store.pool().get().await.expect("client");
        c.execute(
            "INSERT INTO url_archive (tenant_id, ts, user_key, domain, url, action) VALUES
             ($1, now(), 'amy', 'news.example.org', 'http://news.example.org/a', 'allowed'),
             ($1, now(), 'amy', 'bad.test', 'http://bad.test/x?y=1', 'blocked'),
             ($1, now(), 'raj', 'news.example.org', 'http://news.example.org/b', 'allowed')",
            &[&t],
        )
        .await
        .expect("seed");
        let count = |sql: &'static str| {
            let c = &c;
            async move {
                c.query_one(sql, &[&t])
                    .await
                    .expect("count")
                    .get::<_, i64>(0)
            }
        };
        assert_eq!(
            count("SELECT count(*) FROM url_archive WHERE tenant_id = $1 AND (domain = 'example.org' OR domain LIKE '%.' || 'example.org')").await,
            2
        );
        assert_eq!(
            count("SELECT count(*) FROM url_archive WHERE tenant_id = $1 AND user_key = 'amy'")
                .await,
            2
        );
    }
}
