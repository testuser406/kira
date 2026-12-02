//! Static IP -> user map for Wi-Fi users: a CSV (ip, username) uploaded from time to time.

use std::net::IpAddr;

use axum::extract::{Query, State};
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::{resolve_tenant, ApiError, AppState};
use crate::auth::CurrentUser;
use crate::directory::{normalise_user, split_csv_line};

/// Parse a CSV with a header row (columns `ip`|`address` and `username`|`user`|`name`).
/// Returns the valid pairs and the rejected lines (line number and reason).
pub type Parsed = (Vec<(String, String)>, Vec<String>);

pub fn parse_ip_csv(text: &str) -> Result<Parsed, String> {
    let mut lines = text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty());
    let (_, header) = lines.next().ok_or("the file is empty")?;
    let header: Vec<String> = split_csv_line(header.trim_start_matches('\u{feff}'))
        .into_iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    let idx = |names: &[&str]| header.iter().position(|h| names.contains(&h.as_str()));
    let ip_i =
        idx(&["ip", "ip_address", "address", "ipaddress"]).ok_or("an 'ip' column is required")?;
    let user_i =
        idx(&["username", "user", "name", "login"]).ok_or("a 'username' column is required")?;
    let mut seen = std::collections::HashMap::new();
    let mut rejected = Vec::new();
    for (n, line) in lines {
        let f = split_csv_line(line);
        let ip = f.get(ip_i).map(String::as_str).unwrap_or("").trim();
        let user = normalise_user(f.get(user_i).map(String::as_str).unwrap_or(""));
        match ip.parse::<IpAddr>() {
            Ok(a) if !user.is_empty() => {
                seen.insert(a.to_string(), user); // the last line for an IP wins
            }
            Ok(_) => rejected.push(format!("line {}: username is empty", n + 1)),
            Err(_) => rejected.push(format!("line {}: '{ip}' is not an IP address", n + 1)),
        }
    }
    if seen.len() > 200_000 {
        return Err("too many rows (max 200000)".into());
    }
    let mut out: Vec<(String, String)> = seen.into_iter().collect();
    out.sort();
    Ok((out, rejected))
}

#[derive(Debug, Deserialize)]
pub struct ImportQuery {
    pub tenant: Option<String>,
    /// Default true: the file is a full snapshot, so IPs missing from it are removed.
    pub replace: Option<bool>,
}

/// POST /api/v1/ip-users/import?replace=true (admin): body is the CSV text.
pub async fn import(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Query(q): Query<ImportQuery>,
    body: String,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, q.tenant.as_deref()).await?;
    let (pairs, rejected) = parse_ip_csv(&body).map_err(ApiError::bad_request)?;
    if pairs.is_empty() {
        return Err(ApiError::bad_request(format!(
            "no valid rows found{}",
            rejected
                .first()
                .map(|r| format!(" ({r})"))
                .unwrap_or_default()
        )));
    }
    let mut client = state.store.pool().get().await?;
    let tx = client.transaction().await?;
    let ips: Vec<String> = pairs.iter().map(|p| p.0.clone()).collect();
    let users: Vec<String> = pairs.iter().map(|p| p.1.clone()).collect();
    tx.execute(
        "INSERT INTO ip_user_map (tenant_id, ip, username, updated_at)
         SELECT $1, ip, username, now() FROM UNNEST($2::text[], $3::text[]) AS t(ip, username)
         ON CONFLICT (tenant_id, ip) DO UPDATE SET username = EXCLUDED.username, updated_at = now()",
        &[&tenant.id, &ips, &users],
    )
    .await?;
    let removed = if q.replace.unwrap_or(true) {
        tx.execute(
            "DELETE FROM ip_user_map WHERE tenant_id = $1 AND NOT (ip = ANY($2))",
            &[&tenant.id, &ips],
        )
        .await?
    } else {
        0
    };
    tx.commit().await?;
    state
        .store
        .audit(
            Some(&cu.0.username),
            "ip_user_import",
            &format!("{} rows", pairs.len()),
            None,
        )
        .await;
    Ok(Json(json!({
        "imported": pairs.len(), "removed": removed,
        "rejected": rejected.len(), "rejected_examples": rejected.iter().take(10).collect::<Vec<_>>()
    })))
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub tenant: Option<String>,
    pub search: Option<String>,
    pub limit: Option<i64>,
}

/// GET /api/v1/ip-users?search= (hidden while user names are masked)
pub async fn list(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    if crate::settings::masks_for(&state, &cu).await {
        return Err(ApiError::bad_request(
            "the IP map is hidden while user names are masked",
        ));
    }
    let tenant = resolve_tenant(&state, q.tenant.as_deref()).await?;
    let client = state.store.pool().get().await?;
    let search = q
        .search
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let like = search
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    let rows = client
        .query(
            "SELECT ip, username, updated_at FROM ip_user_map
             WHERE tenant_id = $1 AND ($2 = '' OR ip LIKE '%' || $3 || '%' OR username LIKE '%' || $3 || '%')
             ORDER BY CASE WHEN ip ~ '^[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+$' THEN ip::inet END NULLS LAST, ip
             LIMIT $4",
            &[&tenant.id, &search, &like, &q.limit.unwrap_or(300).clamp(1, 2000)],
        )
        .await?;
    let total: i64 = client
        .query_one(
            "SELECT count(*)::bigint FROM ip_user_map WHERE tenant_id = $1",
            &[&tenant.id],
        )
        .await?
        .get(0);
    let last: Option<DateTime<Utc>> = client
        .query_one(
            "SELECT max(updated_at) FROM ip_user_map WHERE tenant_id = $1",
            &[&tenant.id],
        )
        .await?
        .get(0);
    Ok(Json(json!({
        "total": total, "updated_at": last,
        "items": rows.iter().map(|r| json!({"ip": r.get::<_, String>(0), "username": r.get::<_, String>(1),
            "updated_at": r.get::<_, DateTime<Utc>>(2)})).collect::<Vec<_>>()
    })))
}

#[derive(Debug, Deserialize)]
pub struct TenantOnly {
    pub tenant: Option<String>,
}

/// DELETE /api/v1/ip-users (admin): remove the whole map.
pub async fn clear(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Query(q): Query<TenantOnly>,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, q.tenant.as_deref()).await?;
    let client = state.store.pool().get().await?;
    let n = client
        .execute(
            "DELETE FROM ip_user_map WHERE tenant_id = $1",
            &[&tenant.id],
        )
        .await?;
    state
        .store
        .audit(Some(&cu.0.username), "ip_user_clear", &n.to_string(), None)
        .await;
    Ok(Json(json!({ "deleted": n })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_rows_are_validated_and_normalised() {
        let csv = "IP,Name\n10.1.0.5,CORP\\Asha\n10.1.0.6,\"bob@x.com\"\n10.1.0.5,asha.k\nnot-an-ip,zed\n10.1.0.7,\n2001:db8::1,v6user\n";
        let (ok, bad) = parse_ip_csv(csv).expect("csv");
        assert_eq!(
            ok,
            vec![
                ("10.1.0.5".to_string(), "asha.k".to_string()),
                ("10.1.0.6".to_string(), "bob".to_string()),
                ("2001:db8::1".to_string(), "v6user".to_string()),
            ]
        );
        assert_eq!(bad.len(), 2);
        assert!(parse_ip_csv("a,b\n1,2\n").is_err());
        assert!(parse_ip_csv("").is_err());
    }
}
