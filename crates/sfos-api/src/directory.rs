//! User directory: department / office / group per user, from a CSV import or an LDAP (Active Directory) sync.

use std::collections::{HashMap, HashSet};

use axum::extract::{Query, State};
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::{ApiError, AppState};
use crate::auth::CurrentUser;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DirUser {
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub department: String,
    pub office: String,
    pub groups: Vec<String>,
}

/// `DOMAIN\Alice` and `alice@corp.example` both become `alice`.
pub fn normalise_user(raw: &str) -> String {
    let s = raw.trim();
    let s = s.rsplit('\\').next().unwrap_or(s);
    let s = s.split('@').next().unwrap_or(s);
    s.to_ascii_lowercase()
}

pub(crate) fn split_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out.into_iter().map(|f| f.trim().to_string()).collect()
}

fn split_groups(s: &str) -> Vec<String> {
    let mut g: Vec<String> = s
        .split([';', '|'])
        .map(|x| x.trim().to_string())
        .filter(|x| !x.is_empty())
        .collect();
    g.sort();
    g.dedup();
    g
}

/// Parse a CSV with a header row. Columns (any order): username, display_name|name, email, department,
/// office, groups|group (several groups separated by `;` or `|`).
pub fn parse_csv(text: &str) -> Result<Vec<DirUser>, String> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let header = lines.next().ok_or("the file is empty")?;
    let header: Vec<String> = split_csv_line(header.trim_start_matches('\u{feff}'))
        .into_iter()
        .map(|h| h.to_ascii_lowercase())
        .collect();
    let idx = |names: &[&str]| header.iter().position(|h| names.contains(&h.as_str()));
    let user_i = idx(&["username", "user", "login", "samaccountname"])
        .ok_or("a 'username' column is required")?;
    let (name_i, mail_i, dep_i, off_i, grp_i) = (
        idx(&["display_name", "name", "displayname"]),
        idx(&["email", "mail"]),
        idx(&["department", "dept"]),
        idx(&["office", "location", "site"]),
        idx(&["groups", "group"]),
    );
    let mut out = Vec::new();
    for (n, line) in lines.enumerate() {
        let f = split_csv_line(line);
        let get = |i: Option<usize>| i.and_then(|i| f.get(i)).cloned().unwrap_or_default();
        let username = normalise_user(f.get(user_i).map(String::as_str).unwrap_or(""));
        if username.is_empty() {
            return Err(format!("row {}: username is empty", n + 2));
        }
        out.push(DirUser {
            username,
            display_name: get(name_i),
            email: get(mail_i),
            department: get(dep_i),
            office: get(off_i),
            groups: split_groups(&get(grp_i)),
        });
        if out.len() > 100_000 {
            return Err("too many rows (max 100000)".into());
        }
    }
    Ok(out)
}

/// First CN of a distinguished name: `CN=Staff,OU=Groups,DC=x` -> `Staff`.
fn dn_cn(dn: &str) -> String {
    dn.split(',')
        .next()
        .and_then(|p| {
            p.trim()
                .strip_prefix("CN=")
                .or_else(|| p.trim().strip_prefix("cn="))
        })
        .unwrap_or(dn)
        .to_string()
}

/// Map one LDAP entry's attributes to a directory user.
pub fn map_entry(attrs: &HashMap<String, Vec<String>>, user_attr: &str) -> Option<DirUser> {
    let first = |k: &str| {
        attrs
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(k))
            .and_then(|(_, v)| v.first())
            .cloned()
            .unwrap_or_default()
    };
    let username = normalise_user(&first(user_attr));
    if username.is_empty() {
        return None;
    }
    let mut groups: Vec<String> = attrs
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("memberOf"))
        .map(|(_, v)| v.iter().map(|d| dn_cn(d)).collect())
        .unwrap_or_default();
    groups.sort();
    groups.dedup();
    Some(DirUser {
        username,
        display_name: first("displayName"),
        email: first("mail"),
        department: first("department"),
        office: first("physicalDeliveryOfficeName"),
        groups,
    })
}

async fn upsert_users(
    client: &deadpool_postgres::Client,
    users: &[DirUser],
    source: &str,
) -> Result<u64, ApiError> {
    let mut n = 0;
    for u in users {
        n += client
            .execute(
                "INSERT INTO directory_users (username, display_name, email, department, office, groups, source, updated_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, now())
                 ON CONFLICT (username) DO UPDATE SET display_name = EXCLUDED.display_name, email = EXCLUDED.email,
                   department = EXCLUDED.department, office = EXCLUDED.office, groups = EXCLUDED.groups,
                   source = EXCLUDED.source, updated_at = now()",
                &[&u.username, &u.display_name, &u.email, &u.department, &u.office, &u.groups, &source],
            )
            .await?;
    }
    Ok(n)
}

#[derive(Debug, Deserialize)]
pub struct ImportQuery {
    /// Remove CSV-imported users that are not in this file.
    pub replace: Option<bool>,
}

/// POST /api/v1/directory/import (admin): body is the CSV text.
pub async fn import_csv(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Query(q): Query<ImportQuery>,
    body: String,
) -> Result<Json<Value>, ApiError> {
    let users = parse_csv(&body).map_err(ApiError::bad_request)?;
    let client = state.store.pool().get().await?;
    let n = upsert_users(&client, &users, "csv").await?;
    let mut removed = 0;
    if q.replace.unwrap_or(false) {
        let keep: Vec<String> = users.iter().map(|u| u.username.clone()).collect();
        removed = client
            .execute(
                "DELETE FROM directory_users WHERE source = 'csv' AND NOT (username = ANY($1))",
                &[&keep],
            )
            .await?;
    }
    state
        .store
        .audit(
            Some(&cu.0.username),
            "directory_import",
            &format!("{n} users"),
            None,
        )
        .await;
    Ok(Json(json!({ "imported": n, "removed": removed })))
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub search: Option<String>,
    pub department: Option<String>,
    pub limit: Option<i64>,
}

/// GET /api/v1/directory?search=&department= - listing and totals (hidden while user names are masked).
pub async fn list(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    if crate::settings::masks_for(&state, &cu).await {
        return Err(ApiError::bad_request(
            "the directory is hidden while user names are masked",
        ));
    }
    let client = state.store.pool().get().await?;
    let search = q
        .search
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let dep = q.department.as_deref().unwrap_or("");
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    let rows = client
        .query(
            "SELECT username, display_name, email, department, office, groups, source, updated_at
             FROM directory_users
             WHERE ($1 = '' OR username LIKE '%' || $1 || '%' OR lower(display_name) LIKE '%' || $1 || '%')
               AND ($2 = '' OR department = $2)
             ORDER BY username LIMIT $3",
            &[&search, &dep, &limit],
        )
        .await?;
    let users: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({"username": r.get::<_, String>(0), "display_name": r.get::<_, String>(1),
                   "email": r.get::<_, String>(2), "department": r.get::<_, String>(3),
                   "office": r.get::<_, String>(4), "groups": r.get::<_, Vec<String>>(5),
                   "source": r.get::<_, String>(6), "updated_at": r.get::<_, DateTime<Utc>>(7)})
        })
        .collect();
    let counts = |sql: &'static str| {
        let c = &client;
        async move {
            c.query(sql, &[]).await.map(|rows| {
                rows.iter()
                    .map(|r| json!({"name": r.get::<_, String>(0), "users": r.get::<_, i64>(1)}))
                    .collect::<Vec<Value>>()
            })
        }
    };
    let departments = counts(
        "SELECT department, count(*)::bigint FROM directory_users WHERE department <> '' GROUP BY 1 ORDER BY 2 DESC, 1",
    )
    .await?;
    let offices = counts(
        "SELECT office, count(*)::bigint FROM directory_users WHERE office <> '' GROUP BY 1 ORDER BY 2 DESC, 1",
    )
    .await?;
    let groups = counts(
        "SELECT g, count(*)::bigint FROM directory_users, unnest(groups) g GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 200",
    )
    .await?;
    let total: i64 = client
        .query_one("SELECT count(*)::bigint FROM directory_users", &[])
        .await?
        .get(0);
    let mut providers = Vec::new();
    for source in SOURCES {
        let sync = client
            .query_opt(
                "SELECT last_run, ok, message, users FROM directory_sync WHERE id = $1",
                &[&source_id(source)],
            )
            .await?
            .map(|r| {
                json!({"last_run": r.get::<_, Option<DateTime<Utc>>>(0), "ok": r.get::<_, bool>(1),
                       "message": r.get::<_, String>(2), "users": r.get::<_, i32>(3)})
            });
        providers.push(json!({"source": source, "configured": configured(source), "sync": sync}));
    }
    Ok(Json(json!({
        "total": total, "users": users, "departments": departments, "offices": offices,
        "groups": groups, "providers": providers
    })))
}

#[derive(Debug, Deserialize)]
pub struct ClearQuery {
    pub source: Option<String>,
}

/// DELETE /api/v1/directory?source=csv|ldap|entra|google (admin)
pub async fn clear(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Query(q): Query<ClearQuery>,
) -> Result<Json<Value>, ApiError> {
    let source = q.source.as_deref().unwrap_or("csv");
    if !["csv", "ldap", "entra", "google"].contains(&source) {
        return Err(ApiError::bad_request(
            "source must be csv, ldap, entra or google",
        ));
    }
    let client = state.store.pool().get().await?;
    let n = client
        .execute("DELETE FROM directory_users WHERE source = $1", &[&source])
        .await?;
    state
        .store
        .audit(Some(&cu.0.username), "directory_clear", source, None)
        .await;
    Ok(Json(json!({ "deleted": n })))
}

/// Which users match the filters. `None` = no filter is set (everyone).
#[derive(Debug, Default, Deserialize, Clone)]
pub struct Filter {
    pub department: Option<String>,
    pub group: Option<String>,
    pub office: Option<String>,
}

impl Filter {
    pub fn is_set(&self) -> bool {
        [&self.department, &self.group, &self.office]
            .iter()
            .any(|f| f.as_deref().is_some_and(|v| !v.trim().is_empty()))
    }
}

pub async fn members(
    client: &tokio_postgres::Client,
    f: &Filter,
) -> Result<Option<HashSet<String>>, ApiError> {
    if !f.is_set() {
        return Ok(None);
    }
    let v = |o: &Option<String>| o.as_deref().unwrap_or("").trim().to_string();
    let rows = client
        .query(
            "SELECT username FROM directory_users
             WHERE ($1 = '' OR department = $1) AND ($2 = '' OR $2 = ANY(groups)) AND ($3 = '' OR office = $3)",
            &[&v(&f.department), &v(&f.group), &v(&f.office)],
        )
        .await?;
    Ok(Some(rows.iter().map(|r| r.get(0)).collect()))
}

async fn directory_map(
    client: &tokio_postgres::Client,
) -> Result<HashMap<String, DirUser>, ApiError> {
    let rows = client
        .query(
            "SELECT username, department, office, groups FROM directory_users",
            &[],
        )
        .await?;
    Ok(rows
        .iter()
        .map(|r| {
            let u: String = r.get(0);
            (
                u.clone(),
                DirUser {
                    username: u,
                    department: r.get(1),
                    office: r.get(2),
                    groups: r.get(3),
                    ..DirUser::default()
                },
            )
        })
        .collect())
}

#[derive(Default, Clone, Copy)]
struct Tot {
    users: i64,
    events: i64,
    blocked: i64,
    bytes: i64,
    minutes: i64,
}

/// Department report: usage rolled up by department, office and group (users without a directory entry
/// are shown as "(not in directory)").
pub async fn build_department_summary(
    client: &tokio_postgres::Client,
    tenant: uuid::Uuid,
    tenant_name: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    filter: &Filter,
) -> Result<crate::summary::Summary, ApiError> {
    use crate::summary::{col, kpi, section, Summary};
    let dir = directory_map(client).await?;
    let allowed = members(client, filter).await?;
    let rows = client
        .query(
            "SELECT key, sum(events)::bigint, sum(blocked)::bigint, sum(bytes_up + bytes_down)::bigint, sum(minutes)::bigint
             FROM hourly_activity
             WHERE tenant_id = $1 AND hour >= date_trunc('hour', $2::timestamptz) AND hour < $3 AND dimension = 'users'
             GROUP BY key",
            &[&tenant, &from, &to],
        )
        .await?;
    const NONE: &str = "(not in directory)";
    let (mut deps, mut offs, mut grps): (
        HashMap<String, Tot>,
        HashMap<String, Tot>,
        HashMap<String, Tot>,
    ) = Default::default();
    let (mut users, mut mapped, mut all_bytes) = (0i64, 0i64, 0i64);
    for r in &rows {
        let key: String = r.get(0);
        let name = normalise_user(&key);
        if allowed.as_ref().is_some_and(|a| !a.contains(&name)) {
            continue;
        }
        let g = |i: usize| r.get::<_, Option<i64>>(i).unwrap_or(0);
        let (ev, bl, by, mi) = (g(1), g(2), g(3), g(4));
        users += 1;
        all_bytes += by;
        let d = dir.get(&name);
        if d.is_some() {
            mapped += 1;
        }
        let add = |m: &mut HashMap<String, Tot>, k: &str| {
            let t = m.entry(k.to_string()).or_default();
            t.users += 1;
            t.events += ev;
            t.blocked += bl;
            t.bytes += by;
            t.minutes += mi;
        };
        let pick = |s: Option<&str>| match s {
            Some(x) if !x.is_empty() => x.to_string(),
            _ => NONE.to_string(),
        };
        add(&mut deps, &pick(d.map(|d| d.department.as_str())));
        add(&mut offs, &pick(d.map(|d| d.office.as_str())));
        match d {
            Some(d) if !d.groups.is_empty() => {
                for gname in &d.groups {
                    add(&mut grps, gname);
                }
            }
            _ => add(&mut grps, NONE),
        }
    }
    let table = |title: &str, label: &str, m: &HashMap<String, Tot>| {
        let mut v: Vec<(&String, &Tot)> = m.iter().collect();
        v.sort_by(|a, b| b.1.bytes.cmp(&a.1.bytes).then(a.0.cmp(b.0)));
        section(
            title,
            vec![
                col(label, "text"),
                col("Users", "count"),
                col("Requests", "count"),
                col("Blocked", "count"),
                col("Traffic", "bytes"),
                col("Browse time", "minutes"),
            ],
            v.into_iter()
                .take(100)
                .map(|(k, t)| {
                    vec![
                        json!(k),
                        json!(t.users),
                        json!(t.events),
                        json!(t.blocked),
                        json!(t.bytes),
                        json!(t.minutes),
                    ]
                })
                .collect(),
        )
    };
    let mut sections = vec![
        table("Usage by department", "Department", &deps),
        table("Usage by office", "Office", &offs),
        table("Usage by group", "Group", &grps),
    ];
    if dir.is_empty() {
        sections[0].note = Some("The directory is empty. Import a CSV or configure LDAP under Firewalls & Users > Directory.".into());
    }
    let named = deps.keys().filter(|k| k.as_str() != NONE).count() as i64;
    Ok(Summary {
        report_type: "department".into(),
        title: "Department Report".into(),
        tenant: tenant_name.to_string(),
        from,
        to,
        generated: Utc::now(),
        granularity: "day",
        user: None,
        kpis: vec![
            kpi("Departments", named, "count"),
            kpi("Active users", users, "count"),
            kpi("Users in directory", mapped, "count"),
            kpi("Traffic", all_bytes, "bytes"),
        ],
        sections,
    })
}

// ---- LDAP -----------------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct LdapConfig {
    pub url: String,
    pub bind_dn: String,
    pub bind_password: String,
    pub base_dn: String,
    pub filter: String,
    pub user_attr: String,
    pub sync_minutes: u64,
}

impl LdapConfig {
    pub fn from_env() -> Option<Self> {
        let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        Some(Self {
            url: env("LDAP_URL")?,
            bind_dn: env("LDAP_BIND_DN").unwrap_or_default(),
            bind_password: env("LDAP_BIND_PASSWORD").unwrap_or_default(),
            base_dn: env("LDAP_BASE_DN")?,
            filter: env("LDAP_USER_FILTER")
                .unwrap_or_else(|| "(&(objectCategory=person)(objectClass=user))".into()),
            user_attr: env("LDAP_USER_ATTR").unwrap_or_else(|| "sAMAccountName".into()),
            sync_minutes: env("LDAP_SYNC_MINUTES")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
        })
    }
}

async fn fetch_ldap(cfg: &LdapConfig) -> Result<Vec<DirUser>, String> {
    use ldap3::adapters::{Adapter, EntriesOnly, PagedResults};
    use ldap3::{LdapConnAsync, Scope, SearchEntry};
    let (conn, mut ldap) = LdapConnAsync::new(&cfg.url)
        .await
        .map_err(|e| format!("connect: {e}"))?;
    ldap3::drive!(conn);
    ldap.simple_bind(&cfg.bind_dn, &cfg.bind_password)
        .await
        .and_then(|r| r.success())
        .map_err(|e| format!("bind: {e}"))?;
    let adapters: Vec<Box<dyn Adapter<_, _>>> = vec![
        Box::new(EntriesOnly::new()),
        Box::new(PagedResults::new(500)),
    ];
    let mut search = ldap
        .streaming_search_with(
            adapters,
            &cfg.base_dn,
            Scope::Subtree,
            &cfg.filter,
            vec![
                cfg.user_attr.as_str(),
                "displayName",
                "mail",
                "department",
                "physicalDeliveryOfficeName",
                "memberOf",
            ],
        )
        .await
        .map_err(|e| format!("search: {e}"))?;
    let mut out = Vec::new();
    while let Some(entry) = search.next().await.map_err(|e| format!("search: {e}"))? {
        let e = SearchEntry::construct(entry);
        if let Some(u) = map_entry(&e.attrs, &cfg.user_attr) {
            out.push(u);
        }
        if out.len() > 200_000 {
            break;
        }
    }
    let _ = search.finish().await;
    let _ = ldap.unbind().await;
    Ok(out)
}

pub const SOURCES: [&str; 3] = ["ldap", "entra", "google"];

fn source_id(source: &str) -> i32 {
    SOURCES
        .iter()
        .position(|s| *s == source)
        .map_or(1, |i| i as i32 + 1)
}

fn configured(source: &str) -> bool {
    match source {
        "ldap" => LdapConfig::from_env().is_some(),
        "entra" => crate::identity::EntraConfig::from_env().is_some(),
        "google" => crate::identity::GoogleConfig::from_env().is_some(),
        _ => false,
    }
}

async fn fetch_source(source: &str) -> Result<Vec<DirUser>, String> {
    match source {
        "ldap" => fetch_ldap(&LdapConfig::from_env().ok_or("LDAP is not configured (set LDAP_URL and LDAP_BASE_DN)")?).await,
        "entra" => crate::identity::fetch_entra(&crate::identity::EntraConfig::from_env().ok_or("Entra ID is not configured (set ENTRA_TENANT_ID, ENTRA_CLIENT_ID, ENTRA_CLIENT_SECRET)")?).await,
        "google" => crate::identity::fetch_google(&crate::identity::GoogleConfig::from_env().ok_or("Google Workspace is not configured (set GOOGLE_SA_KEY_FILE and GOOGLE_ADMIN_EMAIL)")?).await,
        _ => Err("unknown source".into()),
    }
}

/// Run one sync of `source` (ldap, entra or google) and record the outcome.
pub async fn sync_source(state: &AppState, source: &str) -> Result<usize, String> {
    let result = fetch_source(source).await;
    let client = state.store.pool().get().await.map_err(|e| e.to_string())?;
    let (ok, msg, n) = match &result {
        Ok(users) => (true, String::new(), users.len()),
        Err(e) => (false, e.clone(), 0),
    };
    if let Ok(users) = &result {
        upsert_users(&client, users, source)
            .await
            .map_err(|_| "database error while saving users".to_string())?;
        let keep: Vec<String> = users.iter().map(|u| u.username.clone()).collect();
        let _ = client
            .execute(
                "DELETE FROM directory_users WHERE source = $2 AND NOT (username = ANY($1))",
                &[&keep, &source],
            )
            .await;
    }
    let _ = client
        .execute(
            "INSERT INTO directory_sync (id, last_run, ok, message, users) VALUES ($4, now(), $1, $2, $3)
             ON CONFLICT (id) DO UPDATE SET last_run = now(), ok = $1, message = $2, users = $3",
            &[&ok, &msg, &(n as i32), &source_id(source)],
        )
        .await;
    result.map(|u| u.len())
}

#[derive(Debug, Deserialize)]
pub struct SyncQuery {
    pub source: Option<String>,
}

/// POST /api/v1/directory/sync?source=ldap|entra|google (admin)
pub async fn sync_now(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Query(q): Query<SyncQuery>,
) -> Result<Json<Value>, ApiError> {
    let source = q.source.as_deref().unwrap_or("ldap");
    if !SOURCES.contains(&source) {
        return Err(ApiError::bad_request(
            "source must be ldap, entra or google",
        ));
    }
    state
        .store
        .audit(Some(&cu.0.username), "directory_sync", source, None)
        .await;
    match sync_source(&state, source).await {
        Ok(n) => Ok(Json(json!({ "synced": n }))),
        Err(e) => Err(ApiError::bad_request(e)),
    }
}

fn sync_minutes(source: &str) -> u64 {
    match source {
        "ldap" => LdapConfig::from_env().map_or(0, |c| c.sync_minutes),
        "entra" => crate::identity::EntraConfig::from_env().map_or(0, |c| c.sync_minutes),
        "google" => crate::identity::GoogleConfig::from_env().map_or(0, |c| c.sync_minutes),
        _ => 0,
    }
}

/// Background sync per configured source every `<SOURCE>_SYNC_MINUTES` (off when 0).
pub fn spawn_sync(state: AppState) {
    for source in SOURCES {
        let mins = sync_minutes(source);
        if mins == 0 {
            continue;
        }
        let state = state.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(mins * 60));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                match sync_source(&state, source).await {
                    Ok(n) => tracing::info!(source, users = n, "directory sync finished"),
                    Err(e) => tracing::warn!(source, %e, "directory sync failed"),
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames_are_normalised() {
        assert_eq!(normalise_user("CORP\\Alice"), "alice");
        assert_eq!(normalise_user(" Bob@Corp.Example "), "bob");
        assert_eq!(normalise_user("carol"), "carol");
    }

    #[test]
    fn csv_parses_quotes_groups_and_columns() {
        let csv = "Username,Name,Department,Groups,Office\nCORP\\Alice,\"Smith, Alice\",Sales,staff;vip,London\nbob@x.com,,IT,\"a|b\",\n";
        let u = parse_csv(csv).expect("csv");
        assert_eq!(u.len(), 2);
        assert_eq!(u[0].username, "alice");
        assert_eq!(u[0].display_name, "Smith, Alice");
        assert_eq!(u[0].groups, vec!["staff", "vip"]);
        assert_eq!(u[0].office, "London");
        assert_eq!(u[1].groups, vec!["a", "b"]);
        assert!(parse_csv("name,dept\nx,y\n").is_err());
        assert!(parse_csv("username\n\n")
            .expect("blank rows skipped")
            .is_empty());
        assert!(parse_csv("username,department\n,Sales\n").is_err());
    }

    #[test]
    fn ldap_entries_map_to_users() {
        let mut a: HashMap<String, Vec<String>> = HashMap::new();
        a.insert("sAMAccountName".into(), vec!["Dave".into()]);
        a.insert("department".into(), vec!["Finance".into()]);
        a.insert(
            "memberOf".into(),
            vec![
                "CN=Staff,OU=Groups,DC=corp,DC=local".into(),
                "CN=Finance Team,OU=Groups,DC=corp,DC=local".into(),
            ],
        );
        let u = map_entry(&a, "sAMAccountName").expect("user");
        assert_eq!(u.username, "dave");
        assert_eq!(u.department, "Finance");
        assert_eq!(u.groups, vec!["Finance Team", "Staff"]);
        assert!(map_entry(&HashMap::new(), "sAMAccountName").is_none());
    }

    /// Runs only when TEST_DATABASE_URL points at a throwaway Postgres (CI provides one).
    #[tokio::test]
    async fn filters_select_members_and_department_report_rolls_up() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            eprintln!("TEST_DATABASE_URL not set; skipping");
            return;
        };
        let _db = crate::DB_LOCK.lock().await;
        let store = sfos_store::Store::connect(&url, 4).expect("connect");
        store.migrate().await.expect("migrate");
        let slug = format!("dir-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
        let t = store
            .ensure_tenant(&slug, "Dir test")
            .await
            .expect("tenant")
            .id;
        let tag = &slug[4..];
        let (a, b) = (format!("ann{tag}"), format!("ben{tag}"));
        let dep = format!("Dept{tag}");
        let c = store.pool().get().await.expect("client");
        upsert_users(
            &c,
            &[
                DirUser {
                    username: a.clone(),
                    department: dep.clone(),
                    groups: vec!["g1".into()],
                    ..DirUser::default()
                },
                DirUser {
                    username: b.clone(),
                    department: "Other".into(),
                    ..DirUser::default()
                },
            ],
            "csv",
        )
        .await
        .expect("upsert");
        let f = Filter {
            department: Some(dep.clone()),
            ..Filter::default()
        };
        let m = members(&c, &f).await.expect("members").expect("filtered");
        assert!(m.contains(&a) && !m.contains(&b));
        assert!(members(&c, &Filter::default())
            .await
            .expect("none")
            .is_none());
        let now = Utc::now();
        c.execute(
            "INSERT INTO hourly_activity (tenant_id, hour, dimension, key, events, allowed, blocked, bytes_up, bytes_down, minutes)
             VALUES ($1, date_trunc('hour', $2::timestamptz), 'users', $3, 10, 8, 2, 100, 400, 5),
                    ($1, date_trunc('hour', $2::timestamptz), 'users', $4, 1, 1, 0, 1, 1, 1),
                    ($1, date_trunc('hour', $2::timestamptz), 'users', 'stranger', 3, 3, 0, 10, 10, 1)",
            &[&t, &now, &format!("CORP\\{}", a.to_uppercase()), &b],
        )
        .await
        .expect("rollups");
        let s = build_department_summary(
            &c,
            t,
            "Dir test",
            now - chrono::Duration::hours(2),
            now + chrono::Duration::hours(1),
            &Filter::default(),
        )
        .await
        .expect("summary");
        let row = s.sections[0]
            .rows
            .iter()
            .find(|r| r[0] == json!(dep))
            .expect("dept row");
        assert_eq!(row[1], json!(1));
        assert_eq!(row[4], json!(500));
        assert!(s.sections[0]
            .rows
            .iter()
            .any(|r| r[0] == json!("(not in directory)")));
        let only = build_department_summary(
            &c,
            t,
            "Dir test",
            now - chrono::Duration::hours(2),
            now + chrono::Duration::hours(1),
            &f,
        )
        .await
        .expect("filtered summary");
        assert_eq!(only.kpis[1].value, 1.0);
        c.execute(
            "DELETE FROM directory_users WHERE username = ANY($1)",
            &[&vec![a, b]],
        )
        .await
        .expect("cleanup");
    }
}
