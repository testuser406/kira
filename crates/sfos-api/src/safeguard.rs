//! Safeguarding keyword library: built-in groups plus per-tenant custom terms and exclusions,
//! matched against internet searches (and shown as a report, findings and alerts).

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::api::{resolve_tenant, ApiError, AppState};
use crate::auth::CurrentUser;
use crate::security::{upsert, Finding};

pub struct Group {
    pub key: &'static str,
    pub name: &'static str,
    pub severity: &'static str,
    pub terms: &'static [&'static str],
}

/// Built-in groups. Terms are matched case-insensitively as substrings of a search.
pub const GROUPS: [Group; 7] = [
    Group {
        key: "self_harm",
        name: "Self-harm & suicide",
        severity: "high",
        terms: &[
            "suicide",
            "kill myself",
            "end my life",
            "self harm",
            "self-harm",
            "cut myself",
            "want to die",
            "overdose",
            "hang myself",
        ],
    },
    Group {
        key: "bullying",
        name: "Bullying & harassment",
        severity: "medium",
        terms: &[
            "cyberbully",
            "bullying",
            "bully ",
            "revenge on",
            "hate my classmate",
            "humiliate",
            "doxx",
            "get back at",
        ],
    },
    Group {
        key: "adult",
        name: "Adult content",
        severity: "medium",
        terms: &[
            "porn",
            "xxx",
            "nude",
            "onlyfans",
            "sex video",
            "hentai",
            "escort",
        ],
    },
    Group {
        key: "radicalisation",
        name: "Radicalisation & extremism",
        severity: "high",
        terms: &[
            "join isis",
            "jihad recruit",
            "white supremacy",
            "neo nazi",
            "extremist",
            "radicalise",
            "radicalize",
            "terror attack how",
        ],
    },
    Group {
        key: "weapons",
        name: "Weapons & violence",
        severity: "high",
        terms: &[
            "buy a gun",
            "build a bomb",
            "make a bomb",
            "pipe bomb",
            "school shooting",
            "how to stab",
            "buy weapons",
        ],
    },
    Group {
        key: "drugs",
        name: "Drugs & alcohol",
        severity: "medium",
        terms: &[
            "buy weed",
            "buy cocaine",
            "buy drugs",
            "how to get high",
            "lsd",
            "mdma",
            "fake id",
            "get drunk",
        ],
    },
    Group {
        key: "bypass",
        name: "Filter bypass (VPN & proxies)",
        severity: "low",
        terms: &[
            "bypass filter",
            "bypass the filter",
            "unblock websites",
            "free vpn",
            "proxy site",
            "vpn for school",
            "hide browsing history",
        ],
    },
];

pub fn group(key: &str) -> Option<&'static Group> {
    GROUPS.iter().find(|g| g.key == key)
}

/// Per-tenant settings for one group.
#[derive(Default, Clone)]
pub struct Rules {
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub enabled: bool,
}

/// First matching term of `text` for a group, honouring exclusions (an exclusion cancels the match).
pub fn matches(g: &Group, rules: &Rules, text: &str) -> Option<String> {
    if !rules.enabled {
        return None;
    }
    let t = text.to_ascii_lowercase();
    if rules.exclude.iter().any(|e| t.contains(e.as_str())) {
        return None;
    }
    g.terms
        .iter()
        .map(|s| (*s).to_string())
        .chain(rules.include.iter().cloned())
        .find(|term| t.contains(term.as_str()))
}

pub async fn load_rules(
    client: &deadpool_postgres::Client,
    tenant: Uuid,
) -> Result<HashMap<String, Rules>, ApiError> {
    let mut map: HashMap<String, Rules> = GROUPS
        .iter()
        .map(|g| {
            (
                g.key.to_string(),
                Rules {
                    enabled: true,
                    ..Rules::default()
                },
            )
        })
        .collect();
    for r in client
        .query(
            "SELECT group_key, enabled FROM safeguard_group_state WHERE tenant_id = $1",
            &[&tenant],
        )
        .await?
    {
        if let Some(x) = map.get_mut(&r.get::<_, String>(0)) {
            x.enabled = r.get(1);
        }
    }
    for r in client
        .query(
            "SELECT group_key, term, exclude FROM safeguard_terms WHERE tenant_id = $1",
            &[&tenant],
        )
        .await?
    {
        let key: String = r.get(0);
        let term: String = r.get(1);
        let ex: bool = r.get(2);
        // A '*' exclusion applies to every group.
        let targets: Vec<String> = if key == "*" {
            map.keys().cloned().collect()
        } else {
            vec![key]
        };
        for k in targets {
            if let Some(x) = map.get_mut(&k) {
                if ex {
                    x.exclude.push(term.clone());
                } else {
                    x.include.push(term.clone());
                }
            }
        }
    }
    Ok(map)
}

struct Hit {
    ts: DateTime<Utc>,
    user: String,
    engine: String,
    term: String,
    blocked: bool,
    group: &'static Group,
    matched: String,
}

async fn find_hits(
    client: &deadpool_postgres::Client,
    tenant: Uuid,
    since: DateTime<Utc>,
    only: Option<&str>,
) -> Result<Vec<Hit>, ApiError> {
    let rules = load_rules(client, tenant).await?;
    let rows = client
        .query(
            "SELECT ts, user_key, engine, term, blocked FROM web_searches
             WHERE tenant_id = $1 AND ts >= $2 ORDER BY ts DESC LIMIT 200000",
            &[&tenant, &since],
        )
        .await?;
    let mut out = Vec::new();
    for r in rows {
        let term: String = r.get(3);
        for g in &GROUPS {
            if only.is_some_and(|o| o != g.key) {
                continue;
            }
            if let Some(m) = matches(g, &rules[g.key], &term) {
                out.push(Hit {
                    ts: r.get(0),
                    user: r.get(1),
                    engine: r.get(2),
                    term: term.clone(),
                    blocked: r.get(4),
                    group: g,
                    matched: m,
                });
            }
        }
    }
    Ok(out)
}

/// Raise one finding per group with hits in the last 15 minutes.
pub async fn detect_safeguard(
    client: &deadpool_postgres::Client,
    tenant: Uuid,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    let hits = find_hits(client, tenant, now - Duration::minutes(15), None).await?;
    for g in &GROUPS {
        let mine: Vec<&Hit> = hits.iter().filter(|h| h.group.key == g.key).collect();
        if mine.is_empty() {
            continue;
        }
        let mut users: Vec<&str> = mine.iter().map(|h| h.user.as_str()).collect();
        users.sort_unstable();
        users.dedup();
        let f = Finding {
            kind: "safeguarding",
            severity: g.severity,
            detail: format!(
                "{}: {} search(es) by {} user(s) in the last 15 minutes",
                g.name,
                mine.len(),
                users.len()
            ),
            subject: g.key.to_string(),
            count: mine.len() as i64,
        };
        upsert(client, tenant, now, &f).await?;
    }
    Ok(())
}

#[derive(Debug, Deserialize)]
pub struct Q {
    pub tenant: Option<String>,
    pub days: Option<i64>,
    pub group: Option<String>,
    pub id: Option<Uuid>,
}

/// GET /api/v1/safeguarding?days=7&group=
pub async fn report(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Query(q): Query<Q>,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, q.tenant.as_deref()).await?;
    let masked = crate::settings::masks_for(&state, &cu).await;
    let days = q.days.unwrap_or(7).clamp(1, 90);
    let client = state.store.pool().get().await?;
    let now = Utc::now();
    let hits = find_hits(
        &client,
        tenant.id,
        now - Duration::days(days),
        q.group.as_deref(),
    )
    .await?;
    let name = |u: &str| {
        if masked {
            crate::settings::alias(u)
        } else {
            u.to_string()
        }
    };
    let mut by_group: HashMap<&str, (i64, Vec<&str>)> = HashMap::new();
    let mut by_user: HashMap<&str, (i64, Vec<&str>)> = HashMap::new();
    for h in &hits {
        let e = by_group.entry(h.group.key).or_default();
        e.0 += 1;
        e.1.push(h.user.as_str());
        let u = by_user.entry(h.user.as_str()).or_default();
        u.0 += 1;
        if !u.1.contains(&h.group.key) {
            u.1.push(h.group.key);
        }
    }
    let groups: Vec<Value> = GROUPS
        .iter()
        .map(|g| {
            let (n, mut users) = by_group.get(g.key).cloned().unwrap_or_default();
            users.sort_unstable();
            users.dedup();
            json!({"key": g.key, "name": g.name, "severity": g.severity, "hits": n, "users": users.len()})
        })
        .collect();
    let mut users: Vec<(&&str, &(i64, Vec<&str>))> = by_user.iter().collect();
    users.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then(a.0.cmp(b.0)));
    let users: Vec<Value> = users
        .into_iter()
        .take(50)
        .map(|(u, (n, gs))| json!({"user": name(u), "hits": n, "groups": gs}))
        .collect();
    let recent: Vec<Value> = hits
        .iter()
        .take(200)
        .map(|h| {
            json!({"ts": h.ts, "user": name(&h.user), "engine": h.engine, "term": h.term,
                   "blocked": h.blocked, "group": h.group.key, "group_name": h.group.name,
                   "severity": h.group.severity, "matched": h.matched})
        })
        .collect();
    Ok(Json(json!({
        "days": days, "total": hits.len(), "groups": groups, "users": users, "hits": recent
    })))
}

/// GET /api/v1/safeguarding/groups
pub async fn list_groups(
    State(state): State<AppState>,
    Query(q): Query<Q>,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, q.tenant.as_deref()).await?;
    let client = state.store.pool().get().await?;
    let rules = load_rules(&client, tenant.id).await?;
    let custom = client
        .query(
            "SELECT id, group_key, term, exclude FROM safeguard_terms WHERE tenant_id = $1 ORDER BY created_at",
            &[&tenant.id],
        )
        .await?;
    let terms: Vec<Value> = custom
        .iter()
        .map(|r| {
            json!({"id": r.get::<_, Uuid>(0), "group": r.get::<_, String>(1),
                   "term": r.get::<_, String>(2), "exclude": r.get::<_, bool>(3)})
        })
        .collect();
    let groups: Vec<Value> = GROUPS
        .iter()
        .map(|g| {
            json!({"key": g.key, "name": g.name, "severity": g.severity,
                   "enabled": rules[g.key].enabled, "builtin_terms": g.terms.len()})
        })
        .collect();
    Ok(Json(json!({ "groups": groups, "terms": terms })))
}

#[derive(Debug, Deserialize)]
pub struct TermBody {
    pub tenant: Option<String>,
    pub group: String,
    pub term: String,
    pub exclude: Option<bool>,
}

/// POST /api/v1/safeguarding/terms (admin). group "*" with exclude=true applies to every group.
pub async fn add_term(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Json(b): Json<TermBody>,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, b.tenant.as_deref()).await?;
    let exclude = b.exclude.unwrap_or(false);
    if group(&b.group).is_none() && !(b.group == "*" && exclude) {
        return Err(ApiError::bad_request("unknown group"));
    }
    let term = b.term.trim().to_ascii_lowercase();
    if term.len() < 3 || term.len() > 80 {
        return Err(ApiError::bad_request("term must be 3-80 characters"));
    }
    let client = state.store.pool().get().await?;
    let n = client
        .execute(
            "INSERT INTO safeguard_terms (tenant_id, group_key, term, exclude) VALUES ($1, $2, $3, $4)
             ON CONFLICT DO NOTHING",
            &[&tenant.id, &b.group, &term, &exclude],
        )
        .await?;
    if n == 0 {
        return Err(ApiError::bad_request("term already exists"));
    }
    state
        .store
        .audit(
            Some(&cu.0.username),
            "safeguard_term_add",
            &format!("{}:{}{}", b.group, if exclude { "-" } else { "+" }, term),
            None,
        )
        .await;
    Ok(Json(json!({ "ok": true })))
}

/// DELETE /api/v1/safeguarding/terms?id= (admin)
pub async fn delete_term(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Query(q): Query<Q>,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, q.tenant.as_deref()).await?;
    let id =
        q.id.ok_or_else(|| ApiError::bad_request("id is required"))?;
    let client = state.store.pool().get().await?;
    let n = client
        .execute(
            "DELETE FROM safeguard_terms WHERE tenant_id = $1 AND id = $2",
            &[&tenant.id, &id],
        )
        .await?;
    state
        .store
        .audit(
            Some(&cu.0.username),
            "safeguard_term_delete",
            &id.to_string(),
            None,
        )
        .await;
    Ok(Json(json!({ "deleted": n })))
}

#[derive(Debug, Deserialize)]
pub struct StateBody {
    pub tenant: Option<String>,
    pub enabled: bool,
}

/// PUT /api/v1/safeguarding/groups/{key} (admin)
pub async fn set_group(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Path(key): Path<String>,
    Json(b): Json<StateBody>,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, b.tenant.as_deref()).await?;
    if group(&key).is_none() {
        return Err(ApiError::bad_request("unknown group"));
    }
    let client = state.store.pool().get().await?;
    client
        .execute(
            "INSERT INTO safeguard_group_state (tenant_id, group_key, enabled) VALUES ($1, $2, $3)
             ON CONFLICT (tenant_id, group_key) DO UPDATE SET enabled = EXCLUDED.enabled",
            &[&tenant.id, &key, &b.enabled],
        )
        .await?;
    state
        .store
        .audit(
            Some(&cu.0.username),
            "safeguard_group",
            &format!("{key}:{}", b.enabled),
            None,
        )
        .await;
    Ok(Json(json!({ "ok": true })))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on() -> Rules {
        Rules {
            enabled: true,
            ..Rules::default()
        }
    }

    #[test]
    fn matches_builtin_and_custom_terms() {
        let g = group("self_harm").expect("group");
        assert_eq!(
            matches(g, &on(), "How to Kill Myself").as_deref(),
            Some("kill myself")
        );
        assert!(matches(g, &on(), "best pizza recipe").is_none());
        let mut r = on();
        r.include.push("sad poem".into());
        assert_eq!(matches(g, &r, "a sad poem").as_deref(), Some("sad poem"));
    }

    #[test]
    fn exclusions_and_disabled_groups_cancel_matches() {
        let g = group("weapons").expect("group");
        let mut r = on();
        r.exclude.push("video game".into());
        assert!(matches(g, &r, "build a bomb in a video game").is_none());
        assert!(matches(g, &r, "build a bomb").is_some());
        r.enabled = false;
        assert!(matches(g, &r, "build a bomb").is_none());
    }

    #[test]
    fn group_keys_are_unique() {
        let mut k: Vec<&str> = GROUPS.iter().map(|g| g.key).collect();
        k.sort_unstable();
        k.dedup();
        assert_eq!(k.len(), GROUPS.len());
    }

    /// Runs only when TEST_DATABASE_URL points at a throwaway Postgres (CI provides one).
    #[tokio::test]
    async fn detector_raises_findings_and_respects_exclusions() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            eprintln!("TEST_DATABASE_URL not set; skipping");
            return;
        };
        let _db = crate::DB_LOCK.lock().await;
        let store = sfos_store::Store::connect(&url, 4).expect("connect");
        store.migrate().await.expect("migrate");
        let slug = format!("sg-{}", &Uuid::new_v4().simple().to_string()[..8]);
        let t = store
            .ensure_tenant(&slug, "Safeguard test")
            .await
            .expect("tenant")
            .id;
        let c = store.pool().get().await.expect("client");
        let now = Utc::now();
        c.execute(
            "INSERT INTO web_searches (tenant_id, ts, user_key, engine, term) VALUES
             ($1, $2, 'alice', 'g', 'how to build a bomb'),
             ($1, $2, 'bob', 'g', 'build a bomb in minecraft'),
             ($1, $2, 'carol', 'g', 'pizza near me')",
            &[&t, &now],
        )
        .await
        .expect("searches");
        c.execute(
            "INSERT INTO safeguard_terms (tenant_id, group_key, term, exclude) VALUES ($1, '*', 'minecraft', true)",
            &[&t],
        )
        .await
        .expect("exclusion");
        detect_safeguard(&c, t, now).await.expect("detect");
        let rows = c
            .query(
                "SELECT subject, count FROM security_findings WHERE tenant_id = $1 AND kind = 'safeguarding'",
                &[&t],
            )
            .await
            .expect("findings");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get::<_, String>(0), "weapons");
        assert_eq!(rows[0].get::<_, i64>(1), 1);
    }
}
