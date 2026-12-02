//! Safeguarding keyword library: built-in groups plus per-tenant custom terms and exclusions,
//! matched against internet searches (and shown as a report, findings and alerts).

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use chrono::{DateTime, Duration, Timelike, Utc};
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
    client: &tokio_postgres::Client,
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

/// Weight of one match by group severity.
fn severity_weight(sev: &str) -> f64 {
    match sev {
        "high" => 10.0,
        "medium" => 4.0,
        _ => 1.0,
    }
}

/// Searches between 22:00 and 05:59 UTC count 1.5x.
fn is_night(ts: DateTime<Utc>) -> bool {
    let h = ts.hour();
    !(6..22).contains(&h)
}

/// Risk score for one user: severity-weighted matches (night boost), +5 per extra active day,
/// +3 per extra group. `hits` = (time, severity, group).
pub fn risk_score(hits: &[(DateTime<Utc>, &str, &str)]) -> i64 {
    let mut total = 0.0;
    let mut days = std::collections::HashSet::new();
    let mut groups = std::collections::HashSet::new();
    for (ts, sev, g) in hits {
        total += severity_weight(sev) * if is_night(*ts) { 1.5 } else { 1.0 };
        days.insert(ts.date_naive());
        groups.insert(*g);
    }
    total +=
        5.0 * days.len().saturating_sub(1) as f64 + 3.0 * groups.len().saturating_sub(1) as f64;
    total.round() as i64
}

fn scores_by_user(hits: &[Hit]) -> HashMap<&str, i64> {
    let mut per: HashMap<&str, Vec<ScoreInput>> = HashMap::new();
    for h in hits {
        per.entry(h.user.as_str())
            .or_default()
            .push((h.ts, h.group.severity, h.group.key));
    }
    per.into_iter().map(|(u, v)| (u, risk_score(&v))).collect()
}

type ScoreInput<'a> = (DateTime<Utc>, &'a str, &'a str);
type UserAgg<'a> = (i64, Vec<&'a str>, DateTime<Utc>);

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
    client: &tokio_postgres::Client,
    tenant: Uuid,
    since: DateTime<Utc>,
    only: Option<&str>,
    members: Option<&std::collections::HashSet<String>>,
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
        if let Some(m) = members {
            if !m.contains(&crate::directory::normalise_user(&r.get::<_, String>(1))) {
                continue;
            }
        }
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
    let hits = find_hits(client, tenant, now - Duration::minutes(15), None, None).await?;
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
    pub department: Option<String>,
    pub dir_group: Option<String>,
    pub office: Option<String>,
}

impl Q {
    fn filter(&self) -> crate::directory::Filter {
        crate::directory::Filter {
            department: self.department.clone(),
            group: self.dir_group.clone(),
            office: self.office.clone(),
        }
    }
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
    let members = crate::directory::members(&client, &q.filter()).await?;
    let hits = find_hits(
        &client,
        tenant.id,
        now - Duration::days(days),
        q.group.as_deref(),
        members.as_ref(),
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
    let scores = scores_by_user(&hits);
    let mut users: Vec<(&&str, &(i64, Vec<&str>))> = by_user.iter().collect();
    users.sort_by(|a, b| {
        scores[*b.0]
            .cmp(&scores[*a.0])
            .then(b.1 .0.cmp(&a.1 .0))
            .then(a.0.cmp(b.0))
    });
    let users: Vec<Value> = users
        .into_iter()
        .take(50)
        .map(|(u, (n, gs))| json!({"user": name(u), "hits": n, "groups": gs, "score": scores[*u]}))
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

#[derive(Debug, Deserialize)]
pub struct UserQ {
    pub tenant: Option<String>,
    pub user: Option<String>,
    pub days: Option<i64>,
}

/// GET /api/v1/safeguarding/user?user=&days=30 - risk profile of one user (not available to masked viewers).
pub async fn user_profile(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Query(q): Query<UserQ>,
) -> Result<Json<Value>, ApiError> {
    let tenant = resolve_tenant(&state, q.tenant.as_deref()).await?;
    if crate::settings::masks_for(&state, &cu).await {
        return Err(ApiError::bad_request(
            "user profiles are hidden while user names are masked",
        ));
    }
    let user = q.user.as_deref().map(str::trim).unwrap_or("");
    if user.is_empty() {
        return Err(ApiError::bad_request("user is required"));
    }
    let days = q.days.unwrap_or(30).clamp(1, 90);
    let client = state.store.pool().get().await?;
    let hits: Vec<Hit> = find_hits(
        &client,
        tenant.id,
        Utc::now() - Duration::days(days),
        None,
        None,
    )
    .await?
    .into_iter()
    .filter(|h| h.user.eq_ignore_ascii_case(user))
    .collect();
    let score = scores_by_user(&hits).values().next().copied().unwrap_or(0);
    let mut daily: std::collections::BTreeMap<String, i64> = std::collections::BTreeMap::new();
    let mut by_group: HashMap<&str, i64> = HashMap::new();
    for h in &hits {
        *daily
            .entry(h.ts.format("%Y-%m-%d").to_string())
            .or_default() += 1;
        *by_group.entry(h.group.name).or_default() += 1;
    }
    let mut groups: Vec<(&str, i64)> = by_group.into_iter().collect();
    groups.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
    Ok(Json(json!({
        "user": user, "days": days, "score": score, "total": hits.len(),
        "daily": daily.into_iter().map(|(d, n)| json!({"day": d, "count": n})).collect::<Vec<_>>(),
        "groups": groups.into_iter().map(|(g, n)| json!({"group": g, "count": n})).collect::<Vec<_>>(),
        "hits": hits.iter().take(100).map(|h| json!({
            "ts": h.ts, "term": h.term, "engine": h.engine, "blocked": h.blocked,
            "group_name": h.group.name, "severity": h.group.severity})).collect::<Vec<_>>(),
    })))
}

/// Safeguarding summary report (users ranked by risk, groups, matches) for the report engine.
#[allow(clippy::too_many_arguments)]
pub async fn build_summary(
    client: &tokio_postgres::Client,
    tenant: Uuid,
    tenant_name: &str,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    user: Option<String>,
    top: i64,
    filter: &crate::directory::Filter,
) -> Result<crate::summary::Summary, ApiError> {
    use crate::summary::{col, kpi, section, ts_label, Chart, Dataset, Summary};
    let members = crate::directory::members(client, filter).await?;
    let mut hits = find_hits(client, tenant, from, None, members.as_ref()).await?;
    hits.retain(|h| {
        h.ts < to
            && user
                .as_deref()
                .is_none_or(|u| h.user.eq_ignore_ascii_case(u))
    });
    let scores = scores_by_user(&hits);
    let day = (to - from) > Duration::hours(72);
    let gran = if day { "day" } else { "hour" };
    let fmt = if day { "%b %d" } else { "%d %H:00" };

    let mut users: HashMap<&str, UserAgg> = HashMap::new();
    for h in &hits {
        let e = users.entry(h.user.as_str()).or_insert((0, vec![], h.ts));
        e.0 += 1;
        if !e.1.contains(&h.group.name) {
            e.1.push(h.group.name);
        }
        e.2 = e.2.max(h.ts);
    }
    let top_score = scores.values().copied().max().unwrap_or(0);
    let groups_hit = GROUPS
        .iter()
        .filter(|g| hits.iter().any(|h| h.group.key == g.key))
        .count();
    let kpis = vec![
        kpi("Matches", hits.len() as i64, "count"),
        kpi("Users flagged", users.len() as i64, "count"),
        kpi("Groups triggered", groups_hit as i64, "count"),
        kpi("Highest risk score", top_score, "count"),
    ];

    // Trend.
    let mut buckets: std::collections::BTreeMap<DateTime<Utc>, i64> = Default::default();
    for h in &hits {
        let t = if day {
            h.ts.date_naive().and_hms_opt(0, 0, 0)
        } else {
            h.ts.date_naive().and_hms_opt(h.ts.hour(), 0, 0)
        };
        if let Some(t) = t {
            *buckets.entry(t.and_utc()).or_default() += 1;
        }
    }
    let mut trend = section("Matches over time", vec![], vec![]);
    trend.chart = Some(Chart {
        unit: "count",
        labels: buckets.keys().map(|t| t.format(fmt).to_string()).collect(),
        datasets: vec![Dataset {
            name: "Matches".into(),
            values: buckets.values().map(|v| *v as f64).collect(),
        }],
    });
    if hits.is_empty() {
        trend.note = Some("No searches matched the safeguarding keyword groups in this period. Searches are only visible for HTTP or HTTPS with SSL/TLS inspection.".into());
    }

    let rows = GROUPS
        .iter()
        .map(|g| {
            let mine: Vec<&Hit> = hits.iter().filter(|h| h.group.key == g.key).collect();
            let mut u: Vec<&str> = mine.iter().map(|h| h.user.as_str()).collect();
            u.sort_unstable();
            u.dedup();
            vec![
                json!(g.name),
                json!(g.severity),
                json!(mine.len()),
                json!(u.len()),
            ]
        })
        .collect();
    let by_group = section(
        "Matches by group",
        vec![
            col("Group", "text"),
            col("Severity", "text"),
            col("Matches", "count"),
            col("Users", "count"),
        ],
        rows,
    );

    let mut ranked: Vec<(&&str, &UserAgg)> = users.iter().collect();
    ranked.sort_by(|a, b| scores[*b.0].cmp(&scores[*a.0]).then(a.0.cmp(b.0)));
    let rows = ranked
        .into_iter()
        .take(top.max(5) as usize)
        .map(|(u, (n, gs, last))| {
            vec![
                json!(u),
                json!(scores[*u]),
                json!(n),
                json!(gs.join(", ")),
                json!(ts_label(*last)),
            ]
        })
        .collect();
    let by_user = section(
        "Users by risk score",
        vec![
            col("User", "text"),
            col("Risk score", "count"),
            col("Matches", "count"),
            col("Groups", "text"),
            col("Last match (UTC)", "text"),
        ],
        rows,
    );

    let rows = hits
        .iter()
        .take(top.max(25) as usize)
        .map(|h| {
            vec![
                json!(ts_label(h.ts)),
                json!(h.user),
                json!(format!("{}: {}", h.engine, h.term)),
                json!(h.group.name),
                json!(if h.blocked { "blocked" } else { "allowed" }),
            ]
        })
        .collect();
    let recent = section(
        "Matched searches",
        vec![
            col("Time (UTC)", "text"),
            col("User", "text"),
            col("Search", "text"),
            col("Group", "text"),
            col("Result", "text"),
        ],
        rows,
    );
    Ok(Summary {
        report_type: "safeguarding".into(),
        title: "Safeguarding".into(),
        tenant: tenant_name.to_string(),
        from,
        to,
        generated: Utc::now(),
        granularity: gran,
        user,
        kpis,
        sections: vec![trend, by_group, by_user, recent],
    })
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
    use chrono::TimeZone;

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
    fn risk_score_rewards_severity_nights_repeats_and_spread() {
        let day1 = Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap();
        let night1 = Utc.with_ymd_and_hms(2026, 12, 1, 23, 0, 0).unwrap();
        let day2 = Utc.with_ymd_and_hms(2026, 12, 2, 12, 0, 0).unwrap();
        assert_eq!(risk_score(&[]), 0);
        assert_eq!(risk_score(&[(day1, "low", "bypass")]), 1);
        assert_eq!(risk_score(&[(day1, "high", "weapons")]), 10);
        assert_eq!(risk_score(&[(night1, "high", "weapons")]), 15);
        // two days (+5) and two groups (+3): 10 + 4 + 8
        assert_eq!(
            risk_score(&[(day1, "high", "weapons"), (day2, "medium", "adult")]),
            22
        );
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

        let sum = build_summary(
            &c,
            t,
            "Safeguard test",
            now - Duration::hours(1),
            now + Duration::hours(1),
            None,
            10,
            &crate::directory::Filter::default(),
        )
        .await
        .expect("summary");
        assert_eq!(sum.kpis[0].value, 1.0);
        assert_eq!(sum.sections[2].rows[0][0], json!("alice"));
        assert_eq!(sum.sections[2].rows.len(), 1);
    }
}
