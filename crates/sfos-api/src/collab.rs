//! E-mail and chat activity per user from the Microsoft 365 and Google Workspace usage reports (daily counts,
//! not message content). Parsing is separate from the network calls so it is testable without a tenant.
//!
//! Microsoft 365 needs the `Reports.Read.All` application permission on the Entra app (the same `ENTRA_*` app
//! as the directory); user names must not be concealed in the M365 admin center (Settings > Reports).
//! Google needs domain-wide delegation of `admin.reports.usage.readonly` for the `GOOGLE_*` service account.
//! Google has no per-user chat report, so Google contributes e-mail only.

use axum::extract::{Query, State};
use axum::{Extension, Json};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::api::{ApiError, AppState};
use crate::auth::CurrentUser;
use crate::directory::{normalise_user, split_csv_line};

const SOURCES: [&str; 2] = ["m365", "google"];

fn configured(source: &str) -> bool {
    match source {
        "m365" => crate::identity::EntraConfig::from_env().is_some(),
        "google" => crate::identity::GoogleConfig::from_env().is_some(),
        _ => false,
    }
}

/// Column index by header name (case-insensitive), tolerating a UTF-8 BOM.
fn columns(header: &str) -> Vec<String> {
    split_csv_line(header.trim_start_matches('\u{feff}'))
        .into_iter()
        .map(|c| c.trim().to_ascii_lowercase())
        .collect()
}

fn num(v: Option<&String>) -> i32 {
    v.and_then(|s| s.trim().parse::<i64>().ok())
        .unwrap_or(0)
        .clamp(0, i32::MAX as i64) as i32
}

/// Graph `getEmailActivityUserDetail` CSV -> (user, sent, received).
pub fn parse_m365_email(text: &str) -> Vec<(String, i32, i32)> {
    parse_csv_report(text, &["send count"], &["receive count"])
}

/// Graph `getTeamsUserActivityUserDetail` CSV -> (user, chat messages, meetings).
pub fn parse_m365_teams(text: &str) -> Vec<(String, i32, i32)> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let Some(h) = lines.next() else {
        return vec![];
    };
    let cols = columns(h);
    let idx = |name: &str| cols.iter().position(|c| c == name);
    let Some(u) = idx("user principal name") else {
        return vec![];
    };
    let (team, private, meet) = (
        idx("team chat message count"),
        idx("private chat message count"),
        idx("meeting count"),
    );
    lines
        .filter_map(|l| {
            let f = split_csv_line(l);
            let user = normalise_user(f.get(u)?);
            if user.is_empty() {
                return None;
            }
            let chat = team.map_or(0, |i| num(f.get(i))) + private.map_or(0, |i| num(f.get(i)));
            Some((user, chat, meet.map_or(0, |i| num(f.get(i)))))
        })
        .collect()
}

fn parse_csv_report(text: &str, a: &[&str], b: &[&str]) -> Vec<(String, i32, i32)> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let Some(h) = lines.next() else {
        return vec![];
    };
    let cols = columns(h);
    let find = |names: &[&str]| cols.iter().position(|c| names.contains(&c.as_str()));
    let (Some(u), Some(ia), Some(ib)) = (find(&["user principal name"]), find(a), find(b)) else {
        return vec![];
    };
    lines
        .filter_map(|l| {
            let f = split_csv_line(l);
            let user = normalise_user(f.get(u)?);
            (!user.is_empty()).then(|| (user, num(f.get(ia)), num(f.get(ib))))
        })
        .collect()
}

/// Google Reports API `usage/users` page -> (user, sent, received) and the next page token.
pub fn parse_google_usage(page: &Value) -> (Vec<(String, i32, i32)>, Option<String>) {
    let mut out = Vec::new();
    for r in page
        .get("usageReports")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let user = normalise_user(
            r.pointer("/entity/userEmail")
                .and_then(Value::as_str)
                .unwrap_or(""),
        );
        if user.is_empty() {
            continue;
        }
        let (mut sent, mut recv) = (0, 0);
        for p in r
            .get("parameters")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let v = match p.get("intValue") {
                Some(Value::String(s)) => s.parse::<i64>().unwrap_or(0),
                Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
                _ => 0,
            }
            .clamp(0, i32::MAX as i64) as i32;
            match p.get("name").and_then(Value::as_str) {
                Some("gmail:num_emails_sent") => sent = v,
                Some("gmail:num_emails_received") => recv = v,
                _ => {}
            }
        }
        out.push((user, sent, recv));
    }
    let next = page
        .get("nextPageToken")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .map(str::to_string);
    (out, next)
}

type Rows = Vec<(
    NaiveDate,
    &'static str,
    String,
    Option<(i32, i32)>,
    Option<(i32, i32)>,
)>;

async fn fetch_m365(days: &[NaiveDate]) -> Result<Rows, String> {
    let cfg = crate::identity::EntraConfig::from_env().ok_or("Microsoft 365 is not configured")?;
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|e| e.to_string())?;
    let token = crate::identity::entra_token(&http, &cfg).await?;
    let mut rows: Rows = Vec::new();
    let mut last_err = None;
    for day in days {
        for (report, is_email) in [
            ("getEmailActivityUserDetail", true),
            ("getTeamsUserActivityUserDetail", false),
        ] {
            let url = format!("https://graph.microsoft.com/v1.0/reports/{report}(date={day})");
            let resp = http
                .get(&url)
                .bearer_auth(&token)
                .send()
                .await
                .map_err(|e| format!("{report}: {e}"))?;
            if !resp.status().is_success() {
                // Recent days are often not published yet: remember the error, keep the days that worked.
                last_err = Some(format!(
                    "{report} {day}: HTTP {} (needs Reports.Read.All; data lags 2-3 days)",
                    resp.status()
                ));
                continue;
            }
            let body = resp.text().await.map_err(|e| format!("{report}: {e}"))?;
            if is_email {
                for (u, s, r) in parse_m365_email(&body) {
                    rows.push((*day, "m365", u, Some((s, r)), None));
                }
            } else {
                for (u, c, m) in parse_m365_teams(&body) {
                    rows.push((*day, "m365", u, None, Some((c, m))));
                }
            }
        }
    }
    if rows.is_empty() {
        if let Some(e) = last_err {
            return Err(e);
        }
    }
    Ok(rows)
}

async fn fetch_google(days: &[NaiveDate]) -> Result<Rows, String> {
    let cfg =
        crate::identity::GoogleConfig::from_env().ok_or("Google Workspace is not configured")?;
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|e| e.to_string())?;
    let token = crate::identity::google_token(
        &http,
        &cfg,
        "https://www.googleapis.com/auth/admin.reports.usage.readonly",
    )
    .await?;
    let mut rows: Rows = Vec::new();
    let mut last_err = None;
    for day in days {
        let mut page_token: Option<String> = None;
        for _ in 0..200 {
            let mut url = format!(
                "https://admin.googleapis.com/admin/reports/v1/usage/users/all/dates/{day}?parameters=gmail:num_emails_sent,gmail:num_emails_received&maxResults=1000"
            );
            if let Some(t) = &page_token {
                url.push_str(&format!("&pageToken={t}"));
            }
            let resp = http
                .get(&url)
                .bearer_auth(&token)
                .send()
                .await
                .map_err(|e| format!("usage report: {e}"))?;
            if !resp.status().is_success() {
                last_err = Some(format!(
                    "usage report {day}: HTTP {} (needs admin.reports.usage.readonly delegation; data lags 2-3 days)",
                    resp.status()
                ));
                break;
            }
            let v: Value = resp
                .json()
                .await
                .map_err(|e| format!("usage report: {e}"))?;
            let (list, next) = parse_google_usage(&v);
            for (u, s, r) in list {
                rows.push((*day, "google", u, Some((s, r)), None));
            }
            match next {
                Some(t) => page_token = Some(t),
                None => break,
            }
        }
    }
    if rows.is_empty() {
        if let Some(e) = last_err {
            return Err(e);
        }
    }
    Ok(rows)
}

/// Days worth fetching: the last week, ending yesterday (the reports lag by 2-3 days).
fn sync_days() -> Vec<NaiveDate> {
    let today = Utc::now().date_naive();
    (1..=7).map(|i| today - Duration::days(i)).collect()
}

pub async fn sync_source(state: &AppState, source: &str) -> Result<usize, String> {
    let days = sync_days();
    let result = match source {
        "m365" => fetch_m365(&days).await,
        "google" => fetch_google(&days).await,
        _ => Err("unknown source".into()),
    };
    let client = state.store.pool().get().await.map_err(|e| e.to_string())?;
    let (ok, msg, n) = match &result {
        Ok(rows) => (true, String::new(), rows.len()),
        Err(e) => (false, e.clone(), 0),
    };
    if let Ok(rows) = &result {
        for (day, src, user, mail, chat) in rows {
            let (sent, recv) = mail.unwrap_or((0, 0));
            let (msgs, meet) = chat.unwrap_or((0, 0));
            let sql = if mail.is_some() {
                "INSERT INTO collab_activity (day, source, username, emails_sent, emails_received)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (day, source, username) DO UPDATE
                 SET emails_sent = EXCLUDED.emails_sent, emails_received = EXCLUDED.emails_received"
            } else {
                "INSERT INTO collab_activity (day, source, username, chat_messages, meetings)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (day, source, username) DO UPDATE
                 SET chat_messages = EXCLUDED.chat_messages, meetings = EXCLUDED.meetings"
            };
            let (a, b) = if mail.is_some() {
                (sent, recv)
            } else {
                (msgs, meet)
            };
            client
                .execute(sql, &[day, src, user, &a, &b])
                .await
                .map_err(|e| format!("database error: {e}"))?;
        }
        let _ = client
            .execute(
                "DELETE FROM collab_activity WHERE day < current_date - 400",
                &[],
            )
            .await;
    }
    let _ = client
        .execute(
            "INSERT INTO collab_sync (source, last_run, ok, message, rows) VALUES ($1, now(), $2, $3, $4)
             ON CONFLICT (source) DO UPDATE SET last_run = now(), ok = $2, message = $3, rows = $4",
            &[&source, &ok, &msg, &(n as i32)],
        )
        .await;
    result.map(|r| r.len())
}

/// Background sync every `COLLAB_SYNC_MINUTES` (default 360; 0 = off) for each configured source.
pub fn spawn_sync(state: AppState) {
    let mins: u64 = std::env::var("COLLAB_SYNC_MINUTES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(360);
    if mins == 0 {
        return;
    }
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(mins * 60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            for source in SOURCES {
                if !configured(source) {
                    continue;
                }
                match sync_source(&state, source).await {
                    Ok(n) => tracing::info!(source, rows = n, "e-mail/chat usage sync finished"),
                    Err(e) => tracing::warn!(source, %e, "e-mail/chat usage sync failed"),
                }
            }
        }
    });
}

#[derive(Debug, Deserialize)]
pub struct SyncQuery {
    pub source: Option<String>,
}

/// POST /api/v1/collab/sync?source=m365|google (admin; every configured source when omitted).
pub async fn sync_now(
    State(state): State<AppState>,
    Query(q): Query<SyncQuery>,
) -> Result<Json<Value>, ApiError> {
    let wanted: Vec<&str> = match q.source.as_deref() {
        Some(s) if SOURCES.contains(&s) => vec![s],
        Some(_) => return Err(ApiError::bad_request("source must be m365 or google")),
        None => SOURCES.iter().copied().filter(|s| configured(s)).collect(),
    };
    if wanted.is_empty() {
        return Err(ApiError::bad_request(
            "nothing is configured: set the ENTRA_* (Microsoft 365) or GOOGLE_* (Google Workspace) variables",
        ));
    }
    let mut results = Vec::new();
    for s in wanted {
        match sync_source(&state, s).await {
            Ok(n) => results.push(json!({"source": s, "ok": true, "rows": n})),
            Err(e) => results.push(json!({"source": s, "ok": false, "message": e})),
        }
    }
    Ok(Json(json!({"results": results})))
}

#[derive(Debug, Deserialize)]
pub struct ListQuery {
    pub from: Option<String>,
    pub to: Option<String>,
    pub search: Option<String>,
    pub limit: Option<i64>,
}

/// GET /api/v1/collab - per-user totals and a daily series (hidden while user names are masked).
pub async fn list(
    State(state): State<AppState>,
    Extension(cu): Extension<CurrentUser>,
    Query(q): Query<ListQuery>,
) -> Result<Json<Value>, ApiError> {
    if crate::settings::masks_for(&state, &cu).await {
        return Err(ApiError::bad_request(
            "e-mail and chat activity is hidden while user names are masked",
        ));
    }
    let today = Utc::now().date_naive();
    let parse = |v: &Option<String>, d: NaiveDate| {
        v.as_deref()
            .and_then(|s| NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
            .unwrap_or(d)
    };
    let from = parse(&q.from, today - Duration::days(30));
    let to = parse(&q.to, today);
    let search = q
        .search
        .as_deref()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    let client = state.store.pool().get().await?;
    let users = client
        .query(
            "SELECT username, sum(emails_sent)::bigint, sum(emails_received)::bigint,
                    sum(chat_messages)::bigint, sum(meetings)::bigint, count(DISTINCT day)::bigint
             FROM collab_activity
             WHERE day >= $1 AND day <= $2 AND ($3 = '' OR username LIKE '%' || $3 || '%')
             GROUP BY username
             ORDER BY sum(emails_sent + emails_received + chat_messages) DESC, username
             LIMIT $4",
            &[&from, &to, &search, &limit],
        )
        .await?
        .iter()
        .map(|r| {
            json!({"username": r.get::<_, String>(0), "emails_sent": r.get::<_, i64>(1),
                   "emails_received": r.get::<_, i64>(2), "chat_messages": r.get::<_, i64>(3),
                   "meetings": r.get::<_, i64>(4), "active_days": r.get::<_, i64>(5)})
        })
        .collect::<Vec<Value>>();
    let daily = client
        .query(
            "SELECT day, sum(emails_sent)::bigint, sum(emails_received)::bigint, sum(chat_messages)::bigint
             FROM collab_activity WHERE day >= $1 AND day <= $2 GROUP BY day ORDER BY day",
            &[&from, &to],
        )
        .await?
        .iter()
        .map(|r| {
            json!({"day": r.get::<_, NaiveDate>(0).to_string(), "emails_sent": r.get::<_, i64>(1),
                   "emails_received": r.get::<_, i64>(2), "chat_messages": r.get::<_, i64>(3)})
        })
        .collect::<Vec<Value>>();
    let mut providers = Vec::new();
    for source in SOURCES {
        let sync = client
            .query_opt(
                "SELECT last_run, ok, message, rows FROM collab_sync WHERE source = $1",
                &[&source],
            )
            .await?
            .map(|r| {
                json!({"last_run": r.get::<_, Option<DateTime<Utc>>>(0), "ok": r.get::<_, bool>(1),
                       "message": r.get::<_, String>(2), "rows": r.get::<_, i32>(3)})
            });
        providers.push(json!({"source": source, "configured": configured(source), "sync": sync}));
    }
    Ok(Json(json!({
        "from": from.to_string(), "to": to.to_string(),
        "users": users, "daily": daily, "providers": providers
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn m365_email_csv() {
        let csv = "\u{feff}Report Refresh Date,User Principal Name,Display Name,Is Deleted,Send Count,Receive Count,Read Count\n2026-12-01,Ali@Corp.com,Ali K,False,12,40,30\n2026-12-01,,x,False,1,1,1\n";
        let rows = parse_m365_email(csv);
        assert_eq!(rows, vec![("ali".to_string(), 12, 40)]);
    }

    #[test]
    fn m365_teams_csv() {
        let csv = "Report Refresh Date,User Principal Name,Team Chat Message Count,Private Chat Message Count,Call Count,Meeting Count\n2026-12-01,sara@corp.com,5,7,1,3\n";
        assert_eq!(parse_m365_teams(csv), vec![("sara".to_string(), 12, 3)]);
        assert!(parse_m365_teams("nonsense").is_empty());
    }

    #[test]
    fn google_usage_page() {
        let page = json!({
            "usageReports": [
                {"entity": {"userEmail": "Bob@corp.com"},
                 "parameters": [{"name": "gmail:num_emails_sent", "intValue": "9"},
                                {"name": "gmail:num_emails_received", "intValue": "21"}]},
                {"entity": {}, "parameters": []}
            ],
            "nextPageToken": "abc"
        });
        let (rows, next) = parse_google_usage(&page);
        assert_eq!(rows, vec![("bob".to_string(), 9, 21)]);
        assert_eq!(next.as_deref(), Some("abc"));
    }

    #[tokio::test]
    async fn totals_roll_up_per_user() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let _lock = crate::DB_LOCK.lock().await;
        let store = sfos_store::Store::connect(&url, 2).expect("connect");
        store.migrate().await.expect("migrate");
        let c = store.pool().get().await.expect("client");
        c.execute(
            "DELETE FROM collab_activity WHERE username = 'collab-test'",
            &[],
        )
        .await
        .expect("clean");
        c.execute(
            "INSERT INTO collab_activity (day, source, username, emails_sent, emails_received, chat_messages)
             VALUES (current_date - 1, 'm365', 'collab-test', 3, 4, 5), (current_date - 2, 'google', 'collab-test', 1, 1, 0)",
            &[],
        )
        .await
        .expect("seed");
        let r = c
            .query_one(
                "SELECT sum(emails_sent + emails_received + chat_messages)::bigint FROM collab_activity WHERE username = 'collab-test'",
                &[],
            )
            .await
            .expect("sum");
        assert_eq!(r.get::<_, i64>(0), 14);
        c.execute(
            "DELETE FROM collab_activity WHERE username = 'collab-test'",
            &[],
        )
        .await
        .expect("clean");
    }
}
