//! Alert conditions (evaluated on per-minute rollups) and notification delivery.

use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sfos_store::{AlertRule, WebhookDelivery};
use uuid::Uuid;

use crate::api::{send_email, ApiError, AppState};

pub const CONDITIONS: [&str; 16] = [
    "threat",
    "blocked_category",
    "large_transfer",
    "user_bandwidth",
    "site_visits",
    "no_logs",
    "anomaly",
    "bruteforce",
    "portscan",
    "intel_match",
    "watchlist",
    "disk_low",
    "safeguarding",
    "collab_spike",
    "unproductive",
    "collector_down",
];

/// Users whose sent e-mail + chat on the newest report day exceeds `factor` times their average of the
/// previous 14 days (at least 3 days of history and 50 messages, so quiet accounts do not alert).
async fn collab_spikes(client: &deadpool_postgres::Client, factor: i64) -> Result<i64, ApiError> {
    let row = client
        .query_one(
            "WITH daily AS (
                SELECT day, username, sum(emails_sent + chat_messages)::bigint AS n FROM collab_activity
                WHERE day >= (SELECT max(day) FROM collab_activity) - 14 GROUP BY day, username
             ), latest AS (SELECT max(day) AS day FROM daily)
             SELECT count(*)::bigint FROM daily c JOIN latest l ON c.day = l.day
             JOIN LATERAL (SELECT avg(n)::float8 AS mean, count(*) AS days FROM daily p
                           WHERE p.username = c.username AND p.day < l.day) b ON true
             WHERE b.days >= 3 AND c.n >= 50 AND c.n > b.mean * $1::bigint",
            &[&factor],
        )
        .await?;
    Ok(row.get(0))
}

/// Users with at least `mins` distinct minutes on unproductive categories since `since`.
async fn unproductive_users(
    client: &deadpool_postgres::Client,
    tenant: Uuid,
    since: DateTime<Utc>,
    mins: i64,
) -> Result<i64, ApiError> {
    let n: i64 = client
                .query_one(
                    "SELECT count(*)::bigint FROM (
                        SELECT split_part(m.key, E'\\t', 1) FROM minute_rollups m
                        JOIN productivity_guidelines g ON g.tenant_id = m.tenant_id AND g.kind = 'category'
                             AND g.key = split_part(m.key, E'\\t', 2) AND g.class = 'unproductive'
                        WHERE m.tenant_id = $1 AND m.dimension = 'user_categories' AND m.bucket >= $2
                        GROUP BY 1 HAVING count(DISTINCT m.bucket) >= $3::bigint
                     ) u",
                    &[&tenant, &since, &mins],
                )
                .await?
                .get(0);
    Ok(n)
}

/// Returns a message when the rule's condition holds right now.
pub async fn check(
    client: &deadpool_postgres::Client,
    tenant: Uuid,
    rule: &AlertRule,
    now: DateTime<Utc>,
) -> Result<Option<String>, ApiError> {
    let since = now - Duration::hours(1);
    let num = |s: &str, default: i64| s.trim().parse::<i64>().unwrap_or(default);
    let sum = |sql: &'static str| async move {
        Ok::<i64, ApiError>(
            client
                .query_one(sql, &[&tenant, &since])
                .await?
                .get::<_, Option<i64>>(0)
                .unwrap_or(0),
        )
    };
    Ok(match rule.condition_type.as_str() {
        "disk_low" => {
            let min_pct = num(&rule.threshold, 10) as f64;
            crate::system::disk_usage().and_then(|d| {
                (d.free_pct < min_pct).then(|| {
                    format!(
                        "Only {:.1}% ({}) free on {} (alert below {min_pct}%)",
                        d.free_pct,
                        crate::summary::fmt_bytes(d.free_bytes as f64),
                        d.mount
                    )
                })
            })
        }
        // Threshold = times the user's own daily average. No names: the E-mail & Chat page shows them (and masks).
        "collab_spike" => {
            let factor = num(&rule.threshold, 3).max(2);
            let n = collab_spikes(client, factor).await?;
            (n > 0).then(|| {
                format!("{n} user(s) sent more than {factor}x their usual e-mail and chat volume on the latest report day (see E-mail & Chat)")
            })
        }
        // Threshold = minutes of unproductive browsing by one user in the last hour. No names in the message.
        "unproductive" => {
            let t = num(&rule.threshold, 30).clamp(1, 60);
            let n = unproductive_users(client, tenant, since, t).await?;
            (n > 0).then(|| {
                format!("{n} user(s) spent {t} or more minutes on unproductive sites in the last hour (see Productivity)")
            })
        }
        "threat" => {
            let t = num(&rule.threshold, 1);
            let n = sum("SELECT sum(events)::bigint FROM minute_rollups WHERE tenant_id = $1 AND dimension = 'group' AND key = 'threat' AND bucket >= $2").await?;
            (n >= t).then(|| format!("{n} threat events in the last hour (threshold {t})"))
        }
        "large_transfer" => {
            let t = num(&rule.threshold, 1_000_000);
            let n = sum("SELECT sum(bytes_up + bytes_down)::bigint FROM minute_rollups WHERE tenant_id = $1 AND dimension = 'overview' AND bucket >= $2").await?;
            (n >= t).then(|| {
                format!(
                    "{} transferred in the last hour (threshold {})",
                    crate::summary::fmt_bytes(n as f64),
                    crate::summary::fmt_bytes(t as f64)
                )
            })
        }
        "blocked_category" => {
            let (cat, t) = rule
                .threshold
                .rsplit_once(':')
                .map_or((rule.threshold.as_str(), 1), |(c, n)| (c, num(n, 1)));
            let n: i64 = client
                .query_one("SELECT sum(blocked)::bigint FROM minute_rollups WHERE tenant_id = $1 AND dimension = 'categories' AND key = $2 AND bucket >= $3", &[&tenant, &cat.trim(), &since])
                .await?
                .get::<_, Option<i64>>(0)
                .unwrap_or(0);
            (n >= t).then(|| {
                format!(
                    "{n} blocked requests in category '{}' in the last hour (threshold {t})",
                    cat.trim()
                )
            })
        }
        "user_bandwidth" => {
            let t = num(&rule.threshold, 1_000_000_000);
            let row = client
                .query_opt("SELECT key, sum(bytes_up + bytes_down)::bigint AS b FROM minute_rollups WHERE tenant_id = $1 AND dimension = 'users' AND bucket >= $2 GROUP BY key ORDER BY b DESC LIMIT 1", &[&tenant, &since])
                .await?;
            row.and_then(|r| {
                let (u, b): (String, i64) = (r.get(0), r.get(1));
                (b >= t).then(|| {
                    format!(
                        "{u} transferred {} in the last hour (threshold {})",
                        crate::summary::fmt_bytes(b as f64),
                        crate::summary::fmt_bytes(t as f64)
                    )
                })
            })
        }
        "site_visits" => {
            let (site, t) = rule
                .threshold
                .rsplit_once(':')
                .map_or((rule.threshold.as_str(), 1), |(c, n)| (c, num(n, 1)));
            let n: i64 = client
                .query_one("SELECT sum(events)::bigint FROM minute_rollups WHERE tenant_id = $1 AND dimension = 'sites' AND key = sfos_site($2) AND bucket >= $3", &[&tenant, &site.trim(), &since])
                .await?
                .get::<_, Option<i64>>(0)
                .unwrap_or(0);
            (n >= t).then(|| {
                format!(
                    "{n} requests to {} in the last hour (threshold {t})",
                    site.trim()
                )
            })
        }
        "anomaly" | "bruteforce" | "portscan" | "intel_match" | "watchlist" | "safeguarding" => {
            let kinds: &[&str] = match rule.condition_type.as_str() {
                "anomaly" => &crate::security::ANOMALY_KINDS,
                "bruteforce" => &["brute_force"],
                "portscan" => &["port_scan"],
                "watchlist" => &["watchlist"],
                "safeguarding" => &["safeguarding"],
                _ => &crate::security::INTEL_KINDS,
            };
            crate::security::alert_message(client, tenant, kinds, num(&rule.threshold, 1), now)
                .await?
        }
        // Live probe of the collector's metrics endpoint (the same one the System page uses).
        "collector_down" => crate::system::ingest_metrics().await.is_none().then(|| {
            "The log collector is not answering (stopped or crashed). Firewall logs are being lost until it runs again.".to_string()
        }),
        "no_logs" => {
            let mins = num(&rule.threshold, 15).max(1);
            let last: Option<DateTime<Utc>> = client
                .query_one("SELECT max(bucket) FROM minute_rollups WHERE tenant_id = $1 AND dimension = 'overview'", &[&tenant])
                .await?
                .get(0);
            // Only alert once logs have been seen before (a fresh install is not an outage).
            last.filter(|l| now - *l > Duration::minutes(mins))
                .map(|l| {
                    format!(
                        "No firewall logs received for {} minutes (last at {} UTC)",
                        (now - l).num_minutes(),
                        l.format("%Y-%m-%d %H:%M")
                    )
                })
        }
        _ => None,
    })
}

async fn notify_settings(state: &AppState, rule_id: Uuid) -> (String, String) {
    let Ok(client) = state.store.pool().get().await else {
        return (String::new(), "json".into());
    };
    client
        .query_opt(
            "SELECT email_to, webhook_format FROM alert_notify WHERE rule_id = $1",
            &[&rule_id],
        )
        .await
        .ok()
        .flatten()
        .map(|r| (r.get(0), r.get(1)))
        .unwrap_or_else(|| (String::new(), "json".into()))
}

/// Webhook body for a delivery format: `json` (generic), `text`/`zulip`/`slack` (`{"text": ...}`,
/// understood by Zulip, Slack and Mattermost incoming webhooks) or `teams` (Adaptive Card message,
/// accepted by Microsoft Teams Workflows and connector webhooks).
pub fn webhook_payload(
    format: &str,
    rule: &str,
    severity: &str,
    message: &str,
    at: DateTime<Utc>,
) -> Value {
    let title = format!("[{}] {}", severity.to_uppercase(), rule);
    match format {
        "text" | "zulip" | "slack" => json!({ "text": format!("**{title}** - {message}") }),
        "teams" => json!({
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": null,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        { "type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": true },
                        { "type": "TextBlock", "text": message, "wrap": true },
                        { "type": "TextBlock", "text": at.format("%Y-%m-%d %H:%M UTC").to_string(), "isSubtle": true, "spacing": "None" }
                    ]
                }
            }]
        }),
        _ => {
            json!({ "rule_name": rule, "message": message, "severity": severity, "triggered_at": at.to_rfc3339() })
        }
    }
}

pub const WEBHOOK_FORMATS: [&str; 5] = ["json", "text", "zulip", "slack", "teams"];

async fn post_webhook(
    url: &str,
    format: &str,
    rule: &str,
    severity: &str,
    message: &str,
    at: DateTime<Utc>,
) -> Result<(u16, String), String> {
    let payload = webhook_payload(format, rule, severity, message, at);
    let res = reqwest::Client::new()
        .post(url)
        .json(&payload)
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| format!("webhook request failed: {e}"))?;
    let status = res.status().as_u16();
    let body = res.text().await.unwrap_or_default();
    if (200..300).contains(&status) {
        Ok((status, body))
    } else {
        Err(format!("webhook returned status {status}: {body}"))
    }
}

/// Fire-and-forget delivery of an alert by webhook and e-mail. `instance` links the delivery log.
pub fn notify(
    state: &AppState,
    rule: &AlertRule,
    instance: Uuid,
    message: &str,
    at: DateTime<Utc>,
) {
    let (state, rule, message) = (state.clone(), rule.clone(), message.to_string());
    tokio::spawn(async move {
        let _ = deliver(&state, &rule, Some(instance), &message, at).await;
    });
}

async fn deliver(
    state: &AppState,
    rule: &AlertRule,
    instance: Option<Uuid>,
    message: &str,
    at: DateTime<Utc>,
) -> Vec<String> {
    let (email_to, format) = notify_settings(state, rule.id).await;
    let mut results = Vec::new();
    crate::siem::forward(
        "alert",
        rule.name.clone(),
        crate::siem::severity_number(&rule.severity),
        vec![
            ("msg", message.to_string()),
            ("cs1Label", "rule".into()),
            ("cs1", rule.name.clone()),
            ("rt", at.timestamp_millis().to_string()),
        ],
    );
    if let Some(url) = rule.webhook_url.as_deref().filter(|u| !u.is_empty()) {
        let outcome = post_webhook(url, &format, &rule.name, &rule.severity, message, at).await;
        results.push(match &outcome {
            Ok((c, _)) => format!("webhook ok ({c})"),
            Err(e) => format!("webhook failed: {e}"),
        });
        if let Some(instance) = instance {
            let (status, code, body, err) = match outcome {
                Ok((c, b)) => ("sent".to_string(), Some(c as i32), Some(b), None),
                Err(e) => ("failed".to_string(), None, None, Some(e)),
            };
            let _ = state
                .store
                .create_webhook_delivery(&WebhookDelivery {
                    id: Uuid::new_v4(),
                    alert_instance_id: instance,
                    webhook_url: url.to_string(),
                    status,
                    response_status_code: code,
                    response_body: body,
                    error_message: err,
                    delivered_at: at,
                })
                .await;
        }
    }
    let to: Vec<String> = email_to
        .split([',', ';'])
        .map(|s| s.trim().to_string())
        .filter(|s| s.contains('@'))
        .collect();
    if !to.is_empty() {
        let st = state.clone();
        let subject = format!("[Kira {}] {}", rule.severity.to_uppercase(), rule.name);
        let body = format!(
            "{message}\n\nTime: {} UTC\nRule: {}\n",
            at.format("%Y-%m-%d %H:%M:%S"),
            rule.name
        );
        let r =
            tokio::task::spawn_blocking(move || send_email(&st, &to, &subject, &body, None)).await;
        results.push(match r {
            Ok(Ok(())) => "email sent".to_string(),
            Ok(Err(e)) => format!("email failed: {e}"),
            Err(e) => format!("email failed: {e}"),
        });
    }
    if results.is_empty() {
        results.push("no webhook URL or e-mail recipient is configured for this rule".into());
    }
    results
}

pub async fn get_notify(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let (email_to, format) = notify_settings(&state, id).await;
    Ok(Json(
        json!({ "email_to": email_to, "webhook_format": format }),
    ))
}

#[derive(Debug, Deserialize)]
pub struct NotifyBody {
    pub email_to: Option<String>,
    pub webhook_format: Option<String>,
}

pub async fn put_notify(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
    Json(b): Json<NotifyBody>,
) -> Result<Json<Value>, ApiError> {
    let format = b.webhook_format.unwrap_or_else(|| "json".into());
    if !WEBHOOK_FORMATS.contains(&format.as_str()) {
        return Err(ApiError::bad_request(
            "webhook_format must be json, text, zulip, slack or teams",
        ));
    }
    let email = b.email_to.unwrap_or_default();
    if email.len() > 500 {
        return Err(ApiError::bad_request("email_to is too long"));
    }
    if state.store.get_alert_rule(id).await?.is_none() {
        return Err(ApiError::not_found("alert rule not found"));
    }
    let client = state.store.pool().get().await?;
    client
        .execute(
            "INSERT INTO alert_notify (rule_id, email_to, webhook_format) VALUES ($1, $2, $3)
             ON CONFLICT (rule_id) DO UPDATE SET email_to = EXCLUDED.email_to, webhook_format = EXCLUDED.webhook_format",
            &[&id, &email.trim(), &format],
        )
        .await?;
    Ok(Json(json!({ "ok": true })))
}

/// Send a test notification for a rule through its configured channels.
pub async fn test_rule(
    State(state): State<AppState>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>, ApiError> {
    let Some(rule) = state.store.get_alert_rule(id).await? else {
        return Err(ApiError::not_found("alert rule not found"));
    };
    let results = deliver(
        &state,
        &rule,
        None,
        "This is a test notification from Kira.",
        Utc::now(),
    )
    .await;
    Ok(Json(json!({ "results": results })))
}

#[cfg(test)]
mod webhook_tests {
    use super::*;

    #[tokio::test]
    async fn collaboration_spike_is_detected() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let _guard = crate::DB_LOCK.lock().await;
        let store = sfos_store::Store::connect(&url, 2).expect("connect");
        store.migrate().await.expect("migrate");
        let client = store.pool().get().await.expect("client");
        client
            .execute("DELETE FROM collab_activity", &[])
            .await
            .expect("clean");
        client
            .execute(
                "INSERT INTO collab_activity (day, source, username, emails_sent)
                 SELECT current_date - d, 'm365', u, CASE WHEN d = 0 AND u = 'spiker' THEN 400 ELSE 20 END
                 FROM generate_series(0, 5) d, unnest(ARRAY['spiker', 'steady']) u",
                &[],
            )
            .await
            .expect("seed");
        assert_eq!(collab_spikes(&client, 3).await.expect("query"), 1);
        assert_eq!(collab_spikes(&client, 50).await.expect("query"), 0);
        client
            .execute("DELETE FROM collab_activity", &[])
            .await
            .expect("clean");
    }

    #[tokio::test]
    async fn unproductive_browsing_counts_users_over_the_limit() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let _guard = crate::DB_LOCK.lock().await;
        let store = sfos_store::Store::connect(&url, 2).expect("connect");
        store.migrate().await.expect("migrate");
        let client = store.pool().get().await.expect("client");
        let slug = format!("unprod-{}", Uuid::new_v4().simple());
        let tenant: Uuid = client
            .query_one(
                "INSERT INTO tenants (slug, name) VALUES ($1, $1) RETURNING id",
                &[&slug],
            )
            .await
            .expect("tenant")
            .get(0);
        client
            .execute(
                "INSERT INTO productivity_guidelines (tenant_id, kind, key, class) VALUES ($1, 'category', 'games', 'unproductive')",
                &[&tenant],
            )
            .await
            .expect("guideline");
        client
            .execute(
                "INSERT INTO minute_rollups (tenant_id, bucket, dimension, key, events)
                 SELECT $1, date_trunc('minute', now()) - make_interval(mins => m), 'user_categories', u || E'\\tgames', 1
                 FROM generate_series(1, 20) m, unnest(ARRAY['gamer', 'brief']) u WHERE u = 'gamer' OR m <= 3",
                &[&tenant],
            )
            .await
            .expect("seed");
        let since = Utc::now() - Duration::hours(1);
        let count = |mins| unproductive_users(&client, tenant, since, mins);
        assert_eq!(count(10).await.expect("query"), 1);
        assert_eq!(count(2).await.expect("query"), 2);
        assert_eq!(count(30).await.expect("query"), 0);
        client
            .execute("DELETE FROM tenants WHERE id = $1", &[&tenant])
            .await
            .expect("clean");
    }

    #[test]
    fn webhook_formats() {
        let at = Utc::now();
        let t = webhook_payload("teams", "Rule", "high", "boom", at);
        assert_eq!(t["type"], "message");
        assert_eq!(
            t["attachments"][0]["content"]["body"][0]["text"],
            "[HIGH] Rule"
        );
        assert_eq!(t["attachments"][0]["content"]["body"][1]["text"], "boom");
        for f in ["text", "zulip", "slack"] {
            assert_eq!(
                webhook_payload(f, "Rule", "low", "m", at)["text"],
                "**[LOW] Rule** - m"
            );
        }
        let j = webhook_payload("json", "Rule", "low", "m", at);
        assert_eq!(j["rule_name"], "Rule");
        assert!(WEBHOOK_FORMATS.contains(&"teams"));
    }
}
