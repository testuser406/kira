mod alerts;
mod api;
mod auth;
mod branding;
mod collab;
mod dashboard;
mod directory;
/// Database tests share one Postgres; creating partitions concurrently races, so they take turns.
#[cfg(test)]
pub(crate) static DB_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

mod firewalls;
mod identity;
mod identity_history;
mod investigate;
mod ipmap;
mod live;
mod oidc;
mod perf;
mod productivity;
mod query;
mod report;
mod safeguard;
mod security;
mod settings;
mod share;
mod siem;
mod summary;
mod system;
mod tls;
mod tokens;
mod totp;
mod traffic;
mod urls;
mod watch;

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result};
use axum::routing::{delete, get, post, put};
use axum::Router;
use chrono::{Timelike, Utc};
use sfos_store::Store;
use tokio::net::TcpListener;
use tower_http::compression::CompressionLayer;
use tower_http::services::{ServeDir, ServeFile};
use tracing_subscriber::EnvFilter;

use crate::api::{evaluate_alert_rules, generate_and_send_report, AppState};

/// Generated report files are kept for 90 days.
fn prune_report_files(dir: &std::path::Path) {
    let limit = std::time::Duration::from_secs(90 * 86_400);
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let ours = entry
            .file_name()
            .to_string_lossy()
            .starts_with("kira-report-");
        let old = entry
            .metadata()
            .and_then(|m| m.modified())
            .is_ok_and(|t| t.elapsed().is_ok_and(|age| age > limit));
        if ours && old {
            if let Err(err) = std::fs::remove_file(entry.path()) {
                tracing::warn!(%err, "could not remove an old report file");
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let database_url = std::env::var("DATABASE_URL")
        .context("DATABASE_URL is required (e.g. postgres://user:pass@host/db)")?;
    let addr: SocketAddr = std::env::var("API_ADDR")
        .unwrap_or_else(|_| "0.0.0.0:8080".into())
        .parse()
        .context("invalid API_ADDR")?;
    let web_dir = PathBuf::from(std::env::var("WEB_DIR").unwrap_or_else(|_| "web/dist".into()));
    let reports_dir =
        PathBuf::from(std::env::var("REPORTS_DIR").unwrap_or_else(|_| "kira_reports".into()));
    let tenant_slug = std::env::var("TENANT_SLUG").unwrap_or_else(|_| "default".into());
    let tenant_name = std::env::var("TENANT_NAME").unwrap_or_else(|_| "Default site".into());
    let db_pool_size: usize = std::env::var("DB_POOL_SIZE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8);
    let raw_retention_hours: i64 = std::env::var("RETENTION_HOURS")
        .ok()
        .map(|value| {
            value
                .parse()
                .with_context(|| format!("invalid RETENTION_HOURS={value:?}"))
        })
        .transpose()?
        .unwrap_or(6)
        .clamp(1, 168);
    let statement_timeout_ms: u64 = std::env::var("API_STATEMENT_TIMEOUT_MS")
        .ok()
        .map(|value| {
            value
                .parse()
                .with_context(|| format!("invalid API_STATEMENT_TIMEOUT_MS={value:?}"))
        })
        .transpose()?
        .unwrap_or(30_000);
    anyhow::ensure!(
        (1..=120_000).contains(&statement_timeout_ms),
        "API_STATEMENT_TIMEOUT_MS must be between 1 and 120000"
    );

    let database_password = std::env::var("DATABASE_PASSWORD").ok();
    let retention_admin_token = std::env::var("RETENTION_ADMIN_TOKEN")
        .ok()
        .filter(|token| !token.is_empty())
        .map(|token| {
            anyhow::ensure!(
                (32..=256).contains(&token.len()),
                "RETENTION_ADMIN_TOKEN must be between 32 and 256 characters"
            );
            Ok::<_, anyhow::Error>(std::sync::Arc::<str>::from(token))
        })
        .transpose()?;
    let postgres_options = format!("-c statement_timeout={statement_timeout_ms}");
    let store = Store::connect_with_password_and_options(
        &database_url,
        database_password.as_deref(),
        db_pool_size,
        Some(&postgres_options),
    )?;
    store.migrate().await.context("database migration failed")?;
    store
        .initialize_global_retention(raw_retention_hours)
        .await?;
    store.ensure_tenant(&tenant_slug, &tenant_name).await?;
    let query_concurrency: usize = std::env::var("API_MAX_CONCURRENT_QUERIES")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .map(|v| v.clamp(1, db_pool_size.max(2)))
        .unwrap_or_else(|| db_pool_size.saturating_sub(1).clamp(1, 2));
    let rollups_ready = store.rollups_ready().await?;
    if !rollups_ready {
        tracing::warn!(
            "historical rollups are not ready; dashboard aggregate requests may scan retained raw events"
        );
    }

    if !web_dir.join("index.html").exists() {
        tracing::warn!(
            dir = %web_dir.display(),
            "dashboard assets not found; build the web app or set WEB_DIR"
        );
    }

    let smtp_host = std::env::var("SMTP_HOST").ok();
    let smtp_port = std::env::var("SMTP_PORT").ok().and_then(|v| v.parse().ok());
    let smtp_username = std::env::var("SMTP_USERNAME").ok();
    let smtp_password = std::env::var("SMTP_PASSWORD").ok();
    let smtp_from = std::env::var("SMTP_FROM").ok();

    if siem::Siem::from_env().is_some() {
        tracing::info!("forwarding alerts and audit entries to the SIEM");
        let _ = sfos_store::auth::AUDIT_HOOK.set(Box::new(|user, action, detail, ip| {
            siem::forward(
                "audit",
                action.to_string(),
                3,
                vec![
                    ("suser", user.unwrap_or("").to_string()),
                    ("src", ip.unwrap_or("").to_string()),
                    ("msg", detail.to_string()),
                ],
            );
        }));
    }
    let state = AppState {
        store,
        default_slug: Some(tenant_slug),
        retention_admin_token,
        query_semaphore: std::sync::Arc::new(tokio::sync::Semaphore::new(query_concurrency)),
        smtp_host,
        smtp_port,
        smtp_username,
        smtp_password,
        smtp_from,
        reports_dir,
        auth: auth::AuthState::new(auth::AuthConfig::from_env()),
    };

    if state.auth.cfg.disabled {
        tracing::warn!(
            "AUTH_DISABLED is set: the dashboard and API are open to anyone who can reach them"
        );
    } else {
        auth::bootstrap_admin(&state.store).await?;
    }

    directory::spawn_sync(state.clone());
    collab::spawn_sync(state.clone());
    dashboard::spawn(state.clone());

    // Background scheduler: every minute, check due report schedules and evaluate alert rules.
    let scheduler_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            let now = Utc::now();
            if now.minute() == 0 {
                prune_report_files(&scheduler_state.reports_dir);
            }
            if let Err(e) = scheduler_state.store.purge_expired_sessions().await {
                tracing::warn!(%e, "failed to purge expired sessions");
            }

            // Check due report schedules
            match scheduler_state.store.get_due_report_schedules(now).await {
                Ok(schedules) => {
                    for schedule in schedules {
                        let state = scheduler_state.clone();
                        let schedule_id = schedule.id;
                        tokio::spawn(async move {
                            if let Err(e) = generate_and_send_report(&state, &schedule, now).await {
                                tracing::error!(schedule_id = %schedule_id, %e, "report generation failed");
                            }
                        });
                    }
                }
                Err(e) => tracing::error!(%e, "failed to fetch due report schedules"),
            }

            // Evaluate alert rules
            match scheduler_state.store.list_tenants().await {
                Ok(tenants) => {
                    for tenant in tenants {
                        let state = scheduler_state.clone();
                        let tenant_id = tenant.id;
                        tokio::spawn(async move {
                            if let Err(e) = evaluate_alert_rules(&state, tenant_id, now).await {
                                tracing::error!(tenant_id = %tenant_id, %e, "alert evaluation failed");
                            }
                        });
                    }
                }
                Err(e) => tracing::error!(%e, "failed to list tenants for alert evaluation"),
            }
        }
    });

    // Security detectors (anomalies, brute-force, port-scan, threat-intel): every 5 minutes.
    let security_state = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(90)).await;
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(300));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            match security_state.store.list_tenants().await {
                Ok(tenants) => {
                    for tenant in tenants {
                        security::run_detectors(&security_state, tenant.id, Utc::now()).await;
                    }
                }
                Err(e) => tracing::error!(%e, "security detectors: failed to list tenants"),
            }
        }
    });

    let index = web_dir.join("index.html");
    let static_files = ServeDir::new(&web_dir).fallback(ServeFile::new(&index));
    let app = Router::new()
        .route("/healthz", get(api::healthz))
        .route("/api/v1/meta", get(api::meta))
        .route("/api/v1/overview", get(api::overview))
        .route("/api/v1/top", get(api::top))
        .route("/api/v1/dashboard/live", get(api::live_dashboards))
        .route("/api/v1/live/{kind}", get(live::live))
        .route("/api/v1/system/health", get(system::health))
        .route("/api/v1/system/storage", get(system::storage))
        .route("/api/v1/system/storage/breakdown", get(system::breakdown))
        .route("/api/v1/system/perf", get(system::perf))
        .route(
            "/api/v1/settings",
            get(settings::get_settings).put(settings::put_settings),
        )
        .route("/metrics", get(system::prometheus))
        .route("/api/v1/reports/share", axum::routing::post(share::create))
        .route(
            "/api/v1/reports/share/{token}",
            axum::routing::delete(share::revoke),
        )
        .route("/share/{token}", get(share::open))
        .route("/api/v1/audit", get(settings::audit))
        .route("/api/v1/dashboard", get(dashboard::get))
        .route(
            "/api/v1/charts/layout",
            get(dashboard::get_layout).put(dashboard::put_layout),
        )
        .route(
            "/api/v1/dashboard/email",
            axum::routing::post(dashboard::email_now),
        )
        .route("/api/v1/reports/summary", get(summary::summary_report))
        .route("/api/v1/search", get(investigate::search))
        .route("/api/v1/investigate/user", get(investigate::user_timeline))
        .route("/api/v1/productivity/summary", get(productivity::summary))
        .route("/api/v1/security/summary", get(security::summary))
        .route("/api/v1/security/findings", get(security::findings))
        .route(
            "/api/v1/security/findings/{id}/ack",
            axum::routing::post(security::ack_finding),
        )
        .route(
            "/api/v1/security/intel",
            get(security::intel_list)
                .post(security::intel_add)
                .delete(security::intel_delete),
        )
        .route(
            "/api/v1/firewalls",
            get(firewalls::list).post(firewalls::create),
        )
        .route("/api/v1/firewalls/{slug}", put(firewalls::rename))
        .route(
            "/api/v1/firewalls/{slug}/history",
            put(firewalls::set_history),
        )
        .route(
            "/api/v1/firewalls/{slug}/sources",
            post(firewalls::add_source),
        )
        .route(
            "/api/v1/firewalls/sources/{id}",
            delete(firewalls::delete_source),
        )
        .route("/api/v1/access", get(firewalls::access))
        .route(
            "/api/v1/users/{id}/tenants",
            put(firewalls::set_user_tenants),
        )
        .route("/api/v1/urls", get(urls::list))
        .route("/api/v1/identity/history", get(identity_history::history))
        .route("/api/v1/ip-users", get(ipmap::list).delete(ipmap::clear))
        .route("/api/v1/ip-users/import", post(ipmap::import))
        .route("/api/v1/devices", get(watch::devices))
        .route("/api/v1/devices/{mac}/label", put(watch::set_device_label))
        .route("/api/v1/devices/{mac}/owner", put(watch::set_device_owner))
        .route(
            "/api/v1/watchlist",
            get(watch::list_watch)
                .post(watch::add_watch)
                .delete(watch::delete_watch),
        )
        .route(
            "/api/v1/directory",
            get(directory::list).delete(directory::clear),
        )
        .route("/api/v1/directory/import", post(directory::import_csv))
        .route("/api/v1/directory/sync", post(directory::sync_now))
        .route("/api/v1/collab", get(collab::list))
        .route("/api/v1/collab/sync", post(collab::sync_now))
        .route("/api/v1/safeguarding", get(safeguard::report))
        .route("/api/v1/safeguarding/user", get(safeguard::user_profile))
        .route("/api/v1/safeguarding/groups", get(safeguard::list_groups))
        .route(
            "/api/v1/safeguarding/groups/{key}",
            put(safeguard::set_group),
        )
        .route(
            "/api/v1/safeguarding/terms",
            post(safeguard::add_term).delete(safeguard::delete_term),
        )
        .route("/api/v1/tokens", get(tokens::list).post(tokens::create))
        .route("/api/v1/tokens/{id}", delete(tokens::delete))
        .route("/api/v1/traffic/categories", get(traffic::categories))
        .route("/api/v1/traffic/destinations", get(traffic::destinations))
        .route(
            "/api/v1/traffic/destinations/sources",
            get(traffic::sources),
        )
        .route(
            "/api/v1/traffic/labels",
            axum::routing::post(traffic::set_label).delete(traffic::delete_label),
        )
        .route(
            "/api/v1/productivity/guidelines",
            get(productivity::list_guidelines)
                .put(productivity::put_guideline)
                .delete(productivity::delete_guideline),
        )
        .route("/api/v1/events", get(api::events))
        .route("/api/v1/events/export", get(api::events_export))
        .route(
            "/api/v1/reports/schedules",
            get(api::list_report_schedules).post(api::create_report_schedule),
        )
        .route(
            "/api/v1/reports/schedules/{id}",
            get(api::list_report_schedules)
                .put(api::update_report_schedule)
                .delete(api::delete_report_schedule),
        )
        .route(
            "/api/v1/reports/schedules/{schedule_id}/generate",
            post(api::generate_report_now),
        )
        .route(
            "/api/v1/reports/schedules/{schedule_id}/results",
            get(api::list_report_results),
        )
        .route(
            "/api/v1/reports/schedules/{schedule_id}/results/{result_id}/download",
            get(api::download_report_result),
        )
        .route(
            "/api/v1/reports/generate",
            post(api::generate_report_on_demand),
        )
        .route(
            "/api/v1/reports/templates",
            get(api::list_report_templates).post(api::create_report_template),
        )
        .route(
            "/api/v1/reports/templates/{id}",
            delete(api::delete_report_template),
        )
        .route(
            "/api/v1/reports/custom",
            get(api::list_custom_reports).post(api::create_custom_report),
        )
        .route(
            "/api/v1/reports/custom/{id}",
            get(api::get_custom_report)
                .put(api::update_custom_report)
                .delete(api::delete_custom_report),
        )
        .route(
            "/api/v1/reports/custom/{id}/run",
            post(api::run_custom_report),
        )
        .route(
            "/api/v1/alerts/rules",
            get(api::list_alert_rules).post(api::create_alert_rule),
        )
        .route(
            "/api/v1/alerts/rules/{id}/notify",
            get(alerts::get_notify).put(alerts::put_notify),
        )
        .route(
            "/api/v1/alerts/rules/{id}/test",
            axum::routing::post(alerts::test_rule),
        )
        .route(
            "/api/v1/alerts/rules/{id}",
            put(api::update_alert_rule).delete(api::delete_alert_rule),
        )
        .route("/api/v1/alerts/instances", get(api::list_alert_instances))
        .route(
            "/api/v1/alerts/instances/{id}/acknowledge",
            post(api::acknowledge_alert_instance),
        )
        .route(
            "/api/v1/alerts/instances/{id}/webhook-deliveries",
            get(api::list_webhook_deliveries),
        )
        .route("/api/v1/webhook/test", post(api::test_webhook))
        .route(
            "/api/v1/retention",
            get(api::retention_preview).put(api::update_retention),
        )
        .route("/api/v1/auth/login", post(auth::login))
        .route("/api/v1/auth/config", get(oidc::config))
        .route("/api/v1/auth/oidc/login", get(oidc::login))
        .route("/api/v1/auth/oidc/callback", get(oidc::callback))
        .route("/api/v1/auth/logout", post(auth::logout))
        .route("/api/v1/auth/me", get(auth::me))
        .route("/api/v1/auth/password", post(auth::change_own_password))
        .route("/api/v1/auth/totp", get(totp::status))
        .route("/api/v1/auth/totp/setup", post(totp::setup))
        .route("/api/v1/auth/totp/enable", post(totp::enable))
        .route("/api/v1/auth/totp/disable", post(totp::disable))
        .route("/api/v1/users/{id}/totp", delete(totp::reset))
        .route(
            "/api/v1/users",
            get(auth::list_users).post(auth::create_user),
        )
        .route("/api/v1/users/{id}", delete(auth::delete_user))
        .route("/api/v1/users/{id}/password", put(auth::reset_password))
        .route(
            "/api/{*rest}",
            axum::routing::any(|| async {
                (axum::http::StatusCode::NOT_FOUND, "unknown api route")
            }),
        )
        .fallback_service(static_files)
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth::require_auth,
        ))
        .layer(CompressionLayer::new())
        .layer(axum::middleware::from_fn(settings::security_headers))
        .layer(axum::middleware::from_fn(settings::slow_log))
        .with_state(state);

    if let Some(tls_cfg) = tls::TlsConfig::from_env()? {
        tls::serve(tls_cfg, app.clone()).await?;
    }

    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("cannot bind API on {addr}"))?;
    tracing::info!(%addr, web = %web_dir.display(), "dashboard API listening");

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
    .context("api server failed")?;
    Ok(())
}
