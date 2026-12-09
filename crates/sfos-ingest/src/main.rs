mod config;
mod identity;
mod import;
mod labeler;
mod listener;
mod metrics;
mod pipeline;
mod s3;
mod sources;
mod spill;
mod tls;
mod writer;

use std::sync::atomic::Ordering;
use std::sync::Arc;

use anyhow::{Context, Result};
use axum::{extract::State, http::StatusCode, response::IntoResponse, routing::get, Json, Router};
use sfos_store::Store;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use tracing_subscriber::EnvFilter;

use crate::config::Config;
use crate::metrics::{Metrics, SharedMetrics};
use crate::sources::SourceMap;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg = Config::from_env()?;

    // `sfos-ingest restore-archive <file.csv.gz>...` loads archived history back, then exits.
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("import-logs") {
        let mut files = &args[1..];
        let mut slug = cfg.tenant_slug.clone();
        if files.first().map(String::as_str) == Some("--firewall") {
            slug = files.get(1).context("--firewall needs a name")?.clone();
            files = &files[2..];
        }
        anyhow::ensure!(
            !files.is_empty(),
            "usage: sfos-ingest import-logs [--firewall <slug>] <file.log[.gz]>..."
        );
        let store = Store::connect_with_password(
            &cfg.database_url,
            cfg.database_password.as_deref(),
            cfg.db_pool_size,
        )?;
        store.migrate().await.context("database migration failed")?;
        let name = if slug == cfg.tenant_slug {
            &cfg.tenant_name
        } else {
            &slug
        };
        let tenant = store.ensure_tenant(&slug, name).await?;
        return import::run(
            &store,
            tenant.id,
            files,
            pipeline::Pipeline::new(cfg.pipeline.clone()),
            cfg.default_tz_offset_minutes,
        )
        .await;
    }
    if args.first().map(String::as_str) == Some("restore-archive") {
        anyhow::ensure!(
            args.len() > 1,
            "usage: sfos-ingest restore-archive <file.csv.gz>..."
        );
        let store = Store::connect_with_password(
            &cfg.database_url,
            cfg.database_password.as_deref(),
            cfg.db_pool_size,
        )?;
        store.migrate().await.context("database migration failed")?;
        for file in &args[1..] {
            let rows = store
                .restore_hourly_archive(std::path::Path::new(file))
                .await
                .with_context(|| file.clone())?;
            tracing::info!(%file, rows, "restored");
        }
        return Ok(());
    }
    tracing::info!(
        udp = %cfg.udp_addr,
        tcp = %cfg.tcp_addr,
        tenant = %cfg.tenant_slug,
        "starting Sophos syslog collector"
    );

    // The database may still be starting (or migrating from the API) when Kira starts:
    // retry for a minute instead of exiting, so a first `start` always ends with a running collector.
    let init = || async {
        let store = Store::connect_with_password(
            &cfg.database_url,
            cfg.database_password.as_deref(),
            cfg.db_pool_size,
        )?;
        store.set_url_archive_days(cfg.url_archive_days);
        store.set_url_strip_query(cfg.url_strip_query);
        store.set_archive_dir(cfg.archive_dir.as_ref().map(std::path::PathBuf::from));
        store.migrate().await.context("database migration failed")?;
        let default_tenant = store
            .ensure_tenant(&cfg.tenant_slug, &cfg.tenant_name)
            .await?;
        store
            .initialize_global_retention(cfg.retention_hours)
            .await?;
        Ok::<_, anyhow::Error>((store, default_tenant))
    };
    let mut attempt = 0u32;
    let (store, default_tenant) = loop {
        match init().await {
            Ok(v) => break v,
            Err(err) if attempt < 30 => {
                attempt += 1;
                tracing::warn!(attempt, error = %format!("{err:#}"), "database not ready, retrying in 2 s");
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            Err(err) => return Err(err),
        }
    };
    // HA active/passive: only the collector holding the database lock listens; a standby waits here.
    let _leader = if cfg.ha_standby {
        tracing::info!("HA standby: waiting for the active collector to stop");
        loop {
            match store.try_leadership().await {
                Ok(Some(lock)) => {
                    tracing::info!("HA: this collector is now active");
                    break Some(lock);
                }
                Ok(None) => {}
                Err(err) => tracing::warn!(%err, "HA lock check failed"),
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    } else {
        None
    };
    let retention_hours = store.global_retention_hours().await?;
    let mut entries = Vec::new();
    for (net, slug) in &cfg.tenant_map {
        let tenant = store.ensure_tenant(slug, slug).await?;
        entries.push((*net, tenant.id));
    }
    let sources = Arc::new(SourceMap::new(
        default_tenant.id,
        entries,
        cfg.allowed_sources.clone(),
    ));

    {
        // Sources managed on the Firewalls page: pick up changes within 30 s, no restart.
        let (store, sources) = (store.clone(), sources.clone());
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                tick.tick().await;
                match store.list_firewall_sources().await {
                    Ok(rows) => sources.set_managed(
                        rows.into_iter()
                            .filter_map(|r| Some((r.cidr.parse().ok()?, r.tenant_id)))
                            .collect(),
                    ),
                    Err(err) => tracing::warn!(%err, "loading firewall sources failed"),
                }
            }
        });
    }
    store
        .ensure_partitions(cfg.partitions_ahead_hours)
        .await
        .context("failed to create event partitions")?;
    store.drop_old_partitions(retention_hours).await?;
    // The catch-up rollup can take minutes on a large database. It must not delay binding the
    // syslog sockets (and the start script gives up on a collector that is not answering), so it
    // runs in the background; the maintenance loop repeats it every interval anyway.
    {
        let store = store.clone();
        tokio::spawn(async move {
            if let Err(err) = store.roll_hourly(144).await {
                tracing::warn!(%err, "initial hourly rollup failed");
            }
        });
    }

    {
        let store = store.clone();
        tokio::spawn(async move {
            if let Err(err) = store.prepare_search().await {
                tracing::warn!(%err, "search preparation failed (search falls back to the slow path)");
            }
        });
    }

    let metrics: SharedMetrics = Arc::new(Metrics::default());
    metrics
        .udp_port
        .store(cfg.udp_addr.port(), std::sync::atomic::Ordering::Relaxed);
    let (tx, rx) = mpsc::channel(cfg.queue_capacity);

    let udp = bind_udp(cfg.udp_addr)
        .with_context(|| format!("cannot bind UDP syslog socket on {}", cfg.udp_addr))?;
    let tcp = TcpListener::bind(cfg.tcp_addr)
        .await
        .with_context(|| format!("cannot bind TCP syslog socket on {}", cfg.tcp_addr))?;

    let udp_task = tokio::spawn(listener::run_udp(
        udp,
        sources.clone(),
        tx.clone(),
        metrics.clone(),
        cfg.default_tz_offset_minutes,
        cfg.keep_extended_attributes,
    ));
    let tcp_sources = sources.clone();
    let tcp_task = tokio::spawn(listener::run_tcp(
        tcp,
        sources,
        tx.clone(),
        metrics.clone(),
        cfg.default_tz_offset_minutes,
        cfg.keep_extended_attributes,
        cfg.max_line,
        None,
    ));
    if let Some((addr, acceptor)) = tls::from_env().context("SYSLOG_TLS_ADDR setup failed")? {
        let tls_listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("cannot bind TLS syslog socket on {addr}"))?;
        tracing::info!(%addr, "TLS syslog listening");
        tokio::spawn(listener::run_tcp(
            tls_listener,
            tcp_sources,
            tx.clone(),
            metrics.clone(),
            cfg.default_tz_offset_minutes,
            cfg.keep_extended_attributes,
            cfg.max_line,
            Some(acceptor),
        ));
    }
    spill::init(
        std::env::var("SPILL_DIR").ok(),
        std::env::var("SPILL_MAX_MB")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(500),
    );
    {
        let (store, metrics) = (store.clone(), metrics.clone());
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(15));
            loop {
                tick.tick().await;
                spill::replay(&store, &metrics).await;
            }
        });
    }
    let ip_labels = pipeline::IpLabels::default();
    labeler::spawn(store.clone(), ip_labels.clone(), cfg.ptr_lookup);
    let ip_users = pipeline::IpUsers::default();
    let identity_ttl = identity::ttl_secs();
    labeler::spawn_ip_users(store.clone(), ip_users.clone(), identity_ttl);
    identity::spawn(store.clone(), ip_users.clone(), identity_ttl);
    let writer_task = tokio::spawn(writer::run(
        store.clone(),
        rx,
        cfg.batch_size,
        cfg.batch_ms,
        metrics.clone(),
        pipeline::Pipeline::new(cfg.pipeline.clone())
            .with_labels(ip_labels)
            .with_ip_users(ip_users),
    ));
    let maintenance_task = tokio::spawn(maintenance(
        store.clone(),
        cfg.retention_hours,
        cfg.partitions_ahead_hours,
        cfg.maintenance_interval_secs,
        cfg.minute_heavy_hours,
    ));
    let health_task = tokio::spawn(health_server(
        cfg.health_addr,
        store.clone(),
        metrics.clone(),
        tx.clone(),
    ));

    shutdown_signal().await;
    tracing::info!("shutting down, writing queued events");

    // Close the channel first so listeners get send errors and exit gracefully,
    // then wait for them to finish. This preserves in-flight parsed events.
    drop(tx);

    // Give listeners a moment to notice the closed channel and exit
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), udp_task).await;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), tcp_task).await;
    health_task.abort();
    let _ = health_task.await;

    let drain = tokio::time::timeout(std::time::Duration::from_secs(15), writer_task).await;
    if drain.is_err() {
        tracing::warn!("writer did not finish within 15s; some queued events may be lost");
    }
    maintenance_task.abort();

    tracing::info!(
        written = metrics.written.load(Ordering::Relaxed),
        rejected = metrics.rejected.load(Ordering::Relaxed),
        "collector stopped"
    );
    Ok(())
}

async fn maintenance(
    store: Store,
    initial_retention_hours: i64,
    partitions_ahead_hours: i64,
    interval_secs: u64,
    minute_heavy_hours: i64,
) {
    let s3 = s3::S3::from_env();
    if s3.is_some() && std::env::var("ARCHIVE_DIR").is_err() {
        tracing::warn!("S3_* is set but ARCHIVE_DIR is not: there is nothing to upload");
    }
    let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticker.tick().await;
        if let Err(err) = store.ensure_partitions(partitions_ahead_hours).await {
            tracing::error!(%err, "failed to create partitions");
        }
        // Another collector on the same database may be doing the rest right now.
        let _lock = match store.try_maintenance_lock().await {
            Ok(Some(lock)) => lock,
            Ok(None) => {
                tracing::debug!("maintenance is running on another collector, skipping this round");
                continue;
            }
            Err(err) => {
                tracing::warn!(%err, "maintenance lock check failed");
                continue;
            }
        };
        match store.global_retention_hours().await {
            Ok(retention_hours) => {
                if let Err(err) = store.drop_old_partitions(retention_hours).await {
                    tracing::error!(%err, "failed to apply retention policy");
                }
            }
            Err(err) => tracing::error!(
                %err,
                fallback_retention_hours = initial_retention_hours,
                "failed to read global retention setting"
            ),
        }
        if let Err(err) = store.drop_old_device_activity().await {
            tracing::error!(%err, "failed to prune device activity");
        }
        if let Err(err) = store.drop_old_minute_rollups(minute_heavy_hours).await {
            tracing::error!(%err, "failed to prune minute rollups");
        }
        if let Err(err) = store.roll_hourly(48).await {
            tracing::error!(%err, "failed to roll up hourly activity");
        }
        match store.roll_daily(7).await {
            Ok(n) if n > 0 => tracing::debug!(rows = n, "rolled daily activity"),
            Ok(_) => {}
            Err(err) => tracing::error!(%err, "failed to roll up daily activity"),
        }
        if let Err(err) = store.drop_old_daily_activity().await {
            tracing::error!(%err, "failed to prune daily activity");
        }
        if let Err(err) = store.drop_old_web_extracts().await {
            tracing::error!(%err, "failed to prune searches/videos");
        }
        if let Err(err) = store.refresh_url_settings().await {
            tracing::error!(%err, "failed to read URL archive settings");
        }
        if let Err(err) = store.drop_old_url_archive().await {
            tracing::error!(%err, "failed to prune the URL archive");
        }
        if let Err(err) = store.drop_old_shares().await {
            tracing::error!(%err, "failed to prune report shares");
        }
        if let Err(err) = store.drop_old_hourly().await {
            tracing::error!(%err, "failed to prune hourly activity");
        }
        if let (Some(s3), Ok(dir)) = (s3.as_ref(), std::env::var("ARCHIVE_DIR")) {
            match s3::upload_pending(s3, std::path::Path::new(&dir)).await {
                Ok(0) => {}
                Ok(n) => tracing::info!(files = n, "archive files copied to S3"),
                Err(err) => {
                    tracing::warn!(error = %format!("{err:#}"), "S3 upload failed, will retry")
                }
            }
        }
    }
}

async fn health_server(
    addr: std::net::SocketAddr,
    store: Store,
    metrics: SharedMetrics,
    tx: mpsc::Sender<listener::Incoming>,
) {
    let app = Router::new()
        .route("/healthz", get(healthz))
        .route("/metrics", get(metrics_handler))
        .with_state((store, metrics, tx));
    match TcpListener::bind(addr).await {
        Ok(listener) => {
            if let Err(err) = axum::serve(listener, app).await {
                tracing::error!(%err, "health server stopped");
            }
        }
        Err(err) => tracing::error!(%err, %addr, "cannot bind health server"),
    }
}

async fn healthz(
    State((store, _, _)): State<(Store, SharedMetrics, mpsc::Sender<listener::Incoming>)>,
) -> impl IntoResponse {
    match store.ping().await {
        Ok(()) => (StatusCode::OK, Json(serde_json::json!({"status": "ok"}))),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({"status": "degraded", "error": err.to_string()})),
        ),
    }
}

async fn metrics_handler(
    State((_, metrics, tx)): State<(Store, SharedMetrics, mpsc::Sender<listener::Incoming>)>,
) -> Json<serde_json::Value> {
    let capacity = tx.max_capacity();
    let depth = capacity - tx.capacity();
    Json(metrics.snapshot(depth, capacity))
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

/// Bind the syslog UDP socket with a large receive buffer so bursts are not dropped by the OS
/// (`UDP_RCVBUF_MB`, default 32; the OS may cap it, the effective size is logged).
fn bind_udp(addr: std::net::SocketAddr) -> anyhow::Result<UdpSocket> {
    use socket2::{Domain, Socket, Type};
    let mb: usize = std::env::var("UDP_RCVBUF_MB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(32);
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, None)?;
    let _ = socket.set_recv_buffer_size(mb * 1024 * 1024);
    socket.bind(&addr.into())?;
    socket.set_nonblocking(true)?;
    let effective = socket.recv_buffer_size().unwrap_or(0);
    if effective < 4 * 1024 * 1024 {
        tracing::warn!(
            effective_kb = effective / 1024,
            "UDP receive buffer is small; bursts may be dropped (raise net.core.rmem_max on Linux)"
        );
    } else {
        tracing::info!(effective_mb = effective / 1024 / 1024, "UDP receive buffer");
    }
    Ok(UdpSocket::from_std(socket.into())?)
}
