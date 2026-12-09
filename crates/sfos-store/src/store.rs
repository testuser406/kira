use anyhow::{Context, Result};
use chrono::{DateTime, NaiveDate, Timelike, Utc};
use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod, Runtime};
use futures_util::SinkExt;
use sfos_core::Event;
use tokio_postgres::NoTls;
use uuid::Uuid;

const MIGRATIONS: &[(&str, &str)] = &[
    ("0001_init", include_str!("../migrations/0001_init.sql")),
    (
        "0002_con_event",
        include_str!("../migrations/0002_con_event.sql"),
    ),
    (
        "0003_device_serial",
        include_str!("../migrations/0003_device_serial.sql"),
    ),
    (
        "0004_event_rollups",
        include_str!("../migrations/0004_event_rollups.sql"),
    ),
    (
        "0005_empty_rollups_ready",
        include_str!("../migrations/0005_empty_rollups_ready.sql"),
    ),
    (
        "0006_http_category_type",
        include_str!("../migrations/0006_http_category_type.sql"),
    ),
    (
        "0007_device_activity",
        include_str!("../migrations/0007_device_activity.sql"),
    ),
    (
        "0008_global_retention",
        include_str!("../migrations/0008_global_retention.sql"),
    ),
    (
        "0009_report_schedules",
        include_str!("../migrations/0009_report_schedules.sql"),
    ),
    (
        "0010_alert_webhooks",
        include_str!("../migrations/0010_alert_webhooks.sql"),
    ),
    (
        "0011_custom_reports",
        include_str!("../migrations/0011_custom_reports.sql"),
    ),
    (
        "0012_report_subtype",
        include_str!("../migrations/0012_report_subtype.sql"),
    ),
    (
        "0013_report_subtypes_extended",
        include_str!("../migrations/0013_report_subtypes_extended.sql"),
    ),
    (
        "0014_seed_templates",
        include_str!("../migrations/0014_seed_templates.sql"),
    ),
    ("0015_auth", include_str!("../migrations/0015_auth.sql")),
    (
        "0016_custom_report_cron",
        include_str!("../migrations/0016_custom_report_cron.sql"),
    ),
    (
        "0017_minute_rollups",
        include_str!("../migrations/0017_minute_rollups.sql"),
    ),
    (
        "0018_productivity_siteclean",
        include_str!("../migrations/0018_productivity_siteclean.sql"),
    ),
    (
        "0019_hourly_activity",
        include_str!("../migrations/0019_hourly_activity.sql"),
    ),
    (
        "0020_searches_videos",
        include_str!("../migrations/0020_searches_videos.sql"),
    ),
    (
        "0021_alert_notify",
        include_str!("../migrations/0021_alert_notify.sql"),
    ),
    (
        "0022_alert_conditions",
        include_str!("../migrations/0022_alert_conditions.sql"),
    ),
    (
        "0023_settings",
        include_str!("../migrations/0023_settings.sql"),
    ),
    (
        "0024_report_shares",
        include_str!("../migrations/0024_report_shares.sql"),
    ),
    (
        "0025_more_default_categories",
        include_str!("../migrations/0025_more_default_categories.sql"),
    ),
    (
        "0026_xlsx_format",
        include_str!("../migrations/0026_xlsx_format.sql"),
    ),
    (
        "0027_security",
        include_str!("../migrations/0027_security.sql"),
    ),
    (
        "0028_search_keys",
        include_str!("../migrations/0028_search_keys.sql"),
    ),
    (
        "0029_seed_custom_reports",
        include_str!("../migrations/0029_seed_custom_reports.sql"),
    ),
    (
        "0030_ip_labels",
        include_str!("../migrations/0030_ip_labels.sql"),
    ),
    (
        "0031_ip_labels_asn",
        include_str!("../migrations/0031_ip_labels_asn.sql"),
    ),
    (
        "0032_api_tokens",
        include_str!("../migrations/0032_api_tokens.sql"),
    ),
    (
        "0033_firewalls_access",
        include_str!("../migrations/0033_firewalls_access.sql"),
    ),
    (
        "0034_devices_watchlists",
        include_str!("../migrations/0034_devices_watchlists.sql"),
    ),
    (
        "0035_disk_alert",
        include_str!("../migrations/0035_disk_alert.sql"),
    ),
    (
        "0036_safeguarding",
        include_str!("../migrations/0036_safeguarding.sql"),
    ),
    (
        "0037_directory",
        include_str!("../migrations/0037_directory.sql"),
    ),
    (
        "0038_identity_sources",
        include_str!("../migrations/0038_identity_sources.sql"),
    ),
    (
        "0039_url_archive",
        include_str!("../migrations/0039_url_archive.sql"),
    ),
    (
        "0040_ip_user_map",
        include_str!("../migrations/0040_ip_user_map.sql"),
    ),
    (
        "0041_share_private",
        include_str!("../migrations/0041_share_private.sql"),
    ),
    ("0042_roles", include_str!("../migrations/0042_roles.sql")),
    ("0043_collab", include_str!("../migrations/0043_collab.sql")),
    (
        "0044_identity",
        include_str!("../migrations/0044_identity.sql"),
    ),
    (
        "0045_totp_lockout",
        include_str!("../migrations/0045_totp_lockout.sql"),
    ),
    (
        "0046_collab_alert",
        include_str!("../migrations/0046_collab_alert.sql"),
    ),
    (
        "0047_history_days",
        include_str!("../migrations/0047_history_days.sql"),
    ),
    (
        "0048_ai_activity",
        include_str!("../migrations/0048_ai_activity.sql"),
    ),
    (
        "0049_drop_unused_rollup_index",
        include_str!("../migrations/0049_drop_unused_rollup_index.sql"),
    ),
    (
        "0050_autovacuum_tuning",
        include_str!("../migrations/0050_autovacuum_tuning.sql"),
    ),
    (
        "0051_collector_down_alert",
        include_str!("../migrations/0051_collector_down_alert.sql"),
    ),
    (
        "0052_daily_activity",
        include_str!("../migrations/0052_daily_activity.sql"),
    ),
];

/// Days of `event_rollups` kept. It backs only the `/api/v1/overview` and `/api/v1/top` API; the dashboard
/// and reports use `hourly_activity`, so keeping it as long as the report history only duplicated data.
pub const API_ROLLUP_DAYS: i32 = 35;

/// Dimensions of `hourly_activity` that global search covers (also used to fill `search_keys`).
pub const SEARCH_DIMENSIONS: [&str; 11] = [
    "users",
    "sites",
    "domains",
    "applications",
    "categories",
    "policies",
    "countries",
    "subnets",
    "threats",
    "threat_sources",
    "vpn_users",
];
const MIGRATION_LOCK: i64 = 0x5346_4f53; // "SFOS"

#[derive(Debug, Clone)]
pub struct Tenant {
    pub id: Uuid,
    pub slug: String,
    pub name: String,
    pub is_default: bool,
    pub retention_days: i32,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ReportSchedule {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub cron_schedule: String,
    pub format: String,
    pub recipients: serde_json::Value,
    pub filters: serde_json::Value,
    pub report_type: String,
    pub report_subtype: Option<String>,
    pub enabled: bool,
    pub last_run: Option<chrono::DateTime<Utc>>,
    pub next_run: Option<chrono::DateTime<Utc>>,
    pub created_at: chrono::DateTime<Utc>,
    pub updated_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ReportResult {
    pub id: Uuid,
    pub schedule_id: Uuid,
    pub status: String,
    pub file_path: Option<String>,
    pub row_count: i64,
    pub error_message: Option<String>,
    pub generated_at: chrono::DateTime<Utc>,
    pub sent_at: Option<chrono::DateTime<Utc>>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ReportTemplate {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub category: String,
    pub default_filters: serde_json::Value,
    pub created_at: chrono::DateTime<Utc>,
}

/// (name, condition, threshold, severity, description) of the rules every tenant gets by default.
const HEALTH_RULES: [(&str, &str, &str, &str, &str); 3] = [
    ("Kira: disk space low", "disk_low", "10", "critical", "Free space on Kira's disk fell below 10%. PostgreSQL stops accepting writes when the disk is full."),
    ("Kira: no logs received", "no_logs", "15", "critical", "No firewall logs arrived for 15 minutes. Check the firewall's syslog target and the collector."),
    ("Kira: collector not running", "collector_down", "1", "critical", "The log collector did not answer its metrics endpoint. Logs are being lost until it is started."),
];

#[derive(Debug, Clone, serde::Serialize)]
pub struct AlertRule {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub condition_type: String,
    pub threshold: String,
    pub severity: String,
    pub cooldown_minutes: i32,
    pub enabled: bool,
    pub webhook_url: Option<String>,
    pub last_triggered: Option<chrono::DateTime<Utc>>,
    pub created_at: chrono::DateTime<Utc>,
    pub updated_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AlertInstance {
    pub id: Uuid,
    pub rule_id: Uuid,
    pub tenant_id: Uuid,
    pub message: String,
    pub severity: String,
    pub triggered_at: chrono::DateTime<Utc>,
    pub acknowledged: bool,
    pub acknowledged_at: Option<chrono::DateTime<Utc>>,
    pub acknowledged_by: Option<String>,
}

/// What `import_history` did with the events it was given.
#[derive(Debug, Default, Clone)]
pub struct ImportStats {
    pub imported: u64,
    pub hours: u64,
    pub already_present: u64,
    pub out_of_range: u64,
}

#[derive(Clone)]
pub struct Store {
    pub(crate) pool: Pool,
    /// Days of URLs to archive (0 = off); set by the collector.
    url_archive_days: std::sync::Arc<std::sync::atomic::AtomicI64>,
    url_strip_query: std::sync::Arc<std::sync::atomic::AtomicBool>,
    archive_dir: std::sync::Arc<std::sync::Mutex<Option<std::path::PathBuf>>>,
}

impl Store {
    /// All static IP -> user mappings (tenant, ip, username).
    pub async fn load_ip_users(&self) -> Result<Vec<(Uuid, String, String)>> {
        let client = self.pool.get().await?;
        let rows = client
            .query("SELECT tenant_id, ip, username FROM ip_user_map", &[])
            .await?;
        Ok(rows
            .iter()
            .map(|r| (r.get(0), r.get(1), r.get(2)))
            .collect())
    }

    /// Archive visited URLs for this many days (0 disables the archive).
    /// Active/passive HA: try to become the active collector. The returned connection holds a Postgres advisory
    /// lock for as long as it is kept alive; when the process (or its database connection) dies, a standby takes over.
    pub async fn try_leadership(&self) -> Result<Option<deadpool_postgres::ClientWrapper>> {
        // Detached from the pool so the lock connection is never reused for other queries.
        let client = deadpool_postgres::Object::take(self.pool.get().await?);
        let got: bool = client
            .query_one("SELECT pg_try_advisory_lock(7262001)", &[])
            .await?
            .get(0);
        Ok(got.then_some(client))
    }

    /// With several collectors on one database only one should run maintenance (pruning, roll-ups, archive export)
    /// at a time. The returned connection holds the lock until it is dropped.
    pub async fn try_maintenance_lock(&self) -> Result<Option<deadpool_postgres::ClientWrapper>> {
        let client = deadpool_postgres::Object::take(self.pool.get().await?);
        let got: bool = client
            .query_one("SELECT pg_try_advisory_lock(7262002)", &[])
            .await?
            .get(0);
        Ok(got.then_some(client))
    }

    /// Directory that receives gzip CSV exports of hourly data before it expires (None = just delete).
    pub fn set_archive_dir(&self, dir: Option<std::path::PathBuf>) {
        if let Ok(mut d) = self.archive_dir.lock() {
            *d = dir;
        }
    }

    pub fn set_url_strip_query(&self, strip: bool) {
        self.url_strip_query
            .store(strip, std::sync::atomic::Ordering::Relaxed);
    }

    /// Apply the URL archive settings saved from the dashboard (they win over `kira.env`).
    pub async fn refresh_url_settings(&self) -> Result<()> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT key, value FROM app_settings
                 WHERE key IN ('url_archive_days', 'url_archive_strip_query')",
                &[],
            )
            .await?;
        for row in rows {
            let (key, value): (String, String) = (row.get(0), row.get(1));
            match key.as_str() {
                "url_archive_days" => {
                    if let Ok(d) = value.parse::<i64>() {
                        self.set_url_archive_days(d.clamp(0, 365));
                    }
                }
                _ => self.set_url_strip_query(value == "true"),
            }
        }
        Ok(())
    }

    pub fn set_url_archive_days(&self, days: i64) {
        self.url_archive_days
            .store(days.clamp(0, 365), std::sync::atomic::Ordering::Relaxed);
    }

    pub fn connect(database_url: &str, max_size: usize) -> Result<Self> {
        Self::connect_with_password(database_url, None, max_size)
    }

    pub fn connect_with_password(
        database_url: &str,
        password: Option<&str>,
        max_size: usize,
    ) -> Result<Self> {
        Self::connect_with_password_and_options(database_url, password, max_size, None)
    }

    pub fn connect_with_password_and_options(
        database_url: &str,
        password: Option<&str>,
        max_size: usize,
        options: Option<&str>,
    ) -> Result<Self> {
        let mut pg_config = connection_config(database_url, password)?;
        if let Some(options) = options {
            pg_config.options(options);
        }
        let manager = Manager::from_config(
            pg_config,
            NoTls,
            ManagerConfig {
                recycling_method: RecyclingMethod::Fast,
            },
        );
        let pool = Pool::builder(manager)
            .max_size(max_size.max(1))
            .runtime(Runtime::Tokio1)
            .build()
            .context("failed to build postgres pool")?;
        Ok(Self {
            pool,
            url_archive_days: Default::default(),
            url_strip_query: Default::default(),
            archive_dir: Default::default(),
        })
    }

    pub fn pool(&self) -> &Pool {
        &self.pool
    }

    pub async fn migrate(&self) -> Result<()> {
        let mut client = self.pool.get().await.context("postgres unavailable")?;
        // Serialize migration across every replica *before* any DDL: concurrent
        // `CREATE TABLE IF NOT EXISTS` still races in the system catalogs.
        client
            .execute("SELECT pg_advisory_lock($1)", &[&MIGRATION_LOCK])
            .await?;
        client
            .batch_execute(
                "CREATE TABLE IF NOT EXISTS schema_migrations (
                    version    text PRIMARY KEY,
                    applied_at timestamptz NOT NULL DEFAULT now()
                )",
            )
            .await?;

        let result = async {
            for (version, sql) in MIGRATIONS {
                let applied = client
                    .query_one(
                        "SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)",
                        &[&version],
                    )
                    .await?
                    .get::<_, bool>(0);
                if applied {
                    continue;
                }
                tracing::info!(version, "applying migration");
                let tx = client.transaction().await?;
                tx.batch_execute(sql).await?;
                tx.execute(
                    "INSERT INTO schema_migrations (version) VALUES ($1)",
                    &[&version],
                )
                .await?;
                tx.commit().await?;
            }
            Ok::<(), anyhow::Error>(())
        }
        .await;

        let _ = client
            .execute("SELECT pg_advisory_unlock($1)", &[&MIGRATION_LOCK])
            .await;
        result
    }

    pub async fn initialize_global_retention(&self, retention_hours: i64) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO global_retention (singleton, retention_hours)
                 VALUES (true, $1)
                 ON CONFLICT (singleton) DO NOTHING",
                &[&(retention_hours.clamp(1, 168) as i32)],
            )
            .await?;
        Ok(())
    }

    pub async fn global_retention_hours(&self) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT retention_hours FROM global_retention WHERE singleton",
                &[],
            )
            .await?;
        Ok(i64::from(row.get::<_, i32>(0)))
    }

    pub async fn set_global_retention_hours(&self, retention_hours: i64) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE global_retention
                 SET retention_hours = $1, updated_at = now()
                 WHERE singleton",
                &[&(retention_hours as i32)],
            )
            .await?;
        Ok(())
    }

    pub async fn retention_storage_estimate(&self) -> Result<(i64, i64, Option<i64>)> {
        let client = self.pool.get().await?;
        let database_bytes: i64 = client
            .query_one("SELECT pg_database_size(current_database())::bigint", &[])
            .await?
            .get(0);
        let now = Utc::now();
        let rows = client
            .query(
                "SELECT c.relname, c.reltuples, pg_total_relation_size(c.oid)::bigint
                 FROM pg_inherits i
                 JOIN pg_class p ON p.oid = i.inhparent
                 JOIN pg_class c ON c.oid = i.inhrelid
                 WHERE p.relname = 'events'
                   AND p.relnamespace = 'public'::regnamespace
                   AND c.relname ~ '^events_[0-9]{10}$'",
                &[],
            )
            .await?;
        let mut current_raw_bytes = 0i64;
        let mut recent_bytes = 0i64;
        let mut first_observed_hour = None;
        let estimate_cutoff = now - chrono::Duration::hours(168);
        for row in rows {
            let name: String = row.get(0);
            let Some(start) = hourly_partition_start(&name) else {
                continue;
            };
            let end = start + chrono::Duration::hours(1);
            let partition_bytes: i64 = row.get(2);
            if start <= now {
                current_raw_bytes += partition_bytes;
            }
            if end <= estimate_cutoff || start > now {
                continue;
            }
            let partition_rows = f64::from(row.get::<_, f32>(1)).max(0.0);
            if partition_rows > 0.0 {
                recent_bytes += partition_bytes;
                first_observed_hour = Some(
                    first_observed_hour.map_or(start, |first: DateTime<Utc>| first.min(start)),
                );
            }
        }
        let bytes_per_hour = first_observed_hour.map(|first| {
            let observed_hours = ((now - first).num_hours() + 1).clamp(1, 168) as f64;
            (recent_bytes as f64 / observed_hours)
                .max(0.0)
                .round()
                .min(i64::MAX as f64) as i64
        });
        Ok((database_bytes, current_raw_bytes, bytes_per_hour))
    }

    pub async fn list_tenants(&self) -> Result<Vec<Tenant>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, slug, name, is_default, retention_days FROM tenants ORDER BY created_at",
                &[],
            )
            .await?;
        Ok(rows.iter().map(row_to_tenant).collect())
    }

    pub async fn tenant_by_slug(&self, slug: &str) -> Result<Option<Tenant>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id, slug, name, is_default, retention_days FROM tenants WHERE slug = $1",
                &[&slug],
            )
            .await?;
        Ok(row.as_ref().map(row_to_tenant))
    }

    pub async fn tenant_by_id(&self, id: Uuid) -> Result<Option<Tenant>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id, slug, name, is_default, retention_days FROM tenants WHERE id = $1",
                &[&id],
            )
            .await?;
        Ok(row.as_ref().map(row_to_tenant))
    }

    pub async fn default_tenant(&self) -> Result<Option<Tenant>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id, slug, name, is_default, retention_days FROM tenants
                 ORDER BY is_default DESC, created_at LIMIT 1",
                &[],
            )
            .await?;
        Ok(row.as_ref().map(row_to_tenant))
    }

    pub async fn rollups_ready(&self) -> Result<bool> {
        let client = self.pool.get().await?;
        let ready = client
            .query_opt(
                "SELECT history_ready FROM event_rollup_state WHERE singleton",
                &[],
            )
            .await?
            .map(|row| row.get(0))
            .unwrap_or(false);
        Ok(ready)
    }

    /// Idempotently create a tenant and make it the default when no default
    /// exists yet.
    pub async fn ensure_tenant(&self, slug: &str, name: &str) -> Result<Tenant> {
        let client = self.pool.get().await?;
        client
            .execute(
                "INSERT INTO tenants (slug, name) VALUES ($1, $2) ON CONFLICT (slug) DO NOTHING",
                &[&slug, &name],
            )
            .await
            .with_context(|| format!("invalid tenant slug {slug:?}"))?;
        client
            .execute(
                "UPDATE tenants SET is_default = true
                 WHERE slug = $1 AND NOT EXISTS (SELECT 1 FROM tenants WHERE is_default)",
                &[&slug],
            )
            .await?;
        let tenant = self
            .tenant_by_slug(slug)
            .await?
            .with_context(|| format!("tenant {slug} missing after insert"))?;
        client
            .execute("SELECT seed_default_report_templates($1)", &[&tenant.id])
            .await
            .context("seeding default report templates")?;
        client
            .execute("SELECT seed_default_custom_reports($1)", &[&tenant.id])
            .await
            .context("seeding default custom reports")?;
        client
            .execute("SELECT seed_default_productivity($1)", &[&tenant.id])
            .await
            .context("seeding default productivity guidelines")?;
        self.ensure_health_alert_rules(tenant.id).await?;
        Ok(tenant)
    }

    /// Kira's own health alerts (disk, logs stopped, collector down). Added once per tenant when missing;
    /// an admin who deletes or edits one keeps that choice only while a rule of the same type exists.
    pub async fn ensure_health_alert_rules(&self, tenant_id: Uuid) -> Result<()> {
        let client = self.pool.get().await?;
        for (name, cond, threshold, severity, desc) in HEALTH_RULES {
            client
                .execute(
                    "INSERT INTO alert_rules (tenant_id, name, description, condition_type, threshold, severity, cooldown_minutes, enabled)
                     SELECT $1, $2, $3, $4, $5, $6, 60, true
                     WHERE NOT EXISTS (SELECT 1 FROM alert_rules WHERE tenant_id = $1 AND condition_type = $4)",
                    &[&tenant_id, &name, &desc, &cond, &threshold, &severity],
                )
                .await?;
        }
        Ok(())
    }

    pub async fn copy_events(&self, tenant_id: Uuid, events: &[Event]) -> Result<u64> {
        if events.is_empty() {
            return Ok(0);
        }
        let mut client = self.pool.get().await?;
        let starts = std::time::Instant::now();
        let mut tx = client.transaction().await?;
        tx.batch_execute(&format!(
            "CREATE TEMP TABLE event_batch ON COMMIT DROP AS
             SELECT {} FROM events WITH NO DATA",
            crate::copy::COLUMNS.join(", ")
        ))
        .await?;
        let sink = tx
            .copy_in(crate::copy::copy_statement_for("event_batch").as_str())
            .await?;
        futures_util::pin_mut!(sink);

        let mut buf = String::with_capacity(events.len() * 512);
        for event in events {
            crate::copy::encode_row(tenant_id, event, &mut buf);
        }
        sink.send(bytes::Bytes::from(buf)).await?;
        let copied = sink.finish().await?;
        tx.execute(
            &format!(
                "INSERT INTO events ({})
                 SELECT {} FROM event_batch",
                crate::copy::COLUMNS.join(", "),
                crate::copy::COLUMNS.join(", ")
            ),
            &[],
        )
        .await?;
        let t_ins = starts.elapsed().as_millis();
        tx.execute(Self::ROLLUP_BATCH_SQL, &[]).await?;
        let t_hour = starts.elapsed().as_millis();
        // Live/report rollups must never cost us the raw events: isolate them in a savepoint.
        {
            let sp = tx.transaction().await?;
            match sp.execute(Self::MINUTE_ROLLUP_BATCH_SQL, &[]).await {
                Ok(_) => sp.commit().await?,
                Err(err) => {
                    tracing::error!(%err, "minute rollup failed; events kept, live/report data skipped for this batch");
                    sp.rollback().await?;
                }
            }
        }
        let t_min = starts.elapsed().as_millis();
        if let Err(err) = Self::insert_web_extracts(
            &mut tx,
            tenant_id,
            events,
            self.url_archive_days
                .load(std::sync::atomic::Ordering::Relaxed)
                > 0,
            self.url_strip_query
                .load(std::sync::atomic::Ordering::Relaxed),
        )
        .await
        {
            tracing::error!(%err, "search/video extraction failed; events kept");
        }
        let t_web = starts.elapsed().as_millis();
        tx.execute(Self::DEVICE_ACTIVITY_BATCH_SQL, &[]).await?;
        let t_dev = starts.elapsed().as_millis();
        tx.commit().await?;
        tracing::debug!(
            t_ins,
            t_hour,
            t_min,
            t_web,
            t_dev,
            total = starts.elapsed().as_millis(),
            rows = copied,
            elapsed_ms = starts.elapsed().as_millis(),
            "wrote event batch and rollups"
        );
        Ok(copied)
    }

    const ROLLUP_BATCH_SQL: &str = r#"
    WITH overview AS (
        SELECT tenant_id,
               to_timestamp(floor(extract(epoch FROM ts) / 3600) * 3600) AS bucket,
               count(*)::bigint AS events,
               count(*) FILTER (WHERE action = 'allowed'
                   AND COALESCE(con_event, '') <> 'Start')::bigint AS allowed,
               count(*) FILTER (WHERE action = 'blocked'
                   AND COALESCE(con_event, '') <> 'Start')::bigint AS blocked,
               count(*) FILTER (WHERE category_group = 'web'
                   AND COALESCE(con_event, '') <> 'Start')::bigint AS web_requests,
               count(*) FILTER (WHERE category_group = 'threat')::bigint AS threats,
               COALESCE(sum(sent_bytes), 0)::bigint AS bytes_up,
               COALESCE(sum(recv_bytes), 0)::bigint AS bytes_down
        FROM event_batch
        GROUP BY tenant_id, 2
    ), dimensions AS (
        SELECT e.tenant_id,
               to_timestamp(floor(extract(epoch FROM e.ts) / 3600) * 3600) AS bucket,
               d.dimension,
               d.key,
               count(*) FILTER (WHERE COALESCE(e.con_event, '') <> 'Start')::bigint AS events,
               count(*) FILTER (WHERE e.action = 'allowed'
                   AND COALESCE(e.con_event, '') <> 'Start')::bigint AS allowed,
               count(*) FILTER (WHERE e.action = 'blocked'
                   AND COALESCE(e.con_event, '') <> 'Start')::bigint AS blocked,
               count(*) FILTER (WHERE e.category_group = 'web'
                   AND COALESCE(e.con_event, '') <> 'Start')::bigint AS web_requests,
               count(*) FILTER (WHERE e.category_group = 'threat')::bigint AS threats,
               COALESCE(sum(e.sent_bytes) FILTER (WHERE COALESCE(e.con_event, '') <> 'Start'), 0)::bigint AS bytes_up,
               COALESCE(sum(e.recv_bytes) FILTER (WHERE COALESCE(e.con_event, '') <> 'Start'), 0)::bigint AS bytes_down
        FROM event_batch e
        CROSS JOIN LATERAL (
            VALUES
                ('users', COALESCE(NULLIF(e.user_name, ''), host(e.src_ip))),
                ('domains', NULLIF(e.domain, '')),
                ('categories', NULLIF(e.category, '')),
                ('policies', NULLIF(e.fw_rule_name, '')),
                ('threats', CASE WHEN e.category_group = 'threat'
                    THEN COALESCE(NULLIF(e.threat_name, ''), NULLIF(e.reason, '')) END),
                ('applications', NULLIF(e.application, '')),
                ('countries', NULLIF(e.dst_country, '')),
                ('devices', COALESCE(NULLIF(e.device_name, ''), NULLIF(e.device_id, ''))),
                ('destinations', 'Website: ' || NULLIF(e.domain, '')),
                ('destinations', 'Application: ' || NULLIF(e.application, ''))
        ) AS d(dimension, key)
        WHERE d.key IS NOT NULL AND d.key <> ''
        GROUP BY e.tenant_id, 2, d.dimension, d.key
    ), all_rollups AS (
        SELECT tenant_id, bucket, 'overview'::text AS dimension, ''::text AS key,
               events, allowed, blocked, web_requests, threats, bytes_up, bytes_down
        FROM overview
        UNION ALL
        SELECT tenant_id, bucket, dimension, key, events, allowed, blocked,
               web_requests, threats, bytes_up, bytes_down
        FROM dimensions
    )
    INSERT INTO event_rollups (
        tenant_id, bucket, dimension, key, events, allowed, blocked,
        web_requests, threats, bytes_up, bytes_down
    )
    SELECT tenant_id, bucket, dimension, key, events, allowed, blocked,
           web_requests, threats, bytes_up, bytes_down
    FROM all_rollups
    ON CONFLICT (tenant_id, bucket, dimension, key) DO UPDATE SET
        events = event_rollups.events + EXCLUDED.events,
        allowed = event_rollups.allowed + EXCLUDED.allowed,
        blocked = event_rollups.blocked + EXCLUDED.blocked,
        web_requests = event_rollups.web_requests + EXCLUDED.web_requests,
        threats = event_rollups.threats + EXCLUDED.threats,
        bytes_up = event_rollups.bytes_up + EXCLUDED.bytes_up,
        bytes_down = event_rollups.bytes_down + EXCLUDED.bytes_down
    "#;

    /// Store search terms and YouTube video ids found in URLs (isolated in a savepoint).
    async fn insert_web_extracts(
        tx: &mut tokio_postgres::Transaction<'_>,
        tenant_id: Uuid,
        events: &[Event],
        archive: bool,
        strip_query: bool,
    ) -> Result<()> {
        use sfos_core::model::Action;
        let mut ar: [Vec<String>; 6] = Default::default();
        let (mut at, mut ab) = (vec![], vec![]);
        let (mut st, mut su, mut se, mut sq, mut sb) = (vec![], vec![], vec![], vec![], vec![]);
        let (mut vt, mut vu, mut vi, mut vb) = (vec![], vec![], vec![], vec![]);
        let (mut it, mut iu, mut ik, mut ib, mut iy) = (vec![], vec![], vec![], vec![], vec![]);
        for e in events {
            if e.category_group == sfos_core::model::CategoryGroup::Web {
                let tool = e.domain.as_deref().and_then(sfos_core::webextract::ai_tool);
                let user = e
                    .user_name
                    .as_deref()
                    .filter(|u| !u.is_empty())
                    .or(e.src_ip.as_deref());
                if let (Some(tool), Some(user)) = (tool, user) {
                    it.push(e.ts);
                    iu.push(user.to_string());
                    ik.push(tool.to_string());
                    ib.push(e.action == Some(Action::Blocked));
                    iy.push(e.sent_bytes.unwrap_or(0) + e.recv_bytes.unwrap_or(0));
                }
            }
            let Some(url) = e.url.as_deref().filter(|u| !u.is_empty()) else {
                continue;
            };
            let user = e
                .user_name
                .clone()
                .filter(|u| !u.is_empty())
                .or_else(|| e.src_ip.clone());
            let Some(user) = user else { continue };
            let blocked = e.action == Some(Action::Blocked);
            if archive && e.category_group == sfos_core::model::CategoryGroup::Web {
                at.push(e.ts);
                ab.push(e.sent_bytes.unwrap_or(0) + e.recv_bytes.unwrap_or(0));
                ar[0].push(user.clone());
                ar[1].push(e.src_ip.clone().unwrap_or_default());
                ar[2].push(e.domain.clone().unwrap_or_default());
                let shown = if strip_query {
                    url.split(['?', '#']).next().unwrap_or(url)
                } else {
                    url
                };
                ar[3].push(shown.chars().take(500).collect());
                ar[4].push(e.category.clone().unwrap_or_default());
                ar[5].push(if blocked { "blocked" } else { "allowed" }.to_string());
            }
            if let Some(s) = sfos_core::webextract::search_term(url) {
                st.push(e.ts);
                su.push(user.clone());
                se.push(s.engine.to_string());
                sq.push(s.term);
                sb.push(blocked);
            }
            if let Some(id) = sfos_core::webextract::youtube_video(url) {
                vt.push(e.ts);
                vu.push(user);
                vi.push(id);
                vb.push(blocked);
            }
        }
        dedupe_archive(&mut at, &mut ab, &mut ar);
        if st.is_empty() && vt.is_empty() && at.is_empty() && it.is_empty() {
            return Ok(());
        }
        let sp = tx.transaction().await?;
        let res: Result<()> = async {
            if !at.is_empty() {
                sp.execute(
                    "INSERT INTO url_archive (tenant_id, ts, bytes, user_key, src_ip, domain, url, category, action)
                     SELECT $1, * FROM UNNEST($2::timestamptz[], $3::bigint[], $4::text[], $5::text[], $6::text[], $7::text[], $8::text[], $9::text[])",
                    &[&tenant_id, &at, &ab, &ar[0], &ar[1], &ar[2], &ar[3], &ar[4], &ar[5]],
                )
                .await?;
            }
            if !st.is_empty() {
                sp.execute(
                    "INSERT INTO web_searches (tenant_id, ts, user_key, engine, term, blocked)
                     SELECT $1, * FROM UNNEST($2::timestamptz[], $3::text[], $4::text[], $5::text[], $6::bool[])",
                    &[&tenant_id, &st, &su, &se, &sq, &sb],
                )
                .await?;
            }
            if !it.is_empty() {
                // Sorted insert order keeps concurrent writers from deadlocking on the upsert.
                sp.execute(
                    "INSERT INTO ai_activity (tenant_id, hour, user_key, tool, events, blocked, bytes)
                     SELECT $1, date_trunc('hour', ts), user_key, tool, count(*), count(*) FILTER (WHERE blocked), sum(bytes)::bigint
                     FROM UNNEST($2::timestamptz[], $3::text[], $4::text[], $5::bool[], $6::bigint[])
                          AS t(ts, user_key, tool, blocked, bytes)
                     GROUP BY 2, 3, 4 ORDER BY 2, 3, 4
                     ON CONFLICT (tenant_id, hour, user_key, tool) DO UPDATE SET
                         events = ai_activity.events + EXCLUDED.events,
                         blocked = ai_activity.blocked + EXCLUDED.blocked,
                         bytes = ai_activity.bytes + EXCLUDED.bytes",
                    &[&tenant_id, &it, &iu, &ik, &ib, &iy],
                )
                .await?;
            }
            if !vt.is_empty() {
                sp.execute(
                    "INSERT INTO web_videos (tenant_id, ts, user_key, video_id, blocked)
                     SELECT $1, * FROM UNNEST($2::timestamptz[], $3::text[], $4::text[], $5::bool[])",
                    &[&tenant_id, &vt, &vu, &vi, &vb],
                )
                .await?;
            }
            Ok(())
        }
        .await;
        match res {
            Ok(()) => sp.commit().await?,
            Err(e) => {
                sp.rollback().await?;
                return Err(e);
            }
        }
        Ok(())
    }

    const MINUTE_ROLLUP_BATCH_SQL: &str = r#"
    INSERT INTO minute_rollups (
        tenant_id, bucket, dimension, key, events, allowed, blocked, bytes_up, bytes_down
    )
    SELECT e.tenant_id,
           date_trunc('minute', e.ts) AS bucket,
           d.dimension,
           d.key,
           count(*)::bigint,
           count(*) FILTER (WHERE e.action = 'allowed')::bigint,
           count(*) FILTER (WHERE e.action = 'blocked')::bigint,
           COALESCE(sum(e.sent_bytes), 0)::bigint,
           COALESCE(sum(e.recv_bytes), 0)::bigint
    FROM (
        SELECT tenant_id, ts, action, sent_bytes, recv_bytes, category_group, category, domain,
               application, application_category, fw_rule_name, dst_country, src_ip, threat_name, reason, vpn_tunnel, vpn_user, log_type,
               COALESCE(NULLIF(user_name, ''), host(src_ip)) AS uid,
               CASE WHEN category_group = 'web' THEN sfos_site(domain) END AS site
        FROM event_batch
        WHERE COALESCE(con_event, '') <> 'Start'
        OFFSET 0 -- keep the planner from re-inlining site/uid into every dimension
    ) e
    CROSS JOIN LATERAL (
        VALUES
            ('overview', ''),
            ('group', e.category_group),
            ('users', e.uid),
            ('applications', NULLIF(e.application, '')),
            ('categories', CASE WHEN e.category_group = 'web' THEN NULLIF(e.category, '') END),
            ('traffic_categories', CASE WHEN e.category_group <> 'web' THEN NULLIF(e.application_category, '') END),
            ('domains', CASE WHEN e.category_group = 'web' THEN NULLIF(e.domain, '') END),
            ('sites', CASE WHEN NOT sfos_is_noise_site(e.site) THEN e.site END),
            ('web_users', CASE WHEN e.category_group = 'web' THEN e.uid END),
            ('user_sites', CASE WHEN e.site IS NOT NULL AND NOT sfos_is_noise_site(e.site)
                THEN e.uid || E'\t' || e.site END),
            ('user_categories', CASE WHEN e.category_group = 'web' AND NULLIF(e.category, '') IS NOT NULL
                THEN e.uid || E'\t' || e.category END),
            ('policies', NULLIF(e.fw_rule_name, '')),
            ('countries', NULLIF(e.dst_country, '')),
            ('subnets', CASE WHEN e.src_ip IS NOT NULL AND family(e.src_ip) = 4
                THEN host(network(set_masklen(e.src_ip, 24))) || '/24' END),
            ('threats', CASE WHEN e.category_group = 'threat'
                THEN COALESCE(NULLIF(e.threat_name, ''), NULLIF(e.reason, '')) END),
            ('threat_sources', CASE WHEN e.category_group = 'threat' THEN host(e.src_ip) END),
            ('threat_types', CASE WHEN e.category_group = 'threat' THEN NULLIF(e.log_type, '') END),
            ('vpn_tunnels', CASE WHEN e.category_group = 'vpn'
                THEN COALESCE(NULLIF(e.vpn_tunnel, ''), 'unknown') END),
            ('vpn_users', CASE WHEN e.category_group = 'vpn'
                THEN COALESCE(NULLIF(e.vpn_user, ''), 'unknown') END)
    ) AS d(dimension, key)
    WHERE d.key IS NOT NULL
    GROUP BY e.tenant_id, 2, d.dimension, d.key
    ORDER BY e.tenant_id, 2, d.dimension, d.key
    ON CONFLICT (tenant_id, bucket, dimension, key) DO UPDATE SET
        events = minute_rollups.events + EXCLUDED.events,
        allowed = minute_rollups.allowed + EXCLUDED.allowed,
        blocked = minute_rollups.blocked + EXCLUDED.blocked,
        bytes_up = minute_rollups.bytes_up + EXCLUDED.bytes_up,
        bytes_down = minute_rollups.bytes_down + EXCLUDED.bytes_down
    "#;

    const DEVICE_ACTIVITY_BATCH_SQL: &str = r#"
    INSERT INTO device_activity (
        tenant_id, bucket, device_key, name, device_id, model, firmware, last_seen, events
    )
    SELECT tenant_id,
           date_trunc('minute', ts) AS bucket,
           COALESCE(NULLIF(device_id, ''), NULLIF(device_name, ''), 'unknown') AS device_key,
           COALESCE(NULLIF(device_name, ''), NULLIF(device_id, ''), 'unknown') AS name,
           NULLIF(device_id, ''),
           max(attrs->>'device_model'),
           max(attrs->>'firmware_version'),
           max(ts),
           count(*)::bigint
    FROM event_batch
    GROUP BY tenant_id, date_trunc('minute', ts),
             COALESCE(NULLIF(device_id, ''), NULLIF(device_name, ''), 'unknown'),
             COALESCE(NULLIF(device_name, ''), NULLIF(device_id, ''), 'unknown'),
             NULLIF(device_id, '')
    ON CONFLICT (tenant_id, bucket, device_key) DO UPDATE SET
        name = EXCLUDED.name,
        device_id = COALESCE(EXCLUDED.device_id, device_activity.device_id),
        model = COALESCE(EXCLUDED.model, device_activity.model),
        firmware = COALESCE(EXCLUDED.firmware, device_activity.firmware),
        last_seen = GREATEST(device_activity.last_seen, EXCLUDED.last_seen),
        events = device_activity.events + EXCLUDED.events
    "#;

    /// Create hourly partitions covering the previous hour through the requested horizon.
    pub async fn ensure_partitions(&self, hours_ahead: i64) -> Result<u64> {
        let client = self.pool.get().await?;
        let legacy_daily_partitions: bool = client
            .query_one(
                "SELECT EXISTS (
                    SELECT 1
                    FROM pg_inherits i
                    JOIN pg_class c ON c.oid = i.inhrelid
                    JOIN pg_class p ON p.oid = i.inhparent
                    WHERE p.oid = 'events'::regclass
                      AND c.relname ~ '^events_[0-9]{8}$'
                )",
                &[],
            )
            .await?
            .get(0);
        anyhow::ensure!(
            !legacy_daily_partitions,
            "daily event partitions are present; stop API and ingest and run scripts/migrate-hourly-retention.sh before enabling hourly retention"
        );

        let now = Utc::now();
        let current_hour: DateTime<Utc> = now
            .date_naive()
            .and_hms_opt(now.hour(), 0, 0)
            .context("failed to calculate current UTC hour")?
            .and_utc();
        let mut created = 0u64;
        for offset in -1..=hours_ahead.max(0) {
            let start = current_hour + chrono::Duration::hours(offset);
            let end = start + chrono::Duration::hours(1);
            let name = format!("events_{}", start.format("%Y%m%d%H"));
            let exists: bool = client
                .query_one("SELECT to_regclass($1) IS NOT NULL", &[&name])
                .await?
                .get(0);
            if exists {
                continue;
            }
            let sql = format!(
                "CREATE TABLE {name} PARTITION OF events FOR VALUES FROM ('{start}') TO ('{end}')",
                start = start.format("%Y-%m-%d %H:%M:%S+00"),
                end = end.format("%Y-%m-%d %H:%M:%S+00"),
            );
            client.batch_execute(&sql).await?;
            created += 1;
        }
        if created > 0 {
            tracing::info!(created, "created event partitions");
        }
        Ok(created)
    }

    /// Refresh rollups and drop hourly partitions that have fully aged out.
    /// The DEFAULT partition is never dropped.
    pub async fn drop_old_partitions(&self, retention_hours: i64) -> Result<u64> {
        let client = self.pool.get().await?;
        let cutoff = Utc::now() - chrono::Duration::hours(retention_hours.max(1));
        let rows = client
            .query(
                "SELECT c.relname
                 FROM pg_inherits i
                 JOIN pg_class c ON c.oid = i.inhrelid
                 JOIN pg_class p ON p.oid = i.inhparent
                 WHERE p.relname = 'events' AND p.relnamespace = 'public'::regnamespace",
                &[],
            )
            .await?;
        let mut dropped = 0u64;
        for row in rows {
            let name: String = row.get(0);
            let Some(suffix) = name.strip_prefix("events_") else {
                continue;
            };
            let Some(start) = hourly_partition_start(&name) else {
                if suffix.len() == 8 && suffix.bytes().all(|b| b.is_ascii_digit()) {
                    tracing::warn!(
                        partition = %name,
                        "daily event partition detected; hourly retention requires migration. run scripts/migrate-hourly-retention.sh to convert. skipping this partition."
                    );
                }
                continue;
            };
            let end = start + chrono::Duration::hours(1);
            if end > cutoff {
                continue;
            }
            if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                continue;
            }
            client
                .execute("SELECT sfos_refresh_rollups($1, $2)", &[&start, &end])
                .await?;
            client
                .batch_execute(&format!("DROP TABLE IF EXISTS \"{name}\""))
                .await?;
            tracing::info!(partition = %name, "dropped expired partition");
            dropped += 1;
        }
        // Rows outside every hourly partition (a firewall clock that is off, or a late replay) land in
        // the default partition, which is never dropped: expire them row by row. Their report totals
        // were already counted when they arrived.
        let stray = client
            .execute(
                "DELETE FROM events_default
                 WHERE ts < $1 OR ts > now() + interval '1 day'",
                &[&cutoff],
            )
            .await?;
        if stray > 0 {
            tracing::info!(
                rows = stray,
                "expired rows from the default event partition"
            );
        }
        Ok(dropped)
    }

    /// `heavy_hours`: how long the per-user dimensions (`user_sites`, `user_categories`, by far the biggest part
    /// of `minute_rollups`) are kept at minute resolution. The hourly roll-up recomputes the last 48 hours from
    /// them, so the value is clamped to 54..=168.
    pub async fn drop_old_minute_rollups(&self, heavy_hours: i64) -> Result<u64> {
        let client = self.pool.get().await?;
        let heavy = heavy_hours.clamp(54, 168) as f64;
        Ok(client
            .execute(
                "DELETE FROM minute_rollups
                 WHERE bucket < now() - interval '7 days'
                    OR (dimension IN ('user_sites', 'user_categories')
                        AND bucket < now() - make_interval(hours => $1::int))",
                &[&(heavy as i32)],
            )
            .await?)
    }

    /// Keep `daily_activity` current: re-roll the last 3 finished UTC days (late data), then back-fill older days
    /// (newest first, `chunk_days` per call) until the oldest hourly day is covered. Reports use a day from
    /// `daily_activity` only once it is covered, so the back-fill can run over many maintenance passes.
    pub async fn roll_daily(&self, chunk_days: i64) -> Result<i64> {
        let client = self.pool.get().await?;
        let mut rolled: i64 = client
            .query_one(
                "SELECT sfos_roll_days(date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '3 days', now())",
                &[],
            )
            .await?
            .get(0);
        let row = client
            .query_one(
                "SELECT (SELECT min(day) FROM daily_activity), (SELECT min(hour) FROM hourly_activity)",
                &[],
            )
            .await?;
        let (min_day, min_hour): (Option<DateTime<Utc>>, Option<DateTime<Utc>>) =
            (row.get(0), row.get(1));
        if let (Some(md), Some(mh)) = (min_day, min_hour) {
            // The oldest hourly day may be partial (retention cut it): it is only rolled once it is complete.
            if md > mh + chrono::Duration::days(1) {
                let from = (md - chrono::Duration::days(chunk_days.max(1))).max(mh);
                rolled += client
                    .query_one("SELECT sfos_roll_days($1, $2)", &[&from, &md])
                    .await?
                    .get::<_, i64>(0);
            }
        }
        Ok(rolled)
    }

    pub async fn drop_old_daily_activity(&self) -> Result<u64> {
        let client = self.pool.get().await?;
        let mut deleted = 0;
        for (tenant, keep) in self.history_limits(400).await? {
            deleted += client
                .execute(
                    "DELETE FROM daily_activity WHERE tenant_id = $1 AND day < now() - make_interval(days => $2)",
                    &[&tenant, &keep],
                )
                .await?;
        }
        Ok(deleted)
    }

    /// Recompute the last `hours` hours of hourly activity from minute rollups.
    pub async fn roll_hourly(&self, hours: i64) -> Result<i64> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "SELECT sfos_roll_hours(now() - make_interval(hours => $1::int), now() + interval '1 minute')",
                &[&(hours.clamp(1, 144) as i32)],
            )
            .await?;
        let rolled: i64 = row.get(0);
        // Keep the search dictionary current (cheap: only the rolled window).
        client
            .execute(
                "INSERT INTO search_keys (tenant_id, dimension, key, last_seen)
                 SELECT tenant_id, dimension, key, max(hour) FROM hourly_activity
                 WHERE hour >= now() - make_interval(hours => $1::int) AND dimension = ANY($2)
                 GROUP BY tenant_id, dimension, key
                 ON CONFLICT (tenant_id, dimension, key)
                 DO UPDATE SET last_seen = GREATEST(search_keys.last_seen, EXCLUDED.last_seen)",
                &[&(hours.clamp(1, 144) as i32), &SEARCH_DIMENSIONS.to_vec()],
            )
            .await?;
        Ok(rolled)
    }

    /// One-time, low-priority preparation for fast search: fill `search_keys` from the whole
    /// history (only when empty) and build the per-key index without locking writes.
    pub async fn prepare_search(&self) -> Result<()> {
        let client = self.pool.get().await?;
        let empty: bool = client
            .query_one("SELECT NOT EXISTS (SELECT 1 FROM search_keys)", &[])
            .await?
            .get(0);
        if empty {
            let n = client
                .execute(
                    "INSERT INTO search_keys (tenant_id, dimension, key, last_seen)
                     SELECT tenant_id, dimension, key, max(hour) FROM hourly_activity
                     WHERE dimension = ANY($1) GROUP BY tenant_id, dimension, key
                     ON CONFLICT (tenant_id, dimension, key)
                     DO UPDATE SET last_seen = GREATEST(search_keys.last_seen, EXCLUDED.last_seen)",
                    &[&SEARCH_DIMENSIONS.to_vec()],
                )
                .await?;
            tracing::info!(keys = n, "search dictionary filled");
        }
        let state = client
            .query_opt(
                "SELECT i.indisvalid FROM pg_class c JOIN pg_index i ON i.indexrelid = c.oid
                 WHERE c.relname = 'hourly_activity_key_idx'",
                &[],
            )
            .await?;
        match state.map(|r| r.get::<_, bool>(0)) {
            Some(true) => {}
            other => {
                if other.is_some() {
                    client
                        .batch_execute("DROP INDEX IF EXISTS hourly_activity_key_idx")
                        .await?;
                }
                client
                    .batch_execute(
                        "CREATE INDEX CONCURRENTLY IF NOT EXISTS hourly_activity_key_idx
                         ON hourly_activity (tenant_id, dimension, key, hour)",
                    )
                    .await?;
                tracing::info!("search index ready");
            }
        }
        Ok(())
    }

    /// Remove archived URLs older than the configured days, in batches.
    pub async fn drop_old_url_archive(&self) -> Result<u64> {
        let days = self
            .url_archive_days
            .load(std::sync::atomic::Ordering::Relaxed);
        if days <= 0 {
            return Ok(0);
        }
        let client = self.pool.get().await?;
        let mut total = 0;
        for _ in 0..200 {
            let n = client
                .execute(
                    "DELETE FROM url_archive WHERE id IN (
                         SELECT id FROM url_archive WHERE ts < now() - make_interval(days => $1::int) LIMIT 20000)",
                    &[&(days as i32)],
                )
                .await?;
            total += n;
            if n < 20000 {
                break;
            }
        }
        Ok(total)
    }

    /// Searches and video views are personal data: keep 90 days.
    pub async fn drop_old_web_extracts(&self) -> Result<u64> {
        let client = self.pool.get().await?;
        let a = client
            .execute(
                "DELETE FROM web_searches WHERE ts < now() - interval '90 days'",
                &[],
            )
            .await?;
        let b = client
            .execute(
                "DELETE FROM web_videos WHERE ts < now() - interval '90 days'",
                &[],
            )
            .await?;
        let c = client
            .execute(
                "DELETE FROM ai_activity WHERE hour < now() - interval '90 days'",
                &[],
            )
            .await?;
        Ok(a + b + c)
    }

    /// Expired share links, report run history (90 days) and alert history (400 days).
    pub async fn drop_old_shares(&self) -> Result<u64> {
        let client = self.pool.get().await?;
        let mut deleted = 0;
        for sql in [
            "DELETE FROM report_shares WHERE expires_at < now() - interval '1 day'",
            "DELETE FROM report_results WHERE generated_at < now() - interval '90 days'",
            "DELETE FROM alert_instances WHERE triggered_at < now() - interval '400 days'",
        ] {
            deleted += client.execute(sql, &[]).await?;
        }
        // The audit log keeps 400 days unless AUDIT_RETENTION_DAYS says otherwise (30 to 3650).
        let audit_days = std::env::var("AUDIT_RETENTION_DAYS")
            .ok()
            .and_then(|v| v.trim().parse::<i32>().ok())
            .unwrap_or(400)
            .clamp(30, 3650);
        deleted += client
            .execute(
                "DELETE FROM audit_log WHERE ts < now() - make_interval(days => $1)",
                &[&audit_days],
            )
            .await?;
        Ok(deleted)
    }

    /// Export hourly rows older than `days` to `<dir>/hourly_activity_<timestamp>.csv.gz`, deleting each batch
    /// only after its file was written. Returns the number of rows archived.
    pub async fn archive_expired_hourly(&self, dir: &std::path::Path, days: i64) -> Result<u64> {
        use std::io::Write;
        const LIMIT: i64 = 50_000;
        std::fs::create_dir_all(dir)?;
        let now = Utc::now();
        let default_days = days as i32;
        let client = self.pool.get().await?;
        let mut total = 0u64;
        let mut part = 0;
        // Per firewall so the (tenant_id, hour) primary key is used; a join cannot do that.
        for (tenant, keep) in self.history_limits(default_days).await? {
            let cutoff = now - chrono::Duration::days(i64::from(keep));
            for _ in 0..1000 {
                let rows = client
                    .query(
                        "SELECT t.slug, h.hour, h.dimension, h.key, h.events, h.allowed, h.blocked,
                            h.bytes_up, h.bytes_down, h.minutes
                     FROM hourly_activity h JOIN tenants t ON t.id = h.tenant_id
                     WHERE h.tenant_id = $1 AND h.hour < $2
                     ORDER BY h.hour LIMIT $3",
                        &[&tenant, &cutoff, &LIMIT],
                    )
                    .await?;
                if rows.is_empty() {
                    break;
                }
                part += 1;
                let name = format!(
                    "hourly_activity_{}_{part:03}.csv.gz",
                    Utc::now().format("%Y%m%dT%H%M%S")
                );
                let tmp = dir.join(format!("{name}.part"));
                let mut gz = flate2::write::GzEncoder::new(
                    std::fs::File::create(&tmp)?,
                    flate2::Compression::default(),
                );
                writeln!(
                    gz,
                    "tenant,hour,dimension,key,events,allowed,blocked,bytes_up,bytes_down,minutes"
                )?;
                let csv = |v: &str| {
                    if v.contains([',', '"', '\n', '\r']) {
                        format!("\"{}\"", v.replace('"', "\"\""))
                    } else {
                        v.to_string()
                    }
                };
                for r in &rows {
                    let hour: chrono::DateTime<Utc> = r.get(1);
                    writeln!(
                        gz,
                        "{},{},{},{},{},{},{},{},{},{}",
                        csv(&r.get::<_, String>(0)),
                        hour.to_rfc3339(),
                        csv(&r.get::<_, String>(2)),
                        csv(&r.get::<_, String>(3)),
                        r.get::<_, i64>(4),
                        r.get::<_, i64>(5),
                        r.get::<_, i64>(6),
                        r.get::<_, i64>(7),
                        r.get::<_, i64>(8),
                        r.get::<_, i64>(9),
                    )?;
                }
                gz.finish()?.sync_all()?;
                std::fs::rename(&tmp, dir.join(&name))?;
                // A full batch may stop in the middle of an hour: keep that hour for the next batch.
                let last: chrono::DateTime<Utc> = rows[rows.len() - 1].get(1);
                let upto = if rows.len() as i64 == LIMIT {
                    last
                } else {
                    cutoff
                };
                total += client
                    .execute(
                        "DELETE FROM hourly_activity WHERE tenant_id = $1 AND hour < $2",
                        &[&tenant, &upto],
                    )
                    .await?;
                if rows.len() as i64 != LIMIT {
                    break;
                }
            }
        }
        Ok(total)
    }

    /// (firewall, days of hourly history to keep).
    async fn history_limits(&self, default_days: i32) -> Result<Vec<(Uuid, i32)>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, coalesce(history_days, $1) FROM tenants",
                &[&default_days],
            )
            .await?;
        Ok(rows.iter().map(|r| (r.get(0), r.get(1))).collect())
    }

    pub async fn drop_old_hourly(&self) -> Result<u64> {
        let dir = self.archive_dir.lock().ok().and_then(|d| d.clone());
        if let Some(dir) = dir {
            // On failure nothing is deleted, so no data is lost; it is retried on the next pass.
            self.archive_expired_hourly(&dir, 400).await?;
        }
        let client = self.pool.get().await?;
        client
            .execute(
                "DELETE FROM search_keys WHERE last_seen < now() - interval '400 days'",
                &[],
            )
            .await?;
        let mut deleted = 0;
        for (tenant, keep) in self.history_limits(400).await? {
            deleted += client
                .execute(
                    "DELETE FROM event_rollups WHERE tenant_id = $1 AND bucket < now() - make_interval(days => $2)",
                    &[&tenant, &keep.min(API_ROLLUP_DAYS)],
                )
                .await?;
            deleted += client
                .execute(
                    "DELETE FROM hourly_activity WHERE tenant_id = $1 AND hour < now() - make_interval(days => $2)",
                    &[&tenant, &keep],
                )
                .await?;
        }
        Ok(deleted)
    }

    /// Load a `hourly_activity_*.csv.gz` archive back. Existing rows are kept. Fails, changing nothing, when
    /// a row is older than its firewall's history limit (the next maintenance pass would delete it again).
    /// Load old log events straight into the report history (`hourly_activity`). Raw events are not kept.
    /// Hours that already hold data are skipped, so nothing is counted twice and a re-run is harmless.
    /// Everything happens in one transaction.
    pub async fn import_history<I>(&self, tenant_id: Uuid, batches: I) -> Result<ImportStats>
    where
        I: IntoIterator<Item = Result<Vec<Event>>>,
    {
        let mut client = self.pool.get().await?;
        let days: i32 = client
            .query_one(
                "SELECT coalesce(history_days, 400) FROM tenants WHERE id = $1",
                &[&tenant_id],
            )
            .await?
            .get(0);
        let mut tx = client.transaction().await?;
        let present: std::collections::HashSet<i64> = tx
            .query(
                "SELECT extract(epoch FROM hour)::bigint FROM hourly_activity
                 WHERE tenant_id = $1 AND dimension = 'overview'
                 UNION
                 SELECT extract(epoch FROM date_trunc('hour', bucket))::bigint FROM minute_rollups
                 WHERE tenant_id = $1 AND dimension = 'overview'",
                &[&tenant_id],
            )
            .await?
            .iter()
            .map(|r| r.get(0))
            .collect();
        let columns = crate::copy::COLUMNS.join(", ");
        tx.batch_execute(&format!(
            "CREATE TEMP TABLE event_batch ON COMMIT DROP AS SELECT {columns} FROM events WITH NO DATA;
             CREATE TEMP TABLE import_minutes (LIKE minute_rollups INCLUDING ALL) ON COMMIT DROP"
        ))
        .await?;
        // The live rollup statement, pointed at the staging table.
        let rollup = Self::MINUTE_ROLLUP_BATCH_SQL
            .replace("INTO minute_rollups", "INTO import_minutes")
            .replace("minute_rollups.", "import_minutes.");
        let oldest = Utc::now() - chrono::Duration::days(days.into());
        // The last two hours belong to the live collector.
        let newest = Utc::now() - chrono::Duration::hours(2);
        let mut stats = ImportStats::default();
        let mut hours = std::collections::HashSet::new();
        for batch in batches {
            let mut events = batch?;
            events.retain(|e| {
                if e.ts < oldest || e.ts >= newest {
                    stats.out_of_range += 1;
                    return false;
                }
                let hour = e.ts.timestamp().div_euclid(3600) * 3600;
                if present.contains(&hour) {
                    stats.already_present += 1;
                    return false;
                }
                hours.insert(hour);
                true
            });
            if events.is_empty() {
                continue;
            }
            tx.batch_execute("TRUNCATE event_batch").await?;
            let sink = tx
                .copy_in(crate::copy::copy_statement_for("event_batch").as_str())
                .await?;
            let mut sink = std::pin::pin!(sink);
            let mut buf = String::with_capacity(events.len() * 512);
            for event in &events {
                crate::copy::encode_row(tenant_id, event, &mut buf);
            }
            sink.send(bytes::Bytes::from(buf)).await?;
            sink.as_mut().finish().await?;
            tx.execute(rollup.as_str(), &[]).await?;
            Self::insert_web_extracts(&mut tx, tenant_id, &events, false, false).await?;
            stats.imported += events.len() as u64;
        }
        stats.hours = hours.len() as u64;
        tx.execute(
            "INSERT INTO hourly_activity
                 (tenant_id, hour, dimension, key, events, allowed, blocked, bytes_up, bytes_down, minutes)
             SELECT tenant_id, date_trunc('hour', bucket), dimension, key,
                    sum(events), sum(allowed), sum(blocked), sum(bytes_up), sum(bytes_down), count(DISTINCT bucket)
             FROM import_minutes GROUP BY 1, 2, 3, 4
             ON CONFLICT (tenant_id, hour, dimension, key) DO NOTHING",
            &[],
        )
        .await?;
        tx.execute(
            "INSERT INTO search_keys (tenant_id, dimension, key, last_seen)
             SELECT tenant_id, dimension, key, max(date_trunc('hour', bucket)) FROM import_minutes
             WHERE dimension = ANY($1) GROUP BY tenant_id, dimension, key
             ON CONFLICT (tenant_id, dimension, key)
             DO UPDATE SET last_seen = GREATEST(search_keys.last_seen, EXCLUDED.last_seen)",
            &[&SEARCH_DIMENSIONS.to_vec()],
        )
        .await?;
        tx.commit().await?;
        Ok(stats)
    }

    pub async fn restore_hourly_archive(&self, path: &std::path::Path) -> Result<u64> {
        use futures_util::SinkExt;
        use std::io::Read;
        let mut csv = Vec::new();
        flate2::read::GzDecoder::new(std::fs::File::open(path)?).read_to_end(&mut csv)?;
        let mut client = self.pool.get().await?;
        let tx = client.transaction().await?;
        tx.batch_execute(
            "CREATE TEMP TABLE restore_hourly (tenant text, hour timestamptz, dimension text, key text, events bigint,
               allowed bigint, blocked bigint, bytes_up bigint, bytes_down bigint, minutes bigint) ON COMMIT DROP",
        )
        .await?;
        let sink = tx
            .copy_in("COPY restore_hourly FROM STDIN WITH (FORMAT csv, HEADER true)")
            .await?;
        let mut sink = std::pin::pin!(sink);
        sink.send(bytes::Bytes::from(csv)).await?;
        sink.as_mut().finish().await?;
        let expired: i64 = tx
            .query_one(
                "SELECT count(*) FROM restore_hourly r JOIN tenants t ON t.slug = r.tenant
                 WHERE r.hour < now() - make_interval(days => coalesce(t.history_days, 400))",
                &[],
            )
            .await?
            .get(0);
        anyhow::ensure!(expired == 0, "{expired} rows are older than the history limit; raise the firewall's history days first");
        let restored = tx
            .execute(
                "INSERT INTO hourly_activity (tenant_id, hour, dimension, key, events, allowed, blocked, bytes_up, bytes_down, minutes)
                 SELECT t.id, r.hour, r.dimension, r.key, r.events, r.allowed, r.blocked, r.bytes_up, r.bytes_down, r.minutes
                 FROM restore_hourly r JOIN tenants t ON t.slug = r.tenant
                 ON CONFLICT DO NOTHING",
                &[],
            )
            .await?;
        tx.commit().await?;
        Ok(restored)
    }

    pub async fn drop_old_device_activity(&self) -> Result<u64> {
        let client = self.pool.get().await?;
        let deleted = client
            .execute(
                "DELETE FROM device_activity
                 WHERE bucket < date_trunc('minute', now()) - interval '10 minutes'",
                &[],
            )
            .await?;
        Ok(deleted)
    }

    // Report schedule CRUD
    pub async fn create_report_schedule(
        &self,
        schedule: &ReportSchedule,
    ) -> Result<ReportSchedule> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "INSERT INTO report_schedules (tenant_id, name, description, cron_schedule, format, recipients, filters, report_type, report_subtype, enabled)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
                 RETURNING id, tenant_id, name, description, cron_schedule, format, recipients, filters, report_type, report_subtype, enabled, last_run, next_run, created_at, updated_at",
                &[
                    &schedule.tenant_id,
                    &schedule.name,
                    &schedule.description,
                    &schedule.cron_schedule,
                    &schedule.format,
                    &schedule.recipients,
                    &schedule.filters,
                    &schedule.report_type,
                    &schedule.report_subtype,
                    &schedule.enabled,
                ],
            )
            .await?;
        Ok(ReportSchedule::from(&row))
    }

    pub async fn list_report_schedules(&self, tenant_id: Uuid) -> Result<Vec<ReportSchedule>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, tenant_id, name, description, cron_schedule, format, recipients, filters, report_type, report_subtype, enabled, last_run, next_run, created_at, updated_at
                 FROM report_schedules WHERE tenant_id = $1 ORDER BY created_at DESC",
                &[&tenant_id],
            )
            .await?;
        Ok(rows.iter().map(ReportSchedule::from).collect())
    }

    pub async fn update_report_schedule(
        &self,
        id: Uuid,
        schedule: &ReportSchedule,
    ) -> Result<Option<ReportSchedule>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "UPDATE report_schedules
                 SET name = $2, description = $3, cron_schedule = $4, format = $5, recipients = $6, filters = $7, report_type = $8, report_subtype = $9, enabled = $10, updated_at = now()
                 WHERE id = $1
                 RETURNING id, tenant_id, name, description, cron_schedule, format, recipients, filters, report_type, report_subtype, enabled, last_run, next_run, created_at, updated_at",
                &[
                    &id,
                    &schedule.name,
                    &schedule.description,
                    &schedule.cron_schedule,
                    &schedule.format,
                    &schedule.recipients,
                    &schedule.filters,
                    &schedule.report_type,
                    &schedule.report_subtype,
                    &schedule.enabled,
                ],
            )
            .await?;
        Ok(row.map(|row| ReportSchedule::from(&row)))
    }

    pub async fn delete_report_schedule(&self, id: Uuid) -> Result<bool> {
        let client = self.pool.get().await?;
        let deleted = client
            .execute("DELETE FROM report_schedules WHERE id = $1", &[&id])
            .await?;
        Ok(deleted > 0)
    }

    pub async fn get_due_report_schedules(
        &self,
        now: chrono::DateTime<Utc>,
    ) -> Result<Vec<ReportSchedule>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, tenant_id, name, description, cron_schedule, format, recipients, filters, report_type, report_subtype, enabled, last_run, next_run, created_at, updated_at
                 FROM report_schedules
                 WHERE report_type = 'scheduled' AND enabled AND (next_run IS NULL OR next_run <= $1)",
                &[&now],
            )
            .await?;
        Ok(rows.iter().map(ReportSchedule::from).collect())
    }

    pub async fn update_report_schedule_run(
        &self,
        id: Uuid,
        last_run: chrono::DateTime<Utc>,
        next_run: chrono::DateTime<Utc>,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE report_schedules SET last_run = $2, next_run = $3, updated_at = now() WHERE id = $1",
                &[&id, &last_run, &next_run],
            )
            .await?;
        Ok(())
    }

    // Report result CRUD
    pub async fn create_report_result(&self, result: &ReportResult) -> Result<ReportResult> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "INSERT INTO report_results (schedule_id, status, file_path, row_count, error_message)
                 VALUES ($1, $2, $3, $4, $5)
                 RETURNING id, schedule_id, status, file_path, row_count, error_message, generated_at, sent_at",
                &[
                    &result.schedule_id,
                    &result.status,
                    &result.file_path,
                    &result.row_count,
                    &result.error_message,
                ],
            )
            .await?;
        Ok(ReportResult::from(&row))
    }

    pub async fn list_report_results(&self, schedule_id: Uuid) -> Result<Vec<ReportResult>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, schedule_id, status, file_path, row_count, error_message, generated_at, sent_at
                 FROM report_results WHERE schedule_id = $1 ORDER BY generated_at DESC",
                &[&schedule_id],
            )
            .await?;
        Ok(rows.iter().map(ReportResult::from).collect())
    }

    pub async fn get_report_schedule(&self, id: Uuid) -> Result<Option<ReportSchedule>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id, tenant_id, name, description, cron_schedule, format, recipients, filters,
                        report_type, report_subtype, enabled, last_run, next_run, created_at, updated_at
                 FROM report_schedules WHERE id = $1",
                &[&id],
            )
            .await?;
        Ok(row.map(|row| ReportSchedule::from(&row)))
    }

    pub async fn get_report_result(&self, id: Uuid) -> Result<Option<ReportResult>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id, schedule_id, status, file_path, row_count, error_message, generated_at, sent_at
                 FROM report_results WHERE id = $1",
                &[&id],
            )
            .await?;
        Ok(row.map(|row| ReportResult::from(&row)))
    }

    pub async fn mark_report_result_sent(&self, id: Uuid) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE report_results SET status = 'sent', sent_at = now() WHERE id = $1",
                &[&id],
            )
            .await?;
        Ok(())
    }

    // Report template CRUD
    pub async fn list_report_templates(&self, tenant_id: Uuid) -> Result<Vec<ReportTemplate>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, tenant_id, name, description, category, default_filters, created_at
                 FROM report_templates WHERE tenant_id = $1 ORDER BY category, name",
                &[&tenant_id],
            )
            .await?;
        Ok(rows.iter().map(ReportTemplate::from).collect())
    }

    pub async fn create_report_template(
        &self,
        template: &ReportTemplate,
    ) -> Result<ReportTemplate> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "INSERT INTO report_templates (tenant_id, name, description, category, default_filters)
                 VALUES ($1, $2, $3, $4, $5)
                 RETURNING id, tenant_id, name, description, category, default_filters, created_at",
                &[
                    &template.tenant_id,
                    &template.name,
                    &template.description,
                    &template.category,
                    &template.default_filters,
                ],
            )
            .await?;
        Ok(ReportTemplate::from(&row))
    }

    pub async fn delete_report_template(&self, id: Uuid) -> Result<bool> {
        let client = self.pool.get().await?;
        let deleted = client
            .execute("DELETE FROM report_templates WHERE id = $1", &[&id])
            .await?;
        Ok(deleted > 0)
    }

    // Alert rule CRUD
    pub async fn create_alert_rule(&self, rule: &AlertRule) -> Result<AlertRule> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "INSERT INTO alert_rules (tenant_id, name, description, condition_type, threshold, severity, cooldown_minutes, enabled, webhook_url)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                 RETURNING id, tenant_id, name, description, condition_type, threshold, severity, cooldown_minutes, enabled, webhook_url, last_triggered, created_at, updated_at",
                &[
                    &rule.tenant_id,
                    &rule.name,
                    &rule.description,
                    &rule.condition_type,
                    &rule.threshold,
                    &rule.severity,
                    &rule.cooldown_minutes,
                    &rule.enabled,
                    &rule.webhook_url,
                ],
            )
            .await?;
        Ok(AlertRule::from(&row))
    }

    pub async fn list_alert_rules(&self, tenant_id: Uuid) -> Result<Vec<AlertRule>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, tenant_id, name, description, condition_type, threshold, severity, cooldown_minutes, enabled, webhook_url, last_triggered, created_at, updated_at
                 FROM alert_rules WHERE tenant_id = $1 ORDER BY created_at DESC",
                &[&tenant_id],
            )
            .await?;
        Ok(rows.iter().map(AlertRule::from).collect())
    }

    pub async fn update_alert_rule(&self, id: Uuid, rule: &AlertRule) -> Result<Option<AlertRule>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "UPDATE alert_rules
                 SET name = $2, description = $3, condition_type = $4, threshold = $5, severity = $6, cooldown_minutes = $7, enabled = $8, webhook_url = $9, updated_at = now()
                 WHERE id = $1
                 RETURNING id, tenant_id, name, description, condition_type, threshold, severity, cooldown_minutes, enabled, webhook_url, last_triggered, created_at, updated_at",
                &[
                    &id,
                    &rule.name,
                    &rule.description,
                    &rule.condition_type,
                    &rule.threshold,
                    &rule.severity,
                    &rule.cooldown_minutes,
                    &rule.enabled,
                    &rule.webhook_url,
                ],
            )
            .await?;
        Ok(row.map(|row| AlertRule::from(&row)))
    }

    pub async fn delete_alert_rule(&self, id: Uuid) -> Result<bool> {
        let client = self.pool.get().await?;
        let deleted = client
            .execute("DELETE FROM alert_rules WHERE id = $1", &[&id])
            .await?;
        Ok(deleted > 0)
    }

    pub async fn get_alert_rule(&self, id: Uuid) -> Result<Option<AlertRule>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id, tenant_id, name, description, condition_type, threshold, severity, cooldown_minutes, enabled, webhook_url, last_triggered, created_at, updated_at
                 FROM alert_rules WHERE id = $1",
                &[&id],
            )
            .await?;
        Ok(row.as_ref().map(AlertRule::from))
    }

    pub async fn get_enabled_alert_rules(&self, tenant_id: Uuid) -> Result<Vec<AlertRule>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, tenant_id, name, description, condition_type, threshold, severity, cooldown_minutes, enabled, webhook_url, last_triggered, created_at, updated_at
                 FROM alert_rules WHERE tenant_id = $1 AND enabled",
                &[&tenant_id],
            )
            .await?;
        Ok(rows.iter().map(AlertRule::from).collect())
    }

    pub async fn update_alert_rule_last_triggered(
        &self,
        id: Uuid,
        triggered_at: chrono::DateTime<Utc>,
    ) -> Result<()> {
        let client = self.pool.get().await?;
        client
            .execute(
                "UPDATE alert_rules SET last_triggered = $2, updated_at = now() WHERE id = $1",
                &[&id, &triggered_at],
            )
            .await?;
        Ok(())
    }

    // Alert instance CRUD
    pub async fn create_alert_instance(&self, instance: &AlertInstance) -> Result<AlertInstance> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "INSERT INTO alert_instances (rule_id, tenant_id, message, severity)
                 VALUES ($1, $2, $3, $4)
                 RETURNING id, rule_id, tenant_id, message, severity, triggered_at, acknowledged, acknowledged_at, acknowledged_by",
                &[
                    &instance.rule_id,
                    &instance.tenant_id,
                    &instance.message,
                    &instance.severity,
                ],
            )
            .await?;
        Ok(AlertInstance::from(&row))
    }

    pub async fn list_alert_instances(
        &self,
        tenant_id: Uuid,
        acknowledged: Option<bool>,
    ) -> Result<Vec<AlertInstance>> {
        let client = self.pool.get().await?;
        let rows = match acknowledged {
            Some(ack) => client
                .query(
                    "SELECT id, rule_id, tenant_id, message, severity, triggered_at, acknowledged, acknowledged_at, acknowledged_by
                     FROM alert_instances WHERE tenant_id = $1 AND acknowledged = $2 ORDER BY triggered_at DESC",
                    &[&tenant_id, &ack],
                )
                .await?,
            None => client
                .query(
                    "SELECT id, rule_id, tenant_id, message, severity, triggered_at, acknowledged, acknowledged_at, acknowledged_by
                     FROM alert_instances WHERE tenant_id = $1 ORDER BY triggered_at DESC",
                    &[&tenant_id],
                )
                .await?,
        };
        Ok(rows.iter().map(AlertInstance::from).collect())
    }

    pub async fn get_alert_instance(&self, id: Uuid) -> Result<Option<AlertInstance>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT id, rule_id, tenant_id, message, severity, triggered_at, acknowledged, acknowledged_at, acknowledged_by
                 FROM alert_instances WHERE id = $1",
                &[&id],
            )
            .await?;
        Ok(row.as_ref().map(AlertInstance::from))
    }

    pub async fn acknowledge_alert_instance(
        &self,
        id: Uuid,
        acknowledged_by: &str,
    ) -> Result<bool> {
        let client = self.pool.get().await?;
        let updated = client
            .execute(
                "UPDATE alert_instances SET acknowledged = true, acknowledged_at = now(), acknowledged_by = $2 WHERE id = $1 AND NOT acknowledged",
                &[&id, &acknowledged_by],
            )
            .await?;
        Ok(updated > 0)
    }

    pub async fn last_event_at(&self, tenant_id: Uuid) -> Result<Option<DateTime<Utc>>> {
        let client = self.pool.get().await?;
        let row = client
            .query_opt(
                "SELECT max(ts) FROM events WHERE tenant_id = $1
                 AND ts > now() - interval '7 days'",
                &[&tenant_id],
            )
            .await?;
        Ok(row.and_then(|r| r.get::<_, Option<DateTime<Utc>>>(0)))
    }

    pub async fn ping(&self) -> Result<()> {
        let client = self.pool.get().await?;
        client.simple_query("SELECT 1").await?;
        Ok(())
    }
}

fn hourly_partition_start(name: &str) -> Option<DateTime<Utc>> {
    let suffix = name.strip_prefix("events_")?;
    if suffix.len() != 10 || !suffix.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let date = NaiveDate::parse_from_str(&suffix[..8], "%Y%m%d").ok()?;
    let hour = suffix[8..].parse::<u32>().ok()?;
    date.and_hms_opt(hour, 0, 0).map(|start| start.and_utc())
}

fn connection_config(database_url: &str, password: Option<&str>) -> Result<tokio_postgres::Config> {
    let mut config: tokio_postgres::Config =
        database_url.parse().context("invalid DATABASE_URL")?;
    if let Some(password) = password {
        config.password(password);
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn connection_password_override_accepts_url_reserved_characters() {
        let actual = connection_config(
            "postgres://sfos@db:5432/sfos",
            Some("contains@reserved:characters"),
        )
        .unwrap();
        let mut expected: tokio_postgres::Config = "postgres://sfos@db:5432/sfos".parse().unwrap();
        expected.password("contains@reserved:characters");
        assert_eq!(actual, expected);
    }

    #[test]
    fn parses_hourly_partition_names_into_utc_boundaries() {
        let expected = Utc.with_ymd_and_hms(2026, 10, 21, 7, 0, 0).unwrap();
        assert_eq!(hourly_partition_start("events_2026102107"), Some(expected));
        assert_eq!(hourly_partition_start("events_default"), None);
        assert_eq!(hourly_partition_start("events_20261021"), None);
    }
}

fn row_to_tenant(row: &tokio_postgres::Row) -> Tenant {
    Tenant {
        id: row.get("id"),
        slug: row.get("slug"),
        name: row.get("name"),
        is_default: row.get("is_default"),
        retention_days: row.get("retention_days"),
    }
}

impl From<&tokio_postgres::Row> for ReportSchedule {
    fn from(row: &tokio_postgres::Row) -> ReportSchedule {
        ReportSchedule {
            id: row.get("id"),
            tenant_id: row.get("tenant_id"),
            name: row.get("name"),
            description: row.get("description"),
            cron_schedule: row.get("cron_schedule"),
            format: row.get("format"),
            recipients: row.get("recipients"),
            filters: row.get("filters"),
            report_type: row.get("report_type"),
            report_subtype: row.get("report_subtype"),
            enabled: row.get("enabled"),
            last_run: row.get("last_run"),
            next_run: row.get("next_run"),
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
        }
    }
}

impl From<&tokio_postgres::Row> for ReportResult {
    fn from(row: &tokio_postgres::Row) -> ReportResult {
        ReportResult {
            id: row.get("id"),
            schedule_id: row.get("schedule_id"),
            status: row.get("status"),
            file_path: row.get("file_path"),
            row_count: row.get("row_count"),
            error_message: row.get("error_message"),
            generated_at: row.get("generated_at"),
            sent_at: row.get("sent_at"),
        }
    }
}

impl From<&tokio_postgres::Row> for ReportTemplate {
    fn from(row: &tokio_postgres::Row) -> ReportTemplate {
        ReportTemplate {
            id: row.get("id"),
            tenant_id: row.get("tenant_id"),
            name: row.get("name"),
            description: row.get("description"),
            category: row.get("category"),
            default_filters: row.get("default_filters"),
            created_at: row.get("created_at"),
        }
    }
}

impl From<&tokio_postgres::Row> for AlertRule {
    fn from(row: &tokio_postgres::Row) -> AlertRule {
        AlertRule {
            id: row.get("id"),
            tenant_id: row.get("tenant_id"),
            name: row.get("name"),
            description: row.get("description"),
            condition_type: row.get("condition_type"),
            threshold: row.get("threshold"),
            severity: row.get("severity"),
            cooldown_minutes: row.get("cooldown_minutes"),
            enabled: row.get("enabled"),
            webhook_url: row.get("webhook_url"),
            last_triggered: row.get("last_triggered"),
            created_at: row.get("created_at"),
            updated_at: row.get("updated_at"),
        }
    }
}

impl From<&tokio_postgres::Row> for AlertInstance {
    fn from(row: &tokio_postgres::Row) -> AlertInstance {
        AlertInstance {
            id: row.get("id"),
            rule_id: row.get("rule_id"),
            tenant_id: row.get("tenant_id"),
            message: row.get("message"),
            severity: row.get("severity"),
            triggered_at: row.get("triggered_at"),
            acknowledged: row.get("acknowledged"),
            acknowledged_at: row.get("acknowledged_at"),
            acknowledged_by: row.get("acknowledged_by"),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct WebhookDelivery {
    pub id: Uuid,
    pub alert_instance_id: Uuid,
    pub webhook_url: String,
    pub status: String,
    pub response_status_code: Option<i32>,
    pub response_body: Option<String>,
    pub error_message: Option<String>,
    pub delivered_at: chrono::DateTime<Utc>,
}

impl From<&tokio_postgres::Row> for WebhookDelivery {
    fn from(row: &tokio_postgres::Row) -> WebhookDelivery {
        WebhookDelivery {
            id: row.get("id"),
            alert_instance_id: row.get("alert_instance_id"),
            webhook_url: row.get("webhook_url"),
            status: row.get("status"),
            response_status_code: row.get("response_status_code"),
            response_body: row.get("response_body"),
            error_message: row.get("error_message"),
            delivered_at: row.get("delivered_at"),
        }
    }
}

impl Store {
    pub async fn create_webhook_delivery(
        &self,
        delivery: &WebhookDelivery,
    ) -> Result<WebhookDelivery> {
        let client = self.pool.get().await?;
        let row = client
            .query_one(
                "INSERT INTO webhook_deliveries (alert_instance_id, webhook_url, status, response_status_code, response_body, error_message)
                 VALUES ($1, $2, $3, $4, $5, $6)
                 RETURNING id, alert_instance_id, webhook_url, status, response_status_code, response_body, error_message, delivered_at",
                &[
                    &delivery.alert_instance_id,
                    &delivery.webhook_url,
                    &delivery.status,
                    &delivery.response_status_code,
                    &delivery.response_body,
                    &delivery.error_message,
                ],
            )
            .await?;
        Ok(WebhookDelivery::from(&row))
    }

    pub async fn list_webhook_deliveries(
        &self,
        alert_instance_id: Uuid,
    ) -> Result<Vec<WebhookDelivery>> {
        let client = self.pool.get().await?;
        let rows = client
            .query(
                "SELECT id, alert_instance_id, webhook_url, status, response_status_code, response_body, error_message, delivered_at
                 FROM webhook_deliveries WHERE alert_instance_id = $1 ORDER BY delivered_at DESC",
                &[&alert_instance_id],
            )
            .await?;
        Ok(rows.iter().map(WebhookDelivery::from).collect())
    }
}

#[cfg(test)]
mod schedule_tests {
    use super::*;

    #[tokio::test]
    async fn due_schedules_load_with_their_subtype() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let store = Store::connect(&url, 2).expect("connect");
        store.migrate().await.expect("migrate");
        let slug = format!("due-{}", uuid::Uuid::new_v4().simple());
        let tenant = store.ensure_tenant(&slug, &slug).await.expect("tenant").id;
        let client = store.pool().get().await.expect("client");
        client
            .execute(
                "INSERT INTO report_schedules (tenant_id, name, cron_schedule, format, recipients, filters, report_type, report_subtype, enabled)
                 VALUES ($1, 'weekly', '0 0 8 * * Mon', 'pdf', '[]', '{}', 'scheduled', 'department', true)",
                &[&tenant],
            )
            .await
            .expect("insert");
        let due = store
            .get_due_report_schedules(Utc::now())
            .await
            .expect("due");
        let mine = due.iter().find(|s| s.tenant_id == tenant).expect("listed");
        assert_eq!(mine.report_subtype.as_deref(), Some("department"));
        client
            .execute("DELETE FROM tenants WHERE id = $1", &[&tenant])
            .await
            .expect("clean");
    }
}

#[cfg(test)]
mod cleanup_tests {
    use super::*;

    #[tokio::test]
    async fn only_one_collector_holds_the_maintenance_lock() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let store = Store::connect(&url, 4).expect("connect");
        let first = store.try_maintenance_lock().await.expect("lock");
        assert!(first.is_some(), "free lock is granted");
        assert!(
            store.try_maintenance_lock().await.expect("lock").is_none(),
            "second collector waits"
        );
        drop(first);
        // The server notices the closed connection a moment later.
        let mut again = None;
        for _ in 0..20 {
            again = store.try_maintenance_lock().await.expect("lock");
            if again.is_some() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(
            again.is_some(),
            "lock is free again after the holder is gone"
        );
    }

    #[tokio::test]
    async fn stray_and_old_rows_are_removed() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let store = Store::connect(&url, 4).expect("connect");
        store.migrate().await.expect("migrate");
        let slug = format!("clean-{}", uuid::Uuid::new_v4().simple());
        let tenant = store.ensure_tenant(&slug, &slug).await.expect("tenant").id;
        let client = store.pool().get().await.expect("client");
        client
            .execute(
                "INSERT INTO event_rollups (tenant_id, bucket, dimension, key)
                 VALUES ($1, now() - interval '500 days', 'overview', ''), ($1, now() - interval '40 days', 'overview', ''),
                        ($1, date_trunc('hour', now()), 'overview', '')",
                &[&tenant],
            )
            .await
            .expect("rollups");
        client
            .execute(
                "INSERT INTO events_default (tenant_id, ts, category_group)
                 VALUES ($1, now() - interval '300 days', 'web')",
                &[&tenant],
            )
            .await
            .expect("stray");
        store.drop_old_partitions(6).await.expect("partitions");
        store.drop_old_hourly().await.expect("hourly");
        store.drop_old_shares().await.expect("history");
        let row = client
            .query_one(
                "SELECT (SELECT count(*) FROM events_default WHERE tenant_id = $1),
                        (SELECT count(*) FROM event_rollups WHERE tenant_id = $1)",
                &[&tenant],
            )
            .await
            .expect("count");
        assert_eq!((row.get::<_, i64>(0), row.get::<_, i64>(1)), (0, 1));
        client
            .execute("DELETE FROM tenants WHERE id = $1", &[&tenant])
            .await
            .expect("clean");
    }
}

/// Merge archive rows of the same user and URL within the same minute (page reloads, retries): the first row is
/// kept and the bytes are added up. `ar` holds user, src_ip, domain, url, category, action.
fn dedupe_archive(at: &mut Vec<DateTime<Utc>>, ab: &mut Vec<i64>, ar: &mut [Vec<String>; 6]) {
    let mut seen: std::collections::HashMap<(String, String, i64), usize> = Default::default();
    let mut keep: Vec<usize> = Vec::with_capacity(at.len());
    for i in 0..at.len() {
        let key = (
            ar[0][i].clone(),
            ar[3][i].clone(),
            at[i].timestamp().div_euclid(60),
        );
        match seen.get(&key) {
            Some(&first) => ab[first] += ab[i],
            None => {
                seen.insert(key, i);
                keep.push(i);
            }
        }
    }
    if keep.len() == at.len() {
        return;
    }
    let pick = |v: &mut Vec<String>| *v = keep.iter().map(|&i| std::mem::take(&mut v[i])).collect();
    *at = keep.iter().map(|&i| at[i]).collect();
    *ab = keep.iter().map(|&i| ab[i]).collect();
    for col in ar.iter_mut() {
        pick(col);
    }
}

#[cfg(test)]
mod dedupe_tests {
    use super::*;

    #[test]
    fn same_user_url_minute_is_merged() {
        let t0 = DateTime::from_timestamp(1_700_000_000, 0).unwrap();
        let mut at = vec![
            t0,
            t0 + chrono::Duration::seconds(5),
            t0 + chrono::Duration::seconds(5),
            t0 + chrono::Duration::minutes(2),
        ];
        let mut ab = vec![10, 20, 30, 40];
        let row = |u: &str, url: &str| (u.to_string(), url.to_string());
        let rows = [
            row("a", "http://x/1"),
            row("a", "http://x/1"),
            row("b", "http://x/1"),
            row("a", "http://x/1"),
        ];
        let mut ar: [Vec<String>; 6] = Default::default();
        for (u, url) in rows {
            ar[0].push(u);
            ar[1].push(String::new());
            ar[2].push("x".into());
            ar[3].push(url);
            ar[4].push(String::new());
            ar[5].push("allowed".into());
        }
        dedupe_archive(&mut at, &mut ab, &mut ar);
        assert_eq!(ab, vec![30, 30, 40]);
        assert_eq!(ar[0], vec!["a", "b", "a"]);
        assert_eq!(at.len(), 3);
    }
}

#[cfg(test)]
mod daily_tests {
    use super::*;

    #[tokio::test]
    async fn daily_rollup_matches_hourly_for_any_range() {
        let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
            return;
        };
        let store = Store::connect(&url, 2).expect("connect");
        store.migrate().await.expect("migrate");
        let slug = format!("daily-{}", uuid::Uuid::new_v4().simple());
        let tenant = store.ensure_tenant(&slug, &slug).await.expect("tenant").id;
        let client = store.pool().get().await.expect("client");
        // 6 finished UTC days of hourly data for one key.
        client
            .execute(
                "INSERT INTO hourly_activity (tenant_id, hour, dimension, key, events, allowed, blocked, bytes_up, bytes_down, minutes)
                 SELECT $1, h, 'sites', 'a.com', 1 + extract(hour FROM h)::bigint, 1, 0, 10, 20, 30
                 FROM generate_series(date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '6 days',
                                      date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '1 hour',
                                      interval '1 hour') h",
                &[&tenant],
            )
            .await
            .expect("insert hourly");
        client
            .query_one(
                "SELECT sfos_roll_days(date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' - interval '6 days', now())",
                &[],
            )
            .await
            .expect("roll");
        let q = "SELECT COALESCE(sum(events),0)::bigint, COALESCE(sum(minutes),0)::bigint, COALESCE(sum(bytes_down),0)::bigint";
        // Ranges with partial first/last days, whole days, and one inside a single day.
        for (from, to) in [
            ("6 days 5 hours", "1 day 7 hours"),
            ("6 days", "1 day"),
            ("5 days 23 hours", "2 days 1 hour"),
            ("3 days 3 hours", "2 days 22 hours"),
        ] {
            let range = format!("now() - interval '{from}', now() - interval '{to}'");
            let hourly = client
                .query_one(
                    &format!("{q} FROM hourly_activity WHERE tenant_id = $1 AND hour >= date_trunc('hour', now() - interval '{from}') AND hour < now() - interval '{to}'"),
                    &[&tenant],
                )
                .await
                .expect("hourly");
            let mixed = client
                .query_one(
                    &format!("{q} FROM sfos_activity($1, {range}, 'sites')"),
                    &[&tenant],
                )
                .await
                .expect("mixed");
            for i in 0..3 {
                assert_eq!(
                    hourly.get::<_, i64>(i),
                    mixed.get::<_, i64>(i),
                    "range {from} .. {to}, column {i}"
                );
            }
        }
        client
            .execute("DELETE FROM tenants WHERE id = $1", &[&tenant])
            .await
            .expect("clean");
    }
}
