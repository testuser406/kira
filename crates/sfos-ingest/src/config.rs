use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use anyhow::{Context, Result};
use ipnet::IpNet;

#[derive(Debug, Clone)]
pub struct Config {
    pub database_url: String,
    pub database_password: Option<String>,
    pub db_pool_size: usize,
    pub udp_addr: SocketAddr,
    pub tcp_addr: SocketAddr,
    pub health_addr: SocketAddr,
    pub tenant_slug: String,
    pub tenant_name: String,
    /// Optional `CIDR=slug` map routing logs from a firewall/relay to a tenant.
    pub tenant_map: Vec<(IpNet, String)>,
    /// When non-empty, only these source IPs/CIDRs may send logs.
    pub allowed_sources: Vec<IpNet>,
    pub default_tz_offset_minutes: i32,
    pub retention_hours: i64,
    /// Days of visited URLs kept for forensic drill-down (0 = off).
    pub url_archive_days: i64,
    /// Hours the per-user minute roll-up dimensions are kept (54..168, default 72).
    pub minute_heavy_hours: i64,
    pub url_strip_query: bool,
    /// Folder for gzip CSV exports of hourly data older than 400 days (unset = just delete).
    pub archive_dir: Option<String>,
    /// Passive collector: waits (without binding the syslog ports) until the active one is gone.
    pub ha_standby: bool,
    pub keep_extended_attributes: bool,
    pub batch_size: usize,
    pub batch_ms: u64,
    pub partitions_ahead_hours: i64,
    pub queue_capacity: usize,
    pub max_line: usize,
    pub maintenance_interval_secs: u64,
    pub pipeline: crate::pipeline::PipelineConfig,
    /// Reverse-DNS the busiest unlabelled destinations (sends those addresses to the DNS server).
    pub ptr_lookup: bool,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        let database_url = std::env::var("DATABASE_URL")
            .context("DATABASE_URL is required (e.g. postgres://user:pass@host/db)")?;
        let default_tz_offset_minutes = env_parse("DEFAULT_TZ_OFFSET_MINUTES", 0)?;
        anyhow::ensure!(
            (-720..=840).contains(&default_tz_offset_minutes),
            "DEFAULT_TZ_OFFSET_MINUTES must be between -720 and 840"
        );

        Ok(Self {
            database_url,
            database_password: std::env::var("DATABASE_PASSWORD").ok(),
            db_pool_size: env_parse("DB_POOL_SIZE", 8)?,
            udp_addr: env_parse("SYSLOG_UDP_ADDR", "0.0.0.0:5514".parse()?)?,
            tcp_addr: env_parse("SYSLOG_TCP_ADDR", "0.0.0.0:5514".parse()?)?,
            health_addr: env_parse("HEALTH_ADDR", "0.0.0.0:8081".parse()?)?,
            tenant_slug: std::env::var("TENANT_SLUG").unwrap_or_else(|_| "default".into()),
            tenant_name: std::env::var("TENANT_NAME").unwrap_or_else(|_| "Default site".into()),
            tenant_map: parse_tenant_map(std::env::var("TENANT_MAP").ok().as_deref())?,
            allowed_sources: parse_networks(std::env::var("ALLOWED_SOURCES").ok().as_deref())?,
            default_tz_offset_minutes,
            retention_hours: env_parse("RETENTION_HOURS", 6)?.clamp(1, 168),
            url_archive_days: env_parse("URL_ARCHIVE_DAYS", 30)?.clamp(0, 365),
            minute_heavy_hours: env_parse("MINUTE_HEAVY_HOURS", 72)?.clamp(54, 168),
            url_strip_query: matches!(
                std::env::var("URL_ARCHIVE_STRIP_QUERY")
                    .ok()
                    .as_deref()
                    .map(str::to_ascii_lowercase)
                    .as_deref(),
                Some("1" | "true" | "yes" | "on")
            ),
            ha_standby: matches!(
                std::env::var("HA_STANDBY")
                    .ok()
                    .as_deref()
                    .map(str::to_ascii_lowercase)
                    .as_deref(),
                Some("1" | "true" | "yes")
            ),
            archive_dir: std::env::var("ARCHIVE_DIR")
                .ok()
                .filter(|v| !v.trim().is_empty()),
            keep_extended_attributes: env_bool("KEEP_EXTENDED_ATTRIBUTES", false)?,
            batch_size: env_parse::<usize>("BATCH_SIZE", 5_000)?.clamp(1, 10_000),
            batch_ms: env_parse::<u64>("BATCH_MS", 2_000)?.clamp(50, 60_000),
            partitions_ahead_hours: env_parse("PARTITIONS_AHEAD_HOURS", 48)?.clamp(1, 168),
            queue_capacity: env_parse::<usize>("QUEUE_CAPACITY", 100_000)?.clamp(100, 1_000_000),
            max_line: env_parse::<usize>("MAX_LINE", 64 * 1024)?.clamp(1024, 10 * 1024 * 1024),
            maintenance_interval_secs: env_parse::<u64>("MAINTENANCE_INTERVAL_SECS", 300)?
                .clamp(60, 86400),
            pipeline: crate::pipeline::PipelineConfig {
                drop_noise: crate::pipeline::NoiseRule::parse_list(
                    &std::env::var("DROP_NOISE").unwrap_or_default(),
                )?,
                resolve_users: env_bool("RESOLVE_USERS", true)?,
                ip_user_ttl_secs: env_parse::<i64>("IP_USER_TTL_MINUTES", 240)?.clamp(1, 1440) * 60,
                classify_traffic: env_bool("CLASSIFY_TRAFFIC", true)?,
            },
            ptr_lookup: env_bool("PTR_LOOKUP", true)?,
        })
    }
}

fn env_bool(key: &str, default: bool) -> Result<bool> {
    match std::env::var(key) {
        Ok(value) if value.eq_ignore_ascii_case("true") || value == "1" => Ok(true),
        Ok(value) if value.eq_ignore_ascii_case("false") || value == "0" => Ok(false),
        Ok(value) => anyhow::bail!("invalid {key}={value:?}: expected true or false"),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(err) => Err(err).with_context(|| format!("cannot read {key}")),
    }
}

fn env_parse<T>(key: &str, default: T) -> Result<T>
where
    T: FromStr,
    T::Err: std::fmt::Display,
{
    match std::env::var(key) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<T>()
            .map_err(|e| anyhow::anyhow!("invalid {key}={raw:?}: {e}")),
        _ => Ok(default),
    }
}

fn parse_networks(raw: Option<&str>) -> Result<Vec<IpNet>> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    // Tolerate a trailing inline comment (`1.2.3.4   # firewall`) from hand-edited env files.
    let raw = raw.split('#').next().unwrap_or(raw);
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| parse_net(s).with_context(|| format!("invalid CIDR {s:?}")))
        .collect()
}

/// Accept both CIDR (`10.0.0.0/8`) and a single address (`203.0.113.5`).
fn parse_net(raw: &str) -> Result<IpNet> {
    if let Ok(net) = raw.parse::<IpNet>() {
        return Ok(net);
    }
    raw.parse::<IpAddr>()
        .map(IpNet::from)
        .map_err(|e| anyhow::anyhow!("{e}"))
}

fn parse_tenant_map(raw: Option<&str>) -> Result<Vec<(IpNet, String)>> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (cidr, slug) = entry.split_once('=').with_context(|| {
            format!("TENANT_MAP entry {entry:?} must look like 192.0.2.0/24=acme")
        })?;
        let slug = slug.trim();
        anyhow::ensure!(
            !slug.is_empty(),
            "TENANT_MAP entry {entry:?} has an empty slug"
        );
        out.push((
            parse_net(cidr.trim())
                .with_context(|| format!("invalid CIDR in TENANT_MAP entry {entry:?}"))?,
            slug.to_string(),
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn networks_ignore_inline_comments() {
        let n = super::parse_networks(Some("172.16.0.210          # only the firewall")).unwrap();
        assert_eq!(n.len(), 1);
        assert!(super::parse_networks(Some("not-an-ip")).is_err());
    }

    use super::*;

    #[test]
    fn parses_tenant_map_and_networks() {
        let map = parse_tenant_map(Some("192.0.2.0/24=acme, 198.51.100.7=beta")).unwrap();
        assert_eq!(map.len(), 2);
        assert_eq!(map[1].1, "beta");
        assert!(parse_tenant_map(Some("nope")).is_err());

        let nets = parse_networks(Some("10.0.0.0/8,203.0.113.5")).unwrap();
        assert_eq!(nets.len(), 2);
        assert!(parse_networks(Some("10.0.0.0/99")).is_err());
    }
}
