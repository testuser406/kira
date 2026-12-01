//! Optional built-in HTTPS. `TLS_ADDR` (for example `0.0.0.0:8443`) starts a second listener
//! next to the plain HTTP one. `TLS_CERT` / `TLS_KEY` point at PEM files; without them a
//! self-signed certificate is created once in `TLS_DIR` (default `tls`) and reused.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use axum::Router;
use axum_server::tls_rustls::RustlsConfig;

pub struct TlsConfig {
    pub addr: SocketAddr,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    pub dir: PathBuf,
    pub extra_names: Vec<String>,
}

impl TlsConfig {
    pub fn from_env() -> Result<Option<Self>> {
        let Some(addr) = std::env::var("TLS_ADDR")
            .ok()
            .filter(|v| !v.trim().is_empty())
        else {
            return Ok(None);
        };
        let path = |k: &str| {
            std::env::var(k)
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(PathBuf::from)
        };
        Ok(Some(Self {
            addr: addr
                .trim()
                .parse()
                .with_context(|| format!("TLS_ADDR is not a socket address: {addr}"))?,
            cert: path("TLS_CERT"),
            key: path("TLS_KEY"),
            dir: path("TLS_DIR").unwrap_or_else(|| PathBuf::from("tls")),
            extra_names: std::env::var("TLS_NAMES")
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect(),
        }))
    }
}

/// Names the self-signed certificate is valid for: this machine plus anything in `TLS_NAMES`.
pub fn certificate_names(extra: &[String]) -> Vec<String> {
    let mut names = vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
        "::1".to_string(),
    ];
    for var in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(host) = std::env::var(var) {
            let host = host.trim().to_string();
            if !host.is_empty() {
                names.push(host);
            }
        }
    }
    names.extend(extra.iter().cloned());
    names.sort();
    names.dedup();
    names
}

/// Create (once) or reuse the self-signed certificate; returns `(cert, key)` paths.
pub fn ensure_self_signed(dir: &Path, extra: &[String]) -> Result<(PathBuf, PathBuf)> {
    let (cert, key) = (
        dir.join("kira-selfsigned.crt"),
        dir.join("kira-selfsigned.key"),
    );
    if cert.exists() && key.exists() {
        return Ok((cert, key));
    }
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let mut params = rcgen::CertificateParams::new(certificate_names(extra))
        .context("invalid certificate names (check TLS_NAMES)")?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Kira");
    params.not_after = rcgen::date_time_ymd(2046, 1, 1);
    let pair = rcgen::KeyPair::generate().context("cannot generate a key")?;
    let certificate = params
        .self_signed(&pair)
        .context("cannot sign the certificate")?;
    std::fs::write(&cert, certificate.pem())?;
    std::fs::write(&key, pair.serialize_pem())?;
    Ok((cert, key))
}

/// Start the HTTPS listener on its own task; returns once the certificate is loaded.
pub async fn serve(cfg: TlsConfig, app: Router) -> Result<()> {
    // axum-server is built without a bundled crypto provider; use ring (also what reqwest uses).
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (cert, key) = match (&cfg.cert, &cfg.key) {
        (Some(c), Some(k)) => (c.clone(), k.clone()),
        (None, None) => ensure_self_signed(&cfg.dir, &cfg.extra_names)?,
        _ => {
            anyhow::bail!("set both TLS_CERT and TLS_KEY, or neither for a self-signed certificate")
        }
    };
    let rustls = RustlsConfig::from_pem_file(&cert, &key)
        .await
        .with_context(|| {
            format!(
                "cannot load TLS certificate {} / key {}",
                cert.display(),
                key.display()
            )
        })?;
    tracing::info!(addr = %cfg.addr, cert = %cert.display(), "HTTPS listening");
    let addr = cfg.addr;
    tokio::spawn(async move {
        if let Err(err) = axum_server::bind_rustls(addr, rustls)
            .serve(app.into_make_service_with_connect_info::<SocketAddr>())
            .await
        {
            tracing::error!(%err, "HTTPS server stopped");
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn self_signed_certificate_is_created_once_and_loads() {
        let dir = std::env::temp_dir().join(format!("kira-tls-{}", uuid::Uuid::new_v4()));
        let (cert, key) = ensure_self_signed(&dir, &["kira.lan".into()]).expect("create");
        let first = std::fs::read(&cert).unwrap();
        assert!(String::from_utf8_lossy(&first).contains("BEGIN CERTIFICATE"));
        assert!(String::from_utf8_lossy(&std::fs::read(&key).unwrap()).contains("PRIVATE KEY"));
        let (cert2, _) = ensure_self_signed(&dir, &[]).expect("reuse");
        assert_eq!(
            std::fs::read(cert2).unwrap(),
            first,
            "an existing certificate is kept"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn names_include_localhost_and_extras() {
        let n = certificate_names(&["kira.lan".into(), "localhost".into()]);
        assert!(n.contains(&"localhost".to_string()) && n.contains(&"kira.lan".to_string()));
        assert_eq!(n.iter().filter(|x| *x == "localhost").count(), 1);
    }
}
