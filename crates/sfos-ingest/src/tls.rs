//! TLS syslog (RFC 5425 style, newline framed): `SYSLOG_TLS_ADDR=0.0.0.0:6514`.
//! `SYSLOG_TLS_CERT` / `SYSLOG_TLS_KEY` are PEM files; without them a self-signed certificate is created once in
//! `TLS_DIR` (default `tls`) as `syslog-selfsigned.crt/.key`. Copy the `.crt` to the firewall as the trusted CA.
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use tokio_rustls::TlsAcceptor;

fn env_path(key: &str) -> Option<PathBuf> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

pub fn from_env() -> Result<Option<(SocketAddr, TlsAcceptor)>> {
    let Some(addr) = std::env::var("SYSLOG_TLS_ADDR")
        .ok()
        .filter(|v| !v.trim().is_empty())
    else {
        return Ok(None);
    };
    let addr: SocketAddr = addr
        .trim()
        .parse()
        .with_context(|| format!("SYSLOG_TLS_ADDR is not a socket address: {addr}"))?;
    let (cert, key) = match (env_path("SYSLOG_TLS_CERT"), env_path("SYSLOG_TLS_KEY")) {
        (Some(c), Some(k)) => (c, k),
        (None, None) => {
            let names: Vec<String> = std::env::var("TLS_NAMES")
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            ensure_self_signed(
                &env_path("TLS_DIR").unwrap_or_else(|| PathBuf::from("tls")),
                &names,
            )?
        }
        _ => anyhow::bail!(
            "set both SYSLOG_TLS_CERT and SYSLOG_TLS_KEY, or neither for a self-signed certificate"
        ),
    };
    Ok(Some((addr, acceptor(&cert, &key)?)))
}

pub fn ensure_self_signed(dir: &Path, extra: &[String]) -> Result<(PathBuf, PathBuf)> {
    let (cert, key) = (
        dir.join("syslog-selfsigned.crt"),
        dir.join("syslog-selfsigned.key"),
    );
    if cert.exists() && key.exists() {
        return Ok((cert, key));
    }
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let mut names = vec!["localhost".to_string(), "127.0.0.1".to_string()];
    for var in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(h) = std::env::var(var) {
            if !h.trim().is_empty() {
                names.push(h.trim().to_string());
            }
        }
    }
    names.extend(extra.iter().cloned());
    names.sort();
    names.dedup();
    let mut params = rcgen::CertificateParams::new(names)
        .context("invalid certificate names (check TLS_NAMES)")?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Kira syslog");
    params.not_after = rcgen::date_time_ymd(2046, 1, 1);
    let pair = rcgen::KeyPair::generate().context("cannot generate a key")?;
    let certificate = params
        .self_signed(&pair)
        .context("cannot sign the certificate")?;
    std::fs::write(&cert, certificate.pem())?;
    std::fs::write(&key, pair.serialize_pem())?;
    Ok((cert, key))
}

pub fn acceptor(cert: &Path, key: &Path) -> Result<TlsAcceptor> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let certs = rustls_pemfile::certs(&mut std::io::BufReader::new(
        std::fs::File::open(cert).with_context(|| format!("cannot open {}", cert.display()))?,
    ))
    .collect::<Result<Vec<_>, _>>()
    .context("certificate file is not valid PEM")?;
    let key = rustls_pemfile::private_key(&mut std::io::BufReader::new(
        std::fs::File::open(key).with_context(|| format!("cannot open {}", key.display()))?,
    ))
    .context("key file is not valid PEM")?
    .context("no private key found in the key file")?;
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("certificate and key do not match")?;
    Ok(TlsAcceptor::from(Arc::new(config)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn lines_sent_over_tls_reach_the_pipeline() {
        let dir = std::env::temp_dir().join(format!("kira-syslog-tls-{}", uuid::Uuid::new_v4()));
        let (cert, key) = ensure_self_signed(&dir, &[]).unwrap();
        let acceptor = acceptor(&cert, &key).unwrap();
        // Same certificate is reused, not regenerated.
        assert_eq!(ensure_self_signed(&dir, &[]).unwrap().0, cert);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sources = Arc::new(crate::sources::SourceMap::new(
            uuid::Uuid::new_v4(),
            vec![],
            vec![],
        ));
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let metrics: crate::metrics::SharedMetrics = Arc::new(crate::metrics::Metrics::default());
        tokio::spawn(crate::listener::run_tcp(
            listener,
            sources,
            tx,
            metrics,
            0,
            false,
            65_536,
            Some(acceptor),
        ));

        let mut roots = rustls::RootCertStore::empty();
        for c in rustls_pemfile::certs(&mut std::io::BufReader::new(
            std::fs::File::open(&cert).unwrap(),
        )) {
            roots.add(c.unwrap()).unwrap();
        }
        let client = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut tls = connector
            .connect("localhost".try_into().unwrap(), tcp)
            .await
            .expect("handshake with the generated certificate");
        let line = include_str!("../../../fw1_samples.log")
            .lines()
            .find(|l| l.starts_with("<"))
            .unwrap();
        tls.write_all(format!("{line}\n").as_bytes()).await.unwrap();
        tls.flush().await.unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .expect("event arrives")
            .unwrap();
        assert!(!got.event.log_type.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }
}
