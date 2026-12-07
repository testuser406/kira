//! Forward alerts and audit-log entries to a SIEM as CEF over syslog.
//! `SIEM_SYSLOG_TARGET=host:port` turns it on; `SIEM_SYSLOG_PROTO=udp|tcp` (default udp). CEF is understood by
//! Splunk, QRadar, ArcSight, Sentinel, Graylog and Wazuh.
use chrono::{DateTime, Utc};

#[derive(Clone, Debug)]
pub struct Siem {
    pub target: String,
    pub tcp: bool,
    pub host: String,
}

impl Siem {
    pub fn from_env() -> Option<Self> {
        let target = std::env::var("SIEM_SYSLOG_TARGET").ok()?.trim().to_string();
        if target.is_empty() {
            return None;
        }
        let tcp =
            std::env::var("SIEM_SYSLOG_PROTO").is_ok_and(|p| p.trim().eq_ignore_ascii_case("tcp"));
        let host = ["COMPUTERNAME", "HOSTNAME"]
            .iter()
            .find_map(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()))
            .unwrap_or_else(|| "kira".into());
        Some(Self { target, tcp, host })
    }
}

fn header(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace(['\r', '\n'], " ")
}

fn ext(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('=', "\\=")
        .replace('\r', "\\n")
        .replace('\n', "\\n")
}

/// One syslog line carrying a CEF event.
pub fn cef_line(
    host: &str,
    at: DateTime<Utc>,
    id: &str,
    name: &str,
    severity: u8,
    fields: &[(&str, &str)],
) -> String {
    let extension = fields
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| format!("{k}={}", ext(v)))
        .collect::<Vec<_>>()
        .join(" ");
    // <PRI> 14 = user.info; RFC 3164 timestamp; the tag is "kira".
    format!(
        "<14>{} {} kira: CEF:0|Kira|Kira|{}|{}|{}|{}|{}",
        at.format("%b %e %H:%M:%S"),
        host,
        env!("CARGO_PKG_VERSION"),
        header(id),
        header(name),
        severity.min(10),
        extension
    )
}

pub fn severity_number(s: &str) -> u8 {
    match s.to_ascii_lowercase().as_str() {
        "info" | "low" => 3,
        "warning" | "medium" => 5,
        "high" => 7,
        "critical" => 9,
        _ => 5,
    }
}

async fn send(siem: &Siem, line: &str) -> std::io::Result<()> {
    let addr = tokio::net::lookup_host(siem.target.as_str())
        .await?
        .next()
        .ok_or_else(|| std::io::Error::other("SIEM_SYSLOG_TARGET does not resolve"))?;
    if siem.tcp {
        use tokio::io::AsyncWriteExt;
        let mut s = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::net::TcpStream::connect(addr),
        )
        .await??;
        s.write_all(format!("{line}\n").as_bytes()).await?;
        s.shutdown().await
    } else {
        let socket = tokio::net::UdpSocket::bind(if addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        })
        .await?;
        socket.send_to(line.as_bytes(), addr).await.map(|_| ())
    }
}

/// Fire and forget: a SIEM that is down must never slow down or fail an alert or a login.
pub fn forward(id: &'static str, name: String, severity: u8, fields: Vec<(&'static str, String)>) {
    let Some(siem) = Siem::from_env() else {
        return;
    };
    tokio::spawn(async move {
        let refs: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
        let line = cef_line(&siem.host, Utc::now(), id, &name, severity, &refs);
        if let Err(err) = send(&siem, &line).await {
            tracing::warn!(%err, target = %siem.target, "SIEM forward failed");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cef_escapes_header_pipes_and_extension_equals() {
        let at = DateTime::parse_from_rfc3339("2026-12-07T09:05:03Z")
            .unwrap()
            .with_timezone(&Utc);
        let line = cef_line(
            "fw|host",
            at,
            "alert",
            "Too|many\\logins",
            11,
            &[("msg", "a=b\nc"), ("suser", "amy"), ("empty", "")],
        );
        assert!(
            line.starts_with("<14>Dec  7 09:05:03 fw|host kira: CEF:0|Kira|Kira|"),
            "{line}"
        );
        assert!(
            line.contains("|alert|Too\\|many\\\\logins|10|msg=a\\=b\\nc suser=amy"),
            "{line}"
        );
        assert!(!line.contains("empty="));
        assert_eq!(
            (severity_number("critical"), severity_number("???")),
            (9, 5)
        );
    }

    #[tokio::test]
    async fn sends_one_udp_datagram_and_one_tcp_line() {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let siem = Siem {
            target: udp.local_addr().unwrap().to_string(),
            tcp: false,
            host: "h".into(),
        };
        send(&siem, "hello udp").await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(std::time::Duration::from_secs(2), udp.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"hello udp");

        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let siem = Siem {
            target: tcp.local_addr().unwrap().to_string(),
            tcp: true,
            host: "h".into(),
        };
        let reader = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let (mut s, _) = tcp.accept().await.unwrap();
            let mut text = String::new();
            s.read_to_string(&mut text).await.unwrap();
            text
        });
        send(&siem, "hello tcp").await.unwrap();
        assert_eq!(reader.await.unwrap(), "hello tcp\n");
    }
}
