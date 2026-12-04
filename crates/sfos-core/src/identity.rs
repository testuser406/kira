//! Identity events that tie an IP address to a user: Windows logons (4624/4768 as NXLog JSON), DHCP leases
//! (ISC dhcpd / dnsmasq DHCPACK) and RADIUS accounting (`key=value` or `Key = "value"`).

use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identity {
    /// A user was seen on an address (Windows logon, RADIUS start/interim).
    Seen {
        ip: String,
        user: String,
        mac: Option<String>,
        source: &'static str,
    },
    /// The session on this address ended (RADIUS stop).
    Ended { ip: String, user: String },
    /// DHCP gave the address to a device; no user name.
    Lease { ip: String, mac: String },
}

pub fn parse_identity(line: &str) -> Option<Identity> {
    if line.contains("\"EventID\"") {
        windows(line)
    } else if line.contains("DHCPACK") {
        dhcp(line)
    } else if line.contains("Acct-Status-Type") {
        radius(line)
    } else {
        None
    }
}

fn ip(raw: &str) -> Option<String> {
    let ip: std::net::IpAddr = raw.trim().trim_start_matches("::ffff:").parse().ok()?;
    (!ip.is_loopback() && !ip.is_unspecified()).then(|| ip.to_string())
}

fn mac(raw: &str) -> Option<String> {
    let hex: String = raw.chars().filter(char::is_ascii_hexdigit).collect();
    if hex.len() != 12 {
        return None;
    }
    let h = hex.to_ascii_lowercase();
    Some(
        (0..6)
            .map(|i| &h[i * 2..i * 2 + 2])
            .collect::<Vec<_>>()
            .join(":"),
    )
}

/// Lower case without `DOMAIN\` or `@suffix`; machine and built-in accounts are ignored.
fn user(raw: &str) -> Option<String> {
    let s = raw.trim().rsplit('\\').next()?;
    let s = s.split('@').next()?.to_lowercase();
    let builtin = [
        "",
        "-",
        "anonymous logon",
        "system",
        "local service",
        "network service",
    ];
    (!s.ends_with('$')
        && !builtin.contains(&s.as_str())
        && !s.starts_with("dwm-")
        && !s.starts_with("umfd-"))
    .then_some(s)
}

fn windows(line: &str) -> Option<Identity> {
    let v: Value = serde_json::from_str(line.get(line.find('{')?..)?.trim()).ok()?;
    let text = |k: &str| match v.get(k) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    };
    match text("EventID").as_str() {
        // Interactive, network, unlock, remote desktop, cached.
        "4624" if ["2", "3", "7", "10", "11"].contains(&text("LogonType").as_str()) => {}
        // Kerberos ticket granted; failures carry a non zero status.
        "4768" if ["", "0x0"].contains(&text("Status").as_str()) => {}
        _ => return None,
    }
    Some(Identity::Seen {
        ip: ip(&text("IpAddress"))?,
        user: user(&text("TargetUserName"))?,
        mac: None,
        source: "windows",
    })
}

fn dhcp(line: &str) -> Option<Identity> {
    let words: Vec<&str> = line.split_once("DHCPACK")?.1.split_whitespace().collect();
    // dhcpd: `on IP to MAC (host) via if`; dnsmasq: `(if) IP MAC host`.
    let addr = words.iter().find_map(|w| ip(w))?;
    let hw = words
        .iter()
        .find(|w| w.matches(':').count() == 5)
        .and_then(|w| mac(w))?;
    Some(Identity::Lease { ip: addr, mac: hw })
}

fn radius(line: &str) -> Option<Identity> {
    let field = |key: &str| -> Option<&str> {
        let rest = line[line.find(key)? + key.len()..].trim_start();
        let rest = rest.strip_prefix('=')?.trim_start();
        match rest.strip_prefix('"') {
            Some(q) => q.split('"').next(),
            None => rest.split([' ', ',', '\t']).next(),
        }
    };
    let addr = ip(field("Framed-IP-Address")?)?;
    let name = user(field("User-Name")?)?;
    match field("Acct-Status-Type")? {
        "Start" | "Interim-Update" => Some(Identity::Seen {
            ip: addr,
            user: name,
            mac: field("Calling-Station-Id").and_then(mac),
            source: "radius",
        }),
        "Stop" => Some(Identity::Ended {
            ip: addr,
            user: name,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(ip: &str, user: &str, mac: Option<&str>, source: &'static str) -> Option<Identity> {
        Some(Identity::Seen {
            ip: ip.into(),
            user: user.into(),
            mac: mac.map(Into::into),
            source,
        })
    }

    #[test]
    fn windows_logons() {
        let l = r#"<14>Dec  3 10:00:00 dc1 {"EventID":4624,"LogonType":3,"TargetUserName":"Asha","IpAddress":"::ffff:10.0.0.5"}"#;
        assert_eq!(parse_identity(l), seen("10.0.0.5", "asha", None, "windows"));
        let k = r#"{"EventID":4768,"Status":"0x0","TargetUserName":"bob","IpAddress":"10.0.0.6"}"#;
        assert_eq!(parse_identity(k), seen("10.0.0.6", "bob", None, "windows"));
        assert_eq!(parse_identity(&l.replace("Asha", "PC01$")), None);
        assert_eq!(parse_identity(&l.replace(":3,", ":5,")), None);
        assert_eq!(parse_identity(&k.replace("0x0", "0x6")), None);
    }

    #[test]
    fn dhcp_and_radius() {
        let lease = Some(Identity::Lease {
            ip: "10.0.0.7".into(),
            mac: "aa:bb:cc:00:11:22".into(),
        });
        assert_eq!(
            parse_identity("dhcpd: DHCPACK on 10.0.0.7 to AA:BB:CC:00:11:22 (pc) via eth0"),
            lease
        );
        assert_eq!(
            parse_identity("dnsmasq-dhcp[1]: DHCPACK(eth0) 10.0.0.7 aa:bb:cc:00:11:22 pc"),
            lease
        );
        let r = r#"Acct-Status-Type=Start User-Name="CORP\Ali" Framed-IP-Address=10.0.0.8 Calling-Station-Id="AA-BB-CC-00-11-33""#;
        assert_eq!(
            parse_identity(r),
            seen("10.0.0.8", "ali", Some("aa:bb:cc:00:11:33"), "radius")
        );
        assert_eq!(
            parse_identity(&r.replace("Start", "Stop")),
            Some(Identity::Ended {
                ip: "10.0.0.8".into(),
                user: "ali".into()
            })
        );
        assert_eq!(parse_identity("device=\"SFW\" log_id=1"), None);
    }
}
