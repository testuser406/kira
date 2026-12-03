//! Positional/text firewall syslog formats (Palo Alto, pfSense, Cisco ASA/FTD) converted into the Sophos
//! `key=value` shape the parser already reads. Returns `None` for anything else, so Sophos/FortiGate lines
//! are never touched. Only the common traffic, threat/URL and deny messages are mapped.

use chrono::{Datelike, Utc};

struct Kv(String);

impl Kv {
    fn new() -> Self {
        Kv(String::from("device=\"SFW\""))
    }
    fn put(&mut self, k: &str, v: &str) {
        let v = v.trim();
        if v.is_empty() || v == "-" {
            return;
        }
        self.0.push(' ');
        self.0.push_str(k);
        self.0.push_str("=\"");
        // The parser treats `\` as an escape inside quotes, so `DOMAIN\user` must be doubled.
        self.0.push_str(&v.replace('\\', "\\\\").replace('"', "'"));
        self.0.push('"');
    }
}

pub fn to_kv(line: &str) -> Option<String> {
    let l = line.trim();
    if l.contains(",TRAFFIC,") || l.contains(",THREAT,") {
        return palo_alto(l);
    }
    if l.contains("filterlog") {
        return pfsense(l);
    }
    if l.contains("%ASA-") || l.contains("%FTD-") {
        return cisco_asa(l);
    }
    None
}

fn month(m: &str) -> Option<u32> {
    let i = [
        "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
    ]
    .iter()
    .position(|x| m.to_ascii_lowercase().starts_with(x))?;
    Some(i as u32 + 1)
}

/// RFC 5424 / ISO 8601 header time, e.g. `<134>1 2026-10-03T15:45:28+05:00 host ...`.
fn iso_time(header: &str) -> Option<&str> {
    header
        .split_whitespace()
        .take(3)
        .map(|w| w.rsplit('>').next().unwrap_or(w).trim_end_matches(':'))
        .find(|w| w.len() >= 19 && w.as_bytes()[4] == b'-' && w.as_bytes()[10] == b'T')
}

/// Adds the event time from a syslog header (ISO 8601 or BSD style).
fn put_time(kv: &mut Kv, header: &str) -> Option<()> {
    if let Some(t) = iso_time(header) {
        kv.put("timestamp", t);
    } else {
        let (date, time) = bsd_time(header)?;
        kv.put("date", &date);
        kv.put("time", &time);
    }
    Some(())
}

/// `Oct  3 15:45:28` (BSD, no year) or `Oct 03 2026 15:45:28` anywhere in the header.
fn bsd_time(text: &str) -> Option<(String, String)> {
    let text = match text
        .trim_start()
        .strip_prefix('<')
        .and_then(|t| t.split_once('>'))
    {
        Some((_, rest)) => rest,
        None => text,
    };
    let w: Vec<&str> = text.split_whitespace().collect();
    for i in 0..w.len().saturating_sub(2) {
        let Some(m) = month(w[i]) else { continue };
        if w[i].len() > 9 || w[i + 1].parse::<u32>().is_err() {
            continue;
        }
        let day: u32 = w[i + 1].parse().ok()?;
        if let Some(t) = w.get(i + 3).filter(|t| t.contains(':')) {
            if let Ok(y) = w[i + 2].parse::<i32>() {
                return Some((format!("{y}-{m:02}-{day:02}"), (*t).to_string()));
            }
        }
        if w[i + 2].contains(':') {
            let y = Utc::now().year();
            return Some((format!("{y}-{m:02}-{day:02}"), w[i + 2].to_string()));
        }
    }
    None
}

fn csv(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut q = false;
    for c in s.chars() {
        match c {
            '"' => q = !q,
            ',' if !q => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

fn proto_name(p: &str) -> String {
    match p.trim() {
        "6" => "TCP".into(),
        "17" => "UDP".into(),
        "1" => "ICMP".into(),
        o => o.to_ascii_uppercase(),
    }
}

fn blocked(a: &str) -> bool {
    let a = a.to_ascii_lowercase();
    ["deny", "drop", "block", "reset", "reject"]
        .iter()
        .any(|n| a.contains(n))
}

fn palo_alto(l: &str) -> Option<String> {
    let all = csv(l);
    let ti = all.iter().position(|p| p == "TRAFFIC" || p == "THREAT")?;
    if ti < 3 {
        return None;
    }
    let f = &all[ti - 3..];
    let g = |i: usize| f.get(i).map(|s| s.trim()).unwrap_or("");
    let (date, time) = g(6).split_once(' ')?;
    let mut kv = Kv::new();
    kv.put("device_name", "paloalto");
    kv.put("device_id", g(2));
    kv.put("date", &date.replace('/', "-"));
    kv.put("time", time);
    let sub = g(4).to_ascii_lowercase();
    let action = g(30);
    let state = if blocked(action) || sub == "drop" || sub == "deny" {
        "Denied"
    } else {
        "Allowed"
    };
    if g(3) == "TRAFFIC" {
        kv.put("log_type", "Firewall");
        kv.put("log_component", "Firewall Rule");
        kv.put("con_event", if sub == "start" { "Start" } else { "Stop" });
        kv.put("sent_bytes", g(32));
        kv.put("recv_bytes", g(33));
    } else {
        let (t, c) = match sub.as_str() {
            "url" => ("Content Filtering", "HTTP"),
            "virus" | "wildfire" | "wildfire-virus" => ("Anti-Virus", "Anti-Virus"),
            _ => ("IPS", "Intrusion Prevention"),
        };
        kv.put("log_type", t);
        kv.put("log_component", c);
        if sub == "url" {
            let url = g(31)
                .trim_start_matches("http://")
                .trim_start_matches("https://");
            kv.put("url", url);
            kv.put("domain", url.split(['/', '?']).next().unwrap_or(""));
            kv.put("category", g(33));
        } else {
            kv.put("threat_name", g(32));
            if sub == "virus" || sub == "wildfire" {
                kv.put("filename", g(31));
            }
        }
    }
    let state = if g(3) == "THREAT" && action.eq_ignore_ascii_case("alert") {
        "Allowed"
    } else {
        state
    };
    kv.put("status", state);
    kv.put("log_subtype", state);
    kv.put("src_ip", g(7));
    kv.put("dst_ip", g(8));
    kv.put("fw_rule_name", g(11));
    kv.put("user_name", g(12));
    kv.put("application", g(14));
    kv.put("srczone", g(16));
    kv.put("dstzone", g(17));
    kv.put("src_port", g(24));
    kv.put("dst_port", g(25));
    kv.put("protocol", &proto_name(g(29)));
    Some(kv.0)
}

fn pfsense(l: &str) -> Option<String> {
    let idx = l.find("filterlog")?;
    let (header, rest) = l.split_at(idx);
    let tail = &rest["filterlog".len()..];
    // BSD: `filterlog[123]: csv`. RFC 5424: `filterlog 123 - - csv` or `... - [meta ..] csv`.
    // The CSV itself has no spaces, and IPv6 addresses contain colons.
    let body = if tail.starts_with(' ') {
        tail.split_whitespace().last()?
    } else {
        tail.split_once(':')?.1.trim()
    };
    let f = csv(body);
    let g = |i: usize| f.get(i).map(|s| s.trim()).unwrap_or("");
    let mut kv = Kv::new();
    kv.put("device_name", "pfsense");
    put_time(&mut kv, header)?;
    kv.put("log_type", "Firewall");
    kv.put("log_component", "Firewall Rule");
    let state = if blocked(g(6)) { "Denied" } else { "Allowed" };
    kv.put("status", state);
    kv.put("log_subtype", state);
    kv.put("fw_rule_id", g(0));
    kv.put("srczone", g(4));
    let ipv4 = g(8) == "4";
    // IPv4: ...,15=proto name,16=length,17 src,18 dst,19 sport,20 dport ; IPv6: 12 proto name,14 length,15 src,16 dst,17 sport,18 dport
    let (pn, src, dst, base) = if ipv4 {
        (g(16), g(18), g(19), 20)
    } else if g(8) == "6" {
        (g(12), g(15), g(16), 17)
    } else {
        return None;
    };
    kv.put("protocol", &proto_name(pn));
    kv.put("src_ip", src);
    kv.put("dst_ip", dst);
    if matches!(pn.to_ascii_lowercase().as_str(), "tcp" | "udp") {
        kv.put("src_port", g(base));
        kv.put("dst_port", g(base + 1));
    }
    Some(kv.0)
}

fn cisco_asa(l: &str) -> Option<String> {
    let at = l.find("%ASA-").or_else(|| l.find("%FTD-"))?;
    let (header, rest) = l.split_at(at);
    let code = rest.split(':').next()?; // %ASA-6-302013
    let id: &str = code.rsplit('-').next()?;
    let msg = rest.split_once(": ")?.1;
    let mut kv = Kv::new();
    kv.put("device_name", "cisco-asa");
    put_time(&mut kv, header).or_else(|| put_time(&mut kv, msg))?;
    kv.put("log_id", id);
    kv.put("log_type", "Firewall");
    kv.put("log_component", "Firewall Rule");
    // `outside:1.2.3.4/443` or `inside:10.0.0.5/51234 (10.0.0.5/51234)`
    let endpoint = |s: &str| -> Option<(String, String, String)> {
        let s = s.trim().trim_end_matches([',', ')']);
        let (zone, addr) = s.split_once(':')?;
        // Identity firewall appends `(DOMAIN\user)` directly to the address.
        let addr = addr.split([' ', '(']).next()?;
        let (ip, port) = addr.rsplit_once('/')?;
        Some((zone.to_string(), ip.to_string(), port.to_string()))
    };
    let after = |m: &str, key: &str| -> Option<String> {
        let i = m.find(key)? + key.len();
        Some(m[i..].split_whitespace().next()?.to_string())
    };
    match id {
        "302013" | "302015" | "302014" | "302016" => {
            let udp = id == "302015" || id == "302016";
            let down = id == "302014" || id == "302016";
            // Built inbound TCP connection 1 for outside:1.1.1.1/80 (..) to inside:10.0.0.5/1234 (..)
            // Teardown TCP connection 1 for outside:1.1.1.1/80 to inside:10.0.0.5/1234 duration 0:00:01 bytes 123 TCP FINs
            let for_side = endpoint(&after(msg, " for ")?)?;
            let to_side = endpoint(&after(msg, " to ")?)?;
            // Inbound: the `for` side opened the connection; outbound/teardown: the `to` side did.
            let (s, d) = if msg.contains("inbound") {
                (for_side, to_side)
            } else {
                (to_side, for_side)
            };
            kv.put("src_ip", &s.1);
            kv.put("src_port", &s.2);
            kv.put("srczone", &s.0);
            kv.put("dst_ip", &d.1);
            kv.put("dst_port", &d.2);
            kv.put("dstzone", &d.0);
            kv.put("protocol", if udp { "UDP" } else { "TCP" });
            kv.put("status", "Allowed");
            kv.put("log_subtype", "Allowed");
            kv.put("con_event", if down { "Stop" } else { "Start" });
            if down {
                kv.put("sent_bytes", &after(msg, " bytes ")?);
            }
        }
        "106023" => {
            // Deny tcp src outside:1.2.3.4/5555 dst inside:10.0.0.5/80 by access-group "x"
            let proto = msg.split_whitespace().nth(1)?;
            let src = after(msg, " src ")?;
            if let Some((_, user)) = src.split_once('(') {
                kv.put("user_name", user.trim_end_matches(')'));
            }
            let s = endpoint(&src)?;
            let d = endpoint(&after(msg, " dst ")?)?;
            kv.put("src_ip", &s.1);
            kv.put("src_port", &s.2);
            kv.put("srczone", &s.0);
            kv.put("dst_ip", &d.1);
            kv.put("dst_port", &d.2);
            kv.put("dstzone", &d.0);
            kv.put("protocol", &proto_name(proto));
            kv.put("status", "Denied");
            kv.put("log_subtype", "Denied");
        }
        _ => return None,
    }
    Some(kv.0)
}

#[cfg(test)]
mod tests {
    use crate::{parse, Action, CategoryGroup};

    #[test]
    fn palo_alto_traffic() {
        let l = "<14>Oct  3 10:45:30 PA-3220 1,2026/10/03 10:45:29,007200001056,TRAFFIC,end,2561,2026/10/03 10:45:28,10.0.0.5,142.250.1.1,0.0.0.0,0.0.0.0,LAN-out,corp\\ali,,ssl,vsys1,trust,untrust,eth1/1,eth1/2,fwd,2026/10/03 10:45:28,12345,1,51234,443,0,0,0x19,tcp,allow,35200,1200,34000,40,2026/10/03 10:45:00";
        let e = parse(l).expect("parses");
        assert_eq!(e.log_type, "Firewall");
        assert_eq!(e.action, Some(Action::Allowed));
        assert_eq!(e.src_ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(e.dst_port, Some(443));
        assert_eq!(e.sent_bytes, Some(1200));
        assert_eq!(e.recv_bytes, Some(34000));
        assert_eq!(e.application.as_deref(), Some("ssl"));
        assert_eq!(e.fw_rule_name.as_deref(), Some("LAN-out"));
        assert_eq!(e.ts.to_rfc3339(), "2026-10-03T10:45:28+00:00");
    }

    #[test]
    fn palo_alto_url_block() {
        let l = r#"1,2026/10/03 10:45:29,007200001056,THREAT,url,2561,2026/10/03 10:45:28,10.0.0.5,1.2.3.4,0.0.0.0,0.0.0.0,Web,,,web-browsing,vsys1,trust,untrust,eth1/1,eth1/2,fwd,2026/10/03 10:45:28,12345,1,51234,80,0,0,0x19,tcp,block-url,"bad.example/x?y=1",Gambling(9),gambling,informational"#;
        let e = parse(l).expect("parses");
        assert_eq!(e.category_group, CategoryGroup::Web);
        assert_eq!(e.action, Some(Action::Blocked));
        assert_eq!(e.domain.as_deref(), Some("bad.example"));
        assert_eq!(e.url.as_deref(), Some("bad.example/x?y=1"));
    }

    #[test]
    fn pfsense_block() {
        let l = "<134>Oct  3 10:45:28 fw filterlog[1234]: 5,,,1000000103,igb0,match,block,in,4,0x0,,64,1234,0,none,6,tcp,60,1.2.3.4,10.0.0.9,51234,22,0,S,123,,,,";
        let e = parse(l).expect("parses");
        assert_eq!(e.category_group, CategoryGroup::Firewall);
        assert_eq!(e.action, Some(Action::Blocked));
        assert_eq!(e.src_ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(e.dst_port, Some(22));
        assert_eq!(e.protocol.as_deref(), Some("TCP"));
    }

    #[test]
    fn cisco_asa_build_and_deny() {
        let b = "<166>Oct 03 2026 10:45:28 asa : %ASA-6-302013: Built outbound TCP connection 99 for outside:8.8.8.8/443 (8.8.8.8/443) to inside:10.0.0.5/50000 (203.0.113.1/50000)";
        let e = parse(b).expect("parses");
        assert_eq!(e.src_ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(e.dst_ip.as_deref(), Some("8.8.8.8"));
        assert_eq!(e.dst_port, Some(443));
        assert_eq!(e.action, Some(Action::Allowed));
        let d = "<164>Oct 03 2026 10:45:28 asa : %ASA-4-106023: Deny tcp src outside:1.2.3.4/5555 dst inside:10.0.0.5/80 by access-group \"OUT\" [0x0, 0x0]";
        let e = parse(d).expect("parses");
        assert_eq!(e.action, Some(Action::Blocked));
        assert_eq!(e.src_ip.as_deref(), Some("1.2.3.4"));
        assert_eq!(e.dst_port, Some(80));
    }
}
