//! FortiGate syslog adapter: rewrites a FortiOS `key=value` log line into the Sophos field names the parser
//! already understands, so every report, search and dashboard works for FortiGate logs without a second schema.
//! Only the common traffic / webfilter / app-control / IPS / antivirus / VPN / auth / system logs are mapped.

use std::borrow::Cow;
use std::collections::BTreeMap;

type Fields<'a> = BTreeMap<&'a str, Cow<'a, str>>;

/// True for a FortiOS line: it has `logid` and `type` (Sophos uses `log_id`/`log_type`).
pub fn is_fortigate(f: &Fields) -> bool {
    !f.contains_key("log_type")
        && !f.contains_key("log_id")
        && f.contains_key("logid")
        && f.contains_key("type")
        && (f.contains_key("devid") || f.contains_key("devname"))
}

fn get<'a>(f: &'a Fields, k: &str) -> Option<&'a str> {
    f.get(k)
        .map(|v| v.as_ref().trim())
        .filter(|v| !v.is_empty() && *v != "N/A")
}

fn set<'a>(f: &mut Fields<'a>, k: &'static str, v: String) {
    f.insert(k, Cow::Owned(v));
}

pub fn adapt(f: &mut Fields<'_>) {
    if !is_fortigate(f) {
        return;
    }
    let ty = get(f, "type").unwrap_or_default().to_ascii_lowercase();
    let sub = get(f, "subtype").unwrap_or_default().to_ascii_lowercase();
    let action = get(f, "action").unwrap_or_default().to_ascii_lowercase();
    let blocked = |a: &str| {
        ["deny", "block", "drop", "reject", "reset", "dropped", "rst"]
            .iter()
            .any(|n| a.contains(n))
    };

    let (log_type, component): (&str, &str) = match (ty.as_str(), sub.as_str()) {
        ("traffic", _) => ("Firewall", "Firewall Rule"),
        ("utm", "webfilter") => ("Content Filtering", "HTTP"),
        ("utm", "app-ctrl") => ("Applications", "Application Control"),
        ("utm", "ips") | ("utm", "anomaly") => ("IPS", "Intrusion Prevention"),
        ("utm", "virus") => ("Anti-Virus", "Anti-Virus"),
        ("utm", "emailfilter") | ("utm", "anti-spam") => ("Anti-Spam", "Anti-Spam"),
        ("utm", "ssl") => ("SSL/TLS", "SSL/TLS"),
        ("utm", _) => ("Content Filtering", "UTM"),
        ("event", "vpn") => ("Event", "VPN"),
        ("event", "user") => ("Authentication", "Authentication"),
        ("event", _) => ("System", "System"),
        _ => ("Other", "Other"),
    };
    set(f, "log_type", log_type.to_string());
    set(f, "log_component", component.to_string());
    if let Some(v) = get(f, "logid").map(str::to_string) {
        set(f, "log_id", v);
    }
    if let Some(v) = get(f, "devid").map(str::to_string) {
        set(f, "device_id", v);
    }
    if let Some(v) = get(f, "devname").map(str::to_string) {
        set(f, "device_name", v);
    }
    if let Some(v) = get(f, "level").map(str::to_string) {
        set(f, "priority", v);
    }

    // Allow / block.
    let state = if blocked(&action) {
        "Denied"
    } else {
        "Allowed"
    };
    if matches!(ty.as_str(), "traffic" | "utm") && !action.is_empty() {
        let state = if action.contains("monitor") || action.contains("pass") {
            "Allowed"
        } else {
            state
        };
        set(f, "log_subtype", state.to_string());
        set(f, "status", state.to_string());
    }

    // Time: prefer the explicit local date/time + tz so the existing ISO-8601 path handles the offset.
    if let (Some(d), Some(t)) = (get(f, "date"), get(f, "time")) {
        if let Some(tz) = get(f, "tz") {
            let tz = tz.trim_matches('"');
            if tz.len() == 5 && (tz.starts_with('+') || tz.starts_with('-')) {
                let v = format!("{d}T{t}{tz}");
                set(f, "timestamp", v);
            }
        }
    }

    // Network.
    if let Some(p) = get(f, "proto").map(str::to_string) {
        let name = match p.as_str() {
            "6" => "TCP",
            "17" => "UDP",
            "1" => "ICMP",
            "58" => "ICMPv6",
            "47" => "GRE",
            "50" => "ESP",
            other => other,
        };
        set(f, "protocol", name.to_string());
    }
    if let Some(v) = get(f, "srcintf").map(str::to_string) {
        set(f, "srczone", v);
    }
    if let Some(v) = get(f, "dstintf").map(str::to_string) {
        set(f, "dstzone", v);
    }
    if let Some(v) = get(f, "policyid").map(str::to_string) {
        if v != "0" {
            set(f, "fw_rule_id", v);
        }
    }
    if let Some(v) = get(f, "policyname").map(str::to_string) {
        set(f, "fw_rule_name", v);
    }
    if get(f, "user").is_none() {
        if let Some(v) = get(f, "unauthuser").map(str::to_string) {
            set(f, "user_name", v);
        }
    }

    // Applications.
    if let Some(v) = get(f, "app").map(str::to_string) {
        set(f, "application", v);
    }
    if let Some(v) = get(f, "appcat").map(str::to_string) {
        set(f, "application_category", v);
    }

    // Web filter: FortiOS logs the host and the path separately.
    if matches!((ty.as_str(), sub.as_str()), ("utm", "webfilter")) {
        let host = get(f, "hostname").map(str::to_string);
        if let Some(h) = &host {
            set(f, "domain", h.clone());
            let path = get(f, "url").unwrap_or("/").to_string();
            let url = if path.starts_with("http") {
                path
            } else {
                format!("{h}{path}")
            };
            set(f, "url", url);
        }
        if let Some(v) = get(f, "catdesc").map(str::to_string) {
            set(f, "category", v);
        }
    }
    // Threats.
    if let Some(v) = get(f, "attack")
        .or_else(|| get(f, "virus"))
        .map(str::to_string)
    {
        set(f, "threat_name", v);
    }
    if let Some(v) = get(f, "msg").map(str::to_string) {
        set(f, "message", v);
    }
    if sub == "vpn" || sub == "ssl" {
        if let Some(v) = get(f, "user").map(str::to_string) {
            set(f, "vpn_user", v);
        }
        if let Some(v) = get(f, "tunnelid").map(str::to_string) {
            set(f, "vpn_tunnel", v);
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{parse, Action, CategoryGroup};

    const TRAFFIC: &str = r#"<189>date=2026-10-03 time=15:45:28 devname="FGT-HQ" devid="FGT60F0000000001" eventtime=1790000000000000000 tz="+0500" logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.0.0.5 srcport=51234 srcintf="lan" dstip=142.250.1.1 dstport=443 dstintf="wan1" policyid=3 policyname="LAN-out" proto=6 action="close" user="ali" app="HTTPS.BROWSER" appcat="Web.Client" sentbyte=1200 rcvdbyte=34000 srccountry="Reserved" dstcountry="United States""#;

    #[test]
    fn traffic_log_is_normalised() {
        let e = parse(TRAFFIC).expect("parses");
        assert_eq!(e.log_type, "Firewall");
        assert_eq!(e.category_group, CategoryGroup::Firewall);
        assert_eq!(e.action, Some(Action::Allowed));
        assert_eq!(e.src_ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(e.dst_port, Some(443));
        assert_eq!(e.protocol.as_deref(), Some("TCP"));
        assert_eq!(e.user_name.as_deref(), Some("ali"));
        assert_eq!(e.fw_rule_id, Some(3));
        assert_eq!(e.fw_rule_name.as_deref(), Some("LAN-out"));
        assert_eq!(e.sent_bytes, Some(1200));
        assert_eq!(e.recv_bytes, Some(34000));
        assert_eq!(e.src_zone.as_deref(), Some("lan"));
        assert_eq!(e.device_name.as_deref(), Some("FGT-HQ"));
        // 15:45:28 at +05:00 is 10:45:28 UTC
        assert_eq!(e.ts.to_rfc3339(), "2026-10-03T10:45:28+00:00");
    }

    #[test]
    fn webfilter_block_is_a_web_event() {
        let line = r#"date=2026-10-03 time=15:45:28 devname="FGT-HQ" devid="FGT60F0000000001" tz="+0500" logid="0316013056" type="utm" subtype="webfilter" level="warning" srcip=10.0.0.5 dstip=1.2.3.4 action="blocked" hostname="bad.example" url="/x?y=1" catdesc="Gambling" user="ali""#;
        let e = parse(line).expect("parses");
        assert_eq!(e.category_group, CategoryGroup::Web);
        assert_eq!(e.action, Some(Action::Blocked));
        assert_eq!(e.domain.as_deref(), Some("bad.example"));
        assert_eq!(e.url.as_deref(), Some("bad.example/x?y=1"));
        assert_eq!(e.category.as_deref(), Some("Gambling"));
    }

    #[test]
    fn ips_and_virus_are_threats() {
        let line = r#"date=2026-10-03 time=15:45:28 devname="FGT" devid="X1" tz="+0000" logid="0419016384" type="utm" subtype="ips" level="alert" srcip=1.1.1.1 dstip=10.0.0.9 action="dropped" attack="Apache.Log4j.Error.Log.Remote.Code.Execution""#;
        let e = parse(line).expect("parses");
        assert_eq!(e.category_group, CategoryGroup::Threat);
        assert_eq!(e.action, Some(Action::Blocked));
        assert_eq!(
            e.threat_name.as_deref(),
            Some("Apache.Log4j.Error.Log.Remote.Code.Execution")
        );
    }

    #[test]
    fn sophos_lines_are_untouched() {
        let line = r#"device="SFW" date=2026-10-03 time=15:45:28 timezone="IST" device_name="XGS" log_id=010101600001 log_type="Firewall" log_component="Firewall Rule" status="Allow" src_ip=10.0.0.5 dst_ip=8.8.8.8"#;
        let e = parse(line).expect("parses");
        assert_eq!(e.log_type, "Firewall");
        assert_eq!(e.device_name.as_deref(), Some("XGS"));
    }
}
