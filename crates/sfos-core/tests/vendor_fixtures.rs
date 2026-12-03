//! Every line in `fixtures/vendors/*.log` must parse into the fields on its `# expect:` line.

use sfos_core::parse;

fn check(name: &str, text: &str) -> Vec<String> {
    let mut failures = Vec::new();
    let mut expect: Option<&str> = None;
    let mut checked = 0;
    for (n, line) in text.lines().enumerate() {
        let at = format!("{name}:{}", n + 1);
        if let Some(e) = line.strip_prefix("# expect: ") {
            expect = Some(e);
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(expect) = expect.take() else {
            failures.push(format!("{at}: no `# expect:` line"));
            continue;
        };
        checked += 1;
        let e = match parse(line) {
            Ok(e) => e,
            Err(err) => {
                failures.push(format!("{at}: does not parse: {err:?}"));
                continue;
            }
        };
        for pair in expect.split(';') {
            let (key, want) = pair.split_once('=').expect("field=value");
            let got = match key {
                "group" => format!("{:?}", e.category_group).to_ascii_lowercase(),
                "action" => format!("{:?}", e.action.as_ref()).to_ascii_lowercase(),
                "src" => e.src_ip.clone().unwrap_or_default(),
                "dst" => e.dst_ip.clone().unwrap_or_default(),
                "dport" => e.dst_port.map(|v| v.to_string()).unwrap_or_default(),
                "user" => e.user_name.clone().unwrap_or_default(),
                "sent" => e.sent_bytes.map(|v| v.to_string()).unwrap_or_default(),
                "recv" => e.recv_bytes.map(|v| v.to_string()).unwrap_or_default(),
                "domain" => e.domain.clone().unwrap_or_default(),
                "proto" => e.protocol.clone().unwrap_or_default(),
                "ts" => e.ts.to_rfc3339(),
                other => panic!("{at}: unknown field {other}"),
            };
            let want = match key {
                "action" => format!("some({want})"),
                _ => want.to_string(),
            };
            if got != want {
                failures.push(format!("{at}: {key} = {got:?}, want {want:?}"));
            }
        }
    }
    assert!(checked > 0, "{name}: no fixture lines");
    failures
}

#[test]
fn vendor_fixtures() {
    let mut failures = Vec::new();
    for (name, text) in [
        ("fortigate", include_str!("fixtures/vendors/fortigate.log")),
        ("paloalto", include_str!("fixtures/vendors/paloalto.log")),
        ("pfsense", include_str!("fixtures/vendors/pfsense.log")),
        ("cisco_asa", include_str!("fixtures/vendors/cisco_asa.log")),
    ] {
        failures.extend(check(name, text));
    }
    assert!(failures.is_empty(), "\n{}", failures.join("\n"));
}
