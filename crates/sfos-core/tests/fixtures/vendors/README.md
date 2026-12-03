# Vendor log fixture bank

Used by `tests/vendor_fixtures.rs`. One `*.log` file per adapter. Each log line is preceded by
`# expect: field=value;field=value` (fields: group, action, src, dst, dport, user, sent, recv, domain, proto, ts).

**These lines are synthetic**, written from the vendors' documented formats. They are not captures from real devices.
To add a real one: sanitise it (IPs to 192.0.2.x/198.51.100.x/10.x, fake users, domains and serials), put a
`# real: <model, OS version>` comment and the `# expect:` line above it.
