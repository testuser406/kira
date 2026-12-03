# Kira: working notes for Claude (read this first)

Self-hosted Sophos Firewall log reporter, aiming past Fastvue Reporter. Repo: github.com/testuser406/kira. Current version: see `Cargo.toml` (workspace) and `CHANGELOG.md`.
The owner writes Roman Urdu/English; reply in the same mix, short, and token-efficient (no long recaps, don't re-read old chat or whole files).

## Stack
- Rust workspace: `sfos-core` (parser, webextract), `sfos-store` (Postgres, migrations 0001-0043 registered in `src/store.rs`), `sfos-ingest` (UDP/TCP syslog collector, writer, spill, metrics, maintenance), `sfos-api` (axum 0.8: reports, live, productivity, alerts, settings, share, search/investigate, system health, /metrics).
- Web: `web/` React 19 + TS + Tailwind 4 + Recharts + Vite. Shell in `components/Shell.tsx` (sidebar nav, hash routing `#/page`), pages lazy-loaded from `App.tsx`.
- Data layers: raw `events` (hourly partitions, ~6 h) -> `minute_rollups` (7 d) -> `hourly_activity` (400 d). Reports/search read the rollups. Summary engine in `sfos-api/src/summary.rs` renders JSON, CSV, XLSX, PDF.
- Windows native deployment (no Docker): `scripts/windows/kira.ps1` (build/init/start/stop/status/doctor [-Fix]/backup/restore/firewall/autostart), config `kira.env`. Dashboard :8080, syslog UDP/TCP :5514, collector metrics :8081.

## Release workflow (always)
1. Code + tests; `cargo fmt`; `cargo clippy --workspace --all-targets` (CI clippy is newer than local); `cd web && npx tsc --noEmit -p .`; `DATABASE_URL=... cargo test --workspace`.
2. Bump `version` in root `Cargo.toml`, add a `CHANGELOG.md` entry, run `cargo update -w` and commit the lockfile.
3. Conventional commit; push to main. CI (Rust tests with Postgres, web build, Linux e2e `scripts/e2e-check.py`, Windows e2e) must be green; `release.yml` publishes the tag/release on a version bump. Check with `gh run list`. In the Claude session sandbox, git tag push and GitHub API writes are blocked (the workflow does them).
4. Add e2e checks for new endpoints; keep Windows steps robust (retry, print the log tail on failure).

## Done (v0.3 - v1.26)
Live per-minute dashboards, productivity/Site Clean/browse time, 13 report types with deltas, searches/YouTube, alerts + e-mail/webhook delivery (json/text/zulip/slack/teams), privacy masking, audit log, spill-to-disk, Prometheus metrics, share links, hardening, enterprise UI shell, XLSX export, global search (Enter-to-search, dictionary fast path) + user timeline, keyset-paged traffic log, security analytics (anomalies, brute force, port scan, threat intel, v1.5), guided custom-report builder + seeded custom reports (v1.6), non-DPI traffic classification (`sfos-core/src/classify.rs`, `ip_labels`, ASN via Team Cymru DNS, Destinations page, `traffic_categories` rollup, v1.6-1.12), API tokens (v1.7), Firewalls & Users page with DB-managed sources and per-user firewall limits (v1.8), watchlists + devices by MAC (v1.9), disk-space warnings (v1.10), built-in HTTPS `TLS_ADDR` (v1.11), `kira.ps1 update` (v1.13), safeguarding keywords + risk score (v1.15-16), directory sync LDAP/Entra/Google/CSV (v1.17-18), URL archive + Wi-Fi IP map (v1.19), report polish (v1.20), roles + OIDC SSO (v1.21), report cache + `kira.ps1 service` (v1.22), archive-before-delete `ARCHIVE_DIR` + HA standby `HA_STANDBY` (v1.23). FortiGate (v1.24), Palo Alto/pfSense/Cisco ASA adapters (v1.25, `sfos-core/src/fortinet.rs` + `vendors.rs`), e-mail/chat usage from M365/Google (v1.26, `sfos-api/src/collab.rs`). Migrations now up to 0043.

## Next (see the "Status & Next Map" tab of the Kira Release Roadmap doc)
- v1.27 Fastvue side-by-side validation + real-log fixtures; v1.28 identity depth (logon events, DHCP/RADIUS); v1.29 OIDC JWKS + 2FA; v1.30 Windows installer; v1.31+ collab/reporting/scale; v2.0 parity gate.
- Untested on live systems: Entra/Google/OIDC/M365 usage flows, `kira.ps1 service`, vendor adapters (sample lines only).

## Known facts / gotchas
- Windows UDP "Receive Errors" is a cumulative system-wide counter: only deltas matter.
- `kira.env` inline `#` comments are stripped by both PowerShell and Rust.
- rustfmt reflows code; re-inspect before scripted string replacements.
- Planner trap fixed in v1.2: keep `OFFSET 0` fence in `MINUTE_ROLLUP_BATCH_SQL` subquery, otherwise site/user expressions are re-inlined per dimension (13x slower).
- Masked (non-admin) viewers must never see real user names (search, timelines, reports); use `settings::masks_for`.
- Event `category_group` values are lower case in the DB (`web`, `firewall`, `threat`...); capitalised literals in SQL silently match nothing.
- DB tests that create partitions race each other: take `crate::DB_LOCK` (sfos-api) and use unique tenant slugs; the shared test DB is not reset between runs.
- Workflow `env:` at job level cannot use the `runner` context.
- Local debug DB used in sessions: `postgres://postgres:pw@localhost:5432/dbg` (not in repo).
