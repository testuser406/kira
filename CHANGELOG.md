# Changelog

All notable changes to Kira. Versions follow [Semantic Versioning](https://semver.org/); each release is
tagged `vX.Y.Z` on GitHub and the Windows package is attached to the release. The plan for upcoming
versions is the release roadmap (v1.0.0 = Fastvue Reporter parity from firewall logs).

## [Unreleased]

## [2.0.0]

Kira 2.0 is a milestone release made on the owner's decision. It adds no new features over 1.48; the number marks the end
of the 1.x feature roadmap and a focus on operating what exists.

### Verified
- One Sophos firewall with about 1,200 users, in production daily since the first day (the owner's own use).
- CI: Rust tests with PostgreSQL, web build, browser smoke test, Linux and Windows native deploy, upgrade from the previous release.

### Not verified (known limitations, see `docs/v2-parity-gate.md`)
- No Fastvue side-by-side comparison, so "parity with Fastvue" is a goal, not a proven claim.
- FortiGate, Palo Alto, pfSense/OPNsense and Cisco ASA adapters were tested with synthetic lines only.
- Microsoft 365 / Entra, Google Workspace, OIDC SSO, and Windows/DHCP/RADIUS identity events: mock or sample data only.
- S3 archive, SIEM forwarding and TLS syslog: no real bucket, receiver or Sophos device.
- No independent security review; no soak run on production hardware; `kira.ps1 service` not tested across a reboot.
- No signed installer (MSI).

## [1.48.0]

### Changed
- Charts / dashboard top lists (users, sites, categories, applications, blocked sites, threats, productivity split) for
  7 and 30 days read whole days from `daily_activity` (same `sfos_activity()` as reports), so they open much faster on large
  databases. Edge hours still come from the hourly table; totals are unchanged.

## [1.47.0]

### Added
- `MINUTE_HEAVY_HOURS` (default 72, 54..168): how long the per-user minute dimensions `user_sites` and `user_categories`
  are kept. Lowering it shrinks `minute_rollups`; hourly and daily reports are unaffected.

### Changed
- The URL archive merges repeated rows of the same user and URL within one minute (bytes are added up), so reloads and
  retries no longer add rows.

## [1.46.0]

### Added
- System page card "Report speed and table sizes": per report type how many were built, average and slowest time
  (in memory since the API started, `GET /api/v1/system/perf`), and an "Analyse tables by dimension" button showing rows
  and size per dimension of `hourly_activity`, `daily_activity` and `minute_rollups`
  (`GET /api/v1/system/storage/breakdown`, reads whole tables, 120 s limit). Use it to see which dimension makes a
  table large before choosing what to shorten.

## [1.45.0]

### Added
- `daily_activity` (migration 0052): a per-day roll-up of `hourly_activity`. Reports longer than 3 days read whole UTC days
  from it and only the partial first/last day from the hourly table (`sfos_activity()`), so a month-long report scans
  roughly 24x fewer rows (synthetic benchmark: 363 ms to 85 ms on 1.7M hourly rows; real data has many more rows).
- The collector rolls the last 3 days every maintenance pass and back-fills older days 7 per pass, newest first. Reports
  use a day from the daily table only after the back-fill reached it, so results are the same before, during and after.
  Daily rows follow each firewall's history limit.

## [1.44.0]

### Added
- Kira health alerts: every tenant now gets three default rules ("Kira: disk space low" < 10% free, "no logs received"
  for 15 minutes, "collector not running"). New alert condition `collector_down` probes the collector's metrics endpoint.
  Rules are only added when no rule of that type exists. If the API runs on a different host from the collector, set
  `INGEST_METRICS_URL` or disable the `collector_down` rule.
- `docs/sizing.md` (retention layers, sizing table, how to size from your own 7-day numbers) and `docs/runbook.md`
  (daily checks, incident table, restore and upgrade drills).
- Windows `update`: `UPDATE_CHANNEL=stable` offers only releases at least `UPDATE_SOAK_DAYS` (default 7) days old.

### Changed
- Linux `kira.sh update` backs up the database first and stops if the backup fails (Windows already did).

## [1.43.1]

### Security
- serde_json 1.0.157 (fixes RUSTSEC-2026-0649 and RUSTSEC-2026-0650: stack overflow when parsing untrusted JSON, and
  skipped validation of raw values) and pin-project-lite 0.2.19 (previous version was yanked).

## [1.43.0]

### Added
- SIEM forward: alerts and audit-log entries as CEF over syslog (`SIEM_SYSLOG_TARGET`, UDP or TCP), see `docs/siem.md`.

### Not built (decided)
- Parquet export, M365 mail by external domain and e-mail/chat content checks are dropped from the roadmap for now;
  reasons are in `docs/v2-parity-gate.md`. The MSI installer and Google Chat/Meet wait for a signing certificate and
  a Google test tenant.

## [1.42.0]

### Added
- Copy archived exports to an S3-compatible bucket (`S3_*` settings, SigV4 signing, retry, `docs/archive-s3.md`).
- TLS syslog listener (`SYSLOG_TLS_ADDR`, own certificate or a self-signed one).
- Several collectors on one database: maintenance runs on one at a time (`docs/multi-collector.md`).
- `kira.ps1` / `kira.sh`: `verify` (restores the newest backup into a scratch database and counts the data) and
  `backup-schedule` (daily backup via Task Scheduler / crontab).
- `AUDIT_RETENTION_DAYS`: the audit log is pruned (default 400 days, was kept forever).

### Changed
- **Audit log entries older than 400 days are deleted** unless `AUDIT_RETENTION_DAYS` is set higher.

## [1.41.0]

### Added
- `scripts/browser-smoke.py`: opens every dashboard page in a real browser and fails on script errors, server
  errors or empty pages; runs in CI.
- `scripts/sanitize-log.py`: replaces users, private addresses, MACs, serials and URL queries in a firewall log so
  it can be shared (same input maps to the same output, so counts still match).
- "Soak test" workflow (manual, any length) that sends logs at a steady rate and checks the result and resource use.
- `docs/parity-checklist.md`: what is built and what is still unverified against real data.

## [1.40.0]

### Added
- Charts page: **Choose charts** (show/hide and reorder, saved per account and used on every device), click a bar
  to open the matching search or URL archive, **TV mode** (full screen, updates by itself, Esc exits), and
  **E-mail the snapshot** (plain-text totals and top lists, daily at a set time or Send now; needs SMTP settings).
- API: `GET/PUT /api/v1/charts/layout` (any signed-in user), `POST /api/v1/dashboard/email`; settings
  `dashboard_email_to`, `dashboard_email_at`, `dashboard_email_period`.

## [1.39.0]

### Added
- **Linux support**: `scripts/linux/kira.sh` (build, init, start, stop, status, logs, backup, restore, size, compact,
  update, systemd service) runs the same stack with its own PostgreSQL cluster; see `docs/linux.md`. A new CI job
  installs and runs it end to end on Ubuntu.
- System page: change how many days the URL archive is kept (0 = off) and drop query strings (`?...`) from archived
  URLs; saved settings win over `kira.env` (`URL_ARCHIVE_STRIP_QUERY` is the matching variable).
- System page: estimate of days until the disk is full at the current growth.
- `BACKUP_KEEP` sets how many backups are kept (default 14), on Windows and Linux.

### Changed
- Autovacuum runs sooner on the large, busy tables (migration 0050), so deleted rows are reused and the data folder
  stops growing from dead space.

## [1.38.0]

### Added
- System page: database storage by kind of data, with index size, oldest row, retention, an estimate of the size
  once retention is full, and where to change it (`GET /api/v1/system/storage`).

### Changed
- Smaller database: dropped an index on the API summary table that duplicated its primary key (the space returns
  to the disk right away, and each ingest batch writes less).
- The API summary table behind `/api/v1/overview` and `/api/v1/top` now keeps 35 days instead of the report
  history length. **Older rows in it are deleted on upgrade**; the dashboard and reports are not affected (they
  use the hourly report history). API clients asking those two endpoints for more than 35 days get less data.

## [1.37.0]

### Fixed
- Disk growth: events with an off clock or replayed late stayed in the database for ever, as did one of the report
  summary tables and the alert and report run history. All now expire (`docs/storage.md`).

### Added
- `kira.ps1 size` (disk use by folder and table) and `kira.ps1 compact` (return freed space to Windows).
- Firewalls page: choose how many days of report history to keep.
- Scheduled Reports: choose the report type, and send one department's copy to each recipient.

## [1.36.0]

### Added
- **Charts** page: traffic, allowed and blocked requests, top users, sites, categories, applications, blocked sites,
  threats and productivity for today, 7 days or 30 days. No report to generate: the data is prepared in the background
  every 10 minutes (changeable, or once a day at a set time, server clock) and the page opens at once.

## [1.35.2]

### Fixed
- **Scheduled reports never ran.** Loading due schedules failed on a missing column, which also stopped the background
  scheduler, so alert rules were no longer checked until the API was restarted. Both work again.
- The usual five-field cron line (for example `0 8 * * 1`, including the form's default) was rejected. It is now accepted.
- Per-recipient department scoping also works when the report type is set only in the filters.

## [1.35.1]

### Security
- Updated the DNS resolver (hickory 0.26) and ZIP (zip 9) libraries to clear the published advisories reported by the
  dependency audit.

## [1.35.0]

### Added
- **Historical log import**: `kira.ps1 import -File C:\logs\*.log.gz` (or `sfos-ingest import-logs [--firewall <name>]
  <files>`) loads saved syslog files, plain or gzip, into the report history. Hours that already have data are skipped,
  so nothing is counted twice and a re-run is harmless; the last two hours and anything older than the history limit
  are ignored. Imported data appears in reports and search. The raw traffic log and live dashboards do not include it.

## [1.34.0]

### Added
- **AI tool usage** report: which AI assistants (ChatGPT, Claude, Gemini, Copilot, Perplexity and others) are used, by
  whom, how often, and how much was blocked. It works from host names, so HTTPS inspection is not needed. History is
  kept for 90 days and collection starts with this version.
- AI prompts that appear in a web address (`?q=` / `?prompt=`) are captured like search terms, so safeguarding
  keywords apply to them too. Prompts typed into a page are not in firewall logs and cannot be seen.
- **Unproductive browsing** alert: fires when a user spends N minutes (1-60) of the last hour on sites in
  categories marked unproductive.

## [1.33.1]

### Fixed
- Slowdown introduced in 1.33.0: the hourly history cleanup (every 5 minutes) scanned the whole `hourly_activity`
  table. It now uses the index again (about 550 ms to a few ms on a 3 million row test table).

## [1.33.0]

### Added
- History length per firewall: `PUT /api/v1/firewalls/{slug}/history` with `{"days": 30-3650}` (default stays 400).
- `sfos-ingest restore-archive <file.csv.gz>` loads archived hourly history back (tested round trip).
- `scripts/soak-test.py`. In a 2 vCPU Linux sandbox, 600,000 sample lines at 10,000/s over one TCP connection for
  60 s were all stored. This is a short run, not a long soak on production hardware or Windows.
- Not delivered from the plan: multi-collector (active/active) ingest and Parquet/S3 archive targets.

## [1.32.0]

### Added
- Branded PDF summary reports: `REPORT_BRAND_NAME`, `REPORT_BRAND_COLOR`, `REPORT_LOGO_JPEG`.
- Per-recipient scoping for scheduled department and safeguarding reports: schedule filter
  `"recipient_departments": {"head@school.org": "Science"}` sends each address only their department.
  Set through the API; there is no form for it yet.
- Not delivered from the plan: report templates per role.

## [1.31.0]

### Added
- Alert condition "Unusual e-mail / chat volume": fires when a user sends more than N times their 14-day daily average
  (needs 3 days of history and 50 messages). Tested with made-up data, not a live tenant.
- Not delivered from the plan: Google Chat/Meet activity and M365 mail flow by external domain (no test tenant to
  confirm the APIs provide them).

## [1.30.0]

### Added
- Windows: logs of the last 5 starts are kept; releases carry a SHA-256 file that `kira.ps1 update` checks;
  `kira.ps1 update -Package <zip>` installs offline; `kira.ps1 rollback` restores the previous program files
  (not the database). Upgrade and rollback are tested on Windows CI.
- Limits: no MSI and no code signing (needs a signing certificate); logs rotate at start, not while running.

## [1.29.0]

### Security
- Single sign-on now verifies the ID token signature (RS256/ES256) against the provider's published keys.
- Two-factor sign-in (TOTP) for local accounts, set up from the Account dialog; administrators can reset it.
  The TOTP secret is stored in the database, so protect database backups.
- Accounts lock for 15 minutes after `LOGIN_LOCKOUT_ATTEMPTS` (10) failed sign-ins.
- Audit log CSV export was already available (System page).
- Limits: signature checks are tested against a mock provider, not a real tenant.

## [1.28.0]

### Added
- Identity events (`IDENTITY_EVENTS=true`, off by default): Windows logons 4624/4768 (NXLog JSON), DHCP ACKs and RADIUS
  accounting map addresses to users without a CSV. Sessions expire after `IDENTITY_TTL_HOURS` (8).
- User history (Directory page, `/api/v1/identity/history`): addresses/devices seen and department/office changes.
- Limits: tested with sample lines only, not a live domain controller, DHCP or RADIUS server. Times are receive times.

## [1.27.0]

### Added
- `scripts/compare-fastvue.py`: compares Kira and Fastvue CSV exports (users, sites, safeguarding) with a 2% threshold;
  see `docs/fastvue-validation.md`. The side-by-side run itself has not been done yet.
- Vendor log fixture bank (FortiGate, Palo Alto, pfSense/OPNsense, Cisco ASA) checked in CI. The lines are synthetic,
  not captures from real devices.

### Fixed
- Palo Alto and other converted logs lost the backslash in `DOMAIN\user` names.
- pfSense/OPNsense logs in RFC 5424 format and Cisco ASA logs with RFC 5424 timestamps were rejected.
- Cisco ASA deny messages with an identity-firewall `(DOMAIN\user)` suffix now keep the user and the port.

## [1.26.0]

### Added
- E-mail & Chat page: daily e-mail sent/received, Teams chat messages and meetings per user, from the Microsoft 365
  usage reports (Graph, `Reports.Read.All` on the existing `ENTRA_*` app) and Gmail counts from the Google Workspace
  Reports API (`admin.reports.usage.readonly` delegated to the existing `GOOGLE_*` service account).
  Counts only, never message content. Syncs every `COLLAB_SYNC_MINUTES` (default 360, 0 = off) or with Sync now;
  hidden while user names are masked; not available to the safeguarding/reports roles.
- Limits: Google has no per-user chat report, so Google is e-mail only. Reports lag 2-3 days. Parsing and storage are
  tested; the live Graph/Google calls have not been tried against real tenants.

## [1.25.0]

### Added
- More firewall vendors: Palo Alto (TRAFFIC and THREAT/URL CSV logs), pfSense/OPNsense (`filterlog`, IPv4/IPv6) and
  Cisco ASA/FTD (connection built/teardown and deny messages) are converted to the common schema, so every report works.
  Verified with sample lines only. Timestamps without a zone use the collector's default offset.

## [1.24.0]

### Added
- FortiGate support (first extra vendor): FortiOS syslog (traffic, web filter, application control, IPS, antivirus,
  VPN, user/auth and system events) is mapped onto the existing schema, so all reports, search, safeguarding,
  risk scores and dashboards work for it unchanged. Sophos parsing is untouched.
  Verified with sample lines only (no live FortiGate); unmapped FortiOS fields are kept in the event attributes.

## [1.23.0]

### Added
- Archive before delete: with `ARCHIVE_DIR` set, hourly data older than 400 days is exported as gzip CSV
  (`hourly_activity_<time>_<n>.csv.gz`) before it is removed. Each batch is deleted only after its file is written;
  on any error nothing is deleted and it is retried on the next maintenance pass.
- HA active/passive: `HA_STANDBY=true` runs a second collector against the same database. It holds back (no syslog
  ports bound) until the active collector's database lock is released, then takes over within ~5 s.
  Limits: the database itself is not made redundant, and the firewall must send to both collectors (or a shared IP).

## [1.22.0]

### Added
- Report cache: identical report requests (same tenant, type, period, user, filters) reuse the result for 10 minutes
  (finished periods) or 60 seconds (recent), so repeated opens, exports and schedules no longer re-run the heavy queries.
- `kira.ps1 service` (Administrator): starts Kira at boot as SYSTEM without anyone logged on (scheduled task `KiraService`);
  `-Remove` undoes it. Not yet verified on a live Windows host beyond the CI parse check.

## [1.21.0]

### Added
- Roles: `safeguarding` (read-only Safeguarding, URL Archive, Search, Reports and Directory; sees real names) and
  `reports` (read-only Reports). The sidebar shows only the pages a role can open; the API refuses everything else.
- Single sign-on with OpenID Connect (authorization code + PKCE; Entra ID, Google, Okta, Keycloak...): `OIDC_ISSUER`,
  `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `OIDC_REDIRECT_URL`, optional `OIDC_DEFAULT_ROLE`, `OIDC_ADMIN_EMAILS`,
  `OIDC_ALLOWED_DOMAINS`, `OIDC_BUTTON_LABEL`. New users are created on first sign-in; local accounts keep working.
  The ID token comes straight from the provider's token endpoint; issuer, audience, expiry and nonce are checked.

## [1.20.0]

### Added
- Markdown (`md`) export for every summary report (screen export, schedules, custom reports, share links).
- Private mode for exports, schedules, custom reports and share links: user names become aliases and searches, URLs,
  page titles and videos are hidden (`private=true`).
- Safeguarding and Department reports in the Reports page (with a department filter).
- PDF tables are capped at 2000 rows per table with a note pointing to CSV/Excel, so very large reports stay fast.

## [1.19.0]

### Added
- URL archive for forensic drill-down: the collector keeps every logged web URL (user, source IP, domain, category,
  result, size) for `URL_ARCHIVE_DAYS` days (default 30, 0 = off, max 365). New URL Archive page and
  `GET /api/v1/urls` (filters: user, domain incl. subdomains, URL contains, result, period; paged with `before_id`).
  The Safeguarding user profile links to the user's URLs; names and source IPs are masked for masked viewers.
- Wi-Fi IP map: upload a CSV (`ip`, `username`) on Watchlist & Devices; the collector names traffic from those IPs that the
  firewall could not attribute to a user (refreshed every minute; a new upload replaces the old map). Mapped users also show
  in the devices list. `POST /api/v1/ip-users/import`, `GET/DELETE /api/v1/ip-users`.
- Devices can be sorted by IP pool (numeric, with the /24 or /64 pool shown), MAC or last seen (`sort=ip|mac|seen`).

## [1.18.0]

### Added
- Directory sources: Microsoft Entra ID (Graph API, app-only; `ENTRA_TENANT_ID`, `ENTRA_CLIENT_ID`, `ENTRA_CLIENT_SECRET`) and
  Google Workspace (Admin SDK, service account with domain-wide delegation; `GOOGLE_SA_KEY_FILE`, `GOOGLE_ADMIN_EMAIL`), with
  per-source "Sync now", optional `*_SYNC_MINUTES` schedules and last-sync status on the Directory page.
  Network calls are not covered by automated tests (no tenant in CI): parsing and token signing are.
- Device owner (Wi-Fi / BYOD): assign a user to a device (MAC); the owner's department shows in the devices list.
- Scheduled, custom and shared Department and Safeguarding reports accept a `department`, `group` or `office` filter
  (report builder: "Only this department").

## [1.17.0]

### Added
- Directory: department, office and groups per user from a CSV import (Directory page / `POST /api/v1/directory/import`)
  or an LDAP / Active Directory sync (`LDAP_URL`, `LDAP_BIND_DN`, `LDAP_BIND_PASSWORD`, `LDAP_BASE_DN`,
  `LDAP_USER_FILTER`, `LDAP_USER_ATTR`, `LDAP_SYNC_MINUTES`; ldaps via rustls). `DOMAIN\user` and `user@domain` match `user`.
- Department Report (usage by department, office and group, with a "not in directory" bucket) as a summary report with
  optional department/group/office filters; Safeguarding page and report accept a department filter.
- The directory is hidden from viewers while user-name masking is on.

## [1.16.0]

### Added
- Safeguarding risk score per user (severity-weighted matches, 1.5x for searches 22:00-05:59 UTC, +5 per extra active day,
  +3 per extra group); users are ranked by score on the Safeguarding page and in the report.
- Per-user safeguarding profile (`GET /api/v1/safeguarding/user`, daily chart, groups, matches; hidden while names are masked).
- "Safeguarding" is now a summary report (KPIs, trend, matches by group, users by risk score, matched searches) in
  screen, CSV, XLSX, PDF, scheduled (send to the safeguarding lead), share-link and custom reports.

## [1.15.0]

### Added
- Safeguarding: 7 built-in keyword groups (self-harm, bullying, adult, radicalisation, weapons, drugs, filter bypass)
  matched against internet searches, with per-group on/off, custom terms and exclusions (group `*` applies to all).
- Safeguarding page (matches per group, users ranked by hits, recent matches; names masked for non-admins),
  `GET /api/v1/safeguarding`, `/groups`, `/terms`, a Security Center finding and a "Safeguarding hit" alert rule.

## [1.14.0]

### Added
- The Network Bandwidth report (screen, PDF, XLSX, CSV, scheduled and custom reports) now has a "Traffic by category (non-web)" section: firewall traffic ranked by category with download/upload, from the firewall's own classification or the non-DPI inference. It appears for periods logged since v1.12 and is left out when there is no data.

## [1.13.0]

### Added
- `kira.ps1 update`: downloads the latest release package from GitHub, checks the download, backs up the database, stops Kira, replaces the program files and the dashboard (keeping `kira.env`, the database, logs and backups; the old files go to `.runtime\previous`) and starts Kira again if it was running. `update -Check` only reports whether a newer version exists. A git checkout is refused unless `-Force` is given.

## [1.12.0]

### Added
- Traffic by category: firewall traffic is now rolled up by category (new `traffic_categories` rollup, filled from the firewall's own classification or the v1.6 destination/port inference) and shown at the top of the Destinations page as category and application bars by volume for 1 hour, 24 hours or 7 days. Web traffic keeps its web-category rollup, so Productivity numbers are unchanged. Only connections logged after the upgrade are categorised. API: `/api/v1/traffic/categories`.

## [1.11.0]

### Added
- Built-in HTTPS: set `TLS_ADDR` (for example `0.0.0.0:8443`) in `kira.env` and the dashboard is also served over TLS next to the plain port. Use your own certificate (`TLS_CERT` / `TLS_KEY`, PEM) or leave them empty and Kira creates a self-signed one once in `TLS_DIR` (valid for localhost, this PC's name and `TLS_NAMES`; browsers warn until it is trusted). The plain port stays for scripts and health checks. Set `COOKIE_SECURE=true` once everyone uses the https address. Windows firewall: open the TLS port yourself (the `firewall` command still opens 8080 and 5514).

## [1.10.0]

### Added
- Disk-space warnings: System health shows free space on the disk Kira runs from (`DISK_PATH` in `kira.env` points it at another disk, for example where PostgreSQL stores data) and raises a warning below 10% and an error below 5% with what to do about it. New "Low disk space" alert rule (threshold = percent free, default 10) delivers it by e-mail/webhook (migration 0035).

## [1.9.0]

### Added
- Watchlist & Devices page. Watchlist: add users, domains (subdomains included) or search keywords with a severity and note; a finding is raised when one shows up in the last 15 minutes, and a new "Watchlist hit" alert rule type delivers it by e-mail/webhook. Masked viewers see aliased user names.
- Devices: hardware (MAC) addresses learned from firewall logs (`src_mac` is now kept), with last IP, last user, first/last seen and an editable label. After the first day of tracking, a device that has not been seen before is flagged "new" and raises a "New device" finding (covered by the existing Behaviour anomaly alert rule). Migration 0034.

## [1.8.0]

### Added
- Firewalls & Users page: add firewalls/sites, assign the source addresses (IP or network) their logs come from, see last log time and 24 h volume per firewall. The collector reloads the list every 30 s, so adding a firewall needs no restart (migration 0033); sources added here are accepted even when `ALLOWED_SOURCES` is set, and `TENANT_MAP` keeps working.
- Per-user firewall access: limit a viewer to some firewalls. Their requests are pinned to the firewalls they are allowed (a request for another firewall gets 403, one without a firewall defaults to their first) and the firewall picker only lists theirs. Limitation: objects opened directly by their ID (for example a single alert rule) are not re-checked against the limit.
- Add and delete users from the page (previously API only).

## [1.7.0]

### Added
- API tokens (System page): create named tokens for scripts and integrations and send `Authorization: Bearer kira_...`. Read tokens are GET-only; write tokens act with their owner's role; optional expiry, last-used time, revoke at any time. Only a hash is stored, the secret is shown once, and tokens cannot manage tokens (migration 0032).
- Alert webhooks for Microsoft Teams (Adaptive Card, works with Teams Workflows and connector webhooks) and Zulip/Slack (incoming-webhook `text`); the webhook test button now sends the chosen format.

## [1.6.2]

### Added
- Destinations show who is talking: top user and source IP per destination, a "+N more" count, and a click-through list of every user/source address with ports and volume (user names are aliased for masked viewers).
- Destinations are named by network owner when reverse DNS says nothing (CDN and cloud addresses usually have no useful PTR): the address's AS organisation is looked up through Team Cymru's DNS service and mapped to an application and category (Google, Amazon AWS, Cloudflare, Meta, TikTok, PTCL, ...); unknown owners show their own name. Uses the system DNS resolver; `PTR_LOOKUP=false` turns off both lookups. Migration 0031 re-queues earlier unresolved addresses; unresolved ones are retried daily.

## [1.6.1]

### Fixed
- Destination labelling and the Destinations page found no traffic on real data (the event group is stored in lower case); the learner, reverse-DNS queue and report now read it correctly. Names appear for new traffic within a few minutes of the upgrade.

## [1.6.0]

### Added
- Traffic classification without DPI: firewall connections the firewall did not name get an application and category from (1) destination labels learned from web-filter lines (address + domain), reverse DNS of the busiest unlabelled public addresses and manual labels, then (2) a built-in port table (DNS, RDP, VPN, QUIC/HTTPS...). Inferred names are marked `classified_by` (`destination` or `port`) in the event attributes. Switches: `CLASSIFY_TRAFFIC` (default true) and `PTR_LOOKUP` (default true; it sends destination IPs to your DNS resolver, turn off if that is unwanted). Migration 0030 adds `ip_labels`.
- Destinations page (Security group): top destinations with traffic, ports, country and users, filter "only unidentified", and a Label button to name an address by hand (admin). API: `/api/v1/traffic/destinations`, `/api/v1/traffic/labels`.
- Custom reports are preconfigured from the report templates (one per template, disabled, no schedule); deleting one does not bring it back (migration 0029).
- New guided custom report dialog: pick a template, period, rows per section, format and e-mail recipients (chips); advanced filters stay optional. Saved reports keep their report type in sync with the chosen filters.

## [1.5.1]

### Fixed
- Search no longer reports "busy" while typing: global search and the log filters now run on Enter (or the Search button), one request at a time; requests queue for a few seconds instead of failing, and a slow query is stopped after 20-25 s.
- Search is much lighter: it matches a small key dictionary (`search_keys`, filled in the background after the upgrade) and totals only the matched keys, using one extra index on `hourly_activity` built without locking writes. Until the one-time fill finishes, the old method is used.
- Recent activity shows every page, not only the newest: Newer/Older buttons and a page-size choice (50-500). Paging uses the last event as a cursor (no OFFSET scans) and reads the existing raw window, so it adds no log storage. Auto-refresh only re-reads the newest page.
- Collapsed sidebar: icons keep their full size and stay centred, and the menu scrolls when it is taller than the window.
- Dialogs (custom reports, alert rules, schedules) scroll when taller than the screen; the custom report dialog is wider.

## [1.5.0]

### Added
- Security Center page: attack timeline (threat events per hour by detection type: IPS, anti-virus, ATP, WAF and others), top threats and sources, open findings by severity, and a destination map (bubble map by country).
- Detectors every 5 minutes, results stored as findings you can acknowledge (migration 0027): traffic spike per user (mean + 4 sigma of the last 14 days), new country, new host and unusual hours (from `hourly_activity` baselines, need about a week of history), brute-force logins and password spraying, port and host scans.
- Threat-intel indicators: paste IPs/domains (hosts-file, CSV and URL lines accepted) or import a feed URL; traffic to or from a listed IP or domain raises a high-severity finding.
- Alert rule conditions `anomaly`, `bruteforce`, `portscan` and `intel_match`, delivered through the existing e-mail/webhook notifications.
- New `threat_types` rollup dimension (log type of threat events); it fills from the upgrade onwards.

### Fixed
- Collector did not start on a database with a lot of history (Windows doctor: "ingest is not running", empty `ingest.err.log`). The catch-up hourly rollup ran before the syslog sockets were bound, took longer than the start script waited (20 s), and was killed every time. It now runs in the background, `start` waits up to 90 s, and `start`/`doctor` show both `ingest.out.log` (where the collector writes its log) and `ingest.err.log`.

### Notes
- Masked viewers see findings with subjects hidden and no attack sources.
- Feed import is manual; scheduled feed refresh and a real world-outline map are planned.

## [1.4.0]

### Added
- Search & Timeline page and a search box in the top bar: find any user, host, site, domain, application, category, firewall rule, country, subnet, threat or VPN user across up to 400 days. Opening a user shows a timeline (allowed/blocked over time), totals, browse time, top sites and top categories. Masked accounts cannot search user names or open timelines.
- The overview traffic chart is now a filled area chart like the live dashboards.

### Fixed
- Windows doctor: the "UDP receive errors" check compared the cumulative, system-wide Windows counter and reported false alarms (tens of millions since boot). It now reports only datagrams dropped during the 10-second test.
- A first `kira.ps1 start` could leave the collector dead (UDP 5514 not listening) until `doctor -Fix` started it again. The collector now retries its database connection for a minute instead of exiting, and `start` waits for the collector to answer, retries up to 3 times and prints the error log if it still fails.

## [1.3.0]

### Added
- Excel (XLSX) export for every report: a Summary sheet plus one sheet per table, numbers stay numeric. Available from the Reports page, scheduled reports and share links (migration 0026).

### Fixed
- Scheduled reports sent by e-mail attached PDF files as lossy text, which corrupted them; attachments are now sent as raw bytes.

## [1.2.0]

### Performance
- Minute-rollup SQL no longer re-evaluates site and user expressions for every dimension: a 5,000-row batch now writes in about 0.35 s instead of 2.7 s. 5,000 events/s sustained with no loss in the load test (previously about 2,000/s).

### Added
- `os_udp_drops` metric (Linux) and a System-tab diagnosis card when the OS drops syslog packets; the Windows doctor checks `netstat -s -p udp` receive errors.
- Slow-request log in the API (`SLOW_REQUEST_MS`, default 2000 ms).
- Per-step write timings at debug level in the collector.

## [1.1.0]

### Changed
- New enterprise layout: grouped left sidebar (Monitoring, Reporting, Investigation, Alerting, Administration), collapsible, with its own page for every dashboard; breadcrumb top bar; mobile off-canvas menu. Pages are linkable (`#/reports`).
- Alert rules, scheduled reports, custom reports, event explorer and data retention moved from the bottom of one long page to their own pages.
- Proper user menu in the top bar (account and password, theme, sign out) replacing the floating chip that overlapped content.
- Light theme (beta) switchable from the user menu; sidebar state and theme are remembered.
- Overview data is only fetched on the pages that need it.

## [1.0.1]

### Fixed
- UDP syslog socket now requests a large receive buffer (`UDP_RCVBUF_MB`, default 32; the effective size is logged and a warning shows if the OS caps it too low).
- Default ingest queue raised to 100,000 events (`QUEUE_CAPACITY`) so bursts are absorbed while a batch is being written.
- Default productivity guidelines now include more real Sophos categories (General Business, Computing & Internet, Web Hosting, Reference, CDNs, Advertisements).
- `scripts/loadtest.py` uses the current time so generated data shows up in reports.

## [1.0.0]

### Added
- **Report share links:** Reports tab > *Share link* creates an expiring (7 day) link to a PDF snapshot of the selected report; anyone with the link can open it without signing in. Masking is honoured; links can be revoked (`DELETE /api/v1/reports/share/{token}`), expired links are purged. Creation is audited.

### Security
- Updated `lettre` (0.11.24, SMTP injection/DoS advisories), `url` and `ctutils`; documented the remaining `chrono` advisory (no fix released).

## [0.9.0]

### Added
- Security headers on every response (CSP, frame denial, nosniff, referrer and permissions policy).
- Audit log viewer (System tab, administrators) and CSV export: `GET /api/v1/audit`.
- `scripts/loadtest.py` synthetic syslog load generator, `docs/security.md` (HTTPS reverse proxy, network, secrets).
- Informational CI job: `npm audit` and `cargo audit`.

## [0.8.0]

### Added
- **Disk spill:** if PostgreSQL is unavailable, batches are parked in `.runtime\spill` (cap `SPILL_MAX_MB`, default 500) and replayed automatically every 15 s; counters `spilled`, `replayed`, `spill_files_pending`.
- **Backups:** `kira.ps1 backup` (pg_dump, keeps the newest 14 in `.runtime\backups`) and `kira.ps1 restore -File <dump>`.
- **Prometheus:** `GET /metrics` with `Authorization: Bearer $METRICS_TOKEN` (disabled when the token is unset).
- **Privacy setting:** hide user names and IPs from non-admin viewers (stable aliases) in reports, live tabs and productivity; admins always see real names. `GET/PUT /api/v1/settings`.

## [0.7.0]

### Added
- Alert rules are evaluated on the per-minute rollups (cheap, independent of the 6-hour raw-event retention).
- New alert conditions: **no logs received** (collector/firewall silence), **single-user bandwidth**, **site visits** (`site:count`).
- Notifications: e-mail recipients per rule (uses `SMTP_*`), webhook format `json` or `text` (Zulip, Slack, Mattermost: `{"text": ...}`), and a **Test** button that sends a test through the rule's channels.
- Migration 0022 widens the alert condition constraint.
- `GET/PUT /api/v1/alerts/rules/{id}/notify`, `POST /api/v1/alerts/rules/{id}/test`.

## [0.6.0]

### Added
- **Internet searches** report: search terms decoded from Google, Bing, DuckDuckGo, Yahoo, Yandex, Baidu, Ecosia, Brave, Startpage, Ask and YouTube search URLs. KPIs, trend, top terms, users, engines and recent searches; optional user filter.
- **YouTube videos** report: video ids from watch, youtu.be, shorts, embed and live URLs with views, users, last seen and links.
- Both are stored in `web_searches` / `web_videos` (kept 90 days), available in the Reports tab, exports (PDF/CSV) and as scheduled reports.
- `doctor` waits for a freshly started collector before reporting the syslog port as closed.

### Notes
- URLs are only visible for HTTP, or HTTPS with SSL/TLS inspection enabled on the firewall.

## [0.5.4]

### Fixed
- `kira.env` inline comments (`ALLOWED_SOURCES=1.2.3.4   # note`) made the collector exit with "invalid CIDR" and receive no logs. `kira.ps1` now strips inline comments, the collector tolerates them, and the example file keeps comments on their own lines.
- `kira.ps1 doctor` reports an invalid ALLOWED_SOURCES from the ingest log; `doctor -Fix` no longer stops a healthy PostgreSQL, and `start` retries PostgreSQL once and prints its log on failure.

## [0.5.3]

### Added
- **System** tab and `GET /api/v1/system/health`: last event age, events per minute, collector counters and automatic diagnosis cards with command-line and GUI fix steps.
- `kira.ps1 doctor [-Fix]`: automatic troubleshooting for services, ports, firewall, network profile, counters, newest event, logs and disk space.
- `docs/troubleshooting.md`.

### Changed
- Dashboard is code-split (lazy tabs, separate charts chunk): no more large-chunk build warning.

## [0.5.2]

### Fixed
- A failing live/report rollup can no longer cause raw events to be dropped: rollups run in a savepoint and errors are logged without losing the batch.

## [0.5.1]

### Added
- Allowed and Blocked columns next to requests in top sites, users by browse time, categories, applications and users tables.
- KPI cards show the change versus the previous period of equal length (dashboard and PDF).
- Reports tab: custom date range, sortable columns, filter box, "show all", and click a user to open their User overview.

## [0.5.0]

### Added
- Summary reports built from long-term hourly rollups (`hourly_activity`, kept 400 days) instead of raw logs:
  executive summary, online productivity, user overview (per-user drill-down), users, allowed/blocked
  websites, security & threats, bandwidth, VPN, firewall policy, subnets, activity timeline.
- Each report has KPIs, trend chart and top-N tables (Top N 10-100). Export to a compact PDF (charts, data bars,
  typically 2-5 pages) or a sectioned CSV; `GET /api/v1/reports/summary`.
- New Reports tab in the dashboard with period (24h-90d), report type, user and Top N selectors.
- Minute rollups gained user-site, user-category, policy, country and subnet dimensions.

### Changed
- On-demand and scheduled reports of these types now use the summary engine (small files, any period up to 366 days).
- Raw detail reports are capped at 5,000 rows (was 100,000).

## [0.4.0]

### Added
- Site Clean: `sfos_site()` merges sub-domains into the registrable site and `sfos_is_noise_site()` removes ad,
  tracker, CDN and OS-update noise; cleaned `sites` are rolled up per minute.
- Productivity guidelines (category/application/site -> productive, neutral, unproductive) with defaults
  seeded per tenant; `GET/PUT/DELETE /api/v1/productivity/guidelines` (writes are admin-only).
- Browse time: minutes with web activity per user, and per site (`GET /api/v1/productivity/summary`).
- New Productivity tab: productivity split, browse time per user, cleaned top sites, guideline editor.

## [0.3.0]

### Added
- Per-minute rollups (`minute_rollups`, kept 7 days), maintained in the same transaction as event writes.
- `GET /api/v1/live/{bandwidth|productivity|security|vpn}?window=5..1440` minute-resolution API.
- Live tabs rebuilt: each shows its own data (bandwidth rate/peak/top users+apps, web requests/categories/sites,
  threat events/top threats+sources, active VPN tunnels/users/traffic), 5m/15m/1h/6h window, 15s refresh.

### Fixed
- Unknown `/api/*` routes now return 404 instead of the dashboard HTML; live tabs explain when the API is outdated.
- Release workflow no longer passes an empty argument to `gh release create`.

### Changed
- Live tabs no longer run the heavy raw-events dashboard query; tab refresh pauses while the page is hidden.

## [0.2.0]

### Added
- Dashboard login: local users, argon2 password hashes, server-side sessions, `admin` and `viewer` roles,
  login rate limiting, audit log, user management in the UI.
- Ingest pipeline: `DROP_NOISE` filter and IP-to-user resolution (`RESOLVE_USERS`).
- Native Windows install (`scripts/windows/kira.ps1`: build, init, start, stop, status, firewall, autostart).
- `scripts/replay-real-log.py` and `scripts/e2e-check.py` for testing with real Sophos syslog.
- Report subtypes migration, default report templates seeded per site.
- CI: Rust tests against Postgres, web build, Linux end-to-end, Windows end-to-end, clippy and fmt enforced.

### Fixed
- Custom reports could not be saved (empty cron rejected by a database constraint).
- On-demand PDF/CSV reports failed with HTTP 500.
- Scheduled and custom report filters were read but never applied.
- Subtype reports crashed CSV/PDF generation; PDF is now multi-page.
- CSV exports neutralise spreadsheet formula injection.
- Test fixtures were missing, which made CI fail from the start.

### Removed
- Docker files and `.kilo` planning notes (the product is installed natively).

## [0.1.0]

### Added
- Syslog collector, SFOS parser, Postgres storage with hourly partitions and rollups.
- Dashboards, event explorer with filters, CSV export, retention controls.
- Multi-tenant routing, report schedules and alert rules (first version).

[Unreleased]: https://github.com/testuser406/kira/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/testuser406/kira/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/testuser406/kira/releases/tag/v0.1.0
