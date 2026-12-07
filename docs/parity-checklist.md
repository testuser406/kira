# Feature parity checklist (Kira vs Fastvue Reporter for Sophos)

"Built" = in the product and covered by automated tests with sample data. "Verified" = checked against real firewall
data or a real Fastvue run. Nothing is marked Verified yet: that needs the owner's data (see `v2-parity-gate.md`).

| Area | Built | Verified | Notes |
|---|---|---|---|
| Top users / sites / categories / applications | yes | no | rollups, 13 report types with deltas |
| Productivity, Site Clean, browse time | yes | no | |
| Safeguarding keywords and risk score | yes | no | keyword library, per-user profile |
| Searches, YouTube, AI tool use | yes | no | |
| Scheduled reports by e-mail (PDF, XLSX, CSV) | yes | no | runs in CI; real SMTP not tested |
| Per-recipient department reports | yes | no | |
| Alerts (e-mail, webhook, chat) | yes | no | |
| Live per-minute dashboards, Charts page | yes | no | |
| Global search, user timeline, traffic log | yes | no | |
| Users and groups from AD / Entra / Google / CSV | yes | no | network flows mocked |
| User mapping from logon, DHCP, RADIUS | yes | no | sample lines only |
| Several firewalls, per-firewall access and history | yes | no | |
| Roles, SSO (OIDC), 2FA, API tokens, audit log | yes | no | |
| Other vendors (FortiGate, Palo Alto, pfSense, ASA) | yes | no | synthetic logs only |
| Runs on Windows and Linux | yes | partly | CI installs both end to end; no long production run |
| Disk use under control | yes | no | storage page, size/compact, retention settings |

## How to close the gaps
1. Send real logs safely: `python3 scripts/sanitize-log.py real.log -o safe.log`, read `safe.log`, then share it.
2. Run Fastvue and Kira side by side for 7 days and compare with `scripts/compare-fastvue.py` (`fastvue-validation.md`).
3. Run the "Soak test" workflow in GitHub Actions (Actions, Soak test, Run workflow) for an hour or more.
4. `python3 scripts/browser-smoke.py --password ...` opens every page in a real browser (also runs in CI).
