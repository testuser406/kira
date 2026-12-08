# Upgrade guide (to 1.33 from 1.26 or later)

Windows: `.\scripts\windows\kira.ps1 update`. It backs up the database, installs the latest release and keeps
`kira.env`. `.\scripts\windows\kira.ps1 rollback` restores the previous program files, not the database; to return the
data too, use `kira.ps1 restore -File <backup>`. Running an older version against an upgraded database is not tested.

Database migrations (0044-0047) run by themselves at start.

| Version | What to check after upgrading |
|---|---|
| 1.28 | Identity events are off. Set `IDENTITY_EVENTS=true` only if syslog senders are restricted. |
| 1.29 | SSO now checks ID token signatures (RS256/ES256). Test an SSO sign-in and keep a local admin account. Accounts lock after 10 failed sign-ins (`LOGIN_LOCKOUT_ATTEMPTS`). |
| 1.32 | Optional PDF branding: `REPORT_BRAND_NAME`, `REPORT_BRAND_COLOR`, `REPORT_LOGO_JPEG`. |
| 1.33 | History per firewall is optional; without it the limit stays 400 days. |

There is no 1.31.0 download: its release run was cancelled by the next push. Its changes are in 1.32.0.

See also `runbook.md` (restore and upgrade drills, `UPDATE_CHANNEL=stable`) and `sizing.md`. Linux `kira.sh update` now takes a backup before pulling and stops if the backup fails.
