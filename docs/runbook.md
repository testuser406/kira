# Operations runbook

Windows commands use `.\scripts\windows\kira.ps1`, Linux uses `scripts/linux/kira.sh`. Both accept `status`, `start`, `stop`, `backup`, `size`.

## Daily (2 minutes)
1. System page: collector running, last log under 2 minutes old, no red hints.
2. Database storage: **days to full** is above 60.
3. Alerts page: the three seeded "Kira:" rules (disk space low, no logs received, collector not running) are enabled and have a webhook or e-mail target.

## Incidents

| Symptom | First checks | Fix |
|---|---|---|
| Alert "no logs received" | Is the firewall sending? (Sophos: Log settings > syslog server shows Kira's IP and port 5514.) Windows firewall rule `kira.ps1 firewall`. | If the collector is up but empty, run `status`; for UDP drops raise `UDP_RCVBUF_MB` or use TCP. |
| Alert "collector not running" | `status` shows the collector stopped; read the newest `.runtime/logs/ingest*.err.log`. | `stop` then `start`. If it crashes again, send the log tail. Logs sent while it was down over UDP are lost. |
| Alert "disk space low" | System > Database storage: which table is biggest? `.runtime/backups` size? | Move backups off the disk, lower `url_archive_days`, strip query strings. Never delete files inside `pgdata`. If full, free space first, then `start`. |
| Pages or reports slow | System page: CPU/RAM, queue depth; is a backup or `compact` running? | Wait for maintenance to end; check disk is SSD; see `troubleshooting.md`. |
| Cannot log in | Is the API up (`status`)? Is the system clock correct (SSO and 2FA need it)? | Another admin can set a new password (Users page, or `PUT /users/{id}/password`). Keep a second admin account for this. SSO users: check the IdP. |
| Update went wrong | `update` makes a backup first. | Windows: `kira.ps1 rollback` restores the old program files. Database: `restore FILE` from the backup taken just before. |

## Drills (do each once before relying on Kira)

**Restore drill (quarterly).** On a spare machine: install the same version, `restore <latest backup>`, start, and compare
the Overview totals for a past day with production. Time it; that is your recovery time.

**Upgrade drill.** Before upgrading production, restore the latest backup to the spare machine and run `update` there first.

**Channel.** Set `UPDATE_CHANNEL=stable` in `kira.env` (Windows): `update` then only offers releases that have been public for `UPDATE_SOAK_DAYS` (default 7) days.

## Backups
`backup-schedule HH:MM` creates a daily backup, `verify` checks the newest one is restorable, `BACKUP_KEEP` bounds the number kept.
A backup on the same disk does not survive disk failure; copy it elsewhere (`ARCHIVE_DIR`, S3, or your own backup tool).
