# Disk space

Check what uses space on the **System** page (Database storage) or with `.\scripts\windows\kira.ps1 size`.

| Data | Kept | How to change |
|---|---|---|
| Raw events | 6 hours | `RETENTION_HOURS`, or the Data Retention page |
| Per-minute data | 7 days (per-user sites: 3) | fixed |
| Hourly report history | 400 days | Firewalls & Users page, "Keep report history for" |
| URL archive | 30 days | `URL_ARCHIVE_DAYS` (0 turns it off) |
| Searches, videos, AI use | 90 days | fixed |
| Report files and run history | 90 days | fixed |
| Backups kept | 14 | `BACKUP_KEEP` in kira.env |
| API summary table (`/api/v1/overview`, `/api/v1/top`) | 35 days | fixed |

A new install keeps growing until the history limit is reached. Deleting rows lets PostgreSQL reuse the space but does
not shrink the folder; `kira.ps1 compact` does (it stops Kira's apps while it runs and needs free space about the size
of the largest table).

Never delete files inside `.runtime\pgdata` (including `pg_wal`): it destroys the database. Safe to remove by hand:
old files in `.runtime\backups` (the newest 14 are kept automatically) once copied elsewhere.
