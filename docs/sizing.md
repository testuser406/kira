# Sizing guide

Use this to estimate disk, RAM and CPU before you go live, then **replace the estimates with your own numbers** from
System > Database storage (it shows per-table size, growth per day and days until the disk is full).

## What is stored, and for how long

| Layer | Default retention | Grows with |
|---|---|---|
| Raw `events` (hourly partitions) | about 6 hours | log lines per second |
| `minute_rollups` | 7 days (35 days for `event_rollups`) | distinct users x sites x categories per minute |
| `hourly_activity` | 400 days | distinct users x sites per hour |
| `url_archive` | 30 days (`url_archive_days`) | distinct URLs per day (strip the query string to shrink it) |
| `audit_log` | 400 days (`AUDIT_RETENTION_DAYS`) | admin actions |

Raw events measured about 540 bytes per event including indexes (one controlled run, see `capacity-and-storage.md`).
Raw events are short-lived, so they cost a **fixed** amount: `lines/s x 21,600 s x 540 B`. At 500 lines/s that is about 5.8 GB at the peak
of the window. The long-lived layers are what grow day by day, and they depend on how many different users and sites you have, not on raw line volume.

## Rules of thumb (starting points, not guarantees)

| Size | Lines/s (average) | RAM | CPU | Disk to start with |
|---|---|---|---|---|
| Small (1 firewall, up to 200 users) | up to 100 | 4 GB | 2 cores | 100 GB SSD |
| Medium (up to 5 firewalls, 1,000 users) | 100 - 1,000 | 8-16 GB | 4 cores | 250-500 GB SSD |
| Large (many firewalls, 5,000+ users) | 1,000+ | 32 GB+ | 8+ cores | 1 TB+ NVMe, think about `multi-collector.md` |

Use an SSD. Reports and search read rollups with random access; a spinning disk is the usual cause of slow pages.

## How to size your own site in 3 steps

1. Run Kira for 7 days with the real firewall. Open System > Database storage.
2. Read **growth per day** after day 7 (rollups have reached their steady state by then). Disk needed = `(table sizes at day 7) + (hourly_activity growth x 400)`, plus 30% headroom and room for backups (each backup is roughly the database size, compressed).
3. Set the `disk_low` alert (seeded at 10% free) and watch **days to full**. If it is under 60, shorten retention (`url_archive_days`, `AUDIT_RETENTION_DAYS`), strip URL query strings, or add disk.

## Keeping it small

- `url_archive_strip_query = true` removes query strings from archived URLs (biggest saving for most sites).
- Lower `url_archive_days` if you do not need old URL history.
- Run `kira.ps1 compact` / `kira.sh compact` only when there is a lot of free space: it needs about the size of the largest table.
- Move backups to another disk or machine (`BACKUP_KEEP`, `ARCHIVE_DIR`, S3 in `archive-s3.md`).
