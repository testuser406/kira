# Several collectors on one database

Use this when firewalls are in different sites or one machine cannot take all the syslog traffic.

1. Run one Kira database (PostgreSQL reachable from every collector) and one API.
2. On each extra machine run only `sfos-ingest` with the same `DATABASE_URL` and `DATABASE_PASSWORD`.
   Point each firewall at the nearest collector. Every collector listens on its own `SYSLOG_*_ADDR`.
3. Sources (firewalls) are managed on the Firewalls & Users page and are read by all collectors.

What is safe: every collector writes events and roll-ups with additive upserts, so two collectors never double count
what each one receives. Maintenance (pruning, roll-ups, archive export, S3 upload) runs on one collector at a time: a
Postgres advisory lock decides, and the others skip that round.

What it is not: a firewall must send to one collector at a time. Sending the same line to two collectors counts it
twice. For failover use `HA_STANDBY=true` (active/passive) instead.
Not tested against a real multi-site setup yet; a test in the repo checks the lock only.
