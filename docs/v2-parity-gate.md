# v2.0 parity gate

Version 2.0 is not released. It needs all of the following and the owner's sign-off.

## Needs the owner's data, accounts or machines
- [ ] Fastvue side-by-side run (7 days, same feed), see `fastvue-validation.md`.
- [ ] Real sanitised logs (use `scripts/sanitize-log.py` first) for FortiGate, Palo Alto, pfSense/OPNsense and Cisco ASA (fixtures are synthetic).
- [ ] Microsoft 365 / Entra test tenant: directory sync, SSO, usage reports, volume alert.
- [ ] Google Workspace test tenant: directory sync, e-mail usage.
- [ ] Windows server: `kira.ps1 service` across a reboot, and an update from a published release.
- [ ] Domain controller, DHCP and RADIUS sending identity events.

## Planned but not built (build or drop)
- [ ] MSI or code-signed installer (needs a signing certificate).
- Dropped for now: M365 mail by external domain (Graph usage reports have no per-domain data; it needs the Exchange message trace), e-mail/chat content checks (privacy and legal review first), Parquet export (large dependency; CSV and S3 archive cover it).
- [ ] Google Chat/Meet activity (needs a Google test tenant to build against).
- [ ] Report templates per role; a form for per-recipient report scoping.
- [x] Multi-collector ingest (`multi-collector.md`) and S3 archive (`archive-s3.md`): built, not tried with real sites or a real bucket.
- [ ] A long soak test on production-like hardware (the "Soak test" workflow now runs it for any length; run it and record the result).
