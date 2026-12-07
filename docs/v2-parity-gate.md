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
- [ ] Google Chat/Meet activity; M365 mail flow by external domain.
- [ ] Report templates per role; a form for per-recipient report scoping.
- [ ] Multi-collector (active/active) ingest; Parquet/S3 archive.
- [ ] A long soak test on production-like hardware (the "Soak test" workflow now runs it for any length; run it and record the result).
