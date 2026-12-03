# Fastvue side-by-side validation

1. Send the same syslog feed to Fastvue Reporter and Kira (mirror it on the firewall) for 7 days.
2. Export the same period and time zone from both as CSV: top users, top sites, safeguarding.
3. Run `scripts/compare-fastvue.py` (see `--help`). Example:

```sh
python3 scripts/compare-fastvue.py --compare sites "kira.csv#Top sites" fastvue-sites.csv
```

Acceptance: every difference is under 2%, or is recorded below with its reason (and an issue if it is a bug).

Note: sizes such as `1.2 GB` are rounded by the exporting tool and are read as 1024-based units. Export raw
bytes where possible.

## Results

Not run yet: needs a Fastvue trial or its exports. The script has only been tested on made-up CSV files, so
Fastvue's real column names may need `--key-column` / `--value-column`.
