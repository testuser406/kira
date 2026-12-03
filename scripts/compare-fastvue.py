#!/usr/bin/env python3
"""Compare Kira and Fastvue Reporter CSV exports for the same period and syslog feed.

  python3 scripts/compare-fastvue.py \\
      --compare users "kira-exec.csv#Top users by browse time" fastvue-users.csv \\
      --compare sites "kira-exec.csv#Top sites" fastvue-sites.csv

`file.csv#Title` picks one section of a multi-section Kira export. Use --metric to choose what is compared
(traffic, requests, blocked, time). Column names are guessed; override with --key-column / --value-column.
Exit code 0: every compared row is within --threshold percent. 1: differences (each one needs a fix or a
documented reason). 2: a file could not be read.
"""
import argparse
import csv
import re
import sys

KEY_COLUMNS = {
    "users": ["user", "username", "user name", "user_key"],
    "sites": ["site", "website", "domain", "site name"],
    "safeguarding": ["user", "username", "user name", "keyword", "category"],
}
VALUE_COLUMNS = {
    "traffic": ["traffic", "bytes", "bandwidth", "size", "total size", "total traffic", "download size"],
    "requests": ["requests", "events", "hits", "count", "searches", "matches"],
    "blocked": ["blocked", "blocked requests", "denied"],
    "time": ["active time", "browsing time", "browse time", "time"],
}
UNITS = {"": 1, "b": 1, "bytes": 1, "kb": 1024, "mb": 1024**2, "gb": 1024**3, "tb": 1024**4}


def number(text, metric):
    """'1,234', '1.5 GB' or (time) 'hh:mm:ss' -> float. Time is returned in minutes."""
    t = text.strip().replace(",", "")
    if metric == "time" and ":" in t:
        parts = [float(p) for p in t.split(":")]
        h, m, s = [0.0] * (3 - len(parts)) + parts
        return h * 60 + m + s / 60
    match = re.fullmatch(r"([0-9]*\.?[0-9]+)\s*([a-zA-Z]*)", t)
    if not match or match.group(2).lower() not in UNITS:
        raise ValueError(f"not a number: {text!r}")
    return float(match.group(1)) * UNITS[match.group(2).lower()]


def normalise(key, kind):
    k = key.strip().lstrip("'").lower()
    if kind == "users":
        k = k.rsplit("\\", 1)[-1].split("@", 1)[0]
    if kind == "sites":
        k = re.sub(r"^https?://", "", k).split("/", 1)[0].removeprefix("www.")
    return k


def load(spec, kind, metric, key_column=None, value_column=None):
    path, _, section = spec.partition("#")
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = list(csv.reader(f))
    if section:
        for i, row in enumerate(rows):
            if row == [section]:
                rows = rows[i + 1 :]
                break
        else:
            raise ValueError(f"{path}: no section titled {section!r}")
    keys = [key_column.lower()] if key_column else KEY_COLUMNS[kind]
    values = [value_column.lower()] if value_column else VALUE_COLUMNS[metric]
    for i, row in enumerate(rows):
        header = [c.strip().lower() for c in row]
        k = next((header.index(n) for n in keys if n in header), None)
        v = next((header.index(n) for n in values if n in header), None)
        if k is None or v is None or k == v:
            continue
        data = {}
        for r in rows[i + 1 :]:
            if len(r) <= max(k, v):  # blank line ends a section
                break
            name = normalise(r[k], kind)
            data[name] = data.get(name, 0.0) + number(r[v], metric)
        if not data:
            raise ValueError(f"{spec}: header found but no rows")
        return data
    raise ValueError(f"{spec}: no header with a key column {keys} and a value column {values}")


def diff(kira, fastvue, top, threshold):
    """Rows (key, kira, fastvue, percent, ok) for the top keys of either side."""
    def ranked(d):
        return sorted(d, key=lambda k: (-d[k], k))[:top]

    out = []
    for key in dict.fromkeys(ranked(fastvue) + ranked(kira)):
        k, f = kira.get(key), fastvue.get(key)
        if k is None or f is None:
            pct = 100.0
        else:
            pct = abs(k - f) / f * 100 if f else (0.0 if not k else 100.0)
        out.append((key, k, f, pct, pct <= threshold))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--compare", nargs=3, action="append", required=True, metavar=("KIND", "KIRA_CSV", "FASTVUE_CSV"),
                    help=f"KIND is one of {', '.join(KEY_COLUMNS)}; repeatable")
    ap.add_argument("--metric", choices=VALUE_COLUMNS, default="traffic")
    ap.add_argument("--key-column")
    ap.add_argument("--value-column")
    ap.add_argument("--top", type=int, default=20)
    ap.add_argument("--threshold", type=float, default=2.0, help="allowed difference in percent")
    args = ap.parse_args(argv)

    show = lambda v: "missing" if v is None else f"{v:,.0f}"
    failed = 0
    for kind, kira_spec, fastvue_spec in args.compare:
        if kind not in KEY_COLUMNS:
            ap.error(f"unknown kind {kind!r}")
        try:
            kira, fastvue = (load(s, kind, args.metric, args.key_column, args.value_column)
                             for s in (kira_spec, fastvue_spec))
        except (OSError, ValueError) as err:
            print(f"error: {err}", file=sys.stderr)
            return 2
        rows = diff(kira, fastvue, args.top, args.threshold)
        bad = [r for r in rows if not r[4]]
        total_k, total_f = sum(kira.values()), sum(fastvue.values())
        total_pct = abs(total_k - total_f) / total_f * 100 if total_f else (0.0 if not total_k else 100.0)
        print(f"\n## {kind} ({args.metric}): {len(rows) - len(bad)}/{len(rows)} within {args.threshold}%")
        print(f"total of exported rows: Kira {show(total_k)} | Fastvue {show(total_f)} | diff {total_pct:.1f}%")
        for key, k, f, pct, _ in bad:
            print(f"  {key}: Kira {show(k)} | Fastvue {show(f)} | diff {pct:.1f}%")
        failed += len(bad) + (total_pct > args.threshold)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
