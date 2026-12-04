#!/usr/bin/env python3
"""Send firewall log lines over TCP at a steady rate and show what the collector counted.

  python3 scripts/soak-test.py fw1_samples.log --rate 10000 --seconds 60
"""
import argparse, json, socket, time, urllib.request


def metrics(url):
    with urllib.request.urlopen(url + "/metrics", timeout=10) as r:
        body = json.load(r)
    return body.get("metrics", body)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("file")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5514)
    ap.add_argument("--collector", default="http://127.0.0.1:8081")
    ap.add_argument("--rate", type=int, default=10000)
    ap.add_argument("--seconds", type=int, default=60)
    a = ap.parse_args()
    lines = [l for l in open(a.file, encoding="utf-8", errors="replace") if l.strip() and not l.startswith("#")]
    before, sent, step = metrics(a.collector), 0, a.rate // 10
    start = time.time()
    with socket.create_connection((a.host, a.port)) as s:
        for tick in range(a.seconds * 10):
            s.sendall("".join(lines[(sent + i) % len(lines)] for i in range(step)).encode())
            sent += step
            time.sleep(max(0.0, start + (tick + 1) / 10 - time.time()))
    elapsed = time.time() - start
    time.sleep(10)
    after = metrics(a.collector)
    print(f"sent {sent} lines in {elapsed:.1f} s ({sent / elapsed:.0f}/s)")
    for key in sorted(after):
        if isinstance(after[key], int) and after[key] != before.get(key):
            print(f"  {key}: +{after[key] - before.get(key, 0)}")


if __name__ == "__main__":
    main()
