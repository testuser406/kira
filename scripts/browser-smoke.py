#!/usr/bin/env python3
"""Open every dashboard page in a real browser and fail on script errors, server errors or empty pages.

  pip install playwright && playwright install chromium
  python3 scripts/browser-smoke.py --url http://127.0.0.1:8080 --user admin --password ...
"""
import argparse, sys
from playwright.sync_api import sync_playwright

PAGES = ["overview", "charts", "bandwidth", "productivity", "security", "vpn", "reports", "productivity_report", "schedules",
         "custom", "security_center", "safeguarding", "watch", "destinations", "urls", "search", "events", "alerts",
         "firewalls", "directory", "collab", "retention", "system"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8080")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", required=True)
    ap.add_argument("--shots", help="folder for screenshots (optional)")
    a = ap.parse_args()
    problems = []
    with sync_playwright() as p:
        b = p.chromium.launch()
        page = b.new_page(viewport={"width": 1400, "height": 1000})
        current = ["login"]
        page.on("pageerror", lambda e: problems.append(f"{current[0]}: script error: {e}"))
        page.on("console", lambda m: m.type == "error" and "favicon" not in m.text and "401" not in m.text and problems.append(f"{current[0]}: console: {m.text[:200]}"))
        page.on("response", lambda r: r.status >= 500 and problems.append(f"{current[0]}: HTTP {r.status} {r.url[-80:]}"))
        page.goto(a.url)
        page.fill('input[type="text"]', a.user)
        page.fill('input[type="password"]', a.password)
        page.keyboard.press("Enter")
        page.wait_for_selector("nav, aside", timeout=15000)
        for name in PAGES:
            current[0] = name
            page.goto(f"{a.url}/#/{name}")
            page.wait_for_timeout(1500)
            text = page.inner_text("body").strip()
            if len(text) < 60:
                problems.append(f"{name}: page looks empty")
            if "Something went wrong" in text or "Unexpected Application Error" in text:
                problems.append(f"{name}: error screen")
            if a.shots:
                page.screenshot(path=f"{a.shots}/{name}.png")
            print(f"ok   {name}" if not any(x.startswith(name + ":") for x in problems) else f"FAIL {name}")
        b.close()
    for x in problems:
        print("PROBLEM", x)
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
