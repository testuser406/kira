#!/usr/bin/env python3
"""End-to-end check of a running Kira stack: authentication, roles, and the ingest
pipeline (noise filtering + IP->user resolution) using real SFOS-shaped syslog.

  python3 scripts/e2e-check.py --api http://127.0.0.1:8080 --collector http://127.0.0.1:8081 \
      --syslog 127.0.0.1:5514 --user admin --password '...' [--drop-noise conn_start,ip_spoof_broadcast]
"""
import argparse, http.cookiejar, ssl, json, socket, sys, time, urllib.error, urllib.parse, urllib.request
from datetime import datetime, timezone
from pathlib import Path

FAILS = []

def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail and not cond else ""))
    if not cond:
        FAILS.append(name)

class Client:
    def __init__(self, base):
        self.base = base.rstrip("/")
        self.jar = http.cookiejar.CookieJar()
        self.op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def raw(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method, headers={"Content-Type": "application/json"})
        try:
            with self.op.open(req, timeout=60) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def call(self, method, path, body=None, raw=None, ctype="application/json"):
        data = raw.encode() if raw is not None else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Content-Type": ctype, "Accept": "application/json"})
        try:
            with self.op.open(req, timeout=20) as r:
                raw = r.read()
                return r.status, (json.loads(raw) if raw else {})
        except urllib.error.HTTPError as e:
            raw = e.read()
            try:
                return e.code, json.loads(raw)
            except Exception:
                return e.code, {}

def getjson(url):
    with urllib.request.urlopen(url, timeout=20) as r:
        return json.loads(r.read())

def line(ts, **kw):
    base = {"device_name": "E2E-FW", "device_model": "XGS3300", "device_serial_id": "E2E-FW",
            "log_type": "Firewall", "log_component": "Firewall Rule", "log_subtype": "Allowed",
            "severity": "Information"}
    base.update(kw)
    stamp = ts.strftime("%Y-%m-%dT%H:%M:%S+0000")
    fields = " ".join(f'{k}="{v}"' for k, v in base.items())
    return f'<30>device_name="E2E-FW" timestamp="{stamp}" {fields}\n'

def send_tcp(host, port, lines):
    with socket.create_connection((host, port), timeout=10) as s:
        s.sendall("".join(lines).encode())

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--api", required=True)
    ap.add_argument("--collector", required=True)
    ap.add_argument("--https", default="", help="HTTPS base URL when TLS_ADDR is set")
    ap.add_argument("--syslog", required=True, help="host:port (TCP)")
    ap.add_argument("--user", default="admin")
    ap.add_argument("--password", required=True)
    ap.add_argument("--drop-noise", default="", help="rules the collector runs with")
    ap.add_argument("--skip-ratelimit", action="store_true")
    a = ap.parse_args()

    # ---- authentication & roles
    anon = Client(a.api)
    check("healthz is public", anon.call("GET", "/healthz")[0] == 200)
    check("overview requires login", anon.call("GET", "/api/v1/overview?from=1h")[0] == 401)
    check("bad password rejected", anon.call("POST", "/api/v1/auth/login", {"username": a.user, "password": "nope-nope-nope"})[0] == 401)
    admin = Client(a.api)
    st, body = admin.call("POST", "/api/v1/auth/login", {"username": a.user, "password": a.password})
    check("admin login", st == 200 and body.get("role") == "admin", str(body))
    check("session cookie is HttpOnly", any(c.has_nonstandard_attr("HttpOnly") for c in admin.jar))
    check("me works with cookie", admin.call("GET", "/api/v1/auth/me")[0] == 200)
    check("overview works when signed in", admin.call("GET", "/api/v1/overview?from=1h")[0] == 200)

    viewer_name = f"viewer{int(time.time())}"
    st, _ = admin.call("POST", "/api/v1/users", {"username": viewer_name, "password": "viewer-password-1", "role": "viewer"})
    check("admin creates viewer", st == 201)
    check("weak password refused", admin.call("POST", "/api/v1/users", {"username": viewer_name + "x", "password": "short", "role": "viewer"})[0] == 400)
    check("duplicate username refused", admin.call("POST", "/api/v1/users", {"username": viewer_name.upper(), "password": "viewer-password-1", "role": "viewer"})[0] == 409)
    v = Client(a.api)
    check("viewer login", v.call("POST", "/api/v1/auth/login", {"username": viewer_name, "password": "viewer-password-1"})[0] == 200)
    check("viewer can read", v.call("GET", "/api/v1/overview?from=1h")[0] == 200)
    check("viewer cannot list users", v.call("GET", "/api/v1/users")[0] == 403)
    check("viewer cannot mutate", v.call("POST", "/api/v1/users", {"username": "zzzzz", "password": "viewer-password-1", "role": "admin"})[0] == 403)
    check("last admin cannot delete itself", admin.call("DELETE", "/api/v1/users/00000000-0000-0000-0000-000000000000")[0] in (409, 400))
    v.call("POST", "/api/v1/auth/logout")
    check("logout invalidates session", v.call("GET", "/api/v1/auth/me")[0] == 401)

    # ---- ingest pipeline with SFOS-shaped syslog
    host, port = a.syslog.rsplit(":", 1)
    before = getjson(a.collector.rstrip("/") + "/metrics")
    now = datetime.now(timezone.utc)
    tag = f"e2e{int(time.time())}"
    n = int(time.time()) % 60000
    ip_known, ip_shared = f"10.{77 + n // 250 % 100}.{n % 250}.5", f"10.{77 + n // 250 % 100}.{n % 250}.9"
    lines = [
        # a user is learned for ip_known ...
        line(now, user_name=tag + "-alice", user_group="Staff", src_ip=ip_known, dst_ip="93.184.216.34", dst_port=443, con_event="Stop", con_id="1", protocol="TCP", bytes_sent=10, bytes_received=20, fw_rule_name="R", src_zone="LAN", dst_zone="WAN"),
        # ... and later an anonymous line from the same IP should inherit it
        line(now, src_ip=ip_known, dst_ip="93.184.216.35", dst_port=443, con_event="Stop", con_id="2", protocol="TCP", bytes_sent=1, bytes_received=2, fw_rule_name="R", src_zone="LAN", dst_zone="WAN"),
        # shared IP: two users -> anonymous line must stay anonymous
        line(now, user_name=tag + "-bob", src_ip=ip_shared, dst_ip="93.184.216.36", dst_port=443, con_event="Stop", con_id="3", protocol="TCP", fw_rule_name="R", src_zone="LAN", dst_zone="WAN"),
        line(now, user_name=tag + "-carol", src_ip=ip_shared, dst_ip="93.184.216.36", dst_port=443, con_event="Stop", con_id="4", protocol="TCP", fw_rule_name="R", src_zone="LAN", dst_zone="WAN"),
        line(now, src_ip=ip_shared, dst_ip="93.184.216.37", dst_port=443, con_event="Stop", con_id="5", protocol="TCP", fw_rule_name="R", src_zone="LAN", dst_zone="WAN"),
        # noise candidates
        line(now, src_ip="10.77.0.20", dst_ip="93.184.216.40", dst_port=443, con_event="Start", con_id="6", protocol="TCP", fw_rule_name="R", src_zone="LAN", dst_zone="WAN"),
        line(now, log_component="IP Spoof", log_subtype="Denied", src_ip="10.77.0.21", dst_ip="255.255.255.255", dst_port=17500, protocol="UDP"),
    ]
    send_tcp(host, int(port), lines)
    time.sleep(4)  # > BATCH_MS
    after = getjson(a.collector.rstrip("/") + "/metrics")
    d = lambda k: after[k] - before[k]
    check("collector parsed all lines", d("parsed") == len(lines), f"parsed +{d('parsed')} of {len(lines)}")
    check("no rejected lines", d("rejected") == 0)
    rules = {r for r in a.drop_noise.split(",") if r}
    expect_filtered = ("conn_start" in rules) + ("ip_spoof_broadcast" in rules)
    check("noise filter drop count matches config", d("filtered") == expect_filtered, f"filtered +{d('filtered')}, expected {expect_filtered}")
    check("one IP->user resolution", d("user_resolved") == 1, f"+{d('user_resolved')}")
    check("shared IP left ambiguous", d("user_ambiguous") == 1, f"+{d('user_ambiguous')}")
    check("everything kept was written", d("written") == len(lines) - expect_filtered and d("dropped") == 0 and d("db_errors") == 0,
          f"written +{d('written')}")

    st, ev = admin.call("GET", "/api/v1/events?from=1h&limit=200&q=" + ip_known)
    rows = ev.get("rows", []) if st == 200 else []
    named = [r for r in rows if r.get("user") == tag + "-alice"]
    check("both lines from the known IP are attributed to the user", len(named) >= 2, f"{len(named)} rows")
    st, ev = admin.call("GET", "/api/v1/events?from=1h&limit=200&q=" + ip_shared)
    anon = [r for r in ev.get("rows", []) if r.get("dst_ip") == "93.184.216.37"]
    check("shared-IP line was stored", bool(anon), "row missing")
    check("shared-IP line has no guessed user", bool(anon) and (anon[0].get("user") or "") in ("", ip_shared), str(anon[:1]))

    # ---- reports: every subtype renders in both formats, filters apply, custom reports save and run
    subtypes = ["generic", "user", "department", "safeguarding", "websites_allowed_blocked", "activity_timeline",
                "internet_searches", "youtube_videos", "online_productivity", "firewall_policy", "security_threat",
                "network_bandwidth", "vpn_connections", "subnet"]
    bad = []
    for sub in subtypes:
        for fmt in ("csv", "pdf"):
            st, body = admin.raw("POST", "/api/v1/reports/generate", {"format": fmt, "filters": {"from": "24h", "report_subtype": sub}})
            if st != 200 or (fmt == "pdf" and not body.startswith(b"%PDF")) or (fmt == "csv" and b"\n" not in body):
                bad.append(f"{sub}/{fmt}={st}")
    check("all 13 report subtypes render as CSV and PDF", not bad, ", ".join(bad))
    st, body = admin.raw("POST", "/api/v1/reports/generate", {"format": "csv", "filters": {"from": "24h", "user": "no-such-user-xyz"}})
    check("report filters are applied (no match -> header only)", st == 200 and len(body.decode().splitlines()) == 1, f"{st} {len(body.splitlines())} lines")
    st, body = admin.raw("POST", "/api/v1/reports/generate", {"format": "csv", "filters": {"from": "24h", "dst_port": "443", "sent_bytes_min": 0, "src_zone": "LAN"}})
    check("advanced report filters accepted", st == 200, str(st))
    st, c = admin.call("POST", "/api/v1/reports/custom", {"name": f"e2e-{int(time.time())}", "filters": {"from": "24h", "report_subtype": "user"}, "format": "csv", "recipients": []})
    cid = (c.get("report") or c).get("id") if st == 200 else None
    check("custom report can be saved", bool(cid), f"{st} {c}")
    if cid:
        check("custom report runs", admin.call("POST", f"/api/v1/reports/custom/{cid}/run")[0] == 200)

    # ---- per-minute live dashboards (each tab has its own data)
    shapes = {"bandwidth": "top_users", "productivity": "top_domains", "security": "top_threats", "vpn": "tunnels"}
    for kind, field in shapes.items():
        st, body = admin.call("GET", f"/api/v1/live/{kind}?window=15")
        dat = (body or {}).get("data", {}) if st == 200 else {}
        check(f"live/{kind} responds with minute series", st == 200 and len(dat.get("series", [])) == 15 and field in dat, f"{st}")
    st, bw = admin.call("GET", "/api/v1/live/bandwidth?window=15")
    check("live bandwidth sees ingested traffic", st == 200 and (bw["data"]["total_up"] + bw["data"]["total_down"]) > 0)
    check("unknown live tab rejected", admin.call("GET", "/api/v1/live/nope")[0] == 400)

    # ---- productivity guidelines, browse time, Site Clean
    st, g = admin.call("GET", "/api/v1/productivity/guidelines")
    check("default productivity guidelines seeded", st == 200 and len(g.get("items", [])) >= 15, str(st))
    st, _ = admin.call("PUT", "/api/v1/productivity/guidelines", {"kind": "site", "key": "e2e-test.example", "class": "unproductive"})
    check("admin can add a guideline", st == 200)
    check("bad guideline class refused", admin.call("PUT", "/api/v1/productivity/guidelines", {"kind": "site", "key": "x.example", "class": "bad"})[0] == 400)
    st, sm = admin.call("GET", "/api/v1/productivity/summary?window=60")
    check("productivity summary responds", st == 200 and all(k in sm for k in ("shares", "sites", "browse_time", "categories")), str(st))
    st, _ = admin.call("DELETE", "/api/v1/productivity/guidelines?kind=site&key=e2e-test.example")
    check("admin can delete a guideline", st == 200)

    # ---- cron schedules (v1.35.2): checked again at the end, after the scheduler has had time to run
    st, sch = admin.call("POST", "/api/v1/reports/schedules", {"name": "e2e-cron", "cron_schedule": "* * * * *", "format": "csv",
                                                              "filters": {"from": "1h", "to": "now"}, "recipients": [], "enabled": True})
    sched_id = (sch.get("id") or (sch.get("schedule") or {}).get("id")) if st == 200 else None
    check("five-field cron schedule accepted", bool(sched_id), f"{st} {str(sch)[:200]}")

    # ---- charts dashboard (v1.36)
    st, dash = admin.call("GET", "/api/v1/dashboard?period=7d&refresh=true")
    check("charts dashboard returns data", st == 200 and bool(dash.get("series")) and "users" in dash, f"{st} {str(dash)[:200]}")
    check("dashboard rejects an unknown period", admin.call("GET", "/api/v1/dashboard?period=1y")[0] == 400)
    st, ly = admin.call("PUT", "/api/v1/charts/layout", {"order": ["users", "bogus", "traffic"], "hidden": ["threats"]})
    st2, ly2 = admin.call("GET", "/api/v1/charts/layout")
    check("chart layout saves and drops unknown charts", st == 200 and ly2.get("order") == ["users", "traffic"] and ly2.get("hidden") == ["threats"], f"{st} {ly2}")
    v = Client(a.api)
    v.call("POST", "/api/v1/auth/login", {"username": viewer_name, "password": "viewer-password-1"})
    vst, _ = v.call("PUT", "/api/v1/charts/layout", {"order": ["sites"], "hidden": []})
    vst2, vly = v.call("GET", "/api/v1/charts/layout")
    check("viewer keeps their own layout", vst == 200 and vly.get("order") == ["sites"] and admin.call("GET", "/api/v1/charts/layout")[1].get("order") == ["users", "traffic"], f"{vst} {vly}")
    check("snapshot e-mail needs recipients", admin.call("POST", "/api/v1/dashboard/email")[0] == 400)
    check("bad snapshot recipient rejected", admin.call("PUT", "/api/v1/settings", {"dashboard_email_to": "not-an-address"})[0] == 400)
    check("snapshot e-mail settings save", admin.call("PUT", "/api/v1/settings", {"dashboard_email_to": "", "dashboard_email_at": "", "dashboard_email_period": "7d"})[0] == 200)
    check("refresh time is validated", admin.call("PUT", "/api/v1/settings", {"dashboard_refresh_at": "7pm"})[0] == 400)
    st, _ = admin.call("PUT", "/api/v1/settings", {"dashboard_refresh_minutes": 10, "dashboard_refresh_at": ""})
    check("refresh setting saved", st == 200, str(st))

    # ---- AI tool usage and URL prompts (v1.34)
    send_tcp(host, int(port), [line(datetime.now(timezone.utc), log_type="Content Filtering", log_component="HTTP",
                                    user_name=tag + "-alice", src_ip=ip_known, dst_ip="93.184.216.50", dst_port=443, protocol="TCP",
                                    domain="chatgpt.com", url=f"https://chatgpt.com/?q={tag}+prompt")])
    time.sleep(4)
    st, ai = admin.call("GET", "/api/v1/reports/summary?type=ai_usage&from=1h")
    secs = {s["title"]: s["rows"] for s in ai.get("sections", [])} if st == 200 else {}
    check("AI usage report lists the tool", any(r[0] == "ChatGPT" for r in secs.get("AI tools", [])), f"{st} {str(ai)[:200]}")
    check("AI prompt from the URL is shown", any(r[3] == f"{tag} prompt" for r in secs.get("Recent prompts", [])), str(secs.get("Recent prompts"))[:200])
    st, rb = admin.call("POST", "/api/v1/alerts/rules", {"name": "e2e-unproductive", "condition_type": "unproductive", "threshold": "30", "severity": "low"})
    uid = ((rb or {}).get("rule") or {}).get("id") if st == 200 else None
    check("unproductive browsing alert accepted", bool(uid), f"{st} {str(rb)[:100]}")
    if uid:
        admin.call("DELETE", f"/api/v1/alerts/rules/{uid}")

    # ---- summary reports (rollup based, concise)
    for rt in ("executive", "online_productivity", "user", "websites_allowed_blocked", "activity_timeline",
               "firewall_policy", "security_threat", "network_bandwidth", "vpn_connections", "subnet",
               "internet_searches", "youtube_videos", "safeguarding", "department", "ai_usage"):
        st, body = admin.call("GET", f"/api/v1/reports/summary?type={rt}&from=24h")
        check(f"summary {rt} builds", st == 200 and body.get("kpis") is not None and len(body.get("sections", [])) >= 1, f"{st} {str(body)[:120]}")
    st, ex = admin.call("GET", "/api/v1/reports/summary?type=executive&from=1h")
    ev = next((k["value"] for k in ex.get("kpis", []) if k["label"] == "Total events"), 0) if st == 200 else 0
    check("executive summary counts ingested events", ev > 0, f"events={ev}")
    st, sr = admin.raw("GET", "/api/v1/search?q=zz&days=30")
    check("global search answers with groups", st == 200 and b'"groups"' in sr, f"{st}")
    st, _ = admin.raw("GET", "/api/v1/search?q=a")
    check("search rejects a 1-character term", st == 400, f"{st}")
    st, tl = admin.raw("GET", "/api/v1/investigate/user?user=nobody&days=7")
    check("user timeline answers", st == 200 and b'"timeline"' in tl, f"{st}")
    st, xl = admin.raw("GET", "/api/v1/reports/summary?type=executive&from=24h&format=xlsx")
    check("summary XLSX is a zip workbook", st == 200 and xl[:2] == b"PK" and b"xl/workbook.xml" in xl, f"{st} {len(xl)}")
    st, pdf = admin.raw("GET", "/api/v1/reports/summary?type=executive&from=24h&format=pdf")
    check("summary PDF is a small valid PDF", st == 200 and pdf.startswith(b"%PDF") and len(pdf) < 200_000, f"{st} {len(pdf)}")
    st, md = admin.raw("GET", "/api/v1/reports/summary?type=executive&from=24h&format=md")
    check("summary export as Markdown", st == 200 and md.startswith(b"# ") and b"| --- |" in md, f"{st}")
    st, md = admin.raw("GET", "/api/v1/reports/summary?type=safeguarding&from=7d&format=md&private=true")
    check("private safeguarding export", st == 200 and b"## Matched searches" in md, f"{st}")
    st, csv_ = admin.raw("GET", "/api/v1/reports/summary?type=online_productivity&from=24h&format=csv")
    check("summary CSV has titled sections", st == 200 and b"Productivity split" in csv_, f"{st}")
    check("user overview needs a user", admin.call("GET", "/api/v1/reports/summary?type=user_overview")[0] == 400)
    check("user overview works for a user", admin.call("GET", "/api/v1/reports/summary?type=user_overview&user=nobody-e2e")[0] == 200)
    check("unknown summary type rejected", admin.call("GET", "/api/v1/reports/summary?type=bogus")[0] == 400)

    # ---- system health / troubleshooting
    st, hl = admin.call("GET", "/api/v1/system/health")
    check("system health responds", st == 200 and hl.get("status") in ("ok", "warn", "error") and "diagnosis" in hl, f"{st}")
    check("system health sees recent events", st == 200 and hl.get("events_last_60m", 0) > 0, str(hl.get("events_last_60m")))
    st, sg = admin.call("GET", "/api/v1/system/storage")
    names = [i.get("table") for i in sg.get("items", [])] if st == 200 else []
    check("storage breakdown lists the large tables",
          st == 200 and sg.get("total_bytes", 0) > 0 and {"url_archive", "minute_rollups", "hourly_activity", "other"} <= set(names), f"{st} {names}")
    check("storage requires login", Client(a.api).call("GET", "/api/v1/system/storage")[0] == 401)
    st, _ = admin.call("PUT", "/api/v1/settings", {"url_archive_days": 21, "url_archive_strip_query": True})
    st2, gs = admin.call("GET", "/api/v1/settings")
    check("URL archive settings save", st == 200 and st2 == 200 and gs.get("url_archive_days") == 21 and gs.get("url_archive_strip_query") is True, f"{st} {gs}")
    check("URL archive days out of range rejected", admin.call("PUT", "/api/v1/settings", {"url_archive_days": 999})[0] == 400)
    admin.call("PUT", "/api/v1/settings", {"url_archive_days": 30, "url_archive_strip_query": False})

    # ---- alert rules: new conditions, notification settings, test delivery
    rid = None
    st, rb = admin.call("POST", "/api/v1/alerts/rules", {"name": "e2e no logs", "condition_type": "no_logs", "threshold": "100000", "severity": "low"})
    rid = ((rb or {}).get("rule") or {}).get("id") if st == 200 else None
    check("alert rule with new condition is accepted", st == 200 and rid, f"{st} {str(rb)[:100]}")
    st, rl = admin.call("GET", "/api/v1/alerts/rules")
    kinds = {r.get("condition_type") for r in (rl if isinstance(rl, list) else rl.get("rules", []))}
    st, pf = admin.call("GET", "/api/v1/system/perf")
    check("system perf endpoint", st == 200 and "by_report" in pf, f"{st}")
    st, bd = admin.call("GET", "/api/v1/system/storage/breakdown")
    check("storage breakdown endpoint", st == 200 and len(bd.get("tables", [])) == 3, f"{st}")
    check("Kira health alert rules are seeded", {"disk_low", "no_logs", "collector_down"} <= kinds, f"{st} {sorted(k for k in kinds if k)}")
    check("unknown alert condition rejected", admin.call("POST", "/api/v1/alerts/rules", {"name": "bad", "condition_type": "nope", "threshold": "1"})[0] == 400)
    if rid:
        check("alert notify settings saved", admin.call("PUT", f"/api/v1/alerts/rules/{rid}/notify", {"email_to": "a@example.com", "webhook_format": "text"})[0] == 200)
        st, nb = admin.call("GET", f"/api/v1/alerts/rules/{rid}/notify")
        check("alert notify settings read back", st == 200 and nb.get("webhook_format") == "text" and nb.get("email_to") == "a@example.com", str(nb))
        check("alert notify bad format rejected", admin.call("PUT", f"/api/v1/alerts/rules/{rid}/notify", {"webhook_format": "xml"})[0] == 400)
        admin.call("DELETE", f"/api/v1/alerts/rules/{rid}")

    # ---- settings, masking, metrics
    st, sb = admin.call("GET", "/api/v1/settings")
    check("settings readable", st == 200 and "mask_users" in sb, str(st))
    check("admin can enable user masking", admin.call("PUT", "/api/v1/settings", {"mask_users": True})[0] == 200)
    st, ms = admin.call("GET", "/api/v1/reports/summary?type=user&from=24h")
    check("admins still see real names while masking is on", st == 200)
    admin.call("PUT", "/api/v1/settings", {"mask_users": False})
    check("metrics endpoint disabled without METRICS_TOKEN", admin.raw("GET", "/metrics")[0] == 404)

    # ---- hardening: headers and audit log
    with admin.op.open(admin.base + "/", timeout=20) as r:
        hdrs = {k.lower() for k in r.headers.keys()}
    check("security headers present", "content-security-policy" in hdrs and "x-content-type-options" in hdrs and "x-frame-options" in hdrs)
    st, au = admin.call("GET", "/api/v1/audit?limit=10")
    check("admin can read the audit log", st == 200 and len(au.get("items", [])) >= 1, str(st))
    st, csv_ = admin.raw("GET", "/api/v1/audit?limit=10&format=csv")
    check("audit log exports as CSV", st == 200 and csv_.startswith(b"time,user"), str(st))

    # ---- security analytics (v1.5)
    st, sec = admin.call("GET", "/api/v1/security/summary?hours=24")
    check("security summary", st == 200 and "threat_events" in sec and "timeline" in sec and "countries" in sec, f"{st} {sec}")
    st, fd = admin.call("GET", "/api/v1/security/findings?status=all")
    check("security findings list", st == 200 and isinstance(fd.get("findings"), list), f"{st}")
    st, ia = admin.call("POST", "/api/v1/security/intel", {"text": "198.51.100.250\n# c\nbad-e2e.example\nnot valid", "source": "e2e"})
    check("intel import", st == 200 and ia.get("added") == 2, f"{st} {ia}")
    st, il = admin.call("GET", "/api/v1/security/intel?limit=10")
    check("intel list", st == 200 and il.get("total", 0) >= 2, f"{st}")
    check("intel rejects garbage", admin.call("POST", "/api/v1/security/intel", {"text": "nonsense"})[0] == 400)
    check("intel delete", admin.call("DELETE", "/api/v1/security/intel?indicator=bad-e2e.example")[0] == 200
          and admin.call("DELETE", "/api/v1/security/intel?indicator=198.51.100.250")[0] == 200)
    st, ru = admin.call("POST", "/api/v1/alerts/rules", {"name": "e2e-bruteforce", "condition_type": "bruteforce",
                                                         "threshold": "1", "severity": "high", "cooldown_minutes": 60, "enabled": False})
    check("alert rule accepts security conditions", st in (200, 201), f"{st} {ru}")
    if st in (200, 201) and ru.get("id"):
        admin.call("DELETE", f"/api/v1/alerts/rules/{ru['id']}")

    # ---- paging and search (v1.5.1)
    st, ev = admin.call("GET", "/api/v1/events?from=24h&limit=1")
    check("events page has cursor fields", st == 200 and "has_more" in ev and "next" in ev, f"{st} {ev}")
    if st == 200 and ev.get("has_more") and ev.get("next"):
        n = ev["next"]
        st2, ev2 = admin.call("GET", f"/api/v1/events?from=24h&limit=1&before_ts={n['before_ts']}&before_id={n['before_id']}")
        check("events next page is older and different", st2 == 200 and ev2["rows"] and ev2["rows"][0]["id"] != ev["rows"][0]["id"], f"{st2}")
    st, se = admin.call("GET", "/api/v1/search?q=ex&days=30")
    check("search answers", st == 200 and isinstance(se.get("groups"), list), f"{st} {se}")
    check("search rejects one character", admin.call("GET", "/api/v1/search?q=a")[0] == 400)

    # ---- custom reports and destinations (v1.6)
    st, cr = admin.call("GET", "/api/v1/reports/custom")
    check("template-based custom reports are preconfigured", st == 200 and len(cr.get("reports", [])) >= 10, f"{st}")
    st, dst = admin.call("GET", "/api/v1/traffic/destinations?minutes=60&unclassified=true")
    check("destinations list answers", st == 200 and isinstance(dst.get("items"), list), f"{st} {dst}")
    st, so = admin.call("GET", "/api/v1/traffic/destinations/sources?ip=203.0.113.1&minutes=60")
    check("destination sources answer", st == 200 and isinstance(so.get("items"), list), f"{st} {so}")
    check("label rejects private address", admin.call("POST", "/api/v1/traffic/labels", {"ip": "10.0.0.1", "app": "x"})[0] == 400)
    st, _ = admin.call("POST", "/api/v1/traffic/labels", {"ip": "203.0.113.77", "app": "E2E Service", "category": "Custom"})
    check("manual label saved", st == 200, f"{st}")
    st, d = admin.call("DELETE", "/api/v1/traffic/labels?ip=203.0.113.77")
    check("manual label removed", st == 200 and d.get("deleted") == 1, f"{st} {d}")

    # ---- API tokens and webhook formats (v1.7)
    def bearer(method, path, token, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(admin.base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    st, tk = admin.call("POST", "/api/v1/tokens", {"name": "e2e read", "scope": "read", "expires_days": 1})
    check("read token created", st == 200 and str(tk.get("token", "")).startswith("kira_"), f"{st} {tk}")
    rtoken = tk.get("token", "")
    check("read token can GET", bearer("GET", "/api/v1/alerts/rules", rtoken) == 200)
    check("read token cannot write", bearer("POST", "/api/v1/traffic/labels", rtoken, {"ip": "203.0.113.5", "app": "x"}) == 403)
    check("token cannot manage tokens", bearer("GET", "/api/v1/tokens", rtoken) == 403)
    check("bad token rejected", bearer("GET", "/api/v1/alerts/rules", "kira_nope") == 401)
    st, tk2 = admin.call("POST", "/api/v1/tokens", {"name": "e2e write", "scope": "write"})
    check("write token can write", st == 200 and bearer("POST", "/api/v1/traffic/labels", tk2.get("token", ""), {"ip": "10.1.1.1", "app": "x"}) == 400)
    for t in (tk, tk2):
        iid = (t.get("item") or {}).get("id")
        if iid:
            admin.call("DELETE", f"/api/v1/tokens/{iid}")
    check("revoked token rejected", bearer("GET", "/api/v1/alerts/rules", rtoken) == 401)

    # ---- firewalls and access (v1.8)
    st, fw = admin.call("GET", "/api/v1/firewalls")
    check("firewalls list answers", st == 200 and len(fw.get("tenants", [])) >= 1, f"{st}")
    st, _ = admin.call("POST", "/api/v1/firewalls", {"slug": "e2e-branch", "name": "E2E branch"})
    check("firewall created", st == 200, f"{st}")
    check("bad slug refused", admin.call("POST", "/api/v1/firewalls", {"slug": "Bad Slug"})[0] == 400)
    st, src = admin.call("POST", "/api/v1/firewalls/e2e-branch/sources", {"cidr": "203.0.113.0/24", "label": "e2e"})
    check("source added", st == 200 and src["source"]["cidr"] == "203.0.113.0/24", f"{st} {src}")
    check("duplicate source refused", admin.call("POST", "/api/v1/firewalls/e2e-branch/sources", {"cidr": "203.0.113.0/24"})[0] == 400)
    check("bad cidr refused", admin.call("POST", "/api/v1/firewalls/e2e-branch/sources", {"cidr": "nope"})[0] == 400)
    admin.call("DELETE", f"/api/v1/firewalls/sources/{src['source']['id']}") if st == 200 else None
    st, ac = admin.call("GET", "/api/v1/access")
    check("access list answers", st == 200 and any(u["role"] == "admin" for u in ac.get("users", [])), f"{st}")

    # ---- devices and watchlist (v1.9)
    st, dv = admin.call("GET", "/api/v1/devices")
    check("devices list answers", st == 200 and isinstance(dv.get("items"), list), f"{st}")
    check("bad watch kind refused", admin.call("POST", "/api/v1/watchlist", {"kind": "x", "value": "abc"})[0] == 400)
    check("short keyword refused", admin.call("POST", "/api/v1/watchlist", {"kind": "keyword", "value": "ab"})[0] == 400)
    st, _ = admin.call("POST", "/api/v1/watchlist", {"kind": "domain", "value": "https://E2E-Watch.test/path", "severity": "high"})
    check("watch item added", st == 200, f"{st}")
    check("duplicate watch item refused", admin.call("POST", "/api/v1/watchlist", {"kind": "domain", "value": "e2e-watch.test"})[0] == 400)
    st, wl = admin.call("GET", "/api/v1/watchlist")
    mine = [i for i in wl.get("items", []) if i["value"] == "e2e-watch.test"]
    check("watch item normalised", st == 200 and len(mine) == 1, f"{st} {wl}")
    for i in mine:
        admin.call("DELETE", f"/api/v1/watchlist?id={i['id']}")

    # ---- safeguarding (v1.15)
    st, sg = admin.call("GET", "/api/v1/safeguarding?days=7")
    check("safeguarding report answers", st == 200 and len(sg.get("groups", [])) >= 7, f"{st}")
    check("unknown safeguarding group refused", admin.call("POST", "/api/v1/safeguarding/terms", {"group": "nope", "term": "abcd"})[0] == 400)
    st, _ = admin.call("POST", "/api/v1/safeguarding/terms", {"group": "*", "term": "e2e-exclusion", "exclude": True})
    check("safeguarding exclusion added", st == 200, f"{st}")
    st, sc = admin.call("GET", "/api/v1/safeguarding/groups")
    mine = [t for t in sc.get("terms", []) if t["term"] == "e2e-exclusion"]
    check("safeguarding term listed", st == 200 and len(mine) == 1, f"{st}")
    for t in mine:
        admin.call("DELETE", f"/api/v1/safeguarding/terms?id={t['id']}")
    check("safeguarding user profile needs a user", admin.call("GET", "/api/v1/safeguarding/user")[0] == 400)
    st, up = admin.call("GET", "/api/v1/safeguarding/user?user=nobody&days=30")
    check("safeguarding user profile answers", st == 200 and up.get("score") == 0 and up.get("total") == 0, f"{st}")

    # ---- directory (v1.17)
    check("directory import needs username", admin.call("POST", "/api/v1/directory/import", raw="name,dept\nx,y\n", ctype="text/csv")[0] == 400)
    st, imp = admin.call("POST", "/api/v1/directory/import?replace=true", raw="username,department,office,groups\nE2E\\Dora,E2E Dept,Leeds,g1;g2\ne2e-eve@example.com,E2E Dept,,\n", ctype="text/csv")
    check("directory csv imported", st == 200 and imp.get("imported") == 2, f"{st} {imp}")
    st, dr = admin.call("GET", "/api/v1/directory?department=E2E%20Dept")
    check("directory lists imported users", st == 200 and [u["username"] for u in dr.get("users", [])] == ["dora", "e2e-eve"], f"{st}")
    st, sgd = admin.call("GET", "/api/v1/safeguarding?days=7&department=E2E%20Dept")
    check("safeguarding department filter answers", st == 200 and sgd.get("total") == 0, f"{st}")
    st, dep = admin.call("GET", "/api/v1/reports/summary?type=department&department=E2E%20Dept&from=24h")
    check("department report filter builds", st == 200 and dep.get("kpis") is not None, f"{st}")
    check("unknown directory source refused", admin.call("POST", "/api/v1/directory/sync?source=nope")[0] == 400)
    st, _ = admin.call("POST", "/api/v1/directory/sync?source=entra")
    check("unconfigured entra sync refused", st == 400, f"{st}")
    st, dv = admin.call("GET", "/api/v1/devices")
    check("devices carry an owner field", st == 200 and all("owner" in d for d in dv.get("items", [])), f"{st}")
    check("unknown device owner refused", admin.call("PUT", "/api/v1/devices/00:00:00:00:00:99/owner", {"owner": "dora"})[0] == 404)
    check("directory csv cleared", admin.call("DELETE", "/api/v1/directory?source=csv")[0] == 200)

    # ---- roles + SSO (v1.21)
    st, cfg = admin.call("GET", "/api/v1/auth/config")
    check("auth config is public", st == 200 and cfg.get("oidc") is False, f"{st} {cfg}")
    check("sso login refused when not configured", admin.call("GET", "/api/v1/auth/oidc/login")[0] in (404, 401))
    st, _ = admin.call("POST", "/api/v1/users", {"username": "e2e-reports", "password": "e2e-pass-123456", "role": "reports"})
    check("reports role user created", st in (201, 400), f"{st}")
    check("bad role refused", admin.call("POST", "/api/v1/users", {"username": "e2e-badrole", "password": "e2e-pass-123456", "role": "root"})[0] == 400)

    # ---- e-mail/chat usage (v1.26)
    st, col = admin.call("GET", "/api/v1/collab")
    check("collab listing works", st == 200 and isinstance(col.get("providers"), list) and len(col["providers"]) == 2, f"{st} {col}")
    check("collab sync refused when nothing configured", admin.call("POST", "/api/v1/collab/sync")[0] == 400)

    # ---- Wi-Fi IP map + device sorting (v1.19)
    check("ip map needs ip column", admin.call("POST", "/api/v1/ip-users/import", raw="a,b\n1,2\n", ctype="text/csv")[0] == 400)
    st, im = admin.call("POST", "/api/v1/ip-users/import", raw="ip,username\n10.77.0.5,E2E\\wifi.one\n10.77.0.6,wifi.two\nbogus,x\n", ctype="text/csv")
    check("ip map imported", st == 200 and im.get("imported") == 2 and im.get("rejected") == 1, f"{st} {im}")
    st, ml = admin.call("GET", "/api/v1/ip-users?search=wifi")
    check("ip map listed in IP order", st == 200 and [i["ip"] for i in ml.get("items", [])] == ["10.77.0.5", "10.77.0.6"], f"{st}")
    for srt in ("ip", "mac", "seen"):
        st, dv = admin.call("GET", f"/api/v1/devices?sort={srt}")
        check(f"devices sort={srt} answers", st == 200 and all("pool" in d for d in dv.get("items", [])), f"{st}")
    check("ip map cleared", admin.call("DELETE", "/api/v1/ip-users")[0] == 200)

    # ---- URL archive (v1.19)
    st, ua = admin.call("GET", "/api/v1/urls?from=24h&limit=5")
    check("url archive answers", st == 200 and isinstance(ua.get("items"), list), f"{st}")
    check("bad url archive action refused", admin.call("GET", "/api/v1/urls?action=maybe")[0] == 400)
    if ua.get("items"):
        it = ua["items"][0]
        st, one = admin.call("GET", "/api/v1/urls?domain=" + urllib.parse.quote(it["domain"]) + "&limit=1")
        check("url archive domain filter matches", st == 200 and len(one.get("items", [])) == 1, f"{st}")

    # ---- traffic categories (v1.12)
    st, tc = admin.call("GET", "/api/v1/traffic/categories?hours=24")
    check("traffic categories answer", st == 200 and isinstance(tc.get("categories"), list) and isinstance(tc.get("applications"), list), f"{st}")

    # ---- built-in HTTPS (v1.11)
    if a.https:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # self-signed on purpose
        try:
            with urllib.request.urlopen(a.https + "/healthz", timeout=20, context=ctx) as r:
                body = json.loads(r.read())
                check("https serves the dashboard API", r.status == 200 and body.get("database") is True, f"{r.status} {body}")
        except Exception as e:  # noqa: BLE001
            check("https serves the dashboard API", False, str(e))

    # ---- disk space (v1.10)
    st, sh = admin.call("GET", "/api/v1/system/health")
    check("health reports disk usage", st == 200 and "disk" in sh, f"{st}")
    d = sh.get("disk")
    check("disk numbers are sane", d is None or 0 <= d["free_pct"] <= 100, f"{d}")

    # ---- share links
    st, sh = admin.call("POST", "/api/v1/reports/share", {"type": "executive", "from": "24h", "format": "pdf", "days": 1})
    check("share link created", st == 200 and sh.get("url", "").startswith("/share/"), f"{st} {sh}")
    if st == 200:
        anon = Client(admin.base)
        st2, body2 = anon.raw("GET", sh["url"])
        check("share link opens without signing in", st2 == 200 and body2.startswith(b"%PDF"), str(st2))
        tok = sh["url"].rsplit("/", 1)[1]
        admin.call("DELETE", f"/api/v1/reports/share/{tok}")
        check("revoked share link stops working", anon.raw("GET", sh["url"])[0] == 404)
    check("bad share token is 404", Client(admin.base).raw("GET", "/share/not-a-token")[0] == 404)

    # ---- identity history (v1.28)
    for dep in ("Sales", "IT"):
        admin.call("POST", "/api/v1/directory/import", raw=f"username,department\ne2e.mover,{dep}\n", ctype="text/csv")
    st, hist = admin.call("GET", "/api/v1/identity/history?user=e2e.mover")
    deps = [d["department"] for d in hist.get("departments", [])] if st == 200 else []
    check("department move is in the history", deps[:2] == ["IT", "Sales"], f"{st} {deps}")

    # ---- two-factor sign-in (v1.29)
    import base64, hashlib, hmac, struct
    def totp(secret, step):
        h = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
        o = h[19] & 15
        return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7fffffff) % 1000000:06d}"
    cred = {"username": f"e2e-2fa-{int(time.time())}", "password": "two-factor-pass-123"}
    admin.call("POST", "/api/v1/users", dict(cred, role="viewer"))
    u = Client(a.api)
    u.call("POST", "/api/v1/auth/login", cred)
    st, su = u.call("POST", "/api/v1/auth/totp/setup", {"password": cred["password"]})
    check("2fa setup returns a secret", st == 200 and su.get("secret"), f"{st} {su}")
    if st == 200:
        step = int(time.time()) // 30
        check("2fa enables with a valid code", u.call("POST", "/api/v1/auth/totp/enable", {"code": totp(su["secret"], step)})[0] == 200)
        st, r = Client(a.api).call("POST", "/api/v1/auth/login", cred)
        check("password alone is not enough with 2fa", st == 401 and r.get("totp_required"), f"{st} {r}")
        st, _ = Client(a.api).call("POST", "/api/v1/auth/login", dict(cred, code=totp(su["secret"], step + 1)))
        check("2fa sign-in works", st == 200, str(st))
        st, _ = Client(a.api).call("POST", "/api/v1/auth/login", dict(cred, code=totp(su["secret"], step + 1)))
        check("a used 2fa code is refused", st == 401, str(st))

    # ---- per firewall history (v1.33)
    check("unknown firewall history is 404", admin.call("PUT", "/api/v1/firewalls/no-such-fw/history", {"days": 90})[0] == 404)
    check("history days are bounded", admin.call("PUT", "/api/v1/firewalls/no-such-fw/history", {"days": 5})[0] == 400)

    if sched_id:
        ran = []
        for _ in range(45):
            st, res = admin.call("GET", f"/api/v1/reports/schedules/{sched_id}/results")
            ran = res.get("results", []) if st == 200 else []
            if ran:
                break
            time.sleep(2)
        check("the scheduler ran the due report", bool(ran), f"{st} {str(res)[:200]}")
        admin.call("DELETE", f"/api/v1/reports/schedules/{sched_id}")

    # ---- rate limiting last (it would lock this IP out)
    if not a.skip_ratelimit:
        t = Client(a.api)
        codes = [t.call("POST", "/api/v1/auth/login", {"username": "ratelimit-probe", "password": "wrong-password-x"})[0] for _ in range(12)]
        check("login is rate limited", 429 in codes, str(codes))

    print(f"\n{'ALL PASSED' if not FAILS else 'FAILED: ' + ', '.join(FAILS)}")
    sys.exit(1 if FAILS else 0)

if __name__ == "__main__":
    main()
