import { useEffect, useState } from "react";
import { fmtBytes, fmtNumber } from "../format";
import { Card, CardHeader } from "./ui";

interface Hint { severity: "error" | "warn" | "info"; title: string; detail: string; cli: string[]; gui: string[] }
interface Health {
  status: "ok" | "warn" | "error";
  database: { ok: boolean; size_bytes: number };
  disk?: { mount: string; total_bytes: number; free_bytes: number; free_pct: number } | null;
  last_event_at: string | null;
  last_event_age_secs: number | null;
  events_last_1m: number; events_last_5m: number; events_last_60m: number;
  ingest: Record<string, number> | null;
  diagnosis: Hint[];
}

const TONE = { ok: "border-emerald-400/30 bg-emerald-400/10 text-emerald-200", warn: "border-amber-400/30 bg-amber-400/10 text-amber-200", error: "border-rose-400/30 bg-rose-400/10 text-rose-200" };
const LABEL = { ok: "Healthy - logs are arriving", warn: "Needs attention", error: "Problem detected" };

function age(s: number | null): string {
  if (s === null) return "never";
  if (s < 0) return "in the future";
  if (s < 90) return `${s}s ago`;
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  return `${(s / 3600).toFixed(1)} h ago`;
}

function Steps({ title, items }: { title: string; items: string[] }) {
  if (items.length === 0) return null;
  return (
    <div className="mt-2">
      <p className="text-[11px] uppercase tracking-wider text-slate-500">{title}</p>
      <ul className="mt-1 space-y-1">
        {items.map((c) => (
          <li key={c} className={`rounded px-2 py-1 text-[12.5px] ${title.startsWith("Command") ? "bg-black/40 font-mono text-sky-200" : "text-slate-300"}`}>{c}</li>
        ))}
      </ul>
    </div>
  );
}

function PrivacySetting() {
  const [mask, setMask] = useState<boolean | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  useEffect(() => {
    fetch("/api/v1/settings", { credentials: "same-origin" }).then((r) => r.json()).then((b) => setMask(!!b.mask_users)).catch(() => setMask(null));
  }, []);
  const save = async (v: boolean) => {
    const r = await fetch("/api/v1/settings", { method: "PUT", credentials: "same-origin", headers: { "content-type": "application/json" }, body: JSON.stringify({ mask_users: v }) });
    if (r.ok) { setMask(v); setMsg("Saved"); } else setMsg(r.status === 403 ? "Administrator role required" : `HTTP ${r.status}`);
  };
  if (mask === null) return null;
  return (
    <Card>
      <CardHeader title="Privacy" />
      <div className="px-5 py-4">
        <label className="flex items-center gap-2 text-sm text-slate-300">
          <input type="checkbox" checked={mask} onChange={(e) => void save(e.target.checked)} />
          Hide user names and IPs from non-admin viewers (shown as user-xxxxxxxx)
        </label>
        {msg ? <p className="mt-1 text-xs text-slate-500">{msg}</p> : null}
      </div>
    </Card>
  );
}

interface StorageItem { table: string; label: string; bytes: number; index_bytes: number | null; oldest: string | null; kept: string; projected_bytes: number | null; change: string }

function PerfCard() {
  interface Perf { recent: { at: string; report: string; span_days: number; ms: number }[]; by_report: { report: string; count: number; avg_ms: number; max_ms: number }[] }
  interface Breakdown { tables: { table: string; dimensions: { dimension: string; rows: number; bytes: number }[] }[] }
  const [perf, setPerf] = useState<Perf | null>(null);
  const [bd, setBd] = useState<Breakdown | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    fetch("/api/v1/system/perf", { credentials: "same-origin" }).then((r) => (r.ok ? r.json() : null)).then(setPerf).catch(() => setPerf(null));
  }, []);
  const analyse = async () => {
    setBusy(true); setErr(null);
    try {
      const r = await fetch("/api/v1/system/storage/breakdown", { credentials: "same-origin" });
      if (r.ok) setBd(await r.json()); else setErr(r.status === 403 ? "Administrator role required" : `HTTP ${r.status}`);
    } catch { setErr("Request failed"); }
    setBusy(false);
  };
  const sec = (ms: number) => (ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`);
  return (
    <Card>
      <CardHeader title="Report speed and table sizes" hint="Timings are kept in memory since the API started. Analyse reads the whole roll-up tables, so it can take a minute on a large database; run it when the system is quiet." />
      <div className="space-y-4 px-5 pb-4 pt-2">
        {perf && perf.by_report.length ? (
          <table className="w-full text-left text-[12.5px]">
            <thead className="text-[11px] uppercase text-slate-500"><tr><th className="py-1 pr-3">Report</th><th className="pr-3 text-right">Built</th><th className="pr-3 text-right">Average</th><th className="text-right">Slowest</th></tr></thead>
            <tbody>
              {[...perf.by_report].sort((a, b) => b.max_ms - a.max_ms).map((r) => (
                <tr key={r.report} className="border-t border-white/5"><td className="py-1 pr-3 text-slate-200">{r.report}</td><td className="pr-3 text-right">{r.count}</td><td className="pr-3 text-right">{sec(r.avg_ms)}</td><td className="text-right">{sec(r.max_ms)}</td></tr>
              ))}
            </tbody>
          </table>
        ) : <p className="text-sm text-slate-500">No report has been built since the API started.</p>}
        {perf && perf.recent.length ? (
          <p className="text-xs text-slate-500">Last: {perf.recent.slice(0, 5).map((r) => `${r.report} ${r.span_days} d in ${sec(r.ms)}`).join(" · ")}</p>
        ) : null}
        <div>
          <button onClick={analyse} disabled={busy} className="rounded border border-white/15 px-3 py-1.5 text-[12.5px] text-slate-200 hover:bg-white/5 disabled:opacity-50">{busy ? "Analysing..." : "Analyse tables by dimension"}</button>
          {err ? <span className="ml-3 text-xs text-rose-300">{err}</span> : null}
        </div>
        {bd ? bd.tables.map((t) => (
          <div key={t.table}>
            <p className="mb-1 text-[11px] uppercase tracking-wider text-slate-500">{t.table}</p>
            <table className="w-full text-left text-[12.5px]">
              <thead className="text-[11px] uppercase text-slate-500"><tr><th className="py-1 pr-3">Dimension</th><th className="pr-3 text-right">Rows</th><th className="text-right">Size</th></tr></thead>
              <tbody>{t.dimensions.map((d) => (<tr key={d.dimension} className="border-t border-white/5"><td className="py-1 pr-3 text-slate-200">{d.dimension}</td><td className="pr-3 text-right">{fmtNumber(d.rows)}</td><td className="text-right">{fmtBytes(d.bytes)}</td></tr>))}</tbody>
            </table>
          </div>
        )) : null}
      </div>
    </Card>
  );
}

function StorageCard() {
  interface Storage { total_bytes: number; items: StorageItem[]; days_to_full: number | null; growth_bytes_per_day: number; settings: { url_archive_days: number; url_archive_strip_query: boolean } }
  const [data, setData] = useState<Storage | null>(null);
  const [days, setDays] = useState("30");
  const [strip, setStrip] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  useEffect(() => {
    fetch("/api/v1/system/storage", { credentials: "same-origin" }).then((r) => (r.ok ? r.json() : null)).then((b: Storage | null) => {
      setData(b);
      if (b) { setDays(String(b.settings.url_archive_days)); setStrip(b.settings.url_archive_strip_query); }
    }).catch(() => setData(null));
  }, []);
  const save = async () => {
    const n = Number(days);
    if (!Number.isInteger(n) || n < 0 || n > 365) { setMsg("Days must be 0 to 365"); return; }
    const r = await fetch("/api/v1/settings", { method: "PUT", credentials: "same-origin", headers: { "content-type": "application/json" }, body: JSON.stringify({ url_archive_days: n, url_archive_strip_query: strip }) });
    setMsg(r.ok ? "Saved. The collector applies it within a few minutes; older URLs are deleted then." : r.status === 403 ? "Administrator role required" : `HTTP ${r.status}`);
  };
  if (!data) return null;
  return (
    <Card>
      <CardHeader title={`Database storage: ${fmtBytes(data.total_bytes)}`} hint="Estimate when full assumes traffic stays as it has been; it appears after one day of data. Deleting data lets the database reuse the space; kira.ps1 compact returns it to the disk." />
      <div className="overflow-x-auto px-5 pb-4 pt-2">
        {data.days_to_full !== null ? (
          <p className={`mb-2 rounded border px-3 py-2 text-[12.5px] ${data.days_to_full < 14 ? "border-amber-400/30 bg-amber-400/10 text-amber-200" : "border-white/10 text-slate-300"}`}>
            At the current growth ({fmtBytes(data.growth_bytes_per_day)} per day) the disk would fill in about {data.days_to_full} days{data.days_to_full < 14 ? ". Lower the days kept below, or add disk space." : "."}
          </p>
        ) : null}
        <table className="w-full text-left text-[12.5px]">
          <thead className="text-[11px] uppercase text-slate-500">
            <tr><th className="py-1 pr-3">Data</th><th className="pr-3 text-right">Size now</th><th className="pr-3 text-right">of which indexes</th><th className="pr-3">Oldest</th><th className="pr-3">Kept</th><th className="pr-3 text-right">Estimate when full</th><th>Change it</th></tr>
          </thead>
          <tbody>
            {data.items.map((i) => (
              <tr key={i.table} className="border-t border-white/[0.04] text-slate-400">
                <td className="py-1.5 pr-3 text-slate-200">{i.label}</td>
                <td className="whitespace-nowrap pr-3 text-right">{fmtBytes(i.bytes)}</td>
                <td className="whitespace-nowrap pr-3 text-right">{i.index_bytes === null ? "-" : fmtBytes(i.index_bytes)}</td>
                <td className="whitespace-nowrap pr-3">{i.oldest ? new Date(i.oldest).toLocaleDateString() : "-"}</td>
                <td className="pr-3">{i.kept || "-"}</td>
                <td className="whitespace-nowrap pr-3 text-right">{i.projected_bytes === null ? "-" : fmtBytes(i.projected_bytes)}</td>
                <td>{i.change}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <div className="mt-3 flex flex-wrap items-center gap-3 border-t border-white/[0.06] pt-3 text-xs text-slate-300">
          <label className="flex items-center gap-2">Keep URL archive for
            <input value={days} onChange={(e) => setDays(e.target.value)} aria-label="URL archive days" className="w-16 rounded border border-white/10 bg-black/30 px-2 py-1" /> days (0 = off)
          </label>
          <label className="flex items-center gap-2"><input type="checkbox" checked={strip} onChange={(e) => setStrip(e.target.checked)} /> Drop everything after ? in URLs (smaller)</label>
          <button type="button" onClick={() => void save()} className="rounded-lg border border-white/10 bg-white/[0.05] px-3 py-1.5 hover:bg-white/[0.1]">Save</button>
          {msg ? <span className="text-slate-400">{msg}</span> : null}
        </div>
      </div>
    </Card>
  );
}

interface TokenRow { id: string; owner: string; name: string; prefix: string; scope: string; created_at: string; expires_at: string | null; last_used_at: string | null }

function ApiTokensCard() {
  const [rows, setRows] = useState<TokenRow[] | null>(null);
  const [name, setName] = useState("");
  const [scope, setScope] = useState("read");
  const [days, setDays] = useState("90");
  const [secret, setSecret] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      const r = await fetch("/api/v1/tokens", { credentials: "same-origin" });
      if (r.ok) setRows(((await r.json()) as { items: TokenRow[] }).items);
    } catch { /* keep previous */ }
  };
  useEffect(() => { void load(); }, []);

  const create = async () => {
    setError(null); setSecret(null);
    if (!name.trim()) { setError("Give the token a name."); return; }
    const r = await fetch("/api/v1/tokens", {
      method: "POST", credentials: "same-origin", headers: { "content-type": "application/json" },
      body: JSON.stringify({ name: name.trim(), scope, expires_days: days === "0" ? null : Number(days) }),
    });
    const b = await r.json().catch(() => ({}));
    if (!r.ok) { setError((b as { error?: string }).error ?? `Failed (${r.status})`); return; }
    setSecret((b as { token: string }).token); setName(""); await load();
  };
  const remove = async (id: string) => {
    await fetch(`/api/v1/tokens/${id}`, { method: "DELETE", credentials: "same-origin" });
    await load();
  };

  return (
    <Card>
      <CardHeader title="API tokens" hint="For scripts and integrations: send Authorization: Bearer <token>. Read tokens are GET-only; write tokens act as their owner." />
      <div className="space-y-3 px-4 pb-4 text-xs text-slate-300">
        <div className="flex flex-wrap items-center gap-2">
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="Token name (e.g. Grafana)" aria-label="Token name"
            className="w-56 rounded border border-white/10 bg-black/30 px-2 py-1.5 text-xs text-slate-200" />
          <select value={scope} onChange={(e) => setScope(e.target.value)} aria-label="Scope" className="rounded border border-white/10 bg-black/30 px-2 py-1.5 text-xs">
            <option value="read">Read only</option><option value="write">Read and write</option>
          </select>
          <select value={days} onChange={(e) => setDays(e.target.value)} aria-label="Expiry" className="rounded border border-white/10 bg-black/30 px-2 py-1.5 text-xs">
            <option value="30">30 days</option><option value="90">90 days</option><option value="365">1 year</option><option value="0">Never</option>
          </select>
          <button type="button" onClick={() => void create()} className="rounded-lg border border-white/10 bg-white/[0.05] px-3 py-1.5 hover:bg-white/[0.1]">Create token</button>
        </div>
        {error ? <p role="alert" className="text-rose-300">{error}</p> : null}
        {secret ? (
          <div className="rounded-lg border border-emerald-400/30 bg-emerald-400/10 p-2">
            <p className="text-emerald-200">Copy this token now; it is not shown again.</p>
            <code className="block break-all font-mono text-emerald-100">{secret}</code>
          </div>
        ) : null}
        {rows && rows.length > 0 ? (
          <table className="w-full text-left">
            <thead className="text-[11px] uppercase text-slate-500"><tr><th>Name</th><th>Token</th><th>Scope</th><th>Owner</th><th>Last used</th><th>Expires</th><th /></tr></thead>
            <tbody>{rows.map((t) => (
              <tr key={t.id} className="border-t border-white/[0.05]">
                <td className="py-1.5">{t.name}</td><td className="font-mono">{t.prefix}...</td><td>{t.scope}</td><td>{t.owner}</td>
                <td>{t.last_used_at ? new Date(t.last_used_at).toLocaleString() : "never"}</td>
                <td>{t.expires_at ? new Date(t.expires_at).toLocaleDateString() : "never"}</td>
                <td className="text-right"><button type="button" onClick={() => void remove(t.id)} className="text-rose-300 hover:underline">Revoke</button></td>
              </tr>
            ))}</tbody>
          </table>
        ) : <p className="text-slate-500">No tokens yet.</p>}
      </div>
    </Card>
  );
}

function AuditCard() {
  const [rows, setRows] = useState<{ ts: string; user: string | null; action: string; detail: string | null; ip: string | null }[] | null>(null);
  useEffect(() => {
    fetch("/api/v1/audit?limit=25", { credentials: "same-origin" }).then((r) => (r.ok ? r.json() : null)).then((b) => setRows(b?.items ?? null)).catch(() => setRows(null));
  }, []);
  if (!rows) return null;
  return (
    <Card>
      <CardHeader title="Audit log (administrators)" />
      <div className="overflow-x-auto px-5 pb-4 pt-2">
        <table className="w-full text-[12.5px]">
          <tbody>
            {rows.map((r, i) => (
              <tr key={i} className="border-t border-white/[0.04] text-slate-400">
                <td className="whitespace-nowrap py-1.5 pr-3">{new Date(r.ts).toLocaleString()}</td>
                <td className="pr-3 text-slate-300">{r.user ?? "-"}</td>
                <td className="pr-3 text-slate-200">{r.action}</td>
                <td className="max-w-[320px] truncate pr-3" title={r.detail ?? ""}>{r.detail ?? ""}</td>
                <td>{r.ip ?? ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <a className="mt-2 inline-block text-xs text-sky-300 hover:underline" href="/api/v1/audit?limit=5000&format=csv">Export CSV</a>
      </div>
    </Card>
  );
}

export function SystemPage() {
  const [h, setH] = useState<Health | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    let stop = false;
    const load = async () => {
      try {
        const res = await fetch("/api/v1/system/health", { credentials: "same-origin" });
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        if (!(res.headers.get("content-type") ?? "").includes("json")) throw new Error("API is outdated - stop, rebuild and start Kira");
        const body = (await res.json()) as Health;
        if (!stop) { setH(body); setErr(null); }
      } catch (e) { if (!stop) setErr((e as Error).message); }
    };
    void load();
    const id = window.setInterval(() => { if (!document.hidden) void load(); }, 10_000);
    return () => { stop = true; window.clearInterval(id); };
  }, []);

  const ing = h?.ingest;
  const counters: [string, string][] = ing
    ? [["Datagrams received", fmtNumber(ing.datagrams)], ["Parsed events", fmtNumber(ing.parsed)], ["Rejected lines", fmtNumber(ing.rejected)],
       ["Denied sources", fmtNumber(ing.denied_sources)], ["Written to DB", fmtNumber(ing.written)], ["DB errors", fmtNumber(ing.db_errors)],
       ["Dropped", fmtNumber(ing.dropped)], ["Spilled to disk", fmtNumber(ing.spilled ?? 0)], ["Replayed", fmtNumber(ing.replayed ?? 0)], ["Queue", `${Math.round(ing.queue_utilization_percent)}%`]]
    : [];
  return (
    <div className="space-y-4">
      {err ? <p className="text-sm text-rose-300">{err}</p> : null}
      {h ? (
        <>
          <div className={`rounded-lg border px-4 py-3 text-sm font-medium ${TONE[h.status]}`}>{LABEL[h.status]}</div>
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
            {[["Last event", age(h.last_event_age_secs)], ["Events, last minute", fmtNumber(h.events_last_1m)],
              ["Events, last 5 min", fmtNumber(h.events_last_5m)], ["Events, last hour", fmtNumber(h.events_last_60m)]].map(([l, v]) => (
              <div key={l} className="rounded-lg border border-white/[0.06] bg-black/20 p-3">
                <p className="text-[10px] uppercase tracking-wider text-slate-500">{l}</p>
                <p className="mt-1 text-xl font-semibold text-slate-100">{v}</p>
              </div>
            ))}
          </div>
          {h.diagnosis.length ? h.diagnosis.map((d) => (
            <Card key={d.title}>
              <div className="px-5 py-4">
                <p className={`text-sm font-semibold ${d.severity === "error" ? "text-rose-300" : d.severity === "warn" ? "text-amber-300" : "text-sky-300"}`}>{d.title}</p>
                <p className="mt-1 text-[13px] text-slate-400">{d.detail}</p>
                <Steps title="Command line (PowerShell in the Kira folder)" items={d.cli} />
                <Steps title="Using the Windows / Sophos screens" items={d.gui} />
              </div>
            </Card>
          )) : null}
          <Card>
            <CardHeader title="Collector counters (since it started)" />
            {counters.length ? (
              <div className="grid grid-cols-2 gap-3 px-5 py-4 md:grid-cols-4">
                {counters.map(([l, v]) => (
                  <div key={l}><p className="text-[10px] uppercase tracking-wider text-slate-500">{l}</p><p className="text-lg text-slate-200">{v}</p></div>
                ))}
              </div>
            ) : <p className="px-5 py-4 text-sm text-slate-500">Collector is not reachable.</p>}
            <p className="px-5 pb-4 text-xs text-slate-500">Database size {fmtBytes(h.database.size_bytes)}{h.disk ? ` · disk ${h.disk.mount} ${fmtBytes(h.disk.free_bytes)} free (${h.disk.free_pct.toFixed(0)}%)` : ""} · for a full automatic check run <code className="text-sky-200">.\scripts\windows\kira.ps1 doctor</code></p>
          </Card>
          <StorageCard />
          <PerfCard />
          <PrivacySetting />
          <ApiTokensCard />
          <AuditCard />
        </>
      ) : !err ? <Card><div className="p-8 text-sm text-slate-500">Checking…</div></Card> : null}
    </div>
  );
}
