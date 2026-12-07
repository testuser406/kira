import { useCallback, useEffect, useState } from "react";
import { Area, AreaChart, Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { fmtBytes, fmtNumber } from "../format";
import { useSession } from "./AuthGate";
import { Button, Card, CardHeader, Empty } from "./ui";

interface Row { key: string; events: number; bytes: number; blocked: number }
interface Point { t: string; allowed: number; blocked: number; up: number; down: number }
interface Data {
  generated: string; refresh_minutes: number; refresh_at: string | null; series: Point[];
  users: Row[]; sites: Row[]; categories: Row[]; applications: Row[]; blocked_sites: Row[]; threats: Row[];
  productivity: { key: string; events: number }[];
}

const PERIODS = [["today", "Today"], ["7d", "7 days"], ["30d", "30 days"]] as const;
const AXIS = { fill: "#64748b", fontSize: 11 };
const TIP = { background: "#0b1220", border: "1px solid rgba(255,255,255,0.1)", borderRadius: 8, fontSize: 12 };
const field = "rounded-lg border border-white/10 bg-[#070b14] px-2 py-1.5 text-xs text-slate-200";

function Trend({ title, data, lines, format, hourly }: {
  title: string; data: Point[]; format: (v: number) => string; hourly: boolean;
  lines: { key: keyof Point; name: string; color: string }[];
}) {
  const tick = (t: string) => hourly ? new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : new Date(t).toLocaleDateString([], { day: "numeric", month: "short" });
  return (
    <Card>
      <CardHeader title={title} hint={lines.map((l) => l.name).join(" and ")} />
      <div className="h-56 px-2 pb-3">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ top: 6, right: 8, left: 8, bottom: 0 }}>
            <CartesianGrid stroke="rgba(255,255,255,0.05)" vertical={false} />
            <XAxis dataKey="t" tickFormatter={tick} tick={AXIS} />
            <YAxis tickFormatter={format} tick={AXIS} width={64} />
            <Tooltip contentStyle={TIP} labelFormatter={(t) => new Date(String(t)).toLocaleString()} formatter={(v) => format(Number(v))} />
            {lines.map((l) => <Area key={l.key} type="monotone" dataKey={l.key} name={l.name} stroke={l.color} fill={l.color} fillOpacity={0.15} />)}
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </Card>
  );
}

function Top({ title, rows, metric, color, link }: { title: string; rows: { key: string }[]; metric: "events" | "bytes" | "blocked"; color: string; link?: (key: string) => string }) {
  const format = metric === "bytes" ? fmtBytes : fmtNumber;
  return (
    <Card>
      <CardHeader title={title} hint={`${metric === "bytes" ? "by traffic" : metric === "blocked" ? "by blocked requests" : "by requests"}${link ? ", click a bar for details" : ""}`} />
      {rows.length === 0 ? <Empty title="No data for this period" /> : (
        <div className="px-2 pb-3" style={{ height: Math.max(120, rows.length * 28 + 24) }}>
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={rows} layout="vertical" margin={{ top: 0, right: 12, left: 8, bottom: 0 }}>
              <XAxis type="number" allowDecimals={false} tickFormatter={format} tick={AXIS} />
              <YAxis type="category" dataKey="key" width={130} tick={AXIS} interval={0} tickFormatter={(k: string) => (k.length > 20 ? `${k.slice(0, 19)}…` : k)} />
              <Tooltip contentStyle={TIP} cursor={{ fill: "rgba(255,255,255,0.04)" }} formatter={(v) => format(Number(v))} />
              <Bar dataKey={metric} fill={color} radius={[0, 4, 4, 0]} cursor={link ? "pointer" : undefined}
                onClick={link ? (d) => { const k = (d.payload as { key?: string } | undefined)?.key; if (k) window.location.hash = link(k); } : undefined} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
    </Card>
  );
}

const NAMES: Record<string, string> = { traffic: "Traffic", requests: "Requests", users: "Top users", sites: "Top sites", categories: "Web categories", applications: "Applications", productivity: "Productivity", blocked_sites: "Blocked sites", threats: "Threats" };
const DEFAULT_ORDER = Object.keys(NAMES);
const q = (k: string) => `/search?q=${encodeURIComponent(k)}`;

function Customise({ order, hidden, onSave, onClose }: { order: string[]; hidden: string[]; onSave: (o: string[], h: string[]) => Promise<void>; onClose: () => void }) {
  const [o, setO] = useState(order);
  const [h, setH] = useState(hidden);
  const move = (i: number, d: number) => setO((cur) => { const n = [...cur]; const j = i + d; if (j < 0 || j >= n.length) return cur; [n[i], n[j]] = [n[j], n[i]]; return n; });
  return (
    <Card>
      <CardHeader title="Choose your charts" hint="Saved for your account and used on every device" />
      <ul className="grid gap-1 px-5 pb-3 text-sm text-slate-300 md:grid-cols-2">
        {o.map((id, i) => (
          <li key={id} className="flex items-center gap-2">
            <input type="checkbox" aria-label={`Show ${NAMES[id]}`} checked={!h.includes(id)} onChange={(e) => setH((cur) => (e.target.checked ? cur.filter((x) => x !== id) : [...cur, id]))} />
            <span className="w-40">{NAMES[id]}</span>
            <button type="button" aria-label={`Move ${NAMES[id]} up`} disabled={i === 0} onClick={() => move(i, -1)} className="rounded border border-white/10 px-2 text-xs disabled:opacity-30">Up</button>
            <button type="button" aria-label={`Move ${NAMES[id]} down`} disabled={i === o.length - 1} onClick={() => move(i, 1)} className="rounded border border-white/10 px-2 text-xs disabled:opacity-30">Down</button>
          </li>
        ))}
      </ul>
      <div className="flex gap-2 px-5 pb-4">
        <Button size="sm" onClick={() => void onSave(o, h).then(onClose)}>Save</Button>
        <Button size="sm" variant="secondary" onClick={() => { setO(DEFAULT_ORDER); setH([]); }}>Reset</Button>
        <Button size="sm" variant="secondary" onClick={onClose}>Cancel</Button>
      </div>
    </Card>
  );
}

function EmailCard({ tenant }: { tenant: string }) {
  const [to, setTo] = useState("");
  const [at, setAt] = useState("");
  const [period, setPeriod] = useState("7d");
  const [msg, setMsg] = useState<string | null>(null);
  useEffect(() => {
    fetch("/api/v1/settings", { credentials: "same-origin" }).then((r) => r.json()).then((b: { dashboard_email?: { dashboard_email_to?: string; dashboard_email_at?: string; dashboard_email_period?: string } }) => {
      setTo(b.dashboard_email?.dashboard_email_to ?? ""); setAt(b.dashboard_email?.dashboard_email_at ?? ""); setPeriod(b.dashboard_email?.dashboard_email_period ?? "7d");
    }).catch(() => undefined);
  }, []);
  const save = async () => {
    const r = await fetch("/api/v1/settings", { method: "PUT", credentials: "same-origin", headers: { "content-type": "application/json" }, body: JSON.stringify({ dashboard_email_to: to, dashboard_email_at: at, dashboard_email_period: period }) });
    setMsg(r.ok ? (to && at ? `Saved. Sent every day at ${at} (server time).` : "Saved. Daily e-mail is off.") : ((await r.json().catch(() => ({}))) as { error?: string }).error ?? `HTTP ${r.status}`);
  };
  const sendNow = async () => {
    const r = await fetch(`/api/v1/dashboard/email${tenant ? `?tenant=${encodeURIComponent(tenant)}` : ""}`, { method: "POST", credentials: "same-origin" });
    const b = (await r.json().catch(() => ({}))) as { error?: string; sent_to?: string[] };
    setMsg(r.ok ? `Sent to ${(b.sent_to ?? []).join(", ")}` : b.error ?? `HTTP ${r.status}`);
  };
  return (
    <Card>
      <CardHeader title="E-mail the snapshot" hint="A plain-text summary with the totals and top lists. Needs SMTP_* settings in kira.env." />
      <div className="flex flex-wrap items-center gap-2 px-5 pb-4 text-xs text-slate-300">
        <input value={to} onChange={(e) => setTo(e.target.value)} placeholder="name@company.com, other@company.com" aria-label="Recipients" className={`${field} w-72`} />
        <select className={field} aria-label="Snapshot period" value={period} onChange={(e) => setPeriod(e.target.value)}>{PERIODS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
        <label className="flex items-center gap-1">Every day at <input type="time" className={field} value={at} onChange={(e) => setAt(e.target.value)} aria-label="Send time (server clock)" /></label>
        <Button size="sm" onClick={() => void save()}>Save</Button>
        <Button size="sm" variant="secondary" onClick={() => void sendNow()}>Send now</Button>
        {msg ? <span className="text-slate-400">{msg}</span> : null}
      </div>
    </Card>
  );
}

export function ChartsPage({ tenant }: { tenant: string }) {
  const isAdmin = useSession()?.me.role === "admin";
  const [period, setPeriod] = useState("today");
  const [data, setData] = useState<Data | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [mode, setMode] = useState("10");
  const [at, setAt] = useState("07:00");
  const [order, setOrder] = useState<string[]>(DEFAULT_ORDER);
  const [hidden, setHidden] = useState<string[]>([]);
  const [editing, setEditing] = useState(false);
  const [tv, setTv] = useState(false);

  useEffect(() => {
    fetch("/api/v1/charts/layout", { credentials: "same-origin" }).then((r) => (r.ok ? r.json() : null)).then((b: { order: string[]; hidden: string[] } | null) => {
      if (!b) return;
      // Charts added in a later version appear at the end for people who saved a layout before.
      setOrder([...b.order, ...DEFAULT_ORDER.filter((id) => !b.order.includes(id))]);
      setHidden(b.hidden);
    }).catch(() => undefined);
  }, []);
  useEffect(() => {
    if (!tv) return;
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") setTv(false); };
    window.addEventListener("keydown", esc);
    return () => window.removeEventListener("keydown", esc);
  }, [tv]);
  const saveLayout = async (o: string[], h: string[]) => {
    const r = await fetch("/api/v1/charts/layout", { method: "PUT", credentials: "same-origin", headers: { "content-type": "application/json" }, body: JSON.stringify({ order: o, hidden: h }) });
    if (r.ok) { setOrder(o); setHidden(h); } else setError(`Could not save the layout (HTTP ${r.status})`);
  };

  const load = useCallback(async (refresh = false) => {
    try {
      const q = new URLSearchParams({ period, ...(tenant ? { tenant } : {}), ...(refresh ? { refresh: "true" } : {}) });
      const r = await fetch(`/api/v1/dashboard?${q}`, { credentials: "same-origin" });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const d = (await r.json()) as Data;
      setData(d);
      setMode(d.refresh_at ? "daily" : String(d.refresh_minutes));
      if (d.refresh_at) setAt(d.refresh_at);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, [period, tenant]);

  useEffect(() => {
    setData(null);
    void load();
    // The server decides when data changes; asking once a minute picks it up.
    const id = window.setInterval(() => void load(), 60_000);
    return () => window.clearInterval(id);
  }, [load]);

  const save = async (nextMode: string, nextAt: string) => {
    setMode(nextMode);
    setAt(nextAt);
    if (nextMode === "daily" && !nextAt) return;
    const body = nextMode === "daily" ? { dashboard_refresh_at: nextAt } : { dashboard_refresh_at: "", dashboard_refresh_minutes: Number(nextMode) };
    const r = await fetch("/api/v1/settings", { method: "PUT", credentials: "same-origin", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    if (!r.ok) setError(`Could not save the refresh setting (HTTP ${r.status})`);
  };

  const hourly = period === "today";
  const render = (id: string, d: Data) => {
    switch (id) {
      case "traffic": return <Trend key={id} title="Traffic" data={d.series} hourly={hourly} format={fmtBytes} lines={[{ key: "down", name: "Download", color: "#34d399" }, { key: "up", name: "Upload", color: "#38bdf8" }]} />;
      case "requests": return <Trend key={id} title="Requests" data={d.series} hourly={hourly} format={fmtNumber} lines={[{ key: "allowed", name: "Allowed", color: "#34d399" }, { key: "blocked", name: "Blocked", color: "#fb7185" }]} />;
      case "users": return <Top key={id} title="Top users" rows={d.users} metric="bytes" color="#34d399" link={q} />;
      case "sites": return <Top key={id} title="Top sites" rows={d.sites} metric="events" color="#38bdf8" link={(k) => `/urls?domain=${encodeURIComponent(k)}`} />;
      case "categories": return <Top key={id} title="Web categories" rows={d.categories} metric="events" color="#a78bfa" link={q} />;
      case "applications": return <Top key={id} title="Applications" rows={d.applications} metric="bytes" color="#fbbf24" link={q} />;
      case "productivity": return <Top key={id} title="Productivity" rows={d.productivity} metric="events" color="#2dd4bf" />;
      case "blocked_sites": return <Top key={id} title="Blocked sites" rows={d.blocked_sites} metric="blocked" color="#fb7185" link={(k) => `/urls?domain=${encodeURIComponent(k)}`} />;
      default: return <Top key={id} title="Threats" rows={d.threats} metric="events" color="#f43f5e" link={q} />;
    }
  };
  const shown = order.filter((id) => !hidden.includes(id));
  const body = data ? (
    <div className={`grid gap-4 ${tv ? "xl:grid-cols-3" : ""} lg:grid-cols-2`}>{shown.map((id) => render(id, data))}</div>
  ) : null;
  if (tv) {
    return (
      <div className="fixed inset-0 z-50 overflow-auto bg-[#070b14] p-6" data-testid="charts-tv">
        <div className="mb-4 flex items-center gap-3 text-sm text-slate-400">
          <span className="text-lg font-semibold text-slate-100">Kira</span>
          {PERIODS.map(([value, label]) => (
            <button key={value} type="button" aria-pressed={period === value} onClick={() => setPeriod(value)}
              className={`rounded-lg border px-3 py-1 text-xs ${period === value ? "border-emerald-400/50 bg-emerald-400/15 text-emerald-200" : "border-white/10 text-slate-400"}`}>{label}</button>
          ))}
          <span className="ml-auto">{data ? `Updated ${new Date(data.generated).toLocaleString()}` : "Loading..."} · updates by itself</span>
          <Button size="sm" variant="secondary" onClick={() => setTv(false)}>Exit (Esc)</Button>
        </div>
        {body}
      </div>
    );
  }
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
        {PERIODS.map(([value, label]) => (
          <button key={value} type="button" aria-pressed={period === value} onClick={() => setPeriod(value)}
            className={`rounded-lg border px-3 py-1 text-xs ${period === value ? "border-emerald-400/50 bg-emerald-400/15 text-emerald-200" : "border-white/10 text-slate-400 hover:text-slate-200"}`}>{label}</button>
        ))}
        <span className="ml-auto">{data ? `Updated ${new Date(data.generated).toLocaleString()}` : "Loading..."}</span>
        <Button size="sm" variant="secondary" onClick={() => void load(true)}>Update charts</Button>
        <Button size="sm" variant="secondary" onClick={() => setEditing((v) => !v)}>Choose charts</Button>
        <Button size="sm" variant="secondary" onClick={() => { setTv(true); void document.documentElement.requestFullscreen?.()?.catch(() => undefined); }}>TV mode</Button>
        {isAdmin ? (
          <>
            <select className={field} aria-label="Refresh schedule" value={mode} onChange={(e) => void save(e.target.value, at)}>
              {["5", "10", "15", "30", "60"].map((m) => <option key={m} value={m}>Every {m} minutes</option>)}
              {!["5", "10", "15", "30", "60", "daily"].includes(mode) ? <option value={mode}>Every {mode} minutes</option> : null}
              <option value="daily">Once a day at...</option>
            </select>
            {mode === "daily" ? <input type="time" className={field} aria-label="Daily refresh time (server clock)" value={at} onChange={(e) => void save("daily", e.target.value)} /> : null}
          </>
        ) : null}
      </div>
      {error ? <p role="alert" className="text-xs text-rose-300">{error}</p> : null}
      {editing ? <Customise order={order} hidden={hidden} onSave={saveLayout} onClose={() => setEditing(false)} /> : null}
      {body}
      {isAdmin ? <EmailCard tenant={tenant} /> : null}
    </div>
  );
}
