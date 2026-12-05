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

function Top({ title, rows, metric, color }: { title: string; rows: { key: string }[]; metric: "events" | "bytes" | "blocked"; color: string }) {
  const format = metric === "bytes" ? fmtBytes : fmtNumber;
  return (
    <Card>
      <CardHeader title={title} hint={metric === "bytes" ? "by traffic" : metric === "blocked" ? "by blocked requests" : "by requests"} />
      {rows.length === 0 ? <Empty title="No data for this period" /> : (
        <div className="px-2 pb-3" style={{ height: Math.max(120, rows.length * 28 + 24) }}>
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={rows} layout="vertical" margin={{ top: 0, right: 12, left: 8, bottom: 0 }}>
              <XAxis type="number" allowDecimals={false} tickFormatter={format} tick={AXIS} />
              <YAxis type="category" dataKey="key" width={130} tick={AXIS} interval={0} tickFormatter={(k: string) => (k.length > 20 ? `${k.slice(0, 19)}…` : k)} />
              <Tooltip contentStyle={TIP} cursor={{ fill: "rgba(255,255,255,0.04)" }} formatter={(v) => format(Number(v))} />
              <Bar dataKey={metric} fill={color} radius={[0, 4, 4, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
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
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
        {PERIODS.map(([value, label]) => (
          <button key={value} type="button" aria-pressed={period === value} onClick={() => setPeriod(value)}
            className={`rounded-lg border px-3 py-1 text-xs ${period === value ? "border-emerald-400/50 bg-emerald-400/15 text-emerald-200" : "border-white/10 text-slate-400 hover:text-slate-200"}`}>{label}</button>
        ))}
        <span className="ml-auto">{data ? `Updated ${new Date(data.generated).toLocaleString()}` : "Loading..."}</span>
        <Button size="sm" variant="secondary" onClick={() => void load(true)}>Update charts</Button>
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
      {data ? (
        <>
          <div className="grid gap-4 xl:grid-cols-2">
            <Trend title="Traffic" data={data.series} hourly={hourly} format={fmtBytes} lines={[{ key: "down", name: "Download", color: "#34d399" }, { key: "up", name: "Upload", color: "#38bdf8" }]} />
            <Trend title="Requests" data={data.series} hourly={hourly} format={fmtNumber} lines={[{ key: "allowed", name: "Allowed", color: "#34d399" }, { key: "blocked", name: "Blocked", color: "#fb7185" }]} />
          </div>
          <div className="grid gap-4 lg:grid-cols-2">
            <Top title="Top users" rows={data.users} metric="bytes" color="#34d399" />
            <Top title="Top sites" rows={data.sites} metric="events" color="#38bdf8" />
            <Top title="Web categories" rows={data.categories} metric="events" color="#a78bfa" />
            <Top title="Applications" rows={data.applications} metric="bytes" color="#fbbf24" />
            <Top title="Productivity" rows={data.productivity} metric="events" color="#2dd4bf" />
            <Top title="Blocked sites" rows={data.blocked_sites} metric="blocked" color="#fb7185" />
            <Top title="Threats" rows={data.threats} metric="events" color="#f43f5e" />
          </div>
        </>
      ) : null}
    </div>
  );
}
