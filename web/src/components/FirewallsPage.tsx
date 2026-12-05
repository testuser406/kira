import { useCallback, useEffect, useState } from "react";
import { fmtNumber } from "../format";
import { Badge, Button, Card, CardHeader, Empty } from "./ui";

interface TenantRow { id: string; slug: string; name: string; is_default: boolean; last_event_at: string | null; events_24h: number; history_days: number | null }
interface SourceRow { id: string; tenant_id: string; cidr: string; label: string }
interface UserRow { id: string; username: string; role: string; disabled: boolean; tenants: string[] }

async function json<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, { credentials: "same-origin", ...init });
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try { const b = (await res.json()) as { error?: string }; if (b.error) msg = b.error; } catch { /* keep status */ }
    throw new Error(msg);
  }
  return (await res.json()) as T;
}
const send = (method: string, url: string, body?: unknown) =>
  json<unknown>(url, { method, headers: { "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });

const field = "rounded border border-white/10 bg-black/30 px-2 py-1.5 text-xs text-slate-200";

export function FirewallsPage() {
  const [tenants, setTenants] = useState<TenantRow[] | null>(null);
  const [sources, setSources] = useState<SourceRow[]>([]);
  const [users, setUsers] = useState<UserRow[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  const [cidr, setCidr] = useState<Record<string, string>>({});
  const [nu, setNu] = useState({ username: "", password: "", role: "viewer" });

  const load = useCallback(async () => {
    try {
      const f = await json<{ tenants: TenantRow[]; sources: SourceRow[] }>("/api/v1/firewalls");
      setTenants(f.tenants); setSources(f.sources);
      setUsers((await json<{ users: UserRow[] }>("/api/v1/access")).users);
    } catch (err) { setError((err as Error).message); }
  }, []);
  useEffect(() => { void load(); }, [load]);

  const run = async (fn: () => Promise<unknown>) => {
    setError(null);
    try { await fn(); await load(); } catch (err) { setError((err as Error).message); }
  };

  const toggleTenant = (u: UserRow, t: string) => {
    const next = u.tenants.includes(t) ? u.tenants.filter((x) => x !== t) : [...u.tenants, t];
    void run(() => send("PUT", `/api/v1/users/${u.id}/tenants`, { slugs: next }));
  };

  return (
    <div className="space-y-4">
      {error ? <p role="alert" className="text-xs text-rose-300">{error}</p> : null}
      <Card>
        <CardHeader title="Firewalls" hint="Each firewall or site is a separate dataset. Logs are routed by the address they come from; changes apply within 30 seconds, no restart." />
        <div className="space-y-3 px-4 pb-4 text-xs text-slate-300">
          {tenants === null ? <Empty title="Loading..." /> : tenants.map((t) => (
            <div key={t.id} className="rounded-lg border border-white/[0.06] p-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-sm text-slate-100">{t.name}</span>
                <span className="font-mono text-slate-500">{t.slug}</span>
                {t.is_default ? <Badge>default</Badge> : null}
                <span className="ml-auto text-slate-500">
                  {t.last_event_at ? `last log ${new Date(t.last_event_at).toLocaleString()}` : "no logs yet"} - {fmtNumber(t.events_24h)} events / 24 h
                </span>
              </div>
              <label className="mt-2 flex flex-wrap items-center gap-2 text-slate-500">
                Keep report history for
                <select className={field} value={t.history_days ?? ""} onChange={(e) => {
                  const days = e.target.value ? Number(e.target.value) : null;
                  if (days !== null && !window.confirm(`Report data older than ${days} days for ${t.name} will be deleted within minutes. Continue?`)) return;
                  void run(() => send("PUT", `/api/v1/firewalls/${t.slug}/history`, { days }));
                }}>
                  <option value="">400 days (default)</option>
                  {[30, 60, 90, 180, 365, 730].map((d) => <option key={d} value={d}>{d} days</option>)}
                  {t.history_days !== null && ![30, 60, 90, 180, 365, 730].includes(t.history_days) ? <option value={t.history_days}>{t.history_days} days</option> : null}
                </select>
              </label>
              <div className="mt-2 flex flex-wrap items-center gap-1.5">
                {sources.filter((s) => s.tenant_id === t.id).map((s) => (
                  <span key={s.id} className="inline-flex items-center gap-1 rounded-md bg-white/[0.06] px-2 py-0.5 font-mono">
                    {s.cidr}{s.label ? <span className="font-sans text-slate-500"> {s.label}</span> : null}
                    <button type="button" aria-label={`Remove ${s.cidr}`} className="text-slate-500 hover:text-rose-300" onClick={() => void run(() => send("DELETE", `/api/v1/firewalls/sources/${s.id}`))}>x</button>
                  </span>
                ))}
                <input className={`${field} w-44`} placeholder="10.0.0.0/24 or 10.0.0.1" aria-label={`Source address for ${t.name}`}
                  value={cidr[t.slug] ?? ""} onChange={(e) => setCidr({ ...cidr, [t.slug]: e.target.value })}
                  onKeyDown={(e) => { if (e.key === "Enter") void run(async () => { await send("POST", `/api/v1/firewalls/${t.slug}/sources`, { cidr: cidr[t.slug] ?? "" }); setCidr({ ...cidr, [t.slug]: "" }); }); }} />
                <Button size="sm" variant="secondary" onClick={() => void run(async () => { await send("POST", `/api/v1/firewalls/${t.slug}/sources`, { cidr: cidr[t.slug] ?? "" }); setCidr({ ...cidr, [t.slug]: "" }); })}>Add source</Button>
              </div>
              {sources.every((s) => s.tenant_id !== t.id) ? <p className="mt-1 text-[11px] text-slate-500">No sources: this firewall only receives logs when it is the default or listed in TENANT_MAP.</p> : null}
            </div>
          ))}
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <input className={`${field} w-36`} placeholder="slug (e.g. branch-1)" aria-label="Slug" value={slug} onChange={(e) => setSlug(e.target.value)} />
            <input className={`${field} w-48`} placeholder="Name (e.g. Branch office)" aria-label="Name" value={name} onChange={(e) => setName(e.target.value)} />
            <Button size="sm" onClick={() => void run(async () => { await send("POST", "/api/v1/firewalls", { slug, name }); setSlug(""); setName(""); })}>Add firewall</Button>
          </div>
        </div>
      </Card>

      <Card>
        <CardHeader title="Users and access" hint="Viewers see every firewall unless limited here. Tick firewalls to limit a viewer to them; untick all to lift the limit. Administrators always see everything." />
        <div className="space-y-2 px-4 pb-4 text-xs text-slate-300">
          {users.map((u) => (
            <div key={u.id} className="flex flex-wrap items-center gap-2 border-t border-white/[0.05] pt-2 first:border-0 first:pt-0">
              <span className="w-40 text-slate-100">{u.username}</span>
              <Badge tone={u.role === "admin" ? "emerald" : "slate"}>{u.role}</Badge>
              {u.disabled ? <Badge tone="rose">disabled</Badge> : null}
              {u.role === "admin" ? <span className="text-slate-500">all firewalls</span> : (tenants ?? []).map((t) => (
                <label key={t.id} className="flex items-center gap-1">
                  <input type="checkbox" checked={u.tenants.includes(t.slug)} onChange={() => toggleTenant(u, t.slug)} />{t.name}
                </label>
              ))}
              {u.role !== "admin" && u.tenants.length === 0 ? <span className="text-slate-500">(all)</span> : null}
              <button type="button" className="ml-auto text-rose-300 hover:underline" onClick={() => { if (window.confirm(`Delete user ${u.username}?`)) void run(() => send("DELETE", `/api/v1/users/${u.id}`)); }}>Delete</button>
            </div>
          ))}
          <div className="flex flex-wrap items-center gap-2 pt-2">
            <input className={`${field} w-36`} placeholder="Username" aria-label="Username" value={nu.username} onChange={(e) => setNu({ ...nu, username: e.target.value })} />
            <input className={`${field} w-40`} type="password" placeholder="Password (10+ chars)" aria-label="Password" value={nu.password} onChange={(e) => setNu({ ...nu, password: e.target.value })} />
            <select className={field} aria-label="Role" value={nu.role} onChange={(e) => setNu({ ...nu, role: e.target.value })}>
              <option value="viewer">Viewer</option><option value="admin">Administrator</option>
            </select>
            <Button size="sm" onClick={() => void run(async () => { await send("POST", "/api/v1/users", nu); setNu({ username: "", password: "", role: "viewer" }); })}>Add user</Button>
          </div>
        </div>
      </Card>
    </div>
  );
}
