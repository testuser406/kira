import { useCallback, useEffect, useState } from "react";
import { Badge, Button, Card, CardHeader, Empty } from "./ui";

interface Group { key: string; name: string; severity: string; hits: number; users: number }
interface UserRow { user: string; hits: number; groups: string[]; score: number }
interface Profile { user: string; days: number; score: number; total: number; daily: { day: string; count: number }[]; groups: { group: string; count: number }[]; hits: { ts: string; term: string; group_name: string; blocked: boolean }[] }
interface Hit { ts: string; user: string; engine: string; term: string; blocked: boolean; group: string; group_name: string; severity: string; matched: string }
interface Report { days: number; total: number; groups: Group[]; users: UserRow[]; hits: Hit[] }
interface GroupCfg { key: string; name: string; severity: string; enabled: boolean; builtin_terms: number }
interface Term { id: string; group: string; term: string; exclude: boolean }

async function json<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, { credentials: "same-origin", ...init });
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try { const b = (await res.json()) as { error?: string }; if (b.error) msg = b.error; } catch { /* keep status */ }
    throw new Error(msg);
  }
  return (await res.json()) as T;
}
const field = "rounded border border-white/10 bg-black/30 px-2 py-1.5 text-xs text-slate-200";
const tone = (s: string) => (s === "high" ? "rose" : s === "medium" ? "amber" : "slate") as "rose" | "amber" | "slate";

export function SafeguardingPage({ tenant }: { tenant: string }) {
  const [days, setDays] = useState(7);
  const [group, setGroup] = useState("");
  const [department, setDepartment] = useState("");
  const [departments, setDepartments] = useState<string[]>([]);
  const [rep, setRep] = useState<Report | null>(null);
  const [cfg, setCfg] = useState<{ groups: GroupCfg[]; terms: Term[] } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [profile, setProfile] = useState<Profile | null>(null);
  const [form, setForm] = useState({ group: "self_harm", term: "", exclude: false });
  const tq = tenant ? `&tenant=${encodeURIComponent(tenant)}` : "";

  const loadReport = useCallback(async () => {
    try { setRep(await json<Report>(`/api/v1/safeguarding?days=${days}&group=${group}&department=${encodeURIComponent(department)}${tq}`)); } catch (err) { setError((err as Error).message); }
  }, [days, group, department, tq]);
  const loadCfg = useCallback(async () => {
    try { setCfg(await json(`/api/v1/safeguarding/groups?${tq.slice(1)}`)); } catch (err) { setError((err as Error).message); }
  }, [tq]);
  useEffect(() => { void loadReport(); }, [loadReport]);
  useEffect(() => { void loadCfg(); }, [loadCfg]);
  useEffect(() => {
    json<{ departments: { name: string }[] }>("/api/v1/directory?limit=1").then((d) => setDepartments(d.departments.map((x) => x.name))).catch(() => setDepartments([]));
  }, []);

  const openProfile = async (user: string) => {
    setError(null);
    try { setProfile(await json<Profile>(`/api/v1/safeguarding/user?user=${encodeURIComponent(user)}&days=30${tq}`)); } catch (err) { setError((err as Error).message); }
  };
  const act = async (fn: () => Promise<unknown>) => {
    setError(null);
    try { await fn(); await Promise.all([loadCfg(), loadReport()]); } catch (err) { setError((err as Error).message); }
  };
  const send = (url: string, method: string, body?: unknown) =>
    json<unknown>(url, { method, headers: { "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });

  return (
    <div className="space-y-4">
      {error ? <p role="alert" className="text-xs text-rose-300">{error}</p> : null}
      <Card>
        <CardHeader title="Safeguarding" hint="Internet searches matched against keyword groups. Add a 'Safeguarding hit' alert rule to be told as it happens." />
        <div className="space-y-3 px-4 pb-4 text-xs text-slate-300">
          <div className="flex flex-wrap items-center gap-2">
            <select className={field} aria-label="Period" value={days} onChange={(e) => setDays(Number(e.target.value))}>
              {[1, 7, 30, 90].map((d) => <option key={d} value={d}>Last {d} day{d > 1 ? "s" : ""}</option>)}
            </select>
            <select className={field} aria-label="Group" value={group} onChange={(e) => setGroup(e.target.value)}>
              <option value="">All groups</option>
              {(cfg?.groups ?? []).map((g) => <option key={g.key} value={g.key}>{g.name}</option>)}
            </select>
            {departments.length ? (
              <select className={field} aria-label="Department" value={department} onChange={(e) => setDepartment(e.target.value)}>
                <option value="">All departments</option>
                {departments.map((d) => <option key={d} value={d}>{d}</option>)}
              </select>
            ) : null}
            <span>{rep ? `${rep.total} matching searches` : "Loading..."}</span>
          </div>
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            {(rep?.groups ?? []).map((g) => (
              <button key={g.key} type="button" onClick={() => setGroup(group === g.key ? "" : g.key)}
                className={`rounded border px-3 py-2 text-left ${group === g.key ? "border-sky-400/60" : "border-white/10"} bg-black/20`}>
                <div className="flex items-center justify-between gap-2"><span className="font-medium text-slate-100">{g.name}</span><Badge tone={tone(g.severity)}>{g.severity}</Badge></div>
                <div className="mt-1 text-lg tabular-nums text-slate-100">{g.hits}</div>
                <div className="text-[11px] text-slate-400">{g.users} user{g.users === 1 ? "" : "s"}</div>
              </button>
            ))}
          </div>
        </div>
      </Card>

      <div className="grid gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader title="Users by risk score" hint="Severity-weighted, night searches count more, repeats over several days and several groups raise it." />
          <div className="px-4 pb-4 text-xs text-slate-300">
            {rep && rep.users.length ? (
              <table className="w-full"><tbody>
                {rep.users.map((u) => (
                  <tr key={u.user} className="border-t border-white/5"><td className="py-1"><button type="button" className="text-sky-300 hover:underline" onClick={() => void openProfile(u.user)}>{u.user}</button></td><td className="text-right tabular-nums" title="Risk score">{u.score}</td><td className="pl-2 text-right tabular-nums text-slate-400" title="Matches">{u.hits}</td><td className="pl-2 text-slate-400">{u.groups.join(", ")}</td></tr>
                ))}
              </tbody></table>
            ) : <Empty title="No matches in this period." />}
          </div>
        </Card>
        <div className="lg:col-span-2">
          <Card>
            <CardHeader title="Recent matches" />
            <div className="max-h-96 overflow-auto px-4 pb-4 text-xs text-slate-300">
              {rep && rep.hits.length ? (
                <table className="w-full"><thead className="text-left text-slate-400"><tr><th>Time</th><th>User</th><th>Search</th><th>Group</th></tr></thead><tbody>
                  {rep.hits.map((h, i) => (
                    <tr key={i} className="border-t border-white/5 align-top">
                      <td className="whitespace-nowrap py-1 pr-2">{new Date(h.ts).toLocaleString()}</td>
                      <td className="pr-2">{h.user}</td>
                      <td className="pr-2">{h.term}{h.blocked ? <Badge tone="rose">blocked</Badge> : null}</td>
                      <td><Badge tone={tone(h.severity)}>{h.group_name}</Badge></td>
                    </tr>
                  ))}
                </tbody></table>
              ) : <Empty title="Nothing to show." />}
            </div>
          </Card>
        </div>
      </div>

      {profile ? (
        <Card>
          <CardHeader title={`Profile: ${profile.user}`} hint={`Last ${profile.days} days: risk score ${profile.score}, ${profile.total} matches.`} />
          <div className="space-y-3 px-4 pb-4 text-xs text-slate-300">
            <div className="flex h-16 items-end gap-1" aria-label="Matches per day">
              {profile.daily.map((d) => (
                <div key={d.day} title={`${d.day}: ${d.count}`} className="w-3 rounded-t bg-sky-400/70" style={{ height: `${Math.max(8, (d.count / Math.max(...profile.daily.map((x) => x.count))) * 100)}%` }} />
              ))}
            </div>
            <p>{profile.groups.map((g) => `${g.group} (${g.count})`).join(", ") || "No matches."}</p>
            <ul className="max-h-48 overflow-auto">
              {profile.hits.map((h, i) => <li key={i} className="border-t border-white/5 py-1">{new Date(h.ts).toLocaleString()} - {h.term} <Badge tone="slate">{h.group_name}</Badge></li>)}
            </ul>
            <div className="flex gap-2"><a className="text-sky-300 hover:underline" href={`#/urls?user=${encodeURIComponent(profile.user)}`}>View this user's URLs</a><Button size="sm" onClick={() => setProfile(null)}>Close</Button></div>
          </div>
        </Card>
      ) : null}

      <Card>
        <CardHeader title="Keyword library" hint="Built-in lists can be switched off per group. Add your own terms, or exclusions that cancel a match (group * applies to all)." />
        <div className="space-y-3 px-4 pb-4 text-xs text-slate-300">
          <div className="flex flex-wrap gap-3">
            {(cfg?.groups ?? []).map((g) => (
              <label key={g.key} className="flex items-center gap-1.5">
                <input type="checkbox" checked={g.enabled} onChange={(e) => void act(() => send(`/api/v1/safeguarding/groups/${g.key}`, "PUT", { enabled: e.target.checked, tenant: tenant || undefined }))} />
                {g.name} <span className="text-slate-500">({g.builtin_terms})</span>
              </label>
            ))}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select className={field} aria-label="Term group" value={form.group} onChange={(e) => setForm({ ...form, group: e.target.value })}>
              {form.exclude ? <option value="*">All groups (*)</option> : null}
              {(cfg?.groups ?? []).map((g) => <option key={g.key} value={g.key}>{g.name}</option>)}
            </select>
            <input className={`${field} w-56`} aria-label="Term" placeholder="term (3+ letters)" value={form.term} onChange={(e) => setForm({ ...form, term: e.target.value })} />
            <label className="flex items-center gap-1"><input type="checkbox" checked={form.exclude} onChange={(e) => setForm({ ...form, exclude: e.target.checked, group: e.target.checked ? "*" : "self_harm" })} />Exclusion</label>
            <Button size="sm" onClick={() => void act(async () => { await send("/api/v1/safeguarding/terms", "POST", { ...form, tenant: tenant || undefined }); setForm({ ...form, term: "" }); })}>Add</Button>
          </div>
          {cfg && cfg.terms.length ? (
            <table className="w-full"><tbody>
              {cfg.terms.map((t) => (
                <tr key={t.id} className="border-t border-white/5">
                  <td className="py-1">{t.term}</td><td>{t.exclude ? <Badge tone="slate">exclusion</Badge> : <Badge tone="amber">include</Badge>}</td><td>{t.group}</td>
                  <td className="text-right"><button type="button" className="text-rose-300 hover:underline" onClick={() => void act(() => send(`/api/v1/safeguarding/terms?id=${t.id}${tq}`, "DELETE"))}>Remove</button></td>
                </tr>
              ))}
            </tbody></table>
          ) : <p className="text-slate-500">No custom terms yet.</p>}
        </div>
      </Card>
    </div>
  );
}
