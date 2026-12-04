import { useCallback, useEffect, useState } from "react";
import { Badge, Button, Card, CardHeader, Empty } from "./ui";

interface DirUser { username: string; display_name: string; email: string; department: string; office: string; groups: string[]; source: string }
interface Count { name: string; users: number }
interface Sync { last_run: string | null; ok: boolean; message: string; users: number }
interface Provider { source: string; configured: boolean; sync: Sync | null }
const PROVIDERS: Record<string, [string, string]> = {
  ldap: ["LDAP / Active Directory", "Set LDAP_URL, LDAP_BIND_DN, LDAP_BIND_PASSWORD and LDAP_BASE_DN"],
  entra: ["Microsoft Entra ID", "Set ENTRA_TENANT_ID, ENTRA_CLIENT_ID and ENTRA_CLIENT_SECRET (app with User.Read.All and GroupMember.Read.All)"],
  google: ["Google Workspace", "Set GOOGLE_SA_KEY_FILE and GOOGLE_ADMIN_EMAIL (service account with domain-wide delegation)"],
};
interface History {
  user: string;
  sessions: { ip: string; mac: string; source: string; started_at: string; ended_at: string | null }[];
  departments: { department: string; office: string; changed_at: string }[];
}
interface Dir { total: number; users: DirUser[]; departments: Count[]; offices: Count[]; groups: Count[]; providers: Provider[] }

async function call<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, { credentials: "same-origin", ...init });
  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try { const b = (await res.json()) as { error?: string }; if (b.error) msg = b.error; } catch { /* keep status */ }
    throw new Error(msg);
  }
  return (await res.json()) as T;
}
const field = "rounded border border-white/10 bg-black/30 px-2 py-1.5 text-xs text-slate-200";
const SAMPLE = "username,name,email,department,office,groups\nalice,Alice Smith,alice@example.com,Sales,London,staff;managers\nbob,Bob Jones,bob@example.com,IT,Leeds,staff";

export function DirectoryPage() {
  const [dir, setDir] = useState<Dir | null>(null);
  const [search, setSearch] = useState("");
  const [department, setDepartment] = useState("");
  const [csv, setCsv] = useState("");
  const [replace, setReplace] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<History | null>(null);
  const showHistory = async (user: string) => {
    try { setHistory(await call<History>(`/api/v1/identity/history?user=${encodeURIComponent(user)}`)); setError(null); } catch (err) { setError((err as Error).message); }
  };

  const load = useCallback(async () => {
    try { setDir(await call<Dir>(`/api/v1/directory?search=${encodeURIComponent(search)}&department=${encodeURIComponent(department)}`)); setError(null); } catch (err) { setError((err as Error).message); }
  }, [search, department]);
  useEffect(() => { void load(); }, [load]);

  const act = async (fn: () => Promise<string>) => {
    setError(null); setMsg(null);
    try { setMsg(await fn()); await load(); } catch (err) { setError((err as Error).message); }
  };
  const onFile = async (f: File | undefined) => { if (f) setCsv(await f.text()); };

  return (
    <div className="space-y-4">
      {error ? <p role="alert" className="text-xs text-rose-300">{error}</p> : null}
      {msg ? <p className="text-xs text-emerald-300">{msg}</p> : null}
      <Card>
        <CardHeader title="Directory" hint="Department, office and group per user. Used by the Department report and the Safeguarding filters. User names are matched without DOMAIN\ or @suffix." />
        <div className="space-y-2 px-4 pb-4 text-xs text-slate-300">
          <p>{dir ? `${dir.total} users, ${dir.departments.length} departments, ${dir.offices.length} offices, ${dir.groups.length} groups.` : "Loading..."}</p>
          {(dir?.providers ?? []).map((p) => (
            <div key={p.source} className="flex flex-wrap items-center gap-2 border-t border-white/5 pt-2">
              <span className="w-44 font-medium text-slate-200">{PROVIDERS[p.source]?.[0] ?? p.source}</span>
              {p.configured ? <Badge tone="emerald">configured</Badge> : <Badge tone="slate">not configured</Badge>}
              {p.sync?.last_run ? <span>last sync {new Date(p.sync.last_run).toLocaleString()} - {p.sync.ok ? `${p.sync.users} users` : <span className="text-rose-300">{p.sync.message}</span>}</span> : null}
              {p.configured
                ? <Button size="sm" onClick={() => void act(async () => `Synced ${(await call<{ synced: number }>(`/api/v1/directory/sync?source=${p.source}`, { method: "POST" })).synced} users`)}>Sync now</Button>
                : <span className="text-slate-500">{PROVIDERS[p.source]?.[1]} in kira.env (optional {p.source.toUpperCase()}_SYNC_MINUTES) and restart Kira.</span>}
            </div>
          ))}
        </div>
      </Card>

      <Card>
        <CardHeader title="Import CSV" hint="Header row required: username plus any of name, email, department, office, groups (separate groups with ; or |)." />
        <div className="space-y-2 px-4 pb-4 text-xs text-slate-300">
          <textarea className={`${field} h-28 w-full font-mono`} aria-label="CSV" placeholder={SAMPLE} value={csv} onChange={(e) => setCsv(e.target.value)} />
          <div className="flex flex-wrap items-center gap-3">
            <input type="file" accept=".csv,text/csv" aria-label="CSV file" onChange={(e) => void onFile(e.target.files?.[0])} />
            <label className="flex items-center gap-1"><input type="checkbox" checked={replace} onChange={(e) => setReplace(e.target.checked)} />Remove CSV users missing from this file</label>
            <Button size="sm" onClick={() => void act(async () => { const r = await call<{ imported: number; removed: number }>(`/api/v1/directory/import?replace=${replace}`, { method: "POST", headers: { "Content-Type": "text/csv" }, body: csv }); return `Imported ${r.imported} users${r.removed ? `, removed ${r.removed}` : ""}`; })}>Import</Button>
            <button type="button" className="text-rose-300 hover:underline" onClick={() => { if (window.confirm("Delete all CSV-imported users?")) void act(async () => `Deleted ${(await call<{ deleted: number }>("/api/v1/directory?source=csv", { method: "DELETE" })).deleted} users`); }}>Delete CSV users</button>
          </div>
        </div>
      </Card>

      <Card>
        <CardHeader title="Users" />
        <div className="space-y-2 px-4 pb-4 text-xs text-slate-300">
          <div className="flex flex-wrap gap-2">
            <input className={`${field} w-56`} aria-label="Search" placeholder="Search user or name" value={search} onChange={(e) => setSearch(e.target.value)} />
            <select className={field} aria-label="Department" value={department} onChange={(e) => setDepartment(e.target.value)}>
              <option value="">All departments</option>
              {(dir?.departments ?? []).map((d) => <option key={d.name} value={d.name}>{d.name} ({d.users})</option>)}
            </select>
          </div>
          {dir && dir.users.length ? (
            <div className="max-h-96 overflow-auto"><table className="w-full"><thead className="text-left text-slate-400"><tr><th>User</th><th>Name</th><th>Department</th><th>Office</th><th>Groups</th><th>Source</th></tr></thead><tbody>
              {dir.users.map((u) => (
                <tr key={u.username} className="border-t border-white/5"><td className="py-1"><button type="button" className="hover:underline" title="History" onClick={() => void showHistory(u.username)}>{u.username}</button></td><td>{u.display_name}</td><td>{u.department}</td><td>{u.office}</td><td>{u.groups.join(", ")}</td><td><Badge tone="slate">{u.source}</Badge></td></tr>
              ))}
            </tbody></table></div>
          ) : <Empty title={dir ? "No users" : "Loading..."} hint={dir ? "Import a CSV or sync LDAP to fill the directory." : undefined} />}
        </div>
      </Card>

      {history ? (
        <Card>
          <CardHeader title={`History: ${history.user}`} hint="Department changes and the addresses this user was seen on." />
          <div className="space-y-1 px-4 pb-4 text-xs text-slate-300">
            {history.departments.map((d) => <p key={d.changed_at}>{new Date(d.changed_at).toLocaleString()}: {d.department || "(no department)"} {d.office}</p>)}
            {history.sessions.map((s) => <p key={s.ip + s.started_at}>{new Date(s.started_at).toLocaleString()} to {s.ended_at ? new Date(s.ended_at).toLocaleString() : "now"}: {s.ip} {s.mac} ({s.source})</p>)}
          </div>
        </Card>
      ) : null}
    </div>
  );
}
