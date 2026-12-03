import { useCallback, useEffect, useState } from "react";
import { Badge, Button, Card, CardHeader, Empty } from "./ui";

interface UserRow { username: string; emails_sent: number; emails_received: number; chat_messages: number; meetings: number; active_days: number }
interface Day { day: string; emails_sent: number; emails_received: number; chat_messages: number }
interface Sync { last_run: string | null; ok: boolean; message: string; rows: number }
interface Provider { source: string; configured: boolean; sync: Sync | null }
interface Data { from: string; to: string; users: UserRow[]; daily: Day[]; providers: Provider[] }

const PROVIDERS: Record<string, [string, string]> = {
  m365: ["Microsoft 365 (Exchange + Teams)", "Set ENTRA_TENANT_ID, ENTRA_CLIENT_ID and ENTRA_CLIENT_SECRET; grant the app Reports.Read.All and turn off report name concealment in the M365 admin center"],
  google: ["Google Workspace (Gmail)", "Set GOOGLE_SA_KEY_FILE and GOOGLE_ADMIN_EMAIL; delegate admin.reports.usage.readonly to the service account (Google has no per-user chat report)"],
};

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

export function CollabPage() {
  const [data, setData] = useState<Data | null>(null);
  const [search, setSearch] = useState("");
  const [days, setDays] = useState(30);
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    const to = new Date();
    const from = new Date(to.getTime() - days * 86400000);
    const d = (x: Date) => x.toISOString().slice(0, 10);
    try { setData(await call<Data>(`/api/v1/collab?from=${d(from)}&to=${d(to)}&search=${encodeURIComponent(search)}`)); setError(null); } catch (err) { setError((err as Error).message); }
  }, [search, days]);
  useEffect(() => { void load(); }, [load]);

  const sync = async (source: string) => {
    setError(null); setMsg(null);
    try {
      const r = await call<{ results: { ok: boolean; rows?: number; message?: string }[] }>(`/api/v1/collab/sync?source=${source}`, { method: "POST" });
      const x = r.results[0];
      if (x?.ok) setMsg(`Synced ${x.rows} daily rows`); else setError(x?.message ?? "Sync failed");
      await load();
    } catch (err) { setError((err as Error).message); }
  };

  const total = (k: keyof Day) => (data?.daily ?? []).reduce((a, d) => a + (d[k] as number), 0);
  const nf = (n: number) => n.toLocaleString();

  return (
    <div className="space-y-4">
      {error ? <p role="alert" className="text-xs text-rose-300">{error}</p> : null}
      {msg ? <p className="text-xs text-emerald-300">{msg}</p> : null}
      <Card>
        <CardHeader title="E-mail & chat activity" hint="Daily counts per user from the Microsoft 365 and Google Workspace usage reports. Counts only, never message content. Reports lag 2-3 days." />
        <div className="space-y-2 px-4 pb-4 text-xs text-slate-300">
          {(data?.providers ?? []).map((p) => (
            <div key={p.source} className="flex flex-wrap items-center gap-2 border-t border-white/5 pt-2">
              <span className="w-56 font-medium text-slate-200">{PROVIDERS[p.source]?.[0] ?? p.source}</span>
              {p.configured ? <Badge tone="emerald">configured</Badge> : <Badge tone="slate">not configured</Badge>}
              {p.sync?.last_run ? <span>last sync {new Date(p.sync.last_run).toLocaleString()} - {p.sync.ok ? `${p.sync.rows} rows` : <span className="text-rose-300">{p.sync.message}</span>}</span> : null}
              {p.configured
                ? <Button size="sm" onClick={() => void sync(p.source)}>Sync now</Button>
                : <span className="text-slate-500">{PROVIDERS[p.source]?.[1]} in kira.env and restart Kira.</span>}
            </div>
          ))}
        </div>
      </Card>

      <Card>
        <CardHeader title="Totals" hint={data ? `${data.from} to ${data.to}` : ""} />
        <div className="grid grid-cols-2 gap-3 px-4 pb-4 text-xs text-slate-300 sm:grid-cols-4">
          <div><div className="text-slate-500">E-mails sent</div><div className="text-lg text-slate-100">{nf(total("emails_sent"))}</div></div>
          <div><div className="text-slate-500">E-mails received</div><div className="text-lg text-slate-100">{nf(total("emails_received"))}</div></div>
          <div><div className="text-slate-500">Chat messages</div><div className="text-lg text-slate-100">{nf(total("chat_messages"))}</div></div>
          <div><div className="text-slate-500">Days with data</div><div className="text-lg text-slate-100">{data?.daily.length ?? 0}</div></div>
        </div>
      </Card>

      <Card>
        <CardHeader title="Users" hint="Busiest first." />
        <div className="space-y-2 px-4 pb-4 text-xs text-slate-300">
          <div className="flex flex-wrap items-center gap-2">
            <input className={field} placeholder="Search user" aria-label="Search user" value={search} onChange={(e) => setSearch(e.target.value)} />
            <select className={field} aria-label="Period" value={days} onChange={(e) => setDays(Number(e.target.value))}>
              {[7, 30, 90, 365].map((n) => <option key={n} value={n}>Last {n} days</option>)}
            </select>
          </div>
          {data && data.users.length === 0 ? <Empty title="No activity yet. Configure a source above and run Sync now." /> : (
            <div className="overflow-x-auto">
              <table className="w-full text-left">
                <thead className="text-slate-500"><tr><th className="py-1 pr-3">User</th><th className="pr-3 text-right">Sent</th><th className="pr-3 text-right">Received</th><th className="pr-3 text-right">Chat</th><th className="pr-3 text-right">Meetings</th><th className="text-right">Active days</th></tr></thead>
                <tbody>
                  {(data?.users ?? []).map((u) => (
                    <tr key={u.username} className="border-t border-white/5">
                      <td className="py-1 pr-3 text-slate-200">{u.username}</td>
                      <td className="pr-3 text-right">{nf(u.emails_sent)}</td>
                      <td className="pr-3 text-right">{nf(u.emails_received)}</td>
                      <td className="pr-3 text-right">{nf(u.chat_messages)}</td>
                      <td className="pr-3 text-right">{nf(u.meetings)}</td>
                      <td className="text-right">{u.active_days}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </Card>
    </div>
  );
}
