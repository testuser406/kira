import { useCallback, useEffect, useState } from "react";
import { Badge, Button, Card, CardHeader, Empty } from "./ui";

interface Row { id: number; ts: string; user: string; src_ip: string | null; domain: string; url: string; category: string; action: string; bytes: number }
interface Resp { items: Row[]; next_before_id: number | null }

const field = "rounded border border-white/10 bg-black/30 px-2 py-1.5 text-xs text-slate-200";
const PERIODS: [string, string][] = [["1h", "Last hour"], ["24h", "Last 24 hours"], ["7d", "Last 7 days"], ["30d", "Last 30 days"]];

function fmtBytes(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1048576).toFixed(1)} MB`;
}

export function UrlsPage({ tenant, initial }: { tenant: string; initial: URLSearchParams }) {
  const [f, setF] = useState({ user: initial.get("user") ?? "", domain: initial.get("domain") ?? "", q: initial.get("q") ?? "", action: "", from: "24h" });
  const [rows, setRows] = useState<Row[] | null>(null);
  const [next, setNext] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  const url = useCallback((before?: number) => {
    const p = new URLSearchParams({ from: f.from, limit: "200" });
    if (tenant) p.set("tenant", tenant);
    for (const k of ["user", "domain", "q", "action"] as const) if (f[k].trim()) p.set(k, f[k].trim());
    if (before) p.set("before_id", String(before));
    return `/api/v1/urls?${p.toString()}`;
  }, [f, tenant]);

  const load = useCallback(async (more?: number) => {
    try {
      const res = await fetch(url(more), { credentials: "same-origin" });
      if (!res.ok) {
        let msg = `Request failed (${res.status})`;
        try { const b = (await res.json()) as { error?: string }; if (b.error) msg = b.error; } catch { /* keep status */ }
        throw new Error(msg);
      }
      const r = (await res.json()) as Resp;
      setRows((cur) => (more && cur ? [...cur, ...r.items] : r.items));
      setNext(r.next_before_id);
      setError(null);
    } catch (err) { setError((err as Error).message); }
  }, [url]);
  useEffect(() => { void load(); }, [load]);

  return (
    <div className="space-y-4">
      {error ? <p role="alert" className="text-xs text-rose-300">{error}</p> : null}
      <Card>
        <CardHeader title="URL archive" hint="Every web request the firewall logged with a URL (HTTP, or HTTPS with SSL/TLS inspection), newest first. Kept for URL_ARCHIVE_DAYS (default 30)." />
        <div className="space-y-3 px-4 pb-4 text-xs text-slate-300">
          <div className="flex flex-wrap items-center gap-2">
            <input className={`${field} w-40`} aria-label="User" placeholder="User" value={f.user} onChange={(e) => setF({ ...f, user: e.target.value })} />
            <input className={`${field} w-44`} aria-label="Domain" placeholder="Domain (incl. subdomains)" value={f.domain} onChange={(e) => setF({ ...f, domain: e.target.value })} />
            <input className={`${field} w-48`} aria-label="URL contains" placeholder="URL contains" value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} />
            <select className={field} aria-label="Result" value={f.action} onChange={(e) => setF({ ...f, action: e.target.value })}>
              <option value="">Allowed and blocked</option><option value="allowed">Allowed</option><option value="blocked">Blocked</option>
            </select>
            <select className={field} aria-label="Period" value={f.from} onChange={(e) => setF({ ...f, from: e.target.value })}>
              {PERIODS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
          </div>
          {rows === null ? <Empty title="Loading..." /> : rows.length === 0 ? (
            <Empty title="No URLs found" hint="Nothing matches, or the archive is off (URL_ARCHIVE_DAYS=0) or has not collected anything yet." />
          ) : (
            <div className="max-h-[32rem] overflow-auto"><table className="w-full"><thead className="text-left text-slate-400"><tr><th>Time</th><th>User</th><th>URL</th><th>Category</th><th>Result</th><th className="text-right">Size</th></tr></thead><tbody>
              {rows.map((r) => (
                <tr key={r.id} className="border-t border-white/5 align-top">
                  <td className="whitespace-nowrap py-1 pr-2">{new Date(r.ts).toLocaleString()}</td>
                  <td className="pr-2">{r.user}{r.src_ip ? <span className="block text-[10px] text-slate-500">{r.src_ip}</span> : null}</td>
                  <td className="max-w-[28rem] break-all pr-2" title={r.url}>{r.url}</td>
                  <td className="pr-2">{r.category}</td>
                  <td><Badge tone={r.action === "blocked" ? "rose" : "emerald"}>{r.action}</Badge></td>
                  <td className="whitespace-nowrap text-right tabular-nums">{fmtBytes(r.bytes)}</td>
                </tr>
              ))}
            </tbody></table></div>
          )}
          {next ? <Button size="sm" onClick={() => void load(next)}>Load more</Button> : null}
        </div>
      </Card>
    </div>
  );
}
