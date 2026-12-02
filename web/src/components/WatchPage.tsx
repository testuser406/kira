import { useCallback, useEffect, useState } from "react";
import { Badge, Button, Card, CardHeader, Empty } from "./ui";

interface Device { mac: string; first_seen: string; last_seen: string; last_ip: string | null; last_user: string | null; label: string; is_new: boolean; owner: string | null; owner_department: string | null }
interface Item { id: string; kind: string; value: string; note: string; severity: string; created_at: string }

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
const KINDS: [string, string, string][] = [["user", "User", "user name"], ["domain", "Domain", "example.com"], ["keyword", "Search keyword", "keyword (3+ letters)"]];

export function WatchPage({ tenant }: { tenant: string }) {
  const [items, setItems] = useState<Item[]>([]);
  const [devices, setDevices] = useState<Device[] | null>(null);
  const [tracking, setTracking] = useState(true);
  const [search, setSearch] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState({ kind: "user", value: "", note: "", severity: "medium" });
  const [editMac, setEditMac] = useState<string | null>(null);
  const [labelText, setLabelText] = useState("");
  const tq = tenant ? `tenant=${encodeURIComponent(tenant)}` : "";

  const loadWatch = useCallback(async () => {
    try { setItems((await json<{ items: Item[] }>(`/api/v1/watchlist?${tq}`)).items); } catch (err) { setError((err as Error).message); }
  }, [tq]);
  const loadDevices = useCallback(async (term: string) => {
    try {
      const r = await json<{ items: Device[]; tracking: boolean }>(`/api/v1/devices?${tq}&search=${encodeURIComponent(term)}`);
      setDevices(r.items); setTracking(r.tracking);
    } catch (err) { setError((err as Error).message); }
  }, [tq]);
  useEffect(() => { void loadWatch(); void loadDevices(""); }, [loadWatch, loadDevices]);

  const act = async (fn: () => Promise<unknown>, after: () => Promise<void>) => {
    setError(null);
    try { await fn(); await after(); } catch (err) { setError((err as Error).message); }
  };
  const post = (url: string, method: string, body?: unknown) =>
    json<unknown>(url, { method, headers: { "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });

  return (
    <div className="space-y-4">
      {error ? <p role="alert" className="text-xs text-rose-300">{error}</p> : null}
      <Card>
        <CardHeader title="Watchlist" hint="Raise a finding (and an alert, with a 'Watchlist hit' rule) when a watched user, domain or search keyword shows up. Checked every 5 minutes." />
        <div className="space-y-2 px-4 pb-4 text-xs text-slate-300">
          <div className="flex flex-wrap items-center gap-2">
            <select className={field} aria-label="Kind" value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })}>
              {KINDS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}
            </select>
            <input className={`${field} w-48`} aria-label="Value" placeholder={KINDS.find((k) => k[0] === form.kind)?.[2]} value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} />
            <input className={`${field} w-56`} aria-label="Note" placeholder="Note (optional)" value={form.note} onChange={(e) => setForm({ ...form, note: e.target.value })} />
            <select className={field} aria-label="Severity" value={form.severity} onChange={(e) => setForm({ ...form, severity: e.target.value })}>
              <option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option>
            </select>
            <Button size="sm" onClick={() => void act(async () => { await post("/api/v1/watchlist", "POST", { ...form, tenant: tenant || undefined }); setForm({ ...form, value: "", note: "" }); }, loadWatch)}>Add</Button>
          </div>
          {items.length === 0 ? <p className="text-slate-500">Nothing watched yet.</p> : (
            <table className="w-full text-left">
              <thead className="text-[11px] uppercase text-slate-500"><tr><th>Type</th><th>Value</th><th>Note</th><th>Severity</th><th /></tr></thead>
              <tbody>{items.map((i) => (
                <tr key={i.id} className="border-t border-white/[0.05]">
                  <td className="py-1.5">{KINDS.find((k) => k[0] === i.kind)?.[1] ?? i.kind}</td>
                  <td className="font-mono">{i.value}</td><td className="text-slate-500">{i.note}</td>
                  <td><Badge tone={i.severity === "high" ? "rose" : "slate"}>{i.severity}</Badge></td>
                  <td className="text-right"><button type="button" className="text-rose-300 hover:underline" onClick={() => void act(() => post(`/api/v1/watchlist?${tq}&id=${i.id}`, "DELETE"), loadWatch)}>Remove</button></td>
                </tr>
              ))}</tbody>
            </table>
          )}
        </div>
      </Card>

      <Card>
        <CardHeader title="Devices" hint="Hardware (MAC) addresses seen in firewall logs, with the last IP and user. A device that appears after the first day of tracking is flagged New and raises a finding." />
        <div className="space-y-2 px-4 pb-4 text-xs text-slate-300">
          <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); void loadDevices(search); }}>
            <input className={`${field} w-64`} aria-label="Search devices" placeholder="MAC, IP, user or label - press Enter" value={search} onChange={(e) => setSearch(e.target.value)} />
            <Button size="sm" variant="secondary" type="submit">Search</Button>
          </form>
          {devices === null ? <Empty title="Loading..." /> : devices.length === 0 ? (
            <Empty title={tracking ? "No match" : "No devices yet"} hint={tracking ? "Try another search." : "MAC addresses appear once the firewall sends logs that include src_mac (firewall connection logs); give it a few minutes."} />
          ) : (
            <div className="overflow-x-auto"><table className="w-full text-left">
              <thead className="text-[11px] uppercase text-slate-500"><tr><th>MAC</th><th>Label</th><th>Last IP</th><th>Last user</th><th>Owner</th><th>First seen</th><th>Last seen</th></tr></thead>
              <tbody>{devices.map((d) => (
                <tr key={d.mac} className="border-t border-white/[0.05]">
                  <td className="py-1.5 font-mono">{d.mac} {d.is_new ? <Badge tone="emerald">new</Badge> : null}</td>
                  <td>{editMac === d.mac ? (
                    <input className={`${field} w-36`} autoFocus aria-label="Label" value={labelText} onChange={(e) => setLabelText(e.target.value)}
                      onKeyDown={(e) => { if (e.key === "Enter") void act(async () => { await post(`/api/v1/devices/${d.mac}/label`, "PUT", { label: labelText, tenant: tenant || undefined }); setEditMac(null); }, () => loadDevices(search)); if (e.key === "Escape") setEditMac(null); }} />
                  ) : <button type="button" className="text-sky-300 hover:underline" onClick={() => { setEditMac(d.mac); setLabelText(d.label); }}>{d.label || "add label"}</button>}</td>
                  <td className="font-mono">{d.last_ip ?? "-"}</td><td>{d.last_user ?? "-"}</td>
                  <td><button type="button" className="text-sky-300 hover:underline" title="Who this device belongs to (Wi-Fi / BYOD)" onClick={() => { const o = window.prompt("Owner (user name, empty to clear)", d.owner ?? ""); if (o !== null) void act(() => post(`/api/v1/devices/${d.mac}/owner`, "PUT", { owner: o, tenant: tenant || undefined }), () => loadDevices(search)); }}>{d.owner ? `${d.owner}${d.owner_department ? ` (${d.owner_department})` : ""}` : "set owner"}</button></td>
                  <td>{new Date(d.first_seen).toLocaleString()}</td><td>{new Date(d.last_seen).toLocaleString()}</td>
                </tr>
              ))}</tbody>
            </table></div>
          )}
        </div>
      </Card>
    </div>
  );
}
