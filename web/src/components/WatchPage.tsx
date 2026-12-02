import { useCallback, useEffect, useState } from "react";
import { Badge, Button, Card, CardHeader, Empty } from "./ui";

interface Device { mac: string; first_seen: string; last_seen: string; last_ip: string | null; last_user: string | null; label: string; is_new: boolean; owner: string | null; owner_department: string | null; pool: string | null; mapped_user: string | null }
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
  const [sort, setSort] = useState("seen");
  const [map, setMap] = useState<{ total: number; updated_at: string | null; items: { ip: string; username: string }[] } | null>(null);
  const [csv, setCsv] = useState("");
  const [replace, setReplace] = useState(true);
  const [msg, setMsg] = useState<string | null>(null);
  const [mapSearch, setMapSearch] = useState("");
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
      const r = await json<{ items: Device[]; tracking: boolean }>(`/api/v1/devices?${tq}&search=${encodeURIComponent(term)}&sort=${sort}`);
      setDevices(r.items); setTracking(r.tracking);
    } catch (err) { setError((err as Error).message); }
  }, [tq, sort]);
  const loadMap = useCallback(async (term: string) => {
    try { setMap(await json(`/api/v1/ip-users?${tq}&search=${encodeURIComponent(term)}`)); } catch (err) { setError((err as Error).message); }
  }, [tq]);
  useEffect(() => { void loadWatch(); void loadDevices(""); void loadMap(""); }, [loadWatch, loadDevices, loadMap]);
  const importCsv = async () => {
    setError(null); setMsg(null);
    try {
      const res = await fetch(`/api/v1/ip-users/import?${tq}&replace=${replace}`, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "text/csv" }, body: csv });
      const b = (await res.json()) as { error?: string; imported?: number; removed?: number; rejected?: number; rejected_examples?: string[] };
      if (!res.ok) throw new Error(b.error ?? `Request failed (${res.status})`);
      setMsg(`Imported ${b.imported} IPs${b.removed ? `, removed ${b.removed}` : ""}${b.rejected ? `; ${b.rejected} rejected (${(b.rejected_examples ?? []).slice(0, 3).join("; ")})` : ""}. The collector picks it up within a minute.`);
      setCsv(""); await Promise.all([loadMap(mapSearch), loadDevices(search)]);
    } catch (err) { setError((err as Error).message); }
  };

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
            <select className={field} aria-label="Sort devices" value={sort} onChange={(e) => setSort(e.target.value)}>
              <option value="seen">Sort: last seen</option><option value="ip">Sort: IP pool</option><option value="mac">Sort: MAC</option>
            </select>
          </form>
          {devices === null ? <Empty title="Loading..." /> : devices.length === 0 ? (
            <Empty title={tracking ? "No match" : "No devices yet"} hint={tracking ? "Try another search." : "MAC addresses appear once the firewall sends logs that include src_mac (firewall connection logs); give it a few minutes."} />
          ) : (
            <div className="overflow-x-auto"><table className="w-full text-left">
              <thead className="text-[11px] uppercase text-slate-500"><tr><th>MAC</th><th>Label</th><th>IP pool</th><th>Last IP</th><th>Last user</th><th>Owner</th><th>First seen</th><th>Last seen</th></tr></thead>
              <tbody>{devices.map((d, i) => (
                <tr key={d.mac} className={`border-t ${sort === "ip" && d.pool !== devices[i - 1]?.pool ? "border-sky-400/30" : "border-white/[0.05]"}`}>
                  <td className="py-1.5 font-mono">{d.mac} {d.is_new ? <Badge tone="emerald">new</Badge> : null}</td>
                  <td>{editMac === d.mac ? (
                    <input className={`${field} w-36`} autoFocus aria-label="Label" value={labelText} onChange={(e) => setLabelText(e.target.value)}
                      onKeyDown={(e) => { if (e.key === "Enter") void act(async () => { await post(`/api/v1/devices/${d.mac}/label`, "PUT", { label: labelText, tenant: tenant || undefined }); setEditMac(null); }, () => loadDevices(search)); if (e.key === "Escape") setEditMac(null); }} />
                  ) : <button type="button" className="text-sky-300 hover:underline" onClick={() => { setEditMac(d.mac); setLabelText(d.label); }}>{d.label || "add label"}</button>}</td>
                  <td className="font-mono text-slate-400">{d.pool || "-"}</td><td className="font-mono">{d.last_ip ?? "-"}</td><td>{d.last_user ?? (d.mapped_user ? <span title="From the Wi-Fi IP map">{d.mapped_user} <Badge tone="slate">map</Badge></span> : "-")}</td>
                  <td><button type="button" className="text-sky-300 hover:underline" title="Who this device belongs to (Wi-Fi / BYOD)" onClick={() => { const o = window.prompt("Owner (user name, empty to clear)", d.owner ?? ""); if (o !== null) void act(() => post(`/api/v1/devices/${d.mac}/owner`, "PUT", { owner: o, tenant: tenant || undefined }), () => loadDevices(search)); }}>{d.owner ? `${d.owner}${d.owner_department ? ` (${d.owner_department})` : ""}` : "set owner"}</button></td>
                  <td>{new Date(d.first_seen).toLocaleString()}</td><td>{new Date(d.last_seen).toLocaleString()}</td>
                </tr>
              ))}</tbody>
            </table></div>
          )}
        </div>
      </Card>
      <Card>
        <CardHeader title="Wi-Fi users: IP to user map" hint="Upload a CSV with the columns ip and username. Traffic from those IPs that the firewall could not attribute to a user is named from this map. Upload a fresh file whenever it changes; the file replaces the old map." />
        <div className="space-y-2 px-4 pb-4 text-xs text-slate-300">
          {msg ? <p className="text-emerald-300">{msg}</p> : null}
          <p>{map ? `${map.total} IPs mapped${map.updated_at ? `, last update ${new Date(map.updated_at).toLocaleString()}` : ""}.` : "Loading..."}</p>
          <textarea className={`${field} h-24 w-full font-mono`} aria-label="IP map CSV" placeholder={"ip,username\n10.20.0.15,asha.khan\n10.20.0.16,bilal.ahmed"} value={csv} onChange={(e) => setCsv(e.target.value)} />
          <div className="flex flex-wrap items-center gap-3">
            <input type="file" accept=".csv,text/csv,text/plain" aria-label="IP map file" onChange={(e) => { const f = e.target.files?.[0]; if (f) void f.text().then(setCsv); }} />
            <label className="flex items-center gap-1"><input type="checkbox" checked={replace} onChange={(e) => setReplace(e.target.checked)} />Remove IPs that are not in this file</label>
            <Button size="sm" onClick={() => void importCsv()}>Import</Button>
            <button type="button" className="text-rose-300 hover:underline" onClick={() => { if (window.confirm("Delete the whole IP map?")) void act(() => post(`/api/v1/ip-users?${tq}`, "DELETE"), () => loadMap(mapSearch)); }}>Clear map</button>
          </div>
          <input className={`${field} w-56`} aria-label="Search map" placeholder="Search IP or user" value={mapSearch} onChange={(e) => { setMapSearch(e.target.value); void loadMap(e.target.value); }} />
          {map && map.items.length ? (
            <div className="max-h-64 overflow-auto"><table className="w-full text-left"><thead className="text-[11px] uppercase text-slate-500"><tr><th>IP</th><th>User</th></tr></thead><tbody>
              {map.items.map((m) => <tr key={m.ip} className="border-t border-white/5"><td className="py-1 font-mono">{m.ip}</td><td>{m.username}</td></tr>)}
            </tbody></table></div>
          ) : null}
        </div>
      </Card>
    </div>
  );
}
