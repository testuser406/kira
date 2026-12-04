import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { Button, Card, Input } from "./ui";

type Me = { username: string; role: "admin" | "viewer" | "safeguarding" | "reports"; auth_disabled?: boolean };
type UserRow = { id: string; username: string; role: string; disabled: boolean; last_login_at: string | null };

async function call<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(`/api/v1${path}`, {
    method,
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = (await res.json().catch(() => ({}))) as { error?: string };
  if (!res.ok) throw new Error(data.error ?? `Request failed (${res.status})`);
  return data as T;
}

function Login({ onDone }: { onDone: () => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [needCode, setNeedCode] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [sso, setSso] = useState<{ oidc: boolean; label?: string }>({ oidc: false });
  useEffect(() => {
    call<{ oidc: boolean; label?: string }>("GET", "/auth/config").then(setSso).catch(() => setSso({ oidc: false }));
  }, []);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await call("POST", "/auth/login", { username, password, code });
      onDone();
    } catch (err) {
      const text = err instanceof Error ? err.message : "Sign-in failed";
      if (text.includes("authenticator")) setNeedCode(true);
      setError(text);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-[#070b14] px-4">
      <form onSubmit={submit} className="w-full max-w-sm space-y-4 rounded-2xl border border-white/10 bg-white/[0.03] p-6">
        <div>
          <h1 className="text-lg font-semibold text-slate-100">Kira</h1>
          <p className="text-xs text-slate-500">Sophos Firewall reporting — sign in to continue</p>
        </div>
        <label className="block text-xs text-slate-400">
          Username
          <Input className="mt-1 w-full" value={username} onChange={(e) => setUsername(e.target.value)} />
        </label>
        <label className="block text-xs text-slate-400">
          Password
          <Input className="mt-1 w-full" type="password" value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        {needCode && (
          <label className="block text-xs text-slate-400">
            Authenticator code
            <Input className="mt-1 w-full" value={code} onChange={(e) => setCode(e.target.value)} />
          </label>
        )}
        {error && <p className="text-xs text-rose-300" role="alert">{error}</p>}
        <Button type="submit" className="w-full" disabled={busy || !username || !password}>
          {busy ? "Signing in…" : "Sign in"}
        </Button>
        {sso.oidc && (
          <a href="/api/v1/auth/oidc/login" className="block w-full rounded-lg border border-white/10 px-3 py-2 text-center text-sm text-slate-200 hover:bg-white/5">
            {sso.label ?? "Sign in with SSO"}
          </a>
        )}
      </form>
    </div>
  );
}

function TwoFactor({ run }: { run: (fn: () => Promise<unknown>, okText: string) => Promise<void> }) {
  const [on, setOn] = useState<boolean | null>(null);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [secret, setSecret] = useState("");
  const load = useCallback(() => call<{ enabled: boolean }>("GET", "/auth/totp").then((r) => setOn(r.enabled)).catch(() => setOn(null)), []);
  useEffect(() => {
    void load();
  }, [load]);
  const act = (path: string, okText: string) =>
    run(async () => {
      const r = await call<{ secret?: string }>("POST", path, { password, code });
      setSecret(r.secret ?? "");
      setCode("");
      await load();
    }, okText);
  if (on === null) return null;
  return (
    <section className="space-y-2">
      <h3 className="font-medium text-slate-200">Two-factor sign-in ({on ? "on" : "off"})</h3>
      <Input className="w-full" type="password" placeholder="Current password" value={password} onChange={(e) => setPassword(e.target.value)} />
      {secret && <p className="break-all">Add this key to your authenticator app, then enter its code: <code>{secret}</code></p>}
      {(on || secret) && <Input className="w-full" placeholder="6 digit code" value={code} onChange={(e) => setCode(e.target.value)} />}
      {on ? (
        <Button variant="danger" onClick={() => void act("/auth/totp/disable", "Two-factor sign-in turned off")}>Turn off</Button>
      ) : secret ? (
        <Button onClick={() => void act("/auth/totp/enable", "Two-factor sign-in turned on")}>Confirm code</Button>
      ) : (
        <Button disabled={!password} onClick={() => void act("/auth/totp/setup", "Key created")}>Set up</Button>
      )}
    </section>
  );
}

function Account({ me, onClose, onSignedOut }: { me: Me; onClose: () => void; onSignedOut: () => void }) {
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [users, setUsers] = useState<UserRow[]>([]);
  const [nu, setNu] = useState({ username: "", password: "", role: "viewer" });

  const loadUsers = useCallback(async () => {
    if (me.role !== "admin" || me.auth_disabled) return;
    try {
      setUsers((await call<{ rows: UserRow[] }>("GET", "/users")).rows);
    } catch (err) {
      setMsg({ ok: false, text: err instanceof Error ? err.message : "Failed to load users" });
    }
  }, [me]);
  useEffect(() => {
    void loadUsers();
  }, [loadUsers]);

  const run = async (fn: () => Promise<unknown>, okText: string, after?: () => void) => {
    try {
      await fn();
      setMsg({ ok: true, text: okText });
      after?.();
    } catch (err) {
      setMsg({ ok: false, text: err instanceof Error ? err.message : "Failed" });
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-auto bg-black/60 p-4" onClick={onClose}>
      <div onClick={(e) => e.stopPropagation()} className="w-full max-w-lg">
        <Card>
          <div className="space-y-5 p-5 text-xs text-slate-300">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100">Account — {me.username} ({me.role})</h2>
              <Button size="sm" variant="secondary" onClick={onClose}>Close</Button>
            </div>
            {msg && <p className={msg.ok ? "text-emerald-300" : "text-rose-300"} role="status">{msg.text}</p>}

            {!me.auth_disabled && (
              <section className="space-y-2">
                <h3 className="font-medium text-slate-200">Change password</h3>
                <Input className="w-full" type="password" placeholder="Current password" value={cur} onChange={(e) => setCur(e.target.value)} />
                <Input className="w-full" type="password" placeholder="New password (10+ characters)" value={next} onChange={(e) => setNext(e.target.value)} />
                <Button
                  disabled={!cur || next.length < 10}
                  onClick={() => run(() => call("POST", "/auth/password", { current_password: cur, new_password: next }), "Password changed. Signing out…", () => setTimeout(onSignedOut, 800))}
                >
                  Change password
                </Button>
              </section>
            )}

            {!me.auth_disabled && <TwoFactor run={run} />}

            {me.role === "admin" && !me.auth_disabled && (
              <section className="space-y-2">
                <h3 className="font-medium text-slate-200">Users</h3>
                <ul className="divide-y divide-white/[0.06] rounded-lg border border-white/10">
                  {users.map((u) => (
                    <li key={u.id} className="flex items-center justify-between gap-2 px-3 py-2">
                      <span>
                        {u.username} <span className="text-slate-500">· {u.role}{u.disabled ? " · disabled" : ""}</span>
                      </span>
                      <span className="flex gap-1">
                        <Button
                          size="sm"
                          variant="secondary"
                          onClick={() => {
                            const pw = window.prompt(`New password for ${u.username} (10+ characters)`);
                            if (pw) void run(() => call("PUT", `/users/${u.id}/password`, { password: pw }), "Password reset");
                          }}
                        >
                          Reset
                        </Button>
                        <Button size="sm" variant="secondary" onClick={() => { if (window.confirm(`Turn off two-factor sign-in for ${u.username}?`)) void run(() => call("DELETE", `/users/${u.id}/totp`), "Two-factor sign-in reset"); }}>
                          Reset 2FA
                        </Button>
                        {u.username !== me.username && (
                          <Button
                            size="sm"
                            variant="danger"
                            onClick={() => {
                              if (window.confirm(`Delete ${u.username}?`)) void run(() => call("DELETE", `/users/${u.id}`), "User deleted", loadUsers);
                            }}
                          >
                            Delete
                          </Button>
                        )}
                      </span>
                    </li>
                  ))}
                </ul>
                <div className="flex flex-wrap gap-2">
                  <Input placeholder="username" value={nu.username} onChange={(e) => setNu({ ...nu, username: e.target.value })} />
                  <Input type="password" placeholder="password (10+)" value={nu.password} onChange={(e) => setNu({ ...nu, password: e.target.value })} />
                  <select
                    value={nu.role}
                    onChange={(e) => setNu({ ...nu, role: e.target.value })}
                    className="rounded-lg border border-white/10 bg-[#070b14] px-2 py-1.5 text-xs text-slate-200"
                  >
                    <option value="viewer">viewer (read-only)</option>
                    <option value="safeguarding">safeguarding lead (Safeguarding, URLs, Search, Reports)</option>
                    <option value="reports">reports only</option>
                    <option value="admin">admin</option>
                  </select>
                  <Button
                    disabled={!nu.username || nu.password.length < 10}
                    onClick={() => run(() => call("POST", "/users", nu), "User created", () => { setNu({ username: "", password: "", role: "viewer" }); void loadUsers(); })}
                  >
                    Add user
                  </Button>
                </div>
              </section>
            )}
          </div>
        </Card>
      </div>
    </div>
  );
}

export const SessionContext = createContext<{ me: Me; signOut: () => void; openAccount: () => void } | null>(null);
export const useSession = () => useContext(SessionContext);

/** Wraps the app: shows the sign-in page until a session exists, and a small account menu afterwards. */
export default function AuthGate({ children }: { children: React.ReactNode }) {
  const [me, setMe] = useState<Me | null | undefined>(undefined); // undefined = checking, null = signed out
  const [open, setOpen] = useState(false);

  const refresh = useCallback(async () => {
    try {
      setMe(await call<Me>("GET", "/auth/me"));
    } catch {
      setMe(null);
    }
  }, []);

  useEffect(() => {
    void refresh();
    // Any API call that comes back 401 (expired session) returns the user to sign-in.
    const original = window.fetch;
    window.fetch = async (...args) => {
      const res = await original(...args);
      const url = String(args[0] instanceof Request ? args[0].url : args[0]);
      if (res.status === 401 && url.includes("/api/") && !url.includes("/auth/login")) setMe(null);
      return res;
    };
    return () => {
      window.fetch = original;
    };
  }, [refresh]);

  const signOut = async () => {
    try {
      await call("POST", "/auth/logout");
    } catch {
      /* already signed out */
    }
    setOpen(false);
    setMe(null);
  };

  if (me === undefined) return <div className="min-h-screen bg-[#070b14]" />;
  if (me === null) return <Login onDone={refresh} />;
  return (
    <SessionContext.Provider value={{ me, signOut, openAccount: () => setOpen(true) }}>
      {children}
      {open && <Account me={me} onClose={() => setOpen(false)} onSignedOut={signOut} />}
    </SessionContext.Provider>
  );
}
