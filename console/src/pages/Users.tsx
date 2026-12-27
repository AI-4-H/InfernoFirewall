import { useState } from "react";
import { api } from "../api";
import type { Me, ManagedUser, UserKey } from "../types";
import { Confirm, Drawer, ErrorBox, Field, Loading, Page, Time, useLoad } from "../ui";

function Access({ roles }: { roles: Me["roles"] }) {
  return <div className="chips">
    {roles.manage ? <span className="badge ok">Admin</span> : roles.view ? <span className="badge">Viewer</span> : null}
    {roles.payload && <span className="badge shadow">Payload</span>}
    {!roles.view && !roles.manage && !roles.payload && <span className="muted small">No console access</span>}
  </div>;
}

export function Users({ me, onChange }: { me: Me; onChange: () => void }) {
  if (!me.roles.manage) return <Page title="Users"><div className="banner">User management requires console admin access.</div></Page>;
  return <UserManagement me={me} onChange={onChange} />;
}

function UserManagement({ me, onChange }: { me: Me; onChange: () => void }) {
  const { data, error, loading, reload } = useLoad(() => api.get<{ users: ManagedUser[] }>("/users"));
  const [search, setSearch] = useState("");
  const [kind, setKind] = useState("");
  const [adding, setAdding] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const [done, setDone] = useState("");
  const users = data?.users ?? [];
  const visible = users.filter((u) => (!kind || u.kind === kind) &&
    [u.name, u.id, ...u.teams].join(" ").toLowerCase().includes(search.trim().toLowerCase()));
  const user = users.find((u) => u.id === selected);
  function changed(message: string) {
    setDone(message);
    void reload();
    onChange();
  }
  return <Page title="Users" actions={<><button onClick={() => void reload()} disabled={loading}>Refresh</button><button className="primary" onClick={() => setAdding(true)}>Add user</button></>}>
    <p className="muted">Manage people, service accounts, and their API keys. Team memberships determine access through your active <a href="#/policies">policy</a>.</p>
    {done && <div className="banner ok" role="status">{done}</div>}
    <ErrorBox error={error} />
    <div className="row">
      <Field label="Search users"><input type="search" placeholder="Name, team, or ID" value={search} onChange={(e) => setSearch(e.target.value)} /></Field>
      <Field label="Account type"><select value={kind} onChange={(e) => setKind(e.target.value)}><option value="">All accounts</option><option value="user">People</option><option value="service">Service accounts</option></select></Field>
      <span className="muted small">{visible.length} of {users.length} accounts</span>
    </div>
    {loading && !data ? <Loading what="users" /> : <table>
      <thead><tr><th>Name</th><th>Type</th><th>Teams</th><th>Console access</th><th>Active keys</th><th><span className="muted">Actions</span></th></tr></thead>
      <tbody>{visible.map((u) => <tr key={u.id}>
        <td><b>{u.name}</b>{u.id === me.principal.id && <span className="badge">You</span>}<div className="muted small mono">{u.id}</div></td>
        <td>{u.kind === "user" ? "Person" : "Service account"}</td>
        <td>{u.teams.length ? <div className="chips">{u.teams.map((t) => <span className="badge" key={t}>{t}</span>)}</div> : <span className="muted">No teams</span>}</td>
        <td><Access roles={u.roles} /></td>
        <td>{u.keys.filter((k) => !k.revoked_at && !k.expired).length}</td>
        <td><button onClick={() => setSelected(u.id)} aria-label={`Manage ${u.name}`}>Manage</button></td>
      </tr>)}{!visible.length && <tr><td colSpan={6} className="muted">{users.length ? "No accounts match your search." : "No users yet. Add a person or service account to get started."}</td></tr>}</tbody>
    </table>}
    {adding && <AddUser onClose={() => setAdding(false)} onDone={(id) => { setAdding(false); setSelected(id); changed("Account created. Issue an API key to let them sign in or use the gateway."); }} />}
    {user && <UserDetails key={user.id} user={user} onClose={() => setSelected(null)} onChange={changed} />}
  </Page>;
}

function teamNames(value: string): string[] {
  return [...new Set(value.split(",").map((t) => t.trim()).filter(Boolean))];
}

function AddUser({ onClose, onDone }: { onClose: () => void; onDone: (id: string) => void }) {
  const [name, setName] = useState("");
  const [kind, setKind] = useState("user");
  const [teams, setTeams] = useState("");
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const result = await api.post<{ id: string }>("/users", { name: name.trim(), kind, teams: teamNames(teams) });
      onDone(result.id);
    } catch (e) { setError(e as Error); } finally { setBusy(false); }
  }
  return <Drawer title="Add user" onClose={() => { if (!busy) onClose(); }}>
    <form onSubmit={submit}>
      <Field label="Name"><input value={name} onChange={(e) => setName(e.target.value)} required maxLength={200} autoFocus /></Field>
      <Field label="Account type"><select value={kind} onChange={(e) => setKind(e.target.value)}><option value="user">Person</option><option value="service">Service account</option></select></Field>
      <Field label="Teams" help="Comma separated. Use the team names referenced by your policies."><input value={teams} onChange={(e) => setTeams(e.target.value)} placeholder="engineering, console-viewers" /></Field>
      <p className="muted small">Console permissions come from policy rules for this identity and its teams. An API key grants the permissions of the account it belongs to.</p>
      <ErrorBox error={error} />
      <div className="row end"><button type="button" disabled={busy} onClick={onClose}>Cancel</button><button className="primary" disabled={busy || !name.trim()}>{busy ? "Creating…" : "Create account"}</button></div>
    </form>
  </Drawer>;
}

function UserDetails({ user, onClose, onChange }: { user: ManagedUser; onClose: () => void; onChange: (message: string) => void }) {
  const [name, setName] = useState(user.name);
  const [teams, setTeams] = useState(user.teams.join(", "));
  const [keyName, setKeyName] = useState("");
  const [keyDays, setKeyDays] = useState("90");
  const [secret, setSecret] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [revoke, setRevoke] = useState<UserKey | null>(null);
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  const close = () => { if (!busy) onClose(); };
  async function save(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null);
    try {
      await api.put(`/users/${user.id}`, { name: name.trim(), teams: teamNames(teams) });
      onChange("Account updated. Membership changes take effect when the authentication cache refreshes.");
    } catch (e) { setError(e as Error); } finally { setBusy(false); }
  }
  async function issue(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null);
    try {
      const result = await api.post<{ secret: string }>(`/users/${user.id}/keys`, { name: keyName.trim(), expires_days: keyDays ? Number(keyDays) : null });
      setSecret(result.secret); setCopied(false); setKeyName("");
      onChange(`API key issued for ${user.name}.`);
    } catch (e) { setError(e as Error); } finally { setBusy(false); }
  }
  async function revokeKey() {
    if (!revoke) return;
    setBusy(true); setError(null);
    try {
      await api.del(`/users/${user.id}/keys/${revoke.id}`);
      setRevoke(null);
      onChange("API key revoked. Cached authentication may remain valid until the configured cache refreshes.");
    } catch (e) { setRevoke(null); setError(e as Error); } finally { setBusy(false); }
  }
  return <>
    {!secret && <Drawer title={`Manage ${user.name}`} onClose={close}>
      <dl className="kv"><dt>Account ID</dt><dd className="mono small">{user.id}</dd><dt>Type</dt><dd>{user.kind === "user" ? "Person" : "Service account"}</dd><dt>Created</dt><dd><Time iso={user.created_at} /></dd><dt>Console access</dt><dd><Access roles={user.roles} /></dd></dl>
      <form onSubmit={save}>
        <Field label="Name"><input value={name} onChange={(e) => setName(e.target.value)} required maxLength={200} /></Field>
        <Field label="Teams" help="Comma separated. Changing memberships changes policy permissions after the authentication cache refreshes."><input value={teams} onChange={(e) => setTeams(e.target.value)} /></Field>
        <div className="row end"><button className="primary" disabled={busy || !name.trim()}>Save account</button></div>
      </form>
      <ErrorBox error={error} />
      <h3>API keys</h3>
      <p className="muted small">Keys can sign in to the console and use the gateway with this account's permissions. Revoke unused keys to remove access while preserving audit history. Your current session's key cannot be revoked here.</p>
      <table><thead><tr><th>Key</th><th>Last used</th><th>Status</th><th /></tr></thead><tbody>
        {user.keys.map((k) => <tr key={k.id}>
          <td><b>{k.name}</b><div className="mono muted small">{k.prefix}…</div>{k.current && <span className="badge">Current session</span>}<div className="muted small">Created <Time iso={k.created_at} /></div></td>
          <td>{k.last_used_at ? <Time iso={k.last_used_at} /> : <span className="muted">Never</span>}</td>
          <td><span className={`badge ${k.revoked_at || k.expired ? "bad" : "ok"}`}>{k.revoked_at ? "Revoked" : k.expired ? "Expired" : "Active"}</span>{k.revoked_at ? <div className="small muted"><Time iso={k.revoked_at} /></div> : <div className="small muted">{k.expires_at ? <>{k.expired ? "Since" : "Until"} <Time iso={k.expires_at} /></> : "No end date"}</div>}</td>
          <td>{!k.revoked_at && !k.expired && <button className="danger" disabled={busy || k.current} onClick={() => setRevoke(k)}>Revoke</button>}</td>
        </tr>)}{!user.keys.length && <tr><td colSpan={4} className="muted">No API keys. Issue one below to grant access.</td></tr>}
      </tbody></table>
      <form onSubmit={issue}>
        <Field label="New API key name" help="A label to identify where this key is used."><input value={keyName} onChange={(e) => setKeyName(e.target.value)} placeholder="Work laptop" required maxLength={200} /></Field>
        <Field label="Works for" help="After that the key is refused, and you issue a new one."><select value={keyDays} onChange={(e) => setKeyDays(e.target.value)}><option value="30">30 days</option><option value="90">90 days</option><option value="365">1 year</option><option value="">No end date</option></select></Field>
        <div className="row end"><button disabled={busy || !keyName.trim()}>Issue API key</button></div>
      </form>
    </Drawer>}
    {revoke && <Confirm title="Revoke API key?" yes={busy ? "Revoking…" : "Revoke key"} danger yesDisabled={busy} onNo={() => { if (!busy) setRevoke(null); }} onYes={() => void revokeKey()}>
      <p>Revoke <b>{revoke.name}</b> for {user.name}? Applications using this key will lose access after the authentication cache refreshes. This cannot be undone.</p>
    </Confirm>}
    {secret && <Drawer title="API key created" onClose={() => setSecret(null)}>
      <div className="banner warn">Copy this key now. It will not be shown again.</div>
      <Field label="API key"><textarea aria-label="API key" className="mono" rows={3} readOnly value={secret} onFocus={(e) => e.target.select()} /></Field>
      <div className="row end"><button onClick={async () => {
        try { await navigator.clipboard.writeText(secret); setCopied(true); }
        catch { setCopied(false); }
      }}>{copied ? "Copied" : "Copy key"}</button><button className="primary" onClick={() => setSecret(null)}>Done</button></div>
    </Drawer>}
  </>;
}
