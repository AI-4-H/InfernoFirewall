import { Fragment, useEffect, useState } from "react";
import { api, getKey, setKey } from "./api";
import type { Me } from "./types";
import { ErrorBox, Icon, type IconName, useHash } from "./ui";
import { THEME_EVENT, activeTheme, setTheme, type Theme } from "./theme";
import { Live } from "./pages/Live";
import { Session } from "./pages/Session";
import { Approvals } from "./pages/Approvals";
import { Blocks } from "./pages/Blocks";
import { Policies } from "./pages/Policies";
import { Tools } from "./pages/Tools";
import { Models } from "./pages/Models";
import { Providers } from "./pages/Providers";
import { Metrics } from "./pages/Metrics";
import { Exports } from "./pages/Exports";
import { Filters } from "./pages/Filters";
import { Usage } from "./pages/Usage";
import { Health } from "./pages/Health";
import { Shadow } from "./pages/Shadow";
import { Users } from "./pages/Users";

function SignIn({ onDone }: { onDone: (me: Me) => void }) {
  const [key, setK] = useState("");
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  async function go(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setKey(key.trim());
    try {
      const me = await api.get<Me>("/me");
      if (!me.roles.view && !me.roles.manage && !me.roles.payload) {
        setKey(null);
        throw new Error("This key is valid, but your policy gives it no console role. Ask a policy admin to grant one.");
      }
      onDone(me);
    } catch (err) {
      setKey(null);
      setError(err as Error);
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="signin-wrap">
    <main className="signin">
      <span className="brand-mark"><Icon name="flame" /></span>
      <h1>InfernoFirewall</h1>
      <p className="muted">Sign in with your gateway API key. What you can do here is decided by your tenant's policy.</p>
      <form onSubmit={go}>
        <label className="field">
          <span>API key</span>
          <input type="password" autoComplete="off" value={key} onChange={(e) => setK(e.target.value)} autoFocus />
        </label>
        <ErrorBox error={error} />
        <button className="primary" disabled={busy || !key.trim()}>Sign in</button>
      </form>
    </main>
    </div>
  );
}

const NAV: { group: string; tabs: { path: IconName; label: string }[] }[] = [
  {
    group: "Monitor",
    tabs: [
      { path: "live", label: "Live" },
      { path: "approvals", label: "Approvals" },
      { path: "metrics", label: "Metrics" },
      { path: "usage", label: "Usage" },
      { path: "health", label: "Health" },
    ],
  },
  {
    group: "Control",
    tabs: [
      { path: "policies", label: "Policies" },
      { path: "filters", label: "Filters" },
      { path: "tools", label: "Tools" },
      { path: "providers", label: "Providers" },
      { path: "models", label: "Detection" },
      { path: "shadow", label: "Shadow" },
      { path: "blocks", label: "Blocks" },
      { path: "users", label: "Users" },
    ],
  },
  { group: "Data", tabs: [{ path: "exports", label: "Exports" }] },
];

function initials(name: string): string {
  const parts = name.split(/[^\p{L}\p{N}]+/u).filter(Boolean);
  return ((parts[0]?.[0] ?? "?") + (parts.length > 1 ? parts[parts.length - 1][0] : "")).toUpperCase();
}

export function App() {
  const [me, setMe] = useState<Me | null>(null);
  const [checked, setChecked] = useState(false);
  const hash = useHash();
  const [theme, setT] = useState<Theme>(activeTheme);
  const flipTheme = () => setTheme(theme === "dark" ? "light" : "dark");
  // The theme also changes when the system's does, so follow the event rather than the click.
  useEffect(() => {
    const f = () => setT(activeTheme());
    window.addEventListener(THEME_EVENT, f);
    return () => window.removeEventListener(THEME_EVENT, f);
  }, []);

  useEffect(() => {
    if (!getKey()) return void setChecked(true);
    api
      .get<Me>("/me")
      .then(setMe)
      .catch(() => setKey(null))
      .finally(() => setChecked(true));
  }, []);
  useEffect(() => {
    const out = () => {
      setKey(null);
      setMe(null);
    };
    window.addEventListener("fw-signed-out", out);
    return () => window.removeEventListener("fw-signed-out", out);
  }, []);

  if (!checked) return null;
  if (!me) return <SignIn onDone={setMe} />;

  const [, route = "live", ...rest] = hash.replace(/^#\/?/, "#/").split("/");
  const arg = decodeURIComponent(rest.join("/"));
  const page = (() => {
    switch (route) {
      // Another session is another page: nothing read for the last one stays.
      case "session": return <Session key={arg} id={arg} me={me} />;
      case "approvals": return <Approvals me={me} />;
      case "blocks": return <Blocks me={me} />;
      case "policies": return <Policies me={me} onChange={() => api.get<Me>("/me").then(setMe)} />;
      case "tools": return <Tools me={me} />;
      case "providers": return <Providers me={me} onChange={() => api.get<Me>("/me").then(setMe)} />;
      case "users": return <Users me={me} onChange={() => { api.get<Me>("/me").then(setMe).catch(() => {}); }} />;
      case "models": return <Models me={me} />;
      case "shadow": return <Shadow me={me} onChange={() => api.get<Me>("/me").then(setMe)} />;
      case "metrics": return <Metrics />;
      case "usage": return <Usage me={me} />;
      case "exports": return <Exports me={me} />;
      case "filters": return <Filters me={me} />;
      case "health": return <Health />;
      default: return <Live me={me} />;
    }
  })();

  const roles = [me.roles.manage && "admin", me.roles.view && !me.roles.manage && "viewer", me.roles.payload && "payload"].filter(Boolean).join(" · ");
  return (
    <div className="shell">
      <aside className="side">
        <div className="brand">
          <span className="brand-mark"><Icon name="flame" /></span>
          <span>InfernoFirewall<small>console</small></span>
        </div>
        <nav aria-label="Sections">
          {NAV.map((g) => (
            <Fragment key={g.group}>
              <div className="nav-group">{g.group}</div>
              {g.tabs.filter((t) => t.path !== "users" || me.roles.manage).map((t) => {
                const active = route === t.path || (t.path === "live" && route === "session");
                return <a key={t.path} href={`#/${t.path}`} className={active ? "active" : ""} aria-current={active ? "page" : undefined}><Icon name={t.path} />{t.label}</a>;
              })}
            </Fragment>
          ))}
        </nav>
        <div className="side-foot">
          {me.mode === "shadow" && <a href="#/shadow" className="badge shadow">shadow mode</a>}
          <div className="who">
            <span className="avatar" aria-hidden="true">{initials(me.principal.name)}</span>
            <span className="who-text" title={me.principal.teams.join(", ")}>
              <b>{me.principal.name}</b>
              <span className="muted small">{roles}</span>
            </span>
            <button className="icon" onClick={flipTheme} aria-label={theme === "dark" ? "Use light theme" : "Use dark theme"} title={theme === "dark" ? "Use light theme" : "Use dark theme"}><Icon name={theme === "dark" ? "sun" : "moon"} /></button>
            <button className="icon" onClick={() => { setKey(null); setMe(null); }} aria-label="Sign out" title="Sign out"><Icon name="signout" /></button>
          </div>
        </div>
      </aside>
      <main>{page}</main>
    </div>
  );
}
