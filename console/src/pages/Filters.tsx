import { useState } from "react";
import { api } from "../api";
import type { Me } from "../types";
import { ErrorBox, Loading, Page, shortHash, useLoad } from "../ui";

type Activation = {
  action_in: string;
  action_out: string;
  stream_mode: string;
  exemptions: string[];
};

type Pack = {
  id: string;
  category: string;
  version: number;
  hash: string;
  default_actions: Record<string, string>;
  corpus: string;
  enabled: boolean;
  activation: Activation | null;
  stats: { decided_7d: number; denied_7d: number; hits_7d: number };
};

type Library = { packs: Pack[]; actions: string[]; modes: string[] };

type Links = { mode: string; allow: string[]; modes: string[] };

const LINK_MODES: Record<string, string> = {
  all: "Links and images",
  images: "Images only",
  off: "Off",
};

// Content filter packs (M17): the library is fixed and content-hashed; a pack
// only produces facts, and the guard policies its activation generates do the
// deciding. Enabling needs manage; reading needs view.
export function Filters({ me }: { me: Me }) {
  const { data, error, loading, reload } = useLoad<Library>(() => api.get("/filters"), []);
  const manage = me.roles.manage;
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");

  async function act(p: Pack, act: Activation, disable: boolean) {
    setBusy(true);
    try {
      const path = disable ? `/filters/${p.id}/disable` : `/filters/${p.id}/enable`;
      const r = await api.post<{ error?: string; hash?: string }>(path, disable ? {} : act);
      setNote(r.error ? `${p.id}: ${r.error}` : disable ? `${p.id} disabled.` : `${p.id} enabled (${shortHash(r.hash)}).`);
      await reload();
    } catch (e) {
      setNote(String(e));
    } finally {
      setBusy(false);
    }
  }

  if (loading) return <Loading what="filter packs" />;
  if (!data) return <ErrorBox error={error} />;

  return (
    <Page title="Filter packs">
      {error && <ErrorBox error={error} />}
      {note && <div className={note.includes("error") ? "banner" : "banner ok"}>{note}</div>}
      <LinkSettings manage={manage} />
      <p className="muted">
        Pre-built, versioned pattern libraries. A pack produces facts only; the decision comes from
        the guard policy its activation generates. Counts are the last seven days of decisions
        attributed to the pack's rules.
      </p>
      {data.packs.map((p) => (
        <div className="card" key={p.id}>
          <div className="row">
            <strong>{p.id}</strong>
            <span className="muted">{p.category}</span>
            <span className="badge mono">v{p.version}</span>
            <span className="mono muted">{shortHash(p.hash)}</span>
            <span className={p.enabled ? "badge ok" : "badge"}>{p.enabled ? "enabled" : "inactive"}</span>
          </div>
          {manage ? (
            <EnableForm p={p} library={data} busy={busy} onSave={(a) => act(p, a, false)} onDisable={() => act(p, {} as Activation, true)} />
          ) : (
            <div className="row muted">
              {p.enabled
                ? `active: in ${p.activation?.action_in}, out ${p.activation?.action_out}, streaming ${p.activation?.stream_mode}`
                : `default: in ${p.default_actions.in}, out ${p.default_actions.out}`}
            </div>
          )}
          <div className="row num muted">
            <span>{p.stats.decided_7d} decided</span>
            <span>{p.stats.denied_7d} denied</span>
            <span>{p.stats.hits_7d} hits</span>
            <span className="muted">corpus: {p.corpus}</span>
          </div>
        </div>
      ))}
    </Page>
  );
}

function EnableForm({
  p,
  library,
  busy,
  onSave,
  onDisable,
}: {
  p: Pack;
  library: Library;
  busy: boolean;
  onSave: (a: Activation) => void;
  onDisable: () => void;
}) {
  const a = p.activation;
  const [inAct, setInAct] = useState(a?.action_in ?? p.default_actions.in);
  const [outAct, setOutAct] = useState(a?.action_out ?? p.default_actions.out);
  const [mode, setMode] = useState(a?.stream_mode ?? "gated");
  const [exemptions, setExemptions] = useState((a?.exemptions ?? []).join(", "));
  const opts = (label: string, value: string, set: (v: string) => void, values: string[]) => (
    <label className="field">
      <span>{label}</span>
      <select value={value} onChange={(e) => set(e.target.value)}>
        {values.map((v) => (
          <option key={v} value={v}>
            {v}
          </option>
        ))}
      </select>
    </label>
  );
  return (
    <div>
      <div className="row">
        {opts("Inbound", inAct, setInAct, library.actions)}
        {opts("Outbound", outAct, setOutAct, library.actions)}
        {opts("Streaming", mode, setMode, library.modes)}
      </div>
      <label className="field">
        <span>Exemptions</span>
        <input value={exemptions} onChange={(e) => setExemptions(e.target.value)} placeholder="principal ids, comma-separated" />
      </label>
      <div className="row end">
        <button type="button" disabled={busy} onClick={() => onSave({ action_in: inAct, action_out: outAct, stream_mode: mode, exemptions: exemptions.split(",").map((s) => s.trim()).filter(Boolean) })}>
          {p.enabled ? "Update" : "Enable"}
        </button>
        {p.enabled && (
          <button type="button" className="bad-ink" disabled={busy} onClick={onDisable}>
            Disable
          </button>
        )}
      </div>
    </div>
  );
}

// Links and images in model output (streamed or not): a model that read an
// injected instruction can leak data through a link or image the client
// fetches. Reading needs view; saving needs manage and is audited first.
function LinkSettings({ manage }: { manage: boolean }) {
  const { data, error, loading, reload } = useLoad<Links>(() => api.get("/links"), []);
  const [mode, setMode] = useState<string | null>(null);
  const [allow, setAllow] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");

  if (loading) return <Loading what="link settings" />;
  if (!data) return <ErrorBox error={error} />;
  const m = mode ?? data.mode;
  const a = allow ?? data.allow.join(", ");

  async function save() {
    setBusy(true);
    try {
      const hosts = a.split(/[\s,]+/).map((h) => h.trim()).filter(Boolean);
      await api.put("/links", { mode: m, allow: hosts });
      setMode(null);
      setAllow(null);
      setNote("Saved. Gateways apply it within seconds.");
      await reload();
    } catch (e) {
      setNote(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      <div className="row">
        <strong>Links and images</strong>
        <span className={data.mode === "off" ? "badge" : "badge ok"}>{LINK_MODES[data.mode] ?? data.mode}</span>
      </div>
      <p className="muted">
        A link or image in a reply can carry data out: the client fetches an image by itself. URLs to hosts not
        listed below are removed from replies and reasoning, streamed or not. <em>Images only</em> keeps links a
        reader has to click (chat apps that preview links fetch those too); <em>Off</em> removes nothing.
      </p>
      {note && <div className={note.startsWith("Saved") ? "banner ok" : "banner"}>{note}</div>}
      {manage ? (
        <div>
          <div className="row">
            <label className="field">
              <span>Remove</span>
              <select value={m} onChange={(e) => setMode(e.target.value)}>
                {data.modes.map((v) => (
                  <option key={v} value={v}>
                    {LINK_MODES[v] ?? v}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <label className="field">
            <span>Allowed hosts</span>
            <input
              value={a}
              onChange={(e) => setAllow(e.target.value)}
              placeholder="docs.example.com, *.cdn.example.com (none: every URL is removed)"
            />
          </label>
          <div className="row end">
            <button type="button" disabled={busy} onClick={save}>
              Save
            </button>
          </div>
        </div>
      ) : (
        <div className="row muted">
          allowed hosts: {data.allow.length ? data.allow.join(", ") : "none (every URL is removed)"}
        </div>
      )}
    </div>
  );
}
