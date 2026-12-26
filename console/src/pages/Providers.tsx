import { useState } from "react";
import { ApiError, api } from "../api";
import { PolicyReport, usePolicyActivation } from "../policyUi";
import type { Me } from "../types";
import { Cedar, Confirm, Drawer, ErrorBox, Field, Loading, Page, shortHash, useLoad } from "../ui";

const TRUST: Record<string, string> = { self_hosted: "self-hosted", private: "private", public: "public" };

interface PermitBundle {
  hash: string;
  cedar: string;
  report: any;
  activeBundle: string;
}

export function Providers({ me, onChange }: { me: Me; onChange: () => void }) {
  const { data, error, loading, reload } = useLoad(() => api.get<any>("/catalog"), []);
  const [err, setErr] = useState<Error | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [editing, setEditing] = useState<any | "new" | null>(null);
  const [keyFor, setKeyFor] = useState<string | null>(null);
  const [forget, setForget] = useState<string | null>(null);
  const [model, setModel] = useState<any | "new" | null>(null);
  const [routing, setRouting] = useState<any | null>(null);
  const [pricing, setPricing] = useState<any | null>(null);
  const [permitTeam, setPermitTeam] = useState(me.principal.teams[0] ?? "");
  const [permit, setPermit] = useState<PermitBundle | null>(null);
  const [permitOpen, setPermitOpen] = useState(false);
  const [permitting, setPermitting] = useState<string | null>(null);
  const [permitFailure, setPermitFailure] = useState<any>(null);
  const activation = usePolicyActivation((hash) => {
    setPermit(null);
    setPermitOpen(false);
    finished(`Activated ${shortHash(hash)}. Gateways pick it up within seconds.`);
    onChange();
  });
  if (loading && !data) return <Loading what="providers" />;
  const providers: any[] = data?.providers ?? [];
  const models: any[] = data?.models ?? [];
  const kinds: string[] = data?.kinds ?? ["openai"];
  const canKey: boolean = data?.credentials_enabled ?? false;
  const manage = me.roles.manage;

  const finished = (msg: string) => {
    setErr(null);
    setDone(msg);
    reload();
  };
  async function easyPermit(kind: "model" | "provider", name: string) {
    setPermitting(`${kind}:${name}`);
    setErr(null);
    setDone(null);
    setPermitFailure(null);
    try {
      const activeBundle = permit?.activeBundle ?? data.active_bundle;
      const r = await api.post<Omit<PermitBundle, "activeBundle">>("/catalog/permit", {
        kind, name, team: permitTeam.trim(), active_bundle: activeBundle, base_bundle: permit?.hash,
      });
      setPermit({ ...r, activeBundle });
      setPermitOpen(true);
    } catch (e) {
      setErr(e as Error);
      if (e instanceof ApiError && e.body?.report) setPermitFailure(e.body.report);
      if (e instanceof ApiError && e.code === "policy_changed") {
        setPermit(null);
        reload();
      }
    } finally {
      setPermitting(null);
    }
  }
  const permitDisabled = !!permitting || activation.busy || !permitTeam.trim() || !data?.active_bundle;
  async function enable(m: any, enabled: boolean) {
    try {
      await api.post("/catalog/models/status", { public_name: m.public_name, enabled });
      finished(`${m.public_name} is now ${enabled ? "enabled" : "disabled"}.`);
    } catch (e) {
      setErr(e as Error);
    }
  }
  async function clearKey() {
    try {
      await api.del(`/catalog/providers/${encodeURIComponent(forget!)}/credential`);
      finished(`The stored key for ${forget} was removed.`);
    } catch (e) {
      setErr(e as Error);
    } finally {
      setForget(null);
    }
  }
  async function test(p: any) {
    setErr(null);
    setDone(null);
    try {
      const r = await api.get<any>(`/catalog/providers/${encodeURIComponent(p.name)}/probe`);
      if (!r.reachable) {
        setErr(new Error(`${p.name}: ${r.error}`));
      } else {
        finished(`${p.name} answered. ${r.models.length ? `Models: ${r.models.join(", ")}.` : "It did not list any models."}`);
      }
    } catch (e) {
      setErr(e as Error);
    }
  }
  const pending = models.filter((m) => m.pending_activation).length;

  return (
    <Page title="Providers and models">
      <p className="muted">
        Where each model name your agents ask for is sent. The gateway speaks the OpenAI chat-completions API, so any compatible server works:
        OpenAI, vLLM, Ollama, LM Studio, OpenRouter. A key you enter here is stored encrypted and never shown again.
      </p>
      {!canKey && (
        <div className="banner warn">
          This gateway has no <code>FW_MASTER_KEY</code>, so it cannot store provider keys. Providers without a key (a local model) still work.
        </div>
      )}
      {pending > 0 && (
        <div className="banner warn">
          {pending} model{pending > 1 ? "s are" : " is"} not in the running policy bundle, so nobody can use {pending > 1 ? "them" : "it"} yet.
          {manage ? <>Use <b>Easy create permit</b> below to save a rule, then review and activate its bundle.</> : <>Ask a policy administrator to grant access and activate a bundle that includes {pending > 1 ? "them" : "it"}.</>}
        </div>
      )}
      {done && <div className="banner ok">{done}</div>}
      <ErrorBox error={error ?? err ?? activation.error} />
      {permitFailure && <PolicyReport report={permitFailure} />}

      {manage && (
        <div className="card">
          <h2>Easy create a permit rule</h2>
          <Field label="Permit for team" help="Each Easy create permit button saves a call_model rule for this team. Review and activate the saved bundle to apply it.">
            <input value={permitTeam} onChange={(e) => setPermitTeam(e.target.value)} list="permit-teams" placeholder="Team name" maxLength={128} disabled={!!permitting} />
            <datalist id="permit-teams">{me.principal.teams.map((team) => <option key={team} value={team} />)}</datalist>
          </Field>
          <p className="muted small">A model rule permits that model name. A provider rule permits models with that primary catalog provider, including future models once bundled. Routing and outbound data rules still apply.</p>
          {permit && <div className="row"><span className="badge">Saved bundle {shortHash(permit.hash)}</span><button onClick={() => setPermitOpen(true)}>Review and activate</button><span className="muted small">More clicks add rules to this saved bundle.</span></div>}
        </div>
      )}

      <div className="page-head">
        <h2>Providers</h2>
        {manage && <button className="primary" onClick={() => setEditing("new")}>Add a provider</button>}
      </div>
      <table>
        <thead><tr><th>Name</th><th>Kind</th><th>Base URL</th><th>Trust</th><th title="Encrypted reasoning blobs and signatures on reasoning text. Nobody can read them, so they cannot be scanned; some models need agents to send them back to keep their reasoning across tool calls. Readable reasoning is checked either way.">Encrypted reasoning</th><th>Key</th><th>Default price <small className="muted">USD / 1M tokens</small></th><th /></tr></thead>
        <tbody>
          {providers.map((p) => (
            <tr key={p.name}>
              <td><b className="mono">{p.name}</b></td>
              <td>{p.kind}</td>
              <td className="mono">{p.base_url}</td>
              <td>
                {manage ? (
                  <select value={p.trust_class} aria-label={`Trust class of ${p.name}`}
                    onChange={async (e) => { const v = e.target.value; try { await api.post(`/catalog/providers/${encodeURIComponent(p.name)}/trust`, { trust: v }); finished(`${p.name} is now ${TRUST[v] ?? v}.`); } catch (er) { setErr(er as Error); } }}>
                    {(data?.trust_classes ?? ["self_hosted", "private", "public"]).map((t: string) => <option key={t} value={t}>{TRUST[t] ?? t}</option>)}
                  </select>
                ) : <span className="badge">{TRUST[p.trust_class] ?? p.trust_class}</span>}
              </td>
              <td>
                {manage ? (
                  <select value={p.opaque_reasoning ?? "strip"} aria-label={`Encrypted reasoning from ${p.name}`}
                    onChange={async (e) => { const v = e.target.value; try { await api.post(`/catalog/providers/${encodeURIComponent(p.name)}/reasoning`, { opaque_reasoning: v }); finished(v === "pass" ? `${p.name}: encrypted reasoning and signatures now reach agents unscanned. Readable reasoning is still checked.` : `${p.name}: encrypted reasoning and signatures are now removed before agents see them.`); } catch (er) { setErr(er as Error); } }}>
                    <option value="strip">Block</option>
                    <option value="pass">Allow</option>
                  </select>
                ) : <span className="badge">{p.opaque_reasoning === "pass" ? "Allow" : "Block"}</span>}
              </td>
              <td>
                {p.has_credential ? <span className="badge ok" title={`Sealed under master key ${p.credential_key_id}`}>stored</span>
                  : p.api_key_env ? <span className="badge" title="Set by an operator in the gateway's environment">{p.api_key_env}</span>
                  : <span className="badge">none</span>}
              </td>
              <td>
                <PriceCell p={p} />
              </td>
              <td>
                {manage && (
                  <div className="row">
                    <button disabled={permitDisabled} onClick={() => easyPermit("provider", p.name)} aria-label={`Easy create permit for provider ${p.name}`}>
                      {permitting === `provider:${p.name}` ? "Creating…" : "Easy create permit"}
                    </button>
                    <button onClick={() => test(p)}>Test</button>
                    <button onClick={() => setEditing(p)}>Edit</button>
                    <button onClick={() => setPricing(p)}>Pricing</button>
                    {canKey && <button onClick={() => setKeyFor(p.name)}>{p.has_credential ? "Replace key" : "Set key"}</button>}
                    {p.has_credential && <button onClick={() => setForget(p.name)}>Remove key</button>}
                  </div>
                )}
              </td>
            </tr>
          ))}
          {providers.length === 0 && <tr><td colSpan={8} className="muted">No providers yet.</td></tr>}
        </tbody>
      </table>

      <div className="page-head">
        <h2>Models</h2>
        {manage && providers.length > 0 && <button className="primary" onClick={() => setModel("new")}>Add a model</button>}
      </div>
      <table>
        <thead><tr><th>Name agents use</th><th>Provider</th><th>Provider's model ID</th><th>State</th><th /></tr></thead>
        <tbody>
          {models.map((m) => (
            <tr key={m.public_name}>
              <td><b className="mono">{m.public_name}</b></td>
              <td className="mono">{m.provider}{m.backends?.length ? <div className="muted small">+ {m.backends.length} more backend{m.backends.length > 1 ? "s" : ""}, {m.strategy}</div> : null}</td>
              <td className="mono">{m.upstream_name}</td>
              <td>
                <span className={`badge ${m.enabled ? "ok" : ""}`}>{m.enabled ? "enabled" : "disabled"}</span>
                {m.pending_activation && <div><span className="badge shadow" title={m.in_bundle ? "The running bundle has it on another provider" : "Not in the running bundle"}>not in policy yet</span></div>}
              </td>
              <td>
                {manage && (
                  <div className="row">
                    <button disabled={permitDisabled || !m.enabled} onClick={() => easyPermit("model", m.public_name)} aria-label={`Easy create permit for model ${m.public_name}`} title={!m.enabled ? "Enable this model first" : `Permit ${m.public_name} for team ${permitTeam.trim()}`}>
                      {permitting === `model:${m.public_name}` ? "Creating…" : "Easy create permit"}
                    </button>
                    <button onClick={() => setModel(m)}>Edit</button>
                    <button onClick={() => setRouting(m)}>Routing</button>
                    <button onClick={() => enable(m, !m.enabled)}>{m.enabled ? "Disable" : "Enable"}</button>
                  </div>
                )}
              </td>
            </tr>
          ))}
          {models.length === 0 && <tr><td colSpan={5} className="muted">No models yet.</td></tr>}
        </tbody>
      </table>

      {permitOpen && permit && (
        <Drawer title="Permit rule saved" onClose={() => { if (!activation.busy) setPermitOpen(false); }}>
          <div className="banner ok">Saved in bundle <code>{shortHash(permit.hash)}</code>. Activate it to apply the rule.</div>
          <Cedar text={permit.cedar} />
          <ErrorBox error={activation.error} />
          <div className="row">
            <button className="primary" disabled={activation.busy} onClick={() => activation.activate(permit.hash)}>{activation.busy ? "Activating…" : "Activate bundle"}</button>
            <button disabled={activation.busy} onClick={() => setPermitOpen(false)}>Keep for later</button>
          </div>
          <PolicyReport report={permit.report} />
        </Drawer>
      )}
      {activation.confirmation}
      {editing && (
        <ProviderForm p={editing === "new" ? null : editing} kinds={kinds} onClose={() => setEditing(null)}
          onDone={(name, cleared) => { setEditing(null); finished(cleared ? `${name} saved. Its URL changed, so its stored key was removed; set it again.` : `${name} saved.`); }} />
      )}
      {pricing && <PricingForm p={pricing} onClose={() => setPricing(null)} onDone={() => { const n = pricing.name; setPricing(null); finished(`Prices for ${n} saved. New requests are charged at them; past ones keep the price they were served at.`); }} />}
      {keyFor && <KeyForm name={keyFor} onClose={() => setKeyFor(null)} onDone={() => { const n = keyFor; setKeyFor(null); finished(`Key stored for ${n}.`); }} />}
      {model && (
        <ModelForm m={model === "new" ? null : model} providers={providers} onClose={() => setModel(null)}
          onDone={(name) => { setModel(null); finished(`${name} saved.`); }} />
      )}
      {routing && <RoutingForm m={models.find((x) => x.public_name === routing.public_name) ?? routing} providers={providers} models={models} strategies={data?.strategies ?? []}
        onClose={() => setRouting(null)} onChange={(msg) => finished(msg)} />}
      {forget && (
        <Confirm title="Remove the stored key?" yes="Remove" danger onYes={clearKey} onNo={() => setForget(null)}>
          <p>Requests to <b>{forget}</b> will be sent without a key until a new one is set.</p>
        </Confirm>
      )}
    </Page>
  );
}

function ProviderForm({ p, kinds, onClose, onDone }: { p: any | null; kinds: string[]; onClose: () => void; onDone: (name: string, cleared: boolean) => void }) {
  const [name, setName] = useState(p?.name ?? "");
  const [kind, setKind] = useState(p?.kind ?? kinds[0]);
  const [url, setUrl] = useState(p?.base_url ?? "");
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  const moving = p && p.base_url !== url.trim().replace(/\/+$/, "");
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api.post<any>("/catalog/providers", { name: name.trim(), kind, base_url: url.trim() });
      onDone(r.provider, r.credential_cleared);
    } catch (err) {
      setError(err as Error);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Drawer title={p ? `Edit ${p.name}` : "Add a provider"} onClose={onClose}>
      <form onSubmit={submit}>
        <Field label="Name" help="Short and unique, like openai or local-ollama.">
          <input value={name} onChange={(e) => setName(e.target.value)} disabled={!!p} required />
        </Field>
        <Field label="Kind" help="Both speak the OpenAI chat-completions API.">
          <select value={kind} onChange={(e) => setKind(e.target.value)}>{kinds.map((k) => <option key={k}>{k}</option>)}</select>
        </Field>
        <Field label="Base URL" help="The gateway adds /v1/chat/completions. From Docker, a model on this computer is at http://host.docker.internal:<port>.">
          <input className="mono" placeholder="https://api.openai.com" value={url} onChange={(e) => setUrl(e.target.value)} required />
        </Field>
        {moving && p.has_credential && <div className="banner warn">Changing the URL removes this provider's stored key. You will need to enter it again.</div>}
        {moving && p.api_key_env && <div className="banner warn">This provider uses an operator key ({p.api_key_env}); only an operator can change its URL.</div>}
        <ErrorBox error={error} />
        <div className="row end"><button type="button" onClick={onClose}>Cancel</button><button className="primary" disabled={busy || !name.trim() || !url.trim()}>Save</button></div>
      </form>
    </Drawer>
  );
}

const price = (v: number | null | undefined) => (v == null ? "–" : `$${v}`);

function PriceCell({ p }: { p: any }) {
  if (p.price_in == null && p.price_out == null) return <span className="muted small">unpriced</span>;
  return (
    <span className="small" title={p.trust_class === "self_hosted" ? "Internal rate for a self-hosted provider" : "Default for this provider's models; a model or backend price overrides it"}>
      {price(p.price_in)} in · {price(p.price_out)} out{p.price_cached_in != null && ` · ${price(p.price_cached_in)} cached`}
      {p.trust_class === "self_hosted" && <span className="badge">internal rate</span>}
      {p.inject_usage === false && <div className="muted">streams not asked for usage</div>}
    </span>
  );
}

function PricingForm({ p, onClose, onDone }: { p: any; onClose: () => void; onDone: () => void }) {
  const str = (v: number | null | undefined) => (v == null ? "" : String(v));
  const [pin, setPin] = useState(str(p.price_in));
  const [pout, setPout] = useState(str(p.price_out));
  const [pcached, setPcached] = useState(str(p.price_cached_in));
  const [inject, setInject] = useState<boolean>(p.inject_usage ?? true);
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  const internal = p.trust_class === "self_hosted";
  const num = (v: string) => (v.trim() === "" ? null : Number(v));
  const bad = [pin, pout, pcached].some((v) => v.trim() !== "" && !(Number(v) >= 0));
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post(`/catalog/providers/${encodeURIComponent(p.name)}/pricing`, { price_in: num(pin), price_out: num(pout), price_cached_in: num(pcached), inject_usage: inject });
      onDone();
    } catch (err) {
      setError(err as Error);
    } finally {
      setBusy(false);
    }
  }
  const unit = internal ? "internal rate, USD per 1M tokens" : "USD per 1M tokens";
  return (
    <Drawer title={`Pricing for ${p.name}`} onClose={onClose}>
      <form onSubmit={submit}>
        <p className="muted small">
          {internal
            ? "A self-hosted provider costs what your organization says it does: set an internal rate so its use can be compared with paid APIs, or leave it empty to show its tokens as unpriced."
            : "The default for every model on this provider. A price set on a model or backend (in its Routing) overrides it. Leave empty for unpriced."}
          {" "}Each request keeps the price it was served at.
        </p>
        <div className="row">
          <Field label={`Input (${unit})`}><input style={{ width: 120 }} inputMode="decimal" value={pin} onChange={(e) => setPin(e.target.value)} /></Field>
          <Field label={`Output (${unit})`}><input style={{ width: 120 }} inputMode="decimal" value={pout} onChange={(e) => setPout(e.target.value)} /></Field>
          <Field label="Cached input" help="Empty: cached tokens cost the input price."><input style={{ width: 120 }} inputMode="decimal" value={pcached} onChange={(e) => setPcached(e.target.value)} /></Field>
        </div>
        <label className="checks small"><input type="checkbox" checked={inject} onChange={(e) => setInject(e.target.checked)} />Ask this provider for token usage on streamed answers (<code>stream_options.include_usage</code>; removed again before the client sees it). Turn off for servers that reject the option; their streams are then estimated.</label>
        {bad && <div className="banner warn">A price is a number of US dollars, 0 or more.</div>}
        <ErrorBox error={error} />
        <div className="row end"><button type="button" onClick={onClose}>Cancel</button><button className="primary" disabled={busy || bad}>Save</button></div>
      </form>
    </Drawer>
  );
}

function KeyForm({ name, onClose, onDone }: { name: string; onClose: () => void; onDone: () => void }) {
  const [secret, setSecret] = useState("");
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post(`/catalog/providers/${encodeURIComponent(name)}/credential`, { secret });
      setSecret("");
      onDone();
    } catch (err) {
      setError(err as Error);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Drawer title={`Key for ${name}`} onClose={onClose}>
      <form onSubmit={submit}>
        <Field label="API key" help="Sent as a Bearer token to this provider's URL only. Stored encrypted; it cannot be read back, only replaced or removed.">
          <input type="password" autoComplete="off" className="mono" value={secret} onChange={(e) => setSecret(e.target.value)} autoFocus />
        </Field>
        <ErrorBox error={error} />
        <div className="row end"><button type="button" onClick={onClose}>Cancel</button><button className="primary" disabled={busy || !secret.trim()}>Store key</button></div>
      </form>
    </Drawer>
  );
}

function ModelForm({ m, providers, onClose, onDone }: { m: any | null; providers: any[]; onClose: () => void; onDone: (name: string) => void }) {
  const [publicName, setPublicName] = useState(m?.public_name ?? "");
  const [provider, setProvider] = useState(m?.provider ?? providers[0]?.name ?? "");
  const [upstream, setUpstream] = useState(m?.upstream_name ?? "");
  const [contextLength, setContextLength] = useState(m?.context_length ? String(m.context_length) : "");
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [scan, setScan] = useState<string[] | null>(null);
  const [scanTotal, setScanTotal] = useState(0);
  const [filter, setFilter] = useState("");
  async function scanModels() {
    setScanning(true);
    setError(null);
    try {
      const r = await api.get<any>(`/catalog/providers/${encodeURIComponent(provider)}/probe`);
      if (!r.reachable) {
        setError(new Error(r.error));
      } else {
        setScan(r.models);
        setScanTotal(r.total ?? r.models.length);
        if (r.models.length > 0 && !upstream.trim()) setUpstream(r.models[0]);
        if (r.models.length === 0) setError(new Error(`${provider} answered but listed no models.`));
      }
    } catch (e) {
      setError(e as Error);
    } finally {
      setScanning(false);
    }
  }
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api.post<any>("/catalog/models", { public_name: publicName.trim(), provider, upstream_name: upstream.trim(), context_length: contextLength.trim() ? Number(contextLength) : null });
      onDone(r.model);
    } catch (err) {
      setError(err as Error);
    } finally {
      setBusy(false);
    }
  }
  const visible = scan ? scan.filter((id) => id.toLowerCase().includes(filter.trim().toLowerCase())) : [];
  const shown = visible.slice(0, 100);
  return (
    <Drawer title={m ? `Edit ${m.public_name}` : "Add a model"} onClose={onClose}>
      <form onSubmit={submit}>
        <Field label="Name agents use" help="What callers put in the model field.">
          <input className="mono" value={publicName} onChange={(e) => setPublicName(e.target.value)} disabled={!!m} required />
        </Field>
        <Field label="Provider">
          <select value={provider} onChange={(e) => setProvider(e.target.value)}>{providers.map((p) => <option key={p.name}>{p.name}</option>)}</select>
        </Field>
        <Field label="Provider's model ID" help="The model name the provider expects, for example llama3.1:8b on Ollama.">
          <input className="mono" value={upstream} onChange={(e) => setUpstream(e.target.value)} required />
        </Field>
        <div className="row">
          <button type="button" onClick={() => scanModels()} disabled={scanning || !provider}>
            {scanning ? "Scanning…" : `Scan ${provider} for models`}
          </button>
          <input
            className="mono"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            placeholder="filter the scan"
            aria-label="Filter the scan"
          />
          {scan && (
            <select aria-label="Model reported by the provider" value={upstream} onChange={(e) => setUpstream(e.target.value)}>
              <option value="">Choose a model</option>
              {shown.map((id) => <option key={id} value={id}>{id}</option>)}
            </select>
          )}
        </div>
        {scan && (
          <p className="muted small">
            {shown.length} shown of {visible.length} matching model{visible.length === 1 ? "" : "s"} of {scanTotal} reported by {provider}. Typing filters the scan without another provider request. Picking one fills the field above.
          </p>
        )}
        <Field label="Context window (tokens)" help="Optional. Reported to agents in the model list; Hermes Agent will not start a session without it.">
          <input className="mono" type="number" min={1} step={1} value={contextLength} onChange={(e) => setContextLength(e.target.value)} placeholder="for example 128000" />
        </Field>
        <div className="banner">Access is denied by default: after saving, grant <code>call_model</code> for this name on the Policies page and activate the bundle.</div>
        <ErrorBox error={error} />
        <div className="row end"><button type="button" onClick={onClose}>Cancel</button><button className="primary" disabled={busy || !publicName.trim() || !upstream.trim() || !provider}>Save</button></div>
      </form>
    </Drawer>
  );
}

function RoutingForm({ m, providers, models, strategies, onClose, onChange }: {
  m: any; providers: any[]; models: any[]; strategies: string[]; onClose: () => void; onChange: (msg: string) => void;
}) {
  const [strategy, setStrategy] = useState<string>(m.strategy ?? "priority");
  const [f429, setF429] = useState<boolean>(!!m.failover_on_429);
  const [weight, setWeight] = useState<string>(String(m.weight ?? 1));
  const [pin, setPin] = useState<string>(m.price_in ?? "");
  const [pout, setPout] = useState<string>(m.price_out ?? "");
  const [pcached, setPcached] = useState<string>(m.price_cached_in ?? "");
  const [fallback, setFallback] = useState<string>(m.dlp_fallback_model ?? "");
  const [nb, setNb] = useState({ provider: providers[0]?.name ?? "", upstream_name: "", priority: "1", weight: "1" });
  const [error, setError] = useState<Error | null>(null);
  const num = (v: string) => (v === "" ? null : Number(v));
  const trustOf = (name: string) => TRUST[providers.find((p) => p.name === name)?.trust_class] ?? "?";
  async function save() {
    try {
      await api.post("/catalog/models/routing", { public_name: m.public_name, strategy, failover_on_429: f429, weight: Number(weight) || 0, price_in: num(String(pin)), price_out: num(String(pout)), price_cached_in: num(String(pcached)), dlp_fallback_model: fallback || null });
      onChange(`Routing for ${m.public_name} saved.`);
    } catch (e) { setError(e as Error); }
  }
  async function add() {
    try {
      await api.post("/catalog/models/backends", { public_name: m.public_name, provider: nb.provider, upstream_name: nb.upstream_name, priority: Number(nb.priority) || 1, weight: Number(nb.weight) || 1 });
      setNb({ ...nb, upstream_name: "" });
      onChange(`Backend added to ${m.public_name}.`);
    } catch (e) { setError(e as Error); }
  }
  async function remove(id: string) {
    try { await api.del(`/catalog/models/backends/${id}`); onChange(`Backend removed from ${m.public_name}.`); } catch (e) { setError(e as Error); }
  }
  return (
    <Drawer title={`Routing for ${m.public_name}`} onClose={onClose}>
      <p className="muted small">Every backend here may answer requests for <b className="mono">{m.public_name}</b>: list only models you consider interchangeable. The strategy only orders these backends; nothing outside this list is ever used. A backend that fails before answering (connection error, timeout, any 5xx) hands the request to the next. Prices here override the provider's default; empty means the provider's default (or unpriced).</p>
      <table>
        <thead><tr><th>Backend</th><th>Trust</th><th className="num">Priority</th><th className="num">Weight</th><th /></tr></thead>
        <tbody>
          <tr><td className="mono">{m.provider} / {m.upstream_name} <span className="badge">primary</span></td><td>{trustOf(m.provider)}</td><td className="num">0</td><td className="num">{m.weight}</td><td /></tr>
          {(m.backends ?? []).map((b: any) => (
            <tr key={b.id}><td className="mono">{b.provider} / {b.upstream_name}{!b.enabled && <span className="badge">disabled</span>}</td><td>{trustOf(b.provider)}</td><td className="num">{b.priority}</td><td className="num">{b.weight}</td>
              <td><button onClick={() => remove(b.id)}>Remove</button></td></tr>
          ))}
        </tbody>
      </table>
      <h3>Add a backend</h3>
      <div className="row">
        <Field label="Provider"><select value={nb.provider} onChange={(e) => setNb({ ...nb, provider: e.target.value })}>{providers.map((p) => <option key={p.name}>{p.name}</option>)}</select></Field>
        <Field label="Provider's model ID"><input className="mono" value={nb.upstream_name} onChange={(e) => setNb({ ...nb, upstream_name: e.target.value })} /></Field>
        <Field label="Priority"><input style={{ width: 70 }} value={nb.priority} onChange={(e) => setNb({ ...nb, priority: e.target.value })} /></Field>
        <Field label="Weight"><input style={{ width: 70 }} value={nb.weight} onChange={(e) => setNb({ ...nb, weight: e.target.value })} /></Field>
      </div>
      <div className="row end"><button onClick={add} disabled={!nb.upstream_name.trim()}>Add backend</button></div>
      <h3>How to choose</h3>
      <Field label="Strategy" help="priority: first healthy in order. weighted: random by weight. least_latency: fastest first byte on this gateway. cost: cheapest declared price.">
        <select value={strategy} onChange={(e) => setStrategy(e.target.value)}>{strategies.map((x) => <option key={x}>{x}</option>)}</select>
      </Field>
      <div className="row">
        <Field label="Primary weight"><input style={{ width: 80 }} value={weight} onChange={(e) => setWeight(e.target.value)} /></Field>
        <Field label="Input, USD per 1M tokens"><input style={{ width: 100 }} value={pin} onChange={(e) => setPin(e.target.value)} /></Field>
        <Field label="Output, USD per 1M tokens"><input style={{ width: 100 }} value={pout} onChange={(e) => setPout(e.target.value)} /></Field>
        <Field label="Cached input, USD per 1M tokens"><input style={{ width: 100 }} value={pcached} onChange={(e) => setPcached(e.target.value)} /></Field>
      </div>
      <label className="checks small"><input type="checkbox" checked={f429} onChange={(e) => setF429(e.target.checked)} />Also fail over when a backend says it is rate limited (429). This can move traffic to a more expensive backend.</label>
      <Field label="When outbound data rules refuse every backend, send to" help="Optional. Another model in the catalog (usually self-hosted). Clients are told with x-fw-rerouted.">
        <select value={fallback} onChange={(e) => setFallback(e.target.value)}><option value="">Refuse the request</option>{models.filter((x) => x.public_name !== m.public_name).map((x) => <option key={x.public_name}>{x.public_name}</option>)}</select>
      </Field>
      <ErrorBox error={error} />
      <div className="row end"><button type="button" onClick={onClose}>Close</button><button className="primary" onClick={save}>Save routing</button></div>
    </Drawer>
  );
}
