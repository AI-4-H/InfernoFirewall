import { useState } from "react";
import { api } from "../api";
import type { Me } from "../types";
import { Confirm, Drawer, ErrorBox, Field, Loading, Page, useLoad } from "../ui";

type FieldSpec = { key: string; label: string; help?: string; placeholder?: string; type?: "text" | "list" | "bool" };

// What each kind needs. Mirrors fw-audit's sink settings.
const KINDS: Record<string, { label: string; fields: FieldSpec[]; secret?: string; formats: string[] }> = {
  syslog: {
    label: "Syslog",
    formats: ["json", "cef", "ocsf"],
    fields: [
      { key: "address", label: "Address", placeholder: "tls://siem.internal:6514", help: "tcp://, tls:// (RFC 5425) or udp://host:port. UDP can lose messages." },
      { key: "hostname", label: "Hostname in messages", help: "Defaults to the gateway node." },
    ],
  },
  opensearch: {
    label: "OpenSearch / Elasticsearch",
    formats: ["json", "ocsf"],
    secret: "Password (with a username) or API key",
    fields: [
      { key: "url", label: "URL", placeholder: "https://opensearch.internal:9200" },
      { key: "index", label: "Index", placeholder: "fw-audit" },
      { key: "username", label: "Username", help: "Leave empty to send the secret as an API key." },
    ],
  },
  kafka: {
    label: "Kafka",
    formats: ["json", "ocsf"],
    secret: "SASL password",
    fields: [
      { key: "brokers", label: "Brokers", type: "list", placeholder: "kafka-1:9092, kafka-2:9092" },
      { key: "topic", label: "Topic", placeholder: "fw-audit" },
      { key: "tls", label: "Use TLS", type: "bool" },
      { key: "sasl_username", label: "SASL username" },
      { key: "sasl_mechanism", label: "SASL mechanism", placeholder: "scram-sha-256", help: "plain, scram-sha-256 or scram-sha-512" },
    ],
  },
  s3: {
    label: "Object storage (S3-compatible)",
    formats: ["json", "ocsf"],
    secret: "Secret access key",
    fields: [
      { key: "endpoint", label: "Endpoint", placeholder: "http://minio.internal:9000", help: "Empty for AWS S3. MinIO, Ceph, Garage, R2 and others work." },
      { key: "bucket", label: "Bucket" },
      { key: "region", label: "Region", placeholder: "us-east-1" },
      { key: "access_key_id", label: "Access key ID" },
      { key: "prefix", label: "Prefix", placeholder: "fw-audit", help: "Objects land at prefix/dt=…/tenant=…/node=…/range.ndjson.gz, ready for a warehouse." },
    ],
  },
  splunk_hec: {
    label: "Splunk HEC",
    formats: ["json", "ocsf"],
    secret: "HEC token",
    fields: [
      { key: "url", label: "URL", placeholder: "https://splunk.internal:8088" },
      { key: "index", label: "Index" },
      { key: "sourcetype", label: "Sourcetype", placeholder: "fw:audit" },
    ],
  },
  otlp: {
    label: "OpenTelemetry (OTLP logs)",
    formats: ["json", "ocsf"],
    secret: "Header value",
    fields: [
      { key: "url", label: "Logs endpoint", placeholder: "https://collector.internal:4318/v1/logs" },
      { key: "header", label: "Credential header", placeholder: "Authorization", help: "Optional; the secret is sent in this header." },
    ],
  },
  webhook: {
    label: "Webhook",
    formats: ["json", "ocsf"],
    secret: "HMAC signing secret",
    fields: [{ key: "url", label: "URL", placeholder: "https://hooks.internal/fw" }],
  },
  file: {
    label: "Files on disk",
    formats: ["json", "ocsf"],
    fields: [{ key: "directory", label: "Directory", placeholder: "audit/tenant-a", help: "Relative to the operator's FW_EXPORT_FILE_ROOT." }],
  },
};

const VERDICTS = ["allow", "deny", "step_up", "redact", "sandbox"];
const PRESETS: Record<string, { label: string; filter: any }> = {
  all: { label: "Everything (warehouse)", filter: {} },
  security: { label: "Security stream: changes, blocks and holds", filter: { classes: ["mutation", "access", "system"] } },
  blocks: { label: "Blocks and holds only", filter: { verdicts: ["deny", "step_up"] } },
};

function ago(t: number | null | undefined) {
  if (!t) return "never";
  const s = Math.max(0, Math.round(Date.now() / 1000 - t));
  return s < 120 ? `${s}s ago` : s < 7200 ? `${Math.round(s / 60)}m ago` : `${Math.round(s / 3600)}h ago`;
}

export function Exports({ me }: { me: Me }) {
  const { data, error, loading, reload } = useLoad(() => api.get<any>("/exports"), []);
  const [err, setErr] = useState<Error | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const [editing, setEditing] = useState<any | "new" | null>(null);
  const [secretFor, setSecretFor] = useState<any | null>(null);
  const [removing, setRemoving] = useState<string | null>(null);
  const [detail, setDetail] = useState<any | null>(null);
  if (loading && !data) return <Loading what="export sinks" />;
  const sinks: any[] = data?.sinks ?? [];
  const manage = me.roles.manage;

  const finished = (m: string) => { setErr(null); setDone(m); reload(); };
  async function act(f: () => Promise<any>, m: string) {
    try { await f(); finished(m); } catch (e) { setErr(e as Error); setDone(null); }
  }
  async function test(name: string) {
    try {
      const r = await api.post<any>(`/exports/${encodeURIComponent(name)}/test`);
      if (r.delivered) finished(`Test event delivered to ${name}.`);
      else { setDone(null); setErr(new Error(`Test to ${name} failed: ${r.error}`)); }
    } catch (e) { setErr(e as Error); }
  }

  return (
    <Page title="Exports" actions={manage ? <button className="primary" onClick={() => setEditing("new")}>Add a sink</button> : undefined}>
      <p className="muted">
        Ship this tenant's audit trail (every decision, block, hold and change, from every gateway node) to your SIEM, log pipeline or warehouse.
        Delivery runs in the background, never on a request: each sink keeps its own position, retries with back-off, and receives each record at least
        once (de-duplicate on tenant, node and seq). Tool arguments and prompt text are never exported.
      </p>
      {!data?.credentials_enabled && <div className="banner warn">This gateway has no <code>FW_MASTER_KEY</code>, so sinks that need a password or token cannot be given one.</div>}
      {done && <div className="banner ok">{done}</div>}
      <ErrorBox error={error ?? err} />
      <table>
        <thead><tr><th>Sink</th><th>Sends</th><th>State</th><th className="num">Behind</th><th className="num">Delivered</th><th>Last delivery</th><th /></tr></thead>
        <tbody>
          {sinks.map((s) => {
            const lastErr = (s.status ?? []).find((c: any) => c.last_error);
            return (
              <tr key={s.name}>
                <td><b className="mono">{s.name}</b><div className="muted">{KINDS[s.kind]?.label ?? s.kind} · {s.format}</div></td>
                <td className="small">{describeFilter(s.filter)}{s.start_at ? <div className="muted">from {new Date(s.start_at * 1000).toLocaleString()}</div> : null}</td>
                <td>
                  {!s.enabled ? <span className="badge">disabled</span>
                    : s.needs_credential ? <span className="badge shadow">needs secret</span>
                    : s.failing ? <span className="badge bad">✕ failing</span>
                    : <span className="badge ok">✓ delivering</span>}
                  {lastErr && <div className="small bad-ink" title={lastErr.last_error}>{String(lastErr.last_error).slice(0, 80)}</div>}
                </td>
                <td className="num">{s.lag.toLocaleString()}</td>
                <td className="num">{s.delivered.toLocaleString()}</td>
                <td>{ago(s.last_success_at)}</td>
                <td>
                  <div className="row">
                    <button onClick={() => setDetail(s)}>Details</button>
                    {manage && <button onClick={() => test(s.name)}>Test</button>}
                    {manage && <button onClick={() => setEditing(s)}>Edit</button>}
                    {manage && KINDS[s.kind]?.secret && data?.credentials_enabled && <button onClick={() => setSecretFor(s)}>{s.has_credential ? "Replace secret" : "Set secret"}</button>}
                    {manage && <button onClick={() => act(() => api.put(`/exports/${encodeURIComponent(s.name)}`, { name: s.name, enabled: !s.enabled }), `${s.name} ${s.enabled ? "disabled; its position is kept" : "enabled"}.`)}>{s.enabled ? "Disable" : "Enable"}</button>}
                    {manage && <button onClick={() => setRemoving(s.name)}>Remove</button>}
                  </div>
                </td>
              </tr>
            );
          })}
          {sinks.length === 0 && <tr><td colSpan={7} className="muted">No sinks yet. Add one to send the audit trail to syslog, OpenSearch, Kafka, Splunk, object storage, OpenTelemetry, a webhook or files.</td></tr>}
        </tbody>
      </table>

      {editing && <SinkForm sink={editing === "new" ? null : editing} fileOk={data?.file_sinks_enabled} onClose={() => setEditing(null)}
        onDone={(m) => { setEditing(null); finished(m); }} />}
      {secretFor && <SecretForm sink={secretFor} onClose={() => setSecretFor(null)} onDone={() => { const n = secretFor.name; setSecretFor(null); finished(`Secret stored for ${n}.`); }} />}
      {removing && (
        <Confirm title={`Remove ${removing}?`} yes="Remove" danger onNo={() => setRemoving(null)}
          onYes={() => { const n = removing; setRemoving(null); act(() => api.del(`/exports/${encodeURIComponent(n)}`), `${n} removed.`); }}>
          <p>Its settings, secret and delivery positions are deleted. Records it already delivered are not affected.</p>
        </Confirm>
      )}
      {detail && (
        <Drawer title={`${detail.name}: delivery by node`} onClose={() => setDetail(null)}>
          <table>
            <thead><tr><th>Node</th><th className="num">At</th><th className="num">Head</th><th className="num">Behind</th><th>Last delivery</th><th>Last error</th></tr></thead>
            <tbody>
              {detail.status.map((c: any) => (
                <tr key={c.node}>
                  <td className="mono">{c.node}</td><td className="num">{c.last_seq}</td><td className="num">{c.head_seq}</td><td className="num">{c.lag}</td>
                  <td>{ago(c.last_success_at)}</td>
                  <td className="small">{c.last_error ? <><span className="bad-ink">{c.last_error}</span><div className="muted">{c.failures} failure(s), retry {c.retry_at ? new Date(c.retry_at * 1000).toLocaleTimeString() : "soon"}</div></> : "–"}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <h3>Settings</h3>
          <pre className="code">{JSON.stringify({ config: detail.config, filter: detail.filter, format: detail.format }, null, 2)}</pre>
        </Drawer>
      )}
    </Page>
  );
}

function describeFilter(f: any) {
  const parts: string[] = [];
  if (f?.classes?.length) parts.push(f.classes.join(", "));
  if (f?.verdicts?.length) parts.push(`verdicts: ${f.verdicts.join(", ")}`);
  if (f?.kinds?.length) parts.push(`kinds: ${f.kinds.join(", ")}`);
  if (f?.tools?.length) parts.push(`tools: ${f.tools.join(", ")}`);
  return parts.length ? parts.join(" · ") : "everything";
}

function SinkForm({ sink, fileOk, onClose, onDone }: { sink: any | null; fileOk: boolean; onClose: () => void; onDone: (m: string) => void }) {
  const [name, setName] = useState(sink?.name ?? "");
  const [kind, setKind] = useState<string>(sink?.kind ?? "syslog");
  const spec = KINDS[kind];
  const [cfg, setCfg] = useState<Record<string, any>>(sink?.config ?? {});
  const [format, setFormat] = useState<string>(sink?.format ?? "json");
  const [classes, setClasses] = useState<string[]>(sink?.filter?.classes ?? []);
  const [verdicts, setVerdicts] = useState<string[]>(sink?.filter?.verdicts ?? []);
  const [kinds, setKinds] = useState<string>((sink?.filter?.kinds ?? []).join(", "));
  const [tools, setTools] = useState<string>((sink?.filter?.tools ?? []).join(", "));
  const [start, setStart] = useState("beginning");
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  const list = (s: string) => s.split(",").map((x) => x.trim()).filter(Boolean);
  const toggle = (arr: string[], set: (a: string[]) => void, v: string) => set(arr.includes(v) ? arr.filter((x) => x !== v) : [...arr, v]);
  const preset = (f: any) => { setClasses(f.classes ?? []); setVerdicts(f.verdicts ?? []); setKinds(""); setTools(""); };

  function config() {
    const out: Record<string, any> = {};
    for (const f of spec.fields) {
      const v = cfg[f.key];
      if (f.type === "bool") { if (v) out[f.key] = true; continue; }
      if (f.type === "list") { const l = Array.isArray(v) ? v : list(String(v ?? "")); if (l.length) out[f.key] = l; continue; }
      if (v !== undefined && String(v).trim() !== "") out[f.key] = String(v).trim();
    }
    return out;
  }
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    const filter: any = {};
    if (classes.length) filter.classes = classes;
    if (verdicts.length) filter.verdicts = verdicts;
    if (list(kinds).length) filter.kinds = list(kinds);
    if (list(tools).length) filter.tools = list(tools);
    try {
      if (sink) {
        const r = await api.put<any>(`/exports/${encodeURIComponent(sink.name)}`, { name: sink.name, config: config(), filter, format });
        onDone(r.credential_cleared ? `${sink.name} saved. Its destination changed, so its secret was removed; set it again.` : `${sink.name} saved.`);
      } else {
        await api.post("/exports", { name: name.trim(), kind, config: config(), filter, format, start });
        onDone(`${name.trim()} added.${spec.secret ? " Set its secret if it needs one." : ""}`);
      }
    } catch (err) {
      setError(err as Error);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Drawer title={sink ? `Edit ${sink.name}` : "Add a sink"} onClose={onClose}>
      <form onSubmit={submit}>
        <div className="row">
          <Field label="Name"><input value={name} onChange={(e) => setName(e.target.value)} disabled={!!sink} required placeholder="siem" /></Field>
          <Field label="Kind">
            <select value={kind} disabled={!!sink} onChange={(e) => { setKind(e.target.value); setCfg({}); if (!KINDS[e.target.value].formats.includes(format)) setFormat("json"); }}>
              {Object.entries(KINDS).filter(([k]) => k !== "file" || fileOk || sink?.kind === "file").map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
            </select>
          </Field>
          <Field label="Format">
            <select value={format} onChange={(e) => setFormat(e.target.value)}>{spec.formats.map((f) => <option key={f} value={f}>{f === "json" ? "Native JSON" : f.toUpperCase()}</option>)}</select>
          </Field>
        </div>
        <h3>Destination</h3>
        {spec.fields.map((f) => (
          <Field key={f.key} label={f.label} help={f.help}>
            {f.type === "bool"
              ? <input type="checkbox" checked={!!cfg[f.key]} onChange={(e) => setCfg({ ...cfg, [f.key]: e.target.checked })} />
              : <input className="mono" placeholder={f.placeholder} value={Array.isArray(cfg[f.key]) ? cfg[f.key].join(", ") : cfg[f.key] ?? ""} onChange={(e) => setCfg({ ...cfg, [f.key]: e.target.value })} />}
          </Field>
        ))}
        {sink && <div className="banner">Changing the destination removes the stored secret, so a secret is never sent somewhere it was not entered for.</div>}
        <h3>What to send</h3>
        <div className="row">{Object.entries(PRESETS).map(([k, p]) => <button type="button" key={k} onClick={() => preset(p.filter)}>{p.label}</button>)}</div>
        <Field label="Classes" help="Empty means all. Decisions are model and tool checks; mutations are changes made in the console or CLI and approval decisions; access is reading tool arguments.">
          <div className="checks">{["decision", "mutation", "access", "system"].map((c) => <label key={c}><input type="checkbox" checked={classes.includes(c)} onChange={() => toggle(classes, setClasses, c)} />{c}</label>)}</div>
        </Field>
        <Field label="Verdicts" help="Empty means all.">
          <div className="checks">{VERDICTS.map((v) => <label key={v}><input type="checkbox" checked={verdicts.includes(v)} onChange={() => toggle(verdicts, setVerdicts, v)} />{v === "step_up" ? "held" : v}</label>)}</div>
        </Field>
        <div className="row">
          <Field label="Event kinds" help="Comma separated, optional."><input value={kinds} onChange={(e) => setKinds(e.target.value)} placeholder="tool_call_proposed, admin_action" /></Field>
          <Field label="Tools" help="Comma separated, optional."><input value={tools} onChange={(e) => setTools(e.target.value)} placeholder="mail/send_email" /></Field>
        </div>
        {!sink && (
          <Field label="Start from">
            <select value={start} onChange={(e) => setStart(e.target.value)}>
              <option value="beginning">The beginning (send all history)</option>
              <option value="now">Now (only new records)</option>
            </select>
          </Field>
        )}
        <ErrorBox error={error} />
        <div className="row end"><button type="button" onClick={onClose}>Cancel</button><button className="primary" disabled={busy || !name.trim()}>Save</button></div>
      </form>
    </Drawer>
  );
}

function SecretForm({ sink, onClose, onDone }: { sink: any; onClose: () => void; onDone: () => void }) {
  const [secret, setSecret] = useState("");
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      await api.post(`/exports/${encodeURIComponent(sink.name)}/secret`, { secret });
      setSecret("");
      onDone();
    } catch (err) {
      setError(err as Error);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Drawer title={`Secret for ${sink.name}`} onClose={onClose}>
      <form onSubmit={submit}>
        <Field label={KINDS[sink.kind]?.secret ?? "Secret"} help="Stored encrypted; it cannot be read back, only replaced or removed.">
          <input type="password" autoComplete="off" className="mono" value={secret} onChange={(e) => setSecret(e.target.value)} autoFocus />
        </Field>
        <ErrorBox error={error} />
        <div className="row end"><button type="button" onClick={onClose}>Cancel</button><button className="primary" disabled={busy || !secret.trim()}>Store secret</button></div>
      </form>
    </Drawer>
  );
}
