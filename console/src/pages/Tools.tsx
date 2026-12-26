import { useState } from "react";
import { api } from "../api";
import type { Me } from "../types";
import { Drawer, ErrorBox, Field, Loading, Page, Time, shortHash, useLoad } from "../ui";

const EFFECTS = ["reads", "writes", "external_sink", "irreversible", "spends_money"];
const FACETS = ["path", "url", "recipients", "amount", "method", "command"];

export function Tools({ me }: { me: Me }) {
  const { data, error, loading, reload } = useLoad(() => api.get<any>("/tools"), []);
  const [history, setHistory] = useState<string | null>(null);
  const [err, setErr] = useState<Error | null>(null);
  const [adding, setAdding] = useState(false);
  const [done, setDone] = useState<string | null>(null);
  if (loading && !data) return <Loading what="tools" />;
  const tools: any[] = data?.tools ?? [];

  async function status(id: string, s: string) {
    try {
      await api.post("/tools/status", { tool: id, status: s });
      setErr(null);
      setDone(`${id} is now ${s}.`);
      reload();
    } catch (e) {
      setErr(e as Error);
    }
  }
  const pending = tools.filter((t) => t.pending_activation).length;
  return (
    <Page title="Tools" actions={me.roles.manage ? <button className="primary" onClick={() => setAdding(true)}>Onboard a tool</button> : undefined}>
      <p className="muted">
        Every tool an agent can call, with what it can do. A tool that is new or changed waits for review, and a registry change only takes effect
        when a policy bundle built from it is activated on the <a href="#/policies">Policies</a> page.
      </p>
      {pending > 0 && <div className="banner warn">{pending} tool{pending > 1 ? "s differ" : " differs"} from the running policy bundle. <a href="#/policies">Build and activate a new bundle</a> to apply {pending > 1 ? "them" : "it"}.</div>}
      {done && <div className="banner ok">{done}</div>}
      <ErrorBox error={error ?? err} />
      <table>
        <thead><tr><th>Tool</th><th>Status</th><th>Can do</th><th>Description pinned</th><th /></tr></thead>
        <tbody>
          {tools.map((t) => (
            <tr key={t.id}>
              <td><b className="mono">{t.id}</b><div className="muted">{t.description}</div></td>
              <td>
                <span className={`badge ${t.status === "approved" ? "ok" : t.status === "blocked" ? "bad" : "shadow"}`}>{t.status}</span>
                {t.pending_activation && <div><span className="badge shadow" title={t.live_status ? `The running bundle has it as ${t.live_status}` : "Not in the running bundle"}>not applied yet</span></div>}
              </td>
              <td>{t.effects.map((e: string) => <span key={e} className={`badge ${e === "reads" ? "" : "shadow"}`}>{e}</span>)}{t.data_classes.map((e: string) => <span key={e} className="badge bad">{e}</span>)}</td>
              <td className="mono">{shortHash(t.description_hash)}{t.pin ? " · pinned" : ""}</td>
              <td>
                <div className="row">
                  {me.roles.manage && t.status !== "approved" && <button onClick={() => status(t.id, "approved")}>Approve</button>}
                  {me.roles.manage && t.status !== "blocked" && <button onClick={() => status(t.id, "blocked")}>Block</button>}
                  {me.roles.manage && t.status === "approved" && <button onClick={() => status(t.id, "needs_review")}>Send to review</button>}
                  <button onClick={() => setHistory(t.id)}>History</button>
                </div>
              </td>
            </tr>
          ))}
          {tools.length === 0 && <tr><td colSpan={5} className="muted">No tools yet.</td></tr>}
        </tbody>
      </table>
      {history && <History id={history} onClose={() => setHistory(null)} />}
      {adding && <Onboard onClose={() => setAdding(false)} onDone={(id) => { setAdding(false); setDone(`${id} stored for review.`); reload(); }} />}
    </Page>
  );
}

function History({ id, onClose }: { id: string; onClose: () => void }) {
  const { data, error, loading } = useLoad(() => api.get<any>(`/tools/history?tool=${encodeURIComponent(id)}`), [id]);
  return (
    <Drawer title={`History of ${id}`} onClose={onClose}>
      <ErrorBox error={error} />
      {loading ? <Loading what="history" /> : (
        <ul className="timeline">
          {(data?.events ?? []).map((e: any, i: number) => (
            <li key={i}>
              <Time iso={new Date(e.at_us / 1000).toISOString()} /> <b>{e.event.replace("_", " ")}</b> → <span className="badge">{e.status}</span>
              <div className="muted">{e.actor ? `by ${e.actor}` : "by the command line"}{e.detail?.old_status ? ` (was ${e.detail.old_status})` : ""}</div>
            </li>
          ))}
          {(data?.events ?? []).length === 0 && <li className="muted">No recorded changes.</li>}
        </ul>
      )}
    </Drawer>
  );
}

function Onboard({ onClose, onDone }: { onClose: () => void; onDone: (id: string) => void }) {
  const [name, setName] = useState("");
  const [server, setServer] = useState("");
  const [description, setDescription] = useState("");
  const [effects, setEffects] = useState<string[]>([]);
  const [classes, setClasses] = useState("");
  const [facets, setFacets] = useState<Record<string, string>>({});
  const [schema, setSchema] = useState('{\n  "type": "object",\n  "additionalProperties": false,\n  "properties": {}\n}');
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    let args_schema: unknown;
    try {
      args_schema = JSON.parse(schema);
    } catch {
      return setError(new Error("The arguments schema is not valid JSON."));
    }
    setBusy(true);
    try {
      const body = {
        name: name.trim(), mcp_server: server.trim(), description, effects,
        data_classes: classes.split(",").map((s) => s.trim()).filter(Boolean),
        facets: Object.fromEntries(Object.entries(facets).filter(([, v]) => v.trim())),
        args_schema,
      };
      await api.post("/tools", body);
      onDone(server.trim() ? `${server.trim()}/${name.trim()}` : name.trim());
    } catch (err) {
      setError(err as Error);
    } finally {
      setBusy(false);
    }
  }
  const toggle = (e: string) => setEffects(effects.includes(e) ? effects.filter((x) => x !== e) : [...effects, e]);
  return (
    <Drawer title="Onboard a tool" onClose={onClose}>
      <form onSubmit={submit}>
        <div className="row">
          <Field label="Name"><input value={name} onChange={(e) => setName(e.target.value)} required /></Field>
          <Field label="Server" help="The MCP server it belongs to; empty for a tool you define yourself."><input value={server} onChange={(e) => setServer(e.target.value)} /></Field>
        </div>
        <Field label="Description" help="The words the model sees. Changing them later sends the tool back to review."><textarea rows={3} value={description} onChange={(e) => setDescription(e.target.value)} /></Field>
        <Field label="What it can do" help="Policies key off these. Be honest: a tool that can send data out is an external_sink.">
          <div className="checks">{EFFECTS.map((e) => <label key={e}><input type="checkbox" checked={effects.includes(e)} onChange={() => toggle(e)} />{e}</label>)}</div>
        </Field>
        <Field label="Data classes it handles" help="Comma separated, like secret"><input value={classes} onChange={(e) => setClasses(e.target.value)} /></Field>
        <h3>Arguments policies can look at</h3>
        <p className="muted">Point a name at where it sits in the arguments (a JSON pointer such as /path).</p>
        <div className="grid cols-2">{FACETS.map((f) => <Field key={f} label={f}><input placeholder={`/${f}`} value={facets[f] ?? ""} onChange={(e) => setFacets({ ...facets, [f]: e.target.value })} /></Field>)}</div>
        <Field label="Arguments schema (JSON Schema)" help="Calls whose arguments do not match are refused."><textarea className="mono" rows={8} value={schema} onChange={(e) => setSchema(e.target.value)} /></Field>
        <div className="banner">The tool is stored as <b>needs review</b>. It cannot run until someone approves it and a bundle that includes it is activated.</div>
        <ErrorBox error={error} />
        <div className="row end"><button type="button" onClick={onClose}>Cancel</button><button className="primary" disabled={busy || !name.trim()}>Store for review</button></div>
      </form>
    </Drawer>
  );
}
