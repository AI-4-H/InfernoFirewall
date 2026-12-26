import { Fragment, useEffect, useState } from "react";
import { ApiError, api } from "../api";
import type { Me } from "../types";
import { Cedar, Drawer, ErrorBox, Field, Loading, Page, Time, shortHash, useLoad } from "../ui";
import { changeLine, PolicyReport, usePolicyActivation } from "../policyUi";

export function Policies({ me, onChange }: { me: Me; onChange: () => void }) {
  const list = useLoad(() => api.get<any>("/policies"), []);
  const [tab, setTab] = useState<"editor" | "bundles">("editor");
  const [view, setView] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const activation = usePolicyActivation((hash) => {
    setNotice(`Activated ${shortHash(hash)}. Gateways pick it up within seconds.`);
    list.reload();
    onChange();
  });
  const d = list.data;
  return (
    <Page title="Policies" actions={me.roles.manage && d?.activations?.[0]?.previous ? <button onClick={activation.confirmRollback} disabled={activation.busy}>Roll back to the previous policy</button> : undefined}>
      {notice && <div className="banner ok">{notice}</div>}
      <ErrorBox error={list.error ?? activation.error} />
      <div className="tabs">
        <button className={tab === "editor" ? "on" : ""} onClick={() => setTab("editor")}>Write a policy</button>
        <button className={tab === "bundles" ? "on" : ""} onClick={() => setTab("bundles")}>Bundles and history</button>
      </div>
      {tab === "editor" ? <Editor me={me} onStored={(h) => { setNotice(`Stored ${shortHash(h)}. Review it under Bundles, then activate.`); list.reload(); }} onActivate={(h) => activation.activate(h)} /> : (
        list.loading && !d ? <Loading what="bundles" /> : d && (
          <>
            <table>
              <thead><tr><th>Bundle</th><th>Tier</th><th>By</th><th>Created</th><th>State</th><th /></tr></thead>
              <tbody>
                {d.bundles.map((b: any) => (
                  <tr key={b.hash}>
                    <td className="mono">{shortHash(b.hash)}</td><td>{b.tier}</td><td>{b.author}</td><td><Time iso={new Date(b.created_us / 1000).toISOString()} /></td>
                    <td>{b.active && <span className="badge ok">active</span>}{!b.valid && <span className="badge bad">not valid</span>}{b.schema_level < 3 && <span className="badge" title="Built before the console existed; it grants nobody console access">older schema</span>}</td>
                    <td className="row"><button onClick={() => setView(b.hash)}>View</button>{me.roles.manage && !b.active && b.valid && <button onClick={() => activation.activate(b.hash)} disabled={activation.busy}>Activate</button>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <h2>Who activated what</h2>
            <ul className="timeline">
              {d.activations.map((a: any, i: number) => (
                <li key={i}><Time iso={new Date(a.at_us / 1000).toISOString()} /> <span className="mono">{shortHash(a.hash)}</span> by {a.by}{a.previous ? <span className="muted"> (replaced {shortHash(a.previous)})</span> : null}</li>
              ))}
            </ul>
          </>
        )
      )}
      {view && <BundleView hash={view} onClose={() => setView(null)} />}
      {activation.confirmation}
    </Page>
  );
}

function BundleView({ hash, onClose }: { hash: string; onClose: () => void }) {
  const { data, error, loading } = useLoad(() => api.get<any>(`/policies/${hash}`), [hash]);
  return (
    <Drawer title={`Bundle ${shortHash(hash)}`} onClose={onClose}>
      <ErrorBox error={error} />
      {loading ? <Loading what="bundle" /> : data && (
        <>
          <dl className="kv"><dt>Tier</dt><dd>{data.tier}</dd><dt>By</dt><dd>{data.author}</dd><dt>State</dt><dd>{data.active ? "active" : "not active"}</dd></dl>
          {data.diff && <><h3>Compared with the active policy</h3><p><span className="badge">{data.diff.unchanged} unchanged</span> <span className={`badge ${data.diff.loosened ? "bad" : ""}`}>{data.diff.loosened} newly allowed</span> <span className="badge">{data.diff.tightened} newly refused</span></p>
            <ul>{data.diff.loosening_examples.map((c: any, i: number) => <li key={i} className="mono">{changeLine(c)}</li>)}</ul></>}
          <h3>Grants</h3>
          <Cedar text={data.grants} />
          {data.reopen?.length ? <p className="muted">Made from templates: {data.reopen.map((r: any) => r.template).join(", ")}</p> : null}
          <details><summary>Everything, including the built-in guard rails</summary><Cedar text={data.policies} /></details>
        </>
      )}
    </Drawer>
  );
}

function Editor({ me, onStored, onActivate }: { me: Me; onStored: (hash: string) => void; onActivate: (hash: string) => void }) {
  const active = useLoad(async () => {
    const l = await api.get<any>("/policies");
    return l.active ? await api.get<any>(`/policies/${l.active}`) : null;
  }, []);
  const [text, setText] = useState<string | null>(null);
  const [report, setReport] = useState<any>(null);
  const [checked, setChecked] = useState<string | null>(null);
  const [stored, setStored] = useState<string | null>(null);
  const [err, setErr] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  const [reopen, setReopen] = useState<any>(null);
  useEffect(() => {
    if (text === null && !active.loading && !active.error) {
      setText(active.data?.grants ?? "");
      if (active.data?.reopen?.[0]) setReopen(active.data.reopen[0]);
    }
  }, [active.data, active.error, active.loading, text]);
  if (text === null) {
    // A failed load is not an empty policy: showing a blank editor here would
    // let a save replace the active grants after a transient API failure.
    if (active.error) return <ErrorBox error={active.error} />;
    return <Loading what="the active policy" />;
  }

  async function validate() {
    setBusy(true);
    setErr(null);
    try {
      const r = await api.post<any>("/policies/validate", { grants: text });
      setReport(r.report);
      setChecked(text);
      setStored(null);
    } catch (e) {
      setErr(e as Error);
    } finally {
      setBusy(false);
    }
  }
  async function store() {
    setBusy(true);
    setErr(null);
    try {
      const r = await api.post<any>("/policies", { grants: text });
      setReport(r.report);
      setStored(r.hash);
      onStored(r.hash);
    } catch (e) {
      const ae = e as ApiError;
      if (ae.body?.report) setReport(ae.body.report);
      setErr(ae);
    } finally {
      setBusy(false);
    }
  }
  const current = checked === text;
  return (
    <div className="split">
      <div>
        <Field label="Grants (Cedar)" help="What people and teams may do. The built-in guard rails (deny by default, secrets never to external sinks, step-up for irreversible actions) are always included and cannot be edited here.">
          <textarea className="mono" rows={22} value={text} onChange={(e) => setText(e.target.value)} spellCheck={false} />
        </Field>
        <div className="row">
          <button onClick={validate} disabled={busy}>{busy ? "Working…" : "Check"}</button>
          {me.roles.manage && <button className="primary" onClick={store} disabled={busy || !current || !report?.ok}>{busy ? "Working…" : "Save as a bundle"}</button>}
          {me.roles.manage && stored && <button onClick={() => onActivate(stored)}>Activate it…</button>}
          {!current && report && <span className="muted">Edited since the last check.</span>}
        </div>
        <ErrorBox error={err} />
        {report && <PolicyReport report={report} />}
      </div>
      <Helpers me={me} text={text} setText={(t) => { setText(t); setReport(null); }} onInsert={(cedar) => setText((t) => {
        const base = t ?? "";
        // Reopened from the active policy: replace the rule this form made
        // instead of appending a second copy of it.
        if (reopen?.id && cedar.includes(`@template("${reopen.template}")`)) {
          const marker = `@id("${reopen.id}")`;
          const i = base.indexOf(marker);
          if (i >= 0) {
            const end = base.indexOf(";", i);
            if (end >= 0) return base.slice(0, i) + cedar.trim() + base.slice(end + 1);
          }
        }
        return `${base.trimEnd()}\n\n${cedar}`;
      })} reopen={reopen} />
    </div>
  );
}

/** The side panel: templates, the policy in words, a request simulator, the assistant. */
function Helpers({ me, text, setText, onInsert, reopen }: { me: Me; text: string; setText: (t: string) => void; onInsert: (cedar: string) => void; reopen?: any }) {
  const [tab, setTab] = useState<"templates" | "words" | "test" | "assistant">("templates");
  return (
    <div>
      <div className="tabs" role="tablist">
        {([["templates", "Templates"], ["words", "In plain words"], ["test", "Test a request"], ["assistant", "Assistant"]] as const).map(([k, label]) => (
          <button key={k} role="tab" aria-selected={tab === k} className={tab === k ? "on" : ""} onClick={() => setTab(k)}>{label}</button>
        ))}
      </div>
      {tab === "templates" && <Templates onInsert={onInsert} reopen={reopen} />}
      {tab === "words" && <InWords text={text} />}
      {tab === "test" && <Simulator text={text} />}
      {tab === "assistant" && <Assistant me={me} text={text} onUse={setText} />}
    </div>
  );
}

const OUTCOME: Record<string, { label: string; cls: string }> = {
  allow: { label: "✓ allowed", cls: "ok" },
  deny: { label: "✕ refused", cls: "bad" },
  step_up: { label: "⏸ held for approval", cls: "shadow" },
  redact: { label: "allowed with redaction", cls: "shadow" },
  sandbox: { label: "sandboxed", cls: "shadow" },
  invalid: { label: "draft does not build", cls: "bad" },
};

function Outcome({ o }: { o: string }) {
  const x = OUTCOME[o] ?? { label: o, cls: "" };
  return <span className={`badge ${x.cls}`}>{x.label}</span>;
}

function Sentences({ items }: { items: any[] }) {
  return (
    <ul className="plain">
      {items.map((e) => (
        <li key={e.id}><Outcome o={e.outcome} /> {e.sentence} <span className="muted mono small">{e.id}</span></li>
      ))}
    </ul>
  );
}

function InWords({ text }: { text: string }) {
  const [data, setData] = useState<any>(null);
  const [err, setErr] = useState<Error | null>(null);
  const [showBase, setShowBase] = useState(false);
  useEffect(() => {
    let live = true;
    const t = setTimeout(() => {
      api.post<any>("/policies/explain", { grants: text })
        .then((d) => { if (live) { setData(d); setErr(null); } })
        .catch((e) => { if (live) setErr(e as Error); });
    }, 400);
    return () => { live = false; clearTimeout(t); };
  }, [text]);
  return (
    <div className="card">
      <h2>The policy in plain words</h2>
      <p className="muted small">Written from the policy itself by code, not by a model, so it cannot say more than the Cedar does. Anything it cannot put into words is shown as Cedar.</p>
      <ErrorBox error={err} />
      {data && (data.grants.length ? <Sentences items={data.grants} /> : <p className="muted">No grants yet: everything is refused.</p>)}
      {data && (
        <>
          <button className="link small" onClick={() => setShowBase(!showBase)}>{showBase ? "Hide" : "Show"} the built-in guard rails ({data.baseline.length})</button>
          {showBase && <Sentences items={data.baseline} />}
        </>
      )}
    </div>
  );
}

const ACTIONS = [
  ["invoke_tool", "call a tool"],
  ["call_model", "use a model"],
  ["approve_tool", "approve a held call"],
  ["console_view", "see the console"],
  ["console_manage", "change things in the console"],
  ["console_payload", "read tool arguments"],
  ["send_output", "receive model output"],
  ["send_to_model", "send a request to a model provider"],
] as const;

function Simulator({ text }: { text: string }) {
  const tools = useLoad(() => api.get<any>("/tools"), []);
  const models = useLoad(() => api.get<any>("/catalog").catch(() => ({ models: [] })), []);
  const [action, setAction] = useState<string>("invoke_tool");
  const [teams, setTeams] = useState("");
  const [kind, setKind] = useState("user");
  const [resource, setResource] = useState("");
  const [args, setArgs] = useState("{}");
  const [taint, setTaint] = useState(false);
  const [secret, setSecret] = useState(false);
  const [injection, setInjection] = useState("0");
  const [trust, setTrust] = useState("public");
  const [classes, setClasses] = useState<string[]>([]);
  const [unscanned, setUnscanned] = useState(false);
  const [res, setRes] = useState<any>(null);
  const [err, setErr] = useState<Error | null>(null);
  const needsTool = action === "invoke_tool" || action === "approve_tool";
  const tool = (tools.data?.tools ?? []).find((t: any) => t.id === resource);
  async function run(e: React.FormEvent) {
    e.preventDefault();
    setErr(null);
    let a: any;
    try { a = JSON.parse(args || "{}"); } catch { return setErr(new Error("Arguments must be a JSON object, like {\"path\": \"/workspace/a.txt\"}.")); }
    try {
      setRes(await api.post<any>("/policies/simulate", {
        grants: text,
        request: {
          action, kind, resource, args: a,
          teams: teams.split(",").map((t) => t.trim()).filter(Boolean),
          taint: taint ? ["untrusted"] : [], data_classes: secret ? ["secret"] : [],
          scores: { injection: Number(injection) || 0 },
          trust, request_classes: classes, unscanned_parts: unscanned,
        },
      }));
    } catch (e2) { setErr(e2 as Error); }
  }
  const Verdict = ({ title, v }: { title: string; v: any }) => !v ? null : (
    <div className="card">
      <h3>{title} <Outcome o={v.outcome} /></h3>
      <p className="small">{v.why}{v.message && v.outcome !== "allow" ? <span className="muted"> ({v.message})</span> : null}</p>
      {(v.rules ?? []).map((r: any) => <div key={r.id} className="small"><b className="mono">{r.id}</b>: {r.sentence ?? <code>{r.cedar}</code>}</div>)}
    </div>
  );
  return (
    <div className="card">
      <h2>Test a request</h2>
      <p className="muted small">Would this be allowed? Answered under the draft in the editor and under the policy in force now. Nothing is sent anywhere.</p>
      <form onSubmit={run}>
        <div className="row">
          <Field label="Someone in teams" help="Comma separated."><input value={teams} onChange={(e) => setTeams(e.target.value)} placeholder="staff" /></Field>
          <Field label="Kind"><select value={kind} onChange={(e) => setKind(e.target.value)}><option>user</option><option>service</option></select></Field>
        </div>
        <Field label="Wants to">
          <select value={action} onChange={(e) => { setAction(e.target.value); setResource(""); }}>{ACTIONS.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>
        </Field>
        {needsTool && (
          <>
            <Field label="Tool">
              <select value={resource} onChange={(e) => setResource(e.target.value)}><option value="">Choose…</option>{(tools.data?.tools ?? []).map((t: any) => <option key={t.id}>{t.id}</option>)}</select>
            </Field>
            <Field label="Arguments, as the policy sees them" help={tool ? `This tool's checked arguments: ${Object.keys(tool.facets ?? {}).join(", ") || "none"}` : "JSON, e.g. {\"path\": \"/workspace/a.txt\"}"}>
              <input className="mono" value={args} onChange={(e) => setArgs(e.target.value)} />
            </Field>
          </>
        )}
        {action === "call_model" && (
          <Field label="Model">
            <select value={resource} onChange={(e) => setResource(e.target.value)}><option value="">Choose…</option>{(models.data?.models ?? []).map((m: any) => <option key={m.public_name}>{m.public_name}</option>)}</select>
          </Field>
        )}
        {action === "send_to_model" && (
          <>
            <Field label="Provider's trust class">
              <select value={trust} onChange={(e) => setTrust(e.target.value)}><option value="self_hosted">self-hosted</option><option value="private">private</option><option value="public">public</option></select>
            </Field>
            <div className="checks">
              {["secret", "pii"].map((c) => <label key={c}><input type="checkbox" checked={classes.includes(c)} onChange={() => setClasses(classes.includes(c) ? classes.filter((x) => x !== c) : [...classes, c])} />the request carries {c === "pii" ? "personal data" : "a secret"}</label>)}
              <label><input type="checkbox" checked={unscanned} onChange={(e) => setUnscanned(e.target.checked)} />it has an image or file that cannot be scanned</label>
            </div>
          </>
        )}
        {action === "invoke_tool" && (
          <div className="checks">
            <label><input type="checkbox" checked={taint} onChange={(e) => setTaint(e.target.checked)} />the session has read untrusted content</label>
            <label><input type="checkbox" checked={secret} onChange={(e) => setSecret(e.target.checked)} />the session has seen a secret</label>
            <label>injection score <input style={{ width: 70 }} value={injection} onChange={(e) => setInjection(e.target.value)} /></label>
          </div>
        )}
        <div className="row end"><button className="primary">Check</button></div>
      </form>
      <ErrorBox error={err} />
      {res && <div className="grid cols-2"><Verdict title="With this draft" v={res.draft} /><Verdict title="Policy in force" v={res.active} /></div>}
    </div>
  );
}

function Assistant({ me, text, onUse }: { me: Me; text: string; onUse: (t: string) => void }) {
  const cfg = useLoad(() => api.get<any>("/assistant"), []);
  const [instruction, setInstruction] = useState("");
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<any>(null);
  const [err, setErr] = useState<Error | null>(null);
  const [editing, setEditing] = useState(false);
  if (cfg.loading && !cfg.data) return <Loading what="the assistant" />;
  const s = cfg.data?.setting ?? {};
  const chosen = (cfg.data?.models ?? []).find((m: any) => m.model === s.model);
  async function ask(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    setRes(null);
    try { setRes(await api.post<any>("/policies/assistant", { instruction, grants: text })); }
    catch (e2) { setErr(e2 as Error); }
    finally { setBusy(false); }
  }
  return (
    <div className="card">
      <h2>Policy assistant</h2>
      {!s.model ? (
        <p className="muted">Off. {me.roles.manage ? "Choose which of your models it may use." : "An administrator can switch it on."}</p>
      ) : (
        <div className="banner small">
          Sends your request, the grants in the editor, the Cedar schema, tool IDs, effects and argument names{s.include_descriptions ? ", and tool descriptions" : " (not descriptions)"} and model names
          to <b className="mono">{s.model}</b>{chosen ? <> via <b>{chosen.provider}</b> at <span className="mono">{chosen.base_url}</span></> : null}. Each use is audited. Its answer is only a draft.
        </div>
      )}
      {me.roles.manage && (editing || !s.model) && <AssistantSettings cfg={cfg.data} onDone={() => { setEditing(false); cfg.reload(); }} />}
      {me.roles.manage && s.model && !editing && <button className="link small" onClick={() => setEditing(true)}>Change model or settings</button>}
      {s.model && me.roles.manage && (
        <form onSubmit={ask}>
          <Field label="What should change?" help="For example: let the support team read files under /workspace/tickets, and hold any email they send for approval.">
            <textarea rows={3} value={instruction} onChange={(e) => setInstruction(e.target.value)} />
          </Field>
          <div className="row end"><button className="primary" disabled={busy || !instruction.trim()}>{busy ? "Drafting…" : "Draft it"}</button></div>
        </form>
      )}
      <ErrorBox error={err} />
      {res && (
        <div>
          {res.explanation && <p>{res.explanation}</p>}
          {res.draft ? (
            <>
              <PolicyReport report={res.report} />
              {res.explained?.length > 0 && <><h3>The draft in plain words</h3><Sentences items={res.explained} /></>}
              <details><summary>Draft (Cedar)</summary><Cedar text={res.draft} /></details>
              <p className="muted small">{res.note}</p>
              <div className="row end">
                <button onClick={() => setRes(null)}>Discard</button>
                <button className="primary" onClick={() => { onUse(res.draft); setRes(null); }}>Put it in the editor</button>
              </div>
            </>
          ) : <p className="muted">{res.note}</p>}
        </div>
      )}
    </div>
  );
}

function AssistantSettings({ cfg, onDone }: { cfg: any; onDone: () => void }) {
  const [model, setModel] = useState<string>(cfg?.setting?.model ?? "");
  const [desc, setDesc] = useState<boolean>(!!cfg?.setting?.include_descriptions);
  const [err, setErr] = useState<Error | null>(null);
  async function save() {
    try { await api.put("/assistant", { model: model || null, include_descriptions: desc }); onDone(); }
    catch (e) { setErr(e as Error); }
  }
  return (
    <div>
      <Field label="Model the assistant uses" help="Your policy text goes to this model's provider. Prefer a model you host yourself. Callers still need permission to use it.">
        <select value={model} onChange={(e) => setModel(e.target.value)}>
          <option value="">Off</option>
          {(cfg?.models ?? []).map((m: any) => <option key={m.model} value={m.model}>{m.model} ({m.provider}, {m.base_url})</option>)}
        </select>
      </Field>
      <label className="checks small"><input type="checkbox" checked={desc} onChange={(e) => setDesc(e.target.checked)} />Also send tool descriptions (text written by each tool's author; off by default)</label>
      <ErrorBox error={err} />
      <div className="row end"><button className="primary" onClick={save}>Save</button></div>
    </div>
  );
}

function Templates({ onInsert, reopen }: { onInsert: (cedar: string) => void; reopen?: any }) {
  const tpl = useLoad(() => api.get<any>("/policies/templates"), []);
  const tools = useLoad(() => api.get<any>("/tools"), []);
  const [key, setKey] = useState("");
  const [vals, setVals] = useState<Record<string, string>>({});
  const [err, setErr] = useState<Error | null>(null);
  const [preview, setPreview] = useState<string | null>(null);
  const t = (tpl.data?.templates ?? []).find((x: any) => x.key === key);
  const list = (s?: string) => (s ?? "").split("\n").map((x) => x.trim()).filter(Boolean);

  // A generated policy carries its template; reopen the form that made it.
  useEffect(() => {
    if (!reopen) return;
    setKey(reopen.template);
    setVals(Object.fromEntries(Object.entries(reopen.params ?? {}).map(([k, v]: [string, any]) => [k, Array.isArray(v) ? v.join("\n") : v])));
    setPreview(null);
  }, [reopen]);

  async function render() {
    setErr(null);
    try {
      const body: any = { template: key, ...vals, hosts: list(vals.hosts), domains: list(vals.domains), models: list(vals.models) };
      const r = await api.post<any>("/policies/templates/render", body);
      setPreview(r.cedar);
    } catch (e) {
      setErr(e as Error);
    }
  }
  return (
    <div className="card">
      <h2>Start from a template</h2>
      {reopen && t && key === reopen.template && (
        <p className="muted">Reopened from the active policy ({reopen.template}). Editing re-renders the whole rule, and inserting replaces it.</p>
      )}
      <Field label="Template">
        <select value={key} onChange={(e) => { setKey(e.target.value); setVals({}); setPreview(null); }}>
          <option value="">Choose…</option>
          {(tpl.data?.templates ?? []).map((x: any) => <option key={x.key} value={x.key}>{x.title}</option>)}
        </select>
      </Field>
      {t && (
        <>
          <p className="muted">{t.about}</p>
          {t.fields.map((f: any) => (
            <Fragment key={f.name}>
              {f.kind === "tool" ? (
                <Field label={f.label} help={f.help}>
                  <select value={vals[f.name] ?? ""} onChange={(e) => setVals({ ...vals, [f.name]: e.target.value })}>
                    <option value="">Choose…</option>
                    {(tools.data?.tools ?? []).map((x: any) => <option key={x.id} value={x.id}>{x.id}</option>)}
                  </select>
                </Field>
              ) : f.kind === "list" ? (
                <Field label={f.label} help={f.help}><textarea rows={3} value={vals[f.name] ?? ""} onChange={(e) => setVals({ ...vals, [f.name]: e.target.value })} /></Field>
              ) : (
                <Field label={f.label} help={f.help}><input value={vals[f.name] ?? ""} onChange={(e) => setVals({ ...vals, [f.name]: e.target.value })} /></Field>
              )}
            </Fragment>
          ))}
          <button onClick={render}>Preview</button>
          <ErrorBox error={err} />
          {preview && <><Cedar text={preview} /><button className="primary" onClick={() => { onInsert(preview); setPreview(null); }}>Add to the policy</button></>}
        </>
      )}
    </div>
  );
}
