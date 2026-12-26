import { api } from "../api";
import type { Decision, Me } from "../types";
import { Cedar, Confirm, ErrorBox, Json, Loading, Page, Time, Verdict, useLoad } from "../ui";
import { DecisionDetail } from "./DecisionDetail";
import { useState, type ReactNode } from "react";
import { Drawer } from "../ui";

interface Told {
  version: number;
  at: string;
  active: boolean;
  rules: { id: string; from: string; rule: string; text?: string | null }[];
  not_checked: number;
  unread?: string[];
}
interface Flow { event: string; at: string; type: string; detail?: string; labels?: string[] }

export function Session({ id, me }: { id: string; me: Me }) {
  const { data, error, loading, reload } = useLoad(() => api.get<any>(`/sessions/${encodeURIComponent(id)}`), [id]);
  const [open, setOpen] = useState<string | null>(null);
  const [releasing, setReleasing] = useState(false);
  const [why, setWhy] = useState("");
  const [err, setErr] = useState<Error | null>(null);
  const [words, setWords] = useState<Told[] | null>(null);
  if (loading && !data) return <Loading what="session" />;
  if (error || !data) return <><p><a href="#/live">← Live</a></p><ErrorBox error={error} /></>;
  const events: Decision[] = data.events;
  const flow: Flow[] = data.flow;
  const s = data.state;
  const told: Told[] = words ?? data.instructions ?? [];
  async function showWords() {
    try {
      setWords((await api.get<any>(`/sessions/${encodeURIComponent(id)}/instructions`)).instructions);
      setErr(null);
    } catch (e) {
      setErr(e as Error);
    }
  }
  async function release() {
    try {
      await api.post(`/sessions/${encodeURIComponent(id)}/release`, { reason: why });
      setWhy("");
      setErr(null);
    } catch (e) {
      setErr(e as Error);
    }
    setReleasing(false);
    reload();
  }
  return (
    <Page title={`Session ${id}`} actions={<a href="#/live">← Live</a>}>
      {data.truncated && <div className="banner warn">Only the first 500 events are shown.</div>}
      <ErrorBox error={err} />
      {s?.quarantined && (
        <div className="banner warn">
          <b>No tools since <Time iso={s.quarantined.since} />.</b> {s.quarantined.reason}{" "}
          {me.roles.manage && <button onClick={() => setReleasing(true)}>Give the tools back</button>}
        </div>
      )}
      <div className="grid cols-2">
        <div className="card">
          <h2>State now</h2>
          {s ? (
            <dl className="kv">
              <dt>Taint</dt><dd>{s.taint?.length ? s.taint.map((t: string) => <span className="badge" key={t}>{t}</span>) : "none"}</dd>
              <dt>Data classes</dt><dd>{s.data_classes?.length ? s.data_classes.map((t: string) => <span className="badge" key={t}>{t}</span>) : "none"}</dd>
              <dt>Highest scores</dt><dd className="mono">{Object.entries(s.scores).map(([k, v]) => `${k} ${(v as number).toFixed(2)}`).join(" · ")}</dd>
              <dt>Calls left</dt><dd>{s.calls_remaining ?? "no limit"}</dd>
              <dt>Known targets</dt><dd className="mono">{s.known_targets ?? 0}</dd>
              {s.releases > 0 && <><dt>Quarantines ended</dt><dd>{s.releases}</dd></>}
              {s.parent && <><dt>Parent session</dt><dd><a href={`#/session/${encodeURIComponent(s.parent)}`}>{s.parent}</a></dd></>}
            </dl>
          ) : <p className="muted">No stored state for this session.</p>}
        </div>
        <div className="card">
          <h2>Taint flow</h2>
          {flow.length === 0 ? <p className="muted">No untrusted content has entered this session.</p> : (
            <ul className="timeline">
              {flow.map((f, i) => (
                <li key={i} className="flow">
                  <Time iso={f.at} /> {f.type === "taint_added" ? <>taint added: {f.labels?.map((l) => <span className="badge" key={l}>{l}</span>)}</> : f.detail}
                  {" "}<button className="link" onClick={() => setOpen(f.event)}>open</button>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
      <Instructions told={told}>
        {words ? <p className="muted">This reading was recorded in the audit log.</p>
          : told.length > 0 && (me.roles.payload
            ? <p><button onClick={showWords}>Show the words</button> <span className="muted">Reading them is recorded.</span></p>
            : <p className="muted">Reading the instructions as they were written needs the payload-viewer role.</p>)}
      </Instructions>
      <h2>Timeline</h2>
      <ul className="timeline">
        {events.map((e) => (
          <li key={e.id}>
            <div className="row"><Time iso={e.at} /><Verdict d={e} /><span className="muted">{e.kind}</span><span className="mono">{e.tool ?? e.model ?? ""}</span>
              <button className="link" onClick={() => setOpen(e.id)}>details</button></div>
            {e.reason && <div className="muted">{e.reason}</div>}
            {e.rules_fired.length > 0 && <div>rules: <span className="mono">{e.rules_fired.join(", ")}</span></div>}
            {(e.policy_texts?.length ?? 0) > 0 && (
              <details><summary>Policy text that decided it</summary>
                {e.policy_texts!.map((p) => <div key={p.id}><b>{p.id}</b><Cedar text={p.cedar} /></div>)}
              </details>
            )}
          </li>
        ))}
      </ul>
      <details><summary>Raw state</summary><Json value={data.state} /></details>
      {releasing && (
        <Confirm title="Let this session use tools again?" yes="Give the tools back" yesDisabled={!why.trim()} onYes={release} onNo={() => setReleasing(false)}>
          <p>Its count of calls against the instructions starts over. Who did this and why is recorded and cannot be edited.</p>
          <label className="field"><span>Why</span><input autoFocus maxLength={500} value={why} onChange={(e) => setWhy(e.target.value)} /></label>
        </Confirm>
      )}
      {open && <Drawer title="Decision" onClose={() => setOpen(null)}><DecisionDetail id={open} me={me} /></Drawer>}
    </Page>
  );
}

// What the session was told, as the rules its calls and replies are held to.
function Instructions({ told, children }: { told: Told[]; children: ReactNode }) {
  const now = told.find((v) => v.active);
  const before = told.filter((v) => !v.active);
  return (
    <div className="card">
      <h2>Instructions{now && <span className="badge">version {now.version}</span>}</h2>
      {now ? <Version v={now} /> : <p className="muted">No instruction in this session became a rule.</p>}
      {before.length > 0 && (
        <details><summary>Other versions ({before.length})</summary>
          {before.map((v) => <div key={v.version}><p><b>Version {v.version}</b> from <Time iso={v.at} /></p><Version v={v} /></div>)}
        </details>
      )}
      {children}
    </div>
  );
}

function Version({ v }: { v: Told }) {
  return (
    <>
      <ul>
        {v.rules.map((r) => <li key={r.id}><b>{r.rule}</b> <span className="muted">({r.from})</span>{r.text && <div className="muted">“{r.text}”</div>}</li>)}
        {v.rules.length === 0 && <li className="muted">no rules</li>}
      </ul>
      {v.not_checked > 0 && (v.unread ? (
        <details><summary>Not checked: {v.not_checked} that read like a limit but were not understood</summary>
          <ul>{v.unread.map((t, i) => <li key={i}>“{t}”</li>)}</ul>
        </details>
      ) : <p>Not checked: {v.not_checked} that read like a limit but were not understood.</p>)}
    </>
  );
}
