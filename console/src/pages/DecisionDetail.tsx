import { useState } from "react";
import { api } from "../api";
import type { Decision, Me } from "../types";
import { Cedar, Confirm, ErrorBox, Json, Loading, Time, Verdict, micros, shortHash, useLoad } from "../ui";

/** One decision, in full: what was decided, which rules, in the policy's own words. */
export function DecisionDetail({ id, me }: { id: string; me: Me }) {
  const { data, error, loading } = useLoad(() => api.get<{ decision: Decision }>(`/decisions/${id}`), [id]);
  const [asking, setAsking] = useState(false);
  const [payload, setPayload] = useState<any>(null);
  const [perr, setPerr] = useState<Error | null>(null);
  if (loading) return <Loading what="decision" />;
  if (error || !data) return <ErrorBox error={error} />;
  const d = data.decision;

  async function reveal() {
    setAsking(false);
    setPerr(null);
    try {
      setPayload(await api.get(`/decisions/${id}/payload`));
    } catch (e) {
      setPerr(e as Error);
    }
  }
  const scores = Object.entries(d.scores ?? {}).filter(([, v]) => typeof v === "number");
  return (
    <div>
      <dl className="kv">
        <dt>Decision</dt><dd><Verdict d={d} /> <span className="muted">{d.kind}</span></dd>
        <dt>When</dt><dd><Time iso={d.at} /></dd>
        <dt>Who</dt><dd>{d.principal?.name ?? d.principal?.id ?? "–"}</dd>
        <dt>Session</dt><dd><a href={`#/session/${encodeURIComponent(d.session)}`}>{d.session}</a></dd>
        {d.tool && <><dt>Tool</dt><dd className="mono">{d.tool}</dd></>}
        {d.model && <><dt>Model</dt><dd className="mono">{d.model}</dd></>}
        {d.reason && <><dt>Why</dt><dd>{d.reason} <code>{d.reason_code}</code></dd></>}
        <dt>Decided by</dt><dd>{d.decided_by ?? "–"}</dd>
        <dt>Policy said</dt><dd>{d.policy ? <><Verdict d={{ verdict: d.policy.verdict, reason_code: null, shadow: null }} /> <code>{d.policy.code}</code></> : "–"}</dd>
        <dt>Rules</dt><dd>{d.rules_fired.length ? d.rules_fired.map((r) => <code key={r} className="mono">{r} </code>) : "–"}</dd>
        <dt>Bundle</dt><dd className="mono">{shortHash(d.bundle_hash)}</dd>
        <dt>Latency</dt><dd>{micros(d.latency_us)}</dd>
        {d.args_hash && <><dt>Arguments hash</dt><dd className="mono">{shortHash(d.args_hash)}</dd></>}
      </dl>
      {d.shadow && (
        <div className="banner warn">
          Shadow mode let this through. Policy would have {d.shadow.would_be === "step_up" ? "held it for approval" : "denied it"}: {d.shadow.message}
        </div>
      )}
      {scores.length > 0 && (
        <>
          <h3>Detection scores</h3>
          {scores.map(([k, v]) => (
            <div key={k} className="row"><span style={{ width: 100 }}>{k}</span><div className="bar" style={{ flex: 1 }}><i style={{ width: `${Math.round((v as number) * 100)}%` }} /></div><span className="mono">{(v as number).toFixed(2)}</span></div>
          ))}
        </>
      )}
      {(d.session_taint?.length ?? 0) > 0 && <p>Session taint at this point: {d.session_taint!.map((t) => <span key={t} className="badge">{t}</span>)}</p>}
      {(d.policy_texts?.length ?? 0) > 0 && (
        <>
          <h3>The policy text that decided it</h3>
          {d.policy_texts!.map((p) => <div key={p.id}><b>{p.id}</b><Cedar text={p.cedar} /></div>)}
        </>
      )}
      {d.kind === "tool_call_proposed" && (
        <>
          <h3>Tool arguments</h3>
          {me.roles.payload ? (
            payload ? <><Json value={payload.args} /><p className="muted">This reading was recorded in the audit log.</p></> :
              <button onClick={() => setAsking(true)}>Show arguments…</button>
          ) : <p className="muted">Reading tool arguments needs the payload-viewer role. Only their hash is shown.</p>}
          <ErrorBox error={perr} />
        </>
      )}
      {asking && (
        <Confirm title="Read tool arguments?" yes="Show and record" onYes={reveal} onNo={() => setAsking(false)}>
          <p>The arguments can contain anything the agent sent. Reading them is written to the audit log with your name.</p>
        </Confirm>
      )}
      <details>
        <summary>Full record</summary>
        <Json value={{ stage_latency: d.stage_latency, facts: d.facts, record_hash: d.record_hash }} />
      </details>
    </div>
  );
}
