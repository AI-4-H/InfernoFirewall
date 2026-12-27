import { useState } from "react";
import { approvals } from "../api";
import type { Me } from "../types";
import { Confirm, ErrorBox, Json, Loading, Page, Time, useLoad } from "../ui";

const STATES = ["pending", "approved", "denied", "expired", "consumed"];

export function Approvals({ me }: { me: Me }) {
  const [state, setState] = useState("pending");
  const { data, error, loading, reload } = useLoad(() => approvals.list(state), [state]);
  const [act, setAct] = useState<{ a: any; verb: "approve" | "deny" } | null>(null);
  const [note, setNote] = useState("");
  const [err, setErr] = useState<Error | null>(null);

  async function decide() {
    if (!act) return;
    try {
      await approvals.decide(act.a.id, act.verb, note);
      setAct(null);
      setNote("");
      setErr(null);
      reload();
    } catch (e) {
      setErr(e as Error);
      setAct(null);
    }
  }
  const list: any[] = data?.approvals ?? [];
  return (
    <Page title="Approvals" actions={<button onClick={reload}>Refresh</button>}>
      <p className="muted">Calls the policy holds for a person. You see what you asked for and what you are allowed to decide; asking and deciding are never the same person. {me.roles.manage ? "" : ""}</p>
      <div className="tabs">{STATES.map((s) => <button key={s} className={s === state ? "on" : ""} onClick={() => setState(s)}>{s}</button>)}</div>
      <ErrorBox error={error ?? err} />
      {loading && !data ? <Loading what="approvals" /> : list.length === 0 ? <p className="muted">Nothing {state}.</p> : list.map((a) => (
        <div className="card" key={a.id} style={{ marginBottom: 12 }}>
          <div className="row"><b className="mono">{a.tool_name}</b><span className="muted">asked by {a.requested_by}</span><Time iso={a.created_at} />
            <a href={`#/session/${encodeURIComponent(a.session_id)}`}>session</a></div>
          <p>{a.reason}</p>
          <h3>Exact arguments</h3>
          {a.args ? <Json value={safeParse(a.args)} /> : <p className="muted">Deleted: this approval is older than your organization keeps text.</p>}
          <dl className="kv">
            <dt>Expires</dt><dd><Time iso={a.expires_at} /></dd>
            {a.decider && <><dt>Decided by</dt><dd>{a.decider}{a.decision_note ? ` — “${a.decision_note}”` : ""}</dd></>}
          </dl>
          {a.can_decide ? (
            <div className="row"><button className="primary" onClick={() => setAct({ a, verb: "approve" })}>Approve</button><button className="danger" onClick={() => setAct({ a, verb: "deny" })}>Deny</button></div>
          ) : a.state === "pending" ? <p className="muted">You cannot decide this one (it is yours, or policy does not let you approve this call).</p> : null}
        </div>
      ))}
      {act && (
        <Confirm title={act.verb === "approve" ? "Approve this call?" : "Deny this call?"} yes={act.verb === "approve" ? "Approve" : "Deny"} danger={act.verb === "deny"} onYes={decide} onNo={() => setAct(null)}>
          <p>{act.verb === "approve" ? "The agent may run exactly this call once." : "The call stays refused."} <span className="mono">{act.a.tool_name}</span></p>
          <label className="field"><span>Note (kept with the decision)</span><input value={note} onChange={(e) => setNote(e.target.value)} /></label>
        </Confirm>
      )}
    </Page>
  );
}

function safeParse(s: string): unknown {
  try {
    return JSON.parse(s);
  } catch {
    return s;
  }
}
