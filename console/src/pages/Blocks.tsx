import { useState } from "react";
import { api, blocks } from "../api";
import type { Me } from "../types";
import { Confirm, ErrorBox, Loading, Page, Time, useLoad } from "../ui";

const KINDS = ["session", "principal", "tool", "model"];

export function Blocks({ me }: { me: Me }) {
  const [history, setHistory] = useState(false);
  const { data, error, loading, reload } = useLoad(() => blocks.list(history), [history]);
  const [pull, setPull] = useState({ kind: "session", target: "", reason: "" });
  const [release, setRelease] = useState<any | null>(null);
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<Error | null>(null);

  async function pullSwitch() {
    if (!pull.target.trim() || !pull.reason.trim()) return;
    setBusy(true);
    try {
      await blocks.pull(pull);
      setPull({ ...pull, reason: "" });
      setErr(null);
      reload();
    } catch (e) {
      setErr(e as Error);
    } finally {
      setBusy(false);
    }
  }

  async function releaseBlock() {
    if (!release || !note.trim()) return;
    setBusy(true);
    try {
      await blocks.release(release.id, note);
      setRelease(null);
      setNote("");
      setErr(null);
      reload();
    } catch (e) {
      setErr(e as Error);
    } finally {
      setBusy(false);
    }
  }

  const list: any[] = data?.blocks ?? [];
  return (
    <Page title="Blocks" actions={<button onClick={reload}>Refresh</button>}>
      <p className="muted">
        The switch can only stop, never open: no policy, approval, or fail-open setting lifts a
        block, and every pull and release is an event. {me.can_block ? "" : "You can look here; pulling needs the switch action in the active policy."}
      </p>
      <Quarantined />
      {me.can_block && (
        <div className="card" style={{ marginBottom: 12 }}>
          <h3>Pull the switch</h3>
          <div className="row">
            <select value={pull.kind} onChange={(e) => setPull({ ...pull, kind: e.target.value })}>
              {KINDS.map((k) => <option key={k} value={k}>{k}</option>)}
            </select>
            <input placeholder="target (session, principal, tool, model)" value={pull.target} onChange={(e) => setPull({ ...pull, target: e.target.value })} />
          </div>
          <label className="field"><span>Why (required, audited)</span><input value={pull.reason} onChange={(e) => setPull({ ...pull, reason: e.target.value })} /></label>
          <div className="row">
            <button className="danger" disabled={busy || !pull.target.trim() || !pull.reason.trim()} onClick={pullSwitch}>Pull</button>
          </div>
        </div>
      )}
      <ErrorBox error={error ?? err} />
      <div className="tabs">
        <button className={!history ? "on" : ""} onClick={() => setHistory(false)}>active</button>
        <button className={history ? "on" : ""} onClick={() => setHistory(true)}>history</button>
      </div>
      {loading && !data ? (
        <Loading what="blocks" />
      ) : list.length === 0 ? (
        <p className="muted">Nothing {history ? "recorded" : "blocked"}.</p>
      ) : (
        list.map((b) => (
          <div className="card" key={b.id} style={{ marginBottom: 12 }}>
            <div className="row">
              <b className="mono">{b.target_kind}/{b.target}</b>
              <span className={`badge ${b.active ? "bad" : ""}`}>{b.active ? "blocked" : b.event}</span>
              <Time iso={b.created_at} />
              {(b.scope_principal || b.scope_session) && (
                <span className="muted">scoped to {b.scope_principal ?? b.scope_session}</span>
              )}
            </div>
            <p>{b.reason}</p>
            <dl className="kv">
              <dt>By</dt><dd>{b.actor}</dd>
              {b.release_of && <><dt>Releases</dt><dd className="mono">{b.release_of}</dd></>}
              {b.expires_at && <><dt>Expires</dt><dd><Time iso={b.expires_at} /></dd></>}
            </dl>
            {b.active && me.can_block && (
              <div className="row"><button onClick={() => setRelease(b)}>Release</button></div>
            )}
          </div>
        ))
      )}
      {release && (
        <Confirm title="Release this block?" yes="Release" danger onYes={releaseBlock} onNo={() => setRelease(null)}>
          <p>
            The block happened and stays on the record; a release is a new event naming it.
            <span className="mono"> {release.target_kind}/{release.target}</span>
          </p>
          <label className="field"><span>Note (required, audited)</span><input value={note} onChange={(e) => setNote(e.target.value)} /></label>
        </Confirm>
      )}
    </Page>
  );
}

// Sessions that lost their tools without anyone pulling the switch.
function Quarantined() {
  const { data, error } = useLoad<any>(() => api.get("/quarantine"), []);
  const list: any[] = data?.sessions ?? [];
  if (error) return <ErrorBox error={error} />;
  if (list.length === 0) return null;
  return (
    <div className="card" style={{ marginBottom: 12 }}>
      <h3>Sessions without tools</h3>
      <p className="muted">Their model kept proposing calls against its instructions. They can still chat; open one to give its tools back.</p>
      <table>
        <thead><tr><th>Session</th><th>Since</th><th>Why</th></tr></thead>
        <tbody>
          {list.map((q) => (
            <tr key={q.session}>
              <td className="mono"><a href={`#/session/${encodeURIComponent(q.session)}`}>{q.session}</a></td>
              <td><Time iso={q.since} /></td><td>{q.reason}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
