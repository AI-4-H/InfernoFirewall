import { api } from "../api";
import { ErrorBox, Loading, Page, Time, shortHash, useLoad } from "../ui";

export function Health() {
  const { data: h, error, loading, reload } = useLoad(() => api.get<any>("/health"), []);
  if (loading && !h) return <Loading what="health" />;
  if (!h) return <ErrorBox error={error} />;
  const p = h.this_process ?? {};
  const restricted = p.restricted;
  const stages: any[] = p.stages ?? [];
  const total = stages.find((s) => s.stage === "total");
  const pct = (x: number | null | undefined) => (x == null ? "–" : `${(x * 100).toFixed(2)}%`);
  return (
    <Page title="Health" actions={<button onClick={reload}>Refresh</button>}>
      <ErrorBox error={error} />
      <div className="grid cols-3">
        <div className="card"><div className="stat">{restricted ? "restricted" : p.decisions ?? 0}</div><div className="muted">decisions this process has made</div></div>
        <div className="card"><div className="stat">{restricted ? "restricted" : p.decisions_per_second != null ? p.decisions_per_second.toFixed(1) : "–"}<small> /s average</small></div><div className="muted">{restricted ? "counters need the manage role" : `since start, ${Math.round((p.uptime_seconds ?? 0) / 60)} min ago`}</div></div>
        <div className="card"><div className="stat">{restricted ? "restricted" : pct(p.fail_closed_rate)}</div><div className="muted">fail-closed ({restricted ? "restricted" : p.fail_closed ?? 0} decisions)</div></div>
        <div className="card"><div className="stat">{restricted ? "restricted" : p.audit_refusals ?? 0}</div><div className="muted">calls refused because the audit log could not be written</div></div>
        <div className="card"><div className="stat">{h.approvals_pending.count}</div><div className="muted">approvals waiting{h.approvals_pending.count > 0 ? `, oldest ${Math.round(h.approvals_pending.oldest_seconds / 60)} min` : ""}</div></div>
        <div className="card"><div className="stat">{h.mode}</div><div className="muted">enforcement mode</div></div>
      </div>
      <h2>Latency per stage against the {h.objective_ms} ms objective</h2>
      <table>
        <thead><tr><th>Stage</th><th>Decisions</th><th>Mean</th><th>Median at most</th><th>99th percentile at most</th><th>Objective</th></tr></thead>
        <tbody>
          {stages.map((s) => (
            <tr key={s.stage}>
              <td>{s.stage}</td><td>{s.count}</td><td>{s.mean_ms != null ? `${s.mean_ms.toFixed(2)} ms` : "–"}</td>
              <td>{fmt(s.p50_ms_at_most)}</td><td>{fmt(s.p99_ms_at_most)}</td>
              <td>{s.stage === "total" ? <span className={`badge ${s.within_objective ? "ok" : "bad"}`}>{s.within_objective ? "within" : "over"}</span> : ""}</td>
            </tr>
          ))}
          {stages.length === 0 && <tr><td colSpan={6} className="muted">{restricted ? "Per-process counters need the console manage role." : "No decisions yet in this process."}</td></tr>}
        </tbody>
      </table>
      <p className="muted">{p.note} {total && "The percentile is an upper bound from histogram buckets."}</p>
      <div className="grid cols-2">
        <div className="card">
          <h2>Versions in force</h2>
          <dl className="kv">
            <dt>Policy bundle</dt><dd className="mono">{shortHash(h.active_bundle)} <a href="#/policies">policies</a></dd>
            <dt>Detection model</dt><dd>{h.active_model ? <>{h.active_model.name} <span className="mono">{shortHash(h.active_model.sha256)}</span></> : <span className="muted">none activated (pattern detection only)</span>}</dd>
          </dl>
          <h3>Last hour</h3>
          <p>{(h.last_hour as any[]).map((v) => <span key={v.verdict} className="badge">{v.verdict}: {v.count}</span>)}{h.last_hour.length === 0 && <span className="muted">no decisions</span>}</p>
        </div>
        <div className="card">
          <h2>Gateway nodes</h2>
          <table>
            <thead><tr><th>Node</th><th>Records</th><th>Last write</th></tr></thead>
            <tbody>{(h.nodes as any[]).map((n) => <tr key={n.node}><td>{n.node}</td><td>{n.records}</td><td><Time iso={new Date(n.last_write_us / 1000).toISOString()} /></td></tr>)}</tbody>
          </table>
          <p className="muted">Latency and counters above are for the gateway process serving this page; the node list comes from the audit log and covers all of them.</p>
        </div>
      </div>
    </Page>
  );
}

function fmt(v: number | string | null | undefined) {
  if (v == null) return "–";
  return typeof v === "number" ? `${v} ms` : String(v);
}
