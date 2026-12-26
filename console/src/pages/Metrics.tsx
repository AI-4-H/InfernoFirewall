import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api";
import { ErrorBox, Loading, Page, useLoad } from "../ui";

// Series colors are categorical slots in a fixed order (see styles.css,
// --series-1..5); verdicts keep the same slot whatever is on screen.
const VERDICTS = ["allow", "deny", "step_up", "redact", "sandbox"];
const VERDICT_LABEL: Record<string, string> = { allow: "allowed", deny: "denied", step_up: "held", redact: "redacted", sandbox: "sandboxed" };
const slot = (i: number) => `var(--series-${i + 1})`;

const WINDOWS = [
  { secs: 900, label: "15 min" },
  { secs: 3600, label: "1 hour" },
  { secs: 21600, label: "6 hours" },
  { secs: 86400, label: "24 hours" },
  { secs: 604800, label: "7 days" },
  { secs: 2592000, label: "30 days" },
  { secs: 7776000, label: "90 days" },
];

const pctOf = (v: number | null | undefined) => (v == null ? "–" : `${(v * 100).toFixed(1)}%`);
const fmtCost = (v: number | null | undefined) => (v == null ? "–" : v >= 1 ? `$${v.toFixed(2)}` : `$${v.toFixed(4)}`);


const fmtMs = (v: number | null | undefined) => (v == null ? "–" : v < 1 ? `${(v * 1000).toFixed(0)} µs` : v < 100 ? `${v.toFixed(1)} ms` : `${Math.round(v)} ms`);
const fmtRate = (v: number | null | undefined) => (v == null ? "–" : v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2));
const fmtInt = (v: number) => v.toLocaleString();
const clock = (t: number) => new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

export function Metrics() {
  const [win, setWin] = useState(900);
  const { data, error, loading, reload } = useLoad(() => api.get<any>(`/metrics?window=${win}`), [win]);
  useEffect(() => {
    const id = setInterval(reload, 10_000);
    return () => clearInterval(id);
  }, [reload]);
  if (loading && !data) return <Loading what="metrics" />;
  const d = data;

  return (
    <Page
      title="Metrics"
      actions={
        <div className="seg" role="group" aria-label="Time window">
          {WINDOWS.map((w) => (
            <button key={w.secs} className={w.secs === win ? "on" : ""} aria-pressed={w.secs === win} onClick={() => setWin(w.secs)}>{w.label}</button>
          ))}
        </div>
      }
    >
      <p className="muted">
        This tenant's traffic, summed across every gateway node from 10-second rollups, refreshed every 10 seconds. Percentiles are estimates from
        merged histograms. Telemetry only: the <a href="#/live">audit log</a> is the record.
      </p>
      <ErrorBox error={error} />
      {d && <Body d={d} />}
    </Page>
  );
}

function Body({ d }: { d: any }) {
  const series: any[] = d.series;
  const partialStages = [...new Set(series.flatMap((s: any) => s.partial ?? []))];
  const t = d.totals;
  const span = d.window_secs;
  const empty = series.every((s) => !s.reported);
  const stale = d.nodes.filter((n: any) => d.to - n.last_bucket > 60);

  return (
    <>
      {empty && <div className="banner">No traffic recorded in this window yet. Send a request through the gateway and it appears within 10 seconds.</div>}
      {stale.length > 0 && (
        <div className="banner warn" role="status">
          ⚠ {stale.map((n: any) => `${n.node} (last reported ${clock(n.last_bucket)})`).join(", ")} stopped reporting; {stale.length > 1 ? "their" : "its"} missing time is drawn as a gap, not as zero.
        </div>
      )}

      <div className="grid cols-4 tiles">
        <Tile label="Requests" value={fmtInt(t.requests)} sub={`${fmtRate(t.requests / span)} per second`} />
        <Tile label="Decisions" value={fmtInt(t.decisions)} sub={`${fmtInt(t.by_verdict.deny ?? 0)} denied · ${fmtInt(t.by_verdict.step_up ?? 0)} held`} />
        <Tile label="Tool calls" value={fmtInt(t.tool_calls)} sub="proposed by models" />
        <Tile label="Failed closed" value={fmtInt(t.fail_closed)} sub={`${fmtInt(t.session_state_errors)} session-state errors · ${fmtInt(t.upstream_errors)} provider errors`} />
      </div>

      <div className="grid cols-3">
        <Dial title="Decision time, p99" value={d.latency.decision?.p99_ms ?? null} objective={d.objective_ms} help="Detection plus policy, per decision." />
        <Dial title="Firewall overhead, p95" value={d.latency.overhead?.p95_ms ?? null} objective={d.objective_ms} help="Gateway time before the provider sees a request." />
        <Dial title="Provider first byte, p95" value={d.latency.upstream?.p95_ms ?? null} objective={null} help="The model provider's own time; not the firewall's." />
      </div>

      <Card title="Throughput" sub="per second">
        <LineChart
          series={series}
          lines={[
            { key: "requests_per_s", label: "Requests" },
            { key: "decisions_per_s", label: "Decisions" },
            { key: "tool_calls_per_s", label: "Tool calls" },
          ]}
          fmt={fmtRate}
          unit="/s"
        />
      </Card>

      <Card title="Decisions by verdict" sub={`per ${d.step_secs} s`}>
        <StackedBars series={series} />
      </Card>

      <div className="grid cols-2">
        <Card title="Decision time" sub="ms, estimated">
          <LineChart
            series={series}
            lines={[
              { key: "decision.p50_ms", label: "p50" },
              { key: "decision.p95_ms", label: "p95" },
              { key: "decision.p99_ms", label: "p99" },
            ]}
            fmt={fmtMs}
            reference={{ value: d.objective_ms, label: `${d.objective_ms} ms objective` }}
          />
        </Card>
        <Card title="Firewall overhead and provider time" sub="ms, p95">
          <LineChart
            series={series}
            lines={[
              { key: "overhead.p95_ms", label: "Firewall overhead" },
              { key: "upstream.p95_ms", label: "Provider first byte" },
            ]}
            fmt={fmtMs}
          />
        </Card>
      </div>

      <div className="grid cols-2">
        <Card title="Models">
          <table>
            <thead><tr><th>Model</th><th className="num">Requests</th><th className="num">Errors</th><th className="num">First byte p50</th><th className="num">p95</th><th className="num">Tokens</th><th className="num">Est. cost</th></tr></thead>
            <tbody>
              {d.models.map((m: any) => (
                <tr key={m.model}>
                  <td className="mono">{m.model}</td><td className="num">{fmtInt(m.requests)}</td>
                  <td className="num">{m.errors ? <span className="bad-ink">{fmtInt(m.errors)}</span> : 0}</td>
                  <td className="num">{fmtMs(m.upstream?.p50_ms)}</td><td className="num">{fmtMs(m.upstream?.p95_ms)}</td>
                  <td className="num">{fmtInt((m.tokens_in ?? 0) + (m.tokens_out ?? 0))}</td>
                  <td className="num">{fmtCost(m.cost_usd_est)}</td>
                </tr>
              ))}
              {d.models.length === 0 && <tr><td colSpan={7} className="muted">No model requests in this window.</td></tr>}
            </tbody>
          </table>
        </Card>
        <Card title="Tools">
          <table>
            <thead><tr><th>Tool</th><th className="num">Calls</th>{VERDICTS.slice(0, 3).map((v) => <th key={v} className="num">{VERDICT_LABEL[v]}</th>)}</tr></thead>
            <tbody>
              {d.tools.map((x: any) => (
                <tr key={x.tool}>
                  <td className="mono">{x.tool}</td><td className="num">{fmtInt(x.total)}</td>
                  {VERDICTS.slice(0, 3).map((v) => <td key={v} className="num">{fmtInt(x.verdicts[v] ?? 0)}</td>)}
                </tr>
              ))}
              {d.tools.length === 0 && <tr><td colSpan={5} className="muted">No tool calls in this window.</td></tr>}
            </tbody>
          </table>
        </Card>
      </div>

      <div className="grid cols-2">
        <Card title="Reconciliation" sub="rollup totals against the audit log for this window">
          <table>
            <thead><tr><th>Event kind</th><th className="num">Rollup</th><th className="num">Log</th><th className="num">Gap</th></tr></thead>
            <tbody>
              {(d.reconciliation ?? []).map((r: any) => (
                <tr key={r.kind}>
                  <td className="mono">{r.kind}</td><td className="num">{fmtInt(r.rollup)}</td>
                  <td className="num">{fmtInt(r.log)}</td>
                  <td className="num">{r.gap > 0 ? <span className="bad-ink">{fmtInt(r.gap)}</span> : 0}</td>
                </tr>
              ))}
              {(d.reconciliation ?? []).length === 0 && <tr><td colSpan={4} className="muted">Nothing recorded in this window.</td></tr>}
            </tbody>
          </table>
          <p className="muted small">The log is the record; the panel is telemetry, so a gap is expected when a bucket was dropped or a node was silent.</p>
        </Card>
        <Card title="Budgets" sub="closest sessions and principals to their limits">
          <table>
            <thead><tr><th>Session</th><th className="num">Calls</th><th className="num">% limit</th><th className="num">Spend</th></tr></thead>
            <tbody>
              {(d.budgets?.sessions ?? []).map((s: any) => (
                <tr key={s.session}>
                  <td className="mono">{s.session}</td><td className="num">{fmtInt(s.calls)}</td>
                  <td className="num">{s.calls_pct != null && s.calls_pct >= 0.9 ? <span className="bad-ink">{pctOf(s.calls_pct)}</span> : pctOf(s.calls_pct)}</td>
                  <td className="num">{fmtInt(Math.round(s.spend))}</td>
                </tr>
              ))}
              {(d.budgets?.sessions ?? []).length === 0 && <tr><td colSpan={4} className="muted">No reserved usage in this tenant.</td></tr>}
            </tbody>
          </table>
          <table>
            <thead><tr><th>Principal</th><th className="num">Used in window</th><th className="num">% limit</th></tr></thead>
            <tbody>
              {(d.budgets?.principals ?? []).map((p: any) => (
                <tr key={p.principal}>
                  <td className="mono">{p.principal}</td><td className="num">{fmtInt(p.used)}</td>
                  <td className="num">{p.pct != null && p.pct >= 0.9 ? <span className="bad-ink">{pctOf(p.pct)}</span> : pctOf(p.pct)}</td>
                </tr>
              ))}
              {(d.budgets?.principals ?? []).length === 0 && <tr><td colSpan={3} className="muted">No principal usage in this window.</td></tr>}
            </tbody>
          </table>
        </Card>
      </div>

      <Card title="Time per stage" sub="every pipeline stage and gateway phase, estimated">
        <table>
          <thead><tr><th>Stage</th><th className="num">Count</th><th className="num">Mean</th><th className="num">p50</th><th className="num">p95</th><th className="num">p99</th></tr></thead>
          <tbody>
            {d.stages.map((s: any) => (
              <tr key={s.stage}>
                <td className="mono">{s.stage}{partialStages.includes(s.stage) && <span className="muted"> (partial)</span>}</td><td className="num">{fmtInt(s.count)}</td><td className="num">{fmtMs(s.mean_ms)}</td>
                <td className="num">{fmtMs(s.p50_ms)}</td><td className="num">{fmtMs(s.p95_ms)}</td><td className="num">{fmtMs(s.p99_ms)}</td>
              </tr>
            ))}
            {d.stages.length === 0 && <tr><td colSpan={6} className="muted">Nothing timed in this window.</td></tr>}
          </tbody>
        </table>
      </Card>

      <p className="muted small">
        Nodes reporting: {d.nodes.map((n: any) => `${n.node} (last ${clock(n.last_bucket)})`).join(", ") || "none"}.
        {d.unreadable_rows > 0 && ` ${d.unreadable_rows} rollup rows could not be read.`}
      </p>
    </>
  );
}

function Card({ title, sub, children }: { title: string; sub?: string; children: React.ReactNode }) {
  return (
    <div className="card viz">
      <h2>{title} {sub && <small className="muted">{sub}</small>}</h2>
      {children}
    </div>
  );
}

function Tile({ label, value, sub }: { label: string; value: string; sub: string }) {
  return (
    <div className="card">
      <div className="muted small">{label}</div>
      <div className="stat">{value}</div>
      <div className="muted small">{sub}</div>
    </div>
  );
}

/** A half-circle gauge against an objective. Status is said in words and an
 *  icon as well as color. With no objective it shows the value only. */
function Dial({ title, value, objective, help }: { title: string; value: number | null; objective: number | null; help: string }) {
  const max = objective ? objective * 2 : Math.max(10, (value ?? 0) * 1.25);
  const frac = value == null ? 0 : Math.min(value / max, 1);
  const status = value == null || !objective ? null : value <= objective * 0.8 ? "good" : value <= objective ? "warning" : "critical";
  const text = status === "good" ? "✓ within objective" : status === "warning" ? "▲ near objective" : status === "critical" ? "✕ over objective" : null;
  const r = 70, cx = 90, cy = 84;
  const pt = (f: number) => [cx - r * Math.cos(Math.PI * f), cy - r * Math.sin(Math.PI * f)];
  const arc = (f: number) => {
    const [x, y] = pt(f);
    return `M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${x.toFixed(2)} ${y.toFixed(2)}`;
  };
  const [ox, oy] = objective ? pt(objective / max) : [0, 0];
  return (
    <div className="card viz dial">
      <h2>{title}</h2>
      <svg viewBox="0 0 180 100" role="img" aria-label={`${title}: ${fmtMs(value)}${objective ? `, objective ${objective} ms` : ""}`}>
        <path d={arc(1)} className="dial-track" />
        {value != null && frac > 0 && <path d={arc(Math.max(frac, 0.005))} className={`dial-value ${status ? `st-${status}` : "st-none"}`} />}
        {objective && <line x1={ox} y1={oy} x2={cx + (ox - cx) * 0.78} y2={cy + (oy - cy) * 0.78} className="dial-objective" />}
        <text x={cx} y={cy - 8} textAnchor="middle" className="dial-number">{fmtMs(value)}</text>
      </svg>
      <div className="dial-foot">
        {text ? <span className={`status-ink st-${status}`}>{text}</span> : <span className="muted">{value == null ? "no data yet" : "for reference"}</span>}
        {objective && <span className="muted"> · objective {objective} ms</span>}
      </div>
      <div className="muted small">{help}</div>
    </div>
  );
}

const W = 640, H = 200, PAD = { l: 44, r: 12, t: 10, b: 24 };

function get(o: any, path: string): number | null {
  const v = path.split(".").reduce((a, k) => (a == null ? a : a[k]), o);
  return typeof v === "number" ? v : null;
}

function niceMax(v: number) {
  if (v <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (v <= m * p) return m * p;
  return 10 * p;
}

function Legend({ items }: { items: { label: string; color: string }[] }) {
  return (
    <div className="legend">
      {items.map((it) => <span key={it.label}><i style={{ background: it.color }} />{it.label}</span>)}
    </div>
  );
}

function useHover() {
  const ref = useRef<SVGSVGElement>(null);
  const [x, setX] = useState<number | null>(null);
  const onMove = (e: React.PointerEvent) => {
    const r = ref.current?.getBoundingClientRect();
    if (!r) return;
    setX(((e.clientX - r.left) / r.width) * W);
  };
  return { ref, x, onMove, onLeave: () => setX(null) };
}

function TableToggle({ show, setShow }: { show: boolean; setShow: (b: boolean) => void }) {
  return <button className="link small" onClick={() => setShow(!show)}>{show ? "Show chart" : "Show as table"}</button>;
}

function LineChart({ series, lines, fmt, unit = "", reference }: {
  series: any[]; lines: { key: string; label: string }[]; fmt: (v: number | null) => string; unit?: string;
  reference?: { value: number; label: string };
}) {
  const [table, setTable] = useState(false);
  const hover = useHover();
  const n = series.length;
  const max = useMemo(() => {
    let m = reference?.value ?? 0;
    for (const s of series) for (const l of lines) m = Math.max(m, get(s, l.key) ?? 0);
    return niceMax(m * 1.1);
  }, [series, lines, reference]);
  const x = (i: number) => PAD.l + ((W - PAD.l - PAD.r) * i) / Math.max(n - 1, 1);
  const y = (v: number) => PAD.t + (H - PAD.t - PAD.b) * (1 - v / max);
  const paths = lines.map((l) => {
    let d = "", pen = false;
    series.forEach((s, i) => {
      const v = get(s, l.key);
      if (v == null || !s.reported) { pen = false; return; }
      d += `${pen ? "L" : "M"}${x(i).toFixed(1)} ${y(v).toFixed(1)} `;
      pen = true;
    });
    return d;
  });
  const idx = hover.x == null ? null : Math.round(((hover.x - PAD.l) / (W - PAD.l - PAD.r)) * (n - 1));
  const at = idx != null && idx >= 0 && idx < n ? series[idx] : null;
  const ticks = [0, 0.5, 1].map((f) => f * max);
  const xTicks = [0, Math.floor(n / 2), n - 1].filter((i) => i >= 0 && i < n);

  if (table) {
    return (
      <>
        <Legend items={lines.map((l, i) => ({ label: l.label, color: slot(i) }))} />
        <div className="table-scroll">
          <table>
            <thead><tr><th>Time</th>{lines.map((l) => <th key={l.key} className="num">{l.label}</th>)}</tr></thead>
            <tbody>{series.filter((s) => s.reported).map((s) => <tr key={s.t}><td>{clock(s.t)}</td>{lines.map((l) => <td key={l.key} className="num">{fmt(get(s, l.key))}</td>)}</tr>)}</tbody>
          </table>
        </div>
        <TableToggle show={table} setShow={setTable} />
      </>
    );
  }
  return (
    <>
      {lines.length > 1 && <Legend items={lines.map((l, i) => ({ label: l.label, color: slot(i) }))} />}
      <div className="chart-wrap">
        <svg ref={hover.ref} viewBox={`0 0 ${W} ${H}`} className="chart" onPointerMove={hover.onMove} onPointerLeave={hover.onLeave} role="img"
          aria-label={`${lines.map((l) => l.label).join(", ")} over time`}>
          {ticks.map((v) => (
            <g key={v}>
              <line x1={PAD.l} x2={W - PAD.r} y1={y(v)} y2={y(v)} className="grid-line" />
              <text x={PAD.l - 6} y={y(v) + 4} textAnchor="end" className="axis">{fmt(v)}</text>
            </g>
          ))}
          {xTicks.map((i) => <text key={i} x={x(i)} y={H - 6} textAnchor={i === 0 ? "start" : i === n - 1 ? "end" : "middle"} className="axis">{clock(series[i].t)}</text>)}
          {reference && (
            <g>
              <line x1={PAD.l} x2={W - PAD.r} y1={y(reference.value)} y2={y(reference.value)} className="ref-line" />
              <text x={W - PAD.r} y={y(reference.value) - 4} textAnchor="end" className="axis">{reference.label}</text>
            </g>
          )}
          {paths.map((d, i) => <path key={i} d={d} className="series-line" style={{ stroke: slot(i) }} />)}
          {at && at.reported && (
            <g>
              <line x1={x(idx!)} x2={x(idx!)} y1={PAD.t} y2={H - PAD.b} className="crosshair" />
              {lines.map((l, i) => {
                const v = get(at, l.key);
                return v == null ? null : <circle key={l.key} cx={x(idx!)} cy={y(v)} r={4} className="marker" style={{ fill: slot(i) }} />;
              })}
            </g>
          )}
        </svg>
        {at && (
          <div className="tip" style={{ left: `${(x(idx!) / W) * 100}%` }}>
            <b>{clock(at.t)}</b>
            {at.reported ? lines.map((l, i) => <div key={l.key}><i style={{ background: slot(i) }} />{l.label} <b>{fmt(get(at, l.key))}{get(at, l.key) != null ? unit : ""}</b></div>)
              : <div className="muted">no node reported</div>}
          </div>
        )}
      </div>
      <TableToggle show={table} setShow={setTable} />
    </>
  );
}

function StackedBars({ series }: { series: any[] }) {
  const [table, setTable] = useState(false);
  const [hot, setHot] = useState<number | null>(null);
  const present = VERDICTS.filter((v) => series.some((s) => s.reported && s.verdicts?.[v]));
  const n = series.length;
  const totals = series.map((s) => (s.reported ? VERDICTS.reduce((a, v) => a + (s.verdicts?.[v] ?? 0), 0) : 0));
  const max = niceMax(Math.max(...totals, 1));
  const band = (W - PAD.l - PAD.r) / n;
  const bw = Math.max(band - 2, 1);
  const y = (v: number) => PAD.t + (H - PAD.t - PAD.b) * (1 - v / max);
  const legend = <Legend items={present.map((v) => ({ label: VERDICT_LABEL[v], color: slot(VERDICTS.indexOf(v)) }))} />;

  if (table) {
    return (
      <>
        {legend}
        <div className="table-scroll">
          <table>
            <thead><tr><th>Time</th>{present.map((v) => <th key={v} className="num">{VERDICT_LABEL[v]}</th>)}</tr></thead>
            <tbody>{series.filter((s) => s.reported).map((s) => <tr key={s.t}><td>{clock(s.t)}</td>{present.map((v) => <td key={v} className="num">{s.verdicts?.[v] ?? 0}</td>)}</tr>)}</tbody>
          </table>
        </div>
        <TableToggle show={table} setShow={setTable} />
      </>
    );
  }
  const at = hot != null ? series[hot] : null;
  return (
    <>
      {present.length > 0 && legend}
      <div className="chart-wrap">
        <svg viewBox={`0 0 ${W} ${H}`} className="chart" role="img" aria-label="Decisions by verdict over time" onPointerLeave={() => setHot(null)}>
          {[0, 0.5, 1].map((f) => (
            <g key={f}>
              <line x1={PAD.l} x2={W - PAD.r} y1={y(f * max)} y2={y(f * max)} className="grid-line" />
              <text x={PAD.l - 6} y={y(f * max) + 4} textAnchor="end" className="axis">{fmtInt(f * max)}</text>
            </g>
          ))}
          {[0, Math.floor(n / 2), n - 1].map((i) => <text key={i} x={PAD.l + band * (i + 0.5)} y={H - 6} textAnchor={i === 0 ? "start" : i === n - 1 ? "end" : "middle"} className="axis">{clock(series[i].t)}</text>)}
          {series.map((s, i) => {
            if (!s.reported) return null;
            let acc = 0;
            const x0 = PAD.l + band * i + (band - bw) / 2;
            return (
              <g key={s.t} onPointerEnter={() => setHot(i)}>
                <rect x={PAD.l + band * i} y={PAD.t} width={band} height={H - PAD.t - PAD.b} className="hit" />
                {VERDICTS.map((v, vi) => {
                  const c = s.verdicts?.[v] ?? 0;
                  if (!c) return null;
                  const top = y(acc + c), h = y(acc) - top;
                  acc += c;
                  // A 1px surface gap separates stacked segments.
                  return <rect key={v} x={x0} y={top} width={bw} height={Math.max(h - 1, 0.5)} rx={bw > 6 ? 2 : 0} style={{ fill: slot(vi) }} className={hot === i ? "bar hot" : "bar"} />;
                })}
              </g>
            );
          })}
        </svg>
        {at && (
          <div className="tip" style={{ left: `${((PAD.l + band * (hot! + 0.5)) / W) * 100}%` }}>
            <b>{clock(at.t)}</b>
            {present.map((v) => <div key={v}><i style={{ background: slot(VERDICTS.indexOf(v)) }} />{VERDICT_LABEL[v]} <b>{at.verdicts?.[v] ?? 0}</b></div>)}
          </div>
        )}
      </div>
      <TableToggle show={table} setShow={setTable} />
    </>
  );
}
