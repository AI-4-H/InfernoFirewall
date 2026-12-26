import { useMemo, useState } from "react";
import { api, query } from "../api";
import { csvCell } from "../csv";
import type { Me } from "../types";
import { Drawer, ErrorBox, Field, Loading, Page, useLoad } from "../ui";

// Series colors are the validated categorical slots (styles.css,
// --series-1..5). The five biggest groups get a slot each, in the order the
// server ranks them; everything else folds into a neutral "Other".
const SLOTS = 5;
const slot = (i: number) => (i < SLOTS ? `var(--series-${i + 1})` : "var(--muted)");

const WINDOWS = [
  { secs: 3600, label: "1 hour" },
  { secs: 86400, label: "24 hours" },
  { secs: 7 * 86400, label: "7 days" },
  { secs: 30 * 86400, label: "30 days" },
];

const DIMS: { value: string; label: string; payload?: boolean }[] = [
  { value: "model", label: "Model" },
  { value: "provider", label: "Provider" },
  { value: "trust", label: "Trust class" },
  { value: "key", label: "API key", payload: true },
  { value: "team", label: "Team" },
  { value: "tool", label: "MCP tool" },
  { value: "proxy", label: "Proxy" },
  { value: "tag", label: "Tag…" },
  { value: "user", label: "Person", payload: true },
  { value: "ip", label: "Client address", payload: true },
];

const fmtInt = (v: number) => Math.round(v).toLocaleString();
const fmtTokens = (v: number) => (v >= 1e9 ? `${(v / 1e9).toFixed(1)}B` : v >= 1e6 ? `${(v / 1e6).toFixed(1)}M` : v >= 1e4 ? `${(v / 1e3).toFixed(0)}k` : fmtInt(v));
const fmtBytes = (v: number) =>
  v >= 1e12 ? `${(v / 1e12).toFixed(1)} TB` : v >= 1e9 ? `${(v / 1e9).toFixed(1)} GB` : v >= 1e6 ? `${(v / 1e6).toFixed(1)} MB` : v >= 1e3 ? `${(v / 1e3).toFixed(1)} kB` : `${Math.round(v)} B`;
const fmtUsd = (v: number) => (v === 0 ? "$0" : v < 0.01 ? `$${v.toFixed(4)}` : v < 100 ? `$${v.toFixed(2)}` : `$${Math.round(v).toLocaleString()}`);
const pct = (part: number, whole: number) => (whole > 0 ? `${Math.round((part / whole) * 100)}%` : "–");
const stamp = (t: number, span: number) =>
  new Date(t * 1000).toLocaleString([], span > 2 * 86400 ? { month: "short", day: "numeric" } : { hour: "2-digit", minute: "2-digit" });

type Group = {
  key: string; label: string | null; requests: number; attempts: number; tokens_in: number; tokens_out: number;
  tokens_cached: number; cost: number; cost_estimated: number; tokens_unpriced: number; estimated: number;
  tool_calls: number; tool_errors: number; tool_denied: number;
  proxy_rows: number; proxy_connections: number; proxy_denied: number; proxy_errors: number;
  proxy_bytes_in: number; proxy_bytes_out: number;
};

const nameOf = (g: { key: string; label?: string | null }) => g.label ?? (g.key === "" ? "(none)" : g.key);

export function Usage({ me }: { me: Me }) {
  const [win, setWin] = useState(86400);
  const [dim, setDim] = useState("model");
  const [tag, setTag] = useState("team");
  const [filters, setFilters] = useState<string[]>([]);
  const [settings, setSettings] = useState(false);
  const [csvErr, setCsvErr] = useState<Error | null>(null);
  const groupBy = dim === "tag" ? `tag:${tag.trim()}` : dim;
  const ready = dim !== "tag" || /^[a-z0-9_.-]{1,32}$/.test(tag.trim());
  const { data, error, loading } = useLoad(
    () => (ready ? api.get<any>(`/usage${query({ window: String(win), group_by: groupBy, filter: filters.join(",") })}`) : Promise.resolve(null)),
    [win, groupBy, filters.join(","), ready],
  );

  function addFilter(g: Group) {
    if (g.key === "") return;
    const f = dim === "tag" ? `tag:${tag.trim()}:${g.key}` : `${dim}:${g.key}`;
    if (!filters.includes(f)) setFilters([...filters, f]);
  }

  async function download() {
    setCsvErr(null);
    try {
      const r = await api.get<{ rows: Record<string, unknown>[] }>(`/usage/rows${query({ window: String(win), filter: filters.join(",") })}`);
      const rows = r.rows;
      const cols = rows.length ? Object.keys(rows[0]) : [];
      const csv = [cols.join(","), ...rows.map((row) => cols.map((c) => csvCell(row[c])).join(","))].join("\n");
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
      a.download = `usage-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, "-")}.csv`;
      a.click();
      URL.revokeObjectURL(a.href);
    } catch (e) {
      setCsvErr(e as Error);
    }
  }

  return (
    <Page
      title="Usage and cost"
      actions={
        <div className="row">
          <div className="seg" role="group" aria-label="Time window">
            {WINDOWS.map((w) => (
              <button key={w.secs} className={w.secs === win ? "on" : ""} aria-pressed={w.secs === win} onClick={() => setWin(w.secs)}>{w.label}</button>
            ))}
          </div>
          {me.roles.payload && <button onClick={download} title="Every row of this window and filter; rows name people and addresses, and the download is recorded.">Download CSV</button>}
          <button onClick={() => setSettings(true)}>Settings</button>
        </div>
      }
    >
      <p className="muted">
        Tokens and cost of every model request and MCP tool call this tenant made, from the usage ledger. Prices are the ones set on the
        Providers page (USD per 1M tokens), as they were when each request was served. Showback, not billing: estimated and unpriced
        amounts are shown as such.
      </p>
      <div className="row">
        <Field label="Group by">
          <select value={dim} onChange={(e) => setDim(e.target.value)}>
            {DIMS.filter((d) => !d.payload || me.roles.payload).map((d) => <option key={d.value} value={d.value}>{d.label}</option>)}
          </select>
        </Field>
        {dim === "tag" && (
          <Field label="Tag name">
            <input className="mono" style={{ width: 140 }} value={tag} onChange={(e) => setTag(e.target.value)} aria-invalid={!ready} />
          </Field>
        )}
        {filters.length > 0 && (
          <div className="chips" aria-label="Filters">
            {filters.map((f) => (
              <span key={f} className="chip mono">{f}<button aria-label={`Remove filter ${f}`} onClick={() => setFilters(filters.filter((x) => x !== f))}>×</button></span>
            ))}
            <button className="link small" onClick={() => setFilters([])}>clear</button>
          </div>
        )}
      </div>
      {!me.roles.payload && <p className="muted small">Breakdowns by API key, person or client address need the payload role.</p>}
      <ErrorBox error={error ?? csvErr} />
      {loading && !data && <Loading what="usage" />}
      {data && <Body d={data} dimLabel={dim === "tag" ? `tag ${tag}` : DIMS.find((x) => x.value === dim)?.label ?? dim} onPick={addFilter} />}
      <GapPanel win={win} />
      {settings && <Settings me={me} onClose={() => setSettings(false)} />}
    </Page>
  );
}

function Body({ d, dimLabel, onPick }: { d: any; dimLabel: string; onPick: (g: Group) => void }) {
  const t = d.report.totals;
  const groups: Group[] = d.report.groups;
  const span = d.until - d.since;
  const tokens = t.tokens_in + t.tokens_out;
  return (
    <>
      {t.attempts === 0 && t.tool_calls === 0 && t.proxy_rows === 0 && (
        <div className="banner">Nothing recorded in this window. Usage rows appear within a second or two of a request.</div>
      )}
      <div className="grid cols-4 tiles">
        <Tile label="Model requests" value={fmtInt(t.requests)}
          sub={t.attempts > t.requests ? `${fmtInt(t.attempts - t.requests)} more attempts failed over or failed` : "answered by a backend"} />
        <Tile label="Tokens" value={fmtTokens(tokens)}
          sub={`${fmtTokens(t.tokens_in)} in (${fmtTokens(t.tokens_cached)} cached) · ${fmtTokens(t.tokens_out)} out`} />
        <Tile label="Cost" value={fmtUsd(t.cost)}
          sub={[t.cost_estimated > 0 ? `${pct(t.cost_estimated, t.cost)} from estimated tokens` : "all from reported tokens",
            t.tokens_unpriced > 0 ? `⚠ ${fmtTokens(t.tokens_unpriced)} tokens unpriced` : null].filter(Boolean).join(" · ")}
          warn={t.tokens_unpriced > 0} />
        <Tile label="MCP tool calls" value={fmtInt(t.tool_calls)} sub={`${fmtInt(t.tool_errors)} errors · ${fmtInt(t.tool_denied)} denied or held`} />
        {t.proxy_rows > 0 && (
          <Tile label="Proxy tunnels" value={fmtInt(t.proxy_connections)}
            sub={`${fmtInt(t.proxy_denied)} denied · ${fmtInt(t.proxy_errors)} errors · ${fmtBytes((t.proxy_bytes_in || 0) + (t.proxy_bytes_out || 0))}`} />
        )}
      </div>
      <Card title={`Over time, by ${dimLabel}`} sub={`per ${d.bucket_secs >= 3600 ? `${Math.round(d.bucket_secs / 3600)} h` : `${Math.round(d.bucket_secs / 60)} min`}`}>
        <Stacked d={d} span={span} />
      </Card>
      <Card title={`By ${dimLabel}`} sub="select a row to filter by it">
        <div className="table-scroll">
          <table>
            <thead>
              <tr><th>{dimLabel}</th><th className="num">Requests</th><th className="num">Tokens in</th><th className="num">Tokens out</th>
                <th className="num">Cost</th><th className="num">Estimated</th><th className="num">Tool calls</th><th className="num">Proxy bytes</th></tr>
            </thead>
            <tbody>
              {groups.map((g, i) => (
                <tr key={g.key} className="clickable" tabIndex={0} onClick={() => onPick(g)} onKeyDown={(e) => e.key === "Enter" && onPick(g)}>
                  <td><i className="swatch" style={{ background: slot(i) }} /><span className="mono">{nameOf(g)}</span></td>
                  <td className="num">{fmtInt(g.requests + (g.proxy_connections || 0))}</td>
                  <td className="num">{fmtTokens(g.tokens_in)}</td>
                  <td className="num">{fmtTokens(g.tokens_out)}</td>
                  <td className="num">{fmtUsd(g.cost)}{g.tokens_unpriced > 0 && <span className="warn-ink" title={`${fmtInt(g.tokens_unpriced)} tokens have no price`}> ⚠</span>}</td>
                  <td className="num">{g.cost > 0 ? pct(g.cost_estimated, g.cost) : g.estimated > 0 ? `${fmtInt(g.estimated)} rows` : "–"}</td>
                  <td className="num">{g.tool_calls ? `${fmtInt(g.tool_calls)}${g.tool_errors + g.tool_denied ? ` (${fmtInt(g.tool_errors + g.tool_denied)} failed)` : ""}` : "–"}</td>
                  <td className="num">{g.proxy_bytes_in || g.proxy_bytes_out ? fmtBytes((g.proxy_bytes_in || 0) + (g.proxy_bytes_out || 0)) : "–"}</td>
                </tr>
              ))}
              {groups.length === 0 && <tr><td colSpan={8} className="muted">No usage in this window.</td></tr>}
            </tbody>
          </table>
        </div>
      </Card>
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

function Tile({ label, value, sub, warn }: { label: string; value: string; sub: string; warn?: boolean }) {
  return (
    <div className="card">
      <div className="muted small">{label}</div>
      <div className="stat">{value}</div>
      <div className={`small ${warn ? "warn-ink" : "muted"}`}>{sub}</div>
    </div>
  );
}

function Legend({ items }: { items: { label: string; color: string }[] }) {
  return (
    <div className="legend">
      {items.map((it) => <span key={it.label}><i style={{ background: it.color }} />{it.label}</span>)}
    </div>
  );
}

const W = 640, H = 200, PAD = { l: 52, r: 12, t: 10, b: 24 };

function niceMax(v: number) {
  if (v <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (v <= m * p) return m * p;
  return 10 * p;
}

/** Cost (or tokens) per bucket, stacked by group: the five biggest groups
 *  and Other. Buckets with no rows are drawn empty: no usage, not missing. */
function Stacked({ d, span }: { d: any; span: number }) {
  const [metric, setMetric] = useState<"cost" | "tokens">("cost");
  const [table, setTable] = useState(false);
  const [hot, setHot] = useState<number | null>(null);
  const groups: Group[] = d.report.groups;
  const top = groups.slice(0, SLOTS).map((g) => g.key);
  const names = [...groups.slice(0, SLOTS).map(nameOf)];
  const hasOther = groups.length > SLOTS || d.report.series.some((p: any) => !top.includes(p.group));
  if (hasOther) names.push("Other");
  const step: number = d.bucket_secs;
  const buckets = useMemo(() => {
    const start = Math.floor(d.since / step) * step;
    const out: { t: number; v: number[] }[] = [];
    for (let t = start; t < d.until; t += step) out.push({ t, v: names.map(() => 0) });
    const at = new Map(out.map((b, i) => [b.t, i]));
    for (const p of d.report.series) {
      const i = at.get(p.t);
      if (i == null) continue;
      const gi = top.indexOf(p.group);
      const k = gi >= 0 ? gi : names.length - 1;
      out[i].v[k] += metric === "cost" ? p.cost : p.tokens_in + p.tokens_out;
    }
    return out;
  }, [d, metric]);
  const fmt = metric === "cost" ? fmtUsd : fmtTokens;
  const legend = <Legend items={names.map((n, i) => ({ label: n, color: n === "Other" ? slot(SLOTS) : slot(i) }))} />;
  const toggle = (
    <div className="row">
      <div className="seg" role="group" aria-label="Measure">
        {(["cost", "tokens"] as const).map((m) => <button key={m} className={metric === m ? "on" : ""} aria-pressed={metric === m} onClick={() => setMetric(m)}>{m === "cost" ? "Cost" : "Tokens"}</button>)}
      </div>
      <button className="link small" onClick={() => setTable(!table)}>{table ? "Show chart" : "Show as table"}</button>
    </div>
  );
  const color = (i: number) => (names[i] === "Other" ? slot(SLOTS) : slot(i));

  if (table) {
    return (
      <>
        {legend}
        <div className="table-scroll">
          <table>
            <thead><tr><th>Time</th>{names.map((n) => <th key={n} className="num">{n}</th>)}</tr></thead>
            <tbody>{buckets.filter((b) => b.v.some((x) => x > 0)).map((b) => <tr key={b.t}><td>{stamp(b.t, span)}</td>{b.v.map((x, i) => <td key={i} className="num">{fmt(x)}</td>)}</tr>)}</tbody>
          </table>
        </div>
        {toggle}
      </>
    );
  }
  const n = buckets.length;
  const max = niceMax(Math.max(...buckets.map((b) => b.v.reduce((a, x) => a + x, 0)), 0) * 1.05);
  const band = (W - PAD.l - PAD.r) / Math.max(n, 1);
  const bw = Math.max(band - 2, 1);
  const y = (v: number) => PAD.t + (H - PAD.t - PAD.b) * (1 - v / max);
  const at = hot != null ? buckets[hot] : null;
  return (
    <>
      {names.length > 1 && legend}
      <div className="chart-wrap">
        <svg viewBox={`0 0 ${W} ${H}`} className="chart" role="img" aria-label={`${metric} over time by group`} onPointerLeave={() => setHot(null)}>
          {[0, 0.5, 1].map((f) => (
            <g key={f}>
              <line x1={PAD.l} x2={W - PAD.r} y1={y(f * max)} y2={y(f * max)} className="grid-line" />
              <text x={PAD.l - 6} y={y(f * max) + 4} textAnchor="end" className="axis">{fmt(f * max)}</text>
            </g>
          ))}
          {n > 0 && [0, Math.floor(n / 2), n - 1].map((i) => <text key={i} x={PAD.l + band * (i + 0.5)} y={H - 6} textAnchor={i === 0 ? "start" : i === n - 1 ? "end" : "middle"} className="axis">{stamp(buckets[i].t, span)}</text>)}
          {buckets.map((b, i) => {
            let acc = 0;
            const x0 = PAD.l + band * i + (band - bw) / 2;
            return (
              <g key={b.t} onPointerEnter={() => setHot(i)}>
                <rect x={PAD.l + band * i} y={PAD.t} width={band} height={H - PAD.t - PAD.b} className="hit" />
                {b.v.map((c, gi) => {
                  if (!c) return null;
                  const top = y(acc + c), h = y(acc) - top;
                  acc += c;
                  return <rect key={gi} x={x0} y={top} width={bw} height={Math.max(h - 1, 0.5)} rx={bw > 6 ? 2 : 0} style={{ fill: color(gi) }} className={hot === i ? "bar hot" : "bar"} />;
                })}
              </g>
            );
          })}
        </svg>
        {at && (
          <div className="tip" style={{ left: `${((PAD.l + band * (hot! + 0.5)) / W) * 100}%` }}>
            <b>{stamp(at.t, 0)}{span > 2 * 86400 ? ` ${stamp(at.t, span)}` : ""}</b>
            {names.map((nm, i) => <div key={nm}><i style={{ background: color(i) }} />{nm} <b>{fmt(at.v[i])}</b></div>)}
          </div>
        )}
      </div>
      {toggle}
    </>
  );
}

// ---- settings: tag policy, address handling, retention, key tags ----------

function parseTags(s: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of s.split(",").map((x) => x.trim()).filter(Boolean)) {
    const i = part.indexOf("=");
    if (i < 0) out[part] = "";
    else out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}
const showTags = (t: Record<string, string>) => Object.entries(t).map(([k, v]) => `${k}=${v}`).join(", ");

/** The writer's gap for this window: requests decided against rows written.
 *  The ledger is best effort, so a difference is rows that never reached it. */
function GapPanel({ win }: { win: number }) {
  const { data, loading, error } = useLoad(() => api.get<any>(`/usage/gap${query({ window: String(win) })}`), [win]);
  const line = (label: string, decided: number, written: number) => (
    <div className="row small">
      <span className="mono" style={{ width: 60 }}>{label}</span>
      <span>{decided} decided · {written} rows{decided === written ? "" : ` — ${decided - written} not written`}</span>
    </div>
  );
  return (
    <div className="row" style={{ flexDirection: "column", gap: 4, marginTop: 16 }}>
      <h3>Written vs decided</h3>
      {loading && !data ? <Loading what="ledger gap" /> : data && (
        <>
          {line("chat", data.gap.chat_decided, data.gap.chat_rows)}
          {line("mcp", data.gap.mcp_decided, data.gap.mcp_rows)}
        </>
      )}
      <ErrorBox error={error} />
    </div>
  );
}

function Settings({ me, onClose }: { me: Me; onClose: () => void }) {
  const manage = me.roles.manage;
  const s = useLoad(() => api.get<any>("/usage/settings"), []);
  const k = useLoad(() => me.roles.payload ? api.get<any>("/usage/keys") : Promise.resolve(null), [me.roles.payload]);
  return (
    <Drawer title="Usage settings" onClose={onClose}>
      <ErrorBox error={s.error ?? k.error} />
      {s.data && <PolicyForm initial={s.data} manage={manage} onSaved={s.reload} />}
      <h3>Tags on API keys</h3>
      {!me.roles.payload && <p className="muted small">Viewing API keys and their owners needs the payload role.</p>}
      <p className="muted small">Set by an administrator; they win over a client tag of the same name. Requests see a change within seconds.</p>
      {k.data && (
        <table>
          <thead><tr><th>Key</th><th>Owner</th><th>Tags</th></tr></thead>
          <tbody>
            {k.data.keys.map((key: any) => <KeyRow key={key.id} k={key} manage={manage} onSaved={k.reload} />)}
            {k.data.keys.length === 0 && <tr><td colSpan={3} className="muted">No keys.</td></tr>}
          </tbody>
        </table>
      )}
      <div className="row end"><button onClick={onClose}>Close</button></div>
    </Drawer>
  );
}

function PolicyForm({ initial, manage, onSaved }: { initial: any; manage: boolean; onSaved: () => void }) {
  const [rows, setRows] = useState<{ name: string; values: string }[]>(
    Object.entries(initial.tag_policy as Record<string, string[]>).map(([name, v]) => ({ name, values: v.join(", ") })),
  );
  const [ipMode, setIpMode] = useState<string>(initial.ip_mode);
  const [retention, setRetention] = useState<string>(String(initial.retention_days));
  const [hourly, setHourly] = useState<string>(String(initial.hourly_retention_months ?? 13));
  const [error, setError] = useState<Error | null>(null);
  const [saved, setSaved] = useState(false);
  async function save() {
    setError(null);
    setSaved(false);
    const tag_policy: Record<string, string[]> = {};
    for (const r of rows) if (r.name.trim()) tag_policy[r.name.trim()] = r.values.split(",").map((v) => v.trim()).filter(Boolean);
    try {
      await api.put("/usage/settings", { tag_policy, ip_mode: ipMode, retention_days: Number(retention), hourly_retention_months: Number(hourly) });
      setSaved(true);
      onSaved();
    } catch (e) {
      setError(e as Error);
    }
  }
  return (
    <>
      <h3>Tags clients may send</h3>
      <p className="muted small">
        Clients add tags with <code>X-FW-Tags: name=value,name=value</code>. Only the names listed here are kept, and only the listed values
        when there are any (leave values empty to allow any). Client tags are self-reported and shown as such.
      </p>
      <table>
        <thead><tr><th>Tag name</th><th>Allowed values</th>{manage && <th />}</tr></thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              <td><input className="mono" value={r.name} disabled={!manage} aria-label="Tag name" onChange={(e) => setRows(rows.map((x, j) => (j === i ? { ...x, name: e.target.value } : x)))} /></td>
              <td><input className="mono" value={r.values} disabled={!manage} placeholder="any" aria-label="Allowed values, comma separated" onChange={(e) => setRows(rows.map((x, j) => (j === i ? { ...x, values: e.target.value } : x)))} /></td>
              {manage && <td><button onClick={() => setRows(rows.filter((_, j) => j !== i))}>Remove</button></td>}
            </tr>
          ))}
          {rows.length === 0 && <tr><td colSpan={3} className="muted">Clients may not set tags.</td></tr>}
        </tbody>
      </table>
      {manage && <div className="row"><button onClick={() => setRows([...rows, { name: "", values: "" }])}>Add a tag</button></div>}
      <div className="row">
        <Field label="Client addresses" help="Keep the full address, cut it to its network (IPv4 /24, IPv6 /48), or keep none.">
          <select value={ipMode} disabled={!manage} onChange={(e) => setIpMode(e.target.value)}>
            <option value="full">Full address</option><option value="truncate">Network only</option><option value="none">Do not keep</option>
          </select>
        </Field>
        <Field label="Keep rows for (days)">
          <input style={{ width: 90 }} value={retention} disabled={!manage} onChange={(e) => setRetention(e.target.value)} />
        </Field>
        <Field label="Keep hourly rollup for (months)" help="Raw rows are kept for the number of days above; the hourly rollup is kept longer, and long windows read it.">
          <input style={{ width: 90 }} value={hourly} disabled={!manage} onChange={(e) => setHourly(e.target.value)} />
        </Field>
      </div>
      <ErrorBox error={error} />
      {saved && <div className="banner ok">Saved. Gateways pick it up within a few seconds.</div>}
      {manage && <div className="row end"><button className="primary" onClick={save}>Save settings</button></div>}
    </>
  );
}

function KeyRow({ k, manage, onSaved }: { k: any; manage: boolean; onSaved: () => void }) {
  const [text, setText] = useState(showTags(k.tags));
  const [error, setError] = useState<Error | null>(null);
  const dirty = text !== showTags(k.tags);
  async function save() {
    setError(null);
    try {
      await api.put(`/usage/keys/${k.id}/tags`, { tags: parseTags(text) });
      onSaved();
    } catch (e) {
      setError(e as Error);
    }
  }
  return (
    <tr>
      <td><span className="mono">{k.name}</span> <span className="muted small mono">{k.prefix}…</span>{k.revoked && <span className="badge">revoked</span>}</td>
      <td>{k.principal}</td>
      <td>
        {manage ? (
          <div className="row">
            <input className="mono" value={text} placeholder="team=search, env=prod" aria-label={`Tags of ${k.name}`} onChange={(e) => setText(e.target.value)} />
            {dirty && <button onClick={save}>Save</button>}
          </div>
        ) : <span className="mono">{showTags(k.tags) || "–"}</span>}
        <ErrorBox error={error} />
      </td>
    </tr>
  );
}
