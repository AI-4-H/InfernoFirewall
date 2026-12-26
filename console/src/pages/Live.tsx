import { useCallback, useEffect, useRef, useState } from "react";
import { api, getKey, query, wsUrl } from "../api";
import { emptyFilter, type Decision, type Filter, type Me } from "../types";
import { Drawer, ErrorBox, Time, Verdict, micros } from "../ui";
import { DecisionDetail } from "./DecisionDetail";

const MAX_ROWS = 500;

function filterQuery(f: Filter) {
  return { ...f, limit: "100" };
}

/** The socket takes JSON: empty fields are left out and `shadowed` is a boolean. */
function wsFilter(f: Filter) {
  const out: Record<string, string | boolean> = {};
  for (const [k, v] of Object.entries(f)) {
    if (v === "") continue;
    out[k] = k === "shadowed" ? v === "true" : v;
  }
  return out;
}

export function Live({ me }: { me: Me }) {
  const [filter, setFilter] = useState<Filter>(emptyFilter);
  const [applied, setApplied] = useState<Filter>(emptyFilter);
  const [rows, setRows] = useState<Decision[]>([]);
  const [next, setNext] = useState<string | null>(null);
  const [paused, setPaused] = useState(false);
  const [held, setHeld] = useState<Decision[]>([]);
  const [status, setStatus] = useState<"connecting" | "live" | "offline">("connecting");
  const [gap, setGap] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [fresh, setFresh] = useState<Set<string>>(new Set());
  const pausedRef = useRef(false);
  pausedRef.current = paused;
  const wsRef = useRef<WebSocket | null>(null);
  const filterRef = useRef(applied);
  filterRef.current = applied;

  const refetch = useCallback(async (f: Filter) => {
    try {
      const r = await api.get<{ decisions: Decision[]; next: string | null }>(`/decisions${query(filterQuery(f))}`);
      setRows(r.decisions);
      setNext(r.next);
      setError(null);
      setGap(false);
    } catch (e) {
      setError(e as Error);
    }
  }, []);

  useEffect(() => void refetch(applied), [applied, refetch]);

  // The live socket. It signs in with its first message so the key never appears in a URL.
  useEffect(() => {
    let closed = false;
    let retry = 1000;
    let timer: number | undefined;
    const connect = () => {
      setStatus("connecting");
      const ws = new WebSocket(wsUrl());
      wsRef.current = ws;
      ws.onopen = () => ws.send(JSON.stringify({ auth: getKey(), filter: wsFilter(filterRef.current) }));
      ws.onmessage = (m) => {
        const v = JSON.parse(m.data);
        if (v.type === "ready") {
          setStatus("live");
          retry = 1000;
        } else if (v.type === "decision") {
          const d: Decision = v.decision;
          if (pausedRef.current) setHeld((h) => [d, ...h].slice(0, MAX_ROWS));
          else {
            setRows((r) => [d, ...r.filter((x) => x.id !== d.id)].slice(0, MAX_ROWS));
            setFresh((s) => new Set(s).add(d.id));
          }
        } else if (v.type === "gap") setGap(true);
        else if (v.type === "error") {
          setError(new Error(v.message ?? v.code));
          closed = true; // an access problem will not fix itself by reconnecting
          ws.close();
        }
      };
      ws.onclose = () => {
        setStatus("offline");
        if (!closed) timer = window.setTimeout(connect, (retry = Math.min(retry * 2, 15000)));
      };
    };
    connect();
    return () => {
      closed = true;
      window.clearTimeout(timer);
      wsRef.current?.close();
    };
  }, []);

  // Changing a filter tells the socket as well as reloading the list.
  function apply(e?: React.FormEvent) {
    e?.preventDefault();
    setApplied(filter);
    setHeld([]);
    if (wsRef.current?.readyState === WebSocket.OPEN) wsRef.current.send(JSON.stringify({ filter: wsFilter(filter) }));
  }

  function resume() {
    setRows((r) => [...held, ...r].slice(0, MAX_ROWS));
    setHeld([]);
    setPaused(false);
  }

  async function older() {
    if (!next) return;
    const r = await api.get<{ decisions: Decision[]; next: string | null }>(`/decisions${query({ ...filterQuery(applied), before: next })}`);
    setRows((x) => [...x, ...r.decisions]);
    setNext(r.next);
  }

  const set = (k: keyof Filter) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) => setFilter({ ...filter, [k]: e.target.value });
  return (
    <>
      <div className="page-head">
        <h1>Live decisions</h1>
        <div className="row">
          <span className={`badge ${status === "live" ? "ok" : status === "offline" ? "bad" : ""}`}>{status === "live" ? (paused ? "paused" : "live") : status}</span>
          {paused ? <button className="primary" onClick={resume}>Resume{held.length ? ` (${held.length} new)` : ""}</button> : <button onClick={() => setPaused(true)}>Pause</button>}
        </div>
      </div>
      <form className="filters" onSubmit={apply} aria-label="Filters">
        <select value={filter.verdict} onChange={set("verdict")} aria-label="Verdict">
          <option value="">any verdict</option><option>allow</option><option>deny</option><option>redact</option><option>sandbox</option><option>step_up</option>
        </select>
        <select value={filter.kind} onChange={set("kind")} aria-label="Kind">
          <option value="">any event</option><option value="tool_call_proposed">tool calls</option><option value="prompt">prompts</option><option value="tool_result">tool results</option><option value="model_call">model calls</option><option value="model_output">model output</option><option value="console_action">console changes</option><option value="payload_viewed">payload readings</option>
        </select>
        <input placeholder="tool (server/name)" value={filter.tool} onChange={set("tool")} />
        <input placeholder="person" value={filter.principal} onChange={set("principal")} />
        <input placeholder="rule" value={filter.rule} onChange={set("rule")} />
        <input placeholder="session" value={filter.session} onChange={set("session")} />
        <select value={filter.shadowed} onChange={set("shadowed")} aria-label="Shadow">
          <option value="">shadow or not</option><option value="true">only shadowed</option><option value="false">not shadowed</option>
        </select>
        <button className="primary">Apply</button>
        <button type="button" onClick={() => { setFilter(emptyFilter); setApplied(emptyFilter); if (wsRef.current?.readyState === WebSocket.OPEN) wsRef.current.send(JSON.stringify({ filter: {} })); }}>Clear</button>
      </form>
      <ErrorBox error={error} />
      {gap && <div className="banner warn">Some decisions may have been missed. <button className="link" onClick={() => refetch(applied)}>Refresh</button></div>}
      <table>
        <thead><tr><th>Time</th><th>Decision</th><th>What</th><th>Who</th><th>Rules</th><th>Latency</th></tr></thead>
        <tbody>
          {rows.map((d) => (
            <tr key={d.id} className={`click ${fresh.has(d.id) ? "new" : ""}`} onClick={() => setOpen(d.id)} tabIndex={0} onKeyDown={(e) => e.key === "Enter" && setOpen(d.id)}>
              <td><Time iso={d.at} /></td>
              <td><Verdict d={d} />{d.reason_code === "kill_switch" && <span className="badge bad">switch</span>}</td>
              <td><span className="muted">{d.kind}</span> <span className="mono">{d.tool ?? d.model ?? ""}</span>{d.reason_code && d.reason_code !== "approval_required" && <> <code>{d.reason_code}</code></>}</td>
              <td>{d.principal?.name ?? "–"}</td>
              <td className="mono">{d.rules_fired.join(", ")}</td>
              <td>{micros(d.latency_us)}</td>
            </tr>
          ))}
          {rows.length === 0 && <tr><td colSpan={6} className="muted">Nothing matches yet.</td></tr>}
        </tbody>
      </table>
      {next && <p><button onClick={older}>Older</button></p>}
      {open && <Drawer title="Decision" onClose={() => setOpen(null)}><DecisionDetail id={open} me={me} /></Drawer>}
    </>
  );
}

