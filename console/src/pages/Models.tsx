import { useState } from "react";
import { api } from "../api";
import type { Me } from "../types";
import { Confirm, ErrorBox, Json, Loading, Page, Time, shortHash, useLoad } from "../ui";

export function Models({ me }: { me: Me }) {
  const { data, error, loading, reload } = useLoad(() => api.get<any>("/models"), []);
  const [pick, setPick] = useState<any>(null);
  const [err, setErr] = useState<Error | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  if (loading && !data) return <Loading what="models" />;
  const models: any[] = data?.models ?? [];
  async function activate() {
    try {
      await api.post(`/models/${pick.id}/activate`);
      setPick(null);
      reload();
    } catch (e) {
      setErr(e as Error);
      setPick(null);
    }
  }
  return (
    <Page title="Detection models">
      <TimeLimit manage={me.roles.manage} />
      <p className="muted">Calibrated classifier artifacts. Thresholds shown are only the ones that met their target on held-out data; activating one takes effect on every gateway within seconds.</p>
      <ErrorBox error={error ?? err} />
      <table>
        <thead><tr><th>Name</th><th>Backend</th><th>SHA-256</th><th>Thresholds</th><th>Created</th><th>State</th><th /></tr></thead>
        <tbody>
          {models.map((m) => (
            <tr key={m.id}>
              <td>{m.name}</td><td>{m.backend}</td><td className="mono">{shortHash(m.sha256)}</td>
              <td className="mono">{Object.entries(m.thresholds ?? {}).map(([k, v]) => `${k} ${(v as number).toFixed(3)}`).join(" · ") || "none certified"}</td>
              <td>{m.created_by}</td>
              <td>{m.active ? <span className="badge ok">active{m.activated_by ? ` (by ${m.activated_by})` : ""}</span> : ""}</td>
              <td className="row">
                <button onClick={() => setOpen(open === m.id ? null : m.id)}>Calibration report</button>
                {me.roles.manage && !m.active && <button onClick={() => setPick(m)}>Activate</button>}
              </td>
            </tr>
          ))}
          {models.length === 0 && <tr><td colSpan={7} className="muted">None stored, so the default thresholds apply. Calibrate one with <code>fw model calibrate</code>.</td></tr>}
        </tbody>
      </table>
      <Habits manage={me.roles.manage} payload={me.roles.payload} />
      {open && <div className="card"><h2>Calibration report</h2><Json value={models.find((m) => m.id === open)?.calibration} /></div>}
      {pick && <Confirm title="Switch the detection model?" yes="Activate" onYes={activate} onNo={() => setPick(null)}>
        <p>Every gateway will score with <b>{pick.name}</b> (<span className="mono">{shortHash(pick.sha256)}</span>) and its thresholds. The change is recorded in the audit log.</p></Confirm>}
    </Page>
  );
}

type Limit = {
  timeout_ms: number | null;
  min_ms: number;
  max_ms: number;
  classifier: { model: string; default_ms: number; fail_closed: boolean } | null;
};

const ms = (n: number) => `${n.toLocaleString("en-US")} ms`;

// How long the gateway may take to score one text. Reading needs view; saving
// needs manage and is audited first.
function TimeLimit({ manage }: { manage: boolean }) {
  const { data, error, loading, reload } = useLoad<Limit>(() => api.get("/models/timeout"), []);
  const [draft, setDraft] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<Error | null>(null);
  const [saved, setSaved] = useState(false);

  if (loading && !data) return <Loading what="time limit" />;
  if (!data) return <ErrorBox error={error} />;
  const c = data.classifier;
  const text = draft ?? (data.timeout_ms === null ? "" : String(data.timeout_ms));
  const wanted = Number(text);
  const valid = text.trim() !== "" && Number.isInteger(wanted) && wanted >= data.min_ms && wanted <= data.max_ms;

  async function save(timeout_ms: number | null) {
    setBusy(true);
    setSaved(false);
    try {
      await api.put("/models/timeout", { timeout_ms });
      setDraft(null);
      setErr(null);
      setSaved(true);
      await reload();
    } catch (e) {
      setErr(e as Error);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      <div className="row">
        <strong>Time limit for scoring</strong>
        <span className="badge">
          {data.timeout_ms !== null ? ms(data.timeout_ms) : c ? `${ms(c.default_ms)} (gateway default)` : "gateway default"}
        </span>
      </div>
      <p className="muted">
        How long the model may take to read one message or tool result, waiting for its turn included. Long documents need more.{" "}
        {c && (c.fail_closed
          ? "When the time runs out, a request that offers tools is refused with an error that says to try again."
          : "When the time runs out, the pattern rules decide alone.")}
      </p>
      {c ? <p className="muted">Model on this gateway: <span className="mono">{c.model}</span></p>
        : <div className="banner">This gateway runs no model, only the pattern rules, so the limit has no effect.</div>}
      <ErrorBox error={err} />
      {saved && <div className="banner ok">Saved. Gateways apply it within 30 seconds.</div>}
      {manage && (
        <form className="row" style={{ alignItems: "flex-end" }} onSubmit={(e) => { e.preventDefault(); if (valid) save(wanted); }}>
          <label className="field" style={{ margin: 0 }}>
            <span>Milliseconds ({data.min_ms} to {data.max_ms})</span>
            <input
              type="number" min={data.min_ms} max={data.max_ms} step={1} value={text}
              placeholder={c ? String(c.default_ms) : ""}
              onChange={(e) => { setDraft(e.target.value); setSaved(false); }}
            />
          </label>
          <button type="submit" disabled={busy || !valid || wanted === data.timeout_ms}>Save</button>
          {data.timeout_ms !== null && <button type="button" disabled={busy} onClick={() => save(null)}>Use the gateway default</button>}
        </form>
      )}
    </div>
  );
}

const KINDS: Record<string, string> = { tool: "Tools", host: "Hosts", shape: "Call shapes" };

// What each language model behind the gateway usually proposes.
function Habits({ manage, payload }: { manage: boolean; payload: boolean }) {
  const { data, error, reload } = useLoad<any>(() => api.get("/models/habits"), []);
  const [forget, setForget] = useState<string | null>(null);
  const [err, setErr] = useState<Error | null>(null);
  const [whole, setWhole] = useState<any[] | null>(null);
  const all: any[] = whole ?? data?.habits ?? [];
  const names = [...new Set(all.map((h) => h.model as string))];
  async function yes() {
    try {
      await api.post("/models/habits/forget", { model: forget });
      setErr(null);
    } catch (e) {
      setErr(e as Error);
    }
    setForget(null);
    setWhole(null);
    reload();
  }
  async function showValues() {
    try {
      setWhole((await api.get<any>("/models/habits/values")).habits);
      setErr(null);
    } catch (e) {
      setErr(e as Error);
    }
  }
  return (
    <>
      <h2>What the models usually do</h2>
      <p className="muted">
        Which tools and hosts each language model proposes, and with what arguments (names and types, never values). After {data?.settled_after ?? "enough"} calls
        without anything new its habits count as known; from then on, something new is recorded as <code>model_drift</code>. It never blocks a call.
      </p>
      <ErrorBox error={error ?? err} />
      <table>
        <thead><tr><th>Model</th><th>What</th><th>Different</th><th>Calls</th><th>State</th><th /></tr></thead>
        <tbody>
          {names.flatMap((name) => all.filter((h) => h.model === name).map((h, i) => (
            <tr key={`${name} ${h.kind}`}>
              <td>{i === 0 ? name : ""}</td>
              <td>
                <details><summary>{KINDS[h.kind] ?? h.kind}</summary>
                  <ul className="mono">{h.latest.map((l: any, n: number) => <li key={l.value ?? n}>{l.value ?? (h.kind === "host" ? "a host" : "a shape")} <span className="muted">{l.seen}×, since <Time iso={l.first} /></span></li>)}</ul>
                </details>
              </td>
              <td>{h.values}</td><td>{h.calls}</td>
              <td>{!h.known ? "being learned" : h.drifted > 0 ? <span className="badge shadow">{h.drifted} new since known</span> : <span className="badge ok">known</span>}</td>
              <td>{manage && i === 0 && <button onClick={() => setForget(name)}>Learn again</button>}</td>
            </tr>
          )))}
          {names.length === 0 && <tr><td colSpan={6} className="muted">No model has proposed a tool call yet.</td></tr>}
        </tbody>
      </table>
      {whole ? <p className="muted">This reading of the hosts and call shapes was recorded in the audit log.</p>
        : all.some((h) => h.kind !== "tool") && (payload
          ? <p><button onClick={showValues}>Show the hosts and call shapes</button> <span className="muted">Reading them is recorded.</span></p>
          : <p className="muted">Reading which hosts and call shapes they are needs the payload-viewer role.</p>)}
      {forget && <Confirm title="Learn this model's habits again?" yes="Forget and learn again" onYes={yes} onNo={() => setForget(null)}>
        <p>What is known about <b>{forget}</b> is deleted. Do this after a planned change of the model. Until the habits are known again, nothing new is reported.</p></Confirm>}
    </>
  );
}
