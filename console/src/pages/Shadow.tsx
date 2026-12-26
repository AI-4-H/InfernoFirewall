import { Fragment, useState } from "react";
import { api } from "../api";
import type { Me } from "../types";
import { Cedar, Confirm, ErrorBox, Loading, Page, Time, Verdict, useLoad } from "../ui";

const WINDOWS: [string, number][] = [["24 hours", 1], ["7 days", 7], ["30 days", 30]];

export function Shadow({ me, onChange }: { me: Me; onChange: () => void }) {
  const [days, setDays] = useState(7);
  const since = new Date(Date.now() - days * 86400000).toISOString();
  const mode = useLoad(() => api.get<any>("/mode"), [me.mode]);
  const report = useLoad(() => api.get<any>(`/shadow/report?since=${encodeURIComponent(since)}`), [days, me.mode]);
  const [switchTo, setSwitchTo] = useState<null | "shadow" | "enforce">(null);
  const [ack, setAck] = useState(false);
  const [err, setErr] = useState<Error | null>(null);
  const [open, setOpen] = useState<string | null>(null);

  async function change() {
    try {
      await api.put("/mode", { mode: switchTo, acknowledge_shadow: ack });
      setSwitchTo(null);
      setAck(false);
      setErr(null);
      onChange();
      mode.reload();
      report.reload();
    } catch (e) {
      setErr(e as Error);
      setSwitchTo(null);
    }
  }
  const r = report.data;
  return (
    <Page title="Shadow mode">
      <div className="card">
        <div className="row">
          <h2 style={{ margin: 0 }}>This tenant is {me.mode === "shadow" ? "in shadow mode" : "enforcing"}</h2>
          <span className={`badge ${me.mode === "shadow" ? "shadow" : "ok"}`}>{me.mode}</span>
          {me.roles.manage && (me.mode === "enforce"
            ? <button onClick={() => setSwitchTo("shadow")}>Switch to shadow…</button>
            : <button className="primary" onClick={() => setSwitchTo("enforce")}>Switch to enforce…</button>)}
        </div>
        <p className="muted">
          In shadow mode, a call that policy would deny or hold goes through, and the record says what would have happened. Use it to try a policy on real traffic, read
          the report below, then switch to enforce. Things that are not a policy opinion (no policy active, unknown tool, invalid arguments, budgets, degraded mode, audit trouble) are still refused.
        </p>
      </div>
      <ErrorBox error={mode.error ?? report.error ?? err} />
      <div className="page-head"><h2>What it would have refused</h2>
        <div className="row">{WINDOWS.map(([l, d]) => <button key={d} className={d === days ? "primary" : ""} onClick={() => setDays(d)}>{l}</button>)}</div></div>
      {report.loading && !r ? <Loading what="report" /> : r && (
        <>
          <div className="grid cols-3">
            <div className="card"><div className="stat">{r.decisions_in_window}</div><div className="muted">decisions in the window</div></div>
            <div className="card"><div className="stat">{r.would_deny}</div><div className="muted">would have been denied</div></div>
            <div className="card"><div className="stat">{r.would_hold}</div><div className="muted">would have been held for approval</div></div>
          </div>
          <h3>By rule</h3>
          <table>
            <thead><tr><th>Rule</th><th>Would be</th><th>Decisions</th><th>Sessions</th><th>Last</th><th /></tr></thead>
            <tbody>
              {r.by_rule.map((g: any) => (
                <Fragment key={g.rule + g.would_be}>
                  <tr>
                    <td className="mono">{g.rule}</td>
                    <td><span className={`badge v-${g.would_be === "step_up" ? "held" : g.would_be}`}>{g.would_be === "step_up" ? "held" : g.would_be}</span></td>
                    <td>{g.decisions}</td><td>{g.sessions}</td><td><Time iso={new Date(g.last_us / 1000).toISOString()} /></td>
                    <td>{g.policy && <button className="link" onClick={() => setOpen(open === g.rule + g.would_be ? null : g.rule + g.would_be)}>policy</button>}</td>
                  </tr>
                  {open === g.rule + g.would_be && <tr><td colSpan={6}><Cedar text={g.policy} /></td></tr>}
                </Fragment>
              ))}
              {r.by_rule.length === 0 && <tr><td colSpan={6} className="muted">Nothing was shadowed in this window.</td></tr>}
            </tbody>
          </table>
          {r.by_tool.length > 0 && (
            <>
              <h3>By tool</h3>
              <table>
                <thead><tr><th>Tool</th><th>Would be</th><th>Decisions</th></tr></thead>
                <tbody>{r.by_tool.map((t: any, i: number) => <tr key={i}><td className="mono">{t.tool ?? "–"}</td><td>{t.would_be === "step_up" ? "held" : t.would_be}</td><td>{t.decisions}</td></tr>)}</tbody>
              </table>
            </>
          )}
          {r.examples.length > 0 && (
            <>
              <h3>Latest examples</h3>
              <table>
                <thead><tr><th>Time</th><th>Decision</th><th>Tool</th><th>Who</th><th /></tr></thead>
                <tbody>{r.examples.map((d: any) => (
                  <tr key={d.id}><td><Time iso={d.at} /></td><td><Verdict d={d} /></td><td className="mono">{d.tool}</td><td>{d.principal?.name}</td>
                    <td><a href={`#/session/${encodeURIComponent(d.session)}`}>session</a></td></tr>
                ))}</tbody>
              </table>
            </>
          )}
        </>
      )}
      {switchTo === "shadow" && (
        <Confirm title="Turn shadow mode on?" yes="Turn on shadow mode" yesDisabled={!ack} onYes={change} onNo={() => { setSwitchTo(null); setAck(false); }}>
          <div className="banner warn">While shadow mode is on, calls that policy refuses are <b>let through</b>, including the built-in guard rails (secrets to external sinks, injection-suspected calls, unreviewed tools, held irreversible actions).</div>
          <label className="checks"><input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} /> I understand, and this tenant's traffic is safe to run this way.</label>
        </Confirm>
      )}
      {switchTo === "enforce" && (
        <Confirm title="Switch to enforcing?" yes="Enforce" onYes={change} onNo={() => setSwitchTo(null)}>
          <p>From now on, refusals and holds are real. {r ? `In the last ${days === 1 ? "24 hours" : days + " days"}, ${r.would_deny} call(s) would have been denied and ${r.would_hold} held.` : ""}</p>
        </Confirm>
      )}
    </Page>
  );
}
