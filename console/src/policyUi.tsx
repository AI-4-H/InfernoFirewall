import { useState } from "react";
import { ApiError, api } from "./api";
import { Confirm, shortHash } from "./ui";

/** Both the policy editor and catalog shortcut use the server's activation guards. */
export function usePolicyActivation(onActivated: (hash: string) => void) {
  const [error, setError] = useState<Error | null>(null);
  const [busy, setBusy] = useState(false);
  const [guard, setGuard] = useState<{ hash: string; kind: "loosening" | "lockout" | "rollback"; body?: any } | null>(null);
  async function activate(hash: string, opts: { accept_loosening?: boolean; allow_lockout?: boolean } = {}, rollback = false) {
    setBusy(true);
    setError(null);
    try {
      const r = await api.post<{ activated: string }>(rollback ? "/policies/rollback" : `/policies/${hash}/activate`, opts);
      setGuard(null);
      onActivated(r.activated);
    } catch (e) {
      const ae = e as ApiError;
      if (ae.status === 409 && ae.code === "loosening") setGuard({ hash, kind: "loosening", body: ae.body });
      else if (ae.status === 409 && ae.code === "lockout") setGuard({ hash, kind: "lockout", body: ae.body });
      else setError(ae);
    } finally {
      setBusy(false);
    }
  }
  const confirmation = guard?.kind === "loosening" ? (
    <Confirm title={guard.body?.diff?.control_loosened > 0 ? "This gives someone more power over the firewall" : "This allows more than the active policy"} yes="Activate anyway" danger yesDisabled={busy}
      onYes={() => activate(guard.hash, { accept_loosening: true })} onNo={() => setGuard(null)}>
      <p>{guard.body?.error?.message}</p>
      <ul>{(guard.body?.diff?.loosening_examples ?? []).map((c: any, i: number) => <li key={i} className="mono">{changeLine(c)}</li>)}</ul>
    </Confirm>
  ) : guard?.kind === "lockout" ? (
    <Confirm title="You would lose console access" yes="Activate anyway" danger yesDisabled={busy}
      onYes={() => activate(guard.hash, { accept_loosening: true, allow_lockout: true })} onNo={() => setGuard(null)}>
      <p>After this bundle is active, your account could no longer manage policy here. Someone would have to install a new one from the command line.</p>
    </Confirm>
  ) : guard?.kind === "rollback" ? (
    <Confirm title="Roll back?" yes="Roll back" yesDisabled={busy} onYes={() => activate("", {}, true)} onNo={() => setGuard(null)}>
      <p>The previously active bundle becomes active again.</p>
    </Confirm>
  ) : null;
  return { activate, busy, error, confirmation, confirmRollback: () => setGuard({ hash: "", kind: "rollback" }) };
}

/** One request, in a line a person can read: a counterexample request. */
/** A change as words: the server's summary when it has one. */
export function changeLine(c: any): string {
  return c.summary || `${c.from} → ${c.to}: ${probeLine(c.example)}`;
}

function probeLine(p: any): string {
  const args = p.args && Object.keys(p.args).length ? ` with ${JSON.stringify(p.args)}` : "";
  const teams = p.principal_teams?.length ? ` in ${p.principal_teams.join(", ")}` : "";
  const f = p.facts ?? {};
  const facts = [f.taint?.length && `taint ${f.taint.join("/")}`, f.data_classes?.length && `data ${f.data_classes.join("/")}`].filter(Boolean).join(", ");
  return `${p.action} ${p.resource} as ${p.principal_kind}${teams}${args}${facts ? ` (${facts})` : ""}`;
}

export function PolicyReport({ report }: { report: any }) {
  const d = report.diff;
  return (
    <div className="card">
      <div className="row">
        <h2 style={{ margin: 0 }}>Check</h2>
        <span className={`badge ${report.ok ? "ok" : "bad"}`}>{report.ok ? "valid" : "not valid"}</span>
        <span className="muted">{report.policy_count} policies · {report.tool_count} tools · {report.model_count} models · <span className="mono">{shortHash(report.bundle_hash)}</span></span>
      </div>
      {report.problems.map((p: string, i: number) => <div key={i} className="banner error">{p}</div>)}
      {report.warnings.map((p: string, i: number) => <div key={i} className="banner warn">{p}</div>)}
      <h3>Guarantees that must always hold</h3>
      <ul>
        {report.invariants.map((r: any, i: number) => (
          <li key={i}>
            <span className={`badge ${r.holds ? "ok" : "bad"}`}>{r.holds ? "holds" : "violated"}</span> {r.invariant}
            <span className="muted"> — {r.method === "smt-proof" ? "proved" : "checked on every probed request (evidence, not proof)"}</span>
            {r.counterexample && <div className="mono">e.g. {probeLine(r.counterexample)}</div>}
          </li>
        ))}
      </ul>
      {d ? (
        <>
          <h3>Compared with the active policy</h3>
          <p>
            <span className="badge">{d.unchanged} unchanged</span>{" "}
            <span className={`badge ${d.loosened ? "bad" : ""}`}>{d.loosened} newly allowed</span>{" "}
            <span className="badge">{d.tightened} newly refused</span>{" "}
            <span className="muted">of {d.probes} probed requests</span>
          </p>
          {d.control_loosened > 0 && (
            <div className="banner error" role="alert">
              ⚠ {d.control_loosened} change{d.control_loosened > 1 ? "s give" : " gives"} someone more power over the firewall itself:
              approving held calls or a console role. Check these first.
            </div>
          )}
          {d.loosening_examples.length > 0 && <><b>Newly allowed — examples to review</b>
            <ul>{d.loosening_examples.map((c: any, i: number) => <li key={i} className="mono">{changeLine(c)}</li>)}</ul></>}
          {d.tightening_examples.length > 0 && <><b>Newly refused — examples</b>
            <ul>{d.tightening_examples.map((c: any, i: number) => <li key={i} className="mono">{changeLine(c)}</li>)}</ul></>}
          <p className="muted">Tool, model and output requests are compared, and so are who may approve held calls and who may use the console.</p>
        </>
      ) : <p className="muted">No active policy to compare with.</p>}
      <p className="muted">Analysis: {report.backend}, {report.probes} probes.</p>
    </div>
  );
}

