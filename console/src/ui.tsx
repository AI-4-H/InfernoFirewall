import { ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { ApiError } from "./api";
import type { Decision } from "./types";

/** Load something, and load it again on demand. */
export function useLoad<T>(fn: () => Promise<T>, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [loading, setLoading] = useState(true);
  const fnRef = useRef(fn);
  fnRef.current = fn;
  const reload = useCallback(async () => {
    setLoading(true);
    try {
      setData(await fnRef.current());
      setError(null);
    } catch (e) {
      setError(e instanceof ApiError ? e : new ApiError(0, "error", String(e), null));
    } finally {
      setLoading(false);
    }
  }, []);
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => void reload(), deps);
  return { data, error, loading, reload };
}

export function ErrorBox({ error }: { error: Error | null | string }) {
  if (!error) return null;
  const msg = typeof error === "string" ? error : error.message;
  const code = error instanceof ApiError ? error.code : "";
  return (
    <div className="banner error" role="alert">
      {msg} {code && <code>{code}</code>}
    </div>
  );
}

export function Loading({ what }: { what: string }) {
  return <p className="loading" role="status"><span className="spinner" aria-hidden="true" />Loading {what}…</p>;
}

const ICONS = {
  shield: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z",
  flame: "M12 2c4 5.5 7 8.5 7 13a7 7 0 1 1-14 0c0-3.2 1.6-5.8 3.6-8.4.4 2.2 1.2 3.6 2.2 4.6-.8-3.4-.8-6.4.2-9.2z",
  live: "M22 12h-4l-3 9L9 3l-3 9H2",
  approvals: "M22 11.08V12a10 10 0 1 1-5.93-9.14M22 4 12 14.01l-3-3",
  policies: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8zM14 2v6h6M16 13H8M16 17H8",
  tools: "M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z",
  users: "M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2M9 11a4 4 0 1 0 0-8 4 4 0 0 0 0 8M22 21v-2a4 4 0 0 0-3-3.87M16 3.13a4 4 0 0 1 0 7.75",
  providers: "M4 4h16a2 2 0 0 1 2 2v2a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM4 14h16a2 2 0 0 1 2 2v2a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-2a2 2 0 0 1 2-2zM6 7h.01M6 17h.01",
  models: "M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.35-4.35",
  shadow: "M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8zM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z",
  metrics: "M18 20V10M12 20V4M6 20v-6",
  usage: "M21.21 15.89A10 10 0 1 1 8 2.83M22 12A10 10 0 0 0 12 2v10z",
  exports: "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M17 8l-5-5-5 5M12 3v12",
  filters: "M22 3H2l8 9.46V19l4 2v-8.54L22 3z",
  health: "M20.84 4.61a5.5 5.5 0 0 0-7.78 0L12 5.67l-1.06-1.06a5.5 5.5 0 0 0-7.78 7.78l1.06 1.06L12 21.23l7.78-7.78 1.06-1.06a5.5 5.5 0 0 0 0-7.78z",
  blocks: "M18.36 6.64A9 9 0 1 1 5.64 6.64M12 2v10",
  sun: "M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42",
  moon: "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z",
  signout: "M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9",
  close: "M18 6 6 18M6 6l12 12",
} as const;

export type IconName = keyof typeof ICONS;

/** A decorative line icon; the control it sits in carries the name. */
export function Icon({ name }: { name: IconName }) {
  return (
    <svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={ICONS[name]} />
    </svg>
  );
}

export function Page({ title, children, actions }: { title: string; children: ReactNode; actions?: ReactNode }) {
  return (
    <section>
      <div className="page-head">
        <h1>{title}</h1>
        <div className="row">{actions}</div>
      </div>
      {children}
    </section>
  );
}

export function Verdict({ d }: { d: Pick<Decision, "verdict" | "reason_code" | "shadow"> }) {
  const held = d.reason_code === "approval_required";
  const label = held ? "held" : d.verdict;
  return (
    <span className="verdicts">
      <span className={`badge v-${held ? "held" : d.verdict}`}>{label}</span>
      {d.shadow && <span className="badge shadow" title={d.shadow.message}>shadow: would {d.shadow.would_be === "step_up" ? "hold" : d.shadow.would_be}</span>}
    </span>
  );
}

export function Time({ iso }: { iso: string }) {
  const d = new Date(iso);
  return <time dateTime={iso} title={iso}>{d.toLocaleTimeString()} <span className="muted">{d.toLocaleDateString()}</span></time>;
}

export function Cedar({ text }: { text: string }) {
  return <pre className="code">{text}</pre>;
}

export function Json({ value }: { value: unknown }) {
  return <pre className="code">{JSON.stringify(value, null, 2)}</pre>;
}

export function Drawer({ title, onClose, children }: { title: string; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);
  return (
    <div className="drawer-wrap">
      <div className="scrim" onClick={onClose} />
      <aside className="drawer" role="dialog" aria-label={title}>
        <div className="page-head">
          <h2>{title}</h2>
          <button className="icon" onClick={onClose} aria-label="Close" title="Close (Esc)"><Icon name="close" /></button>
        </div>
        {children}
      </aside>
    </div>
  );
}

/** A yes/no question that must be answered before something risky happens. */
export function Confirm(props: {
  title: string;
  children: ReactNode;
  yes: string;
  danger?: boolean;
  yesDisabled?: boolean;
  onYes: () => void;
  onNo: () => void;
}) {
  return (
    <div className="drawer-wrap">
      <div className="scrim" onClick={props.onNo} />
      <div className="modal" role="alertdialog" aria-label={props.title}>
        <h2>{props.title}</h2>
        {props.children}
        <div className="row end">
          <button onClick={props.onNo}>Cancel</button>
          <button className={props.danger ? "danger" : "primary"} disabled={props.yesDisabled} onClick={props.onYes}>{props.yes}</button>
        </div>
      </div>
    </div>
  );
}

export function Field({ label, help, children }: { label: string; help?: string; children: ReactNode }) {
  return (
    <label className="field">
      <span>{label}</span>
      {children}
      {help && <small className="muted">{help}</small>}
    </label>
  );
}

export function micros(us: number | null | undefined): string {
  if (us == null) return "–";
  return us >= 1000 ? `${(us / 1000).toFixed(1)} ms` : `${us} µs`;
}

export function shortHash(h: string | null | undefined): string {
  return h ? h.slice(0, 10) : "–";
}

export function useHash(): string {
  const [h, setH] = useState(location.hash || "#/live");
  useEffect(() => {
    const f = () => setH(location.hash || "#/live");
    window.addEventListener("hashchange", f);
    return () => window.removeEventListener("hashchange", f);
  }, []);
  return h;
}
