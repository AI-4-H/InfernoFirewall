// Everything the app says to the gateway goes through here. The API key is the
// sign-in; it lives in sessionStorage so closing the tab signs out.

const KEY = "fw-console-key";

export function getKey(): string | null {
  try {
    return sessionStorage.getItem(KEY);
  } catch {
    return null;
  }
}

export function setKey(k: string | null) {
  try {
    if (k) sessionStorage.setItem(KEY, k);
    else sessionStorage.removeItem(KEY);
  } catch {
    /* storage can be unavailable; the session then lasts until reload */
  }
}

export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public body: any,
  ) {
    super(message);
  }
}

async function call<T>(base: string, method: string, path: string, body?: unknown): Promise<T> {
  const key = getKey();
  const res = await fetch(base + path, {
    method,
    headers: {
      ...(key ? { Authorization: `Bearer ${key}` } : {}),
      ...(body !== undefined ? { "Content-Type": "application/json" } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let data: any = null;
  try {
    data = await res.json();
  } catch {
    /* an empty or non-JSON body */
  }
  if (!res.ok) {
    const e = data?.error ?? {};
    if (res.status === 401) window.dispatchEvent(new Event("fw-signed-out"));
    throw new ApiError(res.status, e.code ?? "error", e.message ?? `request failed (${res.status})`, data);
  }
  return data as T;
}

export const api = {
  get: <T = any>(path: string) => call<T>("/console/api", "GET", path),
  post: <T = any>(path: string, body: unknown = {}) => call<T>("/console/api", "POST", path, body),
  put: <T = any>(path: string, body: unknown) => call<T>("/console/api", "PUT", path, body),
  del: <T = any>(path: string) => call<T>("/console/api", "DELETE", path),
};

/** The approvals API is the gateway's own (`/v1/approvals`), not the console's. */
export const approvals = {
  list: (state: string) => call<any>("", "GET", `/v1/approvals?state=${state}&limit=100`),
  decide: (id: string, verb: "approve" | "deny", note: string) =>
    call<any>("", "POST", `/v1/approvals/${id}/${verb}`, { note }),
};

/** The kill switch is the gateway's own too: pull, look, release. */
export const blocks = {
  list: (history: boolean) => call<any>("", "GET", `/v1/blocks${history ? "?history=true" : ""}`),
  pull: (b: { kind: string; target: string; reason: string }) =>
    call<any>("", "POST", "/v1/blocks", { target_kind: b.kind, target: b.target, reason: b.reason }),
  release: (id: string, note: string) => call<any>("", "POST", `/v1/blocks/${id}/release`, { note }),
};

export function query(params: Record<string, string | boolean | undefined>): string {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "") q.set(k, String(v));
  const s = q.toString();
  return s ? `?${s}` : "";
}

export function wsUrl(): string {
  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${location.host}/console/api/live`;
}
