// Browser-side API client. The access token lives in memory only; the refresh token is an httpOnly cookie that
// only the same-origin session routes (/api/session/*) can use. All other calls go to /gw/v1/* (gateway rewrite).

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public details?: unknown) {
    super(message);
  }
}

type Session = { token: string | null; org: string | null };
const session: Session = { token: null, org: null };
const listeners = new Set<() => void>();

/** token undefined keeps the current token; org undefined keeps the current organization. */
export function setSession(token: string | null | undefined, org?: string | null) {
  if (token !== undefined) session.token = token;
  if (org !== undefined) session.org = org;
  listeners.forEach((fn) => fn());
}
export const getSession = (): Readonly<Session> => session;
export function onSession(fn: () => void) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

const CSRF = { "X-Metras-CSRF": "1" };

export async function sessionCall<T = any>(action: "login" | "2fa" | "refresh" | "logout", body?: unknown): Promise<T> {
  const r = await fetch(`/api/session/${action}`, {
    method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json", ...CSRF },
    body: body === undefined ? "{}" : JSON.stringify(body),
  });
  return unwrap<T>(r);
}

async function unwrap<T>(r: Response): Promise<T> {
  let payload: any = null;
  try {
    payload = await r.json();
  } catch {
    payload = null;
  }
  if (!r.ok) {
    const e = payload?.error ?? {};
    throw new ApiError(r.status, e.code ?? (r.status === 429 ? "rate_limited" : "error"), e.message ?? "error", e.details);
  }
  return (payload?.data ?? payload) as T;
}

export function idemKey(): string {
  return globalThis.crypto.randomUUID();
}

let refreshing: Promise<boolean> | null = null;
async function tryRefresh(): Promise<boolean> {
  refreshing ??= sessionCall<{ access_token: string }>("refresh")
    .then((d) => (setSession(d.access_token), true))
    .catch(() => (setSession(null), false))
    .finally(() => { refreshing = null; });
  return refreshing;
}

export async function api<T = any>(path: string, opts: { method?: string; body?: unknown; headers?: Record<string, string>;
  org?: boolean; raw?: BodyInit } = {}): Promise<T> {
  if (!path.startsWith("/v1/")) throw new Error("api path must start with /v1/");
  const send = () => {
    const h: Record<string, string> = { ...(opts.headers ?? {}) };
    if (session.token) h.Authorization = `Bearer ${session.token}`;
    if (opts.org !== false && session.org) h["X-Org-Id"] = session.org;
    let body: BodyInit | undefined = opts.raw;
    if (opts.body !== undefined) {
      h["Content-Type"] = "application/json";
      body = JSON.stringify(opts.body);
    }
    return fetch(`/gw${path}`, { method: opts.method ?? "GET", headers: h, body, credentials: "omit" });
  };
  let r: Response;
  try {
    r = await send();
    if (r.status === 401 && (await tryRefresh())) r = await send();
  } catch (e) {
    if (e instanceof ApiError) throw e;
    throw new ApiError(0, "network", "network");
  }
  return unwrap<T>(r);
}
