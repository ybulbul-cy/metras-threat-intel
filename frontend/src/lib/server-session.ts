// Server-only helpers for the session routes (backend-for-frontend). Never imported by client components.
import { NextRequest, NextResponse } from "next/server";

export const SECURE = process.env.METRAS_COOKIE_SECURE !== "false";
export const COOKIE = SECURE ? "__Host-mtr_rt" : "mtr_rt";
const MAX_AGE = 60 * 60 * 24 * 14;

export function gatewayUrl(): string {
  const g = process.env.METRAS_GATEWAY_URL;
  if (!g) throw new Error("METRAS_GATEWAY_URL is not set");
  return g.replace(/\/$/, "");
}

/** Same-origin check: the custom header cannot be sent cross-site without a CORS preflight we never allow. */
export function csrfOk(req: NextRequest): boolean {
  if (req.headers.get("x-metras-csrf") !== "1") return false;
  const origin = req.headers.get("origin");
  if (!origin) return true;
  try {
    return new URL(origin).host === req.headers.get("host");
  } catch {
    return false;
  }
}

export async function callGateway(req: NextRequest, path: string, body: unknown, token?: string) {
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  // X-Forwarded-For is passed on only when one trusted reverse proxy sits in front of this server
  // (METRAS_TRUST_PROXY=1); then its last entry is the address that proxy saw. Earlier entries are client-chosen.
  if (process.env.METRAS_TRUST_PROXY === "1") {
    const last = (req.headers.get("x-forwarded-for") ?? "").split(",").map((x) => x.trim()).filter(Boolean).pop();
    if (last) headers["X-Forwarded-For"] = last;
  }
  if (token) headers.Authorization = `Bearer ${token}`;
  const r = await fetch(gatewayUrl() + path, { method: "POST", headers, body: JSON.stringify(body), cache: "no-store" });
  let data: any = null;
  try {
    data = await r.json();
  } catch {
    data = null;
  }
  return { status: r.status, data };
}

export function withSession(status: number, data: any): NextResponse {
  const inner = data?.data ?? {};
  const refresh = inner.refresh_token as string | undefined;
  const out = { ...data, data: { ...inner } };
  delete out.data.refresh_token;
  const res = NextResponse.json(out, { status });
  if (refresh) {
    res.cookies.set(COOKIE, refresh, { httpOnly: true, secure: SECURE, sameSite: "strict", path: "/", maxAge: MAX_AGE });
  }
  return res;
}

export function forbidden(): NextResponse {
  return NextResponse.json({ error: { code: "csrf_refused", message: "Request refused" } }, { status: 403 });
}

export function clearCookie(res: NextResponse): NextResponse {
  res.cookies.set(COOKIE, "", { httpOnly: true, secure: SECURE, sameSite: "strict", path: "/", maxAge: 0 });
  return res;
}
