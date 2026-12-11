import { NextRequest, NextResponse } from "next/server";
import { callGateway, csrfOk, forbidden, withSession } from "@/lib/server-session";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  if (!csrfOk(req)) return forbidden();
  const body = await req.json().catch(() => ({}));
  const payload: Record<string, string> = { mfa_token: String(body.mfa_token ?? "") };
  if (body.code) payload.code = String(body.code);
  if (body.backup_code) payload.backup_code = String(body.backup_code);
  const { status, data } = await callGateway(req, "/v1/auth/2fa/verify", payload);
  if (status !== 200) return NextResponse.json(data, { status });
  return withSession(status, data);
}
