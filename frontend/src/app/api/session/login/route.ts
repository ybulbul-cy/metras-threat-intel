import { NextRequest, NextResponse } from "next/server";
import { callGateway, csrfOk, forbidden, withSession } from "@/lib/server-session";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  if (!csrfOk(req)) return forbidden();
  const body = await req.json().catch(() => ({}));
  const { status, data } = await callGateway(req, "/v1/auth/login", { email: String(body.email ?? ""), password: String(body.password ?? "") });
  if (status !== 200) return NextResponse.json(data, { status });
  return withSession(status, data);
}
