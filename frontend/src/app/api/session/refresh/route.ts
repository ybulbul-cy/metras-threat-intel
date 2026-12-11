import { NextRequest, NextResponse } from "next/server";
import { COOKIE, callGateway, clearCookie, csrfOk, forbidden, withSession } from "@/lib/server-session";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  if (!csrfOk(req)) return forbidden();
  const refresh = req.cookies.get(COOKIE)?.value;
  if (!refresh) return NextResponse.json({ error: { code: "no_session", message: "Not signed in" } }, { status: 401 });
  const { status, data } = await callGateway(req, "/v1/auth/refresh", { refresh_token: refresh });
  if (status !== 200) return clearCookie(NextResponse.json(data, { status }));
  return withSession(status, data);
}
