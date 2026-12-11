import { NextRequest, NextResponse } from "next/server";
import { COOKIE, callGateway, clearCookie, csrfOk, forbidden } from "@/lib/server-session";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  if (!csrfOk(req)) return forbidden();
  const refresh = req.cookies.get(COOKIE)?.value;
  if (refresh) await callGateway(req, "/v1/auth/logout", { refresh_token: refresh }).catch(() => null);
  return clearCookie(NextResponse.json({ data: { signed_out: true } }));
}
