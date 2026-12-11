// @vitest-environment node
import { describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import { COOKIE, clearCookie, csrfOk, withSession } from "@/lib/server-session";

const req = (headers: Record<string, string>) => new NextRequest("https://app.local/api/session/login", { method: "POST", headers });

describe("BFF session helpers", () => {
  it("CSRF: needs the custom header and a same-host Origin", () => {
    expect(csrfOk(req({ host: "app.local" }))).toBe(false);
    expect(csrfOk(req({ host: "app.local", "x-metras-csrf": "1" }))).toBe(true);
    expect(csrfOk(req({ host: "app.local", "x-metras-csrf": "1", origin: "https://app.local" }))).toBe(true);
    expect(csrfOk(req({ host: "app.local", "x-metras-csrf": "1", origin: "https://evil.example" }))).toBe(false);
    expect(csrfOk(req({ host: "app.local", "x-metras-csrf": "1", origin: "null" }))).toBe(false);
  });

  it("moves the refresh token into an httpOnly SameSite=Strict __Host- cookie and out of the body", async () => {
    expect(COOKIE).toBe("__Host-mtr_rt");
    const res = withSession(200, { success: true, data: { access_token: "a", refresh_token: "r-secret", expires_in: 900 } });
    const body = await res.json();
    expect(body.data.refresh_token).toBeUndefined();
    expect(body.data.access_token).toBe("a");
    expect(JSON.stringify(body)).not.toContain("r-secret");
    const set = res.headers.get("set-cookie") ?? "";
    expect(set).toContain(`${COOKIE}=r-secret`);
    expect(set.toLowerCase()).toContain("httponly");
    expect(set.toLowerCase()).toContain("secure");
    expect(set.toLowerCase()).toContain("samesite=strict");
    expect(set).toContain("Path=/");
  });

  it("clearCookie expires the cookie", () => {
    const set = clearCookie(withSession(200, { data: {} })).headers.get("set-cookie") ?? "";
    expect(set).toMatch(/Max-Age=0/i);
  });
});
