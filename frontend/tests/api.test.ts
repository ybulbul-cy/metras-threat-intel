import { beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, api, getSession, idemKey, setSession } from "@/lib/api";

const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

beforeEach(() => setSession(null, null));

describe("api client", () => {
  it("refuses paths outside /v1/", async () => {
    await expect(api("https://evil.example/v1/x")).rejects.toThrow();
    await expect(api("/internal/v1/audit")).rejects.toThrow();
  });

  it("sends bearer and org headers, never credentials, and unwraps data", async () => {
    setSession("tok-1", "org-1");
    const f = vi.fn(async (_u: string, _i: RequestInit) => json(200, { success: true, data: { ok: 1 } }));
    vi.stubGlobal("fetch", f);
    expect(await api("/v1/account")).toEqual({ ok: 1 });
    const [url, init] = f.mock.calls[0];
    expect(url).toBe("/gw/v1/account");
    expect(init.credentials).toBe("omit");
    expect((init.headers as Record<string, string>).Authorization).toBe("Bearer tok-1");
    expect((init.headers as Record<string, string>)["X-Org-Id"]).toBe("org-1");
  });

  it("maps error envelopes to ApiError with the server code", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => json(422, { success: false, error: { code: "unsafe_destination", message: "no" } })));
    const err = await api("/v1/webhooks", { method: "POST", body: {} }).catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(422);
    expect(err.code).toBe("unsafe_destination");
  });

  it("refreshes once on 401 through the same-origin session route, then retries", async () => {
    setSession("old", "org-1");
    const f = vi.fn(async (url: string, init: RequestInit) => {
      if (url === "/api/session/refresh") {
        expect((init.headers as Record<string, string>)["X-Metras-CSRF"]).toBe("1");
        expect(init.credentials).toBe("same-origin");
        return json(200, { success: true, data: { access_token: "new" } });
      }
      const auth = (init.headers as Record<string, string>).Authorization;
      return auth === "Bearer new" ? json(200, { success: true, data: { n: 2 } }) : json(401, { error: { code: "unauthorized" } });
    });
    vi.stubGlobal("fetch", f);
    expect(await api("/v1/analyses")).toEqual({ n: 2 });
    expect(getSession().token).toBe("new");
    expect(f).toHaveBeenCalledTimes(3);
  });

  it("drops the session when refresh fails and surfaces 401", async () => {
    setSession("old", "org-1");
    vi.stubGlobal("fetch", vi.fn(async () => json(401, { error: { code: "unauthorized", message: "x" } })));
    const err = await api("/v1/analyses").catch((e) => e);
    expect(err.status).toBe(401);
    expect(getSession().token).toBeNull();
  });

  it("network failure becomes ApiError(0, network)", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError("failed"); }));
    const err = await api("/v1/account").catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.code).toBe("network");
  });

  it("idempotency keys are random UUIDs", () => {
    const a = idemKey(), b = idemKey();
    expect(a).toMatch(/^[0-9a-f-]{36}$/);
    expect(a).not.toBe(b);
  });
});
