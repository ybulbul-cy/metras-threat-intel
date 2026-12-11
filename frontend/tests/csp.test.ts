// @vitest-environment node
import { describe, expect, it } from "vitest";
import { NextRequest } from "next/server";
import { buildCsp, proxy } from "@/proxy";

describe("content security policy", () => {
  it("production policy allows scripts only by nonce and forbids framing, plugins and base rewrites", () => {
    const csp = buildCsp("abc", false);
    expect(csp).toContain("script-src 'self' 'nonce-abc' 'strict-dynamic'");
    expect(csp).not.toContain("unsafe-eval");
    expect(csp).not.toMatch(/script-src[^;]*unsafe-inline/);
    for (const d of ["frame-ancestors 'none'", "object-src 'none'", "base-uri 'none'", "connect-src 'self'"]) expect(csp).toContain(d);
  });
  it("each request gets a fresh nonce on both the response and the request seen by the renderer", () => {
    const a = proxy(new NextRequest("https://app.local/dashboard"));
    const b = proxy(new NextRequest("https://app.local/dashboard"));
    const na = /nonce-([A-Za-z0-9+/=]+)/.exec(a.headers.get("content-security-policy") ?? "")?.[1];
    const nb = /nonce-([A-Za-z0-9+/=]+)/.exec(b.headers.get("content-security-policy") ?? "")?.[1];
    expect(na).toBeTruthy();
    expect(na!.length).toBeGreaterThanOrEqual(24);
    expect(na).not.toBe(nb);
    expect(a.headers.get("x-middleware-request-x-nonce")).toBe(na);
  });
});
