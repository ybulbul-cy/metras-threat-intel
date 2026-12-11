import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import axe from "axe-core";
import type { ReactNode } from "react";
import { describe, expect, it, vi } from "vitest";

const replace = vi.fn();
vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace, push: replace }), usePathname: () => "/dashboard",
  useSearchParams: () => new URLSearchParams(), useParams: () => ({}),
}));
vi.mock("next/link", () => ({ default: ({ href, children, ...rest }: { href: string; children: ReactNode }) =>
  <a href={href} {...rest}>{children}</a> }));

import { AuthProvider } from "@/components/auth";
import { DashboardView } from "@/components/Dashboard";
import { LoginForm } from "@/components/LoginForm";
import { RegisterForm } from "@/components/RegisterForm";
import { ResultView, type Analysis } from "@/components/Result";
import { AnalyzeForm, pollAnalysis } from "@/components/AnalyzeForm";
import { I18nProvider, type Lang } from "@/i18n";
import { setSession } from "@/lib/api";
import { ar } from "@/i18n/ar";

const wrap = (ui: ReactNode, lang: Lang = "ar") => render(<I18nProvider initial={lang}><AuthProvider>{ui}</AuthProvider></I18nProvider>);
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const noSession = () => vi.stubGlobal("fetch", vi.fn(async () => json(401, { error: { code: "no_session" } })));

async function noViolations(el: Element) {
  const res = await axe.run(el, { rules: { "color-contrast": { enabled: false } } });
  expect(res.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.html).join(" | ")}`)).toEqual([]);
}

const XSS = `<img src=x onerror="window.__pwned=1"><script>window.__pwned=2</script>`;
const analysis: Analysis = {
  id: "a1", kind: "text", status: "PARTIAL", created_at: "2026-12-11T10:00:00Z",
  result: { risk_level: "high", label: "phishing", partial_reasons: ["model_not_accepted"],
    explanations: [{ category: "urgency", evidence: XSS, explanation_ar: "يضغط عليك للتصرف بسرعة", explanation_en: "Pushes you to act fast" }] },
};

describe("components", () => {
  it("ResultView renders untrusted evidence as text only, never as markup", async () => {
    noSession();
    const { container } = wrap(<ResultView a={analysis} />);
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    expect(container.textContent).toContain("<img src=x");
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
    expect(screen.getByText(ar["risk.high"])).toBeTruthy();
    expect(container.textContent).toContain("يضغط عليك للتصرف بسرعة");
    await noViolations(container);
  });

  it("ResultView in English shows the English explanation", () => {
    noSession();
    const { container } = wrap(<ResultView a={analysis} />, "en");
    expect(container.textContent).toContain("Pushes you to act fast");
    expect(container.textContent).toContain("High");
  });

  it("the provider sets lang and dir on <html> (RTL for Arabic)", async () => {
    noSession();
    wrap(<p>x</p>, "ar");
    await waitFor(() => expect(document.documentElement.dir).toBe("rtl"));
    expect(document.documentElement.lang).toBe("ar");
    wrap(<p>y</p>, "en");
    await waitFor(() => expect(document.documentElement.dir).toBe("ltr"));
  });

  it("login and register forms have labelled fields and no axe violations, in both languages", async () => {
    for (const lang of ["ar", "en"] as Lang[]) {
      noSession();
      const a = wrap(<LoginForm />, lang);
      expect(screen.getAllByLabelText(lang === "ar" ? ar["auth.email"] : "Email").length).toBeGreaterThan(0);
      await noViolations(a.container);
      a.unmount();
      const b = wrap(<RegisterForm />, lang);
      await noViolations(b.container);
      b.unmount();
    }
  });

  it("login with MFA posts the password, then the code, only to same-origin session routes", async () => {
    const calls: string[] = [];
    vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit) => {
      calls.push(url);
      if (url === "/api/session/refresh") return json(401, { error: { code: "no_session" } });
      if (url === "/api/session/login") {
        expect(JSON.parse(String(init.body))).toEqual({ email: "x@example.test", password: "pw-long-enough" }); // secret-scan: allow (test fixture)
        return json(200, { data: { mfa_required: true, mfa_token: "m1" } });
      }
      if (url === "/api/session/2fa") return json(200, { data: { access_token: "t1" } });
      if (url === "/gw/v1/account") return json(200, { data: { id: "u", email: "x@example.test", memberships: [{ org_id: "o", role: "owner" }] } });
      throw new Error(`unexpected ${url}`);
    }));
    wrap(<LoginForm />, "en");
    fireEvent.change(screen.getByLabelText("Email"), { target: { value: "x@example.test" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "pw-long-enough" } });
    await act(async () => { fireEvent.submit(screen.getByRole("form", { name: "Sign in" })); });
    const code = await screen.findByLabelText("Authentication code");
    fireEvent.change(code, { target: { value: "123456" } });
    await act(async () => { fireEvent.submit(screen.getByRole("form", { name: "Verify" })); });
    await waitFor(() => expect(replace).toHaveBeenCalledWith("/dashboard"));
    expect(calls.every((u) => u.startsWith("/api/session/") || u.startsWith("/gw/v1/"))).toBe(true);
  });

  it("wrong password shows the translated error in an alert", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => url === "/api/session/login"
      ? json(401, { error: { code: "invalid_credentials", message: "x" } }) : json(401, { error: { code: "no_session" } })));
    wrap(<LoginForm />, "ar");
    fireEvent.change(screen.getByLabelText(ar["auth.email"]), { target: { value: "x@example.test" } });
    fireEvent.change(screen.getByLabelText(ar["auth.password"]), { target: { value: "nope-nope-nope" } });
    await act(async () => { fireEvent.submit(screen.getByRole("form", { name: ar["auth.login"] })); });
    expect((await screen.findByRole("alert")).textContent).toBe(ar["err.invalid_credentials"]);
  });

  it("analyze sends an Idempotency-Key and polls until a terminal status", async () => {
    setSession("tok", "org");
    let polls = 0;
    const seen: RequestInit[] = [];
    vi.stubGlobal("fetch", vi.fn(async (url: string, init: RequestInit) => {
      if (url === "/api/session/refresh") return json(200, { data: { access_token: "tok" } });
      if (url === "/gw/v1/account") return json(200, { data: { id: "u", email: "e", memberships: [{ org_id: "org", role: "owner" }] } });
      if (url === "/gw/v1/analyze/text") { seen.push(init); return json(202, { data: { analysis_id: "a1", status: "QUEUED" } }); }
      if (url === "/gw/v1/analyses/a1") { polls++; return json(200, { data: polls < 2 ? { ...analysis, status: "RUNNING", result: null } : analysis }); }
      throw new Error(url);
    }));
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const { container } = wrap(<AnalyzeForm />, "en");
    fireEvent.change(screen.getByRole("textbox", { name: "Message text" }), { target: { value: "hello" } });
    await act(async () => { fireEvent.submit(screen.getByRole("form", { name: "Analyze" })); });
    await act(async () => { await vi.advanceTimersByTimeAsync(1500); });
    vi.useRealTimers();
    await waitFor(() => expect(container.textContent).toContain("Phishing"));
    const h = seen[0].headers as Record<string, string>;
    expect(h["Idempotency-Key"]).toMatch(/^[0-9a-f-]{36}$/);
    expect(JSON.parse(String(seen[0].body))).toEqual({ text: "hello", context: "sms" });
    await noViolations(container);
  });

  it("pollAnalysis gives up after the try limit", async () => {
    setSession("tok", "org");
    vi.stubGlobal("fetch", vi.fn(async () => json(200, { data: { ...analysis, status: "RUNNING" } })));
    await expect(pollAnalysis("a1", async () => undefined, 3)).rejects.toThrow("timeout");
  });

  it("dashboard shows the figures it is given, the unavailable sections, and passes axe", async () => {
    noSession();
    const { container } = wrap(<DashboardView data={{
      period: { days: 7 }, as_of: "2026-12-11T10:00:00Z", unavailable: ["compliance"],
      sections: { analyses: { text: { total: 12 }, url: { total: 3 } }, intelligence: { reports: { total: 1 } },
        usage: { daily_quota: 200, units_in_period: 15 }, notifications: { unread: 2 } } }} />, "en");
    expect(container.textContent).toContain("12");
    expect(container.textContent).toContain("Not available right now: compliance");
    await noViolations(container);
  });
});
