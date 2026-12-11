import { describe, expect, it } from "vitest";
import { ar } from "@/i18n/ar";
import { en } from "@/i18n/en";
import { DICTS, dirOf, translate } from "@/i18n";

describe("dictionaries", () => {
  it("Arabic and English have exactly the same keys and no empty strings", () => {
    expect(Object.keys(ar).sort()).toEqual(Object.keys(en).sort());
    for (const d of [ar, en]) for (const [k, v] of Object.entries(d)) expect(v.trim(), k).not.toBe("");
  });
  it("placeholders match between languages", () => {
    const vars = (s: string) => (s.match(/\{[a-z]+\}/g) ?? []).sort();
    for (const k of Object.keys(en) as (keyof typeof en)[]) expect(vars(ar[k]), k).toEqual(vars(en[k]));
  });
  it("Arabic strings are actually Arabic (except brand and technical names)", () => {
    const allowedLatin = new Set(["app.name", "lang.switch", "nav.webhooks", "hooks.title"]) // brand, the other language's name, and the term "Webhooks" kept in English;
    for (const [k, v] of Object.entries(ar)) {
      if (allowedLatin.has(k)) continue;
      expect(/[؀-ۿ]/.test(v), k).toBe(true);
    }
  });
  it("direction and substitution", () => {
    expect(dirOf("ar")).toBe("rtl");
    expect(dirOf("en")).toBe("ltr");
    expect(translate("en", "dash.period", { days: 7 })).toBe("Last 7 days (UTC)");
    expect(translate("ar", "comp.progress", { a: 3, n: 12 })).toContain("3");
    expect(Object.keys(DICTS)).toEqual(["ar", "en"]);
  });
});
