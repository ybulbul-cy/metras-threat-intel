"use client";
import { useI18n } from "@/i18n";
import type { Key } from "@/i18n/en";
import { RiskBadge } from "./ui";

type Bilingual = { ar?: string; en?: string };
export type Explanation = { category: string; evidence: string; explanation_ar?: string; explanation_en?: string };
export type Signal = { code?: string; type?: string; explanation?: Bilingual };
export type Analysis = {
  id: string; kind: "text" | "url"; status: string; created_at: string; error_code?: string | null;
  input?: { text?: string | null; context?: string };
  result?: { risk_level?: string; label?: string | null; risk_score?: number; score?: number | null;
    explanations?: Explanation[]; signals?: Signal[]; partial_reasons?: string[]; display_url?: string | null } | null;
};

/** Renders untrusted analysis content as text only (React escapes it); nothing here uses raw HTML. */
export function ResultView({ a }: { a: Analysis }) {
  const { t, lang } = useI18n();
  const r = a.result;
  if (!r) return <p role="status">{a.status}</p>;
  const label = r.label ? t(`label.${r.label}` as Key) : null;
  const urlSignals = a.kind === "url" && Array.isArray(r.signals) ? r.signals.filter((s) => s.code) : [];
  return (
    <section aria-labelledby={`res-${a.id}`} className="card">
      <h2 id={`res-${a.id}`}>{t("analyze.result")}</h2>
      <dl>
        <dt>{t("analyze.risk")}</dt><dd><RiskBadge level={r.risk_level} /></dd>
        {label ? <><dt>{t("analyze.label")}</dt><dd>{label}</dd></> : null}
        {r.display_url ? <><dt>{t("analyze.url")}</dt><dd dir="ltr"><code>{r.display_url}</code></dd></> : null}
      </dl>
      {r.partial_reasons && r.partial_reasons.length > 0 ? <p className="warn">{t("analyze.partial")}</p> : null}
      {r.explanations && r.explanations.length > 0 ? (
        <>
          <h3>{t("analyze.explanations")}</h3>
          <ul>{r.explanations.map((e, i) => (
            <li key={i}><q>{e.evidence}</q>: {lang === "ar" ? e.explanation_ar ?? e.category : e.explanation_en ?? e.category}</li>))}
          </ul>
        </>) : null}
      {urlSignals.length > 0 ? (
        <>
          <h3>{t("analyze.signals")}</h3>
          <ul>{urlSignals.map((s, i) => <li key={i}>{(lang === "ar" ? s.explanation?.ar : s.explanation?.en) ?? s.code}</li>)}</ul>
        </>) : null}
      <p className="muted">{t("analyze.disclaimer")}</p>
    </section>
  );
}
