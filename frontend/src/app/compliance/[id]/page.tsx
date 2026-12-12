"use client";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import { ErrorNote, Shell } from "@/components/ui";
import { useSignedIn } from "@/components/auth";
import { useI18n } from "@/i18n";
import type { Key } from "@/i18n/en";
import { api } from "@/lib/api";

const STATUSES = ["compliant", "partial", "non_compliant", "not_applicable"] as const;
type Control = { control_code: string; domain: string; question_ar: string; question_en: string; guidance_ar: string;
  guidance_en: string; answer: { status: string; comment: string | null } | null };
type Assessment = { id: string; title: string; state: string; version: number; framework: { code: string; is_demo: boolean };
  progress: { answered: number; total: number }; controls: Control[] };
type Report = { version: number; final: boolean; hash_verified: boolean; content: { score_percent: number | null;
  gaps: { control_code: string; status: string; question_ar: string; question_en: string; recommendation_ar: string;
    recommendation_en: string }[]; disclaimer_ar: string; disclaimer_en: string } };

export default function AssessmentPage() {
  const { t, lang } = useI18n();
  const signedIn = useSignedIn();
  const { id } = useParams<{ id: string }>();
  const [a, setA] = useState<Assessment | null>(null);
  const [draft, setDraft] = useState<Record<string, string>>({});
  const [report, setReport] = useState<Report | null>(null);
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const base = `/v1/compliance/assessments/${encodeURIComponent(id)}`;

  async function load() {
    try {
      const x = await api<Assessment>(base);
      setA(x);
      setDraft(Object.fromEntries(x.controls.filter((c) => c.answer).map((c) => [c.control_code, c.answer!.status])));
    } catch (e) { setError(e); }
  }
  useEffect(() => { if (signedIn) void load(); }, [id, signedIn]); // eslint-disable-line react-hooks/exhaustive-deps

  async function act(fn: () => Promise<void>) {
    setError(null); setNote(null);
    try { await fn(); } catch (e) { setError(e); }
  }
  const save = () => act(async () => {
    const answers = Object.entries(draft).map(([control_code, status]) => ({ control_code, status }));
    if (!a || answers.length === 0) return;
    await api(`${base}/answers`, { method: "POST", body: { answers, expected_version: a.version } });
    await load(); setNote(t("comp.saved"));
  });
  const showReport = (version: number) => api<Report>(`${base}/reports/${version}`).then(setReport);
  const generate = () => act(async () => {
    const r = await api<{ version: number }>(`${base}/generate-report`, { method: "POST", body: {} });
    await showReport(r.version);
  });
  const complete = () => act(async () => {
    if (!a) return;
    const r = await api<{ report: { version: number } }>(`${base}/complete`, { method: "POST", body: { expected_version: a.version } });
    await load(); await showReport(r.report.version); setNote(t("comp.completed"));
  });

  if (!a) return <Shell title={t("comp.title")}><ErrorNote error={error} />{error ? null : <p role="status">{t("common.loading")}</p>}</Shell>;
  const locked = a.state === "COMPLETED";
  return (
    <Shell title={a.title}>
      <p>{t(`state.${a.state}` as Key)} · {t("comp.progress", { a: a.progress.answered, n: a.progress.total })}
        {a.framework.is_demo ? <> · <span className="tag">{t("comp.demo")}</span></> : null}</p>
      <ErrorNote error={error} />
      {note ? <p role="status">{note}</p> : null}
      <form onSubmit={(e) => { e.preventDefault(); void save(); }}>
        {a.controls.map((c) => (
          <fieldset key={c.control_code} disabled={locked}>
            <legend><span dir="ltr">{c.control_code}</span> {lang === "ar" ? c.question_ar : c.question_en}</legend>
            <p className="muted">{lang === "ar" ? c.guidance_ar : c.guidance_en}</p>
            {STATUSES.map((s) => (
              <label key={s}><input type="radio" name={c.control_code} value={s} checked={draft[c.control_code] === s}
                onChange={() => setDraft({ ...draft, [c.control_code]: s })} /> {t(`comp.status.${s}` as Key)} </label>))}
          </fieldset>))}
        {locked ? null : <button type="submit">{t("comp.save")}</button>}
      </form>
      <p>
        <button type="button" onClick={generate}>{t("comp.report")}</button>{" "}
        {locked ? null : <button type="button" onClick={complete}>{t("comp.complete")}</button>}
      </p>
      {report ? (
        <section aria-labelledby="rep-h" className="card">
          <h2 id="rep-h">{t("comp.report_title")} v{report.version}{report.final ? ` · ${t("comp.final")}` : ""}</h2>
          <p>{t("comp.score")}: <strong>{report.content.score_percent === null ? "—" : `${report.content.score_percent}%`}</strong></p>
          {report.hash_verified ? null : <p className="error" role="alert">{t("comp.hash_bad")}</p>}
          <h3>{t("comp.gaps")}</h3>
          <ul>{report.content.gaps.map((g) => (
            <li key={g.control_code}><span dir="ltr">{g.control_code}</span> ({t(`comp.status.${g.status}` as Key)}):{" "}
              {lang === "ar" ? g.recommendation_ar : g.recommendation_en}</li>))}
          </ul>
          <p className="muted">{lang === "ar" ? report.content.disclaimer_ar : report.content.disclaimer_en}</p>
        </section>) : null}
    </Shell>
  );
}
