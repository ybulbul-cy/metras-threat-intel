"use client";
import { useState, type FormEvent } from "react";
import { useI18n } from "@/i18n";
import type { Key } from "@/i18n/en";
import { api, idemKey } from "@/lib/api";
import { ResultView, type Analysis } from "./Result";
import { ErrorNote, Field } from "./ui";

const CONTEXTS = ["sms", "whatsapp", "email", "other"] as const;
const TERMINAL = new Set(["SUCCEEDED", "PARTIAL", "FAILED", "CANCELLED"]);

export async function pollAnalysis(id: string, sleep = (ms: number) => new Promise((r) => setTimeout(r, ms)),
  tries = 60): Promise<Analysis> {
  for (let i = 0; i < tries; i++) {
    const a = await api<Analysis>(`/v1/analyses/${encodeURIComponent(id)}`);
    if (TERMINAL.has(a.status)) return a;
    await sleep(500);
  }
  throw new Error("timeout");
}

export function AnalyzeForm() {
  const { t } = useI18n();
  const [kind, setKind] = useState<"text" | "url">("text");
  const [value, setValue] = useState("");
  const [context, setContext] = useState<(typeof CONTEXTS)[number]>("sms");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<Analysis | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null); setResult(null);
    try {
      const body = kind === "text" ? { text: value, context } : { url: value.trim() };
      const r = await api<{ analysis_id: string }>(`/v1/analyze/${kind}`, { method: "POST", body,
        headers: { "Idempotency-Key": idemKey() } });
      setResult(await pollAnalysis(r.analysis_id));
    } catch (err) { setError(err); } finally { setBusy(false); }
  }

  return (
    <>
      <form onSubmit={submit} aria-label={t("analyze.title")}>
        <fieldset>
          <legend>{t("analyze.kind")}</legend>
          <label><input type="radio" name="kind" checked={kind === "text"} onChange={() => setKind("text")} /> {t("analyze.text")}</label>{" "}
          <label><input type="radio" name="kind" checked={kind === "url"} onChange={() => setKind("url")} /> {t("analyze.url")}</label>
        </fieldset>
        {kind === "text" ? (
          <>
            <Field id="a-text" label={t("analyze.text")}>
              <textarea id="a-text" required maxLength={20000} rows={6} value={value} onChange={(e) => setValue(e.target.value)} />
            </Field>
            <Field id="a-ctx" label={t("analyze.context")}>
              <select id="a-ctx" value={context} onChange={(e) => setContext(e.target.value as typeof context)}>
                {CONTEXTS.map((c) => <option key={c} value={c}>{t(`context.${c}` as Key)}</option>)}
              </select>
            </Field>
          </>
        ) : (
          <Field id="a-url" label={t("analyze.url")}>
            <input id="a-url" required maxLength={2048} dir="ltr" value={value} onChange={(e) => setValue(e.target.value)} />
          </Field>
        )}
        <button type="submit" disabled={busy}>{busy ? t("analyze.running") : t("analyze.submit")}</button>
      </form>
      <div aria-live="polite">
        <ErrorNote error={error} />
        {result ? <ResultView a={result} /> : null}
      </div>
    </>
  );
}
