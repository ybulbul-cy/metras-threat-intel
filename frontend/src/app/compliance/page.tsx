"use client";
import Link from "next/link";
import { useEffect, useState } from "react";
import { ErrorNote, Shell } from "@/components/ui";
import { useSignedIn } from "@/components/auth";
import { useI18n } from "@/i18n";
import type { Key } from "@/i18n/en";
import { api } from "@/lib/api";

type Fw = { id: string; code: string; version: string; title_ar: string; title_en: string; is_demo: boolean };
type Item = { id: string; title: string; state: string; framework: string; answered: number; total: number };

export default function CompliancePage() {
  const { t, lang } = useI18n();
  const signedIn = useSignedIn();
  const [fws, setFws] = useState<Fw[] | null>(null);
  const [items, setItems] = useState<Item[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  async function load() {
    try {
      const [f, a] = await Promise.all([api<{ items: Fw[] }>("/v1/compliance/frameworks"),
        api<{ items: Item[] }>("/v1/compliance/assessments")]);
      setFws(f.items); setItems(a.items);
    } catch (e) { setError(e); }
  }
  useEffect(() => { if (signedIn) void load(); }, [signedIn]); // eslint-disable-line react-hooks/exhaustive-deps
  async function start(fw: Fw) {
    setError(null);
    try {
      const title = `${fw.code} ${new Date().toISOString().slice(0, 10)}`;
      await api("/v1/compliance/assessments", { method: "POST", body: { framework_id: fw.id, title } });
      await load();
    } catch (e) { setError(e); }
  }
  return (
    <Shell title={t("comp.title")}>
      <p className="muted">{t("comp.disclaimer")}</p>
      <ErrorNote error={error} />
      <h2>{t("comp.frameworks")}</h2>
      {fws === null ? <p role="status">{t("common.loading")}</p> : (
        <ul>{fws.map((f) => (
          <li key={f.id}><bdi>{lang === "ar" ? f.title_ar : f.title_en}</bdi> <bdi dir="ltr">({f.code} {f.version})</bdi>
            {f.is_demo ? <> <span className="tag">{t("comp.demo")}</span></> : null}{" "}
            <button type="button" onClick={() => start(f)}>{t("comp.start")}</button></li>))}
        </ul>)}
      <h2>{t("comp.assessments")}</h2>
      {items === null ? null : (
        <ul>{items.map((a) => (
          <li key={a.id}><Link href={`/compliance/${a.id}`}>{a.title}</Link> · {t(`state.${a.state}` as Key)} ·{" "}
            {t("comp.progress", { a: a.answered, n: a.total })}</li>))}
        </ul>)}
    </Shell>
  );
}
