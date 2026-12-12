"use client";
import { useEffect, useState, type FormEvent } from "react";
import { ErrorNote, Field, Shell } from "@/components/ui";
import { useSignedIn } from "@/components/auth";
import { useI18n } from "@/i18n";
import type { Key } from "@/i18n/en";
import { api, idemKey } from "@/lib/api";

type Ioc = { id: string; type: string; value: string; region: string; level: string; last_seen: string };
const TYPES = ["domain", "url", "ip", "email", "hash"] as const;
const LEVELS = ["low", "medium", "high", "critical"] as const;

export default function IntelPage() {
  const { t, lang } = useI18n();
  const signedIn = useSignedIn();
  const [items, setItems] = useState<Ioc[] | null>(null);
  const [q, setQ] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [rep, setRep] = useState({ type: "domain", value: "", region: "GLOBAL", level: "medium", note: "" });
  const [reported, setReported] = useState(false);
  const [repError, setRepError] = useState<unknown>(null);

  async function load(query: string) {
    setError(null);
    try {
      const path = query.trim().length >= 2
        ? `/v1/intelligence/iocs/search?${new URLSearchParams({ q: query.trim(), limit: "50" })}`
        : "/v1/intelligence/iocs?limit=50";
      setItems((await api<{ items: Ioc[] }>(path)).items);
    } catch (e) { setError(e); }
  }
  useEffect(() => { if (signedIn) void load(""); }, [signedIn]); // eslint-disable-line react-hooks/exhaustive-deps

  async function report(e: FormEvent) {
    e.preventDefault();
    setRepError(null); setReported(false);
    try {
      const body: Record<string, string> = { type: rep.type, value: rep.value.trim(), region: rep.region, level: rep.level };
      if (rep.note.trim()) body.note = rep.note.trim();
      await api("/v1/intelligence/iocs", { method: "POST", body, headers: { "Idempotency-Key": idemKey() } });
      setReported(true);
      setRep({ ...rep, value: "", note: "" });
    } catch (err) { setRepError(err); }
  }

  return (
    <Shell title={t("intel.title")}>
      <form role="search" onSubmit={(e) => { e.preventDefault(); void load(q); }}>
        <Field id="i-q" label={t("intel.search")}>
          <input id="i-q" type="search" dir="ltr" maxLength={300} value={q} onChange={(e) => setQ(e.target.value)} />
        </Field>
        <button type="submit">{t("intel.search_btn")}</button>
      </form>
      <ErrorNote error={error} />
      {items === null ? <p role="status">{t("common.loading")}</p> : items.length === 0 ? <p>{t("intel.empty")}</p> : (
        <table>
          <thead><tr><th scope="col">{t("intel.type")}</th><th scope="col">{t("intel.value")}</th>
            <th scope="col">{t("intel.level")}</th><th scope="col">{t("intel.region")}</th><th scope="col">{t("intel.last_seen")}</th></tr></thead>
          <tbody>{items.map((i) => (
            <tr key={i.id}><td>{i.type}</td><td dir="ltr"><code>{i.value}</code></td><td>{t(`risk.${i.level}` as Key)}</td>
              <td>{i.region}</td><td>{new Date(i.last_seen).toLocaleDateString(lang)}</td></tr>))}
          </tbody>
        </table>)}
      <section aria-labelledby="rep-h">
        <h2 id="rep-h">{t("intel.report")}</h2>
        <ErrorNote error={repError} />
        {reported ? <p role="status">{t("intel.reported")}</p> : null}
        <form onSubmit={report}>
          <Field id="r-type" label={t("intel.type")}>
            <select id="r-type" value={rep.type} onChange={(e) => setRep({ ...rep, type: e.target.value })}>
              {TYPES.map((x) => <option key={x} value={x}>{x}</option>)}</select></Field>
          <Field id="r-value" label={t("intel.value")}>
            <input id="r-value" required maxLength={2100} dir="ltr" value={rep.value} onChange={(e) => setRep({ ...rep, value: e.target.value })} /></Field>
          <Field id="r-level" label={t("intel.level")}>
            <select id="r-level" value={rep.level} onChange={(e) => setRep({ ...rep, level: e.target.value })}>
              {LEVELS.map((x) => <option key={x} value={x}>{t(`risk.${x}` as Key)}</option>)}</select></Field>
          <Field id="r-region" label={t("intel.region")} hint={t("intel.region_hint")}>
            <input id="r-region" required pattern="[A-Z]{2}|MENA|GLOBAL" dir="ltr" aria-describedby="r-region-hint" value={rep.region}
              onChange={(e) => setRep({ ...rep, region: e.target.value.toUpperCase() })} /></Field>
          <Field id="r-note" label={t("intel.note")}>
            <textarea id="r-note" maxLength={500} rows={2} value={rep.note} onChange={(e) => setRep({ ...rep, note: e.target.value })} /></Field>
          <button type="submit">{t("intel.report")}</button>
        </form>
      </section>
    </Shell>
  );
}
