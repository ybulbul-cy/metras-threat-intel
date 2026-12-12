"use client";
import { useCallback, useEffect, useState } from "react";
import type { Analysis } from "@/components/Result";
import { ErrorNote, RiskBadge, Shell } from "@/components/ui";
import { useSignedIn } from "@/components/auth";
import { useI18n } from "@/i18n";
import type { Key } from "@/i18n/en";
import { api } from "@/lib/api";

type Page = { items: Analysis[]; next_cursor: string | null };

export default function HistoryPage() {
  const { t, lang } = useI18n();
  const signedIn = useSignedIn();
  const [items, setItems] = useState<Analysis[]>([]);
  const [cursor, setCursor] = useState<string | null>(null);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const load = useCallback(async (c: string | null) => {
    try {
      const q = new URLSearchParams({ limit: "20" });
      if (c) q.set("cursor", c);
      const p = await api<Page>(`/v1/analyses?${q}`);
      setItems((old) => (c ? [...old, ...p.items] : p.items));
      setCursor(p.next_cursor);
    } catch (e) { setError(e); } finally { setLoaded(true); }
  }, []);
  useEffect(() => { if (signedIn) void load(null); }, [load, signedIn]);
  return (
    <Shell title={t("history.title")}>
      <ErrorNote error={error} />
      {!loaded ? <p role="status">{t("common.loading")}</p> : items.length === 0 ? <p>{t("history.empty")}</p> : (
        <table>
          <thead><tr><th scope="col">{t("history.when")}</th><th scope="col">{t("history.kind")}</th>
            <th scope="col">{t("history.status")}</th><th scope="col">{t("history.risk")}</th></tr></thead>
          <tbody>{items.map((a) => (
            <tr key={a.id}>
              <td>{new Date(a.created_at).toLocaleString(lang)}</td>
              <td>{t(a.kind === "url" ? "analyze.url" : "analyze.text")}</td>
              <td>{t(`status.${a.status}` as Key)}</td>
              <td><RiskBadge level={a.result?.risk_level} /></td>
            </tr>))}
          </tbody>
        </table>)}
      {cursor ? <button type="button" onClick={() => load(cursor)}>{t("history.more")}</button> : null}
    </Shell>
  );
}
