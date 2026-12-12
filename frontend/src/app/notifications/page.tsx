"use client";
import { useEffect, useState } from "react";
import { ErrorNote, Shell } from "@/components/ui";
import { useSignedIn } from "@/components/auth";
import { useI18n } from "@/i18n";
import { api } from "@/lib/api";

type N = { id: string; severity: string; title_ar: string; title_en: string; created_at: string; read_at: string | null };

export default function NotificationsPage() {
  const { t, lang } = useI18n();
  const signedIn = useSignedIn();
  const [items, setItems] = useState<N[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const load = () => api<{ items: N[] }>("/v1/notifications?limit=50").then((d) => setItems(d.items), setError);
  useEffect(() => { if (signedIn) void load(); }, [signedIn]); // eslint-disable-line react-hooks/exhaustive-deps
  const mark = async (path: string) => {
    try { await api(path, { method: "POST", body: {} }); await load(); } catch (e) { setError(e); }
  };
  return (
    <Shell title={t("notif.title")}>
      <ErrorNote error={error} />
      {items === null ? <p role="status">{t("common.loading")}</p> : items.length === 0 ? <p>{t("notif.empty")}</p> : (
        <>
          <button type="button" onClick={() => mark("/v1/notifications/read-all")}>{t("notif.read_all")}</button>
          <ul>{items.map((n) => (
            <li key={n.id} className={n.read_at ? "muted" : undefined}>
              <span className={`badge sev-${n.severity}`}>{n.severity}</span> {lang === "ar" ? n.title_ar : n.title_en} ·{" "}
              <time dateTime={n.created_at}>{new Date(n.created_at).toLocaleString(lang)}</time>
              {n.read_at ? null : <> <button type="button" className="link"
                onClick={() => mark(`/v1/notifications/${encodeURIComponent(n.id)}/read`)}>{t("notif.read")}</button></>}
            </li>))}
          </ul>
        </>)}
    </Shell>
  );
}
