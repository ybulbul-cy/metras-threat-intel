"use client";
import { useEffect, useState } from "react";
import { useI18n } from "@/i18n";
import { api } from "@/lib/api";
import { ErrorNote } from "./ui";

type Overview = {
  period: { days: number }; as_of: string; unavailable: string[];
  sections: {
    analyses?: { text: { total: number }; url: { total: number } };
    intelligence?: { reports: { total: number } };
    compliance?: { assessments: { total: number }; latest_final_report: { score_percent: number | null } | null };
    usage: { daily_quota: number; units_in_period: number };
    notifications: { unread: number };
  };
};

export function DashboardView({ data }: { data: Overview }) {
  const { t, lang } = useI18n();
  const s = data.sections;
  const n = (v: number | undefined) => (v === undefined ? "—" : v.toLocaleString(lang === "ar" ? "ar" : "en"));
  const score = s.compliance?.latest_final_report?.score_percent;
  const tiles: [string, string][] = [
    [t("dash.text"), n(s.analyses?.text.total)], [t("dash.url"), n(s.analyses?.url.total)],
    [t("dash.reports"), n(s.intelligence?.reports.total)], [t("dash.assessments"), n(s.compliance?.assessments.total)],
    [t("dash.usage"), n(s.usage.units_in_period)], [t("dash.unread"), n(s.notifications.unread)],
    [t("dash.latest_score"), score === undefined || score === null ? t("dash.none") : `${n(score)}%`],
  ];
  return (
    <>
      <p>{t("dash.period", { days: data.period.days })} · {t("dash.as_of", { time: new Date(data.as_of).toLocaleString(lang) })}</p>
      {data.unavailable.length > 0 ? <p className="warn">{t("dash.unavailable", { list: data.unavailable.join(", ") })}</p> : null}
      <ul className="tiles">{tiles.map(([k, v]) => <li key={k} className="card"><span>{k}</span><strong>{v}</strong></li>)}</ul>
      <p className="muted">{t("dash.quota", { n: n(s.usage.daily_quota) })}</p>
    </>
  );
}

export function Dashboard() {
  const [data, setData] = useState<Overview | null>(null);
  const [error, setError] = useState<unknown>(null);
  const { t } = useI18n();
  useEffect(() => { api<Overview>("/v1/dashboard/overview?days=7").then(setData, setError); }, []);
  if (error) return <ErrorNote error={error} />;
  return data ? <DashboardView data={data} /> : <p role="status">{t("common.loading")}</p>;
}
