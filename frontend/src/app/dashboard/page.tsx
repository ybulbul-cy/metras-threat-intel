"use client";
import { Dashboard } from "@/components/Dashboard";
import { Shell } from "@/components/ui";
import { useI18n } from "@/i18n";
export default function Page() {
  const { t } = useI18n();
  return <Shell title={t("dash.title")}><Dashboard /></Shell>;
}
