"use client";
import { AnalyzeForm } from "@/components/AnalyzeForm";
import { Shell } from "@/components/ui";
import { useI18n } from "@/i18n";
export default function Page() {
  const { t } = useI18n();
  return <Shell title={t("analyze.title")}><AnalyzeForm /></Shell>;
}
