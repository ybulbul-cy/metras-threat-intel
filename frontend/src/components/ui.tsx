"use client";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, type ReactNode } from "react";
import { useI18n } from "@/i18n";
import type { Key } from "@/i18n/en";
import { ApiError } from "@/lib/api";
import { useAuth } from "./auth";

const NAV: [string, Key][] = [["/dashboard", "nav.dashboard"], ["/analyze", "nav.analyze"], ["/history", "nav.history"],
  ["/intelligence", "nav.intel"], ["/compliance", "nav.compliance"], ["/notifications", "nav.notifications"],
  ["/settings/webhooks", "nav.webhooks"]];

export function LangSwitch() {
  const { t, lang, setLang } = useI18n();
  return <button type="button" className="link" onClick={() => setLang(lang === "ar" ? "en" : "ar")}
    lang={lang === "ar" ? "en" : "ar"}>{t("lang.switch")}</button>;
}

export function Shell({ children, title }: { children: ReactNode; title: string }) {
  const { t } = useI18n();
  const { ready, account, signOut } = useAuth();
  const router = useRouter();
  const path = usePathname();
  useEffect(() => {
    if (ready && !account) router.replace("/login");
  }, [ready, account, router]);
  if (!ready || !account) return <main id="main"><p role="status">{t("common.loading")}</p></main>;
  return (
    <>
      <a className="skip" href="#main">{title}</a>
      <header className="top">
        <strong>{t("app.name")}</strong>
        <nav aria-label={t("nav.main")}>
          <ul>{NAV.map(([href, key]) => (
            <li key={href}><Link href={href} aria-current={path === href ? "page" : undefined}>{t(key)}</Link></li>))}
          </ul>
        </nav>
        <LangSwitch />
        <button type="button" className="link" onClick={async () => { await signOut(); router.replace("/login"); }}>
          {t("nav.logout")}</button>
      </header>
      <main id="main"><h1>{title}</h1>{children}</main>
    </>
  );
}

export function ErrorNote({ error }: { error: unknown }) {
  const { t } = useI18n();
  if (!error) return null;
  const code = error instanceof ApiError ? error.code : "error";
  const key = (`err.${code}` as Key);
  const msg = t(key) === key ? t("common.error") : t(key);
  return <p role="alert" className="error">{msg}</p>;
}

export function RiskBadge({ level }: { level: string | null | undefined }) {
  const { t } = useI18n();
  const l = (level ?? "unknown") as "low" | "medium" | "high" | "critical" | "unknown";
  return <span className={`badge risk-${l}`}>{t(`risk.${l}` as Key)}</span>;
}

export function Field({ id, label, children, hint }: { id: string; label: string; children: ReactNode; hint?: string }) {
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children}
      {hint ? <small id={`${id}-hint`}>{hint}</small> : null}
    </div>
  );
}
