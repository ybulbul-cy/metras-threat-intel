"use client";
import Link from "next/link";
import { useState, type FormEvent } from "react";
import { useI18n, type Lang } from "@/i18n";
import type { Key } from "@/i18n/en";
import { api } from "@/lib/api";
import { ErrorNote, Field, LangSwitch } from "./ui";

const REGIONS = ["gcc", "levant", "egypt", "maghreb", "other"] as const;

export function RegisterForm() {
  const { t, lang } = useI18n();
  const [f, setF] = useState({ email: "", password: "", display_name: "", org_name: "", region: "gcc" });
  const [done, setDone] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value });

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api("/v1/auth/register", { method: "POST", body: { ...f, locale: lang as Lang }, org: false });
      setDone(true);
    } catch (err) { setError(err); }
  }

  return (
    <main id="main" className="narrow">
      <LangSwitch />
      <h1>{t("auth.register")}</h1>
      <ErrorNote error={error} />
      {done ? <p role="status">{t("auth.check_mail")}</p> : (
        <form onSubmit={submit} aria-label={t("auth.register")}>
          <Field id="r-name" label={t("auth.display_name")}>
            <input id="r-name" required maxLength={80} value={f.display_name} onChange={set("display_name")} /></Field>
          <Field id="r-email" label={t("auth.email")}>
            <input id="r-email" type="email" required dir="ltr" autoComplete="username" value={f.email} onChange={set("email")} /></Field>
          <Field id="r-pass" label={t("auth.password")}>
            <input id="r-pass" type="password" required minLength={12} autoComplete="new-password" value={f.password}
              onChange={set("password")} /></Field>
          <Field id="r-org" label={t("auth.org_name")}>
            <input id="r-org" required minLength={2} maxLength={120} value={f.org_name} onChange={set("org_name")} /></Field>
          <Field id="r-region" label={t("auth.region")}>
            <select id="r-region" value={f.region} onChange={set("region")}>
              {REGIONS.map((r) => <option key={r} value={r}>{t(`region.${r}` as Key)}</option>)}
            </select></Field>
          <button type="submit">{t("auth.register")}</button>
        </form>)}
      <p>{t("auth.have_account")} <Link href="/login">{t("auth.login")}</Link></p>
    </main>
  );
}
