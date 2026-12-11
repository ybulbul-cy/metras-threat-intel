"use client";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { useI18n } from "@/i18n";
import { sessionCall, setSession } from "@/lib/api";
import { useAuth } from "./auth";
import { ErrorNote, Field, LangSwitch } from "./ui";

export function LoginForm() {
  const { t } = useI18n();
  const { refreshAccount } = useAuth();
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [mfaToken, setMfaToken] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  async function finish(d: { access_token: string }) {
    setSession(d.access_token);
    await refreshAccount();
    router.replace("/dashboard");
  }

  async function onLogin(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null);
    try {
      const d = await sessionCall<any>("login", { email, password });
      if (d.mfa_required) setMfaToken(d.mfa_token);
      else await finish(d);
    } catch (err) { setError(err); } finally { setBusy(false); }
  }

  async function onCode(e: FormEvent) {
    e.preventDefault();
    setBusy(true); setError(null);
    try { await finish(await sessionCall<any>("2fa", { mfa_token: mfaToken, code })); }
    catch (err) { setError(err); } finally { setBusy(false); }
  }

  return (
    <main id="main" className="narrow">
      <LangSwitch />
      <h1>{t("auth.login")}</h1>
      <p>{t("app.tagline")}</p>
      <ErrorNote error={error} />
      {mfaToken === null ? (
        <form onSubmit={onLogin} aria-label={t("auth.login")}>
          <Field id="email" label={t("auth.email")}>
            <input id="email" type="email" autoComplete="username" required value={email} dir="ltr"
              onChange={(e) => setEmail(e.target.value)} />
          </Field>
          <Field id="password" label={t("auth.password")}>
            <input id="password" type="password" autoComplete="current-password" required value={password}
              onChange={(e) => setPassword(e.target.value)} />
          </Field>
          <button type="submit" disabled={busy}>{t("auth.login")}</button>
        </form>
      ) : (
        <form onSubmit={onCode} aria-label={t("auth.verify")}>
          <p>{t("auth.mfa_needed")}</p>
          <Field id="code" label={t("auth.code")}>
            <input id="code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" required value={code}
              dir="ltr" onChange={(e) => setCode(e.target.value)} />
          </Field>
          <button type="submit" disabled={busy}>{t("auth.verify")}</button>
        </form>
      )}
      <p>{t("auth.no_account")} <Link href="/register">{t("auth.register")}</Link></p>
    </main>
  );
}
