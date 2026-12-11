"use client";
import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { ErrorNote } from "@/components/ui";
import { useI18n } from "@/i18n";
import { api } from "@/lib/api";

function Verify() {
  const { t } = useI18n();
  const token = useSearchParams().get("token");
  const [state, setState] = useState<"busy" | "ok" | unknown>("busy");
  useEffect(() => {
    if (!token) { setState(new Error("missing")); return; }
    api("/v1/auth/verify-email", { method: "POST", body: { token }, org: false }).then(() => setState("ok"), setState);
  }, [token]);
  return (
    <main id="main" className="narrow">
      <h1>{t("auth.verify")}</h1>
      {state === "busy" ? <p role="status">{t("common.loading")}</p>
        : state === "ok" ? <p role="status">{t("auth.verified")}</p> : <ErrorNote error={state} />}
      <p><Link href="/login">{t("auth.login")}</Link></p>
    </main>
  );
}
export default function Page() { return <Suspense><Verify /></Suspense>; }
