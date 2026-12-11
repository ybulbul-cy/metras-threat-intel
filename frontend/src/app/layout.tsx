import type { Metadata } from "next";
import { cookies } from "next/headers";
import type { ReactNode } from "react";
import { dirOf, type Lang } from "@/i18n/lang";
import "./globals.css";
import { Providers } from "./providers";

export const metadata: Metadata = { title: "METRAS", robots: { index: false, follow: false } };

export default async function RootLayout({ children }: { children: ReactNode }) {
  const jar = await cookies();
  const lang: Lang = jar.get("mtr_lang")?.value === "en" ? "en" : "ar";
  return (
    <html lang={lang} dir={dirOf(lang)}>
      <body><Providers lang={lang}>{children}</Providers></body>
    </html>
  );
}
