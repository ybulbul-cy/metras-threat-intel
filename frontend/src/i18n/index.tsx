"use client";
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { ar } from "./ar";
import { en, type Key } from "./en";

import { dirOf, type Lang } from "./lang";

export { dirOf, type Lang } from "./lang";
export const DICTS: Record<Lang, Record<Key, string>> = { ar, en };

export function translate(lang: Lang, key: Key, vars?: Record<string, string | number>): string {
  let s: string = DICTS[lang][key] ?? DICTS.en[key] ?? key;
  for (const [k, v] of Object.entries(vars ?? {})) s = s.replaceAll(`{${k}}`, String(v));
  return s;
}

type Ctx = { lang: Lang; dir: "rtl" | "ltr"; t: (k: Key, v?: Record<string, string | number>) => string; setLang: (l: Lang) => void };
const I18n = createContext<Ctx | null>(null);

export function I18nProvider({ initial, children }: { initial: Lang; children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(initial);
  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dir = dirOf(lang);
  }, [lang]);
  const setLang = useCallback((l: Lang) => {
    setLangState(l);
    document.cookie = `mtr_lang=${l}; path=/; max-age=31536000; samesite=strict`;
  }, []);
  const value = useMemo<Ctx>(() => ({ lang, dir: dirOf(lang), setLang, t: (k, v) => translate(lang, k, v) }), [lang, setLang]);
  return <I18n.Provider value={value}>{children}</I18n.Provider>;
}

export function useI18n(): Ctx {
  const c = useContext(I18n);
  if (!c) throw new Error("useI18n outside I18nProvider");
  return c;
}
