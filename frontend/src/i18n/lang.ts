// Shared by server and client code (no "use client" here, so the server layout can call it).
export type Lang = "ar" | "en";
export const LANGS: readonly Lang[] = ["ar", "en"];
export const dirOf = (lang: Lang): "rtl" | "ltr" => (lang === "ar" ? "rtl" : "ltr");
export const asLang = (v: string | undefined | null): Lang => (v === "en" ? "en" : "ar");
