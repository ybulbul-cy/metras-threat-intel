"use client";
import { useEffect, useState, type FormEvent } from "react";
import { useAuth } from "@/components/auth";
import { ErrorNote, Field, Shell } from "@/components/ui";
import { useI18n } from "@/i18n";
import { api } from "@/lib/api";

type Hook = { id: string; url: string; topics: string[]; status: string; secret_hint: string; version: number };

export default function WebhooksPage() {
  const { t } = useI18n();
  const { role } = useAuth();
  const [hooks, setHooks] = useState<Hook[] | null>(null);
  const [topics, setTopics] = useState<string[]>([]);
  const [url, setUrl] = useState("");
  const [chosen, setChosen] = useState<string[]>([]);
  const [secret, setSecret] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);
  const load = () => api<{ items: Hook[]; topics: string[] }>("/v1/webhooks")
    .then((d) => { setHooks(d.items); setTopics(d.topics.filter((x) => x !== "webhook.test")); }, setError);
  useEffect(() => { if (role === "owner") void load(); }, [role]);

  async function add(e: FormEvent) {
    e.preventDefault();
    setError(null); setSecret(null);
    try {
      const d = await api<Hook & { secret: string }>("/v1/webhooks", { method: "POST", body: { url: url.trim(), topics: chosen } });
      setSecret(d.secret); setUrl(""); setChosen([]); await load();
    } catch (err) { setError(err); }
  }
  const run = async (fn: () => Promise<unknown>) => { setError(null); try { await fn(); await load(); } catch (e) { setError(e); } };

  if (role !== "owner") return <Shell title={t("hooks.title")}><p>{t("hooks.owner_only")}</p></Shell>;
  return (
    <Shell title={t("hooks.title")}>
      <p className="muted">{t("hooks.owner_only")}</p>
      <ErrorNote error={error} />
      {secret ? <div role="status" className="card"><p>{t("hooks.secret_once")}</p><code dir="ltr">{secret}</code></div> : null}
      {hooks === null ? <p role="status">{t("common.loading")}</p> : (
        <ul>{hooks.map((h) => (
          <li key={h.id}><code dir="ltr">{h.url}</code> · {h.topics.join(", ")} · {h.status} · …{h.secret_hint}{" "}
            <button type="button" onClick={() => run(() => api(`/v1/webhooks/${h.id}/test`, { method: "POST", body: {} }))}>
              {t("hooks.test")}</button>{" "}
            <button type="button" onClick={() => run(() => api(`/v1/webhooks/${h.id}`, { method: "DELETE" }))}>{t("hooks.delete")}</button>
          </li>))}
        </ul>)}
      <form onSubmit={add} aria-label={t("hooks.add")}>
        <Field id="h-url" label={t("hooks.url")}>
          <input id="h-url" type="url" required dir="ltr" maxLength={2048} pattern="https://.*" value={url}
            onChange={(e) => setUrl(e.target.value)} /></Field>
        <fieldset><legend>{t("hooks.topics")}</legend>
          {topics.map((x) => (
            <label key={x} dir="ltr"><input type="checkbox" checked={chosen.includes(x)}
              onChange={(e) => setChosen(e.target.checked ? [...chosen, x] : chosen.filter((y) => y !== x))} /> {x} </label>))}
        </fieldset>
        <button type="submit" disabled={chosen.length === 0}>{t("hooks.add")}</button>
      </form>
    </Shell>
  );
}
