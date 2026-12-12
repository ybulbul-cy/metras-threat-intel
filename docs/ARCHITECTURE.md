# METRAS architecture

## Services

```
 browser ──► web (Next.js, BFF session routes, nonce CSP) ──► gateway ──► identity
                                                                 │      ├─► analysis ──► ml (offline inference)
                                                                 │      │      └──────► url_intel ──(egress guard)──► DNS/RDAP/TLS/reputation adapters
                                                                 │      ├─► threat_intel
                                                                 │      ├─► compliance (encrypted evidence store)
                                                                 │      └─► integrations (quotas, webhooks ──(egress guard)──► receivers, notifications, dashboard, audit)
                                     PostgreSQL 16 (one schema + owner role + app role per service)     cache (rate limits, quotas)
```

| Service | Owns | Notes |
|---|---|---|
| gateway | nothing persistent | Only public entry. Request id, body limits, per-client rate limit (cache), strips spoofable headers, never exposes `/internal`, health or `/metrics` |
| identity | users, organizations, memberships, sessions, MFA, backup codes, API keys, invitations, mail outbox | Argon2id; Ed25519 JWT (15 min) + rotating refresh tokens with family revocation; TOTP with replay guard; introspection for every other service |
| analysis | submissions, jobs, text/url results, idempotency keys | DB-backed worker with leases and bounded retries; raw input sealed with AES-256-GCM and deleted at retention; results immutable |
| ml | model registry, feedback | Offline inference; rules engine (versioned) + model; experimental models refused in production; feedback needs separate consent and goes to a review queue, never to training automatically |
| url_intel | reference domains (four-eyes revisions), reputation cache per org | Local IDNA/PSL normalisation and look-alike signals; external adapters only through the egress guard; unavailable sources reported as unknown, never safe |
| threat_intel | IoCs, sources, observations, reports, reviews, feeds, feed DLQ, campaigns | Normalise → dedup → provenance; member reports start PENDING; review needs `intel_reviewer`, a reason and `expected_version` |
| compliance | frameworks, controls, assessments, answers, evidence objects, report versions | Catalogue content hash verified; DB triggers make frameworks, controls and report versions immutable; evidence encrypted at rest; signed, short-lived download links |
| integrations | plans, usage, webhooks, deliveries, notifications, event log | Atomic quota counters; HMAC-signed webhooks with timestamp and event id, bounded retries, DLQ and redelivery; dashboard fan-out reports unavailable sections instead of inventing numbers |

Each service has its own schema, an owner role (migrations) and an app role (runtime, least
privilege: no DDL; audit tables INSERT/SELECT only). No service writes another's tables. Services
talk through internal HTTP signed per caller with Ed25519 (each service holds only its own private
key and the public keys of callers it accepts) and through a transactional outbox delivered at least
once to integrations, with consumer de-duplication by event id (`processed_events`).

## Data model (tables per schema, as migrated)

| Schema | Tables |
|---|---|
| identity (15) | organizations, users, memberships, sessions, mfa_credentials, mfa_challenges, backup_codes, api_keys, email_tokens, invitations, mail_outbox, audit_events, outbox_events, processed_events, schema_migrations |
| analysis (10) | batches, submissions, jobs, text_results, url_results, idempotency_keys, audit_events, outbox_events, processed_events, schema_migrations |
| ml (6) | model_registry, feedback, audit_events, outbox_events, processed_events, schema_migrations |
| url_intel (7) | reference_domains, reference_domain_revisions, domain_reputation, audit_events, outbox_events, processed_events, schema_migrations |
| threat_intel (14) | iocs, ioc_sources, observations, ioc_reports, review_events, feeds, feed_runs, feed_dlq, campaigns, campaign_iocs, audit_events, outbox_events, processed_events, schema_migrations |
| compliance (10) | frameworks, controls, assessments, answers, evidence_objects, report_versions, audit_events, outbox_events, processed_events, schema_migrations |
| integrations (13) | plans, org_plans, usage_counters, usage_events, webhook_endpoints, webhook_deliveries, notifications, notification_reads, event_log, audit_events, outbox_events, processed_events, schema_migrations |

The real schema and role names are random per installation. Every tenant row carries `org_id`;
foreign keys stay inside a schema; ids are UUIDs and timestamps UTC.

## Text analysis flow

1. Validate UTF-8, 10–5000 characters, context and optional dialect; normalise Unicode keeping
   offsets into the original text; seal the raw input; enqueue a job (idempotency key required).
2. The worker calls ml: the versioned rule engine scores urgency, fear, authority, greed, trust
   manipulation, credential requests and links, each with offsets and Arabic/English explanations.
3. Scores combine as 0.7 model + 0.3 rules only when an accepted model exists. Today none is
   accepted, so results are `PARTIAL` with `partial_reasons: ["model_not_accepted"]`, `model_version:
   null`, and the score comes from rules alone. Nothing is invented to fill the gap.

## Security controls (summary; see `THREAT_MODEL.md`)

Server-side tenant checks on every resource (foreign ids answer exactly like missing ones), MFA
required for owners and admins, refresh rotation with reuse detection, per-IP / per-account / per-key
/ per-tenant rate limits, CSRF header + same-origin check on cookie routes, nonce CSP and output
encoding, prepared statements only, egress deny-by-default with no redirects and a second check at
connect time, upload size/type/magic checks, append-only hash-chained audit, encrypted backups,
secret scanning, SBOM.

## Operations

- Health: `/health/live`, `/health/ready` (real checks: DB, cache, dependencies) on each service.
- Metrics: `/metrics` per service (internal only) with route templates as labels, plus queue and
  webhook gauges; alert rules in `infra/monitoring/alerts.yml`, evaluated by `scripts/alert_check.py`.
- Logs: one JSON object per line with `request_id`; raw text, tokens and keys are never logged.
- Backup: `scripts/backup.py` (see README). Restore drill result: `docs/backup/restore-drill-latest.json`.

## Deviations from the SRS (all deliberate, all disclosed)

| SRS item | What was built | Why |
|---|---|---|
| Elasticsearch for IoC search (3.1, TC-20) | PostgreSQL btree/prefix indexes with keyset pagination | No Elasticsearch image or licence review available here; PostgreSQL keeps one source of truth and meets NFR-08 (p95 16.7 ms on 100k IoCs). "Re-indexing" is `REINDEX`, exercised in the restore drill |
| Redis / Celery (3.1) | Valkey 8.1 in compose (Redis 7.0 locally) for rate limits and quotas; a PostgreSQL-backed job queue with leases instead of Celery | Redis 7.4+ is under RSALv2/SSPL; a DB queue keeps jobs and results transactional (TC-07) |
| S3-compatible object storage | Encrypted files on a private volume (AES-256-GCM, AAD = evidence id) | No object store in the environment; the store interface is small and can be swapped |
| AraBERT fine-tuned on licensed data (3.3) | Character n-gram logistic-regression baseline on synthetic data, marked experimental and kept out of scores | No licensed Arabic dataset or confirmed-licence weights; NFR-09 cannot be executed (see matrix) |
| OAuth2/OIDC via a provider (3.1 identity) | Not implemented; email + password + TOTP only | No provider configured; not part of an FR acceptance criterion |
| Gateway TLS (3.1, NFR-04) | A TLS edge (nginx-unprivileged 1.28, TLS 1.2/1.3 only, HSTS) is the only published port in compose and the `tls-edge` Service in Kubernetes; it serves the web app at `/` and the gateway API at `/v1/`. Setup issues a private CA and edge certificate; SMTP uses STARTTLS with a private CA | Replace the edge certificate with one for the real host name when deploying; NFR-04 PASS (`deploy/test_compose.py`, `deploy/test_k8s.py`) |
| Public Suffix List and Unicode confusables | PSL pinned from the `tldextract` bundle (2025-04-07, hash checked); hand-written homoglyph subset including Arabic letter variants | publicsuffix.org and unicode.org were not reachable through the proxy |
| Reference domains | Stored in url_intel with four-eyes revisions | Closest to where they are used |
| Client address at the gateway | The edge overwrites `X-Forwarded-For` with the peer address; the gateway trusts it only from the edge network in compose and from the pod range in Kubernetes (`pod_cidr`, `--pod-cidr`), so per-IP limits count real clients and a client-sent header is ignored | Checked by `test_compose.py` and `test_k8s.py::test_gateway_counts_the_client_address_not_the_proxy_pod` |
| Evidence malware scan (NFR-06) | ClamAV 1.4 (`clamav/clamav:1.4`, GPL-2.0) as a separate `scanner` container on the internal network; compliance streams each upload to clamd (INSTREAM) before it is stored and refuses infected files | Signatures are baked into the pinned image, with no automatic update from inside the network; update by rebuilding or pulling the image |
| Real-browser E2E (TC-21) | Production Next.js server driven over HTTP + component tests with axe | No Playwright/browser available here |
