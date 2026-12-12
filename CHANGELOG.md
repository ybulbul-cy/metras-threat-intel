# Changelog

## 1.0.0 — 2026-12-11

First release, built in the SRS phase order.

- Phase 1–2: shared runtime (config, DB pool, signed internal calls, outbox, audit chain, metrics),
  gateway, local stack with generated secrets, identity (registration, email verification, TOTP MFA,
  backup codes, refresh rotation with reuse detection, RBAC, API keys, invitations, admin CLI).
- Phase 3: analysis (idempotent text/URL/bulk jobs, DB-backed worker, retention), ml (versioned rule
  engine, synthetic baseline, evaluation gate, model card, consented feedback), quotas.
- Phase 4: url_intel (pinned PSL, IDNA and look-alike signals, SSRF-safe adapters, four-eyes
  reference domains, per-org reputation cache).
- Phase 5: threat_intel (member reports, reviewer workflow with optimistic locking, licensed feeds with
  checkpoint, dedup, provenance and DLQ, search, regional summaries).
- Phase 6: compliance (hash-pinned catalogues, assessments, encrypted evidence, signed links,
  immutable report versions).
- Phase 7: webhooks (HMAC, retries, DLQ, redelivery), notifications, dashboard, audit aggregation,
  organisation deletion across services, Next.js web app in Arabic (RTL) and English.
- Phase 8: OpenAPI contracts and tests, security tests, hardened Docker Compose, Kubernetes manifests
  and Terraform, performance and restore measurements, SBOM and licence policy, alert rules.

Completed on 2026-12-12, before the release was tagged and published:

- TLS edge (nginx-unprivileged 1.28, TLS 1.2/1.3 only, HSTS) as the only published port in compose and the
  `tls-edge` Service in Kubernetes; the gateway trusts forwarded client addresses only from the edge
  network (compose) or the pod range (Kubernetes, `pod_cidr`).
- ClamAV 1.4 scans every evidence upload before it is stored; infected files are refused and audited.
- GitHub Actions CI: secret scan, drift checks, unit tests, a supply-chain gate (SBOM, pip-audit, npm
  audit), frontend checks, the integration, security, contract and real-browser suites, and the compose
  deployment from a clean checkout.
- Playwright browser journey in Arabic and English (TC-21) with screenshots in `docs/screenshots/`.
- Fix: pages opened directly or reloaded no longer call the API before the session is restored.
- Fix: the IoC and feedback review queues are paged with `next_cursor`; before, only the oldest page of
  pending items could ever be reached. Recent-threat campaigns break ties by newest activity.
- UI: report heading, dashboard tiles, and bidirectional text in the framework list.
- Compose setup must run as root so each service's secret files are owned by that service's uid.

Acceptance: 44 of 48 requirements PASS (91.67%); test results in `docs/TEST_REPORT.md`. Known limitations
are listed in `docs/ACCEPTANCE_MATRIX.md` and `docs/ARCHITECTURE.md`.
