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

Acceptance: 39 of 48 requirements PASS (81.25%); test results in `docs/TEST_REPORT.md`. Known limitations
are listed in `docs/ACCEPTANCE_MATRIX.md` and `docs/ARCHITECTURE.md`.
