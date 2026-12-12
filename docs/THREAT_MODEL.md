# METRAS threat model

Assets: organisations' submitted texts and URLs, analysis results, compliance answers and evidence,
member-reported IoCs before review, credentials (passwords, TOTP secrets, refresh tokens, API keys),
signing and data keys, the shared IoC collection's integrity, audit history.

Trust boundaries: browser ↔ web (BFF) ↔ gateway ↔ services ↔ PostgreSQL/cache; services ↔
external adapters and webhook receivers (egress); operators ↔ CLIs and admin API.

| Threat (SRS §5) | Control | Verified by |
|---|---|---|
| IDOR across tenants | Membership checked server-side per request; `X-Org-Id` validated; API keys bound to one org; foreign ids return the same 404 as unknown ids | `tests/security` cross-tenant sweep (20 operations, 2 orgs), TC-03 |
| Credential stuffing | Argon2id, per-account lockout, per-IP and per-account rate limits, identical errors for unknown email / wrong password, common-password list | `test_identity.py` lockout, enumeration, weak password tests |
| Session or token theft | 15-min Ed25519 JWT, refresh rotation with family revocation on reuse, httpOnly `__Host-` SameSite=Strict cookie in the BFF, logout and password reset revoke sessions | TC-02, BFF e2e |
| API key theft | Only a peppered hash stored, secret shown once, scopes, expiry, per-key daily quota, revocation effective immediately, keys cannot manage identity | TC-04, `test_api_key_daily_quota` |
| MFA bypass | No full JWT before TOTP; replayed codes refused; backup codes single use; MFA required for owner and admin actions | TC-01, `test_backup_code_single_use` |
| XSS from submitted text | Results rendered as text only; nonce CSP with `strict-dynamic`, no inline script, `frame-ancestors 'none'` | TC-19, frontend `components.test.tsx`, `csp.test.ts`, e2e nonce check |
| SSRF via URL analysis or webhooks | Egress guard: http(s) only, no userinfo, all resolved addresses must be public, connect to the checked address, no redirects, size/time limits, re-checked on every webhook attempt | TC-10, TC-18, canary listener proves no private connection |
| Injection | Parameterised queries only; payload size limits per route; validation errors never echo input | TC-19, contract tests |
| ML / IoC data poisoning | Feedback needs separate consent and goes to a review queue, never to training; IoC reports start PENDING; review by a separate role with reason, four-eyes on reference domains; feeds need a recorded licence | TC-13, TC-16, TC-12 |
| Tampering with compliance reports | Catalogue content hash; immutable frameworks/controls/report versions enforced by DB triggers; assessments pinned to a framework version | TC-14, TC-15 |
| Leakage through logs or cache | Logs carry ids and counts only; raw text sealed and purged at retention; metrics labels are route templates; reputation cache per org | `test_nfr02_*`, `test_nfr11_*`, retention test |
| Queue exhaustion | Per-tenant quotas with atomic counters, bounded bulk (≤50), job leases and bounded retries, queue alerts | TC-17, TC-06, `test_monitoring.py` |
| Supply chain | Locked Python and npm dependencies, CycloneDX SBOM, licence policy, pip-audit and npm audit as a CI gate (any known vulnerability fails), repository secret scan | `test_supply_chain.py`, `scripts/secret_scan.py`, `.github/workflows/ci.yml` |
| Eavesdropping or tampering in transit | TLS edge with TLS 1.2/1.3 only and HSTS as the only published port; plain HTTP refused; client-sent `X-Forwarded-For` replaced by the peer address | `test_compose.py` TLS tests, `test_k8s.py::test_tls_edge_*` |
| Malware in evidence uploads | Type, size and magic-byte checks, then a ClamAV scan before storage; infected files refused and audited, never written; files not scanned clean cannot be downloaded | `test_compliance.py::test_nfr06_*`, `test_compose.py::test_compliance_scans_evidence_with_the_real_clamav`, `test_k8s.py` |
| Compromised internal service | Per-caller Ed25519 signatures on internal calls; each service has its own DB role without access to other schemas; audit tables append-only for the app role | `test_internal_routes_not_exposed_and_unsigned_calls_refused`, `test_audit_chain_intact_and_append_only` |
| Loss of data | Daily encrypted backup, restore drill into a separate cluster | `test_backup_restore.py`, `docs/backup/restore-drill-latest.json` |

Residual risks (open):

- The edge certificate comes from a private CA made at setup; users must trust that CA, or the operator
  must install a certificate for the real host name.
- ClamAV signatures are fixed in the pinned image; a file with malware newer than the signatures passes
  the scan until the image is updated.
- The text model is not accepted; scores rely on rules, which an adversary can learn to evade.
