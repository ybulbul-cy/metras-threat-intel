# METRAS v1.0.0: acceptance matrix

Every row below was checked against its acceptance criterion in `docs/SRS.md` (sections 5 and 6) on
2026-12-11, updated on 2026-12-12 with the Kubernetes deployment, the TLS edge, ClamAV scanning and the CI pipeline (real-browser journey and vulnerability gate). Status values: **PASS** (criterion met and shown by a test that ran), **IMPLEMENTED**
(built, part of the criterion shown by tests, part not executed), **NOT EXECUTED** (cannot be shown
here, reason given), **FAIL**, **NOT STARTED**. No row has FAIL or NOT STARTED.

Test ids are pytest paths under `tests/` (backend) or `frontend/tests/` (vitest). Commands and counts
are in `docs/TEST_REPORT.md`.

**Score: 44 / 48 PASS = 91.67%** (FR 31/33, NFR 13/15).

The four that are not PASS cannot be shown without outside input: FR-06, FR-20 and NFR-09 need licensed data (an Arabic test set and trained model, an official control catalogue), and NFR-13 needs a manual keyboard and screen-reader review by a person.

## Functional requirements

| ID | Requirement | Evidence (tests and artefacts) | Status | Notes |
|---|---|---|---|---|
| FR-01 | Org, account, email verification | `integration/test_identity.py::test_tc01_no_session_before_verification`, `::test_tc01_register_verify_mfa_login`, `::test_last_owner_cannot_leave`, `::test_registration_does_not_reveal_existing_email` | PASS | |
| FR-02 | MFA TOTP and recovery | `test_identity.py::test_tc01_register_verify_mfa_login`, `::test_tc01_totp_replay_rejected`, `::test_backup_code_single_use`, `::test_tc03_analyst_cannot_invite_and_owner_needs_mfa` | PASS | |
| FR-03 | Session, refresh, revocation | `test_identity.py::test_tc02_refresh_rotation_and_reuse_revokes_family`, `::test_tc02_concurrent_refresh_only_one_wins`, `::test_logout_ends_session`, `::test_password_reset_revokes_sessions`; `e2e/test_frontend_bff.py::test_bff_login_refresh_reuse_and_logout` | PASS | |
| FR-04 | RBAC and org isolation | `test_identity.py::test_tc03_cross_tenant_reads_return_404`; `security/test_security.py::test_nfr01_*` (4 tests); `contract/test_contracts.py` (anonymous refusal on every operation) | PASS | |
| FR-05 | API keys | `test_identity.py::test_api_key_lifecycle_and_identity_scope`; `test_analysis.py::test_tc04_api_key_read_cannot_write_and_revoked_key_fails`, `::test_api_key_daily_quota`; `test_security.py::test_nfr02_*` (hash only) | PASS | |
| FR-06 | Single text analysis | `test_analysis.py::test_tc05_benign_and_fraud_scores_are_explained` | NOT EXECUTED | The pipeline runs and returns risk, explanation and evidence, but as `PARTIAL` with `model_version = null`: the criterion asks for a completed job with a model version, which needs a model that passed NFR-09, which needs a licensed test set and a trained Arabic model (not available). |
| FR-07 | Bulk text analysis | `test_analysis.py::test_tc06_limits_and_bulk_all_or_nothing` (1–50, order kept, 51 refused, no partial batch) | PASS | |
| FR-08 | Job management | `test_analysis.py::test_tc07_worker_crash_after_saving_result_no_duplicate`, `::test_idempotency_replay_mismatch_and_required`, `::test_delete_and_cancel_rules` | PASS | |
| FR-09 | Arabic model pipeline | `unit/test_ml_reproducible.py` (dataset and weights rebuild bit for bit); `ml/model_cards/baseline-syn-v1.md`; `test_analysis.py::test_model_performance_and_gate_refuses_promotion` | PASS | Criterion is the reproducible pipeline, model card and a fixed acceptance gate. The model itself fails the gate (see NFR-09) and is blocked. |
| FR-10 | Psychological indicators | `unit/test_rules.py` (urgency, fear, authority, greed, trust with offsets and AR/EN text); `test_analysis.py::test_tc05_*` | PASS | |
| FR-11 | Local URL analysis | `unit/test_url_local.py` (41 tests); `integration/test_url_intel.py::test_local_normalisation_redaction_and_only_domain_sent`, `::test_tc09_idna_lookalike_is_explained_not_condemned`, `::test_invalid_urls_are_refused` | PASS | Public suffix list is a pinned copy and the confusables table is a hand-built subset (see ARCHITECTURE deviations). |
| FR-12 | Defensive URL enrichment | `test_url_intel.py::test_tc11_offline_and_rate_limited_sources_give_partial_never_safe`, `::test_tc10_*` | PASS | DNS, RDAP, certificate and reputation adapters run against local fixtures; no real external source is called. |
| FR-13 | URL reputation | `test_url_intel.py::test_reputation_from_licensed_source_and_cache_isolated_per_org`, `::test_local_normalisation_redaction_and_only_domain_sent` | PASS | Fixture source. |
| FR-14 | Reference domains | `test_url_intel.py::test_reference_domain_needs_reviewer_role` (source, date, revisions) | PASS | |
| FR-15 | IoC report | `test_threat_intel.py::test_tc13_report_is_pending_and_not_shared_until_reviewed`, `::test_report_validation_and_scope` | PASS | |
| FR-16 | IoC feed | `test_threat_intel.py::test_tc12_unlicensed_feed_refused_and_duplicates_deduped` (licence, checkpoint, dedup, provenance, DLQ), `::test_cli_ingest_respects_licence` | PASS | Synthetic feed data. |
| FR-17 | IoC review | `test_threat_intel.py::test_tc13_*` (reviewer only, reason, `expected_version` conflict) | PASS | |
| FR-18 | IoC search and filters | `test_threat_intel.py::test_search_filters_and_keyset_pagination`; `test_security.py::test_nfr01_unverified_member_report_not_visible_to_others` | PASS | |
| FR-19 | Threat summary | `test_threat_intel.py::test_fr19_summaries_count_only_verified_and_campaigns_need_evidence` | PASS | |
| FR-20 | NCA/NESA control catalogue | `test_compliance.py::test_tc14_*` (2 tests); `unit/test_catalogue.py` | IMPLEMENTED | Version, source, hash, licence and tamper checks PASS with the synthetic `DEMO-SYNTH` catalogue. No NCA/NESA text is loaded: the official texts and their reuse terms were not available, so the real catalogue is NOT EXECUTED. |
| FR-21 | Assessment management | `test_compliance.py::test_fr21_progressive_save_locking_and_tenant_isolation`, `::test_tc14_new_version_keeps_running_assessments_on_their_frozen_version` | PASS | |
| FR-22 | Evidence and report | `test_compliance.py::test_tc15_private_evidence_temporary_links_and_immutable_reports` | PASS | |
| FR-23 | Statistics dashboard | `test_integrations.py::test_fr23_overview_counts_are_exact` | PASS | |
| FR-24 | Analysis history | `integration/test_history_ops.py::test_fr24_history_filters_by_kind_status_level_and_period`; `test_analysis.py::test_delete_and_cancel_rules`, `::test_raw_input_deleted_after_retention` | PASS | |
| FR-25 | Feedback | `test_analysis.py::test_tc16_feedback_without_consent_never_reaches_training` | PASS | |
| FR-26 | Model monitoring | `test_analysis.py::test_model_performance_and_gate_refuses_promotion` (metrics per version, no raw user data) | PASS | |
| FR-27 | Quotas and plans | `test_analysis.py::test_tc17_concurrent_quota_no_overrun_no_double_count`, `::test_api_key_daily_quota` (429 with Retry-After) | PASS | No payment integration, as the SRS requires. |
| FR-28 | Webhooks | `test_integrations.py::test_tc18_*` (4 tests), `::test_webhook_permissions_and_isolation` | PASS | |
| FR-29 | Alerts and mail | `test_integrations.py::test_fr29_notifications_from_events_and_read_state`; invitation and verification flows in `test_identity.py` | PASS | Mail goes to a local SMTP sink over STARTTLS; no real mail provider. |
| FR-30 | Audit | `test_integrations.py::test_fr30_audit_aggregation_no_raw_content`; `test_identity.py::test_audit_chain_intact_and_append_only` | PASS | |
| FR-31 | Privacy | `test_identity.py::test_account_export_and_delete`; `test_integrations.py::test_fr31_org_deletion_purges_every_service`; `test_analysis.py::test_raw_input_deleted_after_retention` | PASS | |
| FR-32 | AR/EN interface | `e2e/test_browser_journey.py::test_tc21_*` (Playwright Chromium, the whole journey in Arabic and in English, 14 screenshots); `frontend/tests/*` (25 vitest tests, both languages, RTL/LTR); `e2e/test_frontend_bff.py` (3); `deploy/test_compose.py::test_web_app_served_with_nonce_csp_and_bff` | PASS | TC-21 PASS in CI on 2026-12-12 (GitHub Actions, private repository): register, verify by the mailed link, sign in, dashboard, analyse a message, start, answer, save and complete a self-assessment and read the final report, with no page errors, in both languages. The run found and fixed a real bug: pages opened directly or reloaded asked the API for data before the session was restored. |
| FR-33 | Operations | `integration/test_history_ops.py::test_fr33_every_service_reports_ready_with_its_database`; `test_identity.py::test_admin_endpoints_require_platform_role_and_mfa` (user and org disable); `test_monitoring.py` | PASS | |

## Non-functional requirements

| ID | Requirement | Evidence | Status | Notes |
|---|---|---|---|---|
| NFR-01 | Tenant isolation | `security/test_security.py::test_nfr01_*` (every endpoint with a foreign id) | PASS | |
| NFR-02 | Auth and secrets | `test_security.py::test_nfr02_passwords_argon2id_api_keys_hashed_and_nothing_raw_in_logs`, `::test_local_secrets_file_private_and_untracked`, `::test_repository_secret_scan`; MFA tests above | PASS | |
| NFR-03 | SSRF and egress | `test_url_intel.py::test_tc10_*` (2); `test_integrations.py::test_tc18_unsafe_destinations_refused`, `::test_tc18_delivery_time_check_and_dlq` | PASS | |
| NFR-04 | Data protection | `deploy/test_compose.py` (TLS 1.2 and 1.3 accepted, TLS 1.0/1.1 refused, plain HTTP refused, HSTS, client-sent `X-Forwarded-For` ignored); `deploy/test_k8s.py::test_tls_edge_serves_web_and_api_over_tls12_and_tls13_only`, `::test_gateway_counts_the_client_address_not_the_proxy_pod`; `test_backup_restore.py` (encrypted backups); evidence encrypted at rest (`test_compliance.py::test_tc15_*`); retention (`test_analysis.py::test_raw_input_deleted_after_retention`) | PASS | TLS edge (nginx-unprivileged 1.28) is the only published port in compose and the `tls-edge` Service in Kubernetes; PASS from a clean clone, on `kind`, and in CI. The edge certificate comes from a private CA made at setup; replace it with one for the real host name when deploying. Internal SMTP uses STARTTLS. |
| NFR-05 | Input handling | `test_security.py::test_nfr05_errors_and_headers`; `test_analysis.py::test_tc19_xss_and_sql_text_is_inert_and_not_logged`; `e2e/test_frontend_bff.py::test_pages_have_nonce_csp_and_security_headers`; `frontend/tests/csp.test.ts` | PASS | |
| NFR-06 | Uploads | `test_compliance.py::test_tc15_*` (10 MB limit, 415 on type, magic bytes); `::test_nfr06_uploads_are_scanned_and_infected_files_never_stored`; `deploy/test_compose.py::test_compliance_scans_evidence_with_the_real_clamav`, `::test_scanner_is_only_reachable_from_the_app_network`; `deploy/test_k8s.py::test_compliance_scans_evidence_with_the_real_clamav`; `unit/test_evidence_scan.py` (7) | PASS | Every upload is streamed to ClamAV (`clamav/clamav:1.4`, GPL-2.0, separate container) before it is stored. The EICAR test file is refused with 422 and audited, and no row or file is written; a clean file is stored with its scan result; a file not scanned clean cannot be downloaded (409); a scanner error refuses the upload (503). Shown with the real ClamAV in compose, on `kind` and in CI. Signatures are those baked into the pinned image (no automatic update inside the network). |
| NFR-07 | Reliability | `test_analysis.py::test_tc07_worker_crash_after_saving_result_no_duplicate`; outbox and consumer idempotency in `test_integrations.py::test_events_fan_out_to_own_org_only`, `::test_tc18_bounded_retries_dlq_and_redeliver` | PASS | |
| NFR-08 | Performance | `tests/perf/run_perf.py` → `docs/perf/perf-latest.json`: 100,000 IoCs, 20 req/s for 120 s, 2,400 reads, all 200, p95 16.7 ms, p99 18.6 ms | PASS | Measured on 4 vCPU and 15.7 GB, slightly below the 16 GB the SRS names. |
| NFR-09 | ML quality | `ml/model_cards/baseline-syn-v1.md`; `test_analysis.py::test_model_performance_and_gate_refuses_promotion` | NOT EXECUTED | No licensed independent test set of ≥500 examples exists here. On the 514-example synthetic split the baseline gets macro-F1 0.6836 (< 0.75), phishing recall 0.791, scam recall 0.6019, and 0.0 on the Egypt and Maghreb samples. The gate blocks this model, as the SRS requires. |
| NFR-10 | Analysis latency | `docs/perf/perf-latest.json`: text p95 0.304 s (120 jobs), URL p95 0.444 s (40 jobs, fixture adapters); partial on timeout in `test_url_intel.py::test_tc11_*` | PASS | Reference hardware as for NFR-08. |
| NFR-11 | Monitoring | `integration/test_monitoring.py` (4); `test_security.py::test_nfr11_metrics_have_route_templates_only_and_request_ids_propagate`; `infra/monitoring/alerts.yml`; `scripts/alert_check.py` | PASS | Alert rules are evaluated by the bundled checker; a Prometheus server was not run. |
| NFR-12 | Restore | `integration/test_backup_restore.py` (8); `docs/backup/restore-drill-latest.json`: 75 tables, 215,658 rows, 0 mismatched, RTO 3.67 s, RPO at drill 5.8 s | PASS | |
| NFR-13 | Accessibility | `frontend/tests/components.test.tsx` (axe-core in both languages, labelled form fields) | IMPLEMENTED | Automated checks PASS. The manual keyboard and screen-reader pass over the journeys was NOT EXECUTED. axe colour-contrast is disabled in jsdom. |
| NFR-14 | Supply chain | `.github/workflows/ci.yml` job `supply-chain` (SBOM check, pip-audit 2.10.1 on both lock files, `npm audit --audit-level=high`; any known vulnerability fails the build); `requirements*.lock`, `frontend/package-lock.json`; `docs/supply-chain/sbom.cdx.json` (233 components, none without a licence); `docs/supply-chain/pip-audit-*.json` (0 vulnerabilities); `unit/test_supply_chain.py` | PASS | The scans run as a CI gate on every push; the gate passed on GitHub Actions on 2026-12-12. |
| NFR-15 | Operations | `deploy/test_compose.py` (12/12 from a clean clone and in CI); `deploy/test_k8s.py` (10/10 on a live `kind` cluster); `unit/test_infra.py` (static k8s/Terraform checks); `unit/test_catalogue.py::test_demo_catalogue_loads_in_test_mode_and_is_refused_in_prod` | PASS | Compose from a clean checkout PASS, locally and in CI. Reference Kubernetes deployment PASS on 2026-12-12: `tofu apply` created the namespace and Secrets, all workloads ready, TLS edge and ClamAV checked, full register, verify, login and analyze journey through the cluster. Limits of the test cluster: single node; kindnet does not enforce NetworkPolicy (policies applied and checked, not enforced); a runtime shim raised negative `oom_score_adj` to 0 because this VM lacks CAP_SYS_RESOURCE. |

## Test cases (SRS section 6)

| TC | Status | Where |
|---|---|---|
| TC-01 | PASS | `test_identity.py::test_tc01_*` |
| TC-02 | PASS | `test_identity.py::test_tc02_*` |
| TC-03 | PASS | `test_identity.py::test_tc03_*` |
| TC-04 | PASS | `test_analysis.py::test_tc04_*` |
| TC-05 | PASS | `test_analysis.py::test_tc05_*` (rules only, result marked PARTIAL) |
| TC-06 | PASS | `test_analysis.py::test_tc06_*` |
| TC-07 | PASS | `test_analysis.py::test_tc07_*` |
| TC-08 | PASS | Real report produced on the synthetic split; result is FAIL against the thresholds, and promotion is refused (`test_model_performance_and_gate_refuses_promotion`). |
| TC-09 | PASS | `test_url_intel.py::test_tc09_*` |
| TC-10 | PASS | `test_url_intel.py::test_tc10_*` |
| TC-11 | PASS | `test_url_intel.py::test_tc11_*` |
| TC-12 | PASS | `test_threat_intel.py::test_tc12_*` |
| TC-13 | PASS | `test_threat_intel.py::test_tc13_*` |
| TC-14 | PASS | `test_compliance.py::test_tc14_*` |
| TC-15 | PASS | `test_compliance.py::test_tc15_*` |
| TC-16 | PASS | `test_analysis.py::test_tc16_*` |
| TC-17 | PASS | `test_analysis.py::test_tc17_*` |
| TC-18 | PASS | `test_integrations.py::test_tc18_*` |
| TC-19 | PASS | `test_analysis.py::test_tc19_*` |
| TC-20 | PASS | `test_backup_restore.py::test_restore_drill_into_separate_cluster` (PostgreSQL; search runs on PostgreSQL, so the search index is rebuilt by REINDEX in the drill) |
| TC-21 | PASS | `e2e/test_browser_journey.py::test_tc21_*[ar]` and `[en]`, Playwright Chromium in CI (GitHub Actions); screenshots in `docs/screenshots/`. |
| TC-22 | PASS | Load and restore PASS; compose deployment PASS (12/12, also in CI); Kubernetes deployment PASS (`deploy/test_k8s.py`, 10/10). |
