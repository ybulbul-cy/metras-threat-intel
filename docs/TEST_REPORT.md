# METRAS v1.0.0: test report

Run dates: 2026-12-11, plus the Kubernetes deployment and pip-audit runs on 2026-12-12. Every number here comes from a run on the date given; the raw files are listed with
each section. Statuses per requirement are in `docs/ACCEPTANCE_MATRIX.md`.

## Environment

| Item | Version |
|---|---|
| Host | 4 vCPU (Intel Xeon @ 2.30 GHz), 15.7 GB RAM, Linux |
| Python | 3.13.18 (FastAPI 0.167, psycopg 3.3, pytest; exact pins in `requirements*.lock`) |
| PostgreSQL | 16.15 |
| Cache | Redis 7.0.15 (local stack), Valkey 8.1 (compose) |
| Node.js | 22.23.5 (Next 16.5.1, React 19.3.1, vitest 5.1.2) |
| Docker | 29.10.1, Compose v5.8.1 |

## Automated suites

| Suite | Command | Tests | Result |
|---|---|---|---|
| Backend: unit, integration, contract, security, e2e | `.venv/bin/python -m pytest -q tests/unit tests/integration tests/contract tests/security tests/e2e` | 452 | 452 passed, 0 failed, 0 skipped (228 s) |
| of which unit | `tests/unit` | 103 | |
| of which integration | `tests/integration` | 93 | |
| of which contract | `tests/contract` (OpenAPI vs code, gateway routing, anonymous refusal per operation) | 218 | |
| of which security | `tests/security` | 35 | |
| of which e2e | `tests/e2e` (real `next build` + `next start` behind the gateway) | 3 | |
| Frontend | `cd frontend && npx vitest run` | 25 in 5 files | 25 passed |
| Deployment (compose) | `METRAS_COMPOSE_DIR=<clean clone> .venv/bin/python -m pytest -q tests/deploy/test_compose.py` | 5 | 5 passed, 13 services healthy, from a fresh clone at commit `ad3de7d` (later commits change only tests and docs, plus the README setup line), then `down -v` |
| Deployment (Kubernetes, 2026-12-12) | `METRAS_K8S_CONTEXT=kind-<name> .venv/bin/python -m pytest -q tests/deploy/test_k8s.py` | 7 | 7 passed on a live `kind` cluster after `tofu apply` and `kubectl apply` (details below) |
| Secret scan | `.venv/bin/python scripts/secret_scan.py` | 201 tracked files (2026-12-12) | 0 findings |

The backend suite runs against the local stack (`scripts/stack.py up`), which generates every name,
port and secret at random on first run.

## Measurements

**NFR-08 read latency** (`tests/perf/run_perf.py`, result `docs/perf/perf-latest.json`): 100,000 IoCs
seeded, 20 requests/s for 120 s after warm-up, one uvicorn worker per service. 2,400 requests, all
HTTP 200, 0 transport errors. p50 13.9 ms, p95 16.7 ms, p99 18.6 ms, max 22.2 ms. By kind (p95):
list 16.9 ms (50 items), filter 17.4 ms (50 items), search 15.5 ms (1 item), get 15.0 ms.

**NFR-10 analysis latency** (same run): single text, 120 jobs at concurrency 4, p95 0.304 s, all
`PARTIAL` (rules only; the model is not accepted, inference still runs in test mode). URL, 40 jobs,
p95 0.444 s, all `SUCCEEDED` against local fixture adapters.

**NFR-12 restore drill** (`scripts/backup.py backup` then `drill`, result
`docs/backup/restore-drill-latest.json`): AES-256-GCM sealed backup of 13.7 MB restored into a
separate, freshly initialised PostgreSQL cluster. 75 tables and 215,658 rows compared by row count
and SHA-256, 0 mismatched, 7 evidence files verified, schema owners restored, 0 invalid indexes after
REINDEX. RTO 3.67 s (decrypt 0.03 s, restore 2.04 s, verify and reindex 1.6 s); RPO at drill 5.8 s.

**NFR-09 model quality** (`ml/model_cards/baseline-syn-v1.md`): synthetic CC0 data only. Test split
514 examples: macro-F1 0.6836, phishing recall 0.791, scam recall 0.6019; Egypt and Maghreb samples
score 0.0. The gate fails and promotion is refused. Dataset and weights rebuild bit for bit with
seed 20261211 (`tests/unit/test_ml_reproducible.py`).

**NFR-14 supply chain**: CycloneDX 1.5 SBOM `docs/supply-chain/sbom.cdx.json`, 231 components (117
runtime, each with a licence), checked by `scripts/sbom.py --check`. `npm audit` (npm 10.9.9): 0
vulnerabilities, production and all 175 dependencies (`docs/supply-chain/npm-audit.json`). Licence
policy test refuses GPL, AGPL, SSPL, BUSL and similar in runtime dependencies. `pip-audit` 2.10.1
(`--no-deps --disable-pip -r`, 2026-12-12): `requirements.lock` 51 packages, `requirements-dev.lock`
5 packages, 0 known vulnerabilities, 0 skipped (`docs/supply-chain/pip-audit-*.json`). No CI pipeline.

**NFR-15 / TC-22 Kubernetes deployment** (2026-12-12, this cloud VM only). Tools, each checked against
the publisher's SHA-256: kind v0.29.0, kubectl v1.33.1, kubeconform v0.7.0, OpenTofu v1.10.5, provider
hashicorp/kubernetes 2.36.0 (from releases.hashicorp.com, checksum matched the published SHA256SUMS).

- `kubeconform -strict -kubernetes-version 1.33.1 infra/k8s/metras.yaml`: 54 resources, 54 valid, 0 invalid.
- `tofu fmt -check` and `tofu validate`: success. `tofu apply` on a fresh `kind` cluster (node v1.33.1,
  random cluster name): 13 resources added (namespace with restricted Pod Security labels, 12 Secrets
  from freshly generated setup secrets).
- `kubectl apply -f infra/k8s/metras.yaml`: all 10 Deployments and 2 StatefulSets ready, Job
  `provision-v1-0-0` complete, every Service ClusterIP, no Ingress.
- `METRAS_K8S_CONTEXT=kind-<name> pytest tests/deploy/test_k8s.py`: 7 passed in 4.45 s (readiness,
  restricted PSS, hardened live pod specs and non-root uid, ClusterIP only, default-deny policies cover
  every workload, register / verify / login / analyze journey through the gateway, web nonce CSP and BFF).
- Test-cluster limits: single node; kindnet does not enforce NetworkPolicy; this VM has no
  CAP_SYS_RESOURCE, so a runtime shim raised negative `oom_score_adj` to 0; the local-path
  provisioner's helper pods needed one retry. The cluster was deleted after the run.

**NFR-11 monitoring**: `scripts/alert_check.py` on the live stack: no alerts firing (exit 0). A stale
job inserted on purpose raised `MetrasAnalysisQueueStale` (`tests/integration/test_monitoring.py`).

## Not executed, and why

| Item | Reason | What would close it |
|---|---|---|
| FR-06 completed job with a model version; NFR-09 thresholds | No licensed, independent Arabic test set (≥500) and no trained AraBERT weights with a confirmed licence | Licensed data and a model that passes the gate |
| FR-20 real NCA/NESA catalogue | Official texts and reuse terms not available; the synthetic `DEMO-SYNTH` catalogue stands in | Load the licensed catalogue with its source URL |
| FR-32 / TC-21 full journey in a real browser | No browser automation in this environment | A Playwright run against compose |
| NFR-04 TLS in deployment | Compose publishes plain HTTP on 127.0.0.1 | A TLS reverse proxy with a real certificate |
| NFR-06 malware scan before availability | No scanning engine with a confirmed licence and signatures | An AV scanning step in the evidence pipeline |
| NFR-13 manual accessibility pass | Needs a person with keyboard and screen reader | Manual review of the journeys |
| NFR-14 CI pipeline | No CI service configured (pip-audit and npm audit ran by hand, 0 findings) | Add a CI pipeline that runs the scans as a gate |

## Fixes made during the final runs

- FR-29 test waited only for the synchronous `quota.exhausted` notice; the `analysis.high_risk`
  notice arrives through the outbox and could come later. The test now waits for both.
- Compose setup imports the stack module, so it needs the project venv; the README now says so.
