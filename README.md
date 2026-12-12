# METRAS 1.0.0

Defensive platform for Arabic-language fraud and social-engineering detection, URL analysis, shared
threat intelligence (IoC) and NCA/NESA-style compliance self-assessment. Built against
`docs/SRS.md` (METRAS SRS v1.0.0). The honest status of every requirement is in
`docs/ACCEPTANCE_MATRIX.md`; test commands and results are in `docs/TEST_REPORT.md`.

> Read the limits first: the text model shipped here is an **experimental baseline trained on
> synthetic data** (macro-F1 0.6836, below the 0.75 gate), so text verdicts are produced by the
> versioned rule engine and marked `PARTIAL` with `model_not_accepted`. The compliance catalogue is a
> **synthetic demo framework**, refused in production; real NCA/NESA texts must be imported from the
> issuing authority. Neither the model nor the catalogue is presented as real.

## Layout

| Path | What it is |
|---|---|
| `services/{identity,analysis,ml,url_intel,threat_intel,compliance,integrations,gateway}` | FastAPI services, each with its own PostgreSQL schema, owner role, app role and migrations |
| `services/common/mtr_common` | shared runtime: config, DB pool, auth, signed internal calls, egress guard, outbox, audit chain, metrics |
| `frontend/` | Next.js 16 app (Arabic RTL / English), BFF session routes, per-request nonce CSP |
| `contracts/openapi/` | versioned OpenAPI 3.1 contracts, checked by `tests/contract` |
| `ml/` | synthetic dataset generator, training, evaluation, model card, artifacts |
| `infra/compose`, `infra/docker` | hardened Docker Compose deployment and images |
| `infra/k8s`, `infra/terraform` | reference Kubernetes manifests (generated) and Terraform for namespace and secrets |
| `infra/monitoring/alerts.yml` | Prometheus alert rules |
| `scripts/` | local stack, backup/restore drill, SBOM, secret scan, alert check |
| `tests/` | `unit`, `integration`, `contract`, `security`, `e2e`, `deploy`, `perf` |
| `docs/` | SRS, architecture, threat model, guides, test report, acceptance matrix, perf/backup/supply-chain evidence |

## No defaults, by design

Nothing in this repository has a default name, user or secret. The first run of either setup
script generates, at random: the PostgreSQL superuser, database name, per-service schema names,
owner/app roles and passwords, the cache password, JWT signing key (Ed25519), token pepper, data and
webhook keys, link-signing key, the OS service account (local stack), the compose project name and
the published loopback ports. Secrets live only in git-ignored files with mode `0600` (directories
`0700`): `var/secrets.json` for the local stack, `infra/compose/.secrets/` and `infra/compose/.env`
for compose. There is no built-in administrator; an operator creates one with a CLI and must enroll
MFA before admin endpoints accept the account.

## Requirements

- Linux, Python 3.13, PostgreSQL 16 server binaries (`initdb`, `pg_ctl`), Node.js 22 with npm
- `redis-server` on `PATH` for the local stack (tested with Redis 7.0.15, BSD-3-Clause, from the distribution; Valkey also provides a compatible `redis-server`)
- For compose: Docker 25+ with Compose v2

## Local stack (development and tests)

```
python3.13 -m venv .venv
.venv/bin/pip install -r requirements-dev.lock
(cd frontend && npm ci)
.venv/bin/python scripts/stack.py up          # generates var/secrets.json, starts PG, cache, SMTP sink, 8 services
.venv/bin/python scripts/stack.py status
.venv/bin/python scripts/stack.py down
```

The gateway listens on `127.0.0.1` at the port printed by `up`. The local stack runs with
`MTR_ENV=test`: it starts loopback adapter fixtures and a local SMTP sink, never contacts external
sources, and enables the experimental model for comparison (it is still not used in scores).

## Tests

```
.venv/bin/python -m pytest -q tests/unit tests/integration tests/contract tests/security tests/e2e
(cd frontend && npx vitest run)
.venv/bin/python tests/perf/run_perf.py           # NFR-08 / NFR-10, writes docs/perf/perf-latest.json
.venv/bin/python scripts/backup.py backup && .venv/bin/python scripts/backup.py drill   # NFR-12
.venv/bin/python scripts/sbom.py --check && .venv/bin/python scripts/secret_scan.py
```

## Docker Compose (production mode)

```
sudo .venv/bin/python infra/compose/setup.py      # must run as root: random secrets, project name and ports, owned by each service's uid; --rotate replaces them
sudo docker compose --project-directory infra/compose up -d --build --wait
sudo env METRAS_COMPOSE_DIR=$PWD PATH=$PATH .venv/bin/python -m pytest -q tests/deploy/test_compose.py
```

Setup prints the HTTPS port. The only published port is the TLS edge (nginx, TLS 1.2 and 1.3 only,
HSTS), bound to `127.0.0.1`; the web app and the API are served from the same `https://` origin
(`/gw/v1/*`). Setup issues a private CA for the edge: trust `infra/compose/.secrets/edge_ca.pem`, or
replace `edge.crt`/`edge.key` with a certificate for your own host name. The gateway counts the
client's address as the edge reports it and ignores `X-Forwarded-For` from anyone else.

Evidence uploads are scanned by ClamAV (`clamav/clamav:1.4`, GPL-2.0, its own container on the
internal network) before they are stored: an infected file is refused with `422 malware_detected`
and never written, and a file that was not scanned clean cannot be downloaded. Signatures are those
baked into the image; rebuild or pull the image to update them.

Behind a TLS-intercepting proxy, pass its CA to the build only as a BuildKit secret
(`--secret id=extra_ca,src=/path/ca.crt`); it never enters an image layer.

Create the first platform administrator inside the identity container:

```
sudo docker compose --project-directory infra/compose exec identity python -m identity_svc.cli create-admin --email <operator address>
```

## Kubernetes and Terraform

`python infra/k8s/render.py` regenerates `infra/k8s/metras.yaml` (`--check` reports drift; `--pod-cidr`
sets the pod range the gateway trusts as proxies, default `10.244.0.0/16`). `infra/terraform` creates the
namespace and Secrets from the files produced by the compose setup (variable `pod_cidr`). These are
checked statically by `tests/unit/test_infra.py`. `tests/deploy/test_k8s.py` checks a live deployment
(set `METRAS_K8S_CONTEXT` to the cluster's kubectl context and `METRAS_EDGE_CA` if the CA is elsewhere);
it passed 10/10 on `kind`, TLS edge and ClamAV included.

## Continuous integration

`.github/workflows/ci.yml` runs on every push and pull request, with read-only repository permissions:
secret scan, contract and manifest drift checks, unit tests; the supply-chain gate (SBOM check,
pip-audit on both lock files and `npm audit`, any known vulnerability fails the build); frontend type
check and tests; the full integration, contract, security and browser suite (Playwright Chromium drives
the whole journey in Arabic and English and uploads the screenshots as the `ui-screenshots` artifact);
and the compose deployment from a clean checkout with the real TLS edge and ClamAV.

## Backup and restore

`scripts/backup.py backup` writes an AES-256-GCM sealed archive (database dump, encrypted evidence
store, manifest of per-table digests) under `var/backups/`, keyed by `var/backup.key` (32 random
bytes, `0600`, kept apart from the database credentials). Schedule it at least daily to meet RPO ≤ 24h.
`scripts/backup.py drill` restores the newest backup into a separate throw-away cluster and verifies
every table and evidence file. Restoring evidence for use also needs the original data key.

## Licences

Third-party components and their licences: `docs/supply-chain/sbom.cdx.json`. Data provenance:
`services/url_intel/data/PROVENANCE.md`, `services/compliance/data/PROVENANCE.md`,
`ml/model_cards/baseline-syn-v1.md`. Valkey (BSD-3-Clause) is used instead of Redis 7.4+ (RSALv2/SSPL).
