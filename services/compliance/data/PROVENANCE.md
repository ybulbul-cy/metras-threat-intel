# Compliance catalogue provenance

`demo_framework.json` (code `DEMO-SYNTH`) is a synthetic catalogue written for this repository's tests
(CC0-1.0). It is **not** an NCA ECC, NESA/UAE IA or any official text and must not be presented as one.
It is refused in `MTR_ENV=prod` (see `catalogue.py`).

No licensed NCA/NESA control text was available while building this release, so FR-20 is
NOT EXECUTED for real frameworks. An operator with a licence imports the official text through
`POST /v1/admin/frameworks` with its `source_url`, `licence` and `content_hash`; a platform admin then
verifies the licence before any organisation can start an assessment on it.
