# Data provenance for url_intel

## public_suffix_list.dat
- Source: Public Suffix List (https://publicsuffix.org/list/public_suffix_list.dat), as bundled in the
  `tldextract` 5.4.0 package installed in this environment (`.tld_set_snapshot`).
- Header: `VERSION: 2025-04-07_15-51-09_UTC`, `COMMIT: 5fc8d12c1624ddbc56a80e944aca151a8ee466a1`.
- Licence: Mozilla Public License 2.0 (stated in the file header).
- SHA-256: `b69315c085d53972724b8f2df111ffc329b0c84fe0a47d62c8c91655cc774a38` (checked at service start).
- Deviation: the SRS asks for an up-to-date pinned list. publicsuffix.org was not reachable from the build
  environment (egress proxy refused the host), so the newest list available offline was pinned. To update:
  download the list from publicsuffix.org only, review the diff, replace this file, update the SHA-256 in
  `url_intel_svc/psl.py` and this note, and rerun `tests/unit/test_url_local.py`.

## Homoglyph table (url_intel_svc/lookalike.py)
- Hand-written subset of character pairs that are commonly confused (Latin/Cyrillic/Greek, digits, Arabic
  letter variants, multi-letter sequences such as `rn`→`m`). It follows the idea of Unicode TR39 skeletons
  but is **not** a copy of `confusables.txt`, which could not be downloaded here. It is narrower than the
  full Unicode table; this limitation is listed in docs/TEST_REPORT.md.
