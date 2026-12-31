# Changelog

## 0.6.0
- Fix: European IBANs that are followed by a short word (e.g. "…AT61 1904 3002 3457 3201 please") are now redacted. The greedy IBAN pattern could swallow the next word, fail the checksum and silently drop the match, so only some IBAN shapes were caught.
- Fix: `iban_ok` now also checks the SWIFT IBAN registry length for the country, so a truncated or padded IBAN with a valid-looking mod-97 value is rejected.
- The browser playground (hosted and `llm-pii-shield serve`) now detects IBANs from every country in lowercase and with hyphen separators, matching the library, and ships an EU payout sample with NL, AT, PL and GB IBANs.

## 0.5.0
- New EU identifiers with checksum validation: `PL_PESEL` (Poland, weighted mod-10), `FR_NIR` (France INSEE, mod-97 key), `ES_DNI` (Spain, mod-23 control letter). Included in the `EU` and `ALL` regions.
- New secret kinds: `JWT`, `PRIVATE_KEY` (complete PEM blocks, with fail-safe redaction of unterminated blocks), and more `API_KEY` shapes (Stripe live keys, Slack `xox*`, Google `AIza`). All regions include secrets.
- CLI: `--region DE|EU|NA|TR|ALL` on `redact` and `check` (overridable with `--kinds`); `Shield.list_kinds()` / `Shield.list_regions()` for discoverability.
- Validators now reject non-ASCII digits everywhere (e.g. Arabic-Indic digits no longer pass Luhn or ID checks).
- Packaging: ships a `py.typed` marker.
- CI: pinned to `ubuntu-24.04` so Python 3.9-3.14 are all available on the runner.

## 0.4.0
- Fix: placeholders already present in the input can no longer collide with generated ones (`redact`, `redact_dict`).
- Fix: restoration is a single pass, so inserted values cannot trigger further replacements.
- Fix: version strings such as `v10.2.3.4` are no longer redacted as IP addresses.
- Fix: unknown entity kinds now raise an error instead of silently disabling detection; an empty kind list selects no built-in detectors.
- Fix: the CLI supports Python 3.9, preserves input newlines, and restores legacy `llm-pii-shield [file]` invocation.
- Fix: empty and non-numeric values no longer pass Luhn validation.
- Security: the local playground validates localhost hosts and origins, rejects malformed requests, caps bodies at 1 MB, and sends no-store/security headers.
- CI: test every supported Python version from 3.9 through 3.14 and build/install the wheel.
