# Evaluation coverage

This note separates three questions that are easy to blur together when evaluating PII protection:

1. Does a repeated direct identifier keep a stable placeholder?
2. Does OCR damage break direct-identifier detection?
3. Can ordinary details re-identify someone indirectly even when no direct identifier is present?

`llm-pii-shield` is a deterministic regex and checksum layer with reversible placeholders. It is not a statistical anonymizer, a general NER model, or an OCR repair system.

## Audit of the public evaluation set (2026-12-25)

The public [`datanito/gdpr-pii-guardrail-eval`](https://huggingface.co/datasets/datanito/gdpr-pii-guardrail-eval) dataset contains 80 synthetic rows: 60 PII rows and 20 clean rows, split evenly between German and English.

| Bucket | In the 80-row dataset? | In repository tests before this fixture? | New fixture coverage |
| :-- | :-- | :-- | :-- |
| Repeated identities | Not separate. Each expected entity value occurs exactly once in its row; no row tests repeated mentions or multiple people sharing attributes. | Unit tests cover repeated raw emails and nested-dict reuse, but not as a grouped identity fixture. | 4 cases: repeated email, repeated email/phone, two similar entities, and one IBAN in two formatting variants. |
| OCR damage | No. Texts use clean, normally formatted identifiers. | Tests cover zero-width characters, Unicode/fullwidth digits and mixed-case/lowercase IBANs, but not OCR glyph substitutions or stray spaces. | 4 cases: O/0 and I/1 glyph substitution, stray email spaces, hyphenated IBAN, and mixed-case email. The first two are strict xfails documenting current gaps; hyphenated IBANs now redact as a single IBAN. |
| Quasi-identifier combinations | No dedicated bucket. Clean rows are generic sentences; PII rows include direct identifiers such as names and addresses instead of testing indirect re-identification alone. | None. The library has no k-anonymity, generalization or suppression step. | 3 cases combining rare role, postcode, exact dates, age and household details. Tests assert that the direct-identifier detector leaves them untouched. |

## Fixture layout

`tests/fixtures/pii_eval_coverage.jsonl` contains 11 synthetic cases and `tests/test_eval_coverage.py` runs them in three separate category tests:

- `repeated_identities`: checks stable placeholder reuse for the same raw value, distinct placeholders for different entities, and exact restoration. Placeholders are keyed by exact raw value; formatting variants are redacted separately so restoration can reproduce each spelling.
- `ocr_damage`: checks direct identifiers after OCR-style damage. Externally visible mixed-case email addresses already work. Hyphenated IBANs are accepted as IBAN group separators and redacted as a single `<IBAN_n>`; the validator strips hyphens before checksum validation. Two known gaps remain marked `known_gap: true` and run as strict xfails (O/0 and I/1 glyph substitutions, stray email spaces); fixing one will surface as an unexpected pass and prompt updating the fixture rather than silently changing behavior.
- `quasi_identifier_combinations`: asserts that no direct identifier is detected. This is a scope boundary, not a success metric. Preventing indirect re-identification requires upstream controls such as minimizing or generalizing dates, ages, locations and roles, checking k-anonymity or another disclosure-risk model for the release context, and human review.

Run only these fixtures with:

```bash
pytest -q tests/test_eval_coverage.py
```

The fixture values are synthetic and use reserved example domains. It is safe to extend with additional synthetic cases, but do not add real personal data or production secrets.
