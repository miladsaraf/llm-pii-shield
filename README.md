<p align="center"><img src="https://raw.githubusercontent.com/miladsaraf/llm-pii-shield/main/assets/banner.jpg" alt="llm-pii-shield by Datanito — zero-dependency PII & secret redaction" width="100%"></p>

<p align="center">
  <a href="https://github.com/miladsaraf/llm-pii-shield/actions/workflows/ci.yml"><img src="https://github.com/miladsaraf/llm-pii-shield/actions/workflows/ci.yml/badge.svg" alt="tests"></a>
  <a href="https://pypi.org/project/llm-pii-shield/"><img src="https://badge.fury.io/py/llm-pii-shield.svg" alt="PyPI version"></a>
  <a href="https://huggingface.co/spaces/datanito/pii-shield-playground"><img src="https://img.shields.io/badge/playground-live-ff9d00?style=flat-square" alt="Live playground"></a>
  <img src="https://img.shields.io/badge/python-3.9%2B-3776ab?style=flat-square" alt="Python">
  <img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="MIT">
  <img src="https://img.shields.io/badge/runtime%20dependencies-zero-brightgreen?style=flat-square" alt="Zero runtime dependencies">
  <img src="https://img.shields.io/badge/stack-Datanito%20AI%20Guardrails-111827?style=flat-square" alt="Datanito AI Guardrails">
</p>

<p align="center"><a href="https://github.com/miladsaraf/llm-pii-shield/blob/main/README.md">English</a> | <a href="https://github.com/miladsaraf/llm-pii-shield/blob/main/README.de.md">Deutsch</a></p>

<p align="center"><b>Zero-dependency PII &amp; secret firewall for LLM prompts. Redact before the text leaves your server, restore the real values afterwards. Built for EU GDPR/DSGVO, US (CCPA/HIPAA), and global enterprise privacy requirements.</b></p>

## Why

Customer IBANs, tax IDs, emails and API keys should not be sent raw to an external model provider. Heavy NER stacks need hundreds of MB of models and still miss checksums. `llm-pii-shield` is a deterministic layer: regexes plus checksum validation, no model, no network, no dependencies. Typical prompts are processed in well under a millisecond (about 0.04 ms for a short string and about 0.8 ms for a 12,000-character text on a 2 vCPU container; measure on your own hardware).

<p align="center"><img src="https://raw.githubusercontent.com/miladsaraf/llm-pii-shield/main/docs/llm-pii-shield.gif" alt="Terminal demo with real output — dark themed, monospace font, results shown in terminal style" width="760"></p>

```text
Raw:       "Refund EUR 240 to DE89 3704 0044 0532 0130 00, Steuer-ID 86095742719, mail anna@firma.de"
To the LLM: "Refund EUR 240 to <IBAN_1>, Steuer-ID <DE_STEUER_ID_1>, mail <EMAIL_1>"
Restored:  the model's reply, with the real values put back locally
```

## What it detects

| Scope | Entity | Validation |
| :-- | :-- | :-- |
| Europe / global | `IBAN` (80+ countries) | ISO 13616 mod-97 + SWIFT registry length per country |
| Germany | `DE_STEUER_ID` | 11-digit check (ISO 7064 mod 11,10) |
| Germany / EU | `EU_VAT`, `DE_MOBILE` | VAT formats (DE, AT, FR, NL), 015x/016x/017x |
| Poland | `PL_PESEL` | 11-digit PESEL weighted mod-10 checksum |
| France | `FR_NIR` | 13 digits + 2-digit INSEE key (mod 97) |
| Spain | `ES_DNI` | 8 digits + control letter (mod 23) |
| United States | `US_SSN`, `NA_PHONE` | SSA area/group/serial rules |
| Canada | `CA_SIN` | Luhn + prefix rules |
| Turkey | `TR_ID` | 11-digit TC Kimlik checksum |
| Global | `EMAIL`, `CARD`, `IP`, `PHONE` | Luhn for cards |
| Secrets | `API_KEY`, `JWT`, `PRIVATE_KEY` | OpenAI `sk-`, Stripe `sk_live_`/`rk_live_`, GitHub `ghp_`/`github_pat_`, AWS `AKIA`, Slack `xox*`, Google `AIza`, JWTs, complete PEM private-key blocks |

Version strings such as `v10.2.3.4` are not treated as IP addresses, and placeholders already present in your input never collide with generated ones.

## Install

```bash
pip install llm-pii-shield
```

## Quickstart

```python
from llm_pii_shield import Shield

shield = Shield.for_region("DE")          # DE, EU, NA, TR or ALL
safe, mapping = shield.redact("Customer anna@firma.de, IBAN DE89 3704 0044 0532 0130 00")
reply = call_your_llm(safe)
print(Shield.restore(reply, mapping))
```

Nested JSON and CRM payloads share counters across the whole structure:

```python
safe_payload, mapping = shield.redact_dict({"customer": {"email": "anna@firma.de"}, "cc": ["max@firma.de", "anna@firma.de"]})
restored = Shield.restore_dict(safe_payload, mapping)
```

Decorator form:

```python
from llm_pii_shield import shield_call

@shield_call(Shield.for_region("EU"))
def ask_model(prompt: str) -> str:
    return external_llm_api(prompt)
```

## CLI

```bash
llm-pii-shield redact prompt.txt --json                  # redact a file or stdin
llm-pii-shield redact prompt.txt --region EU --json      # scope to a region preset (DE, EU, NA, TR, ALL)
llm-pii-shield check prompt.txt                          # exit 1 if PII or keys found (CI, pre-commit)
llm-pii-shield serve --port 8766                         # local browser playground
```

The local playground only answers requests addressed to localhost and caps request bodies at 1 MB.

Or try the hosted browser playground — everything runs client-side, nothing leaves your browser: [datanito/pii-shield-playground](https://huggingface.co/spaces/datanito/pii-shield-playground) (all Datanito playgrounds: [datanito/playgrounds](https://huggingface.co/spaces/datanito/playgrounds)).

## Limits

- Finds **structured identifiers and secrets**. It does not find free-text names or street addresses; plug in your own detector with `Shield(extra=...)`.
- It does not repair OCR damage, generalize quasi-identifiers or provide k-anonymity. The separate fixtures in [`docs/evaluation-coverage.md`](https://github.com/miladsaraf/llm-pii-shield/blob/main/docs/evaluation-coverage.md) show what is covered and where known gaps remain.
- Regex plus checksum detection has false positives and false negatives. Test it on your own data before relying on it.
- Restoration mappings contain the original sensitive values. Keep them in memory or protect them like the source data; never send them to the model or write them to ordinary logs.
- Restore only the response associated with the redacted prompt. If a response invents a known placeholder, restoration inserts that placeholder's original value; restored text is not proof of authorization or intent.
- This is a technical safeguard for privacy engineering. It is not legal advice and not a compliance certification (GDPR, HIPAA or otherwise).

## Part of Datanito

<p align="center"><img src="https://raw.githubusercontent.com/miladsaraf/llm-pii-shield/main/assets/flow.svg" alt="Datanito AI Guardrails" width="100%"></p>

| Layer | Repository | What it does |
| :-- | :-- | :-- |
| 1 · Privacy | [`llm-pii-shield`](https://github.com/miladsaraf/llm-pii-shield) | Redacts PII and API keys before text leaves your server |
| 2 · Grounding | [`rag-eval-gate`](https://github.com/miladsaraf/rag-eval-gate) | Checks RAG answers for citations, numbers and injected instructions |
| 3 · Oversight | [`agent-approval`](https://github.com/miladsaraf/agent-approval) | Human sign-off for agent tool calls, with a tamper-evident log |
| Companion | [`pqc-cbom-scan`](https://github.com/miladsaraf/pqc-cbom-scan) | Finds quantum-vulnerable cryptography, exports a CBOM |
| Companion | [`llm-edge-runtime`](https://github.com/miladsaraf/llm-edge-runtime) | Private local AI workstation — memory, vision, web search, and sandboxed agent tools |
| Preview | [`Datanito-OSS-1-1.5B`](https://huggingface.co/datanito/Datanito-OSS-1-1.5B) | Data pipeline for the planned Datanito-OSS-1-1.5B model |

## License

MIT. Copyright (c) 2026 [Milad Saraf](https://miladsaraf.com), [Datanito](https://datanito.com). See [LICENSE](https://github.com/miladsaraf/llm-pii-shield/blob/main/LICENSE).
Questions and security reports: info@miladsaraf.com (see [SECURITY.md](https://github.com/miladsaraf/llm-pii-shield/blob/main/SECURITY.md)).
