<p align="center">
  <img src="assets/banner.svg" alt="llm-pii-shield — Local DSGVO &amp; Global Privacy Firewall for LLMs" width="100%">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.9%2B-blue?style=flat-square" alt="Python 3.9+">
  <img src="https://img.shields.io/badge/dependencies-zero-brightgreen?style=flat-square" alt="Zero Dependencies">
  <img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="MIT License">
  <img src="https://img.shields.io/badge/regions-EU%20%C2%B7%20DE%20%C2%B7%20US%20%C2%B7%20CA%20%C2%B7%20TR-0ea5e9?style=flat-square" alt="Regions">
  <img src="https://img.shields.io/badge/stack-Datanito%20AI%20Guardrails-111827?style=flat-square" alt="Datanito AI Guardrails">
</p>

<p align="center">
  <b>Local, zero-dependency privacy firewall that redacts PII and API keys before prompts leave your server — and restores real values locally.</b>
</p>

---

## Why `llm-pii-shield`?

Teams adopting LLMs under **GDPR / DSGVO**, **BSI Zero Trust LLM guidelines**, **HIPAA**, or **PIPEDA** face a simple blocker: customer IBANs, tax IDs, emails, and API secrets cannot be sent raw to external model providers.

Heavy NLP/NER stacks require hundreds of megabytes of models and still miss checksums. **`llm-pii-shield`** gives you a deterministic, sub-millisecond local layer with **zero external dependencies** and mathematical checksum validation (so random order IDs and build numbers are never mangled).

```text
Raw Input:   "Refund EUR 240 to DE89 3704 0044 0532 0130 00, Steuer-ID 86095742719, mail anna@firma.de"
Sent to LLM: "Refund EUR 240 to <IBAN_1>, Steuer-ID <DE_STEUER_ID_1>, mail <EMAIL_1>"
Restored:    "Confirmation sent to anna@firma.de for DE89 3704 0044 0532 0130 00."
```

## Supported Identifiers & Checksums

| Region / Scope | Entity Tag | Validation Method |
| :--- | :--- | :--- |
| **EU & Germany** | `IBAN` | ISO 13616 Mod-97 checksum |
| **Germany** | `DE_STEUER_ID` | Official 11-digit ISO 7064 Mod 11,10 check |
| **Germany & EU** | `EU_VAT`, `DE_MOBILE` | Country VAT formats (`DE`, `AT`, `FR`, `NL`) & `015x/016x/017x` |
| **United States** | `US_SSN`, `NA_PHONE` | SSA area/group/serial validation |
| **Canada** | `CA_SIN`, `NA_PHONE` | 9-digit Luhn checksum & prefix rules |
| **Turkey** | `TR_ID` | 11-digit TC Kimlik No checksum |
| **Global & Secrets** | `EMAIL`, `CARD`, `IP`, `PHONE`, `API_KEY` | Luhn for cards; OpenAI (`sk-`), GitHub (`ghp_`), AWS (`AKIA`) keys |

## Installation

### Option 1 — Install directly from GitHub
```bash
pip install git+https://github.com/miladsaraf/llm-pii-shield.git
```

### Option 2 — Clone for local development & testing
```bash
git clone https://github.com/miladsaraf/llm-pii-shield.git
cd llm-pii-shield
pip install -e . pytest
pytest -q
```

## Quickstart (Python)

### 1. Region Presets (`DE`, `EU`, `NA`, `TR`, `ALL`)
```python
from llm_pii_shield import Shield

shield = Shield.for_region("DE")
safe_prompt, mapping = shield.redact(
    "Customer: anna@firma.de | IBAN: DE89 3704 0044 0532 0130 00 | Steuer-ID: 86095742719"
)

llm_reply = call_your_llm(safe_prompt)
final_reply = Shield.restore(llm_reply, mapping)
```

### 2. Nested JSON / CRM / LangGraph Payloads (Collision-Free)
Counters are shared across the entire nested structure so two different emails become `<EMAIL_1>` and `<EMAIL_2>`, while repeated values keep the same token:
```python
payload = {
    "customer": {"email": "anna@firma.de", "iban": "DE89 3704 0044 0532 0130 00"},
    "cc": ["max@firma.de", "anna@firma.de"],
}
safe_payload, mapping = shield.redact_dict(payload)
restored_payload = Shield.restore_dict(safe_payload, mapping)
```

### 3. One-Line Decorator
```python
from llm_pii_shield import shield_call

@shield_call(Shield.for_region("EU"))
def ask_model(prompt: str) -> str:
    return external_llm_api(prompt)
```

## CLI & Local Privacy Playground

```bash
# Redact text or JSON from file / stdin
llm-pii-shield redact prompt.txt --json

# Fail CI or Git pre-commit if PII or API keys are detected (exit code 1)
llm-pii-shield check prompt.txt

# Launch the local browser playground (zero dependencies)
llm-pii-shield serve --port 8766
```

## Scope & Limitations
- Detects **structured identifiers and secrets** deterministically. It does not detect free-text person names or street addresses out of the box; pass a custom NER detector via `Shield(extra=...)` when needed.
- Technical safeguard supporting privacy engineering; not legal advice or a formal compliance certification.

## Part of Datanito AI Guardrails
<p align="center">
  <img src="assets/flow.svg" alt="Datanito AI Guardrails 3-layer architecture" width="100%">
</p>

| Layer | Repository | Purpose |
| :--- | :--- | :--- |
| **1 · Privacy** | [`llm-pii-shield`](https://github.com/miladsaraf/llm-pii-shield) | Local PII & API-key redaction (EU/DE, US, CA, TR) |
| **2 · Grounding** | [`rag-eval-gate`](https://github.com/miladsaraf/rag-eval-gate) | RAG citation verification, numeric hallucination & injection gate |
| **3 · Oversight** | [`agent-approval`](https://github.com/miladsaraf/agent-approval) | Fail-closed human sign-off, emergency halt & SHA-256 audit log |

## License & Author
MIT License — Copyright (c) 2026 [Milad Saraf](https://miladsaraf.com) · [Datanito](https://datanito.com).
