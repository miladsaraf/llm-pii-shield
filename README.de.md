<p align="center"><img src="https://raw.githubusercontent.com/miladsaraf/llm-pii-shield/main/assets/banner.jpg" alt="llm-pii-shield von Datanito — PII- und Secret-Schwärzung ganz ohne Abhängigkeiten" width="100%"></p>

<p align="center">
  <a href="https://github.com/miladsaraf/llm-pii-shield/actions/workflows/ci.yml"><img src="https://github.com/miladsaraf/llm-pii-shield/actions/workflows/ci.yml/badge.svg" alt="tests"></a>
  <a href="https://pypi.org/project/llm-pii-shield/"><img src="https://badge.fury.io/py/llm-pii-shield.svg" alt="PyPI version"></a>
  <img src="https://img.shields.io/badge/python-3.9%2B-3776ab?style=flat-square" alt="Python">
  <img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="MIT">
  <img src="https://img.shields.io/badge/runtime%20dependencies-zero-brightgreen?style=flat-square" alt="Zero runtime dependencies">
  <img src="https://img.shields.io/badge/stack-Datanito%20AI%20Guardrails-111827?style=flat-square" alt="Datanito AI Guardrails">
</p>

<p align="center"><a href="https://github.com/miladsaraf/llm-pii-shield/blob/main/README.md">English</a> | <a href="https://github.com/miladsaraf/llm-pii-shield/blob/main/README.de.md">Deutsch</a></p>

<p align="center"><b>PII- und Secret-Firewall für LLM-Prompts — ganz ohne Abhängigkeiten. Schwärzen, bevor der Text Ihren Server verlässt, und die Originalwerte danach wiederherstellen. Gebaut für EU-DSGVO/GDPR, US (CCPA/HIPAA) und globale Enterprise-Datenschutzanforderungen.</b></p>

## Warum

IBANs, Steuer-IDs, E-Mails und API-Keys von Kunden sollten nicht im Rohformat an einen externen Modellanbieter gesendet werden. Schwere NER-Stacks benötigen hunderte Megabyte an Modellen und übersehen trotzdem Prüfziffern. `llm-pii-shield` ist eine deterministische Schicht: Reguläre Ausdrücke plus Prüfziffernvalidierung, kein Modell, kein Netzwerk, keine Abhängigkeiten. Typische Prompts werden deutlich unter einer Millisekunde verarbeitet (etwa 0,04 ms für eine kurze Zeichenkette und etwa 0,8 ms für einen Text mit 12.000 Zeichen auf einem Container mit 2 vCPUs; messen Sie auf Ihrer eigenen Hardware).

<p align="center"><img src="https://raw.githubusercontent.com/miladsaraf/llm-pii-shield/main/assets/demo.svg" alt="Terminal-Demo mit echter Ausgabe" width="760"></p>

```text
Raw:       "Refund EUR 240 to DE89 3704 0044 0532 0130 00, Steuer-ID 86095742719, mail anna@firma.de"
To the LLM: "Refund EUR 240 to <IBAN_1>, Steuer-ID <DE_STEUER_ID_1>, mail <EMAIL_1>"
Restored:  the model's reply, with the real values put back locally
```

## Was erkannt wird

| Bereich | Entität | Validierung |
| :-- | :-- | :-- |
| EU / Deutschland | `IBAN` | ISO 13616 mod-97 |
| Deutschland | `DE_STEUER_ID` | 11-stellige Prüfung (ISO 7064 mod 11,10) |
| Deutschland / EU | `EU_VAT`, `DE_MOBILE` | USt-IdNr.-Formate (DE, AT, FR, NL), 015x/016x/017x |
| Polen | `PL_PESEL` | 11-stellige PESEL-Prüfziffer (gewichtetes mod-10-Verfahren) |
| Frankreich | `FR_NIR` | 13 Stellen + zweistelliger INSEE-Schlüssel (mod 97) |
| Spanien | `ES_DNI` | 8 Stellen + Kontrollbuchstabe (mod 23) |
| Vereinigte Staaten | `US_SSN`, `NA_PHONE` | SSA-Regeln für Area/Group/Serial |
| Kanada | `CA_SIN` | Luhn-Verfahren + Präfixregeln |
| Türkei | `TR_ID` | 11-stellige TC-Kimlik-Prüfziffer |
| Global | `EMAIL`, `CARD`, `IP`, `PHONE` | Luhn-Verfahren für Karten |
| Secrets | `API_KEY`, `JWT`, `PRIVATE_KEY` | OpenAI `sk-`, Stripe `sk_live_`/`rk_live_`, GitHub `ghp_`/`github_pat_`, AWS `AKIA`, Slack `xox*`, Google `AIza`, JWTs, vollständige PEM-Private-Key-Blöcke |

Versionszeichenfolgen wie `v10.2.3.4` werden nicht als IP-Adressen behandelt, und Platzhalter, die bereits in Ihrer Eingabe vorhanden sind, kollidieren niemals mit generierten Platzhaltern.

## Installation

```bash
pip install llm-pii-shield
```

## Schnellstart

```python
from llm_pii_shield import Shield

shield = Shield.for_region("DE")          # DE, EU, NA, TR or ALL
safe, mapping = shield.redact("Customer anna@firma.de, IBAN DE89 3704 0044 0532 0130 00")
reply = call_your_llm(safe)
print(Shield.restore(reply, mapping))
```

Verschachtelte JSON- und CRM-Payloads teilen sich die Zähler über die gesamte Struktur:

```python
safe_payload, mapping = shield.redact_dict({"customer": {"email": "anna@firma.de"}, "cc": ["max@firma.de", "anna@firma.de"]})
restored = Shield.restore_dict(safe_payload, mapping)
```

Form mit Decorator:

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

Der Playground antwortet ausschließlich auf Anfragen an Localhost und begrenzt Request-Bodies auf 1 MB.

## Einschränkungen

- Erkennt **strukturierte Identifikatoren und Secrets**. Freitext-Namen oder Straßenadressen werden nicht gefunden; binden Sie Ihren eigenen Detektor über `Shield(extra=...)` ein.
- Die Erkennung über Regex plus Prüfziffern führt zu False Positives und False Negatives. Testen Sie das Verfahren mit Ihren eigenen Daten, bevor Sie sich darauf verlassen.
- Wiederherstellungs-Mappings enthalten die originalen sensiblen Werte. Halten Sie sie im Speicher oder schützen Sie sie wie die Quelldaten — senden Sie sie niemals an das Modell und schreiben Sie sie nicht in gewöhnliche Logs.
- Stellen Sie nur die Antwort wieder her, die zu dem geschwärzten Prompt gehört. Erfindet eine Antwort einen bekannten Platzhalter, setzt die Wiederherstellung dessen Originalwert ein; wiederhergestellter Text ist kein Nachweis einer Berechtigung oder Absicht.
- Dies ist eine technische Schutzmaßnahme für Privacy Engineering. Sie ist keine Rechtsberatung und keine Compliance-Zertifizierung (weder DSGVO/GDPR noch HIPAA oder Ähnliches).

## Teil von Datanito

<p align="center"><img src="https://raw.githubusercontent.com/miladsaraf/llm-pii-shield/main/assets/flow.svg" alt="Datanito AI Guardrails" width="100%"></p>

| Schicht | Repository | Was es tut |
| :-- | :-- | :-- |
| 1 · Datenschutz | [`llm-pii-shield`](https://github.com/miladsaraf/llm-pii-shield) | Schwärzt PII und API-Keys, bevor Text Ihren Server verlässt |
| 2 · Erdung | [`rag-eval-gate`](https://github.com/miladsaraf/rag-eval-gate) | Prüft RAG-Antworten auf Zitate, Zahlen und injizierte Anweisungen |
| 3 · Aufsicht | [`agent-approval`](https://github.com/miladsaraf/agent-approval) | Menschliche Freigabe für Agent-Tool-Aufrufe mit manipulationssicherem Log |
| Begleitend | [`pqc-cbom-scan`](https://github.com/miladsaraf/pqc-cbom-scan) | Findet quantenanfällige Kryptografie und exportiert eine CBOM |
| Begleitend | [`llm-edge-runtime`](https://github.com/miladsaraf/llm-edge-runtime) | Private lokale KI-Workstation — Gedächtnis, Vision, Websuche und sandboxed Agent-Tools |
| Vorschau | [`Datanito-OSS-1-1.5B`](https://huggingface.co/datanito/Datanito-OSS-1-1.5B) | Datenpipeline für das geplante Modell Datanito-OSS-1-1.5B |

## Lizenz

MIT. Copyright (c) 2026 [Milad Saraf](https://miladsaraf.com), [Datanito](https://datanito.com). Siehe [LICENSE](https://github.com/miladsaraf/llm-pii-shield/blob/main/LICENSE).
Fragen und Sicherheitsmeldungen: info@miladsaraf.com (siehe [SECURITY.md](https://github.com/miladsaraf/llm-pii-shield/blob/main/SECURITY.md)).
