# llm-pii-shield — Deutsche Kurzbeschreibung

**Lokale, null-abhängige PII- und API-Key-Firewall für LLM-Prompts.** Sensible Daten werden erkannt und ersetzt, *bevor* der Text Ihren Server verlässt, und nach der Modellantwort lokal wiederhergestellt.

## Erkennung (mit Prüfziffernvalidierung)

| Bereich | Typen |
| :--- | :--- |
| EU / Deutschland | IBAN (ISO 13616), Steuer-ID (ISO 7064), EU-USt-IdNr, deutsche Mobilnummern |
| Polen / Frankreich / Spanien | PESEL, NIR (INSEE), DNI |
| USA / Kanada | SSN, kanadische SIN |
| Türkei | TC Kimlik |
| Global & Secrets | E-Mail, Kreditkarten (Luhn), IPv4, JWTs, PEM-Private-Keys, API-Keys (OpenAI, Stripe, GitHub, AWS, Slack, Google) |

Typische Prompts werden in deutlich unter einer Millisekunde verarbeitet — deterministisch, ohne Modell, ohne Netzwerk, ohne Abhängigkeiten.

```python
from llm_pii_shield import Shield

shield = Shield.for_region("DE")  # DE, EU, NA, TR oder ALL
safe, mapping = shield.redact("Kunde anna@firma.de, IBAN DE89 3704 0044 0532 0130 00")
print(Shield.restore(call_your_llm(safe), mapping))
```

CLI: `llm-pii-shield redact prompt.txt --json` · `llm-pii-shield check prompt.txt` (Exit 1 bei Funden, für CI/Pre-Commit)

Die vollständige Dokumentation (Englisch) finden Sie im [Haupt-README](../README.md).
