"""Example: DSGVO/GDPR PII redaction wrapper around an agent/LLM call."""
from llm_pii_shield import Shield, shield_call


@shield_call(Shield())
def call_cloud_llm(prompt: str) -> str:
    # Simulated cloud LLM response referencing the redacted placeholders
    return f"Processed safely. Confirmation sent to <EMAIL_1> for IBAN <IBAN_1>."


if __name__ == "__main__":
    user_msg = (
        "Customer Anna Weber (anna.weber@example.de, +49 170 1234567) "
        "requested refund to DE89 3704 0044 0532 0130 00. Steuer-ID: 86095742719."
    )
    safe_preview, mapping = Shield().redact(user_msg)
    print("Sent to LLM:", safe_preview)
    print("Mapping keys:", list(mapping.keys()))
    print("Restored output:", call_cloud_llm(user_msg))
