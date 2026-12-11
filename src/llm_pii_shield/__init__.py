"""llm-pii-shield: redact personal data before text goes to an LLM, restore it after."""
from .shield import Shield, Match, shield_call
__all__ = ["Shield", "Match", "shield_call"]
__version__ = "0.5.0"
