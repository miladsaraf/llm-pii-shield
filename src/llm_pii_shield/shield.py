from __future__ import annotations
import functools
import re
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence, Tuple
from .validators import ca_sin_ok, de_steuer_id_ok, iban_ok, luhn, tr_id_ok, us_ssn_ok


@dataclass(frozen=True)
class Match:
    kind: str
    start: int
    end: int
    text: str


# Order determines overlap priority (earlier wins)
_PATTERNS: List[Tuple[str, "re.Pattern[str]", Optional[Callable[[str], bool]]]] = [
    ("API_KEY", re.compile(r"\b(?:sk-(?:proj-|live-)?[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16})\b"), None),
    ("EMAIL", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), None),
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"), iban_ok),
    ("EU_VAT", re.compile(r"\b(?:DE\d{9}|ATU\d{8}|NL\d{9}B\d{2}|FR[A-HJ-NP-Z0-9]{2}\d{9})\b"), None),
    ("DE_STEUER_ID", re.compile(r"(?<!\d)\d{2}[ -]?\d{3}[ -]?\d{3}[ -]?\d{3}(?!\d)"), de_steuer_id_ok),
    ("TR_ID", re.compile(r"(?<!\d)\d{11}(?!\d)"), tr_id_ok),
    ("US_SSN", re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"), us_ssn_ok),
    ("CA_SIN", re.compile(r"(?<!\d)\d{3}[ -]\d{3}[ -]\d{3}(?!\d)"), ca_sin_ok),
    ("CARD", re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"), lambda s: luhn(re.sub(r"\D", "", s)) and 13 <= len(re.sub(r"\D", "", s)) <= 19),
    ("IP", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), None),
    ("PHONE", re.compile(r"(?<![\w+])(?:\+|00)\d{1,3}[\s().-]*\d(?:[\s().-]*\d){6,12}(?!\d)"), None),
    ("DE_MOBILE", re.compile(r"(?<!\d)01[567]\d[\s/-]?\d{7,8}(?!\d)"), None),
    ("NA_PHONE", re.compile(r"(?<!\d)\(\d{3}\)\s?\d{3}-\d{4}(?!\d)"), None),
]



_REGION_KINDS = {
    "DE": ("API_KEY", "EMAIL", "IBAN", "EU_VAT", "DE_STEUER_ID", "DE_MOBILE", "PHONE", "CARD", "IP"),
    "EU": ("API_KEY", "EMAIL", "IBAN", "EU_VAT", "DE_STEUER_ID", "DE_MOBILE", "PHONE", "CARD", "IP"),
    "NA": ("API_KEY", "EMAIL", "US_SSN", "CA_SIN", "NA_PHONE", "PHONE", "CARD", "IP"),
    "TR": ("API_KEY", "EMAIL", "IBAN", "TR_ID", "PHONE", "CARD", "IP"),
    "ALL": tuple(k for k, _, _ in _PATTERNS),
}

class Shield:
    """Redact personal data & secrets with reversible placeholders like <EMAIL_1>.
    Covers EU/DE (IBAN, Steuer-ID, EU VAT, mobile), US (SSN, phone), Canada (SIN, phone),
    Turkey (TC Kimlik), payment cards, IPv4 addresses, and LLM/cloud API keys.
    Pass `extra` to plug in a custom NER detector for names or street addresses."""

    def __init__(
        self,
        kinds: Optional[Sequence[str]] = None,
        extra: Optional[Callable[[str], List[Match]]] = None,
    ):
        self.kinds = set(kinds) if kinds else {k for k, _, _ in _PATTERNS}
        self.extra = extra

    def find(self, text: str) -> List[Match]:
        found: List[Match] = []
        for kind, rx, check in _PATTERNS:
            if kind not in self.kinds:
                continue
            for m in rx.finditer(text):
                if check is None or check(m.group()):
                    found.append(Match(kind, m.start(), m.end(), m.group()))
        if self.extra:
            found.extend(self.extra(text))
        taken: List[Match] = []
        for m in found:
            if not any(m.start < t.end and t.start < m.end for t in taken):
                taken.append(m)
        return sorted(taken, key=lambda m: m.start)

    def _redact_with_state(
        self,
        text: str,
        mapping: Dict[str, str],
        seen: Dict[Tuple[str, str], str],
        counts: Dict[str, int],
    ) -> str:
        out, pos = [], 0
        for m in self.find(text):
            key = (m.kind, m.text)
            if key not in seen:
                counts[m.kind] = counts.get(m.kind, 0) + 1
                seen[key] = f"<{m.kind}_{counts[m.kind]}>"
                mapping[seen[key]] = m.text
            out.append(text[pos:m.start])
            out.append(seen[key])
            pos = m.end
        out.append(text[pos:])
        return "".join(out)

    def redact(self, text: str) -> Tuple[str, Dict[str, str]]:
        mapping: Dict[str, str] = {}
        seen: Dict[Tuple[str, str], str] = {}
        counts: Dict[str, int] = {}
        return self._redact_with_state(text, mapping, seen, counts), mapping

    @classmethod
    def for_region(cls, region: str = "ALL", extra: Optional[Callable[[str], List[Match]]] = None) -> "Shield":
        key = region.upper()
        if key not in _REGION_KINDS:
            raise ValueError(f"Unknown region {region!r}. Choose from: {', '.join(_REGION_KINDS)}")
        return cls(kinds=_REGION_KINDS[key], extra=extra)

    def redact_dict(self, data: dict) -> Tuple[dict, Dict[str, str]]:
        """Recursively redact all string values inside a JSON/dict payload with shared counters."""
        mapping: Dict[str, str] = {}
        seen: Dict[Tuple[str, str], str] = {}
        counts: Dict[str, int] = {}

        def _walk(obj):
            if isinstance(obj, str):
                return self._redact_with_state(obj, mapping, seen, counts)
            if isinstance(obj, list):
                return [_walk(x) for x in obj]
            if isinstance(obj, dict):
                return {k: _walk(v) for k, v in obj.items()}
            return obj

        return _walk(data), mapping

    @classmethod
    def restore_dict(cls, data: dict, mapping: Dict[str, str]) -> dict:
        """Recursively restore placeholders inside a JSON/dict payload."""
        def _walk(obj):
            if isinstance(obj, str):
                return cls.restore(obj, mapping)
            if isinstance(obj, list):
                return [_walk(x) for x in obj]
            if isinstance(obj, dict):
                return {k: _walk(v) for k, v in obj.items()}
            return obj

        return _walk(data)

    @staticmethod
    def restore(text: str, mapping: Dict[str, str]) -> str:
        for ph in sorted(mapping, key=len, reverse=True):
            text = text.replace(ph, mapping[ph])
        return text


def shield_call(shield: Optional[Shield] = None):
    """Decorator for `ask(prompt: str) -> str`: model sees placeholders, caller gets real values back."""
    sh = shield or Shield()

    def deco(fn):
        @functools.wraps(fn)
        def wrapper(prompt: str, *a, **kw):
            safe, mp = sh.redact(prompt)
            return sh.restore(fn(safe, *a, **kw), mp)

        return wrapper

    return deco
