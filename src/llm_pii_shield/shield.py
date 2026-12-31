from __future__ import annotations
import functools
import re
import unicodedata
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Sequence, Tuple
from .validators import (
    ca_sin_ok,
    de_steuer_id_ok,
    es_dni_ok,
    fr_nir_ok,
    iban_ok,
    luhn,
    pl_pesel_ok,
    tr_id_ok,
    us_ssn_ok,
)


@dataclass(frozen=True)
class Match:
    kind: str
    start: int
    end: int
    text: str


_VERSION_CONTEXT = re.compile(r"(?:\bv|version|ver\.?|release|build|rev\.?)\s*[:=]?\s*$", re.I)
_PLACEHOLDER = re.compile(r"<[A-Z][A-Z0-9_]*_\d+>")

# Order determines overlap priority (earlier wins)
_PATTERNS: List[Tuple[str, "re.Pattern[str]", Optional[Callable[[str], bool]]]] = [
    ("API_KEY", re.compile(r"\b(?:sk-(?:proj-|live-)?[A-Za-z0-9_-]{20,}|(?:sk|rk)_live_[0-9A-Za-z]{16,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35})\b"), None),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b"), None),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN ((?:[A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?))-----.*?(?:-----END \1-----|\Z)", re.DOTALL), None),
    ("EMAIL", re.compile(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), None),
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?:[- ]?[A-Z0-9]{4}){2,7}(?:[- ]?[A-Z0-9]{1,4})?\b", re.I), iban_ok),
    ("EU_VAT", re.compile(r"\b(?:DE\d{9}|ATU\d{8}|NL\d{9}B\d{2}|FR[A-HJ-NP-Z0-9]{2}\d{9})\b"), None),
    ("DE_STEUER_ID", re.compile(r"(?<!\d)\d{2}[ -]?\d{3}[ -]?\d{3}[ -]?\d{3}(?!\d)"), de_steuer_id_ok),
    ("TR_ID", re.compile(r"(?<!\d)\d{11}(?!\d)"), tr_id_ok),
    ("PL_PESEL", re.compile(r"(?<!\d)\d{11}(?!\d)"), pl_pesel_ok),
    ("US_SSN", re.compile(r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"), us_ssn_ok),
    ("CA_SIN", re.compile(r"(?<!\d)\d{3}[ -]\d{3}[ -]\d{3}(?!\d)"), ca_sin_ok),
    ("FR_NIR", re.compile(r"(?<!\d)[12]\d{14}(?!\d)"), fr_nir_ok),
    ("ES_DNI", re.compile(r"(?<![\w])\d{8}[A-Za-z](?![\w])"), es_dni_ok),
    ("CARD", re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"), lambda s: luhn(re.sub(r"[^0-9]", "", s)) and 13 <= len(re.sub(r"[^0-9]", "", s)) <= 19),
    ("IP", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), None),
    ("PHONE", re.compile(r"(?<![\w+])(?:\+|00)\d{1,3}[\s().-]*\d(?:[\s().-]*\d){6,12}(?!\d)"), None),
    ("DE_MOBILE", re.compile(r"(?<!\d)01[567]\d[\s/-]?\d{7,8}(?!\d)"), None),
    ("NA_PHONE", re.compile(r"(?<!\d)\(\d{3}\)\s?\d{3}-\d{4}(?!\d)"), None),
]



_SECRETS = ("API_KEY", "JWT", "PRIVATE_KEY")

_REGION_KINDS = {
    "DE": _SECRETS + ("EMAIL", "IBAN", "EU_VAT", "DE_STEUER_ID", "DE_MOBILE", "PHONE", "CARD", "IP"),
    "EU": _SECRETS + ("EMAIL", "IBAN", "EU_VAT", "DE_STEUER_ID", "DE_MOBILE", "PL_PESEL", "FR_NIR", "ES_DNI", "PHONE", "CARD", "IP"),
    "NA": _SECRETS + ("EMAIL", "US_SSN", "CA_SIN", "NA_PHONE", "PHONE", "CARD", "IP"),
    "TR": _SECRETS + ("EMAIL", "IBAN", "TR_ID", "PHONE", "CARD", "IP"),
    "ALL": tuple(k for k, _, _ in _PATTERNS),
}

_ZERO_WIDTH = frozenset("\u200b\u200c\u200d\ufeff\u2060\u00ad")


def _trim_to_valid_iban(raw: str) -> Optional[str]:
    """Longest prefix of an IBAN regex match that passes `iban_ok`.

    The IBAN regex ends with an optional 1-4 character block, so a following
    short word ("please", "today", "now") can be swallowed by the greedy match
    (e.g. "AT61 1904 3002 3457 3201 please"). The match then fails validation
    and the IBAN would silently not be redacted. Trimming from the right keeps
    the longest prefix that is a real, checksum-valid IBAN.
    """
    candidate = raw.rstrip()
    while candidate:
        if iban_ok(candidate):
            return candidate
        candidate = candidate[:-1].rstrip()
    return None


def _normalize_for_matching(text: str) -> Tuple[str, Optional[List[int]]]:
    """Return a match-friendly copy of `text` plus an index map into the original.

    Zero-width characters are dropped, Unicode decimal digits are folded to
    ASCII, and the rest is NFKC-normalized (fullwidth forms become ASCII), so
    obfuscated identifiers still match the ASCII patterns. The returned index
    map translates offsets in the normalized copy back to the original text;
    it is `None` when normalization changed nothing (fast path).
    """
    chars: List[str] = []
    index_map: List[int] = []
    for i, ch in enumerate(text):
        if ch in _ZERO_WIDTH:
            continue
        if ch.isdecimal():
            chars.append(str(unicodedata.decimal(ch)))
            index_map.append(i)
            continue
        for nc in unicodedata.normalize("NFKC", ch):
            if nc in _ZERO_WIDTH:
                continue
            chars.append(nc)
            index_map.append(i)
    cleaned = "".join(chars)
    if cleaned == text:
        return text, None
    return cleaned, index_map


class Shield:
    """Redact personal data & secrets with reversible placeholders like <EMAIL_1>.
    Covers EU/DE (IBAN, Steuer-ID, VAT, PESEL, NIR, DNI, mobile), US (SSN, phone),
    Canada (SIN), Turkey (TC Kimlik), payment cards, IPv4 addresses, JWTs, PEM private
    keys, and cloud/LLM API keys (OpenAI, GitHub, AWS, Slack, Google, Stripe live).
    Pass `extra` to plug in a custom NER detector for names or street addresses."""

    def __init__(
        self,
        kinds: Optional[Sequence[str]] = None,
        extra: Optional[Callable[[str], List[Match]]] = None,
    ):
        available = {k for k, _, _ in _PATTERNS}
        if kinds is None:
            self.kinds = available
        else:
            if isinstance(kinds, str):
                raise ValueError("Entity kinds must be a sequence, not a single string")
            self.kinds = set(kinds)
            unknown = sorted(self.kinds - available)
            if unknown:
                raise ValueError(
                    f"Unknown entity kind(s): {', '.join(unknown)}. "
                    f"Choose from: {', '.join(sorted(available))}"
                )
        self.extra = extra

    def find(self, text: str) -> List[Match]:
        found: List[Match] = []
        clean, index_map = _normalize_for_matching(text)
        for kind, rx, check in _PATTERNS:
            if kind not in self.kinds:
                continue
            for m in rx.finditer(clean):
                value, value_end = m.group(), m.end()
                if check is not None and not check(value):
                    if kind == "IBAN":
                        trimmed = _trim_to_valid_iban(value)
                        if trimmed is None:
                            continue
                        value, value_end = trimmed, m.start() + len(trimmed)
                    else:
                        continue
                if kind == "IP" and _VERSION_CONTEXT.search(clean[max(0, m.start() - 12):m.start()]):
                    continue  # "version 1.2.3.4" is a version number, not an address
                if index_map is None:
                    found.append(Match(kind, m.start(), value_end, value))
                else:
                    start = index_map[m.start()]
                    end = index_map[value_end - 1] + 1
                    found.append(Match(kind, start, end, text[start:end]))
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
        reserved: Optional[set] = None,
    ) -> str:
        reserved = reserved or set()
        out, pos = [], 0
        for m in self.find(text):
            key = (m.kind, m.text)
            if key not in seen:
                counts[m.kind] = counts.get(m.kind, 0) + 1
                while f"<{m.kind}_{counts[m.kind]}>" in reserved:
                    counts[m.kind] += 1  # never reuse a placeholder that already occurs in the input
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
        reserved = set(_PLACEHOLDER.findall(text))
        return self._redact_with_state(text, mapping, seen, counts, reserved), mapping

    @classmethod
    def for_region(cls, region: str = "ALL", extra: Optional[Callable[[str], List[Match]]] = None) -> "Shield":
        key = region.upper()
        if key not in _REGION_KINDS:
            raise ValueError(f"Unknown region {region!r}. Choose from: {', '.join(_REGION_KINDS)}")
        return cls(kinds=_REGION_KINDS[key], extra=extra)

    @classmethod
    def list_kinds(cls) -> List[str]:
        """All built-in entity kinds, in detection order."""
        return [k for k, _, _ in _PATTERNS]

    @classmethod
    def list_regions(cls) -> List[str]:
        """All region presets accepted by `for_region`."""
        return list(_REGION_KINDS)

    def redact_dict(self, data: dict) -> Tuple[dict, Dict[str, str]]:
        """Recursively redact all string values inside a JSON/dict payload with shared counters."""
        mapping: Dict[str, str] = {}
        seen: Dict[Tuple[str, str], str] = {}
        counts: Dict[str, int] = {}
        reserved: set = set()

        def _collect(obj):
            if isinstance(obj, str):
                reserved.update(_PLACEHOLDER.findall(obj))
            elif isinstance(obj, list):
                for x in obj:
                    _collect(x)
            elif isinstance(obj, dict):
                for k, x in obj.items():
                    _collect(k)
                    _collect(x)

        _collect(data)

        def _walk(obj):
            if isinstance(obj, str):
                return self._redact_with_state(obj, mapping, seen, counts, reserved)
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
        """Restore placeholders in one pass without recursively replacing inserted values."""
        if not mapping:
            return text
        if any(not isinstance(ph, str) or not ph for ph in mapping):
            raise ValueError("Restore placeholders must be non-empty strings")
        pattern = re.compile("|".join(re.escape(ph) for ph in sorted(mapping, key=len, reverse=True)))
        return pattern.sub(lambda match: mapping[match.group(0)], text)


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
