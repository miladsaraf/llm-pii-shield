_ASCII_DIGITS = set("0123456789")


def _ascii_digits(raw: str) -> str:
    """Strip everything that is not an ASCII 0-9 (rejects unicode digits like ١٢٣٤)."""
    return "".join(c for c in raw if c in _ASCII_DIGITS)


def luhn(digits: str) -> bool:
    if not digits or not all(c in _ASCII_DIGITS for c in digits):
        return False
    d = [int(c) for c in digits]
    s = 0
    for i, n in enumerate(reversed(d)):
        if i % 2:
            n = n * 2 - 9 if n * 2 > 9 else n * 2
        s += n
    return s % 10 == 0


# IBAN registry (SWIFT): country code -> fixed IBAN length. A valid IBAN is
# registered for the country AND has that exact length, so mod-97 alone is not enough.
IBAN_LENGTHS = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22,
    "BH": 22, "BI": 27, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24,
    "DE": 22, "DJ": 27, "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18,
    "FK": 18, "FO": 18, "FR": 27, "GA": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18,
    "GR": 27, "GT": 28, "HN": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23,
    "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32, "LI": 21,
    "LT": 20, "LU": 20, "LV": 21, "LY": 25, "MC": 27, "MD": 24, "ME": 22, "MK": 19,
    "MN": 20, "MR": 27, "MT": 31, "MU": 30, "NI": 28, "NL": 18, "NO": 15, "OM": 23,
    "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "RU": 33,
    "SA": 24, "SC": 31, "SD": 18, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "SO": 23,
    "ST": 25, "SV": 28, "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24,
    "XK": 20, "YE": 30,
}


def iban_ok(raw: str) -> bool:
    s = raw.replace(" ", "").replace("-", "").upper()
    if not (15 <= len(s) <= 34) or not s[:2].isalpha() or not s[2:4].isdigit() or not s.isascii():
        return False
    if IBAN_LENGTHS.get(s[:2]) != len(s):
        return False  # unknown country or wrong length for that country
    moved = s[4:] + s[:4]
    try:
        num = int("".join(str(int(c, 36)) for c in moved))
    except ValueError:
        return False
    return num % 97 == 1


def tr_id_ok(s: str) -> bool:
    """Turkish national ID (TC Kimlik No) checksum."""
    if len(s) != 11 or not s.isdigit() or not s.isascii() or s[0] == "0":
        return False
    d = [int(c) for c in s]
    if ((sum(d[0:9:2]) * 7) - sum(d[1:8:2])) % 10 != d[9]:
        return False
    return sum(d[:10]) % 10 == d[10]


def de_steuer_id_ok(raw: str) -> bool:
    """German Tax ID (Steuerliche Identifikationsnummer) ISO 7064 Mod 11,10 check."""
    s = raw.replace(" ", "").replace("-", "")
    if len(s) != 11 or not s.isdigit() or not s.isascii() or s[0] == "0":
        return False
    first10 = s[:10]
    counts = {}
    for ch in first10:
        counts[ch] = counts.get(ch, 0) + 1
    freq = sorted(counts.values())
    if freq not in ([1, 1, 1, 1, 1, 1, 1, 1, 2], [1, 1, 1, 1, 1, 1, 1, 3]):
        return False
    product = 10
    for ch in first10:
        total = (int(ch) + product) % 10
        if total == 0:
            total = 10
        product = (2 * total) % 11
    check = 11 - product
    if check == 10:
        check = 0
    return int(s[10]) == check


def us_ssn_ok(raw: str) -> bool:
    """US Social Security Number structural validation (excluding invalid SSA ranges)."""
    s = _ascii_digits(raw)
    if len(s) != 9:
        return False
    area, group, serial = int(s[:3]), int(s[3:5]), int(s[5:])
    if area in (0, 666) or area >= 900:
        return False
    if group == 0 or serial == 0:
        return False
    return True


def ca_sin_ok(raw: str) -> bool:
    """Canadian Social Insurance Number (9 digits, Luhn checksum, cannot start with 0 or 8)."""
    s = _ascii_digits(raw)
    if len(s) != 9 or s[0] in ("0", "8"):
        return False
    return luhn(s)


def pl_pesel_ok(raw: str) -> bool:
    """Polish national ID (PESEL): 11 digits, weighted mod-10 checksum."""
    s = _ascii_digits(raw)
    if len(s) != 11 or not s.isdigit():
        return False
    weights = (1, 3, 7, 9, 1, 3, 7, 9, 1, 3)
    total = sum(int(d) * w for d, w in zip(s[:10], weights))
    return (10 - total % 10) % 10 == int(s[10])


def fr_nir_ok(raw: str) -> bool:
    """French social security number (NIR / INSEE): 13 digits + 2-digit key, key = 97 - (N mod 97)."""
    s = _ascii_digits(raw)
    if len(s) != 15 or not s.isdigit() or s[0] not in ("1", "2"):
        return False
    return int(s[13:]) == 97 - (int(s[:13]) % 97)


_ES_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"


def es_dni_ok(raw: str) -> bool:
    """Spanish DNI: 8 digits + control letter (mod 23 over the number)."""
    s = raw.strip().upper()
    if len(s) != 9 or not s[:8].isdigit() or not s[8].isalpha():
        return False
    return s[8] == _ES_DNI_LETTERS[int(s[:8]) % 23]
