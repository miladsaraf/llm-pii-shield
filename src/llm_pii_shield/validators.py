import re


def luhn(digits: str) -> bool:
    d = [int(c) for c in digits]
    s = 0
    for i, n in enumerate(reversed(d)):
        if i % 2:
            n = n * 2 - 9 if n * 2 > 9 else n * 2
        s += n
    return s % 10 == 0


def iban_ok(raw: str) -> bool:
    s = raw.replace(" ", "").upper()
    if not (15 <= len(s) <= 34) or not s[:2].isalpha() or not s[2:4].isdigit():
        return False
    moved = s[4:] + s[:4]
    try:
        num = int("".join(str(int(c, 36)) for c in moved))
    except ValueError:
        return False
    return num % 97 == 1


def tr_id_ok(s: str) -> bool:
    """Turkish national ID (TC Kimlik No) checksum."""
    if len(s) != 11 or not s.isdigit() or s[0] == "0":
        return False
    d = [int(c) for c in s]
    if ((sum(d[0:9:2]) * 7) - sum(d[1:8:2])) % 10 != d[9]:
        return False
    return sum(d[:10]) % 10 == d[10]


def de_steuer_id_ok(raw: str) -> bool:
    """German Tax ID (Steuerliche Identifikationsnummer) ISO 7064 Mod 11,10 check."""
    s = raw.replace(" ", "").replace("-", "")
    if len(s) != 11 or not s.isdigit() or s[0] == "0":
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
    s = re.sub(r"\D", "", raw)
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
    s = re.sub(r"\D", "", raw)
    if len(s) != 9 or s[0] in ("0", "8"):
        return False
    return luhn(s)
