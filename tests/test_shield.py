from llm_pii_shield import Shield, shield_call, Match
from llm_pii_shield.validators import iban_ok, luhn, tr_id_ok

def test_validators():
    assert iban_ok("DE89 3704 0044 0532 0130 00") and not iban_ok("DE89 3704 0044 0532 0130 01")
    assert luhn("4539578763621486") and not luhn("4539578763621487")
    assert tr_id_ok("10000000146") and not tr_id_ok("10000000147")

def test_all_kinds_and_roundtrip():
    s = Shield()
    t = ("Mail ayse@example.de, IBAN DE89 3704 0044 0532 0130 00, card 4539 5787 6362 1486, "
         "TC 10000000146, ip 192.168.1.10, phone +49 30 1234567.")
    red, mp = s.redact(t)
    for secret in ("ayse@example.de", "DE89 3704", "4539 5787", "10000000146", "192.168.1.10", "+49 30 1234567"):
        assert secret not in red
    assert {"<EMAIL_1>", "<IBAN_1>", "<CARD_1>", "<TR_ID_1>", "<IP_1>", "<PHONE_1>"} <= set(mp)
    assert s.restore(red, mp) == t

def test_same_value_same_placeholder():
    red, mp = Shield().redact("a@b.de wrote to a@b.de and c@d.de")
    assert red == "<EMAIL_1> wrote to <EMAIL_1> and <EMAIL_2>" and len(mp) == 2

def test_no_false_positives():
    t = "Order 12345678901 total 1234.56 EUR on 2026-12-08, invoice 4539578763621487."
    red, mp = Shield().redact(t)
    assert red == t and mp == {}

def test_kinds_filter_and_extra():
    s = Shield(kinds=["EMAIL"], extra=lambda text: [Match("NAME", i, i + 5, "Anna ") for i in [text.find("Anna ")] if i >= 0])
    red, mp = s.redact("Anna x@y.de")
    assert red == "<NAME_1><EMAIL_1>"

def test_wrap_llm_call():
    seen = []
    @shield_call()
    def fake_llm(prompt):
        seen.append(prompt); return "Reply to <EMAIL_1>: done"
    assert fake_llm("Write to ayse@example.de") == "Reply to ayse@example.de: done"
    assert "ayse@example.de" not in seen[0]


def test_de_steuer_id_and_mobile():
    from llm_pii_shield import Shield
    sh = Shield()
    text = "Steuer-ID: 86095742719, Mobil: 0171 1234567, Fake: 12345678901"
    safe, mp = sh.redact(text)
    assert "<DE_STEUER_ID_1>" in safe
    assert "<DE_MOBILE_1>" in safe
    assert "12345678901" in safe  # invalid checksum left untouched
    assert sh.restore(safe, mp) == text


def test_us_canada_vat_and_api_keys():
    from llm_pii_shield import Shield
    sh = Shield()
    text = (
        "VAT: DE123456789, SSN: 123-45-6789, FakeSSN: 666-12-3456, "
        "SIN: 130-692-544, Phone: (415) 555-0199, Key: ghp_1234567890abcdef1234567890abcdef1234"
    )
    safe, mp = sh.redact(text)
    assert "<EU_VAT_1>" in safe
    assert "<US_SSN_1>" in safe
    assert "666-12-3456" in safe  # invalid SSA area 666 left untouched
    assert "<CA_SIN_1>" in safe
    assert "<NA_PHONE_1>" in safe
    assert "<API_KEY_1>" in safe
    assert sh.restore(safe, mp) == text


def test_region_and_dict_redaction():
    from llm_pii_shield import Shield
    sh = Shield.for_region("DE")
    payload = {
        "customer": {"email": "max@firma.de", "iban": "DE89 3704 0044 0532 0130 00"},
        "notes": ["Steuer-ID 86095742719", "normal text"],
    }
    red, mp = sh.redact_dict(payload)
    assert "max@firma.de" not in str(red)
    assert "86095742719" not in str(red)
    assert Shield.restore_dict(red, mp) == payload


def test_nested_dict_no_placeholder_collision():
    from llm_pii_shield import Shield
    sh = Shield.for_region("DE")
    payload = {
        "primary": "anna@firma.de",
        "secondary": "max@firma.de",
        "repeat": "anna@firma.de",
    }
    red, mp = sh.redact_dict(payload)
    assert red["primary"] == "<EMAIL_1>"
    assert red["secondary"] == "<EMAIL_2>"
    assert red["repeat"] == "<EMAIL_1>"
    assert Shield.restore_dict(red, mp) == payload
