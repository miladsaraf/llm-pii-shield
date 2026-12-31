import pytest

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
        seen.append(prompt)
        return "Reply to <EMAIL_1>: done"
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


def test_literal_placeholders_survive_roundtrip():
    text = "Literal <EMAIL_1>; real anna@firma.de; other max@firma.de"
    redacted, mapping = Shield().redact(text)
    assert redacted == "Literal <EMAIL_1>; real <EMAIL_2>; other <EMAIL_3>"
    assert Shield.restore(redacted, mapping) == text


def test_dict_placeholders_are_reserved_across_all_values():
    payload = {"literal": "<EMAIL_1>", "customer": "anna@firma.de"}
    redacted, mapping = Shield().redact_dict(payload)
    assert redacted == {"literal": "<EMAIL_1>", "customer": "<EMAIL_2>"}
    assert Shield.restore_dict(redacted, mapping) == payload


def test_restore_does_not_recursively_replace_mapping_values():
    mapping = {"<ONE>": "<TWO>", "<TWO>": "sensitive"}
    assert Shield.restore("<ONE>", mapping) == "<TWO>"


def test_kinds_validation_and_empty_selection():
    with pytest.raises(ValueError, match="Unknown entity kind"):
        Shield(kinds=["EMAL"])
    shield = Shield(kinds=[])
    assert shield.redact("anna@firma.de") == ("anna@firma.de", {})


def test_luhn_rejects_empty_and_non_ascii_digits():
    assert not luhn("")
    assert not luhn("not-a-number")
    assert not luhn("١٢٣٤")


def test_existing_placeholder_in_input_is_never_clobbered():
    sh = Shield()
    text = "Ticket says <EMAIL_1> was masked earlier; new contact a@b.de"
    red, mp = sh.redact(text)
    assert "<EMAIL_1>" in red and mp.get("<EMAIL_2>") == "a@b.de" and "<EMAIL_1>" not in mp
    assert sh.restore(red, mp) == text


def test_version_numbers_are_not_ip_addresses():
    sh = Shield()
    assert sh.redact("Upgrade to version 1.2.3.4 or v2.0.1.9")[0] == "Upgrade to version 1.2.3.4 or v2.0.1.9"
    assert "<IP_1>" in sh.redact("Server at 10.0.0.12 is down")[0]
    for text in (
        "Upgrade to version: 1.2.3.4",
        "build=1.2.3.4",
        "release: 2.0.1.9",
    ):
        assert sh.redact(text) == (text, {})


def test_dict_payload_respects_existing_placeholders():
    sh = Shield()
    red, mp = sh.redact_dict({"a": "keep <EMAIL_1>", "b": "x@y.de"})
    assert red["a"] == "keep <EMAIL_1>" and red["b"] == "<EMAIL_2>"
    assert Shield.restore_dict(red, mp) == {"a": "keep <EMAIL_1>", "b": "x@y.de"}


def test_jwt_private_key_and_extended_api_keys():
    sh = Shield()
    jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJVadQssw5c"
    text = (
        f"token {jwt}\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "ZmFrZS1ieXRlcy1ub3QtYS1yZWFsLWtleQ==\n"
        "-----END RSA PRIVATE KEY-----\n"
        # built dynamically so no real-looking live key literal sits in the repo (push protection)
        "stripe " + "sk_" + "live_" + "A" * 24 + ", slack xoxb-111111111111-aaaaaaaaaaaa, google AIza" + "A" * 35
    )
    red, mp = sh.redact(text)
    assert "<JWT_1>" in red and "<PRIVATE_KEY_1>" in red and "<API_KEY_3>" in red
    assert jwt not in red and "sk_live_" not in red and "xoxb-" not in red and "AIza" not in red
    assert "ZmFrZS1ieXRlcy1ub3QtYS1yZWFsLWtleQ==" not in red
    assert sh.restore(red, mp) == text


def test_unterminated_private_key_redacts_to_end_of_input():
    text = "-----BEGIN PRIVATE KEY-----\nsensitive-key-material"
    redacted, mapping = Shield().redact(text)
    assert redacted == "<PRIVATE_KEY_1>"
    assert Shield.restore(redacted, mapping) == text


def test_pgp_private_key_block_is_redacted_as_one_secret():
    text = (
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
        "Version: GnuPG v2\n\n"
        "lQOYBGfakekeymaterial\n"
        "-----END PGP PRIVATE KEY BLOCK-----\n"
        "signed-off"
    )
    redacted, mapping = Shield().redact(text)
    assert redacted == "<PRIVATE_KEY_1>\nsigned-off"
    assert "lQOY" not in redacted and "BEGIN PGP" not in redacted
    assert Shield.restore(redacted, mapping) == text

    truncated, truncated_map = Shield().redact("-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYfake")
    assert truncated == "<PRIVATE_KEY_1>"
    assert Shield.restore(truncated, truncated_map) == "-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYfake"


def test_list_kinds_and_regions():
    assert "PL_PESEL" in Shield.list_kinds() and "JWT" in Shield.list_kinds()
    assert set(Shield.list_regions()) == {"DE", "EU", "NA", "TR", "ALL"}


def test_eu_national_ids_pesel_nir_dni():
    from llm_pii_shield.validators import es_dni_ok, fr_nir_ok, pl_pesel_ok
    assert pl_pesel_ok("44051401359") and not pl_pesel_ok("44051401358")
    assert fr_nir_ok("180057512345627") and not fr_nir_ok("180057512345628")
    assert es_dni_ok("12345678Z") and not es_dni_ok("12345678A")
    sh = Shield.for_region("EU")
    text = "PESEL 44051401359, NIR 180057512345627, DNI 12345678Z, fake 12345678A"
    red, mp = sh.redact(text)
    assert "<PL_PESEL_1>" in red and "<FR_NIR_1>" in red and "<ES_DNI_1>" in red
    assert "12345678A" in red  # invalid checksum left untouched
    assert sh.restore(red, mp) == text
    # DE region must not flag foreign IDs
    assert Shield.for_region("DE").redact("PESEL 44051401359")[1] == {}
def test_zero_width_obfuscated_identifiers_redacted_and_restored():
    shield = Shield()
    cases = [
        "john\u200b.doe@example.com",
        "jo\u200bhn@example.com",
        "123\u200b-45-6789",
        "DE89\u200b370400440532013000",
        "4111\u200b1111-1111-1111",
        "+1\u200b202-555-0173",
    ]
    for text in cases:
        redacted, mapping = shield.redact(text)
        assert redacted != text, text
        assert "\u200b" not in redacted, (text, redacted)
        assert Shield.restore(redacted, mapping) == text


def test_unicode_fullwidth_and_digit_forms_redacted():
    shield = Shield()
    for text in ["john\uff20example.com", "\u0661\u0662\u0663-\u0664\u0665-\u0666\u0667\u0668\u0669"]:
        redacted, mapping = shield.redact(text)
        assert redacted != text, text
        assert Shield.restore(redacted, mapping) == text


def test_long_digit_run_redacts_quickly():
    # Regression: the EMAIL pattern used to backtrack quadratically on long
    # alnum runs without '@' (~8s for 100k digits).
    import time

    shield = Shield()
    start = time.perf_counter()
    shield.redact("1" * 100_000)
    assert time.perf_counter() - start < 1.0


def test_lowercase_and_mixed_case_ibans_are_redacted():
    shield = Shield()
    for iban in ("de89 3704 0044 0532 0130 00", "De89 3704 0044 0532 0130 00"):
        text = f"IBAN {iban} please refund"
        redacted, mapping = shield.redact(text)
        assert redacted == "IBAN <IBAN_1> please refund"
        assert mapping == {"<IBAN_1>": iban}
        assert shield.restore(redacted, mapping) == text


def test_hyphenated_iban_redacts_as_single_iban_without_phone_match():
    shield = Shield()
    iban = "DE89-3704-0044-0532-0130-00"
    text = f"IBAN {iban} on file."
    redacted, mapping = shield.redact(text)
    assert redacted == "IBAN <IBAN_1> on file."
    assert mapping == {"<IBAN_1>": iban}
    assert shield.restore(redacted, mapping) == text


def test_dict_placeholder_keys_are_reserved():
    shield = Shield()
    payload = {
        "<EMAIL_1>": "anna@firma.de",
        "nested": {"<EMAIL_2>": ["max@firma.de"]},
    }
    redacted, mapping = shield.redact_dict(payload)
    assert redacted == {
        "<EMAIL_1>": "<EMAIL_3>",
        "nested": {"<EMAIL_2>": ["<EMAIL_4>"]},
    }
    assert mapping == {"<EMAIL_3>": "anna@firma.de", "<EMAIL_4>": "max@firma.de"}
    assert Shield.restore_dict(redacted, mapping) == payload


def test_ibans_from_every_supported_country_are_redacted():
    shield = Shield()
    ibans = [
        "NL91 ABNA 0417 1643 00",
        "GB29 NWBK 6016 1331 9268 19",
        "FR76 3000 6000 0112 3456 7890 189",
        "AT61 1904 3002 3457 3201",
        "ES91 2100 0418 4502 0005 1332",
        "IT60 X054 2811 1010 0000 0123 456",
        "BE68 5390 0754 7034",
        "CH93 0076 2011 6238 5295 7",
        "PL61 1090 1014 0000 0712 1981 2874",
        "SE45 5000 0000 0583 9825 7466",
        "NO93 8601 1117 947",
        "PT50 0002 0123 1234 5678 9015 4",
        "TR33 0006 1005 1978 6457 8413 26",
        "IE29 AIBK 9311 5212 3456 78",
        "LU28 0019 4006 4475 0000",
    ]
    for iban in ibans:
        text = f"Refund to {iban} please."
        redacted, mapping = shield.redact(text)
        assert redacted == "Refund to <IBAN_1> please.", iban
        assert mapping == {"<IBAN_1>": iban}


def test_lowercase_and_hyphenated_non_german_ibans_are_redacted():
    shield = Shield()
    for iban in ("nl91 abna 0417 1643 00", "Gb29-NWBK-6016-1331-9268-19", "fr7630006000011234567890189"):
        redacted, mapping = shield.redact(f"IBAN {iban} on file.")
        assert redacted == "IBAN <IBAN_1> on file.", iban
        assert mapping == {"<IBAN_1>": iban}


def test_iban_requires_the_registered_country_length():
    assert iban_ok("NL91 ABNA 0417 1643 00")
    assert not iban_ok("NL91 ABNA 0417 1643 0")        # NL is 18 characters
    assert not iban_ok("ZZ91 3704 0044 0532 0130 00")   # country not in the IBAN registry


def test_iban_edge_case_valid_incorrect_country_lengths():
    """Test IBAN validation with country-specific length requirements from SWIFT registry."""
    # Valid country lengths
    assert iban_ok("NO9386011117947")          # Norway - 15 chars (shortest valid)
    assert iban_ok("BE68539007547034")        # Belgium - 16 chars
    assert iban_ok("CH4431999123000889012")    # Switzerland - 21 chars
    
    # Invalid: too short for country
    assert not iban_ok("NO938601111794")       # Norway requires 15
    assert not iban_ok("BE6853900754703")      # Belgium requires 16
    
    # Invalid: too long for country
    assert not iban_ok("NO93860111179474")    # Norway requires 15
    assert not iban_ok("BE685390075470341")   # Belgium requires 16


def test_iban_edge_case_checksum_failures():
    """Test IBAN validation rejects invalid checksums even with correct length."""
    # Correct length but wrong checksum
    assert not iban_ok("DE89370400440532013001")  # Wrong checksum digit
    assert not iban_ok("NL91ABNA0417164301")       # Wrong checksum
    assert not iban_ok("GB29NWBK60161331926820")   # Wrong checksum


def test_iban_edge_case_adjacent_numbers_does_not_false_positive():
    """Test IBAN regex does not incorrectly match adjacent numbers as IBAN."""
    shield = Shield()
    
    # IBAN followed by a number - should not swallowed the number
    text = "IBAN DE89 3704 0044 0532 0130 00 12345"
    redacted, mapping = shield.redact(text)
    # The number 12345 should not be part of the IBAN
    assert "12345" in redacted or "<IBAN_1>" in redacted
    # Verify the IBAN was redacted correctly
    iban_values = list(mapping.values())
    assert "DE89 3704 0044 0532 0130 00" in iban_values or "DE89370400440532013000" in iban_values
    
    # Long number string should not match as IBAN
    text2 = "version 1.2.3.4.5.6.7.8.9.10"
    redacted2, mapping2 = shield.redact(text2)
    assert "<IBAN_" not in redacted2


def test_iban_lowercase_country_code_accepted():
    """Lowercase and mixed-case IBANs should be detected and validated."""
    shield = Shield()
    cases = [
        "de89370400440532013000",
        "De89370400440532013000",
        "dE89370400440532013000",
    ]
    for case in cases:
        redacted, mapping = shield.redact(f"IBAN {case} please")
        assert "<IBAN_1>" in redacted, f"Failed for {case}"
        # Check that the IBAN is in the mapping (preserving original case)
        assert any(case in v for v in mapping.values())
