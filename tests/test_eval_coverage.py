"""Separate evaluation fixtures for repeated identities, OCR damage and quasi-identifiers."""

import json
from collections import Counter
from pathlib import Path

import pytest

from llm_pii_shield import Shield

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "pii_eval_coverage.jsonl"
BUCKETS = {
    "repeated_identities",
    "ocr_damage",
    "quasi_identifier_combinations",
}


def _load_rows():
    with FIXTURE_PATH.open(encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


ROWS = _load_rows()


def _rows_for(bucket):
    return [row for row in ROWS if row["bucket"] == bucket]


def _case(row):
    if row["known_gap"]:
        return pytest.param(
            row,
            marks=pytest.mark.xfail(strict=True, reason=row["limitation"]),
            id=row["id"],
        )
    return pytest.param(row, id=row["id"])


def _detected_kinds(mapping):
    return sorted({placeholder.rsplit("_", 1)[0].lstrip("<") for placeholder in mapping})


def test_eval_fixture_structure():
    assert len(ROWS) == 11
    assert len({row["id"] for row in ROWS}) == len(ROWS)
    assert Counter(row["bucket"] for row in ROWS) == {
        "repeated_identities": 4,
        "ocr_damage": 4,
        "quasi_identifier_combinations": 3,
    }

    for row in ROWS:
        assert row["bucket"] in BUCKETS
        assert row["text"]
        assert isinstance(row["direct_pii_expected"], bool)
        assert isinstance(row["known_gap"], bool)
        assert row["notes"]
        if row["direct_pii_expected"]:
            assert row["expected_detected_kinds"]
        else:
            assert row["expected_detected_kinds"] == []
            assert row["expected_mapping"] == {}
            assert row["expected_redacted"] == row["text"]
            assert row["risk"] == "indirect_reidentification"
        if row["known_gap"]:
            assert row["direct_pii_expected"]
            assert row["limitation"]


def _assert_direct_pii_case(row):
    redacted, mapping = Shield().redact(row["text"])
    assert _detected_kinds(mapping) == sorted(row["expected_detected_kinds"])
    if row["known_gap"]:
        return
    assert mapping == row["expected_mapping"]
    assert redacted == row["expected_redacted"]
    assert Shield.restore(redacted, mapping) == row["text"]


@pytest.mark.parametrize("row", [_case(row) for row in _rows_for("repeated_identities")])
def test_repeated_identity_fixtures(row):
    _assert_direct_pii_case(row)


@pytest.mark.parametrize("row", [_case(row) for row in _rows_for("ocr_damage")])
def test_ocr_damage_fixtures(row):
    _assert_direct_pii_case(row)


@pytest.mark.parametrize(
    "row",
    [pytest.param(row, id=row["id"]) for row in _rows_for("quasi_identifier_combinations")],
)
def test_quasi_identifier_fixtures_document_non_detection(row):
    redacted, mapping = Shield().redact(row["text"])
    assert row["direct_pii_expected"] is False
    assert mapping == {}
    assert redacted == row["text"]
    assert Shield.restore(redacted, mapping) == row["text"]
