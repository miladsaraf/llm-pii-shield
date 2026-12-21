import io
import json

import pytest

from llm_pii_shield.cli import main


def test_redact_json_from_stdin(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("mail anna@firma.de"))
    assert main(["redact", "--json"]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output == {
        "redacted": "mail <EMAIL_1>",
        "mapping": {"<EMAIL_1>": "anna@firma.de"},
    }


def test_redact_preserves_input_newlines(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO("mail anna@firma.de\n"))
    assert main(["redact"]) == 0
    captured = capsys.readouterr()
    assert captured.out == "mail <EMAIL_1>\n"
    assert "1 item(s) redacted" in captured.err


def test_legacy_file_invocation(monkeypatch, tmp_path, capsys):
    source = tmp_path / "prompt.txt"
    source.write_text("mail anna@firma.de", encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["llm-pii-shield", str(source)])
    assert main() == 0
    assert capsys.readouterr().out == "mail <EMAIL_1>"


def test_unknown_kind_is_a_cli_error(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    with pytest.raises(SystemExit) as error:
        main(["redact", "--kinds", "EMAL"])
    assert error.value.code == 2
    assert "Unknown entity kind" in capsys.readouterr().err


def test_check_exit_codes(monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO("safe text"))
    assert main(["check"]) == 0
    monkeypatch.setattr("sys.stdin", io.StringIO("anna@firma.de"))
    assert main(["check"]) == 1


def test_region_flag_scopes_detection(monkeypatch, capsys):
    # US SSN is outside the DE region preset
    monkeypatch.setattr("sys.stdin", io.StringIO("SSN 123-45-6789, mail anna@firma.de"))
    assert main(["redact", "--region", "DE", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert "123-45-6789" in out["redacted"] and "<EMAIL_1>" in out["redacted"]
    monkeypatch.setattr("sys.stdin", io.StringIO("SSN 123-45-6789"))
    assert main(["redact", "--region", "NA", "--json"]) == 0
    assert "<US_SSN_1>" in json.loads(capsys.readouterr().out)["redacted"]


def test_unknown_region_is_a_cli_error(monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    with pytest.raises(SystemExit) as error:
        main(["redact", "--region", "XX"])
    assert error.value.code == 2


def test_invalid_options_are_rejected_before_reading_input(monkeypatch, tmp_path, capsys):
    class UnreadableStdin:
        def read(self):
            raise AssertionError("stdin must not be read before CLI options are validated")

    monkeypatch.setattr("sys.stdin", UnreadableStdin())

    with pytest.raises(SystemExit) as error:
        main(["redact", "--kinds", "EMAL"])
    assert error.value.code == 2
    assert "Unknown entity kind" in capsys.readouterr().err

    with pytest.raises(SystemExit) as error:
        main(["check", "--region", "XX"])
    assert error.value.code == 2

    with pytest.raises(SystemExit) as error:
        main(["check", str(tmp_path / "missing.txt"), "--region", "XX"])
    assert error.value.code == 2
    assert "Unknown region" in capsys.readouterr().err
