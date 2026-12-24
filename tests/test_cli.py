import http.client
import io
import json
import socket
import threading
import time

import pytest

from llm_pii_shield.cli import _serve, main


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


def test_legacy_invocation_accepts_flags_before_file(tmp_path, capsys):
    source = tmp_path / "prompt.txt"
    source.write_text("mail anna@firma.de", encoding="utf-8")
    assert main(["--json", str(source)]) == 0
    assert json.loads(capsys.readouterr().out) == {
        "redacted": "mail <EMAIL_1>",
        "mapping": {"<EMAIL_1>": "anna@firma.de"},
    }
    assert main(["--kinds", "EMAIL", "--json", str(source)]) == 0
    assert json.loads(capsys.readouterr().out)["redacted"] == "mail <EMAIL_1>"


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


@pytest.fixture(scope="module")
def playground_server():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    threading.Thread(target=_serve, args=(port,), daemon=True).start()
    deadline = time.time() + 5
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                break
        except OSError:
            time.sleep(0.02)
    else:
        pytest.fail("playground server did not start")
    return port


def _request(port, method, path, *, body=None, headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


def test_port_validation_rejects_out_of_range_port():
    for port in ("0", "-1", "65536"):
        with pytest.raises(SystemExit) as error:
            main(["serve", "--port", port])
        assert error.value.code == 2


def test_serve_reports_bind_failure_without_traceback(capsys):
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        port = busy.getsockname()[1]
        assert main(["serve", "--port", str(port)]) == 2
    err = capsys.readouterr().err
    assert "error: cannot start server" in err
    assert "Traceback" not in err


def test_playground_serves_html_and_redacts_json(playground_server):
    status, body = _request(playground_server, "GET", "/")
    assert status == 200 and b"llm-pii-shield" in body

    status, body = _request(
        playground_server,
        "POST",
        "/api/redact",
        body=json.dumps({"text": "mail anna@firma.de"}),
        headers={
            "Content-Type": "application/json",
            "Origin": f"http://127.0.0.1:{playground_server}",
        },
    )
    assert status == 200
    data = json.loads(body)
    assert data["redacted"] == "mail <EMAIL_1>"
    assert data["mapping"] == {"<EMAIL_1>": "anna@firma.de"}


def test_playground_rejects_foreign_host_and_origin(playground_server):
    status, body = _request(
        playground_server, "GET", "/", headers={"Host": "evil.example.com"}
    )
    assert status == 403 and b"Forbidden host" in body

    status, body = _request(
        playground_server,
        "POST",
        "/api/redact",
        body="{}",
        headers={
            "Content-Type": "application/json",
            "Origin": "https://evil.example.com",
        },
    )
    assert status == 403 and b"Cross-origin" in body


def test_playground_requires_json_content_type(playground_server):
    status, body = _request(
        playground_server,
        "POST",
        "/api/redact",
        body="hello",
        headers={"Content-Type": "text/plain"},
    )
    assert status == 415 and b"application/json" in body


def test_playground_rejects_malformed_json(playground_server):
    status, body = _request(
        playground_server,
        "POST",
        "/api/redact",
        body="{not json",
        headers={"Content-Type": "application/json"},
    )
    assert status == 400 and b"Invalid JSON" in body


def test_playground_rejects_oversized_body(playground_server):
    conn = http.client.HTTPConnection("127.0.0.1", playground_server, timeout=5)
    try:
        conn.putrequest("POST", "/api/redact", skip_host=True)
        conn.putheader("Host", f"127.0.0.1:{playground_server}")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Content-Length", "1000001")
        conn.endheaders()
        response = conn.getresponse()
        body = response.read()
        status = response.status
    finally:
        conn.close()
    assert status == 413 and b"1 MB" in body
