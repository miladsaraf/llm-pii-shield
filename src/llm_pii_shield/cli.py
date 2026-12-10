"""CLI and local privacy playground for llm-pii-shield (by Datanito)."""
from __future__ import annotations
import argparse
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from .shield import Shield


_PLAYGROUND_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>llm-pii-shield · Privacy Playground</title>
<style>
  :root { --bg:#0c0f14; --panel:#141922; --line:#232a36; --text:#eef2f7; --muted:#94a3b8; --accent:#38bdf8; }
  * { box-sizing:border-box; }
  body { margin:0; font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif; background:var(--bg); color:var(--text); }
  .wrap { max-width:900px; margin:0 auto; padding:32px 20px 64px; }
  header { border-bottom:1px solid var(--line); padding-bottom:16px; margin-bottom:24px; }
  h1 { font-size:18px; margin:0; }
  .sub { color:var(--muted); font-size:12px; margin-top:4px; }
  .grid { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
  @media (max-width:720px) { .grid { grid-template-columns:1fr; } }
  .card { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:16px; }
  label { display:block; font-size:11px; text-transform:uppercase; letter-spacing:.05em; color:var(--muted); margin-bottom:8px; }
  textarea { width:100%; min-height:180px; background:#0a0d12; color:var(--text); border:1px solid var(--line); border-radius:6px; padding:10px; font:13px ui-monospace,SFMono-Regular,monospace; resize:vertical; }
  .bar { display:flex; gap:10px; align-items:center; margin:14px 0; }
  button { background:var(--accent); color:#06202e; border:0; border-radius:6px; padding:9px 16px; font-weight:600; cursor:pointer; }
  .count { color:var(--muted); font-size:13px; }
  pre { background:#0a0d12; border:1px solid var(--line); border-radius:6px; padding:10px; font:12px ui-monospace,SFMono-Regular,monospace; overflow:auto; margin:12px 0 0; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>llm-pii-shield playground</h1>
    <div class="sub">Local zero-dependency PII &amp; secret redaction (EU · Germany · US · Canada · Turkey) · Built by Milad Saraf (Datanito)</div>
  </header>
  <div class="grid">
    <div class="card">
      <label>Raw Input (stays local)</label>
      <textarea id="inp">Customer Anna Weber (anna.weber@example.de, +49 170 1234567)
IBAN: DE89 3704 0044 0532 0130 00 | Steuer-ID: 86095742719 | VAT: DE123456789
US SSN: 123-45-6789 | CA SIN: 130-692-544</textarea>
    </div>
    <div class="card">
      <label>Safe Prompt Sent to LLM</label>
      <textarea id="out" readonly></textarea>
    </div>
  </div>
  <div class="bar">
    <button onclick="run()">Redact Locally</button>
    <span class="count" id="meta"></span>
  </div>
  <div class="card">
    <label>Local Restore Mapping (never leaves your server)</label>
    <pre id="mp">{}</pre>
  </div>
</div>
<script>
async function run() {
  const res = await fetch('/api/redact', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({text: document.getElementById('inp').value})
  });
  const data = await res.json();
  document.getElementById('out').value = data.redacted;
  document.getElementById('mp').textContent = JSON.stringify(data.mapping, null, 2);
  document.getElementById('meta').textContent = Object.keys(data.mapping).length + ' item(s) redacted';
}
run();
</script>
</body>
</html>"""


def _read_input(path: str | None) -> str:
    if not path or path == "-":
        return sys.stdin.read()
    with open(path, "r", encoding="utf-8") as f:
        return f.read()


def _serve(port: int) -> None:
    sh = Shield()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.end_headers()
            self.wfile.write(_PLAYGROUND_HTML.encode("utf-8"))

        def do_POST(self):
            if self.path != "/api/redact":
                self.send_response(404)
                self.end_headers()
                return
            length = int(self.headers.get("Content-Length", 0))
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            redacted, mapping = sh.redact(payload.get("text", ""))
            body = json.dumps({"redacted": redacted, "mapping": mapping}, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    print(f"llm-pii-shield playground -> http://127.0.0.1:{port}")
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="llm-pii-shield", description="Local PII & secret firewall for LLMs.")
    sub = parser.add_subparsers(dest="cmd")

    p_red = sub.add_parser("redact", help="Redact PII from a file or stdin")
    p_red.add_argument("file", nargs="?", default="-")
    p_red.add_argument("--json", action="store_true", help="Output JSON with redacted text and mapping")
    p_red.add_argument("--kinds", default="", help="Comma-separated entity kinds")

    p_chk = sub.add_parser("check", help="Exit with code 1 if PII or API keys are detected (for CI / pre-commit)")
    p_chk.add_argument("file", nargs="?", default="-")

    p_srv = sub.add_parser("serve", help="Run local web playground")
    p_srv.add_argument("--port", type=int, default=8766)

    args = parser.parse_args(argv)
    if args.cmd == "serve":
        _serve(args.port)
        return 0
    if args.cmd == "check":
        matches = Shield().find(_read_input(args.file))
        if matches:
            print(f"Found {len(matches)} sensitive item(s): " + ", ".join(sorted({m.kind for m in matches})), file=sys.stderr)
            return 1
        return 0
    if args.cmd == "redact":
        kinds = [k.strip() for k in args.kinds.split(",") if k.strip()] or None
        out, mp = Shield(kinds=kinds).redact(_read_input(args.file))
        if args.json:
            print(json.dumps({"redacted": out, "mapping": mp}, indent=2, ensure_ascii=False))
        else:
            print(out)
            print(f"[{len(mp)} item(s) redacted]", file=sys.stderr)
        return 0
    # Backward-compatible fallback: `llm-pii-shield [file]`
    if len(sys.argv) > 1 and sys.argv[1] not in ("-h", "--help"):
        out, mp = Shield().redact(_read_input(sys.argv[1]))
        print(out)
        print(f"[{len(mp)} item(s) redacted]", file=sys.stderr)
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
