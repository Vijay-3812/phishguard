#!/usr/bin/env python3
"""PhishGuard demo server.

Serves the live demo (demo/) plus the extension's shared engine
(extension/shared/) and training metrics (ml/artifacts/metrics.json), so the
exact code that runs in Chrome can be tried in any browser.

  python3 server.py [--port 8000] [--host 0.0.0.0]

No detection traffic ever leaves the browser: /shared/model.json is fetched
once by the page and inference happens in client-side JavaScript.
"""
from __future__ import annotations

import argparse
import json
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, unquote

ROOT = Path(__file__).resolve().parent
ROUTES = {
    "/shared/": ROOT / "extension" / "shared",
    "/lib/": ROOT / "extension" / "lib",
    "/demo/": ROOT / "demo",
    "/extension/": ROOT / "extension",
    "/assets/": ROOT / "assets",
}
INDEX = ROOT / "demo" / "index.html"
METRICS = ROOT / "ml" / "artifacts" / "metrics.json"

mimetypes.add_type("application/javascript", ".js")
mimetypes.add_type("text/css", ".css")


class Handler(BaseHTTPRequestHandler):
    server_version = "PhishGuardDemo/1.0"

    def log_message(self, fmt, *args):  # keep console clean, log to stderr on errors only
        import sys
        sys.stderr.write("[demo] %s - %s\n" % (self.address_string(), fmt % args))

    def _send(self, path: Path, cache="no-cache"):
        if not path.is_file():
            self.send_response(404); self.end_headers()
            self.wfile.write(b"Not found")
            return
        data = path.read_bytes()
        ctype, _ = mimetypes.guess_type(str(path))
        self.send_response(200)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, obj):
        data = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = unquote(parsed.path)
        if path in ("/", "/index.html"):
            return self._send(INDEX)
        if path == "/api/metrics":
            if METRICS.is_file():
                return self._json(json.loads(METRICS.read_text()))
            self.send_response(404); self.end_headers(); return
        if path == "/api/health":
            return self._json({"ok": True, "service": "phishguard-demo"})
        for prefix, base in ROUTES.items():
            if path.startswith(prefix):
                rel = Path(path[len(prefix):])
                target = (base / rel).resolve()
                if not str(target).startswith(str(base.resolve())):  # path traversal guard
                    self.send_response(403); self.end_headers(); return
                return self._send(target)
        self.send_response(404); self.end_headers()
        self.wfile.write(b"Not found")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8000)
    args = ap.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"PhishGuard demo on http://{args.host}:{args.port}  (Ctrl+C to stop)")
    server.serve_forever()


if __name__ == "__main__":
    main()
