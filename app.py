"""Local web interface for the WebSecure scanner.

Run with ``python app.py`` and open http://127.0.0.1:8000.
"""

import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from main import run_single_scan

ROOT = Path(__file__).resolve().parent
HOSTED = os.environ.get("WEBSECURE_HOSTED") == "1"
PUBLIC_ORIGIN = os.environ.get("WEBSECURE_PUBLIC_ORIGIN") or os.environ.get("RENDER_EXTERNAL_URL", "")
SCAN_LOCK = threading.Lock()
LAST_SCAN = 0.0
ASSETS = {
    "/": (ROOT / "index.html", "text/html; charset=utf-8"),
    "/static/style.css": (ROOT / "static" / "style.css", "text/css; charset=utf-8"),
    "/static/app.js": (ROOT / "static" / "app.js", "text/javascript; charset=utf-8"),
}


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def send_body(self, status, body, content_type):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, status, data):
        self.send_body(status, json.dumps(data).encode("utf-8"), "application/json; charset=utf-8")

    def do_GET(self):
        if self.path == "/api/status":
            self.send_json(200, {"scanner": "available", "mode": "hosted" if HOSTED else "local"})
            return
        asset = ASSETS.get(urlsplit(self.path).path)
        if not asset:
            self.send_error(404)
            return
        self.send_body(200, asset[0].read_bytes(), asset[1])

    def do_POST(self):
        if self.path != "/api/scan":
            self.send_error(404)
            return
        # Do not trust an arbitrary Host header to establish the allowed origin.
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin", "")
        allowed_origins = {PUBLIC_ORIGIN.rstrip("/")} if HOSTED else {"http://127.0.0.1:8000", "http://localhost:8000"}
        if not origin or origin not in allowed_origins or urlsplit(origin).netloc != host:
            # Consume a small request body before closing so the client can read
            # the rejection reliably; never read an unbounded body.
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if 0 < length <= 4096:
                    self.rfile.read(length)
            except (ValueError, OSError):
                pass
            self.send_json(403, {"error": "Open WebSecure from its own address to start a scan."})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 4096 or self.headers.get_content_type() != "application/json":
                raise ValueError("Please enter a valid website address.")
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict) or not isinstance(data.get("target"), str):
                raise ValueError("Please enter a valid website address.")
            if data.get("authorized") is not True:
                raise ValueError("Please confirm you have permission to test this website.")
            if len(data["target"]) > 2048:
                raise ValueError("This website address is too long.")
            if HOSTED:
                result = run_hosted_scan(data["target"])
            else:
                result = run_single_scan(data["target"])
            self.send_json(200, result)
        except BusyError as exc:
            self.send_json(429, {"error": str(exc)})
        except (ValueError, json.JSONDecodeError) as exc:
            self.send_json(400, {"error": str(exc)})
        except Exception:
            self.send_json(500, {"error": "The scan could not be completed. Please check the address and try again."})


class BusyError(Exception):
    pass


def run_hosted_scan(target):
    """Run one bounded scan in a separate worker with restricted destinations."""
    global LAST_SCAN
    if not SCAN_LOCK.acquire(blocking=False):
        raise BusyError("A scan is already running. Please try again in a moment.")
    try:
        now = time.monotonic()
        if now - LAST_SCAN < 10:
            raise BusyError("Please wait a few seconds before starting another scan.")
        LAST_SCAN = now
        completed = subprocess.run(
            [sys.executable, str(ROOT / "hosted_scan.py")],
            input=json.dumps({"target": target}),
            text=True,
            capture_output=True,
            timeout=240,
            cwd=ROOT,
        )
        response = json.loads(completed.stdout)
        if completed.returncode or "result" not in response:
            raise ValueError(response.get("error", "The scan could not be completed."))
        return response["result"]
    finally:
        SCAN_LOCK.release()


if __name__ == "__main__":
    if HOSTED:
        if not PUBLIC_ORIGIN.startswith("https://") or not urlsplit(PUBLIC_ORIGIN).netloc:
            raise SystemExit("Set WEBSECURE_PUBLIC_ORIGIN to the public HTTPS URL before starting hosted mode.")
        address, port = "0.0.0.0", int(os.environ.get("PORT", "10000"))
    else:
        address, port = "127.0.0.1", 8000
    print(f"WebSecure is listening on {address}:{port} (press Ctrl+C to stop)", flush=True)
    ThreadingHTTPServer((address, port), Handler).serve_forever()
