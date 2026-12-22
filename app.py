"""Local web interface for the WebSecure scanner.

Run with ``python app.py`` and open http://127.0.0.1:8000.
"""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from main import run_single_scan

ROOT = Path(__file__).resolve().parent
ASSETS = {
    "/": (ROOT / "index.html", "text/html; charset=utf-8"),
    "/static/style.css": (ROOT / "static" / "style.css", "text/css; charset=utf-8"),
    "/static/app.js": (ROOT / "static" / "app.js", "text/javascript; charset=utf-8"),
}


class Handler(BaseHTTPRequestHandler):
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
            self.send_json(200, {"scanner": "available"})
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
        # Only accept same-origin browser requests to this local service.
        host = self.headers.get("Host", "")
        origin = self.headers.get("Origin", "")
        if host not in ("127.0.0.1:8000", "localhost:8000") or origin != f"http://{host}":
            self.send_json(403, {"error": "Open WebSecure from its local address to start a scan."})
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
            result = run_single_scan(data["target"])
            self.send_json(200, result)
        except (ValueError, json.JSONDecodeError) as exc:
            self.send_json(400, {"error": str(exc)})
        except Exception:
            self.send_json(500, {"error": "The scan could not be completed. Please check the address and try again."})


if __name__ == "__main__":
    print("WebSecure is running at http://127.0.0.1:8000 (press Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
