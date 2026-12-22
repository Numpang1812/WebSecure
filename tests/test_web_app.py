"""Offline checks for the local web interface."""

import json
import threading
import unittest
from types import SimpleNamespace
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from unittest.mock import patch

from app import Handler
import app


class WebAppTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def request(self, method, path, data=None, origin="http://127.0.0.1:8000"):
        connection = HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        headers = {"Host": "127.0.0.1:8000", "Origin": origin, "Content-Type": "application/json"}
        connection.request(method, path, json.dumps(data) if data is not None else None, headers)
        response = connection.getresponse()
        body = response.read()
        connection.close()
        return response.status, body

    def test_home_page_is_served(self):
        status, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"Check my website", body)
        self.assertIn(b'./static/style.css', body)
        self.assertIn(b'./static/app.js', body)

    def test_scanner_status_and_static_assets_are_served(self):
        status, body = self.request("GET", "/api/status")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body), {"scanner": "available", "mode": "local"})
        for path in ("/static/style.css", "/static/app.js"):
            with self.subTest(path=path):
                self.assertEqual(self.request("GET", path)[0], 200)

    @patch("app.run_single_scan")
    def test_scan_requires_permission(self, scan):
        status, _ = self.request("POST", "/api/scan", {"target": "example.com", "authorized": False})
        self.assertEqual(status, 400)
        scan.assert_not_called()

    @patch("app.run_single_scan", return_value={"target": "https://example.com/", "summary": {"grade": "A"}})
    def test_scan_returns_scanner_results(self, scan):
        status, body = self.request("POST", "/api/scan", {"target": "example.com", "authorized": True})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["summary"]["grade"], "A")
        scan.assert_called_once_with("example.com")

    @patch("app.run_single_scan")
    def test_cross_origin_scan_is_rejected(self, scan):
        status, _ = self.request("POST", "/api/scan", {"target": "example.com", "authorized": True}, "https://example.com")
        self.assertEqual(status, 403)
        scan.assert_not_called()

    @patch("app.HOSTED", True)
    @patch("app.PUBLIC_ORIGIN", "http://127.0.0.1:8000")
    @patch("app.run_hosted_scan", return_value={"summary": {"grade": "A"}})
    def test_hosted_requests_use_isolated_worker(self, scan):
        status, body = self.request("POST", "/api/scan", {"target": "example.com", "authorized": True})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["summary"]["grade"], "A")
        scan.assert_called_once_with("example.com")

    @patch("app.subprocess.run", return_value=SimpleNamespace(returncode=0, stdout='{"result":{"target":"example.com"}}'))
    def test_hosted_worker_result_is_returned(self, run):
        with patch("app.LAST_SCAN", 0), patch("app.time.monotonic", return_value=100):
            result = app.run_hosted_scan("example.com")
        self.assertEqual(result["target"], "example.com")
        self.assertEqual(json.loads(run.call_args.kwargs["input"]), {"target": "example.com"})
        self.assertEqual(run.call_args.kwargs["timeout"], 240)


if __name__ == "__main__":
    unittest.main()
