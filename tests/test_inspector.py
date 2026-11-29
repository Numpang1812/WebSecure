"""Basic unit tests for Web Security Inspector (offline-safe)."""

import os
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import port_scanner
from port_scanner import classify_port, guess_os_from_ttl
from report import calculate_risk_score, export_html
from ssl_inspector import check_expiry, check_hostname_match
from utils import is_global_ip, is_public_target, is_safe_redirect_url, validate_url
from vuln_scanner import (
    _looks_like_soft_404,
    _matches_sensitive_signature,
    check_cookie_flags,
    check_insecure_forms,
    check_mixed_content_and_sri,
    check_security_headers,
    find_forms,
    scan_frontend_ai_pitfalls,
    scan_frontend_secrets,
    scrape_page_intel,
)


class TestWebSecurityInspector(unittest.TestCase):
    def test_validate_url_defaults_https_443(self):
        parsed = validate_url("example.com")
        self.assertEqual(parsed["scheme"], "https")
        self.assertEqual(parsed["hostname"], "example.com")
        self.assertEqual(parsed["port"], 443)

    def test_validate_url_rejects_ftp(self):
        with self.assertRaises(ValueError):
            validate_url("ftp://example.com")

    def test_private_target_blocked(self):
        allowed, _ = is_public_target("localhost")
        self.assertFalse(allowed)

    def test_hostname_wildcard_match(self):
        cert_info = {"sans": ["*.badssl.com"], "common_name": ""}
        self.assertTrue(check_hostname_match(cert_info, "expired.badssl.com"))
        self.assertFalse(check_hostname_match(cert_info, "example.com"))

    def test_expiry_status_expired(self):
        cert_info = {"valid_to": "2020-01-01T00:00:00+00:00"}
        res = check_expiry(cert_info)
        self.assertTrue(res["expired"])
        self.assertEqual(res["status"], "expired")

    def test_security_headers_and_cookies(self):
        mock_resp = {
            "headers": {
                "Strict-Transport-Security": "max-age=31536000",
                "X-Content-Type-Options": "nosniff",
            },
            "set_cookie_headers": ["sessionid=abc123; Path=/; HttpOnly"],
        }
        hdr = check_security_headers(mock_resp)
        self.assertEqual(hdr["present_count"], 2)
        self.assertEqual(len(hdr["missing"]), 4)

        cookies = check_cookie_flags(mock_resp)
        self.assertEqual(len(cookies), 1)
        self.assertIn("Missing Secure flag", cookies[0]["issues"])

    def test_find_forms(self):
        sample_html = '<form action="/search" method="get"><input name="q" type="text"></form>'
        forms = find_forms(sample_html)
        self.assertEqual(len(forms), 1)
        self.assertEqual(forms[0]["method"], "GET")
        self.assertEqual(forms[0]["inputs"][0]["name"], "q")

    def test_risk_score_grade_a_when_clean(self):
        clean_results = {
            "ssl": {
                "available": True,
                "chain_trusted": True,
                "hostname_match": True,
                "expiry": {"expired": False, "status": "valid", "days_remaining": 120},
                "tls": {"protocol": "TLSv1.3"},
                "weak_protocols": {"TLSv1.0": "disabled_or_blocked"},
            },
            "web": {
                "available": True,
                "headers": {"present_count": 6, "total_checked": 6, "missing": []},
                "cookies": [],
                "https_redirect": {"checked": True, "redirects_to_https": True},
                "exposed_files": [],
                "reflection": {"reflections": []},
                "server_leaks": [],
            },
        }
        summary = calculate_risk_score(clean_results)
        self.assertEqual(summary["grade"], "A")
        self.assertEqual(summary["risk_score"], 0)

    def test_html_export_escapes_script_tags(self):
        fake_results = {
            "target": "https://example.com/<script>alert(1)</script>",
            "scanned_at": "2026-01-01T00:00:00Z",
            "summary": {"grade": "B", "risk_score": 25, "risk_level": "Medium", "findings": []},
        }
        with tempfile.NamedTemporaryFile(suffix=".html", delete=False) as tmp:
            tmp_path = tmp.name
        try:
            export_html(fake_results, tmp_path)
            with open(tmp_path, "r", encoding="utf-8") as handle:
                content = handle.read()
            self.assertNotIn("<script>alert(1)</script>", content)
            self.assertIn("&lt;script&gt;", content)
        finally:
            os.remove(tmp_path)

    def test_global_ip_blocks_private_cgnat_and_ipv4_mapped(self):
        self.assertFalse(is_global_ip("127.0.0.1"))
        self.assertFalse(is_global_ip("0.0.0.0"))
        self.assertFalse(is_global_ip("100.64.0.1"))
        self.assertFalse(is_global_ip("::ffff:127.0.0.1"))
        self.assertTrue(is_global_ip("93.184.216.34"))

    def test_safe_redirect_blocks_localhost_and_non_http(self):
        ok_file, _ = is_safe_redirect_url("file:///etc/passwd")
        ok_local, _ = is_safe_redirect_url("http://localhost/admin")
        self.assertFalse(ok_file)
        self.assertFalse(ok_local)

    def test_weak_header_quality_detected(self):
        mock_resp = {
            "headers": {
                "Strict-Transport-Security": "max-age=60",
                "X-Content-Type-Options": "invalid",
                "Content-Security-Policy": "default-src * 'unsafe-inline'",
            },
            "set_cookie_headers": ["tok=1; SameSite=None"],
        }
        hdr = check_security_headers(mock_resp)
        weak_names = [w["header"] for w in hdr["weak"]]
        self.assertIn("Strict-Transport-Security", weak_names)
        self.assertIn("X-Content-Type-Options", weak_names)
        self.assertIn("Content-Security-Policy", weak_names)

        cookies = check_cookie_flags(mock_resp)
        self.assertIn("SameSite=None requires Secure flag", cookies[0]["issues"])

    def test_mixed_content_and_missing_sri(self):
        html_doc = (
            '<img src="http://cdn.example.net/a.png">'
            '<script src="https://cdn.other.org/lib.js"></script>'
            '<script src="https://cdn.other.org/ok.js" integrity="sha384-abc"></script>'
        )
        res = check_mixed_content_and_sri("https://mysite.com/", html_doc)
        self.assertEqual(len(res["mixed_content"]), 1)
        self.assertEqual(len(res["missing_sri"]), 1)

    def test_insecure_password_form(self):
        forms = [{"action": "http://mysite.com/login", "method": "GET", "inputs": [{"name": "pw", "type": "password"}]}]
        issues = check_insecure_forms("https://mysite.com/", forms)
        self.assertEqual(len(issues), 1)
        self.assertEqual(len(issues[0]["reasons"]), 2)

    def test_soft_404_and_sensitive_signatures(self):
        self.assertTrue(_looks_like_soft_404(200, "not found page", 200, len("not found page")))
        self.assertFalse(_looks_like_soft_404(403, "forbidden", 200, 500))
        self.assertTrue(_matches_sensitive_signature("/.git/HEAD", "ref: refs/heads/main\n"))
        self.assertFalse(_matches_sensitive_signature("/.git/HEAD", "<html>404 Not Found</html>"))

    def test_risk_score_penalizes_new_ssl_and_web_flaws(self):
        flawed = {
            "ssl": {
                "available": True,
                "chain_trusted": True,
                "hostname_match": True,
                "certificate": {"public_key_type": "RSA", "public_key_bits": 1024, "signature_algorithm": "sha1WithRSAEncryption"},
                "expiry": {"expired": False, "status": "valid", "days_remaining": 100},
                "tls": {"protocol": "TLSv1.2", "cipher_name": "RC4-SHA", "cipher_bits": 64},
                "weak_protocols": {},
            },
            "web": {
                "available": True,
                "headers": {"present_count": 6, "total_checked": 6, "missing": [], "weak": [{"header": "HSTS", "issue": "short"}]},
                "cookies": [],
                "https_redirect": {"checked": True, "redirects_to_https": True},
                "cors": {"checked": True, "severity": "High", "issue": "CORS reflects origin with creds"},
                "http_methods": {"checked": True, "dangerous": ["TRACE"]},
                "insecure_forms": [{"action": "/login", "reasons": ["uses GET method"]}],
                "page_security": {"mixed_content": [{"tag": "img", "url": "http://x/a.png"}], "missing_sri": ["https://cdn/x.js"]},
                "exposed_files": [],
                "reflection": {"reflections": []},
                "server_leaks": [],
            },
        }
        summary = calculate_risk_score(flawed)
        self.assertEqual(summary["grade"], "F")
        self.assertEqual(summary["security_score"], 100 - summary["risk_score"])
        categories = {f["category"] for f in summary["findings"]}
        for expected in ("SSL/TLS", "CORS", "HTTP Methods", "Forms", "Mixed Content", "Script Safety"):
            self.assertIn(expected, categories)

    def test_frontend_secrets_detected_and_masked(self):
        fake_js = (
            'const aws = "AKIAIOSFODNN7EXAMPLE";\n'
            'const supa = { SUPABASE_SERVICE_ROLE_KEY: "super_secret_role_value_123" };\n'
            'const vite = { VITE_API_SECRET_TOKEN: "my_vite_secret_99" };\n'
        )
        findings = scan_frontend_secrets(
            "https://mysite.com/",
            "<html></html>",
            js_bundles=[{"source": "https://mysite.com/app.js", "text": fake_js}],
        )
        found_types = {f["type"] for f in findings}
        self.assertIn("AWS Access Key", found_types)
        self.assertIn("Hardcoded Secret / Env Variable", found_types)
        self.assertIn("Frontend Public Env Secret Name", found_types)
        # Ensure raw AWS key is masked in output
        for f in findings:
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", f["preview"])
            self.assertIn("****", f["preview"])

    def test_frontend_ai_pitfalls_detected(self):
        bad_html = (
            "<!-- TODO: remove admin password before launch -->"
            '<a href="https://external.org" target="_blank">ext</a>'
            "<script>"
            "localStorage.setItem('auth_token', jwt);"
            "window.postMessage(data, '*');"
            "el.innerHTML = userInput;"
            "fetch('http://localhost:3000/api/users');"
            "</script>"
        )
        pitfalls = scan_frontend_ai_pitfalls("https://mysite.com/", bad_html, probe_sourcemaps=False)
        found_types = {p["type"] for p in pitfalls}
        for expected in (
            "Auth Data in localStorage",
            "Wildcard postMessage",
            "Dangerous DOM Sinks",
            "Hardcoded Localhost URL",
            "Unsafe target=_blank",
            "Sensitive HTML Comments",
        ):
            self.assertIn(expected, found_types)

    def test_risk_score_penalizes_frontend_secrets_and_pitfalls(self):
        results = {
            "ssl": {
                "available": True,
                "chain_trusted": True,
                "hostname_match": True,
                "expiry": {"expired": False, "status": "valid", "days_remaining": 100},
                "tls": {"protocol": "TLSv1.3"},
                "weak_protocols": {},
            },
            "web": {
                "available": True,
                "headers": {"present_count": 6, "total_checked": 6, "missing": [], "weak": []},
                "cookies": [],
                "https_redirect": {"checked": True, "redirects_to_https": True},
                "exposed_files": [],
                "frontend_secrets": [
                    {"type": "AWS Access Key", "severity": "High", "source": "https://mysite.com/app.js", "preview": "AKIA****MPLE"}
                ],
                "frontend_ai_pitfalls": [
                    {"type": "Auth Data in localStorage", "severity": "Medium", "issue": "Stores token in localStorage", "fix": "Use HttpOnly cookie"}
                ],
                "reflection": {"reflections": []},
                "server_leaks": [],
            },
        }
        summary = calculate_risk_score(results)
        self.assertEqual(summary["risk_score"], 33)
        self.assertEqual(summary["security_score"], 67)
        cats = {f["category"] for f in summary["findings"]}
        self.assertIn("Frontend Secrets", cats)
        self.assertIn("Frontend Code", cats)

    def test_scrape_page_intel_extracts_generator_emails_and_links(self):
        sample_html = (
            '<html><head><title>Demo Shop</title>'
            '<meta name="generator" content="WordPress 6.5.2"></head>'
            '<body><a href="/about">About</a>'
            '<a href="https://partner.org">Partner</a>'
            '<a href="mailto:admin@demoshop.com">Email</a>'
            '<p>Contact support@demoshop.com</p></body></html>'
        )
        intel = scrape_page_intel("https://demoshop.com/", sample_html)
        self.assertEqual(intel["title"], "Demo Shop")
        self.assertEqual(intel["generator"], "WordPress 6.5.2")
        self.assertIn("admin@demoshop.com", intel["exposed_emails"])
        self.assertIn("support@demoshop.com", intel["exposed_emails"])
        self.assertEqual(intel["internal_links"], 1)
        self.assertEqual(intel["external_links"], 1)

    def test_port_classification_and_ttl_os_hint(self):
        mysql_info = classify_port(3306, version="MySQL 8.0")
        self.assertEqual(mysql_info["risk"], "High")
        self.assertEqual(mysql_info["points"], 20)
        https_info = classify_port(443)
        self.assertEqual(https_info["points"], 0)
        self.assertIn("Linux", guess_os_from_ttl(54))
        self.assertIn("Windows", guess_os_from_ttl(120))

    def test_scapy_syn_scan_mocked_offline(self):
        if not port_scanner.HAS_SCAPY:
            self.skipTest("Scapy not installed")
        from scapy.all import IP, TCP

        def fake_sr1(pkt, timeout=1.5, verbose=0):
            if pkt[TCP].dport == 22:
                return IP(src="93.184.216.34", ttl=64) / TCP(sport=22, dport=12345, flags="SA")
            return IP(src="93.184.216.34", ttl=64) / TCP(sport=pkt[TCP].dport, dport=12345, flags="RA")

        with patch("port_scanner.socket.gethostbyname", return_value="93.184.216.34"), patch(
            "port_scanner.sr1", side_effect=fake_sr1
        ), patch("port_scanner.send"):
            res = port_scanner.scan_with_scapy("example.com", [22, 3306])

        self.assertIsNotNone(res)
        self.assertEqual(res["method"], "scapy")
        self.assertEqual([p["port"] for p in res["open_ports"]], [22])
        self.assertIn("Linux", res["os_hint"])

    def test_risk_score_penalizes_open_db_ports_and_page_intel(self):
        results = {
            "ssl": {
                "available": True,
                "chain_trusted": True,
                "hostname_match": True,
                "expiry": {"expired": False, "status": "valid", "days_remaining": 100},
                "tls": {"protocol": "TLSv1.3"},
                "weak_protocols": {},
            },
            "web": {
                "available": True,
                "headers": {"present_count": 6, "total_checked": 6, "missing": [], "weak": []},
                "cookies": [],
                "https_redirect": {"checked": True, "redirects_to_https": True},
                "exposed_files": [],
                "page_intel": {"generator": "WordPress 6.5", "exposed_emails": ["a@b.com"]},
                "reflection": {"reflections": []},
                "server_leaks": [],
            },
            "ports": {
                "available": True,
                "method": "nmap",
                "open_ports": [classify_port(443), classify_port(3306, version="MySQL 8.0")],
            },
        }
        summary = calculate_risk_score(results)
        self.assertEqual(summary["risk_score"], 24)
        cats = {f["category"] for f in summary["findings"]}
        self.assertIn("Open Ports", cats)
        self.assertIn("Page Intel", cats)


if __name__ == "__main__":
    unittest.main()
