"""Module 2: HTTP security headers, cookies, exposed files, CORS, HTML, and form checks."""

import logging
import re
import time
from html.parser import HTMLParser
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urljoin, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from utils import MAX_REDIRECTS, MAX_RESPONSE_BYTES, is_safe_redirect_url

try:
    import requests

    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    from bs4 import BeautifulSoup

    HAS_BS4 = True
except ImportError:
    HAS_BS4 = False

logger = logging.getLogger("web_security_inspector")                # AI assisted

USER_AGENT = "WebSecurityInspector/1.0 (Academic Security Audit)"
PROBE_DELAY_SECONDS = 0.08
DANGEROUS_HTTP_METHODS = {"TRACE", "PUT", "DELETE", "CONNECT"}
MAX_JS_BUNDLES_TO_SCAN = 5

FRONTEND_SECRET_PATTERNS = [                                                                         # AI assisted           
    ("AWS Access Key", "High", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),                                 # AI assisted
    ("Stripe Secret Key", "High", re.compile(r"\bsk_(?:live|test)_[0-9a-zA-Z]{16,}\b")),             # AI assisted
    ("GitHub Token", "High", re.compile(r"\b(?:ghp_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{22,})\b")),      # AI assisted
    ("Slack Token", "High", re.compile(r"\bxox[baprs]-[0-9a-zA-Z-]{10,}\b")),                               # AI assisted
    ("OpenAI API Key", "High", re.compile(r"\bsk-(?:proj-)?[0-9a-zA-Z_-]{32,}\b")),                         # AI assisted
    ("Private Key Block", "High", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),        # AI assisted
    (
        "Database URI with Credentials",                                                                            # AI assisted
        "High",                                                                                                     # AI assisted
        re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s'\"`]+:[^@\s'\"`]+@[^\s'\"`]+"),    # AI assisted
    ),
    (
        "Hardcoded Secret / Env Variable",          # AI assisted
        "High",                                     # AI assisted
        re.compile(                                 # AI assisted
            r"(?i)\b(?:SUPABASE_SERVICE_ROLE(?:_KEY)?|API_SECRET|CLIENT_SECRET|PRIVATE_KEY|JWT_SECRET|DB_PASSWORD|DATABASE_URL)\b\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]"    # AI assisted
        ),                                          # AI assisted
    ),
    ("Google / Firebase API Key", "Info", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),    # AI assisted
    (
        "Frontend Public Env Secret Name",          # AI assisted
        "Low",                                      # AI assisted
        re.compile(                                 # AI assisted
            r"\b(?:NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]*(?:SECRET|TOKEN|KEY|PASSWORD)[A-Z0-9_]*\b\s*[:=]\s*['\"]([^'\"\s]{6,})['\"]"   # AI assisted
        ),
    ),
]

SECURITY_HEADERS = {
    "Strict-Transport-Security": "Enforces HTTPS connections and prevents downgrade attacks.",
    "Content-Security-Policy": "Restricts script and resource origins to mitigate XSS.",
    "X-Frame-Options": "Prevents clickjacking by blocking unauthorized iframe embedding.",
    "X-Content-Type-Options": "Stops browsers from MIME-sniffing responses away from declared types.",
    "Referrer-Policy": "Controls how much referrer information is shared across navigations.",
    "Permissions-Policy": "Limits browser APIs such as camera, microphone, and geolocation.",
}

DEFAULT_WORDLIST = [
    "/.git/HEAD",
    "/.env",
    "/admin",
    "/robots.txt",
    "/backup.zip",
    "/.well-known/security.txt",
]


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):    # AI assisted
        return None


class _SimpleFormParser(HTMLParser):
    """Minimal HTML form parser used when BeautifulSoup is not installed."""

    def __init__(self):
        super().__init__()
        self.forms = []
        self._current_form = None

    def handle_starttag(self, tag, attrs):
        attr_map = dict(attrs)
        if tag == "form":
            self._current_form = {
                "action": attr_map.get("action", ""),               # AI assisted
                "method": attr_map.get("method", "GET").upper(),    # AI assisted
                "inputs": [],                                       # AI assisted
            }
        elif tag in ("input", "textarea", "select") and self._current_form is not None:
            name = attr_map.get("name")                             # AI assisted
            if name:
                self._current_form["inputs"].append(
                    {"name": name, "type": attr_map.get("type", "text")}
                )

    def handle_endtag(self, tag):
        if tag == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None


class _SimpleAssetParser(HTMLParser):
    """Minimal HTML asset parser for mixed content and SRI checks when bs4 is absent."""

    def __init__(self):
        super().__init__()
        self.assets = []

    def handle_starttag(self, tag, attrs):
        attr_map = dict(attrs)
        if tag in ("script", "img", "iframe") and attr_map.get("src"):
            self.assets.append(
                {
                    "tag": tag,
                    "url": attr_map["src"],
                    "integrity": attr_map.get("integrity", ""),
                }
            )
        elif tag == "link" and attr_map.get("href"):
            self.assets.append(
                {
                    "tag": tag,
                    "url": attr_map["href"],
                    "integrity": attr_map.get("integrity", ""),
                }
            )


def _single_http_request(
    url: str,
    timeout: int = 6,
    method: str = "GET",
    extra_headers: dict | None = None,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> dict:
    """Perform one HTTP request without following redirects and with a strict size cap."""
    req_headers = {"User-Agent": USER_AGENT}
    if extra_headers:
        req_headers.update(extra_headers)

    if HAS_REQUESTS:
        with requests.request(
            method,
            url,
            timeout=timeout,
            allow_redirects=False,
            headers=req_headers,
            stream=True,
        ) as resp:
            raw_cookies = []
            if hasattr(resp.raw, "headers") and hasattr(resp.raw.headers, "getlist"):
                raw_cookies = resp.raw.headers.getlist("Set-Cookie")
            if not raw_cookies and "Set-Cookie" in resp.headers:
                raw_cookies = [resp.headers["Set-Cookie"]]

            body_text = ""
            if method not in ("HEAD", "OPTIONS"):
                chunks = []
                total = 0
                for chunk in resp.iter_content(chunk_size=8192):
                    if not chunk:
                        continue
                    remaining = max_bytes - total
                    chunks.append(chunk[:remaining])
                    total += len(chunk[:remaining])
                    if total >= max_bytes:
                        break
                encoding = resp.encoding or "utf-8"
                body_text = b"".join(chunks).decode(encoding, errors="replace")

            return {
                "status_code": resp.status_code,
                "headers": dict(resp.headers),
                "set_cookie_headers": raw_cookies,
                "text": body_text,
                "final_url": resp.url,
            }

    req = Request(url, headers=req_headers, method=method)      # AI assisted
    opener = build_opener(_NoRedirectHandler())                 # AI assisted
    try:
        with opener.open(req, timeout=timeout) as resp:
            headers = dict(resp.headers.items())
            raw_cookies = resp.headers.get_all("Set-Cookie") or []
            body = (
                resp.read(max_bytes).decode("utf-8", errors="replace")
                if method not in ("HEAD", "OPTIONS")
                else ""
            )
            return {
                "status_code": resp.status,
                "headers": headers,
                "set_cookie_headers": raw_cookies,
                "text": body,
                "final_url": resp.geturl(),
            }
    except HTTPError as err:                                                # AI assisted
        headers = dict(err.headers.items()) if err.headers else {}          # AI assisted
        raw_cookies = err.headers.get_all("Set-Cookie") if err.headers else []      # AI assisted
        return {
            "status_code": err.code,
            "headers": headers,
            "set_cookie_headers": raw_cookies or [],
            "text": "",
            "final_url": url,
        }
    except URLError as err:                                         # AI assisted
        raise ConnectionError(str(err.reason)) from err             # AI assisted


def _http_get(
    url: str,
    timeout: int = 6,
    allow_redirects: bool = True,
    method: str = "GET",
    extra_headers: dict | None = None,
    max_redirects: int = MAX_REDIRECTS,
    max_bytes: int = MAX_RESPONSE_BYTES,
) -> dict:
    """Perform an HTTP request with safe redirect validation and streamed body cap."""
    current_url = url
    current_method = method

    for _ in range(max_redirects + 1):          # AI assisted
        resp = _single_http_request(            # AI assisted
            current_url,                        # AI assisted
            timeout=timeout,                    # AI assisted
            method=current_method,              # AI assisted
            extra_headers=extra_headers,        # AI assisted
            max_bytes=max_bytes,                # AI assisted
        )
        if not allow_redirects or resp["status_code"] not in (301, 302, 303, 307, 308):
            return resp

        location = ""
        for k, v in resp["headers"].items():
            if k.lower() == "location":
                location = v.strip()
                break
        if not location:
            return resp

        next_url = urljoin(current_url, location)
        allowed, reason = is_safe_redirect_url(next_url)
        if not allowed:
            raise ValueError(f"Unsafe redirect blocked ({next_url}): {reason}")

        if resp["status_code"] == 303:
            current_method = "GET"
        current_url = next_url

    raise ValueError(f"Too many redirects (exceeded {max_redirects} hops).")


def check_security_headers(response: dict) -> dict:
    """Evaluate presence and basic configuration quality of OWASP security headers."""
    headers_lower = {k.lower(): v for k, v in response.get("headers", {}).items()}      # AI assisted
    present = []        # AI assisted
    missing = []        # AI assisted
    weak = []           # AI assisted

    for header_name, purpose in SECURITY_HEADERS.items():
        val = headers_lower.get(header_name.lower())        # AI assisted
        if val:
            present.append({"header": header_name, "value": val, "purpose": purpose})       # AI assisted
            issue = _evaluate_header_quality(header_name, val)                              # AI assisted
            if issue:
                weak.append({"header": header_name, "value": val, "issue": issue})
        else:
            missing.append({"header": header_name, "purpose": purpose})

    return {
        "present_count": len(present),
        "total_checked": len(SECURITY_HEADERS),
        "present": present,
        "missing": missing,
        "weak": weak,
    }


def _evaluate_header_quality(header_name: str, value: str) -> str | None:
    """Return a short warning string if a present security header is weakly configured."""
    val_lower = value.strip().lower()

    if header_name == "Strict-Transport-Security":                                          # AI assisted
        match = re.search(r"max-age\s*=\s*(\d+)", val_lower)                                # AI assisted
        if not match:                                                                       # AI assisted
            return "HSTS header is missing a valid max-age directive."                      # AI assisted
        if int(match.group(1)) < 31536000:                                                  # AI assisted
            return f"HSTS max-age ({match.group(1)}s) is shorter than 1 year (31536000s)."  # AI assisted

    elif header_name == "X-Content-Type-Options":
        if val_lower != "nosniff":
            return f"Expected 'nosniff', found '{value}'."

    elif header_name == "X-Frame-Options":
        if val_lower not in ("deny", "sameorigin"):
            return f"Unexpected X-Frame-Options value '{value}' (prefer DENY or SAMEORIGIN)."

    elif header_name == "Content-Security-Policy":
        problems = []
        if "'unsafe-inline'" in val_lower:
            problems.append("'unsafe-inline'")
        if "'unsafe-eval'" in val_lower:
            problems.append("'unsafe-eval'")
        if re.search(r"(?:default-src|script-src)[^;]*\s\*(\s|;|$)", val_lower):
            problems.append("wildcard '*'")
        if problems:
            return f"CSP allows unsafe directive(s): {', '.join(problems)}."

    return None


def check_cookie_flags(response: dict) -> list[dict]:
    """Inspect Set-Cookie headers for Secure, HttpOnly, and SameSite attributes."""
    analyzed = []
    for raw_cookie in response.get("set_cookie_headers", []):
        parts = [p.strip() for p in raw_cookie.split(";")]
        name_val = parts[0] if parts else "unknown"
        cookie_name = name_val.split("=", 1)[0].strip()
        flags_lower = {p.lower() for p in parts[1:]}

        has_secure = "secure" in flags_lower
        has_httponly = "httponly" in flags_lower
        samesite = next((p.split("=", 1)[1].strip() for p in parts[1:] if p.lower().startswith("samesite=")), None)

        issues = []
        if not has_secure:
            issues.append("Missing Secure flag")
        if not has_httponly:
            issues.append("Missing HttpOnly flag")
        if not samesite:
            issues.append("Missing SameSite attribute")
        elif samesite.lower() == "none" and not has_secure:
            issues.append("SameSite=None requires Secure flag")

        analyzed.append(
            {
                "name": cookie_name,
                "secure": has_secure,
                "httponly": has_httponly,
                "samesite": samesite,
                "issues": issues,
            }
        )
    return analyzed


def check_https_redirect(url: str) -> dict:
    """Check whether plain HTTP redirects automatically to HTTPS."""
    parsed = urlparse(url)
    http_url = f"http://{parsed.hostname}/"
    try:
        resp = _http_get(http_url, timeout=5, allow_redirects=False)
        location = ""
        for k, v in resp["headers"].items():
            if k.lower() == "location":
                location = v
                break
        redirects_to_https = resp["status_code"] in (301, 302, 307, 308) and location.lower().startswith(
            "https://"
        )
        return {
            "checked": True,
            "http_status": resp["status_code"],
            "location": location,
            "redirects_to_https": redirects_to_https,
        }
    except Exception as exc:
        return {
            "checked": False,
            "redirects_to_https": False,
            "error": str(exc),
        }


def _looks_like_soft_404(status: int, body: str, baseline_status: int | None, baseline_len: int) -> bool:
    """Return True if a 200 OK response closely matches a known nonexistent-page response."""
    if status != 200 or baseline_status != 200:
        return False
    tolerance = max(100, int(baseline_len * 0.10))
    return abs(len(body) - baseline_len) <= tolerance


def _matches_sensitive_signature(path: str, body: str) -> bool:
    """Verify high-risk exposed files contain expected content instead of an HTML error page."""
    body_lower = body.lower()
    is_html_page = "<html" in body_lower or "<!doctype html" in body_lower

    if path == "/.git/HEAD":                                        # AI assisted
        return "ref:" in body_lower and not is_html_page            # AI assisted
    if path == "/.env":                                             # AI assisted
        return "=" in body and not is_html_page                     # AI assisted
    if path == "/backup.zip":                                       # AI assisted        
        return body.startswith("PK") or (not is_html_page and len(body) > 0)    # AI assisted
    return True


def scan_exposed_files(base_url: str, wordlist: list[str] | None = None) -> list[dict]:
    """Probe common sensitive or informational paths with soft-404 baseline filtering."""
    paths = wordlist or DEFAULT_WORDLIST
    findings = []

    # Probe a fake URL first to detect servers that return 200 OK for missing pages (soft-404)
    baseline_status = None
    baseline_len = 0
    try:
        fake_url = urljoin(base_url, "/__wsi_soft404_baseline_check_9a8b7c__")
        base_resp = _http_get(fake_url, timeout=4, allow_redirects=False, method="GET")
        baseline_status = base_resp["status_code"]
        baseline_len = len(base_resp.get("text", ""))
        logger.debug("Soft-404 baseline -> HTTP %s (%d bytes)", baseline_status, baseline_len)
    except Exception as exc:
        logger.debug("Soft-404 baseline failed: %s", exc)

    for path in paths:
        time.sleep(PROBE_DELAY_SECONDS)
        target = urljoin(base_url, path)
        try:
            resp = _http_get(target, timeout=4, allow_redirects=False, method="GET")        # AI assisted
            status = resp["status_code"]                                                    # AI assisted
            body = resp.get("text", "")                                                     # AI assisted
            logger.debug("Path probe %s -> HTTP %s (%d bytes)", path, status, len(body))    # AI assisted

            if status not in (200, 403):
                continue
            if _looks_like_soft_404(status, body, baseline_status, baseline_len):   # AI assisted
                logger.debug("Ignoring %s as soft-404 (matches baseline)", path)    # AI assisted
                continue

            risk = "info" if path in ("/robots.txt", "/.well-known/security.txt") else "medium" # AI assisted
            if path in ("/.git/HEAD", "/.env", "/backup.zip") and status == 200:                # AI assisted
                if not _matches_sensitive_signature(path, body):                                # AI assisted
                    logger.debug("Ignoring %s (200 OK did not match expected file signature)", path)    # AI assisted
                    continue
                risk = "high"

            findings.append(
                {
                    "path": path,
                    "status": status,
                    "risk": risk,
                    "note": "Accessible" if status == 200 else "Forbidden (path exists)",
                }
            )
        except Exception as exc:
            logger.debug("Path check failed for %s: %s", target, exc)

    return findings


def check_cors(url: str) -> dict:
    """Test whether the server reflects an untrusted Origin header (CORS misconfiguration)."""
    test_origin = "https://evil.example"
    try:
        resp = _http_get(
            url,
            timeout=5,
            allow_redirects=False,
            method="GET",
            extra_headers={"Origin": test_origin},
        )
        headers_lower = {k.lower(): v.strip() for k, v in resp.get("headers", {}).items()}          # AI assisted
        acao = headers_lower.get("access-control-allow-origin", "")                                 # AI assisted
        acac = headers_lower.get("access-control-allow-credentials", "").lower() == "true"          # AI assisted

        issue = None
        severity = None
        if acao == test_origin and acac:
            issue = "CORS reflects arbitrary Origin with Access-Control-Allow-Credentials: true."
            severity = "High"
        elif acao == "*" and acac:
            issue = "CORS sets Access-Control-Allow-Origin: * alongside Allow-Credentials: true."
            severity = "High"
        elif acao == test_origin:
            issue = "CORS reflects arbitrary untrusted Origin header."
            severity = "Medium"

        return {
            "checked": True,
            "allow_origin": acao or None,
            "allow_credentials": acac,
            "severity": severity,
            "issue": issue,
        }
    except Exception as exc:
        logger.debug("CORS check failed for %s: %s", url, exc)
        return {"checked": False, "issue": None, "severity": None, "error": str(exc)}


def check_http_methods(url: str) -> dict:
    """Send an OPTIONS request and flag dangerous advertised HTTP methods."""
    try:
        resp = _http_get(url, timeout=4, allow_redirects=False, method="OPTIONS")
        allow_val = ""
        for k, v in resp.get("headers", {}).items():
            if k.lower() == "allow":
                allow_val = v
                break
        methods = [m.strip().upper() for m in allow_val.split(",") if m.strip()]
        dangerous = [m for m in methods if m in DANGEROUS_HTTP_METHODS]
        return {
            "checked": True,
            "allowed": methods,
            "dangerous": dangerous,
        }
    except Exception as exc:
        logger.debug("OPTIONS method check failed for %s: %s", url, exc)
        return {"checked": False, "allowed": [], "dangerous": [], "error": str(exc)}


def check_mixed_content_and_sri(page_url: str, html_text: str) -> dict:
    """Detect http:// assets on HTTPS pages and external scripts missing SRI integrity."""
    if not html_text:
        return {"mixed_content": [], "missing_sri": []}

    parsed_page = urlparse(page_url)
    page_is_https = parsed_page.scheme == "https"
    page_host = (parsed_page.hostname or "").lower()

    assets = []
    if HAS_BS4:
        soup = BeautifulSoup(html_text, "html.parser")
        for tag_name, attr_name in (("script", "src"), ("img", "src"), ("iframe", "src"), ("link", "href")):
            for el in soup.find_all(tag_name):
                asset_url = el.get(attr_name)
                if asset_url:
                    assets.append(
                        {
                            "tag": tag_name,
                            "url": asset_url.strip(),
                            "integrity": (el.get("integrity") or "").strip(),
                        }
                    )
    else:
        parser = _SimpleAssetParser()       # AI assisted
        parser.feed(html_text)              # AI assisted
        assets = parser.assets              # AI assisted

    mixed_content = []
    missing_sri = []

    for asset in assets:
        raw_url = asset["url"]
        if page_is_https and raw_url.lower().startswith("http://"):
            mixed_content.append({"tag": asset["tag"], "url": raw_url})

        if asset["tag"] == "script":
            full_url = urljoin(page_url, raw_url)
            asset_host = (urlparse(full_url).hostname or "").lower()
            is_external = bool(asset_host and page_host and asset_host != page_host)
            if is_external and not asset["integrity"]:
                missing_sri.append(full_url)

    return {
        "mixed_content": mixed_content[:10],
        "missing_sri": missing_sri[:10],
    }


def find_forms(html_text: str) -> list[dict]:
    """Extract HTML forms and input field names from the page markup."""
    if not html_text:
        return []

    if HAS_BS4:
        soup = BeautifulSoup(html_text, "html.parser")
        forms = []
        for form in soup.find_all("form"):
            inputs = []
            for inp in form.find_all(["input", "textarea", "select"]):
                name = inp.get("name")
                if name:
                    inputs.append({"name": name, "type": inp.get("type", "text")})
            forms.append(
                {
                    "action": form.get("action", ""),
                    "method": (form.get("method") or "GET").upper(),
                    "inputs": inputs,
                }
            )
        return forms

    parser = _SimpleFormParser()
    parser.feed(html_text)
    return parser.forms


def check_insecure_forms(page_url: str, forms: list[dict]) -> list[dict]:
    """Flag forms with password fields submitted via GET or over unencrypted HTTP."""
    issues = []
    for form in forms:                 # AI assisted
        has_password = any(inp.get("type", "").lower() == "password" for inp in form.get("inputs", []))     # AI assisted
        if not has_password:        # AI assisted
            continue

        action_url = urljoin(page_url, form.get("action") or "")        # AI assisted
        method = (form.get("method") or "GET").upper()          # AI assisted
        reasons = []            # AI assisted
        if urlparse(action_url).scheme == "http":       # AI assisted
            reasons.append("submits password over unencrypted HTTP")    # AI assisted
        if method == "GET":                                             # AI assisted
            reasons.append("uses GET method (exposes password in URL/logs)")    # AI assisted

        if reasons:
            issues.append(
                {
                    "action": form.get("action") or "/",
                    "method": method,
                    "reasons": reasons,
                }
            )
    return issues


def test_reflected_input(base_url: str, forms: list[dict]) -> dict:
    """Send a harmless alphanumeric canary string to GET forms to observe basic reflection.

    This is a passive indicator check only (no script or exploit payloads are sent).
    """
    canary = "wsiProbe7429"
    reflected = []

    for form in forms[:3]:
        if form.get("method") != "GET" or not form.get("inputs"):
            continue
        params = {inp["name"]: canary for inp in form["inputs"][:4]}        # AI assisted
        target = urljoin(base_url, form.get("action") or "")                # AI assisted
        separator = "&" if "?" in target else "?"                           # AI assisted
        probe_url = f"{target}{separator}{urlencode(params)}"               # AI assisted
        try:                                                                # AI assisted
            time.sleep(PROBE_DELAY_SECONDS)                                 # AI assisted
            resp = _http_get(probe_url, timeout=5, allow_redirects=True)    # AI assisted
            if canary in resp.get("text", ""):                              # AI assisted
                reflected.append(                                           # AI assisted
                    {                                                       # AI assisted
                        "action": form.get("action") or "/",                # AI assisted
                        "fields": list(params.keys()),                      # AI assisted
                        "note": "Harmless canary echoed in response body (review output encoding).",    # AI assisted
                    }
                )
        except Exception as exc:        # AI assisted
            logger.debug("Reflection probe error on %s: %s", probe_url, exc)        # AI assisted

    return {
        "canary": canary,                                                              # AI assisted
        "forms_tested": min(len([f for f in forms if f.get("method") == "GET"]), 3),   # AI assisted
        "reflections": reflected,                                                      # AI assisted
    }


def detect_server_info(response: dict) -> list[dict]:
    """Identify Server / X-Powered-By headers that disclose software versions."""
    leaks = []
    target_headers = ("server", "x-powered-by", "x-aspnet-version")
    for k, v in response.get("headers", {}).items():
        if k.lower() in target_headers:
            leaks.append({"header": k, "value": v})
    return leaks


def _mask_secret(value: str) -> str:
    """Mask sensitive token values so scan reports never print raw credentials."""
    clean = value.strip()
    if len(clean) <= 8:
        return clean[:2] + "****"
    return f"{clean[:4]}****{clean[-4:]}"


def _fetch_same_origin_scripts(page_url: str, html_text: str, max_scripts: int = MAX_JS_BUNDLES_TO_SCAN) -> list[dict]:
    """Download up to max_scripts same-origin JS bundles referenced by the HTML page."""
    if not html_text:
        return []

    page_host = (urlparse(page_url).hostname or "").lower()
    script_urls = []

    if HAS_BS4:
        soup = BeautifulSoup(html_text, "html.parser")
        for tag in soup.find_all("script", src=True):
            script_urls.append(tag["src"].strip())
    else:
        script_urls = re.findall(r'(?i)<script[^>]+src=["\']([^"\']+)["\']', html_text)

    bundles = []
    seen = set()
    for raw_src in script_urls:
        full_url = urljoin(page_url, raw_src)
        if full_url in seen:
            continue
        parsed = urlparse(full_url)
        if parsed.scheme not in ("http", "https"):
            continue
        if (parsed.hostname or "").lower() != page_host:
            continue
        seen.add(full_url)
        try:
            time.sleep(PROBE_DELAY_SECONDS)
            resp = _http_get(full_url, timeout=4, allow_redirects=True)
            if resp["status_code"] == 200 and resp.get("text"):
                bundles.append({"source": full_url, "text": resp["text"]})
        except Exception as exc:
            logger.debug("Skipping JS bundle %s: %s", full_url, exc)
        if len(bundles) >= max_scripts:
            break

    return bundles


def scan_frontend_secrets(page_url: str, html_text: str, js_bundles: list[dict] | None = None) -> list[dict]:   # AI assisted
    """Scan HTML and same-origin JS bundles for hardcoded API keys, tokens, and env leaks."""                   # AI assisted
    sources = [{"source": page_url, "text": html_text or ""}]                               # AI assisted
    if js_bundles:                                      # AI assisted
        sources.extend(js_bundles)                      # AI assisted

    findings = []
    seen = set()
    for item in sources:
        src_name = item.get("source", page_url)
        content = item.get("text", "")
        if not content:
            continue
        for label, severity, pattern in FRONTEND_SECRET_PATTERNS:                   # AI assisted
            for match in pattern.finditer(content):                                 # AI assisted
                raw_val = match.group(1) if match.lastindex else match.group(0)     # AI assisted
                masked = _mask_secret(raw_val)                                      # AI assisted
                dedup_key = (label, masked)                                         # AI assisted
                if dedup_key in seen:                                               # AI assisted
                    continue                                                        # AI assisted
                seen.add(dedup_key)                                                 # AI assisted
                findings.append(                                                    # AI assisted
                    {
                        "type": label,
                        "severity": severity,
                        "source": src_name,
                        "preview": masked,
                    }
                )
                if len(findings) >= 15:
                    return findings
    return findings


def _extract_inline_scripts(html_text: str) -> str:
    """Return concatenated text of inline <script> blocks (excluding external src scripts)."""
    if not html_text:
        return ""
    if HAS_BS4:
        soup = BeautifulSoup(html_text, "html.parser")
        return "\n".join(tag.get_text() for tag in soup.find_all("script") if not tag.get("src"))
    blocks = re.findall(r"(?is)<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>", html_text)
    return "\n".join(blocks)


def scan_frontend_ai_pitfalls(
    page_url: str,
    html_text: str,
    js_bundles: list[dict] | None = None,
    probe_sourcemaps: bool = True,
) -> list[dict]:
    """Detect common AI-generated / vibe-coded frontend security mistakes."""
    pitfalls = []
    html_body = html_text or ""
    bundles = js_bundles or []
    all_sources = [{"source": page_url, "text": html_body}] + bundles

    # 1. Auth tokens or role flags saved in localStorage (vulnerable to XSS theft / tampering)
    ls_keys = []
    ls_pattern = re.compile(
        r"""localStorage\.setItem\(\s*['"]([^'"]*(?:token|jwt|auth|session|isadmin|role|api_?key|secret)[^'"]*)['"]""",
        re.IGNORECASE,
    )
    for src in all_sources:
        for match in ls_pattern.finditer(src.get("text", "")):
            key_name = match.group(1)
            if key_name not in ls_keys:
                ls_keys.append(key_name)
    if ls_keys:
        pitfalls.append(
            {
                "type": "Auth Data in localStorage",
                "severity": "Medium",
                "issue": f"Frontend stores sensitive key(s) in localStorage: {', '.join(ls_keys[:4])}.",
                "fix": "Store session tokens in HttpOnly, Secure cookies instead of localStorage to prevent XSS theft.",
            }
        )

    # 2. Wildcard window.postMessage(..., '*')
    postmsg_pattern = re.compile(r"""\.postMessage\s*\([^;\n]{1,120},\s*['"]\*['"]\s*\)""")             # AI assisted
    if any(postmsg_pattern.search(src.get("text", "")) for src in all_sources):                         # AI assisted
        pitfalls.append(                                                                                # AI assisted
            {
                "type": "Wildcard postMessage",
                "severity": "Medium",
                "issue": "Frontend calls postMessage() with wildcard targetOrigin '*'.",
                "fix": "Specify the exact expected origin (e.g. 'https://app.example.com') in postMessage().",
            }
        )

    # 3. Dangerous DOM XSS sinks inside inline HTML <script> tags
    inline_js = _extract_inline_scripts(html_body)              # AI assisted
    sink_checks = [                                             # AI assisted
        ("dangerouslySetInnerHTML", re.compile(r"\bdangerouslySetInnerHTML\b")),    # AI assisted
        ("eval()", re.compile(r"\beval\s*\(")),                                     # AI assisted
        ("document.write()", re.compile(r"\bdocument\.write\s*\(")),                # AI assisted
        ("innerHTML assignment", re.compile(r"\.innerHTML\s*=")),                   # AI assisted
    ]
    found_sinks = [name for name, rx in sink_checks if rx.search(inline_js)]        # AI assisted
    if found_sinks:
        pitfalls.append(
            {
                "type": "Dangerous DOM Sinks",
                "severity": "Medium",
                "issue": f"Inline script uses unsafe DOM/execution sink(s): {', '.join(found_sinks)}.",
                "fix": "Use textContent or sanitized rendering (e.g. DOMPurify) and avoid eval()/document.write().",
            }
        )

    # 4. Leftover localhost / 127.0.0.1 API URLs in production code
    local_url_pattern = re.compile(r"""https?://(?:localhost|127\.0\.0\.1):\d{2,5}""")      # AI assisted
    local_hits = []                                                                         # AI assisted
    for src in all_sources:                                                                 # AI assisted
        for match in local_url_pattern.finditer(src.get("text", "")):                       # AI assisted
            if match.group(0) not in local_hits:                                            # AI assisted
                local_hits.append(match.group(0))                                           # AI assisted
    if local_hits:
        pitfalls.append(
            {
                "type": "Hardcoded Localhost URL",
                "severity": "Low",
                "issue": f"Production frontend references local dev URL(s): {', '.join(local_hits[:3])}.",
                "fix": "Move API base URLs to environment-specific production config.",
            }
        )

    # 5. External target="_blank" links missing rel="noopener" (reverse tabnabbing)
    unsafe_blank = 0
    page_host = (urlparse(page_url).hostname or "").lower()
    if HAS_BS4 and html_body:
        soup = BeautifulSoup(html_body, "html.parser")
        for a_tag in soup.find_all("a", target="_blank"):
            href = (a_tag.get("href") or "").strip()
            href_host = (urlparse(urljoin(page_url, href)).hostname or "").lower()
            rel_vals = a_tag.get("rel") or []
            if isinstance(rel_vals, str):
                rel_vals = rel_vals.split()
            rel_lower = {r.lower() for r in rel_vals}
            if href_host and href_host != page_host and "noopener" not in rel_lower:
                unsafe_blank += 1
    elif html_body:
        for tag_str in re.findall(r'(?i)<a\b[^>]*target=["\']_blank["\'][^>]*>', html_body):
            if "noopener" not in tag_str.lower() and "http" in tag_str.lower():
                unsafe_blank += 1
    if unsafe_blank:
        pitfalls.append(
            {
                "type": "Unsafe target=_blank",
                "severity": "Low",
                "issue": f"{unsafe_blank} external link(s) use target='_blank' without rel='noopener'.",
                "fix": "Add rel='noopener noreferrer' to all external target='_blank' links.",
            }
        )

    # 6. Sensitive keywords left in HTML comments
    comments = re.findall(r"<!--(.*?)-->", html_body, flags=re.DOTALL)
    sensitive_comment_rx = re.compile(r"(?i)\b(?:password|secret|api[_-]?key|token|todo|fixme|admin)\b")
    flagged_comments = [c.strip() for c in comments if sensitive_comment_rx.search(c)]
    if flagged_comments:
        pitfalls.append(
            {
                "type": "Sensitive HTML Comments",
                "severity": "Info",
                "issue": f"{len(flagged_comments)} HTML comment(s) contain developer/credential keywords (TODO/password/key).",
                "fix": "Strip internal developer comments before deploying HTML to production.",
            }
        )

    # 7. Exposed JavaScript source maps (.js.map) leaking original source code
    exposed_maps = []
    if probe_sourcemaps:
        map_rx = re.compile(r"//[#@]\s*sourceMappingURL=([^\s]+)")
        for bundle in bundles[:3]:
            match = map_rx.search(bundle.get("text", ""))
            if not match:
                continue
            raw_map = match.group(1).strip()
            if raw_map.startswith("data:"):
                continue
            map_url = urljoin(bundle["source"], raw_map)
            try:
                time.sleep(PROBE_DELAY_SECONDS)
                resp = _http_get(map_url, timeout=4, allow_redirects=False)
                if resp["status_code"] == 200 and '"sources"' in resp.get("text", ""):
                    exposed_maps.append(map_url)
            except Exception as exc:
                logger.debug("Source map probe skipped for %s: %s", map_url, exc)
    if exposed_maps:
        pitfalls.append(
            {
                "type": "Exposed JS Source Maps",
                "severity": "Medium",
                "issue": f"Publicly accessible JS source map(s) found ({len(exposed_maps)}, e.g. {exposed_maps[0]}).",
                "fix": "Disable public .js.map files in production builds or restrict access to internal error trackers.",
            }
        )

    return pitfalls


def scrape_page_intel(page_url: str, html_text: str) -> dict:
    """Use BeautifulSoup to scrape page title, CMS generator tags, emails, and link counts."""
    if not html_text:
        return {
            "title": "",
            "generator": None,
            "exposed_emails": [],
            "internal_links": 0,
            "external_links": 0,
        }

    page_host = (urlparse(page_url).hostname or "").lower()
    email_rx = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")

    title = ""
    generator = None
    emails = []
    internal_links = 0
    external_links = 0

    if HAS_BS4:
        soup = BeautifulSoup(html_text, "html.parser")
        if soup.title and soup.title.string:
            title = soup.title.string.strip()[:120]

        gen_meta = soup.find("meta", attrs={"name": re.compile(r"^generator$", re.IGNORECASE)})
        if gen_meta and gen_meta.get("content"):
            generator = gen_meta["content"].strip()[:120]

        for a_tag in soup.find_all("a", href=True):
            href = a_tag["href"].strip()
            if href.lower().startswith("mailto:"):
                addr = href[7:].split("?", 1)[0].strip()
                if addr and addr not in emails:
                    emails.append(addr)
                continue
            parsed = urlparse(urljoin(page_url, href))
            if parsed.scheme in ("http", "https") and parsed.hostname:
                if parsed.hostname.lower() == page_host:
                    internal_links += 1
                else:
                    external_links += 1

        visible_text = soup.get_text(" ", strip=True)
        for match in email_rx.findall(visible_text):
            if match not in emails:
                emails.append(match)
    else:
        title_match = re.search(r"(?is)<title>(.*?)</title>", html_text)
        if title_match:
            title = title_match.group(1).strip()[:120]
        gen_match = re.search(
            r'(?i)<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']', html_text
        )
        if gen_match:
            generator = gen_match.group(1).strip()[:120]
        for match in email_rx.findall(html_text):
            if match not in emails:
                emails.append(match)

    return {
        "title": title,
        "generator": generator,
        "exposed_emails": emails[:10],
        "internal_links": internal_links,
        "external_links": external_links,
    }


def scan_web_vulnerabilities(url: str) -> dict:
    """Run all HTTP hygiene and basic vulnerability checks for a target URL."""
    try:
        logger.debug("Fetching %s for HTTP header and HTML checks...", url)
        main_resp = _http_get(url, timeout=6, allow_redirects=True)
        final_url = main_resp["final_url"]

        headers_res = check_security_headers(main_resp)
        cookies_res = check_cookie_flags(main_resp)
        logger.debug("Set-Cookie header lines seen: %d", len(main_resp.get("set_cookie_headers", [])))
        logger.debug("Checking HTTP->HTTPS redirect for %s", url)
        redirect_res = check_https_redirect(url)
        cors_res = check_cors(final_url)
        methods_res = check_http_methods(final_url)
        exposed_res = scan_exposed_files(final_url)
        forms_res = find_forms(main_resp["text"])
        logger.debug("Forms detected in initial HTML: %d", len(forms_res))
        insecure_forms_res = check_insecure_forms(final_url, forms_res)
        page_sec_res = check_mixed_content_and_sri(final_url, main_resp["text"])
        js_bundles = _fetch_same_origin_scripts(final_url, main_resp["text"])
        frontend_secrets_res = scan_frontend_secrets(final_url, main_resp["text"], js_bundles=js_bundles)
        ai_pitfalls_res = scan_frontend_ai_pitfalls(final_url, main_resp["text"], js_bundles=js_bundles)
        page_intel_res = scrape_page_intel(final_url, main_resp["text"])
        reflection_res = test_reflected_input(final_url, forms_res)
        server_leaks = detect_server_info(main_resp)

        return {
            "available": True,
            "status_code": main_resp["status_code"],
            "final_url": final_url,
            "headers": headers_res,
            "cookies": cookies_res,
            "https_redirect": redirect_res,
            "cors": cors_res,
            "http_methods": methods_res,
            "exposed_files": exposed_res,
            "forms_found": len(forms_res),
            "forms": forms_res,
            "insecure_forms": insecure_forms_res,
            "page_security": page_sec_res,
            "frontend_secrets": frontend_secrets_res,
            "frontend_ai_pitfalls": ai_pitfalls_res,
            "page_intel": page_intel_res,
            "reflection": reflection_res,
            "server_leaks": server_leaks,
        }
    except Exception as exc:
        return {
            "available": False,
            "error": str(exc),
        }
