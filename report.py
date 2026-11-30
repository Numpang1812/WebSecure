"""Module 3: Risk scoring, console formatting, JSON/HTML export, and scan comparison."""

import html
import json

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table

    HAS_RICH = True
except ImportError:
    HAS_RICH = False


def calculate_risk_score(results: dict) -> dict:
    """Compute a weighted risk score (0-100, higher = riskier), risk level, and grade (A-F)."""
    points = 0
    findings = []

    ssl_data = results.get("ssl", {})
    web_data = results.get("web", {})

    # 1. SSL/TLS scoring
    if not ssl_data.get("available"):                                # AI assisted
        points += 35                                                 # AI assisted
        findings.append(                                             # AI assisted
            {
                "severity": "High",
                "category": "SSL/TLS",
                "issue": f"TLS inspection failed: {ssl_data.get('error', 'unreachable')}",
                "fix": "Ensure HTTPS is enabled on the target port with a valid TLS certificate.",
            }
        )
    else:
        cert = ssl_data.get("certificate", {})              # AI assisted
        if not ssl_data.get("chain_trusted"):               # AI assisted
            points += 25                                    # AI assisted
            issue_msg = (                                   # AI assisted
                "Certificate is self-signed and not trusted by system CA store."        # AI assisted
                if cert.get("is_self_signed")                                           # AI assisted
                else "Certificate chain is not trusted by system CA store."             # AI assisted
            )                                               # AI assisted
            findings.append(                                # AI assisted
                {                                           # AI assisted
                    "severity": "High",                     # AI assisted
                    "category": "SSL/TLS",                  # AI assisted
                    "issue": issue_msg,                     # AI assisted
                    "fix": "Install a valid certificate signed by a trusted Certificate Authority and include intermediates.",
                }                                           # AI assisted
            )
        if not ssl_data.get("hostname_match"):
            points += 20
            findings.append(
                {
                    "severity": "High",
                    "category": "SSL/TLS",
                    "issue": "Hostname does not match certificate SANs or Common Name.",
                    "fix": "Reissue certificate with the exact domain in Subject Alternative Names (SAN).",
                }
            )
        expiry = ssl_data.get("expiry", {})
        if expiry.get("expired"):
            points += 30
            findings.append(
                {
                    "severity": "High",
                    "category": "SSL/TLS",
                    "issue": f"Certificate expired ({abs(expiry.get('days_remaining', 0))} days ago).",
                    "fix": "Renew the TLS certificate immediately and automate renewals (e.g., ACME/Certbot).",
                }
            )
        elif expiry.get("status") == "expiring_soon":
            points += 10
            findings.append(
                {
                    "severity": "Medium",
                    "category": "SSL/TLS",
                    "issue": f"Certificate expires soon ({expiry.get('days_remaining')} days left).",
                    "fix": "Schedule certificate renewal before expiration.",
                }
            )

        # Weak public key, signature algorithm, or cipher suite
        key_type = cert.get("public_key_type")
        key_bits = cert.get("public_key_bits")
        if key_type == "RSA" and isinstance(key_bits, int) and key_bits < 2048:
            points += 15
            findings.append(
                {
                    "severity": "High",
                    "category": "SSL/TLS",
                    "issue": f"Weak RSA certificate key size ({key_bits}-bit).",
                    "fix": "Reissue certificate using at least RSA 2048-bit or ECDSA P-256.",
                }
            )

        sig_alg = (cert.get("signature_algorithm") or "").lower()
        if "sha1" in sig_alg or "md5" in sig_alg:
            points += 15
            findings.append(
                {
                    "severity": "High",
                    "category": "SSL/TLS",
                    "issue": f"Weak certificate signature algorithm ({cert.get('signature_algorithm')}).",
                    "fix": "Reissue certificate signed with SHA-256 or stronger.",
                }
            )

        tls_info = ssl_data.get("tls", {})
        tls_ver = tls_info.get("protocol", "")
        if tls_ver in ("TLSv1", "TLSv1.1"):
            points += 20
            findings.append(
                {
                    "severity": "High",
                    "category": "SSL/TLS",
                    "issue": f"Negotiated deprecated protocol {tls_ver}.",
                    "fix": "Disable TLS 1.0/1.1 on the server and require TLS 1.2 or TLS 1.3.",
                }
            )

        cipher_name = (tls_info.get("cipher_name") or "").upper()                      # AI assisted
        cipher_bits = tls_info.get("cipher_bits")                                      # AI assisted
        weak_cipher_tokens = ("RC4", "3DES", "DES", "NULL", "EXPORT")                  # AI assisted
        if (isinstance(cipher_bits, int) and cipher_bits < 128) or any(                # AI assisted
            tok in cipher_name for tok in weak_cipher_tokens                           # AI assisted
        ):
            points += 15
            findings.append(
                {
                    "severity": "High",
                    "category": "SSL/TLS",
                    "issue": f"Weak TLS cipher negotiated ({tls_info.get('cipher_name')}, {cipher_bits}-bit).",
                    "fix": "Configure modern AEAD ciphers (AES-GCM or ChaCha20-Poly1305, >=128-bit).",
                }
            )

        weak = ssl_data.get("weak_protocols", {})           # AI assisted
        for proto, state in weak.items():                   # AI assisted
            if state == "enabled":                          # AI assisted
                points += 10                                # AI assisted
                findings.append(                            # AI assisted
                    {
                        "severity": "Medium",
                        "category": "SSL/TLS",
                        "issue": f"Server still accepts legacy {proto}.",
                        "fix": f"Disable {proto} in server TLS configuration.",
                    }
                )

    # 2. Web hygiene scoring
    if not web_data.get("available"):
        points += 20
        findings.append(
            {
                "severity": "Medium",
                "category": "HTTP",
                "issue": f"HTTP scan failed: {web_data.get('error', 'unreachable')}",
                "fix": "Verify target host is online and accepting HTTP/HTTPS connections.",
            }
        )
    else:
        missing_headers = web_data.get("headers", {}).get("missing", [])
        if missing_headers:
            points += min(len(missing_headers) * 4, 24)
            names = ", ".join(h["header"] for h in missing_headers)
            findings.append(
                {
                    "severity": "Medium" if len(missing_headers) >= 3 else "Low",
                    "category": "Headers",
                    "issue": f"Missing {len(missing_headers)} security header(s): {names}",
                    "fix": "Configure web server or reverse proxy to send recommended OWASP security headers.",
                }
            )

        weak_headers = web_data.get("headers", {}).get("weak", [])              # AI assisted
        if weak_headers:                                                        # AI assisted
            points += min(len(weak_headers) * 3, 9)                             # AI assisted
            for item in weak_headers:                                           # AI assisted
                findings.append(                                                # AI assisted
                    {
                        "severity": "Low",                                      # AI assisted
                        "category": "Headers",
                        "issue": f"Weak {item['header']}: {item['issue']}",
                        "fix": f"Tighten {item['header']} configuration to follow OWASP recommendations.",
                    }
                )

        for cookie in web_data.get("cookies", []):
            if cookie.get("issues"):
                points += 5
                findings.append(
                    {
                        "severity": "Low",
                        "category": "Cookies",
                        "issue": f"Cookie '{cookie['name']}': {', '.join(cookie['issues'])}",
                        "fix": "Set Secure, HttpOnly, and SameSite=Lax/Strict attributes on cookies.",
                    }
                )

        redir = web_data.get("https_redirect", {})
        if redir.get("checked") and not redir.get("redirects_to_https"):
            points += 10
            findings.append(
                {
                    "severity": "Medium",
                    "category": "Transport",
                    "issue": "HTTP (port 80) did not redirect directly to HTTPS.",
                    "fix": "Return a 301 permanent redirect from HTTP to HTTPS.",
                }
            )

        cors = web_data.get("cors", {})
        if cors.get("issue"):
            cors_sev = cors.get("severity") or "Medium"
            points += 18 if cors_sev == "High" else 8
            findings.append(
                {
                    "severity": cors_sev,
                    "category": "CORS",
                    "issue": cors["issue"],
                    "fix": "Allow only explicit trusted origins in Access-Control-Allow-Origin instead of reflecting any Origin.",
                }
            )

        dangerous_methods = web_data.get("http_methods", {}).get("dangerous", [])
        if dangerous_methods:
            points += 8
            findings.append(
                {
                    "severity": "Medium",
                    "category": "HTTP Methods",
                    "issue": f"Dangerous HTTP method(s) advertised via OPTIONS: {', '.join(dangerous_methods)}.",
                    "fix": "Disable unused HTTP methods (TRACE, PUT, DELETE, CONNECT) on the web server.",
                }
            )

        for form_issue in web_data.get("insecure_forms", []):
            points += 15
            findings.append(
                {
                    "severity": "High",
                    "category": "Forms",
                    "issue": f"Password form '{form_issue['action']}' {'; '.join(form_issue['reasons'])}.",
                    "fix": "Always submit login/password forms using POST over HTTPS.",
                }
            )

        page_sec = web_data.get("page_security", {})
        mixed = page_sec.get("mixed_content", [])
        if mixed:
            points += 8
            findings.append(
                {
                    "severity": "Medium",
                    "category": "Mixed Content",
                    "issue": f"HTTPS page loads {len(mixed)} resource(s) over plain http:// (e.g. {mixed[0]['url']}).",
                    "fix": "Serve all scripts, styles, images, and iframes over HTTPS.",
                }
            )

        missing_sri = page_sec.get("missing_sri", [])
        if missing_sri:
            points += 3
            findings.append(
                {
                    "severity": "Low",
                    "category": "Script Safety",
                    "issue": f"{len(missing_sri)} external script(s) missing Subresource Integrity (integrity attribute).",
                    "fix": "Add integrity='sha384-...' and crossorigin='anonymous' to third-party <script> tags.",
                }
            )

        secret_points = 0
        for secret in web_data.get("frontend_secrets", []):
            sev = secret.get("severity", "High")
            if sev == "High":
                secret_points += 25
            elif sev == "Low":
                secret_points += 5
            else:
                secret_points += 2
            findings.append(
                {
                    "severity": sev,
                    "category": "Frontend Secrets",
                    "issue": f"Possible {secret['type']} exposed in frontend ({secret['preview']}) at {secret['source']}.",
                    "fix": "Move secrets to backend environment variables and rotate any exposed credentials immediately.",
                }
            )
        points += min(secret_points, 40)

        pitfall_points = 0
        for pitfall in web_data.get("frontend_ai_pitfalls", []):
            sev = pitfall.get("severity", "Low")
            if sev == "Medium":
                pitfall_points += 8
            elif sev == "Low":
                pitfall_points += 3
            else:
                pitfall_points += 1
            findings.append(
                {
                    "severity": sev,
                    "category": "Frontend Code",
                    "issue": pitfall["issue"],
                    "fix": pitfall["fix"],
                }
            )
        points += min(pitfall_points, 24)

        for item in web_data.get("exposed_files", []):
            if item["risk"] == "high":
                points += 20
                findings.append(
                    {
                        "severity": "High",
                        "category": "Exposed Files",
                        "issue": f"Potentially exposed sensitive path {item['path']} (HTTP {item['status']}).",
                        "fix": "Restrict public access or remove sensitive files from web root.",
                    }
                )
            elif item["risk"] == "medium":
                points += 5
                findings.append(
                    {
                        "severity": "Low",
                        "category": "Exposed Files",
                        "issue": f"Path {item['path']} returned HTTP {item['status']}.",
                        "fix": "Verify whether this endpoint should be publicly accessible.",
                    }
                )

        reflections = web_data.get("reflection", {}).get("reflections", [])
        if reflections:
            points += 12
            findings.append(
                {
                    "severity": "Medium",
                    "category": "Input Handling",
                    "issue": f"Input canary reflected unencoded on {len(reflections)} GET form(s).",
                    "fix": "Apply context-aware HTML output encoding to all user-supplied parameters.",
                }
            )

        for leak in web_data.get("server_leaks", []):
            points += 2
            findings.append(
                {
                    "severity": "Info",
                    "category": "Server Info",
                    "issue": f"Header '{leak['header']}: {leak['value']}' exposes server software details.",
                    "fix": "Suppress or minimize version details in Server / X-Powered-By headers.",
                }
            )

        page_intel = web_data.get("page_intel", {})
        if page_intel.get("generator"):
            points += 2
            findings.append(
                {
                    "severity": "Info",
                    "category": "Page Intel",
                    "issue": f"Meta generator tag exposes CMS/framework: '{page_intel['generator']}'.",
                    "fix": "Remove <meta name='generator'> tags to avoid leaking framework versions.",
                }
            )
        exposed_emails = page_intel.get("exposed_emails", [])
        if exposed_emails:
            points += 2
            findings.append(
                {
                    "severity": "Info",
                    "category": "Page Intel",
                    "issue": f"Scraped {len(exposed_emails)} email address(es) on page (e.g. {exposed_emails[0]}).",
                    "fix": "Use contact forms or obfuscation if email harvesting/phishing is a concern.",
                }
            )

    # 3. Optional port scan scoring (Nmap / Scapy / socket)
    port_data = results.get("ports", {})
    if port_data.get("available"):
        port_points = 0
        for p_item in port_data.get("open_ports", []):
            p_pts = p_item.get("points", 0)
            if p_pts <= 0:
                continue
            port_points += p_pts
            ver_suffix = f" [{p_item['version']}]" if p_item.get("version") else ""
            findings.append(
                {
                    "severity": p_item.get("risk", "Medium"),
                    "category": "Open Ports",
                    "issue": f"Port {p_item['port']}/{p_item['service']}{ver_suffix} is publicly open: {p_item['reason']}",
                    "fix": f"Close port {p_item['port']} or restrict access via firewall/VPN.",
                }
            )
        points += min(port_points, 35)

    risk_score = min(points, 100)

    if risk_score <= 15:
        risk_level, grade = "Low", "A"
    elif risk_score <= 35:
        risk_level, grade = "Medium", "B"
    elif risk_score <= 55:
        risk_level, grade = "Medium", "C"
    elif risk_score <= 75:
        risk_level, grade = "High", "D"
    else:
        risk_level, grade = "Critical", "F"

    return {
        "risk_score": risk_score,
        "security_score": 100 - risk_score,
        "risk_level": risk_level,
        "grade": grade,
        "findings": findings,
    }


def print_report(results: dict) -> None:
    """Print formatted security report to the terminal using rich or plain fallback."""
    target = results.get("target", "unknown")
    ssl_data = results.get("ssl", {})
    web_data = results.get("web", {})
    port_data = results.get("ports", {})
    summary = results.get("summary", {})

    if ssl_data.get("available"):
        days = ssl_data.get("expiry", {}).get("days_remaining")
        days_str = f"Expires in {days} days" if days is not None else "Expiry unknown"
        if not ssl_data.get("chain_trusted"):
            ssl_line = f"Untrusted | {days_str} | {ssl_data.get('tls', {}).get('protocol', 'N/A')}"
        elif not ssl_data.get("hostname_match"):
            ssl_line = f"Hostname Mismatch | {days_str} | {ssl_data.get('tls', {}).get('protocol', 'N/A')}"
        else:
            ssl_line = f"Valid | {days_str} | {ssl_data.get('tls', {}).get('protocol', 'N/A')}"
    else:
        ssl_line = f"Error ({ssl_data.get('error', 'unreachable')})"

    if web_data.get("available"):                                                                                           # AI assisted
        hdrs = web_data.get("headers", {})                                                                                  # AI assisted
        missing_names = ", ".join(h["header"] for h in hdrs.get("missing", [])) or "None"                                   # AI assisted
        hdr_line = f"{hdrs.get('present_count', 0)}/{hdrs.get('total_checked', 6)} present (Missing: {missing_names})"      # AI assisted
        cookie_issues = sum(1 for c in web_data.get("cookies", []) if c.get("issues"))                                      # AI assisted
        cookie_line = f"{cookie_issues} cookie(s) with missing flags" if cookie_issues else "OK / None set"                 # AI assisted
        exposed = [e["path"] for e in web_data.get("exposed_files", []) if e["risk"] != "info"]                             # AI assisted
        exposed_line = ", ".join(exposed) if exposed else "None found"                                                      # AI assisted
        fe_secrets = len(web_data.get("frontend_secrets", []))                                                              # AI assisted
        fe_pitfalls = len(web_data.get("frontend_ai_pitfalls", []))                                                         # AI assisted
        if fe_secrets or fe_pitfalls:                                                                                       # AI assisted
            frontend_line = f"{fe_secrets} secret(s), {fe_pitfalls} code pitfall(s)"                                        # AI assisted
        else:
            frontend_line = "No exposed secrets or pitfalls"                        # AI assisted
    else:
        hdr_line = f"Error ({web_data.get('error', 'unreachable')})"                # AI assisted
        cookie_line = "N/A"                                             # AI assisted
        exposed_line = "N/A"                                            # AI assisted
        frontend_line = "N/A"                                           # AI assisted

    ports_line = None
    if port_data.get("available"):
        open_list = port_data.get("open_ports", [])
        if open_list:
            labels = [
                f"{p['port']}/{p['service']}" + (f" ({p['version']})" if p.get("version") else "")
                for p in open_list
            ]
            ports_line = f"{', '.join(labels)} [{port_data.get('method', 'socket')}]"
        else:
            ports_line = f"None open [{port_data.get('method', 'socket')}]"
        if port_data.get("os_hint"):
            ports_line += f" | OS hint: {port_data['os_hint']}"

    score = summary.get("risk_score", 0)
    sec_score = summary.get("security_score", 100 - score)
    level = summary.get("risk_level", "Unknown")
    grade = summary.get("grade", "?")

    if HAS_RICH:                                                                                # AI assisted
        console = Console()                                                                     # AI assisted
        table = Table(title=f"Web Security Inspector Report — {target}", show_header=True)      # AI assisted
        table.add_column("Check", style="bold cyan", width=18)                                  # AI assisted
        table.add_column("Result")                              
        table.add_row("Target", target)                                                         # AI assisted
        table.add_row("SSL / TLS", ssl_line)                                                    # AI assisted
        table.add_row("Security Headers", hdr_line)
        table.add_row("Cookies", cookie_line)
        table.add_row("Exposed Files", exposed_line)
        table.add_row("Frontend Code", frontend_line)
        if ports_line is not None:                                                              # AI assisted
            table.add_row("Open Ports", ports_line)                                             # AI assisted
        table.add_row("Score / Grade", f"Security: {sec_score}/100 | Risk: {score}/100 ({level}) | Grade: {grade}")
        console.print(table)

        findings = summary.get("findings", [])          # AI assisted
        if findings:                                    # AI assisted
            ftable = Table(title="Findings & Recommended Fixes", show_header=True)      # AI assisted
            ftable.add_column("Severity", width=10)         # AI assisted
            ftable.add_column("Category", width=14)
            ftable.add_column("Issue")
            ftable.add_column("Fix")
            for item in findings:
                ftable.add_row(item["severity"], item["category"], item["issue"], item["fix"])
            console.print(ftable)
        else:
            console.print(Panel("No major issues detected in this basic scan.", style="green"))     # AI assisted

        grade_style = {"A": "bold green", "B": "bold cyan", "C": "bold yellow", "D": "bold red", "F": "bold red"}.get(
            grade, "bold white"
        )
        console.print(
            Panel(
                f"Target: {target}  |  Security Score: {sec_score}/100  |  Risk: {score}/100 ({level})  |  Grade: {grade}",
                title="Summary",                                    # AI assisted
                style=grade_style,                                  # AI assisted
            )
        )
    else:
        print("=" * 64)
        print(f"Target:         {target}")
        print(f"SSL:            {ssl_line}")
        print(f"Headers:        {hdr_line}")
        print(f"Cookies:        {cookie_line}")
        print(f"Exposed files:  {exposed_line}")
        print(f"Frontend code:  {frontend_line}")
        if ports_line is not None:
            print(f"Open ports:     {ports_line}")
        print(f"Security score: {sec_score}/100 | Risk: {score}/100 ({level}) | Grade: {grade}")
        print("-" * 64)
        findings = summary.get("findings", [])
        if findings:
            print("Findings:")
            for idx, item in enumerate(findings, 1):
                print(f"  {idx}. [{item['severity']}] ({item['category']}) {item['issue']}")
                print(f"     Fix: {item['fix']}")
        else:
            print("No major issues detected in this basic scan.")
        print("=" * 64)


def export_json(results: dict, filename: str) -> None:
    """Write scan results dictionary to a formatted JSON file."""
    with open(filename, "w", encoding="utf-8") as handle:
        json.dump(results, handle, indent=2, default=str)


def export_html(results: dict, filename: str) -> None:
    """Generate a standalone, HTML-escaped report file."""
    target = html.escape(str(results.get("target", "unknown")))             # AI assisted
    scanned_at = html.escape(str(results.get("scanned_at", "")))            # AI assisted
    summary = results.get("summary", {})                                    # AI assisted
    grade = html.escape(str(summary.get("grade", "?")))                     # AI assisted
    raw_score = summary.get("risk_score", 0)                                # AI assisted
    score = html.escape(str(raw_score))                                     # AI assisted
    sec_score = html.escape(str(summary.get("security_score", 100 - raw_score)))        # AI assisted
    level = html.escape(str(summary.get("risk_level", "")))                             # AI assisted

    rows_html = ""
    for item in summary.get("findings", []):
        rows_html += (
            "<tr>"
            f"<td>{html.escape(item['severity'])}</td>"
            f"<td>{html.escape(item['category'])}</td>"
            f"<td>{html.escape(item['issue'])}</td>"
            f"<td>{html.escape(item['fix'])}</td>"
            "</tr>\n"
        )

    if not rows_html:
        rows_html = "<tr><td colspan='4'>No findings recorded.</td></tr>"       # AI assisted

    document = f"""<!doctype html>
<html lang="en">                       
<head>
  <meta charset="utf-8">
  <title>Security Report - {target}</title>
  <style>
    body {{ font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 900px; color: #0f172a; line-height: 1.5; }}
    h1 {{ margin-bottom: 0.25rem; }}
    .meta {{ color: #475569; margin-bottom: 1.5rem; font-size: 0.9rem; }}
    .summary {{ background: #f8fafc; border: 1px solid #cbd5e1; padding: 1rem; border-radius: 6px; margin-bottom: 1.5rem; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ border: 1px solid #cbd5e1; padding: 0.6rem; text-align: left; font-size: 0.9rem; }}
    th {{ background: #f1f5f9; }}
  </style>
</head>
<body>
  <h1>Web Security Inspector Report</h1>
  <div class="meta">Target: <strong>{target}</strong> | Scanned: {scanned_at}</div>
  <div class="summary">
    <strong>Grade:</strong> {grade} &nbsp;|&nbsp;
    <strong>Security Score:</strong> {sec_score}/100 &nbsp;|&nbsp;
    <strong>Risk Score:</strong> {score}/100 ({level})
  </div>
  <table>
    <thead>
      <tr><th>Severity</th><th>Category</th><th>Issue</th><th>Recommended Fix</th></tr>
    </thead>
    <tbody>
      {rows_html}
    </tbody>
  </table>
  <p style="margin-top:2rem;color:#64748b;font-size:0.8rem;">
    Disclaimer: Educational security assessment tool. Scan only systems you own or have permission to test.
  </p>
</body>
</html>
"""
    with open(filename, "w", encoding="utf-8") as handle:
        handle.write(document)


def compare_scans(old_file: str, new_file: str) -> None:
    """Compare two saved JSON scan files and print score/finding changes."""
    with open(old_file, "r", encoding="utf-8") as f1:
        old_data = json.load(f1)
    with open(new_file, "r", encoding="utf-8") as f2:
        new_data = json.load(f2)

    old_score = old_data.get("summary", {}).get("risk_score", 0)
    new_score = new_data.get("summary", {}).get("risk_score", 0)
    old_grade = old_data.get("summary", {}).get("grade", "?")
    new_grade = new_data.get("summary", {}).get("grade", "?")
    delta = new_score - old_score

    old_issues = {f["issue"] for f in old_data.get("summary", {}).get("findings", [])}
    new_issues = {f["issue"] for f in new_data.get("summary", {}).get("findings", [])}

    resolved = sorted(old_issues - new_issues)
    added = sorted(new_issues - old_issues)

    print(f"Comparing: {old_data.get('target')} -> {new_data.get('target')}")
    print(f"Risk Score: {old_score} ({old_grade}) -> {new_score} ({new_grade}) [delta: {delta:+d}]")
    print(f"Resolved issues ({len(resolved)}):")
    for item in resolved:
        print(f"  - {item}")
    print(f"New issues ({len(added)}):")
    for item in added:
        print(f"  + {item}")
