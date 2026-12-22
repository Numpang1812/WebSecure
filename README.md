# WebSecure — Web Security Inspector

A Python CLI security auditing tool that inspects SSL/TLS certificates, HTTP security hygiene, frontend code/secrets, and open network ports, then produces a weighted Security/Risk Score (`0–100`) and Grade (`A–F`).

> **Disclaimer:** Use this tool **only** on websites and servers you own or have explicit permission to test (such as `example.com` or Nmap's authorized test host `scanme.nmap.org`).

![WebSecure Flowchart](flowchart.png)

---

## Features & Modules

| Module | What It Checks | Key Libraries |
|---|---|---|
| [`utils.py`](utils.py) | URL & port validation, DNS resolution, SSRF protection (`is_global_ip`, IPv4-mapped IPv6 unwrapping, per-hop redirect validation) | `ipaddress`, `socket`, `urllib.parse` |
| [`ssl_inspector.py`](ssl_inspector.py) | CA chain trust (with unverified fallback), certificate expiry, SAN/CN wildcard hostname match, RSA key size (`< 2048-bit`), SHA-1/MD5 signatures, cipher strength, legacy TLS 1.0/1.1 | `ssl`, `cryptography` |
| [`vuln_scanner.py`](vuln_scanner.py) | OWASP security headers (presence + value quality), cookie flags (`Secure`, `HttpOnly`, `SameSite`), HTTP→HTTPS redirect, CORS misconfiguration, dangerous HTTP methods (`OPTIONS`), soft-404 filtered exposed files (`.env`, `.git/HEAD`, `/admin`, `/backup.zip`), insecure password forms, passive reflection canary, mixed content & SRI, hardcoded frontend secrets (masked), AI/vibe-coded frontend pitfalls (`localStorage` tokens, `postMessage('*')`, inline DOM sinks, exposed `.js.map`, `localhost` URLs, `target="_blank"`), and page intel scraping (CMS generator tags, exposed emails, link counts) | `requests`, `beautifulsoup4`, `re` |
| [`port_scanner.py`](port_scanner.py) | Optional TCP port scan for risky public services (`21` FTP, `22` SSH, `23` Telnet, `3306` MySQL, `3389` RDP, `5432` Postgres, `6379` Redis, `8080`/`8443`, `27017` MongoDB), service/version banners, and TTL-based OS hints | `python-nmap`, `scapy`, `socket` (automatic fallback) |
| [`report.py`](report.py) | Weighted risk scoring (`0–100`), Security Score (`100 - risk`), Grade (`A–F`), color-coded terminal tables, JSON/HTML export, and scan diff comparison | `rich`, `json`, `html` |
| [`main.py`](main.py) | CLI entry point, single-target mode, thread-safe batch scanning (`ThreadPoolExecutor` + `threading.Lock`), and `--compare` mode | `argparse`, `concurrent.futures`, `threading` |

---

## Project Setup

1. **Create and activate a virtual environment:**
   ```powershell
   python -m venv .venv
   # Windows PowerShell:
   .\.venv\Scripts\Activate.ps1
   # macOS / Linux:
   source .venv/bin/activate
   ```

2. **Install Python dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```

3. **Optional system tools (for full Nmap & Scapy features):**
   - **Nmap:** Install Nmap (`winget install Insecure.Nmap` on Windows or `brew install nmap` on macOS) so `python-nmap` can detect service versions (`-sV`). Without it, `--ports` automatically falls back to pure-Python TCP `socket` scanning.
   - **Scapy raw SYN packets (`--syn`):** On Windows, install **Npcap** and run your terminal as **Administrator**. Without Admin/Npcap, `--syn` gracefully falls back to Nmap or Python `socket`.

---

## Usage Examples

### Web interface

Start the local interface and open **http://127.0.0.1:8000** in your browser:

```powershell
.\.venv\Scripts\python.exe app.py
```

Enter a website you own or have permission to test, confirm permission, and start the scan. Results include the existing scanner's security score and recommendations, and can be downloaded as JSON. The interface runs locally and uses the same Python dependencies as the CLI. It does not run the optional port scan.

For suspicious links, the interface links to VirusTotal. WebSecure does not currently include a malicious-link reputation database, and its website scan should not be used as a malicious-site verdict. The external service has its own privacy policies; do not submit private or sensitive links without considering those policies.

By default the server listens only on your computer. The hosted mode below uses a separate scan worker and limits outbound connections to public addresses on standard web ports.

### Host the full app on Render

`render.yaml` configures a Python web service that serves both the interface and the scanner. To deploy:

1. Push the latest changes to your GitHub repository.
2. In the Render dashboard, create a **Blueprint** and connect the WebSecure repository.
3. Review the proposed service and create it. Render installs the dependencies and starts the app using `render.yaml`.
4. Open the resulting `onrender.com` URL. Scans run on the Render server; the GitHub Pages URL remains a static preview.

The example uses Render's free plan. It may spin down when idle, has usage limits, and Render may suspend free services that generate unusually high outbound traffic. Check Render's current pricing and limits before deployment. The app permits one hosted scan at a time and pauses briefly between scans. These in-process limits are intended for a small, single-instance deployment; they are not a substitute for authentication, distributed rate limiting, network egress controls, or operational monitoring on a public production service. A scan times out after four minutes. The service supports only public destinations on ports 80 and 443.

Render sets `RENDER_EXTERNAL_URL` and `PORT` automatically. For another host, set `WEBSECURE_HOSTED=1`, `WEBSECURE_PUBLIC_ORIGIN` to the exact public HTTPS origin, and `PORT` to the assigned listening port. Hosted mode deliberately rejects requests from other origins.

### GitHub Pages preview

GitHub Pages can publish the static interface from `main` and the repository root. In the repository's **Settings → Pages**, choose **Deploy from a branch**, select **main** and **/(root)**, and save. Once deployed, the project site is available at `https://<username>.github.io/<repository>/`.

GitHub Pages cannot run Python, so this published interface is a preview: the website scan button is disabled there. To run actual scans, follow the local web interface instructions above. The VirusTotal link remains available in the preview.

### Command line

```powershell
# Basic scan (SSL + Web + Frontend checks)
.\.venv\Scripts\python.exe main.py example.com

# Include port scan (Nmap if installed, else Python socket)
.\.venv\Scripts\python.exe main.py scanme.nmap.org --ports

# Include Scapy raw TCP SYN scan + TTL OS hint (run terminal as Admin)
.\.venv\Scripts\python.exe main.py scanme.nmap.org --syn

# Export JSON and standalone HTML report
.\.venv\Scripts\python.exe main.py example.com --json scan.json --html report.html

# Batch scan multiple domains concurrently
.\.venv\Scripts\python.exe main.py -f sample_domains.txt --json batch.json

# Compare two saved JSON scans
.\.venv\Scripts\python.exe main.py --compare old.json new.json

# Debug logging
.\.venv\Scripts\python.exe main.py example.com -v
```

---

## Running Unit Tests

All unit tests run completely offline (including mocked Scapy SYN-ACK/RST packet tests):

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

---

## Risk Scoring & Grades

Risk points from SSL/TLS, HTTP hygiene, frontend code, and open ports are summed and capped at `100`. Security Score is `100 - Risk Score`.

| Risk Score | Security Score | Risk Level | Grade |
|---|---|---|---|
| `0 – 15` | `85 – 100` | Low | **A** |
| `16 – 35` | `65 – 84` | Medium | **B** |
| `36 – 55` | `45 – 64` | Medium | **C** |
| `56 – 75` | `25 – 44` | High | **D** |
| `76 – 100` | `0 – 24` | Critical | **F** |
