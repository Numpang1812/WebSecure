"""Module 4: Optional TCP port & packet scanner (Nmap, Scapy SYN, and stdlib socket fallback)."""

import logging
import shutil
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed                # AI assisted

try:
    import nmap

    HAS_NMAP = True
except ImportError:
    HAS_NMAP = False

try:
    for _scapy_logger in ("scapy", "scapy.runtime", "scapy.loading"):           # AI assisted
        logging.getLogger(_scapy_logger).setLevel(logging.CRITICAL)             # AI assisted
    from scapy.all import IP, TCP, send, sr1  # type: ignore

    HAS_SCAPY = True
except ImportError:
    HAS_SCAPY = False

logger = logging.getLogger("web_security_inspector")                            # AI assisted

# Curated ports relevant to web server attack surface assessment
COMMON_PORTS = {
    21: {"service": "FTP", "risk": "High", "points": 15, "reason": "Unencrypted file transfer (plaintext credentials)."},
    22: {"service": "SSH", "risk": "Medium", "points": 8, "reason": "Remote shell exposed publicly (brute-force target)."},
    23: {"service": "Telnet", "risk": "High", "points": 15, "reason": "Unencrypted remote terminal (plaintext credentials)."},
    80: {"service": "HTTP", "risk": "Info", "points": 0, "reason": "Standard web traffic port."},
    443: {"service": "HTTPS", "risk": "Info", "points": 0, "reason": "Standard encrypted web port."},
    3306: {"service": "MySQL", "risk": "High", "points": 20, "reason": "Database port should never be exposed publicly."},
    3389: {"service": "RDP", "risk": "High", "points": 15, "reason": "Remote Desktop exposed publicly (prime brute-force target)."},
    5432: {"service": "PostgreSQL", "risk": "High", "points": 20, "reason": "Database port should never be exposed publicly."},
    6379: {"service": "Redis", "risk": "High", "points": 20, "reason": "In-memory store often runs without authentication."},
    8080: {"service": "HTTP-Alt", "risk": "Medium", "points": 8, "reason": "Alternate HTTP/dev port may bypass reverse-proxy HTTPS/WAF."},
    8443: {"service": "HTTPS-Alt", "risk": "Medium", "points": 8, "reason": "Alternate HTTPS/admin port exposed publicly."},
    27017: {"service": "MongoDB", "risk": "High", "points": 20, "reason": "Database port should never be exposed publicly."},
}


def guess_os_from_ttl(ttl: int | None) -> str:                              # AI assisted
    """Estimate remote OS family from IP Time-To-Live (TTL) value."""
    if ttl is None:                                                         # AI assisted
        return "Unknown"
    if ttl <= 64:
        return f"Linux / Unix (TTL={ttl})"
    if ttl <= 128:
        return f"Windows (TTL={ttl})"
    return f"Network Device / Other (TTL={ttl})"


def classify_port(port: int, service: str = "", version: str = "") -> dict:
    """Attach risk severity, score weight, and human-readable reason to an open port."""
    meta = COMMON_PORTS.get(
        port,
        {
            "service": service or "Unknown",
            "risk": "Medium",
            "points": 6,
            "reason": "Non-standard port exposed publicly; verify whether required.",
        },
    )
    return {
        "port": port,
        "service": service or meta["service"],
        "version": version.strip(),
        "risk": meta["risk"],
        "points": meta["points"],
        "reason": meta["reason"],
    }


def scan_with_nmap(host: str, ports: list[int]) -> dict | None:
    """Run Nmap TCP connect + light service version scan (-sT -sV) if installed."""
    if not HAS_NMAP or not shutil.which("nmap"):                                    # AI assisted
        return None                                                     

    port_arg = ",".join(str(p) for p in ports)
    try:
        logger.debug("Running Nmap scan on %s (ports: %s)", host, port_arg)         # AI assisted
        scanner = nmap.PortScanner()
        scanner.scan(host, port_arg, arguments="-sT -sV --version-light -Pn --host-timeout 25s")
        all_hosts = scanner.all_hosts()
        if not all_hosts:
            return None

        host_key = all_hosts[0]
        tcp_data = scanner[host_key].get("tcp", {})
        open_ports = []
        filtered_count = 0

        for port_num in sorted(tcp_data.keys()):
            info = tcp_data[port_num]
            state = info.get("state", "")
            if state == "open":
                svc_name = info.get("name", "")
                product = info.get("product", "")
                ver = info.get("version", "")
                banner = f"{product} {ver}".strip()
                open_ports.append(classify_port(port_num, service=svc_name, version=banner))            # AI assisted
            elif "filtered" in state:
                filtered_count += 1

        return {
            "available": True,
            "method": "nmap",
            "fallback_note": None,
            "os_hint": None,
            "ports_scanned": len(ports),
            "open_ports": open_ports,
            "filtered_count": filtered_count,
        }
    except Exception as exc:
        logger.debug("Nmap scan failed, falling back: %s", exc)
        return None


def scan_with_scapy(host: str, ports: list[int], timeout: float = 1.5) -> dict | None:
    """Send raw TCP SYN packets via Scapy and read SYN-ACK/RST + TTL OS hint.

    Requires Npcap + Administrator/root privileges for raw packet transmission.
    """
    if not HAS_SCAPY:
        return None

    try:
        target_ip = socket.gethostbyname(host)              # AI assisted
        open_ports = []                                     # AI assisted
        filtered_count = 0                                  # AI assisted
        observed_ttl = None                                 # AI assisted

        for port in ports:
            syn_pkt = IP(dst=target_ip) / TCP(dport=port, flags="S")
            resp = sr1(syn_pkt, timeout=timeout, verbose=0)
            if resp is None:
                filtered_count += 1
                continue

            if resp.haslayer(IP) and observed_ttl is None:
                observed_ttl = int(resp[IP].ttl)

            if resp.haslayer(TCP):
                flags = int(resp[TCP].flags)
                # 0x12 = SYN + ACK -> port is open
                if flags == 0x12:
                    open_ports.append(classify_port(port))
                    # Politely close half-open connection with RST
                    send(IP(dst=target_ip) / TCP(dport=port, flags="R"), verbose=0)

        return {
            "available": True,
            "method": "scapy",
            "fallback_note": None,
            "os_hint": guess_os_from_ttl(observed_ttl),
            "ports_scanned": len(ports),
            "open_ports": open_ports,
            "filtered_count": filtered_count,
        }
    except Exception as exc:
        logger.debug("Scapy SYN scan unavailable (%s); falling back.", exc)
        return None


def _probe_tcp_socket(host: str, port: int, timeout: float = 1.5) -> dict | None:
    """Attempt a TCP connection to a single port and grab a passive banner if offered."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:           # AI assisted
            banner = ""
            if port in (21, 22, 23, 3306):
                try:
                    sock.settimeout(0.6)                                # AI assisted
                    raw = sock.recv(128)                                # AI assisted
                    banner = raw.decode("utf-8", errors="ignore").strip().splitlines()[0][:80]
                except Exception:
                    banner = ""
            return classify_port(port, version=banner)                  # AI assisted
    except OSError:                                                     # AI assisted
        return None


def scan_with_socket(host: str, ports: list[int], timeout: float = 1.5, fallback_note: str | None = None) -> dict:
    """Pure-Python TCP connect fallback when Nmap or Scapy raw sockets are unavailable."""
    open_ports = []
    with ThreadPoolExecutor(max_workers=6) as executor:                                             # AI assisted
        future_map = {executor.submit(_probe_tcp_socket, host, p, timeout): p for p in ports}       # AI assisted
        for future in as_completed(future_map):                                                     # AI assisted
            res = future.result()
            if res is not None:
                open_ports.append(res)

    open_ports.sort(key=lambda item: item["port"])
    return {
        "available": True,
        "method": "socket",
        "fallback_note": fallback_note,
        "os_hint": None,
        "ports_scanned": len(ports),
        "open_ports": open_ports,
        "filtered_count": 0,
    }


def scan_ports(host: str, use_syn: bool = False, ports: list[int] | None = None) -> dict:
    """Run port scan using Scapy SYN (if requested), Nmap (if installed), or socket fallback."""
    target_ports = ports or list(COMMON_PORTS.keys())
    fallback_note = None

    if use_syn:
        scapy_res = scan_with_scapy(host, target_ports)
        if scapy_res is not None:
            return scapy_res
        fallback_note = "Scapy SYN requires Npcap + Administrator privileges; fell back to TCP connect."

    nmap_res = scan_with_nmap(host, target_ports)
    if nmap_res is not None:
        nmap_res["fallback_note"] = fallback_note
        return nmap_res

    if fallback_note is None:
        fallback_note = "Nmap binary not found in PATH; used Python socket TCP connect fallback."

    return scan_with_socket(host, target_ports, fallback_note=fallback_note)
