"""Utility helpers for URL validation, logging, and network safety checks."""

import ipaddress
import logging
import socket
from urllib.parse import urlparse

DEFAULT_TIMEOUT = 6
MAX_REDIRECTS = 5
MAX_RESPONSE_BYTES = 150_000


def is_global_ip(ip_str: str) -> bool:
    """Return True only if ip_str is a publicly routable IP address.

    Unwraps IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) so they cannot
    bypass private/loopback checks.
    """
    ip_obj = ipaddress.ip_address(ip_str)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return ip_obj.is_global


def setup_logging(verbose: bool = False) -> logging.Logger:                     # AI assisted
    """Configure console logging for scan progress and error tracking."""       # AI assisted
    level = logging.DEBUG if verbose else logging.WARNING                       # AI assisted
    logging.basicConfig(                                                        # AI assisted
        level=level,                                                            # AI assisted
        format="[%(levelname)s] %(message)s",                                   # AI assisted
    )
    return logging.getLogger("web_security_inspector")                          # AI assisted


def validate_url(raw_url: str, port_override: int | None = None) -> dict:
    """Clean and validate a target URL or hostname, returning parsed components."""
    if not raw_url or not isinstance(raw_url, str):
        raise ValueError("Target URL cannot be empty.")

    cleaned = raw_url.strip()
    if "://" not in cleaned:
        cleaned = f"https://{cleaned}"

    parsed = urlparse(cleaned)                                          # AI assisted
    if parsed.scheme not in ("http", "https"):                          # AI assisted
        raise ValueError("Only http and https URLs are supported.")     # AI assisted

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Could not extract a valid hostname from the input.")

    port = port_override or parsed.port
    if port is None:
        port = 443 if parsed.scheme == "https" else 80

    if not (1 <= port <= 65535):
        raise ValueError("Port must be between 1 and 65535.")

    # Rebuild normalized URL preserving path if present
    netloc = hostname
    if (parsed.scheme == "https" and port != 443) or (parsed.scheme == "http" and port != 80):
        netloc = f"{hostname}:{port}"

    path = parsed.path if parsed.path else "/"
    normalized_url = f"{parsed.scheme}://{netloc}{path}"

    return {
        "input": raw_url,
        "scheme": parsed.scheme,
        "hostname": hostname,
        "port": port,
        "path": path,
        "url": normalized_url,
    }


def is_public_target(hostname: str) -> tuple[bool, str]:
    """Resolve hostname and verify every resolved IP is globally routable."""
    host_lower = hostname.lower().rstrip(".")                                           # AI assisted
    if host_lower in ("localhost", "localhost.localdomain") or host_lower.endswith(".localhost"):      # AI assisted
        return False, "Loopback hostnames are blocked for safety."                      # AI assisted

    try:
        addr_info = socket.getaddrinfo(hostname, None)                  # AI assisted
    except socket.gaierror as exc:                                      # AI assisted
        return False, f"DNS resolution failed: {exc}"                   # AI assisted

    for entry in addr_info:
        ip_str = entry[4][0].split("%")[0]
        try:
            if not is_global_ip(ip_str):
                return False, f"Resolved IP {ip_str} is non-public (private, loopback, or reserved)."
        except ValueError:
            continue

    return True, "ok"


def is_safe_redirect_url(url: str) -> tuple[bool, str]:
    """Validate a redirect target URL to prevent redirect-based SSRF."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        return False, f"Blocked redirect to unsupported scheme '{parsed.scheme}'."
    if not parsed.hostname:
        return False, "Blocked redirect with missing hostname."
    return is_public_target(parsed.hostname)


def load_domains_file(filepath: str) -> list[str]:
    """Read target domains from a plain text file, skipping comments and blanks."""
    targets = []
    with open(filepath, "r", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                targets.append(stripped)
    return targets
