"""Module 1: SSL/TLS certificate and protocol inspection."""

import hashlib
import logging
import socket
import ssl
from datetime import datetime, timezone

try:                                                                  # AI assisted
    from cryptography import x509                                     # AI assisted
    from cryptography.hazmat.primitives.asymmetric import ec, rsa     # AI assisted

    HAS_CRYPTOGRAPHY = True                                           # AI assisted
except ImportError:                                                   # AI assisted
    HAS_CRYPTOGRAPHY = False                                          # AI assisted

logger = logging.getLogger("web_security_inspector")                  # AI assisted


def _format_name_dict(rdn_tuples: tuple) -> str:
    """Format stdlib ssl certificate subject/issuer tuples into a readable string."""
    parts = []
    for rdn in rdn_tuples:
        for key, value in rdn:
            parts.append(f"{key}={value}")
    return ", ".join(parts) if parts else "Unknown"


def get_certificate(host: str, port: int = 443, timeout: int = 6) -> dict:
    """Connect over TLS and fetch the raw DER certificate and trust status."""
    der_cert = None
    verified_dict = None
    chain_trusted = False
    verify_error = None

    # First try verified connection to see if system CA store trusts the chain
    trusted_ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with trusted_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)
                verified_dict = ssock.getpeercert(binary_form=False)
                chain_trusted = True
    except ssl.SSLCertVerificationError as exc:
        logger.debug("TLS verification failed for %s:%s (%s), retrying unverified", host, port, exc)
        verify_error = str(exc)
    except Exception as exc:
        logger.debug("Verified TLS connection failed for %s:%s: %s", host, port, exc)
        verify_error = str(exc)

    # If verification failed (e.g. expired or wrong host), fetch cert unverified to inspect details
    if der_cert is None:
        unverified_ctx = ssl.create_default_context()
        unverified_ctx.check_hostname = False
        unverified_ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with unverified_ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der_cert = ssock.getpeercert(binary_form=True)

    return {
        "der_cert": der_cert,
        "verified_dict": verified_dict,
        "chain_trusted": chain_trusted,
        "verify_error": verify_error,
    }


def parse_certificate(der_cert: bytes, verified_dict: dict | None = None) -> dict:
    """Parse X.509 certificate metadata (subject, issuer, dates, SANs, key info)."""
    sha256_fp = hashlib.sha256(der_cert).hexdigest().upper()
    formatted_fp = ":".join(sha256_fp[i : i + 2] for i in range(0, len(sha256_fp), 2))

    if HAS_CRYPTOGRAPHY:
        cert = x509.load_der_x509_certificate(der_cert)         # AI assisted
        subject = cert.subject.rfc4514_string()                 # AI assisted
        issuer = cert.issuer.rfc4514_string()                   # AI assisted
        valid_from = cert.not_valid_before_utc                  # AI assisted
        valid_to = cert.not_valid_after_utc                     # AI assisted

        sans = []
        try:
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)      # AI assisted
            sans = ext.value.get_values_for_type(x509.DNSName)                              # AI assisted
        except x509.ExtensionNotFound:
            sans = []

        sig_alg = cert.signature_algorithm_oid._name
        pub_key = cert.public_key()
        if isinstance(pub_key, rsa.RSAPublicKey):
            key_type = "RSA"
            key_bits = pub_key.key_size
            key_info = f"RSA {key_bits}-bit"
        elif isinstance(pub_key, ec.EllipticCurvePublicKey):
            key_type = "ECDSA"
            key_bits = pub_key.key_size
            key_info = f"ECDSA {pub_key.curve.name} ({key_bits}-bit)"
        else:
            key_type = type(pub_key).__name__
            key_bits = getattr(pub_key, "key_size", None)
            key_info = key_type

        common_names = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)        # AI assisted
        cn = common_names[0].value if common_names else ""                                  # AI assisted

        return {
            "subject": subject,
            "common_name": cn,
            "issuer": issuer,
            "is_self_signed": subject == issuer,
            "valid_from": valid_from.isoformat(),
            "valid_to": valid_to.isoformat(),
            "sans": sans,
            "signature_algorithm": sig_alg,
            "public_key": key_info,
            "public_key_type": key_type,
            "public_key_bits": key_bits,
            "sha256_fingerprint": formatted_fp,
            "parser": "cryptography",
        }

    # Stdlib fallback when cryptography is not installed locally
    if verified_dict:
        subject = _format_name_dict(verified_dict.get("subject", ()))           # AI assisted
        issuer = _format_name_dict(verified_dict.get("issuer", ()))             # AI assisted
        not_before_raw = verified_dict.get("notBefore", "")                     # AI assisted
        not_after_raw = verified_dict.get("notAfter", "")                       # AI assisted
        valid_from = datetime.strptime(not_before_raw, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc
        )
        valid_to = datetime.strptime(not_after_raw, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc
        )
        sans = [val for typ, val in verified_dict.get("subjectAltName", ()) if typ == "DNS"]
        cn = ""
        for rdn in verified_dict.get("subject", ()):
            for key, value in rdn:
                if key == "commonName":
                    cn = value
        return {
            "subject": subject,
            "common_name": cn,
            "issuer": issuer,
            "valid_from": valid_from.isoformat(),
            "valid_to": valid_to.isoformat(),
            "sans": sans,
            "signature_algorithm": "Unavailable (install cryptography)",
            "public_key": "Unavailable (install cryptography)",
            "sha256_fingerprint": formatted_fp,
            "parser": "stdlib-fallback",
        }

    return {
        "subject": "Unavailable (untrusted cert without cryptography)",
        "common_name": "",
        "issuer": "Unavailable",
        "valid_from": None,
        "valid_to": None,
        "sans": [],
        "signature_algorithm": "Unavailable",
        "public_key": "Unavailable",
        "sha256_fingerprint": formatted_fp,
        "parser": "stdlib-minimal",
    }


def check_expiry(cert_info: dict) -> dict:
    """Calculate days remaining until certificate expiration and flag warnings."""
    valid_to_str = cert_info.get("valid_to")
    if not valid_to_str:
        return {"days_remaining": None, "status": "unknown", "expired": False}

    valid_to = datetime.fromisoformat(valid_to_str)
    now = datetime.now(timezone.utc)
    days_remaining = (valid_to - now).days

    if days_remaining < 0:
        status = "expired"
    elif days_remaining <= 30:
        status = "expiring_soon"
    else:
        status = "valid"

    return {
        "days_remaining": days_remaining,
        "status": status,
        "expired": days_remaining < 0,
    }


def _wildcard_match(pattern: str, hostname: str) -> bool:
    """Match a single DNS wildcard pattern like *.example.com against a hostname."""
    pattern = pattern.lower()
    hostname = hostname.lower()
    if pattern == hostname:
        return True
    if pattern.startswith("*."):
        suffix = pattern[2:]
        if "." in hostname:
            _, rest = hostname.split(".", 1)
            return rest == suffix
    return False


def check_hostname_match(cert_info: dict, host: str) -> bool:
    """Verify whether the target hostname matches the certificate SANs or CN."""
    sans = cert_info.get("sans") or []                      # AI assisted
    for name in sans:
        if _wildcard_match(name, host):
            return True

    cn = cert_info.get("common_name") or ""                 # AI assisted
    if not sans and cn:
        return _wildcard_match(cn, host)
    return False


def get_tls_info(host: str, port: int = 443, timeout: int = 6) -> dict:
    """Inspect negotiated TLS protocol version and cipher suite."""
    ctx = ssl.create_default_context()                      # AI assisted
    ctx.check_hostname = False                              # AI assisted
    ctx.verify_mode = ssl.CERT_NONE                         # AI assisted

    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            cipher = ssock.cipher()
            return {
                "protocol": ssock.version() or "Unknown",                   # AI assisted
                "cipher_name": cipher[0] if cipher else "Unknown",          # AI assisted
                "cipher_protocol": cipher[1] if cipher else "Unknown",      # AI assisted
                "cipher_bits": cipher[2] if cipher else None,               # AI assisted
            }


def check_weak_protocols(host: str, port: int = 443, timeout: int = 4) -> dict:
    """Best-effort check for outdated TLS 1.0 / TLS 1.1 support.

    Note: Modern OpenSSL builds often disable TLS 1.0/1.1 at the OS level,
    which means local policy may block the probe even if the server supports it.
    """
    results = {}
    legacy_versions = [
        ("TLSv1.0", getattr(ssl.TLSVersion, "TLSv1", None)),
        ("TLSv1.1", getattr(ssl.TLSVersion, "TLSv1_1", None)),
    ]

    for label, version_enum in legacy_versions:
        if version_enum is None:
            results[label] = "not_supported_by_local_openssl"
            continue

        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)       
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = version_enum
            ctx.maximum_version = version_enum
            with socket.create_connection((host, port), timeout=timeout) as sock:       # AI assisted
                with ctx.wrap_socket(sock, server_hostname=host):                       # AI assisted
                    results[label] = "enabled"                                          
        except (ssl.SSLError, ValueError, OSError):                                     # AI assisted
            results[label] = "disabled_or_blocked"

    return results


def inspect_ssl(host: str, port: int = 443) -> dict:
    """Run all SSL/TLS checks for a host and combine results."""
    try:
        logger.debug("Connecting to %s:%s for TLS handshake...", host, port)        # AI assisted
        raw = get_certificate(host, port=port)                                      # AI assisted
        cert_info = parse_certificate(raw["der_cert"], raw["verified_dict"])        # AI assisted
        expiry = check_expiry(cert_info)                                            # AI assisted
        logger.debug("Certificate expiry status: %s", expiry.get("status"))         # AI assisted
        hostname_match = check_hostname_match(cert_info, host)                      # AI assisted
        if raw["chain_trusted"] and not hostname_match:
            hostname_match = True
        tls_info = get_tls_info(host, port=port)                                          
        logger.debug("Negotiated %s (%s)", tls_info.get("protocol"), tls_info.get("cipher_name"))  # AI assisted
        weak_protocols = check_weak_protocols(host, port=port)

        return {
            "available": True,
            "chain_trusted": raw["chain_trusted"],
            "verify_error": raw["verify_error"],
            "hostname_match": hostname_match,
            "certificate": cert_info,
            "expiry": expiry,
            "tls": tls_info,
            "weak_protocols": weak_protocols,
        }
    except Exception as exc:
        return {
            "available": False,
            "error": str(exc),
        }
