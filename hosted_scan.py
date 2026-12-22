"""Run a hosted scan with connection-time destination checks.

This module runs in a separate process so its socket policy cannot interfere
with the web server or other requests. It accepts one target as JSON on stdin.
"""

import json
import os
import socket
import sys

from utils import is_global_ip


def install_network_policy():
    """Reject non-public destinations and non-web ports at DNS resolution time."""
    original = socket.getaddrinfo

    def public_web_addresses(host, port, *args, **kwargs):
        # A None port is used for DNS-only validation, not for connecting.
        if port is not None:
            try:
                numeric_port = int(port)
            except (TypeError, ValueError):
                raise OSError("Only standard HTTP and HTTPS ports are supported.") from None
            if numeric_port not in (80, 443):
                raise OSError("Only standard HTTP and HTTPS ports are supported.")
        addresses = original(host, port, *args, **kwargs)
        if not addresses:
            raise OSError("The destination could not be resolved.")
        for address in addresses:
            try:
                public = is_global_ip(address[4][0].split("%", 1)[0])
            except (ValueError, IndexError):
                public = False
            if not public:
                raise OSError("The destination resolved to a non-public address.")
        return addresses

    # Ignore environment-configured proxies: the scanner must connect directly
    # to the validated destination, rather than delegating resolution to a proxy.
    for key in list(os.environ):
        if key.lower() in ("http_proxy", "https_proxy", "all_proxy", "no_proxy"):
            del os.environ[key]
    os.environ["NO_PROXY"] = "*"
    socket.getaddrinfo = public_web_addresses


def main():
    from main import run_single_scan

    try:
        payload = json.load(sys.stdin)
        install_network_policy()
        result = run_single_scan(payload["target"])
        print(json.dumps({"result": result}))
    except Exception:
        print(json.dumps({"error": "The scan could not be completed. Check the address and try again."}))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
