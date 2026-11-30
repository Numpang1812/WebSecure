"""Web Security Inspector CLI entry point."""

import argparse
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone

from port_scanner import scan_ports
from report import calculate_risk_score, compare_scans, export_html, export_json, print_report
from ssl_inspector import inspect_ssl
from utils import is_public_target, load_domains_file, setup_logging, validate_url
from vuln_scanner import scan_web_vulnerabilities

DISCLAIMER = (
    "DISCLAIMER: Use this tool ONLY on websites you own or have explicit permission to test."
)


def run_single_scan(                                # AI assisted
    raw_target: str,                                # AI assisted
    port_override: int | None = None,               # AI assisted
    enable_ports: bool = False,                     # AI assisted
    use_syn: bool = False,                          # AI assisted
) -> dict:                                          # AI assisted
    """Validate target and execute SSL, HTTP/frontend, and optional port inspection modules."""     # AI assisted
    parsed = validate_url(raw_target, port_override=port_override)                                  # AI assisted
    allowed, reason = is_public_target(parsed["hostname"])                                          # AI assisted
    if not allowed:                                         # AI assisted
        raise ValueError(reason)                            # AI assisted

    ssl_result = inspect_ssl(parsed["hostname"], port=parsed["port"]) if parsed["scheme"] == "https" else {
        "available": False,
        "error": "Skipped (target scheme is http)",
    }
    web_result = scan_web_vulnerabilities(parsed["url"])
    port_result = (
        scan_ports(parsed["hostname"], use_syn=use_syn)
        if enable_ports
        else {"available": False, "skipped": True}
    )

    combined = {
        "target": parsed["url"],
        "hostname": parsed["hostname"],
        "port": parsed["port"],
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "ssl": ssl_result,
        "web": web_result,
        "ports": port_result,
    }
    combined["summary"] = calculate_risk_score(combined)
    return combined


def build_parser() -> argparse.ArgumentParser:                                                                      # AI assisted
    parser = argparse.ArgumentParser(                                                                               # AI assisted
        description="Web Security Inspector: SSL/TLS certificate & basic HTTP vulnerability scanner."               # AI assisted
    )                                                                                                               # AI assisted
    parser.add_argument("target", nargs="?", help="Target URL or domain (e.g. example.com)")                        # AI assisted
    parser.add_argument("-p", "--port", type=int, default=None, help="Optional custom port (default: 443)")         # AI assisted
    parser.add_argument("-f", "--file", help="Path to a text file containing one domain per line")                  # AI assisted
    parser.add_argument("--json", dest="json_out", help="Export scan report to a JSON file")                        # AI assisted
    parser.add_argument("--html", dest="html_out", help="Export scan report to an HTML file")                       # AI assisted
    parser.add_argument(                                                                                            # AI assisted
        "--compare",
        nargs=2,
        metavar=("OLD_JSON", "NEW_JSON"),
        help="Compare two previously exported JSON scan reports",
    )
    parser.add_argument(                                                                                            # AI assisted
        "--ports",
        action="store_true",
        help="Scan common web/DB/admin ports (uses Nmap if installed, else Python socket)",
    )
    parser.add_argument(                                                                                            # AI assisted
        "--syn",
        action="store_true",
        help="Use Scapy raw TCP SYN packets for port scan (implies --ports; requires Admin + Npcap)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Enable debug logging")                        # AI assisted
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    setup_logging(verbose=args.verbose)

    print(DISCLAIMER)

    if args.compare:
        try:
            compare_scans(args.compare[0], args.compare[1])
            return 0
        except Exception as exc:
            print(f"[ERROR] Could not compare scans: {exc}", file=sys.stderr)
            return 1

    if args.file:
        try:
            targets = load_domains_file(args.file)
        except OSError as exc:
            print(f"[ERROR] Could not read domain list: {exc}", file=sys.stderr)
            return 1

        if not targets:
            print("[ERROR] Domain list file is empty.", file=sys.stderr)
            return 1

        batch_results = []
        print_lock = threading.Lock()

        def _scan_and_print(target_item: str) -> dict:
            res = run_single_scan(
                target_item,
                port_override=args.port,
                enable_ports=args.ports or args.syn,
                use_syn=args.syn,
            )
            with print_lock:
                print_report(res)
            return res

        with ThreadPoolExecutor(max_workers=4) as executor:
            future_map = {executor.submit(_scan_and_print, t): t for t in targets}
            for future in as_completed(future_map):
                target_name = future_map[future]
                try:
                    batch_results.append(future.result())
                except Exception as exc:
                    print(f"[ERROR] {target_name}: {exc}", file=sys.stderr)

        if args.json_out:
            export_json({"batch_results": batch_results}, args.json_out)
            print(f"Saved batch JSON report to {args.json_out}")
        return 0

    if not args.target:
        parser.print_help()
        return 1

    try:
        results = run_single_scan(
            args.target,
            port_override=args.port,
            enable_ports=args.ports or args.syn,
            use_syn=args.syn,
        )
        print_report(results)

        if args.json_out:
            export_json(results, args.json_out)
            print(f"Saved JSON report to {args.json_out}")
        if args.html_out:
            export_html(results, args.html_out)
            print(f"Saved HTML report to {args.html_out}")
        return 0
    except Exception as exc:
        print(f"[ERROR] Scan failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
