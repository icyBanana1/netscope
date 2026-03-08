from __future__ import annotations

import argparse
import asyncio
from typing import Iterable

from netscope.core.dns import resolve_target
from netscope.core.headers import review_security_headers
from netscope.core.http_probe import probe_http
from netscope.core.ports import scan_ports
from netscope.core.tls_probe import probe_tls
from netscope.models import ScanReport
from netscope.output.console import render_console
from netscope.output.html_report import write_html_report
from netscope.output.json_report import write_json_report
from netscope.utils import parse_ports, pick_top_ports, utc_now


HTTP_PORT_MAP: dict[int, str] = {
    80: "http",
    443: "https",
    8080: "http",
    8000: "http",
    8008: "http",
    8081: "http",
    8088: "http",
    8090: "http",
    8443: "https",
    7443: "https",
    9000: "http",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netscope", description="Modern network and web security scanner")
    subparsers = parser.add_subparsers(dest="command", required=True)

    scan = subparsers.add_parser("scan", help="scan a target")
    scan.add_argument("target", help="domain name or IP address")
    scan.add_argument("--ports", help="comma-separated list and ranges, e.g. 22,80,443,8000-8100")
    scan.add_argument("--top-ports", type=int, default=25, help="number of ports from the built-in preset to scan")
    scan.add_argument("--timeout", type=float, default=1.2, help="timeout in seconds")
    scan.add_argument("--concurrency", type=int, default=300, help="maximum number of concurrent port checks")
    scan.add_argument("--json", dest="json_path", help="path to write a JSON report")
    scan.add_argument("--html", dest="html_path", help="path to write an HTML report")
    scan.add_argument("--no-http", action="store_true", help="skip HTTP and HTTPS inspection")
    return parser


def _select_ports(raw_ports: str | None, top_ports: int) -> list[int]:
    if raw_ports:
        return parse_ports(raw_ports)
    return pick_top_ports(top_ports)


def _collect_http_ports(open_ports: Iterable[int]) -> list[tuple[int, str]]:
    result: list[tuple[int, str]] = []
    for port in open_ports:
        scheme = HTTP_PORT_MAP.get(port)
        if scheme:
            result.append((port, scheme))
    return result


async def run_scan(args: argparse.Namespace) -> int:
    dns = resolve_target(args.target)
    ports = _select_ports(args.ports, args.top_ports)
    open_ports = await scan_ports(dns.address, ports, timeout=args.timeout, concurrency=args.concurrency)

    report = ScanReport(target=args.target, generated_at=utc_now(), dns=dns, open_ports=open_ports)

    if not open_ports:
        report.notes.append("No open ports were detected in the selected scan set.")

    if not args.no_http:
        http_targets = _collect_http_ports(item.port for item in open_ports)
        for port, scheme in http_targets:
            http_result = probe_http(args.target, port, scheme, timeout=args.timeout * 2)
            report.http.append(http_result)
        if report.http:
            richest = next((item for item in report.http if item.ok and item.headers), None)
            if richest:
                report.security_headers = review_security_headers(richest.headers)
        secure_http = next((item for item in report.http if item.scheme == "https" and item.ok), None)
        if secure_http:
            report.tls = probe_tls(args.target, secure_http.port, timeout=args.timeout * 2)

    if not report.http:
        report.notes.append("No HTTP or HTTPS services were detected in the selected scan set.")

    print(render_console(report))

    if args.json_path:
        write_json_report(report, args.json_path)
        print(f"\nJSON report written to {args.json_path}")
    if args.html_path:
        write_html_report(report, args.html_path)
        print(f"HTML report written to {args.html_path}")

    return 0


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if args.command == "scan":
        return asyncio.run(run_scan(args))
    return 1
