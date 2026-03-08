from __future__ import annotations

from netscope.models import ScanReport


def render_console(report: ScanReport) -> str:
    lines: list[str] = []
    lines.append(f"Target: {report.target}")
    lines.append(f"Address: {report.dns.address or 'Unavailable'}")
    if report.dns.reverse_name:
        lines.append(f"Reverse DNS: {report.dns.reverse_name}")
    lines.append("")

    if report.open_ports:
        lines.append("Open ports:")
        for item in sorted(report.open_ports, key=lambda value: value.port):
            suffix = f" ({item.service_hint})" if item.service_hint else ""
            lines.append(f"  - {item.port}{suffix}")
    else:
        lines.append("Open ports: none found in scanned set")

    lines.append("")
    if report.http:
        lines.append("HTTP services:")
        for item in report.http:
            status = str(item.status_code) if item.status_code is not None else item.reason or "unavailable"
            lines.append(f"  - {item.url} -> {status}")
            if item.title:
                lines.append(f"    title: {item.title}")
            if item.technologies:
                lines.append(f"    technologies: {', '.join(item.technologies)}")
    else:
        lines.append("HTTP services: none")

    lines.append("")
    lines.append("TLS:")
    if report.tls.available:
        lines.append(f"  - version: {report.tls.version}")
        lines.append(f"  - cipher: {report.tls.cipher}")
        lines.append(f"  - subject: {report.tls.subject}")
        lines.append(f"  - issuer: {report.tls.issuer}")
        lines.append(f"  - valid until: {report.tls.not_after}")
    else:
        lines.append("  - not available")

    lines.append("")
    lines.append("Security headers:")
    if report.security_headers:
        for key, value in report.security_headers.items():
            lines.append(f"  - {key}: {value}")
    else:
        lines.append("  - no HTTP response captured")

    if report.notes:
        lines.append("")
        lines.append("Notes:")
        for item in report.notes:
            lines.append(f"  - {item}")

    return "\n".join(lines)
