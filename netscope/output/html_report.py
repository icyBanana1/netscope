from __future__ import annotations

from html import escape
from pathlib import Path

from netscope.models import ScanReport


def _rows(items: list[tuple[str, str]]) -> str:
    return "".join(
        f"<tr><th>{escape(left)}</th><td>{escape(right)}</td></tr>" for left, right in items
    )


def render_html_report(report: ScanReport) -> str:
    open_ports = ", ".join(str(item.port) for item in report.open_ports) or "None"
    http_cards = []
    for item in report.http:
        techs = ", ".join(item.technologies) or "None"
        rows = _rows([
            ("URL", item.url),
            ("Status", str(item.status_code) if item.status_code is not None else item.reason),
            ("Server", item.server or "Unknown"),
            ("Content-Type", item.content_type or "Unknown"),
            ("Title", item.title or "None"),
            ("Technologies", techs),
        ])
        http_cards.append(f"<section class='card'><h3>{escape(item.scheme.upper())} on port {item.port}</h3><table>{rows}</table></section>")

    tls_rows = _rows([
        ("Available", "Yes" if report.tls.available else "No"),
        ("Version", report.tls.version or "N/A"),
        ("Cipher", report.tls.cipher or "N/A"),
        ("Subject", report.tls.subject or "N/A"),
        ("Issuer", report.tls.issuer or "N/A"),
        ("Valid From", report.tls.not_before or "N/A"),
        ("Valid Until", report.tls.not_after or "N/A"),
    ])

    header_rows = _rows(list(report.security_headers.items()) or [("Security headers", "No HTTP response captured")])

    notes = "".join(f"<li>{escape(item)}</li>" for item in report.notes) or "<li>No additional notes</li>"

    return f"""<!doctype html>
<html lang='en'>
<head>
  <meta charset='utf-8'>
  <meta name='viewport' content='width=device-width, initial-scale=1'>
  <title>NetScope Report - {escape(report.target)}</title>
  <style>
    body {{ font-family: Arial, Helvetica, sans-serif; background: #0b1020; color: #e5e7eb; margin: 0; padding: 32px; }}
    .wrap {{ max-width: 1100px; margin: 0 auto; }}
    h1, h2, h3 {{ margin-top: 0; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 20px; }}
    .card {{ background: #121934; border: 1px solid #243056; border-radius: 16px; padding: 20px; box-shadow: 0 10px 25px rgba(0,0,0,0.25); }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #253157; vertical-align: top; }}
    th {{ width: 36%; color: #a5b4fc; }}
    .pill {{ display: inline-block; background: #1d4ed8; color: white; border-radius: 999px; padding: 6px 12px; margin-right: 8px; margin-bottom: 8px; }}
    ul {{ padding-left: 18px; }}
    .muted {{ color: #93a0bf; }}
  </style>
</head>
<body>
  <div class='wrap'>
    <h1>NetScope Report</h1>
    <p class='muted'>Generated at {escape(report.generated_at)}</p>
    <div class='grid'>
      <section class='card'>
        <h2>Target</h2>
        <table>{_rows([('Target', report.target), ('Address', report.dns.address or 'N/A'), ('Reverse DNS', report.dns.reverse_name or 'N/A'), ('Open Ports', open_ports)])}</table>
      </section>
      <section class='card'>
        <h2>TLS</h2>
        <table>{tls_rows}</table>
      </section>
      <section class='card'>
        <h2>Security Headers</h2>
        <table>{header_rows}</table>
      </section>
      <section class='card'>
        <h2>Notes</h2>
        <ul>{notes}</ul>
      </section>
    </div>
    <h2 style='margin-top:28px;'>HTTP Services</h2>
    <div class='grid'>
      {''.join(http_cards) or "<section class='card'><p>No HTTP services were detected or probed.</p></section>"}
    </div>
  </div>
</body>
</html>
"""


def write_html_report(report: ScanReport, path: str) -> None:
    Path(path).write_text(render_html_report(report), encoding="utf-8")
