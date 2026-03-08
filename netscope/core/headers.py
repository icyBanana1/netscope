from __future__ import annotations

from netscope.utils import SECURITY_HEADER_MAP


def review_security_headers(headers: dict[str, str]) -> dict[str, str]:
    findings: dict[str, str] = {}
    for key, label in SECURITY_HEADER_MAP.items():
        findings[label] = "present" if key in headers else "missing"
    return findings
