from __future__ import annotations

import re


def detect_technologies(headers: dict[str, str], html: str) -> list[str]:
    found: set[str] = set()

    server = headers.get("server", "").lower()
    powered = headers.get("x-powered-by", "").lower()

    if "nginx" in server:
        found.add("nginx")
    if "apache" in server:
        found.add("Apache")
    if "cloudflare" in server:
        found.add("Cloudflare")
    if "iis" in server:
        found.add("Microsoft IIS")
    if "express" in powered:
        found.add("Express")
    if "php" in powered:
        found.add("PHP")
    if "asp.net" in powered:
        found.add("ASP.NET")

    checks = {
        "WordPress": [r"wp-content", r"wp-includes"],
        "React": [r"__NEXT_DATA__", r"react", r"_next/static"],
        "Vue": [r"__vue__", r"data-v-"],
        "Angular": [r"ng-version", r"angular"],
        "Bootstrap": [r"bootstrap(?:\.min)?\.css", r"bootstrap(?:\.min)?\.js"],
        "jQuery": [r"jquery(?:\.min)?\.js"],
    }

    body = html.lower()
    for name, patterns in checks.items():
        if any(re.search(pattern, body, re.IGNORECASE) for pattern in patterns):
            found.add(name)

    return sorted(found)


def extract_title(html: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    if not match:
        return ""
    title = re.sub(r"\s+", " ", match.group(1)).strip()
    return title[:200]
