from __future__ import annotations

import socket
import ssl
from http.client import HTTPConnection, HTTPSConnection, HTTPResponse
from urllib.parse import urlunsplit

from netscope.core.tech import detect_technologies, extract_title
from netscope.models import HttpResult


class _SafeHTTPSConnection(HTTPSConnection):
    def __init__(self, host: str, port: int, timeout: float):
        context = ssl.create_default_context()
        super().__init__(host, port=port, timeout=timeout, context=context)


class _SafeHTTPConnection(HTTPConnection):
    def __init__(self, host: str, port: int, timeout: float):
        super().__init__(host, port=port, timeout=timeout)


def _read_body(response: HTTPResponse) -> str:
    payload = response.read(120_000)
    try:
        return payload.decode("utf-8", errors="replace")
    except Exception:
        return ""


def probe_http(host: str, port: int, scheme: str, timeout: float) -> HttpResult:
    url = urlunsplit((scheme, f"{host}:{port}", "/", "", ""))
    try:
        connection = _SafeHTTPSConnection(host, port, timeout) if scheme == "https" else _SafeHTTPConnection(host, port, timeout)
        connection.request("GET", "/", headers={
            "User-Agent": "NetScope/1.0",
            "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
            "Connection": "close",
        })
        response = connection.getresponse()
        body = _read_body(response)
        headers = {k.lower(): v for k, v in response.getheaders()}
        result = HttpResult(
            scheme=scheme,
            port=port,
            url=url,
            ok=True,
            status_code=response.status,
            reason=response.reason or "",
            server=headers.get("server", ""),
            content_type=headers.get("content-type", ""),
            title=extract_title(body),
            headers=headers,
            technologies=detect_technologies(headers, body),
        )
        connection.close()
        return result
    except (OSError, ssl.SSLError, socket.error) as exc:
        return HttpResult(scheme=scheme, port=port, url=url, ok=False, reason=str(exc))
