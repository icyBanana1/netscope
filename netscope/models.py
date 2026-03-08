from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(slots=True)
class PortResult:
    port: int
    is_open: bool
    service_hint: str = ""


@dataclass(slots=True)
class HttpResult:
    scheme: str
    port: int
    url: str
    ok: bool
    status_code: int | None = None
    reason: str = ""
    server: str = ""
    content_type: str = ""
    title: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    technologies: list[str] = field(default_factory=list)


@dataclass(slots=True)
class TlsResult:
    available: bool
    version: str = ""
    cipher: str = ""
    subject: str = ""
    issuer: str = ""
    serial_number: str = ""
    not_before: str = ""
    not_after: str = ""
    san: list[str] = field(default_factory=list)


@dataclass(slots=True)
class DnsResult:
    target: str
    address: str = ""
    reverse_name: str = ""


@dataclass(slots=True)
class ScanReport:
    target: str
    generated_at: str
    dns: DnsResult
    open_ports: list[PortResult] = field(default_factory=list)
    http: list[HttpResult] = field(default_factory=list)
    tls: TlsResult = field(default_factory=lambda: TlsResult(available=False))
    security_headers: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
