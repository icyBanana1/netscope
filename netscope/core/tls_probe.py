from __future__ import annotations

import socket
import ssl

from netscope.models import TlsResult


def _name_to_text(parts: tuple[tuple[str, str], ...]) -> str:
    return ", ".join(f"{key}={value}" for rdn in parts for key, value in rdn)


def probe_tls(host: str, port: int, timeout: float) -> TlsResult:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
                version = tls_sock.version() or ""
                cipher_info = tls_sock.cipher() or ("", "", 0)
                san = [value for kind, value in cert.get("subjectAltName", []) if kind == "DNS"]
                return TlsResult(
                    available=True,
                    version=version,
                    cipher=cipher_info[0],
                    subject=_name_to_text(cert.get("subject", ())),
                    issuer=_name_to_text(cert.get("issuer", ())),
                    serial_number=str(cert.get("serialNumber", "")),
                    not_before=str(cert.get("notBefore", "")),
                    not_after=str(cert.get("notAfter", "")),
                    san=san,
                )
    except Exception:
        return TlsResult(available=False)
