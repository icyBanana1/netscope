from __future__ import annotations

import socket

from netscope.models import DnsResult


def resolve_target(target: str) -> DnsResult:
    address = socket.gethostbyname(target)
    reverse_name = ""
    try:
        reverse_name = socket.gethostbyaddr(address)[0]
    except OSError:
        reverse_name = ""
    return DnsResult(target=target, address=address, reverse_name=reverse_name)
