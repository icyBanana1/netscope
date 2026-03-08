from __future__ import annotations

import asyncio

from netscope.models import PortResult
from netscope.utils import SERVICE_HINTS


async def _check_port(host: str, port: int, timeout: float, sem: asyncio.Semaphore) -> PortResult:
    async with sem:
        try:
            conn = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(conn, timeout=timeout)
            writer.close()
            await writer.wait_closed()
            return PortResult(port=port, is_open=True, service_hint=SERVICE_HINTS.get(port, ""))
        except Exception:
            return PortResult(port=port, is_open=False, service_hint=SERVICE_HINTS.get(port, ""))


async def scan_ports(host: str, ports: list[int], timeout: float, concurrency: int) -> list[PortResult]:
    sem = asyncio.Semaphore(max(1, concurrency))
    tasks = [_check_port(host, port, timeout, sem) for port in ports]
    results = await asyncio.gather(*tasks)
    return [item for item in results if item.is_open]
