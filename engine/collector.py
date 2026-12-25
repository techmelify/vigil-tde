"""Log collectors: batch file reader, live file tailer, and async UDP syslog listener."""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Callable

logger = logging.getLogger(__name__)


def read_log_file(path: Path) -> list[str]:
    """Read non-empty lines from a log file."""
    return [line.rstrip("\r\n") for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]


async def tail_file(path: Path, on_line: Callable[[str], None], poll_interval: float = 0.5) -> None:
    """Continuously tail a Linux log file and forward new lines to a callback."""
    logger.info("Tailing log file: %s", path)
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        fh.seek(0, 2)
        while True:
            line = fh.readline()
            if line:
                on_line(line.rstrip("\r\n"))
            else:
                await asyncio.sleep(poll_interval)


class _SyslogProtocol(asyncio.DatagramProtocol):
    def __init__(self, on_line: Callable[[str], None]) -> None:
        self._on_line = on_line

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        text = data.decode("utf-8", errors="replace").strip()
        for line in text.splitlines():
            if line.strip():
                self._on_line(line)


async def start_syslog_listener(
    host: str,
    port: int,
    on_line: Callable[[str], None],
) -> asyncio.DatagramTransport:
    """Start a UDP syslog collector compatible with rsyslog, network devices, and firewalls."""
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: _SyslogProtocol(on_line),
        local_addr=(host, port),
    )
    logger.info("UDP syslog collector listening on %s:%d", host, port)
    return transport
