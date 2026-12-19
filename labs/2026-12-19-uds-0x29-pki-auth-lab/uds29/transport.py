"""Virtual CAN transport + trace logging for the UDS 0x29 lab.

The lab abstracts ISO-TP away: one ``BusRecord`` is one complete UDS message
that would travel in a (single- or multi-frame) diagnostic message on a real
vehicle bus. Request arbitration ID 0x7E0 -> ECU, response 0x7E8 -> tester
(the usual 11-bit physical addressing pair).
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Optional

TESTER_TX_ID = 0x7E0  # tester -> ECU (request)
ECU_TX_ID = 0x7E8     # ECU -> tester (response)
TRACE_HEADER = "# time_s can_id uds_hex"


class Clock:
    """Deterministic virtual clock (seconds)."""

    def __init__(self, start: Optional[float] = None):
        self.t = float(time.time() if start is None else start)

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> float:
        self.t += float(seconds)
        return self.t


@dataclass(frozen=True)
class BusRecord:
    time: float
    can_id: int
    data: bytes

    def format_line(self) -> str:
        return f"{self.time:.3f} 0x{self.can_id:03X} {self.data.hex().upper()}"

    @classmethod
    def parse_line(cls, line: str) -> "BusRecord":
        parts = line.strip().split()
        if len(parts) != 3:
            raise ValueError(f"malformed trace line: {line!r}")
        t = float(parts[0])
        can_id = int(parts[1], 16)
        data = bytes.fromhex(parts[2])
        return cls(time=t, can_id=can_id, data=data)


class VirtualBus:
    """In-memory request/response channel between a tester and one ECU."""

    def __init__(self, ecu=None, clock: Optional[Callable[[], float]] = None):
        self.ecu = ecu
        self.clock: Callable[[], float] = clock or (lambda: 0.0)
        self.records: list[BusRecord] = []

    def attach(self, ecu) -> None:
        self.ecu = ecu

    def request(self, uds: bytes) -> Optional[bytes]:
        """Send one UDS request, record both frames, return the ECU response."""
        uds = bytes(uds)
        t = float(self.clock())
        self.records.append(BusRecord(t, TESTER_TX_ID, uds))
        resp = self.ecu.handle(uds) if self.ecu is not None else None
        if resp is not None:
            resp = bytes(resp)
            self.records.append(BusRecord(t, ECU_TX_ID, resp))
        return resp

    def dump_log(self) -> str:
        lines = [TRACE_HEADER]
        lines.extend(r.format_line() for r in self.records)
        return "\n".join(lines) + "\n"

    def save_log(self, path: str | Path) -> Path:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.dump_log(), encoding="utf-8")
        return path


def load_trace(path: str | Path) -> list[BusRecord]:
    records: list[BusRecord] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        records.append(BusRecord.parse_line(line))
    return records


def save_trace(records: Iterable[BusRecord], path: str | Path) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    body = "\n".join(r.format_line() for r in records)
    path.write_text(TRACE_HEADER + "\n" + body + ("\n" if body else ""), encoding="utf-8")
    return path
