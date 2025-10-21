"""
Traffic-statistics collector — analysis layer
=============================================

Maintains rolling counters for:

* total packets
* total bytes
* packets/second
* bytes/second
* average packet size

Design
------
* **Thread-safe** – single `RLock` guards all state.
* **Low overhead** – O(1) update per packet.
* **Clock-skew resilience** – uses `time.monotonic()` for rate math.
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from src.core.models import Packet


# ───────────────────────────── dataclass ────────────────────────────
@dataclass(frozen=True, slots=True)
class StatsSnapshot:
    """Immutable view of current traffic statistics."""
    timestamp: float
    total_packets: int
    total_bytes: int
    packets_per_sec: float
    bytes_per_sec: float
    average_packet_size: float


# ─────────────────────────── internal state ─────────────────────────
_start_time: float = time.monotonic()
_total_packets: int = 0
_total_bytes: int = 0
_lock = threading.RLock()


# ───────────────────────────── public API ───────────────────────────
def update_statistics(packet: Packet) -> None:
    """
    Increment global counters with data from *packet*.

    Thread-safe and O(1).
    """
    global _total_packets, _total_bytes
    with _lock:
        _total_packets += 1
        _total_bytes += len(packet.payload)


def stats_snapshot() -> StatsSnapshot:
    """
    Return a :class:`StatsSnapshot` representing the current aggregates.
    """
    with _lock:
        now = time.monotonic()
        elapsed = max(now - _start_time, 1e-6)  # avoid divide-by-zero

        packets_per_sec = _total_packets / elapsed
        bytes_per_sec = _total_bytes / elapsed
        avg_size = (_total_bytes / _total_packets) if _total_packets else 0.0

        return StatsSnapshot(
            timestamp=now,
            total_packets=_total_packets,
            total_bytes=_total_bytes,
            packets_per_sec=packets_per_sec,
            bytes_per_sec=bytes_per_sec,
            average_packet_size=avg_size,
        )


def reset_statistics() -> None:
    """
    Zero all counters and restart the timebase.

    Useful for unit tests or when beginning a new capture session.
    """
    global _start_time, _total_packets, _total_bytes
    with _lock:
        _start_time = time.monotonic()
        _total_packets = 0
        _total_bytes = 0
