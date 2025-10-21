"""
Write packets to CSV – v4
"""
from __future__ import annotations

import csv
from pathlib import Path
from typing import Iterable

from src.core.models import Packet
from ._shared import resolve_export_path, safe_open_text


_HEADERS = [
    "timestamp",
    "src_ip",
    "dest_ip",
    "src_port",
    "dest_port",
    "protocol",
    "payload_b64",
]


def _row(p: Packet) -> list[str]:
    return [
        p.timestamp.isoformat(),
        p.src_ip,
        p.dest_ip,
        str(p.src_port or ""),
        str(p.dest_port or ""),
        p.protocol.name,
        p.payload.hex(),  # hex keeps delimiter-safe, reversible
    ]


def export_packets_to_csv(packets: Iterable[Packet], target: str | Path) -> Path:
    """
    Write *packets* to **target** (exclusive create).  
    Returns the absolute output path.
    """
    out = resolve_export_path(target)

    # ─── exclusive create, UTF-8 text ───
    with safe_open_text(out) as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(_HEADERS)
        for pkt in packets:
            writer.writerow(_row(pkt))

    return out
