"""
Line-delimited JSON (JSON-L) exporter – constant memory, timezone-safe.
"""
from __future__ import annotations
import json, logging
from datetime import timezone
from pathlib import Path
from typing import Iterable, Mapping
from src.core.models import Packet
from ._shared import resolve_export_path, safe_open_text, redact

log = logging.getLogger(__name__)
__all__ = ["export_packets_to_json"]

def _row(pkt: Packet) -> Mapping:
    return {
        "timestamp": pkt.timestamp.astimezone(timezone.utc).isoformat(),
        "src_ip": pkt.src_ip,
        "dest_ip": pkt.dest_ip,
        "src_port": pkt.src_port,
        "dest_port": pkt.dest_port,
        "protocol": pkt.protocol.value,
        "payload_hex": pkt.payload.hex(),
    }

def export_packets_to_json(packets: Iterable[Packet], target: str | Path) -> Path:
    out = resolve_export_path(target)
    count = 0
    try:
        with safe_open_text(out) as fh:
            for pkt in packets:
                fh.write(json.dumps(_row(pkt), ensure_ascii=False) + "\n")
                count += 1
    except OSError as exc:
        log.exception("JSON export failed (%s)", redact(out))
        raise RuntimeError(f"JSON export failed: {redact(out)}") from exc

    log.info("Exported %d packets (JSON-L) → %s", count, redact(out))
    return out
