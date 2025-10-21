"""
PCAP exporter – streaming, symlink & hard-link safe.
"""
from __future__ import annotations

import logging
from datetime import timezone
from pathlib import Path
from typing import Iterable

from src.core.models import Packet, Protocol
from ._shared import resolve_export_path, safe_open_binary, redact

log = logging.getLogger(__name__)

__all__ = ["export_packets_to_pcap"]

try:
    from scapy.all import IP, IPv6, TCP, UDP, Raw  # type: ignore
    from scapy.utils import PcapWriter  # type: ignore
except ImportError:  # pragma: no cover
    PcapWriter = None  # type: ignore


def _to_scapy(pkt: Packet):
    ts = pkt.timestamp.astimezone(timezone.utc).timestamp()
    base = (IP if ":" not in pkt.src_ip else IPv6)(src=pkt.src_ip, dst=pkt.dest_ip)
    if pkt.protocol in {Protocol.TCP, Protocol.UDP}:
        ctor = TCP if pkt.protocol is Protocol.TCP else UDP
        base = base / ctor(sport=pkt.src_port, dport=pkt.dest_port)
    return base / Raw(load=pkt.payload), ts


def export_packets_to_pcap(packets: Iterable[Packet], target: str | Path) -> Path:
    if PcapWriter is None:  # pragma: no cover
        raise RuntimeError("PCAP export requires `pip install scapy`")

    out = resolve_export_path(target)
    count = 0
    try:
        with safe_open_binary(out) as fh:
            with PcapWriter(fh, append=False, sync=True) as pw:
                for pkt in packets:
                    sc_pkt, ts = _to_scapy(pkt)
                    pw.write(sc_pkt, ts=ts)
                    count += 1
    except OSError as exc:
        log.exception("PCAP export failed (%s)", redact(out))
        raise RuntimeError(f"PCAP export failed: {redact(out)}") from exc

    log.info("Exported %d packets (PCAP) → %s", count, redact(out))
    return out
