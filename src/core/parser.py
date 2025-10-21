"""
Light-weight protocol-guessing parser (core layer).

This revision removes an unused import, replaces “magic” TLS bytes with a
named constant, and introduces a `Heuristic` type alias for clarity.  No
functional changes.
"""
from __future__ import annotations

import logging
import struct
from typing import Callable, Dict

from src.core.models import Packet, Protocol

log = logging.getLogger(__name__)

# ──────────────────────────── constants ────────────────────────────
TLS_HANDSHAKE_PREFIXES = {b"\x16\x03", b"\x14\x03"}  # record-type 22/20 + TLS v3.x

# Type alias for heuristic callables
Heuristic = Callable[[Packet], Protocol]

# ───────────────────────────── helpers ─────────────────────────────
def _starts_with(packet: Packet, ascii_prefix: bytes) -> bool:
    """Case-insensitive ASCII prefix match on payload (common for HTTP verbs)."""
    return packet.payload[: len(ascii_prefix)].upper() == ascii_prefix.upper()


def _looks_like_dns(payload: bytes) -> bool:
    """
    Very shallow DNS check: first 12-byte header and QR bit == 0 (query).
    Prevents misclassifying random UDP/53 traffic.
    """
    if len(payload) < 12:
        return False
    try:
        _, flags = struct.unpack("!HH", payload[:4])
    except struct.error:
        return False
    qr = (flags >> 15) & 1
    return qr == 0


# ───────────────────────── heuristic table ─────────────────────────
_HEURISTICS: Dict[str, Heuristic] = {
    # Payload signatures ------------------------------------------------------
    "http_verb": lambda p: Protocol.HTTP
    if any(
        _starts_with(p, verb)
        for verb in (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ")
    )
    else p.protocol,
    "tls_magic": lambda p: Protocol.HTTPS
    if p.payload[:2] in TLS_HANDSHAKE_PREFIXES
    else p.protocol,
    "dns_wire": lambda p: Protocol.DNS
    if p.protocol is Protocol.UDP and p.dest_port == 53 and _looks_like_dns(p.payload)
    else p.protocol,
    # Well-known destination ports -------------------------------------------
    "port_80": lambda p: Protocol.HTTP
    if p.dest_port in {80, 8080, 8000}
    else p.protocol,
    "port_443": lambda p: Protocol.HTTPS
    if p.dest_port == 443
    else p.protocol,
    "port_53": lambda p: Protocol.DNS if p.dest_port == 53 else p.protocol,
    "port_20_21": lambda p: Protocol.FTP
    if p.dest_port in {20, 21}
    else p.protocol,
}

# ───────────────────────── public functions ────────────────────────
def guess_protocol(packet: Packet) -> Protocol:
    """
    Return a **heuristic** :class:`Protocol` classification for *packet*.

    Falls back to the packet’s existing ``protocol`` value if no rule matches.
    """
    result = packet.protocol
    for name, rule in _HEURISTICS.items():
        prev = result
        result = rule(packet)
        if result is not prev:
            log.debug("Heuristic %s classified packet %s as %s", name, packet.id, result)
            break
    return result


def parse_packet(packet: Packet) -> Packet:
    """
    Return a **new** :class:`Packet` with an updated ``protocol`` field if the
    heuristics found a better match; otherwise return *packet* itself.
    """
    new_proto = guess_protocol(packet)
    if new_proto is packet.protocol:
        return packet
    return packet.model_copy(update=dict(protocol=new_proto))
