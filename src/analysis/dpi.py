"""
Deep-Packet Inspection (DPI) — analysis layer.

A lightweight, signature-based scanner that raises `Anomaly` objects when it
detects obvious red-flags in packet payloads (web-shell commands, XSS tags,
DNS-tunnel exfiltration, etc.).

Security hardening
──────────────────
* Caps HTTP-like payload scanning to the first **4 KiB** to prevent CPU
  exhaustion via gigantic request bodies (CWE-400).
"""
from __future__ import annotations

import logging
import re
from typing import List
import string
from datetime import datetime, timezone
from typing import List

from src.core.models import Anomaly, Packet, Protocol, Severity

log = logging.getLogger(__name__)

# ───────────────────────────── signatures ─────────────────────────────
_HTTP_RISKY_PATTERNS: list[re.Pattern[bytes]] = [
    re.compile(rb"(?:cmd\.exe|powershell\.exe|/bin/(?:sh|bash))", re.I),
    re.compile(rb"<script[^>]*?>", re.I),
    re.compile(rb"document\.cookie", re.I),
    re.compile(rb"eval\(", re.I),
]

# Allowed alphabets for tunneled labels (DNS-safe variants)
_BASE32 = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
_BASE64URL = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")

_MAX_HTTP_SCAN_BYTES = 4096  # inspect only first 4 KiB of HTTP payloads

# ───────────────────────── public interface ──────────────────────────
def deep_packet_inspect(packet: Packet) -> List[Anomaly]:
    """Scan *packet* for risky signatures."""
    proto = packet.protocol
    if proto is Protocol.HTTP:
        return _scan_http_like(packet)
    if proto is Protocol.DNS:
        return _scan_dns(packet)
    return []

# ──────────────────────── protocol-specific scans ────────────────────
def _scan_http_like(packet: Packet) -> List[Anomaly]:
    """
    Detect web-shell / XSS patterns in HTTP-like traffic.

    Only the first `_MAX_HTTP_SCAN_BYTES` of the payload are inspected to
    bound CPU cost.
    """
    payload = packet.payload[:_MAX_HTTP_SCAN_BYTES]
    for rx in _HTTP_RISKY_PATTERNS:
        match = rx.search(payload)
        if match:
            token = match.group(0).decode(errors="ignore")
            desc = f"Suspicious HTTP payload token: {token}"
            return [_build_anomaly(packet, desc, Severity.HIGH, pattern=token)]
    return []

def _scan_dns(packet: Packet) -> List[Anomaly]:
    """
    Detect potential DNS exfiltration via oversized base32/base64url labels in the FIRST label.
    Uses both a precise offset parser and a stream scan; picks the longer label.
    """
    payload = packet.payload
    # Try both strategies
    exact = _first_dns_label_from_wire(payload) or ""
    scan  = _scan_for_long_dns_label_anywhere(payload) or ""
    # Prefer the longer (more plausible) label
    first = exact if len(exact) >= len(scan) else scan

    if not first:
        return []

    L = len(first)
    up = first.upper()
    is_base32   = all(c in _BASE32 for c in up)
    is_base64ul = all(c in _BASE64URL for c in first)

    # Optional debug line — helps you prove it in logs/screenshots
    log.debug("DNS-DPI: exact=%r scan=%r chosen=%r len=%d b32=%s b64url=%s",
              exact, scan, first, L, is_base32, is_base64ul)

    if L >= 50 and (is_base32 or is_base64ul):
        desc = "Possible DNS exfiltration (very long encoded first label)"
        return [_build_anomaly(packet, desc, Severity.MEDIUM, label_len=str(L))]
    return []



def _first_dns_label_from_wire(payload: bytes) -> str:
    """
    Best-effort extraction of the FIRST DNS label from wire bytes.
    Handles these cases:
      • payload starts at DNS header (length ≥ 12)           → offset = 12
      • payload starts at IPv4 header (ihl*4) + UDP(8) + DNS(12)
      • payload starts at IPv6 header (40)  + UDP(8) + DNS(12)
    Returns '' on failure.
    """
    try:
        n = len(payload)
        if n < 1:
            return ""

        def _qname_at(off: int) -> str:
            if off + 1 >= n:
                return ""
            l = payload[off]
            if not (1 <= l <= 63):
                return ""
            end = off + 1 + l
            if end > n:
                return ""
            return payload[off + 1:end].decode("ascii", errors="ignore")

        # Case A: payload already starts at DNS header
        if n >= 13:
            s = _qname_at(12)
            if s:
                return s

        # Case B: IPv4 → UDP → DNS
        # IPv4: version=4 in high nibble; header length = (ihl * 4)
        vihl = payload[0]
        version = (vihl >> 4) & 0xF
        if version == 4 and n >= 20:
            ihl = (vihl & 0x0F) * 4
            if ihl >= 20 and n >= ihl + 8 + 12:
                s = _qname_at(ihl + 8 + 12)
                if s:
                    return s

        # Case C: IPv6 (fixed 40 bytes) → UDP (8) → DNS (12)
        if version == 6 and n >= 40 + 8 + 12:
            s = _qname_at(40 + 8 + 12)
            if s:
                return s

        # Fallback: scan a few candidate offsets for a sane length byte
        for off in (12, 20 + 8 + 12, 40 + 8 + 12):
            if off < n:
                s = _qname_at(off)
                if s:
                    return s
        return ""
    except Exception:
        return ""

def _scan_for_long_dns_label_anywhere(payload: bytes) -> str:
    """
    Fallback: walk the byte stream and look for a length-prefixed label
    (wire format) where the length is 50..63 and the following bytes are
    ASCII in a base32 or base64url alphabet.
    Returns the decoded label (str) or ''.
    """
    n = len(payload)
    if n < 60:
        return ""
    BASE32 = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
    B64URL = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")

    i = 0
    while i + 1 < n:
        L = payload[i]
        if 50 <= L <= 63 and i + 1 + L <= n:
            raw = payload[i+1:i+1+L]
            try:
                s = raw.decode("ascii")
            except UnicodeDecodeError:
                s = ""
            if s:
                up = s.upper()
                if all(c in BASE32 for c in up) or all(c in B64URL for c in s):
                    return s
        i += 1
    return ""


# ───────────────────────── helper utilities ──────────────────────────
def _build_anomaly(
    packet: Packet, description: str, severity: Severity, **meta: str
) -> Anomaly:
    """Construct an `Anomaly` linked to *packet*."""
    return Anomaly(
        timestamp=datetime.now(tz=timezone.utc),
        src_ip=packet.src_ip,
        dest_ip=packet.dest_ip,
        description=description,
        severity=severity,
        packet_id=packet.id,
        metadata=meta,
    )


