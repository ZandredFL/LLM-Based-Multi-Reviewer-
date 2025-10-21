"""
Unit tests for src.core.parser
"""
from __future__ import annotations

from datetime import datetime, timezone

import pytest

from src.core.models import Packet, Protocol
from src.core.parser import guess_protocol, parse_packet


def _pkt(**kwargs) -> Packet:
    """Build a Packet with sensible defaults + overrides."""
    base = dict(
        timestamp=datetime.now(tz=timezone.utc),
        src_ip="1.1.1.1",
        dest_ip="2.2.2.2",
        src_port=12345,
        dest_port=80,
        protocol=Protocol.UNKNOWN,
        payload=b"",
    )
    base.update(kwargs)
    return Packet(**base)  # type: ignore[arg-type]


# ───────────────────────────── guess_protocol ────────────────────────────
@pytest.mark.parametrize(
    ("payload", "dest_port", "expected"),
    [
        (b"GET / HTTP/1.1\r\n", 123, Protocol.HTTP),    # payload beats port
        (b"", 80, Protocol.HTTP),                       # port 80
        (b"", 443, Protocol.HTTPS),                     # port 443
        (b"", 53, Protocol.DNS),                        # port 53
        (b"", 21, Protocol.FTP),                        # port 21
    ],
)
def test_guess_protocol(payload, dest_port, expected):
    pkt = _pkt(payload=payload, dest_port=dest_port)
    assert guess_protocol(pkt) is expected


def test_guess_protocol_tls_magic():
    tls_client_hello = b"\x16\x03\x01\x00"  # TLS record type 22, version 3.1
    pkt = _pkt(payload=tls_client_hello, dest_port=1234)
    assert guess_protocol(pkt) is Protocol.HTTPS


# ───────────────────────────── parse_packet ──────────────────────────────
def test_parse_packet_returns_copy_when_changed():
    pkt = _pkt(dest_port=80)
    new_pkt = parse_packet(pkt)
    assert new_pkt is not pkt
    assert new_pkt.protocol is Protocol.HTTP
    # original remains unchanged
    assert pkt.protocol is Protocol.UNKNOWN


def test_parse_packet_returns_same_instance_when_unchanged():
    pkt = _pkt(protocol=Protocol.TCP, dest_port=22)
    assert parse_packet(pkt) is pkt
