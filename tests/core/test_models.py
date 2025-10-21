from datetime import datetime, timezone

import pytest

from src.core.models import Anomaly, Packet, Protocol, Severity


def _now():
    return datetime.now(tz=timezone.utc)


# ───────────────────────────────────────── Packet ──
def test_packet_basic_properties():
    pkt = Packet(
        timestamp=_now(),
        src_ip="192.0.2.1",
        dest_ip="203.0.113.5",
        src_port=12345,
        dest_port=80,
        protocol=Protocol.TCP,
        payload=b"GET / HTTP/1.1\r\n",
    )
    assert pkt.size == len(b"GET / HTTP/1.1\r\n")
    assert pkt.id == pkt.id  # cached repeat
    assert len(pkt.id) == 32


def test_packet_invalid_ip():
    with pytest.raises(ValueError):
        Packet(
            timestamp=_now(),
            src_ip="invalid",
            dest_ip="203.0.113.5",
            payload=b"x",
        )


def test_packet_naive_timestamp():
    with pytest.raises(ValueError):
        Packet(
            timestamp=datetime.utcnow(),  # naïve
            src_ip="1.1.1.1",
            dest_ip="2.2.2.2",
            payload=b"x",
        )


def test_packet_missing_ports_for_tcp():
    with pytest.raises(ValueError):
        Packet(
            timestamp=_now(),
            src_ip="192.0.2.1",
            dest_ip="203.0.113.5",
            protocol=Protocol.TCP,
            payload=b"x",
        )


def test_packet_ports_present_for_icmp():
    with pytest.raises(ValueError):
        Packet(
            timestamp=_now(),
            src_ip="192.0.2.1",
            dest_ip="203.0.113.5",
            src_port=123,
            dest_port=0,
            protocol=Protocol.ICMP,
            payload=b"x",
        )


# ───────────────────────────────────────── Anomaly ──
def test_anomaly_creation():
    anomaly = Anomaly(
        timestamp=_now(),
        src_ip="192.0.2.1",
        dest_ip="203.0.113.5",
        description="Suspicious DNS traffic",
        severity=Severity.HIGH,
    )
    assert anomaly.severity is Severity.HIGH
    assert anomaly.metadata == {}


def test_anomaly_invalid_ip():
    with pytest.raises(ValueError):
        Anomaly(
            timestamp=_now(),
            src_ip="bad ip",
            dest_ip="203.0.113.5",
            description="Bad connection",
        )
