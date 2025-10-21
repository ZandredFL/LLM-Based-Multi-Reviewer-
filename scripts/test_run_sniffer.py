"""
Smoke-test for scripts/run_sniffer.py (offline PCAP replay).
"""
from __future__ import annotations

import sys
import types
from pathlib import Path

import pytest

import scripts.run_sniffer as rs


@pytest.fixture
def tmp_pcap(tmp_path: Path) -> Path:
    f = tmp_path / "dummy.pcap"
    f.touch()
    return f


def test_offline_replay(monkeypatch, tmp_pcap):
    """Ensure the CLI exits cleanly when replaying a dummy PCAP."""
    dummy_pkt = rs.Packet(
        timestamp="2025-01-01T00:00:00Z",
        src_ip="1.1.1.1",
        dest_ip="2.2.2.2",
        payload=b"x",
    )

    # Stub packet generator to yield one packet
    monkeypatch.setattr(rs, "_packet_generator_from_pcap", lambda *_: [dummy_pkt])

    # Stub dispatcher & parser for isolation
    monkeypatch.setattr(rs, "dispatch_packet", lambda *_: None)
    monkeypatch.setattr(rs, "parse_packet", lambda pkt: pkt)

    rs.main(["--pcap", str(tmp_pcap)])
