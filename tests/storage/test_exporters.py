"""
Smoke-tests for the CSV / JSON / PCAP exporters.

• Verifies happy-path writes.
• Asserts negative-path behaviour: exporting to an *existing* file must raise
  RuntimeError because of the O_EXCL hard-link defence.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from src.core.models import Packet, Protocol
from src.storage.exporters.csv_exporter import export_packets_to_csv
from src.storage.exporters.json_exporter import export_packets_to_json
from src.storage.exporters.pcap_exporter import export_packets_to_pcap


def _pkt() -> Packet:
    """Return a minimal, valid Packet instance for testing."""
    return Packet(
        timestamp=datetime.now(tz=timezone.utc),
        src_ip="192.0.2.1",
        dest_ip="203.0.113.5",
        src_port=12345,
        dest_port=80,
        protocol=Protocol.TCP,
        payload=b"GET / HTTP/1.1\r\n",
    )


@pytest.fixture
def tmp_export(tmp_path) -> Path:
    """Base path used for exporter output in this session."""
    return tmp_path / "out"


# ───────────────────── Happy-path tests ─────────────────────
def test_csv_write(tmp_export):
    path = export_packets_to_csv([_pkt()], tmp_export.with_suffix(".csv"))
    # header + 1 data row
    assert path.exists() and path.read_text(encoding="utf-8").count("\n") == 2


def test_json_write(tmp_export):
    path = export_packets_to_json([_pkt()], tmp_export.with_suffix(".jsonl"))
    assert path.exists() and len(path.read_text(encoding="utf-8").splitlines()) == 1


@pytest.mark.skipif(
    export_packets_to_pcap.__doc__ is None
    or "requires" in export_packets_to_pcap.__doc__,
    reason="Scapy unavailable",
)
def test_pcap_write(tmp_export):
    path = export_packets_to_pcap([_pkt()], tmp_export.with_suffix(".pcap"))
    # libpcap global header is 24 bytes; ensure something beyond that was written
    assert path.exists() and path.stat().st_size > 24


# ───────────────────── Negative-path: O_EXCL guard ───────────
def test_csv_existing_file_error(tmp_export):
    existing = tmp_export.with_suffix(".csv")
    existing.touch()  # create file so O_EXCL triggers
    with pytest.raises(RuntimeError):
        export_packets_to_csv([_pkt()], existing)


def test_json_existing_file_error(tmp_export):
    existing = tmp_export.with_suffix(".jsonl")
    existing.touch()
    with pytest.raises(RuntimeError):
        export_packets_to_json([_pkt()], existing)
