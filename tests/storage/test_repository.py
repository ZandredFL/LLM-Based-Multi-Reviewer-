"""
Unit-tests for secure storage.repository implementation.

These tests validate:
* size-cap enforcement,
* duplicate-suppression hash,
* mandatory encryption-key logic in PROD/STAGING,
* correct behaviour of add/get helpers with encryption enabled.
"""
from __future__ import annotations

import base64
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Generator

import pytest

from src.core.models import Anomaly, Packet, Protocol, Severity
from src.storage.repository import (
    AnomalyRepository,
    DecryptionError,
    PacketRepository,
)
from src.settings import Environment, get_settings


# ────────────────────────── Fixtures ────────────────────────────────
@pytest.fixture(autouse=True)
def _isolated_settings(monkeypatch, tmp_path) -> Generator[None, None, None]:
    """
    Use a fresh in-memory SQLite DB and DEV environment for each test.
    """
    monkeypatch.setenv("NS_DATABASE_URL", "sqlite+pysqlite:///:memory:")
    monkeypatch.setenv("NS_ENVIRONMENT", "dev")
    # ensure data dir exists for side-effects
    monkeypatch.setenv("NS_DATA_DIR", str(tmp_path))
    get_settings.cache_clear()  # type: ignore[attr-defined]
    yield
    get_settings.cache_clear()  # cleanup


def _pkt() -> Packet:
    return Packet(
        timestamp=datetime.now(tz=timezone.utc),
        src_ip="192.0.2.1",
        dest_ip="198.51.100.7",
        src_port=1234,
        dest_port=80,
        protocol=Protocol.TCP,
        payload=b"abc",
    )


def _anomaly(
    sev: Severity = Severity.MEDIUM, *, meta: dict | None = None, delta_ms: int = 0
) -> Anomaly:
    ts = datetime.now(tz=timezone.utc) + timedelta(milliseconds=delta_ms)
    return Anomaly(
        timestamp=ts,
        src_ip="203.0.113.10",
        dest_ip="198.51.100.7",
        description="unit-test anomaly",
        severity=sev,
        metadata=meta or {},
    )


# ───────────────────────── Packet tests ─────────────────────────────
def test_packet_add_and_get_roundtrip():
    pkt = _pkt()
    PacketRepository.add(pkt)
    fetched = PacketRepository.get_by_id(pkt.id)
    assert fetched == pkt


def test_payload_size_guard():
    too_big = _pkt().model_copy(
        update=dict(payload=b"x" * (get_settings().max_payload_bytes + 1))
    )
    with pytest.raises(ValueError):
        PacketRepository.add(too_big)


# ───────────────────────── Anomaly tests ────────────────────────────
def test_duplicate_anomaly_seconds_hash():
    a1 = _anomaly()
    a2 = _anomaly(delta_ms=500)  # same second -> duplicate
    AnomalyRepository.add(a1)
    start = AnomalyRepository.count()
    AnomalyRepository.add(a2)
    assert AnomalyRepository.count() == start


def test_metadata_size_guard():
    huge_meta = {"k": "v" * (get_settings().max_metadata_bytes)}
    with pytest.raises(ValueError):
        AnomalyRepository.add(_anomaly(meta=huge_meta))


# ───────────────────────── Encryption logic tests ───────────────────
def test_key_mandatory_in_prod(monkeypatch):
    """
    Settings should raise if encryption_key is missing in PROD/STAGING.
    """
    monkeypatch.setenv("NS_ENVIRONMENT", "prod")
    # use disk DB path to satisfy Settings; irrelevant for this test
    monkeypatch.setenv("NS_DATABASE_URL", "sqlite:///./data/test.db")
    get_settings.cache_clear()  # type: ignore[attr-defined]
    with pytest.raises(ValueError):
        get_settings()  # encryption_key absent
    get_settings.cache_clear()


def test_encrypt_decrypt_roundtrip(monkeypatch):
    """
    With a valid key set, add()/get_by_id() returns identical object.
    """
    key = base64.urlsafe_b64encode(os.urandom(32)).decode()
    monkeypatch.setenv("NS_ENCRYPTION_KEY", key)
    get_settings.cache_clear()  # reload with key

    pkt = _pkt()
    PacketRepository.add(pkt)
    fetched = PacketRepository.get_by_id(pkt.id)
    assert fetched == pkt

    anomaly = _anomaly(Severity.HIGH, meta={"secret": "ok"})
    AnomalyRepository.add(anomaly)
    out = AnomalyRepository.list_by_severity(Severity.HIGH, limit=1)[0]
    assert out.metadata == anomaly.metadata
