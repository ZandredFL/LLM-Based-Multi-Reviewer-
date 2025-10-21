"""
Unit tests for src.core.dispatcher
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import List

import pytest

import src.core.dispatcher as disp
from src.core.models import Packet, Protocol


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _make_pkt() -> Packet:
    """Create a minimal valid Packet instance for testing."""
    return Packet(
        timestamp=datetime.now(tz=timezone.utc),
        src_ip="192.0.2.1",
        dest_ip="198.51.100.5",
        src_port=1234,
        dest_port=80,
        protocol=Protocol.TCP,
        payload=b"data",
    )


# --------------------------------------------------------------------------- #
# Tests
# --------------------------------------------------------------------------- #
def test_handler_invoked_once():
    called: List[str] = []

    def _handler(pkt: Packet):
        called.append(pkt.id)

    with disp.temporary_handlers(_handler):
        disp.dispatch(_make_pkt())

    assert len(called) == 1, "handler must be called exactly once"


def test_duplicate_registration_ignored():
    calls = 0

    def _handler(pkt: Packet):
        nonlocal calls
        calls += 1

    disp.register_handler(_handler)
    disp.register_handler(_handler)  # duplicate

    disp.dispatch(_make_pkt())
    disp.unregister_handler(_handler)  # cleanup

    assert calls == 1, "duplicate handler should not be invoked twice"


def test_cap_enforced(monkeypatch):
    """Registering beyond MAX_HANDLERS returns False."""
    # First, ensure the registry is empty
    for h in disp._registry.snapshot():
        disp.unregister_handler(h)

    # Fill to cap
    for _ in range(disp.MAX_HANDLERS):
        assert disp.register_handler(lambda p: None)

    # Next registration must fail
    assert not disp.register_handler(lambda p: None)


def test_handler_exception_isolated(caplog):
    def _bad(_: Packet):
        raise RuntimeError("boom")

    caplog.set_level("WARNING")

    with disp.temporary_handlers(_bad):
        disp.dispatch(_make_pkt())  # must not raise

    assert any("boom" in r.message for r in caplog.records), "exception should be logged"
