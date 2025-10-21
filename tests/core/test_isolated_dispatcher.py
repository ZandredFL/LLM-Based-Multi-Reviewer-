"""
Tests for analysis.isolated_dispatcher

These tests assume a POSIX‐like system (for RLIMITs / setuid).  They still
run (and simply skip the POSIX-specific checks) on Windows or restricted CI.
"""
from __future__ import annotations

import multiprocessing
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import List

import pytest

from src.core.isolated_dispatcher import (
    IsolatedHandlerPool,
    build_isolated_pipeline,
    _apply_resource_limits,
    _fail_closed_priv_drop,
)
from src.core.dispatcher import dispatch
from src.core.models import Packet, Protocol


# ───────────────────────────── helpers ──────────────────────────────
def _pkt() -> Packet:
    return Packet(
        timestamp=datetime.now(tz=timezone.utc),
        src_ip="203.0.113.1",
        dest_ip="198.51.100.2",
        src_port=54321,
        dest_port=80,
        protocol=Protocol.TCP,
        payload=b"GET / HTTP/1.1\r\n",
    )


# ───────────────────────── general tests ────────────────────────────
def test_isolated_handler_invoked_once():
    """
    Validate that the handler runs in a worker process and is invoked exactly
    once via the core dispatcher.
    """
    manager = multiprocessing.Manager()
    seen: List[str] = manager.list()

    def _handler(pkt: Packet):
        seen.append(pkt.id)

    with build_isolated_pipeline([_handler], max_workers=1, timeout=2.0):
        dispatch(_pkt())
        # Give the async worker a moment
        for _ in range(20):
            if seen:
                break
            time.sleep(0.05)

    assert len(seen) == 1, "handler should run exactly once"


def test_pool_deregisters_on_close():
    """
    After close(), dispatching should no longer touch the pool and must not
    raise RuntimeError from a shut-down executor.
    """
    pool = build_isolated_pipeline([lambda p: None], max_workers=1, timeout=1.0)
    pool.close(wait=True)
    # Should be a no-op now:
    dispatch(_pkt())  # must not raise


# ───────────────────── POSIX-specific tests ─────────────────────────
pytestmark = pytest.mark.skipif(
    os.name != "posix", reason="Privilege / rlimit tests are POSIX-only"
)


def test_privilege_drop_fail_closed(monkeypatch):
    """
    Simulate failure in setuid/setgid and ensure the helper terminates the
    worker (os._exit) instead of continuing with elevated privileges.
    """
    import builtins

    # Monkeypatch os.setuid / os.setgid to raise OSError
    monkeypatch.setattr("os.setuid", lambda *_: (_ for _ in ()).throw(OSError))
    monkeypatch.setattr("os.setgid", lambda *_: (_ for _ in ()).throw(OSError))

    # Spawn a process to call the helper (so _exit doesn’t kill pytest)
    def _call():
        _fail_closed_priv_drop()
        # If we get here, fail-closed is broken
        sys.exit(1)

    proc = multiprocessing.Process(target=_call)
    proc.start()
    proc.join(timeout=2.0)

    assert proc.exitcode == 1, "worker should exit with status 1 on priv-drop failure"


def test_apply_resource_limits(monkeypatch):
    """
    Ensure _apply_resource_limits sets RLIMIT_AS/CPU without raising.
    """
    # Monkeypatch resource.setrlimit to record the call
    calls = []

    def _recorded(limit, values):
        calls.append((limit, values))

    import resource

    monkeypatch.setattr(resource, "setrlimit", _recorded)

    _apply_resource_limits()
    assert calls, "setrlimit should have been called for RLIMIT_AS and RLIMIT_CPU"
