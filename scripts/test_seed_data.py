"""
Smoke-test for scripts/seed_data.py after streaming & redaction changes.
"""
from __future__ import annotations

import argparse
import pytest

import scripts.seed_data as sd


class _StubRepo:
    def __init__(self, _url):  # noqa: D401
        self.records: list = []

    def bulk_insert(self, objs, ignore_duplicates: bool = False):  # noqa: D401
        self.records.extend(objs)


@pytest.fixture(autouse=True)
def stub_repo(monkeypatch):
    stub = _StubRepo("sqlite://")
    monkeypatch.setattr(sd, "PacketRepository", lambda *_: stub)
    monkeypatch.setattr(sd, "AnomalyRepository", lambda *_: stub)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser()
    p.add_argument("--packets", type=int, default=10)
    p.add_argument("--anomalies", type=int, default=5)
    p.add_argument("--db-url")
    p.add_argument("--force", action="store_true")
    return p


def test_seed_cli(monkeypatch):
    monkeypatch.setattr(sd, "_build_arg_parser", _parser)
    sd.main(["--packets", "10", "--anomalies", "5", "--db-url", "sqlite://", "--force"])
