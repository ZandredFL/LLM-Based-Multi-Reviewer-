"""
API smoke-tests with FastAPI TestClient.
"""
from __future__ import annotations
from src.storage.exporters.csv_exporter import export_packets_to_csv

import pytest
from fastapi.testclient import TestClient

from api.main import app
from src.settings import get_settings

client = TestClient(app)
_SECRET = get_settings().api_key.get_secret_value()


def _auth_headers() -> dict[str, str]:
    return {"x-api-key": _SECRET} if _SECRET else {}


def test_stats_endpoint():
    resp = client.get("/stats", headers=_auth_headers())
    assert resp.status_code == 200
    assert {"packets", "bytes", "throughput_bps"}.issubset(resp.json())


def test_unauth_rejected_when_key_set():
    if not _SECRET:
        pytest.skip("API key not set; auth disabled")
    resp = client.get("/stats")  # no header
    assert resp.status_code == 401
