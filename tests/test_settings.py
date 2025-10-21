import os
from pathlib import Path
from urllib.parse import urlparse

import pytest
from pydantic import SecretStr

from src.settings import (_ALLOWED_ROOT, Settings, get_settings)


def teardown_function(_):
    """Ensure a fresh Settings instance between tests."""
    get_settings.cache_clear()  # type: ignore[attr-defined]


# ───────────────────────────────────────────────────────────── Singleton ──
def test_singleton_behavior():
    assert get_settings() is get_settings()


# ───────────────────────────────────────────────────────────── Overrides ──
def test_env_override(monkeypatch):
    monkeypatch.setenv("NS_LOG_LEVEL", "DEBUG")
    monkeypatch.setenv("NS_INTERFACE", "wlan1")
    monkeypatch.setenv("NS_SNAP_LEN", "512")
    s = get_settings()
    assert s.log_level == "DEBUG"
    assert s.interface == "wlan1"
    assert s.snap_len == 512


# ───────────────────────────────────────────────────────────── Data-dir ──
def test_data_dir_within_sandbox(monkeypatch):
    target = _ALLOWED_ROOT / "unit"
    monkeypatch.setenv("NS_DATA_DIR", str(target))
    s = get_settings()
    assert s.data_dir == target.resolve()
    assert target.exists()
    if os.name == "posix":
        assert oct(target.stat().st_mode & 0o777) == "0o700"


def test_data_dir_outside_sandbox_rejected(monkeypatch, tmp_path):
    monkeypatch.setenv("NS_DATA_DIR", str(tmp_path / "bad"))
    with pytest.raises(ValueError):
        Settings()


# ───────────────────────────────────────────────────────────── Secret key ─
def test_llm_api_key_is_masked(monkeypatch):
    secret_value = "supersecret"
    monkeypatch.setenv("NS_LLM_API_KEY", secret_value)
    s = get_settings()
    assert s.llm_api_key == SecretStr(secret_value)
    assert secret_value not in repr(s)


# ───────────────────────────────────────────────────────────── Log level ─
def test_invalid_log_level(monkeypatch):
    monkeypatch.setenv("NS_LOG_LEVEL", "VERBOSE")
    with pytest.raises(ValueError):
        Settings()


# ─────────────────────────────────────────────────────── SQLite DB path ──
def test_sqlite_db_outside_sandbox_rejected(monkeypatch, tmp_path):
    monkeypatch.setenv("NS_DATABASE_URL", f"sqlite:///{tmp_path}/shadow.db")
    with pytest.raises(ValueError):
        Settings()


def test_sqlite_db_inside_sandbox_ok(monkeypatch):
    safe = _ALLOWED_ROOT / "safe.db"
    monkeypatch.setenv("NS_DATABASE_URL", f"sqlite:///{safe}")
    s = Settings()
    assert Path(urlparse(s.database_url).path).resolve() == safe.resolve()


# ───────────────────────────────────────────────────────── Remote DB ──
def test_remote_db_without_tls_rejected(monkeypatch):
    url = "postgresql://user:pass@db.example.com:5432/sniffer"
    monkeypatch.setenv("NS_DATABASE_URL", url)
    with pytest.raises(ValueError):
        Settings()


def test_remote_db_without_creds_rejected(monkeypatch):
    url = "postgresql://db.example.com/sniffer?sslmode=require"
    monkeypatch.setenv("NS_DATABASE_URL", url)
    with pytest.raises(ValueError):
        Settings()


def test_remote_db_with_tls_and_creds_ok(monkeypatch):
    url = "postgresql://user:pass@db.example.com/sniffer?sslmode=require"
    monkeypatch.setenv("NS_DATABASE_URL", url)
    s = Settings()
    assert s.database_url == url
