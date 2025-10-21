"""
Concurrency & dispose tests for storage.database (v5).
"""
from __future__ import annotations

import threading
import time
from queue import Queue

import pytest
from sqlalchemy import text

from src.storage import database
from src.settings import get_settings


@pytest.fixture(autouse=True)
def _sqlite_file_env(monkeypatch, tmp_path):
    monkeypatch.setenv("NS_DATABASE_URL", f"sqlite+pysqlite:///{tmp_path}/db.sqlite")
    monkeypatch.setenv("NS_DATA_DIR", str(tmp_path))
    database.reset_engine()
    get_settings.cache_clear()  # type: ignore[attr-defined]
    yield
    database.reset_engine()
    get_settings.cache_clear()


def _query(q: Queue[str]):
    try:
        with database.session_scope() as s:
            s.execute(text("SELECT 42"))
    except Exception as e:  # noqa: BLE001
        q.put(str(e))


def test_rotation_race():
    errs: Queue[str] = Queue()
    threads = [threading.Thread(target=_query, args=(errs,)) for _ in range(30)]

    for t in threads[:15]:
        t.start()

    database.reset_engine()  # rotate mid-flight

    for t in threads[15:]:
        t.start()

    for t in threads:
        t.join()

    assert errs.empty(), f"errors during rotation: {list(errs.queue)}"
