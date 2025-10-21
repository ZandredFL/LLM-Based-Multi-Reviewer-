"""
Database bootstrap & helpers (v5) – race-safe engine rotation +
SQLite multi-thread fix.
"""
from __future__ import annotations

import logging
import threading
import time
from contextlib import contextmanager
from functools import lru_cache
from typing import Generator

from sqlalchemy import Engine, MetaData, create_engine, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import DeclarativeBase, Session, mapped_column, sessionmaker
from sqlalchemy.pool import QueuePool, StaticPool

from src.settings import get_settings

log = logging.getLogger(__name__)

# ─────────── Naming convention ───────────
NAMING_CONVENTION = {
    "pk": "pk_%(table_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "ix": "ix_%(table_name)s_%(column_0_name)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
}

metadata = MetaData(naming_convention=NAMING_CONVENTION)


class Base(DeclarativeBase):
    metadata = metadata


# ─────────── Engine builders ───────────
def _build_engine() -> Engine:
    s = get_settings()
    url = s.database_url
    kw: dict = {"future": True, "pool_pre_ping": True}

    if url.startswith("sqlite"):
        kw["connect_args"] = {"check_same_thread": False}  # allow threads
        if ":memory:" in url:
            kw["poolclass"] = StaticPool
        else:
            kw.update(
                poolclass=QueuePool,
                pool_size=s.db_pool_size,
                max_overflow=s.db_max_overflow,
                pool_timeout=s.db_pool_timeout,
            )
    else:
        kw.update(
            pool_size=s.db_pool_size,
            max_overflow=s.db_max_overflow,
            pool_timeout=s.db_pool_timeout,
        )

    eng = create_engine(url, **kw)
    log.debug(
        "DB engine created | scheme=%s pool=%s/%s",
        url.split("://", 1)[0],
        kw.get("pool_size", "N/A"),
        kw.get("max_overflow", "N/A"),
        extra={"component": "db-layer"},
    )
    return eng


@lru_cache(maxsize=1)
def get_engine() -> Engine:
    return _build_engine()


@lru_cache(maxsize=1)
def get_session_maker() -> sessionmaker[Session]:
    return sessionmaker(bind=get_engine(), expire_on_commit=False, future=True)


# ─────────── Engine reset (race-safe) ───────────
_engine_lock = threading.Lock()


def reset_engine() -> None:
    with _engine_lock:
        old = get_engine()
        get_engine.cache_clear()  # type: ignore[attr-defined]
        get_session_maker.cache_clear()  # type: ignore[attr-defined]
        new = get_engine()
        get_session_maker()

        # Graceful drain of old pool
        waited = 0.0
        while hasattr(old.pool, "checkedout") and old.pool.checkedout() and waited < 5.0:
            time.sleep(0.1)
            waited += 0.1
        old.dispose()
        log.debug("Old DB engine disposed", extra={"component": "db-layer"})


# ─────────── Session context mgr ───────────
@contextmanager
def session_scope() -> Generator[Session, None, None]:
    s: Session = get_session_maker()()
    try:
        yield s
        s.commit()
    except Exception:  # noqa: BLE001
        s.rollback()
        raise
    finally:
        s.close()


# ─────────── Utilities ───────────
def init_db() -> None:
    Base.metadata.create_all(get_engine())


def health_check(timeout: float | None = None) -> bool:
    timeout = timeout or 2.0
    try:
        with get_engine().connect() as conn:
            conn.execute(
                text("/* sniffer health-probe */ SELECT 1"),
                execution_options={"timeout": timeout},
            )
        return True
    except SQLAlchemyError as exc:
        log.warning("DB health-check failed: %s", exc, extra={"component": "db-layer"})
        return False


__all__ = [
    "Base",
    "metadata",
    "mapped_column",
    "get_engine",
    "get_session_maker",
    "session_scope",
    "init_db",
    "health_check",
    "reset_engine",
]
