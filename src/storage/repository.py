# src/storage/repository.py
"""
Repository layer with encryption, deduplication, and size limits.

This version adds **per-thread schema bootstrap** so SQLite tables are created
for the current connection before any session use. That fixes
`sqlite3.OperationalError: no such table: packets` during live capture.
"""

from __future__ import annotations

import json
import logging
import threading
from contextlib import contextmanager
from datetime import datetime, timezone, timedelta
from functools import lru_cache
from hashlib import blake2b
from typing import Generator, List, Optional

from cryptography.fernet import Fernet, InvalidToken  # type: ignore
from sqlalchemy import BLOB, DateTime, Index, String, UniqueConstraint, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Mapped, Session, mapped_column


# Shared DB bootstrap/pooling (thread-safe)
from .database import Base, init_db, session_scope as _db_session_scope
from src.core.models import Anomaly, Packet, Protocol, Severity
from src.settings import Environment, get_settings

log = logging.getLogger(__name__)


# ─────────────────────────── custom errors ──────────────────────────
class DecryptionError(RuntimeError):
    """Raised when a ciphertext cannot be decrypted with the current key."""


# ───────────────────────── Fernet singleton ─────────────────────────
@lru_cache(maxsize=1)
def _fernet() -> Optional[Fernet]:
    key = get_settings().encryption_key.get_secret_value()
    if not key:
        # In secure envs we require encryption; in dev/test allow plaintext
        if get_settings().environment in {Environment.STAGING, Environment.PROD}:
            raise RuntimeError("Encryption key missing in secure environment!")
        return None
    return Fernet(key.encode())


# ─────────────────────── encryption helpers ────────────────────────
_DEF_OVERHEAD = 48  # Fernet envelope overhead (approx.)


def _enc(data: bytes, max_plain: int) -> bytes:
    cipher = _fernet()
    enc = cipher.encrypt(data) if cipher else data
    # allow 50% headroom + envelope overhead
    max_cipher = int(max_plain * 1.5) + _DEF_OVERHEAD
    if len(enc) > max_cipher:
        raise ValueError("ciphertext exceeds permitted length")
    return enc


def _dec(data: bytes) -> bytes:
    cipher = _fernet()
    if not cipher:
        return data
    try:
        return cipher.decrypt(data)
    except InvalidToken as exc:
        raise DecryptionError("ciphertext cannot be decrypted") from exc


# ───────────────────────── size guards ─────────────────────────────
def _bounded_payload(data: bytes) -> bytes:
    if len(data) > get_settings().max_payload_bytes:
        raise ValueError("payload exceeds allowed size")
    return data


def _bounded_metadata(meta: dict | None) -> bytes:
    meta = meta or {}
    raw = json.dumps(meta, ensure_ascii=False)
    # measure UTF-8 bytes, not Python characters
    if len(raw.encode("utf-8")) > get_settings().max_metadata_bytes:
        raise ValueError("metadata exceeds allowed size")
    return raw.encode("utf-8")


# ─────────────────────── per-thread DB bootstrap ───────────────────
_thread_local = threading.local()


def _ensure_db_initialized_for_thread() -> None:
    """
    Idempotently create tables for the current thread’s connection.

    Cheap no-op on non-SQLite backends; essential for SQLite + threads.
    """
    if getattr(_thread_local, "inited", False):
        return
    init_db()  # uses shared engine from storage.database (create_all is idempotent)
    _thread_local.inited = True  # type: ignore[attr-defined]


@contextmanager
def _session_scope() -> Generator[Session, None, None]:
    _ensure_db_initialized_for_thread()
    with _db_session_scope() as s:
        yield s


# ───────────────────────────── ORM models ──────────────────────────
class ORMPacket(Base):
    __tablename__ = "packets"

    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )
    src_ip: Mapped[str] = mapped_column(String(45), index=True)
    dest_ip: Mapped[str] = mapped_column(String(45), index=True)
    src_port: Mapped[Optional[int]]
    dest_port: Mapped[Optional[int]]
    protocol: Mapped[str] = mapped_column(String(16), index=True)
    payload: Mapped[bytes] = mapped_column(BLOB)

    __table_args__ = (
        Index("ix_flow", "src_ip", "dest_ip", "src_port", "dest_port"),
    )


class ORMAnomaly(Base):
    __tablename__ = "anomalies"
    __table_args__ = (
        UniqueConstraint("hash_id", name="uq_anomaly_hash"),
        Index("ix_severity_ts", "severity", "timestamp"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    hash_id: Mapped[str] = mapped_column(String(32), nullable=False)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), index=True
    )
    src_ip: Mapped[str]
    dest_ip: Mapped[str]
    description: Mapped[str] = mapped_column(String(512))
    severity: Mapped[str] = mapped_column(String(16))
    packet_id: Mapped[Optional[str]] = mapped_column(String(32))
    metadata_json: Mapped[bytes] = mapped_column(BLOB, default=b"{}")


# ─────────────────────────── helpers & hashes ───────────────────────
def _anomaly_hash(a: Anomaly) -> str:
    """32-hex digest dedup key with per-second granularity."""
    h = blake2b(digest_size=16)
    h.update(a.src_ip.encode())
    h.update(a.dest_ip.encode())
    h.update(a.description.encode())
    # include severity to avoid collapsing different severities
    sev = a.severity.value if isinstance(a.severity, Severity) else str(a.severity)
    h.update(sev.encode())
    sec = int(a.timestamp.replace(microsecond=0, tzinfo=timezone.utc).timestamp())
    h.update(sec.to_bytes(8, "little"))
    return h.hexdigest()


def _packet_to_orm(p: Packet) -> ORMPacket:
    return ORMPacket(
        id=p.id,
        timestamp=p.timestamp,  # capture timestamp (tz-aware enforced by model)
        src_ip=p.src_ip,
        dest_ip=p.dest_ip,
        src_port=p.src_port,
        dest_port=p.dest_port,
        protocol=p.protocol.value if isinstance(p.protocol, Protocol) else str(p.protocol),
        payload=_enc(_bounded_payload(p.payload), get_settings().max_payload_bytes),
    )


def _proto_from_db(value: str) -> Protocol:
    # Try value-based first (e.g., "TCP"), then name-based ("TCP"), else UNKNOWN
    try:
        return Protocol(value)  # matches Enum value
    except Exception:
        try:
            return Protocol[value]  # matches Enum name
        except Exception:
            return Protocol.UNKNOWN


def _orm_to_packet(row: ORMPacket) -> Packet:
    ts = row.timestamp
    if ts.tzinfo is None or ts.tzinfo.utcoffset(ts) is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return Packet(
        id=row.id,
        timestamp=ts,
        src_ip=row.src_ip,
        dest_ip=row.dest_ip,
        src_port=row.src_port,
        dest_port=row.dest_port,
        protocol=_proto_from_db(row.protocol),
        payload=_dec(row.payload),
    )


def _anomaly_to_orm(a: Anomaly) -> ORMAnomaly:
    return ORMAnomaly(
        hash_id=_anomaly_hash(a),
        timestamp=a.timestamp,
        src_ip=a.src_ip,
        dest_ip=a.dest_ip,
        description=a.description,
        severity=a.severity.value if isinstance(a.severity, Severity) else str(a.severity),
        packet_id=a.packet_id,
        metadata_json=_enc(_bounded_metadata(a.metadata), get_settings().max_metadata_bytes),
    )


def _orm_to_anomaly(row: ORMAnomaly) -> Anomaly:
    try:
        meta = json.loads(_dec(row.metadata_json).decode("utf-8"))
    except (ValueError, DecryptionError):
        log.warning("Anomaly row %s contains undecodable metadata", row.id)
        meta = {}
    ts = row.timestamp
    if ts.tzinfo is None or ts.tzinfo.utcoffset(ts) is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return Anomaly(
        id=row.id,
        timestamp=ts,
        src_ip=row.src_ip,
        dest_ip=row.dest_ip,
        description=row.description,
        severity=Severity(row.severity),
        packet_id=row.packet_id,
        metadata=meta,
    )


# ───────────────────────── public repositories ─────────────────────
class PacketRepository:
    @staticmethod
    def add(packet: Packet) -> None:
        with _session_scope() as s:
            try:
                s.add(_packet_to_orm(packet))
                # Force INSERT now to surface IntegrityError inside this context
                s.flush()
            except IntegrityError:
                s.rollback()  # duplicate PK etc. → ignore silently

    @staticmethod
    def get_by_id(pid: str) -> Optional[Packet]:
        with _session_scope() as s:
            row = s.get(ORMPacket, pid)
            return _orm_to_packet(row) if row else None

    @staticmethod
    def list_recent(limit: int = 100) -> List[Packet]:
        with _session_scope() as s:
            stmt = select(ORMPacket).order_by(ORMPacket.timestamp.desc()).limit(limit)
            return [_orm_to_packet(r) for r in s.scalars(stmt).all()]

    @staticmethod
    def totals() -> tuple[int, int]:
        """
        Return (packet_count, total_bytes) from the DB.
        Uses SQL LENGTH(payload) to avoid loading rows.
        """
        with _session_scope() as s:
            count = s.scalar(select(func.count()).select_from(ORMPacket)) or 0
            total_bytes = s.scalar(select(func.sum(func.length(ORMPacket.payload))).select_from(ORMPacket)) or 0
            return int(count), int(total_bytes)

class AnomalyRepository:
    @staticmethod
    def add(anomaly: Anomaly) -> bool:
        """
        Insert anomaly unless another with the **same per-second hash**
        already exists (also robust to races via UNIQUE constraint).
        Returns True if inserted, False if skipped.
        """
        # Size-cap validation
        _bounded_metadata(anomaly.metadata)

        row = _anomaly_to_orm(anomaly)
        with _session_scope() as s:
            # Fast-path check
            exists = s.scalar(
                select(ORMAnomaly.id).where(ORMAnomaly.hash_id == row.hash_id).limit(1)
            )
            if exists:
                return False
            try:
                s.add(row)
                s.flush()  # let UNIQUE constraint fire here if racing
                return True
            except IntegrityError:
                s.rollback()
                return False

    @staticmethod
    def list_by_severity(
        severity: Severity, *, since: Optional[datetime] = None, limit: int = 100
    ) -> List[Anomaly]:
        with _session_scope() as s:
            stmt = select(ORMAnomaly).where(ORMAnomaly.severity == severity.value)
            if since:
                stmt = stmt.where(ORMAnomaly.timestamp >= since)
            stmt = stmt.order_by(ORMAnomaly.timestamp.desc()).limit(limit)
            return [_orm_to_anomaly(r) for r in s.scalars(stmt).all()]

    @staticmethod
    def recent_count(since: Optional[datetime] = None) -> int:
        with _session_scope() as s:
            stmt = select(func.count()).select_from(ORMAnomaly)
            if since:
                stmt = stmt.where(ORMAnomaly.timestamp >= since)
            return int(s.scalar(stmt) or 0)


