#!/usr/bin/env python3
"""
Seed demo data into the Network‑Sniffer DB.

v1.2
• Redacts DB creds in logs
• Streams inserts in 10 000‑row batches (O(constant) RAM)
• Blocks DB‑URL override in staging/prod unless --force is given
• FIX: use `Severity` enum values for seeded anomalies   ⟵ NEW
"""
from __future__ import annotations

import argparse
import logging
import random
import sys
from datetime import datetime, timedelta, timezone
from itertools import islice
from typing import Iterable

from src.core.models import Anomaly, Packet, Protocol, Severity
from src.storage.repository import PacketRepository, AnomalyRepository
from src.settings import get_settings

log = logging.getLogger("seed_data")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s: %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%SZ",
)
random.seed(42)


# ─────────────────────────── helper utilities ───────────────────────────

def _mask_db_url(url: str) -> str:
    if "://" not in url or "@" not in url:
        return url
    scheme, rest = url.split("://", 1)
    creds, host = rest.split("@", 1)
    user = creds.split(":", 1)[0]
    return f"{scheme}://{user}:***@{host}"


def _chunked(iterable: Iterable, size: int) -> Iterable[list]:
    it = iter(iterable)
    while chunk := list(islice(it, size)):
        yield chunk


# ───────────────────────────── CLI parsing ──────────────────────────────

def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser("Seed the Network‑Sniffer database.")
    p.add_argument("--packets", type=int, default=1_000)
    p.add_argument("--anomalies", type=int, default=50)
    p.add_argument("--db-url")
    p.add_argument("--force", action="store_true")
    p.add_argument("--verbose", action="store_true")
    return p


# ───────────────────────────── data streams ─────────────────────────────

_TS0 = datetime.now(tz=timezone.utc) - timedelta(hours=1)


def _packet_stream(n: int) -> Iterable[Packet]:
    for i in range(n):
        yield Packet(
            timestamp=_TS0 + timedelta(milliseconds=i * 50),
            src_ip=f"10.0.{i%255}.{(i//255)%255}",
            dest_ip=f"192.168.{(i//100)%255}.{i%100}",
            src_port=1024 + (i % 50_000),
            dest_port=80 if i % 2 == 0 else 443,
            protocol=Protocol.TCP,
            payload=b"GET /seed HTTP/1.1\r\n",
        )


def _anomaly_stream(n: int) -> Iterable[Anomaly]:
    """Yield *n* synthetic anomalies using the canonical `Severity` enum."""
    for i in range(n):
        sev = Severity.MEDIUM if i % 3 else Severity.HIGH  # round‑robin variety
        yield Anomaly(
            id=f"seed-{i}",
            timestamp=_TS0 + timedelta(seconds=i * 30),
            src_ip=f"172.16.{i%255}.{(i//255)%255}",
            dest_ip="8.8.8.8",
            description="Seeded suspicious DNS tunnelling",
            severity=sev,
        )


# ──────────────────────────────── main ─────────────────────────────────

def main(argv: list[str] | None = None) -> None:  # noqa: D401
    args = _build_arg_parser().parse_args(argv)
    if getattr(args, "verbose", False):
        logging.getLogger().setLevel(logging.DEBUG)

    cfg = get_settings()
    if args.db_url:
        if cfg.environment in {"staging", "prod"} and not args.force:
            log.error("DB‑URL override blocked in staging/prod (use --force to allow)")
            sys.exit(1)
        log.info("Overriding DB URL → %s", _mask_db_url(args.db_url))
        object.__setattr__(cfg, "db_url", args.db_url)  # deliberate escape‑hatch

    pkt_repo = PacketRepository(cfg.db_url)
    ano_repo = AnomalyRepository(cfg.db_url)
    batch = 10_000

    log.info("Seeding %d packets (batch=%d)", args.packets, batch)
    for chunk in _chunked(_packet_stream(args.packets), batch):
        pkt_repo.bulk_insert(chunk, ignore_duplicates=True)

    log.info("Seeding %d anomalies (batch=%d)", args.anomalies, batch)
    for chunk in _chunked(_anomaly_stream(args.anomalies), batch):
        ano_repo.bulk_insert(chunk, ignore_duplicates=True)

    log.info("Seeding complete")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        log.warning("Seed operation interrupted by user")
        sys.exit(130)

