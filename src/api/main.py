"""
FastAPI application exposing read-only monitoring endpoints.

Security highlights
───────────────────
• Constant-time API-key comparison via hmac.compare_digest  
• Memory-bounded per-IP rate-limiter (TTLCache)  
• X-Forwarded-For trusted only in staging/prod behind proxy  
• Path-traversal hardening on /download  
• Docs disabled automatically in staging/prod
"""
from __future__ import annotations

import hmac
import logging
import time
from datetime import datetime
from typing import List, Literal

import fastapi
from cachetools import TTLCache
from fastapi.responses import FileResponse, JSONResponse
from starlette.requests import Request

from analysis.stats import stats_snapshot
from storage.exporters import (
    export_packets_to_csv,
    export_packets_to_json,
    export_packets_to_pcap,
)
from storage.repository import AnomalyRepository, PacketRepository  # ★ new import :contentReference[oaicite:0]{index=0}
from src.core.models import Severity
from src.settings import get_settings

from . import schemas as s

# ─────────────── Config & app ───────────────
log = logging.getLogger(__name__)
cfg = get_settings()

_DOCS = None if cfg.environment in {"staging", "prod"} else "/"
app = fastapi.FastAPI(
    title="Network-Sniffer API",
    version="1.0.0",
    docs_url=_DOCS,
    redoc_url=_DOCS,
    response_model_exclude_none=True,
)

# ─────────────── Rate-limiter ───────────────
_LIMIT = cfg.rate_limit_per_minute          # 0 ⇒ disabled
_WINDOW = 60                                # seconds
_buckets: TTLCache[str, List[float]] = TTLCache(maxsize=10_000, ttl=_WINDOW)


@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    if _LIMIT == 0:
        return await call_next(request)

    exec_ip = request.client.host or "unknown"
    if cfg.environment in {"staging", "prod"}:
        if hdr := request.headers.get("x-forwarded-for"):
            exec_ip = hdr.split(",", 1)[0].strip()

    if exec_ip == "unknown":
        return JSONResponse({"detail": "Unable to determine client IP"}, status_code=400)

    now = time.time()
    bucket = _buckets.setdefault(exec_ip, [])
    bucket[:] = [t for t in bucket if now - t < _WINDOW]

    if len(bucket) >= _LIMIT:
        return JSONResponse({"detail": "Too Many Requests"}, status_code=429)

    bucket.append(now)
    return await call_next(request)


# ─────────────── API-key auth guard ───────────────
def verify_api_key(x_api_key: str | None = fastapi.Header(None)):  # type: ignore[valid-type]
    secret = cfg.api_key.get_secret_value()
    if not secret:  # auth disabled in dev/test
        return
    if not hmac.compare_digest(secret, x_api_key or ""):
        log.warning("Failed auth attempt from client %s", x_api_key)
        raise fastapi.HTTPException(status_code=401, detail="Invalid API key")


DependsAuth = fastapi.Depends(verify_api_key)

# ─────────────── Endpoints ───────────────
@app.get("/stats", response_model=s.StatsSnapshot, dependencies=[DependsAuth])
def get_stats() -> s.StatsSnapshot:
    st = stats_snapshot()
    packets = st.total_packets
    bytes_ = st.total_bytes
    bps = st.bytes_per_sec
    # Fallback to DB-derived counters if the in-memory stats are empty
    if packets == 0 and bytes_ == 0:
        packets, bytes_ = PacketRepository.totals()
        # bps is undefined from DB; keep 0.0 for a conservative snapshot
        bps = 0.0
    return s.StatsSnapshot(
        timestamp=datetime.utcnow(),
        packets=packets,
        bytes=bytes_,
        throughput_bps=bps,
    )


@app.get("/anomalies", response_model=s.AnomalyList, dependencies=[DependsAuth])
def get_anomalies(
    limit: int = fastapi.Query(100, ge=1, le=1000),
) -> s.AnomalyList:
    rows = AnomalyRepository.list_by_severity(Severity.HIGH, limit=limit)
    items: List[s.AnomalyOut] = [
        s.AnomalyOut(
            id=a.packet_id or f"{int(a.timestamp.timestamp())}-{a.src_ip}-{a.dest_ip}",
            timestamp=a.timestamp,
            src_ip=a.src_ip,
            dest_ip=a.dest_ip,
            description=a.description,
            severity=a.severity.value,
        )
        for a in rows
    ]
    return s.AnomalyList(items=items)


@app.post(
    "/export",
    response_model=s.ExportResponse,
    dependencies=[DependsAuth],
    status_code=201,
)
def export_packets(
    fmt: Literal["pcap", "csv", "json"] = fastapi.Query(
        ..., alias="format", description="Export format"
    ),
    limit: int = fastapi.Query(
        10_000,
        ge=1,
        le=50_000,
        description="Maximum number of recent packets to include",
    ),
) -> s.ExportResponse:
    """
    Export the **most-recent** *limit* packets in the chosen *fmt*.

    If the repository is empty, HTTP 404 is returned.
    """
    packets = PacketRepository.list_recent(limit=limit)
    if not packets:
        raise fastapi.HTTPException(status_code=404, detail="No packets available")

    ts = datetime.utcnow().strftime("%Y%m%dT%H%M%S")
    exports_dir = cfg.data_dir / "exports"
    exports_dir.mkdir(exist_ok=True, mode=0o700)

    match fmt:
        case "pcap":
            tgt = exports_dir / f"capture_{ts}.pcap"
            file_path = export_packets_to_pcap(packets, tgt)
        case "csv":
            tgt = exports_dir / f"capture_{ts}.csv"
            file_path = export_packets_to_csv(packets, tgt)
        case _:
            tgt = exports_dir / f"capture_{ts}.jsonl"
            file_path = export_packets_to_json(packets, tgt)

    return s.ExportResponse(download_url=f"/download/{file_path.name}")


@app.get("/download/{filename}", dependencies=[DependsAuth])
def download_export(filename: str) -> FileResponse:
    """
    Serve previously exported files – hardened against traversal & directory access.
    """
    if "/" in filename or "\\" in filename or filename == "":
        raise fastapi.HTTPException(status_code=400, detail="Invalid filename")

    exports_dir = cfg.data_dir / "exports"
    try:
        path = (exports_dir / filename).resolve(strict=True)
    except FileNotFoundError:
        raise fastapi.HTTPException(status_code=404, detail="File not found")

    if path.is_dir() or exports_dir not in path.parents:
        raise fastapi.HTTPException(status_code=400, detail="Invalid file")

    return FileResponse(path, filename=path.name, media_type="application/octet-stream")

