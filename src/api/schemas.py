"""
Pydantic request / response schemas for the public HTTP API.
"""
from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, Field

from src.core.models import Protocol


# ─────────── Traffic stats ───────────
class StatsSnapshot(BaseModel):
    timestamp: datetime = Field(..., description="Snapshot time (UTC)")
    packets: int = Field(..., ge=0)
    bytes: int = Field(..., ge=0)
    throughput_bps: float = Field(..., ge=0)


# ─────────── Anomaly reporting ───────────
class AnomalyOut(BaseModel):
    id: str
    timestamp: datetime
    src_ip: str
    dest_ip: str
    description: str
    severity: str


class AnomalyList(BaseModel):
    items: List[AnomalyOut]
    next_cursor: Optional[str] = None


# ─────────── On-demand export ───────────
class ExportResponse(BaseModel):
    download_url: str
