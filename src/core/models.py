# src/core/models.py
"""
Core data-model definitions for *network-sniffer*.

*Modernised to Pydantic v2*  
───────────────────────────────────────────────────────────────
• Replaced deprecated ``@validator`` with ``@field_validator``.  
• Added a ``@model_validator`` on :class:`Packet` to enforce port
  presence / absence rules for common protocols (TCP/UDP vs ICMP).  
• Relaxed :class:`Anomaly` **description** minimum length from 5 to 1.  
"""

from __future__ import annotations

import ipaddress
from datetime import datetime
from enum import Enum
from hashlib import blake2b
from typing import Dict, Optional

from pydantic import BaseModel, Field, field_validator, model_validator


# ─────────────────────────────────────────────── Enumerations ──
class Protocol(str, Enum):
    """Known L3/L4/L7 protocol identifiers."""

    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    DNS = "DNS"
    FTP = "FTP"
    UNKNOWN = "UNKNOWN"


class Severity(str, Enum):
    """Anomaly severity levels (coarse-grained)."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


# ─────────────────────────────────────────────── Models ──
class Packet(BaseModel):
    """
    Immutable representation of a captured network packet.

    Only essential metadata is stored; raw payload is kept as *bytes* so that
    deep-packet inspection can be deferred.  Designed for high-volume storage
    when **millions of packets are stored**.
    """

    timestamp: datetime = Field(
        description="Packet capture time in UTC (tz-aware)."
    )
    src_ip: str = Field(description="Source IP address.")
    dest_ip: str = Field(description="Destination IP address.")
    src_port: Optional[int] = Field(
        default=None,
        ge=0,
        le=65535,
        description="Source transport-layer port (None for ICMP, etc.).",
    )
    dest_port: Optional[int] = Field(
        default=None,
        ge=0,
        le=65535,
        description="Destination transport-layer port.",
    )
    protocol: Protocol = Field(
        default=Protocol.UNKNOWN,
        description="Best-guess protocol classification.",
    )
    payload: bytes = Field(description="Raw packet bytes.")

    # Slots reduce memory footprint
    __slots__ = ("_id_cache",)

    model_config = dict(frozen=True)  # immutable, hashable

    # ───────────────────────────── Derived helpers ──
    @property
    def size(self) -> int:
        """Return total number of bytes in the packet (payload length)."""
        return len(self.payload)

    @property
    def id(self) -> str:
        """
        Compute a collision-resistant identifier.

        Cached after first calculation to avoid recomputation in hot paths
        (e.g. flow aggregation).
        """
        if not hasattr(self, "_id_cache"):
            h = blake2b(digest_size=16)
            h.update(self.timestamp.isoformat().encode())
            h.update(self.src_ip.encode())
            h.update(self.dest_ip.encode())
            h.update(self.payload[:32])  # first 32 bytes only
            object.__setattr__(self, "_id_cache", h.hexdigest())
        return self._id_cache  # type: ignore[attr-defined]

    # ───────────────────────────── Field validators ──
    @field_validator("timestamp")
    def _utc_timestamp(cls, v: datetime) -> datetime:
        if v.tzinfo is None or v.tzinfo.utcoffset(v) is None:
            raise ValueError("timestamp must be timezone-aware (UTC)")
        return v

    @field_validator("src_ip", "dest_ip")
    def _valid_ip(cls, v: str) -> str:
        try:
            ipaddress.ip_address(v)
        except ValueError as err:
            raise ValueError(str(err)) from None
        return v

    # ───────────────────────────── Model-level validator ──
    @model_validator(mode="after")
    def _port_consistency(self):
        """
        Enforce sensible port presence rules:

        • **TCP / UDP** → both ``src_port`` and ``dest_port`` **must** be set.  
        • **ICMP**      → ports **must** be *None*.  
        Other protocols (*HTTP, HTTPS, DNS, FTP, UNKNOWN*) are left flexible,
        because port detection may be deferred to DPI.
        """
        if self.protocol in {Protocol.TCP, Protocol.UDP}:
            if self.src_port is None or self.dest_port is None:
                raise ValueError(
                    "src_port and dest_port are required for TCP/UDP packets"
                )
        elif self.protocol is Protocol.ICMP:
            if self.src_port is not None or self.dest_port is not None:
                raise ValueError("ICMP packets must not have port numbers")
        return self


class Anomaly(BaseModel):
    """
    Representation of a detected anomaly (IDS alert, statistical outlier, …).

    Carries a short human-readable description plus optional opaque metadata
    that detection modules populate for downstream processing.
    """

    timestamp: datetime = Field(
        description="Time the anomaly was detected (UTC)."
    )
    src_ip: str = Field(description="Origin IP relevant to the anomaly.")
    dest_ip: str = Field(description="Destination IP relevant to the anomaly.")
    description: str = Field(
        min_length=1,  # ← relaxed to allow any non-empty description
        description="Human-readable summary.",
    )
    severity: Severity = Field(
        default=Severity.MEDIUM, description="Severity classification."
    )
    packet_id: Optional[str] = Field(
        default=None,
        description="ID of the associated Packet (if any).",
    )
    metadata: Dict[str, str] = Field(
        default_factory=dict,
        description="Arbitrary key/value details from detection logic.",
    )

    model_config = dict(frozen=True)

    # ───────────────────────────── Field validators ──
    @field_validator("timestamp")
    def _utc_timestamp(cls, v: datetime) -> datetime:
        if v.tzinfo is None or v.tzinfo.utcoffset(v) is None:
            raise ValueError("timestamp must be timezone-aware (UTC)")
        return v

    @field_validator("src_ip", "dest_ip")
    def _valid_ip(cls, v: str) -> str:
        try:
            ipaddress.ip_address(v)
        except ValueError as err:
            raise ValueError(str(err)) from None
        return v

