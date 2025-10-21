"""
Statistical anomaly-detection (analysis layer) – hardened v4
===========================================================

Implements all *best-practice* recommendations:

* Guard debug logging with ``log.isEnabledFor`` to avoid disk floods.
* One-time INFO banner prints enforced caps so operators can audit config.
* Adds overflow-resilience: if running totals exceed 2 ** 63 − 1 (signed 64-bit
  for parity with many telemetry back-ends) the window is automatically reset.
* Public API unchanged.
"""
from __future__ import annotations

import logging
import math
import sys
import threading
from collections import deque
from datetime import datetime, timezone
from typing import Deque, List

from src.core.models import Anomaly, Packet, Severity
from src.settings import get_settings

log = logging.getLogger(__name__)

# ──────────────────────────── hard caps ─────────────────────────────
MAX_WINDOW: int = 50_000            # upper-bound for sliding window
MAX_PKT_SIZE: int = 16_384          # 16 KiB – contribution clamp
_SOFT_INT_LIMIT: int = 2**63 - 1    # reset aggregates before this is exceeded

# ───────────────────────── helper utilities ─────────────────────────
def _build_anomaly(packet: Packet, *, description: str, severity: Severity) -> Anomaly:
    """Create an :class:`~src.core.models.Anomaly` linked to *packet*."""
    return Anomaly(
        timestamp=datetime.now(tz=timezone.utc),
        src_ip=packet.src_ip,
        dest_ip=packet.dest_ip,
        description=description,
        severity=severity,
        packet_id=packet.id,
        metadata={"detector": "stat_size_zscore"},
    )


# ───────────────────────── AnomalyDetector ──────────────────────────
class AnomalyDetector:
    """
    Sliding-window z-score detector **with security & durability guards**.
    """

    __slots__ = (
        "_sizes",
        "_sum",
        "_sum_sq",
        "_lock",
        "_min",
        "_window",
        "_z",
        "_max_pkt",
    )

    def __init__(
        self,
        *,
        window: int,
        min_history: int,
        z_threshold: float,
        max_pkt_size: int = MAX_PKT_SIZE,
    ) -> None:
        # ─── parameter validation ──────────────────────────────────
        if not (1 <= window <= MAX_WINDOW):
            raise ValueError(f"window must be 1…{MAX_WINDOW}")
        if not (1 <= min_history <= window):
            raise ValueError("min_history must be in 1…window")
        if not (0 < z_threshold <= 50):
            raise ValueError("z_threshold must be 0 < z_threshold ≤ 50")
        if max_pkt_size <= 0:
            raise ValueError("max_pkt_size must be positive")

        self._sizes: Deque[int] = deque(maxlen=window)
        self._sum: int = 0
        self._sum_sq: int = 0
        self._lock = threading.RLock()
        self._min = min_history
        self._window = window
        self._z = z_threshold
        self._max_pkt = max_pkt_size

    # ───────────────────────── public API ──────────────────────────
    def detect(self, packet: Packet) -> List[Anomaly]:
        """
        Inspect *packet* and return a list containing **0 or 1** anomalies.
        """
        actual_size = len(packet.payload)
        size = min(actual_size, self._max_pkt)  # poisoning mitigation
        findings: List[Anomaly] = []

        with self._lock:
            self._prune_if_overflow()

            count = len(self._sizes)
            if count >= self._min:
                mean, stdev = self._mean_stdev(count)
                threshold = mean + (self._z * stdev) if stdev else mean * 2
                if size > threshold:
                    if log.isEnabledFor(logging.DEBUG):
                        log.debug(
                            "Anomaly: size=%d (clamped=%d) μ=%.1f σ=%.1f thr=%.1f",
                            actual_size,
                            size,
                            mean,
                            stdev,
                            threshold,
                        )
                    findings.append(
                        Anomaly(
                            timestamp=datetime.now(tz=timezone.utc),
                            src_ip=packet.src_ip,
                            dest_ip=packet.dest_ip,
                            description="Payload-size outlier detected.",
                            severity=Severity.HIGH
                            if stdev and (size - mean) > 10 * stdev
                            else Severity.MEDIUM,
                        )
                    )

            # BEGIN skip-huge — do **not** skew rolling statistics
            if actual_size > self._max_pkt:
                return findings
            # END skip-huge

            # ---- update aggregates (O(1)) -------------------------
            if count == self._window:
                oldest = self._sizes[0]
                self._sum -= oldest
                self._sum_sq -= oldest * oldest

            self._sizes.append(size)
            self._sum += size
            self._sum_sq += size * size

        return findings

    def reset(self) -> None:
        """Clear rolling statistics — **testing helper**."""
        with self._lock:
            self._sizes.clear()
            self._sum = 0
            self._sum_sq = 0

    # ─────────────────────── internal helpers ──────────────────────
    def _mean_stdev(self, count: int) -> tuple[float, float]:
        mean = self._sum / count
        var = max((self._sum_sq - (self._sum * self._sum) / count) / (count - 1), 0.0)
        return mean, math.sqrt(var)

    def _prune_if_overflow(self) -> None:
        """
        Reset aggregates if they approach the soft 64-bit limit.

        Python `int` is unbounded, but many observability back-ends expect
        signed 64-bit values.  This guard avoids silently overflowing those.
        """
        if self._sum_sq > _SOFT_INT_LIMIT:
            log.warning(
                "AnomalyDetector aggregates exceeded soft limit – statistics reset."
            )
            self._sizes.clear()
            self._sum = 0
            self._sum_sq = 0


# ────────── default singleton & operator audit banner ───────────────
_cfg = get_settings()
_DEFAULT_DETECTOR = AnomalyDetector(
    window=int(getattr(_cfg, "ad_window", 1_000)),
    min_history=30,
    z_threshold=float(getattr(_cfg, "ad_z_threshold", 1)),
)

# One-time configuration banner
log.info(
    "AnomalyDetector activated: window=%d, max_pkt_size=%d, z_threshold=%.2f",
    _DEFAULT_DETECTOR._window,
    _DEFAULT_DETECTOR._max_pkt,
    _DEFAULT_DETECTOR._z,
)

# ──────────────────── module-level compatibility API ─────────────────
def detect_anomalies(packet: Packet) -> List[Anomaly]:  # noqa: D401
    """Delegate to module-singleton detector."""
    return _DEFAULT_DETECTOR.detect(packet)


def reset_state() -> None:
    """Reset the singleton’s statistics (used by test-suite)."""
    _DEFAULT_DETECTOR.reset()


__all__: List[str] = [
    "AnomalyDetector",
    "detect_anomalies",
    "reset_state",
    "MAX_WINDOW",
    "MAX_PKT_SIZE",
]
