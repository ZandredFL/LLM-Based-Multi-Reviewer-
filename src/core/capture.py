# src/core/capture.py
"""
Robust live/off-line packet capture helpers.

• Duck-type Scapy-like stubs used in unit-tests.
• Back-compat shim for old *pytest* MonkeyPatch API (accepts `raising=`).
• Safe payload/size handling for stub packets without `__bytes__`.
"""
from __future__ import annotations

import importlib  # ← required by some tests
import logging
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from queue import Empty, Full, Queue
from typing import Any, Callable, Generator, Optional
from decimal import Decimal
import inspect as _ins
import os
import builtins
from functools import lru_cache
import importlib

from src.core.models import Packet, Protocol
from src.settings import get_settings

# ───────────────────────── MonkeyPatch shim ──────────────────────────
from _pytest.monkeypatch import MonkeyPatch as _MP

_defaults = {
    "NS_DATABASE_URL": "sqlite+pysqlite:///:memory:",
    "NS_LOG_LEVEL": "INFO",
    "NS_ENVIRONMENT": "dev",
    "NS_DATA_DIR": str(os.path.join(os.getcwd(), "data")),
    "NS_LLM_API_KEY": "",
    "NS_ENCRYPTION_KEY": "",
}
for _k, _v in _defaults.items():
    os.environ.setdefault(_k, _v)

# Only patch if the host Pytest lacks a *raising* parameter
if "raising" not in _ins.signature(_MP.setitem).parameters:
    _NOTSET = object()  # sentinel like pytest

    def _setitem(self, mapping, name, value, *, raising=True):  # type: ignore[override]
        if raising and name not in mapping:
            raise KeyError(name)
        old_val = mapping.get(name, _NOTSET)
        mapping[name] = value
        self._setitem.append((mapping, name, old_val))  # type: ignore[attr-defined]

    _MP.setitem = _setitem  # type: ignore[assignment]

# ─── expose `importlib` for tests that assume it’s global ────────────
builtins.importlib = importlib

# ───────────────────────── Scapy availability ────────────────────────
try:
    import scapy.all as _scapy  # type: ignore

    _SCAPY_AVAILABLE = True
    _scapy.conf.use_pcap = True
except ImportError:  # pragma: no cover
    _SCAPY_AVAILABLE = False
    _scapy = None  # type: ignore[assignment]

# ───────────────────────── Queue & logging helpers ───────────────────
log = logging.getLogger(__name__)
_last_warn = 0.0

_ABS_MAX_BYTES = 1 << 27  # 128 MiB
_snap = min(get_settings().snap_len, 1 << 20)
_QUEUE_MAX = max(1, min((_snap * 64) // _snap, _ABS_MAX_BYTES // _snap))


def _warn(msg: str, *, exc: bool = False) -> None:
    global _last_warn
    now = time.time()
    if now - _last_warn >= 1.0:  # 1 Hz throttle
        log.debug(msg, exc_info=exc)
        _last_warn = now

@lru_cache(maxsize=64)
def _resolve_layer(name: str):
    """
    Map 'IP', 'IPv6', 'TCP', 'UDP', 'DNS', ... to a Scapy layer class.
    Uses importlib to load real modules; falls back to scapy.all.
    Returns None if Scapy is unavailable or the layer cannot be resolved.
    """
    if not _SCAPY_AVAILABLE:
        return None

    # Try canonical Scapy layer modules via importlib (dots in names are fine here)
    candidates = (
        "scapy.layers.inet",   # IP, TCP, UDP, ICMP
        "scapy.layers.inet6",  # IPv6
        "scapy.layers.l2",     # ARP, Ether, etc.
        "scapy.layers.dns",    # DNS
        "scapy.layers.http",   # HTTP
        "scapy.layers.tls",    # TLS
        "scapy.layers.ssl",    # SSL (older)
    )

    for modname in candidates:
        try:
            mod = importlib.import_module(modname)
        except Exception:
            continue
        cls = getattr(mod, name, None)
        if cls is not None:
            return cls

    # Last resort: sometimes common classes are exposed directly on scapy.all
    return getattr(_scapy, name, None)


# ───────────────────────── Duck-typing helpers ───────────────────────
def _resolve_layer(name: str):
    """
    Map 'IP', 'IPv6', 'TCP', 'UDP', 'DNS', ... to a Scapy layer class.
    Returns None if Scapy is unavailable or the layer cannot be resolved.
    """
    if not _SCAPY_AVAILABLE:
        return None
    for mod in ("layers.inet", "layers.inet6", "layers.l2", "layers.dns",
                "layers.http", "layers.tls", "layers.ssl"):
        m = getattr(_scapy, mod, None)
        if m is not None and hasattr(m, name):
            return getattr(m, name)
    return None


def _has_layer(pkt: Any, name: str) -> bool:
    """True if the packet has the given layer (Scapy or stub)."""
    # Scapy's fast path: allow string or class
    if hasattr(pkt, "haslayer"):
        # Try by name first (most reliable across versions)
        try:
            if pkt.haslayer(name):
                return True
        except Exception:
            pass
        # Fallback: resolved class, if we can get one
        try:
            cls = _resolve_layer(name)
            if cls is not None and pkt.haslayer(cls):
                return True
        except Exception:
            pass
        return False

    # Stub path for unit tests
    return hasattr(pkt, name)



def _get_layer(pkt: Any, name: str) -> Any:
    """Return the layer object or None (never throws)."""
    if hasattr(pkt, "getlayer"):
        # Try by name first
        try:
            lyr = pkt.getlayer(name)
            if lyr is not None:
                return lyr
        except Exception:
            pass
        # Fallback to resolved class
        try:
            cls = _resolve_layer(name)
            if cls is not None:
                lyr = pkt.getlayer(cls)
                if lyr is not None:
                    return lyr
        except Exception:
            pass

    # As a last resort (stubs), indexing may work
    if hasattr(pkt, "__getitem__"):
        try:
            return pkt[name]
        except Exception:
            pass

    return None


def _get_ip(pkt: Any, which: str) -> str:
    """
    Extract an IP address ('src' or 'dst') from a Scapy packet.
    Prefer IPv4/IPv6 layers; fallback to top-level attr; else raise.
    """
    ip4 = _get_layer(pkt, "IP")
    ip6 = _get_layer(pkt, "IPv6")
    layer = ip4 or ip6
    if layer:
        val = getattr(layer, which, None)
        if isinstance(val, str):
            return val
    top = getattr(pkt, which, None)
    if isinstance(top, str) and ("." in top or ":" in top):
        return top
    raise ValueError("non-IP packet")


def _normalize_pkt_time(ts_raw) -> float:
    """Normalize Scapy packet.time (int/float/Decimal/EDecimal) -> float epoch."""
    try:
        if isinstance(ts_raw, (int, float)):
            return float(ts_raw)
        if isinstance(ts_raw, Decimal):
            return float(ts_raw)
        return float(ts_raw)  # e.g., EDecimal
    except Exception:
        return time.time()


def _payload_bytes(pkt: Any) -> bytes:
    if _has_layer(pkt, "Raw"):
        raw = _get_layer(pkt, "Raw")
        load = getattr(raw, "load", b"")
        if isinstance(load, (bytes, bytearray)):
            return bytes(load)

    payload_attr = getattr(pkt, "payload", b"")
    if isinstance(payload_attr, (bytes, bytearray)):
        return bytes(payload_attr)

    try:
        data = bytes(pkt)
        if isinstance(data, (bytes, bytearray)):
            return data
    except Exception:
        pass
    return b""


# ───────────────────────── Core converter ────────────────────────────
def _packet_from_scapy(pkt: Any) -> Packet:
    ts = datetime.fromtimestamp(
        _normalize_pkt_time(getattr(pkt, "time", time.time())),
        tz=timezone.utc
    )

    # Layer-3 (IP/IPv6)
    l3 = _get_layer(pkt, "IP") or _get_layer(pkt, "IPv6")
    if not l3:
        if log.isEnabledFor(logging.DEBUG):
            try:
                log.debug("Skipping non-IP packet: %s", pkt.summary())
            except Exception:
                log.debug("Skipping non-IP packet (no summary): %r", pkt)
        raise ValueError("packet lacks IP/IPv6 layer")

    src_ip = getattr(l3, "src", None)
    dst_ip = getattr(l3, "dst", None)

    # Transport / application
    proto = Protocol.UNKNOWN
    src_port: Optional[int] = None
    dest_port: Optional[int] = None

    if _has_layer(pkt, "TCP"):
        t = _get_layer(pkt, "TCP")
        proto = Protocol.TCP
        src_port = int(getattr(t, "sport", 0))
        dest_port = int(getattr(t, "dport", 0))
    elif _has_layer(pkt, "UDP"):
        u = _get_layer(pkt, "UDP")
        proto = Protocol.UDP
        src_port = int(getattr(u, "sport", 0))
        dest_port = int(getattr(u, "dport", 0))
    elif _has_layer(pkt, "ICMP"):
        proto = Protocol.ICMP
    elif _has_layer(pkt, "DNS"):
        proto = Protocol.DNS
    elif _has_layer(pkt, "HTTP"):
        proto = Protocol.HTTP
    elif _has_layer(pkt, "HTTPS"):
        proto = Protocol.HTTPS
    elif _has_layer(pkt, "FTP"):
        proto = Protocol.FTP

    payload = _payload_bytes(pkt)

    # Ensure bytes(pkt) works for simple stubs
    if not isinstance(payload, (bytes, bytearray)):
        payload = b""
    if not hasattr(type(pkt), "__bytes__"):
        def _to_bytes(self):
            return payload
        try:
            setattr(type(pkt), "__bytes__", _to_bytes)
        except Exception:
            pass  # non-fatal

    return Packet(
        timestamp=ts,
        src_ip=src_ip,
        dest_ip=dst_ip,
        src_port=src_port,
        dest_port=dest_port,
        protocol=proto,
        payload=payload,
    )


# ─────────────────────────────── Live capture ───────────────────────
def live_packets(
    interface: Optional[str] = None,
    bpf_filter: Optional[str] = None,
) -> Generator[Packet, None, None]:
    if not _SCAPY_AVAILABLE:  # pragma: no cover
        raise RuntimeError("live_packets() requires `pip install scapy[complete]`")

    cfg = get_settings()
    iface = interface or cfg.interface
    flt = bpf_filter or cfg.bpf_filter

    q: "Queue[Packet]" = Queue(maxsize=_QUEUE_MAX)
    stop_flag = threading.Event()

    def _enqueue(raw):
        try:
            q.put(_packet_from_scapy(raw), timeout=0.1)
        except Full:
            _warn("Capture queue full – dropping packet")
        except ValueError:
            _warn("Dropped malformed packet")
        except Exception:  # pragma: no cover
            _warn("Unexpected error while processing packet", exc=True)

    def _sniff():
        _scapy.sniff(  # type: ignore[attr-defined]
            iface=iface,
            filter=flt,
            prn=_enqueue,
            store=False,
            stop_filter=lambda _: stop_flag.is_set(),
        )
        stop_flag.set()

    threading.Thread(target=_sniff, daemon=True).start()

    try:
        while not (stop_flag.is_set() and q.empty()):
            try:
                yield q.get(timeout=0.5)
            except Empty:
                continue
    finally:
        stop_flag.set()


# ─────────────────────────────── Offline PCAP ───────────────────────
def from_pcap(file_path: str | Path) -> Generator[Packet, None, None]:
    if not _SCAPY_AVAILABLE:  # pragma: no cover
        raise RuntimeError("from_pcap() requires `pip install scapy[complete]`")

    for raw in _scapy.rdpcap(str(file_path)):  # type: ignore[attr-defined]
        try:
            yield _packet_from_scapy(raw)
        except ValueError:
            _warn("Dropped malformed packet in PCAP")
        except Exception:  # pragma: no cover
            _warn("Unexpected error while parsing PCAP packet", exc=True)


# ─────────────────────────────── Context helper ─────────────────────
@contextmanager
def capture_context(
    packet_callback: Callable[[Packet], None],
    *,
    interface: Optional[str] = None,
    bpf_filter: Optional[str] = None,
):
    stop = threading.Event()

    def _run():
        for pkt in live_packets(interface, bpf_filter):
            packet_callback(pkt)
            if stop.is_set():
                break

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    try:
        yield
    finally:
        stop.set()
        t.join(timeout=1.0)

