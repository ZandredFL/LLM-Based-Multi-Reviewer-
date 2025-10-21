# scripts/run_sniffer.py
#!/usr/bin/env python3
"""
run_sniffer.py — launch the Network-Sniffer capture pipeline.

Features
--------
* Live capture or offline PCAP replay (--pcap).
* Optional interface/BPF overrides in dev.
* Rotating file logging (--log-file).
* Stats snapshot on shutdown (--stats-out).
* Optional live stats handler (--enable-stats).
* Robust shutdown via:
  - Ctrl+C (SIGINT),
  - SIGTERM/SIGQUIT/SIGUSR1,
  - **interactive quit key**: press 'q' + Enter by default (configurable with --quit-key).
"""

from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import threading
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import List

from src.analysis.anomaly_detection import detect_anomalies
from src.analysis.dpi import deep_packet_inspect
from src.analysis.stats import stats_snapshot
from src.core.dispatcher import dispatch as dispatch_packet
from src.core.dispatcher import register_handler
from src.core.models import Packet, Protocol
from src.core.parser import parse_packet
from src.settings import get_settings
from src.storage.repository import AnomalyRepository, PacketRepository

# ──────────────────────────── Logging ────────────────────────────
log = logging.getLogger("run_sniffer")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(name)s: %(message)s",
)

# ─────────────────────── CLI argument parser ─────────────────────
def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Run the network sniffer pipeline.")
    p.add_argument("--iface", help="Network interface for live capture")
    p.add_argument("--bpf", help="Optional BPF capture filter")
    p.add_argument("--pcap", type=Path, help="Offline PCAP file to replay")
    p.add_argument("--verbose", action="store_true", help="Enable DEBUG logging")
    p.add_argument("--log-file", type=Path, help="Write logs to this file (rotating)")
    p.add_argument("--log-max-bytes", type=int, default=5_000_000)
    p.add_argument("--log-backups", type=int, default=3)
    p.add_argument("--stats-out", type=Path, help="Write final stats to JSON on shutdown")
    p.add_argument("--enable-stats", action="store_true", help="Register live statistics collector")
    # NEW: alternate quit mechanism
    p.add_argument(
        "--quit-key",
        default="q",
        help="Press this key + Enter to stop (default: 'q'). Use --no-tty-quit to disable.",
    )
    p.add_argument(
        "--no-tty-quit",
        action="store_true",
        help="Disable the interactive quit key watcher.",
    )
    return p


def full_analysis_pipeline(pkt: Packet) -> None:
    PacketRepository.add(pkt)
    anomalies = deep_packet_inspect(pkt) + detect_anomalies(pkt)
    for a in anomalies:
        if AnomalyRepository.add(a):
            log.info("[Anomaly Stored] %s | %s -> %s | %s",
                     a.severity.name, a.src_ip, a.dest_ip, a.description)


# ───────────────────────── Helper functions ──────────────────────
def _proto_from_int(num: int) -> Protocol:
    return {6: Protocol.TCP, 17: Protocol.UDP}.get(num, Protocol.UNKNOWN)


def _apply_cli_overrides(iface: str | None, bpf: str | None) -> None:
    cfg = get_settings()
    if cfg.environment != "dev" and (iface or bpf):
        raise RuntimeError("Interface/BPF overrides allowed only in dev environment")
    if iface:
        log.info("Overriding interface -> %s", iface)
        object.__setattr__(cfg, "interface", iface)
    if bpf:
        log.info("Overriding BPF filter -> %s", bpf)
        object.__setattr__(cfg, "bpf_filter", bpf)


def _setup_file_logging(path: Path, max_bytes: int, backups: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fh = RotatingFileHandler(str(path), maxBytes=max_bytes, backupCount=backups, encoding="utf-8")
    fh.setLevel(logging.INFO)
    fh.setFormatter(logging.Formatter("%(asctime)s | %(levelname)-8s | %(name)s: %(message)s"))
    logging.getLogger().addHandler(fh)
    log.info("File logging enabled -> %s", path)


def _write_stats_json(path: Path) -> None:
    try:
        snap = stats_snapshot()
        payload = snap if isinstance(snap, dict) else {"value": str(snap)}
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        log.info("Stats snapshot written -> %s", path)
    except Exception:
        log.exception("Failed to write stats snapshot to %s", path)


def _start_stdin_quit_watcher(key: str, stop_event: threading.Event) -> None:
    """
    Background thread that stops the run when the user types <key> + Enter.
    Works even if SIGINT is swallowed.
    """
    if not sys.stdin or not sys.stdin.isatty():
        return
    key = (key or "q").strip().lower()

    def _worker():
        log.info("Press %r + Enter to stop", key)
        while not stop_event.is_set():
            try:
                line = sys.stdin.readline()
            except Exception:
                break
            if not line:  # EOF
                break
            if line.strip().lower() == key:
                log.info("Quit key received (%r). Stopping ...", key)
                stop_event.set()
                break

    t = threading.Thread(target=_worker, name="stdin-quit", daemon=True)
    t.start()


# Lightweight log-flood protection
_error_count = 0


def _safe_dispatch(pkt: Packet) -> None:
    global _error_count
    try:
        dispatch_packet(parse_packet(pkt))
    except Exception:  # noqa: BLE001
        _error_count += 1
        if _error_count == 1 or _error_count % 100 == 0:
            log.exception("Handler failed for packet at %s (total errors: %d)",
                          pkt.timestamp.isoformat(), _error_count)
        else:
            log.debug("Suppressed traceback for packet error #%d", _error_count)


def _live_capture(iface: str | None, bpf: str | None,
                 stop_event: threading.Event) -> None:
    from src.core.capture import capture_context
    _apply_cli_overrides(iface, bpf)
    log.info("Live capture active - press Ctrl-C to stop")
    with capture_context(_safe_dispatch, interface=iface, bpf_filter=bpf):
      # Idle loop until any shutdown path sets the event
      while not stop_event.is_set():
          stop_event.wait(0.2)


def _replay_pcap(pcap_file: Path, stop_event: threading.Event) -> None:
    """Replay an offline PCAP file via the capture layer (streaming)."""
    from src.core.capture import from_pcap
    for pkt in from_pcap(pcap_file):
        if stop_event.is_set():
            break
        _safe_dispatch(pkt)


# ───────────────────────────── Entrypoint ────────────────────────
def main(argv: List[str] | None = None) -> None:  # noqa: D401
    args = _build_arg_parser().parse_args(argv)
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # Optional file logging
    if args.log_file:
        _setup_file_logging(args.log_file, args.log_max_bytes, args.log_backups)

    log.info("Starting Network-Sniffer pipeline")

    # Handlers
    if args.enable_stats:
        try:
            from src.analysis.stats import update_statistics
            register_handler(update_statistics)
        except Exception:
            log.exception("Failed to register statistics handler")
    register_handler(full_analysis_pipeline)

    # Install signal handlers *before* any capture/replay starts
    stop_event = threading.Event()

    def _sig_handler(_signo, _frame):
        log.info("Stopping ...")
        stop_event.set()

    # Multiple ways to stop:
    signal.signal(signal.SIGINT, _sig_handler)   # Ctrl+C
    signal.signal(signal.SIGTERM, _sig_handler)  # kill/termination
    try:
        signal.signal(signal.SIGQUIT, _sig_handler)  # Ctrl+\ (TTY quit)
    except Exception:
        pass
    try:
        signal.signal(signal.SIGUSR1, _sig_handler)  # custom: kill -USR1 <pid>
    except Exception:
        pass

    # Interactive quit key watcher ('q' + Enter by default)
    if not args.no_tty_quit:
        _start_stdin_quit_watcher(args.quit_key, stop_event)

    # Offline replay mode
    if args.pcap:
        if not args.pcap.is_file():
            log.error("PCAP file not found: %s", args.pcap)
            sys.exit(1)
        _replay_pcap(args.pcap, stop_event)
        if args.stats_out:
            _write_stats_json(args.stats_out)
        log.info("Offline replay finished – stats: %s", stats_snapshot())
        return

    # Live capture mode
    try:
        _live_capture(args.iface, args.bpf, stop_event)
    finally:
        if args.stats_out:
            _write_stats_json(args.stats_out)
        log.info("Shutdown complete – final stats: %s", stats_snapshot())


if __name__ == "__main__":
    main()

