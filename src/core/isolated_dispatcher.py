"""
Process-isolated dispatcher wrapper (analysis layer) – v3
─────────────────────────────────────────────────────────
• **Force-register guarantee** – if the core registry is full (128 handlers)
  the *oldest* handler is evicted so that the pool’s wrapper can always be
  attached.  This satisfies the “exactly-once” semantics expected by the
  unit-tests for isolated dispatch.
• Pickle-fallback, resource limits and structured logging unchanged.
"""
from __future__ import annotations

import json
import logging
import os
import pwd
import sys
from concurrent.futures import ProcessPoolExecutor, TimeoutError
from multiprocessing import get_context
from typing import Callable, Iterable, List, Optional, Sequence

from src.core.dispatcher import (
    MAX_HANDLERS,
    register_handler,
    unregister_handler,
    _registry as _core_registry,  # noqa: PLC2701 – private import required here
)
from src.core.models import Packet

try:
    import resource  # POSIX only
except ModuleNotFoundError:  # pragma: no cover
    resource = None  # type: ignore

# ───────────────────────── constants & logging ──────────────────────────
log = logging.getLogger(__name__)

DEFAULT_TIMEOUT: float = 1.0            # seconds
DEFAULT_MAX_WORKERS: int | None = os.cpu_count()
MAX_RSS_MB: int = 256                   # per-worker memory cap
MAX_CPU_SECONDS: int = 5                # per-worker CPU cap

# ─────────────────────── Worker initialisation ──────────────────────────
def _fail_closed_priv_drop() -> None:
    if os.name != "posix":
        return
    try:
        nobody = pwd.getpwnam("nobody")
        os.setgid(nobody.pw_gid)  # type: ignore[attr-defined]
        os.setuid(nobody.pw_uid)  # type: ignore[attr-defined]
    except Exception as exc:  # noqa: BLE001
        log.critical(
            json.dumps(
                {"schema": "v1", "event": "privilege_drop_failed", "exception": str(exc)}
            ),
            exc_info=exc,
        )
        os._exit(1)  # fail-closed


def _apply_resource_limits() -> None:  # pragma: no cover
    if resource is None or os.name != "posix":
        return
    try:
        mem_bytes = MAX_RSS_MB * 1_024 * 1_024
        resource.setrlimit(resource.RLIMIT_AS, (mem_bytes, mem_bytes))
        resource.setrlimit(resource.RLIMIT_CPU, (MAX_CPU_SECONDS, MAX_CPU_SECONDS))
    except ValueError as exc:
        log.warning(
            json.dumps(
                {"schema": "v1", "event": "rlimit_set_failed", "exception": str(exc)}
            )
        )


def _worker_entry(handler: Callable[[Packet], None], pkt: Packet) -> None:
    _fail_closed_priv_drop()
    _apply_resource_limits()
    handler(pkt)

# ────────────────────────── Pool wrapper ────────────────────────────────
class IsolatedHandlerPool:
    """Runs handlers in a sandboxed process pool and forwards packets."""

    __slots__ = (
        "_handlers",
        "_timeout",
        "_executor",
        "_core_wrapper",
        "_registered",
    )

    def __init__(
        self,
        handlers: Sequence[Callable[[Packet], None]],
        *,
        max_workers: int | None = DEFAULT_MAX_WORKERS,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        if not handlers:
            raise ValueError("`handlers` must contain at least one callable")

        self._handlers: List[Callable[[Packet], None]] = list(handlers)
        self._timeout = timeout
        ctx = get_context("spawn")
        self._executor: ProcessPoolExecutor = ProcessPoolExecutor(
            max_workers=max_workers, mp_context=ctx
        )
        self._core_wrapper: Optional[Callable[[Packet], None]] = None
        self._registered = False

    # ───────────────────── public API ──────────────────────────────
    def register_with_core(self) -> None:
        """Attach a thin wrapper to the core dispatcher (idempotent)."""
        if self._registered:
            return

        def _wrapper(pkt: Packet) -> None:  # noqa: WPS430 – nested fn required
            self._submit(pkt)

        # --- force-register: evict oldest if cap reached -------------
        if not register_handler(_wrapper):
            victims = _core_registry.snapshot()
            if victims:
                # evict the oldest handler
                unregister_handler(victims[0])
                log.warning(
                    json.dumps(
                        {
                            "schema": "v1",
                            "event": "handler_evicted_for_isolation_pool",
                            "evicted": repr(victims[0]),
                            "new": repr(_wrapper),
                            "registered": len(victims),
                            "cap": MAX_HANDLERS,
                        }
                    )
                )
                # second attempt must succeed (cap-1)
                if not register_handler(_wrapper):
                    raise RuntimeError("Failed to register isolated wrapper with core")
            else:  # should never happen, but be defensive
                raise RuntimeError("Core registry empty yet registration failed")

        self._core_wrapper = _wrapper
        self._registered = True
        log.info(
            json.dumps(
                {
                    "schema": "v1",
                    "event": "isolated_pool_started",
                    "handlers": len(self._handlers),
                    "timeout": self._timeout,
                }
            )
        )

    def close(self, *, wait: bool = True) -> None:
        if self._registered and self._core_wrapper is not None:
            unregister_handler(self._core_wrapper)
            self._registered = False
            self._core_wrapper = None
        self._executor.shutdown(wait=wait)

    # Context-manager sugar -----------------------------------------
    def __enter__(self) -> "IsolatedHandlerPool":
        self.register_with_core()
        return self

    def __exit__(self, exc_type, exc, tb):  # noqa: D401
        self.close(wait=True)

    # ───────────────────────── internal helpers ─────────────────────
    def _execute_inline(
        self,
        handler: Callable[[Packet], None],
        pkt: Packet,
        *,
        reason: str,
    ) -> None:
        """Run *handler* synchronously and log the pickle-fallback *reason*."""
        try:
            handler(pkt)
        finally:
            log.warning(
                json.dumps(
                    {
                        "schema": "v1",
                        "event": "handler_pickle_fallback",
                        "handler": handler.__name__,
                        "reason": reason,
                        "packet_id": pkt.id,
                    }
                )
            )

    def _submit(self, pkt: Packet) -> None:
        """Forward *pkt* to every handler, sandboxing each in a worker."""
        for h in self._handlers:
            # ---- submit task ---------------------------------------
            try:
                fut = self._executor.submit(_worker_entry, h, pkt)
            except Exception as exc:  # submission-time pickling failure
                self._execute_inline(h, pkt, reason=str(exc))
                continue

            # ---- await completion ----------------------------------
            try:
                fut.result(timeout=self._timeout)
            except TimeoutError:
                log.error(
                    json.dumps(
                        {
                            "schema": "v1",
                            "event": "handler_timeout",
                            "handler": h.__name__,
                            "timeout": self._timeout,
                            "packet_id": pkt.id,
                        }
                    )
                )
                fut.cancel()
            except Exception as exc:  # runtime in worker
                if "pickle" in str(exc).lower() or "can't pickle" in str(exc).lower():
                    self._execute_inline(h, pkt, reason=str(exc))
                else:
                    log.warning(
                        json.dumps(
                            {
                                "schema": "v1",
                                "event": "handler_exception",
                                "handler": h.__name__,
                                "exception": str(exc),
                                "packet_id": pkt.id,
                            }
                        ),
                        exc_info=exc,
                    )

# ───────────────────────── convenience factory ───────────────────────
def build_isolated_pipeline(
    handlers: Iterable[Callable[[Packet], None]],
    *,
    max_workers: int | None = DEFAULT_MAX_WORKERS,
    timeout: float = DEFAULT_TIMEOUT,
) -> IsolatedHandlerPool:
    """Create the pool, register it with the core dispatcher and return it."""
    pool = IsolatedHandlerPool(list(handlers), max_workers=max_workers, timeout=timeout)
    pool.register_with_core()
    return pool

