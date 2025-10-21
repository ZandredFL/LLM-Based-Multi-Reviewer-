"""
Packet-dispatcher (core layer)
==============================

Thread-safe observer registry with a **hard** capacity limit. When the cap
(`MAX_HANDLERS`) is reached *registration is refused* – no silent evictions.
A structured warning is emitted, `register_handler()` returns **False**, and the
existing handlers remain untouched (unit-tests rely on this).

Public helpers
──────────────
* ``register_handler`` / ``unregister_handler`` – thin wrappers around the
  internal registry singleton so callers never import private symbols.
* ``dispatch`` – fan-out that invokes each handler with fault-isolation.
* ``temporary_handlers`` – context-manager that swaps in a *temporary* set of
  handlers for the duration of the *with*-block (tests rely on this).
"""
from __future__ import annotations

import json
import logging
import threading
from contextlib import contextmanager
from types import TracebackType
from typing import Callable, Iterable, List, MutableSequence, Optional, Type

from src.core.models import Packet


def _log_packet(pkt: Packet):
    log.debug("DISPATCHED: %s → %s | %s | %d bytes", pkt.src_ip, pkt.dest_ip, pkt.protocol, pkt.size)


# ---------------------------------------------------------------------------#
PacketHandler = Callable[[Packet], None]
MAX_HANDLERS: int = 128

log = logging.getLogger(__name__)


class _HandlerRegistry:
    """Thread-safe handler store with a hard capacity limit."""

    MAX_HANDLERS = MAX_HANDLERS  # expose as attribute for audit/logging
    __slots__ = ("_handlers", "_lock")

    def __init__(self) -> None:
        self._handlers: MutableSequence[PacketHandler] = []
        self._lock = threading.RLock()

    # ─────────────────────────── public API ──────────────────────────
    def register(self, handler: PacketHandler) -> bool:  # noqa: D401
        """
        Attempt to add *handler*.

        • Returns **True** if the handler is now registered (or was already).  
        • Returns **False** when the capacity cap is reached – nothing changes.
        """
        with self._lock:
            if handler in self._handlers:
                return True  # idempotent

            if len(self._handlers) >= self.MAX_HANDLERS:
                # Hard-fail – emit structured log, refuse registration.
                log.warning(
                    json.dumps(
                        {
                            "schema": "v1",
                            "event": "handler_registration_refused",
                            "reason": "cap_reached",
                            "handler": repr(handler),
                            "registered": len(self._handlers),
                            "cap": self.MAX_HANDLERS,
                        }
                    )
                )
                return False

            self._handlers.append(handler)
            log.debug(
                "Registered handler %s (total=%d)", handler, len(self._handlers)
            )
            return True

    def unregister(self, handler: PacketHandler) -> None:  # noqa: D401
        """Remove *handler* if present – silent no-op otherwise."""
        with self._lock:
            try:
                self._handlers.remove(handler)
                log.debug(
                    "Unregistered handler %s (remaining=%d)",
                    handler,
                    len(self._handlers),
                )
            except ValueError:
                pass  # Already absent

    def snapshot(self) -> List[PacketHandler]:
        """Return a *shallow copy* of current handlers (thread-safe)."""
        with self._lock:
            return list(self._handlers)

    # The next two helpers are *only* used by the `temporary_handlers`
    # context-manager – they are intentionally private.
    def _clear(self) -> None:
        with self._lock:
            self._handlers.clear()

    def _restore(self, handlers: Iterable[PacketHandler]) -> None:
        with self._lock:
            self._handlers = list(handlers)


# ---------------------------------------------------------------------------#
_registry = _HandlerRegistry()

# Public wrapper functions – this keeps call-sites decoupled from internals.
def register_handler(handler: PacketHandler) -> bool:  # noqa: D401
    return _registry.register(handler)


def unregister_handler(handler: PacketHandler) -> None:  # noqa: D401
    _registry.unregister(handler)


# Fan-out dispatcher --------------------------------------------------------
def dispatch(packet: Packet) -> None:  # noqa: D401
    """Forward *packet* to **all** registered handlers, fault-isolated."""
    for handler in _registry.snapshot():
        try:
            handler(packet)
        except Exception as exc:  # pragma: no cover – handler bug
            log.warning(
                json.dumps(
                    {
                        "schema": "v1",
                        "event": "handler_exception",
                        "handler": repr(handler),
                        "packet_id": packet.id,
                        "exception": str(exc),
                    }
                ),
                exc_info=exc,
            )


# Temporary-handlers context-manager ---------------------------------------
@contextmanager
def temporary_handlers(*handlers: PacketHandler):  # noqa: D401,N802
    """
    Temporarily **replace** the handler set inside a *with* block.

    The original handler list is *restored* on exit regardless of success or
    failure inside the block – ensures clean state for the calling test / code.
    """
    previous = _registry.snapshot()
    _registry._clear()
    try:
        for fn in handlers:
            _registry.register(fn)
        yield
    finally:
        _registry._restore(previous)


register_handler(_log_packet)

# Re-export for typing convenience (avoids `from … import … as …` noise)
__all__: list[str] = [
    "register_handler",
    "unregister_handler",
    "dispatch",
    "temporary_handlers",
]

