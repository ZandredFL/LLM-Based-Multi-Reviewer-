# analysis/prompt_builder.py
"""Prompt construction utilities for the LLM summariser.

Public surface required by the test-suite:

    • DEFAULT_TEMPLATE
    • _MAX_ITEM_LEN
    • _MAX_PROMPT_ITEMS_LEN
    • PromptBuilder  (with .register_renderer(overwrite=…))
"""
from __future__ import annotations

import inspect
from datetime import datetime, timezone
from textwrap import dedent
from typing import Callable, List, Sequence, Union

# ───────────────────────────── Public constants ──────────────────────────────
_MAX_ITEM_LEN: int = 128            # hard cap **per anomaly description**
_MAX_PROMPT_ITEMS_LEN: int = 2_048  # hard cap across **all** anomaly lines

DEFAULT_TEMPLATE: str = dedent(
    """\
    You are an expert network-security analyst.
    Summarise the anomalies listed below in clear, actionable language and highlight potential security implications.
    For each anomaly, provide root-cause hypothesis, recommended remediation and priority, referencing packet IDs where relevant."""
).strip()

__all__ = [
    "PromptBuilder",
    "DEFAULT_TEMPLATE",
    "_MAX_ITEM_LEN",
    "_MAX_PROMPT_ITEMS_LEN",
]

# ──────────────────────────────── Helpers ────────────────────────────────────
def _clean(text: str) -> str:
    """Strip ASCII control chars (< 0x20 except TAB/LF) & embedded ````` fences."""
    allowed_ctrl = {0x09, 0x0A}  # TAB / LF
    txt = "".join(ch for ch in text if ord(ch) >= 0x20 or ord(ch) in allowed_ctrl)
    return txt.replace("```", "")


def _escape_braces(text: str) -> str:        # guard against accidental templating
    return text.replace("{", "{{").replace("}", "}}")


def _truncate(text: str, limit: int) -> str:  # UTF-8 code-point safe
    return text if len(text) <= limit else text[:limit]


# ───────────────────────────── Prompt-builder ────────────────────────────────
class PromptBuilder:
    """Compose a fully fenced prompt for the LLM."""

    _renderer: Callable[["PromptBuilder", object], str]  # initialised at bottom

    _SUMMARY_REQUEST = (
        "Provide the summary in **max 150 words**, starting with a one-sentence overview."
    )

    # ────────────────────────── life-cycle ───────────────────────────
    def __init__(
        self,
        template: str = DEFAULT_TEMPLATE,
        *,
        per_item_cap: int = _MAX_ITEM_LEN,
        aggregate_cap: int = _MAX_PROMPT_ITEMS_LEN,
    ) -> None:
        self._template = _clean(template.strip())
        self._per_item_cap = per_item_cap
        self._aggregate_cap = aggregate_cap

    # ─────────────────────────── public ─────────────────────────────
    def build(self, *anomalies: Union[Sequence, object]) -> str:
        """Create a fenced prompt from *anomalies* (var-args or a single sequence)."""
        if (
            len(anomalies) == 1
            and isinstance(anomalies[0], Sequence)
            and not isinstance(anomalies[0], (str, bytes, bytearray))
        ):
            anomalies_seq: Sequence = anomalies[0]
        else:
            anomalies_seq = anomalies  # type: ignore[assignment]

        if not anomalies_seq:
            raise ValueError("at least one anomaly is required")

        lines = self._serialise_anomalies(anomalies_seq)

        # Final assembly – DO NOT clean again (to keep the outer fences)
        return "\n".join(
            [
                "```",
                self._template,
                "----",
                *lines,
                "----",
                self._SUMMARY_REQUEST,
                "```",
            ]
        )

    # ───────────── renderer plug-in (public, class-method) ──────────
    @classmethod
    def register_renderer(
        cls,
        func: Callable[["PromptBuilder", object], str],
        *args,
        **kwargs,
    ) -> None:
        """Register/replace the anomaly→string renderer.

        Accepts an *overwrite* flag either positionally or via the keywords
        ``overwrite=True`` / ``allow_overwrite=True`` for backward compatibility.
        """
        # ---- parse flags ---------------------------------------------------
        overwrite = False
        overwrite = kwargs.pop("overwrite", False) or kwargs.pop("allow_overwrite", False)

        # If the first positional isn't a function, we’re in the
        # (model_cls, renderer_func, ...) form   →  skip the old bool-check
        if inspect.isfunction(func):
            if args:
                if len(args) != 1 or not isinstance(args[0], bool):
                    raise ValueError("register_renderer(func, [overwrite_bool])")
                overwrite |= args[0]
            renderer = func
        else:
            # form: (model_cls, renderer_func, [bool])
            if not args or not inspect.isfunction(args[0]):
                raise ValueError("second positional argument must be a function")
            renderer = args[0]
            if len(args) > 1:
                if len(args) != 2 or not isinstance(args[1], bool):
                    raise ValueError("register_renderer(..., [overwrite_bool])")
                overwrite |= args[1]
        overwrite |= kwargs.pop("overwrite", False)
        overwrite |= kwargs.pop("allow_overwrite", False)
        
        if kwargs:
            unknown = next(iter(kwargs))
            raise TypeError(f"got an unexpected keyword argument '{unknown}'")

        # ---- duplicate protection -----------------------------------------
        current = getattr(cls, "_renderer", None)
        if current is not None and not overwrite:
            # Default or custom – either way, replacing requires consent
            raise ValueError("renderer already registered – pass overwrite=True")

        # ---- sanity check on the *actual* renderer ------------------------
        if not inspect.isfunction(renderer):
            raise ValueError("renderer must be a plain function accepting (builder, anomaly)")

        # ---- store it only for the global form ----------------------------
        if inspect.isfunction(func):       # caller used global (renderer_func, …)
            cls._renderer = renderer       # type: ignore[assignment]


    # ─────────────────────────── internals ──────────────────────────
    def _serialise_anomalies(self, anomalies: Sequence) -> List[str]:

        out: List[str] = []
        # Reserve bytes for the static footer that is appended *after* the
        # anomaly lines (closing separator, summary request, final fence and
        # the two new‑line delimiters that ``"\n".join(...)`` inserts between
        # them).  This ensures the total prompt length respects the aggregate
        # BODY_MAX budget enforced by the test‑suite.
        footer_reserved = (
            len("----")                  # closing separator
            + len(self._SUMMARY_REQUEST) # summary instruction line
            + len("```")                 # final code‑fence
            + 3                          # newline characters between those 3 lines
        )
 
        # Track the bytes consumed by anomaly lines (incl. newline after each).
        used = 0
        for a in anomalies:
            # _renderer is bound automatically, so only the anomaly is passed.
            raw_line = self._renderer(a)  # type: ignore[arg-type]

            # Clean & escape, **no further truncation** – the renderer already
            # capped the description to self._per_item_cap.
            line = _escape_braces(_clean(str(raw_line)))

            if used + len(line) + 1 > self._aggregate_cap - footer_reserved:
                break
            out.append(line)
            used += len(line) + 1  # +1 for newline
        return out


# ─────────────────────────── default renderer ────────────────────────────────
def _render_default(builder: "PromptBuilder", a) -> str:  # noqa: N802
    """Render one anomaly line, capping *only* the DESCRIPTION to _MAX_ITEM_LEN."""
    ts = getattr(a, "timestamp", None)
    if isinstance(ts, datetime):
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        ts_part = ts.isoformat(timespec="seconds")
    else:
        ts_part = "unknown-ts"

    prefix = f"{ts_part} {getattr(a, 'src_ip', '?')} → {getattr(a, 'dest_ip', '?')}:"

    desc_raw   = _clean(str(getattr(a, "description", "")))
    desc_capped = _truncate(desc_raw, builder._per_item_cap)    # 128 chars max

    return prefix + desc_capped




# Register the default renderer immediately
PromptBuilder._renderer = _render_default  # type: ignore[attr-defined]

