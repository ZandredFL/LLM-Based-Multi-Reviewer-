"""
Unit tests for llm_integration.prompt_builder
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import List

import pytest

from llm_integration.prompt_builder import (
    DEFAULT_TEMPLATE,
    PromptBuilder,
    _MAX_ITEM_LEN,
    _MAX_PROMPT_ITEMS_LEN,
)
from src.core.models import Anomaly, Severity


def _sample_anomaly(desc: str = "Payload-size outlier detected.") -> Anomaly:
    return Anomaly(
        timestamp=datetime(2025, 5, 19, 12, 0, tzinfo=timezone.utc),
        src_ip="10.0.0.5",
        dest_ip="192.168.1.4",
        description=desc,
        severity=Severity.MEDIUM,
        packet_id="abc123",
        metadata={},
    )


# ───────── per-item cap restored ─────────
def test_per_item_cap():
    very_long = "A" * (_MAX_ITEM_LEN * 2)
    pb = PromptBuilder()
    prompt = pb.build(_sample_anomaly(very_long))
    # Item should be truncated, not full length
    assert very_long[:_MAX_ITEM_LEN] in prompt
    assert prompt.count("A" * _MAX_ITEM_LEN) == 1


# ───────── early-cut aggregation ─────────
def test_aggregate_length_capped():
    pb = PromptBuilder()
    many = [_sample_anomaly(f"X{i}") for i in range(10_000)]
    prompt = pb.build(*many)
    assert len(prompt) < len(DEFAULT_TEMPLATE) + _MAX_PROMPT_ITEMS_LEN + 10


# ───────── renderer overwrite guard ─────────
def test_renderer_overwrite_requires_flag():
    def dummy(_):  # noqa: D401
        return "dummy"

    with pytest.raises(ValueError):
        # Attempt second registration without allow_overwrite
        PromptBuilder.register_renderer(Anomaly, dummy)

    # Now allow overwrite
    PromptBuilder.register_renderer(Anomaly, dummy, allow_overwrite=True)


# ───────── regression from previous suite ─────────
def test_control_chars_sanitised():
    pb = PromptBuilder()
    prompt = pb.build(_sample_anomaly("Bad\u0007desc {malicious}"))
    assert "\u0007" not in prompt and "{{malicious}}" in prompt

