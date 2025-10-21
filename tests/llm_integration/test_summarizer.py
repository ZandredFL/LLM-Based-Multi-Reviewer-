"""
Unit tests for llm_integration.summarizer
"""
from __future__ import annotations

import logging

import pytest

from llm_integration.summarizer import summarize_anomalies, AnomalySummaryError
from src.core.models import Anomaly, Severity


class FakeLLM:
    """Mock LLM backend for testing purposes."""

    last_prompt: str | None = None
    raise_on_call: bool = False

    @staticmethod
    def query(prompt: str) -> str:
        if FakeLLM.raise_on_call:
            raise RuntimeError("simulated LLM failure")
        FakeLLM.last_prompt = prompt
        return "Mock summary: review traffic anomaly logs."


@pytest.fixture(autouse=True)
def patch_llm(monkeypatch):
    monkeypatch.setattr("llm_integration.summarizer.query_llm", FakeLLM.query)
    FakeLLM.raise_on_call = False
    FakeLLM.last_prompt = None


def _fake_anomaly(desc="DROP TABLE", src="1.1.1.1", dest="2.2.2.2") -> Anomaly:
    return Anomaly(
        timestamp="2025-05-19T14:00:00+00:00",
        src_ip=src,
        dest_ip=dest,
        description=desc,
        severity=Severity.HIGH,
        packet_id="poc",
        metadata={"payload": "injected```end"},
    )


def test_summarize_anomalies_returns_string():
    result = summarize_anomalies([_fake_anomaly()])
    assert isinstance(result, str)
    assert result.startswith("Mock summary")


def test_prompt_fenced_entirely():
    summarize_anomalies([_fake_anomaly()])
    prompt = FakeLLM.last_prompt
    assert prompt.startswith("```")
    assert prompt.endswith("```")
    assert "DROP TABLE" in prompt
    assert "1.1.1.1" in prompt and "2.2.2.2" in prompt


def test_triple_backtick_sanitised():
    summarize_anomalies([_fake_anomaly(desc="```\nDangerous content```")])
    assert FakeLLM.last_prompt.count("```") == 2  # no inner backticks


def test_empty_list_raises():
    with pytest.raises(ValueError):
        summarize_anomalies([])


def test_exception_logged_and_rewrapped(caplog):
    caplog.set_level(logging.ERROR)
    FakeLLM.raise_on_call = True

    with pytest.raises(AnomalySummaryError):
        summarize_anomalies([_fake_anomaly()])

    assert "Failed to summarize anomalies via LLM" in caplog.text
