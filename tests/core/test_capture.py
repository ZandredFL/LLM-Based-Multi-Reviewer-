from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.core.capture import _packet_from_scapy
from src.core.models import Packet, Protocol


def _fake_scapy_pkt(**layers):
    """
    Build a minimal fake Scapy-like packet object for unit tests.
    """
    layers.setdefault("IP", SimpleNamespace(src="1.1.1.1", dst="2.2.2.2"))
    layers.setdefault("time", datetime.now(tz=timezone.utc).timestamp())

    class _Pkt:
        def __init__(self, _layers):
            self.__dict__.update(_layers)

        def haslayer(self, name):
            return name in layers

        def __getitem__(self, item):
            return layers.get(item)

    return _Pkt(layers)


def test_packet_conversion_tcp():
    pkt = _fake_scapy_pkt(
        TCP=SimpleNamespace(sport=123, dport=80),
        Raw=SimpleNamespace(load=b"GET /"),
    )
    p = _packet_from_scapy(pkt)
    assert isinstance(p, Packet)
    assert p.protocol is Protocol.TCP
    assert p.src_port == 123
    assert p.dest_port == 80
    assert p.size == len(bytes(pkt))


def test_live_packets_requires_scapy_missing(monkeypatch):
    # Simulate missing scapy
    monkeypatch.setitem(
        importlib.import_module("sys").modules, "scapy.all", None, raising=False
    )
    from importlib import reload
    import src.core.capture as cap

    reload(cap)  # re-evaluate detection
    with pytest.raises(RuntimeError):
        next(cap.live_packets(interface="lo"))
