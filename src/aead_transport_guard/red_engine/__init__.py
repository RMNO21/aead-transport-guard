"""Synthetic datagram and handshake adversarial workload generators."""

from aead_transport_guard.red_engine.datagram_adversary import (
    DatagramAdversarySimulator,
    SyntheticFrameEvent,
)
from aead_transport_guard.red_engine.key_exchange_adversary import (
    KeyExchangeAdversarySimulator,
    RekeyStreamEvent,
)
from aead_transport_guard.red_engine.transport_harness import (
    IsolatedSocketChannel,
    MultiPeerStressHarness,
    MuxFrameEvent,
    ReorderJitterChannel,
    StressHarnessReport,
)
from aead_transport_guard.red_engine.variance_analyzer import TransportVarianceAnalyzer

__all__ = [
    "DatagramAdversarySimulator",
    "IsolatedSocketChannel",
    "KeyExchangeAdversarySimulator",
    "MultiPeerStressHarness",
    "MuxFrameEvent",
    "RekeyStreamEvent",
    "ReorderJitterChannel",
    "StressHarnessReport",
    "SyntheticFrameEvent",
    "TransportVarianceAnalyzer",
]
