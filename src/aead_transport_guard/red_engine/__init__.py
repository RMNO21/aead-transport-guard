"""Synthetic datagram and handshake adversarial workload generators."""

from aead_transport_guard.red_engine.datagram_adversary import (
    DatagramAdversarySimulator,
    SyntheticFrameEvent,
)
from aead_transport_guard.red_engine.transport_harness import (
    IsolatedSocketChannel,
    MultiPeerStressHarness,
    MuxFrameEvent,
    ReorderJitterChannel,
    StressHarnessReport,
)

__all__ = [
    "DatagramAdversarySimulator",
    "IsolatedSocketChannel",
    "MultiPeerStressHarness",
    "MuxFrameEvent",
    "ReorderJitterChannel",
    "StressHarnessReport",
    "SyntheticFrameEvent",
]
