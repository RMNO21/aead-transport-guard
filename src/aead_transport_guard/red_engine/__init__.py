"""Synthetic datagram and handshake adversarial workload generators."""

from aead_transport_guard.red_engine.datagram_adversary import (
    DatagramAdversarySimulator,
    SyntheticFrameEvent,
)

__all__ = ["DatagramAdversarySimulator", "SyntheticFrameEvent"]
