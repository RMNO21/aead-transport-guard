"""
Synthetic Encrypted Datagram Stress-Test & Protocol Anomaly Simulator.

Constructs controlled in-memory wire-frame streams (replays, out-of-order jitter,
unauthenticated high-sequence window-shift probes, AAD/tag mutations, and handshake
downgrade proposals) strictly on synthetic frames or isolated AF_UNIX socketpairs.
"""

from __future__ import annotations

import os
import random
import struct
from dataclasses import dataclass
from typing import List

from aead_transport_guard.blue_engine.aead_codec import AeadRecordCodec
from aead_transport_guard.blue_engine.replay_guard import TranscriptDowngradeValidator
from aead_transport_guard.models import (
    DOWNGRADE_SENTINEL_12,
    HEADER_STRUCT,
    LEGACY_DOWNGRADE_VERSION,
    PROTOCOL_VERSION_13,
    CipherSuiteId,
    HandshakeProposal,
)


@dataclass(frozen=True)
class SyntheticFrameEvent:
    """Labeled synthetic datagram input for evaluating Blue Engine classification."""

    label: str
    wire_frame: bytes
    expected_accepted: bool


class DatagramAdversarySimulator:
    """
    Generates labeled synthetic datagram and handshake workloads to stress-test
    replay filtering, window-shift immunity, AEAD integrity, and downgrade defense.
    """

    @staticmethod
    def build_replay_flood_stream(
        codec: AeadRecordCodec,
        legitimate_count: int = 200,
        replay_ratio: float = 0.80,
        payload_bytes: int = 512,
        seed: int = 42,
    ) -> List[SyntheticFrameEvent]:
        """
        Produce a mixed stream of fresh encrypted datagrams and duplicate replays
        (total frames = legitimate_count / (1 - replay_ratio)) to measure pre-AEAD
        replay drop savings.
        """
        if not (0.0 <= replay_ratio < 1.0):
            raise ValueError("replay_ratio must be in [0.0, 1.0)")

        rng = random.Random(seed)
        payload = b"X" * payload_bytes
        legit_frames: List[bytes] = [codec.seal(payload)[1] for _ in range(legitimate_count)]

        total_replays = int(round(legitimate_count * replay_ratio / max(1e-6, 1.0 - replay_ratio)))
        stream: List[SyntheticFrameEvent] = []
        replays_left = total_replays

        for idx, frame in enumerate(legit_frames):
            stream.append(
                SyntheticFrameEvent(label="legitimate", wire_frame=frame, expected_accepted=True)
            )
            if idx > 0 and replays_left > 0:
                burst = min(replays_left, max(1, total_replays // max(1, legitimate_count - 1)))
                for _ in range(burst):
                    target_idx = rng.randint(0, idx)
                    stream.append(
                        SyntheticFrameEvent(
                            label="replay_duplicate",
                            wire_frame=legit_frames[target_idx],
                            expected_accepted=False,
                        )
                    )
                    replays_left -= 1

        while replays_left > 0 and legit_frames:
            stream.append(
                SyntheticFrameEvent(
                    label="replay_duplicate",
                    wire_frame=rng.choice(legit_frames),
                    expected_accepted=False,
                )
            )
            replays_left -= 1
        return stream

    @staticmethod
    def build_reordering_and_window_probe_stream(
        codec: AeadRecordCodec,
        window_size: int = 64,
    ) -> List[SyntheticFrameEvent]:
        """
        Generate an adversarial sequence exercising:
          1. Out-of-order delivery within [highest - window_size + 1, highest] (accepted)
          2. Spoofed high-sequence unauthenticated frame (must be rejected & NOT shift window)
          3. Stale frame older than window_size (rejected as REPLAY_STALE_WINDOW)
        """
        frames: List[bytes] = [
            codec.seal(f"msg-{i}".encode("ascii"))[1] for i in range(window_size + 10)
        ]
        events: List[SyntheticFrameEvent] = []

        # Deliver seq=0 first, then jump to seq=window_size+5
        events.append(SyntheticFrameEvent("init_seq_0", frames[0], True))
        high_idx = window_size + 5
        events.append(SyntheticFrameEvent("jump_high", frames[high_idx], True))

        # Spoofed unauthenticated frame claiming seq = high_idx + 10000
        spoofed = bytearray(frames[high_idx])
        struct.pack_into("!Q", spoofed, 6, high_idx + 10_000)
        events.append(SyntheticFrameEvent("spoofed_window_shift", bytes(spoofed), False))

        # Legitimate out-of-order frame inside window (seq = high_idx - 10) MUST still pass
        in_window_idx = high_idx - 10
        events.append(SyntheticFrameEvent("in_window_reorder", frames[in_window_idx], True))

        # Stale frame at seq = 1 (delta = window_size + 4 >= window_size) MUST fail as stale
        events.append(SyntheticFrameEvent("stale_beyond_window", frames[1], False))
        return events

    @staticmethod
    def mutate_frame_tag(wire_frame: bytes, byte_offset_from_end: int = 1) -> bytes:
        """Flip one bit in the AEAD authentication tag to verify tag integrity enforcement."""
        if len(wire_frame) <= HEADER_STRUCT.size:
            raise ValueError("wire_frame too short to mutate tag")
        buf = bytearray(wire_frame)
        idx = len(buf) - byte_offset_from_end
        buf[idx] ^= 0x01
        return bytes(buf)

    @staticmethod
    def build_valid_handshake(psk: bytes) -> HandshakeProposal:
        """Create a compliant TLS/DTLS 1.3-style authenticated proposal."""
        offered = (CipherSuiteId.CHACHA20_POLY1305, CipherSuiteId.AES_256_GCM)
        srv_random = os.urandom(32)
        mac = TranscriptDowngradeValidator.compute_transcript_mac(
            psk=psk,
            client_version=PROTOCOL_VERSION_13,
            offered_ciphers=offered,
            server_version=PROTOCOL_VERSION_13,
            selected_cipher=CipherSuiteId.CHACHA20_POLY1305,
            server_random=srv_random,
        )
        return HandshakeProposal(
            client_version=PROTOCOL_VERSION_13,
            offered_ciphers=offered,
            server_selected_version=PROTOCOL_VERSION_13,
            server_selected_cipher=CipherSuiteId.CHACHA20_POLY1305,
            server_random=srv_random,
            transcript_mac=mac,
        )

    @staticmethod
    def build_downgrade_proposals(psk: bytes) -> List[Tuple_Downgrade]:
        """Produce three distinct synthetic downgrade/tampering test proposals."""
        valid = DatagramAdversarySimulator.build_valid_handshake(psk)
        # 1. Version rollback
        ver_rollback = HandshakeProposal(
            client_version=valid.client_version,
            offered_ciphers=valid.offered_ciphers,
            server_selected_version=LEGACY_DOWNGRADE_VERSION,
            server_selected_cipher=valid.server_selected_cipher,
            server_random=valid.server_random,
            transcript_mac=valid.transcript_mac,
        )
        # 2. Legacy null cipher injection
        cipher_downgrade = HandshakeProposal(
            client_version=valid.client_version,
            offered_ciphers=valid.offered_ciphers,
            server_selected_version=valid.server_selected_version,
            server_selected_cipher=CipherSuiteId.LEGACY_NULL_DOWNGRADE,
            server_random=valid.server_random,
            transcript_mac=valid.transcript_mac,
        )
        # 3. RFC 8446 Section 4.1.3 downgrade sentinel in ServerHello.random
        sentinel_random = valid.server_random[:24] + DOWNGRADE_SENTINEL_12
        sentinel_probe = HandshakeProposal(
            client_version=valid.client_version,
            offered_ciphers=valid.offered_ciphers,
            server_selected_version=valid.server_selected_version,
            server_selected_cipher=valid.server_selected_cipher,
            server_random=sentinel_random,
            transcript_mac=valid.transcript_mac,
        )
        return [ver_rollback, cipher_downgrade, sentinel_probe]


Tuple_Downgrade = HandshakeProposal
