"""
Comprehensive Unit & Adversarial Invariant Tests for AEAD-TransportGuard.
"""

from __future__ import annotations

import os
import socket
import struct

import pytest

from aead_transport_guard.blue_engine import (
    AeadRecordCodec,
    EpochKeySchedule,
    SlidingReplayWindow,
    TranscriptDowngradeValidator,
    TransportDefenseEngine,
)
from aead_transport_guard.models import CipherSuiteId, DropReason
from aead_transport_guard.red_engine import DatagramAdversarySimulator


@pytest.mark.parametrize(
    "cipher_id",
    [CipherSuiteId.CHACHA20_POLY1305, CipherSuiteId.AES_256_GCM],
)
def test_aead_seal_open_roundtrip_and_aad_integrity(cipher_id: CipherSuiteId) -> None:
    master = os.urandom(32)
    schedule = EpochKeySchedule(master_secret=master, cipher_id=cipher_id)
    sender = AeadRecordCodec(schedule, start_epoch=1)
    receiver = TransportDefenseEngine(schedule, window_size=64, min_active_epoch=1)

    hdr, frame = sender.seal(b"telemetry-payload-01")
    assert hdr.epoch == 1
    assert hdr.seq_num == 0

    dec = receiver.process_datagram(frame)
    assert dec.accepted is True
    assert dec.reason == DropReason.ACCEPTED
    assert dec.plaintext == b"telemetry-payload-01"
    assert dec.aead_invoked is True

    # Tag mutation must fail AEAD authentication
    tampered_tag = DatagramAdversarySimulator.mutate_frame_tag(frame)
    # Build fresh sequence header so replay filter doesn't drop before AEAD
    hdr2, frame2 = sender.seal(b"telemetry-payload-02")
    tampered_tag2 = DatagramAdversarySimulator.mutate_frame_tag(frame2)
    dec_bad = receiver.process_datagram(tampered_tag2)
    assert dec_bad.accepted is False
    assert dec_bad.reason == DropReason.AEAD_TAG_INVALID
    assert dec_bad.aead_invoked is True

    # Valid frame2 after failed tampered_tag2 must still succeed (window not polluted)
    dec_ok2 = receiver.process_datagram(frame2)
    assert dec_ok2.accepted is True
    assert dec_ok2.seq_num == hdr2.seq_num


def test_sliding_window_reorder_stale_and_window_shift_immunity() -> None:
    master = os.urandom(32)
    schedule = EpochKeySchedule(master_secret=master, cipher_id=CipherSuiteId.CHACHA20_POLY1305)
    sender = AeadRecordCodec(schedule, start_epoch=1)
    defense = TransportDefenseEngine(schedule, window_size=64, min_active_epoch=1)

    events = DatagramAdversarySimulator.build_reordering_and_window_probe_stream(
        sender, window_size=64
    )
    decisions = [defense.process_datagram(ev.wire_frame) for ev in events]

    # init_seq_0 -> accepted
    assert decisions[0].accepted is True
    # jump_high -> accepted
    assert decisions[1].accepted is True
    # spoofed_window_shift -> rejected AEAD_TAG_INVALID and MUST NOT advance window
    assert decisions[2].accepted is False
    assert decisions[2].reason == DropReason.AEAD_TAG_INVALID
    # in_window_reorder -> accepted because spoofed frame did not shift window!
    assert decisions[3].accepted is True
    assert decisions[3].reason == DropReason.ACCEPTED
    # stale_beyond_window -> rejected pre-AEAD without invoking OpenSSL decrypt
    assert decisions[4].accepted is False
    assert decisions[4].reason == DropReason.REPLAY_STALE_WINDOW
    assert decisions[4].aead_invoked is False


def test_replay_flood_blocked_pre_aead() -> None:
    master = os.urandom(32)
    schedule = EpochKeySchedule(master_secret=master, cipher_id=CipherSuiteId.AES_256_GCM)
    sender = AeadRecordCodec(schedule, start_epoch=1)
    defense = TransportDefenseEngine(schedule, window_size=256, min_active_epoch=1)

    stream = DatagramAdversarySimulator.build_replay_flood_stream(
        sender, legitimate_count=50, replay_ratio=0.80, payload_bytes=256, seed=7
    )
    for ev in stream:
        dec = defense.process_datagram(ev.wire_frame)
        assert dec.accepted == ev.expected_accepted

    assert defense.telemetry.accepted_packets == 50
    assert defense.telemetry.rejected_pre_aead_replay == len(stream) - 50
    # AEAD decryption was ONLY invoked for the 50 legitimate frames!
    assert defense.telemetry.aead_decrypt_calls == 50


def test_hkdf_epoch_rekey_avoids_nonce_reuse() -> None:
    master = os.urandom(32)
    schedule = EpochKeySchedule(
        master_secret=master,
        cipher_id=CipherSuiteId.CHACHA20_POLY1305,
        rekey_threshold=5,
    )
    sender = AeadRecordCodec(schedule, start_epoch=1)
    defense = TransportDefenseEngine(schedule, window_size=64, min_active_epoch=1)

    seen_nonces = set()
    for i in range(12):
        hdr, frame = sender.seal(f"packet-{i}".encode("ascii"))
        mat = schedule.derive_epoch(hdr.epoch)
        nonce = mat.build_nonce(hdr.seq_num)
        assert nonce not in seen_nonces
        seen_nonces.add(nonce)

        dec = defense.process_datagram(frame)
        assert dec.accepted is True
        assert dec.plaintext == f"packet-{i}".encode("ascii")

    # Threshold=5 over 12 packets: epochs 1 (0..4), 2 (0..4), 3 (0..1) -> 2 rekey events
    assert defense.current_epoch == 3
    assert defense.telemetry.rekey_events == 2


def test_transcript_downgrade_defense() -> None:
    psk = os.urandom(32)
    valid = DatagramAdversarySimulator.build_valid_handshake(psk)
    ok, reason = TranscriptDowngradeValidator.validate(psk, valid)
    assert ok is True
    assert reason == DropReason.ACCEPTED

    downgrades = DatagramAdversarySimulator.build_downgrade_proposals(psk)
    assert len(downgrades) == 3
    for bad in downgrades:
        ok_bad, reason_bad = TranscriptDowngradeValidator.validate(psk, bad)
        assert ok_bad is False
        assert reason_bad == DropReason.DOWNGRADE_DETECTED


def test_isolated_unix_dgram_socketpair_transport() -> None:
    """Verify full wire-frame transport over an isolated AF_UNIX SOCK_DGRAM pair."""
    master = os.urandom(32)
    schedule = EpochKeySchedule(master_secret=master, cipher_id=CipherSuiteId.CHACHA20_POLY1305)
    sender = AeadRecordCodec(schedule, start_epoch=1)
    defense = TransportDefenseEngine(schedule, window_size=64, min_active_epoch=1)

    tx_sock, rx_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        rx_sock.settimeout(1.0)
        _, frame = sender.seal(b"isolated-ipc-record")
        tx_sock.sendall(frame)
        # Replay the exact same datagram over the IPC socket
        tx_sock.sendall(frame)

        d1 = defense.process_datagram(rx_sock.recv(4096))
        d2 = defense.process_datagram(rx_sock.recv(4096))

        assert d1.accepted is True
        assert d1.plaintext == b"isolated-ipc-record"
        assert d2.accepted is False
        assert d2.reason == DropReason.REPLAY_DUPLICATE
        assert d2.aead_invoked is False
    finally:
        tx_sock.close()
        rx_sock.close()


def test_sliding_window_unit_boundaries() -> None:
    win = SlidingReplayWindow(window_size=64)
    assert win.check(0) is None
    win.commit(0)
    assert win.check(0) == DropReason.REPLAY_DUPLICATE

    win.commit(63)
    assert win.check(0) == DropReason.REPLAY_DUPLICATE
    assert win.check(1) is None
    win.commit(64)
    assert win.check(0) == DropReason.REPLAY_STALE_WINDOW
    assert win.check(1) is None

    # Invalid malformed header length
    empty_sched = EpochKeySchedule(os.urandom(32), CipherSuiteId.AES_256_GCM)
    engine = TransportDefenseEngine(empty_sched)
    mal = engine.process_datagram(b"short")
    assert mal.reason == DropReason.MALFORMED_FRAME
    bad_hdr = struct.pack("!HHHQ", 0x0304, 0x9999, 1, 0) + b"\x00" * 20
    unsup = engine.process_datagram(bad_hdr)
    assert unsup.reason == DropReason.UNSUPPORTED_CIPHER
