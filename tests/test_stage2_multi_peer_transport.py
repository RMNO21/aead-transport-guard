"""
Unit & Adversarial Integration Tests for Stage 2:
Multi-Peer Session Table, Isolated Socket/Loopback Harness, Rate Guard, and Reorder Sweeps.
"""

from __future__ import annotations

import os
import struct
import time

import pytest

from aead_transport_guard.blue_engine import (
    AeadRecordCodec,
    MultiPeerSessionTable,
    pack_mux_frame,
    unpack_mux_frame,
)
from aead_transport_guard.models import CipherSuiteId, DropReason
from aead_transport_guard.red_engine import (
    IsolatedSocketChannel,
    MultiPeerStressHarness,
    ReorderJitterChannel,
)


def test_multi_peer_mux_routing_and_cross_session_isolation() -> None:
    table = MultiPeerSessionTable(max_sessions=16)
    # Even with identical master secrets, session_context HKDF binding prevents cross-peer replay
    shared_secret = os.urandom(32)
    sched_a = table.register_peer(1001, shared_secret, CipherSuiteId.CHACHA20_POLY1305)
    sched_b = table.register_peer(1002, shared_secret, CipherSuiteId.CHACHA20_POLY1305)
    assert sched_a is not None and sched_b is not None

    codec_a = AeadRecordCodec(sched_a, start_epoch=1)
    codec_b = AeadRecordCodec(sched_b, start_epoch=1)

    _, frame_a = codec_a.seal(b"peer-A-secret")
    _, frame_b = codec_b.seal(b"peer-B-secret")

    # Normal mux routing succeeds
    mux_a = pack_mux_frame(1001, frame_a)
    sid_parsed, inner = unpack_mux_frame(mux_a)
    assert sid_parsed == 1001 and inner == frame_a

    dec_a = table.process_mux_datagram(mux_a)
    assert dec_a.accepted is True
    assert dec_a.plaintext == b"peer-A-secret"

    # Cross-session injection: send Peer A's sealed frame tagged with Peer B's session_id
    cross_mux = pack_mux_frame(1002, frame_a)
    dec_cross = table.process_mux_datagram(cross_mux)
    assert dec_cross.accepted is False
    assert dec_cross.reason == DropReason.AEAD_TAG_INVALID

    # Peer B's own valid frame must still be accepted cleanly (window unpolluted)
    dec_b = table.process_mux_datagram(pack_mux_frame(1002, frame_b))
    assert dec_b.accepted is True
    assert dec_b.plaintext == b"peer-B-secret"

    # Unknown session_id rejected prior to AEAD
    dec_unknown = table.process_mux_datagram(pack_mux_frame(9999, frame_a))
    assert dec_unknown.accepted is False
    assert dec_unknown.reason == DropReason.UNKNOWN_PEER
    assert dec_unknown.aead_invoked is False


def test_session_table_lru_eviction_strict_capacity_and_ttl() -> None:
    # 1. Strict capacity mode (evict_lru=False)
    strict_tbl = MultiPeerSessionTable(max_sessions=2, evict_lru=False)
    assert strict_tbl.register_peer(1, os.urandom(32)) is not None
    assert strict_tbl.register_peer(2, os.urandom(32)) is not None
    assert strict_tbl.register_peer(3, os.urandom(32)) is None
    assert strict_tbl.telemetry.rejected_capacity_exceeded == 1

    # 2. LRU eviction mode (evict_lru=True)
    lru_tbl = MultiPeerSessionTable(max_sessions=2, evict_lru=True)
    s1 = lru_tbl.register_peer(1, os.urandom(32))
    s2 = lru_tbl.register_peer(2, os.urandom(32))
    assert s1 is not None and s2 is not None

    # Touch peer 1 so peer 2 becomes the least recently used
    c1 = AeadRecordCodec(s1, start_epoch=1)
    assert lru_tbl.process_peer_datagram(1, c1.seal(b"keep-1")[1]).accepted is True

    # Registering peer 3 evicts peer 2, preserving peer 1
    assert lru_tbl.register_peer(3, os.urandom(32)) is not None
    assert lru_tbl.has_peer(1) is True
    assert lru_tbl.has_peer(2) is False
    assert lru_tbl.has_peer(3) is True
    assert lru_tbl.telemetry.evicted_sessions == 1

    # 3. Idle TTL reaping
    ttl_tbl = MultiPeerSessionTable(max_sessions=4, idle_timeout_s=0.05)
    assert ttl_tbl.register_peer(10, os.urandom(32)) is not None
    time.sleep(0.07)
    removed = ttl_tbl.purge_expired()
    assert removed == 1
    assert ttl_tbl.has_peer(10) is False


def test_per_peer_invalid_tag_circuit_breaker_and_replay_isolation() -> None:
    table = MultiPeerSessionTable(max_sessions=8)
    sched = table.register_peer(
        session_id=42,
        master_secret=os.urandom(32),
        cipher_id=CipherSuiteId.AES_256_GCM,
        window_size=128,
        invalid_tag_rps=1.0,
        invalid_tag_burst=3,
    )
    assert sched is not None
    codec = AeadRecordCodec(sched, start_epoch=1)

    _, valid_frame = codec.seal(b"legit-0")
    assert table.process_peer_datagram(42, valid_frame).accepted is True

    # Pre-AEAD replays MUST be blocked as REPLAY_DUPLICATE without draining invalid-tag tokens
    for _ in range(10):
        rep_dec = table.process_peer_datagram(42, valid_frame)
        assert rep_dec.reason == DropReason.REPLAY_DUPLICATE
        assert rep_dec.aead_invoked is False

    # Now flood forged high-sequence frames with invalid AEAD tags
    # First 3 hit OpenSSL and fail AEAD_TAG_INVALID; subsequent ones are blocked by PEER_RATE_LIMITED
    for i in range(1, 8):
        forged = bytearray(valid_frame)
        struct.pack_into("!Q", forged, 6, 1000 + i)
        dec = table.process_peer_datagram(42, bytes(forged))
        if i <= 3:
            assert dec.reason == DropReason.AEAD_TAG_INVALID
            assert dec.aead_invoked is True
        else:
            assert dec.reason == DropReason.PEER_RATE_LIMITED
            assert dec.aead_invoked is False

    stats = table.snapshot_stats()[42]
    assert stats.rejected_pre_aead == 10
    assert stats.rejected_aead_tag == 3
    assert stats.rejected_rate_limited == 4


@pytest.mark.parametrize("mode", ["af_unix_dgram", "loopback_udp"])
def test_isolated_socket_channel_and_multi_peer_stress_harness(mode: str) -> None:
    table = MultiPeerSessionTable(max_sessions=4)
    sched = table.register_peer(7, os.urandom(32), CipherSuiteId.CHACHA20_POLY1305)
    assert sched is not None
    codec = AeadRecordCodec(sched, start_epoch=1)
    _, frame = codec.seal(b"kernel-isolated-payload")
    mux = pack_mux_frame(7, frame)

    with IsolatedSocketChannel(mode=mode) as ch:  # type: ignore[arg-type]
        ch.send_frame(mux)
        ch.send_frame(mux)
        d1 = table.process_mux_datagram(ch.recv_frame())
        d2 = table.process_mux_datagram(ch.recv_frame())
        assert d1.accepted is True
        assert d1.plaintext == b"kernel-isolated-payload"
        assert d2.reason == DropReason.REPLAY_DUPLICATE

    report = MultiPeerStressHarness.run_socket_stress(
        peer_count=4,
        frames_per_peer=60,
        replay_ratio=0.25,
        payload_bytes=512,
        cipher_id=CipherSuiteId.AES_256_GCM,
        transport_mode=mode,  # type: ignore[arg-type]
        window_size=128,
    )
    assert report.accepted_packets == 4 * 60
    assert report.rejected_pre_aead == report.total_frames - report.accepted_packets
    assert report.throughput_fps > 0.0
    assert report.p99_us >= report.p50_us


def test_reorder_jitter_window_sizing_tradeoff() -> None:
    # Under jitter_std=10.0 packets, a tiny 16-bit window drops legitimate reordered frames
    small_win = ReorderJitterChannel.evaluate_reorder_sweep(
        window_size=16,
        jitter_std_packets=10.0,
        legitimate_count=600,
        burst_loss_prob=0.0,
        replay_prob=0.20,
        spoof_prob=0.05,
        seed=99,
    )
    large_win = ReorderJitterChannel.evaluate_reorder_sweep(
        window_size=256,
        jitter_std_packets=10.0,
        legitimate_count=600,
        burst_loss_prob=0.0,
        replay_prob=0.20,
        spoof_prob=0.05,
        seed=99,
    )
    assert small_win.false_stale_drops > 0
    assert large_win.false_stale_drops == 0
    assert large_win.accepted_legitimate == large_win.total_legitimate
    assert large_win.replays_blocked_pre_aead == large_win.replays_injected
    assert large_win.spoofs_rejected == large_win.spoofs_injected
