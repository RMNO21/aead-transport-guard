"""
Stage 2 Empirical Benchmarks:
  1. Reorder-Jitter vs Replay-Window Sizing Sweep
  2. Multi-Peer Concurrent Socket Transport (AF_UNIX SOCK_DGRAM & 127.0.0.1 UDP)
  3. Forged High-Sequence Tag-Flood Mitigation via Per-Peer Invalid-Tag Circuit Breaker
"""

from __future__ import annotations

import os
import statistics
import struct
import time

from aead_transport_guard.blue_engine import (
    AeadRecordCodec,
    MultiPeerSessionTable,
    pack_mux_frame,
)
from aead_transport_guard.models import CipherSuiteId, DropReason
from aead_transport_guard.red_engine import (
    MultiPeerStressHarness,
    ReorderJitterChannel,
)


def benchmark_reorder_jitter_sweep() -> None:
    print("=" * 84)
    print(" 1. REORDER-JITTER VS SLIDING-WINDOW SIZING SWEEP (2,000 FRAMES, 2% LOSS, 25% REPLAY)")
    print("=" * 84)
    print(
        f"{'jitter_std':>10} | {'window':>6} | {'false_stale':>11} | "
        f"{'stale_rate':>10} | {'pre_aead_rep':>12} | {'mean_us':>8} | {'p99_us':>8}"
    )
    print("-" * 84)
    for jitter in (2.0, 6.0, 12.0, 24.0):
        for win in (16, 32, 64, 128, 256, 512):
            m = ReorderJitterChannel.evaluate_reorder_sweep(
                window_size=win,
                jitter_std_packets=jitter,
                legitimate_count=2000,
                burst_loss_prob=0.02,
                replay_prob=0.25,
                spoof_prob=0.05,
                cipher_id=CipherSuiteId.CHACHA20_POLY1305,
                seed=2026,
            )
            print(
                f"{jitter:10.1f} | {win:6d} | {m.false_stale_drops:5d}/{m.total_legitimate:<5d} | "
                f"{m.false_stale_rate * 100.0:9.2f}% | "
                f"{m.replays_blocked_pre_aead:5d}/{m.replays_injected:<6d} | "
                f"{m.mean_latency_us:8.2f} | {m.p99_latency_us:8.2f}"
            )


def benchmark_multi_peer_socket_scaling() -> None:
    print("\n" + "=" * 84)
    print(" 2. CONCURRENT MULTI-PEER KERNEL SOCKET STRESS (1400 B MTU, 20% REPLAY FLOOD)")
    print("=" * 84)
    for mode in ("af_unix_dgram", "loopback_udp"):
        print(f"--- Transport Mode: {mode} ---")
        for cipher in (CipherSuiteId.AES_256_GCM, CipherSuiteId.CHACHA20_POLY1305):
            for peers in (1, 8, 32, 64):
                frames_per_peer = max(100, 3200 // peers)
                rep = MultiPeerStressHarness.run_socket_stress(
                    peer_count=peers,
                    frames_per_peer=frames_per_peer,
                    replay_ratio=0.20,
                    payload_bytes=1400,
                    cipher_id=cipher,
                    transport_mode=mode,  # type: ignore[arg-type]
                    window_size=256,
                    seed=101,
                )
                print(
                    f"{cipher.name:<18} | peers={peers:2d} | pkts={rep.total_frames:5d} "
                    f"(acc={rep.accepted_packets:4d}, pre_drop={rep.rejected_pre_aead:4d}) | "
                    f"{rep.throughput_fps:8.1f} fps ({rep.throughput_mib_s:6.2f} MiB/s) | "
                    f"P50={rep.p50_us:5.2f} us P95={rep.p95_us:5.2f} us P99={rep.p99_us:6.2f} us"
                )


def benchmark_forged_tag_circuit_breaker() -> None:
    print("\n" + "=" * 84)
    print(" 3. FORGED HIGH-SEQUENCE TAG-FLOOD MITIGATION (INVALID-TAG CIRCUIT BREAKER)")
    print("=" * 84)
    legit_count = 1000
    flood_count = 4000
    payload = b"S" * 1400

    for protected in (False, True):
        tbl = MultiPeerSessionTable(max_sessions=16)
        sched_legit = tbl.register_peer(1, os.urandom(32), CipherSuiteId.CHACHA20_POLY1305)
        sched_flood = tbl.register_peer(
            2,
            os.urandom(32),
            CipherSuiteId.CHACHA20_POLY1305,
            invalid_tag_rps=20.0 if protected else None,
            invalid_tag_burst=16,
        )
        assert sched_legit is not None and sched_flood is not None
        c_legit = AeadRecordCodec(sched_legit, start_epoch=1)
        c_flood = AeadRecordCodec(sched_flood, start_epoch=1)

        _, seed_flood_frame = c_flood.seal(payload)
        mixed_stream = []
        for idx in range(legit_count):
            _, fr = c_legit.seal(payload)
            mixed_stream.append(pack_mux_frame(1, fr))
            for k in range(flood_count // legit_count):
                forged = bytearray(seed_flood_frame)
                struct.pack_into("!Q", forged, 6, 10_000 + idx * 10 + k)
                mixed_stream.append(pack_mux_frame(2, bytes(forged)))

        legit_latencies = []
        t0 = time.perf_counter()
        for mux in mixed_stream:
            dec = tbl.process_mux_datagram(mux)
            if dec.accepted:
                legit_latencies.append(dec.latency_us)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        legit_latencies.sort()
        p99 = legit_latencies[int(0.99 * (len(legit_latencies) - 1))]
        label = "Circuit-Breaker (burst=16)" if protected else "Unprotected"
        print(
            f"{label:<28} | wall={elapsed_ms:6.2f} ms | "
            f"aead_calls={tbl.telemetry.aead_decrypt_calls:4d}/{len(mixed_stream)} | "
            f"rate_limited={tbl.telemetry.rejected_rate_limited:4d} | "
            f"bad_tag={tbl.telemetry.rejected_aead_tag:4d} | "
            f"legit_mean={statistics.mean(legit_latencies):5.2f} us legit_P99={p99:5.2f} us"
        )


if __name__ == "__main__":
    benchmark_reorder_jitter_sweep()
    benchmark_multi_peer_socket_scaling()
    benchmark_forged_tag_circuit_breaker()
