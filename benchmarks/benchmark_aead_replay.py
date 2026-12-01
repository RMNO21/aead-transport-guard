"""
Empirical Throughput, Pre-AEAD Replay-Flood Filtering & HKDF Rekeying Benchmark Suite.
"""

from __future__ import annotations

import os
import statistics
import time

from aead_transport_guard.blue_engine import (
    AeadRecordCodec,
    EpochKeySchedule,
    TransportDefenseEngine,
)
from aead_transport_guard.models import CipherSuiteId
from aead_transport_guard.red_engine import DatagramAdversarySimulator


def benchmark_aead_ciphers(iterations: int = 5000) -> None:
    print("=" * 78)
    print(" 1. OPENSSL C AEAD THROUGHPUT (SEAL + OPEN) ACROSS PAYLOAD SIZES")
    print("=" * 78)
    master = os.urandom(32)
    for cipher in (CipherSuiteId.CHACHA20_POLY1305, CipherSuiteId.AES_256_GCM):
        for size in (64, 512, 1400):
            sched = EpochKeySchedule(master, cipher_id=cipher, rekey_threshold=10_000_000)
            codec = AeadRecordCodec(sched, start_epoch=1)
            payload = b"A" * size
            frames = [codec.seal(payload)[1] for _ in range(iterations)]

            t0 = time.perf_counter()
            codec_seal = AeadRecordCodec(sched, start_epoch=2)
            for _ in range(iterations):
                codec_seal.seal(payload)
            seal_s = time.perf_counter() - t0

            t1 = time.perf_counter()
            for fr in frames:
                codec.open_frame(fr)
            open_s = time.perf_counter() - t1

            total_mb = (iterations * size) / (1024.0 * 1024.0)
            print(
                f"{cipher.name:<18} | {size:4d} B | "
                f"seal={seal_s / iterations * 1e6:6.2f} us ({total_mb / seal_s:7.1f} MiB/s) | "
                f"open={open_s / iterations * 1e6:6.2f} us ({total_mb / open_s:7.1f} MiB/s)"
            )


def benchmark_replay_flood_savings(legitimate_count: int = 1000, replay_ratio: float = 0.80) -> None:
    print("\n" + "=" * 78)
    print(" 2. PRE-AEAD SLIDING-WINDOW MITIGATION UNDER 80% REPLAY FLOOD")
    print("=" * 78)
    master = os.urandom(32)
    for payload_bytes in (1400, 16384):
        print(f"--- Payload Size: {payload_bytes} B ---")
        for cipher in (CipherSuiteId.CHACHA20_POLY1305, CipherSuiteId.AES_256_GCM):
            sched = EpochKeySchedule(master, cipher_id=cipher, rekey_threshold=10_000_000)
            sender = AeadRecordCodec(sched, start_epoch=1)
            stream = DatagramAdversarySimulator.build_replay_flood_stream(
                sender,
                legitimate_count=legitimate_count,
                replay_ratio=replay_ratio,
                payload_bytes=payload_bytes,
                seed=2026,
            )

            # Baseline: naive decrypt-all (invokes AEAD open_frame on every frame before checking replay)
            t_naive_0 = time.perf_counter()
            for ev in stream:
                sender.open_frame(ev.wire_frame)
            naive_ms = (time.perf_counter() - t_naive_0) * 1000.0

            # Guarded: pre-AEAD O(1) sliding window bitmask
            defense = TransportDefenseEngine(sched, window_size=256, min_active_epoch=1)
            t_guard_0 = time.perf_counter()
            for ev in stream:
                defense.process_datagram(ev.wire_frame)
            guard_ms = (time.perf_counter() - t_guard_0) * 1000.0

            pre_aead_total = (
                defense.telemetry.rejected_pre_aead_replay
                + defense.telemetry.rejected_stale_window
            )
            savings_pct = ((naive_ms - guard_ms) / naive_ms) * 100.0
            print(
                f"{cipher.name:<18} | frames={len(stream)} (legit={defense.telemetry.accepted_packets}, "
                f"pre_aead_dropped={pre_aead_total}) | "
                f"naive={naive_ms:6.2f} ms vs guard={guard_ms:6.2f} ms ({savings_pct:+5.1f}%) | "
                f"mean_frame={statistics.mean(defense.telemetry.latencies_us):5.2f} us | "
                f"aead_calls={defense.telemetry.aead_decrypt_calls}/{len(stream)}"
            )


def benchmark_hkdf_rekey_overhead(epochs: int = 2000) -> None:
    print("\n" + "=" * 78)
    print(" 3. HKDF-SHA256 EPOCH KEY DERIVATION OVERHEAD")
    print("=" * 78)
    master = os.urandom(32)
    sched = EpochKeySchedule(master, cipher_id=CipherSuiteId.CHACHA20_POLY1305)
    t0 = time.perf_counter()
    for ep in range(1, epochs + 1):
        sched.derive_epoch(ep)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    print(f"Derived {epochs} HKDF-SHA256 epochs in {elapsed_ms:.2f} ms ({elapsed_ms * 1000.0 / epochs:.2f} us/epoch)")


if __name__ == "__main__":
    benchmark_aead_ciphers()
    benchmark_replay_flood_savings()
    benchmark_hkdf_rekey_overhead()
