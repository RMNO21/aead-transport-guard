"""
Empirical Quantile Latency, Throughput Variance & Multi-Thread Scaling Analyzer.

Computes nonparametric quantiles (P25, P50, P75, P95, P99, IQR), coefficient of
variation (CV), tail-amplification ratio (P99/P50), and Student-t 95% confidence
intervals across AEAD datagram sizes, X25519 key-exchange steps, and multi-thread
MultiPeerSessionTable contention sweeps.
"""

from __future__ import annotations

import concurrent.futures
import math
import os
import time
from typing import Dict, List, Optional, Sequence, Tuple

from aead_transport_guard.blue_engine.aead_codec import AeadRecordCodec, EpochKeySchedule
from aead_transport_guard.blue_engine.rekey_engine import (
    PcsRekeyManager,
    RatchetEpochSchedule,
    X25519KeyExchange,
)
from aead_transport_guard.blue_engine.session_table import MultiPeerSessionTable
from aead_transport_guard.models import (
    CipherSuiteId,
    QuantileVarianceSummary,
    ThreadScalingPoint,
)
from aead_transport_guard.red_engine.datagram_adversary import DatagramAdversarySimulator

# Two-sided Student-t 95% critical values (alpha = 0.05) for df = 1..30
_T_CRIT_95: Dict[int, float] = {
    1: 12.7062,
    2: 4.3027,
    3: 3.1824,
    4: 2.7764,
    5: 2.5706,
    6: 2.4469,
    7: 2.3646,
    8: 2.3060,
    9: 2.2622,
    10: 2.2281,
    11: 2.2010,
    12: 2.1788,
    13: 2.1604,
    14: 2.1448,
    15: 2.1314,
    16: 2.1199,
    17: 2.1098,
    18: 2.1009,
    19: 2.0930,
    20: 2.0860,
    21: 2.0796,
    22: 2.0739,
    23: 2.0687,
    24: 2.0639,
    25: 2.0595,
    26: 2.0555,
    27: 2.0518,
    28: 2.0484,
    29: 2.0452,
    30: 2.0423,
}


def _linear_quantile(sorted_vals: Sequence[float], q: float) -> float:
    if len(sorted_vals) == 1:
        return float(sorted_vals[0])
    pos = q * (len(sorted_vals) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return float(sorted_vals[lo])
    frac = pos - lo
    return float(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac)


def _student_t_95(df: int) -> float:
    if df <= 0:
        return 0.0
    if df in _T_CRIT_95:
        return _T_CRIT_95[df]
    z = 1.95996398454
    return z + (z ** 3 + z) / (4.0 * df)


class TransportVarianceAnalyzer:
    """Statistical analyzer for AEAD/X25519 latency dispersion and thread-scaling sweeps."""

    @staticmethod
    def summarize_latencies(
        samples_us: Sequence[float],
        payload_bytes: Optional[int] = None,
    ) -> QuantileVarianceSummary:
        """Compute nonparametric quantiles, CV, P99/P50 tail ratio, and 95% CI."""
        if not samples_us:
            raise ValueError("samples_us must be non-empty")

        ordered = sorted(float(x) for x in samples_us)
        n = len(ordered)
        mean_us = sum(ordered) / n

        if n > 1:
            var = sum((x - mean_us) ** 2 for x in ordered) / (n - 1)
            stdev_us = math.sqrt(var)
            se = stdev_us / math.sqrt(n)
            margin = _student_t_95(n - 1) * se
        else:
            stdev_us = 0.0
            margin = 0.0

        p25 = _linear_quantile(ordered, 0.25)
        p50 = _linear_quantile(ordered, 0.50)
        p75 = _linear_quantile(ordered, 0.75)
        p95 = _linear_quantile(ordered, 0.95)
        p99 = _linear_quantile(ordered, 0.99)
        cv = (stdev_us / mean_us) if mean_us > 0.0 else 0.0
        tail_amp = (p99 / p50) if p50 > 0.0 else 1.0
        throughput_mib_s = 0.0
        if payload_bytes is not None and payload_bytes > 0 and mean_us > 0.0:
            throughput_mib_s = (payload_bytes / (1024.0 * 1024.0)) / (mean_us * 1e-6)

        return QuantileVarianceSummary(
            sample_count=n,
            mean_us=mean_us,
            stdev_us=stdev_us,
            cv=cv,
            min_us=ordered[0],
            p25_us=p25,
            p50_us=p50,
            p75_us=p75,
            iqr_us=p75 - p25,
            p95_us=p95,
            p99_us=p99,
            max_us=ordered[-1],
            ci95_low_us=max(0.0, mean_us - margin),
            ci95_high_us=mean_us + margin,
            tail_amplification_ratio=tail_amp,
            mean_throughput_mib_s=throughput_mib_s,
        )

    @classmethod
    def run_aead_payload_variance_sweep(
        cls,
        payload_sizes: Sequence[int] = (64, 512, 1400, 4096, 16384),
        trials: int = 20,
        frames_per_trial: int = 250,
    ) -> Dict[Tuple[CipherSuiteId, int, str], QuantileVarianceSummary]:
        """
        Measure multi-trial Seal and Open latency & throughput distributions across
        AEAD cipher suites and payload sizes.
        """
        results: Dict[Tuple[CipherSuiteId, int, str], QuantileVarianceSummary] = {}
        secret = os.urandom(32)

        for cipher in (CipherSuiteId.AES_256_GCM, CipherSuiteId.CHACHA20_POLY1305):
            for size in payload_sizes:
                payload = os.urandom(size)
                seal_means_us: List[float] = []
                open_means_us: List[float] = []

                for _ in range(trials):
                    tx_codec = AeadRecordCodec(
                        EpochKeySchedule(secret, cipher, rekey_threshold=1_000_000)
                    )
                    rx_codec = AeadRecordCodec(
                        EpochKeySchedule(secret, cipher, rekey_threshold=1_000_000)
                    )

                    t0 = time.perf_counter()
                    frames = [tx_codec.seal(payload)[1] for _ in range(frames_per_trial)]
                    seal_means_us.append(((time.perf_counter() - t0) * 1e6) / frames_per_trial)

                    t1 = time.perf_counter()
                    for frame in frames:
                        rx_codec.open_frame(frame)
                    open_means_us.append(((time.perf_counter() - t1) * 1e6) / frames_per_trial)

                results[(cipher, size, "seal")] = cls.summarize_latencies(
                    seal_means_us, payload_bytes=size
                )
                results[(cipher, size, "open")] = cls.summarize_latencies(
                    open_means_us, payload_bytes=size
                )
        return results

    @classmethod
    def run_x25519_handshake_variance(
        cls,
        trials: int = 20,
        ops_per_trial: int = 50,
    ) -> Dict[str, QuantileVarianceSummary]:
        """Measure multi-trial latency dispersion for Curve25519 and ratchet steps."""
        auth_psk = os.urandom(32)
        priv_a, _ = X25519KeyExchange.generate_keypair()
        _, pub_b = X25519KeyExchange.generate_keypair()

        keygen_means: List[float] = []
        ecdh_means: List[float] = []
        hs_means: List[float] = []
        sym_means: List[float] = []
        pcs_means: List[float] = []

        for t_idx in range(trials):
            t0 = time.perf_counter()
            for _ in range(ops_per_trial):
                X25519KeyExchange.generate_keypair()
            keygen_means.append(((time.perf_counter() - t0) * 1e6) / ops_per_trial)

            t0 = time.perf_counter()
            for _ in range(ops_per_trial):
                X25519KeyExchange.compute_shared_secret(priv_a, pub_b)
            ecdh_means.append(((time.perf_counter() - t0) * 1e6) / ops_per_trial)

            t0 = time.perf_counter()
            for i in range(ops_per_trial):
                sid = 10_000 + t_idx * ops_per_trial + i
                ipriv, imsg = X25519KeyExchange.create_initiator_hello(auth_psk, sid)
                _, rmsg, _ = X25519KeyExchange.respond_and_establish(auth_psk, imsg, sid)
                assert rmsg is not None
                X25519KeyExchange.finalize_initiator(auth_psk, ipriv, imsg, rmsg)
            hs_means.append(((time.perf_counter() - t0) * 1e6) / ops_per_trial)

            sym_sched = RatchetEpochSchedule(
                os.urandom(32), CipherSuiteId.CHACHA20_POLY1305, grace_epochs=1
            )
            t0 = time.perf_counter()
            for ep in range(2, 2 + ops_per_trial):
                sym_sched.derive_epoch(ep)
            sym_means.append(((time.perf_counter() - t0) * 1e6) / ops_per_trial)

            pcs_sched = RatchetEpochSchedule(
                os.urandom(32), CipherSuiteId.CHACHA20_POLY1305, grace_epochs=1
            )
            mgr = PcsRekeyManager(1, pcs_sched, auth_psk, rekey_rps=None)
            pairs = [
                PcsRekeyManager.build_rekey_pair(auth_psk, 1, 2 + i)
                for i in range(ops_per_trial)
            ]
            t0 = time.perf_counter()
            for _, resp_priv, frame in pairs:
                out = mgr.process_rekey_frame(frame, resp_priv, peer_is_initiator=True)
                assert out.accepted
            pcs_means.append(((time.perf_counter() - t0) * 1e6) / ops_per_trial)

        return {
            "x25519_keygen": cls.summarize_latencies(keygen_means),
            "x25519_ecdh_torsion": cls.summarize_latencies(ecdh_means),
            "mutual_handshake_2way": cls.summarize_latencies(hs_means),
            "sym_hkdf_ratchet": cls.summarize_latencies(sym_means),
            "pcs_x25519_ratchet": cls.summarize_latencies(pcs_means),
        }

    @classmethod
    def run_multi_peer_thread_scaling(
        cls,
        worker_counts: Sequence[int] = (1, 2, 4, 8, 16),
        peer_count: int = 16,
        frames_per_peer: int = 150,
        payload_bytes: int = 1400,
        replay_ratio: float = 0.20,
        cipher_id: CipherSuiteId = CipherSuiteId.AES_256_GCM,
    ) -> List[ThreadScalingPoint]:
        """
        Evaluate MultiPeerSessionTable throughput and tail-latency amplification
        across concurrent receiver thread counts `worker_counts`.
        """
        points: List[ThreadScalingPoint] = []
        master_secret = os.urandom(32)

        for workers in worker_counts:
            table = MultiPeerSessionTable(max_sessions=max(64, peer_count * 2))
            peer_streams: Dict[int, List[bytes]] = {}
            for p_idx in range(peer_count):
                sid = 1000 + p_idx
                sched = table.register_peer(
                    sid,
                    master_secret,
                    cipher_id=cipher_id,
                    window_size=256,
                    bind_session_context=True,
                )
                assert sched is not None
                tx_codec = AeadRecordCodec(
                    EpochKeySchedule(
                        master_secret,
                        cipher_id=cipher_id,
                        session_context=sched.session_context,
                    ),
                    start_epoch=1,
                )
                legit = max(1, int(round(frames_per_peer * (1.0 - replay_ratio))))
                events = DatagramAdversarySimulator.build_replay_flood_stream(
                    tx_codec,
                    legitimate_count=legit,
                    replay_ratio=replay_ratio,
                    payload_bytes=payload_bytes,
                    seed=700 + p_idx,
                )
                peer_streams[sid] = [ev.wire_frame for ev in events]

            # Partition peers evenly across worker threads to preserve per-peer sequence order
            buckets: List[List[Tuple[int, bytes]]] = [[] for _ in range(workers)]
            for idx, (sid, frames) in enumerate(peer_streams.items()):
                bucket = buckets[idx % workers]
                for f in frames:
                    bucket.append((sid, f))

            def _worker(items: List[Tuple[int, bytes]]) -> None:
                for sid, wire_frame in items:
                    table.process_peer_datagram(sid, wire_frame)

            t0 = time.perf_counter()
            if workers == 1:
                _worker(buckets[0])
            else:
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
                    futs = [pool.submit(_worker, b) for b in buckets if b]
                    for fut in futs:
                        fut.result()
            elapsed_s = max(1e-9, time.perf_counter() - t0)

            tel = table.telemetry
            total_frames = tel.total_packets
            agg_fps = total_frames / elapsed_s
            mib_s = (total_frames * payload_bytes) / (1024.0 * 1024.0) / elapsed_s
            summary = cls.summarize_latencies(tel.latencies_us, payload_bytes=payload_bytes)
            points.append(
                ThreadScalingPoint(
                    worker_threads=workers,
                    peer_count=peer_count,
                    total_frames=total_frames,
                    wall_time_ms=elapsed_s * 1000.0,
                    aggregate_fps=agg_fps,
                    throughput_mib_s=mib_s,
                    accepted_packets=tel.accepted_packets,
                    pre_aead_blocked=tel.rejected_pre_aead,
                    aead_calls=tel.aead_decrypt_calls,
                    latency_summary=summary,
                )
            )
        return points
