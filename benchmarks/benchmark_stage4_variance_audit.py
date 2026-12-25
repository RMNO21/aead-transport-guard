"""
Stage 4 Empirical Benchmarks:
  1. Multi-Trial AEAD Seal/Open Quantile & 95% CI Sweep (64 B .. 16 KiB)
  2. Multi-Trial X25519 Handshake & FS/PCS Ratchet Dispersion
  3. Multi-Thread MultiPeerSessionTable Contention & Tail-Amplification Sweep
  4. Formal 8-Invariant Security Proof Audit Verification
"""

from __future__ import annotations

import dataclasses
import datetime
import json
import os
import platform
import time
from pathlib import Path

from aead_transport_guard.blue_engine import SecurityProofAuditor
from aead_transport_guard.models import CipherSuiteId
from aead_transport_guard.red_engine import TransportVarianceAnalyzer


def benchmark_aead_variance() -> list[dict]:
    print("=" * 98)
    print(" 1. AEAD QUANTILE LATENCY & 95% CI VARIANCE SWEEP (20 TRIALS x 250 FRAMES)")
    print("=" * 98)
    stats = TransportVarianceAnalyzer.run_aead_payload_variance_sweep(
        payload_sizes=(64, 512, 1400, 4096, 16384),
        trials=20,
        frames_per_trial=250,
    )
    rows: list[dict] = []
    for cipher in (CipherSuiteId.AES_256_GCM, CipherSuiteId.CHACHA20_POLY1305):
        print(f"\n--- {cipher.name} ---")
        for size in (64, 512, 1400, 4096, 16384):
            for op in ("seal", "open"):
                s = stats[(cipher, size, op)]
                rows.append({"cipher": cipher.name, "payload_bytes": size, "operation": op, **dataclasses.asdict(s)})
                print(
                    f"  {size:5d} B {op:<4} | mean={s.mean_us:5.2f} us (95% CI [{s.ci95_low_us:5.2f}, {s.ci95_high_us:5.2f}]) | "
                    f"P50={s.p50_us:5.2f} IQR={s.iqr_us:4.2f} P99={s.p99_us:5.2f} | "
                    f"CV={s.cv:5.3f} P99/P50={s.tail_amplification_ratio:4.2f} | {s.mean_throughput_mib_s:7.1f} MiB/s"
                )
    return rows


def benchmark_x25519_variance() -> dict[str, dict]:
    print("\n" + "=" * 98)
    print(" 2. X25519 HANDSHAKE & PCS RATCHET QUANTILE DISPERSION (20 TRIALS x 50 OPS)")
    print("=" * 98)
    stats = TransportVarianceAnalyzer.run_x25519_handshake_variance(trials=20, ops_per_trial=50)
    rows: dict[str, dict] = {}
    for name, s in stats.items():
        rows[name] = dataclasses.asdict(s)
        print(
            f"{name:<22} | mean={s.mean_us:6.2f} us (95% CI [{s.ci95_low_us:6.2f}, {s.ci95_high_us:6.2f}]) | "
            f"P50={s.p50_us:6.2f} IQR={s.iqr_us:5.2f} P99={s.p99_us:6.2f} | "
            f"CV={s.cv:5.3f} P99/P50={s.tail_amplification_ratio:4.2f}"
        )
    return rows


def benchmark_thread_scaling() -> list[dict]:
    print("\n" + "=" * 98)
    print(" 3. MULTI-PEER THREAD CONTENTION SCALING (16 PEERS, 1400 B, 20% REPLAYS)")
    print("=" * 98)
    pts = TransportVarianceAnalyzer.run_multi_peer_thread_scaling(
        worker_counts=(1, 2, 4, 8, 16),
        peer_count=16,
        frames_per_peer=250,
        payload_bytes=1400,
        replay_ratio=0.20,
        cipher_id=CipherSuiteId.AES_256_GCM,
    )
    for pt in pts:
        ls = pt.latency_summary
        print(
            f"w={pt.worker_threads:2d} | wall={pt.wall_time_ms:6.2f} ms | "
            f"fps={pt.aggregate_fps:8.1f} ({pt.throughput_mib_s:6.2f} MiB/s) | "
            f"pre_aead={pt.pre_aead_blocked}/{pt.total_frames} | "
            f"P50={ls.p50_us:5.2f} us P95={ls.p95_us:6.2f} us P99={ls.p99_us:6.2f} us (P99/P50={ls.tail_amplification_ratio:4.2f}x)"
        )
    return [dataclasses.asdict(pt) for pt in pts]


def run_security_proof_audit() -> dict:
    print("\n" + "=" * 98)
    print(" 4. FORMAL 8-INVARIANT PROTOCOL SECURITY PROOF AUDIT")
    print("=" * 98)
    report = SecurityProofAuditor.run_full_audit()
    for res in report.results:
        status = "PASS" if res.passed else "FAIL"
        print(
            f"[{status}] {res.invariant_id} ({res.rfc_reference:<26}) | "
            f"trials={res.trials_executed:4d} | {res.title} -> {res.detail}"
        )
    print(f"\nAudit Summary: {report.passed_invariants}/{report.total_invariants} invariants verified.")
    return dataclasses.asdict(report)


if __name__ == "__main__":
    t0 = time.perf_counter()
    aead = benchmark_aead_variance()
    x25519 = benchmark_x25519_variance()
    threads = benchmark_thread_scaling()
    audit = run_security_proof_audit()
    wall_s = round(time.perf_counter() - t0, 3)

    out_path = Path(__file__).resolve().parent.parent / "data" / "stage4_results.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "metadata": {
            "project": "aead-transport-guard",
            "script": "benchmarks/benchmark_stage4_variance_audit.py",
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "python_version": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "total_wall_s": wall_s,
        },
        "aead_variance": aead,
        "x25519_variance": x25519,
        "thread_scaling": threads,
        "invariant_audit": audit,
    }
    out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved raw telemetry to {out_path}")
