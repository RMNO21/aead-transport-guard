"""
Stage 4 Tests: Quantile Variance Analysis, Thread-Contention Scaling & Formal Security Proof Audit.
"""

from __future__ import annotations

import pytest

from aead_transport_guard.blue_engine import SecurityProofAuditor
from aead_transport_guard.models import CipherSuiteId
from aead_transport_guard.red_engine import TransportVarianceAnalyzer


def test_summarize_latencies_quantiles_ci_and_validation() -> None:
    with pytest.raises(ValueError):
        TransportVarianceAnalyzer.summarize_latencies([])

    samples = [float(i) for i in range(1, 22)]  # 1.0 .. 21.0 us
    s = TransportVarianceAnalyzer.summarize_latencies(samples, payload_bytes=1400)
    assert s.sample_count == 21
    assert s.mean_us == pytest.approx(11.0, rel=1e-6)
    assert s.p25_us == pytest.approx(6.0, rel=1e-6)
    assert s.p50_us == pytest.approx(11.0, rel=1e-6)
    assert s.p75_us == pytest.approx(16.0, rel=1e-6)
    assert s.iqr_us == pytest.approx(10.0, rel=1e-6)
    assert s.p95_us == pytest.approx(20.0, rel=1e-6)
    assert s.p99_us == pytest.approx(20.8, rel=1e-6)
    assert s.ci95_low_us < s.mean_us < s.ci95_high_us
    assert s.tail_amplification_ratio == pytest.approx(20.8 / 11.0, rel=1e-6)
    assert s.mean_throughput_mib_s > 0.0


def test_aead_payload_and_x25519_variance_sweeps() -> None:
    aead_stats = TransportVarianceAnalyzer.run_aead_payload_variance_sweep(
        payload_sizes=(64, 1400),
        trials=5,
        frames_per_trial=40,
    )
    assert len(aead_stats) == 8  # 2 ciphers * 2 sizes * 2 ops
    for (cipher, size, op), summary in aead_stats.items():
        assert cipher in (CipherSuiteId.AES_256_GCM, CipherSuiteId.CHACHA20_POLY1305)
        assert size in (64, 1400)
        assert op in ("seal", "open")
        assert summary.sample_count == 5
        assert summary.ci95_low_us <= summary.mean_us <= summary.ci95_high_us
        assert summary.min_us <= summary.p25_us <= summary.p50_us <= summary.p75_us <= summary.p95_us <= summary.p99_us <= summary.max_us
        assert summary.mean_throughput_mib_s > 0.0

    x25519_stats = TransportVarianceAnalyzer.run_x25519_handshake_variance(
        trials=5, ops_per_trial=10
    )
    assert set(x25519_stats.keys()) == {
        "x25519_keygen",
        "x25519_ecdh_torsion",
        "mutual_handshake_2way",
        "sym_hkdf_ratchet",
        "pcs_x25519_ratchet",
    }
    for summary in x25519_stats.values():
        assert summary.sample_count == 5
        assert summary.mean_us > 0.0
        assert summary.ci95_low_us <= summary.mean_us <= summary.ci95_high_us


def test_multi_peer_thread_scaling_preserves_replay_isolation() -> None:
    pts = TransportVarianceAnalyzer.run_multi_peer_thread_scaling(
        worker_counts=(1, 4),
        peer_count=8,
        frames_per_peer=50,
        payload_bytes=512,
        replay_ratio=0.20,
    )
    assert len(pts) == 2
    for pt in pts:
        assert pt.total_frames == 400
        assert pt.accepted_packets == 320
        assert pt.pre_aead_blocked == 80
        assert pt.aead_calls == 320
        assert pt.aggregate_fps > 0.0
        assert pt.latency_summary.p99_us >= pt.latency_summary.p50_us


def test_formal_security_proof_audit_all_eight_invariants_pass() -> None:
    report = SecurityProofAuditor.run_full_audit()
    assert report.total_invariants == 8
    assert report.passed_invariants == 8
    assert report.failed_invariants == 0
    assert report.all_passed is True
    ids = [r.invariant_id for r in report.results]
    assert ids == [f"INV-{i}" for i in range(1, 9)]
    for res in report.results:
        assert res.passed is True
        assert res.trials_executed > 0
