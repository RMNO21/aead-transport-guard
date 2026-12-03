"""
Stage 3 Empirical Benchmarks:
  1. X25519 Ephemeral Keygen, Scalar Multiplication & Full Authenticated Handshake Latency
  2. PCS X25519 Ratchet vs Symmetric HKDF Step & Amortized Rekey-Interval Overhead
  3. State-Compromise Forward Secrecy (FS) & Post-Compromise Security (PCS) Audit
  4. Pre-ECDH Rekey-Flood Filtering CPU Savings (85% Control-Plane Flood)
"""

from __future__ import annotations

import os
import statistics
import time
from typing import List, Sequence

from aead_transport_guard.blue_engine import (
    AeadRecordCodec,
    PcsRekeyManager,
    RatchetEpochSchedule,
    X25519KeyExchange,
)
from aead_transport_guard.models import CipherSuiteId
from aead_transport_guard.red_engine import KeyExchangeAdversarySimulator


def _pct(sorted_vals: Sequence[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    pos = (len(sorted_vals) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = pos - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


def benchmark_x25519_primitives_and_handshake(iterations: int = 1000) -> None:
    print("=" * 88)
    print(f" 1. X25519 KEYGEN, ECDH & AUTHENTICATED HANDSHAKE ({iterations} ITERATIONS)")
    print("=" * 88)

    keygen_us: List[float] = []
    ecdh_us: List[float] = []
    full_hs_us: List[float] = []
    auth_psk = os.urandom(32)

    priv_a, pub_a = X25519KeyExchange.generate_keypair()
    _, pub_b = X25519KeyExchange.generate_keypair()

    for i in range(iterations):
        t0 = time.perf_counter()
        X25519KeyExchange.generate_keypair()
        keygen_us.append((time.perf_counter() - t0) * 1e6)

        t0 = time.perf_counter()
        X25519KeyExchange.compute_shared_secret(priv_a, pub_b)
        ecdh_us.append((time.perf_counter() - t0) * 1e6)

        t0 = time.perf_counter()
        ipriv, imsg = X25519KeyExchange.create_initiator_hello(
            auth_psk, session_id=100 + i, cipher_id=CipherSuiteId.CHACHA20_POLY1305
        )
        out_r, rmsg, _ = X25519KeyExchange.respond_and_establish(
            auth_psk, imsg, expected_session_id=100 + i
        )
        assert out_r.accepted and rmsg is not None
        out_i, _ = X25519KeyExchange.finalize_initiator(auth_psk, ipriv, imsg, rmsg)
        assert out_i.accepted
        full_hs_us.append((time.perf_counter() - t0) * 1e6)

    for label, samples in (
        ("X25519 Keygen", keygen_us),
        ("X25519 ECDH + Low-Order Check", ecdh_us),
        ("Full Mutual Handshake (2-way)", full_hs_us),
    ):
        s = sorted(samples)
        mean_v = statistics.mean(s)
        print(
            f"{label:<32} | mean={mean_v:6.2f} us | P50={_pct(s, 0.50):6.2f} us | "
            f"P95={_pct(s, 0.95):6.2f} us | P99={_pct(s, 0.99):6.2f} us | "
            f"rate={1e6 / mean_v:8.1f} ops/s"
        )


def benchmark_pcs_rekey_and_amortized_overhead() -> None:
    print("\n" + "=" * 88)
    print(" 2. SYMMETRIC HKDF RATCHET VS X25519 PCS RATCHET & AMORTIZED DATA-PLANE OVERHEAD")
    print("=" * 88)

    sym_sched = RatchetEpochSchedule(os.urandom(32), CipherSuiteId.CHACHA20_POLY1305, grace_epochs=1)
    t0 = time.perf_counter()
    for ep in range(2, 502):
        sym_sched.derive_epoch(ep)
    sym_per_ep = ((time.perf_counter() - t0) * 1e6) / 500.0

    pcs_sched = RatchetEpochSchedule(os.urandom(32), CipherSuiteId.CHACHA20_POLY1305, grace_epochs=1)
    auth_psk = os.urandom(32)
    mgr = PcsRekeyManager(1, pcs_sched, auth_psk, rekey_rps=None)
    rekey_pairs = [PcsRekeyManager.build_rekey_pair(auth_psk, 1, 2 + i) for i in range(500)]
    t0 = time.perf_counter()
    for _, resp_priv, frame in rekey_pairs:
        out = mgr.process_rekey_frame(frame, resp_priv, peer_is_initiator=True)
        assert out.accepted
    pcs_per_ep = ((time.perf_counter() - t0) * 1e6) / 500.0

    print(f"Symmetric HKDF Ratchet Step : {sym_per_ep:6.2f} us/epoch ({1e6 / sym_per_ep:8.1f} epochs/s)")
    print(f"X25519 PCS Ratchet Step     : {pcs_per_ep:6.2f} us/epoch ({1e6 / pcs_per_ep:8.1f} epochs/s)")

    payload = b"P" * 1400
    for cipher in (CipherSuiteId.AES_256_GCM, CipherSuiteId.CHACHA20_POLY1305):
        base_sched = RatchetEpochSchedule(os.urandom(32), cipher, rekey_threshold=1_000_000)
        codec = AeadRecordCodec(base_sched, start_epoch=1)  # type: ignore[arg-type]
        n_pkts = 10_000
        t0 = time.perf_counter()
        for _ in range(n_pkts):
            codec.seal(payload)
        base_pkt_us = ((time.perf_counter() - t0) * 1e6) / n_pkts
        print(f"\n--- Cipher: {cipher.name} (1400 B baseline seal = {base_pkt_us:.2f} us/pkt) ---")
        for interval in (100, 1000, 10_000, 100_000):
            amortized_us = base_pkt_us + (pcs_per_ep / interval)
            overhead_pct = ((amortized_us - base_pkt_us) / base_pkt_us) * 100.0
            eff_mib_s = ((1400.0 / (1024.0 * 1024.0)) / (amortized_us * 1e-6))
            print(
                f"  Rekey every {interval:6d} pkts | amortized={amortized_us:5.2f} us/pkt | "
                f"PCS overhead=+{overhead_pct:5.2f}% | eff_throughput={eff_mib_s:6.1f} MiB/s"
            )


def benchmark_fs_pcs_compromise_audit() -> None:
    print("\n" + "=" * 88)
    print(" 3. STATE-COMPROMISE FORWARD SECRECY (FS) & POST-COMPROMISE SECURITY (PCS) AUDIT")
    print("=" * 88)
    for cipher in (CipherSuiteId.CHACHA20_POLY1305, CipherSuiteId.AES_256_GCM):
        m = KeyExchangeAdversarySimulator.simulate_state_compromise_fs_pcs(
            frames_per_epoch=200, cipher_id=cipher, session_id=777
        )
        print(
            f"{cipher.name:<18} | comp_ep={m.compromised_epoch} | "
            f"FS_past_blocked={m.past_frames_blocked_fs}/{m.past_frames_tested} | "
            f"Sym_only_compromised={m.sym_future_frames_compromised}/{m.sym_future_frames_tested} | "
            f"PCS_post_rekey_blocked={m.pcs_future_frames_blocked}/{m.pcs_future_frames_tested} | "
            f"rekey={m.rekey_latency_us:.2f} us"
        )


def benchmark_rekey_flood_mitigation() -> None:
    print("\n" + "=" * 88)
    print(" 4. PRE-ECDH REKEY CONTROL-PLANE FLOOD MITIGATION (300 VALID + 85% FLOOD = 2,000 FRAMES)")
    print("=" * 88)
    auth_psk = os.urandom(32)
    session_id = 5555
    stream = KeyExchangeAdversarySimulator.build_rekey_flood_stream(
        auth_psk=auth_psk,
        session_id=session_id,
        legit_rekeys=300,
        flood_ratio=0.85,
        seed=2026,
    )

    for protected in (False, True):
        sched = RatchetEpochSchedule(os.urandom(32), CipherSuiteId.CHACHA20_POLY1305)
        mgr = PcsRekeyManager(
            session_id=session_id,
            schedule=sched,
            auth_psk=auth_psk,
            rekey_rps=50.0 if protected else None,
            rekey_burst=16,
        )
        t0 = time.perf_counter()
        for ev in stream:
            mgr.process_rekey_frame(
                ev.frame,
                ev.local_private_key,
                peer_is_initiator=True,
                bypass_pre_ecdh_guard=(not protected),
            )
        wall_ms = (time.perf_counter() - t0) * 1000.0
        lats = sorted(mgr.telemetry.latencies_us)
        label = "Pre-ECDH Auth + Rate Guard" if protected else "Unprotected (ECDH-First)"
        print(
            f"{label:<28} | wall={wall_ms:6.2f} ms | "
            f"ecdh_calls={mgr.telemetry.ecdh_calls:4d}/{len(stream)} | "
            f"completed={mgr.telemetry.rekeys_completed:3d} | "
            f"pre_ecdh_drop={mgr.telemetry.rekeys_blocked_pre_ecdh:4d} | "
            f"mean={statistics.mean(lats):5.2f} us P99={_pct(lats, 0.99):6.2f} us"
        )


if __name__ == "__main__":
    benchmark_x25519_primitives_and_handshake()
    benchmark_pcs_rekey_and_amortized_overhead()
    benchmark_fs_pcs_compromise_audit()
    benchmark_rekey_flood_mitigation()
