# 🛡️ AEAD-TransportGuard: Stateful Replay-Window, Nonce-Misuse & Cipher-Downgrade Resilience

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25630182.svg)](https://doi.org/10.5281/zenodo.25630182)

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-brightgreen.svg)](https://www.python.org/)
[![Tests: 25 Passing](https://img.shields.io/badge/Tests-25_Passing-success.svg)](tests/)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25127367.svg)](https://doi.org/10.5281/zenodo.25127367)

**AEAD-TransportGuard** implements and benchmarks RFC-grounded defenses against replay floods, unauthenticated window-shift denial of service, 96-bit nonce truncation/reuse, forged high-sequence floods, Curve25519 low-order subgroup confinement, state compromise, and handshake cipher-suite downgrades over encrypted datagram transports.


```mermaid
flowchart LR
    A[Datagram Adversary<br/>80% Replay / Tamper / Downgrade] --> B[O&#40;1&#41; Pre-AEAD Replay Window<br/>RFC 6347 Bitmask]
    B --> C[Transcript Downgrade Check<br/>RFC 8446 §4.1.3]
    C --> D[HKDF-SHA256 Epoch AEAD<br/>277.5 MiB/s ChaCha20-Poly1305]
```

## 🏗️ Architecture

- **Synthetic Datagram & Impairment Generators (`src/aead_transport_guard/red_engine/`)**:
  - `DatagramAdversarySimulator`: Synthesizes 80% replay floods, in-window packet reordering, spoofed high-sequence window-shift probes, AEAD tag mutations, and RFC 8446 downgrade sentinel proposals.
  - `IsolatedSocketChannel`, `ReorderJitterChannel` & `MultiPeerStressHarness`: Exercises multi-peer encrypted traffic over isolated `AF_UNIX` `SOCK_DGRAM` socketpairs and `127.0.0.1` loopback UDP sockets under stochastic Gaussian packet reordering, burst loss, and forged-tag floods.
  - `KeyExchangeAdversarySimulator`: Generates RFC 7748 Section 6.1 small-subgroup torsion probes, Unknown Key-Share (UKS) transcript tampers, memory state-compromise FS/PCS audits, and 85% control-plane rekey floods.
  - `TransportVarianceAnalyzer`: Computes nonparametric quantile dispersion (P25/P50/P75/IQR/P95/P99), CV, P99/P50 tail-amplification ratios, Student-t 95% confidence intervals, and multi-thread contention scaling sweeps.
- **Stateful Transport Defense (`src/aead_transport_guard/blue_engine/`)**:
  - `EpochKeySchedule` & `AeadRecordCodec`: HKDF-SHA256 (RFC 5869) automatic epoch rekeying with Connection-ID domain separation, 14-byte AAD wire framing, deterministic 96-bit XOR-IV nonces (RFC 9000 Section 5.3), and OpenSSL C `ChaCha20-Poly1305` (RFC 8439) / `AES-256-GCM` (RFC 5116).
  - `X25519KeyExchange`, `RatchetEpochSchedule` & `PcsRekeyManager`: Ephemeral X25519 handshakes with RFC 7748 low-order point rejection, forward-secure epoch key purging, HKDF-Extract X25519 Post-Compromise Security (PCS) ratcheting, and pre-ECDH rekey flood throttling.
  - `SlidingReplayWindow` & `TransportDefenseEngine`: $O(1)$ pre-AEAD bitmask replay filtering (RFC 6347) with strict post-authentication state commitment.
  - `MultiPeerSessionTable` & `TokenBucketLimiter`: Thread-safe RFC 9146-style Connection-ID multiplexer with $O(1)$ LRU session eviction, idle-TTL reaping, and per-peer invalid-tag circuit breaking.
  - `TranscriptDowngradeValidator`: Version pinning, RFC 8446 Section 4.1.3 downgrade sentinel detection, and constant-time HMAC-SHA256 transcript validation.
  - `SecurityProofAuditor`: Deterministic 8-invariant formal property and adversarial verification suite (`INV-1` through `INV-8`).

## 📊 Empirical Results (16-Core Intel Core Ultra 9 285H / OpenSSL C)

### Single-Stream AEAD & Replay-Flood Mitigation (Stage 1)
| Cipher Suite | Payload | Seal Latency (Throughput) | Open Latency (Throughput) | 80% Replay Flood Speedup (1400 B / 16 KiB) |
| :--- | :--- | :--- | :--- | :--- |
| `CHACHA20_POLY1305` | 1400 B | 4.81 µs (277.5 MiB/s) | 5.59 µs (239.0 MiB/s) | +36.7% / +65.2% |
| `AES_256_GCM` | 1400 B | 3.80 µs (351.2 MiB/s) | 4.57 µs (292.3 MiB/s) | +29.5% / +54.0% |

- **HKDF-SHA256 Epoch Rotation**: `5.80 µs/epoch` across 2,000 derived epochs.
- **Pre-AEAD Replay Isolation**: `1,000 / 5,000` AEAD decrypt invocations under an 80% replay flood (`4,000` replayed frames dropped before OpenSSL decryption).

### Multi-Peer Socket Stress, Reorder Sweeps & Circuit Breaking (Stage 2)
- **Reorder-Jitter Window Sizing**: At Gaussian arrival jitter $\sigma = 24.0$ packets (2,000 frames, 2% burst loss, 25% replay), `W=64` suffered **16.42%** false stale drops (`316/1924`), whereas **`W >= 128` achieved 0.00% false stale drops** (`0/1924`) while blocking **474/474 (100%)** replays pre-AEAD at `5.38 µs` mean latency.
- **Isolated Kernel Socket Throughput (1400 B MTU, 20% Replays)**: Single-peer `af_unix_dgram` reached **46,799.2 fps** (`49.99 MiB/s`, P99 `23.39 µs`) on `AES-256-GCM` and **48,752.5 fps** (`52.07 MiB/s`) on `ChaCha20-Poly1305`; `loopback_udp` reached **27,379.7 fps** (`29.24 MiB/s`). Concurrent 8–64 peer sweeps sustained **8,205–10,779 fps** with 100% pre-AEAD replay suppression.
- **Forged High-Seq Flood Mitigation**: Under 4,000 forged high-sequence frames alongside 1,000 legitimate frames, the per-peer invalid-tag circuit breaker (`burst=16, rps=20.0`) blocked **3,984/4,000** forged packets pre-AEAD, cutting CPU wall time by **60.2%** (`93.99 ms -> 37.40 ms`) and lowering legitimate P99 latency (`21.97 µs -> 17.87 µs`).

### Ephemeral X25519 Key Exchange & Post-Compromise Forward Secrecy (Stage 3)
- **X25519 Primitives & Handshake (1,000 iterations)**: Keygen averaged **47.28 µs** (`21,150.4 ops/s`), ECDH + RFC 7748 low-order check averaged **54.52 µs** (`18,341.8 ops/s`), and full mutual 2-way handshake averaged **273.13 µs** (`3,661.2 ops/s`, P99 `364.57 µs`).
- **Amortized PCS Ratchet Overhead**: Symmetric HKDF ratcheting took **8.02 µs/epoch**, while full X25519 PCS ratcheting took **70.02 µs/epoch** (`14,282.3 epochs/s`). Rekeying every 1,000 or 10,000 packets adds only **+1.75%** / **+0.18%** overhead on 1400 B `AES-256-GCM` (`328.0` / `333.2 MiB/s`) and **+1.42%** / **+0.14%** on `ChaCha20-Poly1305` (`267.6` / `271.0 MiB/s`).
- **State-Compromise FS & PCS Audit**: Compromising receiver state at Epoch 3 yielded **200/200 (100%)** past Epoch 1 frames blocked (Forward Secrecy), **200/200 (100%)** symmetric-only Epoch 4 frames exposed (PCS gap), and **200/200 (100%)** post-X25519 Epoch 5 frames blocked (PCS recovery in `280.9–324.0 µs`).
- **Pre-ECDH Rekey Flood Defense (85% Flood, 2,000 frames)**: Pre-ECDH authentication + rate limiting blocked **1,700/1,700** flood frames before ECDH, cutting wall time by **78.9%** (`120.45 ms -> 25.40 ms`), reducing ECDH calls by **85.0%** (`2,000 -> 300`), and preventing control-plane epoch-hijack DoS (`300/300` valid rekeys completed vs `271/300` unprotected).

### Quantile Variance, Thread Scaling & Formal Proof Audit (Stage 4)
- **20-Trial AEAD Quantile & 95% CI Sweep**: At 1,400 B MTU, `AES-256-GCM` seal averaged **3.96 µs** (95% CI `[3.87, 4.05] µs`, CV `0.049`, `337.6 MiB/s`) and `ChaCha20-Poly1305` averaged **4.94 µs** (95% CI `[4.86, 5.03] µs`, CV `0.037`, `270.0 MiB/s`); 16 KiB `AES-256-GCM` open peaked at **1,664.5 MiB/s** (`9.39 µs` mean, CV `0.037`).
- **20-Trial X25519 Dispersion**: Keygen (`44.62 µs`, CV `0.027`), ECDH + RFC 7748 check (`52.69 µs`, CV `0.021`), 2-way mutual handshake (`263.52 µs`, CV `0.010`), symmetric HKDF ratchet (`8.16 µs`, CV `0.033`), and X25519 PCS ratchet (`68.94 µs`, CV `0.012`).
- **Multi-Peer Thread Contention Scaling (16 peers, 4,000 frames, 1,400 B, 20% replays)**: Uncontended `w=1` achieved **141,465.3 fps** (`188.88 MiB/s`, P99 `10.04 µs`, `P99/P50 = 1.74x`), while shared `RLock` contention across `w=2..16` bounded throughput at **56,024–64,544 fps** (`P99/P50` reaching `7.50x` at `w=16`) with `800/800` (100%) pre-AEAD replay suppression.
- **Formal Security Proof Audit**: `SecurityProofAuditor.run_full_audit()` verified **8/8** protocol invariants (`INV-1` through `INV-8`) across **1,381** automated property and adversarial trials.

## 🚀 Quick Start
```bash
pytest -v
PYTHONPATH=src python3 benchmarks/benchmark_aead_replay.py
PYTHONPATH=src python3 benchmarks/benchmark_stage2_multi_peer.py
PYTHONPATH=src python3 benchmarks/benchmark_stage3_x25519_pcs.py
PYTHONPATH=src python3 benchmarks/benchmark_stage4_variance_audit.py
```

## 📄 Documentation
- Architecture & RFC specification: [`docs/rfc_architecture.md`](docs/rfc_architecture.md)
- IEEE manuscript: [`paper/paper.md`](paper/paper.md) and [`paper/paper.tex`](paper/paper.tex)

## 👤 Author
**Raman Tondro** (`RMNO21`, `tondroraman83@gmail.com`)
