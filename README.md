# 🛡️ AEAD-TransportGuard: Stateful Replay-Window, Nonce-Misuse & Cipher-Downgrade Resilience

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-brightgreen.svg)](https://www.python.org/)
[![Tests: 14 Passing](https://img.shields.io/badge/Tests-14_Passing-success.svg)](tests/)

**AEAD-TransportGuard** implements and benchmarks RFC-grounded defenses against replay floods, unauthenticated window-shift denial of service, 96-bit nonce truncation/reuse, forged high-sequence floods, and handshake cipher-suite downgrades over encrypted datagram transports.


```mermaid
flowchart LR
    A[Datagram Adversary<br/>80% Replay / Tamper / Downgrade] --> B[O&#40;1&#41; Pre-AEAD Replay Window<br/>RFC 6479 Bitmask]
    B --> C[Transcript Downgrade Check<br/>RFC 8446 §4.1.3]
    C --> D[HKDF-SHA256 Epoch AEAD<br/>277.5 MiB/s ChaCha20-Poly1305]
```

## 🏗️ Architecture

- **Synthetic Datagram & Impairment Generators (`src/aead_transport_guard/red_engine/`)**:
  - `DatagramAdversarySimulator`: Synthesizes 80% replay floods, in-window packet reordering, spoofed high-sequence window-shift probes, AEAD tag mutations, and RFC 8446 downgrade sentinel proposals.
  - `IsolatedSocketChannel`, `ReorderJitterChannel` & `MultiPeerStressHarness`: Exercises multi-peer encrypted traffic over isolated `AF_UNIX` `SOCK_DGRAM` socketpairs and `127.0.0.1` loopback UDP sockets under stochastic Gaussian packet reordering, burst loss, and forged-tag floods.
- **Stateful Transport Defense (`src/aead_transport_guard/blue_engine/`)**:
  - `EpochKeySchedule` & `AeadRecordCodec`: HKDF-SHA256 (RFC 5869) automatic epoch rekeying with Connection-ID domain separation, 14-byte AAD wire framing, deterministic 96-bit XOR-IV nonces (RFC 9000 Section 5.3), and OpenSSL C `ChaCha20-Poly1305` (RFC 8439) / `AES-256-GCM` (RFC 5116).
  - `SlidingReplayWindow` & `TransportDefenseEngine`: $O(1)$ pre-AEAD bitmask replay filtering (RFC 6347) with strict post-authentication state commitment.
  - `MultiPeerSessionTable` & `TokenBucketLimiter`: Thread-safe RFC 9146-style Connection-ID multiplexer with $O(1)$ LRU session eviction, idle-TTL reaping, and per-peer invalid-tag circuit breaking.
  - `TranscriptDowngradeValidator`: Version pinning, RFC 8446 Section 4.1.3 downgrade sentinel detection, and constant-time HMAC-SHA256 transcript validation.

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

## 🚀 Quick Start
```bash
pytest -v
PYTHONPATH=src python3 benchmarks/benchmark_aead_replay.py
PYTHONPATH=src python3 benchmarks/benchmark_stage2_multi_peer.py
```

## 📄 Documentation
- Architecture & RFC specification: [`docs/rfc_architecture.md`](docs/rfc_architecture.md)
- IEEE manuscript: [`paper/paper.md`](paper/paper.md) and [`paper/paper.tex`](paper/paper.tex)

## 👤 Author
**RMNO21** (`tondroraman83@gmail.com`)
