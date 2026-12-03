# Stateful Replay-Window, Nonce-Misuse, and Cipher-Downgrade Defense for Encrypted Datagram Transport

**Author**: RMNO21 (`tondroraman83@gmail.com`)  
**Target Submission**: IEEE S&P / ACM CCS Workshop on Network & Transport Security  

---

## Abstract
Encrypted datagram protocols rely on Authenticated Encryption with Associated Data (AEAD) ciphers such as `ChaCha20-Poly1305` (RFC 8439) and `AES-256-GCM` (RFC 5116). Without stateful packet admission ordering and forward-secure key evolution, datagram receivers remain vulnerable to four structural failures: CPU amplification from unauthenticated replay floods, silent window-shift denial of service from forged high sequence numbers, catastrophic confidentiality loss under 96-bit nonce truncation or cipher-suite downgrade tampering, and permanent session exposure following static chain-key compromise. We present **AEAD-TransportGuard**, a dual stress-simulation and stateful defense framework built over OpenSSL C primitives. By pairing a pre-AEAD $O(1)$ bitmask filter (RFC 6347), strict post-authentication window commits, HKDF-SHA256 epoch key rotation (RFC 5869), RFC 8446 downgrade sentinel verification, Connection-ID (RFC 9146) multi-peer rate isolation, and an ephemeral X25519 Post-Compromise Security (PCS) ratchet with RFC 7748 low-order point rejection, our defense engine blocks 100% of replayed frames prior to decryption and restores confidentiality after memory compromise. Empirical evaluation on a 16-core Intel Core Ultra 9 285H Linux host demonstrates 351.2 MiB/s `AES-256-GCM` seal throughput (277.5 MiB/s for `ChaCha20-Poly1305`), 5.80 $\mu$s HKDF epoch derivation, 54.0% to 65.2% processing-time reductions under 80% 16 KiB replay floods, a 60.2% wall-time cut via per-peer invalid-tag circuit breaking, and 78.9% CPU savings (273.13 $\mu$s mutual X25519 handshake, +0.18% amortized PCS rekey overhead per 10,000 packets) under 85% control-plane rekey floods.

---

## 1. Introduction
Datagram security layers operate over unreliable UDP or IPC channels where packets arrive reordered, duplicated, or adversarially replayed. Unlike TCP-backed TLS, where a reliable byte stream serializes decryption implicitly, datagram receivers must validate packet freshness per record. Naive implementations that invoke OpenSSL `AEAD_decrypt` on every incoming datagram before consulting replay state waste CPU cycles authenticating replayed bursts. Worse, implementations that advance the replay watermark *before* cryptographic tag verification allow an off-path attacker to inject a single spoofed sequence jump and lock out all subsequent legitimate traffic.

Multi-tenant datagram endpoints introduce a second vulnerability class: forged high-sequence floods. When an attacker crafts datagrams with sequence numbers above `highest_seq` and random authentication tags, every frame bypasses the pre-AEAD replay bitmask and forces an OpenSSL decryption attempt. Without per-session isolation and invalid-tag throttling, a single noisy Connection ID can saturate shared receiver threads.

**AEAD-TransportGuard** addresses single-stream, multiplexed, and key-evolution failure modes across two tightly coupled modules:
1. **Synthetic Wire-Frame & Impairment Generator (`red_engine`)**: Produces reproducible replay floods, stochastic Gaussian reorder-jitter streams, unauthenticated window-shift probes, tag mutations, handshake downgrade proposals, Curve25519 small-subgroup probes, state-compromise FS/PCS audits, and 85% control-plane rekey floods inside memory buffers, `AF_UNIX` `SOCK_DGRAM` socketpairs, and isolated `127.0.0.1` loopback UDP channels.
2. **Stateful AEAD & Multi-Peer Defense Engine (`blue_engine`)**: Implements `EpochKeySchedule` (HKDF-SHA256), `AeadRecordCodec` (RFC 8439 / RFC 5116), `SlidingReplayWindow` (RFC 6347), `TranscriptDowngradeValidator` (RFC 8446), `TransportDefenseEngine`, `MultiPeerSessionTable` with LRU eviction and invalid-tag token buckets, and `X25519KeyExchange` / `RatchetEpochSchedule` / `PcsRekeyManager` for forward-secure and post-compromise-secure key rotation.

---

## 2. Protocol Design & Security Invariants

### 2.1 Binary Framing & 96-Bit XOR-IV Nonces
Each record carries a 14-byte network-order header (`version || cipher_id || epoch || seq_num`, `!HHHQ`) bound directly as AEAD Associated Data (AAD). Following RFC 9000 Section 5.3, each epoch derives a fresh 256-bit key and 96-bit `static_iv` via HKDF-SHA256 (RFC 5869), and builds packet nonces as:
$$\text{nonce} = \text{static\_iv} \oplus (\text{epoch}_{16} \parallel \text{0x0000}_{16} \parallel \text{seq\_num}_{64})$$
Strict 12-byte width enforcement (`!HHQ`) prevents silent tail truncation of `seq_num` during XOR masking, guaranteeing unique nonces across all packets within an epoch and automatic rekeying prior to threshold exhaustion.

### 2.2 Pre-AEAD Bitmask Filtering & Post-Auth Commit
For window size $W$ and authenticated watermark $S_{\max}$, `SlidingReplayWindow` inspects incoming sequence $s$ in $O(1)$ bit operations prior to decryption:
- If $S_{\max} - s \ge W$, reject immediately with `REPLAY_STALE_WINDOW`.
- If $(\text{bitmap} \gg (S_{\max} - s)) \land 1 = 1$, reject immediately with `REPLAY_DUPLICATE`.

Crucially, `window.commit(s)` executes only after OpenSSL returns a valid plaintext without raising `InvalidTag`. Under Gaussian arrival jitter with standard deviation $\sigma$ packets, pairwise arrival inversion $Z_i - Z_j$ has dispersion $\sqrt{2}\,\sigma$. Window sizing must satisfy $W \gg 2\sqrt{2}\,\sigma$ to avoid false stale drops on benign out-of-order arrivals.

### 2.3 Multi-Peer Connection-ID Multiplexing & Circuit Breaking
`MultiPeerSessionTable` prepends a 4-byte Connection ID (`!I`, modeled after RFC 9146) to wire records and binds that identifier into the HKDF-SHA256 `info` context. Cross-session frame reflection therefore fails AEAD verification even if two endpoints share master secrets. Bounded capacity is enforced in $O(1)$ via `OrderedDict` LRU eviction or strict rejection (`SESSION_CAPACITY_EXCEEDED`), paired with idle-TTL reaping. To neutralize forged high-sequence tag floods, each peer carries an invalid-tag token bucket (`TokenBucketLimiter`) that transitions the peer to `PEER_RATE_LIMITED` prior to OpenSSL decryption once its invalid-tag burst budget drains, while leaving pre-AEAD replay filtering untouched.

### 2.4 Handshake Transcript & Downgrade Guard
`TranscriptDowngradeValidator` enforces version `0x0304` pinning, AEAD allowlisting, RFC 8446 Section 4.1.3 `ServerHello.random` downgrade sentinel rejection, and constant-time HMAC-SHA256 transcript verification.

### 2.5 Ephemeral X25519 Key Exchange, FS Key Purging & PCS Ratcheting
Static master secrets and symmetric-only HKDF schedules fail two critical security properties under endpoint memory compromise: **Forward Secrecy (FS)** when historical epoch keys remain cached, and **Post-Compromise Security (PCS)** when an attacker steals the active chaining key $CK_e$ and deterministically derives all future epochs $e' > e$.

`X25519KeyExchange` establishes initial session keys via Curve25519 (RFC 7748) bound to `session_id`, cipher selection, and peer nonces. Prior to scalar multiplication, `validate_x25519_public_bytes` masks bit 255 and rejects canonical and non-canonical RFC 7748 Section 6.1 small-subgroup points; post-exchange, `hmac.compare_digest` rejects all-zero shared secrets (`LOW_ORDER_KEY_REJECTED`). `RatchetEpochSchedule` advances a one-way HKDF-SHA256 chaining key and purges expired keys beyond `grace_epochs` (`FORWARD_SECRECY_KEY_PURGED`). Periodically or on demand, `PcsRekeyManager` executes an asymmetric X25519 ratchet:
$$CK_{e+1}' = \text{HKDF-Extract}(\text{salt}=CK_e,\ \text{ikm}=X25519(\text{sk}_{\text{local}}', \text{pk}_{\text{peer}}'))$$
Because $X25519(\cdot)$ injects fresh ephemeral Diffie-Hellman entropy unknown to an adversary holding only $CK_e$, confidentiality recovers immediately at epoch $e+1$. To block Curve25519 CPU exhaustion (~54.5 $\mu$s per ECDH vs. ~4 $\mu$s per AEAD), `PcsRekeyManager` validates `session_id`, monotonic `target_epoch`, control-frame HMAC, and a `TokenBucketLimiter` before executing scalar multiplication.

---

## 3. Empirical Evaluation

### 3.1 Testbed
All measurements ran on Linux `7.0.0-43-generic`, 16-core Intel Core Ultra 9 285H, Python 3.14.4, and `cryptography` OpenSSL C primitives. Kernel socket experiments used isolated `AF_UNIX` `SOCK_DGRAM` socketpairs and `127.0.0.1` loopback UDP sockets without touching host external interfaces.

### 3.2 Stage 1: AEAD Throughput & Replay Mitigation

| Cipher Suite | Payload | Seal ($\mu$s / MiB/s) | Open ($\mu$s / MiB/s) |
| :--- | :--- | :--- | :--- |
| `CHACHA20_POLY1305` | 64 B | 4.55 / 13.4 | 4.27 / 14.3 |
| `CHACHA20_POLY1305` | 512 B | 3.91 / 124.9 | 4.55 / 107.3 |
| `CHACHA20_POLY1305` | 1400 B | 4.81 / 277.5 | 5.59 / 239.0 |
| `AES_256_GCM` | 64 B | 3.34 / 18.2 | 3.98 / 15.3 |
| `AES_256_GCM` | 512 B | 3.51 / 139.1 | 4.11 / 118.9 |
| `AES_256_GCM` | 1400 B | 3.80 / 351.2 | 4.57 / 292.3 |

Under a 5,000-frame workload containing 80% replayed traffic (1,000 legitimate, 4,000 replays):
- **1400 B MTU**: `CHACHA20_POLY1305` dropped total processing time by **36.7%** (27.65 ms to 17.50 ms; 1.85 $\mu$s mean/frame) and `AES_256_GCM` dropped by **29.5%** (22.35 ms to 15.75 ms; 1.56 $\mu$s mean/frame), reducing OpenSSL decrypt invocations from 5,000 to 1,000.
- **16 KiB Record**: `CHACHA20_POLY1305` dropped processing time by **65.2%** (79.32 ms to 27.57 ms) and `AES_256_GCM` dropped by **54.0%** (45.23 ms to 20.82 ms).
- **HKDF-SHA256 Rekeying**: 2,000 epoch derivations completed in 11.60 ms (**5.80 $\mu$s/epoch**).

### 3.3 Stage 2: Reorder-Jitter vs. Window Sizing Sweep
We evaluated `SlidingReplayWindow` widths $W \in \{16, 32, 64, 128, 256, 512\}$ across 2,000-frame `ChaCha20-Poly1305` streams subject to 2% burst packet loss (1,924 surviving legitimate frames), 25% duplicate replays (474 frames), 5% forged high-sequence probes, and Gaussian arrival jitter $\sigma \in \{2, 6, 12, 24\}$ packets.

| Jitter $\sigma$ (pkts) | $W=16$ False Stale | $W=32$ False Stale | $W=64$ False Stale | $W \ge 128$ False Stale | Replays Blocked Pre-AEAD |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 2.0 | 0.00% (0/1924) | 0.00% (0/1924) | 0.00% (0/1924) | 0.00% (0/1924) | 474/474 (100%) |
| 6.0 | 7.64% (147/1924) | 0.00% (0/1924) | 0.00% (0/1924) | 0.00% (0/1924) | 474/474 (100%) |
| 12.0 | 47.56% (915/1924) | 11.12% (214/1924) | 0.05% (1/1924) | 0.00% (0/1924) | 474/474 (100%) |
| 24.0 | 77.13% (1484/1924) | 56.81% (1093/1924) | 16.42% (316/1924) | 0.00% (0/1924) | 474/474 (100%) |

Small windows ($W \le 64$) suffer severe false-rejection collapse under heavy network jitter, whereas $W = 128$ or $W = 256$ preserves 100% of out-of-order traffic (0.00% false stale drops, 5.20–5.38 $\mu$s mean frame latency) while still rejecting all 474 replays before OpenSSL decryption.

### 3.4 Stage 2: Concurrent Multi-Peer Socket Stress & Forged-Tag Mitigation
Running 1,400 B MTU multiplexed streams with a 20% replay flood across isolated kernel channels:
- **Single-Peer Baseline (`peers=1`, 4,000 frames)**: `af_unix_dgram` achieved **46,799.2 fps** (49.99 MiB/s, P50 6.64 $\mu$s, P99 23.39 $\mu$s) on `AES-256-GCM` and **48,752.5 fps** (52.07 MiB/s, P50 9.43 $\mu$s, P99 29.33 $\mu$s) on `ChaCha20-Poly1305`. Over `loopback_udp`, throughput reached **27,379.7 fps** (29.24 MiB/s) and **24,643.3 fps** (26.32 MiB/s).
- **Multi-Peer Concurrency (`peers=8..64`, up to 8,000 frames)**: Under shared Python 3.14 `RLock` contention across concurrent receiver threads, aggregate throughput held at **8,205–10,779 fps** (8.76–11.51 MiB/s) with P50 latencies of 22.88–32.78 $\mu$s and P99 latencies of 195.65–223.98 $\mu$s, achieving 100% pre-AEAD replay rejection.
- **Forged High-Sequence Tag-Flood Defense**: Injecting 4,000 forged high-sequence frames alongside 1,000 legitimate frames forced 5,000 OpenSSL AEAD calls (93.99 ms wall time) on an unprotected session table. Enabling the per-peer invalid-tag circuit breaker (`burst=16`, `rps=20.0`) blocked **3,984/4,000** forged frames prior to decryption (`1,016/5,000` AEAD calls), cutting wall time by **60.2%** (to 37.40 ms) and improving legitimate P99 latency from 21.97 $\mu$s to 17.87 $\mu$s.

### 3.5 Stage 3: X25519 Key Exchange, FS/PCS Compromise Audit & Rekey Floods
Benchmarking 1,000 Curve25519 operations on the testbed yielded **47.28 $\mu$s** mean keygen (P99 65.45 $\mu$s, 21,150.4 ops/s), **54.52 $\mu$s** mean ECDH with RFC 7748 low-order checking (P99 76.05 $\mu$s, 18,341.8 ops/s), and **273.13 $\mu$s** mean full mutual 2-way handshake (P99 364.57 $\mu$s, 3,661.2 ops/s). All 14 RFC 7748 Section 6.1 small-subgroup torsion probes (canonical and bit-255-set) and all 5 UKS/downgrade/MAC probes were rejected before session establishment.

| Rekey Strategy / Interval | Mean Cost ($\mu$s/epoch) | 1400 B `AES-256-GCM` Amortized ($\mu$s/pkt / Overhead) | 1400 B `ChaCha20-Poly1305` Amortized ($\mu$s/pkt / Overhead) |
| :--- | :--- | :--- | :--- |
| Symmetric HKDF Ratchet | 8.02 | -- | -- |
| X25519 PCS ($R = 100$ pkts) | 70.02 | 4.70 (+17.50%, 284.1 MiB/s) | 5.62 (+14.23%, 237.6 MiB/s) |
| X25519 PCS ($R = 1{,}000$ pkts) | 70.02 | 4.07 (+1.75%, 328.0 MiB/s) | 4.99 (+1.42%, 267.6 MiB/s) |
| X25519 PCS ($R = 10{,}000$ pkts) | 70.02 | 4.01 (+0.18%, 333.2 MiB/s) | 4.93 (+0.14%, 271.0 MiB/s) |
| X25519 PCS ($R = 100{,}000$ pkts) | 70.02 | 4.00 (+0.02%, 333.7 MiB/s) | 4.92 (+0.01%, 271.3 MiB/s) |

In the state-compromise audit (200 frames/epoch across both cipher suites), capturing the receiver chaining key at Epoch 3 left **200/200 (100%)** past Epoch 1 frames unreadable (Forward Secrecy). Advancing to Epoch 4 via symmetric HKDF alone exposed **200/200 (100%)** frames to the leaked chaining key, whereas executing an X25519 PCS ratchet at Epoch 5 (280.91 $\mu$s `AES-256-GCM`, 323.97 $\mu$s `ChaCha20-Poly1305`) blocked **200/200 (100%)** post-rekey frames.

Finally, under a 2,000-frame rekey control-plane workload (300 legitimate ratchets plus 1,700 = 85% replayed, stale-epoch, and forged-MAC floods), an unprotected ECDH-first handler executed 2,000 Curve25519 multiplications in 120.45 ms (58.34 $\mu$s mean) and suffered epoch-hijack desynchronization that dropped 29 valid ratchets (271/300 completed). Enabling `PcsRekeyManager` pre-ECDH authentication and rate limiting dropped **1,700/1,700 (100%)** flood frames prior to ECDH (300/2,000 calls), reduced wall time by **78.9%** to 25.40 ms (11.24 $\mu$s mean), and preserved **300/300 (100%)** legitimate PCS transitions.

---

## 4. Conclusion
Combining pre-AEAD $O(1)$ bitmask checks with post-authentication state updates eliminates replay CPU amplification without introducing window-shift vulnerabilities. Extending the pipeline with HKDF-bound Connection IDs, $W \ge 128$ replay windows, invalid-tag circuit breakers, RFC 7748 subgroup validation, and pre-ECDH-guarded X25519 PCS ratcheting protects multi-peer datagram receivers under heavy reordering jitter, forged high-sequence floods, and endpoint key compromise at negligible amortized cost (+0.14% to +0.18% at 10,000-packet intervals).
