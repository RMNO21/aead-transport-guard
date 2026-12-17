# Stateful Replay-Window, Nonce-Misuse, and Cipher-Downgrade Defense for Encrypted Datagram Transport

**Author**: Raman Tondro (RMNO21) (`tondroraman83@gmail.com`)  
**Target Submission**: IEEE S&P / ACM CCS Workshop on Network & Transport Security  

---

## Abstract
Encrypted datagram protocols rely on Authenticated Encryption with Associated Data (AEAD) ciphers such as `ChaCha20-Poly1305` (RFC 8439) and `AES-256-GCM` (RFC 5116). Without strict admission ordering and forward-secure key evolution, datagram receivers suffer four structural failure modes: CPU amplification under unauthenticated replay floods, silent window-shift denial of service from forged sequence jumps, catastrophic confidentiality loss under 96-bit nonce truncation or handshake downgrade tampering, and permanent session exposure following static chaining-key leakage. We present **AEAD-TransportGuard**, a dual adversarial stress-simulation and stateful defense architecture built over OpenSSL C primitives. Our receiver pipeline combines an $O(1)$ pre-AEAD sliding bitmask filter (RFC 6347) with post-authentication window commits, HKDF-SHA256 epoch rotation (RFC 5869), RFC 8446 downgrade sentinel verification, Connection-ID (RFC 9146) multi-peer rate isolation, and an ephemeral X25519 Post-Compromise Security (PCS) ratchet enforcing RFC 7748 low-order point rejection. Across a formal 8-invariant property audit (1,381 adversarial trials), all invariants verify with zero violations. On a 16-core Intel Core Ultra 9 285H Linux host, 20-trial quantile sweeps at 1,400 B MTU establish `AES-256-GCM` seal latency at 3.96 $\mu$s (95% CI [3.87, 4.05] $\mu$s, CV 0.049, 337.6 MiB/s) and `ChaCha20-Poly1305` at 4.94 $\mu$s (95% CI [4.86, 5.03] $\mu$s, CV 0.037, 270.0 MiB/s), peaking at 1,664.5 MiB/s for 16 KiB `AES-256-GCM` decryption. Pre-AEAD filtering cuts 16 KiB 80%-replay CPU time by 54.0% to 65.2%, windows with $W \ge 128$ preserve 100% of out-of-order packets under $\sigma = 24$ Gaussian jitter (vs.\ 16.42% false drops at $W=64$), invalid-tag circuit breaking cuts forged high-sequence wall time by 60.2%, and pre-ECDH rekey filtering saves 78.9% CPU under 85% control-plane floods while amortizing X25519 PCS rekeying to +0.18% at 10,000-packet intervals.

---

## 1. Introduction & Threat Model

Datagram security layers operate over unreliable UDP or IPC channels where records arrive out of order, duplicated, or adversarially replayed. Unlike TCP-backed TLS 1.3 (RFC 8446), where a reliable byte stream serializes record processing implicitly, datagram transports such as DTLS (RFC 6347) and QUIC (RFC 9000) must validate packet freshness explicitly per frame. Invoking OpenSSL `AEAD_decrypt` before consulting replay state allows an off-path attacker to amplify receiver CPU load simply by replaying previously captured wire frames. Conversely, advancing the sliding-window watermark *before* cryptographic tag verification allows a single forged packet carrying a large sequence number to shift the acceptance window forward and lock out legitimate traffic.

Multi-tenant datagram endpoints face three additional attack vectors. First, forged high-sequence floods carry sequence numbers strictly above `highest_seq` and random 16-byte authentication tags, bypassing the pre-AEAD replay bitmask and forcing repeated OpenSSL decryption failures across shared receiver threads. Second, shared master keys without Connection-ID domain separation allow cross-session frame reflection. Third, static master secrets or symmetric-only HKDF chains fail Forward Secrecy (FS) when historical epoch keys remain cached and fail Post-Compromise Security (PCS) when an adversary compromises the active chaining key $CK_e$.

### 1.1 Adversary Capabilities
We consider an active network and partial-memory adversary $\mathcal{A}$ capable of:
1. **Wire Replay & Reordering**: Recording, duplicating, delaying, and reordering arbitrary valid datagrams on the wire.
2. **Packet Injection & Bit-Flipping**: Crafting arbitrary 14-byte headers, forged 64-bit sequence jumps, or single-bit mutations in AAD, ciphertext, or authentication tags.
3. **Handshake & Key-Exchange Manipulation**: Injecting legacy version numbers (`0x0301`), null cipher suites (`0x0000`), RFC 8446 downgrade sentinels, Unknown Key-Share (UKS) session substitutions, and RFC 7748 Curve25519 small-subgroup points (canonical or bit-255-masked).
4. **Control-Plane Flooding**: Flooding the rekey endpoint with unauthenticated or stale-epoch X25519 rekey requests to induce Curve25519 scalar-multiplication CPU exhaustion.
5. **Snapshot State Compromise**: Capturing the receiver's active chaining key $CK_e$ and cached epoch keys at epoch $e$.

### 1.2 Contributions
**AEAD-TransportGuard** makes four contributions across its adversarial stress harness (`red_engine`) and stateful defense datapath (`blue_engine`):
1. **Dual-Stage Pre-Crypto Admission Ordering**: Executes $O(1)$ non-mutating bitmask checks, epoch-skew bounds, and per-peer invalid-tag circuit breaking prior to OpenSSL AEAD decryption, while deferring replay-window commits until after tag authentication succeeds; enforces session-ID, monotonic epoch, HMAC, and token-bucket rate guards prior to Curve25519 scalar multiplication.
2. **Unified Cryptographic Framing & FS/PCS Ratcheting**: Binds a 4-byte Connection ID (RFC 9146) and 14-byte record header as AEAD Associated Data, constructs collision-free 96-bit XOR-IV nonces (RFC 9000 Section 5.3), verifies RFC 8446 Section 4.1.3 downgrade sentinels, and pairs one-way HKDF-SHA256 epoch key purging with an ephemeral X25519 PCS ratchet guarded against RFC 7748 small-subgroup torsion points.
3. **Game-Based Security Arguments & Automated Invariant Audit**: Provides reductionist security arguments for nonce injectivity, window-shift immunity, cross-session isolation, FS, PCS, and DoS isolation, complemented by a deterministic 8-invariant property-based verification suite (`INV-1` through `INV-8`, 1,381 trials).
4. **Empirical Systems Characterization**: Evaluates 20-trial quantile sweeps, Gaussian reorder-jitter channels, isolated `AF_UNIX` and loopback UDP sockets, multi-thread lock-contention sweeps, and state-compromise audits, explaining hardware AES-NI speedups, $2\sqrt{2}\sigma$ reorder bounds, and Python `RLock` tail amplification.

---

## 2. Related Work

| Protocol / System | Pre-AEAD Replay | Post-Auth Commit | CID HKDF Binding | Downgrade Sentinel | X25519 Torsion Check | FS Key Purge | PCS Ratchet | Pre-Crypto DoS Guard |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| IPsec ESP (RFC 4303 / 6479) | Yes | Yes | SPI-only | IKEv2-only | Optional | IKEv2 Rekey | IKEv2 DH | No |
| DTLS 1.2 + CID (RFC 6347 / 9146) | Yes | Yes | No (Routing) | No | Optional | No | No | Cookie-only |
| DTLS 1.3 (RFC 9147) | Yes | Yes | Yes | Yes | Yes | KeyUpdate | No (Sym-only) | Retry Cookie |
| QUIC (RFC 9000 / 9001) | Yes | Yes | Yes | Yes | Yes | KeyUpdate | No (Sym-only) | 3x Amp. Limit |
| WireGuard (Noise\_IK) | Yes | Yes | Index-only | N/A (Fixed) | Yes | Session Timer | Periodic DH | Cookie Reply |
| Signal Double Ratchet | Msg-Key Map | Yes | No (Stream) | N/A | Yes | Yes | Yes | No (Server-relayed) |
| **AEAD-TransportGuard** | **Yes ($O(1)$)** | **Yes** | **Yes (RFC 9146)** | **Yes (RFC 8446)** | **Yes (Bit-255 + All-0)** | **Yes (Grace-TTL)** | **Yes (X25519)** | **Yes (Tag + ECDH)** |

---

## 3. System and Protocol Design

### 2.1 Binary Framing & 96-Bit XOR-IV Nonces
Each encrypted datagram carries a 14-byte big-endian record header (`version || cipher_id || epoch || seq_num`, packed via `!HHHQ`) passed verbatim as AEAD Associated Data (AAD). Any single-bit modification to the header invalidates the 16-byte authentication tag. Following RFC 9000 Section 5.3, each epoch derives a 256-bit AEAD key and a 96-bit `static_iv` using HKDF-SHA256 (RFC 5869). Every packet nonce is computed deterministically:
$$\text{nonce} = \text{static\_iv} \oplus (\text{epoch}_{16} \parallel \text{0x0000}_{16} \parallel \text{seq\_num}_{64})$$
Enforcing strict 12-byte packing (`!HHQ` with `strict=True`) ensures all 64 bits of `seq_num` participate in the XOR mask without tail truncation, preventing nonce collisions within an epoch and rotating epochs automatically prior to `rekey_threshold` exhaustion.

### 2.2 Pre-AEAD Bitmask Filtering & Post-Auth Commit
For bitmask width $W \in [16, 4096]$ and authenticated high-water mark $S_{\max}$, `SlidingReplayWindow.check(s)` inspects incoming sequence $s$ in $O(1)$ bitwise operations prior to decryption:
- If $s < 0$, reject with `MALFORMED_FRAME`.
- If $S_{\max} - s \ge W$, reject immediately with `REPLAY_STALE_WINDOW`.
- If $(\text{bitmap} \gg (S_{\max} - s)) \land 1 = 1$, reject immediately with `REPLAY_DUPLICATE`.

Crucially, `SlidingReplayWindow.commit(s)` mutates `highest_seq` and `bitmap` *only after* OpenSSL returns plaintext without raising `InvalidTag`. Under Gaussian arrival jitter with standard deviation $\sigma$ packets, pairwise packet inversion $Z_i - Z_j$ follows $\mathcal{N}(0, 2\sigma^2)$ with dispersion $\sqrt{2}\,\sigma$. Window width must therefore satisfy $W \gg 2\sqrt{2}\,\sigma$ (e.g., $W \ge 128$ for $\sigma \le 24$) to avoid false stale drops on benign out-of-order arrivals.

### 2.3 Connection-ID Multiplexing & Invalid-Tag Circuit Breaking
`MultiPeerSessionTable` prepends a 4-byte Connection ID (`!I`, modeled after RFC 9146) and appends that identifier to the HKDF-SHA256 `info` context when deriving session keys. Even if two peers share identical master secrets, reflecting a datagram from Peer A into Peer B's session fails AEAD authentication. Bounded memory capacity is enforced in $O(1)$ via `OrderedDict` LRU eviction or strict `SESSION_CAPACITY_EXCEEDED` rejection alongside idle-TTL reaping. To defeat forged high-sequence floods, each peer maintains an invalid-tag `TokenBucketLimiter`: decryption failures consume tokens, and once exhausted, subsequent unauthenticated high-sequence probes fail pre-AEAD with `PEER_RATE_LIMITED` without penalizing pre-AEAD replay accounting.

### 2.4 Handshake Transcript Pinning & Downgrade Sentinel Defense
`TranscriptDowngradeValidator` verifies four conditions before activating transport keys: (1) `server_selected_version == 0x0304`, (2) `server_selected_cipher` belongs to `{AES_256_GCM, CHACHA20_POLY1305}` and `offered_ciphers`, (3) the trailing 8 bytes of `server_random` do not match the RFC 8446 Section 4.1.3 TLS 1.2/1.1 downgrade sentinels (`444f574e47524401`, `444f574e47524400`), and (4) `hmac.compare_digest` validates the full HMAC-SHA256 negotiation transcript.

### 2.5 Ephemeral X25519 Key Exchange, FS Key Purging & PCS Ratcheting
`X25519KeyExchange` establishes initial keying material over Curve25519 (RFC 7748) bound to `session_id`, negotiated cipher, and random nonces via SHA-256 transcript hashing and HMAC-SHA256 peer authentication. Prior to scalar multiplication, `validate_x25519_public_bytes` masks bit 255 (`buf[31] &= 0x7F`) per RFC 7748 Section 5 and rejects all canonical and non-canonical Section 6.1 small-subgroup points; post-exchange, `hmac.compare_digest` rejects all-zero shared secrets (`LOW_ORDER_KEY_REJECTED`).

`RatchetEpochSchedule` replaces static master-secret derivation with a one-way HKDF-SHA256 chaining key $CK_e$ and deletes retired epoch keys older than `current_epoch - grace_epochs`, raising `ForwardSecrecyKeyPurgedError` on late queries. To restore confidentiality after chaining-key leakage, `PcsRekeyManager` executes an asymmetric X25519 ratchet:
$$CK_{e+1}' = \text{HKDF-Extract}(\text{salt}=CK_e,\ \text{ikm}=X25519(\text{sk}_{\text{local}}', \text{pk}_{\text{peer}}'))$$
Because $X25519(\cdot)$ injects fresh ephemeral Diffie-Hellman entropy unknown to an adversary holding only $CK_e$, confidentiality heals immediately at epoch $e+1$. Because Curve25519 ECDH costs an order of magnitude more CPU than symmetric AEAD (~52.7 $\mu$s vs.\ ~4.5 $\mu$s), `PcsRekeyManager` validates `session_id`, monotonic `target_epoch`, control-frame HMAC, and a `TokenBucketLimiter` before executing scalar multiplication.

---

## 4. Security Analysis: Game-Based Arguments & Automated Verification

We separate our security analysis into game-based reductionist arguments (establishing why the protocol primitives satisfy replay soundness, nonce injectivity, cross-session isolation, FS, PCS, and DoS bounds under standard cryptographic assumptions) and deterministic property-based automated verification (`SecurityProofAuditor.run_full_audit()`), spanning 1,381 adversarial trials. We emphasize that the automated suite consists of deterministic property-based software tests rather than mechanized theorem-prover proofs.

| ID | Security Invariant | RFC Grounding | Proof Basis & Mechanism | Audited Trials | Outcome |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `INV-1` | 96-Bit XOR-IV Nonce Injectivity | RFC 9000 §5.3 | Bijective `!HHQ` XOR mask + epoch rollover | 660 | **PASS** (528/528 unique) |
| `INV-2` | Pre-AEAD Replay & Post-Auth Commit | RFC 6347 §4.1.2.6 | Non-mutating `check()`, post-tag `commit()` | 46 | **PASS** (25/25 jump, 10/10 replay) |
| `INV-3` | Full-Frame AAD & Tag Non-Malleability | RFC 8439 / 5116 | 14 B header as AAD + 16 B tag verify | 124 | **PASS** (124/124 bit-flips dropped) |
| `INV-4` | Cross-Session HKDF Domain Separation | RFC 5869 / 9146 | 4 B `session_id` appended to HKDF `info` | 21 | **PASS** (20/20 reflections dropped) |
| `INV-5` | Downgrade Sentinel & MAC Pinning | RFC 8446 §4.1.3 | Sentinel suffix + constant-time HMAC | 7 | **PASS** (6/6 downgrade vectors dropped) |
| `INV-6` | Curve25519 Subgroup & UKS Resistance | RFC 7748 §6.1 | Bit-255 mask + 7 torsion pts + role/CID MAC | 19 | **PASS** (14/14 torsion, 5/5 UKS) |
| `INV-7` | FS Key Purging & PCS Recovery | RFC 5869 / 7748 | One-way HKDF chain + X25519 `HKDF-Extract` | 304 | **PASS** (100/100 FS, 100/100 PCS) |
| `INV-8` | Pre-Crypto DoS Circuit Isolation | RFC 6347 / 9146 | Per-peer invalid-tag & pre-ECDH token buckets | 200 | **PASS** (96/100 pre-AEAD, 80/80 pre-ECDH) |

- **Proof Sketch (`INV-1` Nonce Injectivity)**: Within any epoch $e \in [0, 2^{16}-1]$, `static_iv` is fixed and `(e, 0, seq_num)` is injective over $0 \le \text{seq\_num} < \text{rekey\_threshold} \le 2^{64}-1$. XOR with constant `static_iv` is a bijection on $\{0,1\}^{96}$, prohibiting within-epoch nonce reuse. Across epochs, HKDF-SHA256 with domain-separated `(cipher_id, epoch, session_context)` yields independent 256-bit keys.
- **Proof Sketch (`INV-2` Window-Shift Immunity)**: Let $S_{\max}$ denote the authenticated watermark. For any unauthenticated frame with $s' > S_{\max}$ and invalid tag, `open_frame` raises `InvalidTag` before reaching `window.commit(s')`. Thus $S_{\max}$ and `bitmap` remain invariant under arbitrary forged sequence jumps, preserving availability for all legitimate frames in $[S_{\max} - W + 1, S_{\max} + W]$.
- **Proof Sketch (`INV-7` FS & PCS)**: Given $CK_e$ captured at epoch $e$, computing pre-epoch keys $k_{e'}$ ($e' < e$) requires inverting HMAC-SHA256, and cached keys for $e' < e - \text{grace\_epochs}$ are deleted from `_epochs`. For $e' > e$ after an X25519 PCS step, deriving $CK_{e+1}'$ requires solving CDH over Curve25519 to recover $X25519(\text{sk}_{\text{local}}', \text{pk}_{\text{peer}}')$.

---

## 5. Implementation, Experimental Setup & Empirical Evaluation

### 5.1 Testbed, Isolation & Python/GIL vs. OpenSSL C Execution
In CPython, OpenSSL C bindings release the Global Interpreter Lock (GIL) during bulk symmetric encryption, decryption, and Curve25519 scalar multiplication, whereas per-frame wrapper operations (header unpacking, dataclass allocation, and acquiring the shared `threading.RLock` on the `OrderedDict` session table) execute under the GIL. All benchmarks executed on Linux `7.0.0-43-generic` (16-core Intel Core Ultra 9 285H, Python 3.14.4, `cryptography` OpenSSL C bindings). Kernel socket experiments used strictly isolated `AF_UNIX` `SOCK_DGRAM` socketpairs and `127.0.0.1` loopback UDP sockets without modifying host external interfaces. Multi-trial variance statistics compute nonparametric quantiles (P50, IQR, P95, P99), coefficient of variation (CV), tail-amplification ratio ($\text{P99}/\text{P50}$), and two-sided Student-$t$ 95% confidence intervals ($df = 19$, $t_{0.975,19} = 2.0930$).

### 5.2 AEAD Quantile Latency, Throughput & 95% Confidence Intervals

| Cipher Suite | Payload | Op | Mean ($\mu$s) | 95% CI ($\mu$s) | P50 / IQR ($\mu$s) | P99 ($\mu$s) | CV | Throughput (MiB/s) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `AES_256_GCM` | 64 B | Seal | 4.46 | [3.97, 4.94] | 4.39 / 0.38 | 7.83 | 0.234 | 13.7 |
| `AES_256_GCM` | 64 B | Open | 4.99 | [4.72, 5.26] | 5.08 / 0.34 | 6.32 | 0.115 | 12.2 |
| `AES_256_GCM` | 512 B | Seal | 3.66 | [3.61, 3.72] | 3.63 / 0.09 | 4.00 | 0.033 | 133.3 |
| `AES_256_GCM` | 512 B | Open | 4.18 | [4.16, 4.21] | 4.17 / 0.07 | 4.30 | 0.013 | 116.7 |
| `AES_256_GCM` | 1,400 B | Seal | 3.96 | [3.87, 4.05] | 3.89 / 0.08 | 4.50 | 0.049 | 337.6 |
| `AES_256_GCM` | 1,400 B | Open | 4.55 | [4.47, 4.63] | 4.50 / 0.08 | 5.07 | 0.037 | 293.3 |
| `AES_256_GCM` | 4,096 B | Seal | 5.17 | [4.91, 5.43] | 5.35 / 0.76 | 6.50 | 0.108 | 755.6 |
| `AES_256_GCM` | 4,096 B | Open | 5.33 | [5.27, 5.39] | 5.31 / 0.15 | 5.60 | 0.025 | 733.2 |
| `AES_256_GCM` | 16,384 B | Seal | 13.39 | [11.33, 15.44] | 16.44 / 7.98 | 19.49 | 0.328 | 1,167.0 |
| `AES_256_GCM` | 16,384 B | Open | 9.39 | [9.23, 9.55] | 9.43 / 0.45 | 10.13 | 0.037 | 1,664.5 |
| `CHACHA20_POLY1305` | 64 B | Seal | 3.78 | [3.67, 3.90] | 3.71 / 0.06 | 4.59 | 0.064 | 16.1 |
| `CHACHA20_POLY1305` | 64 B | Open | 4.39 | [4.17, 4.62] | 4.28 / 0.08 | 6.03 | 0.108 | 13.9 |
| `CHACHA20_POLY1305` | 512 B | Seal | 3.99 | [3.97, 4.00] | 3.99 / 0.04 | 4.04 | 0.007 | 122.4 |
| `CHACHA20_POLY1305` | 512 B | Open | 4.57 | [4.54, 4.60] | 4.56 / 0.04 | 4.78 | 0.014 | 106.9 |
| `CHACHA20_POLY1305` | 1,400 B | Seal | 4.94 | [4.86, 5.03] | 4.85 / 0.16 | 5.30 | 0.037 | 270.0 |
| `CHACHA20_POLY1305` | 1,400 B | Open | 5.55 | [5.50, 5.59] | 5.51 / 0.08 | 5.82 | 0.018 | 240.7 |
| `CHACHA20_POLY1305` | 4,096 B | Seal | 6.91 | [6.69, 7.13] | 7.08 / 0.74 | 7.82 | 0.068 | 565.3 |
| `CHACHA20_POLY1305` | 4,096 B | Open | 7.20 | [7.14, 7.27] | 7.20 / 0.17 | 7.55 | 0.019 | 542.2 |
| `CHACHA20_POLY1305` | 16,384 B | Seal | 20.22 | [18.24, 22.20] | 23.15 / 8.12 | 25.17 | 0.209 | 772.9 |
| `CHACHA20_POLY1305` | 16,384 B | Open | 16.22 | [16.02, 16.42] | 16.09 / 0.66 | 17.04 | 0.026 | 963.4 |

At standard 512 B and 1,400 B datagram sizes, hardware AES-NI (`AES_256_GCM`) outperforms `CHACHA20_POLY1305` by 18% to 25% while maintaining tight dispersion (CV 0.007--0.049, IQR 0.04--0.16 $\mu$s). At 64 B, Python object-allocation overhead dominates fixed per-frame time, giving `CHACHA20_POLY1305` slightly lower mean seal latency (3.78 $\mu$s vs.\ 4.46 $\mu$s). Under a 5,000-frame workload containing 80% replayed traffic (1,000 legitimate, 4,000 replays), pre-AEAD filtering reduced OpenSSL decrypt invocations from 5,000 to 1,000, cutting total processing time by **36.7%** (`CHACHA20_POLY1305`: 27.65 ms to 17.50 ms) and **29.5%** (`AES_256_GCM`: 22.35 ms to 15.75 ms) at 1,400 B MTU, and by **65.2%** (79.32 ms to 27.57 ms) and **54.0%** (45.23 ms to 20.82 ms) at 16 KiB record sizes. HKDF-SHA256 epoch derivation averaged 5.80 $\mu$s across 2,000 epochs.

### 4.3 Reorder-Jitter vs. Window Sizing Sweep
We evaluated `SlidingReplayWindow` widths $W \in \{16, 32, 64, 128, 256, 512\}$ across 2,000-frame `ChaCha20-Poly1305` streams subject to 2% burst packet loss (1,924 surviving legitimate frames), 25% duplicate replays (474 frames), 5% forged high-sequence probes, and Gaussian arrival jitter $\sigma \in \{2, 6, 12, 24\}$ packets.

| Jitter $\sigma$ (pkts) | $W=16$ False Stale | $W=32$ False Stale | $W=64$ False Stale | $W \ge 128$ False Stale | Replays Blocked Pre-AEAD |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 2.0 | 0.00% (0/1924) | 0.00% (0/1924) | 0.00% (0/1924) | 0.00% (0/1924) | 474/474 (100%) |
| 6.0 | 7.64% (147/1924) | 0.00% (0/1924) | 0.00% (0/1924) | 0.00% (0/1924) | 474/474 (100%) |
| 12.0 | 47.56% (915/1924) | 11.12% (214/1924) | 0.05% (1/1924) | 0.00% (0/1924) | 474/474 (100%) |
| 24.0 | 77.13% (1484/1924) | 56.81% (1093/1924) | 16.42% (316/1924) | 0.00% (0/1924) | 474/474 (100%) |

Consistent with the $2\sqrt{2}\,\sigma$ pairwise-inversion bound, windows with $W \le 64$ suffer severe false-stale collapse under $\sigma = 24$ jitter, whereas $W \ge 128$ preserves 100% of reordered legitimate frames (5.20--5.38 $\mu$s mean latency) while blocking 474/474 replays prior to OpenSSL decryption.

### 4.4 Isolated Socket Stress, Forged-Tag Defense & Multi-Thread Contention Scaling
Over isolated kernel channels (1,400 B MTU, 20% replays, 4,000 frames), single-peer `af_unix_dgram` achieved **46,799.2 fps** (49.99 MiB/s, P50 6.64 $\mu$s, P99 23.39 $\mu$s) on `AES-256-GCM` and **48,752.5 fps** (52.07 MiB/s, P50 9.43 $\mu$s, P99 29.33 $\mu$s) on `ChaCha20-Poly1305`, while `loopback_udp` reached **27,379.7 fps** (29.24 MiB/s) and **24,643.3 fps** (26.32 MiB/s). Against 4,000 forged high-sequence frames mixed with 1,000 legitimate frames, enabling the per-peer invalid-tag circuit breaker (`burst=16`, `rps=20.0`) blocked **3,984/4,000** forged packets pre-AEAD (`1,016/5,000` AEAD calls vs.\ `5,000/5,000`), cutting wall time by **60.2%** (93.99 ms to 37.40 ms) and improving legitimate P99 latency from 21.97 $\mu$s to 17.87 $\mu$s.

To isolate lock-contention effects in `MultiPeerSessionTable`, we executed a thread-scaling sweep across $w \in \{1, 2, 4, 8, 16\}$ receiver threads over 16 peers (4,000 frames total, 1,400 B, 20% replays, `AES-256-GCM`):

| Worker Threads ($w$) | Wall Time (ms) | Aggregate Rate (fps / MiB/s) | Pre-AEAD Blocked | P50 ($\mu$s) | P95 ($\mu$s) | P99 ($\mu$s) | Tail Ratio ($\text{P99}/\text{P50}$) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | 28.28 | 141,465.3 / 188.88 | 800/4,000 (100%) | 5.76 | 6.42 | 10.04 | 1.74x |
| 2 | 61.97 | 64,543.7 / 86.18 | 800/4,000 (100%) | 12.98 | 16.62 | 30.57 | 2.35x |
| 4 | 71.40 | 56,024.4 / 74.80 | 800/4,000 (100%) | 14.55 | 18.41 | 35.32 | 2.43x |
| 8 | 69.87 | 57,247.4 / 76.43 | 800/4,000 (100%) | 13.75 | 18.66 | 34.20 | 2.49x |
| 16 | 69.32 | 57,705.0 / 77.04 | 800/4,000 (100%) | 8.99 | 17.08 | 67.45 | 7.50x |

Moving from a single uncontended thread ($w=1$) to multi-thread workers ($w \ge 2$) reduces aggregate throughput by 54% to 60% and raises the $\text{P99}/\text{P50}$ tail-amplification ratio from 1.74x to 7.50x at $w=16$ due to shared Python `RLock` and GIL serialization, while preserving 100% pre-AEAD replay blocking.

### 4.5 X25519 Dispersion, FS/PCS Compromise Audit & Rekey-Flood Defense

| Control-Plane Operation | Mean ($\mu$s) | 95% CI ($\mu$s) | P50 ($\mu$s) | IQR ($\mu$s) | P99 ($\mu$s) | CV | Tail Ratio |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| X25519 Keygen | 44.62 | [44.05, 45.19] | 44.04 | 1.48 | 48.10 | 0.027 | 1.09x |
| X25519 ECDH + RFC 7748 Check | 52.69 | [52.18, 53.20] | 52.34 | 1.60 | 54.65 | 0.021 | 1.04x |
| Full Mutual 2-Way Handshake | 263.52 | [262.27, 264.77] | 263.49 | 3.31 | 268.93 | 0.010 | 1.02x |
| Symmetric HKDF Ratchet Step | 8.16 | [8.03, 8.28] | 8.13 | 0.18 | 9.04 | 0.033 | 1.11x |
| X25519 PCS Ratchet Step | 68.94 | [68.55, 69.34] | 68.92 | 0.91 | 70.65 | 0.012 | 1.03x |

Across 20-trial sweeps (50 ops/trial), Curve25519 primitives exhibit sub-3.3% CV and near-unity tail ratios (1.02x--1.11x). In 500-epoch amortization benchmarks, X25519 PCS ratcheting averaged 70.02 $\mu$s/epoch (vs.\ 8.02 $\mu$s symmetric HKDF), adding +1.75% (328.0 MiB/s) at $R = 1{,}000$ packets and +0.18% (333.2 MiB/s) at $R = 10{,}000$ packets on 1,400 B `AES-256-GCM` (+1.42% / +0.14% on `ChaCha20-Poly1305`).

In the state-compromise audit (200 frames/epoch across both ciphers), capturing the receiver chaining key at Epoch 3 left **200/200 (100%)** past Epoch 1 frames unreadable (Forward Secrecy). Symmetric-only Epoch 4 exposed **200/200 (100%)** frames to the leaked chaining key, whereas an X25519 PCS ratchet at Epoch 5 (280.91 $\mu$s `AES-256-GCM`, 323.97 $\mu$s `ChaCha20-Poly1305`) blocked **200/200 (100%)** post-rekey frames. Finally, under a 2,000-frame rekey flood (300 valid + 85% replayed, stale, and forged-MAC frames), an unprotected ECDH-first handler executed 2,000 Curve25519 operations in 120.45 ms and lost 29 valid ratchets to epoch hijacking (271/300). Enabling `PcsRekeyManager` pre-ECDH filtering blocked **1,700/1,700 (100%)** flood frames prior to ECDH, cut wall time by **78.9%** (to 25.40 ms), and preserved **300/300 (100%)** valid PCS ratchets.

---

## 6. Discussion, Deployment & Threats to Validity

Our thread-scaling audit exposes a concrete systems constraint: protecting a global `OrderedDict` session table with a single Python `RLock` creates severe tail amplification (7.50x at $w=16$) even though OpenSSL C primitives release the GIL for bulk payload encryption. Production datagram gateways should partition `MultiPeerSessionTable` across $N$ independent shards indexed by `session_id % N` (or RSS/`SO_REUSEPORT` flow affinity), eliminating cross-thread lock contention and confining LRU updates to thread-local session maps. Deployments over cellular or congested WAN links should configure $W \ge 128$ (or $W = 256$) and `grace_epochs >= 1` so delayed packets arriving near epoch transitions decrypt cleanly before retired keys are purged. Similarly, while `TokenBucketLimiter` isolates forged-tag and rekey floods on a per-peer basis, an adversary rotating spoofed source `session_id` headers must be bounded by `max_sessions` LRU/strict capacity limits combined with stateless Cookie/Retry challenges prior to session allocation. Finally, threats to validity include evaluating over isolated `AF_UNIX` and `127.0.0.1` loopback channels rather than WAN NICs, Python wrapper overhead on 64 B frames, and i.i.d. Gaussian jitter modeling rather than Markovian burst-reordering traces.

---

## 7. Conclusion
Ordering pre-AEAD $O(1)$ bitmask admission checks before OpenSSL decryption and deferring window commits until after tag verification eliminates replay CPU exhaustion and window-shift denial of service simultaneously. Extending the datagram pipeline with Connection-ID HKDF domain separation, $W \ge 128$ reorder windows, invalid-tag circuit breakers, RFC 7748 subgroup confinement, and pre-ECDH-guarded X25519 PCS ratcheting satisfies all eight formal protocol invariants and recovers confidentiality after chaining-key compromise at +0.14% to +0.18% amortized overhead per 10,000 packets.
