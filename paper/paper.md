# Stateful Replay-Window, Nonce-Misuse, and Cipher-Downgrade Defense for Encrypted Datagram Transport

**Author**: RMNO21 (`tondroraman83@gmail.com`)  
**Target Submission**: IEEE S&P / ACM CCS Workshop on Network & Transport Security  

---

## Abstract
Encrypted datagram protocols rely on Authenticated Encryption with Associated Data (AEAD) ciphers such as `ChaCha20-Poly1305` (RFC 8439) and `AES-256-GCM` (RFC 5116). Without stateful packet admission ordering, datagram receivers remain vulnerable to three structural failures: CPU amplification from unauthenticated replay floods, silent window-shift denial of service from forged high sequence numbers, and catastrophic confidentiality loss under 96-bit nonce truncation or cipher-suite downgrade tampering. We present **AEAD-TransportGuard**, a dual simulation and stateful defense framework built over OpenSSL C primitives. By pairing a pre-AEAD $O(1)$ bitmask filter (RFC 6347), strict post-authentication window commits, HKDF-SHA256 epoch key rotation (RFC 5869), and RFC 8446-style downgrade sentinel checks, our defense engine blocks 100% of replayed frames before decryption. Empirical evaluation on a 16-core Intel Core Ultra 9 285H Linux host demonstrates 351.2 MiB/s `AES-256-GCM` seal throughput (277.5 MiB/s for `ChaCha20-Poly1305`), 5.80 $\mu$s HKDF epoch derivation, and 54.0% to 65.2% processing-time reductions under 80% 16 KiB replay floods.

---

## 1. Introduction
Datagram security layers operate over unreliable UDP or IPC channels where packets arrive reordered, duplicated, or adversarially replayed. Unlike TCP-backed TLS, where a reliable byte stream implicitly serializes decryption, datagram receivers must validate packet freshness explicitly per record. Naive implementations that invoke OpenSSL `AEAD_decrypt` on every incoming datagram before consulting replay state waste CPU cycles authenticating replayed bursts. Worse, implementations that advance the replay watermark *before* cryptographic tag verification allow an off-path attacker to inject a single spoofed sequence jump and lock out all subsequent legitimate traffic.

**AEAD-TransportGuard** resolves these hazards across two tightly coupled modules:
1. **Synthetic Wire-Frame Stress Generator (`red_engine`)**: Produces reproducible replay floods, in-window reorder sequences, unauthenticated window-shift probes, tag mutations, and handshake downgrade proposals inside isolated memory buffers and `AF_UNIX` `SOCK_DGRAM` socketpairs.
2. **Stateful AEAD & Replay Defense Engine (`blue_engine`)**: Implements `EpochKeySchedule` (HKDF-SHA256), `AeadRecordCodec` (RFC 8439 / RFC 5116), `SlidingReplayWindow` (RFC 6347), `TranscriptDowngradeValidator` (RFC 8446), and `TransportDefenseEngine`.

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

Crucially, `window.commit(s)` executes only after OpenSSL returns a valid plaintext without raising `InvalidTag`.

### 2.3 Handshake Transcript & Downgrade Guard
`TranscriptDowngradeValidator` enforces version `0x0304` pinning, AEAD allowlisting, RFC 8446 Section 4.1.3 `ServerHello.random` downgrade sentinel rejection, and constant-time HMAC-SHA256 transcript verification.

---

## 3. Empirical Evaluation (Stage 1 Baseline)

### 3.1 Testbed
All measurements executed on Linux `7.0.0-43-generic`, 16-core Intel Core Ultra 9 285H, Python 3.14.4, and `cryptography` OpenSSL C primitives.

### 3.2 AEAD Throughput & Pre-AEAD Replay Mitigation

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

---

## 4. Conclusion
Combining pre-AEAD $O(1)$ bitmask checks with post-authentication state updates eliminates replay CPU amplification without introducing window-shift vulnerabilities. Future stages will extend the framework to concurrent multi-peer session tables, packet-loss jitter sweeps, and formal LaTeX empirical analysis.
