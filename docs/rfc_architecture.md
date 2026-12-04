# AEAD-TransportGuard Protocol & Security Architecture

## Wire Framing & Associated Data (AAD)
Each encrypted datagram begins with a 14-byte big-endian record header (`!HHHQ`):
- `version` (16 bits): Wire protocol version (`0x0304`).
- `cipher_id` (16 bits): Negotiated AEAD cipher suite (`0x1302` for `AES-256-GCM`, `0x1303` for `ChaCha20-Poly1305`).
- `epoch` (16 bits): Key-schedule generation counter incremented automatically before sequence exhaustion.
- `seq_num` (64 bits): Monotonic per-epoch packet sequence number.

The exact 14-byte header serves directly as Authenticated Associated Data (AAD) passed to OpenSSL's `ChaCha20Poly1305` (RFC 8439) or `AESGCM` (NIST SP 800-38D / RFC 5116). Any single-bit mutation of `version`, `cipher_id`, `epoch`, or `seq_num` invalidates the 16-byte authentication tag.

## Deterministic 96-Bit XOR-IV Nonce Construction
Per RFC 9000 Section 5.3, each epoch derives a 256-bit key and a 96-bit `static_iv` via HKDF-SHA256 (RFC 5869). Every packet nonce is computed deterministically:
```
nonce = static_iv XOR struct.pack("!HHQ", epoch, 0, seq_num)
```
Enforcing strict 12-byte packing (`!HHQ`, `strict=True`) guarantees that all 64 bits of `seq_num` participate in the XOR mask without truncation, eliminating catastrophic nonce collisions within an epoch.

## Pre-AEAD Sliding Replay Window & Post-Auth Commit
Per RFC 6347 Section 4.1.2.6, `SlidingReplayWindow` evaluates `(highest_seq - seq_num)` against an arbitrary-width bitmask prior to calling OpenSSL AEAD decryption:
1. If `seq_num + window_size <= highest_seq`, the frame is dropped immediately as `REPLAY_STALE_WINDOW`.
2. If bit `(highest_seq - seq_num)` is set in `bitmap`, the frame is dropped immediately as `REPLAY_DUPLICATE`.
3. Crucially, `window.commit(seq_num)` executes **only after** `aead.decrypt()` succeeds. Unauthenticated frames carrying forged high sequence numbers fail AEAD tag verification and cannot advance `highest_seq` or cause window-shift denial of service.

## Handshake Transcript & Downgrade Sentinel Defense
`TranscriptDowngradeValidator` verifies three invariants before activating transport keys:
1. `server_selected_version == 0x0304` and `server_selected_cipher` belongs to the allowed AEAD set and `offered_ciphers`.
2. The trailing 8 bytes of `server_random` do not match the RFC 8446 Section 4.1.3 TLS 1.2/1.1 downgrade sentinels (`444f574e47524401`, `444f574e47524400`).
3. Constant-time `hmac.compare_digest` validates the full HMAC-SHA256 transcript MAC.

## Multi-Peer Connection-ID Multiplexing & Rate Isolation (Stage 2)
`MultiPeerSessionTable` extends single-stream defense to concurrent peers using a 4-byte network-order `session_id` (`!I`) prefix inspired by DTLS Connection IDs (RFC 9146) and QUIC CIDs (RFC 9000 Section 5.1):
- **HKDF Domain Separation**: When `bind_session_context=True`, `EpochKeySchedule` appends the 4-byte `session_id` to the HKDF-SHA256 `info` label, preventing cross-session frame reflection even if two peers share identical master key material.
- **Bounded Memory & LRU Eviction**: `OrderedDict` tracks peer recency in $O(1)$ time, enforcing `max_sessions` via LRU eviction (`evict_lru=True`) or strict `SESSION_CAPACITY_EXCEEDED` rejection (`evict_lru=False`), alongside idle-TTL reaping (`purge_expired`).
- **Invalid-Tag Circuit Breaker**: A per-peer monotonic nanosecond `TokenBucketLimiter` throttles `AEAD_TAG_INVALID` bursts (`PEER_RATE_LIMITED` prior to OpenSSL decryption), isolating forged high-sequence floods while leaving pre-AEAD replay drops untouched.

## Isolated Kernel Transport & Reorder-Jitter Guidelines
`IsolatedSocketChannel` verifies wire framing strictly over `AF_UNIX` `SOCK_DGRAM` socketpairs or `127.0.0.1` loopback UDP sockets without modifying host network interfaces. Empirical sweeps across Gaussian arrival jitter ($\sigma \in [2, 24]$ packets) show that a 64-bit window suffers 16.42% false stale drops at $\sigma = 24$, whereas $W \ge 128$ bits maintains 0.00% false stale drops and 100% pre-AEAD replay suppression.

## Ephemeral X25519 Key Exchange & FS/PCS Ratchet Rekeying (Stage 3)
`X25519KeyExchange`, `RatchetEpochSchedule`, and `PcsRekeyManager` replace static master-secret key schedules with forward-secure and post-compromise-secure key evolution:
- **RFC 7748 Section 6.1 Subgroup Confinement**: Before and after Curve25519 scalar multiplication, `validate_x25519_public_bytes` masks bit 255 and rejects canonical and non-canonical low-order/torsion encodings, followed by a constant-time `hmac.compare_digest` check rejecting all-zero shared secrets (`LOW_ORDER_KEY_REJECTED`).
- **Mutual Transcript Authentication**: Ephemeral public keys, `session_id`, negotiated `cipher_id`, and random nonces are bound via HMAC-SHA256 and SHA-256 transcript hashing alongside RFC 8446 Section 4.1.3 downgrade sentinel checks, preventing Unknown Key-Share (UKS) reflection.
- **Forward Secrecy (FS) Key Purging**: `RatchetEpochSchedule` advances a one-way HKDF-SHA256 chaining key (`_chaining_key`) per epoch and deletes retired keys older than `current_epoch - grace_epochs` (`FORWARD_SECRECY_KEY_PURGED`).
- **Post-Compromise Security (PCS) Ratchet & Pre-ECDH Flood Guard**: `apply_x25519_rekey` mixes fresh X25519 shared secrets into `_chaining_key` via `HKDF-Extract` (`HMAC-SHA256(salt=CK, ikm=ss)`), restoring confidentiality after memory compromise. `PcsRekeyManager` validates `session_id`, monotonic `target_epoch`, control-frame HMAC, and a `TokenBucketLimiter` circuit breaker (`REKEY_FLOOD_BLOCKED`) before invoking Curve25519 scalar multiplication.

## Formal Security Invariant Audit & Thread-Contention Scaling (Stage 4)
`SecurityProofAuditor.run_full_audit()` executes deterministic property checks across 1,381 adversarial trials verifying eight protocol invariants (`INV-1` through `INV-8`):
1. `INV-1`: 96-bit XOR-IV nonce injectivity across 64-bit sequence boundaries and automatic epoch rollover (RFC 9000 Section 5.3).
2. `INV-2`: Pre-AEAD replay soundness and window-shift immunity via post-authentication `commit()` (RFC 6347 Section 4.1.2.6).
3. `INV-3`: Full-frame AAD and 16-byte tag non-malleability across every byte offset (RFC 8439 / RFC 5116).
4. `INV-4`: Cross-session HKDF-SHA256 domain separation preventing reflection across shared master keys (RFC 5869 / RFC 9146).
5. `INV-5`: Version pinning, RFC 8446 Section 4.1.3 downgrade sentinels, and transcript MAC binding.
6. `INV-6`: Curve25519 canonical and bit-255-masked small-subgroup rejection plus UKS defense (RFC 7748 Section 6.1).
7. `INV-7`: Forward Secrecy key purging and X25519 PCS recovery after chaining-key capture.
8. `INV-8`: Pre-AEAD invalid-tag and pre-ECDH rekey-flood circuit-breaker isolation.

Multi-thread scaling benchmarks (`TransportVarianceAnalyzer.run_multi_peer_thread_scaling`) across `w in {1, 2, 4, 8, 16}` workers quantify the global `RLock` contention boundary: aggregate throughput moves from `141,465.3 fps` (`P99/P50 = 1.74x`) at `w=1` to `57,705.0 fps` (`P99/P50 = 7.50x`) at `w=16`, motivating `session_id % N` sharding in high-concurrency deployments.
