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
