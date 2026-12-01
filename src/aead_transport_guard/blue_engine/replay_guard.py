"""
Real-Time Stateful Anti-Replay Bitmask, Nonce-Reuse Guard & Transcript Downgrade Defense.
"""

from __future__ import annotations

import hmac
import hashlib
import time
from typing import Iterable, Optional, Set, Tuple

from cryptography.exceptions import InvalidTag

from aead_transport_guard.blue_engine.aead_codec import AeadRecordCodec, EpochKeySchedule
from aead_transport_guard.models import (
    AEAD_TAG_BYTES,
    DOWNGRADE_SENTINEL_11,
    DOWNGRADE_SENTINEL_12,
    HEADER_STRUCT,
    PROTOCOL_VERSION_13,
    CipherSuiteId,
    DefenseTelemetry,
    DropReason,
    HandshakeProposal,
    RecordHeader,
    VerificationDecision,
)


class SlidingReplayWindow:
    """
    Constant-time O(1) bitmask anti-replay sliding window per RFC 6347 Section 4.1.2.6.

    Pre-checks incoming sequence numbers prior to AEAD decryption to block replay floods
    in sub-microsecond time, and commits window state ONLY after AEAD tag validation passes.
    """

    def __init__(self, window_size: int = 64):
        if window_size < 16 or window_size > 4096:
            raise ValueError("window_size must be between 16 and 4096 bits")
        self.window_size = window_size
        self._window_mask_limit = (1 << window_size) - 1
        self.initialized = False
        self.highest_seq = 0
        self.bitmap = 0

    def check(self, seq_num: int) -> Optional[DropReason]:
        """
        Non-mutating pre-AEAD replay check.
        Returns None if `seq_num` is fresh/eligible, or a DropReason if stale/duplicate.
        """
        if seq_num < 0:
            return DropReason.MALFORMED_FRAME
        if not self.initialized:
            return None
        if seq_num > self.highest_seq:
            return None

        delta = self.highest_seq - seq_num
        if delta >= self.window_size:
            return DropReason.REPLAY_STALE_WINDOW
        if (self.bitmap >> delta) & 1:
            return DropReason.REPLAY_DUPLICATE
        return None

    def commit(self, seq_num: int) -> None:
        """Advance window state ONLY after cryptographic AEAD tag authentication succeeds."""
        if not self.initialized:
            self.initialized = True
            self.highest_seq = seq_num
            self.bitmap = 1
            return

        if seq_num > self.highest_seq:
            shift = seq_num - self.highest_seq
            if shift >= self.window_size:
                self.bitmap = 1
            else:
                self.bitmap = ((self.bitmap << shift) | 1) & self._window_mask_limit
            self.highest_seq = seq_num
        else:
            delta = self.highest_seq - seq_num
            if 0 <= delta < self.window_size:
                self.bitmap |= 1 << delta


class TranscriptDowngradeValidator:
    """
    Validates handshake cipher selection, TLS 1.3 downgrade sentinels (RFC 8446 Section 4.1.3),
    and HMAC-SHA256 transcript integrity prior to activating transport keys.
    """

    ALLOWED_SUITES = frozenset(
        {CipherSuiteId.CHACHA20_POLY1305, CipherSuiteId.AES_256_GCM}
    )

    @staticmethod
    def compute_transcript_mac(
        psk: bytes,
        client_version: int,
        offered_ciphers: Iterable[CipherSuiteId],
        server_version: int,
        selected_cipher: CipherSuiteId,
        server_random: bytes,
    ) -> bytes:
        """Compute deterministic HMAC-SHA256 over the full negotiation transcript."""
        offered_str = ",".join(f"{int(c):04x}" for c in offered_ciphers).encode("ascii")
        payload = (
            f"v={client_version:04x}|".encode("ascii")
            + offered_str
            + f"|sv={server_version:04x}|sc={int(selected_cipher):04x}|".encode("ascii")
            + server_random
        )
        return hmac.new(psk, payload, hashlib.sha256).digest()

    @classmethod
    def validate(cls, psk: bytes, proposal: HandshakeProposal) -> Tuple[bool, DropReason]:
        """Verify selected cipher policy, absence of downgrade sentinel, and transcript MAC."""
        if proposal.server_selected_version != PROTOCOL_VERSION_13:
            return False, DropReason.DOWNGRADE_DETECTED
        if proposal.server_selected_cipher not in cls.ALLOWED_SUITES:
            return False, DropReason.DOWNGRADE_DETECTED
        if proposal.server_selected_cipher not in proposal.offered_ciphers:
            return False, DropReason.DOWNGRADE_DETECTED
        if len(proposal.server_random) >= 8:
            tail = proposal.server_random[-8:]
            if tail in (DOWNGRADE_SENTINEL_12, DOWNGRADE_SENTINEL_11):
                return False, DropReason.DOWNGRADE_DETECTED

        expected_mac = cls.compute_transcript_mac(
            psk=psk,
            client_version=proposal.client_version,
            offered_ciphers=proposal.offered_ciphers,
            server_version=proposal.server_selected_version,
            selected_cipher=proposal.server_selected_cipher,
            server_random=proposal.server_random,
        )
        if not hmac.compare_digest(expected_mac, proposal.transcript_mac):
            return False, DropReason.DOWNGRADE_DETECTED
        return True, DropReason.ACCEPTED


class TransportDefenseEngine:
    """
    Stateful inbound verification and mitigation engine integrating:
      1. Header framing & cipher allowlist checks
      2. Pre-AEAD O(1) sliding-window replay filtering per epoch
      3. OpenSSL C AEAD authentication & decryption
      4. Post-authentication window commit & epoch rollover tracking
    """

    def __init__(
        self,
        key_schedule: EpochKeySchedule,
        window_size: int = 64,
        min_active_epoch: int = 1,
        max_epoch_skew: int = 1,
    ):
        self.codec = AeadRecordCodec(key_schedule, start_epoch=min_active_epoch)
        self.expected_cipher_id = key_schedule.cipher_id
        self.window_size = window_size
        self.current_epoch = min_active_epoch
        self.max_epoch_skew = max_epoch_skew
        self._windows: dict[int, SlidingReplayWindow] = {
            min_active_epoch: SlidingReplayWindow(window_size=window_size)
        }
        self.telemetry = DefenseTelemetry()

    def _reject(
        self,
        t0: float,
        reason: DropReason,
        epoch: int,
        seq_num: int,
        cipher_id: Optional[CipherSuiteId],
        aead_invoked: bool = False,
    ) -> VerificationDecision:
        dec = VerificationDecision(
            reason=reason,
            accepted=False,
            epoch=epoch,
            seq_num=seq_num,
            cipher_id=cipher_id,
            aead_invoked=aead_invoked,
            latency_us=(time.perf_counter() - t0) * 1e6,
        )
        self.telemetry.record(dec)
        return dec

    def process_datagram(self, wire_frame: bytes) -> VerificationDecision:
        """Inspect, anti-replay filter, and AEAD-verify an inbound wire datagram."""
        t0 = time.perf_counter()

        if len(wire_frame) < HEADER_STRUCT.size + AEAD_TAG_BYTES:
            return self._reject(t0, DropReason.MALFORMED_FRAME, 0, 0, None)

        version, cipher_raw, epoch, seq_num = HEADER_STRUCT.unpack_from(wire_frame, 0)
        if version != PROTOCOL_VERSION_13 or cipher_raw != int(self.expected_cipher_id):
            try:
                cid: Optional[CipherSuiteId] = CipherSuiteId(cipher_raw)
            except ValueError:
                cid = None
            return self._reject(t0, DropReason.UNSUPPORTED_CIPHER, epoch, seq_num, cid)

        if epoch < self.current_epoch or epoch > self.current_epoch + self.max_epoch_skew:
            return self._reject(
                t0, DropReason.EPOCH_MISMATCH, epoch, seq_num, self.expected_cipher_id
            )

        window = self._windows.get(epoch)
        if window is None:
            window = SlidingReplayWindow(window_size=self.window_size)
            self._windows[epoch] = window

        replay_status = window.check(seq_num)
        if replay_status is not None:
            return self._reject(t0, replay_status, epoch, seq_num, self.expected_cipher_id)

        try:
            _, plaintext = self.codec.open_frame(wire_frame)
        except InvalidTag:
            return self._reject(
                t0,
                DropReason.AEAD_TAG_INVALID,
                epoch,
                seq_num,
                self.expected_cipher_id,
                aead_invoked=True,
            )

        # Commit replay bitmask and epoch progression ONLY after valid AEAD authentication
        window.commit(seq_num)
        if epoch > self.current_epoch:
            self.current_epoch = epoch
            self.telemetry.rekey_events += 1

        dec = VerificationDecision(
            reason=DropReason.ACCEPTED,
            accepted=True,
            epoch=epoch,
            seq_num=seq_num,
            cipher_id=self.expected_cipher_id,
            plaintext=plaintext,
            aead_invoked=True,
            latency_us=(time.perf_counter() - t0) * 1e6,
        )
        self.telemetry.record(dec)
        return dec
