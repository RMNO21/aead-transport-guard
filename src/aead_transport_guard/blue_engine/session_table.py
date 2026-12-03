"""
Multi-Peer Session Table, Connection-ID Muxing, LRU Eviction & Per-Peer AEAD Rate Limiting.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import TYPE_CHECKING, Dict, Optional, Tuple

from cryptography.exceptions import InvalidTag

from aead_transport_guard.blue_engine.aead_codec import AeadRecordCodec, EpochKeySchedule
from aead_transport_guard.blue_engine.replay_guard import SlidingReplayWindow
from aead_transport_guard.models import (
    AEAD_TAG_BYTES,
    HEADER_STRUCT,
    MUX_HEADER_STRUCT,
    PROTOCOL_VERSION_13,
    CipherSuiteId,
    DropReason,
    ForwardSecrecyKeyPurgedError,
    MultiPeerTelemetry,
    PeerSessionStats,
    VerificationDecision,
)

if TYPE_CHECKING:
    from aead_transport_guard.blue_engine.rekey_engine import RatchetEpochSchedule


def pack_mux_frame(session_id: int, wire_frame: bytes) -> bytes:
    """Prefix a 14+B AEAD wire_frame with a 4-byte network-order Connection/Session ID."""
    if session_id < 0 or session_id >= (1 << 32):
        raise ValueError("session_id must fit in unsigned 32-bit integer")
    return MUX_HEADER_STRUCT.pack(session_id) + wire_frame


def unpack_mux_frame(mux_frame: bytes) -> Tuple[int, bytes]:
    """Extract (session_id, wire_frame) from a multiplexed datagram."""
    if len(mux_frame) < MUX_HEADER_STRUCT.size:
        raise ValueError("Multiplexed frame shorter than 4-byte session_id header")
    (session_id,) = MUX_HEADER_STRUCT.unpack_from(mux_frame, 0)
    return session_id, mux_frame[MUX_HEADER_STRUCT.size :]


class TokenBucketLimiter:
    """Thread-safe monotonic nanosecond token bucket for AEAD CPU protection."""

    def __init__(self, rate_per_sec: float, burst: int):
        if rate_per_sec <= 0.0:
            raise ValueError("rate_per_sec must be > 0")
        if burst < 1:
            raise ValueError("burst must be >= 1")
        self.rate_per_sec = float(rate_per_sec)
        self.burst = float(burst)
        self.tokens = float(burst)
        self.last_refill_ns = time.monotonic_ns()

    def _refill(self, now_ns: int) -> None:
        elapsed_ns = now_ns - self.last_refill_ns
        if elapsed_ns > 0:
            self.tokens = min(
                self.burst,
                self.tokens + (elapsed_ns / 1e9) * self.rate_per_sec,
            )
            self.last_refill_ns = now_ns

    def allow(self, now_ns: Optional[int] = None) -> bool:
        """Return True and consume 1 token if available, without blocking."""
        now = time.monotonic_ns() if now_ns is None else now_ns
        self._refill(now)
        if self.tokens >= 1.0:
            self.tokens -= 1.0
            return True
        return False

    def peek_available(self, now_ns: Optional[int] = None) -> bool:
        """Check whether at least 1 token is available without consuming it."""
        now = time.monotonic_ns() if now_ns is None else now_ns
        self._refill(now)
        return self.tokens >= 1.0


@dataclass
class _PeerEntry:
    session_id: int
    codec: AeadRecordCodec
    expected_cipher_id: CipherSuiteId
    window_size: int
    current_epoch: int
    max_epoch_skew: int
    windows: Dict[int, SlidingReplayWindow]
    last_active_ns: int
    aead_limiter: Optional[TokenBucketLimiter] = None
    invalid_tag_limiter: Optional[TokenBucketLimiter] = None
    accepted_packets: int = 0
    rejected_pre_aead: int = 0
    rejected_aead_tag: int = 0
    rejected_rate_limited: int = 0
    rekey_events: int = 0

    def highest_seq(self) -> int:
        win = self.windows.get(self.current_epoch)
        if win is None or not win.initialized:
            return 0
        return win.highest_seq


class MultiPeerSessionTable:
    """
    Thread-safe multi-peer datagram defense multiplexer with:
      - O(1) Connection/Session ID lookup and HKDF session-context isolation
      - Bounded session table capacity with configurable LRU eviction or strict cap
      - Idle TTL session reaping
      - Per-peer O(1) pre-AEAD replay window filtering + post-auth commit
      - Optional per-peer AEAD & invalid-tag token buckets preventing CPU exhaustion
    """

    def __init__(
        self,
        max_sessions: int = 4096,
        evict_lru: bool = True,
        idle_timeout_s: Optional[float] = None,
    ):
        if max_sessions < 1:
            raise ValueError("max_sessions must be >= 1")
        if idle_timeout_s is not None and idle_timeout_s <= 0.0:
            raise ValueError("idle_timeout_s must be > 0 when set")
        self.max_sessions = max_sessions
        self.evict_lru = evict_lru
        self.idle_timeout_ns: Optional[int] = (
            int(idle_timeout_s * 1e9) if idle_timeout_s is not None else None
        )
        self._sessions: OrderedDict[int, _PeerEntry] = OrderedDict()
        self._lock = threading.RLock()
        self.telemetry = MultiPeerTelemetry()

    def __len__(self) -> int:
        with self._lock:
            return len(self._sessions)

    def has_peer(self, session_id: int) -> bool:
        with self._lock:
            return session_id in self._sessions

    def purge_expired(self, now_ns: Optional[int] = None) -> int:
        """Remove sessions whose inactivity exceeds `idle_timeout_ns`."""
        if self.idle_timeout_ns is None:
            return 0
        now = time.monotonic_ns() if now_ns is None else now_ns
        removed = 0
        with self._lock:
            stale_ids = [
                sid
                for sid, entry in self._sessions.items()
                if (now - entry.last_active_ns) >= self.idle_timeout_ns
            ]
            for sid in stale_ids:
                del self._sessions[sid]
                removed += 1
        return removed

    def register_peer(
        self,
        session_id: int,
        master_secret: bytes,
        cipher_id: CipherSuiteId = CipherSuiteId.CHACHA20_POLY1305,
        window_size: int = 128,
        rekey_threshold: int = 1_000_000,
        min_active_epoch: int = 1,
        max_epoch_skew: int = 1,
        bind_session_context: bool = True,
        aead_rps: Optional[float] = None,
        aead_burst: int = 64,
        invalid_tag_rps: Optional[float] = None,
        invalid_tag_burst: int = 16,
        key_schedule: Optional[EpochKeySchedule | RatchetEpochSchedule] = None,
    ) -> Optional[EpochKeySchedule | RatchetEpochSchedule]:
        """
        Register or replace a peer session in the table.

        Returns the peer's `EpochKeySchedule` or `RatchetEpochSchedule` (domain-separated
        by `session_id` when `bind_session_context=True`), or `None` if `max_sessions`
        is full and `evict_lru=False`.
        """
        if session_id < 0 or session_id >= (1 << 32):
            raise ValueError("session_id must fit in unsigned 32-bit integer")

        now = time.monotonic_ns()
        self.purge_expired(now_ns=now)

        with self._lock:
            if session_id not in self._sessions and len(self._sessions) >= self.max_sessions:
                if not self.evict_lru:
                    self.telemetry.rejected_capacity_exceeded += 1
                    return None
                self._sessions.popitem(last=False)
                self.telemetry.evicted_sessions += 1

            ctx = MUX_HEADER_STRUCT.pack(session_id) if bind_session_context else b""
            if key_schedule is not None:
                schedule: EpochKeySchedule | RatchetEpochSchedule = key_schedule
                cipher_id = schedule.cipher_id
            else:
                schedule = EpochKeySchedule(
                    master_secret=master_secret,
                    cipher_id=cipher_id,
                    rekey_threshold=rekey_threshold,
                    session_context=ctx,
                )
            codec = AeadRecordCodec(schedule, start_epoch=min_active_epoch)  # type: ignore[arg-type]
            aead_lim = (
                TokenBucketLimiter(aead_rps, aead_burst) if aead_rps is not None else None
            )
            bad_tag_lim = (
                TokenBucketLimiter(invalid_tag_rps, invalid_tag_burst)
                if invalid_tag_rps is not None
                else None
            )
            entry = _PeerEntry(
                session_id=session_id,
                codec=codec,
                expected_cipher_id=cipher_id,
                window_size=window_size,
                current_epoch=min_active_epoch,
                max_epoch_skew=max_epoch_skew,
                windows={min_active_epoch: SlidingReplayWindow(window_size=window_size)},
                last_active_ns=now,
                aead_limiter=aead_lim,
                invalid_tag_limiter=bad_tag_lim,
            )
            self._sessions[session_id] = entry
            self._sessions.move_to_end(session_id)
            return schedule

    def remove_peer(self, session_id: int) -> bool:
        with self._lock:
            return self._sessions.pop(session_id, None) is not None

    def _record_decision(
        self,
        t0: float,
        reason: DropReason,
        accepted: bool,
        epoch: int,
        seq_num: int,
        cipher_id: Optional[CipherSuiteId],
        plaintext: Optional[bytes] = None,
        aead_invoked: bool = False,
    ) -> VerificationDecision:
        dec = VerificationDecision(
            reason=reason,
            accepted=accepted,
            epoch=epoch,
            seq_num=seq_num,
            cipher_id=cipher_id,
            plaintext=plaintext,
            aead_invoked=aead_invoked,
            latency_us=(time.perf_counter() - t0) * 1e6,
        )
        self.telemetry.record(dec)
        return dec

    def process_mux_datagram(self, mux_frame: bytes) -> VerificationDecision:
        """Parse 4-byte `session_id` prefix and verify the underlying AEAD datagram."""
        t0 = time.perf_counter()
        if len(mux_frame) < MUX_HEADER_STRUCT.size + HEADER_STRUCT.size + AEAD_TAG_BYTES:
            return self._record_decision(
                t0, DropReason.MALFORMED_FRAME, False, 0, 0, None
            )
        (session_id,) = MUX_HEADER_STRUCT.unpack_from(mux_frame, 0)
        return self.process_peer_datagram(
            session_id, mux_frame[MUX_HEADER_STRUCT.size :], _t0=t0
        )

    def process_peer_datagram(
        self,
        session_id: int,
        wire_frame: bytes,
        *,
        _t0: Optional[float] = None,
    ) -> VerificationDecision:
        """Inspect, anti-replay filter, rate-guard, and AEAD-verify for `session_id`."""
        t0 = time.perf_counter() if _t0 is None else _t0

        if len(wire_frame) < HEADER_STRUCT.size + AEAD_TAG_BYTES:
            with self._lock:
                return self._record_decision(
                    t0, DropReason.MALFORMED_FRAME, False, 0, 0, None
                )

        version, cipher_raw, epoch, seq_num = HEADER_STRUCT.unpack_from(wire_frame, 0)

        with self._lock:
            entry = self._sessions.get(session_id)
            if entry is None:
                return self._record_decision(
                    t0, DropReason.UNKNOWN_PEER, False, epoch, seq_num, None
                )

            now_ns = time.monotonic_ns()
            if (
                self.idle_timeout_ns is not None
                and (now_ns - entry.last_active_ns) >= self.idle_timeout_ns
            ):
                del self._sessions[session_id]
                return self._record_decision(
                    t0, DropReason.UNKNOWN_PEER, False, epoch, seq_num, None
                )

            if version != PROTOCOL_VERSION_13 or cipher_raw != int(entry.expected_cipher_id):
                try:
                    cid: Optional[CipherSuiteId] = CipherSuiteId(cipher_raw)
                except ValueError:
                    cid = None
                return self._record_decision(
                    t0, DropReason.UNSUPPORTED_CIPHER, False, epoch, seq_num, cid
                )

            if epoch < entry.current_epoch or epoch > entry.current_epoch + entry.max_epoch_skew:
                return self._record_decision(
                    t0,
                    DropReason.EPOCH_MISMATCH,
                    False,
                    epoch,
                    seq_num,
                    entry.expected_cipher_id,
                )

            window = entry.windows.get(epoch)
            if window is None:
                window = SlidingReplayWindow(window_size=entry.window_size)
                entry.windows[epoch] = window

            replay_status = window.check(seq_num)
            if replay_status is not None:
                entry.rejected_pre_aead += 1
                return self._record_decision(
                    t0, replay_status, False, epoch, seq_num, entry.expected_cipher_id
                )

            if entry.invalid_tag_limiter is not None and not entry.invalid_tag_limiter.peek_available(now_ns):
                entry.rejected_rate_limited += 1
                return self._record_decision(
                    t0,
                    DropReason.PEER_RATE_LIMITED,
                    False,
                    epoch,
                    seq_num,
                    entry.expected_cipher_id,
                )

            if entry.aead_limiter is not None and not entry.aead_limiter.allow(now_ns):
                entry.rejected_rate_limited += 1
                return self._record_decision(
                    t0,
                    DropReason.PEER_RATE_LIMITED,
                    False,
                    epoch,
                    seq_num,
                    entry.expected_cipher_id,
                )

            try:
                _, plaintext = entry.codec.open_frame(wire_frame)
            except ForwardSecrecyKeyPurgedError:
                return self._record_decision(
                    t0,
                    DropReason.FORWARD_SECRECY_KEY_PURGED,
                    False,
                    epoch,
                    seq_num,
                    entry.expected_cipher_id,
                    aead_invoked=False,
                )
            except InvalidTag:
                entry.rejected_aead_tag += 1
                if entry.invalid_tag_limiter is not None:
                    entry.invalid_tag_limiter.allow(now_ns)
                return self._record_decision(
                    t0,
                    DropReason.AEAD_TAG_INVALID,
                    False,
                    epoch,
                    seq_num,
                    entry.expected_cipher_id,
                    aead_invoked=True,
                )

            # Commit window, epoch, and LRU recency ONLY after cryptographic AEAD success
            window.commit(seq_num)
            if epoch > entry.current_epoch:
                entry.current_epoch = epoch
                entry.rekey_events += 1
            entry.accepted_packets += 1
            entry.last_active_ns = now_ns
            self._sessions.move_to_end(session_id)

            return self._record_decision(
                t0,
                DropReason.ACCEPTED,
                True,
                epoch,
                seq_num,
                entry.expected_cipher_id,
                plaintext=plaintext,
                aead_invoked=True,
            )

    def snapshot_stats(self) -> Dict[int, PeerSessionStats]:
        """Return an immutable snapshot of per-peer telemetry."""
        with self._lock:
            return {
                sid: PeerSessionStats(
                    session_id=sid,
                    cipher_id=entry.expected_cipher_id,
                    current_epoch=entry.current_epoch,
                    highest_seq=entry.highest_seq(),
                    accepted_packets=entry.accepted_packets,
                    rejected_pre_aead=entry.rejected_pre_aead,
                    rejected_aead_tag=entry.rejected_aead_tag,
                    rejected_rate_limited=entry.rejected_rate_limited,
                    rekey_events=entry.rekey_events,
                    last_active_ns=entry.last_active_ns,
                )
                for sid, entry in self._sessions.items()
            }
