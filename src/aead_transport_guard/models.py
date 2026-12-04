"""
Domain models, wire-framing schemas, and telemetry records for AEAD-TransportGuard.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import Dict, List, Optional


PROTOCOL_VERSION_13: int = 0x0304  # TLS/DTLS 1.3 wire version marker
LEGACY_DOWNGRADE_VERSION: int = 0x0301
AEAD_TAG_BYTES: int = 16
NONCE_BYTES: int = 12
HEADER_STRUCT = struct.Struct("!HHHQ")  # version (2B), cipher_id (2B), epoch (2B), seq_num (8B)
MUX_HEADER_STRUCT = struct.Struct("!I")  # 32-bit Connection/Session ID prefix

# RFC 8446 Section 4.1.3 downgrade sentinel suffix (8 bytes) placed in ServerHello.random
DOWNGRADE_SENTINEL_12: bytes = bytes.fromhex("444f574e47524401")
DOWNGRADE_SENTINEL_11: bytes = bytes.fromhex("444f574e47524400")


class CipherSuiteId(IntEnum):
    """AEAD cipher suite identifiers aligned with IANA / RFC 8446."""

    AES_256_GCM = 0x1302
    CHACHA20_POLY1305 = 0x1303
    LEGACY_NULL_DOWNGRADE = 0x0000


class DropReason(str, Enum):
    """Deterministic admission and verification outcomes for encrypted datagrams."""

    ACCEPTED = "ACCEPTED"
    MALFORMED_FRAME = "MALFORMED_FRAME"
    UNSUPPORTED_CIPHER = "UNSUPPORTED_CIPHER"
    REPLAY_DUPLICATE = "REPLAY_DUPLICATE"
    REPLAY_STALE_WINDOW = "REPLAY_STALE_WINDOW"
    EPOCH_MISMATCH = "EPOCH_MISMATCH"
    AEAD_TAG_INVALID = "AEAD_TAG_INVALID"
    NONCE_REUSE_DETECTED = "NONCE_REUSE_DETECTED"
    DOWNGRADE_DETECTED = "DOWNGRADE_DETECTED"
    UNKNOWN_PEER = "UNKNOWN_PEER"
    SESSION_CAPACITY_EXCEEDED = "SESSION_CAPACITY_EXCEEDED"
    PEER_RATE_LIMITED = "PEER_RATE_LIMITED"
    LOW_ORDER_KEY_REJECTED = "LOW_ORDER_KEY_REJECTED"
    HANDSHAKE_AUTH_FAILED = "HANDSHAKE_AUTH_FAILED"
    REKEY_FLOOD_BLOCKED = "REKEY_FLOOD_BLOCKED"
    FORWARD_SECRECY_KEY_PURGED = "FORWARD_SECRECY_KEY_PURGED"


class LowOrderKeyError(ValueError):
    """Raised when an X25519 public key or shared secret belongs to a trivial/low-order subgroup."""


class ForwardSecrecyKeyPurgedError(KeyError):
    """Raised when accessing an epoch whose key material was purged for forward secrecy."""


@dataclass(frozen=True)
class RecordHeader:
    """14-byte authenticated datagram record header used directly as AEAD AAD."""

    version: int
    cipher_id: CipherSuiteId
    epoch: int
    seq_num: int

    def pack(self) -> bytes:
        """Serialize header into 14-byte network-order bytes."""
        return HEADER_STRUCT.pack(self.version, int(self.cipher_id), self.epoch, self.seq_num)

    @classmethod
    def unpack(cls, raw: bytes) -> "RecordHeader":
        """Parse 14-byte network-order header bytes."""
        if len(raw) < HEADER_STRUCT.size:
            raise ValueError(f"Header truncated: expected >= {HEADER_STRUCT.size} bytes, got {len(raw)}")
        version, cipher_raw, epoch, seq_num = HEADER_STRUCT.unpack_from(raw, 0)
        try:
            cipher_id = CipherSuiteId(cipher_raw)
        except ValueError as exc:
            raise ValueError(f"Unknown cipher suite id: 0x{cipher_raw:04x}") from exc
        return cls(version=version, cipher_id=cipher_id, epoch=epoch, seq_num=seq_num)


@dataclass(frozen=True)
class HandshakeProposal:
    """Synthetic handshake proposal used to verify transcript and downgrade invariants."""

    client_version: int
    offered_ciphers: tuple[CipherSuiteId, ...]
    server_selected_version: int
    server_selected_cipher: CipherSuiteId
    server_random: bytes
    transcript_mac: bytes


@dataclass(frozen=True)
class VerificationDecision:
    """Result of evaluating a single inbound encrypted datagram."""

    reason: DropReason
    accepted: bool
    epoch: int
    seq_num: int
    cipher_id: Optional[CipherSuiteId]
    plaintext: Optional[bytes] = None
    aead_invoked: bool = False
    latency_us: float = 0.0


@dataclass
class DefenseTelemetry:
    """Cumulative telemetry counters for the stateful transport defense engine."""

    total_packets: int = 0
    accepted_packets: int = 0
    rejected_pre_aead_replay: int = 0
    rejected_stale_window: int = 0
    rejected_aead_tag: int = 0
    rejected_epoch_mismatch: int = 0
    rejected_nonce_reuse: int = 0
    rejected_malformed: int = 0
    aead_decrypt_calls: int = 0
    rekey_events: int = 0
    latencies_us: List[float] = field(default_factory=list)
    drop_counts: Dict[str, int] = field(default_factory=dict)

    def record(self, decision: VerificationDecision) -> None:
        """Update counters from a VerificationDecision."""
        self.total_packets += 1
        key = decision.reason.value
        self.drop_counts[key] = self.drop_counts.get(key, 0) + 1
        self.latencies_us.append(decision.latency_us)
        if decision.aead_invoked:
            self.aead_decrypt_calls += 1

        if decision.accepted:
            self.accepted_packets += 1
        elif decision.reason == DropReason.REPLAY_DUPLICATE:
            self.rejected_pre_aead_replay += 1
        elif decision.reason == DropReason.REPLAY_STALE_WINDOW:
            self.rejected_stale_window += 1
        elif decision.reason == DropReason.AEAD_TAG_INVALID:
            self.rejected_aead_tag += 1
        elif decision.reason == DropReason.EPOCH_MISMATCH:
            self.rejected_epoch_mismatch += 1
        elif decision.reason == DropReason.NONCE_REUSE_DETECTED:
            self.rejected_nonce_reuse += 1
        elif decision.reason in (DropReason.MALFORMED_FRAME, DropReason.UNSUPPORTED_CIPHER):
            self.rejected_malformed += 1


@dataclass(frozen=True)
class PeerSessionStats:
    """Snapshot of per-peer session state and telemetry counters."""

    session_id: int
    cipher_id: CipherSuiteId
    current_epoch: int
    highest_seq: int
    accepted_packets: int
    rejected_pre_aead: int
    rejected_aead_tag: int
    rejected_rate_limited: int
    rekey_events: int
    last_active_ns: int


@dataclass
class MultiPeerTelemetry:
    """Cumulative telemetry counters across all sessions in a MultiPeerSessionTable."""

    total_packets: int = 0
    accepted_packets: int = 0
    rejected_unknown_peer: int = 0
    rejected_capacity_exceeded: int = 0
    rejected_rate_limited: int = 0
    rejected_pre_aead: int = 0
    rejected_aead_tag: int = 0
    rejected_malformed: int = 0
    aead_decrypt_calls: int = 0
    evicted_sessions: int = 0
    latencies_us: List[float] = field(default_factory=list)
    drop_counts: Dict[str, int] = field(default_factory=dict)

    def record(self, decision: VerificationDecision) -> None:
        """Update table-wide counters from a VerificationDecision."""
        self.total_packets += 1
        key = decision.reason.value
        self.drop_counts[key] = self.drop_counts.get(key, 0) + 1
        self.latencies_us.append(decision.latency_us)
        if decision.aead_invoked:
            self.aead_decrypt_calls += 1

        if decision.accepted:
            self.accepted_packets += 1
        elif decision.reason == DropReason.UNKNOWN_PEER:
            self.rejected_unknown_peer += 1
        elif decision.reason == DropReason.SESSION_CAPACITY_EXCEEDED:
            self.rejected_capacity_exceeded += 1
        elif decision.reason == DropReason.PEER_RATE_LIMITED:
            self.rejected_rate_limited += 1
        elif decision.reason in (DropReason.REPLAY_DUPLICATE, DropReason.REPLAY_STALE_WINDOW):
            self.rejected_pre_aead += 1
        elif decision.reason == DropReason.AEAD_TAG_INVALID:
            self.rejected_aead_tag += 1
        elif decision.reason in (DropReason.MALFORMED_FRAME, DropReason.UNSUPPORTED_CIPHER):
            self.rejected_malformed += 1


@dataclass(frozen=True)
class ReorderSweepMetrics:
    """Empirical metrics for a single (window_size, jitter_std) reorder sweep trial."""

    window_size: int
    jitter_std_packets: float
    burst_loss_prob: float
    total_legitimate: int
    accepted_legitimate: int
    false_stale_drops: int
    false_stale_rate: float
    replays_injected: int
    replays_blocked_pre_aead: int
    spoofs_injected: int
    spoofs_rejected: int
    mean_latency_us: float
    p99_latency_us: float


@dataclass(frozen=True)
class X25519HandshakeMessage:
    """Authenticated X25519 ephemeral key-exchange message."""

    session_id: int
    version: int
    cipher_id: CipherSuiteId
    ephemeral_pubkey: bytes
    random_nonce: bytes
    offered_ciphers: tuple[CipherSuiteId, ...]
    transcript_mac: bytes


@dataclass(frozen=True)
class HandshakeOutcome:
    """Result of an X25519 handshake validation and key derivation step."""

    accepted: bool
    reason: DropReason
    session_id: int
    cipher_id: CipherSuiteId
    transcript_hash: bytes
    latency_us: float


@dataclass(frozen=True)
class RekeyControlFrame:
    """Authenticated control message triggering an X25519 PCS epoch ratchet."""

    session_id: int
    target_epoch: int
    sender_ephemeral_pub: bytes
    responder_ephemeral_pub: bytes
    control_mac: bytes


@dataclass(frozen=True)
class RekeyOutcome:
    """Result of processing a PCS X25519 rekey control frame."""

    accepted: bool
    reason: DropReason
    old_epoch: int
    new_epoch: int
    ecdh_invoked: bool
    purged_epochs: int
    latency_us: float


@dataclass
class RekeyTelemetry:
    """Cumulative telemetry for X25519 handshakes and PCS rekey control processing."""

    total_rekey_requests: int = 0
    rekeys_completed: int = 0
    rekeys_blocked_pre_ecdh: int = 0
    low_order_rejected: int = 0
    auth_failed: int = 0
    ecdh_calls: int = 0
    epochs_purged: int = 0
    latencies_us: List[float] = field(default_factory=list)

    def record(self, outcome: RekeyOutcome) -> None:
        self.total_rekey_requests += 1
        self.latencies_us.append(outcome.latency_us)
        if outcome.ecdh_invoked:
            self.ecdh_calls += 1
        if outcome.accepted:
            self.rekeys_completed += 1
            self.epochs_purged += outcome.purged_epochs
        else:
            if not outcome.ecdh_invoked:
                self.rekeys_blocked_pre_ecdh += 1
            if outcome.reason == DropReason.LOW_ORDER_KEY_REJECTED:
                self.low_order_rejected += 1
            elif outcome.reason == DropReason.HANDSHAKE_AUTH_FAILED:
                self.auth_failed += 1


@dataclass(frozen=True)
class PcsEvaluationMetrics:
    """Empirical Forward Secrecy (FS) and Post-Compromise Security (PCS) audit results."""

    compromised_epoch: int
    past_frames_tested: int
    past_frames_blocked_fs: int
    sym_future_frames_tested: int
    sym_future_frames_compromised: int
    pcs_future_frames_tested: int
    pcs_future_frames_blocked: int
    rekey_latency_us: float


@dataclass(frozen=True)
class QuantileVarianceSummary:
    """Nonparametric latency dispersion, quantile, and Student-t 95% CI summary."""

    sample_count: int
    mean_us: float
    stdev_us: float
    cv: float
    min_us: float
    p25_us: float
    p50_us: float
    p75_us: float
    iqr_us: float
    p95_us: float
    p99_us: float
    max_us: float
    ci95_low_us: float
    ci95_high_us: float
    tail_amplification_ratio: float
    mean_throughput_mib_s: float = 0.0


@dataclass(frozen=True)
class ThreadScalingPoint:
    """Multi-thread contention benchmark point for MultiPeerSessionTable."""

    worker_threads: int
    peer_count: int
    total_frames: int
    wall_time_ms: float
    aggregate_fps: float
    throughput_mib_s: float
    accepted_packets: int
    pre_aead_blocked: int
    aead_calls: int
    latency_summary: QuantileVarianceSummary


@dataclass(frozen=True)
class SecurityInvariantResult:
    """Verification outcome for a single formal protocol/cryptographic invariant."""

    invariant_id: str
    title: str
    rfc_reference: str
    passed: bool
    trials_executed: int
    detail: str


@dataclass(frozen=True)
class SecurityProofAuditReport:
    """Aggregated outcome across all formal protocol invariant audits."""

    total_invariants: int
    passed_invariants: int
    failed_invariants: int
    all_passed: bool
    results: tuple[SecurityInvariantResult, ...]
