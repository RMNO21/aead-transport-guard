"""Defensive AEAD codec, HKDF key schedule, sliding replay filter, and downgrade validator."""

from aead_transport_guard.blue_engine.aead_codec import (
    AeadRecordCodec,
    EpochKeySchedule,
    EpochMaterial,
)
from aead_transport_guard.blue_engine.rekey_engine import (
    RFC7748_LOW_ORDER_POINTS,
    ForwardSecrecyKeyPurgedError,
    LowOrderKeyError,
    PcsRekeyManager,
    RatchetEpochSchedule,
    X25519KeyExchange,
    validate_x25519_public_bytes,
)
from aead_transport_guard.blue_engine.replay_guard import (
    SlidingReplayWindow,
    TranscriptDowngradeValidator,
    TransportDefenseEngine,
)
from aead_transport_guard.blue_engine.security_audit import SecurityProofAuditor
from aead_transport_guard.blue_engine.session_table import (
    MultiPeerSessionTable,
    TokenBucketLimiter,
    pack_mux_frame,
    unpack_mux_frame,
)

__all__ = [
    "AeadRecordCodec",
    "EpochKeySchedule",
    "EpochMaterial",
    "ForwardSecrecyKeyPurgedError",
    "LowOrderKeyError",
    "MultiPeerSessionTable",
    "PcsRekeyManager",
    "RFC7748_LOW_ORDER_POINTS",
    "RatchetEpochSchedule",
    "SecurityProofAuditor",
    "SlidingReplayWindow",
    "TokenBucketLimiter",
    "TranscriptDowngradeValidator",
    "TransportDefenseEngine",
    "X25519KeyExchange",
    "pack_mux_frame",
    "unpack_mux_frame",
    "validate_x25519_public_bytes",
]
