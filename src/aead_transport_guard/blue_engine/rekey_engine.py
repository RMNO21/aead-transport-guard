"""
X25519 Ephemeral Key Exchange, RFC 7748 Low-Order Validation, and
Post-Compromise Forward-Secrecy Ratchet Rekeying Engine.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import struct
import threading
import time
from typing import Dict, Iterable, Optional, Set, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from aead_transport_guard.blue_engine.aead_codec import EpochMaterial
from aead_transport_guard.models import (
    DOWNGRADE_SENTINEL_11,
    DOWNGRADE_SENTINEL_12,
    MUX_HEADER_STRUCT,
    NONCE_BYTES,
    PROTOCOL_VERSION_13,
    CipherSuiteId,
    DropReason,
    ForwardSecrecyKeyPurgedError,
    HandshakeOutcome,
    LowOrderKeyError,
    RekeyControlFrame,
    RekeyOutcome,
    RekeyTelemetry,
    X25519HandshakeMessage,
)

# Canonical RFC 7748 Section 6.1 Curve25519 small-subgroup / non-canonical points (32B LE)
RFC7748_LOW_ORDER_POINTS: frozenset[bytes] = frozenset(
    {
        b"\x00" * 32,
        b"\x01" + b"\x00" * 31,
        bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        bytes.fromhex("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        bytes.fromhex("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    }
)

ALLOWED_AEAD_SUITES: frozenset[CipherSuiteId] = frozenset(
    {CipherSuiteId.CHACHA20_POLY1305, CipherSuiteId.AES_256_GCM}
)


def _canonicalize_x25519_u(pub_bytes: bytes) -> bytes:
    """Mask the unused MSB (bit 255) per RFC 7748 Section 5 for canonical torsion checking."""
    if len(pub_bytes) != 32:
        return pub_bytes
    buf = bytearray(pub_bytes)
    buf[31] &= 0x7F
    return bytes(buf)


def validate_x25519_public_bytes(pub_bytes: bytes) -> bool:
    """Return True iff `pub_bytes` is 32 bytes and not a known RFC 7748 low-order point."""
    if len(pub_bytes) != 32:
        return False
    if _canonicalize_x25519_u(pub_bytes) in RFC7748_LOW_ORDER_POINTS:
        return False
    return True


def _hkdf_extract_sha256(salt: bytes, ikm: bytes) -> bytes:
    """RFC 5869 Section 2.2 HKDF-Extract using HMAC-SHA256."""
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _hkdf_expand_sha256(prk: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 Section 2.3 HKDF-Expand using HMAC-SHA256."""
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])


class RatchetEpochSchedule:
    """
    Forward-secure and Post-Compromise-Secure (PCS) epoch key schedule.

    Implements the same `derive_epoch(epoch)` interface as `EpochKeySchedule` while:
      1. Advancing a one-way HKDF-SHA256 chaining key (`_chaining_key`) per epoch instead
         of retaining a static master secret, and purging retired epoch keys beyond
         `grace_epochs` to enforce Forward Secrecy (FS).
      2. Mixing fresh X25519 ephemeral shared secrets via HKDF-Extract (`apply_x25519_rekey`)
         to achieve Post-Compromise Security (PCS) after state leakage.
    """

    def __init__(
        self,
        initial_chaining_key: bytes,
        cipher_id: CipherSuiteId = CipherSuiteId.CHACHA20_POLY1305,
        rekey_threshold: int = 1_000_000,
        session_context: bytes = b"",
        start_epoch: int = 1,
        grace_epochs: int = 1,
    ):
        if len(initial_chaining_key) < 32:
            raise ValueError("initial_chaining_key must be at least 32 bytes")
        if cipher_id not in ALLOWED_AEAD_SUITES:
            raise ValueError(f"Unsupported AEAD cipher suite: {cipher_id}")
        if rekey_threshold < 1:
            raise ValueError("rekey_threshold must be >= 1")
        if start_epoch < 1 or start_epoch >= (1 << 16):
            raise ValueError("start_epoch must be in [1, 65535]")
        if grace_epochs < 0:
            raise ValueError("grace_epochs must be >= 0")

        self.cipher_id = cipher_id
        self.rekey_threshold = rekey_threshold
        self.session_context = session_context
        self.grace_epochs = grace_epochs
        self.current_epoch = start_epoch
        self.pcs_rekey_count = 0

        self._chaining_key = initial_chaining_key[:32]
        self._derived_tip = start_epoch - 1
        self._epochs: Dict[int, EpochMaterial] = {}
        self._retired_epochs: Set[int] = set()
        self._lock = threading.RLock()

        # Pre-derive start_epoch immediately so initial chaining key is advanced one-way
        self.derive_epoch(start_epoch)

    def _step_symmetric_ratchet(self, epoch: int, extra_context: bytes = b"") -> EpochMaterial:
        info = (
            b"aead-transport-guard/ratchet/"
            + struct.pack("!HH", int(self.cipher_id), epoch)
            + self.session_context
            + extra_context
        )
        okm = _hkdf_expand_sha256(self._chaining_key, info, 32 + 32 + NONCE_BYTES)
        self._chaining_key = okm[:32]
        material = EpochMaterial(
            epoch=epoch,
            key=okm[32:64],
            static_iv=okm[64 : 64 + NONCE_BYTES],
            cipher_id=self.cipher_id,
        )
        self._epochs[epoch] = material
        self._derived_tip = epoch
        return material

    def purge_retired_epochs(self, active_epoch: Optional[int] = None) -> int:
        """Delete epoch keys strictly older than `active_epoch - grace_epochs`."""
        with self._lock:
            ref = self.current_epoch if active_epoch is None else active_epoch
            cutoff = ref - self.grace_epochs
            to_purge = [ep for ep in self._epochs if ep < cutoff]
            for ep in to_purge:
                del self._epochs[ep]
                self._retired_epochs.add(ep)
            return len(to_purge)

    def derive_epoch(self, epoch: int) -> EpochMaterial:
        """
        Return `EpochMaterial` for `epoch`, advancing the one-way symmetric ratchet
        monotonically and purging retired keys outside `grace_epochs`.
        """
        if epoch < 1 or epoch >= (1 << 16):
            raise ValueError("epoch must fit in [1, 65535]")

        with self._lock:
            if epoch in self._retired_epochs:
                raise ForwardSecrecyKeyPurgedError(
                    f"Epoch {epoch} material was purged for forward secrecy"
                )
            if epoch in self._epochs:
                return self._epochs[epoch]
            if epoch <= self._derived_tip:
                raise ForwardSecrecyKeyPurgedError(
                    f"Epoch {epoch} <= tip {self._derived_tip} is unavailable"
                )

            while self._derived_tip < epoch:
                next_ep = self._derived_tip + 1
                self._step_symmetric_ratchet(next_ep)

            if epoch > self.current_epoch:
                self.current_epoch = epoch
            self.purge_retired_epochs(self.current_epoch)
            return self._epochs[epoch]

    def apply_x25519_rekey(
        self,
        new_epoch: int,
        shared_secret: bytes,
        transcript_context: bytes = b"",
    ) -> Tuple[EpochMaterial, int]:
        """
        Mix a fresh X25519 ECDH `shared_secret` into `_chaining_key` via HKDF-Extract,
        derive `new_epoch` keys, and purge retired epochs for FS + PCS.
        """
        if len(shared_secret) != 32 or hmac.compare_digest(shared_secret, b"\x00" * 32):
            raise LowOrderKeyError("Invalid or all-zero X25519 shared secret")
        if new_epoch >= (1 << 16):
            raise ValueError("new_epoch exceeds 16-bit wire header limit")

        with self._lock:
            if new_epoch <= self._derived_tip:
                raise ValueError(
                    f"new_epoch ({new_epoch}) must exceed derived tip ({self._derived_tip})"
                )
            # Advance any skipped intermediate epochs before mixing fresh DH entropy
            while self._derived_tip < new_epoch - 1:
                self._step_symmetric_ratchet(self._derived_tip + 1)

            self._chaining_key = _hkdf_extract_sha256(self._chaining_key, shared_secret)
            material = self._step_symmetric_ratchet(
                new_epoch, extra_context=b"|pcs|" + transcript_context
            )
            self.current_epoch = new_epoch
            self.pcs_rekey_count += 1
            purged = self.purge_retired_epochs(new_epoch)
            return material, purged

    def export_compromised_state(self) -> Tuple[int, bytes, Dict[int, EpochMaterial]]:
        """
        Return a snapshot of `(current_epoch, chaining_key, cached_epochs)` strictly
        for adversarial state-compromise testing of Forward Secrecy and PCS.
        """
        with self._lock:
            return self.current_epoch, self._chaining_key, dict(self._epochs)


class X25519KeyExchange:
    """
    Mutually authenticated Ephemeral X25519 Key Exchange with RFC 7748 Section 6.1
    low-order subgroup validation and RFC 8446 Section 4.1.3 downgrade resistance.
    """

    @staticmethod
    def generate_keypair() -> Tuple[X25519PrivateKey, bytes]:
        """Generate an ephemeral Curve25519 keypair returning `(priv_key, raw_32B_pub)`."""
        priv = X25519PrivateKey.generate()
        pub_bytes = priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return priv, pub_bytes

    @staticmethod
    def compute_shared_secret(private_key: X25519PrivateKey, peer_pub_bytes: bytes) -> bytes:
        """
        Execute X25519 scalar multiplication after RFC 7748 Section 6.1 low-order
        filtering and constant-time all-zero shared-secret rejection.
        """
        if not validate_x25519_public_bytes(peer_pub_bytes):
            raise LowOrderKeyError("Peer public key is malformed or a Curve25519 low-order point")
        peer_pub = X25519PublicKey.from_public_bytes(peer_pub_bytes)
        shared = private_key.exchange(peer_pub)
        if hmac.compare_digest(shared, b"\x00" * 32):
            raise LowOrderKeyError("X25519 exchange yielded all-zero shared secret")
        return shared

    @staticmethod
    def compute_handshake_mac(
        auth_psk: bytes,
        role_tag: bytes,
        session_id: int,
        version: int,
        cipher_id: CipherSuiteId,
        ephemeral_pubkey: bytes,
        random_nonce: bytes,
        offered_ciphers: Iterable[CipherSuiteId],
        peer_ephemeral_pubkey: bytes = b"",
    ) -> bytes:
        """Compute HMAC-SHA256 binding identity PSK, session_id, cipher, and DH pubkeys."""
        offered_str = ",".join(f"{int(c):04x}" for c in offered_ciphers).encode("ascii")
        payload = (
            b"aead-tg-x25519-auth-v1|"
            + role_tag
            + struct.pack("!IHH", session_id, version, int(cipher_id))
            + ephemeral_pubkey
            + peer_ephemeral_pubkey
            + random_nonce
            + offered_str
        )
        return hmac.new(auth_psk, payload, hashlib.sha256).digest()

    @staticmethod
    def derive_transcript_hash(
        session_id: int,
        version: int,
        cipher_id: CipherSuiteId,
        init_pub: bytes,
        resp_pub: bytes,
        init_random: bytes,
        resp_random: bytes,
    ) -> bytes:
        """Compute deterministic SHA-256 handshake transcript digest."""
        h = hashlib.sha256()
        h.update(b"aead-tg-x25519-transcript-v1")
        h.update(struct.pack("!IHH", session_id, version, int(cipher_id)))
        h.update(init_pub)
        h.update(resp_pub)
        h.update(init_random)
        h.update(resp_random)
        return h.digest()

    @classmethod
    def create_initiator_hello(
        cls,
        auth_psk: bytes,
        session_id: int,
        cipher_id: CipherSuiteId = CipherSuiteId.CHACHA20_POLY1305,
        offered_ciphers: tuple[CipherSuiteId, ...] = (
            CipherSuiteId.CHACHA20_POLY1305,
            CipherSuiteId.AES_256_GCM,
        ),
    ) -> Tuple[X25519PrivateKey, X25519HandshakeMessage]:
        """Construct an authenticated Client/Initiator ephemeral X25519 handshake message."""
        priv, pub = cls.generate_keypair()
        rnd = os.urandom(32)
        mac = cls.compute_handshake_mac(
            auth_psk=auth_psk,
            role_tag=b"INIT",
            session_id=session_id,
            version=PROTOCOL_VERSION_13,
            cipher_id=cipher_id,
            ephemeral_pubkey=pub,
            random_nonce=rnd,
            offered_ciphers=offered_ciphers,
        )
        msg = X25519HandshakeMessage(
            session_id=session_id,
            version=PROTOCOL_VERSION_13,
            cipher_id=cipher_id,
            ephemeral_pubkey=pub,
            random_nonce=rnd,
            offered_ciphers=offered_ciphers,
            transcript_mac=mac,
        )
        return priv, msg

    @classmethod
    def respond_and_establish(
        cls,
        auth_psk: bytes,
        init_msg: X25519HandshakeMessage,
        expected_session_id: Optional[int] = None,
        rekey_threshold: int = 1_000_000,
        grace_epochs: int = 1,
    ) -> Tuple[HandshakeOutcome, Optional[X25519HandshakeMessage], Optional[RatchetEpochSchedule]]:
        """
        Validate an initiator's X25519 handshake message, reject low-order keys or
        downgrade/transcript tampering, compute shared secret, and return responder
        message + `RatchetEpochSchedule`.
        """
        t0 = time.perf_counter()

        def _fail(reason: DropReason) -> Tuple[HandshakeOutcome, None, None]:
            return (
                HandshakeOutcome(
                    accepted=False,
                    reason=reason,
                    session_id=init_msg.session_id,
                    cipher_id=init_msg.cipher_id,
                    transcript_hash=b"",
                    latency_us=(time.perf_counter() - t0) * 1e6,
                ),
                None,
                None,
            )

        if expected_session_id is not None and init_msg.session_id != expected_session_id:
            return _fail(DropReason.HANDSHAKE_AUTH_FAILED)
        if init_msg.version != PROTOCOL_VERSION_13:
            return _fail(DropReason.DOWNGRADE_DETECTED)
        if init_msg.cipher_id not in ALLOWED_AEAD_SUITES or init_msg.cipher_id not in init_msg.offered_ciphers:
            return _fail(DropReason.DOWNGRADE_DETECTED)
        if len(init_msg.random_nonce) >= 8 and init_msg.random_nonce[-8:] in (
            DOWNGRADE_SENTINEL_12,
            DOWNGRADE_SENTINEL_11,
        ):
            return _fail(DropReason.DOWNGRADE_DETECTED)
        if not validate_x25519_public_bytes(init_msg.ephemeral_pubkey):
            return _fail(DropReason.LOW_ORDER_KEY_REJECTED)

        expected_mac = cls.compute_handshake_mac(
            auth_psk=auth_psk,
            role_tag=b"INIT",
            session_id=init_msg.session_id,
            version=init_msg.version,
            cipher_id=init_msg.cipher_id,
            ephemeral_pubkey=init_msg.ephemeral_pubkey,
            random_nonce=init_msg.random_nonce,
            offered_ciphers=init_msg.offered_ciphers,
        )
        if not hmac.compare_digest(expected_mac, init_msg.transcript_mac):
            return _fail(DropReason.HANDSHAKE_AUTH_FAILED)

        resp_priv, resp_pub = cls.generate_keypair()
        try:
            shared_secret = cls.compute_shared_secret(resp_priv, init_msg.ephemeral_pubkey)
        except LowOrderKeyError:
            return _fail(DropReason.LOW_ORDER_KEY_REJECTED)
        finally:
            del resp_priv

        resp_rnd = os.urandom(32)
        resp_mac = cls.compute_handshake_mac(
            auth_psk=auth_psk,
            role_tag=b"RESP",
            session_id=init_msg.session_id,
            version=PROTOCOL_VERSION_13,
            cipher_id=init_msg.cipher_id,
            ephemeral_pubkey=resp_pub,
            random_nonce=resp_rnd,
            offered_ciphers=init_msg.offered_ciphers,
            peer_ephemeral_pubkey=init_msg.ephemeral_pubkey,
        )
        resp_msg = X25519HandshakeMessage(
            session_id=init_msg.session_id,
            version=PROTOCOL_VERSION_13,
            cipher_id=init_msg.cipher_id,
            ephemeral_pubkey=resp_pub,
            random_nonce=resp_rnd,
            offered_ciphers=init_msg.offered_ciphers,
            transcript_mac=resp_mac,
        )

        transcript_hash = cls.derive_transcript_hash(
            session_id=init_msg.session_id,
            version=PROTOCOL_VERSION_13,
            cipher_id=init_msg.cipher_id,
            init_pub=init_msg.ephemeral_pubkey,
            resp_pub=resp_pub,
            init_random=init_msg.random_nonce,
            resp_random=resp_rnd,
        )
        initial_ck = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=transcript_hash,
            info=b"aead-tg-x25519-initial-ck|" + MUX_HEADER_STRUCT.pack(init_msg.session_id),
        ).derive(shared_secret)

        schedule = RatchetEpochSchedule(
            initial_chaining_key=initial_ck,
            cipher_id=init_msg.cipher_id,
            rekey_threshold=rekey_threshold,
            session_context=MUX_HEADER_STRUCT.pack(init_msg.session_id),
            start_epoch=1,
            grace_epochs=grace_epochs,
        )
        outcome = HandshakeOutcome(
            accepted=True,
            reason=DropReason.ACCEPTED,
            session_id=init_msg.session_id,
            cipher_id=init_msg.cipher_id,
            transcript_hash=transcript_hash,
            latency_us=(time.perf_counter() - t0) * 1e6,
        )
        return outcome, resp_msg, schedule

    @classmethod
    def finalize_initiator(
        cls,
        auth_psk: bytes,
        init_priv: X25519PrivateKey,
        init_msg: X25519HandshakeMessage,
        resp_msg: X25519HandshakeMessage,
        rekey_threshold: int = 1_000_000,
        grace_epochs: int = 1,
    ) -> Tuple[HandshakeOutcome, Optional[RatchetEpochSchedule]]:
        """Complete initiator-side validation and derive identical `RatchetEpochSchedule`."""
        t0 = time.perf_counter()

        def _fail(reason: DropReason) -> Tuple[HandshakeOutcome, None]:
            return (
                HandshakeOutcome(
                    accepted=False,
                    reason=reason,
                    session_id=init_msg.session_id,
                    cipher_id=init_msg.cipher_id,
                    transcript_hash=b"",
                    latency_us=(time.perf_counter() - t0) * 1e6,
                ),
                None,
            )

        if resp_msg.session_id != init_msg.session_id:
            return _fail(DropReason.HANDSHAKE_AUTH_FAILED)
        if resp_msg.version != PROTOCOL_VERSION_13:
            return _fail(DropReason.DOWNGRADE_DETECTED)
        if resp_msg.cipher_id != init_msg.cipher_id or resp_msg.cipher_id not in ALLOWED_AEAD_SUITES:
            return _fail(DropReason.DOWNGRADE_DETECTED)
        if len(resp_msg.random_nonce) >= 8 and resp_msg.random_nonce[-8:] in (
            DOWNGRADE_SENTINEL_12,
            DOWNGRADE_SENTINEL_11,
        ):
            return _fail(DropReason.DOWNGRADE_DETECTED)
        if not validate_x25519_public_bytes(resp_msg.ephemeral_pubkey):
            return _fail(DropReason.LOW_ORDER_KEY_REJECTED)

        expected_mac = cls.compute_handshake_mac(
            auth_psk=auth_psk,
            role_tag=b"RESP",
            session_id=init_msg.session_id,
            version=resp_msg.version,
            cipher_id=resp_msg.cipher_id,
            ephemeral_pubkey=resp_msg.ephemeral_pubkey,
            random_nonce=resp_msg.random_nonce,
            offered_ciphers=init_msg.offered_ciphers,
            peer_ephemeral_pubkey=init_msg.ephemeral_pubkey,
        )
        if not hmac.compare_digest(expected_mac, resp_msg.transcript_mac):
            return _fail(DropReason.HANDSHAKE_AUTH_FAILED)

        try:
            shared_secret = cls.compute_shared_secret(init_priv, resp_msg.ephemeral_pubkey)
        except LowOrderKeyError:
            return _fail(DropReason.LOW_ORDER_KEY_REJECTED)

        transcript_hash = cls.derive_transcript_hash(
            session_id=init_msg.session_id,
            version=PROTOCOL_VERSION_13,
            cipher_id=init_msg.cipher_id,
            init_pub=init_msg.ephemeral_pubkey,
            resp_pub=resp_msg.ephemeral_pubkey,
            init_random=init_msg.random_nonce,
            resp_random=resp_msg.random_nonce,
        )
        initial_ck = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=transcript_hash,
            info=b"aead-tg-x25519-initial-ck|" + MUX_HEADER_STRUCT.pack(init_msg.session_id),
        ).derive(shared_secret)

        schedule = RatchetEpochSchedule(
            initial_chaining_key=initial_ck,
            cipher_id=init_msg.cipher_id,
            rekey_threshold=rekey_threshold,
            session_context=MUX_HEADER_STRUCT.pack(init_msg.session_id),
            start_epoch=1,
            grace_epochs=grace_epochs,
        )
        outcome = HandshakeOutcome(
            accepted=True,
            reason=DropReason.ACCEPTED,
            session_id=init_msg.session_id,
            cipher_id=init_msg.cipher_id,
            transcript_hash=transcript_hash,
            latency_us=(time.perf_counter() - t0) * 1e6,
        )
        return outcome, schedule


class PcsRekeyManager:
    """
    Stateful PCS Rekey Controller enforcing pre-ECDH replay, monotonic epoch,
    MAC authentication, and rate-limit guards before invoking X25519 ECDH.
    """

    def __init__(
        self,
        session_id: int,
        schedule: RatchetEpochSchedule,
        auth_psk: bytes,
        rekey_rps: Optional[float] = 10.0,
        rekey_burst: int = 8,
    ):
        from aead_transport_guard.blue_engine.session_table import TokenBucketLimiter

        self.session_id = session_id
        self.schedule = schedule
        self._auth_psk = auth_psk
        self._limiter = (
            TokenBucketLimiter(rekey_rps, rekey_burst) if rekey_rps is not None else None
        )
        self.telemetry = RekeyTelemetry()

    @staticmethod
    def compute_control_mac(
        auth_psk: bytes,
        session_id: int,
        target_epoch: int,
        sender_pub: bytes,
        responder_pub: bytes,
    ) -> bytes:
        payload = (
            b"aead-tg-pcs-rekey-v1|"
            + struct.pack("!IH", session_id, target_epoch)
            + sender_pub
            + responder_pub
        )
        return hmac.new(auth_psk, payload, hashlib.sha256).digest()

    @classmethod
    def build_rekey_pair(
        cls,
        auth_psk: bytes,
        session_id: int,
        target_epoch: int,
    ) -> Tuple[X25519PrivateKey, X25519PrivateKey, RekeyControlFrame]:
        """Create an authenticated initiator+responder X25519 rekey control exchange."""
        init_priv, init_pub = X25519KeyExchange.generate_keypair()
        resp_priv, resp_pub = X25519KeyExchange.generate_keypair()
        mac = cls.compute_control_mac(auth_psk, session_id, target_epoch, init_pub, resp_pub)
        frame = RekeyControlFrame(
            session_id=session_id,
            target_epoch=target_epoch,
            sender_ephemeral_pub=init_pub,
            responder_ephemeral_pub=resp_pub,
            control_mac=mac,
        )
        return init_priv, resp_priv, frame

    def _finish(
        self,
        t0: float,
        accepted: bool,
        reason: DropReason,
        old_epoch: int,
        new_epoch: int,
        ecdh_invoked: bool,
        purged_epochs: int = 0,
    ) -> RekeyOutcome:
        out = RekeyOutcome(
            accepted=accepted,
            reason=reason,
            old_epoch=old_epoch,
            new_epoch=new_epoch,
            ecdh_invoked=ecdh_invoked,
            purged_epochs=purged_epochs,
            latency_us=(time.perf_counter() - t0) * 1e6,
        )
        self.telemetry.record(out)
        return out

    def process_rekey_frame(
        self,
        frame: RekeyControlFrame,
        local_private_key: X25519PrivateKey,
        peer_is_initiator: bool = True,
        bypass_pre_ecdh_guard: bool = False,
    ) -> RekeyOutcome:
        """
        Validate and execute a PCS X25519 epoch ratchet.

        Pre-ECDH checks (session_id, monotonic target_epoch, HMAC authentication,
        rate-limit circuit breaker, and low-order point filter) drop bogus or
        replayed rekey requests prior to executing Curve25519 scalar multiplication.
        """
        t0 = time.perf_counter()
        old_epoch = self.schedule.current_epoch

        if not bypass_pre_ecdh_guard:
            if frame.session_id != self.session_id:
                return self._finish(
                    t0, False, DropReason.UNKNOWN_PEER, old_epoch, frame.target_epoch, False
                )
            if frame.target_epoch <= old_epoch or frame.target_epoch >= (1 << 16):
                return self._finish(
                    t0, False, DropReason.EPOCH_MISMATCH, old_epoch, frame.target_epoch, False
                )
            expected_mac = self.compute_control_mac(
                self._auth_psk,
                frame.session_id,
                frame.target_epoch,
                frame.sender_ephemeral_pub,
                frame.responder_ephemeral_pub,
            )
            if not hmac.compare_digest(expected_mac, frame.control_mac):
                if self._limiter is not None and not self._limiter.allow():
                    return self._finish(
                        t0,
                        False,
                        DropReason.REKEY_FLOOD_BLOCKED,
                        old_epoch,
                        frame.target_epoch,
                        False,
                    )
                return self._finish(
                    t0,
                    False,
                    DropReason.HANDSHAKE_AUTH_FAILED,
                    old_epoch,
                    frame.target_epoch,
                    False,
                )

        peer_pub = (
            frame.sender_ephemeral_pub if peer_is_initiator else frame.responder_ephemeral_pub
        )
        if not validate_x25519_public_bytes(peer_pub):
            return self._finish(
                t0, False, DropReason.LOW_ORDER_KEY_REJECTED, old_epoch, frame.target_epoch, False
            )

        try:
            shared_secret = X25519KeyExchange.compute_shared_secret(local_private_key, peer_pub)
        except LowOrderKeyError:
            return self._finish(
                t0, False, DropReason.LOW_ORDER_KEY_REJECTED, old_epoch, frame.target_epoch, True
            )

        transcript_ctx = frame.sender_ephemeral_pub + frame.responder_ephemeral_pub
        try:
            _, purged = self.schedule.apply_x25519_rekey(
                new_epoch=frame.target_epoch,
                shared_secret=shared_secret,
                transcript_context=transcript_ctx,
            )
        except ValueError:
            return self._finish(
                t0, False, DropReason.EPOCH_MISMATCH, old_epoch, frame.target_epoch, True
            )

        return self._finish(
            t0,
            True,
            DropReason.ACCEPTED,
            old_epoch,
            frame.target_epoch,
            ecdh_invoked=True,
            purged_epochs=purged,
        )
