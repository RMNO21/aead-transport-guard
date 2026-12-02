"""
AEAD Record Codec, RFC 8439/9000 XOR-IV Nonce Construction, and HKDF-SHA256 Epoch Rekeying.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from aead_transport_guard.models import (
    AEAD_TAG_BYTES,
    HEADER_STRUCT,
    NONCE_BYTES,
    PROTOCOL_VERSION_13,
    CipherSuiteId,
    RecordHeader,
)

NONCE_SEQ_STRUCT = struct.Struct("!HHQ")  # epoch (2B), zero_pad (2B), seq_num (8B) -> 12 bytes


@dataclass(frozen=True)
class EpochMaterial:
    """Cryptographic key and static 96-bit IV bound to a single transport epoch."""

    epoch: int
    key: bytes
    static_iv: bytes
    cipher_id: CipherSuiteId

    def build_nonce(self, seq_num: int) -> bytes:
        """
        Construct a deterministic 96-bit AEAD nonce via RFC 9000 Section 5.3 XOR-IV:
        nonce = static_iv XOR (epoch || 0x0000 || seq_num_64).
        """
        if seq_num < 0 or seq_num >= (1 << 64):
            raise ValueError("seq_num must fit in unsigned 64-bit integer")
        seq_block = NONCE_SEQ_STRUCT.pack(self.epoch, 0, seq_num)
        return bytes(a ^ b for a, b in zip(self.static_iv, seq_block, strict=True))


class EpochKeySchedule:
    """
    Derives forward-isolated 256-bit keys and 96-bit IVs per epoch using HKDF-SHA256 (RFC 5869).
    Prevents 96-bit nonce exhaustion by rotating epochs before `rekey_threshold` records.
    """

    def __init__(
        self,
        master_secret: bytes,
        cipher_id: CipherSuiteId = CipherSuiteId.CHACHA20_POLY1305,
        rekey_threshold: int = 1_000_000,
        session_context: bytes = b"",
    ):
        if len(master_secret) < 32:
            raise ValueError("master_secret must be at least 32 bytes")
        if cipher_id not in (CipherSuiteId.CHACHA20_POLY1305, CipherSuiteId.AES_256_GCM):
            raise ValueError(f"Unsupported AEAD cipher suite: {cipher_id}")
        if rekey_threshold < 1:
            raise ValueError("rekey_threshold must be >= 1")

        self._master_secret = master_secret
        self.cipher_id = cipher_id
        self.rekey_threshold = rekey_threshold
        self.session_context = session_context
        self._epochs: dict[int, EpochMaterial] = {}

    def derive_epoch(self, epoch: int) -> EpochMaterial:
        """Derive and cache (key, static_iv) for `epoch` via HKDF-SHA256."""
        if epoch < 0 or epoch >= (1 << 16):
            raise ValueError("epoch must fit in unsigned 16-bit integer")
        if epoch in self._epochs:
            return self._epochs[epoch]

        info = (
            b"aead-transport-guard/epoch/"
            + struct.pack("!HH", int(self.cipher_id), epoch)
            + self.session_context
        )
        salt = b"aead-transport-guard-hkdf-v1"
        okm = HKDF(
            algorithm=hashes.SHA256(),
            length=32 + NONCE_BYTES,
            salt=salt,
            info=info,
        ).derive(self._master_secret)
        material = EpochMaterial(
            epoch=epoch,
            key=okm[:32],
            static_iv=okm[32 : 32 + NONCE_BYTES],
            cipher_id=self.cipher_id,
        )
        self._epochs[epoch] = material
        return material


class AeadRecordCodec:
    """
    OpenSSL C-backed AEAD datagram framer supporting RFC 8439 ChaCha20-Poly1305
    and NIST SP 800-38D AES-256-GCM.
    """

    def __init__(self, key_schedule: EpochKeySchedule, start_epoch: int = 1):
        self.key_schedule = key_schedule
        self.current_epoch = start_epoch
        self.next_seq_num = 0
        self._aead_cache: dict[Tuple[int, CipherSuiteId], object] = {}

    def _get_aead(self, epoch: int, cipher_id: CipherSuiteId) -> Tuple[EpochMaterial, object]:
        material = self.key_schedule.derive_epoch(epoch)
        cache_key = (epoch, cipher_id)
        aead = self._aead_cache.get(cache_key)
        if aead is None:
            if cipher_id == CipherSuiteId.CHACHA20_POLY1305:
                aead = ChaCha20Poly1305(material.key)
            elif cipher_id == CipherSuiteId.AES_256_GCM:
                aead = AESGCM(material.key)
            else:
                raise ValueError(f"Unsupported AEAD cipher suite: {cipher_id}")
            self._aead_cache[cache_key] = aead
        return material, aead

    def seal(self, plaintext: bytes) -> Tuple[RecordHeader, bytes]:
        """
        Encrypt `plaintext` with monotonic sequence tracking and automatic HKDF epoch rotation.
        Returns `(RecordHeader, wire_frame_bytes)`.
        """
        if self.next_seq_num >= self.key_schedule.rekey_threshold:
            self.current_epoch += 1
            self.next_seq_num = 0

        seq = self.next_seq_num
        self.next_seq_num += 1
        header = RecordHeader(
            version=PROTOCOL_VERSION_13,
            cipher_id=self.key_schedule.cipher_id,
            epoch=self.current_epoch,
            seq_num=seq,
        )
        aad = header.pack()
        material, aead = self._get_aead(self.current_epoch, self.key_schedule.cipher_id)
        nonce = material.build_nonce(seq)
        ciphertext = aead.encrypt(nonce, plaintext, aad)
        return header, aad + ciphertext

    def open_frame(self, wire_frame: bytes) -> Tuple[RecordHeader, bytes]:
        """
        Parse and decrypt `wire_frame`. Raises ValueError on malformed framing
        and InvalidTag on authentication failure.
        """
        min_len = HEADER_STRUCT.size + AEAD_TAG_BYTES
        if len(wire_frame) < min_len:
            raise ValueError(f"Frame shorter than minimum {min_len} bytes")

        header = RecordHeader.unpack(wire_frame[: HEADER_STRUCT.size])
        if header.cipher_id not in (CipherSuiteId.CHACHA20_POLY1305, CipherSuiteId.AES_256_GCM):
            raise ValueError(f"Prohibited or unsupported cipher suite: {header.cipher_id}")

        aad = wire_frame[: HEADER_STRUCT.size]
        ciphertext = wire_frame[HEADER_STRUCT.size :]
        material, aead = self._get_aead(header.epoch, header.cipher_id)
        nonce = material.build_nonce(header.seq_num)
        try:
            plaintext = aead.decrypt(nonce, ciphertext, aad)
        except InvalidTag:
            raise
        return header, plaintext
