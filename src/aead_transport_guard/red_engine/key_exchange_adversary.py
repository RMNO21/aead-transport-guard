"""
X25519 Key-Exchange Adversary, State-Compromise FS/PCS Simulator & Rekey-Flood Generator.
"""

from __future__ import annotations

import os
import random
import time
from dataclasses import dataclass
from typing import List, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from aead_transport_guard.blue_engine.aead_codec import AeadRecordCodec
from aead_transport_guard.blue_engine.rekey_engine import (
    RFC7748_LOW_ORDER_POINTS,
    PcsRekeyManager,
    RatchetEpochSchedule,
    X25519KeyExchange,
)
from aead_transport_guard.models import (
    DOWNGRADE_SENTINEL_12,
    LEGACY_DOWNGRADE_VERSION,
    MUX_HEADER_STRUCT,
    PROTOCOL_VERSION_13,
    CipherSuiteId,
    PcsEvaluationMetrics,
    RekeyControlFrame,
    X25519HandshakeMessage,
)


@dataclass(frozen=True)
class RekeyStreamEvent:
    """Labeled control-plane rekey event for evaluating pre-ECDH flood filtering."""

    label: str
    frame: RekeyControlFrame
    local_private_key: X25519PrivateKey
    expected_accepted: bool


class KeyExchangeAdversarySimulator:
    """
    Synthesizes Curve25519 small-subgroup probes, UKS/transcript-tamper handshakes,
    memory state-compromise FS/PCS simulations, and rekey control-plane floods.
    """

    @staticmethod
    def build_low_order_handshake_probes(
        auth_psk: bytes,
        session_id: int,
        cipher_id: CipherSuiteId = CipherSuiteId.CHACHA20_POLY1305,
    ) -> List[Tuple[str, X25519HandshakeMessage]]:
        """
        Generate authenticated handshake messages injecting every RFC 7748 Section 6.1
        low-order / non-canonical point (plus bit-255-set variants) to test Curve25519
        subgroup confinement defenses.
        """
        offered = (CipherSuiteId.CHACHA20_POLY1305, CipherSuiteId.AES_256_GCM)
        probes: List[Tuple[str, X25519HandshakeMessage]] = []

        for idx, pt in enumerate(sorted(RFC7748_LOW_ORDER_POINTS)):
            for msb_variant, label_suffix in ((0x00, "canonical"), (0x80, "msb_set")):
                buf = bytearray(pt)
                buf[31] = (buf[31] & 0x7F) | msb_variant
                pub = bytes(buf)
                rnd = os.urandom(32)
                mac = X25519KeyExchange.compute_handshake_mac(
                    auth_psk=auth_psk,
                    role_tag=b"INIT",
                    session_id=session_id,
                    version=PROTOCOL_VERSION_13,
                    cipher_id=cipher_id,
                    ephemeral_pubkey=pub,
                    random_nonce=rnd,
                    offered_ciphers=offered,
                )
                msg = X25519HandshakeMessage(
                    session_id=session_id,
                    version=PROTOCOL_VERSION_13,
                    cipher_id=cipher_id,
                    ephemeral_pubkey=pub,
                    random_nonce=rnd,
                    offered_ciphers=offered,
                    transcript_mac=mac,
                )
                probes.append((f"low_order_{idx}_{label_suffix}", msg))
        return probes

    @staticmethod
    def build_transcript_tamper_probes(
        auth_psk: bytes,
        session_id: int,
    ) -> List[Tuple[str, X25519HandshakeMessage]]:
        """
        Build four distinct handshake attacks:
          1. Unknown Key-Share (UKS) cross-session reflection
          2. Version downgrade (0x0301)
          3. Legacy null cipher injection
          4. RFC 8446 Section 4.1.3 downgrade sentinel + bad MAC
        """
        _, valid = X25519KeyExchange.create_initiator_hello(auth_psk, session_id)
        uks = X25519HandshakeMessage(
            session_id=session_id + 1,
            version=valid.version,
            cipher_id=valid.cipher_id,
            ephemeral_pubkey=valid.ephemeral_pubkey,
            random_nonce=valid.random_nonce,
            offered_ciphers=valid.offered_ciphers,
            transcript_mac=valid.transcript_mac,
        )
        ver_down = X25519HandshakeMessage(
            session_id=valid.session_id,
            version=LEGACY_DOWNGRADE_VERSION,
            cipher_id=valid.cipher_id,
            ephemeral_pubkey=valid.ephemeral_pubkey,
            random_nonce=valid.random_nonce,
            offered_ciphers=valid.offered_ciphers,
            transcript_mac=valid.transcript_mac,
        )
        cipher_down = X25519HandshakeMessage(
            session_id=valid.session_id,
            version=valid.version,
            cipher_id=CipherSuiteId.LEGACY_NULL_DOWNGRADE,
            ephemeral_pubkey=valid.ephemeral_pubkey,
            random_nonce=valid.random_nonce,
            offered_ciphers=valid.offered_ciphers,
            transcript_mac=valid.transcript_mac,
        )
        sentinel = X25519HandshakeMessage(
            session_id=valid.session_id,
            version=valid.version,
            cipher_id=valid.cipher_id,
            ephemeral_pubkey=valid.ephemeral_pubkey,
            random_nonce=valid.random_nonce[:24] + DOWNGRADE_SENTINEL_12,
            offered_ciphers=valid.offered_ciphers,
            transcript_mac=valid.transcript_mac,
        )
        bad_mac = X25519HandshakeMessage(
            session_id=valid.session_id,
            version=valid.version,
            cipher_id=valid.cipher_id,
            ephemeral_pubkey=valid.ephemeral_pubkey,
            random_nonce=valid.random_nonce,
            offered_ciphers=valid.offered_ciphers,
            transcript_mac=bytes([valid.transcript_mac[0] ^ 0xFF]) + valid.transcript_mac[1:],
        )
        return [
            ("uks_session_mismatch", uks),
            ("version_downgrade", ver_down),
            ("null_cipher_downgrade", cipher_down),
            ("rfc8446_sentinel", sentinel),
            ("corrupted_mac", bad_mac),
        ]

    @staticmethod
    def simulate_state_compromise_fs_pcs(
        frames_per_epoch: int = 50,
        cipher_id: CipherSuiteId = CipherSuiteId.CHACHA20_POLY1305,
        session_id: int = 777,
    ) -> PcsEvaluationMetrics:
        """
        Execute an empirical Forward Secrecy (FS) and Post-Compromise Security (PCS) audit:
          - Establish an X25519 session and seal frames across Epochs 1, 2, 3 (`grace_epochs=0`).
          - Compromise receiver chaining key + active epoch cache at Epoch 3.
          - Verify Epoch 1 past frames resist decryption (FS).
          - Advance symmetrically to Epoch 4 without X25519 -> demonstrate symmetric PCS gap.
          - Perform an X25519 PCS ratchet to Epoch 5 -> verify post-rekey frames resist
            decryption by the pre-rekey compromised state (PCS).
        """
        auth_psk = os.urandom(32)
        init_priv, init_msg = X25519KeyExchange.create_initiator_hello(
            auth_psk, session_id=session_id, cipher_id=cipher_id
        )
        resp_out, resp_msg, bob_sched = X25519KeyExchange.respond_and_establish(
            auth_psk, init_msg, expected_session_id=session_id, grace_epochs=0
        )
        assert resp_out.accepted and resp_msg is not None and bob_sched is not None
        init_out, alice_sched = X25519KeyExchange.finalize_initiator(
            auth_psk, init_priv, init_msg, resp_msg, grace_epochs=0
        )
        assert init_out.accepted and alice_sched is not None

        alice_codec = AeadRecordCodec(alice_sched, start_epoch=1)  # type: ignore[arg-type]
        bob_codec = AeadRecordCodec(bob_sched, start_epoch=1)  # type: ignore[arg-type]

        # Epoch 1 frames (past traffic before compromise)
        epoch1_frames = [alice_codec.seal(f"ep1-{i}".encode("ascii"))[1] for i in range(frames_per_epoch)]
        for fr in epoch1_frames:
            bob_codec.open_frame(fr)

        # Advance symmetrically through Epoch 2 -> Epoch 3
        for ep in (2, 3):
            alice_sched.derive_epoch(ep)
            alice_codec.current_epoch = ep
            alice_codec.next_seq_num = 0
            bob_sched.derive_epoch(ep)
            for i in range(frames_per_epoch):
                _, fr = alice_codec.seal(f"ep{ep}-{i}".encode("ascii"))
                bob_codec.open_frame(fr)

        # Adversary compromises Bob's memory at Epoch 3
        comp_epoch, leaked_ck, leaked_cache = bob_sched.export_compromised_state()
        adv_sched = RatchetEpochSchedule(
            initial_chaining_key=leaked_ck,
            cipher_id=cipher_id,
            session_context=MUX_HEADER_STRUCT.pack(session_id),
            start_epoch=comp_epoch + 1,
            grace_epochs=2,
        )
        # Replace epoch 4's key with exact derivation from leaked_ck via a fresh codec
        # Note: RatchetEpochSchedule.__init__ pre-derived start_epoch=4 from leaked_ck!
        adv_codec = AeadRecordCodec(adv_sched, start_epoch=comp_epoch + 1)  # type: ignore[arg-type]

        # 1. Forward Secrecy check: try opening Epoch 1 frames using compromised Epoch 3 state
        past_blocked = 0
        for fr in epoch1_frames:
            if 1 in leaked_cache:
                continue
            try:
                # Adversary only holds leaked_cache (epoch 3) and leaked_ck (epoch 4+)
                adv_codec.open_frame(fr)
            except (InvalidTag, Exception):
                past_blocked += 1

        # 2. Symmetric-only Epoch 4 (demonstrates PCS gap when no X25519 ratchet is performed)
        alice_sched.derive_epoch(4)
        alice_codec.current_epoch = 4
        alice_codec.next_seq_num = 0
        bob_sched.derive_epoch(4)
        epoch4_frames = [alice_codec.seal(f"ep4-{i}".encode("ascii"))[1] for i in range(frames_per_epoch)]
        sym_compromised = 0
        for fr in epoch4_frames:
            bob_codec.open_frame(fr)
            try:
                adv_codec.open_frame(fr)
                sym_compromised += 1
            except InvalidTag:
                pass

        # 3. X25519 PCS Ratchet to Epoch 5 (restores confidentiality!)
        t0 = time.perf_counter()
        rekey_a_priv, rekey_b_priv, rekey_frame = PcsRekeyManager.build_rekey_pair(
            auth_psk=auth_psk, session_id=session_id, target_epoch=5
        )
        alice_mgr = PcsRekeyManager(session_id, alice_sched, auth_psk)
        bob_mgr = PcsRekeyManager(session_id, bob_sched, auth_psk)
        out_a = alice_mgr.process_rekey_frame(rekey_frame, rekey_a_priv, peer_is_initiator=False)
        out_b = bob_mgr.process_rekey_frame(rekey_frame, rekey_b_priv, peer_is_initiator=True)
        rekey_us = (time.perf_counter() - t0) * 1e6
        assert out_a.accepted and out_b.accepted

        alice_codec.current_epoch = 5
        alice_codec.next_seq_num = 0
        epoch5_frames = [alice_codec.seal(f"ep5-{i}".encode("ascii"))[1] for i in range(frames_per_epoch)]
        pcs_blocked = 0
        for fr in epoch5_frames:
            _, pt = bob_codec.open_frame(fr)
            assert pt.startswith(b"ep5-")
            try:
                adv_codec.open_frame(fr)
            except InvalidTag:
                pcs_blocked += 1

        return PcsEvaluationMetrics(
            compromised_epoch=comp_epoch,
            past_frames_tested=len(epoch1_frames),
            past_frames_blocked_fs=past_blocked,
            sym_future_frames_tested=len(epoch4_frames),
            sym_future_frames_compromised=sym_compromised,
            pcs_future_frames_tested=len(epoch5_frames),
            pcs_future_frames_blocked=pcs_blocked,
            rekey_latency_us=rekey_us,
        )

    @staticmethod
    def build_rekey_flood_stream(
        auth_psk: bytes,
        session_id: int,
        legit_rekeys: int = 40,
        flood_ratio: float = 0.85,
        seed: int = 303,
    ) -> List[RekeyStreamEvent]:
        """
        Produce a mixed stream of valid PCS X25519 rekeys (starting at epoch 2)
        interleaved with replayed, forged-MAC, and wrong-session rekey flood frames.
        """
        rng = random.Random(seed)
        legit_events: List[RekeyStreamEvent] = []
        for idx in range(legit_rekeys):
            target_ep = 2 + idx
            _, resp_priv, frame = PcsRekeyManager.build_rekey_pair(
                auth_psk=auth_psk, session_id=session_id, target_epoch=target_ep
            )
            legit_events.append(
                RekeyStreamEvent(
                    label="legitimate_rekey",
                    frame=frame,
                    local_private_key=resp_priv,
                    expected_accepted=True,
                )
            )

        total_floods = int(round(legit_rekeys * flood_ratio / max(1e-6, 1.0 - flood_ratio)))
        stream: List[RekeyStreamEvent] = []
        floods_left = total_floods
        per_step = max(1, total_floods // max(1, legit_rekeys))

        for idx, ev in enumerate(legit_events):
            stream.append(ev)
            for _ in range(min(per_step, floods_left)):
                attack_kind = rng.choice(("replay", "forged_mac", "stale_epoch"))
                if attack_kind == "replay":
                    rep = legit_events[rng.randint(0, idx)]
                    stream.append(
                        RekeyStreamEvent(
                            label="replay_rekey",
                            frame=rep.frame,
                            local_private_key=rep.local_private_key,
                            expected_accepted=False,
                        )
                    )
                elif attack_kind == "forged_mac":
                    forged_frame = RekeyControlFrame(
                        session_id=ev.frame.session_id,
                        target_epoch=ev.frame.target_epoch + 100,
                        sender_ephemeral_pub=os.urandom(32),
                        responder_ephemeral_pub=ev.frame.responder_ephemeral_pub,
                        control_mac=os.urandom(32),
                    )
                    stream.append(
                        RekeyStreamEvent(
                            label="forged_mac_rekey",
                            frame=forged_frame,
                            local_private_key=ev.local_private_key,
                            expected_accepted=False,
                        )
                    )
                else:
                    stale = RekeyControlFrame(
                        session_id=ev.frame.session_id,
                        target_epoch=1,
                        sender_ephemeral_pub=ev.frame.sender_ephemeral_pub,
                        responder_ephemeral_pub=ev.frame.responder_ephemeral_pub,
                        control_mac=ev.frame.control_mac,
                    )
                    stream.append(
                        RekeyStreamEvent(
                            label="stale_epoch_rekey",
                            frame=stale,
                            local_private_key=ev.local_private_key,
                            expected_accepted=False,
                        )
                    )
                floods_left -= 1

        while floods_left > 0:
            rep = rng.choice(legit_events)
            forged_frame = RekeyControlFrame(
                session_id=rep.frame.session_id,
                target_epoch=rep.frame.target_epoch + 500,
                sender_ephemeral_pub=os.urandom(32),
                responder_ephemeral_pub=rep.frame.responder_ephemeral_pub,
                control_mac=os.urandom(32),
            )
            stream.append(
                RekeyStreamEvent(
                    label="forged_mac_rekey",
                    frame=forged_frame,
                    local_private_key=rep.local_private_key,
                    expected_accepted=False,
                )
            )
            floods_left -= 1

        return stream
