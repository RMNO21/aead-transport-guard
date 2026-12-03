"""
Unit & Adversarial Integration Tests for Stage 3:
X25519 Ephemeral Key Exchange, RFC 7748 Low-Order Defense, Forward Secrecy & PCS Rekeying.
"""

from __future__ import annotations

import os

import pytest

from aead_transport_guard.blue_engine import (
    AeadRecordCodec,
    ForwardSecrecyKeyPurgedError,
    LowOrderKeyError,
    MultiPeerSessionTable,
    PcsRekeyManager,
    RatchetEpochSchedule,
    X25519KeyExchange,
    pack_mux_frame,
)
from aead_transport_guard.models import CipherSuiteId, DropReason
from aead_transport_guard.red_engine import (
    IsolatedSocketChannel,
    KeyExchangeAdversarySimulator,
)


@pytest.mark.parametrize(
    "cipher_id",
    [CipherSuiteId.CHACHA20_POLY1305, CipherSuiteId.AES_256_GCM],
)
def test_x25519_handshake_and_isolated_socket_transport(cipher_id: CipherSuiteId) -> None:
    auth_psk = os.urandom(32)
    session_id = 4096

    init_priv, init_msg = X25519KeyExchange.create_initiator_hello(
        auth_psk=auth_psk,
        session_id=session_id,
        cipher_id=cipher_id,
    )
    resp_out, resp_msg, bob_sched = X25519KeyExchange.respond_and_establish(
        auth_psk=auth_psk,
        init_msg=init_msg,
        expected_session_id=session_id,
        grace_epochs=1,
    )
    assert resp_out.accepted is True
    assert resp_msg is not None and bob_sched is not None

    init_out, alice_sched = X25519KeyExchange.finalize_initiator(
        auth_psk=auth_psk,
        init_priv=init_priv,
        init_msg=init_msg,
        resp_msg=resp_msg,
        grace_epochs=1,
    )
    assert init_out.accepted is True
    assert alice_sched is not None
    assert init_out.transcript_hash == resp_out.transcript_hash

    table = MultiPeerSessionTable(max_sessions=8)
    table.register_peer(session_id, b"\x00" * 32, cipher_id=cipher_id, key_schedule=bob_sched)
    alice_codec = AeadRecordCodec(alice_sched, start_epoch=1)  # type: ignore[arg-type]

    with IsolatedSocketChannel(mode="af_unix_dgram") as ch:
        _, frame = alice_codec.seal(b"x25519-ephemeral-transport-ok")
        mux = pack_mux_frame(session_id, frame)
        ch.send_frame(mux)
        dec = table.process_mux_datagram(ch.recv_frame())
        assert dec.accepted is True
        assert dec.plaintext == b"x25519-ephemeral-transport-ok"


def test_rfc7748_low_order_and_small_subgroup_rejection() -> None:
    auth_psk = os.urandom(32)
    session_id = 512
    probes = KeyExchangeAdversarySimulator.build_low_order_handshake_probes(auth_psk, session_id)
    assert len(probes) == 14

    priv, _ = X25519KeyExchange.generate_keypair()
    for label, msg in probes:
        out, resp_msg, sched = X25519KeyExchange.respond_and_establish(
            auth_psk=auth_psk,
            init_msg=msg,
            expected_session_id=session_id,
        )
        assert out.accepted is False, f"{label} was unexpectedly accepted"
        assert out.reason == DropReason.LOW_ORDER_KEY_REJECTED
        assert resp_msg is None and sched is None

        with pytest.raises(LowOrderKeyError):
            X25519KeyExchange.compute_shared_secret(priv, msg.ephemeral_pubkey)


def test_x25519_transcript_tamper_and_uks_rejection() -> None:
    auth_psk = os.urandom(32)
    session_id = 888
    probes = KeyExchangeAdversarySimulator.build_transcript_tamper_probes(auth_psk, session_id)

    for label, msg in probes:
        out, resp_msg, sched = X25519KeyExchange.respond_and_establish(
            auth_psk=auth_psk,
            init_msg=msg,
            expected_session_id=session_id,
        )
        assert out.accepted is False, f"{label} bypassed validation"
        assert out.reason in (DropReason.HANDSHAKE_AUTH_FAILED, DropReason.DOWNGRADE_DETECTED)
        assert resp_msg is None and sched is None


def test_forward_secrecy_epoch_key_purging() -> None:
    sched = RatchetEpochSchedule(
        initial_chaining_key=os.urandom(32),
        cipher_id=CipherSuiteId.CHACHA20_POLY1305,
        session_context=b"\x00\x00\x00\x01",
        start_epoch=1,
        grace_epochs=1,
    )
    codec = AeadRecordCodec(sched, start_epoch=1)  # type: ignore[arg-type]
    _, ep1_frame = codec.seal(b"epoch-1-secret")

    # Advance through epoch 2 -> epoch 3; grace_epochs=1 purges epoch 1
    sched.derive_epoch(2)
    sched.derive_epoch(3)

    with pytest.raises(ForwardSecrecyKeyPurgedError):
        sched.derive_epoch(1)

    table = MultiPeerSessionTable(max_sessions=4)
    table.register_peer(1, b"\x00" * 32, key_schedule=sched, min_active_epoch=1, max_epoch_skew=3)
    dec = table.process_peer_datagram(1, ep1_frame)
    assert dec.accepted is False
    assert dec.reason == DropReason.FORWARD_SECRECY_KEY_PURGED
    assert dec.aead_invoked is False


def test_state_compromise_fs_and_pcs_recovery() -> None:
    metrics = KeyExchangeAdversarySimulator.simulate_state_compromise_fs_pcs(
        frames_per_epoch=40,
        cipher_id=CipherSuiteId.CHACHA20_POLY1305,
    )
    # 1. Forward Secrecy: 100% of Epoch 1 frames resist decryption after Epoch 3 compromise
    assert metrics.past_frames_blocked_fs == metrics.past_frames_tested
    # 2. Symmetric-only PCS gap: future Epoch 4 is 100% compromised without X25519 ratchet
    assert metrics.sym_future_frames_compromised == metrics.sym_future_frames_tested
    # 3. X25519 PCS ratchet at Epoch 5 heals confidentiality: 100% of Epoch 5 frames blocked
    assert metrics.pcs_future_frames_blocked == metrics.pcs_future_frames_tested


def test_rekey_control_flood_blocked_pre_ecdh() -> None:
    auth_psk = os.urandom(32)
    session_id = 9001
    sched = RatchetEpochSchedule(
        initial_chaining_key=os.urandom(32),
        cipher_id=CipherSuiteId.AES_256_GCM,
        session_context=b"\x00\x00\x23\x29",
        start_epoch=1,
        grace_epochs=1,
    )
    mgr = PcsRekeyManager(
        session_id=session_id,
        schedule=sched,
        auth_psk=auth_psk,
        rekey_rps=1.0,
        rekey_burst=3,
    )
    stream = KeyExchangeAdversarySimulator.build_rekey_flood_stream(
        auth_psk=auth_psk,
        session_id=session_id,
        legit_rekeys=15,
        flood_ratio=0.80,
        seed=42,
    )

    flood_blocked_count = 0
    for ev in stream:
        out = mgr.process_rekey_frame(ev.frame, ev.local_private_key, peer_is_initiator=True)
        assert out.accepted == ev.expected_accepted
        if not ev.expected_accepted:
            assert out.ecdh_invoked is False
            if out.reason == DropReason.REKEY_FLOOD_BLOCKED:
                flood_blocked_count += 1

    assert mgr.telemetry.rekeys_completed == 15
    assert mgr.telemetry.ecdh_calls == 15
    assert mgr.telemetry.rekeys_blocked_pre_ecdh == len(stream) - 15
    assert flood_blocked_count > 0
