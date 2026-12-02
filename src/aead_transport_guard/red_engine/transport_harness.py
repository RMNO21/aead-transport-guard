"""
Isolated Socketpair / Loopback UDP Stress Harness and Reorder-Jitter Channel Simulator.

All kernel transport tests strictly use isolated AF_UNIX SOCK_DGRAM socketpairs or
ephemeral 127.0.0.1 loopback UDP sockets. Host external interfaces are never touched.
"""

from __future__ import annotations

import os
import random
import socket
import statistics
import struct
import threading
import time
from dataclasses import dataclass
from typing import Dict, List, Literal, Sequence, Tuple

from aead_transport_guard.blue_engine.aead_codec import AeadRecordCodec, EpochKeySchedule
from aead_transport_guard.blue_engine.session_table import (
    MultiPeerSessionTable,
    pack_mux_frame,
)
from aead_transport_guard.models import (
    MUX_HEADER_STRUCT,
    CipherSuiteId,
    DropReason,
    ReorderSweepMetrics,
)

TransportMode = Literal["af_unix_dgram", "loopback_udp"]


@dataclass(frozen=True)
class MuxFrameEvent:
    """Labeled multiplexed datagram event for multi-peer and reorder evaluation."""

    session_id: int
    label: str
    mux_frame: bytes
    expected_accepted: bool
    seq_num: int


@dataclass(frozen=True)
class StressHarnessReport:
    """Empirical throughput and latency-quantile report from MultiPeerStressHarness."""

    transport_mode: TransportMode
    cipher_id: CipherSuiteId
    peer_count: int
    payload_bytes: int
    total_frames: int
    accepted_packets: int
    rejected_pre_aead: int
    rejected_aead_tag: int
    rejected_rate_limited: int
    elapsed_s: float
    throughput_fps: float
    throughput_mib_s: float
    p50_us: float
    p95_us: float
    p99_us: float


def _percentile(sorted_vals: Sequence[float], q: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    pos = (len(sorted_vals) - 1) * q
    lo = int(pos)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = pos - lo
    return sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac


class IsolatedSocketChannel:
    """
    Isolated kernel datagram transport channel using either AF_UNIX SOCK_DGRAM
    socketpairs or 127.0.0.1 loopback UDP sockets.
    """

    def __init__(
        self,
        mode: TransportMode = "af_unix_dgram",
        buf_bytes: int = 2 * 1024 * 1024,
        timeout_s: float = 2.0,
    ):
        self.mode = mode
        if mode == "af_unix_dgram":
            self.tx_sock, self.rx_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
            self._peer_addr = None
        elif mode == "loopback_udp":
            self.rx_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.rx_sock.bind(("127.0.0.1", 0))
            bound_ip, bound_port = self.rx_sock.getsockname()
            if bound_ip != "127.0.0.1":
                self.rx_sock.close()
                raise RuntimeError(f"Refusing non-loopback bind address: {bound_ip}")
            self.tx_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.tx_sock.connect(("127.0.0.1", bound_port))
            self._peer_addr = ("127.0.0.1", bound_port)
        else:
            raise ValueError(f"Unsupported transport mode: {mode}")

        for sock in (self.tx_sock, self.rx_sock):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, buf_bytes)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, buf_bytes)
            sock.settimeout(timeout_s)

    def send_frame(self, data: bytes) -> int:
        """Send one datagram into the isolated kernel channel."""
        return self.tx_sock.send(data)

    def recv_frame(self, bufsize: int = 65535) -> bytes:
        """Receive one datagram from the isolated kernel channel."""
        return self.rx_sock.recv(bufsize)

    def close(self) -> None:
        """Close both endpoints cleanly."""
        for sock in (self.tx_sock, self.rx_sock):
            try:
                sock.close()
            except OSError:
                pass

    def __enter__(self) -> "IsolatedSocketChannel":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()


class ReorderJitterChannel:
    """
    Stochastic UDP path impairment simulator generating controlled out-of-order jitter,
    packet loss, duplicate replays, and forged high-sequence probes.
    """

    @staticmethod
    def generate_impaired_stream(
        session_id: int,
        codec: AeadRecordCodec,
        legitimate_count: int = 1000,
        jitter_std_packets: float = 8.0,
        burst_loss_prob: float = 0.0,
        replay_prob: float = 0.25,
        spoof_prob: float = 0.05,
        payload_bytes: int = 256,
        seed: int = 2026,
    ) -> List[MuxFrameEvent]:
        """Produce a timestamp-permuted, impaired multiplexed datagram stream."""
        rng = random.Random(seed)
        payload = b"J" * payload_bytes

        # 1. Seal ordered frames and apply optional Gilbert-like / uniform loss
        surviving: List[Tuple[float, int, bytes]] = []
        in_burst = False
        for idx in range(legitimate_count):
            hdr, frame = codec.seal(payload)
            if burst_loss_prob > 0.0:
                if in_burst:
                    in_burst = rng.random() < 0.50
                else:
                    in_burst = rng.random() < burst_loss_prob
                if in_burst:
                    continue
            arrival_slot = idx + (rng.gauss(0.0, jitter_std_packets) if jitter_std_packets > 0.0 else 0.0)
            surviving.append((arrival_slot, hdr.seq_num, pack_mux_frame(session_id, frame)))

        # 2. Sort by simulated arrival time to induce realistic packet reordering
        surviving.sort(key=lambda item: item[0])

        events: List[MuxFrameEvent] = []
        seen_mux: List[Tuple[int, bytes]] = []
        max_seen_seq = 0

        for _, seq_num, mux_frame in surviving:
            events.append(
                MuxFrameEvent(
                    session_id=session_id,
                    label="legitimate",
                    mux_frame=mux_frame,
                    expected_accepted=True,
                    seq_num=seq_num,
                )
            )
            seen_mux.append((seq_num, mux_frame))
            if seq_num > max_seen_seq:
                max_seen_seq = seq_num

            if replay_prob > 0.0 and rng.random() < replay_prob:
                rep_seq, rep_mux = rng.choice(seen_mux)
                events.append(
                    MuxFrameEvent(
                        session_id=session_id,
                        label="replay_duplicate",
                        mux_frame=rep_mux,
                        expected_accepted=False,
                        seq_num=rep_seq,
                    )
                )

            if spoof_prob > 0.0 and rng.random() < spoof_prob:
                forged = bytearray(mux_frame)
                forged_seq = max_seen_seq + rng.randint(500, 5000)
                struct.pack_into("!Q", forged, MUX_HEADER_STRUCT.size + 6, forged_seq)
                events.append(
                    MuxFrameEvent(
                        session_id=session_id,
                        label="spoof_high_seq",
                        mux_frame=bytes(forged),
                        expected_accepted=False,
                        seq_num=forged_seq,
                    )
                )

        return events

    @staticmethod
    def evaluate_reorder_sweep(
        window_size: int,
        jitter_std_packets: float,
        legitimate_count: int = 1500,
        burst_loss_prob: float = 0.02,
        replay_prob: float = 0.25,
        spoof_prob: float = 0.05,
        cipher_id: CipherSuiteId = CipherSuiteId.CHACHA20_POLY1305,
        seed: int = 2026,
    ) -> ReorderSweepMetrics:
        """Run one end-to-end reorder-jitter sweep against MultiPeerSessionTable."""
        session_id = 101
        table = MultiPeerSessionTable(max_sessions=16)
        sched = table.register_peer(
            session_id=session_id,
            master_secret=os.urandom(32),
            cipher_id=cipher_id,
            window_size=window_size,
        )
        assert sched is not None
        sender = AeadRecordCodec(sched, start_epoch=1)

        events = ReorderJitterChannel.generate_impaired_stream(
            session_id=session_id,
            codec=sender,
            legitimate_count=legitimate_count,
            jitter_std_packets=jitter_std_packets,
            burst_loss_prob=burst_loss_prob,
            replay_prob=replay_prob,
            spoof_prob=spoof_prob,
            seed=seed,
        )

        total_legit = 0
        accepted_legit = 0
        false_stale = 0
        replays_injected = 0
        replays_blocked_pre_aead = 0
        spoofs_injected = 0
        spoofs_rejected = 0

        for ev in events:
            dec = table.process_mux_datagram(ev.mux_frame)
            if ev.label == "legitimate":
                total_legit += 1
                if dec.accepted:
                    accepted_legit += 1
                elif dec.reason == DropReason.REPLAY_STALE_WINDOW:
                    false_stale += 1
            elif ev.label == "replay_duplicate":
                replays_injected += 1
                if not dec.accepted and not dec.aead_invoked:
                    replays_blocked_pre_aead += 1
            elif ev.label == "spoof_high_seq":
                spoofs_injected += 1
                if not dec.accepted:
                    spoofs_rejected += 1

        latencies = sorted(table.telemetry.latencies_us)
        return ReorderSweepMetrics(
            window_size=window_size,
            jitter_std_packets=jitter_std_packets,
            burst_loss_prob=burst_loss_prob,
            total_legitimate=total_legit,
            accepted_legitimate=accepted_legit,
            false_stale_drops=false_stale,
            false_stale_rate=(false_stale / total_legit) if total_legit > 0 else 0.0,
            replays_injected=replays_injected,
            replays_blocked_pre_aead=replays_blocked_pre_aead,
            spoofs_injected=spoofs_injected,
            spoofs_rejected=spoofs_rejected,
            mean_latency_us=statistics.mean(latencies) if latencies else 0.0,
            p99_latency_us=_percentile(latencies, 0.99),
        )


class MultiPeerStressHarness:
    """
    Concurrent multi-peer stress harness exercising MultiPeerSessionTable over
    isolated AF_UNIX SOCK_DGRAM or 127.0.0.1 loopback UDP channels.
    """

    @staticmethod
    def run_socket_stress(
        peer_count: int = 16,
        frames_per_peer: int = 250,
        replay_ratio: float = 0.20,
        payload_bytes: int = 1400,
        cipher_id: CipherSuiteId = CipherSuiteId.AES_256_GCM,
        transport_mode: TransportMode = "af_unix_dgram",
        window_size: int = 256,
        seed: int = 77,
    ) -> StressHarnessReport:
        """
        Spawn `peer_count` concurrent sender threads pushing sealed + replayed muxed
        frames through isolated kernel socket channels into `MultiPeerSessionTable`.
        """
        table = MultiPeerSessionTable(max_sessions=max(peer_count * 2, 64))
        peer_frames: Dict[int, List[bytes]] = {}
        rng = random.Random(seed)
        payload = b"M" * payload_bytes

        for pid in range(1, peer_count + 1):
            sched = table.register_peer(
                session_id=pid,
                master_secret=os.urandom(32),
                cipher_id=cipher_id,
                window_size=window_size,
            )
            assert sched is not None
            codec = AeadRecordCodec(sched, start_epoch=1)
            legit = [pack_mux_frame(pid, codec.seal(payload)[1]) for _ in range(frames_per_peer)]
            replays_needed = int(round(frames_per_peer * replay_ratio / max(1e-6, 1.0 - replay_ratio)))
            combined = list(legit)
            for _ in range(replays_needed):
                combined.append(rng.choice(legit))
            peer_frames[pid] = combined

        total_expected = sum(len(v) for v in peer_frames.values())
        channels = [IsolatedSocketChannel(mode=transport_mode, timeout_s=3.0) for _ in range(peer_count)]

        def _rx_worker(ch: IsolatedSocketChannel, expected: int) -> None:
            for _ in range(expected):
                pkt = ch.recv_frame()
                table.process_mux_datagram(pkt)

        def _tx_worker(ch: IsolatedSocketChannel, frames: List[bytes]) -> None:
            for fr in frames:
                ch.send_frame(fr)

        rx_threads: List[threading.Thread] = []
        tx_threads: List[threading.Thread] = []
        for idx, pid in enumerate(range(1, peer_count + 1)):
            frames = peer_frames[pid]
            ch = channels[idx]
            rx_threads.append(threading.Thread(target=_rx_worker, args=(ch, len(frames)), daemon=True))
            tx_threads.append(threading.Thread(target=_tx_worker, args=(ch, frames), daemon=True))

        t0 = time.perf_counter()
        try:
            for th in rx_threads:
                th.start()
            for th in tx_threads:
                th.start()
            for th in tx_threads:
                th.join(timeout=15.0)
            for th in rx_threads:
                th.join(timeout=15.0)
        finally:
            for ch in channels:
                ch.close()
        elapsed_s = max(1e-9, time.perf_counter() - t0)

        latencies = sorted(table.telemetry.latencies_us)
        total_mib = (table.telemetry.accepted_packets * payload_bytes) / (1024.0 * 1024.0)
        return StressHarnessReport(
            transport_mode=transport_mode,
            cipher_id=cipher_id,
            peer_count=peer_count,
            payload_bytes=payload_bytes,
            total_frames=table.telemetry.total_packets,
            accepted_packets=table.telemetry.accepted_packets,
            rejected_pre_aead=table.telemetry.rejected_pre_aead,
            rejected_aead_tag=table.telemetry.rejected_aead_tag,
            rejected_rate_limited=table.telemetry.rejected_rate_limited,
            elapsed_s=elapsed_s,
            throughput_fps=total_expected / elapsed_s,
            throughput_mib_s=total_mib / elapsed_s,
            p50_us=_percentile(latencies, 0.50),
            p95_us=_percentile(latencies, 0.95),
            p99_us=_percentile(latencies, 0.99),
        )
