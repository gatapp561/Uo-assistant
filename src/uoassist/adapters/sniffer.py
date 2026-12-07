"""Passive adapter: read the game's traffic on this machine, change nothing.

This is the fully external attachment: nothing is loaded into the client,
nothing sits between client and server, and nothing is sent on the network.
It works with any client that speaks the standard protocol without
encryption (ClassicUO and its forks run unencrypted on most free shards).
Encrypted streams are detected and reported, not decoded.

Pipeline: captured frames -> TCP reassembly per direction -> connection
classification (login or game, using the 0x8C relay) -> Huffman decoding of
the server's game stream -> packet splitting -> Session.
"""
from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, field

from ..protocol import huffman
from ..protocol.framing import FramingError, PacketSplitter
from ..protocol.lengths import PacketLengths
from .netparse import Segment, parse_frame

log = logging.getLogger(__name__)

Endpoint = tuple[str, int]


class TcpReassembler:
    """In-order byte delivery for one direction of one TCP connection."""

    def __init__(self) -> None:
        self.next_seq: int | None = None
        self.pending: dict[int, bytes] = {}

    def add(self, seg: Segment) -> bytes:
        if self.next_seq is None:
            self.next_seq = (seg.seq + 1) & 0xFFFFFFFF if seg.syn else seg.seq
            if seg.syn:
                return b""
        if not seg.payload:
            return b""
        self.pending[seg.seq] = seg.payload
        out = bytearray()
        progressed = True
        while progressed:
            progressed = False
            for seq in list(self.pending):
                data = self.pending[seq]
                rel = (self.next_seq - seq) & 0xFFFFFFFF
                if rel == 0:
                    out += data
                elif rel < len(data):  # overlap: keep only the new tail
                    out += data[rel:]
                elif rel < 0x80000000:  # entirely old: retransmission
                    del self.pending[seq]
                    continue
                else:
                    continue  # still in the future
                del self.pending[seq]
                self.next_seq = (seq + len(data)) & 0xFFFFFFFF
                progressed = True
        if len(self.pending) > 2048:
            log.warning("tcp reassembly gave up on a gap; resynchronising")
            self.pending.clear()
        return bytes(out)


@dataclass
class _Conn:
    client: Endpoint
    server: Endpoint
    kind: str = "unknown"  # login | game | unknown | ignored
    up: TcpReassembler = field(default_factory=TcpReassembler)
    down: TcpReassembler = field(default_factory=TcpReassembler)
    up_split: PacketSplitter | None = None
    down_split: PacketSplitter | None = None
    dec: huffman.HuffmanDecoder | None = None
    seed_left: int = -1  # client seed bytes still to skip; -1 = not decided yet
    observing: bool = True
    resync_buf: bytearray | None = None  # set for connections joined mid-session


class Sniffer:
    """Feed it frames or TCP segments; it calls back with whole packets.

    shard_hosts: login server address(es) from the shard profile. Game servers
    are learned from 0x8C. When a profile has no host, any connection whose
    first client bytes look like a UO seed is followed.
    """

    def __init__(self, lengths: PacketLengths,
                 on_server_packet: Callable[[bytes], None],
                 on_client_packet: Callable[[bytes], None],
                 shard_hosts: list[Endpoint] | None = None):
        self.lengths = lengths
        self.on_server_packet = on_server_packet
        self.on_client_packet = on_client_packet
        self.login_servers: set[Endpoint] = set(shard_hosts or [])
        self.game_keys: dict[int, Endpoint] = {}
        self.game_servers: set[Endpoint] = set()
        self.conns: dict[tuple[Endpoint, Endpoint], _Conn] = {}
        self.warnings: list[str] = []

    # ---- entry points ---------------------------------------------------
    def feed_frame(self, link: int, frame: bytes) -> None:
        seg = parse_frame(link, frame)
        if seg is not None:
            self.feed_segment(seg)

    def feed_segment(self, seg: Segment) -> None:
        conn, upstream = self._conn_for(seg)
        if conn is None or conn.kind == "ignored":
            return
        if seg.rst or (seg.fin and not seg.payload):
            self.conns.pop((conn.client, conn.server), None)
            return
        data = (conn.up if upstream else conn.down).add(seg)
        if data and conn.observing:
            try:
                (self._upstream if upstream else self._downstream)(conn, data)
            except FramingError as e:
                conn.observing = False
                self._warn(f"stopped decoding {conn.kind} connection to {conn.server}: {e}")

    # ---- connection tracking ----------------------------------------------
    def _conn_for(self, seg: Segment) -> tuple[_Conn | None, bool]:
        if (seg.src, seg.dst) in self.conns:
            return self.conns[(seg.src, seg.dst)], True
        if (seg.dst, seg.src) in self.conns:
            return self.conns[(seg.dst, seg.src)], False
        known = self.login_servers | self.game_servers
        if seg.dst in known or (not self.login_servers and seg.syn and not (seg.flags & 0x10)):
            c = self._new_conn(seg.src, seg.dst, seg.syn)
            return c, True
        if seg.src in known:
            c = self._new_conn(seg.dst, seg.src, seg.syn)
            return c, False
        return None, False

    def _new_conn(self, client: Endpoint, server: Endpoint, saw_syn: bool) -> _Conn:
        c = _Conn(client, server)
        if not saw_syn:
            # Joined an established connection (assistant started after login).
            # Only the game connection matters then; find a packet boundary.
            c.kind = "game"
            c.seed_left = 0
            c.up_split = PacketSplitter(self.lengths)
            c.down_split = PacketSplitter(self.lengths)
            c.resync_buf = bytearray()
            c.up_observing = False
            log.info("joined %s -> %s mid-session; resynchronising", client, server)
        self.conns[(client, server)] = c
        return c

    def _upstream(self, conn: _Conn, data: bytes) -> None:
        if conn.resync_buf is not None or getattr(conn, "up_observing", True) is False:
            return  # mid-session: client packet boundaries are unknown, skip upstream
        if conn.kind == "unknown":
            if not self._classify(conn, data):
                return
            data = data[conn.seed_left:]
            conn.seed_left = 0
        for pkt in conn.up_split.feed(data):
            self.on_client_packet(pkt)

    def _classify(self, conn: _Conn, first: bytes) -> bool:
        if len(first) < 4:
            return False  # wait for more; rare with real clients
        key = int.from_bytes(first[:4], "big")
        if key in self.game_keys or conn.server in self.game_servers:
            conn.kind, conn.seed_left = "game", 4
            conn.dec = huffman.HuffmanDecoder()
        elif first[0] == 0xEF and len(first) >= 21:
            conn.kind, conn.seed_left = "login", 21
        elif len(first) >= 5 and first[4] == 0x80:  # old-style 4-byte seed then 0x80 login
            conn.kind, conn.seed_left = "login", 4
        elif len(first) >= 5 and first[4] == 0x91:  # game login without a seen relay
            conn.kind, conn.seed_left = "game", 4
            conn.dec = huffman.HuffmanDecoder()
        else:
            conn.kind = "ignored"
            self._warn(f"connection to {conn.server} does not look like unencrypted UO; "
                       "the shard may use encryption, which passive mode cannot read")
            return False
        conn.up_split = PacketSplitter(self.lengths)
        conn.down_split = PacketSplitter(self.lengths)
        log.info("following %s connection %s -> %s", conn.kind, conn.client, conn.server)
        return True

    def _downstream(self, conn: _Conn, data: bytes) -> None:
        if conn.resync_buf is not None:
            conn.resync_buf += data
            found = resync_compressed(bytes(conn.resync_buf), self.lengths)
            if found is None:
                if len(conn.resync_buf) > 65536:
                    conn.observing = False
                    self._warn(f"could not find packet boundaries on {conn.server}; "
                               "start the assistant before logging in")
                return
            data = bytes(conn.resync_buf[found:])
            conn.resync_buf = None
            conn.dec = huffman.HuffmanDecoder()
            log.info("resynchronised on %s at byte %d", conn.server, found)
        if conn.kind == "unknown":
            # Server spoke first or before we classified; game streams are compressed.
            return
        plain = conn.dec.feed(data) if conn.dec else data
        for pkt in conn.down_split.feed(plain):
            if pkt[0] == 0x8C and conn.kind == "login" and len(pkt) == 11:
                ip = ".".join(str(b) for b in pkt[1:5])
                port = int.from_bytes(pkt[5:7], "big")
                key = int.from_bytes(pkt[7:11], "big")
                self.game_keys[key] = (ip, port)
                self.game_servers.add((ip, port))
                log.info("game server %s:%d", ip, port)
            self.on_server_packet(pkt)

    def _warn(self, msg: str) -> None:
        log.warning(msg)
        self.warnings.append(msg)


def resync_compressed(buf: bytes, lengths: PacketLengths, need: int = 4) -> int | None:
    """Find an offset where the Huffman stream starts a packet.

    Every compressed packet ends with the flush code and padding, so packets
    start on byte boundaries. Accept the first offset from which `need`
    consecutive packets decode with valid ids and lengths.
    """
    for off in range(min(len(buf), 4096)):
        dec = huffman.HuffmanDecoder()
        split = PacketSplitter(lengths)
        count = 0
        try:
            for i in range(off, len(buf)):
                plain = dec.feed(buf[i:i + 1])
                for _ in split.feed(plain):
                    count += 1
                if dec.aligned and split.pending:
                    break  # a flush ended mid-packet: wrong offset
                if count >= need and dec.aligned and not split.pending:
                    return off
        except FramingError:
            continue
    return None
