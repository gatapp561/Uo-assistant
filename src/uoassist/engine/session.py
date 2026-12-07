"""A session ties one client connection to the codec, world, gate and queue."""
from __future__ import annotations

import logging
from collections import defaultdict
from collections.abc import Callable
from typing import Protocol

from ..protocol import builders as B
from ..protocol import packets as P
from ..protocol.lengths import PacketLengths
from ..protocol.version import ClientVersion
from ..world.model import World
from .actions import Action, ActionQueue
from .features import FeatureGate, ShardProfile

log = logging.getLogger(__name__)


class Transport(Protocol):
    """What an adapter provides: inject whole packets in either direction.

    Passive adapters (the sniffer) set can_send_packets = False and act only
    through perform() actions such as OS-level key presses."""

    def send_to_server(self, packet: bytes) -> None: ...
    def send_to_client(self, packet: bytes) -> None: ...


class PassiveTransport:
    can_send_packets = False

    def send_to_server(self, packet: bytes) -> None:
        raise RuntimeError("passive mode cannot send packets; use input actions")

    def send_to_client(self, packet: bytes) -> None:
        raise RuntimeError("passive mode cannot send packets")


class AttachRefused(Exception):
    pass


class Session:
    def __init__(self, profile: ShardProfile, transport: Transport, account: str | None = None,
                 client_version: str | None = None, cliloc=None):
        ok, why = profile.may_attach(account)
        if not ok:
            raise AttachRefused(why)
        self.attach_reason = why
        self.profile = profile
        self.version = ClientVersion.parse(client_version or profile.client_version)
        self.lengths = PacketLengths(self.version, profile.packet_lengths)
        self.transport = transport
        self.world = World(cliloc=cliloc)
        self.gate = FeatureGate(profile)
        self.actions = ActionQueue(self.gate, transport.send_to_server)
        self._subs: dict[type, list[Callable[[object], None]]] = defaultdict(list)
        self.stats = defaultdict(int)

    def subscribe(self, event_type: type, fn: Callable[[object], None]) -> None:
        self._subs[event_type].append(fn)

    def on_server_packet(self, packet: bytes) -> None:
        """Called by the adapter for every complete server-to-client packet."""
        self.stats["s2c"] += 1
        ev = P.decode(packet, self.lengths.is_variable(packet[0]), self.version)
        if isinstance(ev, P.RawPacket) and ev.error:
            log.debug("decode 0x%02X: %s", ev.pid, ev.error)
            self.stats["decode_errors"] += 1
        if isinstance(ev, P.RazorNegotiate):
            off = self.gate.apply_negotiation(ev.disallowed_bits)
            log.info("shard negotiation disabled: %s", sorted(f.value for f in off))
            if getattr(self.transport, "can_send_packets", True):
                self.transport.send_to_server(B.razor_negotiate_ack())
        self.world.apply(ev)
        for fn in self._subs.get(type(ev), ()):
            fn(ev)

    def on_client_packet(self, packet: bytes) -> None:
        """Called by the adapter for every client-to-server packet (observed only)."""
        self.stats["c2s"] += 1

    def act(self, feature, packet: bytes, label: str = ""):
        return self.actions.submit(Action(feature, packet, label))

    def act_input(self, feature, perform, label: str = ""):
        return self.actions.submit(Action(feature, None, label, perform))
