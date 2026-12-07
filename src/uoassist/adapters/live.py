"""Live packet capture backends for the passive sniffer.

    scapy   cross-platform; on Windows install Npcap (npcap.com) and `pip install scapy`
    rawsock Linux only, no dependencies, needs CAP_NET_RAW or root
Both are receive-only.
"""
from __future__ import annotations

import asyncio
import logging
import socket
import sys
from collections.abc import Callable

from .netparse import LINK_ETHERNET

log = logging.getLogger(__name__)
FrameSink = Callable[[int, bytes], None]


async def capture_scapy(iface: str | None, bpf: str, sink: FrameSink) -> None:
    try:
        from scapy.all import AsyncSniffer, conf  # type: ignore
    except ImportError as e:
        raise RuntimeError("pip install scapy (and on Windows install Npcap) for live capture") from e
    loop = asyncio.get_running_loop()

    def on_pkt(pkt) -> None:
        link = getattr(pkt, "linktype", None) or LINK_ETHERNET
        loop.call_soon_threadsafe(sink, int(link), bytes(pkt))

    sniffer = AsyncSniffer(iface=iface or conf.iface, filter=bpf, prn=on_pkt, store=False)
    sniffer.start()
    try:
        await asyncio.Event().wait()
    finally:
        sniffer.stop()


async def capture_rawsock(iface: str | None, sink: FrameSink) -> None:
    if not sys.platform.startswith("linux"):
        raise RuntimeError("rawsock capture is Linux-only; use --capture scapy")
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(0x0003))
    if iface:
        s.bind((iface, 0))
    s.setblocking(False)
    loop = asyncio.get_running_loop()
    try:
        while True:
            frame = await loop.sock_recv(s, 65535)
            sink(LINK_ETHERNET, frame)
    finally:
        s.close()
