"""Build synthetic Ethernet/IPv4/TCP frames and pcap files for sniffer tests."""
import socket
import struct


def frame(src, dst, seq, payload=b"", flags=0x18) -> bytes:
    (sip, sport), (dip, dport) = src, dst
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0) + payload
    total = 20 + len(tcp)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 0, 0, 64, 6, 0,
                     socket.inet_aton(sip), socket.inet_aton(dip))
    return b"\x00" * 12 + b"\x08\x00" + ip + tcp


class Flow:
    """One TCP connection; produces frames in both directions with correct seqs."""

    def __init__(self, client, server, cseq=1000, sseq=5000):
        self.client, self.server = client, server
        self.cseq, self.sseq = cseq, sseq

    def syn(self):
        f = frame(self.client, self.server, self.cseq, flags=0x02)
        self.cseq += 1
        return f

    def synack(self):
        f = frame(self.server, self.client, self.sseq, flags=0x12)
        self.sseq += 1
        return f

    def up(self, data):
        f = frame(self.client, self.server, self.cseq, data)
        self.cseq += len(data)
        return f

    def down(self, data):
        f = frame(self.server, self.client, self.sseq, data)
        self.sseq += len(data)
        return f


def write_pcap(path, frames):
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i, fr in enumerate(frames):
            f.write(struct.pack("<IIII", i, 0, len(fr), len(fr)) + fr)
