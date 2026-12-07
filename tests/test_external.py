import asyncio

import pytest

from uoassist import cli
from uoassist.adapters import input as inp
from uoassist.adapters.netparse import parse_frame, read_pcap, LINK_ETHERNET
from uoassist.adapters.sniffer import Sniffer, TcpReassembler
from uoassist.engine.capture import NullTransport
from uoassist.engine.features import Feature
from uoassist.engine.session import PassiveTransport, Session
from uoassist.protocol import builders as B, huffman
from uoassist.protocol.lengths import PacketLengths
from uoassist.protocol.version import ClientVersion
from uoassist.scripting.api import UO

from helpers import login_confirm, profile, relay, status
from netsim import Flow, frame, write_pcap

VER = ClientVersion.parse("7.0.102.3")
CLIENT = ("192.168.1.10", 50000)
LOGIN = ("203.0.113.5", 2593)
GAME = ("203.0.113.6", 2600)
KEY = 0x1234ABCD


def game_session_frames(split_and_shuffle=False):
    login = Flow(CLIENT, LOGIN)
    frames = [login.syn(), login.synack(), login.up(b"\xc0\xa8\x01\x0a" + b"\x80" + bytes(61))]
    frames.append(login.down(relay(ip=(203, 0, 113, 6), port=2600, key=KEY)))
    game = Flow(("192.168.1.10", 50001), GAME)
    frames += [game.syn(), game.synack(), game.up(KEY.to_bytes(4, "big") + b"\x91" + bytes(64))]
    stream = huffman.compress(login_confirm(serial=0x55)) + huffman.compress(status(0x55, "Sniffed", 30, 50))
    if split_and_shuffle:
        a, b, c = stream[:7], stream[7:20], stream[20:]
        fa, fb, fc = game.down(a), game.down(b), game.down(c)
        frames += [fb, fa, fa, fc]  # out of order plus a retransmission
    else:
        frames.append(game.down(stream))
    frames.append(game.up(B.double_click(0x55)))
    return frames


def run_sniffer(frames):
    s = Session(profile(host=LOGIN[0], port=LOGIN[1]), PassiveTransport())
    sn = Sniffer(PacketLengths(VER), s.on_server_packet, s.on_client_packet, [LOGIN])
    for f in frames:
        sn.feed_frame(LINK_ETHERNET, f)
    return s, sn


def test_frame_parse():
    seg = parse_frame(LINK_ETHERNET, frame(CLIENT, LOGIN, 7, b"hi"))
    assert seg.src == CLIENT and seg.dst == LOGIN and seg.seq == 7 and seg.payload == b"hi"


def test_reassembly_reorders_and_drops_retransmits():
    r = TcpReassembler()
    seg = lambda seq, d: parse_frame(LINK_ETHERNET, frame(CLIENT, LOGIN, seq, d))
    assert r.add(seg(100, b"abc")) == b"abc"
    assert r.add(seg(106, b"ghi")) == b""
    assert r.add(seg(100, b"abc")) == b""
    assert r.add(seg(103, b"def")) == b"defghi"
    assert r.add(seg(107, b"hiXY")) == b"XY"  # overlap keeps only new bytes


@pytest.mark.parametrize("shuffle", [False, True])
def test_sniffer_follows_login_to_game_and_decodes(shuffle):
    s, sn = run_sniffer(game_session_frames(shuffle))
    assert s.world.player.serial == 0x55 and s.world.player.name == "Sniffed"
    assert s.stats["c2s"] >= 2  # 0x91 game login and the double click
    assert GAME in sn.game_servers and not sn.warnings


def test_sniffer_reports_encrypted_streams():
    login = Flow(CLIENT, LOGIN)
    s, sn = run_sniffer([login.syn(), login.up(b"\x01\x02\x03\x04" + b"\x37" * 40)])
    assert sn.warnings and "encryption" in sn.warnings[0]
    assert s.stats["s2c"] == 0


def test_pcap_file_and_cli(tmp_path, capsys):
    path = tmp_path / "game.pcap"
    write_pcap(path, game_session_frames(True))
    assert len(list(read_pcap(str(path)))) == 12
    prof = tmp_path / "p.toml"
    prof.write_text(f'[shard]\nname="Sim"\nhost="{LOGIN[0]}"\nport={LOGIN[1]}\n[rules]\nassistants="allowed"\n')
    assert cli.main(["sniff", str(prof), "--pcap", str(path)]) == 0
    out = capsys.readouterr().out
    assert "'Sniffed'" in out


def test_chord_parsing_and_errors():
    assert inp.parse_chord("ctrl+shift+F5") == (["ctrl", "shift"], "F5")
    with pytest.raises(inp.InputError):
        inp.parse_chord("hyper+F5")


def test_hotkey_respects_gate_focus_and_queue():
    async def run():
        s = Session(profile(disabled={Feature.AUTO_BANDAGE}), PassiveTransport())
        backend = inp.DryRunBackend(title="ClassicUO - Sniffed")
        s.input = inp.InputDriver(backend, inp.Keymap({"bandage_self": "F5", "loot": "F9"}, "ClassicUO"))
        s.actions.start()
        uo = UO(s)
        await uo.hotkey("loot")
        from uoassist.engine.features import FeatureDisabled
        with pytest.raises(FeatureDisabled):
            await uo.hotkey("bandage_self", Feature.AUTO_BANDAGE)
        backend.title = "Some browser"
        await uo.hotkey("loot")
        with pytest.raises(RuntimeError):
            await uo.use(0x40000001)  # packets are impossible in passive mode
        await s.actions.stop()
        return backend, s.input
    backend, driver = asyncio.run(run())
    assert backend.pressed == ["F9"] and driver.skipped == ["loot"]


def test_razor_negotiation_obeyed_without_sending_in_passive_mode():
    from helpers import razor_negotiate
    s = Session(profile(), PassiveTransport())
    s.on_server_packet(razor_negotiate(1 << 21))
    assert not s.gate.allowed(Feature.AUTO_BANDAGE)


def test_sniffer_joins_mid_session_and_resyncs():
    from helpers import mobile_incoming
    game = Flow(("192.168.1.10", 50001), LOGIN)  # single-port shard
    pkts = [status(0x55, "Late", 3, 9), mobile_incoming(0x60, 1, 1), status(0x55, "Late", 4, 9),
            mobile_incoming(0x61, 2, 2), login_confirm(serial=0x55), status(0x55, "Late", 5, 9)]
    stream = b"".join(huffman.compress(p) for p in pkts)
    # The capture starts two bytes into the first packet, with no SYN seen.
    frames = [frame(LOGIN, game.client, 9000, stream[2:])]
    s, sn = run_sniffer(frames)
    assert s.world.player is not None and s.world.player.hits == 5
