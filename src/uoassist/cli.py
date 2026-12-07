"""Command line entry point: `uoassist <command>`."""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from collections import Counter

from . import __version__
from .adapters import ipc
from .adapters.proxy import Proxy
from .engine.capture import S2C, C2S, CaptureWriter, NullTransport, read_capture, replay
from .engine.features import ShardProfile
from .engine.session import AttachRefused, Session
from .protocol.lengths import PacketLengths
from .protocol.version import ClientVersion


def cmd_profile(args) -> int:
    p = ShardProfile.load(args.profile)
    ok, why = p.may_attach(args.account)
    print(f"{p.name}: client {p.client_version}, encryption {p.encryption}")
    print(f"assistants: {p.assistants} -> {'attach' if ok else 'refuse'} ({why})")
    print(f"disabled features: {sorted(f.value for f in p.disabled) or 'none'}")
    print(f"minimum action delay: {p.min_action_delay_ms} ms")
    return 0 if ok else 2


def cmd_replay(args) -> int:
    prof = ShardProfile.load(args.profile)
    t = NullTransport()
    s = Session(prof, t, args.account, args.client_version)
    kinds = Counter()
    for _, d, pkt in read_capture(args.capture):
        kinds[(d, pkt[0])] += 1
    replay(args.capture, s)
    w = s.world
    print(f"packets: {s.stats['s2c']} from server, {s.stats['c2s']} from client, "
          f"{s.stats['decode_errors']} decode errors")
    me = w.player
    if me:
        print(f"player {me.serial:#x} '{me.name}' at {me.x},{me.y},{me.z} hits {me.hits}/{me.hits_max}")
    print(f"world: {len(w.mobiles)} mobiles, {len(w.items)} items, {len(w.journal)} journal lines")
    if args.verbose:
        for (d, pid), n in sorted(kinds.items()):
            print(f"  {'S->C' if d == S2C else 'C->S'} 0x{pid:02X}: {n}")
    return 0


def _session_factory(prof: ShardProfile, account: str | None, capture: CaptureWriter | None):
    def make(conn: ipc.ShimConnection):
        ver = conn.hello.get("client_version") or prof.client_version
        s = Session(prof, conn, account, ver)
        logging.info("attached to %s (%s), client %s", prof.name, s.attach_reason, ver)
        if capture:
            orig_s, orig_c = s.on_server_packet, s.on_client_packet
            s.on_server_packet = lambda p: (capture.write(S2C, p), orig_s(p))[1]
            s.on_client_packet = lambda p: (capture.write(C2S, p), orig_c(p))[1]
        return s
    return make


async def _serve(args) -> int:
    prof = ShardProfile.load(args.profile)
    ok, why = prof.may_attach(args.account)
    if not ok:
        print(f"refusing to run: {why}", file=sys.stderr)
        return 2
    cap = CaptureWriter(args.capture) if args.capture else None
    server = await ipc.serve(_session_factory(prof, args.account, cap), port=args.port)
    print(f"waiting for the ClassicUO shim on 127.0.0.1:{args.port} ({prof.name})")
    try:
        async with server:
            await server.serve_forever()
    finally:
        if cap:
            cap.close()
    return 0


async def _proxy(args) -> int:
    prof = ShardProfile.load(args.profile)
    t_holder: dict = {}
    lengths = PacketLengths(ClientVersion.parse(args.client_version or prof.client_version),
                            prof.packet_lengths)
    cap = CaptureWriter(args.capture) if args.capture else None

    def on_s(p: bytes) -> None:
        if cap:
            cap.write(S2C, p)
        t_holder["s"].on_server_packet(p)

    def on_c(p: bytes) -> None:
        if cap:
            cap.write(C2S, p)
        t_holder["s"].on_client_packet(p)

    proxy = Proxy(prof.host, prof.port, lengths, on_s, on_c, prof.encryption,
                  login_port=args.login_port, game_port=args.game_port)
    try:
        t_holder["s"] = Session(prof, proxy.transport, args.account, args.client_version)
    except AttachRefused as e:
        print(f"refusing to run: {e}", file=sys.stderr)
        return 2
    await proxy.start()
    t_holder["s"].actions.start()
    print(f"point the client at 127.0.0.1:{args.login_port}")
    try:
        await asyncio.Event().wait()
    finally:
        await proxy.close()
        if cap:
            cap.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="uoassist", description=f"UO assistant engine {__version__}")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("profile", help="shard profile .toml")
        p.add_argument("--account", help="account name, for profiles with per-account approval")
        p.add_argument("--client-version", help="override the profile's client version")

    p = sub.add_parser("profile", help="show a shard profile and whether the engine may attach")
    p.add_argument("profile")
    p.add_argument("--account")
    p.set_defaults(fn=cmd_profile)

    p = sub.add_parser("replay", help="replay a capture file into a fresh world model")
    common(p)
    p.add_argument("capture")
    p.set_defaults(fn=cmd_replay)

    p = sub.add_parser("serve", help="wait for the ClassicUO plugin shim")
    common(p)
    p.add_argument("--port", type=int, default=ipc.DEFAULT_PORT)
    p.add_argument("--capture", help="record packets to this file")
    p.set_defaults(fn=lambda a: asyncio.run(_serve(a)))

    p = sub.add_parser("proxy", help="run the local proxy for an unencrypted shard")
    common(p)
    p.add_argument("--login-port", type=int, default=2593)
    p.add_argument("--game-port", type=int, default=2595)
    p.add_argument("--capture", help="record packets to this file")
    p.set_defaults(fn=lambda a: asyncio.run(_proxy(a)))

    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        return args.fn(args)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
