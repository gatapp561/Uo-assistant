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
from .adapters import input as inp
from .adapters.netparse import read_pcap
from .adapters.sniffer import Sniffer
from .engine.capture import S2C, C2S, CaptureWriter, NullTransport, read_capture, replay
from .engine.features import ShardProfile
from .engine.session import AttachRefused, PassiveTransport, Session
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


def _load_keymap(path: str | None) -> inp.Keymap:
    if not path:
        return inp.Keymap({})
    import tomllib
    from pathlib import Path
    data = tomllib.loads(Path(path).read_text())
    return inp.Keymap(data.get("keymap", {}), data.get("input", {}).get("window_title", ""))


async def _status_loop(s: Session, interval: float = 2.0) -> None:
    """Print a one-line view of the world every few seconds (read-only)."""
    seen = 0
    while True:
        await asyncio.sleep(interval)
        me = s.world.player
        if me:
            near = s.world.mobiles_near(12)
            print(f"[{me.name or hex(me.serial)}] hits {me.hits}/{me.hits_max} mana {me.mana}/{me.mana_max} "
                  f"stam {me.stam}/{me.stam_max} at {me.x},{me.y}  nearby: {len(near)}  "
                  f"items known: {len(s.world.items)}", flush=True)
        journal = list(s.world.journal)
        for e in journal[seen:] if len(journal) >= seen else journal:
            print(f"   {e.name + ': ' if e.name and e.name != 'System' else ''}{e.text}", flush=True)
        seen = len(journal)


async def _sniff(args) -> int:
    """External mode: passive capture in, OS-level hotkeys out."""
    prof = ShardProfile.load(args.profile)
    cliloc = None
    if args.uo_dir:
        from pathlib import Path
        from .data.cliloc import Cliloc
        f = Path(args.uo_dir) / "Cliloc.enu"
        if f.exists():
            cliloc = Cliloc.load(f)
            print(f"loaded {len(cliloc.entries)} localized strings")
        else:
            print(f"warning: no Cliloc.enu in {args.uo_dir}; journal shows cliloc numbers")
    try:
        s = Session(prof, PassiveTransport(), args.account, args.client_version, cliloc)
    except AttachRefused as e:
        print(f"refusing to run: {e}", file=sys.stderr)
        return 2
    s.input = inp.InputDriver(inp.make_backend(args.input), _load_keymap(args.keymap))
    cap = CaptureWriter(args.record) if args.record else None

    def on_s(p: bytes) -> None:
        if cap:
            cap.write(S2C, p)
        s.on_server_packet(p)

    def on_c(p: bytes) -> None:
        if cap:
            cap.write(C2S, p)
        s.on_client_packet(p)

    hosts = [(prof.host, prof.port)] if prof.host else []
    sn = Sniffer(s.lengths, on_s, on_c, hosts)
    s.actions.start()
    status_task = asyncio.ensure_future(_status_loop(s)) if args.status else None
    script_task = None
    if args.script:
        from .scripting.api import run_script
        script_task = asyncio.ensure_future(run_script(args.script, s))
    agents_task = None
    if args.agents:
        from .engine.agents import load_agents, run_agents
        from .scripting.api import UO
        agents = load_agents(args.agents)
        print(f"agents: {', '.join(a.name for a in agents) or 'none enabled'}")
        agents_task = asyncio.ensure_future(run_agents(agents, UO(s)))
    s.agents = agents if args.agents else []
    s.script_tasks = []
    if getattr(args, "on_ready", None):
        args.on_ready(s, asyncio.get_running_loop())
    try:
        if args.pcap:
            for _, link, frame in read_pcap(args.pcap):
                sn.feed_frame(link, frame)
            if script_task:
                await script_task
        else:
            from . import adapters
            from .adapters import live
            bpf = f"tcp and host {prof.host}" if prof.host else "tcp"
            print(f"watching {args.iface or 'default interface'} for {prof.name} traffic (read-only)")
            if args.capture == "scapy":
                await live.capture_scapy(args.iface, bpf, sn.feed_frame)
            else:
                await live.capture_rawsock(args.iface, sn.feed_frame)
    finally:
        for t in (status_task, agents_task):
            if t:
                t.cancel()
        await s.actions.stop()
        if cap:
            cap.close()
    me = s.world.player
    print(f"packets: {s.stats['s2c']} from server, {s.stats['c2s']} from client")
    if me:
        print(f"player {me.serial:#x} '{me.name}' at {me.x},{me.y} hits {me.hits}/{me.hits_max}")
    for w in sn.warnings:
        print(f"warning: {w}")
    return 0


def cmd_ui(args) -> int:
    from .ui.app import run_ui

    def start(on_ready) -> None:
        args.on_ready = on_ready
        if args.pcap:
            # keep the engine alive after replaying a file so the window stays useful
            async def go():
                await _sniff(args)
                await asyncio.Event().wait()
            asyncio.run(go())
        else:
            asyncio.run(_sniff(args))
    return run_ui(start)


def cmd_doctor(args) -> int:
    import importlib.util
    import platform
    import shutil
    print(f"python {platform.python_version()} on {platform.system()}")
    def have(mod: str) -> bool:
        return importlib.util.find_spec(mod) is not None
    rows = [
        ("live capture (scapy)", have("scapy"), "pip install scapy" +
         ("; install Npcap from https://npcap.com" if platform.system() == "Windows" else "")),
        ("keyboard input (pynput)", have("pynput"), "pip install pynput"),
        ("keyboard input (xdotool)", bool(shutil.which("xdotool")), "Linux/X11 only: apt install xdotool"),
        ("screen reading (Pillow)", have("PIL"), "pip install Pillow"),
        ("desktop UI (PySide6)", have("PySide6"), "pip install PySide6 (UI not built yet)"),
    ]
    for name, ok, fix in rows:
        print(f"  {'ok  ' if ok else 'MISS'} {name}" + ("" if ok else f"  -> {fix}"))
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

    p = sub.add_parser("sniff", help="external mode: read traffic passively, act via client hotkeys")
    common(p)
    p.add_argument("--pcap", help="read a pcap/pcapng file instead of live capture")
    p.add_argument("--iface", help="network interface for live capture")
    p.add_argument("--capture", choices=["scapy", "rawsock"], default="scapy")
    p.add_argument("--input", choices=["dry-run", "pynput", "xdotool"], default="dry-run")
    p.add_argument("--keymap", help="TOML with [keymap] action = \"F5\" and [input] window_title")
    p.add_argument("--script", help="Python script with async def main(uo)")
    p.add_argument("--record", help="also write decoded packets to a .uocap file")
    p.add_argument("--status", action="store_true", help="print player state and journal as they change")
    p.add_argument("--agents", help="TOML file with [agents.*] sections (heal, cure, counter)")
    p.add_argument("--uo-dir", help="UO data folder, for Cliloc.enu journal text")
    p.set_defaults(fn=lambda a: asyncio.run(_sniff(a)))

    p = sub.add_parser("ui", help="sniff mode with a desktop window (needs PySide6)")
    common(p)
    for a, kw in [("--pcap", {}), ("--iface", {}), ("--keymap", {}), ("--agents", {}), ("--record", {}),
                  ("--uo-dir", {}), ("--script", {})]:
        p.add_argument(a, **kw)
    p.add_argument("--capture", choices=["scapy", "rawsock"], default="scapy")
    p.add_argument("--input", choices=["dry-run", "pynput", "xdotool"], default="dry-run")
    p.set_defaults(fn=cmd_ui, status=False)

    p = sub.add_parser("doctor", help="check what this machine needs for each mode")
    p.set_defaults(fn=cmd_doctor)

    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    try:
        return args.fn(args)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
