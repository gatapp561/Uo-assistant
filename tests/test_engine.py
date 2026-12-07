import asyncio

import pytest

from uoassist.engine.actions import Action
from uoassist.engine.capture import CaptureWriter, NullTransport, S2C, replay
from uoassist.engine.features import Feature, FeatureDisabled, ShardProfile
from uoassist.engine.session import AttachRefused, Session
from uoassist.protocol import builders as B

from helpers import (contained, equip, login_confirm, mobile_incoming, profile, razor_negotiate,
                     status)


def make(**kw):
    t = NullTransport()
    return Session(profile(**kw), t), t


def test_banned_profile_refuses_attach():
    with pytest.raises(AttachRefused):
        make(assistants="banned")


def test_approval_can_be_limited_to_accounts():
    with pytest.raises(AttachRefused):
        Session(profile(assistants="approved", approved_accounts=["tester"]), NullTransport(), "other")
    Session(profile(assistants="approved", approved_accounts=["tester"]), NullTransport(), "tester")


def test_world_model_tracks_player_items_and_counts():
    s, _ = make()
    for p in (login_confirm(serial=0x10), status(0x10, "Me", 40, 50),
              equip(0x40000001, 0x0E75, 0x15, 0x10),
              contained(0x40000002, 0x0E21, 30, 0x40000001),
              contained(0x40000003, 0x0E21, 12, 0x40000001),
              mobile_incoming(0x20, 1001, 2001)):
        s.on_server_packet(p)
    w = s.world
    assert w.player.name == "Me" and w.player.hits == 40
    assert w.backpack().serial == 0x40000001
    assert w.count(0x0E21, container=0x40000001) == 42
    assert [m.serial for m in w.mobiles_near()] == [0x20]
    s.on_server_packet(b"\x1D" + (0x40000001).to_bytes(4, "big"))
    assert w.backpack() is None and not w.items


def test_razor_negotiation_disables_and_acknowledges():
    s, t = make()
    bits = (1 << 0) | (1 << 8)  # weather filter, looping macros
    s.on_server_packet(razor_negotiate(bits))
    assert not s.gate.allowed(Feature.WEATHER_FILTER)
    assert not s.gate.allowed(Feature.LOOPING_MACROS)
    assert s.gate.allowed(Feature.LIGHT_FILTER)
    assert t.to_server == [B.razor_negotiate_ack()]


def test_action_queue_refuses_disabled_and_spaces_sends():
    async def run():
        s, t = make(min_action_delay_ms=50, disabled={Feature.RESTOCK_AGENT})
        s.actions.start()
        with pytest.raises(FeatureDisabled):
            await s.act(Feature.RESTOCK_AGENT, B.double_click(1))
        loop = asyncio.get_running_loop()
        t0 = loop.time()
        await asyncio.gather(*(s.act(Feature.HOTKEYS, B.double_click(i)) for i in range(3)))
        elapsed = loop.time() - t0
        await s.actions.stop()
        return t, elapsed
    t, elapsed = asyncio.run(run())
    assert len(t.to_server) == 3 and elapsed >= 0.09


def test_capture_roundtrip(tmp_path):
    path = tmp_path / "c.uocap"
    with CaptureWriter(path) as w:
        w.write(S2C, login_confirm(serial=0x99))
        w.write(S2C, status(0x99, "Cap", 1, 2))
    s, _ = make()
    replay(path, s)
    assert s.world.player.name == "Cap"


def test_profile_files_load():
    from pathlib import Path
    root = Path(__file__).parent.parent / "profiles"
    names = {ShardProfile.load(p).name for p in root.glob("*.toml")}
    assert "Perilous Legends" in names
    assert ShardProfile.load(root / "example-banned.toml").may_attach(None)[0] is False
