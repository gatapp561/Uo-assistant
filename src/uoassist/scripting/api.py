"""The Python scripting API.

A script is a module with `async def main(uo)`. Everything a script does
goes through the session's action queue, so shard rules and minimum delays
apply to scripts exactly as to the UI.

    async def main(uo):
        bandages = uo.find(0x0E21, container=uo.backpack)
        if bandages and uo.player.hits < uo.player.hits_max:
            await uo.use(bandages[0])
            await uo.target_self()
"""
from __future__ import annotations

import asyncio
import importlib.util
import time
from pathlib import Path

from ..engine.features import Feature
from ..protocol import builders as B
from ..protocol import packets as P


class ScriptTimeout(Exception):
    pass


class UO:
    def __init__(self, session):
        self.s = session
        self._target_event = asyncio.Event()
        session.subscribe(P.TargetCursor, lambda ev: self._target_event.set())

    # ---- state ---------------------------------------------------------
    @property
    def world(self):
        return self.s.world

    @property
    def player(self):
        return self.s.world.player

    @property
    def backpack(self) -> int | None:
        bp = self.s.world.backpack()
        return bp.serial if bp else None

    def find(self, graphic: int, container: int | None = None, hue: int | None = None):
        return self.s.world.find_items(graphic, container, hue)

    def count(self, graphic: int, container: int | None = None, hue: int | None = None) -> int:
        return self.s.world.count(graphic, container, hue)

    def journal_contains(self, text: str | int, since: int = 0) -> bool:
        """Match journal text (case-insensitive) or, given an int, a cliloc number."""
        entries = list(self.s.world.journal)[since:]
        if isinstance(text, int):
            return any(e.cliloc == text for e in entries)
        return any(text.lower() in e.text.lower() for e in entries)

    def allowed(self, feature: Feature) -> bool:
        return self.s.gate.allowed(feature)

    # ---- actions (each passes the gate and the queue) -------------------
    async def _do(self, feature: Feature, packet: bytes, label: str):
        self.s.gate.require(Feature.SCRIPTING)
        if not getattr(self.s.transport, "can_send_packets", True):
            raise RuntimeError(f"'{label}' needs a packet adapter; in external mode bind it to a "
                               "client hotkey and call uo.hotkey(name)")
        return await self.s.act(feature, packet, label)

    async def hotkey(self, action: str, feature: Feature = Feature.HOTKEYS) -> None:
        """Press the client hotkey bound to `action` in the keymap (external mode)."""
        self.s.gate.require(Feature.SCRIPTING)
        driver = getattr(self.s, "input", None)
        if driver is None:
            raise RuntimeError("no input driver: start with an input backend and a keymap")
        await self.s.act_input(feature, driver.presser(action), f"hotkey {action}")

    async def wait_for_journal(self, text: str | int, timeout: float = 10.0) -> bool:
        start = len(self.s.world.journal)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.journal_contains(text, since=start):
                return True
            await asyncio.sleep(0.1)
        return False

    async def use(self, item_or_serial) -> None:
        serial = getattr(item_or_serial, "serial", item_or_serial)
        await self._do(Feature.SCRIPTING, B.double_click(serial), f"use {serial:#x}")

    async def use_skill(self, skill_id: int) -> None:
        await self._do(Feature.SCRIPTING, B.use_skill(skill_id), f"skill {skill_id}")

    async def cast(self, spell_id: int) -> None:
        await self._do(Feature.SCRIPTING, B.cast_spell(spell_id, self.s.version), f"cast {spell_id}")

    async def say(self, text: str) -> None:
        await self._do(Feature.SCRIPTING, B.unicode_speech(text), "say")

    async def attack(self, serial: int) -> None:
        await self._do(Feature.SCRIPTING, B.attack(serial), f"attack {serial:#x}")

    async def wait_for_target(self, timeout: float = 5.0) -> P.TargetCursor:
        if self.s.world.pending_target is None:
            self._target_event.clear()
            try:
                await asyncio.wait_for(self._target_event.wait(), timeout)
            except asyncio.TimeoutError:
                raise ScriptTimeout("no target cursor") from None
        return self.s.world.pending_target

    async def target(self, serial: int, timeout: float = 5.0) -> None:
        cur = await self.wait_for_target(timeout)
        obj = self.s.world.mobiles.get(serial) or self.s.world.items.get(serial)
        x = getattr(obj, "x", 0)
        y = getattr(obj, "y", 0)
        z = getattr(obj, "z", 0)
        g = getattr(obj, "graphic", 0)
        self.s.world.pending_target = None
        await self._do(Feature.SCRIPTING, B.target_object(cur.cursor_id, serial, x, y, z, g, cur.flags),
                       f"target {serial:#x}")

    async def target_self(self, timeout: float = 5.0) -> None:
        if self.s.world.player_serial is None:
            raise RuntimeError("not logged in")
        await self.target(self.s.world.player_serial, timeout)

    async def pause(self, seconds: float) -> None:
        await asyncio.sleep(seconds)

    def now(self) -> float:
        return time.monotonic()


def load_script(path: str | Path):
    path = Path(path)
    spec = importlib.util.spec_from_file_location(f"uoscript_{path.stem}", path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    if not asyncio.iscoroutinefunction(getattr(mod, "main", None)):
        raise ImportError(f"{path} must define `async def main(uo)`")
    return mod


async def run_script(path: str | Path, session) -> None:
    session.gate.require(Feature.SCRIPTING)
    mod = load_script(path)
    await mod.main(UO(session))
