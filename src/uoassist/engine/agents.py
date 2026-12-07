"""Agents: small always-on helpers built on the scripting API.

In external mode they act only through the client's hotkeys. Each agent
names the feature it uses, so shard rules switch it off like anything else.
Configure them in a TOML file:

    [agents.heal]
    hotkey = "bandage_self"
    below = 0.7                     # heal under 70% hits
    done_text = "You finish applying"
    timeout = 12

    [agents.cure]
    hotkey = "drink_cure"

    [agents.counter]
    graphics = { bandages = 0x0E21, "heal potions" = 0x0F0C }
    warn_below = 20
"""
from __future__ import annotations

import asyncio
import logging
import tomllib
from dataclasses import dataclass
from pathlib import Path

from .features import Feature, FeatureDisabled

log = logging.getLogger(__name__)


class Agent:
    name = "agent"
    feature = Feature.MACROS
    interval = 0.25
    enabled = True  # the UI can switch an agent off at runtime

    async def step(self, uo) -> None:
        raise NotImplementedError

    async def run(self, uo) -> None:
        while True:
            if self.enabled and uo.allowed(self.feature):
                try:
                    await self.step(uo)
                except FeatureDisabled as e:
                    log.info("%s paused: %s", self.name, e)
            await asyncio.sleep(self.interval)


@dataclass
class HealAgent(Agent):
    hotkey: str = "bandage_self"
    below: float = 0.7
    done_text: str | int = "You finish applying"
    timeout: float = 12.0
    name = "heal"
    feature = Feature.AUTO_BANDAGE

    async def step(self, uo) -> None:
        me = uo.player
        if not me or not me.hits_max or me.hits <= 0:
            return
        if me.hits < me.hits_max * self.below:
            await uo.hotkey(self.hotkey, self.feature)
            await uo.wait_for_journal(self.done_text, self.timeout)


@dataclass
class CureAgent(Agent):
    hotkey: str = "drink_cure"
    cooldown: float = 3.0
    name = "cure"
    feature = Feature.POTION_HOTKEYS

    async def step(self, uo) -> None:
        me = uo.player
        if me and me.poisoned:
            await uo.hotkey(self.hotkey, self.feature)
            await asyncio.sleep(self.cooldown)


@dataclass
class CounterAgent(Agent):
    """Read-only: warns when supplies in the backpack run low. Sends nothing."""
    graphics: dict[str, int] = None  # type: ignore[assignment]
    warn_below: int = 20
    name = "counter"
    feature = Feature.OVERLAYS
    interval = 2.0

    def __post_init__(self) -> None:
        self.graphics = dict(self.graphics or {})
        self.counts: dict[str, int] = {}
        self._warned: set[str] = set()

    async def step(self, uo) -> None:
        bp = uo.backpack
        if bp is None:
            return
        for label, g in self.graphics.items():
            n = uo.count(g, container=bp)
            self.counts[label] = n
            if n < self.warn_below and label not in self._warned:
                log.warning("low on %s: %d left", label, n)
                self._warned.add(label)
            elif n >= self.warn_below:
                self._warned.discard(label)


AGENTS = {"heal": HealAgent, "cure": CureAgent, "counter": CounterAgent}


def load_agents(path: str | Path) -> list[Agent]:
    cfg = tomllib.loads(Path(path).read_text()).get("agents", {})
    out: list[Agent] = []
    for name, opts in cfg.items():
        if name not in AGENTS:
            raise ValueError(f"unknown agent '{name}' (known: {', '.join(AGENTS)})")
        if opts.pop("enabled", True):
            out.append(AGENTS[name](**opts))
    return out


async def run_agents(agents: list[Agent], uo) -> None:
    await asyncio.gather(*(a.run(uo) for a in agents))
