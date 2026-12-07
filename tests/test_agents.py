import asyncio
from pathlib import Path

from uoassist.adapters import input as inp
from uoassist.engine.agents import CounterAgent, HealAgent, load_agents
from uoassist.engine.features import Feature
from uoassist.engine.session import PassiveTransport, Session
from uoassist.scripting.api import UO

from helpers import contained, equip, login_confirm, profile, status


def setup(**kw):
    s = Session(profile(**kw), PassiveTransport())
    backend = inp.DryRunBackend()
    s.input = inp.InputDriver(backend, inp.Keymap({"bandage_self": "F5"}))
    for p in (login_confirm(serial=0x10), status(0x10, "Me", 30, 100),
              equip(0x40000001, 0x0E75, 0x15, 0x10), contained(0x40000002, 0x0E21, 5, 0x40000001)):
        s.on_server_packet(p)
    return s, backend


def test_heal_agent_presses_once_and_waits():
    async def run():
        s, backend = setup()
        s.actions.start()
        agent = HealAgent(timeout=0.2)
        await agent.step(UO(s))
        await s.actions.stop()
        return backend
    assert asyncio.run(run()).pressed == ["F5"]


def test_heal_agent_obeys_shard_rule():
    async def run():
        s, backend = setup(disabled={Feature.AUTO_BANDAGE})
        s.actions.start()
        task = asyncio.ensure_future(HealAgent(timeout=0.1).run(UO(s)))
        await asyncio.sleep(0.3)
        task.cancel()
        await s.actions.stop()
        return backend
    assert asyncio.run(run()).pressed == []


def test_counter_agent_counts_backpack():
    async def run():
        s, _ = setup()
        a = CounterAgent(graphics={"bandages": 0x0E21}, warn_below=10)
        await a.step(UO(s))
        return a
    a = asyncio.run(run())
    assert a.counts == {"bandages": 5}


def test_example_agents_file_loads():
    agents = load_agents(Path(__file__).parent.parent / "examples" / "agents.toml")
    assert [a.name for a in agents] == ["heal", "counter"]
