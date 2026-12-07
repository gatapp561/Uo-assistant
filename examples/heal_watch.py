"""Example external-mode script: bandage yourself when hurt.

Run:  uoassist sniff profiles/local-modernuo.toml --keymap examples/keymap.toml \
          --input pynput --script examples/heal_watch.py
"""
import asyncio

from uoassist.engine.features import Feature


async def main(uo):
    while True:
        me = uo.player
        if me and me.hits_max and me.hits < me.hits_max * 0.7 and uo.allowed(Feature.AUTO_BANDAGE):
            await uo.hotkey("bandage_self", Feature.AUTO_BANDAGE)
            await uo.wait_for_journal("You finish applying", timeout=12)
        await asyncio.sleep(0.5)
