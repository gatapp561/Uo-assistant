"""The action queue: the only path by which the assistant sends anything.

Each action names the feature it belongs to. The queue checks the feature
gate at send time (rules can change mid-session) and spaces packets to the
server by the profile's minimum delay.
"""
from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from dataclasses import dataclass

from .features import Feature, FeatureDisabled, FeatureGate


@dataclass
class Action:
    """Either a packet for a packet-capable adapter, or a perform() callable
    (for example an OS-level key press in external mode)."""
    feature: Feature
    packet: bytes | None = None
    label: str = ""
    perform: Callable[[], None] | None = None


class ActionQueue:
    def __init__(self, gate: FeatureGate, send: Callable[[bytes], None],
                 clock: Callable[[], float] = time.monotonic):
        self.gate = gate
        self._send = send
        self._clock = clock
        self._queue: asyncio.Queue[tuple[Action, asyncio.Future]] | None = None
        self._last_sent = -1e9
        self._task: asyncio.Task | None = None
        self.sent: list[Action] = []
        self.refused: list[tuple[Action, str]] = []

    @property
    def min_delay(self) -> float:
        return self.gate.profile.min_action_delay_ms / 1000.0

    def start(self) -> None:
        if self._task is None:
            self._queue = asyncio.Queue()
            self._task = asyncio.get_running_loop().create_task(self._run())

    async def stop(self) -> None:
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    def submit(self, action: Action) -> asyncio.Future:
        """Queue an action; the future resolves True when sent, or raises FeatureDisabled."""
        if self._queue is None:
            raise RuntimeError("ActionQueue.start() not called")
        fut = asyncio.get_running_loop().create_future()
        if not self.gate.allowed(action.feature):
            self._refuse(action, fut)
        else:
            self._queue.put_nowait((action, fut))
        return fut

    def _refuse(self, action: Action, fut: asyncio.Future) -> None:
        reason = f"feature '{action.feature.value}' is disabled on {self.gate.profile.name}"
        self.refused.append((action, reason))
        if not fut.done():
            fut.set_exception(FeatureDisabled(reason))

    async def _run(self) -> None:
        assert self._queue is not None
        while True:
            action, fut = await self._queue.get()
            if not self.gate.allowed(action.feature):
                self._refuse(action, fut)
                continue
            wait = self._last_sent + self.min_delay - self._clock()
            if wait > 0:
                await asyncio.sleep(wait)
            if action.perform is not None:
                action.perform()
            else:
                self._send(action.packet)
            self._last_sent = self._clock()
            self.sent.append(action)
            if not fut.done():
                fut.set_result(True)
