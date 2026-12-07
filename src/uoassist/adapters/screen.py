"""Screen-reading fallback: state from pixels, for when traffic can't be read.

Use it when a shard encrypts its traffic, or as a cross-check. It reads only
what is drawn in the game window: bar fills (hits, mana, stamina) in regions
you calibrate once. It never touches the client process.

Calibration: open your status bar, take a screenshot, and note for each bar
the pixel box of the full bar and the colour of its filled part.
"""
from __future__ import annotations

import asyncio
import tomllib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Bar:
    name: str
    box: tuple[int, int, int, int]  # left, top, right, bottom (right/bottom exclusive)
    color: tuple[int, int, int]
    tolerance: int = 40

    def _match(self, px) -> bool:
        r, g, b = px[:3]
        cr, cg, cb = self.color
        return abs(r - cr) + abs(g - cg) + abs(b - cb) <= self.tolerance

    def read(self, image) -> float:
        """Fraction filled, measured as the rightmost filled column on the bar's middle row."""
        left, top, right, bottom = self.box
        y = (top + bottom) // 2
        px = image.load()
        filled = 0
        for x in range(left, right):
            if self._match(px[x, y]):
                filled = x - left + 1
        return filled / max(1, right - left)


def load_bars(path: str | Path) -> list[Bar]:
    data = tomllib.loads(Path(path).read_text())
    return [Bar(name, tuple(b["box"]), tuple(b["color"]), int(b.get("tolerance", 40)))
            for name, b in data.get("bars", {}).items()]


def grab_screen():
    """Full-screen capture via Pillow (Windows/macOS; Linux needs X11)."""
    from PIL import ImageGrab  # type: ignore
    return ImageGrab.grab()


class ScreenReader:
    def __init__(self, bars: list[Bar], grab: Callable[[], object] = grab_screen):
        self.bars = bars
        self.grab = grab
        self.last: dict[str, float] = {}

    def read_once(self) -> dict[str, float]:
        img = self.grab().convert("RGB")
        self.last = {b.name: b.read(img) for b in self.bars}
        return self.last

    async def run(self, on_read: Callable[[dict[str, float]], None], interval: float = 0.25) -> None:
        loop = asyncio.get_running_loop()
        while True:
            on_read(await loop.run_in_executor(None, self.read_once))
            await asyncio.sleep(interval)
