"""OS-level input: act by pressing the client's own hotkeys.

In external mode the assistant never sends a packet. It presses keys that
the player has bound in the client itself (ClassicUO macros, Razor hotkeys
inside the shard's client, and so on), so every action is performed by the
client exactly as if the player pressed the key.

Backends:
    dry-run  logs what it would press (default, and used by tests)
    pynput   cross-platform, `pip install pynput`
    xdotool  Linux/X11, uses the xdotool command
A focus check makes sure keys go only to the game window: if the focused
window's title does not contain the configured text, the press is skipped.
"""
from __future__ import annotations

import logging
import shutil
import subprocess
import sys
from collections.abc import Callable
from dataclasses import dataclass, field

log = logging.getLogger(__name__)


class InputError(Exception):
    pass


def parse_chord(chord: str) -> tuple[list[str], str]:
    """'ctrl+shift+F5' -> (['ctrl', 'shift'], 'F5')."""
    parts = [p.strip() for p in chord.split("+") if p.strip()]
    if not parts:
        raise InputError(f"empty key chord: {chord!r}")
    mods = [p.lower() for p in parts[:-1]]
    for m in mods:
        if m not in ("ctrl", "shift", "alt", "cmd"):
            raise InputError(f"unknown modifier {m!r} in {chord!r}")
    return mods, parts[-1]


class Backend:
    name = "base"

    def press(self, chord: str) -> None:
        raise NotImplementedError

    def focused_title(self) -> str | None:
        return None  # None = unknown, focus check is skipped


@dataclass
class DryRunBackend(Backend):
    name = "dry-run"
    pressed: list[str] = field(default_factory=list)
    title: str | None = None

    def press(self, chord: str) -> None:
        parse_chord(chord)
        self.pressed.append(chord)
        log.info("[dry-run] press %s", chord)

    def focused_title(self) -> str | None:
        return self.title


class XdotoolBackend(Backend):
    name = "xdotool"

    def __init__(self) -> None:
        if not shutil.which("xdotool"):
            raise InputError("xdotool is not installed")

    def press(self, chord: str) -> None:
        mods, key = parse_chord(chord)
        names = {"ctrl": "ctrl", "shift": "shift", "alt": "alt", "cmd": "super"}
        subprocess.run(["xdotool", "key", "--clearmodifiers",
                        "+".join([names[m] for m in mods] + [key])], check=True)

    def focused_title(self) -> str | None:
        r = subprocess.run(["xdotool", "getactivewindow", "getwindowname"],
                           capture_output=True, text=True)
        return r.stdout.strip() if r.returncode == 0 else None


class PynputBackend(Backend):
    name = "pynput"

    def __init__(self) -> None:
        try:
            from pynput.keyboard import Controller, Key  # type: ignore
        except ImportError as e:
            raise InputError("pip install pynput to use OS-level input") from e
        self._kb, self._Key = Controller(), Key

    def _key(self, name: str):
        n = name.lower()
        if len(name) == 1:
            return name.lower()
        if hasattr(self._Key, n):
            return getattr(self._Key, n)
        raise InputError(f"unknown key {name!r}")

    def press(self, chord: str) -> None:
        mods, key = parse_chord(chord)
        modkeys = [self._key(m) for m in mods]
        for m in modkeys:
            self._kb.press(m)
        try:
            k = self._key(key)
            self._kb.press(k)
            self._kb.release(k)
        finally:
            for m in reversed(modkeys):
                self._kb.release(m)

    def focused_title(self) -> str | None:
        if sys.platform == "win32":
            try:
                import ctypes
                user32 = ctypes.windll.user32  # type: ignore[attr-defined]
                hwnd = user32.GetForegroundWindow()
                n = user32.GetWindowTextLengthW(hwnd)
                buf = ctypes.create_unicode_buffer(n + 1)
                user32.GetWindowTextW(hwnd, buf, n + 1)
                return buf.value
            except Exception:
                return None
        return None


def make_backend(name: str) -> Backend:
    return {"dry-run": DryRunBackend, "pynput": PynputBackend, "xdotool": XdotoolBackend}[name]()


class Keymap:
    """Named actions -> key chords bound in the client, plus the focus rule."""

    def __init__(self, keys: dict[str, str], window_title: str = ""):
        for chord in keys.values():
            parse_chord(chord)
        self.keys = dict(keys)
        self.window_title = window_title

    def chord(self, action: str) -> str:
        try:
            return self.keys[action]
        except KeyError:
            raise InputError(f"no key bound for '{action}'; add it under [keymap]") from None


class InputDriver:
    def __init__(self, backend: Backend, keymap: Keymap):
        self.backend = backend
        self.keymap = keymap
        self.skipped: list[str] = []

    def presser(self, action: str) -> Callable[[], None]:
        chord = self.keymap.chord(action)

        def run() -> None:
            want = self.keymap.window_title
            if want:
                title = self.backend.focused_title()
                if title is not None and want.lower() not in title.lower():
                    self.skipped.append(action)
                    log.warning("game window not focused (%r); skipped %s", title, action)
                    return
            self.backend.press(chord)
        return run
