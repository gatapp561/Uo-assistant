"""Desktop window (PySide6): live status, supplies, journal, agents, scripts.

The engine runs its asyncio loop on a background thread; the window reads the
world model on a timer and sends commands to the loop thread-safely. The
window is an ordinary desktop window and never touches the game client.
"""
from __future__ import annotations

import asyncio
import threading
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (QApplication, QCheckBox, QFileDialog, QGridLayout, QGroupBox,
                               QHBoxLayout, QLabel, QListWidget, QMainWindow, QProgressBar,
                               QPushButton, QPlainTextEdit, QVBoxLayout, QWidget)

from ..engine.features import Feature


class MainWindow(QMainWindow):
    def __init__(self, session, loop: asyncio.AbstractEventLoop | None = None):
        super().__init__()
        self.s = session
        self.loop = loop
        self.setWindowTitle(f"UO Assistant - {session.profile.name}")
        self.resize(720, 560)
        self._journal_seen = 0

        root = QWidget()
        layout = QVBoxLayout(root)

        top = QHBoxLayout()
        status = QGroupBox("Character")
        g = QGridLayout(status)
        self.name = QLabel("waiting for login...")
        g.addWidget(self.name, 0, 0, 1, 2)
        self.bars: dict[str, QProgressBar] = {}
        for row, (key, label) in enumerate([("hits", "Hits"), ("mana", "Mana"), ("stam", "Stamina")], 1):
            g.addWidget(QLabel(label), row, 0)
            bar = QProgressBar()
            bar.setFormat("%v / %m")
            self.bars[key] = bar
            g.addWidget(bar, row, 1)
        self.where = QLabel("")
        g.addWidget(self.where, 4, 0, 1, 2)
        top.addWidget(status, 2)

        side = QGroupBox("Supplies and rules")
        sv = QVBoxLayout(side)
        self.supplies = QListWidget()
        sv.addWidget(self.supplies)
        self.rules = QLabel("")
        self.rules.setWordWrap(True)
        sv.addWidget(self.rules)
        top.addWidget(side, 1)
        layout.addLayout(top)

        mid = QHBoxLayout()
        agents_box = QGroupBox("Agents")
        av = QVBoxLayout(agents_box)
        self.agent_boxes: list[tuple[QCheckBox, object]] = []
        for a in getattr(session, "agents", []):
            cb = QCheckBox(a.name)
            cb.setChecked(a.enabled)
            cb.toggled.connect(lambda on, a=a: setattr(a, "enabled", on))
            av.addWidget(cb)
            self.agent_boxes.append((cb, a))
        if not self.agent_boxes:
            av.addWidget(QLabel("none configured (--agents)"))
        av.addStretch(1)
        mid.addWidget(agents_box, 1)

        scripts = QGroupBox("Scripts")
        sl = QVBoxLayout(scripts)
        self.run_btn = QPushButton("Run script...")
        self.run_btn.clicked.connect(self._pick_script)
        self.stop_btn = QPushButton("Stop scripts")
        self.stop_btn.clicked.connect(self._stop_scripts)
        self.script_state = QLabel("idle")
        for w in (self.run_btn, self.stop_btn, self.script_state):
            sl.addWidget(w)
        sl.addStretch(1)
        mid.addWidget(scripts, 1)
        layout.addLayout(mid)

        jbox = QGroupBox("Journal")
        jl = QVBoxLayout(jbox)
        self.journal = QPlainTextEdit()
        self.journal.setReadOnly(True)
        self.journal.setMaximumBlockCount(500)
        jl.addWidget(self.journal)
        layout.addWidget(jbox, 2)

        self.setCentralWidget(root)
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(250)
        self.refresh()

    # ---- periodic read of the world model --------------------------------
    def refresh(self) -> None:
        w = self.s.world
        me = w.player
        if me:
            self.name.setText(f"<b>{me.name or hex(me.serial)}</b>" + ("  (poisoned)" if me.poisoned else ""))
            for key, bar in self.bars.items():
                cur, mx = getattr(me, key), getattr(me, key + "_max")
                bar.setMaximum(max(1, mx))
                bar.setValue(min(cur, max(1, mx)))
            self.where.setText(f"{me.x}, {me.y}, {me.z}   nearby: {len(w.mobiles_near(12))}")
        self.supplies.clear()
        for a in getattr(self.s, "agents", []):
            for label, n in getattr(a, "counts", {}).items():
                self.supplies.addItem(f"{label}: {n}")
        off = sorted(f.value for f in Feature if not self.s.gate.allowed(f))
        self.rules.setText("Disabled by shard: " + (", ".join(off) if off else "nothing"))
        for cb, a in self.agent_boxes:
            cb.setEnabled(self.s.gate.allowed(a.feature))
        entries = list(w.journal)
        if len(entries) < self._journal_seen:
            self._journal_seen = 0
        for e in entries[self._journal_seen:]:
            who = f"{e.name}: " if e.name and e.name != "System" else ""
            self.journal.appendPlainText(who + e.text)
        self._journal_seen = len(entries)
        tasks = getattr(self.s, "script_tasks", [])
        running = sum(1 for t in tasks if not t.done())
        self.script_state.setText(f"{running} running" if running else "idle")

    # ---- commands sent to the engine loop ---------------------------------
    def _pick_script(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Run script", str(Path.cwd()), "Python (*.py)")
        if path:
            self.run_script(path)

    def run_script(self, path: str) -> None:
        if self.loop is None:
            return
        from ..scripting.api import run_script

        def start() -> None:
            self.s.script_tasks.append(asyncio.ensure_future(run_script(path, self.s)))
        self.loop.call_soon_threadsafe(start)

    def _stop_scripts(self) -> None:
        if self.loop is None:
            return

        def stop() -> None:
            for t in self.s.script_tasks:
                t.cancel()
        self.loop.call_soon_threadsafe(stop)


def run_ui(start_engine) -> int:
    """start_engine(on_ready) runs the engine (blocking) and calls on_ready(session, loop)."""
    app = QApplication.instance() or QApplication([])
    ready: dict = {}
    event = threading.Event()

    def on_ready(session, loop) -> None:
        ready["s"], ready["loop"] = session, loop
        event.set()

    t = threading.Thread(target=start_engine, args=(on_ready,), daemon=True)
    t.start()
    if not event.wait(30):
        raise RuntimeError("engine did not start")
    win = MainWindow(ready["s"], ready["loop"])
    win.show()
    return app.exec()
