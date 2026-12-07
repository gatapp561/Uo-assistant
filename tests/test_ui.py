import os

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication  # noqa: E402

from uoassist.engine.agents import CounterAgent, HealAgent  # noqa: E402
from uoassist.engine.features import Feature  # noqa: E402
from uoassist.engine.session import PassiveTransport, Session  # noqa: E402

from helpers import login_confirm, profile, status  # noqa: E402


def test_window_shows_world_and_rules():
    app = QApplication.instance() or QApplication([])
    s = Session(profile(disabled={Feature.AUTO_BANDAGE}), PassiveTransport())
    counter = CounterAgent(graphics={"bandages": 0x0E21})
    counter.counts = {"bandages": 12}
    s.agents = [HealAgent(), counter]
    s.script_tasks = []
    for p in (login_confirm(serial=0x10), status(0x10, "Windowed", 30, 100)):
        s.on_server_packet(p)
    from uoassist.world.model import JournalEntry
    s.world.journal.append(JournalEntry(0, "System", "hello", 0, 0))
    from uoassist.ui.app import MainWindow
    w = MainWindow(s)
    w.refresh()
    assert "Windowed" in w.name.text()
    assert w.bars["hits"].value() == 30 and w.bars["hits"].maximum() == 100
    assert "auto_bandage" in w.rules.text()
    assert w.supplies.item(0).text() == "bandages: 12"
    assert "hello" in w.journal.toPlainText()
    heal_box = w.agent_boxes[0][0]
    assert not heal_box.isEnabled()  # shard disabled auto_bandage
    w.agent_boxes[1][0].setChecked(False)
    assert counter.enabled is False
    w.close()
    app.processEvents()
