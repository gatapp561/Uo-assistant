"""World state built purely from decoded server packets."""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from ..protocol import packets as P


@dataclass
class Item:
    serial: int
    graphic: int = 0
    amount: int = 1
    hue: int = 0
    x: int = 0
    y: int = 0
    z: int = 0
    container: int = 0  # 0 = on the ground
    layer: int = 0


@dataclass
class Mobile:
    serial: int
    graphic: int = 0
    hue: int = 0
    x: int = 0
    y: int = 0
    z: int = 0
    direction: int = 0
    flags: int = 0
    notoriety: int = 0
    name: str = ""
    hits: int = 0
    hits_max: int = 0
    mana: int = 0
    mana_max: int = 0
    stam: int = 0
    stam_max: int = 0
    stats: dict[str, int] = field(default_factory=dict)

    @property
    def poisoned(self) -> bool:
        return bool(self.flags & 0x04)

    @property
    def war_mode(self) -> bool:
        return bool(self.flags & 0x40)


@dataclass
class JournalEntry:
    serial: int
    name: str
    text: str
    hue: int
    msg_type: int
    cliloc: int | None = None


class World:
    def __init__(self, journal_size: int = 500, cliloc=None):
        self.cliloc = cliloc  # optional uoassist.data.cliloc.Cliloc
        self.player_serial: int | None = None
        self.mobiles: dict[int, Mobile] = {}
        self.items: dict[int, Item] = {}
        self.journal: deque[JournalEntry] = deque(maxlen=journal_size)
        self.pending_target: P.TargetCursor | None = None
        self.last_container_opened: int | None = None

    # --- queries -------------------------------------------------------
    @property
    def player(self) -> Mobile | None:
        return self.mobiles.get(self.player_serial) if self.player_serial else None

    def contents(self, container: int, recursive: bool = False) -> list[Item]:
        direct = [i for i in self.items.values() if i.container == container]
        if not recursive:
            return direct
        out = list(direct)
        for it in direct:
            out.extend(self.contents(it.serial, True))
        return out

    def find_items(self, graphic: int, container: int | None = None,
                   hue: int | None = None) -> list[Item]:
        pool = self.contents(container, True) if container is not None else self.items.values()
        return [i for i in pool if i.graphic == graphic and (hue is None or i.hue == hue)]

    def count(self, graphic: int, container: int | None = None, hue: int | None = None) -> int:
        return sum(i.amount for i in self.find_items(graphic, container, hue))

    def backpack(self) -> Item | None:
        if self.player_serial is None:
            return None
        for i in self.items.values():
            if i.container == self.player_serial and i.layer == 0x15:
                return i
        return None

    def distance(self, a: Mobile | Item, b: Mobile | Item) -> int:
        return max(abs(a.x - b.x), abs(a.y - b.y))

    def mobiles_near(self, rng: int = 18) -> list[Mobile]:
        me = self.player
        if not me:
            return []
        return sorted((m for m in self.mobiles.values()
                       if m.serial != me.serial and self.distance(me, m) <= rng),
                      key=lambda m: self.distance(me, m))

    # --- updates -------------------------------------------------------
    def _mobile(self, serial: int) -> Mobile:
        m = self.mobiles.get(serial)
        if m is None:
            m = self.mobiles[serial] = Mobile(serial)
        return m

    def _item(self, serial: int) -> Item:
        it = self.items.get(serial)
        if it is None:
            it = self.items[serial] = Item(serial)
        return it

    def apply(self, ev: object) -> None:
        if isinstance(ev, P.LoginConfirm):
            self.player_serial = ev.serial
            m = self._mobile(ev.serial)
            m.graphic, m.x, m.y, m.z, m.direction = ev.graphic, ev.x, ev.y, ev.z, ev.direction
        elif isinstance(ev, P.MobileUpdate):
            m = self._mobile(ev.serial)
            m.graphic, m.x, m.y, m.z = ev.graphic, ev.x, ev.y, ev.z
            m.direction, m.hue, m.flags = ev.direction & 0x7, ev.hue, ev.flags
            if ev.notoriety is not None:
                m.notoriety = ev.notoriety
            if ev.pid == 0x78:
                for e in ev.equipment:
                    it = self._item(e.serial)
                    it.graphic, it.layer, it.hue, it.container, it.amount = (
                        e.graphic, e.layer, e.hue, ev.serial, 1)
        elif isinstance(ev, P.WorldItem):
            if ev.serial < 0x40000000:
                return  # mobile serials sit below 0x40000000; 0xF3 can describe them
            it = self._item(ev.serial)
            it.graphic, it.amount, it.x, it.y, it.z, it.hue = (
                ev.graphic, ev.amount, ev.x, ev.y, ev.z, ev.hue)
            it.container, it.layer = 0, 0
        elif isinstance(ev, P.DeleteObject):
            self._remove(ev.serial)
        elif isinstance(ev, P.EquipItem):
            it = self._item(ev.serial)
            it.graphic, it.layer, it.container, it.hue, it.amount = (
                ev.graphic, ev.layer, ev.container, ev.hue, 1)
        elif isinstance(ev, P.ContainedItem):
            self._contained(ev)
        elif isinstance(ev, P.ContainerContents):
            for c in ev.items:
                self._contained(c)
        elif isinstance(ev, P.OpenContainer):
            self.last_container_opened = ev.serial
        elif isinstance(ev, P.Status):
            m = self._mobile(ev.serial)
            m.name, m.hits, m.hits_max = ev.name, ev.hits, ev.hits_max
            if ev.stats:
                m.stats = dict(ev.stats)
                m.stam, m.stam_max = ev.stats["stam"], ev.stats["stam_max"]
                m.mana, m.mana_max = ev.stats["mana"], ev.stats["mana_max"]
        elif isinstance(ev, P.Vital):
            m = self._mobile(ev.serial)
            setattr(m, ev.kind, ev.current)
            setattr(m, ev.kind + "_max", ev.maximum)
        elif isinstance(ev, P.Speech):
            self.journal.append(JournalEntry(ev.serial, ev.name, ev.text, ev.hue, ev.msg_type))
        elif isinstance(ev, P.LocalizedMessage):
            text = (self.cliloc.format(ev.cliloc, ev.args) if self.cliloc
                    else f"#{ev.cliloc}" + (f" {ev.args}" if ev.args else ""))
            self.journal.append(JournalEntry(ev.serial, ev.name, ev.affix + text if ev.affix else text,
                                             ev.hue, ev.msg_type, ev.cliloc))
        elif isinstance(ev, P.TargetCursor):
            self.pending_target = None if ev.cursor_type == 3 else ev

    def _contained(self, c: P.ContainedItem) -> None:
        it = self._item(c.serial)
        it.graphic, it.amount, it.x, it.y, it.container, it.hue = (
            c.graphic, c.amount, c.x, c.y, c.container, c.hue)
        it.layer = 0

    def _remove(self, serial: int) -> None:
        self.mobiles.pop(serial, None)
        if self.items.pop(serial, None) is not None:
            for child in [i.serial for i in self.items.values() if i.container == serial]:
                self._remove(child)
