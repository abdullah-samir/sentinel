# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The radio features on the panel. The page "Radio" has a row for each one, and OK opens its
sheet. A feature is a file ``display/radio_<key>.py`` with one class::

    @radio_part
    class FindPanel(RadioPart):
        key, icon, order = "find", "target", 40

        def blocks(self, v, m, clock):
            return [parts.text("word", v.get("word", ""))]

``v`` is what the engine shows of the feature (core/radio), {} before the first look. While the
sheet is open the data is read four times a second, and ``m.radio.pulse(key)`` has the quick
values. What a key press changes goes through :meth:`RadioPart.ask`: it runs beside the
drawing, and a refusal opens a message.
"""
from __future__ import annotations

import importlib
import logging
import pkgutil
from dataclasses import replace
from typing import Callable, Dict, List, Optional, Type

import display
from core.radio import client
from core.radio.parts import Answer
from display import overlays, parts
from display import widgets as w
from display.gfx import CYAN, DANGER, DIM, INK, MUTED, OK, WARN, Canvas, Colour, wrap
from display.model import Model
from display.pages import Block, Clock, Look
from display.sheets import Sheet

log = logging.getLogger("sentinel.panel.radio")

COLOURS: Dict[str, Colour] = {"good": OK, "note": CYAN, "warn": WARN, "bad": DANGER,
                             "none": MUTED}


def colour(level: object) -> Colour:
    return COLOURS.get(str(level), MUTED)


class RadioPart:
    key = ""                                # one of core.radio.KEYS
    title = ""                              # on its sheet
    short = ""                              # on the page "Radio": 13 letters at most; "" = title
    icon = "radar"
    order = 1000

    def blocks(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        """The sheet, from top to bottom. Quick: it is drawn on the panel's thread."""
        raise NotImplementedError

    def row(self, v: dict, m: Model) -> Block:
        """Its card on the page "Radio": the name, and the headline over the whole width."""
        level = str(v.get("level"))
        lines = wrap(str(v.get("headline") or "Waiting"), w.INNER - 9, "text", 10)[:2]

        def paint(c: Canvas, box, look: Look) -> None:
            x0, y0, x1, y1 = box
            back = w.card(c, box, focused=look.focused)
            w.icon(c, self.icon, x0 + 5, y0 + 4, colour(level), back, size=11)
            c.text(x0 + 21, y0 + 13, self.short or self.title, width=w.INNER - 26, size=11,
                   face="strong", colour=INK)
            c.lines(x0 + w.PAD, y0 + 26, lines, width=w.INNER - 9, step=12, size=10,
                    colour=colour(level) if level in ("warn", "bad") else DIM)
            w.arrow(c, x1 - 10, (y0 + y1) // 2 - 4, "right", CYAN if look.focused else MUTED,
                    size=7)
        return Block(self.key, 18 + 12 * len(lines), paint, on_ok=self.open, ok="open")

    def moving(self, v: dict, m: Model) -> float:
        """Pictures a second that it needs besides those for new data."""
        return 0.0

    def press(self, app, name: str) -> bool:
        """A key was pressed on the sheet. True: it was used here, and does nothing else."""
        return False

    def awake(self, v: dict) -> bool:
        """Must the screen stay on although nobody presses a key? While somebody walks around
        with the box, for example."""
        return False

    # --- for the features -----------------------------------------------------
    def open(self, app) -> None:
        app.open(RadioSheet(self))

    def ask(self, app, verb: str, done: Optional[Callable] = None, *, silent: bool = False,
            **args) -> bool:
        """Ask the engine; ``done(app, answer)`` follows on the panel's thread. A refusal is
        shown unless ``silent``. False when the panel is busy or read-only; ``silent`` says
        nothing then either."""
        def ended(a: object) -> None:
            a = a if isinstance(a, Answer) else Answer(False, "That did not work.")
            if not a.ok and not silent:
                app.tell(overlays.Message(self.title, (a.words or "That did not work.",)))
            if done is not None:
                done(app, a)
        if app.readonly:
            if not silent:
                app.tell(overlays.Message(self.title, ("This panel is set to read-only.",)))
            return False
        if app.do(f"radio {verb}", lambda: client.ask(app.config, self.key, verb, args,
                                                      "panel"), ended):
            return True
        if not silent:
            app.tell(overlays.Message(self.title, ("One moment. The panel is still busy with the "
                                                   "last request.",)))
        return False

    def trouble(self, v: dict) -> List[Block]:
        """Why it does not work now, or only half, as a block; [] when all is well."""
        if not v.get("why"):
            return []
        level = str(v.get("level"))
        return [parts.text("why", str(v["why"]), sign="warning" if level in ("warn", "bad")
                           else "clock" if v["state"] in ("waiting", "learning") else "",
                           colour=colour(level), edge=level in ("warn", "bad"))]


class RadioSheet(Sheet):
    """Shows one feature. What moves comes from the engine's quick values."""

    def __init__(self, part: RadioPart) -> None:
        super().__init__()
        self.part, self.title = part, part.title
        self.shows = f"radio-{part.key}"
        self._whole: dict = {}

    def _seen(self, m: Model) -> dict:
        """What the feature shows. Right after a message or another sheet lay over this one
        only the headlines are there: as long as they say the same, the last whole view is
        still right, and nothing jumps."""
        v = m.radio.part(self.part.key)
        if "at" in v:
            self._whole = v
        elif v and self._whole and all(v.get(f) == self._whole.get(f)
                                       for f in ("state", "why", "headline", "level")):
            return self._whole
        return v

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        v = self._seen(m)
        if not v:
            return [parts.waiting()]
        try:
            return self.part.blocks(v, m, clock)
        except Exception:  # noqa: BLE001 - odd data must not cost the panel its sheet
            log.exception("the sheet of %s cannot be drawn", self.part.key)
            return [parts.warning("broken", "This cannot be shown right now.")]

    def draw(self, m: Model, clock: Clock, held: float):
        self.moving = min(4.0, self.part.moving(self._seen(m), m))
        return super().draw(m, clock, held)

    def awake(self, m: Model) -> bool:
        return self.part.awake(self._seen(m))

    def press(self, app, key: str, at: float) -> None:
        if not app.fresh(at) and key == "ok":
            return                              # the second half of the press that opened it
        if not self.part.press(app, key):
            super().press(app, key, at)


RADIO: Dict[str, RadioPart] = {}


def radio_part(cls: Type[RadioPart]) -> Type[RadioPart]:
    if cls.key in RADIO and type(RADIO[cls.key]).__module__ != cls.__module__:
        raise ValueError(f"two radio features are called {cls.key!r}")
    RADIO[cls.key] = cls()
    return cls


def discover() -> List[RadioPart]:
    """Every feature that has a file here, in order. A broken file costs only itself."""
    for info in pkgutil.iter_modules(display.__path__):
        if info.name.startswith("radio_") and info.name != "radio_parts":
            try:
                importlib.import_module(f"display.{info.name}")
            except Exception as e:  # noqa: BLE001 - the others still work
                log.error("the file %s.py cannot be loaded (%s: %s)", info.name,
                          type(e).__name__, e)
    return sorted(RADIO.values(), key=lambda p: (p.order, p.key))


# --------------------------------------------------------------------------- #
# a feature on the other pages
# --------------------------------------------------------------------------- #
def card(key: str, m: Model) -> List[Block]:
    """The card of a feature as on the page "Radio", so that the words are the same everywhere.
    Nothing while no engine runs: then a page looks as it did without the radio features."""
    part, view = RADIO.get(key), m.radio.part(key)
    if part is None or not view or not m.radio.fresh:
        return []
    return [replace(part.row(view, m), name=f"radio-{key}")]


def open_part(app, key: str) -> None:
    """Open the sheet of a feature, from wherever one is. LEFT leads back there."""
    if key in RADIO:
        RADIO[key].open(app)


def find(key: object, m: Model, door: bool = False) -> List[Block]:
    """The row that leads to Find it, when that is there and can look for this device."""
    if "find" not in RADIO:
        return []
    from display.radio_find import find_row     # a feature: it is there, or RADIO had none
    return find_row(str(key or ""), m, door=door)


def level_bar(name: str, share: Optional[float], label: str, level: str) -> Block:
    """One large bar with a word below it: how warm, how well heard. ``share`` None: unknown."""
    def paint(c: Canvas, box, look: Look) -> None:
        w.card(c, box)
        x0, y0, x1, _ = box
        w.bar(c, (x0 + 8, y0 + 9, x1 - 8, y0 + 25), min(1.0, max(0.0, share or 0.0)),
              colour(level))
        c.text(x0 + 8, y0 + 44, label, width=x1 - x0 - 16, face="strong", size=15,
               align="center")
    return Block(name, 54, paint)
