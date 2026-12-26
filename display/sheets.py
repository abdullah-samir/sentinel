# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Sheets: what opens when OK is pressed on a row. A sheet lies over the page, is made of the
same blocks, and can open another one; LEFT goes back by one, LEFT held goes to System.

Subclass :class:`Sheet`, set ``title``, implement ``blocks`` as on a page. What it shows comes
from the model that ``blocks`` is given, so it keeps up while it is open.
"""
from __future__ import annotations

from typing import Callable, List, Optional, Sequence, Tuple

from display import parts
from display import widgets as w
from display.gfx import CYAN, MUTED, OK, WIDTH, Canvas
from display.model import Model
from display.overlays import Overlay
from display.pages import (Block, Clock, Frame, Layout, Look, View, hints_for, scroll_window)


class Sheet(Overlay):
    title = ""
    shows = ""                              # the page whose data it shows, for facts.look_at;
                                            # "" = that of the page below it

    def __init__(self) -> None:
        self.view = View()
        self._drawn = ("", 0)               # highlight and place as the last picture had them
        self._used = False                  # has somebody moved them, or pressed OK?

    def awake(self, m: Model) -> bool:
        """Must the screen stay on while this is open, although nobody presses a key?"""
        return False

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        raise NotImplementedError

    def draw(self, m: Model, clock: Clock, held: float) -> Frame:
        layout = Layout(self.blocks(m, clock))
        self._settle(layout)
        c, focus = Canvas(), self.view.focus
        column = scroll_window(c, layout, self.view.offset, lambda block: Look(
            bool(block.on_ok) and block.name == focus,
            held if block.on_ok and block.name == focus else 0.0, clock.t))
        w.arrow(c, 4, 4, "left", CYAN, size=9)
        # other alphabets and emoji, in a network's name for example, reach higher
        c.text(13, 13, self.title, width=WIDTH - 17, face="title",
               size=13 if self.title.isascii() else 12)
        w.key_hint(c, hints_for(layout, self.view, back=True))
        block = layout.focused(self.view)
        return Frame(c.img, [c, column], block.asks if block else None)

    def _settle(self, layout: Layout) -> None:
        """As on a page. But who has only read so far reads on from the top when a text comes in
        above: the screen does not follow a highlight that nobody has chosen. It never jumps to
        another row by itself."""
        view = self.view
        self._used = self._used or (view.focus, view.offset) != self._drawn
        layout.settle(view)
        if view.offset and not self._used and not layout.usable(0):
            view.focus, view.offset = "", 0
            layout.settle(view)
        self._drawn = (view.focus, view.offset)

    def press(self, app, key: str, at: float) -> None:
        self._used = True
        if key == "left":
            app.close()
        elif key in ("up", "down"):
            app.act(key)
        elif app.fresh(at):                 # not the second half of the press that opened it
            app.act("ok" if key == "ok" else "right")


class Choice(Sheet):
    """One of several values. The present one has a tick and is highlighted first. OK takes
    the highlighted one and goes back; LEFT changes nothing."""

    def __init__(self, title: str, options: Sequence[Tuple[object, str, str]], now: object,
                 pick: Callable, note: str = "") -> None:
        """``options``: (value, name, a line about it). ``pick(app, value)``."""
        super().__init__()
        self.title, self.options, self.now, self.pick, self.note = title, options, now, pick, note
        at = next((i for i, (value, _, _) in enumerate(options) if value == now), 0)
        self.view.focus = f"option{at}"

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        out = [self._option(i, *option) for i, option in enumerate(self.options)]
        return out + ([parts.text("note", self.note)] if self.note else [])

    def _option(self, i: int, value: object, name: str, about: str) -> Block:
        chosen = value == self.now

        def take(app) -> None:
            app.close()
            self.pick(app, value)
        return option(f"option{i}", name, about, chosen, take)


def option(name: str, title: str, about: str, chosen: bool, take: Callable) -> Block:
    """A row of a :class:`Choice`: a ring, full when it is the present value."""
    lines = parts.wrap(about, w.INNER - 15, "text", 10) if about else ()

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        back = w.card(c, box, focused=look.focused)
        colour = OK if chosen else CYAN if look.focused else MUTED
        c.smooth((x0 + 6, y0 + 5, x0 + 16, y0 + 15), lambda d, s: (
            d.ellipse([0, 0, 10 * s - 1, 10 * s - 1], outline=255, width=round(1.4 * s)),
            chosen and d.ellipse([3 * s, 3 * s, 7 * s - 1, 7 * s - 1], fill=255)), colour, back)
        c.text(x0 + 21, y0 + 14, title, width=x1 - x0 - 27, face="strong", size=12)
        c.lines(x0 + 21, y0 + 26, lines, width=x1 - x0 - 27, step=12, size=10, colour=parts.DIM)
    return Block(name, 20 + 12 * len(lines), paint, on_ok=take, ok="choose")


class Menu(Sheet):
    """Every other page by its name: with more than a few of them, turning them is slow."""

    title = "All pages"

    def __init__(self, pages: Sequence, here: str = "") -> None:
        """``here``: the page it is opened from, which LEFT leads back to."""
        super().__init__()
        self.pages = [p for p in pages if p.name != here]

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        return [parts.row(p.name, p.title, icon=p.icon, ok="open",
                          on_ok=lambda app, name=p.name: app.show_page(name))
                for p in self.pages]


class Text(Sheet):
    """A sheet that is only for reading: ``blocks`` made once, or by a function of the model."""

    def __init__(self, title: str, blocks: Callable[[Model, Clock], Sequence[Block]],
                 moving: float = 0.0, shows: Optional[str] = None) -> None:
        super().__init__()
        self.title, self._blocks, self.moving, self.shows = title, blocks, moving, shows or ""

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        return list(self._blocks(m, clock))
