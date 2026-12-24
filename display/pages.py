# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How a page is made, found and drawn. The pages themselves are the files ``page_*.py``.

A page is a class with a name, a title and one method, :meth:`Page.blocks`, which turns
the :class:`~display.model.Model` into a column of :class:`Block`. This module lays the
column out, scrolls it, highlights the block that OK acts on and writes the key hint, so
a page never has to. ``@page`` registers it; :func:`discover` imports every ``page_*.py``
in this folder, so adding a page is adding a file (display/README.md shows one).

Drawing is a pure function: :func:`compose` takes a page, a model and a clock and returns
a picture, without any hardware. The same arguments always give the same picture.
"""
from __future__ import annotations

import importlib
import logging
import pkgutil
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Type

import display
from display import widgets as w
from display.gfx import BG, HEIGHT, WIDTH, Box, Canvas
from display.model import Model

log = logging.getLogger("sentinel.panel.pages")

GAP = 3                                     # between two blocks
SCROLL = 42                                 # pixels per press: three lines of text
MARGIN = 3                                  # left and right of a block
EDGE = 2                                    # the line under the title once a page is scrolled
HOLD_S = 1.5                                # how long OK is held where a hold is asked for


@dataclass(frozen=True)
class Clock:
    """The time to draw for: the wall clock (with a time zone) and a steady one."""
    now: datetime
    t: float = 0.0


@dataclass(frozen=True)
class Look:
    """How a block looks at this moment."""
    focused: bool = False                   # OK acts on it
    held: float = 0.0                       # share of the hold that is done, 0..1
    t: float = 0.0                          # for moving parts


@dataclass
class Block:
    """One part of a page, over its full width. ``paint(canvas, box, look)`` draws it.

    ``on_ok`` makes it a block that can be highlighted: it is called with the panel
    (:class:`display.app.App`) when OK is pressed, or with ``hold`` once OK has been held
    for 1.5 seconds. ``ok`` is the word for that in the key hint. ``about`` says what the
    hold agrees to, when that can change (the network a scan covers): a hold during which it
    changes does not count.

    ``rows``: where the block may be cut when it does not fit on the screen, in pixels from
    its top, between two of its lines (:func:`text_rows` for plain text)."""
    name: str
    height: int
    paint: Callable[[Canvas, Box, Look], None]
    on_ok: Optional[Callable] = None
    ok: str = ""
    hold: bool = False
    rows: Sequence[int] = ()
    about: str = ""

    @property
    def asks(self) -> Optional[Tuple[str, str]]:
        """What holding OK on it agrees to, None when there is nothing to hold."""
        return (self.name, self.about) if self.on_ok and self.hold else None


def text_rows(count: int, first: int = 13, step: int = 12) -> List[int]:
    """:attr:`Block.rows` for ``count`` lines of small text, ``step`` apart, the first with its
    baseline at ``first``."""
    return [first + step * i + 3 for i in range(count - 1)]


class Page:
    """Subclass, set the three values, implement :meth:`blocks`, decorate with ``@page``."""

    name = ""                               # unique, short, lower case
    title = ""                              # shown at the top
    icon = "shield"                         # beside its name in the menu
    order = 1000                            # LEFT and RIGHT go through the pages by this
    source = ""                             # the source in display/facts.py it cannot do without

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        """What the page shows, from top to bottom."""
        raise NotImplementedError

    def heading(self, c: Canvas, m: Model, clock: Clock, place: Optional[tuple]) -> None:
        w.title_bar(c, self.title, place=place)

    def moving(self, m: Model) -> float:
        """Pictures per second it needs right now; 0 when nothing on it moves."""
        return 0.0

    # What OK does while no row is highlighted, and the word for it. None: nothing.
    ok = ""
    on_ok: Optional[Callable] = None


PAGES: Dict[str, Type[Page]] = {}


def page(cls: Type[Page]) -> Type[Page]:
    if cls.name in PAGES and PAGES[cls.name].__module__ != cls.__module__:
        raise ValueError(f"two pages are called {cls.name!r}")
    PAGES[cls.name] = cls
    return cls


def discover() -> List[Page]:
    """Every page, in order. A file that fails to load costs its own page only."""
    for info in pkgutil.iter_modules(display.__path__):
        if not info.name.startswith("page_"):
            continue
        try:
            importlib.import_module(f"display.{info.name}")
        except Exception as e:  # noqa: BLE001 - the other pages still work
            log.error("the page file %s.py cannot be loaded (%s: %s)", info.name,
                      type(e).__name__, e)
    return [cls() for cls in sorted(PAGES.values(), key=lambda p: (p.order, p.name))]


# --------------------------------------------------------------------------- #
# layout: where the blocks are, what is in view, what is highlighted
# --------------------------------------------------------------------------- #
@dataclass
class View:
    """What the user has done on a page: the highlighted block and the scroll position."""
    focus: str = ""                         # "" = nothing in view that OK could act on
    offset: int = 0


@dataclass
class Layout:
    """The blocks one below the other. ``cuts`` are the places where the screen may begin or
    end: between two blocks, or between two rows of one. So no line of text is ever cut in
    half, wherever the page is scrolled to."""
    blocks: Sequence[Block]
    spots: List[Tuple[Block, int]] = field(default_factory=list)    # (block, top)
    cuts: List[int] = field(default_factory=list)
    height: int = 0
    window: int = w.BODY[3] - w.BODY[1]

    def __post_init__(self) -> None:
        self.cuts, bottom = [0], 0
        for block in self.blocks:
            top = bottom + GAP
            bottom = top + block.height
            self.spots.append((block, top))
            rows = block.rows
            if not rows and block.height > self.window:
                rows = range(SCROLL, block.height, SCROLL)          # anything rather than stuck
            self.cuts += [*(top + row for row in rows), bottom]
        self.height = bottom

    def end(self, offset: int) -> int:
        """Where the view that begins at ``offset`` ends: after the last whole row."""
        limit = offset + self.window - (EDGE if offset else 0)
        return max((cut for cut in self.cuts if offset < cut <= limit), default=limit)

    @property
    def last(self) -> int:
        """The first place to begin from which everything to the end is in view."""
        return next((cut for cut in self.cuts if self.end(cut) >= self.height), 0)

    def _in_view(self, block: Block, top: int, offset: int) -> bool:
        return top >= offset and top + block.height <= self.end(offset)

    def usable(self, offset: int) -> List[str]:
        """The names of the blocks OK could act on that are completely in view."""
        return [b.name for b, top in self.spots if b.on_ok and self._in_view(b, top, offset)]

    def clamp(self, offset: int) -> int:
        """The nearest place at or above ``offset`` where the view may begin."""
        limit = min(offset, self.last)
        return max((cut for cut in self.cuts if cut <= limit), default=0)

    def scrolled(self, offset: int, way: int) -> int:
        """One press further: about three lines, never past a row that was not shown yet."""
        if way > 0:
            limit = min(offset + SCROLL, self.end(offset))
            near = [cut for cut in self.cuts if offset < cut <= limit]
            return self.clamp(max(near) if near else self.end(offset))
        before = [cut for cut in self.cuts if cut < offset]
        return next((cut for cut in before if cut >= offset - SCROLL),
                    before[-1] if before else 0)

    def settle(self, view: View) -> None:
        """Make ``view`` fit what the page shows now: blocks come and go with the data."""
        view.offset = self.clamp(view.offset)
        for block, top in self.spots:
            if block.on_ok and block.name == view.focus:
                if self._in_view(block, top, view.offset):
                    return
                places = [cut for cut in self.cuts if self._in_view(block, top, cut)]
                if places:                  # scroll to the nearest one
                    view.offset = self.clamp(places[-1] if top < view.offset else places[0])
                    return
        usable = self.usable(view.offset)
        view.focus = usable[0] if usable else ""

    def move(self, view: View, way: int) -> None:
        """UP (-1) or DOWN (+1): highlight the next block OK can act on when it is in
        view, else scroll. So whatever is highlighted can always be seen."""
        self.settle(view)
        usable = self.usable(view.offset)
        if view.focus in usable:
            at = usable.index(view.focus) + way
            if 0 <= at < len(usable):
                view.focus = usable[at]
                return
        before = view.offset
        view.offset = self.scrolled(before, way)
        if view.offset == before:
            if view.focus not in usable and usable:
                view.focus = usable[0 if way < 0 else -1]
            return
        usable = self.usable(view.offset)
        if view.focus not in usable:
            view.focus = usable[0 if way > 0 else -1] if usable else ""

    def can(self, view: View, way: int) -> bool:
        """Would UP or DOWN change anything?"""
        trial = View(view.focus, view.offset)
        self.move(trial, way)
        return trial != view

    def focused(self, view: View) -> Optional[Block]:
        return next((b for b, _ in self.spots if b.on_ok and b.name == view.focus), None)


# --------------------------------------------------------------------------- #
# drawing
# --------------------------------------------------------------------------- #
@dataclass
class Frame:
    """A finished picture, the canvases it was put together from (for the tests), and what
    its highlighted row asks (:attr:`Block.asks`)."""
    img: object
    canvases: List[Canvas] = field(default_factory=list)
    asks: Optional[Tuple[str, str]] = None


def hints_for(layout: Layout, view: View, *, back: bool = False,
              ok: str = "") -> List[Tuple[str, str]]:
    """What the keys do now, the most important one first. ``back``: LEFT goes back, as on a
    sheet. ``ok``: what OK does while no row is highlighted."""
    block = layout.focused(view)
    hints = [(("hold OK" if block.hold else "OK"), block.ok)] if block and block.ok else \
        [("OK", ok)] if ok and not block else []
    hints.append(("l", "back") if back else ("lr", "page"))
    ways = ("u" if layout.can(view, -1) else "") + ("d" if layout.can(view, 1) else "")
    return hints + ([(ways, "more")] if ways else [])


NO_BUTTONS = "Buttons not available"


def bottom_line(c: Canvas, m: Model, hints: Sequence[Tuple[str, str]]) -> None:
    """What the keys do; or that there are none, or that nobody has said yet which is which."""
    if not m.buttons:
        w.key_hint(c, (), note=NO_BUTTONS)
    elif m.needs_setup:
        c.rect((0, HEIGHT - w.HINT_H, WIDTH, HEIGHT), fill=w.CYAN)
        c.text(1, HEIGHT - 3, "Press: page. Hold: set up" if m.setup_left else
               "Press any button to set up", width=WIDTH - 2, size=10, colour=BG, align="center")
    else:
        w.key_hint(c, hints)


def compose(page: Page, m: Model, clock: Clock, view: Optional[View] = None, *,
            place: Optional[tuple] = None, held: float = 0.0) -> Frame:
    """The picture of ``page`` for this model at this time. ``place``: (index, count) among
    the pages. ``held``: how much of holding OK is done."""
    view = view if view is not None else View()
    layout = Layout(page.blocks(m, clock))
    layout.settle(view)
    c = Canvas()
    column = scroll_window(c, layout, view.offset, lambda block: Look(
        bool(block.on_ok) and block.name == view.focus,
        held if block.on_ok and block.name == view.focus else 0.0, clock.t))
    page.heading(c, m, clock, place)
    bottom_line(c, m, hints_for(layout, view, ok=page.ok))
    block = layout.focused(view)
    return Frame(c.img, [c, column], block.asks if block else None)


def scroll_window(c: Canvas, layout: Layout, offset: int,
                  look: Callable[[Block], Look]) -> Canvas:
    """Draw the part of the column that is in view, whole rows only, and the scroll bar.
    Returns the canvas the column was drawn on."""
    end = layout.end(offset)
    column = Canvas(WIDTH, max(layout.height, layout.window), BG)
    for block, top in layout.spots:
        if top + block.height > offset and top < end:
            block.paint(column, (MARGIN, top, WIDTH - MARGIN, top + block.height), look(block))
    c.img.paste(column.img.crop((0, offset, WIDTH, end)),
                (0, w.BODY[1] + (EDGE if offset else 0)))
    w.scroll_marks(c, offset, end - offset, layout.height)
    return column
