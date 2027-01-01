# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What a radio feature is made of. Each one is a file ``part_<key>.py`` in this folder::

    @part
    class FindPart(Part):
        key, title, order = "find", "Find it", 40

        def view(self, now):
            return self.missing() or {"state": "ok", ...}

``self.missing(addition=True)`` is only for a feature that can do nothing at all without the
addition: it hides everything else. One that has a working half without it stays "ok" and
says in its own rows what is missing.

The engine calls everything on one thread, so a part needs no locks, and must be quick: a
program or a big file goes through ``self.box.job``. If a part raises, only that part stops,
shows it, and is tried again a minute later.
"""
from __future__ import annotations

import importlib
import logging
import pkgutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple, Type

if TYPE_CHECKING:
    from core.radio.engine import Box

log = logging.getLogger("sentinel.radio")

STATES = ("ok", "learning", "waiting", "off", "not_installed", "unavailable", "error")
LEVELS = ("good", "note", "warn", "bad", "none")
HEADLINE_MAX = 34                          # letters; more does not fit on the panel
CLOCK_SET = "/run/systemd/timesync/synchronized"       # there once the time of day is right
NO_BOARD = "Plug the sensor board into a USB port of the Pi. It starts by itself then."
SILENT = "The sensor board says nothing. Unplug it and plug it in again."


@dataclass(frozen=True)
class Answer:
    """What came of a request. ``words``: one sentence for the person who asked; always
    there when it was refused."""
    ok: bool
    words: str = ""
    data: Dict[str, Any] = field(default_factory=dict)


class Part:
    key = ""                               # one of core.radio.KEYS, and the file's name
    title = ""
    order = 1000
    # Whose lines it gets: "2.4" is the sensor board, "5" the stick for 5 GHz. A part that names
    # both asks ``self.box.ear`` for each line whose it is.
    ears: Tuple[str, ...] = ("2.4",)

    def __init__(self, box: "Box") -> None:
        self.box = box

    def start(self) -> None:
        """Once, before anything else: read what was stored."""

    def frame(self, f: dict, at: float) -> None:
        """A line of the board has arrived at ``at`` (epoch). If it is one of the addition's,
        ``self.box.said`` is what ``protocol.parse`` made of it (else None): do not parse it
        again, every part gets the same line. Those of the ear for 5 GHz come as
        ``{"t": "far"}``."""

    def tick(self, now: float) -> None:
        """Four times a second."""

    def act(self, verb: str, args: dict, by: str) -> Answer:
        """Somebody asks for something. ``args`` come from outside: check them."""
        return Answer(False, "This cannot be done here.")

    def view(self, now: float) -> dict:
        """What everybody sees, about once a second. Plain JSON; see :func:`complete`."""
        raise NotImplementedError

    def pulse(self, now: float) -> Optional[dict]:
        """Quickly changing values, only asked for while somebody looks at this part."""
        return None

    def clock_moved(self, seconds: float) -> None:
        """The time of day was set forward or back by so much. A Pi has no clock of its own and
        jumps by minutes after a start. Durations are measured with ``self.box.mono()``."""

    def calm(self) -> None:
        """This part has just raised and is left alone for a minute: end what it had going
        (pings, a tracked address, a borrowed adapter)."""

    def stop(self) -> None:
        """The engine ends: store what must not be lost. Quick."""

    # --- for the views ------------------------------------------------------
    def missing(self, addition: bool = False) -> Optional[dict]:
        """A complete view that says what is in the way, None when the board can be heard
        (and, if asked for, has the addition). The same words in every feature."""
        board = self.box.board
        if not board.open:
            return self.short("unavailable", board.why or NO_BOARD, "No sensor board")
        if not board.talking:
            return self.short("unavailable", SILENT, "The board is silent")
        if addition and board.fault:
            return self.short("unavailable", board.fault, "Addition switched off")
        if addition and board.other_version:
            return self.short("not_installed", "The radio addition on the board belongs to "
                              "another version of Sentinel. Install it again.",
                              "Another version", "note")
        if addition and board.addition is None:
            if board.fresh:                # it reports itself every 30 seconds
                return self.short("waiting", "The board was just connected.", "Waiting", "none")
            return self.short("not_installed", "Needs the radio addition on the board.",
                              "Addition not installed", "none")
        return None

    def short(self, state: str, why: str, headline: str, level: str = "warn", **more) -> dict:
        return {"state": state, "why": why, "headline": headline, "level": level,
                "at": self.box.now(), **more}


def complete(view: Any, now: float) -> dict:
    """The view with the fields that every reader counts on, whatever the part returned."""
    view = dict(view) if isinstance(view, dict) else {"state": "error"}
    if view.get("state") not in STATES:
        view["state"] = "error"
    if view.get("level") not in LEVELS:
        view["level"] = "warn" if view["state"] in ("error", "unavailable") else "none"
    view["why"] = str(view.get("why") or "") or (
        "" if view["state"] == "ok" else "No reason was given.")
    view["headline"] = str(view.get("headline") or "") or {
        "ok": "Working", "learning": "Learning", "waiting": "Waiting", "off": "Switched off",
        "not_installed": "Addition not installed", "unavailable": "Not available",
        "error": "Not working"}[view["state"]]
    view.setdefault("at", now)
    return view


PARTS: Dict[str, Type[Part]] = {}


def part(cls: Type[Part]) -> Type[Part]:
    if not cls.key or not cls.title:
        raise ValueError(f"{cls.__name__} needs a key and a title")
    if cls.key in PARTS and PARTS[cls.key].__module__ != cls.__module__:
        raise ValueError(f"two parts are called {cls.key!r}")
    PARTS[cls.key] = cls
    return cls


def discover() -> List[Type[Part]]:
    """Every part, in order. A file that cannot be loaded costs its own feature only."""
    for info in pkgutil.iter_modules([str(Path(__file__).parent)]):
        if info.name.startswith("part_"):
            try:
                importlib.import_module(f"core.radio.{info.name}")
            except Exception as e:  # noqa: BLE001 - the other features still work
                log.error("the radio feature %s.py cannot be loaded (%s: %s)", info.name,
                          type(e).__name__, e)
    return sorted(PARTS.values(), key=lambda p: (p.order, p.key))
