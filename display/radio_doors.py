# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Side doors on the panel: hotspots of the owner's own devices, and the way to each of them.

The sentences about a door come with the view, ready-made (core/radio/doors_words.py), so the
panel, the dashboard and the report say the same. Here is what a small screen adds: two short
lines for a row, ages that count on, and what can be done from here: listen again, scan the
network, find the device.
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import List, Optional, Sequence, Tuple

from core.radio import doors_words
from core.radio.words import signal_word
from display import parts, scan_setup
from display import widgets as w
from display.gfx import DANGER, DIM, INK, MUTED, NBSP, OK, WARN, Canvas, Colour, wrap
from display.model import Model
from display.pages import Block, Clock, Look, text_rows
from display.pi_sheets import values
from display.radio_parts import RADIO, RadioPart, radio_part
from display.report_sheets import below, striped
from display.sheets import Sheet
from display.words import ago, first_clause, moment

DOORS, EARLIER = 8, 5                       # as many rows at most
# Not cyan for a note: on this screen a cyan edge says "highlighted".
COLOURS = {"bad": DANGER, "warn": WARN, "note": DIM}
LOUD = ("bad", "warn")                      # these colour the edge of a card as well
# The engine says this for some seconds after its start: there is no result to show yet.
READING = doors_words.picture([], None, 0, ready=False, now=0.0)["why"]


@radio_part
class DoorsPanel(RadioPart):
    key, title, order = "doors", "Side doors", 60
    icon = "door" if "door" in w.ICONS else "wifi"

    def __init__(self) -> None:
        self._last: dict = {}

    def whole(self, v: dict) -> dict:
        """The view with all its fields, {} while it is not there yet. They are only read while
        a sheet of the radio features is open, so for a moment after another one was on the
        screen there are just the headline and its neighbours. The last whole view stands in
        when it says the same: nothing flickers, and the highlight stays where it was."""
        if "at" in v:
            self._last = v
            return v
        same = all(self._last.get(field) == value for field, value in v.items())
        return self._last if v and same else {}

    def instead(self, v: dict) -> List[Block]:
        """What stands in the place of the doors: nothing was read yet, or the engine or this
        feature is down. [] when there is something to show."""
        if self.moving(v):
            return [parts.waiting()]
        return self.trouble(v) if v["state"] == "error" or "doors" not in v else []

    def moving(self, v: dict, m: Optional[Model] = None) -> float:
        v = self.whole(v)
        return 0.0 if v and v["why"] != READING else 4.0        # the dots of "Reading"

    def blocks(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        v = self.whole(v)
        if instead := self.instead(v):
            return instead
        doors, checked = v["doors"], v["checked"] or {}
        out = [_burst(v)] if v["burst"] else []
        if doors and v["why"]:                      # the last scan was deaf, or not at home
            out.append(parts.text("why", v["why"], sign="warning", colour=WARN, edge=True))
        elif doors and checked.get("problem"):
            out.append(_card("problem", "The last scan could not listen:",
                             [(f"{first_clause(checked['problem']) or 'no reason given'}.", DIM)],
                             "warning", WARN))
        out += self._rows(doors, DOORS, clock)
        question = [parts.text("point", doors_words.question(v["unknown_point"]["count"])
                               + " Answer it in the dashboard, page Radio.", sign="wifi")] \
            if v["unknown_point"] else []
        if not out:                             # then the question is the headline
            out, question = [*question, _nothing(v, clock)], []
        if not m.readonly:
            out += _next(v, bool(v["scanning"] or m.running))
        if v["earlier"]:
            first, *others = self._rows(v["earlier"], EARLIER, clock, old=True)
            out += [below(first.name, "Earlier", first), *others]
        return [*out, *question, parts.text("between", _tied(v["live"]["words"]), sign="broadcast")]

    def _rows(self, doors: Sequence[dict], limit: int, clock: Clock,
              old: bool = False) -> List[Block]:
        out = [_row(d, clock, old, lambda app, d=d: app.open(DoorSheet(self, d)))
               for d in doors[:limit]]
        if len(doors) > limit:
            out.append(parts.text("more earlier" if old else "more",
                                  f"{len(doors) - limit} more in the dashboard"))
        return out


# --------------------------------------------------------------------------- #
# the list
# --------------------------------------------------------------------------- #
def _name(d: dict) -> str:
    return d["device"]["name"] if d["device"] else f"One of {len(d['one_of'])} devices"


def _row(d: dict, clock: Clock, old: bool, on_ok) -> Block:
    """What it is, and when it was heard; under Earlier only how it ended."""
    if old:
        words = f"seen back {_ago(d['back'], clock)}" if d["back"] else \
            f"last heard {_ago(d['last'], clock)}"
        return striped(f"door {d['id']}", _name(d), words, OK if d["back"] else MUTED, lines=2,
                       on_ok=on_ok)
    maybe = d["device"] and not doors_words.certain(d)
    what = "On another Wi-Fi" if d["kind"] == "elsewhere" else \
        {True: "Open hotspot", False: "Protected hotspot"}.get(d["open"], "Hotspot")
    when = "heard now" if d["now"] else f"heard {_ago(d['last'], clock)}"
    return striped(f"door {d['id']}", f"Probably {_name(d)}" if maybe else _name(d),
                   f"{what}\n{when}", COLOURS.get(d["level"], MUTED), lines=2, on_ok=on_ok)


def _burst(v: dict) -> Block:
    """Many at once are one story, and it stands above the rows."""
    b = v["burst"]
    return parts.text("burst", " ".join(filter(None, (f"{b['title']}.", b["means"], b["todo"]))),
                      sign="bolt", colour=COLOURS[b["level"]], edge=b["level"] in LOUD)


def _nothing(v: dict, clock: Clock) -> Block:
    """No door. How much that means depends on who listened, where and when."""
    checked, why, n = v["checked"], v["why"], v["known"]
    if v["state"] == "waiting":
        return parts.text("why", why, sign="clock", colour=MUTED)
    if v["state"] != "ok":
        return _card("why", "Not checked", [(why, DIM)], "clock", DIM)
    title, none = "None heard", f"No hotspot of your {n} known device{'' if n == 1 else 's'}."
    back = doors_words.just_back(checked, v["earlier"])
    if back:
        title, none = "Seen back", f"{_name(back)} is back in your network."
    if not checked:                         # only the board has listened so far
        return _card("why", title, [(none, DIM), (why, MUTED) if back else (
            f"Only on channel {v['live']['channel']}. {why}", MUTED)])
    when = _seen(checked["at"], clock)
    how = (_tied(f"Listened{doors_words.listening(checked)}, {when}."), MUTED)
    if not checked["networks"]:
        return _card("why", "Heard nothing", [(why, DIM), (f"Listened {when}.", MUTED)],
                     "warning", WARN)
    if not checked["own_heard"]:
        return _card("why", "Not at home?", [(why, DIM), (f"Listened {when}.", MUTED)])
    if checked["problem"]:
        return _card("why", "Not checked", [(why, DIM), (f"None heard {when}.", MUTED)],
                     "clock", DIM)
    if why:                                 # earlier there was one, and nobody saw it close
        return _card("why", "Not heard again", [(why, DIM), how])
    return _card("why", title, [(none, DIM), how])


def _next(v: dict, busy: bool) -> List[Block]:
    """What to do from here. While a scan runs, the row is grey and leads to that scan."""
    def go(app) -> None:
        if busy:
            app.show_page("scan")
        else:
            scan_setup.open_setup(app, "wireless_survey" if v["known"] else "quick_recon")
    if not v["known"]:
        return [parts.row("next", "A scan is running" if busy else "Scan my network",
                          icon="radar", faint=busy, lines=2, on_ok=go)]
    title, icon = ("Listen again", "again") if v["checked"] else ("Listen now", "play")
    return [parts.row("next", title, icon=icon, faint=busy, on_ok=go,
                      sub="a scan is running" if busy else "on all channels")]


def _card(name: str, title: str, texts: Sequence[Tuple[str, Colour]], sign: str = "eye",
          colour: Colour = INK) -> Block:
    """A sign with a few bold words, and sentences over the whole width below them. A warning
    has its colour around it as well."""
    head = wrap(title, w.INNER - 16, "strong", 11)
    lines = [(line, tint) for words, tint in texts for line in wrap(words, w.INNER, "text", 10)]
    top = 15 + 13 * len(head)               # the baseline of the first sentence

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, _ = box
        back = w.card(c, box, colour=WARN if colour == WARN else None)
        w.icon(c, sign, x0 + 5, y0 + 4, colour, back, size=11)
        c.lines(x0 + 21, y0 + 14, head, width=x1 - x0 - 27, step=13, face="strong",
                colour=colour)
        for i, (line, tint) in enumerate(lines):
            c.text(x0 + w.PAD, y0 + top + 12 * i, line, width=w.INNER, size=10, colour=tint)
    return Block(name, top - 6 + 12 * len(lines), paint, rows=text_rows(len(lines), top))


# --------------------------------------------------------------------------- #
# one door
# --------------------------------------------------------------------------- #
class DoorSheet(Sheet):
    """One hotspot, or one device on somebody else's Wi-Fi. It is looked up again for every
    picture: meanwhile the device can be back in the network."""
    shows = "radio-doors"

    def __init__(self, panel: DoorsPanel, d: dict) -> None:
        super().__init__()
        self.panel, self.id, self.title = panel, d["id"], _name(d)
        self.what = "device" if d["kind"] == "elsewhere" else "hotspot"

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        v = self.panel.whole(m.radio.part("doors"))
        if instead := self.panel.instead(v):
            return instead
        for doors, old in ((v["doors"], False), (v["earlier"], True)):
            for d in doors:
                if d["id"] == self.id:
                    return self._door(d, old, m, clock)
        return [parts.text("gone", f"This {self.what} is not in the list any more.")]

    def _door(self, d: dict, old: bool, m: Model, clock: Clock) -> List[Block]:
        colour = MUTED if old else COLOURS.get(d["level"], MUTED)
        out = [parts.text("title", f"{d['title']}.", sign="wifi" if old else "warning",
                          colour=colour, edge=not old and d["level"] in LOUD, size=11, limit=8)]
        if old:
            out.append(_ended(d, clock))
        else:
            out += _find_it(d, m)
        if d["one_of"]:
            out.append(parts.text("which", d["why"]))
        if d["guests"] and not old:
            out.append(parts.text("guests", d["guests"], sign="phone", colour=WARN))
        if not old:
            out += [below("means", "What it means", parts.text("means", d["means"])),
                    below("do", "What to do", parts.text("do", d["todo"]))]
        first, *others = values("heard", _heard(d, clock))
        out += [below(first.name, "What was heard", first), *others]
        if not d["one_of"]:
            how = "How we know" if d["kind"] == "elsewhere" else \
                "Why yours" if d["sure"] else "Why it may be yours"
            out.append(below("why", how, parts.text("why", _tied(d["why"]))))
        return out


def _find_it(d: dict, m: Model) -> List[Block]:
    """The row that leads to this hotspot. Only for one that is surely ours: nobody is to be
    sent after a neighbour's."""
    if "find" not in RADIO or d["kind"] != "hotspot" or not d["sure"] or not d["device"]:
        return []
    from display.radio_find import find_row             # it is loaded, or RADIO had no "find"
    return find_row(d["device"]["key"], m, door=True)


def _ended(d: dict, clock: Clock) -> Block:
    if d["back"]:
        return parts.text("ended", f"Seen back in your network {_seen(d['back'], clock)}.",
                          sign="check", colour=OK)
    return parts.text("ended", f"Not heard since {_since(d['last'], clock)}. That does not prove "
                      "that it is closed.", sign="clock", colour=MUTED)


def _heard(d: dict, clock: Clock) -> List[Tuple[str, str]]:
    return [("The other Wi-Fi" if d["kind"] == "elsewhere" else "Its name",
             f"“{d['ssid']}”" if d["ssid"] else "hidden"),
            ("Channel", str(d["channel"] or "not known")),
            ("Signal", signal_word(d["rssi"]) or "not known"),
            ("Last heard", "now" if d["now"] else _ago(d["last"], clock)),
            ("First heard", _ago(d["first"], clock)),
            *([("In scans", f"{d['seen']} of {d['looks']}")] if d["looks"] else [])]


# --------------------------------------------------------------------------- #
# times and numbers
# --------------------------------------------------------------------------- #
def _tied(words: str) -> str:
    """No line may end between a number and what it counts: "2 min 30 s", "channel 6"."""
    return re.sub(r"(?<=\d) (?=(?:min|s|GHz)\b)|(?<=\bchannel) (?=\d)", NBSP, words)


def _time(at: Optional[float], clock: Clock) -> Optional[datetime]:
    try:
        return datetime.fromtimestamp(float(at), clock.now.tzinfo)
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _ago(at: Optional[float], clock: Clock) -> str:
    """"2 h ago" or "5 Mar", never broken over two lines."""
    return ago(_time(at, clock), clock.now).replace(" ", NBSP)


def _seen(at: Optional[float], clock: Clock) -> str:
    """The same behind a verb: "2 h ago", "on 5 Mar"."""
    when = _ago(at, clock)
    return when if when.endswith(("ago", "now")) else f"on{NBSP}{when}"


def _since(at: Optional[float], clock: Clock) -> str:
    """The time for the word "since": "14:20", "Thu 22:10", after a week "5 Mar"."""
    then = _time(at, clock)
    if then is None or not 0 <= (clock.now - then).total_seconds() < 6 * 86400:
        return _ago(at, clock)
    return moment(then, clock.now).replace(" ", NBSP)
