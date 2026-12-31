# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Wi-Fi alarms on the panel. The first sheet answers one question: is somebody attacking my
Wi-Fi? What needs a look stands on top, a row for each case, and everything the own router causes
itself is one single row. OK opens a case: what happened, what to do, why the box thinks so, and
the facts.

The engine decides all of it (core/radio/part_proof.py) and its view has the sentences ready-made
(core/radio/proof_words.py), so that the panel, the dashboard and the report cannot say different
things. This file only draws. The one thing it counts itself is "for 3:12", while something goes
on.
"""
from __future__ import annotations

import re
from dataclasses import replace
from datetime import datetime
from typing import List, Optional, Sequence

from display import overlays, parts, scan_setup
from display import widgets as w
from display.gfx import DIM, INK, MUTED, NBSP, OK, Canvas, text_width, wrap
from display.model import Model
from display.pages import Block, Clock, Layout, Look
from display.pi_sheets import values
from display.radio_parts import RadioPart, RadioSheet, colour, radio_part
from display.report_sheets import below
from display.words import elapsed, few

LISTED = 10                                 # cases on the sheet; the dashboard has the rest
ROUTER = 0                                  # the number of the row "Your router" (its "id")
ALARMING = ("warn", "bad")
_TOGETHER = re.compile(r"(?<=\w) (?=\d)|(?<=\d) (?=\w)")    # "Wed 02:05", "1 h 12 min": one line
PROBABLY = "Probably your "                 # how proof_words says that it is not proven
NEXT = 40                                   # pixels: a heading and the first line below it
SCAN = "wireless_survey"                    # the scan that records Wi-Fi and checks its alarms


@radio_part
class ProofPanel(RadioPart):
    key, title, icon, order = "proof", "Wi-Fi alarms", "shield", 30

    def blocks(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        if "incidents" not in v:            # the first moment; or no engine, and it says why
            return [_headline(v), parts.waiting()] if v["state"] == "ok" else _says(v)
        cases, router, limits = _cases(v), v.get("router"), str(v.get("limits") or "")
        out: List[Block] = []
        if cases:
            if v["state"] != "ok":
                out += self.trouble({**v, "level": "warn" if v["state"] in (
                    "unavailable", "error") else "note"})
            out += [_row(c, clock) for c in cases[:LISTED]]
            left = len(cases) - LISTED + int(v.get("more") or 0)
            if left > 0:
                out.append(parts.text("more", f"{left} more in the dashboard"))
        elif not _is_the_headline(router, v):
            out += _says(v)
            if limits:
                out.append(parts.text("limits", limits))
        if router:
            out.append(_row(router, clock))
        out += _others(v.get("others") or {}) + _put_away(len(v.get("cleared") or ()))
        if v.get("can_scan"):
            out += _scan(m, bool(v.get("scanning")))
        shown = {b.name for b in out}
        if v["state"] == "ok" and v["why"] and "why" not in shown:
            out.append(parts.text("why", v["why"]))
        if limits and not cases and "limits" not in shown:
            out.append(parts.text("limits", limits))
        if v.get("far"):                    # what is watched on 5 GHz
            out.append(parts.text("far", str(v["far"]["words"])))
        if v.get("can_clear") and not m.readonly:
            out.append(self._clear(cases, m))
        return out

    def moving(self, v: dict, m: Model) -> float:
        if "incidents" not in v:
            return 4.0 if v.get("state") == "ok" else 0.0       # the dots of "Reading"
        return 1.0 if any(c.get("runs") for c in _cases(v)) else 0.0

    def _clear(self, cases: Sequence[dict], m: Model) -> Block:
        """The hold agrees to the cases that are over now: if one more ends meanwhile, nothing
        is cleared that nobody has seen."""
        over = " ".join(str(c["id"]) for c in cases if not c.get("on"))
        return parts.hold("clear", "Clear the list", icon="check", about=over, ok="clear",
                          busy=m.job.busy if m.job else "", on_ok=self._cleared)

    def _cleared(self, app) -> None:
        def answered(_app, answer) -> None:
            if answer.ok:
                app.tell(overlays.Message(self.title, (answer.words,), good=True))
        self.ask(app, "clear", answered)


class Case(RadioPart):
    """One case, or "Your router". No row of the page "Radio" leads to it: it is a second sheet
    of the same feature. It belongs to the case and not to its place in the list, so what it
    shows follows the case when the box learns more about it."""
    key = ProofPanel.key

    def __init__(self, case: dict) -> None:
        self.id, self.title = case["id"], str(case["sheet"])

    def find(self, v: dict) -> Optional[dict]:
        """The case as it is now, None when it is not in the list any more."""
        return next((c for c in _cases(v, v.get("router")) if c.get("id") == self.id), None)

    def blocks(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        case = self.find(v)
        if case is None:
            return [parts.text("gone", "This alarm is not in the list any more.")]
        out = [_sentence(case)]
        if case.get("do"):
            out.append(below("do", "What to do", parts.text("do", case["do"])))
        if case["verdict"] == "unclear" and case["kind"] not in ("names", "devices"):
            out += _scan(m, bool(v.get("scanning")))
        if case.get("signs"):
            out.append(below("signs", case["asks"], _signs(case)))
        return [*out, *values("facts", _facts(case, clock)),
                *(parts.text(f"note{i}", note) for i, note in enumerate(case.get("notes") or ()))]

    def moving(self, v: dict, m: Model) -> float:
        case = self.find(v)
        return 1.0 if case and case.get("runs") else 0.0


class CaseSheet(RadioSheet):
    """Its title changes with the case as well: "Unclear" can turn into "Attack"."""

    def __init__(self, case: dict) -> None:
        super().__init__(Case(case))

    def draw(self, m: Model, clock: Clock, held: float):
        case = self.part.find(m.radio.part(self.part.key))
        self.title = str(case["sheet"]) if case else self.title
        return super().draw(m, clock, held)


# --------------------------------------------------------------------------- #
# the list
# --------------------------------------------------------------------------- #
def _cases(v: dict, *more: object) -> List[dict]:
    found = v.get("incidents")
    return [c for c in [*(found if isinstance(found, list) else ()), *more] if isinstance(c, dict)]


def _icon(level: object, kind: object = "") -> str:
    if kind == "gone":
        return "power"
    return {"good": "check", "warn": "warning", "bad": "warning", "none": "clock"}.get(
        str(level), "eye")


def _lasts(case: dict, clock: Clock) -> str:
    """"3:12" for as long as it goes on: the engine sends nothing for it."""
    return elapsed(datetime.fromtimestamp(case["first"], clock.now.tzinfo), clock.now)


def _row(case: dict, clock: Clock) -> Block:
    """Its name does not change when a new case appears above it, so the highlight stays. The
    time below the title may need a second line: "Wed 02:05, 1 h 12 min"."""
    level, tint = case["level"], colour(case["level"])
    when = f"for {_lasts(case, clock)}" if case.get("runs") else str(case.get("when") or "")
    left, below_it = 21, DIM if not case.get("on") or level not in ALARMING else tint
    room = w.INNER + w.PAD - left - 9       # as in parts.row, with an icon and an arrow
    *before, last = wrap(_TOGETHER.sub(NBSP, when), room, "text", 10) or ("",)
    row = parts.row(
        "router" if case["id"] == ROUTER else f"case {case['id']}", str(case["title"]), lines=3,
        sub=last, icon=_icon(level, case["kind"]), colour=tint, edge=level in ALARMING,
        sub_colour=below_it, on_ok=lambda app: app.open(CaseSheet(case)))

    def paint(c: Canvas, box, look: Look) -> None:
        row.paint(c, box, look)
        c.lines(box[0] + left, box[3] - 5 - 12 * len(before), before, width=room, step=12,
                size=10, colour=below_it)
    return replace(row, height=row.height + 12 * len(before), paint=paint)


def _headline(v: dict) -> Block:
    level = v["level"]
    return parts.row("headline", v["headline"], icon=_icon(level), colour=colour(level), lines=4,
                     edge=level in ALARMING)


def _says(v: dict) -> List[Block]:
    """The headline, and right below it why, unless it is good news: then ``why`` only tells
    what else could be had."""
    explained = v["why"] and v["level"] != "good"
    return [_headline(v), *([parts.text("why", v["why"])] if explained else [])]


def _is_the_headline(router: Optional[dict], v: dict) -> bool:
    """Is it all there is to say that the own router probably did it? Then its row stands in the
    place of the headline, which has the same words."""
    return bool(router) and v["headline"].startswith(PROBABLY) and \
        str(router["title"]).startswith(PROBABLY)


def _others(others: dict) -> List[Block]:
    rows = [(label, few(int(others.get(key) or 0))) for key, label in (
        ("devices", "Your devices"), ("networks", "Other networks")) if others.get(key)]
    return [below("others", "Other alarms, 24 h", parts.pairs("others", rows))] if rows else []


def _put_away(n: int) -> List[Block]:
    if not n:
        return []
    return [parts.text("cleared", "1 cleared one is in the dashboard." if n == 1 else
                       f"{n} cleared ones are in the dashboard.")]


def _scan(m: Model, scanning: bool) -> List[Block]:
    """A scan records the messages themselves. While one runs, no other can be started."""
    if scanning or m.running is not None:
        return [parts.text("scan", "A scan is running. If it listens to Wi-Fi, it checks the "
                           "alarms of its time.", sign="radar", colour=colour("note"))]
    return [] if m.readonly else [parts.row(
        "scan", "Check with a scan", icon="radar", lines=2,
        on_ok=lambda app: scan_setup.open_setup(app, SCAN))]


# --------------------------------------------------------------------------- #
# a case
# --------------------------------------------------------------------------- #
def _sentence(case: dict) -> Block:
    """What happened. In the larger letters, unless they would leave no room to see that more
    follows below: "What to do" is the reason to open the sheet."""
    level = case["level"]
    large, small = (parts.text("words", case["words"], sign=_icon(level, case["kind"]), size=size,
                               colour=colour(level), edge=level in ALARMING) for size in (11, 10))
    return large if large.height + NEXT <= Layout.window else small


def _facts(case: dict, clock: Clock) -> List[tuple]:
    """The engine's facts, and "For 3:12" while it goes on. Two things in one value, "32 messages,
    14:05:10", stand one below the other when the line is too short for both."""
    out: List[tuple] = []
    for label, value in case.get("facts") or ():
        label, value = str(label), str(value)
        halves = [half.strip() for half in value.split(",")]
        if len(halves) == 2 and text_width(value, "strong", 11) > w.INNER >= max(
                text_width(half, "strong", 11) for half in halves):
            out += [(label, halves[0]), ("", halves[1])]
        else:
            out.append((label, value))
        if label == "Since" and case.get("runs"):
            out.append(("For", _lasts(case, clock), colour(case["level"])))
    return out


def _signs(case: dict) -> Block:
    """A line for each sign: a check for "fits", a cross for "does not fit", and a dash for one
    that says nothing. So the shape alone tells, for whom colours say little."""
    left = 19                               # where the words begin, right of the mark
    room = w.INNER + w.PAD - left
    signs = [(sign["fits"], wrap(str(sign["short"]), room, "text", 10)) for sign in case["signs"]]
    count = sum(len(lines) for _, lines in signs)

    def paint(c: Canvas, box, look: Look) -> None:
        back, base = w.card(c, box), box[1] + 13
        for fits, lines in signs:
            if fits is None:
                c.line([(box[0] + 7, base - 4), (box[0] + 12, base - 4)], MUTED)
            else:
                w.icon(c, "check" if fits else "cross", box[0] + 5, base - 8,
                       OK if fits else colour(case["level"]), back, size=9)
            base = c.lines(box[0] + left, base, lines, width=room, step=13, size=10,
                           colour=DIM if fits is None else INK)
    return Block("signs", 6 + 13 * count, paint, rows=[4 + 13 * i for i in range(1, count)])
