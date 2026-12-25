# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Reach test on the panel: walk through the rooms, press OK at each spot, read one word.

The whole walk is one key. OK measures, and the highlight stays on that row while the box
listens and when nothing can be measured: a press that nobody looks at must never end the
walk. Name, finish and remove are further down. What a spot is called and what it means comes
ready-made from the engine (core/radio/reach_words.py); this file only draws it.

A press answers at once, from the panel's own job, and not only when the engine shows the
change a moment later: see :meth:`ReachPanel._doing`.
"""
from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Optional, Tuple

from core.radio.reach_math import SPOT_S
from core.radio.reach_words import WHY
from core.radio.words import signal_word
from display import parts
from display import widgets as w
from display.gfx import (CYAN, DIM, INK, LINE, MUTED, OK, WARN, Canvas, Colour, choose, size_for,
                         text_width, wrap)
from display.model import Model
from display.overlays import Message
from display.pages import Block, Clock, Look, text_rows
from display.radio_parts import RadioPart, RadioSheet, radio_part
from display.sheets import Choice, Sheet
from display.words import moment

NEWS_S = 2.0                                # the longest a change takes until the engine shows it
CARD_H = 49                                 # with the three rows below it: exactly one screen
BIG = (17, 15, 13)                          # sizes of the one word that is read while walking
TONES: Dict[str, Colour] = {"good": OK, "plain": INK, "weak": WARN}
READ_ONLY = "This panel is set to read-only: it starts no test."
SPOT = {"n": 0, "label": "", "state": "heard", "bars": 0, "word": "", "tone": "plain",
        "about": "", "why": "", "strength": "", "big": ""}


@radio_part
class ReachPanel(RadioPart):
    key, title, icon, order = "reach", "Reach test", "wifi", 90

    def __init__(self) -> None:
        self._kept: dict = {}               # the last whole view, see _whole()
        self._asked: Optional[tuple] = None  # (verb, the view then, until when), see _doing()

    def open(self, app) -> None:
        self._kept = {}
        app.open(ReachSheet(self))

    def awake(self, v: dict) -> bool:
        return bool(v.get("running"))

    def moving(self, v: dict, m: Model) -> float:
        spots = _spots(v.get("running"))
        busy = m.job is not None and m.job.what.startswith("radio ")
        return 4.0 if busy or self._asked or spots and spots[-1]["state"] == "listening" else 0.0

    # --- what is on the sheet -----------------------------------------------------
    def blocks(self, v: dict, m: Model, clock: Clock, new: bool = False) -> List[Block]:
        """``new``: a new test is wanted, so the result of the last one is not in the way."""
        doing, v = self._doing(v, m, clock), self._whole(v)
        if v["state"] in ("unavailable", "error"):
            return [*self.trouble(v), _about("trouble")]
        if "start" not in v:
            return [parts.waiting()]
        if v.get("running"):
            return self._walk(v, m, doing)
        if m.readonly:
            return [parts.text("read-only", READ_ONLY), *_result(v, clock), _about("result")]
        if v.get("last") and not new and doing != "begin":
            card, *rest = _result(v, clock)
            return [card, parts.row("new", "New test", icon="wifi",
                                    on_ok=lambda app: app.open(NewTest(self))),
                    *rest, _about("result")]
        return self._begin(v.get("start") or {}, doing)

    def _begin(self, start: dict, doing: str) -> List[Block]:
        ready = bool(start.get("ok"))
        first = parts.text("first", "Carry the box, press OK at each spot.") if ready else \
            parts.warning("why", str(start.get("why") or "Not now."))
        if doing == "begin":
            return [first, parts.waiting("begin", "One moment")]

        def row(name: str, icon: str, sub: str, outside: bool) -> Block:
            return parts.row(name.lower(), name, sub=sub, icon=icon, faint=not ready,
                             ok="start" if ready else "why", on_ok=lambda app: self._do(
                                 app, "begin", _leave_new, outside=outside) if ready else
                             self._say(app, str(start.get("why") or "Not now.")))
        return [first, row("Inside", "wifi", "where is it weak?", False),
                row("Outside", "broadcast", "can it be heard?", True), _about("begin")]

    def _walk(self, v: dict, m: Model, doing: str) -> List[Block]:
        """The card of the present spot and the three rows fill the screen; what is needed less
        often is below them. The rows keep their places, whatever happens."""
        run = v["running"]
        spots = _spots(run)
        listening = bool(spots) and spots[-1]["state"] == "listening"
        done = spots[:-1] if listening else spots
        if doing == "spot" and not listening:           # the engine will say so in a moment
            spots, listening = [*done, {**SPOT, "n": len(done) + 1}], True
        here = spots[-1] if spots else None
        blocked = "" if listening else str(run.get("blocked") or "")
        if listening:
            takes = run.get("takes") or round(SPOT_S)
            card = _listening(here, takes if doing == "spot" else
                              m.radio.pulse(self.key).get("left"), takes)
        else:
            card = _spot(here) if here else _ready(bool(run.get("outside")), bool(blocked))
        texts = _remarks(v, run, blocked, "" if listening or not here else str(here["why"]))
        spots_so_far = [_list(done)] if done else []
        if m.readonly:
            return [card, *spots_so_far, *texts, parts.text("read-only", READ_ONLY),
                    _about("walk")]
        rows = [_busy("measure", "Listening", "then walk on") if listening else
                self._measure(blocked, v["state"] == "waiting")]
        below = []
        if here:
            rows.append(parts.row("name", "Name this spot", icon="list", ok="choose",
                                  on_ok=lambda app: self._name(app, run, here["n"])))
            below.append(parts.row("remove", f"Remove spot {here['n']}", icon="cross",
                                   ok="remove", on_ok=self._remove))
        return [card, *rows, self._end(len(done), listening, doing), *texts, *below,
                *spots_so_far, _about("walk")]

    def _measure(self, blocked: str, scan: bool) -> Block:
        """The row for the whole walk. It also stays when nothing can be measured now."""
        def measure(app) -> None:
            self._do(app, "spot")
            _top(app)
        if blocked:
            return parts.row("measure", "Measure here", icon="wifi", faint=True, ok="why",
                             sub="waits for the scan" if scan else "not possible now",
                             on_ok=lambda app: self._say(app, blocked))
        return parts.row("measure", "Measure here", sub="turn once, slowly", icon="wifi",
                         ok="measure", on_ok=measure)

    def _end(self, done: int, listening: bool, doing: str) -> Block:
        """Finish, or as long as there is nothing to keep, cancel."""
        if doing in ("finish", "cancel"):
            return _busy(doing, "Ending")
        if not done:
            return parts.row("cancel", "Cancel", icon="cross", ok="cancel",
                             on_ok=lambda app: self._do(app, "cancel"))
        return parts.row("finish", "Finish", value=f"{done} spot{'' if done == 1 else 's'}",
                         icon="check", faint=listening, ok="why" if listening else "finish",
                         on_ok=lambda app: self._do(app, "finish"))

    # --- what the keys do ---------------------------------------------------------
    def _do(self, app, verb: str, then=None, **args) -> None:
        before = app.model().radio.part(self.key)

        def done(app, answer) -> None:
            if answer.ok:
                self._asked = (verb, before, app.clock() + NEWS_S)
                if then is not None:
                    then(app)
        self.ask(app, verb, done, **args)

    def _remove(self, app) -> None:
        self._do(app, "undo")
        _top(app)

    def _name(self, app, run: dict, n: int) -> None:
        def pick(app, name) -> None:
            self._do(app, "rename", id=run.get("id"), n=n, label=name)
            _top(app)
        app.open(Names(f"Name spot {n}", [(str(x), str(x), "") for x in run.get("names") or ()],
                       "", pick, "Any other name: type it in the dashboard."))

    def _say(self, app, words: str) -> None:
        app.tell(Message(self.title, (words,)))

    # --- between a press and the engine's next view -------------------------------
    def _doing(self, v: dict, m: Model, clock: Clock) -> str:
        """What the panel has asked for and does not see yet, "" for nothing. The answer comes
        some tenths of a second before the view that shows the change: without this the sheet
        would jump back to its old state in between."""
        if m.job is not None and m.job.what.startswith("radio "):
            return m.job.what.removeprefix("radio ")
        if self._asked:
            verb, before, end = self._asked
            if v == before and clock.t < end:
                return verb
            self._asked = None
        return ""

    def _whole(self, v: dict) -> dict:
        """While a message lies over the sheet the panel reads only the headline of each
        feature (facts_radio.py). In the first picture after it the sheet still needs the rest:
        without it the highlight would be lost."""
        if "start" in v:
            self._kept = v
        elif self._kept and v["state"] in ("ok", "waiting"):
            return self._kept
        return v


# --------------------------------------------------------------------------- #
# the sheet, and those above it
# --------------------------------------------------------------------------- #
class ReachSheet(RadioSheet):
    """A walk can begin and end without this panel: in the dashboard, or by itself after half
    an hour. The sheet is then at its top again, with the highlight on the first row."""
    _kind = ""

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        out = self.rows(m, clock)
        kind, self._kind = self._kind, out[-1].name
        if kind not in ("", self._kind):
            self.view.focus, self.view.offset = "", 0
        return out

    def rows(self, m: Model, clock: Clock) -> List[Block]:
        return super().blocks(m, clock)


class NewTest(ReachSheet):
    """The two ways to begin, over the result of the last test."""

    def __init__(self, part: ReachPanel) -> None:
        super().__init__(part)
        self.title = "New test"

    def rows(self, m: Model, clock: Clock) -> List[Block]:
        v = m.radio.part(self.part.key)
        return self.part.blocks(v, m, clock, new=True) if v else [parts.waiting()]


class _Above:
    """The test goes on below this sheet: its data is read, and the screen stays on."""
    shows = "radio-reach"

    def awake(self, m: Model) -> bool:
        return bool(m.radio.part("reach").get("running"))


class Names(_Above, Choice):
    """The ready names for a spot."""


class About(_Above, Sheet):
    title = "About this test"

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        big = "The big antenna listens as well when you are outside." \
            if m.radio.board.get("addition") else \
            "The big antenna needs the radio addition on the board."
        return [parts.text(f"about{i}", words) if isinstance(words, str) else words
                for i, words in enumerate((
                    f"Turn round once, slowly, for {SPOT_S:.0f} s at each spot. The middle "
                    "strength of that time counts.",
                    "It listens for your own access points at 2.4 GHz. 5 GHz reaches less far.",
                    _scale(),
                    f"It listens with the small antenna of the USB Wi-Fi adapter. {big}",
                    "A phone or a camera can hear more or less than this box.",
                    "Unplug the box only if its battery is connected.",
                    "The last 20 tests are kept.",
                    "After 30 min without a key a test ends by itself."))]


def _scale() -> Block:
    """From how many dBm on each word is used."""
    weakest = {signal_word(dbm): dbm for dbm in range(0, -128, -1)}
    return parts.pairs("scale", [("In dBm", "from"), *(
        (word.capitalize(), "below" if word == "weak" else str(dbm))
        for word, dbm in weakest.items())])


def _about(kind: str) -> Block:
    """The last row. ``kind``: what the sheet shows, see :class:`ReachSheet`."""
    return parts.row(f"about-{kind}", "About this test", icon="eye",
                     on_ok=lambda app: app.open(About()))


def _leave_new(app) -> None:
    if isinstance(app.sheet, NewTest):
        app.close()


def _top(app) -> None:
    """Back to the top of the sheet, with the highlight on its first row: that is the one for
    the next press. A second press that came before this can be seen does not count."""
    if isinstance(app.sheet, RadioSheet):
        app.sheet.view.focus, app.sheet.view.offset = "", 0
        app.ask_anew()


# --------------------------------------------------------------------------- #
# its parts
# --------------------------------------------------------------------------- #
def _spots(test: object) -> List[dict]:
    """The spots of a test, each with every field that is drawn here."""
    rows = test.get("spots") if isinstance(test, dict) else None
    return [{**SPOT, **{k: x for k, x in s.items() if x is not None}}
            for s in rows if isinstance(s, dict)] if isinstance(rows, list) else []


def _who(s: dict) -> Tuple[str, str]:
    """A spot's number and its name, or only what it is called without one."""
    return (str(s["n"]), str(s["label"])) if s["label"] else (f"Spot {s['n']}", "")


def _card(who: Tuple[str, str], word: str, colour: Colour, paint_more, *, right: str = "",
          room: int = w.INNER) -> Block:
    """The card at the top of a walk: number and name in small, one large word, and what
    ``paint_more(canvas, box)`` adds. ``room``: how wide the word may get."""
    number, label = who
    size = size_for(word, room, "title", BIG)
    lead = text_width(number, "text", 10) + 5
    if right and lead + text_width(label, "text", 10) + 6 + text_width(right, "text", 10) \
            > w.INNER:
        right = ""                          # the name is worth more than the number

    def paint(c: Canvas, box, look: Look) -> None:
        w.card(c, box)
        x, y = box[0] + w.PAD, box[1]
        c.text(x, y + 12, number, width=w.INNER, size=10, colour=DIM)
        if label:                           # by itself: Arabic would change places with it
            c.text(x + lead, y + 12, label, width=w.INNER - lead, size=10, colour=DIM)
        if right:
            c.text(x, y + 12, right, width=w.INNER, size=10, colour=MUTED, align="right")
        c.text(x, y + 30, word, width=room, face="title", size=size, colour=colour)
        paint_more(c, box)
    return Block("spot", CARD_H, paint)


def _line(words: str):
    """The third line of the card."""
    def paint(c: Canvas, box) -> None:
        c.text(box[0] + w.PAD, box[1] + 44, words, width=w.INNER, size=10)
    return paint


def _spot(s: dict) -> Block:
    """What was heard, or why nothing was measured."""
    colour = TONES.get(s["tone"], INK)
    line = _line(choose((f"big antenna: {s['big']}", f"big: {s['big']}"), w.INNER, "text", 10)
                 if s["big"] else str(s["about"]))

    def more(c: Canvas, box) -> None:
        if s["bars"]:
            _bars(c, box[2] - w.PAD - 26, box[1] + 15, s, step=7, wide=5, low=5, up=4)
        line(c, box)
    return _card(_who(s), str(s["word"]), colour, more, right=str(s["strength"]),
                 room=80 if s["bars"] else w.INNER)


def _ready(outside: bool, blocked: bool) -> Block:
    """Before the first spot."""
    return _card(("Outside" if outside else "Inside", ""), "Not now" if blocked else "Ready",
                 WARN if blocked else CYAN, _line("press OK to see why" if blocked else
                       "begin at your door" if outside else "begin at the router"))


def _listening(s: dict, left: Optional[int], takes: int) -> Block:
    """``left``: the seconds still to go, None when the engine has not said it."""
    def more(c: Canvas, box) -> None:
        x0, y0, x1, _ = box
        if left:
            c.text(x0 + w.PAD, y0 + 29, f"{left} s", width=w.INNER, face="strong", size=12,
                   align="right")
        w.bar(c, (x0 + w.PAD, y0 + 38, x1 - w.PAD, y0 + 42),
              0.0 if left is None else 1 - left / takes, CYAN)
    return _card(_who(s), "One moment" if left == 0 else "Turn slowly", CYAN, more,
                 room=w.INNER if left == 0 else 84)


def _bars(c: Canvas, x: int, y: int, s: dict, *, step: int, wide: int, low: int,
          up: int) -> None:
    """How strong it is, as four bars from ``low`` pixels up, each ``up`` higher."""
    lit = CYAN if s["tone"] == "plain" else TONES.get(s["tone"], CYAN)
    foot = y + low + 3 * up
    for i in range(4):
        c.rect((x + step * i, foot - low - up * i, x + step * i + wide, foot),
               fill=lit if i < s["bars"] else LINE)


def _busy(name: str, title: str, sub: str = "") -> Block:
    """A row that cannot be used just now, and keeps the highlight all the same."""
    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, _, y1 = box
        back = w.card(c, box, focused=look.focused)
        w.icon(c, "wifi" if sub else "clock", x0 + 5, y0 + 4, CYAN, back, size=parts.ICON)
        used = c.text(x0 + 21, y0 + 13, title, width=72, face="strong")
        w.dots(c, x0 + 21 + used + 6, y0 + 7, look.t, back)
        if sub:
            c.text(x0 + 21, y1 - 5, sub, width=86, size=10, colour=DIM)
    return Block(name, 31 if sub else 19, paint, on_ok=lambda app: None)


def _list(spots: List[dict]) -> Block:
    """All spots in the order of the walk: number, name, and the bars or, without a strength,
    what is in their place. The name counts more than those words: the small print below the
    result has them again."""
    def paint(c: Canvas, box, look: Look) -> None:
        w.card(c, box)
        x, wide = box[0] + w.PAD, w.INNER - 15
        for i, s in enumerate(spots):
            base, used = box[1] + 13 + 14 * i, 15
            name = str(s["label"])
            if s["state"] == "failed" or s["word"] == "Not sure":
                word = choose((str(s["word"]).lower(), "?" if s["state"] == "silent" else "–"),
                              wide - 4 - text_width(name, "text", 10), "text", 10)
                used = c.text(x + 15, base, word, width=wide, size=10, colour=MUTED,
                              align="right")
            else:
                _bars(c, x + wide, base - 9, s, step=4, wide=3, low=4, up=2)
                name = name or f"Spot {s['n']}"
            c.text(x, base, str(s["n"]), width=13, size=10, colour=MUTED)
            c.text(x + 15, base, name, size=10, width=wide - used - 4)
    return Block("spots", 9 + 14 * len(spots), paint, rows=text_rows(len(spots), 13, 14))


def _remarks(v: dict, run: dict, blocked: str, why: str) -> List[Block]:
    """What has to be said beside the word, below the rows. ``why``: of the spot on the card."""
    offline, scan = bool(run.get("offline")), v["state"] == "waiting"
    over = [WHY["scan"][1], WHY["busy"][1], *(() if offline else (WHY["offline"][1],))]
    said, out = blocked or ("" if why in over else why), []     # it may be over by now
    if said:
        out.append(parts.text("why", said, sign="clock") if scan else parts.warning("why", said))
    if offline and not scan and said != WHY["offline"][1]:
        out.append(parts.text("offline", str(v["why"]), sign="globe"))
    if run.get("note"):
        out.append(parts.text("note", str(run["note"])))
    return out


def _result(v: dict, clock: Clock) -> List[Block]:
    """The last test: what counts first, then the spots and the small print."""
    last = v.get("last")
    if not isinstance(last, dict):
        return []
    older = len(v.get("tests") or ())
    notes = [*map(str, last.get("notes") or ()), *(
        [f"{older} earlier test{' is' if older == 1 else 's are'} in the dashboard."]
        if older else [])]
    return [_verdict(last, clock), _list(_spots(last)),
            *(parts.text(f"note{i}", words) for i, words in enumerate(notes))]


def _verdict(last: dict, clock: Clock) -> Block:
    """The headline with its advice, and below what it is about: which walk, and when."""
    headline = str(last.get("headline") or "")
    colour = OK if last.get("level") == "good" else \
        WARN if headline.startswith("Weak") else INK
    # the list right below says what was counted
    headline = choose((headline, headline.removesuffix(" spots")), w.INNER, "strong", 12)
    size = size_for(headline, w.INNER, "strong", (12, 11))
    lines = wrap(str(last.get("advice") or ""), w.INNER, "text", 10)
    when = f"{'Outside' if last.get('outside') else 'Inside'}, {_when(last.get('at'), clock)}"

    def paint(c: Canvas, box, look: Look) -> None:
        w.card(c, box)
        x, y = box[0] + w.PAD, box[1]
        c.text(x, y + 12, when, width=w.INNER, size=10, colour=MUTED)
        c.text(x, y + 26, headline, width=w.INNER, face="strong", size=size, colour=colour)
        c.lines(x, y + 39, lines, width=w.INNER, step=12, size=10)
    return Block("result", 32 + 12 * len(lines), paint, rows=[29, *(
        42 + 12 * i for i in range(len(lines) - 1))])


def _when(at: object, clock: Clock) -> str:
    try:
        return moment(datetime.fromtimestamp(float(at), clock.now.tzinfo), clock.now)
    except (TypeError, ValueError, OverflowError, OSError):
        return "time unknown"
