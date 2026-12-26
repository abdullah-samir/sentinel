# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Ear check on the panel: how many of the own router's calls each ear of the box hears, and so
what "No alarm" is worth here. First the number, then the one thing to press, then the rest.

The sentences, limits and colours come from the engine (core/radio/part_ears.py, hearing.py).
Nothing here decides how good a number is, so the panel cannot say something else than the
dashboard's page and the report.
"""
from __future__ import annotations

from datetime import datetime
from typing import List, NamedTuple, Optional, Sequence, Tuple

from core.radio import hearing
from core.radio.files import number
from display import parts
from display import widgets as w
from display.gfx import (CARD, CYAN, DIM, INK, MUTED, NBSP, WARN, Canvas, choose, mix, text_width,
                         wrap)
from display.model import Model
from display.pages import GAP, Block, Clock, Look, text_rows
from display.radio_parts import RadioPart, colour, radio_part
from display.report_sheets import below
from display.words import moment

RESULT_S = 600.0                            # so long both ears of a check stand first
CUT_S = 60.0                                # ... and why one has ended early
SHOWS_S = 5.0                               # until the engine shows what was asked for
SHORT_WHY = 40                              # letters that still go into the card of the number
LINES = 3                                   # in that card; with more the action leaves the screen
CASE_H = w.BODY[3] - w.BODY[1] - 2 * GAP - 32    # what a card may take above the action
BUTTON = w.INNER + 2 * w.PAD - 32           # pixels for the words on the action
CALLS = "Heard, of 100 calls"
HOW = (f"Your router calls “I{NBSP}am{NBSP}here” about ten times a second. We count how many of "
       "these calls each ear hears. They are easy to hear, so this is the best case.")


def _ear(d, s) -> None:
    w._arc(d, s, 6.3, 4.9, 4.3, 160, 385, 1.4)
    w._path(d, s, [(10.2, 6.7), (8.3, 9.0), (7.6, 10.4), (6.1, 11.2), (4.6, 10.6), (4.0, 9.4)],
            1.4)
    w._arc(d, s, 6.3, 5.0, 1.9, 170, 380, 1.2)
    w._path(d, s, [(8.1, 5.6), (6.7, 7.2), (6.4, 8.4)], 1.2)


w.ICONS.setdefault("ear", _ear)


class Row(NamedTuple):
    """One ear in a card of several. ``share`` None: no bar, because nothing was counted."""
    name: str
    value: str
    level: str
    share: Optional[float] = None
    small: str = ""

    @property
    def height(self) -> int:
        return 15 + (6 if self.share is not None else 0) + (12 if self.small else 0)


@radio_part
class EarsPanel(RadioPart):
    key, title, icon, order = "ears", "Ear check", "ear", 50

    def __init__(self) -> None:
        self._asked: Tuple[str, dict, float] = ("", {}, 0.0)    # see _on_its_way()

    def blocks(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        ears = _dicts(v.get("ears"))
        if not ears:                        # the feature itself does not run
            return _case(v)
        check = _dict(v.get("compare"))
        if check.get("running"):
            return self._running(ears, check, m, clock)
        age = clock.now.timestamp() - number(check.get("at"), 0.0)
        rows = _dicts(check.get("rows")) if -60 < age < RESULT_S and not _over(check, v) else []
        main = next((e for e in ears if e.get("key") == v.get("main")
                     and _of_100(e) is not None), None)
        shown, note, why = rows, _note(check, rows, v, clock.now), _why(v, main)
        if check.get("cut") and -60 < age < CUT_S:
            top = [parts.text("cut", str(check["cut"]), sign="eye", colour=CYAN, edge=True)]
        elif rows and check.get("words") and all(_of_100(r) == 0 for r in rows):
            top = [parts.warning("nobody", str(check["words"]))]
            note = [_results(rows, ears, check, nobody=True)]
        elif len(rows) > 1:
            top = [_results(rows, ears, check)]
        elif main:
            shown, said = [main], _say(v, main)
            both = f"{said} {v.get('why') or ''}".strip()
            if len(both) - len(said) <= SHORT_WHY and len(_lines(both)) <= LINES:
                said, why = both, []
            top = [_number(main, _when(main, clock.now), _level(v, main), said)]
        else:                               # the check of one ear stands below the reason
            top, why = why[:1], why[1:]
            keys = [r.get("key") for r in rows]
            fresh = [_counted(e, small=str(e.get("small") or "")) for e in ears
                     if e.get("key") in keys and _of_100(e) is not None]
            note = [_heard("result", fresh), *note] if fresh else note
        action = [] if m.readonly else [self._action(v, m, clock, check, bool(rows))]
        return [*top, *action, *note, *why, *_radios(v, ears), *_others(ears, shown),
                *_small_print(ears), parts.text("how", HOW)]

    def _running(self, ears: Sequence[dict], check: dict, m: Model, clock: Clock) -> List[Block]:
        quick, stopping = m.radio.pulse(self.key), self._on_its_way("stop", check, m, clock)
        rows = _dicts(quick.get("rows"))
        out = [_checking(quick.get("left"), stopping)]
        if rows:
            out.append(_heard("counting", [_counted(r, ears) for r in rows]))
        if not m.readonly and not stopping:
            out.append(parts.hold("stop", "Stop", about=str(check.get("at")), ok="stop",
                                  icon="stop", colour=WARN,
                                  on_ok=lambda app: self._ask("stop", check, app)))
        return [*out, *_not_counted(ears, rows), parts.text("how", HOW)]

    def _action(self, v: dict, m: Model, clock: Clock, check: dict, again: bool) -> Block:
        busy = "starting" if self._on_its_way("compare", check, m, clock) else \
            str(_dict(v.get("busy")).get("short") or "") or (choose(
                (m.job.busy, "Busy"), BUTTON, "text", 10) if m.job else "")
        return _button("Check again" if again else "Check all ears",
                       "" if again else "takes 1 minute", "again" if again else "play", busy,
                       lambda app: self._ask("compare", check, app))

    def _ask(self, verb: str, check: dict, app) -> None:
        def answered(app, answer) -> None:
            if answer.ok:
                self._asked = (verb, check, app.clock() + SHOWS_S)
        self.ask(app, verb, answered)

    def _on_its_way(self, verb: str, check: dict, m: Model, clock: Clock) -> bool:
        """Was this asked for, and the engine does not show it yet? It does within a second or
        two; until then the row says so, and the press has an answer at once."""
        asked, before, until = self._asked
        return m.job is not None and m.job.what == f"radio {verb}" or \
            asked == verb and before == check and clock.t < until

    def moving(self, v: dict, m: Model) -> float:
        return 4.0 if self.awake(v) else 0.0

    def awake(self, v: dict) -> bool:
        return bool(_dict(v.get("compare")).get("running"))


# --------------------------------------------------------------------------- #
# reading the view: a field may be missing, or be of another kind
# --------------------------------------------------------------------------- #
def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _dicts(value: object) -> List[dict]:
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def _of_100(e: dict) -> Optional[int]:
    """The number people see. The rows of a check that is over have only their share."""
    n = e["of100"] if "of100" in e else hearing.of_100(e.get("share"))
    return n if type(n) is int and 0 <= n <= 100 else None


def _over(check: dict, v: dict) -> bool:
    """The big antenna heard well in the check, and by now it hears badly or has nothing to
    hear: then the old numbers must not stand above the present ones."""
    was, now = (next((e for e in _dicts(x.get(k)) if e.get("key") == "board"), {})
                for x, k in ((check, "rows"), (v, "ears")))
    return (_of_100(was) or 0) >= hearing.HALF and (now.get("level") == "warn"
                                                    or v.get("main") is None)


def _name(e: dict, ears: Sequence[dict]) -> str:
    """The rows of a check have only the key of their ear."""
    return str(e.get("name") or next((x.get("name") for x in ears
                                      if x.get("key") == e.get("key")), "") or "Ear")


def _counted(e: dict, ears: Sequence[dict] = (), small: str = "") -> Row:
    n = _of_100(e)
    if n is None:                           # too early to say; the bar keeps its place
        return Row(_name(e, ears), "–", "none", 0.0, small)
    if e.get("about"):                      # an estimate: whole tens, and no judgement
        n = 10 * max(int(n > 0), round(n / 10))
        return Row(_name(e, ears), f"~{n}", "none", n / 100, small)
    return Row(_name(e, ears), str(n), str(e.get("level") or hearing.level(n / 100)), n / 100,
               small)


def _when(e: dict, now: datetime) -> Tuple[str, ...]:
    """"now" for what is counted all the time, the moment of a check for the rest: from long
    to short, there is not much room beside the name."""
    if not e.get("by"):
        return ("now",)
    try:
        at = datetime.fromtimestamp(number(e.get("at"), 0.0), now.tzinfo)
    except (ValueError, OverflowError, OSError):
        return ("",)
    whole = moment(at, now)
    return whole, whole.rsplit(" ", 1)[0]


def _level(v: dict, main: dict) -> str:
    """Of the number, not of the whole view: a small radio that is silent does not make it
    amber. Only "weaker than usual" takes its green away."""
    level = str(main.get("level"))
    return "note" if level == "good" and v.get("level") == "note" else level


def _say(v: dict, main: dict) -> str:
    return str(v.get("say") or main.get("words") or "")


def _lines(words: str) -> Tuple[str, ...]:
    return wrap(words, w.INNER, "text", 10)


# --------------------------------------------------------------------------- #
# the cards
# --------------------------------------------------------------------------- #
def _case(v: dict) -> List[Block]:
    """No number: what is the matter in strong letters, and below it what that means. When both
    together would push the action off the screen, the second one goes below the action."""
    level, title = str(v.get("level")), str(v.get("headline") or "Waiting")
    why = str(v.get("why") or "").removeprefix(f"{title}. ")
    loud = level in ("warn", "bad")
    sign = "warning" if loud else "clock" if v.get("state") in ("waiting", "learning") else "eye"
    heads, lines = wrap(title, w.INNER - 15, "strong", 11), _lines(why)
    under = 13 * len(heads)
    fits = under + 12 * len(lines) + 6 <= CASE_H
    if not fits:
        lines = ()

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, _, _ = box
        back = w.card(c, box, colour=colour(level) if loud else None)
        w.icon(c, sign, x0 + 5, y0 + 4, colour(level) if loud else DIM, back, size=parts.ICON)
        c.lines(x0 + 21, y0 + 13, heads, width=w.INNER - 15, step=13, face="strong")
        c.lines(x0 + w.PAD, y0 + 13 + under, lines, width=w.INNER, step=12, size=10,
                colour=INK if loud else DIM)
    return [Block("case", under + 12 * len(lines) + 6, paint,
                  rows=text_rows(len(lines), 13 + under)),
            *([] if fits else [parts.text("why", why)])]


def _number(e: dict, when: Sequence[str], level: str, words: str) -> Block:
    """The ear that speaks, large: its number, a bar, and what its silence is worth."""
    n, tint, lines = _of_100(e) or 0, colour(level), _lines(words)
    name = str(e.get("name") or "Ear")
    corner = choose(when, w.INNER - text_width(name, "strong", 11) - 5, "text", 10)

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, _ = box
        w.card(c, box)
        x, right, used = x0 + w.PAD, x1 - w.PAD, text_width(corner, "text", 10)
        c.text(x, y0 + 13, name, width=w.INNER - used - 5, face="strong")
        c.text(right - used, y0 + 13, corner, width=used, size=10, colour=MUTED)
        lead = c.text(x, y0 + 34, str(n), width=50, face="title", size=20, colour=tint)
        c.text(x + lead + 4, y0 + 34, "of 100 calls", width=w.INNER - lead - 4, size=10,
               colour=DIM)
        w.bar(c, (x, y0 + 39, right, y0 + 43), n / 100, tint)
        c.lines(x, y0 + 56, lines, width=w.INNER, step=12, size=10)
    return Block("main", 50 + 12 * len(lines), paint, rows=text_rows(len(lines), 56))


def _button(title: str, sub: str, icon: str, busy: str, on_ok) -> Block:
    """The one thing to press. It only listens and ends by itself, so OK is enough. ``busy``:
    why it cannot be pressed now."""
    sub = busy or sub

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        back = w.card(c, box, focused=look.focused,
                      colour=None if busy or look.focused else mix(CARD, CYAN, .5))
        size = 16 if sub else parts.ICON
        w.icon(c, icon, x0 + 6, y0 + (y1 - y0 - size) // 2, MUTED if busy else CYAN, back,
               size=size)
        x, room = x0 + 28, BUTTON
        c.text(x, y0 + (14 if sub else 15), title, width=room, face="strong", size=12,
               colour=DIM if busy else INK)
        c.text(x, y0 + 26, sub, width=room, size=10, colour=DIM)
    return Block("check", 32 if sub else 22, paint, on_ok=None if busy else on_ok,
                 ok="" if busy else "check")


def _card(name: str, rows: Sequence[Row]) -> Block:
    cuts, at = [], 3
    for row in rows:
        at += row.height
        cuts.append(at)

    def paint(c: Canvas, box, look: Look) -> None:
        w.card(c, box)
        x, top, right = box[0] + w.PAD, box[1] + 3, box[2] - w.PAD
        for row in rows:
            base, tint = top + 10, colour(row.level)
            used = text_width(row.value, "strong", 11)
            c.text(x, base, row.name, width=w.INNER - used - 4, size=10)
            c.text(x, base, row.value, width=w.INNER, face="strong", align="right", colour=tint)
            if row.share is not None:
                w.bar(c, (x, base + 4, right, base + 7), row.share, tint)
                base += 6
            c.text(x, base + 12, row.small, width=w.INNER, size=10, colour=MUTED)
            top += row.height
    return Block(name, at + 1, paint, rows=cuts[:-1])


def _heard(name: str, rows: Sequence[Row]) -> Block:
    return below(name, CALLS, _card(name, rows))


def _results(rows: Sequence[dict], ears: Sequence[dict], check: dict,
             nobody: bool = False) -> Block:
    """What each ear heard in the same minute. ``nobody``: none of them anything, so nothing is
    known about how well they hear."""
    def one(e: dict) -> Row:
        n = e.get("networks")
        about = [*(["best"] if e.get("key") == check.get("best") else []),
                 *([f"{n} network{'' if n == 1 else 's'}"] if type(n) is int else [])]
        row = _counted(e, ears, "" if nobody else ", ".join(about))
        return row._replace(level="none") if nobody else row
    return _heard("result", [one(e) for e in rows])


def _checking(left: object, stopping: bool) -> Block:
    """The minute runs. Without the engine's quick values only the dots move."""
    known = type(left) is int and 0 <= left < 3600 and not stopping
    clock = f"{left // 60}:{left % 60:02d}" if known and left else ""
    title, words = ("Stopping", "One moment.") if stopping else (
        "Checking", "Almost done." if known and not left else "Keep the box still.")

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, _ = box
        back = w.card(c, box)
        x = x0 + w.PAD
        used = c.text(x, y0 + 14, title, width=70, face="strong", colour=CYAN)
        w.dots(c, x + used + 5, y0 + 8, look.t, back)
        c.text(x1 - w.PAD - 30, y0 + 14, clock, width=30, face="strong", align="right")
        c.text(x, y0 + 26, words, width=w.INNER, size=10, colour=DIM)
    return Block("checking", 32, paint)


# --------------------------------------------------------------------------- #
# what stands below the action
# --------------------------------------------------------------------------- #
def _note(check: dict, rows: Sequence[dict], v: dict, now: datetime) -> List[Block]:
    """What the engine says about the last check, and for several ears when that was."""
    words = str(check.get("words") or "")
    if words in str(v.get("why") or ""):
        words = ""
    if len(rows) > 1:
        words += (f" Both in the same minute, at {_when({**check, 'by': 'check'}, now)[0]}. "
                  "Networks: how many each ear hears well.")
    if not rows or not words:
        return []
    deaf = any(_of_100(r) == 0 for r in rows)
    return [parts.warning("note", words) if deaf else parts.text("note", words)]


def _why(v: dict, main: Optional[dict]) -> List[Block]:
    """What is missing, or what to do. Without a number the headline belongs to it. Beside a
    number that the USB adapter counted it says what the big antenna lacks: no warning."""
    if main is None:
        return _case(v)
    if not v.get("why"):
        return []
    if v.get("level") in ("warn", "bad") and main.get("key") == "board":
        return [parts.warning("why", str(v["why"]))]
    return [parts.text("why", str(v["why"]))]


def _radios(v: dict, ears: Sequence[dict]) -> List[Block]:
    """What is wrong with the small radios, unless the view has said it already."""
    e = next((e for e in ears if e.get("key") == "radios"), {})
    words, level = str(e.get("words") or ""), e.get("level")
    if not words or level not in ("warn", "note") or words in str(v.get("why") or ""):
        return []
    return [parts.warning("radios", words) if level == "warn" else
            parts.text("radios", words, sign="eye")]


def _others(ears: Sequence[dict], shown: Sequence[dict]) -> List[Block]:
    keys = [e.get("key") for e in shown]
    rows = [_counted(e, small=str(e.get("small") or "")) for e in ears
            if e.get("key") not in keys and _of_100(e) is not None]
    return [*([_heard("others", rows)] if rows else []), *_not_counted(ears, shown)]


def _not_counted(ears: Sequence[dict], shown: Sequence[dict]) -> List[Block]:
    keys = [e.get("key") for e in shown]
    rows = [Row(_name(e, ()), str(e.get("value") or "–"), str(e.get("level")),
                small=str(e.get("small") or "")) for e in ears
            if e.get("key") not in keys and _of_100(e) is None]
    return [below("rest", "Not counted", _card("rest", rows))] if rows else []


def _small_print(ears: Sequence[dict]) -> List[Block]:
    """What a number alone does not tell: that the count of the big antenna is not proven yet
    (the first sentence only repeats its number), or that it is an estimate."""
    out = []
    for e in ears:
        words = str(e.get("words") or "")
        words = words if e.get("about") else words.partition(". ")[2] \
            if e.get("key") == "board" else ""
        if words and _of_100(e) is not None:
            out.append(below(f"about-{e.get('key')}", _name(e, ()), parts.text("", words)))
    return out
