# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The sheet of the movement radar: does something move around the box, and where?

Whoever stands at the panel is the movement. So the answer can be read from across the room: one
large word, on a card that is filled with green while something moves, with a bar for how much.
Below it stands the small sonar (display/sonar.py); OK changes it for the last minute and the last
hour. "Look round" is done here, with the box in the hands: the sheet then shows only the mark to
follow.

While only some rooms are watched the box says what is told of them (``rooms.tells_say``), and the
large word is that one: "Movement in Study", "Movement elsewhere". Then it is green only for what is
told. A row goes through the whole home and each room.

The word comes from the quick values, which are at most a few seconds old. Without them the sheet
says "Reading": an old "Quiet now" would be a lie.
"""
from __future__ import annotations

import math
from dataclasses import replace
from typing import Dict, List, Optional, Sequence, Tuple

from core.radio.files import number
from core.radio.parts import Answer
from display import overlays, parts, sonar
from display import widgets as w
from display.gfx import (BG, DIM, INK, LINE, MUTED, OK, Canvas, choose, mix, size_for, text_width,
                         wrap)
from display.model import Model
from display.pages import Block, Clock, Look
from display.radio_parts import RadioPart, RadioSheet, radio_part

RUNNING = ("begins", "still", "moving", "unsure", "paused")     # what "now" can be besides "off"

# The large word, the line below it, and the line below the curve.
WORDS = {"begins": ("Listening", "a few seconds", "It answers soon."),
         "still": ("Quiet now", "moved {t} ago", "It can miss who sits."),
         "breath": ("Keeps still", "{r} breaths a min", "Somebody, or a pet."),
         "little": ("Movement", "a little", "Your hand counts too."),
         "much": ("Movement", "much", "Your hand counts too."),
         "unsure": ("Cannot tell", "no clear answer yet", "It goes on by itself."),
         "disturbed": ("Disturbed", "cannot tell now", "It goes on by itself."),
         "paused": ("Paused", "a scan is running", "It goes on by itself."),
         "part": ("Quiet", "on {n} devices", "Moved {t} ago."),
         "nothing": ("No line left", "nothing to watch", "Choose at least one.")}
READING = ("Reading", "", "It goes on by itself.")
NEVER = "none noticed yet"                     # nothing has moved since it was switched on
LONG_S, NOT_TRUE = 600, "Not true? Begin anew."

INTRO = ("An experiment: shows where something moves around the box. Put it down first. Tell people "
         "it is on.")
SPEED = {"slow": "slowly", "walk": "walking", "quick": "quickly"}
# "Test it": what to do in each step, as a large word, and as the row offers it.
TEST = {"alone": "Leave the room", "still": "Keep still", "walk": "Walk about", "two": "Two people"}
FITTED = {True: "Fitted to this place.", False: "Rough so far."}
WITHOUT = "Find it and Reach test work without it."
READONLY = "This panel is set to read-only."
WALKING = "Somebody walks through the rooms with a phone. Leave the box where it is."
SMALL_PRINT = (
    ("limits", "It shows which lines are disturbed, not who is there. Who keeps still is found only "
     "now and then, by their breath."),
    ("alarm", "An experiment, not an alarm system. A pet, a fan or a neighbour counts too."))
PICTURES = ("sonar", "minute", "hour")          # OK on the picture goes to the next one
PICTURE_IS = {"sonar": "The green cloud lies where the disturbed lines run. It is not the shape of a "
                       "person. The rings are strength.",
              "minute": "Above the dashed line: movement. A gap: not measured.",
              "hour": "Above the line: movement. A gap: not measured."}
# "Look round", step by step: the word, and what to do now.
ROUND = {"ready": ("Get ready", "box at your chest"), "first": ("Turn right", "follow the mark"),
         "second": ("Turn back", "just as slowly"), "done": ("Done", ""),
         "failed": ("Not clear", "")}
ENDS = ("done", "failed")
BANDS = {"both": "both", "2.4": "2.4 GHz", "5": "5 GHz"}
ALL_TOLD = "All movement is told: it cannot tell rooms apart yet."
NOT_YET = ("Movement", "One moment")            # rooms are watched, and the box has not said yet whose it is
RINGS = {1: "near", 2: "middle", 3: "far"}

# The rows: what is asked for, title, line below it, the word after "hold OK", icon.
ROWS = {"on": ("on", "Switch on", "till you stop it", "on", "power"),
        "look": ("round", "Look round", "with the box, 90 s", "begin", "target"),
        "test": ("test", "Test it", "how often it is right", "begin", "target"),
        "end": ("test_stop", "Stop", "forgets this step", "stop", "stop"),
        "stop": ("round_stop", "Stop", "keeps what was known", "stop", "stop"),
        "anew": ("anew", "Begin anew", "learns each line anew", "anew", "again"),
        "off": ("off", "Switch off", "the records stay", "off", "power")}


@radio_part
class MotionPanel(RadioPart):
    key, title, short, icon, order = "motion", "Movement radar", "Movement", "radar", 100
    show = "sonar"                              # which picture stands below the word
    _read = False                               # how the last turn ended was read
    _mark = (0.0, 0, 0.0)                       # angle, turn and time of the newest mark
    _never: frozenset = frozenset()             # rooms that the box does not let watch: not walked through

    def open(self, app) -> None:
        self.show, self._read, self._never = "sonar", False, frozenset()
        app.open(MotionSheet(self))

    def awake(self, v: dict) -> bool:
        """Who has switched it on stands away from the box and looks at it."""
        return v.get("now") in RUNNING

    def moving(self, v: dict, m: Model) -> float:
        """The mark has to turn evenly, or nobody can follow it."""
        return 4.0 if _step(v) in ("first", "second") else 0.0

    def blocks(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        now, pulse = v.get("now"), m.radio.pulse(self.key)
        if now not in RUNNING:                  # "off", or none: the feature itself has failed
            return self._off(v, m, new=now == "off" and not v.get("ended"))
        if pulse.get("now") in RUNNING:
            now = pulse["now"]
        else:
            pulse = {}
        step = _step(v)
        if step in ENDS and self._read:         # the engine keeps it for a while
            return self._running(now, v, m, pulse)
        if step:
            self._read = False
            return self._round(v, m, pulse, clock)
        if _test(v).get("step") in ("ready", "run"):
            return self._try(_test(v), m, pulse)
        return self._running(now, v, m, pulse)

    # --- the layouts -------------------------------------------------------
    def _off(self, v: dict, m: Model, new: bool) -> List[Block]:
        """``new``: nothing is wrong, so it says what the radar is. Else: why it is off."""
        out = [parts.text("what", INTRO)] if new else \
            [_word(str(v.get("headline", ""))), *self.trouble(v)]
        offers = ["on"] * bool(v.get("can")) + ["off"] * (v.get("returns") is True)  # by itself
        if offers:
            out += _rows(m, *(self._row(m, key) for key in offers))
        if v.get("hint"):
            out.append(parts.text("hint", str(v["hint"])))
        if v.get("state") != "not_installed":
            return out + _small_print()
        place = str(v.get("place") or "")
        return [*out, parts.text("without", WITHOUT), *([parts.text("place", place)] if place
                                                        else [])]

    def _running(self, now: str, v: dict, m: Model, pulse: dict) -> List[Block]:
        """Every block keeps its name and its height, whatever the answer is: the hand at the box
        changes it while a row is being held."""
        moves, watch = bool(pulse) and now == "moving", _watch(v)
        nothing = bool(watch.get("none")) and now in ("begins", "still", "unsure")
        part = now == "still" and bool(watch.get("quiet"))     # not the whole place is watched
        much = "much" if pulse.get("much") is True else "little"
        disturbed = str(v.get("disturbed") or "") if now == "unsure" else ""
        breath = _breath(pulse) if now == "still" else None
        word, small, note = WORDS["disturbed" if disturbed else much if moves else
                                  "nothing" if nothing else "breath" if breath else
                                  "part" if part else now] if pulse else READING
        ago = number(pulse.get("moved"))
        if part and pulse:
            note = "None noticed yet." if ago is None else note.format(t=_lasted(ago))
        small = NEVER if pulse and now == "still" and ago is None and not (
            breath or part or nothing) else \
            small.format(t=_lasted(ago or 0), r=round(breath or 0), n=_how_many(watch))
        if moves and pulse.get("speed") in SPEED:
            small += f", {SPEED[pulse['speed']]}"
        if now == "paused" and pulse:           # by a scan, or the box is carried
            small = str(v.get("headline") or "").removeprefix("Paused ") or small
        if moves and number(pulse.get("lasts"), 0) >= LONG_S:
            note = NOT_TRUE
        series = _sixty(pulse.get("series"), 1)
        if self.show == "sonar":
            picture = _sonar(v, pulse, self._turn)
        elif self.show == "minute":
            picture = _curve(series, False, self._turn)
        else:
            series_h = _sixty(v.get("hour"), 100)
            picture, note = _curve(series_h, True, self._turn), _hour_in_words(series_h)
        busy = "It is paused" if now == "paused" else ""
        where = _breathes(v, _sure(pulse, "still")) if breath else str(v.get("where") or "") if moves else ""
        if number(v.get("least"), 0) > 1 and v.get("many"):
            where = f"{v['many']}."
        told = _told(v)
        if told and moves:                      # whose movement it is; the word says the rest
            where = ALL_TOLD if told["tells"] == "all" else told["small"]       # there the page's sentence is too long
        if now == "still" and pulse and not (breath or where):      # how well it would notice a walk
            where = f"{_would_show(pulse)} {_helping(v)}".strip()
        said, rooms = str(_test(v).get("say") or ""), _tested_rooms(v)
        hint = disturbed or str(v.get("hint") or "")
        level = series[-1] if pulse else None
        if told:
            word, small, bright = _told_word(word, small, told, now if pulse else "")
            head = _word(word, small, bright=bright, level=level, high=2)
        else:
            head = _word(word, small, room=True, bright=moves, level=level,
                         sure=_sure(pulse, "word") if moves else "")
        return [head, picture, parts.text("note", note),
                _where(disturbed or where or _helping(v)),
                *_rows(m, *self._rooms(m, v), self._lines(m, watch), *self._bands(m, v), *_ears(v),
                       self._row(m, "look", busy=busy),
                       self._row(m, "test", busy=busy, sub=_next(v)),
                       self._row(m, "anew", busy=busy), self._row(m, "off")),
                *([parts.text("tested", said)] if said else []),
                *([parts.text("rooms", rooms)] if rooms else []),
                *[parts.text(name, str(v[name])) for name in ("turning_say",) if v.get(name)],
                *([parts.text("hint", hint)] if hint else []),
                parts.text("fitted", FITTED[v.get("fitted") is True]),
                *_small_print(), parts.text("picture-is", PICTURE_IS[self.show])]

    def _round(self, v: dict, m: Model, pulse: dict, clock: Clock) -> List[Block]:
        """Somebody holds the box in his hands and turns round with it."""
        step, quick = _step(v), pulse.get("round")
        quick = quick if isinstance(quick, dict) else {}
        word, small = ROUND[step]
        said = str(v["round"].get("say") or "")
        if step in ENDS:
            return [_word(word, small), *([parts.text("say", said)] if said else []),
                    parts.row("close", "To the radar", icon="radar", on_ok=self._close, ok="back"),
                    *_rows(m, self._row(m, "look"))]
        return [_word(word, small, room=True), _turning(self._smooth(quick, clock.t), v),
                *_rows(m, self._row(m, "stop")), *([parts.text("say", said)] if said else [])]

    def _try(self, test: dict, m: Model, pulse: dict) -> List[Block]:
        """One step of "Test it": what to do, and how long it still takes."""
        quick = pulse.get("test") if isinstance(pulse.get("test"), dict) else {}
        left = number(quick.get("left"))
        small = "It counts now" if test["step"] == "run" else "Get into place"
        return [_word(TEST.get(str(test.get("what")), "Test it"), small),
                _word("One moment" if left is None else f"{left:.0f} s", "left", room=True),
                parts.text("say", str(test.get("say") or "")), *_rows(m, self._row(m, "end")),
                *_small_print()]

    def _smooth(self, quick: dict, t: float) -> dict:
        """The box says where the mark is about once a second; between two answers it goes on as
        fast as it has to, for a second and a half at most."""
        angle, turn = number(quick.get("angle")), quick.get("turn")
        if angle is None or turn not in (1, 2):
            return quick
        if (angle, turn) != self._mark[:2]:
            self._mark = (angle, turn, t)
        gone = min(1.5, max(0.0, t - self._mark[2])) * 360 / sonar.TURN_S
        return {**quick, "angle": min(359.0, max(0.0, angle + (gone if turn == 1 else -gone)))}

    # --- the keys -----------------------------------------------------------------
    def _turn(self, app) -> None:
        self.show = PICTURES[(PICTURES.index(self.show) + 1) % len(PICTURES)]

    def _close(self, app) -> None:
        self._read = True

    def _lines(self, m: Model, watch: dict) -> Block:
        """Which lines count. OK goes to the next: all, near, near and middle, and those that were
        chosen on the page. Choosing one by one needs a larger screen."""
        rings, on, of = watch.get("rings"), number(watch.get("on"), 0), number(watch.get("of"), 0)
        named = [n for n in rings if n in RINGS] if isinstance(rings, list) else []
        which = f"chosen ({number(watch.get('chosen'), 0):.0f})" if watch.get("only") is True else \
            "all" if len(named) == len(RINGS) else "+".join(RINGS[n] for n in named) or "none"
        asked = m.job and m.job.what == "radio watch"
        return parts.row("lines", "Lines", value=which, ok="next",
                         sub="One moment" if asked else f"{on:.0f} of {of:.0f} devices",
                         on_ok=lambda app: self.ask(app, "watch", next=True))

    def _rooms(self, m: Model, v: dict) -> List[Block]:
        """Which rooms are told, where there are two or more. OK goes to the next choice: the whole
        home, then each room. Several at once are chosen on the page."""
        rooms, names = _names(v), _watched(v)
        if len(rooms) < 2:
            return []
        asked = m.job and m.job.what == "radio watch_rooms"
        said = ", ".join(rooms[i] for i in names)
        return [parts.row("told", "Rooms", value=f"{len(names)} of {len(rooms)}" if names else "all",
                          sub="One moment" if asked else f"Only {said}" if said else
                          "the whole home", ok="next", on_ok=lambda app: self._next_room(app, v))]

    def _next_room(self, app, v: dict, after: str = "") -> None:
        """A room that was not on the walk cannot be watched: the box says so, and the next one is
        asked for. The whole home always can."""
        now = _watched(v)
        order = ["", *(i for i in _names(v) if i not in self._never)]
        at = after or (now[0] if len(now) == 1 else "" if not now else order[-1])
        room = order[(order.index(at) + 1) % len(order)] if at in order else ""

        def done(app, a: Answer) -> None:
            if not a.ok and room and a.words.startswith("Walk through"):
                before = order[order.index(room) - 1]
                self._never |= {room}
                self._next_room(app, v, before)
            elif not a.ok:
                app.tell(overlays.Message(self.title, (a.words or "That did not work.",)))
        likely = _of(v, "rooms").get("likely") is True
        self.ask(app, "watch_rooms", done, silent=True, ids=[room] if room else [], likely=likely)

    def _bands(self, m: Model, v: dict) -> List[Block]:
        """Which bands count, where there is an ear for 5 GHz. OK goes to the next choice."""
        bands = v["bands"] if isinstance(v.get("bands"), dict) else {}
        five, on = (bands[k] if isinstance(bands.get(k), dict) else {} for k in ("five", "lines"))
        if five.get("there") is not True and bands.get("of") not in ("2.4", "5"):   # as on the page
            return []
        asked = m.job and m.job.what == "radio bands"
        return [parts.row("bands", "Bands", value=BANDS.get(str(bands.get("of")), ""), ok="next",
                          sub="One moment" if asked else
                          f"{number(on.get('2.4'), 0):.0f} on 2.4, {number(on.get('5'), 0):.0f} on 5",
                          on_ok=lambda app: self.ask(app, "bands", next=True))]

    def _row(self, m: Model, name: str, busy: str = "", sub: str = "") -> Block:
        """``busy``: why it cannot be used now. ``sub``: another line below the title."""
        verb, title, usual, ok, icon = ROWS[name]
        sub = sub or usual
        if m.job and m.job.what == f"radio {verb}":     # it was held: the answer is on its way
            sub = "One moment"
        return parts.hold(name, title, about=name, sub=sub, ok=ok, icon=icon, busy=busy,
                          on_ok=lambda app: self.ask(app, verb))


class MotionSheet(RadioSheet):
    """Goes back to the top whenever it is made of other blocks. The row that was held may have
    been further down, and who has switched it on has to see the word."""

    def __init__(self, part: RadioPart) -> None:
        super().__init__(part)
        self._names: List[str] = []

    def draw(self, m: Model, clock: Clock, held: float):
        names = [block.name for block in self.blocks(m, clock)]
        if names != self._names and not held:
            self._names, self.view.focus, self.view.offset = names, "", 0
        return super().draw(m, clock, held)


# --------------------------------------------------------------------------- #
# the cards
# --------------------------------------------------------------------------- #
def _rows(m: Model, *rows: Block) -> List[Block]:
    return [parts.text("readonly", READONLY)] if m.readonly else list(rows)


def _ears(v: dict) -> List[Block]:
    """The extra ears in other rooms, only where there are some. They are set up on the page."""
    said = v["ears"].get("all") if isinstance(v.get("ears"), dict) else None
    ears = [e for e in said if isinstance(e, dict)] if isinstance(said, list) else []
    if not ears:
        return []
    out = [str(e.get("room") or "") for e in ears if e.get("state") not in ("on", "updates")]
    return [parts.row("ears", "Ears", value=f"{len(ears) - len(out)} of {len(ears)}",
                      sub=f"Not heard: {', '.join(out)}" if out else
                      ", ".join(str(e.get("room") or "") for e in ears))]


def _small_print() -> List[Block]:
    return [parts.text(name, words) for name, words in SMALL_PRINT]


def _step(v: dict) -> str:
    """The step of "Look round", "" when nobody turns round."""
    step = v["round"].get("step") if isinstance(v.get("round"), dict) else ""
    return step if step in ROUND else ""


def _test(v: dict) -> dict:
    return v["test"] if isinstance(v.get("test"), dict) else {}


def _tested_rooms(v: dict) -> str:
    """What a walk through the rooms has shown. It is done with a phone: the box must stay where it
    is, so there is no walk here."""
    rooms = v["rooms"] if isinstance(v.get("rooms"), dict) else {}
    proof = rooms["proof"] if isinstance(rooms.get("proof"), dict) else {}
    return WALKING if rooms.get("walk") else str(proof.get("short") or "")


def _watch(v: dict) -> dict:
    """Which lines count."""
    return _of(v, "watch")


def _of(v: dict, name: str) -> dict:
    return v[name] if isinstance(v.get(name), dict) else {}


def _names(v: dict) -> Dict[str, str]:
    """The rooms of the home in the owner's order: id -> name."""
    said = _of(v, "rooms").get("list")
    return {str(r["id"]): str(r["name"]) for r in said if isinstance(r, dict) and r.get("id")
            and r.get("name")} if isinstance(said, list) else {}


def _watched(v: dict) -> List[str]:
    said, names = _of(v, "rooms").get("watched"), _names(v)
    return [i for i in said if isinstance(i, str) and i in names] if isinstance(said, list) else []


def _told(v: dict) -> Dict[str, str]:
    """What the box tells of the watched rooms, {} while the whole home is told. The box alone
    decides that; here it is only shown."""
    rooms = _of(v, "rooms")
    if not _watched(v):
        return {}
    said = _of(rooms, "tells_say")
    tells = str(rooms.get("tells") or "")
    bright = tells in ("here", "all") or tells == "likely" and rooms.get("likely") is True
    return {"word": str(said.get("word") or ""), "small": str(said.get("small") or ""),
            "tells": tells, "bright": "yes" * bright}


def _told_word(word: str, small: str, told: Dict[str, str], now: str) -> Tuple[str, str, bool]:
    """The large word while only some rooms are told, the line below it, and whether it is green.
    The quick values are a second ahead of what the box says about rooms: until that is there,
    a movement has no room, and a calm home is quiet whatever was told before."""
    if now == "still":
        return ("Quiet" if word == WORDS["still"][0] else word), small, False
    if now != "moving":
        return word, small, False
    if not told["tells"] or not told["word"]:
        return (*NOT_YET, False)
    return told["word"], small, bool(told["bright"])


def _how_many(watch: dict) -> str:
    """"3", or "2 of 3" when one of them was not measured."""
    found = [int(x) for x in str(watch.get("quiet") or "").split() if x.isdigit()]
    return " of ".join(map(str, found[:2])) or "one of the"


def _next(v: dict) -> str:
    """The step that "Test it" begins with now, "" before the first one."""
    step = TEST.get(str(_test(v).get("next")), "")
    return f"next: {step[:1].lower()}{step[1:]}" if step else ""


def _breath(pulse: dict) -> Optional[float]:
    """Breaths a minute of the surest one who keeps still."""
    still = pulse.get("still")
    return number(still[0].get("rate")) if isinstance(still, list) and still \
        and isinstance(still[0], dict) else None


def _breathes(v: dict, sure: str) -> str:
    still = v.get("still")
    near = still[0].get("near") if isinstance(still, list) and still \
        and isinstance(still[0], dict) else ""
    return " ".join(([f"Near the line to {near}."] if near else [])
                    + ([f"{sure} sure."] if sure else []))


def _sure(pulse: dict, what: str) -> str:
    """How sure it is of the large word, "" where nothing is known of that."""
    said = pulse.get("sure") if isinstance(pulse.get("sure"), dict) else {}
    percent = number(said.get(what))
    return f"{percent:.0f} %" if percent is not None and 50 <= percent <= 99 else ""


def _would_show(pulse: dict) -> str:
    """For quiet: how often somebody who walks near these lines would be noticed."""
    tenths = _sure(pulse, "word")
    return f"{tenths[0]} of 10 walks would show." if tenths else ""


def _helping(v: dict) -> str:
    """Who helps, for the time in which nothing moves."""
    found, using = number(v.get("found"), 0), number(v.get("using"), 0)
    return f"{using:.0f} of {found:.0f} devices help." if found > 1 else "Only the router is heard."


def _where(words: str) -> Block:
    """Always three lines high: it changes while a row below it is being held."""
    return replace(parts.text("where", words, limit=3), height=45, rows=())


def _word(word: str, small: str = "", *, room: bool = False, bright: bool = False,
          level: Optional[float] = -1.0, sure: str = "", high: int = 0) -> Block:
    """The one thing to know, as large as it fits; a long one takes two lines. ``room``: keep the
    room for ``small`` also without it. ``bright``: filled with green. ``level``: how much moves, as
    a bar with a mark at the limit (0.4); None: not measured, below 0: no bar. ``sure``: in percent,
    behind the small line when there is room for it: the word stays as large as it was. ``high``:
    always as high as a word of so many lines, for one that changes between short and long; the small
    line stands there only when the word leaves room for it."""
    barred = level is None or level >= 0
    size = size_for(word, w.INNER, "title", (20, 18, 17, 16, 15, 14))
    if text_width(f"{small}  {sure}", "strong", 11) > w.INNER:
        sure = ""
    lines: Sequence[str] = (word,)
    if text_width(word, "title", size) > w.INNER:
        size = 16 if not high else next(
            (s for s in (16, 15, 14, 13) if len(wrap(word, w.INNER, "title", s)) <= high), 12)
        lines = wrap(word, w.INNER, "title", size)
    if high and len(lines) > high:
        lines = (*lines[:high - 1], f"{lines[high - 1][:-1]}…")
    if high and len(lines) == high:
        small = ""
    step = size + 1

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, _, y1 = box
        if bright:
            c.rect(box, fill=OK, radius=5)
        else:
            w.card(c, box)
        if barred:
            _bar(c, (x0 + w.PAD, y1 - 7, x0 + w.PAD + w.INNER, y1 - 4), level, bright)
            y1 -= 5
        c.lines(x0 + w.PAD, y0 + 20, lines, width=w.INNER, step=step, face="title", size=size,
                colour=BG if bright else INK)
        c.text(x0 + w.PAD, y1 - 7, small, width=w.INNER, face="strong",
               colour=BG if bright else DIM)
        if sure:
            c.text(x0 + w.PAD, y1 - 7, sure, width=w.INNER, face="strong",
                   colour=BG if bright else DIM, align="right")
    return Block("word", (28 + 17 * (high - 1) if high else 28 + step * (len(lines) - 1) + (
        15 if small or room else 0)) + (5 if barred else 0), paint)


def _bar(c: Canvas, box, level: Optional[float], bright: bool) -> None:
    x0, y0, x1, y1 = box
    c.rect(box, fill=mix(OK, BG, .3) if bright else LINE)
    c.rect((x0, y0, x0 + round((x1 - x0) * min(1.0, level or 0.0)), y1), fill=BG if bright else OK)
    at = x0 + round((x1 - x0) * .4)
    c.rect((at, y0 - 1, at + 1, y1 + 1), fill=INK)


SONAR, MARK = 72, 78                            # pixels across, so that they are on the first screen


def _sonar(v: dict, pulse: dict, turn) -> Block:
    def paint(c: Canvas, box, look: Look) -> None:
        back = w.card(c, box, focused=look.focused)
        sonar.paint(c, (box[0] + box[2] - SONAR) // 2, box[1] + 1, SONAR, v, pulse, back)
    return Block("curve", SONAR + 2, paint, on_ok=turn, ok="1 min")


def _turning(quick: dict, v: dict) -> Block:
    left = number(quick.get("left"))

    def paint(c: Canvas, box, look: Look) -> None:
        back = w.card(c, box)
        x, y = (box[0] + box[2] - MARK) // 2, box[1] + 1
        sonar.turning(c, x, y, MARK, quick, v, back)
        if left is not None:
            c.text(x + MARK // 2 - 20, y + MARK // 2 + 7, f"{math.ceil(left)}", width=40, face="title", size=20,
                   align="center")
    return Block("turning", MARK + 2, paint)


def _curve(values: Sequence[Optional[float]], hour: bool, turn) -> Block:
    """The last minute as a curve, or the last hour as columns, on 120 x 34 pixels: two for each
    of the 60 values. What was not measured stays a gap."""
    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        w.card(c, box, focused=look.focused)
        plot = (x0 + 1, y0 + 3, x1 - 1, y1 - 14)
        if hour:
            _columns(c, plot, values)
        else:                                   # the engine puts the limit at 0.4
            w.graph(c, plot, [x for x in values for _ in (0, 1)], OK, mark=.4)
            c.line([(plot[0], plot[3]), (plot[2] - 1, plot[3])], LINE)
        c.text(x0 + w.PAD, y1 - 4, "1 h ago" if hour else "1 min ago", width=60, size=10,
               colour=MUTED)
        c.text(x1 - w.PAD - 40, y1 - 4, "now", width=40, size=10, colour=MUTED, align="right")
    return Block("curve", 51, paint, on_ok=turn, ok="sonar" if hour else "1 hour")


def _columns(c: Canvas, plot, values: Sequence[Optional[float]]) -> None:
    """A column for each minute, as high as the share of it that had movement. A calm minute has
    only its piece of the line at the bottom, one that was not measured not even that."""
    x0, y0, _, y1 = plot
    for x, share in zip(range(x0, x0 + 2 * len(values), 2), values):
        if share is not None:
            c.rect((x, y1, x + 2, y1 + 1), fill=LINE)
        if share:
            c.rect((x, y1 - max(3, round((y1 - y0) * share)), x + 2, y1), fill=OK)


# --------------------------------------------------------------------------- #
# from the engine's numbers to words and shares
# --------------------------------------------------------------------------- #
def _sixty(values: object, full: float) -> List[Optional[float]]:
    """The newest 60 as shares of ``full``, None for what is missing or no number."""
    known = [number(x) for x in values][-60:] if isinstance(values, list) else []
    return [None] * (60 - len(known)) + [
        None if x is None else min(1.0, max(0.0, x / full)) for x in known]


def _lasted(seconds: float) -> str:
    """"12 s", "12 min", and never more than the hour that is kept."""
    s = int(seconds)
    return "over 1 h" if s >= 3600 else f"{s} s" if s < 120 else f"{s // 60} min"


def _hour_in_words(hour: Sequence[Optional[float]]) -> str:
    """One line: a second one would push it off the first screen."""
    of = sum(share is not None for share in hour)
    moved = sum(bool(share) for share in hour)
    if not of:
        return "No minute to show."             # none is over, or none had an answer
    if not moved:
        return f"None seen in {of} min."
    return choose((f"Moved in {moved} of {of} min.", f"In {moved} of {of} min."), w.INNER,
                  "text", 10)
