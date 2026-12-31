# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Live picture of the air on the panel: how busy the 2.4 GHz band is right now, as a picture that
runs from top to bottom, and below it what that probably is.

While the board looks about ten times a second, a row is a tenth of a second and the picture
runs. Else (the board must rest, or the picture stands still) a row is a second. Both have the
same place and the same size, so nothing jumps when the pace changes.

Opening the sheet is the wish to see it, so it asks the engine (core/radio/part_air.py) to begin;
looking keeps it going, and nobody has to end it. The picture is the highlighted block, not the
names below it: a name that comes must never scroll the picture away.

Below the names: the part of the band to look at (the same looks, only larger, nothing changes on
the board), and "Record a minute". The box studies a recording by itself, and what it has found
stands here afterwards. Looking at it closely, longer ones and downloads are the dashboard's. The
last row leads to 5 GHz, a picture of another kind (``radio_air_five.py``).

Rows and names come from the engine, a row as text with one letter for each MHz. What nobody
listened to is hatched, what was listened to without hearing anything strong is dark. The two
must never look alike.
"""
from __future__ import annotations

import math
import time
from functools import lru_cache
from statistics import mean
from typing import Dict, List, NamedTuple, Optional, Sequence, Tuple

from core.radio import air_range, air_words, client
from core.radio.air_rules import CHANNELS, centre
from core.radio.air_watch import LETTERS, NOT_HEARD
from core.radio.files import number
from core.radio.parts import Answer
from display import parts, radio_air_five, radio_parts
from display import widgets as w
from display.gfx import (CARD, CYAN, DIM, INK, LINE, MUTED, WHITE, Canvas, Colour, Image,
                         ImageChops, mix, text_width)
from display.model import Model, RadioNow
from display.overlays import Message
from display.pages import Block, Clock, Layout, Look
from display.pi_sheets import card
from display.radio_parts import RadioPart, radio_part
from display.sheets import Sheet

WIDE = 120                                  # pixels for the 84 MHz: a card from edge to edge
BARS = 14                                   # how high the bars above the picture can get
FALL = 40                                   # ... and how high the picture is, in pixels: more, and
                                            # the names would leave the first screen
HATCH = mix(CARD, LINE, .8)
BEHIND = mix(CARD, CYAN, .3)                # the bars of the last minute, behind those of now
MOST = 3                                    # names that fit below the picture without scrolling
LINE_H = 13                                 # ... each on a line of so many pixels
BEGIN_S = 3.0                               # after a start "Listening" stands there so long, then
                                            # the button again if the engine still shows nothing

BRIGHT = "Bright = more often"
READONLY = ("This panel is set to read-only. Start the picture on the dashboard, then it shows "
            "here too.")
ENDED = {"hour": "an hour is over", "stopped": "it was stopped", "guard": ""}
RUNNING = "Each row is a tenth of a second."
BEFORE = "The bars are the last second. Faint behind them: the last minute."
STANDING = "Each row is about one second."
HOW_TO_READ = (
    "Left to right: Wi-Fi channels 1 to 13. Top: now. {}",
    "Brighter means more often, not stronger. Hatched: not listened.",
    "Only strong, near senders show, and only on 2.4 GHz. A dark spot may still be in use.",
    "It tells the kind of sender, never which device.")
LARGER = "It shows the same looks larger. The board always listens to the whole band."
SHOWS = ("all", "own", "wifi-1", "wifi-6", "wifi-11", "ble")       # OK goes on to the next one
_BETTER = {"sure": 0, "likely": 1, "maybe": 2}


class Rows(NamedTuple):
    """What the picture is made of, the newest row first, "" where nobody listened."""
    rows: Sequence[str] = ()
    high: int = 2                           # pixels of a row
    now: int = 5                            # rows that the bars are the mean of
    minute: Sequence[str] = ()              # the seconds that the faint bars behind are the mean of


# --------------------------------------------------------------------------- #
# what the engine says, whatever state it is in
# --------------------------------------------------------------------------- #
def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _list(found: object) -> List[dict]:
    return [x for x in found if isinstance(x, dict)] if isinstance(found, list) else []


def _labels(v: dict) -> List[dict]:
    return _list(v.get("labels"))


def _own_channel(v: dict) -> Optional[int]:
    channel = v.get("own_channel")
    return channel if type(channel) is int and 1 <= channel <= 13 else None


def _sure(label: dict) -> str:
    """How sure: one of three words, or none (what is new or unknown has none)."""
    word = label.get("sure")
    return word if isinstance(word, str) and word in _BETTER else ""


def _clean(found: object, most: int) -> List[str]:
    """The newest rows that there is room for. [] when there is nothing to see in them."""
    rows = [row if isinstance(row, str) and len(row) == CHANNELS else ""
            for row in found[:most]] if isinstance(found, list) else []
    return rows if any(rows) else []


def _rows(radio: RadioNow) -> Rows:
    """Tenths of a second while the board looks that often, else seconds."""
    pulse = radio.pulse("air")
    if radio.runs:
        rows = _clean(_dict(pulse.get("flow")).get("rows"), FALL)
        if rows:
            return Rows(rows, 1, 10, _clean(pulse.get("rows"), 60))
    return Rows(_clean(pulse.get("rows"), FALL // 2))


def _shows(own: Optional[int]) -> List[str]:
    """What the row "Show" goes through: no channel twice."""
    return [c for c in SHOWS if c != ("own" if own is None else f"wifi-{own}")]


def _show_name(choice: str, own: Optional[int]) -> str:
    return {"all": "Whole band", "own": f"Yours, {own}", "ble": "Bluetooth"}.get(
        choice, f"Channel {choice[5:]}")


def _cut(seen: Rows, places: Sequence[int]) -> Rows:
    """Only these places of every row."""
    def cut(rows: Sequence[str]) -> List[str]:
        return ["".join([row[n] for n in places]) if row else "" for row in rows]
    return seen._replace(rows=cut(seen.rows), minute=cut(seen.minute))


def _reason(v: dict) -> List[Block]:
    if not v.get("why"):
        return []
    show = parts.warning if v.get("level") in ("warn", "bad") else parts.text
    return [show("why", str(v["why"]))]


def _pace(v: dict) -> str:
    """In short, why the picture does not run as quickly as it could; what OK opens says more."""
    note = v.get("pace_note")
    return "" if not note else "Looking closer" if note == air_words.PACE["oven"] else \
        "Slower for a while"


# --------------------------------------------------------------------------- #
# the picture
# --------------------------------------------------------------------------- #
def shade(share: float) -> Colour:
    """By the square root: on an ordinary day a channel is busy in 2 to 6 of 100 looks, and in
    proportion that would be black."""
    if share <= 0:
        return CARD
    root = math.sqrt(min(1.0, share))
    return mix(CARD, CYAN, .25 + .75 * root / .8) if root < .8 else \
        mix(CYAN, WHITE, (root - .8) / .2 * .7)


def _grey(colour: Colour) -> Colour:
    middle = round(sum(colour) / 3)
    return mix((middle, middle, middle), CARD, .35)


def _table(colours: Dict[str, Colour], channel: int) -> bytes:
    """One colour channel of each letter, for bytes.translate."""
    return bytes(colours.get(chr(i), CARD)[channel] for i in range(256))


_BRIGHT = {letter: shade(i / 20) for i, letter in enumerate(LETTERS)}
_FAINT = {letter: colour if letter == "0" else _grey(colour) for letter, colour in _BRIGHT.items()}
_TABLES = [[_table(colours, channel) for channel in range(3)] for colours in (_BRIGHT, _FAINT)]
_TWENTIETHS = {letter: i for i, letter in enumerate(LETTERS)}
_DEAF = bytes(0 if chr(i) in _BRIGHT else 255 for i in range(256))


@lru_cache(maxsize=1)
def _hatch():
    """Thin diagonal lines over the whole picture, as a mask."""
    return Image.frombytes("L", (WIDE, FALL), bytes(
        0 if (x + y) % 3 else 255 for y in range(FALL) for x in range(WIDE)))


def _fall(seen: Rows, still: bool):
    """The rows as one picture. It is drawn eight times a second, so whole rows go through
    tables: three thousand small rectangles would take the Pi far longer."""
    count, wide = FALL // seen.high, max((len(row) for row in seen.rows), default=CHANNELS)
    letters = "".join(row or NOT_HEARD * wide for row in seen.rows[:count])
    raw = letters.ljust(wide * count, NOT_HEARD).encode("ascii", "replace")
    picture = Image.merge("RGB", [Image.frombytes("L", (wide, count), raw.translate(table))
                                  for table in _TABLES[still]])
    deaf = Image.frombytes("L", (wide, count), raw.translate(_DEAF))
    picture = picture.resize((WIDE, count), Image.Resampling.BOX if wide > 60 else
                             Image.Resampling.NEAREST)
    if seen.high > 1:
        picture = picture.resize((WIDE, FALL), Image.Resampling.NEAREST)
    if deaf.getbbox():
        deaf = deaf.resize((WIDE, FALL), Image.Resampling.NEAREST)
        picture.paste(HATCH, (0, 0), ImageChops.multiply(deaf, _hatch()))
    return picture


def _heights(rows: Sequence[str]) -> List[int]:
    """How high the bar of each MHz is: the mean of these rows."""
    near = [row for row in rows if row]
    if not near:
        return []
    return [round(math.sqrt(sum(_TWENTIETHS.get(c, 0) for c in column) / len(near) / 20)
                  * (BARS - 1)) for column in zip(*near)]


def _at(mhz: float, wide: int = CHANNELS) -> int:
    """Where this MHz above 2400 is, in pixels from the left edge of the picture. ``wide``: how
    many the picture shows, for one that begins elsewhere."""
    return round(mhz * WIDE / wide)


def marks(own: Optional[int]) -> List[int]:
    """The Wi-Fi channels whose numbers stand below the picture: 1, 6, 11 and the own one, which
    takes the place of a neighbour, because two numbers side by side would touch."""
    if own is None:
        return [1, 6, 11]
    return sorted({own, *(n for n in (1, 6, 11) if abs(n - own) != 1)})


def _numbers(choice: str, own: Optional[int]) -> List[Tuple[int, str, bool]]:
    """What stands below the picture: (middle in pixels, text, is it the own channel?)."""
    if choice == "all":
        return [(_at(centre(ch) + .5), str(ch), ch == own) for ch in marks(own)]
    if choice == "ble":
        return [(20, "2402", False), (60, "2426", False), (100, "2480", False)]
    places = air_range.spots(choice, own)
    channel = own if choice == "own" else int(choice[5:])
    return [(16, str(2400 + places[0]), False), (60, f"ch {channel}", channel == own),
            (104, str(2400 + places[-1]), False)]


def picture(seen: Rows, own: Optional[int], *, over: str = "", on_ok=None,
            choice: str = "all") -> Block:
    """Bars for now, below them the rows, the newest on top. ``over``: a word on the picture of
    a time that has passed; it is grey then and has no bars, because nothing is known about
    now. ``choice``: the part of the band that fills it (``air_range``)."""
    word = over or ("" if seen.rows else "Listening")
    places = air_range.spots(choice, own)
    seen, wide = _cut(seen, places) if choice != "all" else seen, len(places)

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        w.card(c, box, focused=look.focused)
        left, floor, middle = x0 + 1, y0 + 1 + BARS, (x0 + x1) // 2
        for rows, colour in ((seen.minute, BEHIND), (seen.rows[:seen.now], CYAN)):
            for i, high in enumerate(() if over else _heights(rows)):
                c.rect((left + _at(i, wide), floor - high, left + _at(i + 1, wide), floor),
                       fill=colour)
        c.line([(left, floor), (x1 - 2, floor)], LINE)
        if seen.rows:
            c.paste(_fall(seen, bool(over)), left, floor + 1)
            for x in (40, 80) if choice == "ble" else ():      # three places far from each other
                c.rect((left + x - 1, floor + 1, left + x + 1, floor + 1 + FALL), fill=CARD)
        if word:
            half = text_width(word, "strong", 11) // 2 + 6
            c.rect((middle - half, floor + 4, middle + half, floor + 21), fill=CARD, radius=4)
            c.text(x0 + 3, floor + 16, word, width=x1 - x0 - 6, face="strong", align="center",
                   colour=DIM if over else INK)
            if not over:
                w.dots(c, middle - 9, floor + 23, look.t, w.CARD_ON if look.focused else CARD)
        for x, text, mine in _numbers(choice, own):
            face, colour = ("strong", CYAN) if mine else ("text", MUTED)
            size = text_width(text, face, 10)
            c.text(left + x - size // 2, y1 - 13, text, size=10, width=size, face=face,
                   colour=colour)
        c.text(x0 + 2, y1 - 3, "strong signals only", width=x1 - x0 - 4, size=10, colour=MUTED,
               align="center")
    return Block("picture", BARS + FALL + 25, paint, on_ok=on_ok, ok="explain" if on_ok else "")


# --------------------------------------------------------------------------- #
# the card below it
# --------------------------------------------------------------------------- #
def names(labels: Sequence[dict]) -> List[Tuple[str, str]]:
    """``(name, how sure)`` in the engine's order. What has the same short name (Bluetooth in use
    and in the background) is one line here, with the better word."""
    out: Dict[str, str] = {}
    for label in labels:
        name, sure = str(label.get("short") or "Unknown"), _sure(label)
        if name not in out or _BETTER.get(sure, 3) < _BETTER.get(out[name], 3):
            out[name] = sure
    return list(out.items())


def voice(lines: Sequence[Tuple[str, str]], remarks: Sequence[str], colour: Colour = INK) -> Block:
    """Names, each with how sure at the right, and remarks in small print."""
    count = len(lines) + len(remarks)

    def paint(c: Canvas, box, look: Look) -> None:
        w.card(c, box)
        x, base = box[0] + w.PAD, box[1] + 13
        for name, sure in lines:
            used = c.text(x, base, sure, width=w.INNER, size=10, colour=DIM, align="right")
            c.text(x, base, name, width=w.INNER - (used + 5 if used else 0), face="strong",
                   colour=colour)
            base += LINE_H
        c.lines(x, base - 1, remarks, width=w.INNER, step=LINE_H, size=10, colour=DIM)
    return Block("voice", 6 + LINE_H * count, paint,
                 rows=[17 + LINE_H * i for i in range(count - 1)])


def said(v: dict, pulse: dict) -> Block:
    """What the engine has to say about the picture: names, or why there are none."""
    say, found = _dict(v.get("say")), names(_labels(v))
    line, remark = str(say.get("line") or ""), str(say.get("remark") or "")
    usual = _pace(v) or BRIGHT
    colour = INK if v.get("level") in ("none", "good") else radio_parts.colour(v.get("level"))
    if line:
        return voice([(line, "")], [remark] if remark else [], colour)
    if len(found) > MOST:
        more = f"and {len(found) - MOST + 1} more"
        return voice(found[:MOST - 1], [more, remark] if remark else [more])
    if found:
        return voice(found, [remark or usual])
    left = pulse.get("names_in")
    if type(left) is int and left > 0:
        return voice([(f"Names in {left} s", "")], [remark or usual])
    if remark:
        return voice([("No names now", "")], [remark], colour)
    return voice([("Names will follow", "")], [usual])


class Explain(Sheet):
    """What stands behind the names, and how to read the picture, which goes on meanwhile."""

    title = "What it may be"

    def __init__(self, part: "AirPanel") -> None:
        super().__init__()
        self.part, self.shows = part, f"radio-{part.key}"

    def awake(self, m: Model) -> bool:
        return self.part.awake(m.radio.part(self.part.key))

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        v = m.radio.part(self.part.key)
        labels, say = _labels(v), _dict(v.get("say"))
        out = _reason(v)
        if v.get("pace_note"):
            out.append(parts.text("pace", str(v["pace_note"]), sign="clock"))
        if say.get("about"):
            out.append(card("say", str(say.get("line") or say.get("remark") or ""),
                            str(say["about"])))
        for i, label in enumerate(labels):
            out.append(card(f"name{i}", str(label.get("short") or "Unknown"),
                            str(label.get("about") or ""), value=_sure(label)))
        if not out:
            out.append(parts.text("none", "Names come after about 20 seconds of listening."))
        if v.get("note"):
            out.append(parts.text("note", str(v["note"])))
        return [*out, parts.heading("how", "How to read it"), *self._how(m)]

    def _how(self, m: Model) -> List[Block]:
        runs = _rows(m.radio).high == 1
        texts = [*((LARGER,) if self.part.choice != "all" else ()),
                 HOW_TO_READ[0].format(RUNNING if runs else STANDING),
                 *((BEFORE,) if runs else ()), *HOW_TO_READ[1:]]
        return [parts.text(f"how{i}", text) for i, text in enumerate(texts)]


def _minutes(seconds: float) -> str:
    return f"{int(max(0, seconds)) // 60}:{int(max(0, seconds)) % 60:02d}"


def _result(last: dict) -> Block:
    """What the newest recording has shown."""
    at, name = number(last.get("at"), 0.0), str(last.get("name") or "")
    title = name or f"Recorded {time.strftime('%H:%M', time.localtime(at))}"
    if last.get("state") == "studying":
        return parts.text("result", f"{title}: the box is studying it.", sign="clock")
    words = str(last.get("line") or "") or "The box could not study it."
    return card("result", title, words)


# --------------------------------------------------------------------------- #
# the sheet
# --------------------------------------------------------------------------- #
@radio_part
class AirPanel(RadioPart):
    key, icon, order = "air", "graph", 70
    title = "Live picture"

    def __init__(self) -> None:
        self.asked, self.steady = -math.inf, time.monotonic     # the last start, by this clock
        self.choice = "all"                     # the part of the band, until the sheet is closed
        self.chosen = False                     # somebody chooses: that row is beside the picture

    def open(self, app) -> None:
        """Begins by itself, except on a panel that changes nothing, and after the engine has
        stopped it because it did harm: that has to be read first."""
        self.choice, self.chosen = "all", False
        super().open(app)
        v = app.model().radio.part(self.key)
        if not app.readonly and not (v.get("state") == "off" and v.get("level") == "warn"):
            self.start(app, quiet=True)

    def start(self, app, *, quiet: bool = False) -> None:
        """Ask the engine to begin. "Listening" shows at once. It only listens, so it does not
        have to wait for another job of the panel. ``quiet``: a refusal opens no message,
        because the sheet says itself what is in the way."""
        self.asked, self.steady = app.clock(), app.clock

        def answered(a: Optional[Answer]) -> None:
            if a is not None and a.ok:
                return
            self.asked = -math.inf
            if not quiet:
                app.tell(Message(self.title, ((a and a.words) or "That did not work.",)))
        app.do("radio start", lambda: client.ask(app.config, self.key, "start", {}, "panel"),
               answered, look=True)

    def blocks(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        return [*self._low(v, m, clock), *radio_air_five.row(v)]

    def _low(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        """2.4 GHz."""
        pulse, own = m.radio.pulse(self.key), _own_channel(v)
        seen = _rows(m.radio)
        if self._beginning(v, clock.t):
            seen, v, pulse = Rows(), {**v, "state": "ok", "labels": [], "say": None}, {}
        choice = self.choice if self.choice in _shows(own) else "all"
        if v["state"] == "ok":
            two = [said(v, pulse), self._show_row(choice, own, pulse)]
            return [picture(seen, own, on_ok=lambda app: app.open(Explain(self)), choice=choice),
                    *(reversed(two) if self.chosen else two), *self._recording(v, m.readonly)]
        below = self._start_row(v, m.readonly) if v["state"] == "off" else _reason(v)
        if v.get("recording"):                  # it goes on by the clock, and says so
            below += self._recording(v, m.readonly)[:1]
        if not seen.rows:
            return below
        over = "Paused" if v["state"] == "waiting" else "Stopped"
        out = Layout([picture(seen, own, over=over, choice=choice), *below])
        # where there is no room for both, the reason counts more than an old picture
        return list(out.blocks) if out.height <= out.window else below

    def _show_row(self, choice: str, own: Optional[int], pulse: dict) -> Block:
        """OK goes on to the next part of the band. How busy it is: the last three seconds,
        because a number that changes ten times a second cannot be read."""
        def on(app) -> None:
            order = _shows(own)
            self.choice = order[(order.index(choice) + 1) % len(order)]
            self.chosen, app.overlay.view.offset = True, 0     # both can be seen now
        sub = "OK: one channel"
        if choice != "all":
            places = air_range.spots(choice, own)
            values = [b for row in _clean(pulse.get("rows"), 3)
                      if (b := air_range.busy(row, places)) is not None]
            sub = f"now {round(100 * mean(values))} of 100 looks" if values else "not listened"
        return parts.row("show", "Show", value=_show_name(choice, own), sub=sub, on_ok=on,
                         ok="next")

    def _recording(self, v: dict, readonly: bool) -> List[Block]:
        """The recording that runs, or the row that begins one, and what the last one showed."""
        now, out = _dict(v.get("recording")), []
        if now:
            seconds, until = number(now.get("seconds"), 0), number(now.get("until"))
            sub = f"{_minutes(until - seconds)} left" if until else f"for {_minutes(seconds)}"
            out.append(parts.row("record", "Recording", sub=sub if readonly else f"{sub}, OK: end",
                                 sub_colour=CYAN, ok="end", on_ok=None if readonly else self._end))
        elif not readonly:
            out.append(parts.row("record", "Record a minute", on_ok=self._begin, ok="record",
                                 sub="and study it"))
        last = next(iter(_list(v.get("recordings"))), None)
        if last:
            out.append(_result(last))
        return out

    def _begin(self, app) -> None:
        self.ask(app, "record", minutes=1, adapter=False, channel=None, name="")

    def _end(self, app) -> None:
        self.ask(app, "record_stop")

    def _start_row(self, v: dict, readonly: bool) -> List[Block]:
        """It does not run: the row that starts it, below the reason, or with it in short."""
        ended, reason = str(v.get("ended") or ""), _reason(v)
        if readonly:
            return [*(reason if v.get("level") == "warn" else []),
                    parts.text("readonly", READONLY)]
        short = ENDED.get(ended, "")
        row = parts.row("start", "Start again" if ended in ENDED else "Show the picture",
                        icon="play", sub=short, lines=2, on_ok=self.start, ok="start")
        return [row] if short else [*reason, row]

    def _beginning(self, v: dict, t: float) -> bool:
        """It was asked to start a moment ago, and what the engine shows is from before that."""
        return v.get("state") == "off" and t - self.asked < BEGIN_S

    def moving(self, v: dict, m: Model) -> float:
        """Only the dots beside "Listening" move. A second longer than they are shown, or the
        last picture with them would stay."""
        listening = v.get("state") == "ok" and not _rows(m.radio).rows
        return 4.0 if not v or listening or self._beginning(v, self.steady() - 1) else 0.0

    def awake(self, v: dict) -> bool:
        return bool(v.get("active"))
