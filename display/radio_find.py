# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Find it on the panel: choose a device, carry the box through the rooms, read one word.

The list of devices is the feature's own sheet. OK on a device opens the meter at once and asks
the engine (core/radio/part_find.py) to start; OK on the meter means "here it is" and asks for
the place, with ready answers, because the panel has no keyboard. LEFT ends the search.

Every word about warm and cold comes from the engine, so that panel and dashboard say the same.
Without fresh values there is no such word: an old "Very hot" would lead to the wrong room.
"""
from __future__ import annotations

from typing import List, Optional, Sequence, Tuple

from core.radio import places
from core.radio.parts import Answer
from display import page_air, parts, radio_parts
from display import widgets as w
from display.gfx import CYAN, DIM, INK, LINE, MUTED, OK, WARN, WIDTH, Canvas, size_for, \
    text_width, wrap
from display.model import Model
from display.overlays import Message
from display.pages import Block, Clock, Frame, Layout, Look
from display.radio_parts import RadioPart, radio_part
from display.sheets import Choice, Sheet

KEY = "find"
SHOWS = f"radio-{KEY}"                      # what the sheets here show, for facts.look_at
EARS = {"board": "big antenna", "adapter": "USB adapter", "link": "Pi's own Wi-Fi",
        "search": "a search"}
SETTLE_S = 3.0                              # after a start the last view can still be the old one
LISTENING = {"word": "Listening", "hint": "Walk slowly. Stand still now and then."}
NO_NEWS = {"word": "One moment", "hint": "No news just now. Trying again."}
WEAKEST, STRONGEST = -95, -35               # dBm: the lower and the upper end of the curve
METER_H = 127                               # fills the window of a sheet

STARTING, RUNNING, ENDED = "starting", "running", "ended"


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _rows(value: object) -> List[dict]:
    return [r for r in value if isinstance(r, dict)] if isinstance(value, list) else []


def _name(device: dict) -> str:
    return str(device.get("name") or device.get("ip") or "")


def _ear(v: dict) -> str:
    ear = EARS.get(str(v.get("source")), "")
    return f"{ear}, 5 GHz" if ear and v.get("band") == "5" else ear


def _device(v: dict, key: str) -> dict:
    """What the engine says of the device with this key; {} when it does not name it."""
    return next((d for d in (_dict(v.get("target")), *_rows(v.get("candidates")))
                 if d.get("key") == key), {})


# --------------------------------------------------------------------------- #
# the list
# --------------------------------------------------------------------------- #
@radio_part
class FindPanel(RadioPart):
    key, title, icon, order = KEY, "Find it", "target", 40

    def awake(self, v: dict) -> bool:
        return bool(v.get("active"))

    def blocks(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        if "candidates" not in v or v["state"] == "waiting":
            return self.trouble(v) or [parts.waiting()]
        rows, remarks = self._devices(v, m.readonly), []
        if v.get("note"):
            remarks.append(parts.text("note", str(v["note"])))
        remarks.append(parts.text("phones", "What looks like a phone is not in this list."))
        if m.readonly:
            return [parts.text("read-only", "This panel is set to read-only: it starts no "
                                            "search."), *self.trouble(v), *rows, *remarks]
        remarks.append(parts.text("battery", "Unplug the box only if its battery is connected."))
        # What only limits the choice stands below it. What prevents a start comes first.
        if v["state"] in ("ok", "not_installed"):
            return [*rows, *self.trouble(v), *remarks]
        return [*self.trouble(v), *rows, *remarks]

    def _devices(self, v: dict, readonly: bool) -> List[Block]:
        target = _dict(v.get("target")) if v.get("active") else {}
        out = [self._searching(target, readonly)] if target else []
        others = [d for d in _rows(v.get("candidates")) if d.get("key") != target.get("key")]
        out += [self._row(d, readonly) for d in others if not d.get("cable")]
        cable = [self._row(d, readonly) for d in others if d.get("cable")]
        return out + ([parts.heading("cable", "Not heard on Wi-Fi so far"), *cable] if cable else [])

    def _searching(self, target: dict, readonly: bool) -> Block:
        """It has the name of the device's own row, so that the highlight stays on the device
        when a search begins or ends."""
        def look(app) -> None:
            app.open(MeterSheet(self, str(target.get("key")), _name(target),
                                door=target.get("door") is True, search=target.get("id")))
        return parts.row(f"dev-{target.get('key')}", _name(target), icon="target", edge=True,
                         sub="Searching now", on_ok=None if readonly else look, ok="look")

    def _row(self, d: dict, readonly: bool) -> Block:
        key, name = str(d.get("key")), _name(d)
        what = str(d.get("what") or "")
        below = str(d.get("place") or "") or (str(d.get("ip") or what) if d.get("name") else what)
        heard, dbm = d.get("heard"), d.get("rssi")

        def paint(c: Canvas, box, look: Look) -> None:
            x0, y0, x1, y1 = box
            back = w.card(c, box, focused=look.focused)
            if heard is None or heard and dbm is None:      # nobody knows how well
                w.icon(c, "device", x0 + 5, y0 + 4, CYAN, back, size=11)
            else:
                page_air.bars(c, x0 + 5, y0 + 4, dbm if heard else None, CYAN)
            room = x1 - x0 - (26 if readonly else 34)
            c.text(x0 + 22, y0 + 13, name or what or key, width=room, face="strong")
            c.text(x0 + 22, y0 + 26, below, width=room, size=10, colour=DIM)
            if not readonly:
                w.arrow(c, x1 - 10, (y0 + y1) // 2 - 4, "right",
                        CYAN if look.focused else MUTED, size=7)
        return Block(f"dev-{key}", 31, paint, ok="" if readonly else "start",
                     on_ok=None if readonly else lambda app: look_for(self, app, key, name))


def look_for(part: RadioPart, app, key: str, name: str, door: bool = False) -> None:
    """Search for this device. The meter is there at once; a refusal closes it and says why.
    ``door``: follow the hotspot that the device has opened."""
    sheet = MeterSheet(part, key, name, door=door)
    if sheet.start(app):
        app.open(sheet)


def find_row(key: str, m: Model, door: bool = False) -> List[Block]:
    """For the other sheets that show a device: a row that leads to it, or [] when it cannot be
    looked for. Who can be is decided in the engine only, by its list of candidates."""
    v = m.radio.part(KEY)
    device = _device(v, key)
    if m.readonly or not (device or door and v.get("state") == "ok"):
        return []
    return [parts.row("find", "Find this device", icon="target", lines=2, ok="start",
                      on_ok=lambda app: look_for(radio_parts.RADIO[KEY], app, key,
                                                 _name(device), door))]


# --------------------------------------------------------------------------- #
# the meter
# --------------------------------------------------------------------------- #
class MeterSheet(Sheet):
    """One search. The engine numbers them, and this sheet shows only its own: another one may
    have begun in the dashboard since."""

    shows = SHOWS

    def __init__(self, part: RadioPart, key: str, name: str, *, door: bool = False,
                 search: Optional[int] = None) -> None:
        """``search``: the number of one that runs already; without it, :meth:`start` one."""
        super().__init__()
        self.part, self.key, self.title, self.door = part, key, name or part.title, door
        self.search = search
        self.asking = False                 # the answer to a start is not there yet
        self.answered = float("-inf")       # when it came, by the steady clock
        self.left = False                   # LEFT was pressed while the panel was busy

    # --- asking the engine ----------------------------------------------------
    def start(self, app) -> bool:
        """Begin, or begin again. False when the panel could not even ask. Whatever is in the
        way is told by :meth:`RadioPart.ask`."""
        door = {"door": True} if self.door else {}
        self.asking = self.part.ask(app, "start", self._started, key=self.key, **door)
        return self.asking

    def _started(self, app, answer: Answer) -> None:
        self.asking = False
        if answer.ok:
            self.search, self.answered = answer.data.get("id"), app.clock()
            if self.left:
                self._stop(app)
        elif self.search is None:           # it never ran: there is nothing to go back to
            _drop(app, self)

    def _stop(self, app) -> None:
        """The panel asks one thing at a time. While it waits for an answer, the stop follows
        when that is there."""
        self.left = app.job is not None
        if not self.left:
            self.part.ask(app, "stop", silent=True)

    def _phase(self, v: dict, now: float) -> str:
        if self.asking:
            return STARTING
        target, ended = _dict(v.get("target")), _dict(v.get("ended"))
        if v.get("active") and self._mine(target):
            return RUNNING
        return ENDED if self._mine(ended) or now - self.answered >= SETTLE_S else STARTING

    def _mine(self, search: dict) -> bool:
        return search.get("key") == self.key and search.get("id") == self.search

    def _pulse(self, m: Model, phase: str, now: float) -> dict:
        p = m.radio.pulse(KEY)
        if phase == RUNNING and p.get("id") == self.search:
            return p
        return LISTENING if phase == STARTING or now - self.answered < SETTLE_S else NO_NEWS

    # --- the picture ------------------------------------------------------------
    def awake(self, m: Model) -> bool:
        return self.part.awake(m.radio.part(KEY))

    def draw(self, m: Model, clock: Clock, held: float) -> Frame:
        v = m.radio.part(KEY)
        self.title = _name(_device(v, self.key)) or self.title
        phase = self._phase(v, clock.t)
        waits = phase != ENDED and self._pulse(m, phase, clock.t).get("word") == "Listening"
        self.moving = 4.0 if m.radio.fresh and (waits or _saving(m)) else 0.0
        return super().draw(m, clock, held)

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        if not m.radio.fresh:
            return [parts.text("off", m.radio.why, sign="clock", size=12) if m.radio.why
                    else parts.waiting()]
        if _saving(m):
            return [parts.waiting("saving", "Saving")]
        v = m.radio.part(KEY)
        phase = self._phase(v, clock.t)
        if phase == ENDED:
            return self._over(v)
        return [_meter(self._pulse(m, phase, clock.t), self.here), *self._details(v)]

    def _over(self, v: dict) -> List[Block]:
        ended = _dict(v.get("ended")) if self._mine(_dict(v.get("ended"))) else {}
        why = ended.get("why") or v.get("state") == "error" and v.get("why") or \
            "The search has ended."
        rows = [parts.row("here", "Here it is", icon="check", on_ok=self.here)]
        if ended.get("again") is not False:
            rows.insert(0, parts.row("again", "Look again", icon="again", ok="start",
                                     on_ok=self.start))
        for size in (12, 11, 10):           # the rows stay in view, whatever the reason
            out = [parts.text("ended", str(why), sign="clock", colour=INK, size=size), *rows]
            layout = Layout(out)
            if layout.height <= layout.window:
                break
        return out

    def _details(self, v: dict) -> List[Block]:
        """Below the meter: which device it is, in full, and what to think of the meter."""
        d, out, short = _device(v, self.key), [], []
        if text_width(self.title, "title", 13) > WIDTH - 17:        # cut in the title
            out.append(parts.text("name", self.title, size=11))
        for label, value in (("Place", d.get("place")), ("Address", d.get("name") and d.get("ip")),
                             ("What", d.get("what")), ("Ear", _ear(v))):
            if value and text_width(str(value), "strong", 11) > w.INNER:
                out.append(parts.text(label, f"{label}: {value}"))
            elif value:
                short.append((label, str(value)))
        out += [parts.pairs("facts", short)] if short else []
        out += [parts.text("note", str(v["note"]))] if v.get("note") else []
        return [*out, parts.text("walls", "An experiment. Walls and your own body change what is "
                                          "heard: compare one spot with the next.")]

    def press(self, app, key: str, at: float) -> None:
        if key != "left":
            super().press(app, key, at)
            return
        phase = self._phase(app.model().radio.part(KEY), app.clock())
        app.close()
        if phase != ENDED:                  # else another search may run by now
            self._stop(app)

    # --- the place ------------------------------------------------------------
    def here(self, app) -> None:
        """Where is it? The present place, the rooms of this home and places used before, then the ready words."""
        v = app.model().radio.part(KEY)
        now = str(_device(v, self.key).get("place") or "")
        used = v.get("used") if isinstance(v.get("used"), list) else []
        own = [now] if now else []
        own += [str(p) for p in used if p and p != now]
        options = [(p, *_split(p)) for p in own]
        options += [(room, room, "") for room in places.ROOMS if room not in own]
        if now:
            options.append(("", "No place", "Forget the saved one."))
        sheet = _Answers("Where is it?", options, now or None,
                         lambda app, place: self._chosen(app, sheet, place))
        app.open(sheet)

    def _chosen(self, app, sheet: "_Answers", place: str) -> None:
        if not place or places.room_of(place) != place:        # a whole answer: none, or "Kitchen, on a shelf"
            self._save(app, place)
            return

        def exactly(app, spot: str) -> None:
            _drop(app, sheet)
            self._save(app, f"{place}, {spot[0].lower()}{spot[1:]}" if spot else place)
        app.open(sheet)                     # where LEFT leads back to
        app.open(_Answers("Where exactly?", [("", place, "Only the room."), *(
            (spot, spot, "") for spot in places.SPOTS)], None, exactly))

    def _save(self, app, place: str) -> None:
        named = bool(_device(app.model().radio.part(KEY), self.key).get("name"))

        def done(app, answer: Answer) -> None:
            if answer.ok:                   # the engine has ended the search
                _drop(app, self)
                app.tell(saved(self.title, str(answer.data.get("place") or place), named))
            elif self.left:
                self._stop(app)
        self.part.ask(app, "place", done, key=self.key, text=place)


def saved(device: str, place: str, named: bool) -> Message:
    """``place`` "": the saved one was forgotten."""
    return Message("Saved", (device, place, "The report shows it from now on." if named else
                             "It has no name yet. Give it one in the dashboard, under Assets.")
                   if place else (device, "Its place is forgotten."), good=True)


class _Answers(Choice):
    """Ready answers. Whoever chooses one is still looking: the search goes on meanwhile."""

    shows = SHOWS

    def awake(self, m: Model) -> bool:
        return bool(m.radio.part(KEY).get("active"))


def _saving(m: Model) -> bool:
    return m.job is not None and m.job.what == "radio place"


def _drop(app, sheet: Sheet) -> None:
    """Close this sheet, also when another one lies over it."""
    if app.overlay is sheet:
        app.close()
    elif sheet in app.under:
        app.under.remove(sheet)


def _split(place: str) -> Tuple[str, str]:
    """A place as the title of a row and the line below it: cut at its comma, else where the
    title is full."""
    room, _, spot = place.partition(",")
    if room.strip() and text_width(room, "strong", 12) <= w.INNER - 15:
        return room.strip(), spot.strip()
    first = wrap(place, w.INNER - 15, "strong", 12)[0]
    return first, place[len(first):].strip()


def _meter(p: dict, on_ok) -> Block:
    """The card that is read while walking. Each line has one fixed place, so that nothing
    jumps. Before the first value there is a word and what to do."""
    word, say, hint = (str(p.get(f) or "") for f in ("word", "say", "hint"))
    step, series = p.get("step"), p.get("series")

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        back = w.card(c, box, focused=look.focused)
        x, room = x0 + w.PAD, w.INNER
        c.text(x, y0 + 30, word, width=room, face="title",
               size=size_for(word, room, "title", (28, 26, 24, 22, 20, 18, 16, 15)),
               colour=DIM if say and step is None else INK)
        if not say:
            if word == "Listening":
                w.dots(c, x + 1, y0 + 41, look.t, back)
            c.lines(x, y0 + 66, wrap(hint, room, "text", 11), width=room, step=14, colour=DIM)
            return
        _steps(c, x + 1, y0 + 38, step)
        c.text(x, y0 + 73, say, width=room, face="strong",
               size=size_for(say, room, "strong", (12, 11)),
               colour={"good": OK, "trouble": WARN}.get(str(p.get("mood")), INK))
        c.text(x, y0 + 86, hint, width=room, size=10, colour=DIM)
        _curve(c, (x0 + 1, y0 + 90, x1 - 1, y1 - 14), series or ())
        c.text(x, y1 - 4, "1 min ago", width=60, size=10, colour=MUTED)
        c.text(x1 - w.PAD - 40, y1 - 4, "now", width=40, size=10, colour=MUTED, align="right")
    return Block("meter", METER_H, paint, on_ok=on_ok, ok="here it is")


def _steps(c: Canvas, x: int, y: int, step: Optional[int]) -> None:
    """Six bars that rise. Cyan like every gauge here, and all of them green at the top, because
    that is the goal. Never red or amber: here they mean danger and trouble."""
    for i in range(6):
        lit = step is not None and i <= step
        c.rect((x + 18 * i, y + 15 - 3 * i, x + 18 * i + 14, y + 20), radius=2,
               fill=LINE if not lit else OK if step == 5 else CYAN)


def _curve(c: Canvas, box, series: Sequence[Optional[float]]) -> None:
    """The last minute, two pixels for each second. The scale is always the same, so that two
    spots can be compared; where nothing was heard there is a gap."""
    shares = [None if dbm is None else (dbm - WEAKEST) / (STRONGEST - WEAKEST)
              for dbm in series[-60:] for _ in (0, 1)]
    w.graph(c, box, [None] * (box[2] - box[0] - len(shares)) + shares, CYAN)
    c.line([(box[0], box[3]), (box[2] - 1, box[3])], LINE)
