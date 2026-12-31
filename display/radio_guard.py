# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Radio guard on the panel: does the box listen, since when, and is there somebody new on the
Wi-Fi? The first screen answers that without scrolling; every row leads to one more sheet.

What the guard cannot know now, it does not show: a "none" or a 0 would be a claim. The state
and its reason are the engine's own words (core/radio/guard_words.py). Every sheet finds its
device again by its address each time it is drawn, because the list changes while it is open.
"""
from __future__ import annotations

from datetime import datetime
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from core.radio import guard_words as words
from core.radio.parts import Answer
from display import parts, radio_parts, scan_setup
from display import widgets as w
from display.gfx import (CYAN, DANGER, DIM, INK, LINE, MUTED, OK, WARN, Canvas, Colour, choose)
from display.model import Model
from display.net_sheets import seconds
from display.overlays import Message
from display.page_air import bars
from display.pages import Block, Clock, Frame, Look
from display.pi_sheets import card, values
from display.radio_parts import RadioPart, radio_part
from display.sheets import Choice, Sheet
from display.words import ago, moment

KEY, SHOWS = "guard", "radio-guard"
DAY = 86400.0
LISTED = 20                                 # gaps
MOST_GAPS = 64                              # the engine keeps no more
SUB_W = 86                                  # the room below the title of a row with an icon
SETTLE_S = 2.0                              # from an answer until the engine's view shows it
KINDS = ("Phone", "Tablet", "Computer", "TV", "Speaker", "Lamp", "Plug", "Camera", "Printer")


@radio_part
class GuardPanel(RadioPart):
    key, title, icon, order = KEY, "Radio guard", "eye", 10

    def __init__(self) -> None:
        self.asked, self.until = "", 0.0    # "on" or "off" while that is on its way

    def moving(self, v: dict, m: Model) -> float:
        return 4.0 if _unread(v) or _starting(v) or self.asked else 0.0

    def blocks(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        if _unread(v):
            return [parts.waiting()]
        if "word" not in v:                 # the engine or this feature does not run
            return self.trouble(v)
        top, end = self._power(v, m, clock)
        why = [parts.text("why", _why(v, m))] if v.get("why") else []
        return [_state(v, m, clock), *why, *top, *_ears(v), *_attack(v, clock),
                *self._new(v, clock), *self._heard(v), *_alarms(v, m), _gaps(v), *_far(v), *end,
                *_small_print(v)]

    # --- on and off -----------------------------------------------------------
    def switch(self, app, verb: str) -> None:
        """Switch the guard on or off. The row says so from the press until the view shows it."""
        def done(app, answer: Answer) -> None:
            self.asked, self.until = verb if answer.ok else "", app.clock() + SETTLE_S
        self.asked, self.until = verb, float("inf")
        if not self.ask(app, verb, done):
            self.asked = ""

    def _power(self, v: dict, m: Model, clock: Clock) -> Tuple[List[Block], List[Block]]:
        """What switches it on, for near the top, and what switches it off, for the end. Both
        rows have one name, so the highlight stays on it when one takes the other's place."""
        on, fault = bool(v.get("on")), bool(m.radio.board.get("fault"))
        shown = on and not fault if self.asked == "on" else not on
        if self.asked and (shown or clock.t >= self.until):
            self.asked = ""
        if m.readonly:
            return [], []
        off = parts.row("power", "Turn off", icon="power",
                        on_ok=lambda app: app.open(TurnOffSheet(self)))
        if self.asked == "off":
            return [], [_busy("power", "Turning off")]
        if self.asked:
            return [_busy("again" if on else "power", "Turning on")], [off] if on else []
        if not on:
            return [parts.row("power", "Turn on", icon="power", ok="turn on",
                              on_ok=lambda app: self.switch(app, "on"))], []
        return [parts.row("again", "Try it again", icon="again", ok="try",
                          on_ok=lambda app: self.switch(app, "on"))] if fault else [], [off]

    # --- the rows that open a list ----------------------------------------------
    def _new(self, v: dict, clock: Clock) -> List[Block]:
        """New devices that nobody has answered yet; "none" only when the guard can know that."""
        new, count = _devices(v, new=True), _count(v.get("new_now"))
        if not count and not v.get("crowd"):
            can_say = v.get("devices_now") is not None and v.get("state") != "learning"
            return [parts.row("new", "New devices", value="none")] if can_say else []
        if v.get("crowd"):
            title, sub = "Many new at once", "not all are listed"
        elif count > 1:
            last = _at(_first(new), clock.now)
            title, sub = f"{count} new devices", f"last {last}" if last else ""
        else:
            title, sub = "1 new device", _maker_and_time(new, clock.now)

        def open_(app) -> None:
            app.open(NewDeviceSheet(self, new[0]["mac"]) if len(new) == 1 else NewSheet(self))
        return [parts.row("new", title, icon="device", sub=sub, sub_colour=CYAN,
                          on_ok=open_ if new else None)]

    def _heard(self, v: dict) -> List[Block]:
        now = v.get("devices_now")
        return [] if now is None else [parts.row(
            "heard", "Heard now", value=str(_count(now)), value_colour=INK,
            on_ok=lambda app: app.open(HeardSheet(self)))]


# --------------------------------------------------------------------------- #
# reading the view
# --------------------------------------------------------------------------- #
def _unread(v: dict) -> bool:
    """Only the four words that the page Radio needs are there: the rest is read as soon as a
    sheet is open (facts_radio.py), so this lasts for a moment."""
    return "at" not in v


def _starting(v: dict) -> bool:
    return v.get("state") == "waiting" and v.get("level") == "none"


def _count(value: object) -> int:
    return value if isinstance(value, int) and value > 0 else 0


def _devices(v: dict, **having: bool) -> List[dict]:
    """The devices of the view, for which these fields are as asked for, in its order."""
    listed = v.get("devices")
    return [d for d in (listed if isinstance(listed, list) else [])
            if all(bool(d.get(f)) is wanted for f, wanted in having.items())]


def _device(v: dict, mac: str) -> dict:
    return next((d for d in _devices(v) if d.get("mac") == mac), {})


def _name(d: dict) -> str:
    return str(d.get("name") or "Unidentified device")


def _first(new: Sequence[dict]) -> Optional[float]:
    return max((d["first"] for d in new if d.get("first")), default=None)


def _time(epoch: Optional[float], now: datetime,
          say: Callable[[datetime, datetime], str] = moment) -> str:
    """"14:02", "Fri 22:10", or as ``say`` puts it; "" when it is not known."""
    try:
        return say(datetime.fromtimestamp(epoch, now.tzinfo), now) if epoch else ""
    except (OverflowError, OSError, TypeError, ValueError):     # an absurd number
        return ""


def _at(epoch: Optional[float], now: datetime) -> str:
    """"at 03:12" today, "on Fri 22:10" before."""
    said = _time(epoch, now)
    return f"{'on' if ' ' in said else 'at'} {said}" if said else ""


def _maker_and_time(new: Sequence[dict], now: datetime) -> str:
    """"Espressif, 03:12", or only the time when both do not fit: half a maker helps nobody."""
    when = _time(new[0].get("first"), now) if new else ""
    maker = str(new[0].get("maker") or "") if when else ""
    texts = ([f"{maker}, {when}"] if maker else []) + [f"since {when}" if when else ""]
    return choose(texts, SUB_W, "text", 10)


def _listened(v: dict, now: float) -> str:
    """How much of the last 24 hours: "99%", or in hours below 90 %, so that nobody takes a
    short day for bad ears. Rounded down: "100%" only without any gap."""
    share, begun = v.get("heard_day"), v.get("begun")
    if share is None:
        return ""
    known = DAY if begun is None else min(DAY, max(0.0, now - begun))
    share = share * known / DAY
    if share >= .9:
        return f"{int(share * 100 + 1e-6)}%"
    hours = int(share * 24 + 1e-6)
    return f"{hours} h" if hours else "<1 h"


# --------------------------------------------------------------------------- #
# the state
# --------------------------------------------------------------------------- #
def _sign(v: dict) -> Tuple[str, Colour]:
    level = v.get("level")
    icon = "warning" if level in ("warn", "bad") else {
        "ok": "check", "learning": "clock", "waiting": "clock", "off": "power"}.get(
            str(v.get("state")), "cross")
    return icon, radio_parts.colour(level)


def _channel(v: dict) -> str:
    """The channel stands before the name: a long name is cut, and never the channel."""
    channel = f"Channel {v['channel']}" if v.get("channel") else ""
    return ", ".join(part for part in (channel, str(v.get("net") or "")) if part)


def _lines(v: dict, now: datetime) -> List[str]:
    """The small lines below the word, two at most."""
    said = _time(v.get("since"), now)
    since = f"since {said}" if said else ""
    state = v.get("state")
    if state == "off":
        by = {"panel": "on the panel", "dashboard": "in the dashboard"}.get(str(v.get("by")), "")
        lines = [since, by]
    elif state == "learning":
        lines = [f"{_count(v.get('learned_h'))} of 24 hours done", _channel(v)]
    elif v.get("right_channel") is False and v.get("own_channel") and v.get("channel"):
        lines = [f"Wi-Fi {v['own_channel']}, board {v['channel']}", since]
    elif state == "ok" and v.get("mode") == "basic":
        lines = ["for attacks only"]
    else:
        lines = [since, _channel(v) if state == "ok" else ""]
    return [line for line in lines if line]


def _state(v: dict, m: Model, clock: Clock) -> Block:
    """The state in one or two words, what belongs to it, and the last 24 hours as a strip."""
    icon, colour = _sign(v)
    lines, now = _lines(v, clock.now), clock.now.timestamp()
    # Not while it starts: how long nobody listened before that is not worked out yet.
    share = _listened(v, now) if v.get("on") and m.radio.board.get("open") \
        and not _starting(v) else ""

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, _ = box
        back = w.card(c, box, colour=colour if icon == "warning" else None)
        w.icon(c, icon, x0 + 5, y0 + 4, colour, back, size=parts.ICON)
        used = c.text(x0 + 21, y0 + 14, str(v["word"]), width=x1 - x0 - 27, face="strong",
                      size=12, colour=colour)
        if _starting(v):
            w.dots(c, x0 + 27 + used, y0 + 8, look.t, back)
        base = c.lines(x0 + w.PAD, y0 + 26, lines, width=w.INNER, step=12, size=10, colour=DIM)
        if share:
            w.pair(c, x0 + w.PAD, base, "Listened, 24 h", share)
            _strip(c, (x0 + w.PAD, base + 3, x1 - w.PAD, base + 7), v, now,
                   OK if v.get("level") == "good" else CYAN)
    # 59 with everything: then an attack and a new device both fit on the first screen
    return Block("state", 18 + 12 * len(lines) + (17 if share else 0), paint)


def _why(v: dict, m: Model) -> str:
    """The reason, in full. Of a fault only the first sentence, or "Try it again" would be out
    of view."""
    why = str(v["why"])
    return f"{why.split('. ')[0].rstrip('.')}." if m.radio.board.get("fault") == why else why


def _strip(c: Canvas, box, v: dict, now: float, colour: Colour) -> None:
    """The last 24 hours, now at the right. A gap is grey, and at least two pixels wide, so
    that a short one is seen as well."""
    x0, y0, x1, y1 = box
    wide = x1 - x0

    def place(epoch: float) -> int:
        return x0 + int(wide * min(1.0, max(0.0, 1 - (now - epoch) / DAY)))
    c.rect(box, fill=colour)
    holes = [(g["from"], now if g.get("to") is None else g["to"]) for g in v.get("gaps") or ()]
    if v.get("begun"):
        holes.append((now - DAY, v["begun"]))
    for begin, end in holes:
        if end <= now - DAY:
            continue
        left = min(place(begin), x1 - 2)
        c.rect((left, y0, min(x1, max(place(end), left + 2)), y1), fill=LINE)


# --------------------------------------------------------------------------- #
# the other rows
# --------------------------------------------------------------------------- #
def _open(key: str) -> Optional[Callable]:
    """What opens the sheet of another feature; None when it has no file here."""
    other = radio_parts.RADIO.get(key)
    return other.open if other is not None else None


def _nobody(v: dict) -> bool:
    """It has listened for a while, and heard no device of the own Wi-Fi."""
    return v.get("why") == words.STATES["nobody"][2]


def _ears(v: dict) -> List[Block]:
    if not _nobody(v) or _open("ears") is None:
        return []
    return [parts.row("ears", "Ear check", icon=radio_parts.RADIO["ears"].icon,
                      sub="does it hear well?", on_ok=_open("ears"))]


def _attack(v: dict, clock: Clock) -> List[Block]:
    """Proven attacks of the last 24 hours, in red. Another feature judges and
    explains them."""
    alarms = v.get("alarms_day") or {}
    n = _count(alarms.get("attack")) if v.get("on") else 0
    if not n:
        return []
    last = _at(alarms.get("last"), clock.now)
    return [parts.row("alarms", f"{n} attack{'s' if n > 1 else ''}", icon="warning",
                      colour=DANGER, edge=True, sub=f"last {last}" if last else "",
                      sub_colour=DANGER, on_ok=_open("proof"))]


def _alarms(v: dict, m: Model) -> List[Block]:
    """Never a green word: "none" is what was heard, and "not judged" is not none."""
    alarms = v.get("alarms_day")
    if not v.get("on") or not m.radio.board.get("talking") or (alarms or {}).get("attack"):
        return []
    unclear = _count((alarms or {}).get("unclear"))
    value = "not judged" if alarms is None else f"{unclear} unclear" if unclear else "none"
    return [parts.row("alarms", "Alarms", value=value, value_colour=WARN if unclear else DIM,
                      on_ok=_open("proof"))]


def _gaps(v: dict) -> Block:
    n = len(v.get("gaps") or ())
    if not n:
        return parts.row("gaps", "Gaps", value="none")
    return parts.row("gaps", "Gaps", value=f"{n}+" if n >= MOST_GAPS else str(n),
                     value_colour=INK, on_ok=lambda app: app.open(GapsSheet()))


def _far(v: dict) -> List[Block]:
    """The stick for 5 GHz: nothing on a box that never had one. The page says that once."""
    far = v.get("far")
    if not far or not v.get("on"):
        return []
    hours = far.get("learned_h")
    value = "not heard" if not far.get("on") else f"{hours} of 24 h" if hours is not None \
        else f"channel {far['channel']}" if far.get("channel") else "listening"
    return [parts.row("far", "5 GHz", value=value, value_colour=INK,
                      on_ok=lambda app: app.open(FarSheet()))]


def _busy(name: str, said: str) -> Block:
    """In the place of a row that was pressed, and as that: the highlight stays there."""
    def paint(c: Canvas, box, look: Look) -> None:
        back = w.card(c, box, focused=look.focused)
        used = c.text(box[0] + 21, box[1] + 13, said, width=74, face="strong", colour=DIM)
        w.dots(c, box[0] + 27 + used, box[1] + 7, look.t, back)
    return Block(name, 19, paint, on_ok=lambda app: None)


def _small_print(v: dict) -> List[Block]:
    """What it does not hear stands wherever "no new devices" can be read."""
    if v.get("devices_now") is not None:
        near, only = v.get("neighbours_now"), words.ONLY_LISTENS
        if near is not None:
            only += f" Neighbours: {words.neighbours(near)}."
        return [parts.text("not heard", str(v.get("not_heard") or words.NOT_HEARD)),
                parts.text("only", only)]
    if v.get("state") == "ok" and v.get("frames_s") is not None:
        n = _count(v["frames_s"])
        where = f" on channel {v['channel']}" if v.get("channel") else ""
        return [parts.text("only", f"It hears {n} Wi-Fi message{'' if n == 1 else 's'} a second"
                                   f"{where}.")]
    return []


# --------------------------------------------------------------------------- #
# the sheets
# --------------------------------------------------------------------------- #
class GuardSheet(Sheet):
    """One of the sheets behind the first one. ``rows`` gets a complete view."""

    shows = SHOWS
    saving = False                          # an answer is on its way to the engine

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        v = m.radio.part(KEY)
        if _unread(v):
            return [parts.waiting()]
        if "word" not in v:
            return [parts.text("why", str(v.get("why") or "This cannot be shown right now."))]
        return self.rows(v, m, clock)

    def rows(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        raise NotImplementedError

    def draw(self, m: Model, clock: Clock, held: float) -> Frame:
        self.moving = 4.0 if self.saving or _unread(m.radio.part(KEY)) else 0.0
        return super().draw(m, clock, held)


class HeardSheet(GuardSheet):
    """Who is on the own Wi-Fi now, and who was. By name and never by strength: a list must not
    jump under the thumb."""

    title = "Heard now"

    def __init__(self, part: GuardPanel) -> None:
        super().__init__()
        self.part = part

    def rows(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        if v.get("devices_now") is None:    # it has become deaf while this was open
            return [parts.text("why", f"{v['headline']}. {v.get('why') or ''}")]
        out = [_device_row(self.part, d, clock) for d in _devices(v, now=True)]
        hidden, quiet = _count(v.get("hidden_now")), _devices(v, now=False)
        if hidden:
            who = f"{hidden} {'more' if out else 'device' if hidden == 1 else 'devices'}"
            out.append(parts.text("hidden", f"{who} hide their address, as phones do. Nobody can "
                                  "say whose they are." if hidden > 1 else f"{who} hides its "
                                  "address, as phones do. Nobody can say whose it is."))
        if not out:
            out.append(parts.text("none", words.STATES["nobody"][2]
                                  if _nobody(v) else "Nothing yet. The board sends a new list "
                                                     "every half minute."))
        if v.get("more"):
            out.append(parts.text("more", "The list is not complete: too many devices nearby."))
        if quiet:
            out += [parts.heading("quiet", "Quiet now"),
                    *(_device_row(self.part, d, clock) for d in quiet),
                    parts.text("why quiet", words.QUIET)]
        return out


class NewSheet(GuardSheet):
    """Several new devices, the latest first."""

    title = "New devices"

    def __init__(self, part: GuardPanel) -> None:
        super().__init__()
        self.part = part

    def rows(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        out = [parts.text("crowd", words.CROWD_WHY)
               ] if v.get("crowd") else []
        out += [_device_row(self.part, d, clock) for d in _devices(v, new=True)]
        return out or [parts.text("none", "No new device waits for an answer.")]


def _device_row(part: GuardPanel, d: dict, clock: Clock) -> Block:
    """Four bars, the name, and below it what is most useful to know."""
    new, now = bool(d.get("new")), bool(d.get("now"))
    first, last = _time(d.get("first"), clock.now), _time(d.get("last"), clock.now, ago)
    about = choose((f"new since {first}", f"new: {first}"), SUB_W, "text", 10) \
        if new and first else f"heard {last}" if not now and last else \
        words.NO_SCAN if not d.get("known") else \
        str(d.get("ip") or d.get("maker") or d.get("kind") or "")
    mac = str(d.get("mac"))

    def open_(app) -> None:
        app.open(NewDeviceSheet(part, mac) if new else DeviceSheet(mac))

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, _ = box
        w.card(c, box, focused=look.focused)
        bars(c, x0 + 5, y0 + 4, d.get("rssi") if now else None, CYAN)
        c.text(x0 + 22, y0 + 13, _name(d), width=x1 - x0 - 34, face="strong",
               colour=INK if now else DIM)
        c.text(x0 + 22, y0 + 26, about, width=x1 - x0 - 34, size=10, colour=CYAN if new else DIM)
        w.arrow(c, x1 - 10, y0 + 12, "right", CYAN if look.focused else MUTED, size=7)
    return Block(f"device {mac}", 31, paint, on_ok=open_, ok="open")


def _facts(d: dict, clock: Clock, *labels: str) -> List[Block]:
    """Of these labels, the ones that are known."""
    said: Dict[str, str] = {
        "First heard": _time(d.get("first"), clock.now),
        "Connected": "yes" if d.get("joined") else "unknown",
        "Address": str(d.get("ip") or ""),
        "Last heard": "just now" if d.get("now") else _time(d.get("last"), clock.now, ago),
        "Signal": str(d.get("signal") or "") if d.get("now") else "",
        "On": "5 GHz" if d.get("band") == "5" else "",
        "Maker": str(d.get("maker") or ""), "MAC": str(d.get("mac") or "")}
    return values(labels[0], [(label, said[label]) for label in labels if said[label]])


class DeviceSheet(GuardSheet):
    title = "Device"

    def __init__(self, mac: str) -> None:
        super().__init__()
        self.mac = mac

    def rows(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        d = _device(v, self.mac)
        if not d:
            return [_gone()]
        return [parts.row("name", _name(d), icon="device", lines=3),
                *_facts(d, clock, "Address", "Last heard", "Signal", "On", "Maker", "MAC"),
                *radio_parts.find(d.get("key"), m)]


def _gone() -> Block:
    return parts.text("gone", "It is not in the list any more.")


class NewDeviceSheet(GuardSheet):
    """Do you know it? Yes gives it a name, No says what to do."""

    title = "New device"

    def __init__(self, part: GuardPanel, mac: str) -> None:
        super().__init__()
        self.part, self.mac = part, mac

    def rows(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        d = _device(v, self.mac)
        if self.saving:
            return [parts.waiting("saving", "Saving")]
        if not d:
            return [_gone()]
        if not d.get("new"):                # somebody has answered, or a week is over
            return [parts.text("named", f"It is not new any more. It is called {_name(d)}.")]
        near = [parts.text("near", f"Its address is next to that of \"{d['near']}\".")
                ] if d.get("near") else []
        return [parts.row("name", _name(d), icon="device", lines=3),
                *_facts(d, clock, "First heard", "Connected"), *self._question(m), *near,
                *_facts(d, clock, "Last heard", "Signal", "MAC")]

    def _question(self, m: Model) -> List[Block]:
        if m.readonly:
            return []
        return [parts.heading("ask", "Do you know it?"),
                parts.row("yes", "Yes", icon="check", colour=OK,
                          on_ok=lambda app: app.open(self.what())),
                parts.row("no", "No", icon="cross", colour=WARN,
                          on_ok=lambda app: app.open(NotOursSheet(self.mac)))]

    def what(self) -> Choice:
        """Ready words, because the panel has no keyboard."""
        sheet = Choice("What is it?", [*((kind, kind, "") for kind in KINDS),
                                       ("", "Something else", "Name it in the dashboard.")],
                       None, self._know)
        sheet.shows = SHOWS                 # the list goes on being read below it
        return sheet

    def _know(self, app, name: str) -> None:
        def done(app, answer: Answer) -> None:
            self.saving = False
            if answer.ok:
                if app.overlay is self:
                    app.close()
                app.tell(saved(answer.words, bool(name)))
        self.saving = True
        if not self.part.ask(app, "know", done, mac=self.mac, name=name):
            self.saving = False


def saved(said: str, named: bool) -> Message:
    return Message("Saved", (said, f"{'Change' if named else 'Name'} it in the dashboard, under "
                                    "Assets, once a scan has found it."), good=True)


class NotOursSheet(GuardSheet):
    title = "Not ours"

    def __init__(self, mac: str) -> None:
        super().__init__()
        self.mac = mac

    def rows(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        out = [parts.text("what", "Somebody may have your Wi-Fi password. Change it at the "
                                  "router, then the device has to leave."),
               *radio_parts.find(_device(v, self.mac).get("key"), m)]
        if scan_setup.preset_for(m, "quick_recon") is not None:
            out.append(parts.row("scan", "Quick scan", icon="radar", sub="to see what it is",
                                 on_ok=lambda app: scan_setup.open_setup(app, "quick_recon")))
        return out


class GapsSheet(GuardSheet):
    """When nobody listened, and why."""

    title = "Gaps"

    def gaps(self, v: dict) -> Sequence[dict]:
        return v.get("gaps") or ()

    def rows(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        def one(i: int, g: dict) -> Block:
            ends = g.get("to")
            return card(f"gap {g['from']}", _time(g["from"], clock.now) or "Time unknown",
                        str(g.get("words") or "The reason is not known."),
                        value="ongoing" if ends is None else seconds(max(0, int(
                            ends - g["from"]))), colour=WARN if ends is None else INK)
        out = parts.some(self.gaps(v), LISTED, one, "{} older ones are not listed.")
        return [*out, parts.text("counted", "What was over in less than a minute is not counted. "
                                            "Old ones are forgotten after some days.")]


class FarSheet(GapsSheet):
    """The stick for 5 GHz: does it listen, how much of the day, and when it did not."""

    title = "On 5 GHz"

    def gaps(self, v: dict) -> Sequence[dict]:
        return (v.get("far") or {}).get("gaps") or ()

    def rows(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        far = v.get("far") or {}
        hours, share = far.get("learned_h"), _listened(far, clock.now.timestamp())
        gaps = super().rows(v, m, clock) if self.gaps(v) else []
        return [*([parts.text("said", str(far["said"]))] if far.get("said") else []),
                *([parts.row("share", "Listened, 24 h", value=share)] if share else []),
                *([parts.text("learns", f"{hours} of 24 hours learned. Until then it reports no "
                                        "new device there.")]
                  if far.get("on") and hours is not None else []), *gaps]


class TurnOffSheet(GuardSheet):
    """The one thing here that does harm by accident, so OK has to be held."""

    title = "Turn off?"

    def __init__(self, part: GuardPanel) -> None:
        super().__init__()
        self.part = part

    def rows(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        if not v.get("on"):                 # somebody in the dashboard was quicker
            return [parts.text("done", "The guard is switched off already.")]
        return [parts.text("what", "Nobody watches the Wi-Fi then. The other radio parts hear "
                                   "less too."),
                parts.hold("off", "Turn off", sub="until you turn it on", icon="power",
                           colour=WARN, about=KEY, ok="turn off", on_ok=self._off,
                           busy="One moment" if m.job else "")]

    def _off(self, app) -> None:
        app.close()
        self.part.switch(app, "off")
