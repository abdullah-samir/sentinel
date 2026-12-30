# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The idle screen, after some minutes without a press: the time, how the last scan ended or how
far the running one is, what needs somebody, and in small letters how the Pi is doing.

It is dark and calm, and never in the same place for long. What is large can be read from across
a room; amber and red are only for what is wrong. What is not known is left out, and when there is
too much for the screen, the least important lines go.
"""
from __future__ import annotations

from datetime import datetime
from typing import Callable, Dict, List, NamedTuple, Optional, Tuple

from core.radio import heat
from core.radio.files import number
from core.radio.words import Alarm
from display import alarms, net_sheets, tripwire
from display import widgets as w
from display.gfx import (BLACK, CYAN, DANGER, DIM, HEIGHT, INK, MUTED, OK, WARN, WIDTH, Canvas,
                         Colour, choose, fit, grade_colour, level_colour, mix, size_for,
                         text_width)
from display.model import Hotspot, Model, Planned
from display.pages import Clock, Frame
from display.pi_sheets import bars, trouble
from display.supply import WORDS, before, verdict
from display.words import ago, duration, few, size

# Where it moves to every minute: to the right and down, in shares of the room there is.
SHIFTS = ((0, 0), (.6, -.5), (-.6, .65), (1, .3), (-1, -.8), (.4, .85), (-.4, -.3), (.8, -1),
           (-.8, 1))
SIDE = 5                                    # pixels it moves to each side
WIDE = WIDTH - 2 * SIDE - 2
LEAST, MOST = 3, 14                         # ... and up and down, the less there is on it
CLOSE, FAR = 4, 9                           # between the time, the middle and the small lines
LINE_H = 12
LOUD = 2                                    # warnings in large letters
CELLS = 6                                   # small facts, two on a line; more when there is room
CELL_W = WIDE // 2 - 16                     # for the words of one
GRADES = tuple("ABCDF")
GRADE_W = 48                                # the column of the grade, with its age below it


class Part(NamedTuple):
    """One of the things below each other. ``paint(canvas, x, y)`` draws it from its top left."""
    height: int
    paint: Callable[[Canvas, int, int], None]


class Warn(NamedTuple):
    what: str                               # the cell that then need not say it again
    text: str
    colour: Colour = WARN
    below: str = ""                         # in small letters
    alarm: Optional[Alarm] = None           # of the radio features: the time goes below it


def _shade(colour: Colour, share: float = .58) -> Colour:
    return mix(BLACK, colour, share)


def _ink(colour: Colour) -> Colour:
    """Amber and red stand out; everything else is dim."""
    return _shade(colour, .85 if colour in (WARN, DANGER) else .58)


# --------------------------------------------------------------------------- #
# what is wrong
# --------------------------------------------------------------------------- #
def warnings(m: Model) -> List[Warn]:
    """What needs somebody now, the most urgent first."""
    s, out = m.system, []
    hot = s.temperature is not None and s.temperature >= 80
    now = [sign for sign, when in s.signs.items() if when == "now" and not (
        hot and sign == "heat")]            # the temperature itself says more
    if now:
        out.append(Warn("supply", WORDS[now[0]][0], DANGER if now[0] == "voltage" else WARN))
    if hot:
        out.append(Warn("heat", f"Hot: {s.temperature:.0f} °C", DANGER))
    radio = {a.kind: Warn(a.kind, alarms.SHORT[a.kind], alarms.colour(a), alarm=a)
             for a in m.radio.alarms}
    out += [Warn(f"tripwire {t.id} {t.level}", tripwire.SHORT[t.level], tripwire.colour(t), t.name)
            for t in m.tripwire.alarms[:1]]
    out += _those(radio, "attack", "jam")       # a disturbed Wi-Fi is why the internet is gone
    said, colour = net_sheets.alert(m)
    if said:
        out.append(Warn("internet", said, colour))
    out += _those(radio, "door", "second", "hot")
    if s.disk is not None and s.disk >= .95:
        out.append(Warn("storage", "Disk nearly full"))
    if s.memory is not None and s.memory >= .95:
        out.append(Warn("memory", "Memory low"))
    down = [service.title for service in m.services if trouble(service)]
    if down:
        out.append(Warn("services", down[0] if len(down) == 1 else f"{len(down)} services",
                        below="not running"))
    return out + _those(radio, "silent")


def _those(radio: Dict[str, Warn], *kinds: str) -> List[Warn]:
    return [radio[kind] for kind in kinds if kind in radio]


def signs(m: Model) -> tuple:
    """What is worth a new picture at once. The numbers that waver, such as the temperature and
    the signal, wait for the next minute."""
    run = m.running
    return ([warning.what for warning in warnings(m)], m.system.signs, m.address,
            net_sheets.alert(m), net_sheets.state(m), m.mgmt.short, m.provisioning.short,
            m.scan and (m.scan.at, m.scan.grade), run and (run.began, run.place, run.stopping))


# --------------------------------------------------------------------------- #
# the parts
# --------------------------------------------------------------------------- #
def _time(clock: Clock) -> Part:
    time, day = clock.now.strftime("%H:%M"), clock.now.strftime("%a %-d %b")

    def paint(c: Canvas, x: int, y: int) -> None:
        c.text(x, y + 29, time, width=WIDE, face="title", size=38, align="center",
               colour=_shade(INK, .62))
        c.text(x, y + 43, day, width=WIDE, size=12, align="center", colour=_shade(DIM, .55))
    return Part(46, paint)


def _age(at: datetime, now: datetime) -> str:
    """"12 min ago", but short enough for the column below the grade: "12 m ago"."""
    minutes = int((now - at).total_seconds() // 60)
    if 0 <= minutes < 7 * 1440:
        return "just now" if minutes < 1 else f"{minutes} m ago" if minutes < 60 else \
            f"{minutes // 60} h ago" if minutes < 1440 else f"{minutes // 1440} d ago"
    try:
        return at.astimezone(now.tzinfo).strftime("%-d %b")
    except OverflowError:                   # the first or last day there is
        return ""


def _last(m: Model, clock: Clock) -> Optional[Part]:
    """The grade with its age, how many devices there are, and how many need attention."""
    s = m.scan
    if s is None or s.grade not in GRADES:
        return None
    below = s.trouble or (_age(s.at, clock.now) if s.at else "")

    def paint(c: Canvas, x: int, y: int) -> None:
        c.text(x, y + 22, s.grade, width=GRADE_W, face="title", size=32, align="center",
               colour=_shade(grade_colour(s.grade), .72))
        c.text(x, y + 34, below, width=GRADE_W, size=10, align="center",
               colour=_ink(WARN if s.trouble else MUTED))
        left, room = x + GRADE_W + 4, WIDE - GRADE_W - 4
        for i, (n, words, colour) in enumerate((
                (s.devices, ("device", "host") if s.devices == 1 else ("devices", "hosts"), INK),
                (s.attention, ("to check", "check"), WARN if s.attention else MUTED))):
            base, tint = y + 15 + 18 * i, _shade(colour, .72 if colour == WARN else .58)
            used = 4 + c.text(left, base, few(n), width=room, face="title", size=17, colour=tint)
            c.text(left + used, base, choose((*words, ""), room - used, "text", 10),
                   width=room - used, size=10, colour=_shade(DIM))
    return Part(38, paint)


def _running(m: Model, clock: Clock) -> Part:
    """What is running, since when, and how far it is."""
    run, colour = m.running, WARN if m.running.stopping else CYAN
    since = duration(max(0, int((clock.now - run.since).total_seconds()))) if run.since else ""
    at, count = run.place

    def paint(c: Canvas, x: int, y: int) -> None:
        w.icon(c, "radar", x, y + 2, _ink(colour), BLACK, size=15)
        title = "Stopping" if run.stopping else "Scanning"
        c.text(x + 20, y + 15, title, width=WIDE - 20, face="title", size=17, colour=_ink(colour))
        small = text_width(run.title, "text", 11) + text_width(since, "strong", 11) + 6 > WIDE
        letters = 10 if small else 11
        used = text_width(since, "strong", letters)
        c.text(x, y + 29, run.title, width=WIDE - used - 6, size=letters, colour=_shade(DIM))
        c.text(x, y + 29, since, width=WIDE, face="strong", size=letters, align="right",
               colour=_shade(INK, .62))
        if at:
            step = choose((f"Step {at} of {count}", f"{at}/{count}"), 62, "text", 10)
            used = c.text(x, y + 42, step, width=62, size=10, colour=_shade(DIM))
            w.bar(c, (x + used + 6, y + 37, x + WIDE, y + 40), run.done, _shade(colour, .6),
                  _shade(DIM, .22))
    return Part(47 if at else 34, paint)


def _with(title: str, *whens: str, between: str = " ") -> str:
    """The title and the first of ``whens`` that fits behind it. If none does, the title is
    shortened."""
    room = WIDE - 15
    ends = [between + when for when in whens if when] or [""]
    end = next((end for end in ends if text_width(title + end, "text", 10) <= room), ends[-1])
    return fit(title, room - text_width(end, "text", 10), "text", 10) + end


def _ungraded(m: Model, clock: Clock) -> Optional[Part]:
    """The last scan when it has no grade, as one that only listened to Wi-Fi."""
    s = m.scan
    if s is None or s.grade in GRADES:
        return None
    hows = (s.trouble,) if s.trouble else \
        (ago(s.at, clock.now), _age(s.at, clock.now)) if s.at else ()
    return _line("radar", _with(s.title or "Scan", *hows, between=", "),
                 tint=WARN if s.trouble else DIM)


def _loud(warning: Warn, below: str) -> Part:
    room = WIDE - 20
    icons = {"supply": "bolt", "heat": "heat", "internet": "globe",
             "door": "door", "hot": "heat"}

    def paint(c: Canvas, x: int, y: int) -> None:
        w.icon(c, icons.get(warning.what, "warning"), x, y + 2, _ink(warning.colour), BLACK,
               size=14)
        c.text(x + 20, y + 14, warning.text, width=room, face="strong", colour=_ink(warning.colour),
               size=size_for(warning.text, room, "strong", (15, 14, 13, 12, 11)))
        c.text(x + 20, y + 26, below, width=room, size=10, colour=_shade(DIM))
    return Part(30 if below else 18, paint)


def _line(sign: str, text: str, colour: Colour = MUTED, *, face: str = "text",
          tint: Colour = DIM, signal: Optional[int] = None) -> Part:
    """An icon and some words over the full width, and the strength of the Wi-Fi if there is
    one, and room for it: the longest addresses need the whole line."""
    if text_width(text, face, 10) > WIDE - 34:
        signal = None
    room = WIDE - 15 - (19 if signal is not None else 0)

    def paint(c: Canvas, x: int, y: int) -> None:
        w.icon(c, sign, x, y, _ink(colour), BLACK, size=10)
        c.text(x + 15, y + 9, text, width=room, face=face, colour=_ink(tint),
               size=size_for(text, room, face, (11, 10) if face == "mono" else (10,)))
        if signal is not None:
            bars(c, x + WIDE - 15, y - 2, signal, BLACK, .6)
    return Part(LINE_H, paint)


def _cells(m: Model, now: datetime, said: Tuple[str, ...], most: int = CELLS) -> List[tuple]:
    """The small facts, two on a line: ``(icon, its colour, words, their colour)``. ``said``:
    what a warning has already told. ``most``: what is not about the Pi itself only comes when
    there is room."""
    s, out, warmth = m.system, [], []
    word, colour = net_sheets.state(m)
    if word != "unknown" and "internet" not in said:
        if word == "works":
            word = net_sheets.lost(m, now) or "online"
        out.append(("globe", colour, word, colour if colour == WARN else DIM))
    first = len(out)                        # the place of the temperature when it is alone
    if s.temperature is not None and "heat" not in said:
        warm = WARN if s.temperature >= 70 else DIM
        warmth.append(("heat", warm if warm == WARN else MUTED, f"{s.temperature:.0f} °C", warm))
    word, past = verdict(s)[0], before(m, now)
    if word != "unknown" and "supply" not in said:
        low = "voltage" in past or s.signs.get("voltage") == word
        word = "earlier" if past else word
        text = {"fine": "fine", "now": "low" if low else "slow"}.get(
            word, "was low" if low else "slowed")
        out.append(("bolt", *((OK, text, DIM) if word == "fine" else (WARN, text, WARN))))
    if s.disk_free is not None and "storage" not in said:
        full = s.disk is not None and s.disk >= .85
        out.append(("data", WARN if full else MUTED, size(s.disk_free), WARN if full else DIM))
    for sign, h in (("broadcast", m.mgmt), ("phone", m.provisioning)):
        if h.on or h.lingers:
            out.append((sign, level_colour(h.level), _hotspot(h),
                        WARN if h.level == "warn" else DIM))
    if m.radio.brief.get("radar") and len(out) + len(warmth) < most:
        out.append(("eye", MUTED, "radar on", DIM))     # that it runs, never what it notices
    board = number(m.radio.board.get("temp"))
    if board is not None and "hot" not in said and len(out) + len(warmth) < most:
        warm = DIM if heat.level(board) == "ok" else WARN
        warmth.append(("heat", warm if warm == WARN else MUTED, choose(
            (f"ESP {board:.0f}°", f"ESP {board:.0f}"), CELL_W, "text", 10), warm))
        first = 2 if len(out) > 1 else 0    # the two temperatures share a line
    return out[:first] + warmth + out[first:]


def _hotspot(h: Hotspot) -> str:
    return f"{h.short}, {few(h.clients)}" if h.up and h.clients else h.short


def _pair(cells: List[tuple]) -> Part:
    half = WIDE // 2

    def paint(c: Canvas, x: int, y: int) -> None:
        for i, (sign, colour, text, tint) in enumerate(cells):
            at = x + i * half
            w.icon(c, sign, at, y, _ink(colour), BLACK, size=10)
            c.text(at + 15, y + 9, text, width=CELL_W, size=10, colour=_ink(tint),
                   face="strong" if tint == WARN and text_width(text, "strong", 10) < half - 19
                   else "text")
    return Part(LINE_H, paint)


def _plan(m: Model, now: datetime) -> Optional[Part]:
    """The scan that starts next by itself."""
    p: Optional[Planned] = next((p for p in m.planned if p.next), None)
    if p is None:
        return None
    stands = p.paused or m.system.dashboard in ("inactive", "failed")
    at = p.next.astimezone(now.tzinfo)
    days = (at.date() - now.date()).days
    if stands or p.waiting or at < now:
        whens = ["paused" if stands else "waiting" if p.waiting else "due"]
    else:
        whens = [at.strftime(how) for how in (
            ("%H:%M",) if days == 0 else ("%a %H:%M", "%a") if days < 7 else ("%-d %b",))]
    return _line("calendar", _with(p.title, *whens), WARN if stands else MUTED,
                 tint=WARN if stands else DIM)


def picture(m: Model, clock: Clock) -> Frame:
    """The groups below each other, as far apart as the room allows, in the middle of the screen
    or a little beside it."""
    loud = warnings(m)[:LOUD]
    said = tuple(warning.what for warning in loud)
    main = _running(m, clock) if m.running else _last(m, clock)
    middle = [main] if main else []
    middle += [_loud(warning, net_sheets.since(m, clock.now) if warning.what == "internet" else
                     alarms.when(warning.alarm, clock.now, m.radio.board) if warning.alarm else
                     warning.below)
               for warning in loud]
    top = _time(clock)
    room = HEIGHT - 2 * LEAST - top.height - sum(part.height for part in middle)
    fit_in = max(0, (room - 2 * CLOSE) // LINE_H)
    others = [line for line in (None if m.running else _ungraded(m, clock), _plan(m, clock.now))
              if line]
    spare = fit_in - len(others) - bool(m.address)
    link = next((link for link in m.network.links if link.uplink), None)
    cells = _cells(m, clock.now, said, max(CELLS, 2 * spare))
    lines = [_line("wifi" if link and link.kind == "Wi-Fi" else "device", m.address, face="mono",
                   signal=link.signal if link else None)] if m.address else []
    lines += [_pair(cells[i:i + 2]) for i in range(0, len(cells), 2)]
    lines = (lines + others)[:fit_in]
    room -= LINE_H * len(lines)
    groups = [group for group in ([top], middle, lines) if group]
    gap = min(FAR, max(CLOSE, room // 3))
    free = (room - gap * (len(groups) - 1)) // 2 + LEAST

    right, down = SHIFTS[(clock.now.hour * 60 + clock.now.minute) % len(SHIFTS)]
    x = (WIDTH - WIDE) // 2 + round(SIDE * right)
    y = free + round(min(MOST, free) * down)
    c = Canvas(colour=BLACK)
    for group in groups:
        for part in group:
            part.paint(c, x, y)
            y += part.height
        y += gap
    return Frame(c.img, [c])
