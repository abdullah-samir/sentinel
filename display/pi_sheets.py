# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the rows of the pages Network, Data and System open."""
from __future__ import annotations

from datetime import datetime
from typing import Dict, List, Optional, Sequence, Tuple

from dashboard.asset_view import signal_word
from display import actions_pi, parts
from display import widgets as w
from display.actions import READONLY_WORDS, Answer
from display.gfx import (CYAN, DANGER, DIM, INK, LINE, MUTED, OK, WARN, Canvas, Colour, mix,
                         text_width, wrap)
from display.model import Feed, Link, Model, Service
from display.overlays import Message
from display.pages import Block, Clock, Look
from display.prefs import SLEEPS
from display.sheets import Choice, Sheet, Text
from display.words import ago, duration, size

BROKE = Answer(False, ("It broke. The panel's log says why.",))


# --------------------------------------------------------------------------- #
# cards
# --------------------------------------------------------------------------- #
def card(name: str, title: str, words: str, *, value: str = "", colour: Colour = INK,
         face: str = "strong", title_colour: Colour = INK) -> Block:
    """A title, with a short value at the right, and running text below it."""
    room = w.INNER - (text_width(value, "strong", 11) + 6 if value else 0)
    head, lines = wrap(title, room, face, 11), wrap(words, w.INNER, "text", 10)
    first = 14 + 13 * len(head)

    def paint(c: Canvas, box, look: Look) -> None:
        w.card(c, box)
        x, y0 = box[0] + w.PAD, box[1]
        c.lines(x, y0 + 14, head, width=room, step=13, face=face, colour=title_colour)
        c.text(x, y0 + 14, value, width=w.INNER, face="strong", colour=colour, align="right")
        c.lines(x, y0 + first, lines, width=w.INNER, step=12, size=10, colour=DIM)
    rows = [17 + 13 * i for i in range(len(head) - (not lines))]
    rows += [first + 3 + 12 * i for i in range(len(lines) - 1)]
    return Block(name, first - 7 + 12 * len(lines), paint, rows=rows)


def values(name: str, rows: Sequence[Tuple]) -> List[Block]:
    """Cards of ``(label, value[, colour])`` in this order. A value that is wider than the
    screen gets a card of its own, where it wraps: half a name is of no use."""
    out: List[Block] = []
    group: List[tuple] = []

    def close() -> None:
        if group:
            out.append(parts.pairs(f"{name} {group[0][0]}", tuple(group)))
            group.clear()
    for row in rows:
        if text_width(row[1], "strong", 11) <= w.INNER:
            group.append(row)
            continue
        close()
        out.append(card(f"{name} {row[0]}", row[0], row[1], face="text", title_colour=MUTED))
    close()
    return out


def gone(what: str) -> List[Block]:
    return [parts.text("gone", what)]


# --------------------------------------------------------------------------- #
# Network
# --------------------------------------------------------------------------- #
def bars(c: Canvas, x: int, y: int, dbm: int, back: Colour, shade: float = 1.0) -> None:
    """The strength of a signal as four bars, 15 x 11 pixels, in the steps of the dashboard's
    words for it. ``shade``: how much of its colour is left on ``back``."""
    lit = {"very strong": 4, "strong": 3, "fair": 2}.get(signal_word(dbm), 1)
    for i in range(4):
        top = y + 7 - 2 * i
        c.rect((x + 4 * i, top, x + 4 * i + 3, y + 11),
               fill=mix(back, (OK if lit > 2 else WARN) if i < lit else LINE, shade))


def signal_words(dbm: Optional[int]) -> str:
    return f"{dbm} dBm, {signal_word(dbm)}" if dbm is not None else ""


def link_icon(link: Link) -> str:
    if link.use:
        return "broadcast" if link.use == "hotspot" else "eye"
    return {"Wi-Fi": "wifi", "VPN": "lock"}.get(link.kind, "device")


def link_words(link: Link) -> str:
    """What it is doing, in one line."""
    if link.use:
        return link.use.partition(":")[0]
    return link.address or ("no address" if link.up else
                            "no cable" if link.kind == "Cable" else "not connected")


def link_colour(link: Link) -> Colour:
    return OK if link.uplink else CYAN if link.up or link.use else MUTED


class LinkSheet(Sheet):
    """Everything about one network interface."""

    def __init__(self, name: str) -> None:
        super().__init__()
        self.title = self.name = name

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        n = next((link for link in m.network.links if link.name == self.name), None)
        if n is None:
            return gone("This interface is not there any more.")
        state = "connected" if n.up and not n.use else link_words(n)
        rows = [("Kind", n.kind), ("State", state, OK if n.up else MUTED if not n.use else CYAN),
                ("For", n.use.partition(": ")[2]), ("Internet", "this way" if n.uplink else ""),
                ("Address", n.address), ("Network", n.ssid)]
        if n.signal is not None:
            weak = signal_word(n.signal) == "weak"
            rows.append(("Signal", signal_words(n.signal), WARN if weak else INK))
        rows += [("Speed", n.speed), ("Channel", n.channel),
                 *((label, size(count)) for label, count in (
                     ("Received", n.received), ("Sent", n.sent)) if count is not None),
                 ("MAC", n.mac), ("Driver", n.driver)]
        out = values("link", [row for row in rows if row[1]])
        return out + ([parts.text("counted", "Received and sent: since the Pi has started.")]
                      if n.received is not None else [])


# --------------------------------------------------------------------------- #
# Data
# --------------------------------------------------------------------------- #
def updating(m: Model) -> bool:
    """Is the data being refreshed, by the panel or by anybody else?"""
    return m.updating is not None or "update" in m.background


def feed_age(f: Feed) -> Tuple[str, Colour]:
    if not f.present:
        return "missing", WARN
    if f.gaps:
        return "incomplete", WARN
    if f.age is None:
        return "unknown", MUTED
    return ("today" if f.age == 0 else "1 day" if f.age == 1 else f"{f.age} days",
            WARN if f.old else INK)


def _feed(f: Feed) -> Block:
    age, colour = feed_age(f)
    words = [f.about, f"{f.count:,} entries." if f.count else "", f.gaps and f"Missing: {f.gaps}.",
             f"From {datetime.fromisoformat(f.date):%-d %b %Y}." if f.date else ""]
    return card(f"feed {f.title}", f.title, " ".join(filter(None, words)), value=age,
                colour=colour)


class FeedsSheet(Sheet):
    title = "The data"

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        return [_feed(f) for f in m.feeds] or gone("Nothing is known about the data.")


def _names(name: str, titles: Sequence[str]) -> Block:
    """A card with a list of names; what a second line belongs to is set in."""
    lines = [(i > 0, line) for title in titles
             for i, line in enumerate(wrap(title, w.INNER - 12, "text", 10))]

    def paint(c: Canvas, box, look: Look) -> None:
        back = w.card(c, box)
        for i, (more, line) in enumerate(lines):
            if not more:
                w.icon(c, "check", box[0] + 5, box[1] + 5 + 13 * i, OK, back, size=9)
            c.text(box[0] + 18, box[1] + 13 + 13 * i, line, width=w.INNER - 12, size=10)
    return Block(name, 6 + 13 * len(lines), paint,
                 rows=[4 + 13 * i for i in range(1, len(lines))])


class ToolsSheet(Sheet):
    """What the engine could run now, and why not the rest."""
    title = "Tools"

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        if not m.tools:
            return [parts.waiting()] if "tools" in m.late else gone("The tools are not known.")
        lost = [t for t in m.tools if not t.ready]
        out = [parts.text("busy", "A scan is running. What it uses is not free for others.")] \
            if lost and m.running else []
        if lost:
            out.append(parts.heading("lost", "Cannot run now"))
        out += [card(f"tool {t.title}", t.title, t.reason) for t in lost]
        limited = [t for t in m.tools if t.ready and t.reason]
        if limited:
            out.append(parts.heading("limited", "Run, but limited"))
        out += [card(f"tool {t.title}", t.title, t.reason) for t in limited]
        fine = [t.title for t in m.tools if t.ready and not t.reason]
        return out + ([parts.heading("fine", "Ready"), _names("ready", fine)] if fine else [])


# --------------------------------------------------------------------------- #
# System: the services, the screen, this Pi
# --------------------------------------------------------------------------- #
def trouble(s: Service) -> bool:
    """Should it run, and does not? One that was switched off on purpose is no trouble."""
    return s.installed and (s.state == "failed" or s.state in ("inactive", "deactivating")
                            and s.wanted)


def service_words(s: Service, now: datetime) -> Tuple[str, Colour]:
    if s.state == "active":
        if s.since is None:
            return "running", OK
        seconds = int((now - s.since).total_seconds())
        return f"running for {' '.join(duration(seconds).split()[:2])}" if seconds >= 60 else \
            "has just started", OK              # "2 d" of "2 d 4 h"
    if trouble(s):
        word = "failed" if s.state == "failed" else "stopped"
        return f"{word} {ago(s.since, now)}" if s.since else word, \
            DANGER if s.state == "failed" else WARN
    return {"": ("not known", MUTED), "inactive": ("switched off", MUTED)}.get(
        s.state, ("starting", CYAN))


class ServicesSheet(Sheet):
    title, shows = "Services", "services"

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        there = sorted((s for s in m.services if s.installed), key=lambda s: not trouble(s))
        out = []
        for s in there:
            words, colour = service_words(s, clock.now)
            out.append(parts.row(
                f"unit {s.unit}", s.title, sub=words, sub_colour=colour, colour=colour,
                icon="warning" if trouble(s) else "check" if s.state == "active" else "stop",
                on_ok=lambda app, unit=s.unit: app.open(ServiceSheet(unit))))
        absent = ", ".join(s.title for s in m.services if not s.installed)
        if absent:
            out.append(parts.text("absent", f"Not installed: {absent}."))
        return out or gone("The services are not known.")


class ServiceSheet(Sheet):
    title, shows = "Service", "services"

    def __init__(self, unit: str) -> None:
        super().__init__()
        self.unit = unit

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        s = next((s for s in m.services if s.unit == self.unit), None)
        if s is None:
            return gone("This service is not known any more.")
        words, colour = service_words(s, clock.now)
        out = [card("what", s.title, s.about), parts.text("state", f"{words.capitalize()}.",
                                                          sign="check" if colour == OK else
                                                          "warning" if trouble(s) else "stop",
                                                          colour=colour)]
        since = [("Since", s.since.astimezone(clock.now.tzinfo).strftime("%-d %b, %H:%M"))] \
            if s.since else []
        out += values("unit", [*since, ("Starts with the Pi", "yes" if s.wanted else "no"),
                               ("Unit", s.unit)])
        return out


SLEEP_WORDS: Dict[int, str] = {s: f"{s // 60} min" if s else "never" for s in SLEEPS}


class ScreenSheet(Sheet):
    """When it goes dark, and what wakes it. These two concern only the panel, so they work on
    a read-only one as well, like the button set-up."""
    title = "Screen"

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        return [
            parts.row("sleep", "Goes dark", icon="clock", ok="change", sub_colour=INK,
                      sub=f"after {SLEEP_WORDS[m.prefs.sleep_s]}" if m.prefs.sleep_s else "never",
                      on_ok=lambda app: app.open(Choice(
                          "Goes dark", [(s, f"After {SLEEP_WORDS[s]}" if s else "Never",
                                         "Without a press." if s else "Uses more battery.")
                                        for s in SLEEPS], app.prefs.sleep_s,
                          lambda app, s: app.set_prefs(sleep_s=s)))),
            parts.row("wake", "After a scan", icon="radar", ok="change",
                      sub="lights up" if m.prefs.wake else "stays dark", sub_colour=INK,
                      on_ok=lambda app: app.open(Choice(
                          "After a scan", [
                              (True, "Light up", "It shows the results, and an alarm of the "
                               "Tripwire."),
                              (False, "Stay dark", "Until a button is pressed.")],
                          app.prefs.wake, lambda app, wake: app.set_prefs(wake=wake)))),
            parts.text("white", "All white? Hold LEFT to go to System, then hold it once more: "
                       "the screen starts again.")]


def about_sheet() -> Text:
    return Text("About", lambda m, clock: values("about", m.about.rows) or
                gone("Nothing is known yet."))


# --------------------------------------------------------------------------- #
# System: restart and switch off
# --------------------------------------------------------------------------- #
# what happens and what is lost; the row's title, and what it is about; its icon
POWERS = {
    "dashboard": ("The dashboard is away for a minute. A scan that was started there ends.",
                  "Restart", "the dashboard", "again"),
    "restart": ("The Pi is away for a few minutes.", "Restart", "the whole Pi", "again"),
    "off": ("Before you unplug the Pi, wait until its green light has gone out.",
            "Shut down", "the whole Pi", "power"),
}
GOING = {
    "restart": Message("Restarting", (
        "The screen goes dark now. The panel comes back by itself in a few minutes.",), good=True),
    "off": Message("Shutting down", (
        "The screen goes dark now.", "Unplug the Pi only after its green light has gone out."),
        good=True),
}


class Power(Sheet):
    title, shows = "Restart or off", "off"

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        if m.readonly:
            return [parts.text("readonly", READONLY_WORDS)]
        if not m.powers:
            return [parts.warning("none", "The system does not let the panel restart the Pi or "
                                  "switch it off."),
                    parts.text("how", f"It has to be set up once: {actions_pi.RULES}")]
        out = []
        for what in m.powers:
            text, title, sub, icon = POWERS[what]
            lost = self._lost(m, what)
            # just above the row, or it would be out of view while OK is held
            out += [parts.warning(f"text {what}", f"{lost} {text}") if lost else
                    parts.text(f"text {what}", text), parts.hold(
                what, title, sub=sub, icon=icon, colour=CYAN if what == "dashboard" else WARN,
                ok="off" if what == "off" else "restart", busy=m.job.busy if m.job else "",
                # a scan or an update that begins under the finger would be lost as well
                about=f"{m.running.began if m.running else ''} {updating(m)}",
                on_ok=lambda app, what=what: self._do(app, what))]
        return out

    @staticmethod
    def _lost(m: Model, what: str) -> str:
        if what == "dashboard":                 # nobody can tell from here who started it
            return "A scan is running." if m.running else ""
        if m.running:
            return "The scan that is running is cut off."
        return "The update of the data is cut off." if updating(m) else ""

    @staticmethod
    def _do(app, what: str) -> None:
        if what == "dashboard":
            restart_dashboard(app)
            return
        going = GOING[what]

        def done(answer: Optional[Answer]) -> None:
            answer = answer or BROKE
            if not answer.ok:
                if app.overlay is going:
                    app.close()
                app.tell(Message("Not done", answer.lines))
        # opened first, so that it can be read before the Pi begins to stop
        if app.do("power" if what == "off" else "restart", lambda: actions_pi.power(what), done):
            app.open(going)


def restart_dashboard(app) -> None:
    def work() -> Answer:
        answer = actions_pi.restart_dashboard()
        app.facts.refresh("services", "power")
        return answer

    def done(answer: Optional[Answer]) -> None:
        answer = answer or BROKE
        app.tell(Message("Restarted" if answer.ok else "Not restarted", answer.lines,
                         good=answer.ok))
    app.do("restart", work, done)
