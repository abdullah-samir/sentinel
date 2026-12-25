# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Roll call on the panel: who is here on the Wi-Fi, but gave no answer to the last scan.

The sentences come ready-made from the engine (core/radio/rollcall_words.py), so that the panel,
the dashboard and the report cannot say different things. This file only arranges them: what needs
somebody first, then the numbers, the way to a new roll call, and the small print.

Nothing here asks a device anything. "New roll call" and "Scan this device" open the sheet of a
scan, and that one starts only when OK is held there.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
from typing import List

from core.radio import rollcall_words as words
from display import facts, parts, radio_parts, scan_setup
from display import widgets as w
from display.gfx import DIM, INK, MUTED, OK, WARN, Canvas, wrap
from display.model import Model, Scan
from display.pages import Block, Clock, Look
from display.radio_parts import RadioPart, colour, radio_part
from display.report_sheets import below, striped, when
from display.sheets import Sheet
from display.words import few

KEY = "rollcall"
SHOWS = f"radio-{KEY}"                      # the whole view is only read while a sheet says this
DEVICES = 6                                 # rows of devices; the others are in the dashboard
# The scan that is a roll call. Where it is not set up, the largest one: a roll call is part of it.
CALLS = (("roll_call", "listens, then asks"), ("full_spectrum", "can take hours"))
LEFT = "It answered, or it is not heard any longer."


@radio_part
class RollcallPanel(RadioPart):
    key, title, icon, order = KEY, "Roll call", "list", 20

    def __init__(self) -> None:
        self.last: dict = {}                # see whole()

    def blocks(self, v: dict, m: Model, clock: Clock) -> List[Block]:
        v = self.whole(v)
        if v["state"] == "ok":
            return _result(v, m, clock) if "answered" in v else [_top(v), parts.waiting()]
        ways = [parts.text("running", "A scan is running.")] if _running(v, m) else _new_call(m)
        if v["state"] in ("waiting", "learning"):
            return [_top(v), parts.text("why", v["why"]), *ways]
        if v["state"] == "error":
            return self.trouble(v)
        return self.trouble(v) + [below(way.name, "Works without it:", way) if way.on_ok else way
                                  for way in ways]

    def whole(self, v: dict) -> dict:
        """While another page or a message is open, only the headline is read. For the moment after
        that the sheet goes on with what it had, or it would jump back to its beginning."""
        if "answered" in v:
            self.last = v
        elif v["state"] == "ok" and v["headline"] == self.last.get("headline"):
            return self.last
        return v


# --------------------------------------------------------------------------- #
# the pieces of the sheet
# --------------------------------------------------------------------------- #
def _result(v: dict, m: Model, clock: Clock) -> List[Block]:
    running = _running(v, m)
    out = [_top(v, _scan(v, clock))]
    if running:
        out.append(parts.text("running", words.RUNNING))
    if v["apart"]:
        out.append(parts.text("apart", words.APART))
    new = v["unknown"]
    if new["list"]:                         # empty while the radio guard has them on its sheet
        title = f"{few(new['n'])} unknown device{'' if new['n'] == 1 else 's'}"
        out.append(striped("unknown", title, words.NEVER, WARN if new["proven"] else MUTED,
                           lines=2, on_ok=lambda app: app.open(UnknownSheet(v))))
    out += [_device_row(v, d) for d in v["missing"][:DEVICES]]
    if v["missing"] and v["missing_n"] > DEVICES:
        out.append(parts.text("more", f"{few(v['missing_n'] - DEVICES)} more in the dashboard"))
    out += _numbers(v)
    if not running:
        out += _new_call(m)
    small = [*v["notes"], v["why"]]
    return out + [parts.text(f"note{i}", said) for i, said in enumerate(small) if said]


def _top(v: dict, scan: str = "") -> Block:
    """The headline, and in small below it which scan it is about."""
    sign = {"good": "check", "warn": "warning"}.get(v["level"], "list")
    tint, left = colour(v["level"]), 21
    room = w.INNER + w.PAD - left
    lines = wrap(v["headline"], room, "strong", 11)

    def paint(c: Canvas, box, look: Look) -> None:
        x, y = box[0], box[1]
        back = w.card(c, box, colour=tint if v["level"] == "warn" else None)
        w.icon(c, sign, x + 5, y + 4, tint, back, size=11)
        base = c.lines(x + left, y + 14, lines, width=room, step=13, face="strong",
                       colour=OK if v["level"] == "good" else INK)
        c.text(x + w.PAD, base, scan, width=w.INNER, size=10, colour=MUTED)
    return Block("top", (21 if scan else 9) + 13 * len(lines), paint)


def _scan(v: dict, clock: Clock) -> str:
    """"Everything, 2 h ago": by the name that the scan has on the page Scan."""
    run = v["run"]
    if not run:
        return ""
    try:
        at = datetime.fromtimestamp(run["end"], timezone.utc)
    except (KeyError, TypeError, ValueError, OverflowError, OSError):
        at = None                           # nobody knows when it was
    return when(Scan(facts._title(run.get("workflow")), at=at), clock.now)


def _running(v: dict, m: Model) -> bool:
    """The panel and the engine look for a scan at different moments: the first one counts."""
    return bool(m.running or v.get("running"))


def _device_row(v: dict, d: dict) -> Block:
    return striped(f"device {d['mac']}", _called(d), d["short"], MUTED, lines=2,
                   on_ok=lambda app: app.open(DeviceSheet(v, d)))


def _called(d: dict) -> str:
    return d["name"] or d["kind"] or d["ip"] or d["mac"]


def _numbers(v: dict) -> List[Block]:
    rows = [(label, few(v[key])) for label, key in (
        ("Answered", "answered"), ("Heard on Wi-Fi", "heard"), ("Both", "both"))
        if v[key] is not None]
    if v["listened"]["by"]:
        rows += [("Listened", words.heard_for(v["listened"])),
                 ("By", words.EARS[v["listened"]["by"]])]
    return [parts.pairs("numbers", rows)] if rows else []


def _new_call(m: Model) -> List[Block]:
    """The row that leads to a new roll call; none on a panel that may not start a scan."""
    if m.readonly:
        return []
    return [parts.row("new", "New roll call", icon="play", sub=sub,
                      on_ok=lambda app, scan=workflow: scan_setup.open_setup(app, scan))
            for workflow, sub in CALLS if scan_setup.preset_for(m, workflow)][:1]


# --------------------------------------------------------------------------- #
# one device
# --------------------------------------------------------------------------- #
class DeviceSheet(Sheet):
    """One of our devices that gave no answer. It is looked up again in every new view: it may
    have answered a scan that was started from here."""
    title, shows = "Here, no answer", SHOWS

    def __init__(self, v: dict, d: dict) -> None:
        super().__init__()
        self.v, self.device = v, d

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        self.v = v = _newest(self.v, m)
        d = next((d for d in v["missing"] if d["mac"] == self.device["mac"]), None)
        if d is None:
            return [_who(self.device), parts.text("left", LEFT)]
        self.device = d
        heard = "in the scan" if v["source"] != "live" else "now" if d["now"] else "earlier"
        ways = [] if _running(v, m) or m.readonly else _ways(d, m)
        return [_who(d), parts.text("why", d["why"]), *ways,
                _facts("facts", ("Last at", d["ip"]), ("Heard", heard), ("Signal", d["signal"]),
                       ("MAC", d["mac"]))]


def _newest(before: dict, m: Model) -> dict:
    """The view to draw from. One without the lists (nobody listens now, or nearly all are silent
    for one reason) says nothing about a single device: then the one before stays."""
    v = m.radio.part(KEY)
    return v if v.get("state") == "ok" and "missing" in v and not v["apart"] else before


def _ways(d: dict, m: Model) -> List[Block]:
    """What can be done about it from here."""
    out = []
    if d["scan"]:
        out.append(parts.row("scan", "Scan this device", icon="radar", lines=2,
                             on_ok=lambda app: _scan_it(app, d["ip"])))
    find = radio_parts.RADIO.get("find")
    if find and m.radio.part("find").get("state") == "ok":
        asked = m.job is not None and m.job.what == "radio start"
        out.append(parts.row("find", "One moment" if asked else find.title, icon=find.icon,
                             on_ok=lambda app: find.ask(app, "start", _found, mac=d["mac"])))
    return out


def _found(app, answer) -> None:
    if answer.ok:                           # a refusal has been shown already
        radio_parts.RADIO["find"].open(app)


def _scan_it(app, ip: str) -> None:
    """As :func:`scan_setup.open_setup`, but with "If silent" on "scan". This device gave no
    answer, and otherwise one that gives none is skipped."""
    sheet = scan_setup.SetupSheet(app.requests, "vuln_audit", ip)
    app.requests[sheet.key] = replace(sheet.chosen, no_ping=True)
    app.open(sheet)
    sheet.prepare(app, anew=True)


def _who(d: dict) -> Block:
    """The whole name, and in small what it is."""
    name = _called(d)
    lines = wrap(name, w.INNER, "strong", 12)
    lines = lines if len(lines) <= 3 else (*lines[:2], f"{lines[2]}…")
    kind = wrap(d["kind"] if d["kind"] != name else "", w.INNER, "text", 10)[:2]

    def paint(c: Canvas, box, look: Look) -> None:
        x, y = box[0] + w.PAD, box[1]
        w.card(c, box)
        c.lines(x, y + 15, lines, width=w.INNER, step=14, face="strong", size=12)
        c.lines(x, y + 14 + 14 * len(lines), kind, width=w.INNER, step=12, size=10, colour=DIM)
    return Block("who", 8 + 14 * len(lines) + 12 * len(kind), paint)


def _facts(name: str, *rows: tuple) -> Block:
    return parts.pairs(name, [row for row in rows if row[1]])


class UnknownSheet(Sheet):
    """Devices on our Wi-Fi that no scan has ever found."""
    shows = SHOWS

    def __init__(self, v: dict) -> None:
        super().__init__()
        self.v, self.new = v, v["unknown"]

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        self.v = _newest(self.v, m)
        if self.v["unknown"]["list"] or not self.v["unknown"]["n"]:
            self.new = self.v["unknown"]    # else the radio guard has begun to report them
        new = self.new
        self.title = "Unknown device" if new["n"] < 2 else f"{few(new['n'])} unknown"
        if not new["n"]:
            return [parts.text("left", LEFT)]
        said = words.unknown_why(new["n"], new["proven"])
        out = [parts.warning("why", said) if new["proven"] else parts.text("why", said)]
        out += [_facts(f"device {d['mac']}", ("Maker", d["maker"]), ("Signal", d["signal"]),
                       ("MAC", d["mac"])) for d in new["list"]]
        left = new["n"] - len(new["list"])
        return out + ([parts.text("more", f"And {few(left)} more.")] if left > 0 else [])
