# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Putting a scan together: which one, where, how deep, and the start.

A sheet shows one kind of scan. Its first row starts it, so the shortest way is OK, then OK
held. The rows below change one thing each. What the scan would then do is worked out by the
engine (display/actions.py: ``plan``) and shown as soon as it is known.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import replace
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from core.radio.words import signal_word
from display import parts
from display import widgets as w
from display.gfx import (CYAN, DIM, INK, MUTED, NBSP, OK, WARN, Canvas, choose, text_width,
                         wrap)
from display.model import Model, Plan, Preset, Request, Step
from display.pages import Block, Clock, Look
from display.sheets import Choice, Sheet, Text
from display.words import ago, duration

# What a depth means (core/enrichment.py has the numbers; a test compares the two).
DEPTHS = (("quick", "Quick", "Its steps only. What they find is not followed up."),
          ("standard", "Standard", "Then checks web pages and known flaws, for 10 min at most."),
          ("deep", "Deep", "Also versions, names and scripts. Checks for 20 min at most."),
          ("paranoid", "Paranoid", "All ports and every check, for 40 min at most."),
          ("max", "Max", "All ports and every check, until nothing new turns up."))
WIDE = ("paranoid", "max")                  # these scan every port unless told otherwise
SPEEDS = (("2", "Gentle", "At most 100 packets a second. Of a long range only the most important "
                          "ports."),
          ("3", "Normal", "The normal pace of nmap."),
          ("4", "Fast", "For a quick, reliable network. The usual one."))
SPEED_NAMES = {"0": "Gentle", "1": "Gentle", "2": "Gentle", "3": "Normal", "4": "Fast",
               "5": "Fastest"}
PORTS = (("0", "By depth", "100 for a network, 1000 for a device, all from Paranoid on."),
         ("100", "100", "The most common ones."), ("1000", "1000", "The most common ones."),
         ("all", "All", "All 65535. Takes much longer."))
LISTEN = ((60, "1 min"), (300, "5 min"), (900, "15 min"), (3600, "1 hour"))
TAKES = {"fast": "not long", "moderate": "a while", "slow": "long", "very-slow": "very long"}
AS_SET = "as set"
# What a radio feature does meanwhile (``brief["busy"]``, display/facts_radio.py).
UNDER_WAY = {"reach": "A reach test is under way. It waits until the scan has ended.",
             "find": "Find it is running. The scan can end it.",
             "ears": "The ear check ends when the scan starts."}
DEVICE = "one device"                       # in Where: choose it on the next sheet
MOST_DEVICES = 40


# --------------------------------------------------------------------------- #
# the request, from what was chosen and what the panel knows
# --------------------------------------------------------------------------- #
def preset_for(m: Model, workflow: str) -> Optional[Preset]:
    return next((p for p in m.presets if p.workflow == workflow), None)


def is_network(target: str) -> bool:
    """Does it name more than one address?"""
    try:
        return ipaddress.ip_network(target, strict=False).num_addresses > 1
    except ValueError:
        return "/" in target or bool(re.fullmatch(r"[\d.]+-[\d.]+", target))


def scans(p: Preset, target: str) -> bool:
    """Does it scan devices, and not only listen?"""
    return p.where in ("scan", "scope") or bool(p.where == "heard" and target)


def settled(p: Preset, chosen: Request, m: Model) -> Request:
    """``chosen`` as it would be started now: a scan without a target takes the network the Pi
    is in, and what does nothing in this kind of scan is left out."""
    target = chosen.target or (m.target if p.where == "scan" else "")
    target = target if p.where else ""
    look = scans(p, target)
    return replace(chosen, title=p.title, target=target, depth=chosen.depth or p.depth,
                   speed=chosen.speed if look else "", ports=chosen.ports if look else "",
                   listen=chosen.listen if p.listens else 0,
                   no_ping=chosen.no_ping and p.where == "scan" and not is_network(target))


def _same_place(a: str, b: str) -> bool:
    return a.removesuffix("/32") == b.removesuffix("/32")


def last_time(m: Model, r: Request) -> Optional[int]:
    """How long this scan took the last time it came to its end, in seconds."""
    return next((past.took for past in m.history if past.took and (past.workflow, past.depth) == (
        r.workflow, r.depth) and past.scan.status == "complete"
        and _same_place(past.scan.target, r.target)), None)


def heavy(r: Request, plan: Optional[Plan]) -> bool:
    """Will it keep a whole network busy for long?"""
    return is_network(r.target) and (r.depth in WIDE or _all_ports(r, plan))


def _all_ports(r: Request, plan: Optional[Plan]) -> bool:
    return (plan.ports if plan and plan.ports else r.ports) == "all"


# --------------------------------------------------------------------------- #
# the sheet
# --------------------------------------------------------------------------- #
def open_setup(app, workflow: str, *, target: str = "", depth: str = "") -> None:
    """Open the sheet of that scan. ``target`` and ``depth`` are chosen to begin with, when
    they are given: a device from the list, or an earlier scan that is to be repeated."""
    sheet = SetupSheet(app.requests, workflow, target, depth)
    app.open(sheet)
    sheet.prepare(app, anew=True)           # an adapter may have been plugged in since


class SetupSheet(Sheet):
    shows = "scan"

    def __init__(self, requests: Dict[str, Request], workflow: str, target: str = "",
                 depth: str = "") -> None:
        super().__init__()
        self.requests, self.workflow = requests, workflow
        # What is changed here is kept until the panel starts again; but the device that
        # somebody scanned from its own page is not what this scan looks at from then on.
        self.key = " ".join(part for part in (workflow, target, depth) if part)
        given = {name: value for name, value in (("target", target), ("depth", depth)) if value}
        requests[self.key] = replace(requests.get(self.key, Request(workflow)), **given)

    @property
    def chosen(self) -> Request:
        return self.requests[self.key]

    # --- what the engine makes of it ----------------------------------------
    def prepare(self, app, anew: bool = False) -> None:
        m = app.model()
        p = preset_for(m, self.workflow)
        if p is not None:
            app.prepare(settled(p, self.chosen, m), anew=anew)

    def news(self, app) -> None:
        self.prepare(app)                   # the Pi may be in another network now

    def change(self, app, **what) -> None:
        self.requests[self.key] = replace(self.chosen, **what)
        self.prepare(app)

    # --- the rows ---------------------------------------------------------------
    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        p = preset_for(m, self.workflow)
        self.title = p.title if p else "Scan"
        if p is None:
            return [parts.waiting()] if "presets" in m.late else [parts.warning(
                "gone", "This kind of scan is not there any more, or the list of them cannot be "
                "read.")]
        r = settled(p, self.chosen, m)
        plan = m.plan if m.plan and m.plan.request == r else None
        look = scans(p, r.target)
        out = [self._start(m, p, r, plan)] + self._remarks(m, p, r, plan)
        if look:
            out.append(self._row("depth", "Depth", "depth", _name(DEPTHS, r.depth), True,
                                 lambda app: self._ask_depth(app, p, r, plan)))
        if p.where:
            out.append(self._row("where", "Where", "target", _where(p, r), bool(self.chosen.target),
                                 lambda app: self._ask_where(app, p, r)))
        if look:
            now = plan.ports if plan else ""
            # what the engine makes of it: at the gentle speed "all" is not all
            out += [self._row("ports", "Ports", "list", now or (_name(PORTS, r.ports) if r.ports
                                                                else AS_SET), bool(r.ports),
                              lambda app: self._ask_ports(app, r, now)),
                    self._row("speed", "Speed", "play", SPEED_NAMES.get(
                        r.speed or (plan.speed if plan else ""), AS_SET), bool(r.speed),
                        lambda app: self._ask_speed(app, r, plan.speed if plan else ""))]
        if p.listens:
            out.append(self._row("listen", "Listen", "clock", dict(LISTEN).get(r.listen, AS_SET),
                                 bool(r.listen), lambda app: self._ask_listen(app, r),
                                 f"{_exactly(plan.listen)} in all" if plan and plan.listen else ""))
        if p.where == "scan" and r.target and not is_network(r.target):
            out.append(self._row("silent", "If silent", "device", "scan" if r.no_ping else "skip",
                                 r.no_ping, lambda app: self._ask_silent(app, r)))
        out.append(_what_row(p, r, plan))
        return out

    @staticmethod
    def _row(name: str, title: str, icon: str, value: str, chosen: bool,
             on_ok: Callable, sub: str = "") -> Block:
        """``chosen``: by the user, here. What the settings say is grey."""
        return parts.row(name, title, icon=icon, value=value, on_ok=on_ok, ok="change", sub=sub,
                         value_colour=INK if chosen else DIM)

    @staticmethod
    def _start(m: Model, p: Preset, r: Request, plan: Optional[Plan]) -> Block:
        if m.readonly:
            return parts.text("start", "This panel is set to read-only: it starts no scan.")
        busy = "A scan is running" if m.running else m.job.busy if m.job else \
            "Updating data" if m.background else \
            "Cannot start" if plan and plan.problem else \
            "No network found" if p.where == "scan" and not r.target else ""

        def start(app) -> None:
            app.start(r)
            app.show_page("scan")
        depth = f": {_name(DEPTHS, r.depth)}" if scans(p, r.target) else ""
        # All of it, so that nothing can change under the finger; the picture has the main part.
        # The warning counts, too: it may only come up while OK is already down.
        return parts.hold("start", f"Start{depth}", sub=_place(p, r), ok="start", icon=p.icon,
                          about=repr((r, heavy(r, plan))), on_ok=start, busy=busy)

    @staticmethod
    def _remarks(m: Model, p: Preset, r: Request, plan: Optional[Plan]) -> List[Block]:
        """What one should know before starting."""
        if plan and plan.problem:
            return [parts.warning("problem", f"{plan.problem[:1].upper()}{plan.problem[1:]}.",
                                  limit=7)]
        took, out = last_time(m, r), []
        if r.target and m.networks and not _here(r.target, m.networks):
            out.append(parts.warning("elsewhere", "The Pi is not in this network now."))
        if heavy(r, plan):
            out.append(parts.warning("heavy", "{} long, {}.".format(
                "All ports: takes" if _all_ports(r, plan) else "Takes",
                f"{duration(took).replace(' ', NBSP)} last time" if took else "maybe hours")))
        elif took:
            out.append(parts.pairs("before", [("Last time", _took(took))]))
        if scans(p, r.target) and any(link.uplink and link.kind == "Wi-Fi" and signal_word(
                link.signal) == "weak" for link in m.network.links):
            out.append(parts.warning("weak", "The Wi-Fi is weak at this place, so devices may be "
                                     "missed."))
        under_way = UNDER_WAY.get(str(m.radio.brief.get("busy")))
        if under_way and not m.running:
            out.append(parts.text("under way", under_way, sign="broadcast"))
        return out

    # --- the questions -------------------------------------------------------
    def _ask_depth(self, app, p: Preset, r: Request, plan: Optional[Plan]) -> None:
        options = DEPTHS
        if p.where != "scan":               # what is heard is followed up from Standard on
            options = (("quick", "Quick", "Only listens: what is heard is not scanned."),
                       *DEPTHS[1:])
        note = ""
        if plan and plan.ports and (r.ports not in ("", "0") or
                                    plan.ports == "all" and r.depth not in WIDE):
            note = f"The ports are set by themselves: {_ports(plan.ports)}, at every depth."
        app.open(Choice("Depth", options, r.depth, lambda app, value: self.change(
            app, depth=value), note))

    def _ask_where(self, app, p: Preset, r: Request) -> None:
        m = app.model()
        usual = m.target if p.where == "scan" else ""
        about = {"scan": "All devices in it.", "traffic": "Only its traffic is recorded."}.get(
            p.where, "Devices that are heard in it are scanned too.")
        first = {"heard": ("", "Only listen", "Nothing is sent to any device."),
                 "scope": ("", "As set", "Devices that are heard in the network of the settings "
                                         "are scanned too."),
                 "traffic": ("", "All traffic", "Whatever the Pi can hear.")}.get(p.where)
        if usual:
            first = ("", usual, "This network: the one the Pi is in.")
        options = [first] if first else []
        options += [(n, n, about) for n in m.networks if n != usual]
        now = "" if r.target == usual else r.target
        if now and now not in m.networks:
            options.append((now, now, "" if is_network(now) else "Only this device."))
        if p.where == "scan":
            options.append((DEVICE, "One device", "Choose it from those that were found."))
        app.open(Choice("Where", options, now, self._take_place))

    def _take_place(self, app, value: str) -> None:
        if value == DEVICE:
            app.open(DeviceList(lambda app, address: self.change(app, target=address)))
        else:
            self.change(app, target=value)

    def _ask_ports(self, app, r: Request, now: str) -> None:
        said = "The dashboard's setting."
        if now and not r.ports:
            said += f" Now: {_ports(now)}."
        app.open(Choice("Ports", (("", "As set", said), *PORTS), r.ports,
                        lambda app, value: self.change(app, ports=value)))

    def _ask_speed(self, app, r: Request, now: str) -> None:
        said = "The dashboard's setting."
        if now and not r.speed:
            said += f" Now: {SPEED_NAMES.get(now, now).lower()}."
        app.open(Choice("Speed", (("", "As set", said), *SPEEDS), r.speed,
                        lambda app, value: self.change(app, speed=value)))

    def _ask_listen(self, app, r: Request) -> None:
        app.open(Choice("Listen", ((0, "As set", "From the Pi's settings."), *(
            (seconds, name, "") for seconds, name in LISTEN)), r.listen,
            lambda app, value: self.change(app, listen=value),
            "For each step that listens. They do it one after the other."))

    def _ask_silent(self, app, r: Request) -> None:
        app.open(Choice("If silent", (
            (False, "Skip", "When the device does not answer, nothing is scanned."),
            (True, "Scan", "Its ports are tried all the same. This takes longer.")),
            r.no_ping, lambda app, value: self.change(app, no_ping=value)))


def _name(options: Sequence[tuple], value: str) -> str:
    return next((name for key, name, *_ in options if key == value), value)


def _ports(ports: str) -> str:
    return "all 65535" if ports == "all" else f"the {ports} most common"


def _where(p: Preset, r: Request) -> str:
    """For the row: a word when it is a whole network, because an address does not fit there."""
    if not r.target:
        return {"heard": "listen", "scope": AS_SET, "traffic": "all"}.get(p.where, "none")
    return "network" if is_network(r.target) else "device"


def _place(p: Preset, r: Request) -> str:
    """For the row that starts it: what it covers, in full."""
    return r.target or {"heard": "Only listens", "scope": "Listens and scans"}.get(
        p.where, "Listens")


def _here(target: str, networks: Sequence[str]) -> bool:
    """Is it in one of the networks? Yes when that cannot be told."""
    try:
        aim = ipaddress.ip_network(target, strict=False)
        return any(aim.version == net.version and (aim.subnet_of(net) or net.subnet_of(aim))
                   for net in (ipaddress.ip_network(n, strict=False) for n in networks))
    except ValueError:
        return True


def _took(seconds: int) -> str:
    return f"{seconds} s" if seconds < 100 else duration(seconds)


def _exactly(seconds: int) -> str:
    """For a time that was set: 150 s are not "2 min"."""
    minutes, rest = divmod(seconds, 60)
    return f"{minutes} min {rest} s" if rest and 100 <= seconds < 3600 else _took(seconds)


# --------------------------------------------------------------------------- #
# what it does
# --------------------------------------------------------------------------- #
def _what_row(p: Preset, r: Request, plan: Optional[Plan]) -> Block:
    skipped = sum(s.status == "skipped" for s in plan.steps) if plan else 0
    sub = "" if not skipped else "1 step is skipped" if skipped == 1 else \
        f"{skipped} steps are skipped"
    return parts.row("what", "What it does", icon="eye", sub=sub, sub_colour=WARN,
                     on_ok=lambda app: app.open(Text("What it does", lambda m, clock: _what(
                         m, p, r))))


def _what(m: Model, p: Preset, r: Request) -> List[Block]:
    plan = m.plan if m.plan and m.plan.request == r else None
    out = [parts.text("text", p.text)]
    if plan is None:
        return out + [parts.text("plan", "The steps are being worked out.")]
    if not plan.steps:
        return out + [parts.text("plan", plan.problem or "Its steps could not be worked out. The "
                                 "panel's log says why.")]
    rows = [("Takes", TAKES.get(plan.effort, "unknown"))]
    if plan.ports:
        rows.append(("Ports", "all 65535" if plan.ports == "all" else plan.ports))
    if plan.speed:
        rows.append(("Speed", SPEED_NAMES.get(plan.speed, plan.speed).lower()))
    if plan.listen:
        rows.append(("Listens for", _exactly(plan.listen)))
    out += [parts.pairs("facts", rows)] + [parts.text(f"note{i}", note, sign="warning", colour=WARN)
                                           for i, note in enumerate(plan.notes)]
    out += [parts.heading("steps-title", _count_steps(plan.steps)),
            steps("steps", plan.steps, planned=True)]
    return out


def _count_steps(steps: Sequence[Step]) -> str:
    return "1 step" if len(steps) == 1 else f"{len(steps)} steps, in this order"


WHY_LINES = 5                               # of the reason why a step does not run
SIGNS = {"ran": ("check", OK), "running": ("play", CYAN), "skipped": ("cross", WARN),
         "error": ("warning", WARN)}


def steps(name: str, items: Sequence[Step], *, planned: bool = False) -> Block:
    """A card with a line for each step: its number, or a sign once it has run, its name, how
    long it took, and why it does not run. ``planned``: none is expected to have run yet."""
    lines, cuts, y = [], [], 3
    for number, step in enumerate(items, 1):
        sign, colour = SIGNS.get(step.status, (str(number), MUTED))
        time = "now" if step.status == "running" else "" if step.seconds is None else \
            _took(step.seconds)
        used = text_width(time, "strong", 10) + 6 if time else 0
        room = w.INNER - 15 - used          # where it is tight, the tool's name can go
        title = wrap(choose((step.title, step.title.partition(" (")[0]), room, "text", 11), room,
                     "text", 11)
        why = wrap(step.reason, w.INNER - 15, "text", 10) if step.reason else ()
        if len(why) > WHY_LINES:
            why = (*why[:WHY_LINES - 1], f"{why[WHY_LINES - 1]}…")
        lines.append((y, sign, colour, time, title, why, step.status))
        for height in (*[14] * max(1, len(title)), *[12] * len(why)):
            y += height
            cuts.append(y)

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        back = w.card(c, box)
        for top, sign, colour, time, title, why, status in lines:
            at = y0 + top
            if sign.isdecimal():
                c.text(x0 + 4, at + 11, sign, width=14, size=10, colour=colour)
            else:
                w.icon(c, sign, x0 + 6, at + 2, colour, back, size=9)
            c.lines(x0 + w.PAD + 15, at + 11, title, width=w.INNER - 15, step=14, size=11,
                    face="strong" if status == "running" else "text",
                    colour=INK if status in ("ran", "running") or planned and not why else DIM)
            if time:
                c.text(x0 + w.PAD, at + 11, time, width=w.INNER, size=10, face="strong",
                       align="right", colour=CYAN if status == "running" else DIM)
            c.lines(x0 + w.PAD + 15, at + 10 + 14 * len(title), why, width=w.INNER - 15, step=12,
                    size=10, colour=MUTED)
    return Block(name, y + 3, paint, rows=cuts[:-1])


# --------------------------------------------------------------------------- #
# the lists
# --------------------------------------------------------------------------- #
class DeviceList(Sheet):
    """The devices that the last scan found. OK takes one and goes back."""

    title = "One device"

    def __init__(self, pick: Callable) -> None:
        super().__init__()
        self.pick = pick

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        found = [d for d in m.hosts.devices if d.address and not d.own] if m.hosts else []
        if not found:
            return [parts.text("none", "No scan has found a device yet. Scan the network first.")]
        when = m.hosts.scan.at
        return [parts.text("from", f"Found {ago(when, clock.now)}.")] + parts.some(
            found, MOST_DEVICES, lambda i, d: parts.row(
                d.key, d.name or d.address, sub=d.address if d.name else d.maker or d.kind,
                on_ok=lambda app: self._take(app, d.address), ok="choose", lines=2))

    def _take(self, app, address: str) -> None:
        app.close()
        self.pick(app, address)


class MoreScans(Sheet):
    """Every kind of scan that is not one of the goals."""

    title = "More scans"

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        return [_described(p) for p in m.presets if not p.goal]


def _described(p: Preset) -> Block:
    """A row with what the scan does below its name."""
    about: Tuple[str, ...] = wrap(p.text, w.INNER - 10, "text", 10)

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        w.card(c, box, focused=look.focused)
        c.text(x0 + w.PAD, y0 + 13, p.title, width=w.INNER - 10, face="strong", size=12)
        c.lines(x0 + w.PAD, y0 + 26, about, width=w.INNER - 10, step=12, size=10, colour=DIM)
        w.arrow(c, x1 - 10, (y0 + y1) // 2 - 4, "right", CYAN if look.focused else MUTED, size=7)
    return Block(p.workflow, 20 + 12 * len(about), paint, ok="open", rows=[
        18 + 12 * i for i in range(1, len(about))], on_ok=lambda app: open_setup(app, p.workflow))
