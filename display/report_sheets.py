# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What a scan has found, opened from a row: one finding, one device, a whole earlier scan.

A scan that has ended does not change any more, so these sheets keep what they were opened
with. Where a newer scan knows the same device, the sheet leads there.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from core.radio import NAMES
from display import facts_report, parts, radio_parts, receipt, scan_setup
from display import widgets as w
from display.gfx import (CARD, CYAN, DANGER, DIM, INK, MUTED, OK, WARN, Canvas, Colour, choose,
                         fit, grade_colour, mix, severity_colour, text_width, wrap)
from display.model import Device, Issue, Model, RadioNote, RadioNow, Report, Scan
from display.pages import GAP, Block, Clock, Look, text_rows
from display.sheets import Sheet, Text
from display.words import ago, duration, few

MEANING = {"A": "No risks found", "B": "Small things only", "C": "Worth a look",
           "D": "Serious: fix it soon", "F": "Urgent: fix it now"}
WORST = ("critical", "high", "medium", "low")
DEVICES = 30                                # rows on one screen; how many are left out is said
ROOM = w.INNER - 11                         # for the words of a striped row that opens something
ON = 12                                     # devices named for one problem, problems of one device
PORTS = 40
GONE = "This scan cannot be read any more. Perhaps it was deleted, or it has not ended."


# --------------------------------------------------------------------------- #
# opening them
# --------------------------------------------------------------------------- #
def open_issue(app, issue: Issue, report: Optional[Report] = None) -> None:
    """``report``: the scan that found it; the newest ones are looked through without it."""
    m = app.model()
    app.open(IssueSheet(issue, report or next((r for r in _newest(m) if issue in r.issues or any(
        issue in d.issues for d in r.devices)), None)))


def open_device(app, device: Device, report: Optional[Report] = None) -> None:
    """``report``: the scan that saw it; the newest ones are looked through without it."""
    m = app.model()
    app.open(DeviceSheet(device, report or next(
        (r for r in _newest(m) if device in r.devices), None)))


def open_report(app, run_id: str) -> None:
    """Read that scan in the background and show what it has found."""
    sheet = ReportSheet()
    app.open(sheet)
    app.do("report", lambda: facts_report.read_one(app.config, run_id), sheet.show, look=True)


def _newest(m: Model) -> List[Report]:
    return [r for r in (m.report, m.hosts) if r is not None]


# --------------------------------------------------------------------------- #
# blocks that the pages use as well
# --------------------------------------------------------------------------- #
def when(scan: Scan, now: datetime, width: int = w.INNER) -> str:
    """"Quick scan, 2 h ago": a long title is shortened, but never the time."""
    time = ago(scan.at, now)
    if not scan.title:
        return time
    return fit(scan.title, width - text_width(f", {time}", "text", 10), "text", 10) + f", {time}"


def origin(name: str, scan: Scan, clock: Clock) -> Block:
    """One line that says which scan this is from."""
    def paint(c: Canvas, box, look: Look) -> None:
        room = box[2] - box[0] - 6
        c.text(box[0] + 3, box[1] + 10, when(scan, clock.now, room), width=room, size=10,
               colour=WARN if scan.trouble else MUTED)
    return Block(name, 13, paint)


def results(r: Report, clock: Clock, *, past: bool = False) -> List[Block]:
    """A whole scan: how it went, its grade, its counts and what it has found. ``past``: it
    was opened from the history."""
    s, out = r.scan, []
    if s.trouble:
        out.append(parts.warning("trouble", s.reason or f"This scan {_ended(s)}.", limit=7))
    out += [_grade(s, clock), parts.counts("counts", s.severities)]
    if r.devices:
        n = s.attention
        sub, colour = (f"{few(n)} need{'s' if n == 1 else ''} attention", WARN) if n else \
            ("nothing serious", OK) if s.grade in MEANING else ("not all checked", MUTED)
        out.append(parts.row(
            "devices", _many(len(r.devices), "device"), icon="device", sub_colour=colour,
            sub=sub, on_ok=lambda app: app.open(DevicesSheet(r))))
    if r.repairs:
        out.append(parts.row(
            "repairs", "What to do first", icon="check", sub=r.repairs[0].title,
            on_ok=lambda app: app.open(RepairsSheet(r))))
    out += by_severity(r.issues, lambda i, issue: issue_row(f"issue{i}", issue, r))
    if r.more:
        out.append(parts.text("more", f"{r.more} more in the dashboard"))
    if not r.issues and not s.trouble:
        # devices without a grade were found, but not looked at
        out.append(parts.text("fine", "The devices were not checked for problems.", sign="eye")
                   if r.devices and s.grade not in MEANING else
                   parts.text("fine", "Nothing that needs attention.", sign="check", colour=OK))
    return out + receipt.row(r) + _radio(r) + _aside(r) + [_about(r, clock, past)]


def _radio(r: Report) -> List[Block]:
    """What the radio features have noted in this scan, behind one row."""
    look, silent = sum(n.look for n in r.radio), sum(n.silent for n in r.radio)
    says = (f"{look} of {len(r.radio)} to look at", f"{look} to look at") if look else \
        (f"{few(silent)} did not answer", f"{few(silent)} no answer") if silent else ("",)
    sub = choose(says, w.INNER - 24, "text", 10)
    return [parts.row("radio", "Radio", icon="broadcast", sub=sub,
                      sub_colour=WARN if look else DIM, on_ok=lambda app: app.open(
                          Text("Radio", lambda m, clock: [_noted(n) for n in r.radio] + [
                              origin("origin", r.scan, clock)])))] if r.radio else []


def _noted(n: RadioNote) -> Block:
    """One feature: its name, what it noted, why, and who or what it is about."""
    part = radio_parts.RADIO.get(n.key)
    words = [(line, radio_parts.colour(n.level) if n.look else INK)
             for line in wrap(n.headline, w.INNER, "strong", 10)]
    words += [(line, DIM) for said in (n.why, *n.lines) if said
              for line in wrap(said, w.INNER, "text", 10)]

    def paint(c: Canvas, box, look: Look) -> None:
        x, y = box[0] + w.PAD, box[1]
        back = w.card(c, box, colour=radio_parts.colour(n.level) if n.look else None)
        w.icon(c, part.icon if part else "broadcast", x - 1, y + 4, radio_parts.colour(n.level),
               back, size=11)
        c.text(x + 15, y + 13, part.title if part else NAMES[n.key], width=w.INNER - 15, size=11,
               face="strong")
        for i, (line, colour) in enumerate(words):
            c.text(x, y + 26 + 12 * i, line, width=w.INNER, size=10, colour=colour,
                   face="text" if colour == DIM else "strong")
    return Block(f"radio {n.key}", 19 + 12 * len(words), paint,
                 rows=[17, *text_rows(len(words), 26)])


def _ended(s: Scan) -> str:
    return "was cut short" if s.trouble == "cut short" else "failed"


def _many(n: int, one: str) -> str:
    return f"{few(n)} {one}{'' if n == 1 else 's'}"


def _grade(s: Scan, clock: Clock) -> Block:
    """The letter, and what it means."""
    colour = grade_colour(s.grade)
    lines = wrap(MEANING.get(s.grade, "Not graded"), w.INNER - 40, "strong", 12)

    def paint(c: Canvas, box, look: Look) -> None:
        x, y = box[0] + w.PAD, box[1]
        w.card(c, box, colour=mix(CARD, colour, .6))
        c.text(x - 2, y + 33, s.grade if s.grade in MEANING else "–", width=36, face="title",
               size=38, align="center", colour=colour)
        c.lines(x + 40, y + (16 if len(lines) > 1 else 23), lines, width=w.INNER - 40, step=14,
                face="strong", size=12)
        room = box[2] - box[0] - 6              # up to the edge: the kind of scan matters
        c.text(box[0] + 3, box[3] - 5, when(s, clock.now, room), width=room, size=10,
               colour=DIM, align="center")
    return Block("grade", 53, paint)


def below(name: str, title: str, block: Block, colour: Colour = MUTED) -> Block:
    """``block`` with a heading that never stays behind without it at the end of the screen."""
    top = 14 + GAP

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        c.text(x0 + 3, y0 + 11, title, width=x1 - x0 - 6, size=10, face="strong", colour=colour)
        block.paint(c, (x0, y0 + top, x1, y1), look)
    return replace(block, name=name, height=top + block.height, paint=paint,
                   rows=[top + row for row in block.rows])


def by_severity(issues: Sequence[Issue], row: Callable[[int, Issue], Block]) -> List[Block]:
    """The rows under the names of their severities, for whom colours say little."""
    out, now = [], ""
    for i, issue in enumerate(issues):
        block, before, now = row(i, issue), now, issue.severity
        out.append(block if now == before else below(
            block.name, now.capitalize(), block, severity_colour(now)))
    return out


def _lines(text: str, width: int, face: str, size: int, most: int) -> Tuple[str, ...]:
    """``text`` in at most that many lines; it ends in an ellipsis when it goes on."""
    lines = wrap(text, width, face, size) if text else ()
    return lines if len(lines) <= most else (*lines[:most - 1], f"{lines[most - 1]}…")


def striped(name: str, title: str, sub: str, colour: Colour, *, icon: str = "", mark: str = "",
            lines: int = 3, on_ok: Optional[Callable] = None) -> Block:
    """A row with a stripe of ``colour`` in the place of an icon: long titles need the room.
    ``icon``: a small one before ``sub``, which can have two parts, each on a line of its own.
    ``mark``: a word at the right end of the title."""
    left = w.PAD + 3
    room = w.INNER + w.PAD - left - (8 if on_ok else 0)
    used = text_width(mark, "strong", 10) + 5 if mark else 0
    words = _lines(title, room - used, "strong", 11, lines) or ("",)
    room_below, halves = room - (12 if icon else 0), sub.split("\n")
    under = _lines(sub, room_below, "text", 10, 2) if len(halves) == 1 else \
        tuple(fit(half, room_below, "text", 10) for half in halves[:2])

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        back, x = w.card(c, box, focused=look.focused), x0 + left
        c.rect((x0 + 2, y0 + 4, x0 + 5, y1 - 4), fill=colour, radius=1)
        c.lines(x, y0 + 13, words, width=room - used, step=13, face="strong")
        if mark:
            c.text(x, y0 + 13, mark, width=room, face="strong", size=10, colour=CYAN,
                   align="right")
        base = y0 + 12 + 13 * len(words)
        if icon and under:
            w.icon(c, icon, x, base - 9, colour, back, size=10)
        c.lines(x + (12 if icon else 0), base, under, width=room_below, step=12, size=10,
                colour=DIM)
        if on_ok:
            w.arrow(c, x1 - 8, (y0 + y1) // 2 - 4, "right", CYAN if look.focused else MUTED,
                    size=7)
    return Block(name, 6 + 13 * len(words) + 12 * len(under), paint, on_ok=on_ok,
                 ok="open" if on_ok else "")


def issue_row(name: str, i: Issue, r: Optional[Report], *, on_device: bool = False) -> Block:
    """``on_device``: it stands on the sheet of its device, which need not be named again."""
    icon = "target" if i.path else "bolt" if i.exploited else ""
    known = "several findings" if i.path else "used in attacks" if i.exploited else ""
    return striped(name, i.title, known if on_device else "" if i.where in i.title else i.where,
                   severity_colour(i.severity), icon=icon,
                   on_ok=lambda app: app.open(IssueSheet(i, r, on_device)))


def _aside(r: Report) -> List[Block]:
    """What is not a problem of the scanned devices, and is only counted here."""
    notes = int(r.scan.severities.get("info", 0) or 0)
    words = [f"{_many(notes, 'note')} without a risk."] if notes else []
    if r.air:
        words.append(f"{few(r.air) if words else _many(r.air, 'finding')} about other people's "
                     "Wi-Fi.")
    return [parts.text("aside", " ".join([*words, "See the dashboard."]))] if words else []


def _about(r: Report, clock: Clock, past: bool) -> Block:
    rows = [(label, value) for label, value in (
        ("Scan", r.scan.title), ("Where", r.scan.target)) if value]
    if past and r.scan.at:
        rows.append(("Ended", r.scan.at.astimezone(clock.now.tzinfo).strftime("%-d %b %Y %H:%M")))
    if r.took is not None:
        rows.append(("Took", duration(r.took) if r.took >= 60 else f"{r.took} s"))
    if r.depth:
        rows.append(("Depth", r.depth.capitalize()))
    return parts.pairs("about", rows or [("Where", "unknown")])


# --------------------------------------------------------------------------- #
# devices
# --------------------------------------------------------------------------- #
def device_colour(d: Device) -> Colour:
    """That of the worst problem; green for a device that was looked at and has none."""
    return severity_colour(d.worst) if d.worst else MUTED if d.gap else OK


def ports_words(d: Device) -> str:
    """How many open ports. Not known is not none."""
    return _many(len(d.ports), "port") if d.ports else "not checked" if d.gap else "no open port"


def device_row(name: str, d: Device, r: Optional[Report]) -> Block:
    """Its name, then address and open ports; without a name the address and what it is. The
    stripe has the colour of its worst problem."""
    ports = ports_words(d)
    first = d.address if d.name else d.kind or d.maker
    # every device of a network begins the same, so that is what a long address can spare
    second = f"…{'.'.join(d.address.split('.')[-2:])}" if d.name else d.maker
    words = choose((*(f"{a} · {ports}" for a in (first, second) if a),
                    f"{first}\n{ports}" if first else ports), ROOM, "text", 10)
    return striped(name, d.name or d.address or "Unknown", words, device_colour(d), lines=2,
                   mark="new" if d.new else "", on_ok=lambda app: app.open(DeviceSheet(d, r)))


def device_rows(devices: Sequence[Device], r: Optional[Report]) -> List[Block]:
    """The rows, named after the devices: a name stays with one while the list changes."""
    return parts.some(devices, DEVICES, lambda i, d: device_row(f"device {d.key}", d, r))


class DevicesSheet(Sheet):
    """The devices of one scan."""
    title = "Devices"

    def __init__(self, r: Report) -> None:
        super().__init__()
        self.report = r

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        return [origin("origin", self.report.scan, clock),
                *device_rows(self.report.devices, self.report)]


class DeviceSheet(Sheet):
    title = "Device"

    def __init__(self, device: Device, report: Optional[Report]) -> None:
        super().__init__()
        self.device, self.report = device, report

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        d, r = self.device, self.report
        out = [_who(d, m.radio), *_weak(d, m.radio)]
        if d.new:
            out.append(parts.text("new", "New: the scan before did not have it.", sign="change",
                                  colour=CYAN))
        out += _doors(d, m.radio) + (self._newer(m, clock) or self._scan(m))
        out += radio_parts.find(d.key, m)
        if d.address and d.address == m.network.gateway:
            out += radio_parts.card("reach", m)
        if d.issues:
            out += by_severity(d.issues[:ON], lambda i, issue: issue_row(
                f"issue{i}", issue, r, on_device=True))
            if len(d.issues) > ON:
                out.append(parts.text("more", f"{len(d.issues) - ON} more in the dashboard"))
        elif not d.gap:
            out.append(parts.text("fine", "No problem found on it.", sign="check", colour=OK))
        out += _ports(d)
        return out + ([origin("origin", r.scan, clock)] if r else [])

    def _newer(self, m: Model, clock: Clock) -> List[Block]:
        """The way to what a later scan says of this device."""
        for r in _newest(m):
            found = next((d for d in r.devices if d.key == self.device.key), None)
            if found and self.report and r.scan.at and self.report.scan.at \
                    and r.scan.at > self.report.scan.at:
                return [parts.row("newer", "Newer result", sub=ago(r.scan.at, clock.now),
                                  icon="again", on_ok=lambda app: app.open(DeviceSheet(found, r)))]
        return []

    def _scan(self, m: Model) -> List[Block]:
        """Only for a device of the newest scans: an address can have another one by now."""
        d = self.device
        known = self.report is None or any(r.run_id == self.report.run_id for r in _newest(m))
        if d.own or not d.address or not known or m.readonly:
            return []
        return [parts.row("scan", "Scan this device", icon="radar", lines=2,
                          on_ok=lambda app: scan_setup.open_setup(app, "vuln_audit",
                                                                  target=d.address))]


def _place(d: Device, radio: RadioNow) -> str:
    return radio.places.get(d.key.lower(), "")


def _weak(d: Device, radio: RadioNow) -> List[Block]:
    if _place(d, radio).casefold() not in (radio.brief.get("weak") or ()):
        return []
    return [parts.text("weak", "Its place is weak in your Wi-Fi.", sign="wifi")]


def _doors(d: Device, radio: RadioNow) -> List[Block]:
    """The hotspot that this device has opened itself."""
    for key, _, is_open, level in radio.brief.get("doors") or ():
        if key == d.key.lower():
            return [parts.row(
                "door", "Its hotspot", icon="door", colour=radio_parts.colour(level),
                sub={True: "without password", False: "has a password"}.get(is_open, ""),
                edge=level == "bad", on_ok=lambda app: radio_parts.open_part(app, "doors"))]
    return []


def _who(d: Device, radio: RadioNow) -> Block:
    """Everything that says which device it is and where. The last two are of this moment, not of
    the scan. That it is not heard now is not said: it proves nothing."""
    name = d.name or d.address or "Unknown"
    lines = _lines(name, w.INNER, "strong", 12, 3)
    kind = _lines(d.kind if d.kind != name else "", w.INNER, "text", 10, 2)
    top = 7 + 14 * len(lines) + 12 * len(kind)
    values = _values([(label, value) for label, value in (
        ("Address", d.address if d.name else ""), ("MAC", d.mac), ("Maker", d.maker),
        ("System", d.system), ("Place", _place(d, radio)),
        ("Wi-Fi now", str((radio.brief.get("on_air") or {}).get(d.key.lower(), "")))) if value])

    def paint(c: Canvas, box, look: Look) -> None:
        x, y = box[0] + w.PAD, box[1]
        w.card(c, box, colour=mix(CARD, device_colour(d), .6))
        c.lines(x, y + 15, lines, width=w.INNER, step=14, face="strong", size=12)
        c.lines(x, y + 14 + 14 * len(lines), kind, width=w.INNER, step=12, size=10, colour=DIM)
        _write(c, x, y + top, values)
    return Block("who", top + _height(values) + 4, paint, rows=[
        top, *(top + _height(values[:n]) for n in range(1, len(values)))])


def _values(rows: Sequence[Tuple[str, str]]) -> List[Tuple[str, Tuple[str, ...], bool]]:
    """``(label, lines of the value, do both fit on one line)``. A value gets the lines it
    needs: half a MAC or a version without its end is of no use."""
    out = []
    for label, value in rows:
        single = text_width(label, "text", 10) + 5 + text_width(value, "strong", 10) <= w.INNER
        out.append((label, (value,) if single else _lines(value, w.INNER, "strong", 10, 4), single))
    return out


def _height(values: Sequence[tuple]) -> int:
    return sum(12 * (len(lines) + (0 if single else 1)) for _, lines, single in values)


def _write(c: Canvas, x: int, top: int, values: Sequence[tuple]) -> None:
    base = top + 9
    for label, lines, single in values:
        c.text(x, base, label, width=w.INNER, size=10, colour=MUTED)
        base += 0 if single else 12
        base = c.lines(x, base, lines, width=w.INNER, step=12, face="strong", size=10,
                       colour=INK, align="right")


def _ports(d: Device) -> List[Block]:
    if not d.ports and not d.gap:
        return [parts.text("ports", "No open port found.")]
    out = [parts.text("gap", d.gap, sign="eye")] if d.gap else []
    if d.ports:
        # the service stands beside the number, or at the right when it is all there is to say
        values = _values([(" ".join(filter(None, (
            f"{p.number}{'' if p.proto == 'tcp' else f'/{p.proto}'}", p.product and p.service))),
            p.product or p.service or "open") for p in d.ports[:PORTS]])

        def paint(c: Canvas, box, look: Look) -> None:
            w.card(c, box)
            _write(c, box[0] + w.PAD, box[1] + 4, values)
        out.append(Block("list", 8 + _height(values), paint, rows=[
            4 + _height(values[:n]) for n in range(1, len(values))]))
    out[0] = below("ports", "Open ports", out[0])
    left = len(d.ports) - PORTS
    return out + ([parts.text("rest", f"{left} more in the dashboard")] if left > 0 else [])


# --------------------------------------------------------------------------- #
# one problem
# --------------------------------------------------------------------------- #
class IssueSheet(Sheet):
    def __init__(self, issue: Issue, report: Optional[Report], on_device: bool = False) -> None:
        """``on_device``: it was opened from the sheet of its device, which LEFT leads to."""
        super().__init__()
        self.issue, self.report, self.on_device = issue, report, on_device
        self.title = issue.severity.capitalize()

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        i = self.issue
        out = [parts.text("title", i.title, sign="target" if i.path else "warning",
                          colour=severity_colour(i.severity), edge=True, size=11, limit=8)]
        if i.exploited:
            out.append(parts.text("exploited", "Known to be used in real attacks.", sign="bolt",
                                  colour=DANGER, edge=True))
        elif "CVE-" in f"{i.title}{i.detail}" and facts_report.ON_CLIENTS not in i.detail:
            # the list has what is known of, not every attack there is
            out.append(parts.text("exploited", "Not listed as used in real attacks."))
        if not self.on_device:
            out += self._where()
        feature = radio_parts.RADIO.get(i.about)
        if feature and m.radio.fresh:       # never Find it: the address of an alarm is a victim's
            out.append(parts.row("feature", feature.title, sub="how it is now", icon=feature.icon,
                                 on_ok=feature.open))
        if i.path:
            out.append(parts.text("path", "Concluded from several findings together."))
        for name, title, words in (("means", "What it means", i.detail),
                                   ("do", "What to do", i.fix)):
            if words:
                out.append(below(name, title, parts.text(name, words)))
        if not i.detail and not i.fix:
            out.append(parts.text("none", "The scan says no more about it."))
        return out + ([origin("origin", self.report.scan, clock)] if self.report else [])

    def _where(self) -> List[Block]:
        i, r = self.issue, self.report
        known: Dict[str, Device] = {d.address: d for d in r.devices} if r else {}
        if i.devices:
            def row(_: int, ip: str) -> Block:
                name = f"device {ip}"
                return device_row(name, known[ip], r) if ip in known else \
                    striped(name, ip, "", MUTED)
            rows = parts.some(i.devices, ON, row)
            return [below(rows[0].name, f"On {_many(len(i.devices), 'device')}", rows[0]),
                    *rows[1:]]
        if i.address in known:
            return [device_row("device", known[i.address], r)]
        return [parts.row("device", i.where, lines=2, icon="device" if i.address else "wifi",
                          colour=MUTED)] if i.where and i.where not in i.title else []


# --------------------------------------------------------------------------- #
# a whole earlier scan
# --------------------------------------------------------------------------- #
class RepairsSheet(Sheet):
    """The three best things to do. How each is done, and its check, are in the dashboard."""
    title = "Do first"

    def __init__(self, r: Report) -> None:
        super().__init__()
        self.report = r

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        out = []
        for i, thing in enumerate(self.report.repairs):
            out += [striped(f"repair{i}", f"{i + 1}. {thing.title}", thing.where,
                            severity_colour(thing.severity)),
                    parts.text(f"effect{i}", thing.effect)]
        return out + [parts.text("how", "How it is done, and a check that proves it: page "
                                        "Repairs of the dashboard."),
                      origin("origin", self.report.scan, clock)]


class ReportSheet(Sheet):
    title = "Earlier scan"
    moving = 4.0

    def __init__(self) -> None:
        super().__init__()
        self.report: Optional[Report] = None

    def show(self, r: Optional[Report]) -> None:
        self.report, self.moving = r, 0.0

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        if self.report:
            return results(self.report, clock, past=True)
        return [parts.waiting() if self.moving else parts.warning("gone", GONE)]
