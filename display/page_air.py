# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Wi-Fi: what the last scan that listened has heard. Alarms first, then the networks: our own,
then everybody else's, the strongest first. An attack or a disturbance of this moment stands above
all of it, whatever the last scan has heard."""
from __future__ import annotations

from typing import List, Optional

from core.radio.words import needs_look
from dashboard.asset_view import signal_word
from display import parts, radio_parts, report_sheets, scan_setup
from display import widgets as w
from display.gfx import CYAN, DIM, INK, LINE, MUTED, OK, WARN, WIDTH, Canvas, choose, \
    severity_colour, text_width
from display.model import Air, Issue, Model, Radio
from display.page_history import devices, moment
from display.pages import Block, Clock, Look, Page, page
from display.sheets import Sheet
from display.words import ago, few

ALARMS, NETWORKS = 10, 30                   # as many rows at most
HIDDEN = "Hidden name"
LEVELS = {"very strong": 4, "strong": 3, "fair": 2, "weak": 1}
OPEN = ("OPEN", "OPN", "NONE")              # as the report counts them
# What "no alarm" is worth (core.radio.hearing.shown): words, sign and colour.
WORTH = {"well": ("No alarms", "check", OK), "open": ("No alarms", "eye", INK),
         "bad": ("Heard too little", "eye", WARN)}


def bars(c: Canvas, x: int, y: int, dbm: Optional[int], colour) -> None:
    """Four bars, 13 x 11, as many of them lit as the dashboard's word for the signal says."""
    lit = LEVELS.get(signal_word(dbm), 0)
    for i in range(4):
        c.rect((x + 3 * i + i // 2, y + 8 - 3 * i + i // 3, x + 3 * i + i // 2 + 2, y + 11),
               fill=colour if i < lit else LINE)


def protection(r: Radio) -> str:
    return "open" if r.security.upper() in OPEN else r.security or "unknown"


def unprotected(r: Radio) -> bool:
    return protection(r) in ("open", "WEP")


def ours(r: Radio) -> bool:
    """Not just anybody's: how it is protected concerns us."""
    return bool(r.own or r.named or r.hotspot)


def _heading(r: Radio) -> str:
    return "Yours" if r.own else "With your name" if r.named else \
        "Hotspots of yours" if r.hotspot else "Others nearby"


def _now(m: Model) -> List[Block]:
    """What needs somebody at this moment; nothing in calm times."""
    r = m.radio
    return [*(radio_parts.card("proof", m) if needs_look("proof", r.part("proof")) else []),
            *(radio_parts.card("jam", m) if r.part("jam").get("level") == "bad" else [])]


@page
class AirPage(Page):
    name, title, order, source = "air", "Wi-Fi", 100, "past"
    icon = "wifi"

    def moving(self, m: Model) -> float:
        return 4.0 if "past" in m.late else 0.0

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        if "past" in m.late:
            return [parts.waiting()]
        a = m.air
        title, icon = ("Listen again", "again") if a and a.title else ("Listen now", "play")
        again = [] if m.readonly else [parts.row(
            "again", title, icon=icon,
            on_ok=lambda app: scan_setup.open_setup(app, "wireless_survey"))]
        again += radio_parts.card("air", m)
        now = _now(m)
        if a is None:
            return [*now, parts.text("none", "None of the last scans has listened to Wi-Fi."),
                    *again]
        if not a.title:
            return [*now, parts.text("none", "None of the last scans could listen to Wi-Fi."),
                    *_remark(a, clock), *again]
        out = [*now, _summary(a, clock)]
        if not a.watched:
            out.append(parts.text("unwatched", "That scan did not look for attacks."))
        elif a.hearing and a.hearing[0] != "well" and not a.alarms:
            out.append(parts.text("hearing", a.hearing[1]))
        out += parts.some(a.alarms, ALARMS, _alarm, "{} more alarms in the dashboard")
        out += _remark(a, clock) + again
        if a.radios:
            old = a.listed != a.at
            if old:
                out.append(parts.heading("listed", f"Heard {ago(a.listed, clock.now)}"))
            shown = list(enumerate(a.radios[:NETWORKS]))
            for title in ("Yours", "With your name", "Hotspots of yours", "Others nearby"):
                rows = [_network(i, r) for i, r in shown if _heading(r) == title]
                out += [parts.heading(f"group {title}", title), *rows] if rows else []
            left = len(a.radios) - NETWORKS
            if left > 0:
                out.append(parts.text("weaker", f"{left} weaker ones are in the dashboard."))
        out.append(parts.text("from", f"From: {a.title}, {moment(a.at, clock.now)}"))
        return out


def _remark(a: Air, clock: Clock) -> List[Block]:
    """Why the list of networks is missing, old or short."""
    what = "The list may not be complete" if a.listed and a.listed == a.noted else \
        f"The networks could not be listed {ago(a.noted, clock.now)}"
    return [parts.warning("note", f"{what}: {a.note}", limit=8)] if a.note else []


def _summary(a: Air, clock: Clock) -> Block:
    worst = a.alarms[0].severity if a.alarms else ""
    n = len(a.alarms)
    word, sign, tint = WORTH[a.hearing[0] if a.hearing else "well"] if a.watched else \
        ("Networks only", "wifi", INK)
    alarm = f"{n} alarm{'' if n == 1 else 's'}" if n else word
    nets = f"{few(len(a.radios))} network{'' if len(a.radios) == 1 else 's'}"
    heard = "No list of networks" if not a.listed else nets if a.clients is None else choose(
        (f"{nets}, {devices(a.clients)}", f"{nets}, {few(a.clients)} dev."), w.INNER, "text", 10)

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        back = w.card(c, box)
        colour = severity_colour(worst) if n else tint
        w.icon(c, "warning" if n else sign, x0 + 5, y0 + 4, colour, back, size=11)
        room = x1 - x0 - 27
        c.text(x0 + 21, y0 + 14, choose((f"{alarm}, {worst}", alarm), room, "strong", 11)
               if n else alarm, width=room, face="strong", size=11, colour=colour)
        c.text(x0 + w.PAD, y0 + 28, heard, width=w.INNER, size=10)
        c.text(x0 + w.PAD, y0 + 40, ago(a.at, clock.now), width=w.INNER, size=10, colour=MUTED)
    return Block("summary", 46, paint)


def _alarm(i: int, issue: Issue) -> Block:
    """With the network it is about; an address would only be cut off, it is on its sheet."""
    colour, named = severity_colour(issue.severity), issue.where and ":" not in issue.where
    return parts.row(f"alarm{i}", issue.title, icon="warning", colour=colour, lines=4,
                     sub=f"{issue.severity}, {issue.where}" if named else issue.severity,
                     sub_colour=colour,
                     on_ok=lambda app: report_sheets.open_issue(app, issue))


def _network(i: int, r: Radio) -> Block:
    """Bars, the name, and below it channel, security and signal."""
    bad = ours(r) and unprotected(r)
    channel = f"ch {r.channel}" if r.channel else ""
    security = protection(r) if r.security else ""
    signal = "" if r.signal is None else f"{r.signal} dBm"
    for known in ((channel, security, signal), (security, signal), (security, signal[:-4])):
        known = [text for text in known if text] or ["no details"]
        if sum(text_width(text, "text", 10) + 6 for text in known) - 6 <= w.INNER:
            break                           # what does not fit is on its sheet

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        w.card(c, box, focused=look.focused)
        bars(c, x0 + 5, y0 + 4, r.signal, CYAN if ours(r) else DIM)
        c.text(x0 + 22, y0 + 13, r.name or HIDDEN, width=x1 - x0 - 34, face="strong",
               colour=INK if r.name else MUTED)
        x, right = x0 + w.PAD, x1 - w.PAD
        for text in known:
            x += 6 + c.text(x, y0 + 26, text, width=max(1, right - x), size=10,
                            colour=WARN if bad and text == protection(r) else DIM)
        w.arrow(c, x1 - 10, y0 + 6, "right", CYAN if look.focused else MUTED, size=7)
    return Block(f"net-{r.bssid or i}", 31, paint, ok="open",
                 on_ok=lambda app: app.open(NetworkSheet(r)))


class NetworkSheet(Sheet):
    """One network that was heard."""

    def __init__(self, radio: Radio) -> None:
        super().__init__()
        self.bssid, self.title = radio.bssid, radio.name or HIDDEN

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        r = next((r for r in m.air.radios if r.bssid == self.bssid), None) if m.air else None
        if r is None:
            return [parts.text("gone", "The newest scan has not heard this network.")]
        cut = text_width(self.title, "title", 13) > WIDTH - 17
        out = [parts.text("name", r.name, size=12)] if cut else []
        if r.own:
            out.append(parts.text("own", f"Yours: {r.why}." if r.why else "Yours.", sign="check",
                                  colour=OK))
        elif r.hotspot:
            out += [parts.text("own", f"Hotspot of {r.hotspot}.", sign="door"),
                    *radio_parts.card("doors", m)]
        elif r.named:
            out.append(parts.text("own", "It has your network's name. Whether it is yours is not "
                                  "known."))
        out += [parts.row(f"issue{i}", issue.title, icon="warning", lines=2, sub=issue.severity,
                          colour=severity_colour(issue.severity),
                          sub_colour=severity_colour(issue.severity),
                          on_ok=lambda app, issue=issue: report_sheets.open_issue(app, issue))
                for i, issue in enumerate(r.issues)]
        out.append(parts.pairs("radio", [
            ("Security", protection(r), WARN if ours(r) and unprotected(r) else INK),
            *([("Signal", signal_word(r.signal)), ("Strength", f"{r.signal} dBm")]
              if r.signal is not None else [("Signal", "unknown")]),
            ("Channel", r.channel or "unknown"),
            *([("WPS", r.wps)] if r.wps else []),
            *([("Devices heard", few(r.clients))] if r.clients is not None else [])]))
        if r.own:
            out += radio_parts.card("reach", m)
        elif not ours(r):
            out.append(parts.text("other", "Not known to be yours." + (
                " Anybody can read along on it: keep your devices from joining it."
                if unprotected(r) else "")))
        return out + [parts.pairs("who", [
            *([("Belongs to", r.device)] if r.device else []),
            ("Maker", r.maker or "unknown"), ("Address", r.bssid)])]
