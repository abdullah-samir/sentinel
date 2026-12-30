# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Another Wi-Fi network for the box: the row Wi-Fi on the page Network, the list of the saved
networks that are in reach, and the question before the box goes over to one of them.

The provisioning service does the work, and goes back by itself when the new network does not
work. A network that is not saved needs a password: that is for the dashboard.
"""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from typing import Callable, List, Optional

from core import wifi_choice
from core.radio.words import signal_word
from display import actions_pi, net_sheets, parts
from display import widgets as w
from display.actions import READONLY_WORDS, Answer
from display.gfx import CYAN, DIM, INK, MUTED, OK, Canvas, choose, size_for
from display.model import Model, SavedWifi, WifiChange
from display.net_sheets import changing
from display.overlays import Message
from display.pages import Block, Clock, Frame, Look, View
from display.pi_sheets import BROKE, bars, card, gone, updating
from display.sheets import Sheet
from display.words import moment

RESULT_S = 600.0                            # how long the list tells how the last change went
ELSEWHERE = "A network that is not saved needs its password: dashboard, page Interfaces."


def _dbm(share: int) -> int:
    """NetworkManager's 0 to 100 for a signal as the dBm it was made from, for the same bars and
    words as everywhere on the panel."""
    return round(-100 + .6 * share)


def strength(n: SavedWifi) -> str:
    return "" if n.signal is None else signal_word(_dbm(n.signal))


def _on(n: SavedWifi) -> str:
    """Its bands, for the small line: "2.4 and 5 GHz"; "" when nobody knows."""
    return f"{' and '.join(n.bands)} GHz" if n.bands else ""


def _present(m: Model) -> str:
    """The network the box is connected to, "" for none; without the service's answer, what the
    interfaces say."""
    if m.wifi.state == "ok":
        return m.wifi.name
    return next((n.ssid for n in m.network.links if n.kind == "Wi-Fi" and n.ssid and not n.use),
                "")


# --------------------------------------------------------------------------- #
# the page Network
# --------------------------------------------------------------------------- #
def row(m: Model) -> Block:
    known = m.wifi.state == "ok" or bool(m.network.links)
    return parts.row("wifi", "Wi-Fi", icon="wifi", on_ok=open_list,
                     sub=_present(m) or ("not connected" if known else ""))


def open_list(app) -> None:
    """Show what is known at once, and have the service listen anew, once."""
    sheet = WifiSheet()
    app.open(sheet)

    def look() -> None:
        actions_pi.look_for_wifi()          # a no is in what the service says about itself, too
        app.facts.refresh("wifi")
    if not changing(app.model()):
        sheet.asked = app.do("wifi look", look, lambda _: sheet.answered(), look=True)


# --------------------------------------------------------------------------- #
# the list
# --------------------------------------------------------------------------- #
class WifiSheet(Sheet):
    title = "Wi-Fi"

    def __init__(self) -> None:
        super().__init__()
        self.asked = False                  # to listen anew, and the service has not said yes yet

    def answered(self) -> None:
        self.asked = False

    def awake(self, m: Model) -> bool:
        return changing(m)

    def draw(self, m: Model, clock: Clock, held: float) -> Frame:
        self.moving = 4.0 if changing(m) or self._looking(m) or not m.wifi.state else 0.0
        return super().draw(m, clock, held)

    def _looking(self, m: Model) -> bool:
        return m.wifi.looking or self.asked

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        at_work, known = changing(m), m.wifi
        out = [progress(m, clock)] if at_work else []
        if known.state != "ok":
            why = known.blocked or (wifi_choice.SILENT if "wifi" in m.failed else "")
            return out or [parts.warning("trouble", why) if why else parts.waiting()]
        said = outcome(m, clock)
        if said is not None:
            out.append(net_sheets.result(said))
        if known.blocked and not at_work:
            out.append(parts.warning("blocked", known.blocked))
        out.append(_heading(m, clock, self._looking(m)))
        fixed = at_work or bool(known.blocked) or m.readonly
        out += [_network(n, None if fixed or n.now else
                         lambda app, uuid=n.uuid: app.open(Use(uuid))) for n in known.networks]
        if not known.networks and not self._looking(m):
            out.append(parts.text("none", "No saved network is in reach. To look again, go back "
                                  "and open this once more."))
        return [*out, parts.text("elsewhere", READONLY_WORDS if m.readonly else ELSEWHERE)]


def _heading(m: Model, clock: Clock, looking: bool) -> Block:
    """Its height is the same while the box looks and afterwards, so the list stays where it is."""
    at = "" if looking or m.wifi.looked is None else moment(m.wifi.looked, clock.now)

    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, _ = box
        used = c.text(x0 + 3, y0 + 11, "Looking" if looking else "Saved, in reach",
                      width=x1 - x0 - 24, size=10, colour=MUTED, face="strong")
        if looking:
            w.dots(c, x0 + 3 + used + 4, y0 + 5, look.t, parts.BG)
        room = x1 - x0 - 9 - used
        if at and room > 20:
            c.text(x0 + 6 + used, y0 + 11, at, width=room, size=10, colour=MUTED, align="right")
    return Block("heading", 14, paint)


def _network(n: SavedWifi, on_ok: Optional[Callable]) -> Block:
    """Its name, how strong it is, and a tick on the one the box is connected to."""
    def paint(c: Canvas, box, look: Look) -> None:
        x0, y0, x1, y1 = box
        back = w.card(c, box, focused=look.focused)
        w.icon(c, "check" if n.now else "wifi", x0 + 5, y0 + 4,
               OK if n.now else CYAN if on_ok else MUTED, back, size=parts.ICON)
        room = x1 - x0 - 21 - (13 if on_ok else w.PAD)
        c.text(x0 + 21, y0 + 13, n.name, width=room, face="strong",
               size=size_for(n.name, room, "strong", (11, 10)),
               colour=INK if on_ok or n.now else DIM)
        if n.signal is not None:
            bars(c, x1 - 28, y1 - 15, _dbm(n.signal), back)
        room, state, on = x1 - x0 - 53, "connected" if n.now else strength(n), "+".join(n.bands)
        c.text(x0 + 21, y1 - 5, choose((f"{state}, {on} GHz", f"{state}, {on}", state)
                                       if state and on else (state or _on(n),), room, "text", 10),
               width=room, size=10, colour=OK if n.now else DIM)
        if on_ok:
            w.arrow(c, x1 - 10, (y0 + y1) // 2 - 4, "right", CYAN if look.focused else MUTED,
                    size=7)
    return Block(f"network {n.uuid}", 32, paint, on_ok=on_ok, ok="choose" if on_ok else "")


# --------------------------------------------------------------------------- #
# the question
# --------------------------------------------------------------------------- #
class Use(Sheet):
    title = "Change Wi-Fi"

    def __init__(self, uuid: str) -> None:
        super().__init__()
        self.uuid = uuid

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        n = next((n for n in m.wifi.networks if n.uuid == self.uuid), None)
        if n is None:
            return gone("This network is not in reach any more.")
        out = [card("network", n.name, " ".join(filter(None, (
            f"Its signal is {strength(n)}." if strength(n) else "It is saved on the box.",
            f"It is on {_on(n)}." if n.bands else ""))))]
        if n.now:
            return [*out, parts.text("now", "The box is connected to it.", sign="check", colour=OK)]
        if m.wifi.blocked:
            return [*out, parts.warning("blocked", m.wifi.blocked)]
        if updating(m):
            out.append(parts.warning("update", "The update of the data breaks off."))
        before = m.wifi.name
        out.append(parts.hold(
            "use", "Connect", icon="wifi", ok="connect", on_ok=self._start,
            sub="to this network", busy=_busy(m),
            # whatever changes what the hold agrees to
            about=f"{self.uuid} {m.wifi.uuid} {m.running.began if m.running else ''} "
                  f"{updating(m)}"))
        if n.way:
            out.append(parts.text("way", f"The box joins it with {n.way}."))
        if before:
            out.append(parts.text("back", f"If it does not work, the box stays on {before}." if n.way
                                  else f"If it does not work, the box goes back to {before} by "
                                       "itself."))
        if m.provisioning.up:
            out.append(parts.text("hotspot", "The setup hotspot closes for it. It comes back when "
                                  "this does not work."))
        return [*out, parts.text("away", "The dashboard is away for up to a minute. Its address "
                                 "can be another one then: the page Network shows it.")]

    def _start(self, app) -> None:
        app.close()
        if isinstance(app.sheet, WifiSheet):
            app.sheet.view = View()         # the steps are at its top
        use(app, self.uuid)


def _busy(m: Model) -> str:
    """Why the row has to wait, in the words that fit on it."""
    if m.job:
        return choose((m.job.busy, "Busy"), w.INNER + 2 * w.PAD - 32, "text", 10)
    return "Restarting now" if net_sheets.working(m) else "It changes now" if changing(m) else \
        "Still looking" if m.wifi.looking else ""


def use(app, uuid: str) -> None:
    """The list and the page show how it goes. The list also says how it went; where it is not
    open, a message does. At the end the screen lights up."""
    def see():
        app.facts.refresh("wifi")
        return app.facts.model().wifi

    def work() -> Answer:
        answer = actions_pi.use_wifi(uuid, see)
        app.facts.refresh("network", "links", "dropouts", "wifi")
        return answer

    def done(answer: Optional[Answer]) -> None:
        answer = answer or BROKE
        app.light_up()
        m, unknown = app.model(), (actions_pi.WIFI_UNKNOWN,)
        change = m.wifi.change if answer.ok else None
        if change is None:
            lines = unknown if answer.ok else answer.lines
            app.tell(Message("Wi-Fi" if lines == unknown else "Not changed", lines))
        elif not isinstance(app.sheet, WifiSheet) or \
                outcome(m, Clock(datetime.now().astimezone(), app.clock())) is None:
            app.tell(at_the_end(_told(change), change, m.wifi.name))
    app.do("wifi", work, done)


# --------------------------------------------------------------------------- #
# how it goes, and how it went
# --------------------------------------------------------------------------- #
def progress(m: Model, clock: Clock) -> Block:
    """In the place of the row that opened the list, and with its name, on the page and on the
    list: so it stays in view."""
    now = m.wifi.change if m.wifi.change and m.wifi.change.step else None
    since = now.since if now else m.job.started if m.job and m.job.what == "wifi" else None
    title, steps = "Changing", [(now.to if now else "The new network", "now"),
                                  ("Is there internet?", "")]
    if now and now.step == "checking":
        steps = [(now.to, "yes"), (steps[1][0], "now")]
    elif now and now.step == "returning":
        title, steps = "Returning", [(now.to, "no"), (now.before or "The one before", "now")]
    return replace(net_sheets.steps_card("wifi", title, steps, None if since is None else
                                         clock.t - since), on_ok=lambda app: None)


def _told(c: WifiChange) -> Answer:
    return Answer(c.ok, (c.words or (f"Connected to {c.to}." if c.ok else
                                     f"{c.to} did not work."),))


def outcome(m: Model, clock: Clock) -> Optional[Answer]:
    """How the last change went, while that still is news and nothing has changed since. A box
    that could not go back (``back`` is False) can be on the new network all the same."""
    c = m.wifi.change
    if changing(m) or c is None or c.ended is None or not 0 <= clock.t - c.ended < RESULT_S:
        return None
    there = m.wifi.name == c.to
    return None if (not there if c.ok else there and c.back is not False) else _told(c)


def at_the_end(said: Answer, change: WifiChange, now: str) -> Message:
    """``now``: the network the box is connected to after it."""
    return Message("Wi-Fi changed" if said.ok else "Not connected" if not now else
                   "Not changed" if change.back is not False else "Wi-Fi", said.lines,
                   good=said.ok)
