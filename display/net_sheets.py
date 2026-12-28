# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How the internet is, in the same words on the page Network, on System and on the idle screen,
and what Network says and opens about "Restart network" and about dropouts. The Wi-Fi network is
chosen in display/wifi_sheets.py."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime
from typing import List, Optional, Sequence, Tuple

from display import actions_pi, parts
from display import widgets as w
from display.actions import Answer
from display.dropouts import MOST, SHORTEST_S
from display.gfx import CYAN, DIM, INK, MUTED, OK, WARN, Canvas, Colour, choose
from display.model import Dropout, Job, Model
from display.overlays import Message
from display.pages import Block, Clock, Look
from display.pi_sheets import BROKE, card, updating
from display.sheets import Sheet
from display.words import duration, moment

TITLE = "Restart network"
RESULT_S = 1800.0                           # how long the page tells how it went
LISTED = 20                                 # dropouts
SINCE_W = 86                                # the row on System has no more room for "since ..."

# What is missing now, in the words of somebody who holds the device.
MISSING = {
    "link": "The Pi is not connected to any network.",
    "address": "The Pi is connected, but the router gives it no address.",
    "router": "The router does not answer.",            # short: the Wi-Fi is shown above it
    "internet": "The router answers, but has no internet.",
    "names": "Names (DNS) are not found, the rest works.",
    "sign in": "This network wants a sign-in on a web page. The Pi cannot do that.",
}
# ... in two words, for the idle screen and the row on System
SHORT = {"link": "No network", "address": "No address", "router": "Router silent",
         "internet": "No internet", "names": "DNS fails", "sign in": "Sign-in needed"}
# ... and what to do about it once a restart of the network has not helped.
ADVICE = {
    "link": "The Wi-Fi network does not answer. Is the router on, and near enough?",
    "address": "The router gives no address. Restart the router.",
    "router": "The router does not answer. Restart the router.",
    "internet": "The router answers, but has no internet. Restart the router, or ask the "
                "provider.",
    "names": "The internet answers, but not by name (DNS). Restart the router, then the Pi.",
    "sign in": MISSING["sign in"],
    "none": "No network is saved that the Pi could join. The page Provisioning helps with that.",
    "services": "The network service is stuck. Restart the Pi.",
    "adapter": "The built-in Wi-Fi has not come back. Restart the Pi.",
    "cut off": "It was cut off before it was done. Try it again.",
}
NO_CABLE = "Nothing answers at the other end of the cable."
STEPS = {"reconnect": "Connect again", "services": "Restart services",
         "driver": "Reload the driver"}
HELPED = {"reconnect": "It only had to connect again.",
          "services": "Restarting the services helped.",
          "driver": "Reloading the Wi-Fi driver helped."}
# for the record: what was missing for most of the time, and what else
KINDS = {"link": "not connected to a network", "address": "no address from the router",
         "router": "the router did not answer", "internet": "no internet behind the router",
         "names": "names (DNS) were not found", "sign in": "the network wanted a sign-in"}


def seconds(n: int) -> str:
    """"45 s", "6 min", "2 h 11 min": also right for what is short."""
    return f"{n} s" if n < 120 else duration(n)


# --------------------------------------------------------------------------- #
# how the internet is
# --------------------------------------------------------------------------- #
def lacks(m: Model) -> str:
    """What is missing now, one of :data:`MISSING`; "" when nothing is, or when nobody knows.
    ``fault`` is exact, and newer than what the other sources say: that counts only without it."""
    if m.fault or not m.ready or "network" in m.failed:
        return m.fault or ""
    if not m.online:
        return "link"
    return "" if m.fault == "" else {"no": "internet", "sign in": "sign in"}.get(
        m.network.internet, "")


def offline(m: Model) -> bool:
    return bool(lacks(m))


def working(m: Model) -> bool:
    """Is "Restart network" at work?"""
    return bool(m.repair.step) or m.job is not None and m.job.what == "network"


def changing(m: Model) -> bool:
    """Does the Pi go over to another Wi-Fi network, whoever has asked for it?"""
    return m.wifi.changing or m.job is not None and m.job.what == "wifi"


def state(m: Model) -> Tuple[str, Colour]:
    """In one word."""
    if offline(m):
        return "sign in" if lacks(m) == "sign in" else "none", WARN
    return ("works", OK) if m.fault == "" or m.network.internet == "yes" else ("unknown", MUTED)


def alert(m: Model) -> Tuple[str, Colour]:
    """What somebody should see from afar, "" for nothing."""
    if working(m) or changing(m):
        return "Reconnecting", CYAN
    return (SHORT.get(lacks(m), SHORT["internet"]), WARN) if offline(m) else ("", MUTED)


def since(m: Model, now: datetime) -> str:
    """"since 14:02" while a dropout lasts, but not beside "Reconnecting", which began later. The
    first seconds of one do not count as one."""
    last = m.dropouts[0] if m.dropouts and not (working(m) or changing(m)) else None
    if last is None or last.seconds is not None:
        return ""
    return choose((f"since {moment(last.since, now)}",
                   f"since {last.since.astimezone(now.tzinfo):%-d %b}"), SINCE_W, "text", 10)


def _today(m: Model, now: datetime) -> int:
    """How often it was gone today, of those dropouts that are kept."""
    return sum(d.since.astimezone(now.tzinfo).date() == now.date() for d in m.dropouts)


def lost(m: Model, now: datetime) -> str:
    """"lost 3x" today, "" for never."""
    n = _today(m, now)
    return f"lost {n}{'x' if n < MOST else '+'}" if n else ""


def row(m: Model, now: datetime) -> Block:
    """On System: whether it works and how often it was gone today, or what is missing and since
    when. It leads to Network, where the rest is and what helps."""
    (said, colour), (word, tint), gone = alert(m), state(m), lost(m, now)
    if said:                                # an edge in cyan would look like the highlight
        more = {"sub": since(m, now), "colour": colour, "edge": colour == WARN}
    elif word == "unknown":                 # too long for the line of the title
        more = {"sub": word}
    else:
        more = {"sub": f"{gone} today" if gone else "", "value": word, "value_colour": tint}
    return parts.row("internet", said or "Internet", icon="globe",
                     on_ok=lambda app: app.show_page("network"), **more)


# --------------------------------------------------------------------------- #
# Restart network
# --------------------------------------------------------------------------- #
def outcome(m: Model, clock: Clock) -> Optional[Answer]:
    """How the last one went, while that still is news and nothing has changed since."""
    r = m.repair
    if working(m) or r.ended is None or not 0 <= clock.t - r.ended < RESULT_S:
        return None
    hotspot = ("The hotspot is not back yet.",) if r.no_hotspot and _away(m) else ()
    if r.helped:
        return None if offline(m) else Answer(True, (
            f"Connected again after {seconds(r.seconds)}.", HELPED[r.helped], *hotspot))
    if state(m)[0] == "works":
        return None
    return Answer(False, (NO_CABLE if r.cable and r.fault == "link" else
                          ADVICE.get(r.fault, ADVICE["cut off"]), *hotspot))


def result(answer: Answer) -> Block:
    return parts.text("result", " ".join(answer.lines), sign="check" if answer.ok else "warning",
                      colour=OK if answer.ok else WARN, edge=True)


def progress(m: Model, clock: Clock) -> Block:
    """The steps: which have not helped, which one is at work, and the time since the start."""
    r = m.repair
    begun = bool(r.step)                    # if not, the root part has written nothing yet
    steps = [s for s in STEPS if not (r.cable and s == "driver")]
    steps += ["hotspot"] if r.step == "hotspot" else []

    def mark(step: str) -> str:
        return "now" if begun and step == r.step else "" if not begun or step not in r.tried \
            else "yes" if step == r.helped else "no"
    # In the place of the row that was held, and as that: so it stays in view.
    return replace(steps_card(
        "restart", "Restarting", [(STEPS.get(s, "Hotspot returns"), mark(s)) for s in steps],
        clock.t - r.since if begun else None), on_ok=lambda app: None)


def steps_card(name: str, title: str, steps: Sequence[Tuple[str, str]],
               passed: Optional[float]) -> Block:
    """What is being done to the network: ``(words, "now", "yes", "no" or "")`` for each step, and
    the seconds since the start, None when that is not known."""
    def paint(c: Canvas, box, look: Look) -> None:
        back = w.card(c, box)
        x, base, right = box[0] + 21, box[1] + 14, box[2] - w.PAD
        used = c.text(box[0] + w.PAD, base, title, width=62, face="strong", colour=CYAN)
        s = max(0, int(passed or 0))
        if s < 600:                         # after that, the time needs their place
            w.dots(c, box[0] + w.PAD + used + 3, base - 6, look.t, back)
        c.text(right - 32, base, f"{s // 60}:{s % 60:02d}" if passed is not None else "",
               width=32, face="strong", align="right")
        for words, how in steps:
            base += 14
            if how in ("yes", "no"):
                w.icon(c, "check" if how == "yes" else "cross", box[0] + 6, base - 8,
                       OK if how == "yes" else MUTED, back, size=9)
            elif how:
                w.arrow(c, box[0] + 8, base - 7, "right", CYAN, size=7)
            c.text(x, base, words, width=right - x, size=10,
                   colour={"now": INK, "": MUTED}.get(how, DIM))
    return Block(name, 21 + 14 * len(steps), paint)


def _hotspot(m: Model) -> bool:
    return m.mgmt.up or m.provisioning.up


def _away(m: Model) -> bool:
    """Is there a hotspot that should be up and is not? The one for the setup is only for a Pi
    without internet."""
    return any(h.on and not h.up for h in ((m.mgmt, m.provisioning) if offline(m) else
                                           (m.mgmt,)))


def _phones(m: Model) -> List[Block]:
    return [parts.text("hotspot", "Phones on a hotspot may drop out briefly.")] \
        if _hotspot(m) else []


def _hold(m: Model, start) -> Block:
    return parts.hold("restart", "Restart", icon="again", colour=WARN if offline(m) else CYAN,
                      sub="network + hotspot" if _hotspot(m) else "the network", ok="restart",
                      busy=m.job.busy if m.job else Job("wifi", 0).busy if changing(m) else "",
                      on_ok=start,
                      # a scan or an update that begins under the finger needs the question
                      about=f"{m.running.began if m.running else ''} {updating(m)}")


def restart_rows(m: Model) -> List[Block]:
    """The row of the page. What it says about hotspots comes after it, or it would push the
    row out of view."""
    if m.readonly:
        return []
    if not m.repair.installed:
        return [parts.row("restart", "Restart", icon="again", faint=True, sub="not set up yet",
                          on_ok=lambda app: app.open(NotInstalled()))]
    if m.running or updating(m):            # these use the network: a question first
        return [parts.row("restart", "Restart", icon="again", sub="the network",
                          colour=WARN if offline(m) else CYAN,
                          on_ok=lambda app: app.open(Ask()))]
    return [_hold(m, restart), *_phones(m)]


class NotInstalled(Sheet):
    title = TITLE

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        return [parts.text("what", "Connects the Pi to the internet again without a restart of "
                           "the whole Pi."),
                parts.warning("none", "Its part that works as root is not installed."),
                parts.text("how", "It has to be set up once, at a keyboard: deploy/README.md, "
                           "\"Restart network on the panel\".")]


class Ask(Sheet):
    title = TITLE

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        out = []
        if m.running:
            out.append(parts.warning("scan", "A scan is running and uses the network. What it "
                                     "looks at meanwhile will be missing from its report."))
        if updating(m):
            out.append(parts.warning("update", "The update of the data breaks off."))
        return [*out, _hold(m, self._start), *_phones(m)]

    @staticmethod
    def _start(app) -> None:
        app.close()
        restart(app)


def restart(app) -> None:
    """The page shows how it goes. A message only says it where the page cannot. It can take
    longer than the screen stays on: at the end it lights up again."""
    def work() -> Answer:
        answer = actions_pi.restart_network()
        app.facts.refresh("network", "repair", "links", "dropouts")
        return answer

    def done(answer: Optional[Answer]) -> None:
        answer = answer or BROKE
        app.light_up()
        if not answer.ok:
            app.tell(Message("Not restarted", answer.lines))
        elif app.page.name != "network" or app.overlay is not None:
            said = outcome(app.model(), Clock(datetime.now().astimezone(), app.clock()))
            if said is not None:
                app.tell(at_the_end(said))
    app.do("network", work, done)


def at_the_end(said: Answer) -> Message:
    return Message("Online again" if said.ok else "Still offline", said.lines, good=said.ok)


# --------------------------------------------------------------------------- #
# dropouts
# --------------------------------------------------------------------------- #
def lasted(d: Dropout) -> str:
    return "ongoing" if d.seconds is None else seconds(d.seconds)


def dropout_rows(m: Model, clock: Clock) -> List[Block]:
    """The number today and the last three."""
    if not m.dropouts:
        return []
    n = _today(m, clock.now)
    return [parts.row("dropouts", "Dropouts", value=f"{n} today" if n < MOST else f"{MOST}+",
                      on_ok=lambda app: app.open(Dropouts())),
            parts.pairs("last", [(moment(d.since, clock.now), lasted(d),
                                  WARN if d.seconds is None else INK) for d in m.dropouts[:3]])]


class Dropouts(Sheet):
    title = "Dropouts"

    def blocks(self, m: Model, clock: Clock) -> List[Block]:
        out = parts.some(m.dropouts, LISTED, lambda i, d: self._card(i, d, clock.now),
                         rest="{} older ones are not listed.")
        return [*out, parts.text("counted", "Times without internet. What was over in less than "
                                 f"{SHORTEST_S:.0f} seconds is not counted, nor is a restart of "
                                 "the network from here.")]

    @staticmethod
    def _card(i: int, d: Dropout, now: datetime) -> Block:
        kinds = [KINDS[k] for k in d.kinds if k in KINDS] or ["the reason is not known"]
        words = f"{kinds[0][:1].upper()}{kinds[0][1:]}."
        if kinds[1:]:
            words += f" Also: {', '.join(kinds[1:])}."
        return card(f"dropout {i}", moment(d.since, now), words, value=lasted(d),
                    colour=WARN if d.seconds is None else INK)
