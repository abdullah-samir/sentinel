# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the page Network says and opens about "Restart network" and about dropouts."""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import List, Optional

from display import actions_pi, parts
from display import widgets as w
from display.actions import Answer
from display.dropouts import MOST, SHORTEST_S
from display.gfx import CYAN, DIM, INK, MUTED, OK, WARN, Canvas
from display.model import Dropout, Model
from display.overlays import Message
from display.pages import Block, Clock, Look
from display.pi_sheets import BROKE, card, updating
from display.sheets import Sheet
from display.words import duration

TITLE = "Restart network"
RESULT_S = 1800.0                           # how long the page tells how it went
LISTED = 20                                 # dropouts

# What is missing now, in the words of somebody who holds the device.
MISSING = {
    "link": "The Pi is not connected to any network.",
    "address": "The Pi is connected, but the router gives it no address.",
    "router": "The router does not answer.",            # short: the Wi-Fi is shown above it
    "internet": "The router answers, but has no internet.",
    "names": "Names (DNS) are not found, the rest works.",
    "sign in": "This network wants a sign-in on a web page. The Pi cannot do that.",
}
# ... and what to do about it once a restart of the network has not helped.
ADVICE = {
    "link": "The Wi-Fi network does not answer. Is the router on, and near enough?",
    "address": "The router gives no address. Restart the router.",
    "router": "The router does not answer. Restart the router.",
    "internet": "The router answers, but has no internet. Restart the router, or ask the "
                "provider.",
    "names": "The internet answers, but names (DNS) are not found. Restart the router.",
    "sign in": MISSING["sign in"],
    "none": "No network is saved that the Pi could join. The page Provisioning helps with that.",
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
# Restart network
# --------------------------------------------------------------------------- #
def offline(m: Model) -> bool:
    return bool(m.fault) or m.network.internet in ("no", "sign in")


def working(m: Model) -> bool:
    return bool(m.repair.step) or m.job is not None and m.job.what == "network"


def outcome(m: Model, clock: Clock) -> Optional[Answer]:
    """How the last one went, while that still is news and nothing has changed since."""
    r = m.repair
    if working(m) or r.ended is None or not 0 <= clock.t - r.ended < RESULT_S:
        return None
    hotspot = ("The hotspot is not back yet.",) if r.no_hotspot else ()
    if r.helped:
        return None if offline(m) else Answer(True, (
            f"Connected again after {seconds(r.seconds)}.", HELPED[r.helped], *hotspot))
    if not offline(m) and m.network.internet == "yes":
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

    def paint(c: Canvas, box, look: Look) -> None:
        back = w.card(c, box, colour=CYAN)
        x, base, right = box[0] + 21, box[1] + 14, box[2] - w.PAD
        used = c.text(box[0] + w.PAD, base, "Restarting", width=62, face="strong")
        w.dots(c, box[0] + w.PAD + used + 5, base - 6, look.t, back)
        passed = max(0, int(clock.t - r.since))
        c.text(right - 28, base, f"{passed // 60}:{passed % 60:02d}" if begun else "", width=28,
               face="strong", colour=CYAN, align="right")
        for step in steps:
            base += 14
            at_work = begun and step == r.step
            over = begun and step in r.tried and not at_work
            if over:
                w.icon(c, "check" if step == r.helped else "cross", box[0] + 6, base - 8,
                       OK if step == r.helped else MUTED, back, size=9)
            elif at_work:
                w.arrow(c, box[0] + 8, base - 7, "right", CYAN, size=7)
            c.text(x, base, STEPS.get(step, "Hotspot returns"), width=right - x, size=10,
                   colour=INK if at_work else DIM if over else MUTED)
    return Block("progress", 21 + 14 * len(steps), paint)


def _hotspot(m: Model) -> bool:
    return m.mgmt.up or m.provisioning.up


def _phones(m: Model) -> List[Block]:
    return [parts.text("hotspot", "Phones on a hotspot may drop out briefly.")] \
        if _hotspot(m) else []


def _hold(m: Model, start) -> Block:
    return parts.hold("restart", "Restart", icon="again", colour=WARN if offline(m) else CYAN,
                      sub="network + hotspot" if _hotspot(m) else "the network", ok="restart",
                      busy=m.job.busy if m.job else "", on_ok=start,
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
        return [*out, *_phones(m), _hold(m, self._start)]

    @staticmethod
    def _start(app) -> None:
        app.close()
        restart(app)


def restart(app) -> None:
    """The page shows how it goes. A message only says it where the page cannot."""
    def work() -> Answer:
        answer = actions_pi.restart_network()
        app.facts.refresh("network", "repair", "links", "dropouts")
        return answer

    def done(answer: Optional[Answer]) -> None:
        answer = answer or BROKE
        if not answer.ok:
            app.tell(Message("Not restarted", answer.lines))
        elif app.page.name != "network" or app.overlay is not None:
            said = outcome(app.model(), Clock(datetime.now().astimezone(), app.clock()))
            if said is not None:
                app.tell(Message("Connected again" if said.ok else "Still no internet",
                                 said.lines, good=said.ok))
    app.do("network", work, done)


# --------------------------------------------------------------------------- #
# dropouts
# --------------------------------------------------------------------------- #
def when(at: datetime, now: datetime) -> str:
    """"14:02" for today, "Thu 22:10" for the last days, then the date."""
    at = at.astimezone(now.tzinfo)
    if at.date() == now.date():
        return at.strftime("%H:%M")
    recent = timedelta(0) < now - at < timedelta(days=6)
    return at.strftime("%a %H:%M" if recent else "%-d %b %H:%M")


def lasted(d: Dropout) -> str:
    return "ongoing" if d.seconds is None else seconds(d.seconds)


def today(m: Model, now: datetime) -> str:
    n = sum(d.since.astimezone(now.tzinfo).date() == now.date() for d in m.dropouts)
    return f"{n} today" if n < MOST else f"{MOST}+"          # older ones of today are not kept


def dropout_rows(m: Model, clock: Clock) -> List[Block]:
    """The number today and the last three."""
    if not m.dropouts:
        return []
    return [parts.row("dropouts", "Dropouts", value=today(m, clock.now),
                      on_ok=lambda app: app.open(Dropouts())),
            parts.pairs("last", [(when(d.since, clock.now), lasted(d),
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
        return card(f"dropout {i}", when(d.since, now), words, value=lasted(d),
                    colour=WARN if d.seconds is None else INK)
