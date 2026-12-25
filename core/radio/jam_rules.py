# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Jamming alarm: the rules, without any input or output. One Look every ten seconds.

First question: is Wi-Fi still heard? Only when it is not, the second one: did a cause appear
at the same time that can be measured (strong energy, or a channel that is reserved all the
time)? An alarm needs both, for 30 of 60 seconds. Energy alone, however strong, is only shown,
and while the box's own connection over this channel works there is no alarm at all.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Deque, Dict, List, Mapping, Optional, Sequence, Tuple

from core import esp_link
from core.radio.protocol import whole

STEP = 10.0                    # seconds from one look to the next
LOST, WORSE = .30, .70         # share of the usual: below it "not heard" / "heard badly"
NEED, OF = 3, 6                # so many bad looks of the last ones begin it; all good ones end it
FILLED = .60                   # so much of what is usually free in the channel is now strong energy
STEADY = .90                   # a slice of 1 MHz that is hardly ever free
BLIND = .90                    # with so much energy in calm times the small radios are no witness
RESERVED, EACH = .50, 8.0      # share of the time that is reserved, and ms per reservation
EMPTY, NEARLY = .80, .90       # ... or reserved so much, and hardly another control frame
OWN_LEAST = .50                # a router heard worse than this in ordinary hours is too far away
FEW_FRAMES, FEW_BEACONS = 5.0, 30.0    # per second / per look: too few to judge by
OTHERS_MAX = 64                # networks that are remembered, in memory only
PASSES = 36                    # of the small radios make one look at the band
HOUR, HALF, WEEK = 360, 180, 168       # looks in a row of the usual, the fewest, rows that are kept
FIRST = 30                     # looks after which the row in progress counts already
LOOKS, PAUSE = 12, 450.0       # an hour on suspicion; after that three (a proof) in this time


@dataclass(frozen=True)
class Energy:
    """One look of the two small radios: shares of the passes with strong energy."""
    share: float = 0.0         # mean over the 17 MHz of the own channel
    steady: int = 0            # slices of it that are hardly ever free


@dataclass(frozen=True)
class Look:
    """What was heard in ten seconds. None: cannot be said. (A): needs the addition."""
    frames: Optional[float] = None                 # frames a second, from the heartbeats
    own: Optional[float] = None                    # share of the own router's beacons (A)
    weaker: Optional[float] = None                 # ... of the networks not stronger than it (A)
    reserved: Optional[Tuple[float, float, float]] = None      # see reserved() (A)
    energy: Optional[Energy] = None                # measured in the last 15 s
    link: Optional[bool] = None                    # the box's connection over this channel works


@dataclass(frozen=True)
class Usual:
    """What is normal at this place."""
    frames: Optional[float] = None                 # a second, in the quietest usual hour
    own: Optional[float] = None                    # in the worst usual hour
    energy: Optional[float] = None                 # the highest of the last calm looks
    steady: int = 0


def row_of(looks: Sequence[Tuple[Optional[float], Optional[float]]]) -> Optional[dict]:
    """A row of the usual from calm looks [(frames a second, share of the own router's beacons)]:
    of both the 5 % lowest look. A router that is heard under half is not usual but far away."""
    def low(values: list) -> Optional[float]:
        known = sorted(v for v in values if v is not None)
        return round(known[len(known) // 20], 3) if len(known) >= len(looks) / 2 else None
    if len(looks) < FIRST:
        return None
    return {"n": len(looks), "frames": low([f for f, _ in looks]),
            "own": low([o if (o or 0) >= OWN_LEAST else None for _, o in looks])}


def usual(hours: Sequence[Mapping[str, float]], calm: Sequence[Energy]) -> Usual:
    """`hours`: one row per hour of the last week with the 5 % lowest look of ``frames`` and
    ``own``; one odd hour in twenty is ignored. `calm`: the last 8 looks at the band while
    Wi-Fi was heard, about 2 hours: what was there then does not stop it."""
    def low(name: str) -> Optional[float]:
        v = sorted(r[name] for r in hours if r.get(name) is not None)
        return v[len(v) // 20] if v else None
    known = len(calm) >= 2
    return Usual(low("frames"), low("own"),
                 max(e.share for e in calm) if known else None,
                 max(e.steady for e in calm) if known else 0)


# --------------------------------------------------------------------------- #
# from the lines of the board to a look
# --------------------------------------------------------------------------- #
def frames_per_s(before: dict, now: dict) -> Optional[float]:
    """From two heartbeats, by the board's own clock; None after a restart or a gap."""
    up, seen, up0, seen0 = (whole(f.get(k)) for f in (now, before)
                            for k in ("uptime_ms", "frames_seen"))
    if None in (up, seen, up0, seen0) or not 3000 <= up - up0 <= 12000 or seen < seen0:
        return None
    return (seen - seen0) * 1000 / (up - up0)


class Others:
    """How well the other networks are heard, against the minutes before. If a weaker one is
    still heard, the channel is not disturbed, and the router itself is silent."""

    def __init__(self) -> None:
        self.before: Dict[str, List[float]] = {}       # BSSID -> [beacons per look, dBm]

    def turn(self, now: Mapping[str, Tuple[int, Optional[int]]], own_dbm: Optional[float],
             calm: bool, full: bool = False) -> Optional[float]:
        """``now``: {BSSID: (beacons, dBm)} of all but the own router. Which share of what was
        heard of the networks that are not stronger than the own router (``own_dbm``; None: of
        all) is still heard; None when that was too little to judge by. ``full``: the board had
        no room for all, so one that is not in the list is not known."""
        got = had = 0.0
        for mac, (n, dbm) in self.before.items():
            if full and mac not in now or own_dbm is not None and dbm > own_dbm + 3:
                continue
            had += n
            got += min(n, now.get(mac, (0, None))[0])
        if calm:                                       # learn only while nothing is wrong
            for mac in set(now) if full else set(now) | set(self.before):
                n, dbm = now.get(mac, (0, None))
                old = self.before.setdefault(mac, [float(n), float(dbm or -99)])
                old[0] += (n - old[0]) / 30            # five minutes
                old[1] += ((dbm if dbm is not None else old[1]) - old[1]) / 30
            kept = sorted(self.before.items(), key=lambda row: -row[1][0])[:OTHERS_MAX]
            self.before = {m: v for m, v in kept if v[0] >= .5}
        return got / had if had >= FEW_BEACONS else None


def newest(sweeps: Sequence[Tuple[float, object]], now: float, within: float = 15.0) -> list:
    """The newest sweeps [(steady seconds, Sweep)] that make one look together, [] when there are
    not enough passes yet. Whoever asked for them does not matter."""
    out, passes = [], 0
    for at, s in reversed(sweeps):
        if now - at <= within and passes < PASSES:
            out.append(s)
            passes += s.passes
    return out if passes >= PASSES else []


def inside_of(channel: int) -> range:
    """The 17 MHz that a Wi-Fi signal on this channel fills."""
    middle = esp_link.wifi_center(channel)
    return range(middle - 8, middle + 9)


def covers(sweep, channel: int) -> bool:
    """Did this sweep listen to the whole channel, in a mode for the whole band?"""
    inside = inside_of(channel)
    return sweep.whole and inside[0] in sweep.covered and inside[-1] in sweep.covered


def energy(sweeps: Sequence, channel: int) -> Optional[Energy]:
    """One look at the band: the sweeps (``core.radio.band.Sweep``) of the last seconds, 36 passes
    together. Both radios must say it: the calmer one counts. None: not measured."""
    inside = inside_of(channel)
    radios: Dict[int, List[List[float]]] = {}
    for s in sweeps:
        if not covers(s, channel):
            return None
        for m in s.working:
            radios.setdefault(m.id, []).append([s.passes * m.shares.get(f, 0.0) for f in inside])
    passes = sum(s.passes for s in sweeps)
    means = [[sum(c) / passes for c in zip(*rows)] for rows in radios.values()
             if len(rows) == len(sweeps)]
    if len(means) < 2:
        return None
    return Energy(min(sum(r) / 17 for r in means),
                  min(sum(v >= STEADY for v in r) for r in means))


def may_look(times: Sequence[float], now: float) -> bool:
    """May the band be looked at once more on suspicion? ``times``: when it was, steady seconds."""
    return sum(now - t < 3600 for t in times) < LOOKS \
        or sum(now - t < PAUSE for t in times) < NEED


def reserved(ms: int, nav_ms: Optional[int], rts: Optional[int], cts: Optional[int],
             ctrl: Optional[int]) -> Optional[Tuple[float, float, float]]:
    """(share of the time that was reserved, ms per reservation, reservations among the control
    frames); None when the board did not say one of them."""
    if None in (nav_ms, rts, cts, ctrl):
        return None
    n = rts + cts
    return min(1.0, nav_ms / max(1, ms)), nav_ms / n if n else 0.0, n / max(1, ctrl, n)


def works(inactive_ms: Sequence[Optional[int]]) -> Optional[bool]:
    """Does the box's own connection work? Five readings a second apart of the time since the
    last frame of the router: true when about half of its beacons arrive. None: not known."""
    known = [ms for ms in inactive_ms if ms is not None]
    return sum(ms <= 300 for ms in known) >= 4 if len(known) >= 5 else None


# --------------------------------------------------------------------------- #
# one look
# --------------------------------------------------------------------------- #
def hearing(l: Look, u: Usual) -> Optional[str]:
    """"fine" | "worse" | "router" (only the own router is gone) | "lost" (so are the networks
    that are not stronger, and nearly all frames) | None (cannot be said). A disturbance hits the
    weaker networks first: while they, or as many frames as usual, still come, there is none."""
    gone = None if l.frames is None or (u.frames or 0) < FEW_FRAMES else \
        l.frames < LOST * u.frames
    if l.own is not None and (u.own or 0) >= OWN_LEAST:
        own = l.own / u.own
        if own >= LOST:
            return "fine" if own >= WORSE else "worse"
        return "router" if (l.weaker or 0) >= LOST or gone is False else "lost"
    if l.weaker is not None:                           # no own router (near) on this channel
        return "lost" if l.weaker < LOST else "fine"
    return None if gone is None else "lost" if gone else "fine"


def filled(e: Energy, u: Usual) -> bool:
    """Most of what is usually free in the channel is strong energy now."""
    return (e.share - u.energy) / (1 - u.energy) >= FILLED


def blind(u: Usual) -> bool:
    """Is so much strong energy usual here that more of it would not stand out?"""
    return (u.energy or 0) > BLIND


def strong(e: Optional[Energy], u: Usual) -> bool:
    """Strong energy that was not there before: in the whole channel, or all the time in some
    slices of it."""
    if e is None or u.energy is None or blind(u):
        return False
    return filled(e, u) or e.steady >= u.steady + 2


def much(r: Tuple[float, float, float]) -> bool:
    """Is so much of the time reserved that something is wrong? See :func:`reserved`."""
    share, each, among = r
    return share >= RESERVED and each >= EACH or share >= EMPTY and among >= NEARLY


def judge(l: Look, u: Usual) -> str:
    """clear | strong | reserved | router_off | unclear, for this look alone."""
    h = hearing(l, u)
    share, each, among = l.reserved or (0.0, 0.0, 0.0)
    absurd = share >= RESERVED and each >= EACH        # no honest device does that
    if l.link or h in (None, "fine") or h == "worse" and not absurd:
        return "clear"                                 # the box is connected, or Wi-Fi is heard
    if absurd or h == "lost" and share >= EMPTY and among >= NEARLY:
        return "reserved"
    if h == "router":
        return "router_off"
    return "strong" if strong(l.energy, u) else "unclear"


# --------------------------------------------------------------------------- #
# over time
# --------------------------------------------------------------------------- #
class Watch:
    """Thirty bad seconds within a minute open an episode, a good minute ends it."""

    def __init__(self) -> None:
        self.last: Deque[str] = deque(maxlen=OF)
        self.now = "clear"                             # the verdict that holds
        self._strong = 0                               # measured looks in a row that said so
        self.since: Optional[float] = None

    @property
    def suspicious(self) -> bool:
        """Something was wrong in the last minute: look closely, and learn nothing."""
        return any(v != "clear" for v in self.last)

    def turn(self, at: float, verdict: str, measured: bool = True) -> str:
        """"" | "begins" | "changes" (a cause was found) | "ends". One odd sweep can be chance, so
        strong signals count from the third look in a row on; between them may be looks
        without a sweep (not ``measured``), as long as it stays silent."""
        if verdict == "strong":
            self._strong += 1
            if self._strong < NEED:
                verdict = "unclear"
        elif verdict != "unclear" or measured:
            self._strong = 0
        self.last.append(verdict)
        bad = [v for v in self.last if v != "clear"]
        proven = "strong" if "strong" in bad else "reserved" if bad.count("reserved") >= 2 else ""
        if self.now != "clear":
            if not bad and len(self.last) == OF:
                self.now, self.since = "clear", None
                return "ends"
            if proven and self.now not in ("strong", "reserved"):
                self.now = proven
                return "changes"
            return ""
        if len(bad) < NEED:
            return ""
        self.now = proven or max(("router_off", "unclear"), key=bad.count)
        self.since = at - (NEED - 1) * STEP
        return "begins"
