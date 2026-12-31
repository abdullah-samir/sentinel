# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Which Wi-Fi adapters are there, and what can each of them do?

Names such as ``wlan1`` change at every start and say nothing. So nobody asks for a name or for a
model: the kernel is asked what an adapter can do (``iw phy <phy> info``), and whoever needs one
says for which work and on which channels::

    ifaces, why = pick(config, "listen", [36])

An adapter that starts to offer more, or one that is plugged in tomorrow, is used without any
setting. Nothing here changes an adapter or sends anything: only the kernel's lists are read, also
while the adapter is at work.

A USB adapter that can listen on 5 GHz is the *ear* for that band. It does nothing else: it
listens, it never searches and never sends. Few drivers can do both at the same time, and a stick
that is lost in the middle of the day is worse than one that cannot do everything.
"""
from __future__ import annotations

import re
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Dict, FrozenSet, List, NamedTuple, Optional, Sequence, Tuple

from core import bands, provisioning_iface
from core.radio import known
from core.state import LOAN, default_route_iface, get_interface_registry, self_link_reason

IW = shutil.which("iw") or "/usr/sbin/iw"
SYS_NET = provisioning_iface.SYS_NET
JOBS = ("listen", "search", "hotspot")
KEEP_S = 600.0                             # then it is asked again: the country can be set late

_FREQUENCY = re.compile(r"^\s*\* (\d+)(?:\.\d+)? MHz \[\d+\](.*)$", re.M)
_RULE = re.compile(r"^\s*\((\d+) - (\d+) @ \d+\)(.*)$", re.M)


@dataclass(frozen=True)
class Ability:
    """What one adapter can do. ``search`` and ``hotspot`` are False for an ear for 5 GHz, see
    above. Everything is empty for one that the kernel says nothing about."""
    iface: str
    mac: str                               # its own one, "" when it cannot be known
    driver: str
    usb: bool
    channels: Tuple[int, ...] = ()         # it can be put on these here
    quiet: FrozenSet[int] = frozenset()    # of these: only listening, there it must not send first
    search: bool = False
    listen: bool = False                   # every frame in the air, not only its own
    hotspot: bool = False
    widths: Tuple[int, ...] = (20,)        # MHz
    phy: str = ""                          # two interfaces with the same one are one radio

    def bands(self) -> Tuple[str, ...]:
        return tuple(b for b in bands.BANDS if any(bands.band(c) == b for c in self.channels))

    def hears(self, channel: int) -> bool:
        """Can it listen on this channel?"""
        return self.listen and channel in self.channels

    @property
    def name(self) -> str:
        """For a sentence: "The ... is in use"."""
        return "USB Wi-Fi adapter" if self.usb else "built-in Wi-Fi chip"


class _Phy(NamedTuple):
    """What ``iw phy`` says about a radio."""
    modes: FrozenSet[str] = frozenset()
    channels: Tuple[int, ...] = ()
    quiet: FrozenSet[int] = frozenset()
    widths: Tuple[int, ...] = (20,)


class _Rule(NamedTuple):
    """One line of the rules of the country: may anybody send there without being asked to?"""
    low: int
    high: int
    send: bool


# --------------------------------------------------------------------------- #
# asking the kernel
# --------------------------------------------------------------------------- #
def _iw(*args: str) -> str:
    """The answer of ``iw``, "" when there is none. It only asks: no rights are needed."""
    try:
        p = subprocess.run([IW, *args], capture_output=True, text=True, errors="replace",
                           timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return p.stdout if p.returncode == 0 else ""


def parse_phy(said: str) -> _Phy:
    """What ``iw phy <phy> info`` prints."""
    modes, channels, quiet, widths = set(), [], set(), {20}
    for part in re.split(r"^\t(?=\S)", said, flags=re.M):
        if part.startswith("Supported interface modes"):
            modes = {m.lower() for m in re.findall(r"^\s+\* (\S+)\s*$", part, re.M)}
        if not part.startswith("Band "):
            continue
        rows = [(number, about) for mhz, about in _FREQUENCY.findall(part)
                if (number := bands.channel(mhz)) and "disabled" not in about]
        channels += [number for number, _ in rows]
        quiet |= {number for number, about in rows if bands.radar(number)
                  or any(word in about for word in ("no IR", "radar", "passive"))}
        widths |= {40} if rows and "HT20/HT40" in part else set()
        # The driver of the 2.4 GHz stick lists VHT as well. That exists on 5 GHz only.
        widths |= {80} if "VHT Capabilities" in part \
            and any(bands.band(number) == "5" for number, _ in rows) else set()
    return _Phy(frozenset(modes), tuple(channels), frozenset(quiet), tuple(sorted(widths)))


def parse_rules(said: str) -> Tuple[_Rule, ...]:
    """The part of ``iw reg get`` that holds for all adapters; () when it says nothing."""
    part = re.search(r"^global$(.*?)(?:^$|\Z)", said, re.M | re.S)
    return tuple(_Rule(int(low), int(high), not any(
        word in about.upper() for word in ("DFS", "NO-IR", "PASSIVE", "NO-IBSS")))
        for low, high, about in _RULE.findall(part.group(1) if part else ""))


class _Book:
    """What the kernel said, until an adapter comes or goes, or the rules change."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._phys: Dict[Tuple[str, ...], Tuple[float, _Phy]] = {}
        self._rules = ""

    def abilities(self) -> Dict[str, Ability]:
        out, there = {}, provisioning_iface.wifi_radios(SYS_NET)
        with self._lock:
            keys = {iface: (a["phy"], a["index"], a["mac"], a["driver"])
                    for iface, a in there.items()}
            self._phys = {k: v for k, v in self._phys.items() if k in keys.values()}
            for iface, about in there.items():
                phy = self._phy(keys[iface])
                far = about["usb"] and "monitor" in phy.modes \
                    and any(bands.band(c) == "5" for c in phy.channels)
                out[iface] = Ability(
                    iface, about["mac"], about["driver"], about["usb"], phy.channels, phy.quiet,
                    search="managed" in phy.modes and not far, listen="monitor" in phy.modes,
                    hotspot="ap" in phy.modes and not far, widths=phy.widths, phy=about["phy"])
        return out

    def _phy(self, key: Tuple[str, ...]) -> _Phy:
        at, phy = self._phys.get(key, (0.0, None))
        if phy is None or not 0 <= time.monotonic() - at < KEEP_S:
            said = _iw("phy", key[0], "info") if key[0] else ""
            if said:
                phy = parse_phy(said)
                self._phys[key] = (time.monotonic(), phy)
        return phy or _Phy()               # no answer: the next question asks again

    def rules(self) -> Tuple[_Rule, ...]:
        """Always as they are now. What an adapter may do hangs on them, too."""
        said = _iw("reg", "get")
        with self._lock:
            if said != self._rules:
                self._rules = said
                self._phys.clear()
        return parse_rules(said)


_book = _Book()


def abilities() -> Dict[str, Ability]:
    """What each adapter that is there now can do, by interface."""
    return _book.abilities()


# --------------------------------------------------------------------------- #
# who may do what
# --------------------------------------------------------------------------- #
def _allowed(rules: Sequence[_Rule], channel: int) -> bool:
    """Do the rules of the country let anybody send there without being asked to? When they
    cannot be read: on 2.4 GHz, as everywhere on earth, and nowhere on 5."""
    mhz = bands.mhz(channel)
    if mhz is None or bands.radar(channel):
        return False
    if not rules:
        return bands.band(channel) == "2.4" and channel <= 11
    return any(r.send and r.low <= mhz - 10 and mhz + 10 <= r.high for r in rules)


def _sends(a: Ability, rules: Sequence[_Rule], channel: int) -> bool:
    return channel in a.channels and channel not in a.quiet and _allowed(rules, channel)


def may_send(iface: str, channel: int) -> bool:
    """May a hotspot be on this channel? Both the adapter and the rules of the country have to
    allow it, as they are now: ask again before every start. Never on a channel that is shared
    with radar, although some adapters could do that."""
    rules = _book.rules()
    a = abilities().get(iface)
    return a is not None and _sends(a, rules, channel)


def hotspot_channel(iface: str) -> int:
    """The channel on 5 GHz for a hotspot of this adapter now, 0 when it may not open one there.
    Only the lowest ones, 36 to 48: above them there is radar or less room."""
    rules = _book.rules()
    a = abilities().get(iface)
    if a is None or not a.hotspot:
        return 0
    return next((c for c in (36, 40, 44, 48) if _sends(a, rules, c)), 0)


def able(job: str, channels: Sequence[int] = (),
         there: Optional[Dict[str, Ability]] = None) -> List[Ability]:
    """The adapters that can do this work on all of these channels, whoever has them now. The
    least capable one comes first, so that the others stay free for what only they can do."""
    if job not in JOBS:
        raise ValueError(f"no such work: {job}")
    rules = _book.rules() if job == "hotspot" else ()
    there = abilities() if there is None else there

    def can(a: Ability) -> bool:
        if job == "hotspot":
            wanted = channels or bands.on("2.4")
            fits = [_sends(a, rules, c) for c in wanted]
            return a.hotspot and (all(fits) if channels else any(fits))
        return (a.listen if job == "listen" else a.search) \
            and bool(a.channels) and set(channels) <= set(a.channels)
    return sorted(filter(can, there.values()), key=lambda a: (
        len(a.bands()), a.search + a.listen + a.hotspot, len(a.channels), a.iface))


def _own_link(config, there: Dict[str, Ability], job: str) -> Dict[str, str]:
    """The adapters that carry the box's own connection, or have to: also one that has just lost
    it is trying to come back. With the sentence that says so."""
    way, mine = default_route_iface(), known.uplink_mac(config)
    joined, out = {link.iface for link in known.links()}, {}
    for iface, a in there.items():
        if iface in joined or self_link_reason(iface) \
                or (not way and mine and a.mac.upper() == mine):
            out[iface] = f"The {a.name} carries the Pi's own connection."
        elif not way and not mine and job != "hotspot":        # that may be the only way in
            out[iface] = "The Pi has no connection now, and its adapter must stay free for that."
    return out


def _in_use(config, there: Dict[str, Ability]) -> Dict[str, str]:
    """The adapters that a scan or a hotspot has. A radio feature gives back what it has borrowed
    as soon as somebody else claims it, so that counts as free."""
    held = get_interface_registry(config).reservations()
    return {iface: f"The {there[iface].name} is in use: "
                   f"{h.get('label') or 'run ' + str(h.get('run_id', '?'))}."
            for iface, h in held.items() if h.get("alive") and iface in there
            and not str(h.get("run_id") or "").startswith(LOAN)}


def taken(config, there: Optional[Dict[str, Ability]] = None, job: str = "listen",
          in_use: bool = True) -> Dict[str, str]:
    """Why an adapter may not be used now, for each that may not. Two interfaces of one radio
    share their fate: who changes the channel of one changes that of the other."""
    there = abilities() if there is None else there
    said = {**_own_link(config, there, job), **(_in_use(config, there) if in_use else {})}
    by_phy = {there[i].phy: why for i, why in said.items() if there[i].phy}
    return {i: why for i, a in there.items() if (why := said.get(i) or by_phy.get(a.phy))}


def pick(config, job: str, channels: Sequence[int] = (), *,
         in_use: bool = False) -> Tuple[List[str], str]:
    """Who may do this work now ("listen", "search" or "hotspot"), on every one of ``channels``:
    the interfaces in the order in which to try them. An empty list comes with one sentence that
    says why. Whoever uses one has to claim it (``core.state``), as ever; one that a radio feature
    has borrowed is in the list, because it is given back at once. ``in_use``: with those that a
    scan or a hotspot has."""
    there = abilities()
    can = able(job, channels, there)
    held = taken(config, there, job, not in_use) if can else {}
    free = [a.iface for a in can if a.iface not in held]
    if free:
        return free, ""
    reasons = sorted((held[a.iface] for a in can), key=lambda why: " is in use: " not in why)
    return [], reasons[0] if reasons else lack(job, channels, there)


def hotspot_order(ifaces: Sequence[str]) -> List[str]:
    """Adapters that could open a hotspot on 2.4 GHz, in the order in which to try them: the least
    capable one first, so that the others stay free for what only they can do. Those of which the
    kernel says nothing follow as they were; an ear for 5 GHz is left out, it never sends."""
    there = abilities()
    order = [a.iface for a in able("hotspot", (), there) if a.iface in ifaces]
    return order + [i for i in ifaces if i not in order
                    and not (i in there and there[i].channels)]


# What is said when no adapter here can do something at all. "ears_words.missing" uses the same.
NO_EAR = {
    "2.4": "No ear for 2.4 GHz. To listen there, connect the sensor board.",
    "5": "No ear for 5 GHz. To listen there, plug in a USB stick for 5 GHz.",
}
ONLY_SEARCHED = {
    "2.4": "2.4 GHz is only searched for networks. To listen there, connect the sensor board.",
    "5": "5 GHz is only searched for networks. To listen there, plug in a USB stick for 5 GHz.",
}
NONE = {
    ("listen", "2.4"): "There is no second USB Wi-Fi adapter.",
    ("listen", "5"): NO_EAR["5"],
    ("search", "2.4"): "No free Wi-Fi adapter here can look for networks.",
    ("search", "5"): "No free Wi-Fi adapter here can look for networks on 5 GHz.",
    ("hotspot", "2.4"): "No free Wi-Fi adapter here can open a hotspot.",
    ("hotspot", "5"): "No free Wi-Fi adapter here may open a hotspot on 5 GHz.",
}


def lack(job: str, channels: Sequence[int] = (),
         there: Optional[Dict[str, Ability]] = None) -> str:
    """The sentence for work that no adapter here can do, not even one that is busy."""
    there = abilities() if there is None else there
    wanted = bands.split(channels)
    for band in [b for b in bands.BANDS if wanted[b]] or ["2.4"]:
        if not any(band in a.bands() for a in able(job, (), there)):
            return ONLY_SEARCHED["5"] if (job, band) == ("listen", "5") and any(
                band in a.bands() for a in able("search", (), there)) else NONE[job, band]
        for channel in wanted[band]:
            if not able(job, [channel], there):
                return f"No Wi-Fi adapter here can {_VERB[job]} on {bands.words(channel)}."
    return f"No single Wi-Fi adapter here can {_VERB[job]} on all of these channels."


_VERB = {"listen": "listen", "search": "look for networks", "hotspot": "open a hotspot"}

__all__ = ["Ability", "IW", "JOBS", "NONE", "NO_EAR", "ONLY_SEARCHED", "abilities", "able",
           "hotspot_channel", "hotspot_order", "lack", "may_send", "pick", "taken"]
