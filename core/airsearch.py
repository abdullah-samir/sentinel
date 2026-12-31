# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Which networks are in the air? The ordinary search of a Wi-Fi adapter, on both bands.

This is the poor relative of listening (``core/airodump.py``, ``core/ear.py``): it hears access
points, not devices, and it says nothing about how much is sent. But every adapter can do it, also
the Pi's built-in chip, which hears 5 GHz. So it is what there is for a band on which nothing here
can listen, and the way to learn on which channel the own router is there.

It is passive: the adapter waits on each channel for the calls that every access point sends ten
times a second, and asks nobody. An empty answer means "not heard", never "not there".

An adapter that searches is claimed for these seconds as any other work claims it, and given back
at once when a scan asks for it. When somebody
else searches with it at that moment (NetworkManager does so now and then), what the kernel heard in
the last half minute is taken instead. Then only the channels on which something was heard count as
searched: where the other search has been, nobody tells.
"""
from __future__ import annotations

import logging
import os
import re
import subprocess
import time
from dataclasses import dataclass
from typing import (AbstractSet, Callable, Dict, List, NamedTuple, Optional, Sequence, Set,
                    Tuple)
from uuid import uuid4

from core import adapters, airodump, bands
from core.oui import mac_key
from core.radio import known
from core.schema import utcnow_iso
from core.state import LOAN, LOAN_WAIT, get_interface_registry

log = logging.getLogger("sentinel.airsearch")

LABEL = "Search for networks"
AT_ONCE = 12                               # channels in one go: after that it can be stopped
TRIES, PAUSE = 4, 1.0                      # when somebody else searches just now
FRESH = 30.0                               # seconds: the kernel remembers what it heard
STOPPED = "The search was stopped."
_WANTED = "a scan needs it"
_BUSY, _DOWN = "(-16)", "(-100)"           # what iw says when somebody searches, or it is off


@dataclass(frozen=True)
class Found:
    """An access point that was heard. ``security`` and the two after it use the words of
    airodump-ng, so that what a search found and what an ear heard can be compared."""
    bssid: str
    ssid: str                              # "" when it hides its name
    channel: Optional[int]                 # None on 6 GHz
    mhz: int
    dbm: Optional[int]
    security: str                          # "WPA3 WPA2", "WPA2", "OPEN" ...; "" = not known
    wps: Optional[bool]                    # None = not known
    cipher: str = ""
    auth: str = ""
    locked: bool = False                   # WPS is there, but does not take a code now
    width: int = 20                        # MHz that it uses in all
    ago: float = 0.0                       # seconds before the end of the search
    uuid: str = ""                         # the number of the box, the same on all its bands; said seldom

    def row(self) -> dict:
        """As a row of the table of ``core.airodump``. How often it called is not known."""
        return {"bssid": self.bssid, "essid": self.ssid, "channel": str(self.channel or ""),
                "encryption": self.security, "cipher": self.cipher, "auth": self.auth,
                "signal": "" if self.dbm is None else str(self.dbm), "beacons": None}


@dataclass(frozen=True)
class Search:
    rows: Tuple[Found, ...]                # the strongest first
    iface: str                             # who searched ("wlan1, wlan2" when it took two)
    bands: Tuple[str, ...]                 # where it searched: elsewhere silence says nothing
    at: str
    why: str = ""                          # one sentence when a part of it was not possible
    channels: Tuple[int, ...] = ()         # ... and exactly where


# --------------------------------------------------------------------------- #
# what iw prints
# --------------------------------------------------------------------------- #
_BSS = re.compile(r"^BSS ([0-9A-Fa-f:]{17})\(on ", re.M)
_WIDE = {"1": 80, "2": 160, "3": 160}


def parse(said: str) -> List[Found]:
    """The answer of ``iw dev <iface> scan``. Anybody in range can call their network whatever
    they like; ``iw`` writes what is unusual in it as ``\\xNN``, so a name stays in its line."""
    parts = _BSS.split(said or "")
    return [f for bssid, about in zip(parts[1::2], parts[2::2]) if (f := _found(bssid, about))]


def _found(bssid: str, about: str) -> Optional[Found]:
    def find(pattern: str) -> str:
        m = re.search(pattern, about, re.M)
        return m.group(1).strip() if m else ""

    def section(name: str) -> Optional[str]:
        """An element with the lines that belong to it; None when it is not there."""
        m = re.search(rf"^\t{name}:(.*(?:\n\t\t.*)*)", about, re.M)
        return m.group(1) if m else None

    mhz, signal = find(r"^\tfreq: ([0-9]{4})(?:\.[0-9]+)?$"), find(r"^\tsignal: (-?[0-9]+)\S* dBm")
    ago, mac = find(r"^\tlast seen: ([0-9]{1,9}) ms ago"), mac_key(bssid)
    if not mac or bands.band(frequency=mhz) is None:
        return None
    rsn, wpa, wps = section("RSN"), section("WPA"), section("WPS")
    security, cipher, auth = _security(rsn, wpa, "Privacy" in find(r"^\tcapability: (.*)$"),
                                       "\tcapability:" in about)
    wide = re.search(r"channel width: (\d)", section("VHT operation") or "")
    second = re.search(r"secondary channel offset: (above|below)", section("HT operation") or "")
    return Found(
        mac, airodump.essid(known.unescape(find(r"^\tSSID: (.*)$"))), bands.channel(mhz), int(mhz),
        airodump.strength(signal), security, wps is not None if "\tSSID:" in about else None,
        cipher, auth, bool(wps and re.search(r"AP setup locked: 0x0*1\b", wps)),
        _WIDE.get(wide.group(1), 0) if wide and wide.group(1) in _WIDE else 40 if second else 20,
        int(ago) / 1000 if ago else 0.0, _box_of(wps))


def _box_of(wps: Optional[str]) -> str:
    """The number that a box gives itself in its WPS element. Some say zeros or the same digit all over: that is
    none."""
    m = re.search(r"UUID: ([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})", wps or "", re.I)
    number = m.group(1).lower() if m else ""
    return number if len(set(number)) > 3 else ""


def _security(rsn: Optional[str], wpa: Optional[str], private: bool,
              known_: bool) -> Tuple[str, str, str]:
    """(encryption, cipher, authentication) in the words of airodump-ng."""
    text = f"{rsn or ''}\n{wpa or ''}"
    suites = " ".join(re.findall(r"Authentication suites: (.*)", text))
    ciphers = " ".join(re.findall(r"Pairwise ciphers: (.*)", text))
    auth = [word for word, sign in (("MGT", "802.1X"), ("PSK", "PSK"), ("SAE", "SAE"),
                                    ("OWE", "OWE")) if sign in suites]
    said = [word for word, there in (
        ("WPA3", rsn is not None and {"SAE", "OWE"} & set(auth)), ("WPA2", rsn is not None),
        ("WPA", wpa is not None)) if there]
    return " ".join(said) or ("WEP" if private else "OPEN" if known_ else ""), \
        " ".join(c for c in ("CCMP", "TKIP", "GCMP") if c in ciphers), " ".join(auth)


# --------------------------------------------------------------------------- #
# searching
# --------------------------------------------------------------------------- #
def _root(*args: str) -> Tuple[int, str]:
    """(code, what it said), with the rights that the other radio work has as well."""
    command = list(args) if os.geteuid() == 0 else ["sudo", "-n", *args]
    try:
        p = subprocess.run(command, capture_output=True, text=True, errors="replace", timeout=20,
                           check=False)
        return p.returncode, p.stdout if p.returncode == 0 else (p.stderr or p.stdout).strip()
    except (OSError, subprocess.SubprocessError) as e:
        return 127, str(e)


class _Part(NamedTuple):
    """What one adapter has heard, on which channels it was, and why not on the others."""
    heard: Sequence[Found] = ()
    done: AbstractSet[int] = frozenset()
    why: str = ""


def _look(iface: str, channels: Sequence[int], stopping: Callable[[], bool],
          sleep: Callable[[float], None]) -> _Part:
    """Search on these channels, a dozen at a time."""
    heard, done, woken, why = [], set(), False, ""
    try:
        for start in range(0, len(channels), AT_ONCE):
            part = channels[start:start + AT_ONCE]
            for _ in range(TRIES):
                if stopping():
                    return _Part(heard, done, STOPPED)
                code, said = _root("iw", "dev", iface, "scan", "freq",
                                   *(str(bands.mhz(c)) for c in part), "passive")
                if code and _DOWN in said and not woken:   # nobody uses it, so it is asleep
                    woken = _root("ip", "link", "set", iface, "up")[0] == 0
                elif code and _BUSY in said:
                    sleep(PAUSE)
                else:
                    break
            others = bool(code) and _BUSY in said
            if others:
                code, said = _root("iw", "dev", iface, "scan", "dump")
            if code:
                log.info("search with %s: %s", iface, said[:200])
                return _Part(heard, done, re.sub(r"\s+", " ", said)[:80].strip(" ."))
            # The answer has everything that the kernel still knows, also from other channels.
            fresh = [f for f in parse(said) if f.ago <= FRESH and f.channel in part]
            heard += fresh
            done.update({f.channel for f in fresh} if others else part)
            why = "another search is running" if others else why
        return _Part(heard, done, why)
    finally:
        if woken:
            _root("ip", "link", "set", iface, "down")


def _with(config, iface: str, name: str, channels: Sequence[int],
          stopping: Callable[[], bool], sleep: Callable[[float], None]) -> _Part:
    """The same with an adapter that has to be claimed first. ``why`` is a sentence then."""
    registry = get_interface_registry(config)
    run_id = f"{LOAN}search-{uuid4().hex[:6]}"         # two searches never share a claim

    def wanted() -> bool:
        return bool(registry.reservations().get(iface, {}).get("wanted"))

    if not registry.claim(iface, run_id, mode="managed", label=LABEL)[0]:
        return _Part(why=f"The {name} is in use: {registry.holder_label(iface)}.")
    try:
        part = _look(iface, channels, lambda: stopping() or wanted(), sleep)
        if part.why == STOPPED and not stopping():
            part = part._replace(why=_WANTED)
    finally:
        registry.release(iface, run_id)
    return part if part.why in ("", STOPPED) else part._replace(
        why=f"The {name} could not search ({part.why}).")


def _have_back(config, stopping: Callable[[], bool], sleep: Callable[[float], None]) -> None:
    """A radio feature has an adapter that can search, mostly the Movement radar the built-in chip:
    it is asked to give it back, and has some seconds for that. While the usual firmware is loaded
    again the kernel does not know the adapter at all. The ear for 5 GHz goes on, it never
    searches."""
    registry, left = get_interface_registry(config), LOAN_WAIT
    while left > 0 and not stopping():
        there = adapters.abilities()
        lent = [i for i, held in registry.reservations().items() if held.get("alive")
                and str(held.get("run_id") or "").startswith(LOAN)
                and (i not in there or there[i].search)]
        if not lent:
            return
        for iface in lent:
            registry.want(iface)
        sleep(0.5)
        left -= 0.5


def search(config, channels: Sequence[int] = (), stopping: Callable[[], bool] = lambda: False,
           *, sleep: Callable[[float], None] = time.sleep, first: bool = False) -> Search:
    """Look for networks on these channels, or on all that the free adapters here have. Takes
    about a tenth of a second for each channel, some seconds in all: nothing for a page or for the
    engine's turn. Nothing raises. ``first``: a scan asks, and goes before the radio features.

    ``bands`` and ``channels`` of the answer say where it has searched, ``why`` what kept it from
    the rest. What it finds out about the own network is remembered (``known.learn``)."""
    if first:
        _have_back(config, stopping, sleep)
    there = adapters.abilities()
    wanted = {c for c in channels if bands.valid(c)} if channels else {
        c for b in bands.BANDS for c in bands.on(b)}
    usable = [there[i] for i in adapters.pick(config, "search")[0] if i in there]
    rows: Dict[str, Found] = {}
    used, done, reasons = [], set(), {}
    while usable and STOPPED not in reasons.values():
        # The one that can do most of what is left; among equals the least capable one.
        a = max(usable, key=lambda a: len(wanted.intersection(a.channels) - done))
        usable.remove(a)
        left = sorted(wanted.intersection(a.channels) - done)
        if not left:
            break
        part = _with(config, a.iface, a.name, left, stopping, sleep)
        for f in part.heard:
            if f.bssid not in rows or (f.dbm or -999) > (rows[f.bssid].dbm or -999):
                rows[f.bssid] = f
        done |= part.done
        used += [a.iface] if part.done else []
        reasons.update({c: part.why for c in left if part.why and c not in done})
    found = sorted(rows.values(), key=lambda f: (-(f.dbm or -999), f.bssid))
    _learn(config, found)
    return Search(tuple(found), ", ".join(used), _on(done), utcnow_iso(),
                  _why(config, wanted, done, reasons, bool(channels)), tuple(sorted(done)))


def _on(channels: Set[int]) -> Tuple[str, ...]:
    return tuple(b for b in bands.BANDS if any(bands.band(c) == b for c in channels))


def _why(config, wanted: Set[int], done: Set[int], reasons: Dict[int, str], exact: bool) -> str:
    """What is missing, in one sentence. ``exact``: every single channel was asked for; else a
    band counts as searched although the adapter lacks some of its channels."""
    left = sorted(c for c in wanted - done if exact or bands.band(c) not in _on(done))
    if STOPPED in reasons.values():
        return STOPPED
    said = next((reasons[c] for c in left if c in reasons), "")
    if said or not left:
        return said
    if not exact:                              # one channel stands for the band
        left = [c for c in left if adapters.able("search", [c])][:1] or left[:1]
    return adapters.pick(config, "search", left)[1]


def _learn(config, found: List[Found]) -> None:
    try:
        if found:
            known.learn(config, found, time.time())
    except Exception as e:  # noqa: BLE001 - what was heard is worth more than this
        log.warning("nothing was learned about the own network: %s", e)


__all__ = ["Found", "Search", "parse", "search"]
