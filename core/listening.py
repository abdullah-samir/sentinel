# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Who listens where, and for how long, when a scan listens to the Wi-Fi?

``red.wifi_scan`` and ``blue.kismet_monitor`` ask the same questions, and the pages say
beforehand what will happen, so the answers are here. Each band gets an adapter of its own when
there are two; one that hears both takes turns, which then lasts longer, because 2.4 GHz must not
get less than it had before. A band that no adapter can listen to is named with the reason, and
the rest goes on.

Which adapter that is decides ``core.adapters``: never by its name, the least capable one that is
enough first. An adapter is claimed, switched to listening and given back whatever happens; one
that cannot be claimed or switched is passed over for the next one.
"""
from __future__ import annotations

import logging
import os
import re
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterator, List, NamedTuple, Optional, Sequence, Tuple

from core import adapters, airodump, bands
from core.state import (LOAN_WAIT, get_interface_registry, interface_safety_check, lent_to)

WIFI_SCAN, KISMET = "red.wifi_scan", "blue.kismet_monitor"
AUTO, CHOICES = "", ("", *bands.BANDS)     # the setting wifi_bands: both, or only one of them
# The baked-in name in Config. It is no choice: names are dealt anew at every start.
_NO_CHOICE = "wlan1"


class Times(NamedTuple):
    """Seconds when nobody has chosen: for one adapter on 2.4 GHz (or on one single channel),
    for one on 5 GHz, which has twice as many channels, and for one that has to do both."""
    low: int
    high: int
    both: int


_TIMES = {WIFI_SCAN: ("wifi_scan_seconds", Times(30, 60, 90)),
          KISMET: ("kismet_duration_seconds", Times(90, 90, 180))}


@dataclass(frozen=True)
class Post:
    """One adapter, and the channels on which it listens in turn."""
    iface: str
    channels: Tuple[int, ...]

    @property
    def bands(self) -> Tuple[str, ...]:
        return tuple(b for b, there in bands.split(self.channels).items() if there)


@dataclass
class Held:
    posts: List[Post] = field(default_factory=list)
    missing: Dict[str, str] = field(default_factory=dict)      # band -> why nobody listens there
    failed: bool = False                   # an adapter was there, and could not be switched


# --------------------------------------------------------------------------- #
# what is wanted
# --------------------------------------------------------------------------- #
def chosen_bands(config) -> Tuple[str, ...]:
    """The bands that a scan listens to: both, unless the setting names one."""
    only = str(getattr(config, "wifi_bands", "") or "").strip()
    return (only,) if only in bands.BANDS else bands.BANDS


def wanted(config, fixed: str = "") -> List[int]:
    """The channels of the chosen bands; or only the ``fixed`` ones ("6", "36,40"), whatever
    band that is. An empty list: there is no such channel."""
    if str(fixed or "").strip():
        said = map(int, re.findall(r"[0-9]{1,4}", str(fixed)))
        return [c for c in dict.fromkeys(said) if airodump.takes(c)]
    return [c for b in chosen_bands(config) for c in bands.on(b) if airodump.takes(c)]


def pinned(config, module: str = WIFI_SCAN) -> str:
    """The adapter that somebody has chosen on purpose, "" when nobody has."""
    if module == KISMET:
        return str(getattr(config, "kismet_interface", "") or "").strip()
    name = (os.environ.get("SENTINEL_WIFI_IFACE") or "").strip()
    chosen = str(getattr(config, "wifi_iface", "") or "").strip()
    return name or (chosen if chosen != _NO_CHOICE else "")


# --------------------------------------------------------------------------- #
# who can do it
# --------------------------------------------------------------------------- #
def order(config, channels: Sequence[int], module: str = WIFI_SCAN, *,
          in_use: bool = False) -> Tuple[List[str], str]:
    """The adapters that may listen on these channels of one band, in the order in which to try
    them, and one sentence when there is none. A chosen one is the only one on 2.4 GHz, and on
    5 GHz when it hears that. ``in_use``: with those that a scan or a hotspot has now."""
    there, pin = adapters.abilities(), pinned(config, module)
    band = bands.band(channels[0]) if channels else "2.4"
    if pin in there and (band == "2.4" or any(there[pin].hears(c) for c in channels)):
        # Whether it is in use, or carries the box's own connection, is said when it is claimed.
        return ([pin], "") if there[pin].listen else ([], f"{pin} was chosen, but cannot listen.")
    hears = [c for c in channels if any(b.hears(c) for b in there.values())]
    # One channel stands for the band: adapters differ in a few at its edge.
    return adapters.pick(config, "listen", hears[:1] or [36 if band == "5" else 1]
                         if len(channels) > 1 else list(channels), in_use=in_use)


def _channels(iface: str, channels: Sequence[int]) -> Tuple[int, ...]:
    a = adapters.abilities().get(iface)
    return tuple(c for c in channels if c in a.channels) if a and a.channels else tuple(channels)


def _joined(posts: List[Post], iface: str, channels: Sequence[int]) -> List[Post]:
    """With this adapter on these channels, too."""
    if any(p.iface == iface for p in posts):
        return [Post(iface, (*p.channels, *channels)) if p.iface == iface else p for p in posts]
    return [*posts, Post(iface, tuple(channels))]


def expected(config, channels: Sequence[int], module: str = WIFI_SCAN) -> Held:
    """Who would listen if the scan began now. Claims nothing. An adapter that is at work counts:
    by the time of the scan it is perhaps free."""
    out = Held()
    for band, there in bands.split(channels).items():
        if there:
            ifaces, why = order(config, there, module, in_use=True)
            if ifaces:
                out.posts = _joined(out.posts, ifaces[0], _channels(ifaces[0], there))
            else:
                out.missing[band] = why
    return out


def seconds(config, module: str, posts: Optional[Sequence[Post]] = None) -> int:
    """How long a scan listens: as chosen, else what the adapters need. Two of them listen at the
    same time. ``posts``: who listens; without it, who would do it now."""
    name, usual = _TIMES[module]
    said = getattr(config, name, 0)
    if isinstance(said, (int, float)) and said > 0:
        return max(1, int(said))
    if posts is None:
        fixed = getattr(config, "wifi_scan_channel", "") if module == WIFI_SCAN else ""
        posts = expected(config, wanted(config, fixed), module).posts
    return max((usual.low if len(p.channels) == 1 or p.bands == ("2.4",) else
                usual.high if p.bands == ("5",) else usual.both for p in posts),
               default=usual.low)


def each(posts: Sequence[Tuple[Post, float]]) -> Dict[str, float]:
    """For how long an ear was on every single channel of a band, when these posts have listened
    for so many seconds."""
    out: Dict[str, float] = {}
    for post, took in posts:
        for band in post.bands:
            out[band] = max(out.get(band, 0.0), took / len(post.channels))
    return out


# --------------------------------------------------------------------------- #
# doing it
# --------------------------------------------------------------------------- #
@contextmanager
def hold(config, channels: Sequence[int], *, module: str, run_id: str, label: str,
         on: Callable[[Post], None], off: Callable[[str], None], log: logging.Logger,
         check: Callable[..., Tuple[bool, str]] = interface_safety_check) -> Iterator[Held]:
    """The adapters that listen on these channels, claimed for this run and switched by ``on``
    (which raises when that fails); ``off`` and the release follow whatever happens. ``check``
    refuses the adapter that carries the box's own connection, and one that is in use."""
    registry, held, ours = get_interface_registry(config), Held(), []

    def take(iface: str, there: Tuple[int, ...]) -> str:
        """"" when it listens now, else why not."""
        if borrower := lent_to(iface, registry):
            log.info("%s: the Wi-Fi adapter is lent to %s; it comes back in a moment",
                     module.split(".")[-1], borrower)
        ok, why = check(iface, run_id=run_id, reg=registry, wait=LOAN_WAIT)
        if ok:
            ok, why = registry.claim(iface, run_id, mode="monitor", label=label)
        if not ok:
            return why
        ours.append(iface)
        try:
            on(Post(iface, there))
            return ""
        except Exception as e:  # noqa: BLE001 - then the next adapter has its turn
            held.failed = True
            give_back(iface)
            return str(e) or type(e).__name__

    def give_back(iface: str) -> None:
        ours.remove(iface)
        try:
            off(iface)
        finally:
            registry.release(iface, run_id)

    try:
        for band, there in bands.split(channels).items():
            if not there:
                continue
            ifaces, why = order(config, there, module)
            if not ifaces:                 # one that is busy may be free by now; it says who has it
                ifaces, why = order(config, there, module, in_use=True)
            for iface in ifaces:
                mine = _channels(iface, there)
                why = "" if any(p.iface == iface for p in held.posts) else take(iface, mine)
                if not why:
                    held.posts = _joined(held.posts, iface, mine)
                    break
                log.warning("%s: %s", module.split(".")[-1], why)
            if why:
                held.missing[band] = why
        yield held
    finally:
        for iface in list(ours):
            give_back(iface)


__all__ = ["AUTO", "CHOICES", "Held", "KISMET", "Post", "Times", "WIFI_SCAN", "chosen_bands",
           "each", "expected", "hold", "order", "pinned", "seconds", "wanted"]
