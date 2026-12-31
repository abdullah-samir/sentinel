# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Side doors in the saved scans: what each one heard, and the story they tell together.

The scan module and the live part both judge a scan through :func:`look_of` and :func:`judge`,
the module while the scan still runs. So a finding and the page can never disagree, and scans
from before this feature count as well.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path
from typing import Callable, Collection, Dict, List, Mapping, Optional, Sequence, Tuple, Union

from core import bands, ears_words
from core.baseline import RunRecord
from core.oui import mac_key
from core.radio import files, protocol
from core.radio.doors_rules import THERE, Door, Heard, Index, Spot, dbm, elsewhere, hotspots, \
    index, spot_of_asset, tied
from core.radio.known import private
from core.schema import NO_TIME, host_assets, is_up, moment

EARS = ("red.wifi_scan", "blue.kismet_monitor")
RUNS_MAX = 300                             # the newest files that are read
LOOKS = 60                                 # so many scans that listened make the story
STILL = 3                                  # missed by so many scans in a row: an earlier door
HEARD_MAX = 2000                           # stations of one scan
_ASKED = re.compile(r"(?:stopped_answering|went_quiet)=([0-9a-fA-F.:,\s]+)")


@dataclass(frozen=True, slots=True)
class Look:
    """What one scan heard. ``listened``: True (or it has at least looked for networks), False (an
    ear should have, and could not: ``problem`` says why), None (it was not its job)."""
    id: str
    at: float
    end: float
    listened: Optional[bool] = None
    problem: str = ""
    spots: Tuple[Spot, ...] = ()
    heard: Tuple[Heard, ...] = ()
    hosts: Optional[Mapping[str, bool]] = None     # MAC -> it answered this scan
    searched: Optional[Callable[[str], bool]] = None       # (ip): did it look for one there?
    bare: frozenset = frozenset()          # (ip) answered, but its hardware address is unknown
    asked: Optional[Mapping[str, bool]] = None     # asked once more by the roll call
    pushed: frozenset = frozenset()        # addresses that fell silent during the port scan
    seconds: Optional[float] = None        # how long it listened; None: not written down
    channels: Union[str, List[int]] = "all"        # of 2.4 GHz, or on which ones
    five: Tuple[int, ...] = ()             # on which ones of 5 GHz
    bands: Mapping[str, str] = field(default_factory=lambda: ears_words.of(None))
    minutes: int = 0                       # from the start of the scan to its listening

    @property
    def when(self) -> float:
        """When it listened."""
        return self.at + 60 * self.minutes


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def look_of(run: dict) -> Optional[Look]:
    """One result (or one that still runs, with ``finished_at`` set to now)."""
    at, end = moment(run.get("started_at")), moment(run.get("finished_at"))
    if at == NO_TIME:
        return None
    stats = _dict(run.get("stats"))
    rows = [a for a in run.get("assets") or () if isinstance(a, dict)]
    spots = tuple(spot_of_asset(a, at) for a in rows if a.get("kind") == "wifi_ap")
    steps = [s for s in stats.get("steps") or () if isinstance(s, dict)]
    ears = [s for s in steps if s.get("module") in EARS]
    about = {"id": str(run.get("run_id") or ""), "at": at, "end": end if end != NO_TIME else 0.0,
             "hosts": _hosts(run), "bare": frozenset(
                 str(a.get("ip")) for a in host_assets(run)
                 if is_up(a) and not mac_key(a.get("mac")))}
    air = stats.get("wifi")                    # where the steps have been, since 5 GHz is heard
    where = ears_words.of(air if isinstance(air, dict) else None)
    if not any(s.beacon for s in spots) and not any(s.get("status") == "ran" for s in ears) \
            and not (isinstance(air, dict) and set(where.values()) != {ears_words.NONE}):
        reason = next((str(s["reason"]) for s in ears if s.get("reason")), "no reason was noted")
        return Look(**about, listened=False if ears else None, problem=reason if ears else "")
    own = _dict(_dict(stats.get("radio")).get("doors"))
    said = _dict(own.get("checked"))
    first = next((i for i, s in enumerate(steps) if s.get("module") in EARS), 0)
    return Look(
        **about, listened=True, spots=spots, heard=_heard(rows, spots), bands=where,
        searched=_searched(RunRecord(run)), asked=_asked(own), pushed=_pushed(run),
        seconds=files.number(_dict(air).get("seconds")) or files.number(said.get("seconds")),
        channels=_of_two(ears_words.visited(air)["2.4"]) if isinstance(air, dict)
        else _channels(said.get("channels"), rows, spots),
        five=tuple(ears_words.visited(air)["5"]),
        minutes=round(sum(files.number(s.get("seconds"), 0.0) for s in steps[:first]) / 60))


def _searched(record: RunRecord) -> Callable[[str], bool]:
    """``record.searched`` alone. The record holds the whole result, some megabytes, and the
    looks stay in memory for as long as the dashboard runs."""
    small = object.__new__(RunRecord)
    vars(small).update({name: getattr(record, name) for name in (
        "left_out", "_unproven", "_bounds", "unanswered", "looked_for_hosts", "_unsearched")})
    return small.searched


def _of_two(been: List[int]) -> Union[str, List[int]]:
    """The channels of 2.4 GHz: "all" with the thirteen that are used in most of the world."""
    return "all" if set(range(1, 14)) <= set(been) else been


def _channels(said: object, rows: Sequence[dict], spots: Sequence[Spot]) -> Union[str, List[int]]:
    """On which channels of 2.4 GHz did a scan listen that says nothing about bands? "all", or a
    list of numbers. Scans from before this feature did not write it down at all: Kismet always
    goes through all of them, and an ear that stays on one hears no access point five channels
    away."""
    if said == "all":
        return "all"
    if isinstance(said, list) and any(map(protocol.channel, said)):
        return [c for c in said if protocol.channel(c)]
    named = sorted({s.channel for s in spots if protocol.channel(s.channel)})
    if any(_dict(a.get("extra")).get("observed_by") == "kismet" for a in rows) \
            or named and named[-1] - named[0] >= 5:
        return "all"
    return named


def _heard(rows: Sequence[dict], spots: Sequence[Spot]) -> Tuple[Heard, ...]:
    """The stations. A made-up address that is connected to nothing is left out: phones make
    up another one while they look for a Wi-Fi, so it tells nothing about any device, and in a
    crowd there are hundreds of them."""
    out, on = [], {s.bssid: bands.band(s.channel) or "" for s in spots}
    for a in rows:
        extra, wifi = _dict(a.get("extra")), _dict(_dict(a.get("extra")).get("wifi"))
        if a.get("kind") == "wifi_client":
            ap = mac_key(extra.get("bssid"))
            out.append(Heard(mac_key(a.get("mac") or a.get("ip")), ap,
                             files.number(extra.get("packets")), dbm(a.get("signal")),
                             on.get(ap, "")))
        elif (a.get("kind") or "host") == "host" and wifi and wifi.get("role") != "access point":
            ap = mac_key(wifi.get("ap"))
            out.append(Heard(mac_key(a.get("mac")), ap, None, dbm(wifi.get("signal")),
                             on.get(ap, "")))
    return tuple([h for h in out if h.mac and (h.joined or not private(h.mac))][:HEARD_MAX])


def _hosts(run: dict) -> Dict[str, bool]:
    return {mac_key(a.get("mac")): True for a in host_assets(run)
            if is_up(a) and mac_key(a.get("mac"))}


def _asked(own: dict) -> Dict[str, bool]:
    """Whom the roll call of this scan asked once more, and did it answer: the module of this
    feature wrote it into its own record."""
    return {mac_key(m): v for m, v in _dict(own.get("asked")).items()
            if mac_key(m) and isinstance(v, bool)}


def _pushed(run: dict) -> frozenset:
    return frozenset(ip.strip() for f in run.get("findings") or () if isinstance(f, dict)
                     and f.get("type") == "scan_side_effect"
                     for m in _ASKED.findall(str(f.get("evidence") or ""))
                     for ip in m.split(","))


@dataclass(frozen=True, slots=True)
class Judged:
    look: Look
    doors: Tuple[Door, ...] = ()
    others: int = 0                        # access points of other people
    own_heard: bool = False                # was one of our own among them?
    ask: Optional[Mapping[str, int]] = None        # {access point: how many of ours use it}

    @property
    def networks(self) -> int:
        """How many access points it heard. None at all: the ear was deaf."""
        return sum(s.beacon for s in self.look.spots)


def judge(look: Look, known, home, book: Optional[Index] = None) -> Judged:
    book = index(known.devices) if book is None else book
    answered = {**{d.mac: False for d in known.devices if d.mac and d.ip and look.searched
                   and d.ip not in look.bare and look.searched(d.ip)}, **(look.hosts or {})}
    doors, others = hotspots(look.spots, look.heard, book, home, answered, look.asked, look.at)
    away, ask = elsewhere(look.spots, look.heard, known.devices, home, look.hosts or ())
    return Judged(look, (*doors, *away), others,
                  bool(tied((s for s in look.spots if s.beacon), home)), ask)


class Looks:
    """The saved scans, each file read once. Slow the first time: only in a ``box.job``."""

    def __init__(self, config) -> None:
        self.folder = Path(config.results_dir)
        self._files: Dict[str, Tuple[tuple, Optional[Look]]] = {}

    def read(self) -> List[Look]:
        """The finished ones, the newest first."""
        found = []
        try:
            for e in os.scandir(self.folder):
                if e.name.endswith(".json") and not e.name.startswith((".", "_")):
                    st = e.stat()
                    found.append((st.st_mtime_ns, st.st_size, e.path))
        except OSError:
            pass
        kept = {}
        for mtime, size, path in sorted(found, reverse=True)[:RUNS_MAX]:
            old = self._files.get(path)
            if old is None or old[0] != (mtime, size):
                old = ((mtime, size), _load(path))
            kept[path] = old
        self._files = kept
        return sorted((k for _, k in kept.values() if k and k.end), key=lambda k: -k.end)


def _load(path: str) -> Optional[Look]:
    run = files.read_json(Path(path), limit=64_000_000)
    try:
        return look_of(run) if isinstance(run, dict) else None
    except Exception:  # noqa: BLE001 - one odd file must not cost the others
        return None


def in_network(look: Look, home) -> Dict[str, float]:
    """{address: when} of the devices that this scan found in the own network."""
    tie = lru_cache(None)(home.tie)
    there = dict.fromkeys(look.hosts or (), look.at)
    there.update((h.mac, look.when) for h in look.heard if h.joined and tie(h.joined))
    return there


def question_of(judged: Optional[Judged], said: Collection[str] = ()) -> Optional[dict]:
    """The access point that most of our devices use although nobody called it ours. ``said``:
    those that the owner has already answered for."""
    ask = [(n, b) for b, n in ((judged.ask if judged else None) or {}).items() if b not in said]
    if not ask:
        return None
    count, bssid = max(ask)
    spot = next((s for s in judged.look.spots if s.bssid == bssid), Spot(bssid))
    return {"bssid": bssid, "count": count, "ssid": protocol.text(spot.ssid),
            "channel": spot.channel or None}


@dataclass(frozen=True, slots=True)
class Story:
    """One hotspot of one device through the scans."""
    door: Door
    first: float
    last: float
    seen: int
    looks: int                             # scans that could have heard it
    misses: int                            # ... newer than the last that did
    back: Optional[float]                  # the device answered a scan again since then
    minutes: int = 0
    pushed: bool = False

    @property
    def current(self) -> bool:
        return self.back is None and self.misses < STILL


def checked_of(judged: Optional[Judged], problem: str = "") -> Optional[dict]:
    """How well the newest scan that listened did so, None when there is none. ``problem``: why
    a newer one, which should have listened, could not."""
    if judged is None:
        return None
    look = judged.look
    return {"at": look.when, "seconds": look.seconds, "channels": look.channels,
            "five": list(look.five), "bands": dict(look.bands), "networks": judged.networks, "own_heard": judged.own_heard, "problem": problem}


def could_not(looks: Sequence[Look]) -> str:
    """Why the newest scan that should have listened could not; "" when it did, or when there
    is none."""
    return next((k.problem for k in looks if k.listened is not None), "")


def key_of(door: Door) -> str:
    """Names a door for as long as it exists."""
    mac = door.device.mac if door.device else ""
    return f"{door.kind[0]}{mac}{door.spot.bssid}".replace(":", "").lower()


def stories(looks: Sequence[Look], known, home) -> Tuple[List[Story], Optional[Judged]]:
    """(every door of the last scans that listened, the newest of these scans). ``looks``: the
    newest first. One that heard no network at all was deaf: it has missed nothing."""
    book = index(known.devices)
    listened = [judge(k, known, home, book) for k in [k for k in looks if k.listened][:LOOKS]]
    judged = [j for j in listened if j.networks]
    there = [(k.at, in_network(k, home)) for k in looks]
    seen: Dict[str, List[Tuple[int, Judged, Door]]] = {}
    for i, j in enumerate(judged):
        for d in j.doors:
            seen.setdefault(key_of(d), []).append((i, j, d))
    out = []
    for rows in seen.values():
        i, j, d = rows[0]
        mac, ip = (d.device.mac, d.device.ip) if d.device else ("", "")
        met = [(at, who[mac]) for at, who in there if mac in who]
        back = [when for at, when in met if at > j.look.at]
        heard = {n for n, _, _ in rows}
        could = [n for n, k in enumerate(judged) if n in heard or _could_hear(k, j, d)]
        d, look = _judgement(rows, max((at for at, _ in met), default=0.0))
        out.append(Story(d, rows[-1][1].look.when, j.look.when, len(rows), len(could),
                         sum(n < i for n in could),
                         j.look.when if d.where == "back" else
                         min(back) if back and d.where != "beside" else None,
                         look.minutes, ip in look.pushed))
    return out, listened[0] if listened else None


def _could_hear(scan: Judged, heard_by: Judged, door: Door) -> bool:
    """Would this scan have heard the hotspot? Not on another channel or band, and not where the
    own Wi-Fi is out of reach, unless the hotspot was heard there without it."""
    if heard_by.own_heard and not scan.own_heard:
        return False
    look, channel = scan.look, door.spot.channel
    if not channel:                            # on any that the one that did hear it was on
        return all(look.bands[b] != ears_words.NONE or heard_by.look.bands[b] == ears_words.NONE
                   for b in bands.BANDS)
    if bands.band(channel) == "5":
        return channel in look.five
    return look.channels == "all" or channel in look.channels


def _judgement(rows: Sequence[Tuple[int, Judged, Door]], met: float) -> Tuple[Door, Look]:
    """The newest judgement of a hotspot; but one that was certain stays until something speaks
    against it. A scan that only listens, as "Listen again" does, asks no device and is never
    certain. ``met``: the newest scan that found the device in the network."""
    _, newest, d = rows[0]
    for _, j, old in rows:
        if old.imitated or old.where in ("beside", "back") or THERE & set(old.signs) \
                or met > j.look.at:
            break
        if old.sure:
            spot = d.spot if d.spot.open is not None else replace(d.spot, open=old.spot.open)
            return replace(old, spot=spot, users=d.users, former=d.former), j.look
    return d, newest.look
