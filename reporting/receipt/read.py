# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Clean values from ``run.stats["receipt"]``.

A run file can be old, cut off, from another version or made by somebody else, and the names in
it come from the network. So every number is a whole one that is not absurd, every text is one
short printable line, every address is an address, and a list has an end. What is missing is 0 or
"". The verdict is worked out from the numbers once more, so the two cannot disagree on a page.
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from core.radio.protocol import text, whole
from core.schema import run_networks

VERSION = 1
MOST = 10 ** 13                            # more packets than that no Pi sends in its life
DEVICES, OUTSIDE, OWN, STEPS, PROGRAMS, CARDS = 1024, 40, 12, 60, 12, 8
TIMES, POINTS = 600, 180
KINDS = ("who_has", "ping", "knock", "tcp", "udp", "other")

NONE, OK, PARTLY = "none", "ok", "partly"
DAMAGED = "The receipt in this scan's file is damaged."
NEWER = "The receipt was written by a newer version of Sentinel, and this one cannot read it."
NO_REASON = "The witness did not work, and nobody noted why."


@dataclass(frozen=True)
class Silence:
    """A device that had answered, was asked on, and gave nothing back."""
    at: Optional[datetime]
    seconds: int
    back: bool
    asked: int
    points: Tuple[Tuple[int, int, int], ...]        # (second, asked, heard); 0 = last answer


@dataclass(frozen=True)
class Device:
    ip: str
    packets: int
    bytes: int = 0
    busiest: int = 0
    busiest_at: Optional[datetime] = None
    busiest_module: str = ""
    heard: int = 0
    last_heard: Optional[datetime] = None
    others: int = 0
    silent: Optional[Silence] = None


@dataclass(frozen=True)
class Outside:
    address: str
    port: int
    kind: str
    program: str
    module: str
    packets: int
    first: Optional[datetime]
    allowed: bool                                   # by the option for checks on the internet


@dataclass(frozen=True)
class Times:
    """The picture over time: for each step of ``step`` seconds the packets, and the place in
    ``modules`` of the one at work."""
    step: int
    packets: Tuple[int, ...]
    modules: Tuple[str, ...]
    module: Tuple[int, ...]


@dataclass(frozen=True)
class Receipt:
    state: str = NONE
    why: str = ""
    verdict: str = "inside"
    begin: Optional[datetime] = None
    end: Optional[datetime] = None
    seconds: int = 0
    took: int = 0                                   # how long the whole scan was; 0 = not known
    single: bool = False                            # it was allowed to ask single devices only
    packets: int = 0
    bytes: int = 0
    to_devices: int = 0
    to_empty: int = 0
    to_all: int = 0
    lookups: int = 0
    outside: int = 0
    busiest: int = 0
    busiest_at: Optional[datetime] = None
    busiest_module: str = ""
    kinds: Tuple[Tuple[str, int], ...] = ()
    programs: Tuple[Tuple[str, int], ...] = ()
    steps: Tuple[Tuple[str, int], ...] = ()         # (module, packets), in the order they ran
    devices: Tuple[Device, ...] = ()                # the most packets first
    more: int = 0                                   # devices that are not in the list
    empty: int = 0                                  # addresses where nobody answered
    places: Tuple[Outside, ...] = ()                # what lies outside, the most first
    places_more: int = 0
    own: Tuple[Tuple[str, int, int], ...] = ()      # (what, packets, bytes)
    times: Optional[Times] = None
    cards: Tuple[Tuple[str, int, int], ...] = ()    # (interface, our count, its own)
    lost: int = 0                                   # in the total, but without an address

    @property
    def asked(self) -> int:
        """How many devices got packets."""
        return len(self.devices) + self.more

    @property
    def addresses(self) -> int:
        """How many different ones the rows of what lies outside have: an address has a row for
        each port and program."""
        return len({p.address for p in self.places})

    @property
    def unexplained(self) -> int:
        """Packets outside that no option of the scan accounts for."""
        return max(0, self.outside - sum(p.packets for p in self.places if p.allowed))

    @property
    def silent(self) -> List[Device]:
        """The longest first: only the first of them have a picture."""
        return sorted((d for d in self.devices if d.silent), key=lambda d: -d.silent.seconds)


@dataclass(frozen=True)
class Now:
    """The receipt of a scan that is going on (the event ``receipt``)."""
    state: str = OK
    packets: int = 0
    devices: int = 0
    now: int = 0                                    # in the last second that is over
    busiest: int = 0
    outside: int = 0
    lookups: int = 0


def now(data: Any) -> Optional[Now]:
    if not isinstance(data, dict):
        return None
    state = data.get("state") if data.get("state") in (OK, PARTLY, NONE) else OK
    return Now(state, *(_n(data.get(key)) for key in (
        "packets", "devices", "now", "busiest", "outside", "lookups")))


def read(run: Any) -> Optional[Receipt]:
    """The receipt of this run; None for a run from before there were any."""
    stats = run.get("stats") if isinstance(run, dict) else None
    rec = stats.get("receipt") if isinstance(stats, dict) else None
    if rec is None:
        return None
    if not isinstance(rec, dict):
        return Receipt(why=DAMAGED)
    if (whole(rec.get("version")) or 0) > VERSION:
        return Receipt(why=NEWER)
    if rec.get("state") == NONE:
        return Receipt(why=text(rec.get("why"), 300) or NO_REASON)
    if rec.get("state") not in (OK, PARTLY) or not isinstance(rec.get("total"), dict):
        return Receipt(why=DAMAGED)
    return _receipt(rec, run)


def _receipt(rec: dict, run: dict) -> Receipt:
    total, top = rec["total"], _d(rec["total"].get("busiest"))
    n = {key: _n(total.get(key)) for key in (
        "packets", "bytes", "to_devices", "to_empty", "to_all", "lookups", "outside")}
    devices = sorted(filter(None, map(_device, _rows(rec.get("devices"), DEVICES))),
                     key=lambda d: (-d.packets, _order(d.ip)))
    places = sorted(map(_outside, _rows(rec.get("outside"), OUTSIDE)), key=lambda p: -p.packets)
    n["outside"] = max(n["outside"], sum(p.packets for p in places))
    if rec.get("verdict") == "outside" and not n["outside"]:
        return Receipt(why=DAMAGED)                 # which of the two is true, nobody knows
    n["packets"] = max(n["packets"], n["to_devices"], n["outside"])
    begin, end = _at(rec.get("from")), _at(rec.get("to"))
    nets = _networks(run)
    return Receipt(
        state=rec["state"], why=text(rec.get("why"), 300), verdict=_verdict(n),
        begin=begin, end=end, seconds=_n(rec.get("seconds")), took=_took(run),
        single=bool(nets) and all(net.num_addresses == 1 for net in nets), **n,
        busiest=_n(top.get("packets")), busiest_at=_at(top.get("at")),
        busiest_module=text(top.get("module"), 80),
        kinds=tuple((k, _n(_d(rec.get("kinds")).get(k))) for k in KINDS),
        programs=tuple((text(p.get("name"), 40) or "unknown", _n(p.get("packets")))
                       for p in _rows(rec.get("programs"), PROGRAMS)),
        steps=_steps(rec.get("steps")), devices=tuple(devices), more=_n(rec.get("devices_more")),
        empty=_n(_d(rec.get("empty")).get("addresses")), places=tuple(places),
        places_more=_n(rec.get("outside_more")),
        own=tuple((text(o.get("label"), 80) or text(o.get("key"), 40) or "Something else",
                   _n(o.get("packets")), _n(o.get("bytes"))) for o in _rows(rec.get("own"), OWN)),
        times=_times(_d(rec.get("timeline"))),
        cards=tuple((text(c.get("iface"), 20), _n(c.get("counted")), _n(c.get("card")))
                    for c in _rows(rec.get("cards"), CARDS)), lost=_n(rec.get("lost")))


def _verdict(n: Dict[str, int]) -> str:
    """From the numbers that stand beside it, so that the two never disagree."""
    return "outside" if n["outside"] else "listened" if not n["packets"] else \
        "lookups" if n["lookups"] else "inside"


# --------------------------------------------------------------------------- parts of it
def _device(d: dict) -> Optional[Device]:
    ip = address(d.get("ip"))
    return Device(ip, _n(d.get("packets")), _n(d.get("bytes")), _n(d.get("busiest")),
                  _at(d.get("busiest_at")), text(d.get("busiest_module"), 80), _n(d.get("heard")),
                  _at(d.get("last_heard")), _n(d.get("others")), _silence(d.get("silent"))) \
        if ip else None


def _silence(s: Any) -> Optional[Silence]:
    if not isinstance(s, dict):
        return None
    points = {}
    for p in _l(s.get("points"))[:POINTS]:
        second = whole(p[0], -10 ** 6, 10 ** 6) if isinstance(p, (list, tuple)) and len(p) >= 3 \
            else None
        if second is not None:
            points[second] = (second, _n(p[1]), _n(p[2]))
    return Silence(_at(s.get("from")), _n(s.get("seconds")), s.get("back") is True,
                   _n(s.get("asked")), tuple(points[k] for k in sorted(points)))


def _outside(o: dict) -> Outside:
    kind = o.get("kind")
    # one row without an address stands for all the places beyond what a book can hold
    return Outside(address(o.get("address")) or (
        "other addresses" if o.get("address") == "" else "unknown address"),
                   whole(o.get("port"), 0, 65535) or 0, kind if kind in KINDS else "other",
                   text(o.get("program"), 40), text(o.get("module"), 80), _n(o.get("packets")),
                   _at(o.get("first")), o.get("why") == "external_checks")


def _steps(rows: Any) -> Tuple[Tuple[str, int], ...]:
    """One line for each module, also when it ran several times."""
    found: Dict[str, int] = {}
    for s in _rows(rows, STEPS * 4):
        name = text(s.get("module"), 80)
        found[name] = found.get(name, 0) + _n(s.get("packets"))
    return tuple(found.items())[:STEPS]


def _times(t: dict) -> Optional[Times]:
    packets = tuple(map(_n, _l(t.get("packets"))[:TIMES]))
    if not any(packets):
        return None
    names = tuple(text(m, 80) for m in _l(t.get("modules"))[:STEPS]) or ("",)
    at = [m if (m := whole(v, 0, len(names) - 1)) is not None else 0
          for v in _l(t.get("module"))[:len(packets)]]
    return Times(max(1, min(_n(t.get("step")), 86400)), packets, names,
                 tuple(at + [0] * (len(packets) - len(at))))


def _took(run: dict) -> int:
    begin, end = _at(run.get("started_at")), _at(run.get("finished_at"))
    return max(0, round((end - begin).total_seconds())) if begin and end else 0


def _networks(run: dict) -> list:
    try:
        return run_networks(run)
    except Exception:  # noqa: BLE001 - a damaged target only costs a better word
        return []


# --------------------------------------------------------------------------- small readers
def _n(value: Any) -> int:
    return whole(value, 0, MOST) or 0


def _d(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _l(value: Any) -> list:
    return value if isinstance(value, list) else []


def _rows(value: Any, limit: int) -> List[dict]:
    return [r for r in _l(value)[:limit] if isinstance(r, dict)]


def _at(value: Any) -> Optional[datetime]:
    """The moment in the time of this box, None when it says none."""
    try:
        at = datetime.fromisoformat(value) if isinstance(value, str) else None
        return at and (at if at.tzinfo else at.replace(tzinfo=timezone.utc)).astimezone()
    except (ValueError, OverflowError, OSError):
        return None


def address(value: Any) -> str:
    try:
        return str(ipaddress.ip_address(value)) if isinstance(value, str) else ""
    except ValueError:
        return ""


def _order(ip: str) -> tuple:
    found = ipaddress.ip_address(ip)
    return found.version, int(found)
