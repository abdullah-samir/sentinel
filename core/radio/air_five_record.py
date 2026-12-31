# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A recording of the live picture on 5 GHz: what each visit of the adapter to a channel has
heard, for up to ten minutes.

It stands on the same shelf as those of 2.4 GHz, in the same three files (``air_record``), and has
``"band": "5"`` in it. What is different is the contents: no looks of the two small radios, but one
row for each visit, with the time on the air by the width of the frames. Names are only those of
the own network and its devices.

:class:`Tape` is there while it runs. :func:`checked` reads one back that may be damaged or made by
somebody else: sound contents or nothing. :func:`visits` makes them visits again, so that the page
and the study add up exactly as the live picture does.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional, Sequence

from core import bands
from core.radio import files, protocol
from core.radio.air_five import WIDTHS, Visit

LONGEST = 600.0                            # seconds
VISITS_MAX = 4000                          # ten minutes have about 2,000
SENDERS_MAX = 1000
HOLE_MS = 2500                             # nobody listened for so long


class Tape:
    """What is being recorded now. Looks like ``air_record.Recorder`` for the shelf."""
    band = "5"
    channel = None                         # no closer look beside it

    def __init__(self, id_: str, at: float, mono: float, *, most: Optional[float] = None,
                 name: str = "", own_channel: Optional[int] = None, by: str = "") -> None:
        self.id, self.at, self.begun = id_, at, mono
        self.name, self.by, self.own_channel = name, by, own_channel
        self.until = most                  # as it was asked for; None: until somebody stops it
        self.ends = mono + min(LONGEST, most or LONGEST)
        self.rows: List[list] = []
        self.senders: List[Dict[str, str]] = []
        self._networks: Dict[int, Dict[str, Any]] = {}

    def add(self, visits: Sequence[Visit], senders: Sequence[Dict[str, str]],
            networks: Dict[int, Dict[str, Any]]) -> None:
        self.senders, self._networks = list(senders), {**self._networks, **networks}
        for v in visits:
            if v.began >= self.begun and len(self.rows) < VISITS_MAX:
                self.rows.append([
                    round(1000 * (v.began - self.begun)), v.channel, round(1000 * v.seconds),
                    v.round, [round(us) for us in v.us], v.frames, v.unread, v.answers, v.blind,
                    [[who, int(n), round(us), int(wide)]
                     for who, (n, us, wide) in sorted(v.who.items())]])

    def left(self, mono: float) -> int:
        return max(0, round(self.ends - mono))

    def contents(self, mono: float, note: str = "", air: Optional[dict] = None) -> dict:
        first = self.rows[0][3] if self.rows else 0
        return {"v": 1, "band": self.band, "id": self.id, "name": self.name,
                "at": round(self.at, 1), "seconds": round(mono - self.begun, 1),
                "own_channel": self.own_channel, "note": note, "air": air,
                "senders": self.senders,
                "networks": [[c, list(n["own"]), n["others"], n["width"]]
                             for c, n in sorted(self._networks.items())],
                "visits": [[*r[:3], r[3] - first, *r[4:]] for r in self.rows]}


# --------------------------------------------------------------------------- reading it back
def _whole(value: Any, low: int, high: int) -> Optional[int]:
    return value if type(value) is int and low <= value <= high else None


def _all(value: Any, make, most: int) -> list:
    return [x for x in map(make, value[:most]) if x is not None] if isinstance(value, list) else []


def _five(value: Any) -> bool:
    return type(value) is int and bands.band(value) == "5"


def checked(got: Dict[str, Any], id_: str) -> Optional[Dict[str, Any]]:
    """The contents without anything that cannot be. None when nothing is left of them."""
    seconds = files.number(got.get("seconds"))
    if got.get("v") != 1 or got.get("band") != "5" or seconds is None \
            or not 0 <= seconds <= LONGEST + 60:
        return None
    end = round(1000 * seconds) + 5000
    senders = [{"key": protocol.text(s.get("key"), 40), "name": protocol.text(s.get("name"), 60)}
               if isinstance(s, dict) else {"key": "", "name": ""}
               for s in (got.get("senders") if isinstance(got.get("senders"), list) else ())
               ][:SENDERS_MAX]

    def part(x: Any) -> Optional[list]:
        return x if isinstance(x, list) and len(x) == 4 \
            and _whole(x[0], -1, len(senders) - 1) is not None \
            and all(_whole(v, 0, 10 ** 9) is not None for v in x[1:3]) and x[3] in WIDTHS else None

    def visit(x: Any) -> Optional[list]:
        if not isinstance(x, list) or len(x) != 10 or _whole(x[0], 0, end) is None \
                or not _five(x[1]) or _whole(x[2], 1, 60_000) is None \
                or _whole(x[3], 0, VISITS_MAX) is None or not isinstance(x[4], list) \
                or len(x[4]) != 4 or any(_whole(v, 0, 10 ** 8) is None for v in x[4]) \
                or any(_whole(v, 0, 10 ** 6) is None for v in x[5:9]):
            return None
        return [*x[:9], _all(x[9], part, SENDERS_MAX)]

    def network(x: Any) -> Optional[list]:
        if not isinstance(x, list) or len(x) != 4 or not _five(x[0]) \
                or not isinstance(x[1], list) or _whole(x[2], 0, 10 ** 5) is None \
                or x[3] not in WIDTHS:
            return None
        return [x[0], [protocol.text(n, 32) for n in x[1][:8]], x[2], x[3]]

    own = got.get("own_channel")
    rows = sorted(_all(got.get("visits"), visit, VISITS_MAX), key=lambda x: x[0])
    ends = [0, *(r[0] + r[2] for r in rows)]
    begins = [*(r[0] for r in rows), round(1000 * seconds)]
    return {"v": 1, "band": "5", "id": id_, "name": protocol.text(got.get("name"), 40),
            "at": files.number(got.get("at"), 0.0), "seconds": seconds,
            "own_channel": own if _five(own) else None, "note": protocol.text(got.get("note"), 200),
            "air": None, "senders": senders, "networks": _all(got.get("networks"), network, 60),
            "pauses": [[a, b] for a, b in zip(ends, begins) if b - a > HOLE_MS], "visits": rows}


def visits(recording: Dict[str, Any]) -> List[Visit]:
    """Its rows as the live picture has them, in seconds from its start."""
    return [Visit(channel, number, ms / 1000, (ms + took) / 1000, list(us), frames, unread,
                  answers, blind, {w: [n, t, wide] for w, n, t, wide in who})
            for ms, channel, took, number, us, frames, unread, answers, blind, who
            in recording["visits"]]


__all__ = ["LONGEST", "Tape", "checked", "visits"]
