# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the movement radar has noted, for the dashboard: the long strip of the page ``/radar``, the
page of a saved record, and what can be downloaded.

``core/radio/motion_book.py`` keeps the files and has checked what it gives back. Here that becomes
answers and spreadsheets. No web framework in here; the routes are in ``app.py``. All of it is slow
enough for a worker thread, and none of it has an address of a device in it.
"""
from __future__ import annotations

import csv
import io
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Tuple

from core.radio import motion_book as book
from core.radio.files import number
from core.radio.motion_past import HOLE, LETTERS, MUCH
from dashboard.radio_recording import _cell

TYPES = {"events.csv": "text/csv; charset=utf-8", "seconds.csv": "text/csv; charset=utf-8",
         "record.json": "application/json"}
HOUR = 3600                                # seconds of a record in one answer
EVENTS_MAX = 200                           # events beside the strip
SPAN_MAX = 31 * book.DAY + 3600            # a month in which the clock is put back has more
SLOTS = (10, 2000)
_CHUNK = 500                               # lines of a spreadsheet that are written at once
_SPEED = {"slow": "slowly", "walk": "walking", "quick": "quickly"}
_STATE = {"s": "still", "m": "moving", MUCH: "moving much", "b": "listening began",
          "u": "cannot tell", "p": "paused", HOLE: "nothing noted"}
_SHARE = {c: round(100 * i / (len(LETTERS) - 1)) for i, c in enumerate(LETTERS)}
HELP = ("Times are seconds since 1 January 1970 (UTC); zone: seconds east of it. parts: seconds "
        "that follow one another, the first one is `at`. A row is [state, letters] or [state, "
        "letters, clouds, speed, still]. State: s still, m moving, M moving much, b listening "
        "began, u cannot tell, p paused, - nothing noted. Letters: for each of `keys` how "
        "disturbed that line was, 0 to 9, A to Z, a to z for 0 to 1, - not measured. Clouds: "
        "where it moved, [x, y, rx, ry, turn, heat] with the box at 0, 0. Still: lines near which "
        "somebody kept still. points: the devices on the picture. room, of an event: the one that "
        "was named for most of it, else empty.")


def span(query: Mapping[str, str]) -> Optional[Tuple[float, float]]:
    """``from`` and ``to`` of an address; None when they make no sense."""
    try:
        start, end = (number(float(query.get(k, ""))) for k in ("from", "to"))
    except ValueError:
        return None
    return (start, end) if None not in (start, end) and 0 <= start < end < 4e9 \
        and end - start <= SPAN_MAX else None


def log(config, start: float, end: float, slots: Any) -> Dict[str, Any]:
    """The strip over hours and days."""
    try:
        slots = int(slots)
    except (TypeError, ValueError):
        slots = 600
    events = book.events(config, start, end)
    return {**book.overview(config, start, end, min(max(slots, SLOTS[0]), SLOTS[1])),
            "events": events[::-1][:EVENTS_MAX], "more": len(events) > EVENTS_MAX}


def hour(config, id_: str, since: Any) -> Optional[Dict[str, Any]]:
    """A record from this second on, one hour at most. None: there is no such record."""
    rec, about = book.load(config, id_), book.shown(config, id_)
    if rec is None or about is None:
        return None
    total = rec["to"] - rec["from"]
    try:
        since = min(max(0, int(since or 0)), total)
    except (TypeError, ValueError):
        since = 0
    a = rec["from"] + since
    parts = []
    for part in rec["parts"]:
        rows = part["rows"][max(0, a - part["at"]):max(0, a + HOUR - part["at"])]
        if rows:
            parts.append({**part, "at": max(a, part["at"]), "rows": rows})
    return {"about": about, "zone": rec["zone"], "seconds": total, "from": since, "parts": parts,
            "next": since + HOUR if since + HOUR < total else None,
            "events": rec["events"], "marks": rec["marks"]}


# --------------------------------------------------------------------------- downloads
def _clock(at: float, zone: Optional[int]) -> str:
    """The time on the wall: of the box as it is now, or of the place where it was noted."""
    if zone is None:
        return datetime.fromtimestamp(at).isoformat(" ", "seconds")
    there = timezone(timedelta(seconds=max(-86399, min(86399, zone))))
    return datetime.fromtimestamp(at, there).replace(tzinfo=None).isoformat(" ", "seconds")


def file_name(start: float, file: str, zone: Optional[int] = None) -> str:
    """"radar-2026-12-29-1510-events.csv"."""
    when = _clock(start, zone)
    return f"radar-{when[:10]}-{when[11:13]}{when[14:16]}-{file}"


def _table(rows: Iterable[List[Any]]) -> Iterator[str]:
    """In pieces: a day has some megabytes."""
    out = io.StringIO()
    write = csv.writer(out)
    for i, row in enumerate(rows, 1):
        write.writerow([_cell(x) if isinstance(x, str) else x for x in row])
        if i % _CHUNK == 0:
            yield out.getvalue()
            out.seek(0)
            out.truncate()
    yield out.getvalue()


def events_table(events: Iterable[Mapping[str, Any]], zone: Optional[int] = None) -> Iterator[str]:
    def rows() -> Iterator[List[Any]]:
        yield ["Began", "Ended", "Seconds", "How strong", "Speed", "Room, likely", "Devices"]
        for e in events:
            yield [_clock(e["at"], zone), _clock(e["at"] + e["lasts"], zone), e["lasts"],
                   "much" if e["much"] else "a little", _SPEED.get(e["speed"], ""),
                   e["room"], ", ".join(e["lines"])]
    return _table(rows())


def seconds_table(rec: Mapping[str, Any]) -> Iterator[str]:
    """One line for each second that was noted, and a column for each device."""
    columns: Dict[Tuple[str, int], int] = {}           # a name, and which one of that name
    places = []                                        # for each part: its keys' columns
    for part in rec["parts"]:
        names = {p["key"]: p["name"] + (" (5 GHz)" if p["band"] == "5" else "")
                 for p in part["points"]}
        seen: Dict[str, int] = {}
        mine = []
        for key in part["keys"]:
            name = names.get(key)
            if name is not None:                       # else nobody knows whose line it was
                seen[name] = seen.get(name, 0) + 1
                mine.append(columns.setdefault((name, seen[name]), len(columns)))
            else:
                mine.append(None)
        places.append(mine)

    def rows() -> Iterator[List[Any]]:
        yield ["Time", "State", *(name if n == 1 else f"{name} ({n})" for name, n in columns)]
        for part, mine in zip(rec["parts"], places):
            for at, row in enumerate(part["rows"], part["at"]):
                cells: List[Any] = [""] * len(columns)
                for column, c in zip(mine, row[1]):
                    if column is not None and c != HOLE:
                        cells[column] = _SHARE[c]
                yield [_clock(at, rec["zone"]), _STATE[row[0]], *cells]
    return _table(rows())


def download(rec: Mapping[str, Any], file: str) -> Iterator[Any]:
    """The contents of one of :data:`TYPES`."""
    if file == "events.csv":
        return events_table(rec["events"], rec["zone"])
    if file == "seconds.csv":
        return seconds_table(rec)
    return book.pieces({"help": HELP, **rec})


def happened(config, start: float, end: float) -> Iterator[str]:
    """The list of what happened, without saving anything first."""
    return events_table(book.events(config, start, end, time.time()))
