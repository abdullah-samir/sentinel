# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the movement radar has noted, for the dashboard: the long strip of the page ``/radar``, the
page of a saved record, and what can be downloaded.

``core/radio/motion_book.py`` keeps the files and has checked what it gives back. Here that becomes
answers and spreadsheets. No web framework in here; the routes are in ``app.py``. All of it is slow
enough for a worker thread, and none of it has an address of a device in it.

Rooms are meant by their ids, and ``names`` says what each of them is called today. One that nobody knows any
more has the name of the day on which the stretch was saved. Where a room lies is in none of these answers:
the page draws the plan of today, and only when the record is of the home in which the box is now.
"""
from __future__ import annotations

import csv
import io
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Tuple

from core.radio import motion_book as book, room_book
from core.radio.files import number
from core.radio.motion_past import HOLE, LETTERS, MUCH
from dashboard.radio_recording import _cell

TYPES = {"events.csv": "text/csv; charset=utf-8", "seconds.csv": "text/csv; charset=utf-8",
         "record.json": "application/json"}
HOUR = 3600                                # seconds of a record in one answer
EVENTS_MAX = 200                           # events beside the strip
SPAN_MAX = 31 * book.DAY + 3600            # a month in which the clock is put back has more
SLOTS = (10, 2000)
PIECES, STEP = 60, 60                      # the last hour by room: so many pieces of so many seconds
NAMELESS = "A room"                        # when nobody knows any more what it was called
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
        "somebody kept still. points: the devices on the picture; `one`: several lines are one device, and "
        "this is the key of the line for which it is shown. room, of an event: the one that was named for "
        "most of it, else those that somebody went through, else empty; `in`: the id of that one. in, who and also, of a part: the rooms that were likely in each "
        "second. `in`: their ids, `rooms` says what they are called. `who`: a sign for each row, the room that "
        "was named, by its place in `in` (0 to 9, a to z), - for none. `also`: three signs for each row, rooms "
        "in which it may have been as well. Both without their empty end. A part in which something moved and "
        "that has no `in` is from before rooms were noted. home: in which home a part was, by an id.")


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
    told = events[::-1][:EVENTS_MAX]
    return {**book.overview(config, start, end, min(max(slots, SLOTS[0]), SLOTS[1])),
            "events": told, "more": len(events) > EVENTS_MAX,
            "names": {e["in"]: e["room"] or NAMELESS for e in told if e["in"]}}


def rooms(config, now: Optional[float] = None) -> Dict[str, Any]:
    """The last hour in the home of now, minute by minute. ``noted``: in which part of each minute something moved,
    None where nothing was measured; ``rooms``: in which part of it each room was named. What is left of
    ``noted`` moved in a room that could not be told."""
    now = time.time() if now is None else now
    start = int(now // STEP - PIECES + 1) * STEP
    noted, named = book.by_room(config, start, STEP, PIECES)
    here = room_book.load(config)
    out = {r.id: named.pop(r.id, [x and 0.0 for x in noted]) for r in here.shown()}
    out.update(named)                                  # deleted within this hour
    return {"from": start, "step": STEP, "n": PIECES, "rooms": out, "noted": noted,
            "names": {r: here.name(r) or NAMELESS for r in out}}


def _today(config, rec: Mapping[str, Any], parts: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    """``parts`` of a record, its events and its ``names`` with the rooms as they are today: two that were joined
    since are one. The home, too, may have become one with another since; then its rooms are in that one."""
    there, then = room_book.load(config), rec["rooms"]
    alone = {h.id for h in there.homes}                # one that is there is itself, whatever became of a room of it
    homes = {p["home"]: home for p in rec["parts"] if p["home"] not in alone
             for r in p.get("in", ()) if (home := there.home(r))}
    events = [{**e, "in": there.now(e["in"]) or e["in"], "room": there.name(e["in"], then.get(e["in"], e["room"]))}
              if e["in"] else e for e in rec["events"]]
    used = dict.fromkeys(r for p in parts for r in p.get("in", ()))
    names = {there.now(r) or r: there.name(r, then.get(r, "")) or NAMELESS for r in used}
    names.update((e["in"], e["room"] or NAMELESS) for e in events if e["in"])
    return {"parts": [{**book.as_today(p, there), "home": homes.get(p["home"], p["home"])} for p in parts],
            "events": events, "names": names}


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
    parts = [book.cut(part, a - part["at"], a + HOUR - part["at"]) for part in rec["parts"]
             if a < part["at"] + len(part["rows"]) and part["at"] < a + HOUR]
    return {"about": about, "zone": rec["zone"], "seconds": total, "from": since,
            "home": room_book.load(config).here,       # the plan of today is only drawn for this one
            "next": since + HOUR if since + HOUR < total else None, "marks": rec["marks"],
            **_today(config, rec, parts)}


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


def seconds_table(rec: Mapping[str, Any], called: Mapping[str, str]) -> Iterator[str]:
    """One line for each second that was noted, and a column for each line of a device. When rooms were told in it
    (``called``: id -> name) there are two columns for them."""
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
        yield ["Time", "State", *(["Room, likely", "Or here"] if called else ()),
               *(name if n == 1 else f"{name} ({n})" for name, n in columns)]
        for part, mine in zip(rec["parts"], places):
            lit = book.lit(part, len(part["rows"])) if called else None
            for i, row in enumerate(part["rows"]):
                cells: List[Any] = [""] * len(columns)
                for column, c in zip(mine, row[1]):
                    if column is not None and c != HOLE:
                        cells[column] = _SHARE[c]
                named, *others = lit[i] if lit and lit[i] else ("",)
                yield [_clock(part["at"] + i, rec["zone"]), _STATE[row[0]],
                       *([called.get(named, ""), ", ".join(called[r] for r in others)] if called else ()), *cells]
    return _table(rows())


def download(config, rec: Mapping[str, Any], file: str) -> Iterator[Any]:
    """The contents of one of :data:`TYPES`."""
    today = _today(config, rec, rec["parts"])
    names = today.pop("names")
    rec = {**rec, **today}
    if file == "events.csv":
        return events_table(rec["events"], rec["zone"])
    if file == "seconds.csv":
        return seconds_table(rec, names)
    return book.pieces({"help": HELP, **rec, "rooms": names})


def happened(config, start: float, end: float) -> Iterator[str]:
    """The list of what happened, without saving anything first."""
    return events_table(book.events(config, start, end, time.time()))
