# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the movement radar has noted: the files on the card, and how to read them.

Two kinds, both in ``data/state/radio/radar``::

    day-2026-12-29.jsonl     what the box notes by itself: one line of JSON for each minute, for
                             each movement and whenever the picture has changed
    saved/<id>.json.gz       a stretch that somebody has saved; written once, never changed
    saved/<id>.about.json    its name, and what a list needs without opening the big one

``motion_record.py`` writes the days on the engine's thread, everything else may be called from any
thread. A line is in the file of the local day of its first second, and each file explains itself:
it begins with the network and the devices of the run that goes on, because the day before may be
gone. The devices' addresses are in the days only: a saved stretch can be given to somebody, so
:func:`collect` leaves them out, also where one is part of a name.

**The rooms.** A line of seconds in which something moved says which rooms were lit in each of them::

    {"k":"rows", ... "z":"...","in":["r0c4d1e","r5b2c3d"],"who":"000--0","also":"1-----1--","sum":{...}}

``in``: the rooms of this line by their ids (``room_book.py``). ``who``: a sign for each second, the room
that was named, by its place in ``in``; "-" for none. ``also``: three signs for each second, the others that
were lit. Both without their empty end. ``"in":[]`` says that no room could be told; no ``in`` at all, that
the line is from before rooms were noted. These three stand between ``z`` and ``sum``, because a line is
known by its two ends (``_ROWS``, ``_SUM``): so an older program reads it, too, and knows no rooms.

Every line of a device is in the days by itself. Which of them are one device (``core/device_bonds.py``) is
asked when somebody looks, so nothing is lost when a device is taken apart again.

Where a room lies is written nowhere here: that is the plan of the home, and it stays in its own file.

A Pi has no clock of its own. When the time is set, :func:`shift` writes the lines of the run again
under their right time. The new ones are on the card before the old ones go, and until that is done
a small file says what is going on, so a power cut costs nothing and leaves nothing twice.

Everything here can be read back damaged, cut off, or made by somebody else.
"""
from __future__ import annotations

import base64
import binascii
import errno
import gzip
import json
import logging
import math
import os
import re
import secrets
import stat
import threading
import time
import zlib
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import (Any, Callable, Dict, FrozenSet, Iterable, Iterator, List, Mapping, Optional,
                    Sequence, Set, Tuple)

from core import device_bonds
from core.radio import files, protocol, room_book
from core.radio.motion_past import EVENTS, HOLE, KEPT, LINES, LIT, MUCH, as_now
from core.radio.protocol import whole
from core.state import make_folder, new_file, to_folder_owner

log = logging.getLogger("sentinel.radio")

VERSION = 1
MOST = 50                                  # stretches that are kept
DAY = 86_400
LONGEST = DAY                              # seconds of one
NAME_MAX, ROOM_MAX = 40, 40                # letters
WORDS_MAX = 3 * (ROOM_MAX + 2)             # ... of an event that went through three rooms
UNPACKED_MAX = 40_000_000                  # bytes; a day in which something always moves has 13
GAP = 5                                    # so many seconds without a word are still the same part
SHARES = 9                                 # steps of "how much of the time something moved"
_FILE_MAX = 64_000_000                     # bytes of a day; an ordinary one has about one million
_ROWS_MAX, _ROWS_BYTES = 600, 2_000_000    # of one line, unpacked
_AT_ONCE = 600                             # rows that are made text in one go
_LATEST = 4_000_000_000                    # no time of day is later (the year 2096)
_ONGOING = 90                              # an event that goes on is written once a minute
_MOVES = ("m", MUCH)                       # the letters of a second in which something moved
_SIGNS = "0123456789abcdefghijklmnopqrstuvwxyz"            # a room, by its place in the list of its line
_OTHERS = LIT - 1                          # signs of one second in ``also``

_ID = re.compile(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{4}")
_DAY_FILE = re.compile(r"day-([0-9]{4}-[0-9]{2}-[0-9]{2})\.jsonl")
_RUN = re.compile(r"[0-9a-f]{6}")
_KEY = re.compile(r"[a-z]{1,10}[0-9]{0,8}")
_LETTERS = re.compile(r"[0-9A-Za-z-]*")
# How a line of seconds begins and ends. Nearly all lines are such ones, and for most questions
# these two pieces are enough: a week is read four times as fast without the rest.
_ROWS = re.compile(rb'\{"k":"rows","at":([0-9]{1,10}),"run":"[0-9a-f]{6}","n":([0-9]{1,3}),')
_SUM = re.compile(rb'"sum":\{"s":([0-9]{1,3}),"m":([0-9]{1,3}),"M":([0-9]{1,3}),"p":([0-9]{1,3}),'
                  rb'"o":([0-9]{1,3})\}(?:,"(?:g|was)":[0-9.]{1,20})*\}')
_ADDRESS = re.compile(r"(?:[0-9A-Fa-f]{2}:){2,}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}"
                      r"|(?<![0-9A-Za-z])[0-9A-Fa-f]{12}(?![0-9A-Za-z])"
                      r"|(?<![0-9])[0-9]{1,3}(?:\.[0-9]{1,3}){3}(?![0-9])")
STATES = frozenset("smMbup" + HOLE)
SPEEDS = ("slow", "walk", "quick")
WHYS = ("off", "broken", "stop")
_KINDS = ("router", "fixed", "phone")      # a "light" is somebody else's and never here
_NOBODY = "A device"
_writing = threading.Lock()                # the days are written by one thread at a time


def valid_id(text: Any) -> bool:
    """Is this the id of a saved stretch, and nothing that leads somewhere else?"""
    return isinstance(text, str) and _ID.fullmatch(text) is not None


def new_id(now: float) -> str:
    return f"{time.strftime('%Y%m%d-%H%M%S', time.localtime(now))}-{secrets.token_hex(2)}"


def folder(config) -> Path:
    return files.folder(config) / "radar"


def day_of(at: float) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(at))


def _ends(day: str) -> float:
    """When this local day is over."""
    y, m, d = map(int, day.split("-"))
    return time.mktime((y, m, d + 1, 0, 0, 0, 0, 0, -1))


def _path(config, day: str) -> Path:
    return folder(config) / f"day-{day}.jsonl"


def days(config) -> List[Tuple[str, Path, int]]:
    """``(day, file, bytes)``, the oldest first."""
    out = []
    try:
        names = os.listdir(folder(config))
    except OSError:
        return []
    for name in names:
        day, path = _DAY_FILE.fullmatch(name), folder(config) / name
        try:
            st = os.lstat(path) if day else None
        except OSError:                                # deleted a moment ago
            continue
        if st and stat.S_ISREG(st.st_mode):
            out.append((day[1], path, st.st_size))
    return sorted(out)


# --------------------------------------------------------------------------- which rooms were lit
# In here the rooms of a second are a tuple of ids: the named one first, "" for none, then the others that were
# lit; () when no room was. On the card they are signs.
def _signs(rooms: Iterable[Sequence[str]]) -> Dict[str, Any]:
    """``in``, ``who`` and ``also`` of some seconds on end. Of more than thirty-six rooms only the first are
    noted: there are no more signs."""
    rooms = list(rooms)
    of = list(dict.fromkeys(r for second in rooms for r in second if r))[:len(_SIGNS)]
    sign = dict(zip(of, _SIGNS))
    who = "".join(sign.get(second[0], HOLE) if second else HOLE for second in rooms)
    also = "".join("".join(sign.get(r, HOLE) for r in second[1:LIT]).ljust(_OTHERS, HOLE) for second in rooms)
    return {"in": of, "who": who.rstrip(HOLE), "also": also.rstrip(HOLE)}


def lit(got: Mapping[str, Any], seconds: int) -> Optional[List[Tuple[str, ...]]]:
    """The rooms of each second of a line, or of a part of a stretch. None when it does not say anything of
    them. A room that makes no sense is none."""
    if not isinstance(got.get("in"), list):
        return None
    room = {sign: r for sign, r in zip(_SIGNS, got["in"]) if room_book.is_id(r)}
    who, also = (got[k] if isinstance(got.get(k), str) else "" for k in ("who", "also"))
    out: List[Tuple[str, ...]] = []
    for i in range(min(seconds, max(len(who), math.ceil(len(also) / _OTHERS)))):
        named = room.get(who[i:i + 1], "")
        others = [room[c] for c in also[_OTHERS * i:_OTHERS * (i + 1)] if c in room]
        out.append((named, *others) if named or others else ())
    return out + [()] * (seconds - len(out))


def _moved(rows: Iterable[Sequence[Any]]) -> bool:
    return any(row[0] in _MOVES for row in rows)


# --------------------------------------------------------------------------- writing the days
def rows_line(at: int, run: str, keys: Sequence[str], rows: Sequence[list],
              rooms: Optional[Sequence[Sequence[str]]] = None) -> Dict[str, Any]:
    """Some seconds on end as one line. ``rooms``: which ones were lit in each second; None: nobody has looked."""
    n = Counter(r[0] for r in rows)
    packed = zlib.compress(files.dumps(rows), 9)
    return {"k": "rows", "at": at, "run": run, "n": len(rows), "keys": list(keys),
            "z": base64.b64encode(packed).decode("ascii"),
            **(_signs(rooms) if rooms is not None and n["m"] + n[MUCH] else {}),
            "sum": {**{s: n[s] for s in "smMp"}, "o": n["b"] + n["u"] + n[HOLE]}}


def append(config, lines: Sequence[Mapping[str, Any]], wait: float = 0.0) -> Optional[Set[Path]]:
    """Write these lines, each into its day, and return the files; :func:`sync` puts them on the
    card. None when a file is being written again just now: later. ``OSError`` when it is not
    possible; then nothing of the day in question was written."""
    by_day: Dict[str, bytes] = {}
    for line in lines:
        day = day_of(line["at"])
        by_day[day] = by_day.get(day, b"") + files.dumps(line) + b"\n"
    if not _writing.acquire(timeout=wait):
        return None
    try:
        make_folder(folder(config))
        for day, raw in by_day.items():
            _grow(_path(config, day), raw)
    finally:
        _writing.release()
    return {_path(config, day) for day in by_day}


def _grow(path: Path, raw: bytes) -> None:
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        size = os.fstat(fd).st_size
        if not size:
            to_folder_owner(fd, path.parent)
        elif os.pread(fd, 1, size - 1) != b"\n":       # a power cut in the middle of a line
            raw = b"\n" + raw
        try:
            if os.write(fd, raw) != len(raw):
                raise OSError(errno.ENOSPC, "no room on the card")
        except OSError:
            os.ftruncate(fd, size)                     # no half line stays
            raise
    finally:
        os.close(fd)


def sync(paths: Set[Path]) -> None:
    """Wait until these files are on the card. Slow: a job for a worker."""
    for path in paths:
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:                      # deleted meanwhile
            continue
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    _sync_folder(paths)


def _sync_folder(paths: Iterable[Path]) -> None:
    """New names are on the card only when their folder is, too."""
    for place in {path.parent for path in paths}:
        fd = os.open(place, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _replace(path: Path, lines: Sequence[bytes]) -> None:
    """The file with these lines, in one step. Without any it goes."""
    if not lines:
        files.unlink(path)
        return
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(3)}.tmp")
    try:
        with os.fdopen(new_file(tmp), "wb") as fh:
            fh.write(b"\n".join(lines) + b"\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        files.unlink(tmp)
        raise
    _sync_folder([path])


def shift(config, run: str, by: Sequence[int]) -> None:
    """The time of day was set, once or several times (``by``: seconds each): give all lines of
    this run the time that is right now. ``OSError`` when that is not possible; what is not done
    then is done by :func:`mend`. Slow: a job for a worker.

    A line that was moved says how often the clock had been set by then (``g``) and which time it
    had before (``was``). So after a power cut everybody can tell what is there twice."""
    note = folder(config) / "moving.json"
    with _writing:
        if not days(config):
            return
        files.write_json(note, {"v": VERSION, "run": run, "by": list(by)}, durable=True)
        _shift(config, run, list(by))
        files.unlink(note)


def _shift(config, run: str, by: List[int]) -> None:
    ours, there, moved = f'"run":"{run}"'.encode(), {}, set()
    for day, path, _ in days(config):
        raw = _raw(path)
        if any(ours in line for line in raw):
            there[day] = [(line, _parse(line) if ours in line else None) for line in raw]
            moved |= {(got["k"], got["was"], got.get("g")) for _, got in there[day]
                      if got and got.get("run") == run and "was" in got}

    def new(got: Optional[dict]) -> Optional[Tuple[str, Optional[bytes]]]:
        """``(day, line)`` of an old line; the line is None when its new one is there already."""
        done = whole(got.get("g", 0), 0, len(by)) if got and got.get("run") == run else None
        at = _time(got.get("at")) if done is not None else None
        if at is None or done == len(by):
            return None
        later = _time(at + sum(by[done:]))
        if later is None:
            return None
        if any((got["k"], at, g) in moved for g in range(done + 1, len(by) + 1)):
            return day_of(later), None
        return day_of(later), files.dumps({**got, "at": later, "g": len(by), "was": at})
    whole_new: Dict[str, List[bytes]] = {}             # what each day has in the end ...
    first: Dict[str, List[bytes]] = {}                 # ... and before the old lines go
    for day, lines in there.items():
        for raw, got in lines:
            to = new(got)
            if to is None or to[0] != day:
                first.setdefault(day, []).append(raw)
            if to is None:
                whole_new.setdefault(day, []).append(raw)
            elif to[1] is not None:
                for days_ in (first, whole_new):
                    days_.setdefault(to[0], []).append(to[1])
    for day in first.keys() - there.keys():            # a day that has none of this run yet
        kept = _raw(_path(config, day))
        first[day], whole_new[day] = kept + first[day], kept + whole_new[day]
    for day in sorted(first):
        if day in there and first[day] == [raw for raw, _ in there[day]]:
            continue
        _replace(_path(config, day), first[day])
    for day in sorted(first.keys() | there.keys()):
        if whole_new.get(day, []) != first.get(day, []):
            _replace(_path(config, day), whole_new.get(day, []))


def mend(config) -> None:
    """Only at the start: put right what a power cut has left behind. ``OSError`` when the clock
    was being set just then and the card cannot be written now."""
    there = set(_ids(config))
    for place in (folder(config), folder(config) / "saved"):
        try:
            names = os.listdir(place)
        except OSError:
            continue
        for name in names:
            id_, _, what = name.partition(".")
            if name.startswith(".") and name.endswith(".tmp") \
                    or valid_id(id_) and what == "about.json" and id_ not in there:
                files.unlink(place / name)
    note = files.read_json(folder(config) / "moving.json")
    note = note if isinstance(note, dict) else {}
    run, by = note.get("run"), note.get("by")
    if note.get("v") == VERSION and isinstance(run, str) and _RUN.fullmatch(run) \
            and isinstance(by, list) and all(type(s) is int and abs(s) < _LATEST for s in by):
        shift(config, run, by)
    files.unlink(folder(config) / "moving.json")


def tidy(config, keep: int, now: Optional[float] = None, since: Optional[float] = None) -> None:
    """Delete the days that ended more than ``keep`` days ago, but nothing from ``since`` on:
    somebody wants to save that."""
    now = time.time() if now is None else now
    until = min(now - keep * DAY if keep > 0 else math.inf, math.inf if since is None else since)
    with _writing:
        for day, path, _ in days(config):
            if _ends(day) <= until:
                files.unlink(path)


def forget(config) -> None:
    """Delete all days, but nothing that was saved."""
    with _writing:
        for _, path, _ in days(config):
            files.unlink(path)


# --------------------------------------------------------------------------- reading the days
def _raw(path: Path) -> List[bytes]:
    try:
        with open(path, "rb") as fh:
            return [line for line in fh.read(_FILE_MAX).split(b"\n") if line]
    except OSError:
        return []


def _parse(line: bytes) -> Optional[dict]:
    try:
        got = json.loads(line)
    except (ValueError, RecursionError):
        return None
    return got if isinstance(got, dict) and isinstance(got.get("k"), str) \
        and isinstance(got.get("run"), str) and _RUN.fullmatch(got["run"]) else None


def _time(value: Any) -> Optional[float]:
    at = files.number(value)
    return at if at is not None and 0 <= at < _LATEST else None


@dataclass
class _Noted:
    """What the days say of a stretch of time."""
    ons: List[dict] = field(default_factory=list)      # also those that only say "it goes on"
    offs: List[dict] = field(default_factory=list)
    maps: Dict[str, List[Tuple[float, List[dict]]]] = field(default_factory=dict)      # by run
    events: List[dict] = field(default_factory=list)   # the oldest first
    # The lines of seconds in their order, still packed: first second, how many, the line.
    rows: List[Tuple[int, int, bytes]] = field(default_factory=list)
    bonds: device_bonds.Bonds = field(default_factory=device_bonds.Bonds)      # what is one device today ...
    book: room_book.Book = field(default_factory=room_book.Book)               # ... and the rooms of today

    def net(self, run: str) -> str:
        """Behind which router this run was."""
        return next((on["net"] for on in self.ons if on["run"] == run), "")

    def home(self, run: str) -> str:
        """In which home it was, "" when nobody knows it."""
        home = self.book.home_of(self.net(run))
        return home.id if home else ""

    def room(self, event: Mapping[str, Any]) -> str:
        """The id of the room of an event. One of before rooms had ids has only a word: then the room that this word
        means there, "" when nobody knows it."""
        home = self.home(event["run"]) if event["room"] and not event["in"] else ""
        meant = self.book.meant(event["room"], home) if home else None
        return meant.id if meant else event["in"]

    def device(self, point: Mapping[str, Any]) -> str:
        """Which device this line is."""
        return self.bonds.lead(point["id"]) if point.get("id") else point["key"]

    def points(self, run: str, at: float) -> List[dict]:
        """The devices as they stood then; before the first picture as on that one."""
        maps = self.maps.get(run)
        if not maps:
            return []
        return maps[max(0, bisect_right([m[0] for m in maps], at) - 1)][1]

    def seconds(self) -> Iterator[Tuple[str, int, List[str], List[list], Optional[List[Tuple[str, ...]]]]]:
        """``(run, first second, keys, rows, rooms)`` of one line after the other, checked. ``rooms``: see
        :func:`lit`."""
        for at, n, raw in self.rows:
            line = _parse(raw)
            if line:
                keys = _keys(line.get("keys"))
                rows = _sound(_unpacked(line)[:n], keys)
                yield line["run"], at, keys, rows, lit(line, len(rows))


def _noted(config, start: float, end: float, rows: bool = True) -> _Noted:
    """``rows`` False: without the seconds, which are nearly all of a file."""
    out = _Noted(bonds=device_bonds.load(config), book=room_book.load(config))
    events: Dict[Tuple[str, float], dict] = {}
    first, last = day_of(max(0.0, start - DAY)), day_of(min(_LATEST, max(0.0, end)))
    for day, path, _ in days(config):
        if not first <= day <= last:                   # the day before: a movement may have begun
            continue                                   # then, and a picture may be of then
        for raw in _raw(path):
            head = _ROWS.match(raw)
            if head:
                at, n = int(head[1]), int(head[2])
                if rows and n <= _ROWS_MAX and at < min(end, _LATEST) and at + n > start:
                    out.rows.append((at, n, raw))
                continue
            got = _parse(raw)
            at = _time(got.get("at")) if got else None
            if at is None:
                continue
            kind, run = got["k"], got["run"]
            if kind == "event":
                event = _event(got)
                if event:
                    events[run, at] = {**event, "run": run}
            elif kind == "map":
                out.maps.setdefault(run, []).append((at, _points(got.get("points"))))
            elif kind == "on":
                out.ons.append({"at": at, "run": run, "more": got.get("more") is True,
                                "net": protocol.text(got.get("net"), 40),
                                "wifi": protocol.text(got.get("wifi"))})
            elif kind == "off":
                why = got.get("why")
                out.offs.append({"at": at, "run": run, "why": why if why in WHYS else ""})
    for maps in out.maps.values():
        maps.sort(key=lambda m: m[0])
    out.ons.sort(key=lambda x: x["at"])
    out.offs.sort(key=lambda x: x["at"])
    out.rows.sort(key=lambda x: x[0])
    out.events = sorted((e for e in events.values() if e["at"] < end
                         and e["at"] + e["lasts"] > start), key=lambda e: e["at"])
    return out


def _keys(value: Any) -> List[str]:
    keys = value[:300] if isinstance(value, list) else []
    return keys if all(isinstance(k, str) and _KEY.fullmatch(k) for k in keys) \
        and len(set(keys)) == len(keys) else []


def _name(value: Any) -> str:
    """What a device is called, without an address: some are called after theirs."""
    return protocol.text(_ADDRESS.sub(" ", protocol.text(value, 80)), 60) or _NOBODY


def _points(value: Any) -> List[dict]:
    """Devices on the picture. ``id`` is only there in the days."""
    out: Dict[str, dict] = {}
    for p in value[:300] if isinstance(value, list) else ():
        if not isinstance(p, dict) or p.get("kind") not in _KINDS or not _keys([p.get("key")]):
            continue
        x, y = (files.number(p.get(k)) for k in "xy")
        if x is None or y is None or max(abs(x), abs(y)) > 2:
            continue
        out[p["key"]] = {"key": p["key"], "name": _name(p.get("name")), "kind": p["kind"],
                         "x": x, "y": y, "known": p.get("known") is True,
                         "ring": whole(p.get("ring"), 1, 3) or 3,
                         "band": "5" if p.get("band") == "5" else "2.4",     # old days: 2.4 only
                         "id": protocol.text(p.get("id"), 80),
                         **({"one": p["one"]} if _keys([p.get("one")]) else {})}       # of a saved stretch
    return list(out.values())


def _public(points: Sequence[dict], device: Callable[[dict], str] = lambda p: p["key"]) -> List[dict]:
    """Without the addresses. ``device``: which one a line is; lines that are one get ``one``, the key under which
    the page has that device: ``router``, else the oldest of them."""
    of: Dict[str, List[str]] = {}
    for p in points:
        of.setdefault(device(p), []).append(p["key"])
    one = {k: min(keys, key=lambda x: (x != "router", len(x), x))
           for keys in of.values() if len(keys) > 1 for k in keys}
    return [{**{k: v for k, v in p.items() if k != "id"}, **({"one": one[p["key"]]} if p["key"] in one else {})}
            for p in points]


def _event(got: Mapping[str, Any]) -> Optional[dict]:
    at, lasts = whole(got.get("at"), 0, _LATEST), whole(got.get("lasts"), 1, 400 * DAY)
    lines = got.get("lines")
    if at is None or lasts is None:
        return None
    return {"at": at, "lasts": lasts, "much": got.get("much") is True,
            "speed": got.get("speed") if got.get("speed") in SPEEDS else None,
            "lines": _keys(lines[:LINES] if isinstance(lines, list) else None),
            "room": protocol.text(got.get("room"), WORDS_MAX),             # the word of then, or several ...
            "in": got["in"] if room_book.is_id(got.get("in")) else "",     # ... and the room itself
            "on": got.get("on") is True}


def _unpacked(line: Mapping[str, Any]) -> List[Any]:
    """The seconds of a line; [] when they cannot be read."""
    try:
        packed = base64.b64decode(line.get("z") or "", validate=True)
        rows = json.loads(zlib.decompressobj().decompress(packed, _ROWS_BYTES))
    except (TypeError, ValueError, binascii.Error, zlib.error, RecursionError):
        return []
    return rows if isinstance(rows, list) else []


def _state(row: Any) -> str:
    """The letter of a second, whatever was read."""
    state = row[0] if isinstance(row, list) and row else HOLE
    return state if isinstance(state, str) and state in STATES else HOLE


def _spot(cloud: Any) -> bool:
    return isinstance(cloud, list) and len(cloud) == 6 and all(
        abs(files.number(v, 1000)) <= 400 for v in cloud)


def _sound(rows: Sequence[Any], keys: Sequence[str]) -> List[list]:
    """The same seconds; one that cannot be true is one that nobody told."""
    most, known, out = len(keys), frozenset(keys), []
    for row in rows:
        state = _state(row)
        letters = row[1] if state != HOLE and len(row) in (2, 5) else None
        if not isinstance(letters, str) or len(letters) > most or not _LETTERS.fullmatch(letters):
            out.append([HOLE, ""])
        elif len(row) == 2:
            out.append(row)
        else:
            clouds, speed, still = row[2:]
            out.append([state, letters,
                        [c for c in clouds[:20] if _spot(c)] if isinstance(clouds, list) else [],
                        speed if speed in SPEEDS else None, _some(still, known)])
    return out


def _some(value: Any, known: FrozenSet[str]) -> List[str]:
    return [k for k in value[:20] if isinstance(k, str) and k in known] \
        if isinstance(value, list) else []


def noted(config, start: float, end: float) -> bool:
    """Was anything measured in this time? Quick: it stops at the first line that says so."""
    for day, path, _ in reversed(days(config)):
        if not day_of(max(0.0, start - _ROWS_MAX)) <= day <= day_of(max(0.0, end)):
            continue
        for raw in reversed(_raw(path)):
            head = _ROWS.match(raw)
            if head and int(head[1]) < end and int(head[1]) + int(head[2]) > start:
                n = _sums(raw)
                if n and n[0] + n[1] + n[2]:
                    return True
    return False


def kept(config) -> Dict[str, Any]:
    """``since`` and ``until``: the first and the last second of all days (None: there is none);
    ``bytes``: how much room they take."""
    there = days(config)

    def edge(days_: Iterable[Tuple[str, Path, int]], pick: Callable) -> Optional[int]:
        for _, path, _ in days_:
            heads = [h for h in map(_ROWS.match, _raw(path)) if h]
            if heads:
                return pick(heads)
        return None
    return {"since": edge(there, lambda heads: min(int(h[1]) for h in heads)),
            "until": edge(reversed(there), lambda heads: max(int(h[1]) + int(h[2])
                                                             for h in heads)),
            "bytes": sum(size for *_, size in there)}


def _sums(raw: bytes) -> Optional[Tuple[int, ...]]:
    """How many seconds of a line were still, moving, moving much, paused, and not judged. None
    when the line is not whole, or when that is not as many as it has."""
    head, n = _ROWS.match(raw), _SUM.fullmatch(raw, max(0, raw.rfind(b'"sum"')))
    sums = tuple(map(int, n.groups())) if n and raw.count(b'"k":') == 1 else ()
    return sums if head and sums and sum(sums) == int(head[2]) else None


# --------------------------------------------------------------------------- looking back
def overview(config, start: float, end: float, slots: int) -> Dict[str, Any]:
    """One letter for each piece of this time. "-": nothing was noted; "p": paused or not judged
    for more than half of what was noted; "s": still; else in how much of the judged seconds
    something moved: a (up to one ninth) to i, or A to I when some of it was much."""
    start, end = int(start), max(int(start) + 1, math.ceil(end))
    slots = max(1, min(slots, end - start))
    wide = (end - start) / slots
    count = [[0, 0, 0, 0] for _ in range(slots)]       # still, moving, much, not judged
    done = start
    for at, n, raw in _noted(config, start, end).rows:
        a, b = max(at, done), min(at + n, end)
        if a >= b:
            continue
        done = b
        here, sums = int((a - start) / wide), _sums(raw)
        if sums and b - a == n and int((b - 1 - start) / wide) == here:
            for i, value in enumerate((*sums[:3], sums[3] + sums[4])):
                count[here][i] += value
            continue
        states = "".join(map(_state, _unpacked(_parse(raw) or {})))[a - at:b - at]
        while states:
            here = int((a - start) / wide)
            size = max(1, math.ceil(start + (here + 1) * wide - a))
            piece, states, a = states[:size], states[size:], a + size
            slot, seen = count[here], len(piece) - piece.count(HOLE)
            told = [piece.count(s) for s in ("s", "m", MUCH)]
            for i, value in enumerate((*told, seen - sum(told))):
                slot[i] += value
    ends = kept(config)
    return {"from": start, "to": end, "slot": round(wide, 3), "since": ends["since"],
            "until": ends["until"], "slots": "".join(_slot(*c) for c in count)}


def _slot(still: int, moving: int, much: int, other: int) -> str:
    judged = still + moving + much
    if not judged + other:
        return HOLE
    if 2 * other > judged + other:
        return "p"
    if judged == still:
        return "s"
    step = "abcdefghi"[math.ceil(SHARES * (moving + much) / judged) - 1]
    return step.upper() if much else step


def _named(noted_: _Noted, event: dict) -> Dict[str, Any]:
    """An event with the names that its devices had when it ended, each device once, and with the room as it is
    called today."""
    points = {p["key"]: p for p in noted_.points(event["run"], event["at"] + event["lasts"])}
    lines: Dict[str, str] = {}
    for k in event["lines"]:
        if k in points:
            lines.setdefault(noted_.device(points[k]), k)
    room = noted_.room(event)
    return {"at": event["at"], "lasts": event["lasts"], "much": event["much"],
            "speed": event["speed"], "lines": [points[k]["name"] for k in lines.values()],
            "room": noted_.book.name(room, event["room"]), "in": noted_.book.now(room) or room, "on": event["on"],
            "keys": list(lines.values())}


def events(config, start: float, end: float, now: Optional[float] = None) -> List[Dict[str, Any]]:
    """What happened in this time, the oldest first, with the names that the devices had then."""
    now = time.time() if now is None else now
    got = _noted(config, start, end, rows=False)
    over = {off["run"] for off in got.offs}
    out = []
    for event in got.events:
        said = _named(got, event)
        del said["keys"]
        said["on"] = event["on"] and event["run"] not in over \
            and abs(now - event["at"] - event["lasts"]) < _ONGOING     # else the power went
        out.append(said)
    return out


def recent(config, net: str, now: float) -> Dict[str, Any]:
    """The last ten minutes and what happened in the last day in the network of this router, for a
    radar that goes on after a restart. Every run gives its devices new keys: here all are those of
    the newest run, and ``ids`` says whose they are. A second in which something moved has a sixth value
    where rooms were noted: the ids of those that were lit, the named one first, "" for none. {} when
    there is nothing."""
    got = _noted(config, now - KEPT, now + 1)
    day = _noted(config, now - DAY, now + 1, rows=False)
    here = {on["run"] for on in day.ons if net and on["net"] == net}
    lines = [line for line in got.seconds() if line[0] in here]
    events_ = [e for e in day.events if e["run"] in here][-EVENTS:]
    keys = _OneKeys(day.maps)
    for run, _, its, *_ in reversed(lines):            # the newest run keeps its keys
        for key in its:
            keys.of(run, key)
    rows: List[Tuple[int, list]] = []
    for run, first, its, seconds, rooms in lines:
        names = [keys.of(run, k) for k in its]
        for i, row in enumerate(seconds):
            at = first + i
            if at < now - KEPT or rows and at <= rows[-1][0]:
                continue
            told = dict(zip(names, row[1]))
            more = row[2:4] + [[keys.of(run, k) for k in row[4]]] if len(row) > 2 else []
            if rooms is not None and row[0] in _MOVES:
                more = [*(more or ([], None, [])), list(rooms[i] or ("",))]
            rows.append((at, [row[0], "".join(told.get(k, HOLE) for k in keys.all).rstrip(HOLE),
                              *more]))
    out = [{**{k: e[k] for k in ("at", "lasts", "much", "speed", "room")}, "in": day.room(e),
            "lines": [keys.of(e["run"], k) for k in e["lines"]]} for e in events_]
    return {"rows": rows, "keys": keys.all, "events": out, "ids": keys.ids} if rows or out else {}


class _OneKeys:
    """The devices of several runs under one key each."""

    def __init__(self, maps: Mapping[str, List[Tuple[float, List[dict]]]]) -> None:
        self._ids = {(run, p["key"]): p["id"] for run, all_ in maps.items()
                     for _, points in all_ for p in points if p["id"]}
        self._known: Dict[Tuple[str, str], str] = {}
        self.all: List[str] = []
        self.ids: Dict[str, str] = {}                  # key -> address

    def of(self, run: str, key: str) -> str:
        if (run, key) not in self._known:
            id_ = self._ids.get((run, key), "")
            same = next((k for k, other in self.ids.items() if id_ and other == id_), None)
            if same is None:
                same = key if key not in self.all else f"x{len(self.all)}"
                self.all.append(same)
                if id_:
                    self.ids[same] = id_
            self._known[run, key] = same
        return self._known[run, key]


# --------------------------------------------------------------------------- a stretch of time
def collect(config, start: float, end: float) -> Dict[str, Any]:
    """Everything that was noted in this time, as it is saved: see ``checked`` for the parts. The
    seconds of a part follow one another without a hole; a new one begins when the devices on the
    picture change or after some seconds without a word. No device's address is in it, and nothing of
    the plan of the home. ``rooms``: what the rooms are called now, for the day when nobody knows them
    any more."""
    start, end = int(start), math.ceil(end)
    got = _noted(config, start, end)
    pieces_: List[_Piece] = []
    holes: List[Tuple[int, int, bool]] = []            # from, to, did another run begin?
    done, run = start, ""
    for its, first, keys, rows, rooms in got.seconds():
        cuts = [first, *(math.ceil(at) for at, _ in got.maps.get(its, ())
                         if first < at < first + len(rows)), first + len(rows)]
        for a, b in zip(cuts, cuts[1:]):
            a, b = max(a, done), min(b, end)
            if a >= b:
                continue
            if run and a - done > GAP:
                holes.append((done, a, its != run))
            its_rows, its_rooms = (x and x[a - first:b - first] for x in (rows, rooms))
            piece = _Piece(a, got.home(its), keys, _public(got.points(its, a), got.device), its_rows,
                           its_rooms or [()] * len(its_rows), rooms is not None if _moved(its_rows) else None)
            if not (pieces_ and pieces_[-1].takes(piece)):
                pieces_.append(piece)
            done, run = b, its
    parts = [x.part() for x in pieces_]
    events_ = [_inside(_named(got, e), start, end) for e in got.events]
    used = dict.fromkeys(filter(None, [*(r for part in parts for r in part.get("in", ())),
                                       *(e["in"] for e in events_)]))
    wifi = [on["wifi"] for on in got.ons if on["at"] < end and on["wifi"]]
    return {"v": VERSION, "id": "", "name": "", "from": start, "to": end, "made": 0,
            "zone": time.localtime(start).tm_gmtoff, "wifi": wifi[-1] if wifi else "",
            "rooms": {r: name for r in used if (name := got.book.name(r))},
            "parts": parts, "events": events_,
            "marks": _marks(got, holes, start, end, done), "sum": _total(parts)}


@dataclass
class _Piece:
    """Seconds that follow one another, with the same devices on the picture."""
    at: int
    home: str
    keys: List[str]
    points: List[dict]
    rows: List[list]
    rooms: List[Tuple[str, ...]]           # of each second
    noted: Optional[bool]                  # False: something moved before rooms were noted. None: nothing moved, so
    #                                        nothing is said about rooms
    of: Set[str] = field(init=False)       # all rooms that are in it

    def __post_init__(self) -> None:
        self.of = {r for second in self.rooms for r in second if r}

    def takes(self, x: "_Piece") -> bool:
        """The seconds of ``x`` come behind these, if they belong to them."""
        missing = x.at - self.at - len(self.rows)
        if (self.home, self.keys, self.points) != (x.home, x.keys, x.points) or missing > GAP \
                or None not in (self.noted, x.noted) and self.noted != x.noted or len(self.of | x.of) > len(_SIGNS):
            return False
        self.rows += [[HOLE, ""] for _ in range(missing)] + x.rows
        self.rooms += [()] * missing + x.rooms
        self.of |= x.of
        self.noted = x.noted if self.noted is None else self.noted
        return True

    def part(self) -> Dict[str, Any]:
        return {"at": self.at, "home": self.home, "keys": self.keys, "points": self.points,
                **(_signs(self.rooms) if self.noted else {}), "rows": self.rows}


def cut(part: Mapping[str, Any], a: int, b: int) -> Dict[str, Any]:
    """Only these seconds of a part, counted from its first one."""
    a, b = max(0, a), max(0, b)
    signs = {"who": part["who"][a:b].rstrip(HOLE), "also": part["also"][_OTHERS * a:_OTHERS * b].rstrip(HOLE)} \
        if "in" in part else {}
    return {**part, "at": part["at"] + a, "rows": part["rows"][a:b], **signs}


def as_today(part: Mapping[str, Any], book: room_book.Book) -> Mapping[str, Any]:
    """A part with the ids that its rooms have today: one that was joined to another is that one."""
    now = {r: book.now(r) or r for r in part.get("in", ())}
    if all(r == to for r, to in now.items()):
        return part
    return {**part, **_signs(as_now(rooms, lambda r: now.get(r, r)) if rooms else ()
                             for rooms in lit(part, len(part["rows"])) or ())}


def by_room(config, start: int, step: int, n: int) -> Tuple[List[Optional[float]], Dict[str, List[Optional[float]]]]:
    """``n`` pieces of ``step`` seconds in the home of now. First: in which part of each one something moved; None:
    nothing was measured in it. Then for each room that was named: in which part it was."""
    end, done = start + n * step, start
    got = _noted(config, start, end)
    here = {on["run"] for on in got.ons if on["net"] and (
        on["net"] == got.book.net or got.home(on["run"]) == got.book.here != "")}
    measured, moved, named = [0] * n, [0] * n, {}
    for run, first, _, rows, rooms in got.seconds():
        for i, row in enumerate(rows):
            at = first + i
            if run not in here or not done <= at < end:
                continue
            done, k = at + 1, (at - start) // step
            measured[k] += row[0] in ("s", *_MOVES)
            if row[0] in _MOVES:
                moved[k] += 1
                room = as_now(rooms[i], lambda r: got.book.now(r) or r)[0] if rooms else ""
                if room:
                    named.setdefault(room, [0] * n)[k] += 1

    def shares(counts: List[int]) -> List[Optional[float]]:
        return [round(c / step, 3) if m else None for c, m in zip(counts, measured)]
    return shares(moved), {room: shares(counts) for room, counts in named.items()}


def _inside(event: Dict[str, Any], start: int, end: int) -> Dict[str, Any]:
    at = max(start, event["at"])
    return {**event, "at": at, "on": False,
            "lasts": max(1, min(end, event["at"] + event["lasts"]) - at)}


def _marks(got: _Noted, holes: Sequence[Tuple[int, int, bool]], start: int, end: int,
           done: int) -> List[Dict[str, Any]]:
    """When the radar was switched on and off, and when nothing was noted without anybody having
    switched it off."""
    marks = {(int(on["at"]), "on"): {"at": int(on["at"]), "what": "on", "why": "", "lasts": 0}
             for on in got.ons if start <= on["at"] < end and not on["more"]}
    for off in got.offs:
        if start <= off["at"] < end:
            at = int(off["at"])
            back = next((b for _, b, _ in holes if b > at), end if at >= done - GAP else at)
            marks[at, "off"] = {"at": at, "what": "off", "why": off["why"], "lasts": back - at}
    for a, b, other in holes:
        if not any(a - GAP <= off["at"] < b for off in got.offs):
            marks[a, "hole"] = {"at": a, "what": "hole", "why": "restart" if other else "",
                                "lasts": b - a}
    return sorted(marks.values(), key=lambda m: m["at"])


def _total(parts: Sequence[Mapping[str, Any]]) -> Dict[str, int]:
    n = Counter(row[0] for part in parts for row in part["rows"])
    moving = n["m"] + n[MUCH]
    return {"measured": n["s"] + moving, "still": n["s"], "moving": moving, "much": n[MUCH],
            "paused": n["p"]}


def pieces(contents: Mapping[str, Any]) -> Iterator[bytes]:
    """The contents as JSON, a little at a time: a day in one go would hold up the whole program,
    and with it the radar, for a second."""
    head = files.dumps({k: v for k, v in contents.items() if k != "parts"})
    yield head[:-1] + b',"parts":['
    for i, part in enumerate(contents["parts"]):
        yield (b"," if i else b"") + files.dumps(
            {k: v for k, v in part.items() if k != "rows"})[:-1] + b',"rows":['
        rows = part["rows"]
        for at in range(0, len(rows), _AT_ONCE):
            yield (b"," if at else b"") + files.dumps(rows[at:at + _AT_ONCE])[1:-1]
        yield b"]}"
    yield b"]}"


# --------------------------------------------------------------------------- what was saved
def _file(config, id_: str, what: str) -> Path:
    if not valid_id(id_):
        raise ValueError("not a saved record")
    return folder(config) / "saved" / f"{id_}.{what}"


def save(config, id_: str, contents: Mapping[str, Any]) -> int:
    """Write it down for good, and return its size in bytes. ``OSError`` when that is not possible;
    then nothing of it is left. Slow: a job for a worker."""
    path = _file(config, id_, "json.gz")
    contents = {**contents, "id": id_}
    make_folder(path.parent)
    tmp, size = path.with_name(f".{path.name}.{secrets.token_hex(3)}.tmp"), 0
    fd = new_file(tmp)
    try:
        with os.fdopen(fd, "wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", compresslevel=6, fileobj=raw,
                               mtime=0) as fh:
                for piece in pieces(contents):
                    size += len(piece)
                    if size > UNPACKED_MAX:
                        raise OSError(errno.EFBIG, "too much for one record")
                    fh.write(piece)
            raw.flush()
            os.fsync(raw.fileno())
        os.replace(tmp, path)
        files.write_json(_file(config, id_, "about.json"), _short(contents), durable=True)
        return os.stat(path).st_size
    except BaseException:
        files.unlink(tmp)
        files.unlink(path)
        raise


def _short(contents: Mapping[str, Any]) -> Dict[str, Any]:
    return {"v": VERSION, **{k: contents[k] for k in ("name", "from", "to", "made")},
            "events": len(contents["events"]), "measured": contents["sum"]["measured"],
            "moving": contents["sum"]["moving"]}


def _ids(config) -> List[str]:
    """The newest first."""
    try:
        names = os.listdir(folder(config) / "saved")
    except OSError:
        return []
    return sorted((n[:-8] for n in names if n.endswith(".json.gz") and valid_id(n[:-8])),
                  reverse=True)


def saved(config) -> List[Dict[str, Any]]:
    """What was saved, the newest first, as the view shows it."""
    return list(filter(None, (shown(config, id_) for id_ in _ids(config)[:2 * MOST])))


def shown(config, id_: str) -> Optional[Dict[str, Any]]:
    """One line of that list, None when there is no such record. One that cannot be read is there
    too, with nothing in it: somebody may want to delete it."""
    try:
        size = os.stat(_file(config, id_, "json.gz")).st_size
    except (OSError, ValueError):
        return None
    about = _about(config, id_)
    return {"id": id_, **{k: about[k] for k in ("name", "from", "to", "events", "measured",
                                                "moving")}, "bytes": size}


def _about(config, id_: str) -> Dict[str, Any]:
    """From the small file. When it is lost or damaged, from the big one."""
    got = files.read_json(_file(config, id_, "about.json"), limit=20_000)
    if not isinstance(got, dict) or got.get("v") != VERSION:
        big = checked(_opened(_file(config, id_, "json.gz")), id_)
        got = _short(big) if big else {}
    try:
        made = time.mktime(time.strptime(id_[:15], "%Y%m%d-%H%M%S"))
    except (ValueError, OverflowError):
        made = 0.0
    start = _time(got.get("from"))
    start = int(made if start is None else start)
    end = _time(got.get("to"))
    return {"name": protocol.text(got.get("name"), NAME_MAX), "from": start,
            "to": max(start, int(start if end is None else end)),
            "made": _time(got.get("made")) or made,
            **{k: whole(got.get(k), 0, 10 ** 6) or 0 for k in ("events", "measured", "moving")}}


def rename(config, id_: Any, name: Any) -> bool:
    """False when there is no such record. ``OSError`` when it cannot be written. The engine calls
    this, so it does not wait for the card: a power cut right now costs the new name."""
    if not valid_id(id_) or not _file(config, id_, "json.gz").is_file():
        return False
    about = {**_about(config, id_), "v": VERSION, "name": protocol.text(name, NAME_MAX)}
    files.write_json(_file(config, id_, "about.json"), about)
    return True


def delete(config, id_: Any) -> bool:
    """False when it is still there, or never was."""
    if not valid_id(id_):
        return False
    gone = files.unlink(_file(config, id_, "json.gz"))
    if gone:
        files.unlink(_file(config, id_, "about.json"))
    return gone


_last: Tuple[Any, Optional[Dict[str, Any]]] = (None, None)     # a file as it was, its contents
_loading = threading.Lock()


def load(config, id_: Any) -> Optional[Dict[str, Any]]:
    """The contents of a record, checked from end to end, with the name it has now. None when there
    is none, or when it cannot be read. Do not change them: the one that was read last stays in
    memory, because its page asks for one hour after the other and a day takes a second to read."""
    global _last
    if not valid_id(id_):
        return None
    path = _file(config, id_, "json.gz")
    with _loading:
        try:
            st = os.stat(path)
        except OSError:
            return None
        mark = (path, st.st_ino, st.st_size, st.st_mtime_ns)
        if _last[0] != mark:
            _last = (None, None)                       # never two of them at once
            _last = (mark, checked(_opened(path), id_))
        got = _last[1]
    return got and {**got, "name": _about(config, id_)["name"]}


def _opened(path: Path) -> Any:
    """The JSON in this file, None when it is damaged or absurdly big."""
    try:
        with gzip.open(path, "rb") as fh:
            raw = fh.read(UNPACKED_MAX + 1)
        return json.loads(raw) if len(raw) <= UNPACKED_MAX else None
    except (OSError, EOFError, zlib.error, ValueError, RecursionError):
        return None


def checked(got: Any, id_: str) -> Optional[Dict[str, Any]]:
    """The contents without anything that cannot be. None when nothing is left of them."""
    if not isinstance(got, dict) or got.get("v") != VERSION:
        return None
    start, end = (whole(got.get(k), 0, _LATEST) for k in ("from", "to"))
    if start is None or end is None or not 0 < end - start <= LONGEST + 60:
        return None
    parts: List[Dict[str, Any]] = []
    done = start
    for part in _dicts(got.get("parts"), 20_000):
        at, keys, rows = whole(part.get("at"), done, end), _keys(part.get("keys")), part.get("rows")
        if at is None or not isinstance(rows, list) or not rows or at + len(rows) > end:
            continue
        rooms = lit(part, len(rows))
        parts.append({"at": at, "home": part["home"] if room_book.is_home_id(part.get("home")) else "",
                      "keys": keys, "points": _public(_points(part.get("points"))),
                      **(_signs(rooms) if rooms is not None else {}), "rows": _sound(rows, keys)})
        done = at + len(rows)
    events_ = []
    for x in _dicts(got.get("events"), 100_000):
        event, names = _event({**x, "lines": x.get("keys")}), x.get("lines")
        if event and start <= event["at"] < end and event["at"] + event["lasts"] <= end:
            names = [_name(n) for n in names[:LINES]] if isinstance(names, list) else []
            events_.append({**event, "keys": event["lines"], "lines": names, "on": False})
    marks = [{"at": at, "what": x["what"], "why": protocol.text(x.get("why"), 20),
              "lasts": whole(x.get("lasts"), 0, LONGEST + 60) or 0}
             for x in _dicts(got.get("marks"), 100_000)
             if (at := whole(x.get("at"), start, end)) is not None
             and x.get("what") in ("on", "off", "hole")]
    rooms = got.get("rooms") if isinstance(got.get("rooms"), dict) else {}
    return {"v": VERSION, "id": id_, "name": protocol.text(got.get("name"), NAME_MAX),
            "from": start, "to": end, "made": _time(got.get("made")) or 0,
            "zone": whole(got.get("zone"), -DAY, DAY) or 0, "wifi": protocol.text(got.get("wifi")),
            "rooms": {r: name for r, word in list(rooms.items())[:1000]
                      if room_book.is_id(r) and (name := protocol.text(word, ROOM_MAX))},
            "parts": parts, "events": sorted(events_, key=lambda e: e["at"]),
            "marks": sorted(marks, key=lambda m: m["at"]), "sum": _total(parts)}


def _dicts(value: Any, most: int) -> List[dict]:
    return [x for x in value[:most] if isinstance(x, dict)] if isinstance(value, list) else []


__all__ = ["DAY", "GAP", "LONGEST", "MOST", "NAME_MAX", "append", "as_today", "by_room", "collect", "cut",
           "day_of", "days", "delete", "events", "forget", "kept", "lit", "load", "mend", "new_id", "noted",
           "overview", "pieces", "recent", "rename", "rows_line", "save", "saved", "shift", "shown", "sync",
           "tidy", "valid_id"]
