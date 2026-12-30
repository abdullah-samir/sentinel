# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What happened, and when the box really listened.

*Events*: something changed that a person may want to know later ("your router went silent").
*Diary*: one row for every ten minutes, whether anything happened or not: how long the board
could be heard, on which channel, how many frames, how many of the own router's beacons. The
ear for 5 GHz has a diary of its own, because the two listen at the same time. It
is the proof behind every sentence like "no attack was heard": without it, silence could as
well mean that nobody was listening. ``heard_s`` counts the seconds in which the board talked,
``own_s`` those in which it also heard frames on the channel of the own network: only these
were worth something.

Only the engine writes; everybody may read. Both files are bounded.
"""
from __future__ import annotations

import os
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from core import bands
from core.radio import KEYS, files
from core.state import new_file

EVENTS_MAX, DIARY_MAX = 1_000_000, 400_000   # bytes, twice each on the card at most
SLOT = 600                                   # seconds per row of the diary
LEVELS = ("good", "note", "warn", "bad", "none")
_WORTH = 5                                   # frames a second: with fewer it is hardly hearing
_SILENCE = 15.0                              # three heartbeats missing: nobody listened


def _events(config) -> files.Log:
    return files.Log(files.folder(config) / "events.jsonl", EVENTS_MAX)


def _diary(config, band: str = "2.4") -> files.Log:
    name = "diary.jsonl" if band == "2.4" else f"diary-{band}.jsonl"
    return files.Log(files.folder(config) / name, DIARY_MAX)


_read: Dict[str, Tuple[tuple, List[dict]]] = {}      # path -> (as it was, its rows)
_reading = threading.Lock()


def _rows(book: files.Log) -> List[dict]:
    """The rows of a file, from memory while it is unchanged: a full one takes 0.2 s."""
    def mark(path) -> Optional[tuple]:
        try:
            st = os.stat(path)
            return st.st_ino, st.st_size, st.st_mtime_ns
        except OSError:
            return None
    now, key = (mark(book.older), mark(book.path)), str(book.path)
    with _reading:
        if key not in _read or _read[key][0] != now:
            if len(_read) > 8:
                _read.clear()
            _read[key] = (now, list(book.read()))
        return _read[key][1]


def add_event(config, at: float, part: str, kind: str, level: str, title: str,
              detail: str = "", data: Optional[dict] = None) -> dict:
    """Write one event down and return it. Raises ``OSError``."""
    record = {"at": round(at, 1), "part": part, "kind": kind,
              "level": level if level in LEVELS else "note", "title": str(title)[:120],
              "detail": str(detail)[:600], "data": data or {}}
    _events(config).add(record)
    return record


def events(config, since: float = 0.0, until: Optional[float] = None,
           part: Optional[str] = None, limit: int = 200) -> List[dict]:
    """The events in this time, the newest last, at most ``limit`` (the newest). Reads the
    files only when they have changed."""
    out = []
    for r in _rows(_events(config)):
        at = files.number(r.get("at"))
        if at is None or at < since or (until is not None and at > until) \
                or r.get("part") not in KEYS or (part and r["part"] != part):
            continue
        out.append({"at": at, "part": r["part"], "kind": str(r.get("kind") or ""),
                    "level": r["level"] if r.get("level") in LEVELS else "note",
                    "title": str(r.get("title") or ""), "detail": str(r.get("detail") or ""),
                    "data": r["data"] if isinstance(r.get("data"), dict) else {}})
    out.sort(key=lambda r: r["at"])
    return out[-limit:]


def diary(config, since: float = 0.0, band: str = "2.4") -> List[dict]:
    """The rows from ``since`` on, the oldest first, one per slot: ``{"at", "heard_s", "ch",
    "own_s", "mode", "frames", "own_beacons": [heard, wanted], "stations", "carried"}``. A slot
    without a row is one in which Sentinel was not running; one with ``heard_s`` 0 is one in
    which it ran and heard nothing. The slot of this moment is still in memory (``live.json``)."""
    out: Dict[float, dict] = {}
    for r in _rows(_diary(config, band)):
        at = files.number(r.get("at"))
        if at is None or at + SLOT <= since:
            continue
        old = out.get(at)                    # two rows: the engine was started again meanwhile
        out[at] = _joined(old, r) if old else _row(r)
    return [out[at] for at in sorted(out)]


def _row(r: dict) -> dict:
    pair = r.get("own_beacons")
    pair = [int(files.number(v, 0)) for v in pair] if isinstance(pair, list) and len(pair) == 2 \
        else [0, 0]
    return {"at": files.number(r.get("at"), 0.0),
            "heard_s": max(0.0, min(SLOT, files.number(r.get("heard_s"), 0.0))),
            "own_s": max(0.0, min(SLOT, files.number(r.get("own_s"), 0.0))),
            "ch": r.get("ch") if isinstance(r.get("ch"), int) else None,
            "mode": "full" if r.get("mode") == "full" else "basic",
            "frames": int(files.number(r.get("frames"), 0)), "own_beacons": pair,
            "carried": r.get("carried") is True,
            "stations": int(files.number(r.get("stations"), 0))}


def _joined(a: dict, b: dict) -> dict:
    b = _row(b)
    return {**a, "heard_s": min(SLOT, a["heard_s"] + b["heard_s"]), "ch": b["ch"] or a["ch"],
            "own_s": min(SLOT, a["own_s"] + b["own_s"]),
            "mode": "full" if "full" in (a["mode"], b["mode"]) else "basic",
            "frames": a["frames"] + b["frames"], "stations": max(a["stations"], b["stations"]),
            "own_beacons": [x + y for x, y in zip(a["own_beacons"], b["own_beacons"])],
            "carried": a["carried"] or b["carried"]}


def forget_before(config, at: float) -> None:
    """Drop everything older than ``at``. Rewrites the files only when that is worth it."""
    for book in (_events(config), *(_diary(config, b) for b in bands.BANDS)):
        rows = list(book.read())
        keep = [r for r in rows if files.number(r.get("at"), 0.0) >= at]
        if len(keep) == len(rows):
            continue
        raw = b"".join(files.dumps(r) + b"\n" for r in keep)
        files.unlink(book.older)
        _replace(book, raw)


def _replace(book: files.Log, raw: bytes) -> None:
    tmp = book.path.with_name(f".{book.path.name}.tmp")
    files.unlink(tmp)
    with os.fdopen(new_file(tmp), "wb") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, book.path)


class DiaryWriter:
    """Fills the slot of this moment. The engine tells it everything that arrives from the ear
    of this ``band``, and no ear can be on a channel of the other one."""

    def __init__(self, config, band: str = "2.4") -> None:
        self._log, self._band = _diary(config, band), band
        self._row: Optional[dict] = None
        self._last: Optional[float] = None       # when the latest frame arrived
        self._beat: Optional[Tuple[float, int]] = None   # the last heartbeat: when, its count
        self.own_channels: frozenset = frozenset()       # those of the own network on this band

    def _slot(self, at: float) -> dict:
        start = at - at % SLOT
        if self._row is not None and self._row["at"] != start:
            self.save()
        if self._row is None:
            self._row = {"at": start, "heard_s": 0.0, "own_s": 0.0, "ch": None, "mode": "basic",
                         "frames": 0, "own_beacons": [0, 0], "stations": 0}
        return self._row

    def frame(self, frame: dict, at: float) -> None:
        row = self._slot(at)
        if self._last is not None and 0 <= at - self._last <= _SILENCE:
            row["heard_s"] += min(at - self._last, at - row["at"])
        self._last = at
        if frame.get("t") != "heartbeat":
            return
        ch, seen = frame.get("channel"), files.number(frame.get("frames_seen"))
        if bands.band(ch) == self._band:
            row["ch"] = ch
        if seen is None:
            return
        if self._beat is not None:
            before, count = self._beat
            new = int(seen - count if seen >= count else seen)
            row["frames"] += new
            if new >= _WORTH * (at - before) > 0 and at - before <= _SILENCE \
                    and row["ch"] in self.own_channels:
                row["own_s"] += min(at - before, at - row["at"])
        self._beat = (at, int(seen))

    def clock_moved(self) -> None:
        """The time of day was set: what comes now does not follow what came before."""
        self._last = self._beat = None

    def note(self, at: float, **values: Any) -> None:
        """What a part knows: ``mode``, ``stations``, ``own_beacons`` [heard, wanted]. The last
        are added up, so only one part (the guard) may note them."""
        row = self._slot(at)
        if values.get("mode") == "full":
            row["mode"] = "full"
        if values.get("carried"):                # somebody walked around with the box
            row["carried"] = True
        row["stations"] = max(row["stations"], int(values.get("stations") or 0))
        for i, n in enumerate(values.get("own_beacons") or ()):
            row["own_beacons"][i] += int(n)

    def now(self) -> Optional[dict]:
        """The slot that is not written yet."""
        return _round(self._row) if self._row else None

    def turn(self, at: float) -> None:
        """Write a slot that has ended and begin the next, also when nothing arrives."""
        self._slot(at)

    def save(self) -> None:
        """Also a row in which nothing was heard: it says that the box was on but deaf. No row
        at all means that Sentinel was not running."""
        row, self._row = self._row, None
        if row:
            self._log.add(_round(row))


def _round(row: dict) -> dict:
    return {**row, "heard_s": round(row["heard_s"], 1), "own_s": round(row["own_s"], 1)}


def heard_share(rows: List[dict], since: float, now: Optional[float] = None,
                what: str = "own_s") -> Optional[float]:
    """In which part of the time from ``since`` to ``now`` the own network could be heard,
    0..1 (``what="heard_s"``: the board talked, whatever it heard); None when that time is
    shorter than one slot."""
    now = time.time() if now is None else now
    if now - since < SLOT:
        return None
    return round(min(1.0, sum(r[what] for r in rows if r["at"] + SLOT > since)
                     / (now - since)), 3)
