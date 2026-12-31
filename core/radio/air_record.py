# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A recording of the live picture: every single look of the two small radios, for up to ten
minutes, and beside it how much Wi-Fi was heard, what the picture called it, and who used the
air (``air_ear``, only with the USB adapter).

While it runs it is nowhere but in memory (:class:`Recorder`). At its end it is written once, in
one step: a power cut costs the recording that runs and never one that is there. Three files in
``data/state/radio/air/recordings``::

    <id>.json.gz      what was recorded; written once, never changed
    <id>.about.json   its name, and what a list needs to know without opening the big one
    <id>.study.json   what the box made of it (``air_study``)

One of 5 GHz has ``"band": "5"`` and other contents (``air_five_record``), but the same files.

A look is one bit: "stronger than about -64 dBm", yes or no. No wave form, no contents. Names are
only those of the own network's devices.

Everything here can be read back damaged, cut off or made by somebody else: :func:`load` gives
back sound contents or nothing. An id is part of a file's name, so none is used before
:func:`valid_id` has said yes.
"""
from __future__ import annotations

import gzip
import json
import logging
import os
import re
import secrets
import time
import zlib
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from core.radio import air_five_record, files, protocol
from core.state import make_folder, new_file

log = logging.getLogger("sentinel.radio")

VERSION = 1
MOST = 30                                  # recordings that are kept
LONGEST = 600.0                            # seconds
NAME_MAX = 40                              # letters
UNPACKED_MAX = 8_000_000                   # bytes; ten busy minutes have about 1,500,000
ROWS_MAX = 20_000                          # ten minutes at 21 a second, the most there can be,
#                                            are 12,600
HOLE = 2.5                                 # seconds without a look: nobody listened meanwhile
WHOLE = 10                                 # passes of a whole sweep; its counts are 0 to A
_ID = re.compile(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{4}")
_HEX = re.compile(r"[0-9A-Fa-f]+")
_DIGITS = "0123456789A"
_KINDS = ("wifi", "beacons", "hopping", "oven", "steady", "new", "unknown")


def valid_id(text: Any) -> bool:
    """Is this the id of a recording, and nothing that leads somewhere else?"""
    return isinstance(text, str) and _ID.fullmatch(text) is not None


def new_id(now: float) -> str:
    return f"{time.strftime('%Y%m%d-%H%M%S', time.localtime(now))}-{secrets.token_hex(2)}"


# --------------------------------------------------------------------------- while it runs
def digits(module: dict, first: int, total: int, passes: int) -> str:
    """One radio's part of a ``scan_result`` as text, from its first place on. One pass: a hex
    digit for every four places, the first one is the highest bit. Ten passes: a digit for each
    place, 0 to A of 10. So the length tells which of the two it is."""
    hits = {}
    for h in module["hits"][:2 * total]:
        place, count = (h.get("ch"), h.get("hits")) if isinstance(h, dict) else (None, None)
        if type(place) is int and type(count) is int and 0 <= place - first < total and count > 0:
            hits[place - first] = max(hits.get(place - first, 0), min(count, passes))
    if passes > 1:
        return "".join(_DIGITS[hits.get(i, 0)] for i in range(total))
    size = 4 * _quarter(total)
    return f"{sum(1 << size - 1 - i for i in hits):0{size // 4}X}"


def _quarter(places: int) -> int:
    return (places + 3) // 4


class Recorder:
    """What is being recorded. The engine's thread alone writes to it, and every call only adds a
    small row. All times are steady seconds; a recording counts milliseconds from its start."""
    band = "2.4"

    def __init__(self, id_: str, at: float, mono: float, *, most: Optional[float] = None,
                 name: str = "", own_channel: Optional[int] = None, by: str = "",
                 channel: Optional[int] = None) -> None:
        """``most``: seconds; None: until somebody stops it. ``channel``: where the USB adapter
        listens meanwhile, None without it."""
        self.id, self.at, self.begun = id_, at, mono
        self.name, self.by, self.channel = name, by, channel
        self.until = most                      # as it was asked for
        self.own_channel = own_channel
        self.ends = mono + min(LONGEST, most or LONGEST)
        self.known: Tuple[int, ...] = ()       # Wi-Fi channels where an access point was read
        self.rows: List[list] = []
        self.why = ""                          # why there is no look now, in a few words
        self._setting: Optional[Tuple[Any, ...]] = None
        self._passes = 0                       # single ones
        self._last = mono                      # when the last look ended
        self._heard: List[list] = []
        self._own: List[list] = []
        self._names: List[Dict[str, Any]] = []
        self._open: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._pauses: List[list] = []

    def ms(self, mono: float) -> int:
        return max(0, round(1000 * (mono - self.begun)))

    def look(self, frame: dict, ended: float) -> bool:
        """One sweep (``air_rules.read_row`` has found it sound), over at ``ended``. False: the
        board listens to other channels now, and nothing can be compared any more."""
        first, total, passes = 1, frame["channels_total"], frame["passes"]
        setting = (str(frame["mode"]).strip().lower(), first, total)
        if self._setting not in (None, setting):
            return False
        self._setting = setting
        if ended < self.begun:                 # asked for before the press
            return True
        self._gap(ended)
        there = [m for m in frame["modules"][:2]
                 if isinstance(m, dict) and m.get("ok") is not False
                 and isinstance(m.get("hits"), list)]
        sides = [digits(m, first, total, passes) for m in there]
        self.rows.append([self.ms(ended), sides[0], sides[1] if len(sides) > 1 else None])
        self._passes += passes == 1
        self._last, self.why = max(ended, self._last), ""
        return True

    def _gap(self, mono: float) -> None:
        if mono - self._last > HOLE:
            self._pauses.append([self.ms(self._last), self.ms(mono), self.why or "No answer"])

    def heard(self, mono: float, frames: int, octets: Optional[int],
              kicks: Optional[int]) -> None:
        """Frames and bytes a second; ``kicks``: disconnect frames since the last row. None for
        what nobody counts."""
        if mono >= self.begun:
            self._heard.append([self.ms(mono), frames, octets, kicks])

    def sent(self, mono: float, share: Optional[float]) -> None:
        """The share of its time in which this box itself was sending."""
        if share is not None and mono >= self.begun:
            self._own.append([self.ms(mono), round(share, 4)])

    def named(self, labels: Sequence[Dict[str, Any]], mono: float) -> None:
        """The names that stand beside the picture now (as ``air_words.shown`` gives them)."""
        now, there = self.ms(mono), set()
        for x in labels:
            key = (x["kind"], x["name"])
            there.add(key)
            old = self._open.get(key)
            if old is None:
                old = self._open[key] = {"kind": x["kind"], "name": x["name"],
                                         "short": x["short"], "sure": x["sure"], "from_ms": now}
                self._names.append(old)
            old.update(sure=x["sure"], to_ms=now, lo=x["from"], hi=x["to"])
        self._open = {k: v for k, v in self._open.items() if k in there}

    def left(self, mono: float) -> int:
        return max(0, round(self.ends - mono))

    def contents(self, mono: float, note: str = "", air: Optional[dict] = None) -> dict:
        """All of it, when it is over. Nothing is copied, so this takes no time."""
        self._gap(mono)
        mode, first, total = self._setting or ("", 1, 80)
        listened = max(1.0, mono - self.begun - sum(b - a for a, b, _ in self._pauses) / 1000)
        return {"v": VERSION, "id": self.id, "name": self.name, "at": round(self.at, 1),
                "seconds": round(mono - self.begun, 1), "own_channel": self.own_channel,
                "known": list(self.known), "mode": mode, "first": first, "channels": total,
                "fast": round(self._passes / listened, 1), "note": note, "air": air,
                "names": self._names, "pauses": self._pauses, "own": self._own,
                "heard": self._heard, "rows": self.rows}


# --------------------------------------------------------------------------- the files
def folder(config) -> Path:
    return files.folder(config) / "air" / "recordings"


def _file(config, id_: str, what: str) -> Path:
    if not valid_id(id_):
        raise ValueError("not a recording")
    return folder(config) / f"{id_}.{what}"


def save(config, contents: dict) -> int:
    """Write a finished recording, and return its size in bytes. ``OSError`` when that is not
    possible; then nothing of it is left. Slow: a job for a worker."""
    path = _file(config, contents["id"], "json.gz")
    raw = gzip.compress(files.dumps(contents), 6, mtime=0)
    make_folder(path.parent)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(3)}.tmp")
    fd = new_file(tmp)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        _tell(config, contents)                # this also syncs the folder
    except BaseException:
        files.unlink(tmp)
        files.unlink(path)
        raise
    return len(raw)


def _tell(config, contents: dict) -> None:
    about = {"v": VERSION, "name": contents["name"], "at": contents["at"],
             "seconds": contents["seconds"], "adapter": bool(contents["air"]),
             "band": contents.get("band", "2.4")}
    files.write_json(_file(config, contents["id"], "about.json"), about, durable=True)


def _ids(config) -> List[str]:
    """The newest first."""
    try:
        names = os.listdir(folder(config))
    except OSError:
        return []
    return sorted((n[:-8] for n in names if n.endswith(".json.gz") and valid_id(n[:-8])),
                  reverse=True)


def recordings(config) -> List[Dict[str, Any]]:
    """What is there, the newest first, as the view shows it."""
    out = [shown(config, id_) for id_ in _ids(config)[:2 * MOST]]
    return sorted(filter(None, out), key=lambda r: (r["at"], r["id"]), reverse=True)


def shown(config, id_: str) -> Optional[Dict[str, Any]]:
    """One line of that list. None: there is no such recording."""
    about, study = _about(config, id_), study_of(config, id_)
    try:
        size = os.stat(_file(config, id_, "json.gz")).st_size
    except (OSError, ValueError):
        return None
    failed = _dict(files.read_json(_file(config, id_, "study.json"))).get("failed")
    return {"id": id_, "name": about["name"], "at": about["at"], "seconds": about["seconds"],
            "state": "ready" if study else "failed" if failed else "studying",
            "line": study["sentence"] if study else protocol.text(failed, 200) if failed else "",
            "level": study["level"] if study else "none", "adapter": about["adapter"],
            "band": about["band"], "bytes": size}


def _about(config, id_: str) -> Dict[str, Any]:
    """From the small file. When it is lost or damaged, from the big one."""
    try:
        got = _dict(files.read_json(_file(config, id_, "about.json")))
        if got.get("v") != VERSION:
            got = _dict(_unpacked(_file(config, id_, "json.gz")))
    except ValueError:
        got = {}
    return {"name": protocol.text(got.get("name"), NAME_MAX),
            "at": files.number(got.get("at"), 0.0),
            "seconds": round(files.number(got.get("seconds"), 0.0)),
            "adapter": bool(got.get("adapter", got.get("air"))),
            "band": "5" if got.get("band") == "5" else "2.4"}


def load(config, id_: Any) -> Optional[Dict[str, Any]]:
    """The contents of a recording, checked from end to end, with the name it has now. None when
    there is none, or when it cannot be read."""
    if not valid_id(id_):
        return None
    out = checked(_unpacked(_file(config, id_, "json.gz")), id_)
    if out is not None:
        out["name"] = _about(config, id_)["name"]
    return out


def study_of(config, id_: Any) -> Optional[Dict[str, Any]]:
    """What the study has found, None as long as there is nothing."""
    got = files.read_json(_file(config, id_, "study.json")) if valid_id(id_) else None
    if not isinstance(got, dict) or got.get("v") != VERSION \
            or not isinstance(got.get("sentence"), str):
        return None
    return {**got, "level": got["level"] if got.get("level") in ("none", "note", "warn")
            else "none"}


def keep_study(config, id_: str, study: dict) -> None:
    """Write what a study has found, unless the recording was deleted meanwhile."""
    if _file(config, id_, "json.gz").is_file():
        files.write_json(_file(config, id_, "study.json"), study, durable=True)


def rename(config, id_: Any, name: Any) -> bool:
    """False when there is no such recording. ``OSError`` when it cannot be written. The engine
    calls this, so it does not wait for the card: a power cut right now costs the new name."""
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
        for what in ("about.json", "study.json"):
            files.unlink(_file(config, id_, what))
    return gone


def forget_study(config, id_: str) -> None:
    """A study that came to its end just when its recording was deleted."""
    files.unlink(_file(config, id_, "study.json"))


def tidy(config) -> None:
    """What a power cut has left behind. Only at the start: it also takes away a file that is
    being written."""
    there = set(_ids(config))
    try:
        names = os.listdir(folder(config))
    except OSError:
        return
    for name in names:
        id_, _, what = name.partition(".")
        if name.startswith(".") and name.endswith(".tmp") \
                or valid_id(id_) and what in ("about.json", "study.json") and id_ not in there:
            files.unlink(folder(config) / name)


# --------------------------------------------------------------------------- reading it back
def _unpacked(path: Path) -> Any:
    """The JSON in this file, None when it is damaged or absurdly big."""
    try:
        with gzip.open(path, "rb") as fh:
            raw = fh.read(UNPACKED_MAX + 1)
        return json.loads(raw) if len(raw) <= UNPACKED_MAX else None
    except (OSError, EOFError, zlib.error, ValueError, RecursionError):
        return None


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _whole(value: Any, low: int, high: int) -> Optional[int]:
    return value if type(value) is int and low <= value <= high else None


def _each(value: Any, make: Callable[[Any], Any], most: int = ROWS_MAX) -> List[Any]:
    """The sound ones of a list, in their order in time."""
    return list(filter(None, map(make, value[:most]))) if isinstance(value, list) else []


def checked(got: Any, id_: str) -> Optional[Dict[str, Any]]:
    """The contents without anything that cannot be. None when nothing is left of them."""
    got = _dict(got)
    if got.get("band") == "5":
        return air_five_record.checked(got, id_)
    first, total = _whole(got.get("first"), 0, 83), _whole(got.get("channels"), 1, 126)
    seconds = files.number(got.get("seconds"))
    if got.get("v") != VERSION or None in (first, total, seconds) \
            or not 0 <= seconds <= LONGEST + 60:
        return None
    end = round(1000 * seconds) + 5000
    sizes = (_quarter(total), total)

    def row(x: Any) -> Optional[list]:
        if not isinstance(x, list) or len(x) != 3 or _whole(x[0], 0, end) is None:
            return None
        for side in x[1:]:
            if side is None and side is x[2]:
                continue
            if not isinstance(side, str) or len(side) not in sizes or not _HEX.fullmatch(side) \
                    or len(side) != len(x[1]):
                return None
        return x

    def heard(x: Any) -> Optional[list]:
        good = isinstance(x, list) and len(x) == 4 and _whole(x[0], 0, end) is not None \
            and _whole(x[1], 0, 10 ** 6) is not None \
            and all(v is None or _whole(v, 0, 10 ** 9) is not None for v in x[2:])
        return x if good else None

    def own(x: Any) -> Optional[list]:
        good = isinstance(x, list) and len(x) == 2 and _whole(x[0], 0, end) is not None \
            and 0 <= files.number(x[1], -1) <= 1
        return x if good else None

    def pause(x: Any) -> Optional[list]:
        good = isinstance(x, list) and len(x) == 3 and _whole(x[0], 0, end) is not None \
            and _whole(x[1], x[0], end) is not None
        return [x[0], x[1], protocol.text(x[2], 60)] if good else None

    def name(x: Any) -> Optional[dict]:
        x = _dict(x)
        lo, hi = _whole(x.get("lo"), 2400, 2483), _whole(x.get("hi"), 2400, 2483)
        begin, stop = _whole(x.get("from_ms"), 0, end), _whole(x.get("to_ms"), 0, end)
        if None in (lo, hi, begin, stop) or lo > hi or begin > stop:
            return None
        kind = x.get("kind") if x.get("kind") in _KINDS else "unknown"
        return {"kind": kind, "name": protocol.text(x.get("name"), 60) or "Unknown sender",
                "short": protocol.text(x.get("short"), 30) or "Unknown",
                "sure": x.get("sure") if x.get("sure") in ("sure", "likely", "maybe") else "",
                "from_ms": begin, "to_ms": stop, "lo": lo, "hi": hi}

    rows = sorted(_each(got.get("rows"), row), key=lambda x: x[0])
    return {"v": VERSION, "band": "2.4", "id": id_,
            "name": protocol.text(got.get("name"), NAME_MAX),
            "at": files.number(got.get("at"), 0.0), "seconds": seconds,
            "own_channel": _whole(got.get("own_channel"), 1, 13),
            "known": [c for c in got.get("known") or () if _whole(c, 1, 13)]
            if isinstance(got.get("known"), list) else [],
            "mode": protocol.text(got.get("mode"), 8), "first": first, "channels": total,
            "fast": files.number(got.get("fast"), 0.0), "note": protocol.text(got.get("note"), 200),
            "air": _air(got.get("air")), "names": _each(got.get("names"), name, 500),
            "pauses": _each(got.get("pauses"), pause, 500),
            "own": sorted(_each(got.get("own"), own), key=lambda x: x[0]),
            "heard": sorted(_each(got.get("heard"), heard), key=lambda x: x[0]), "rows": rows}


def _air(got: Any) -> Optional[dict]:
    """What the USB adapter heard (``air_ear.Heard.contents``)."""
    got = _dict(got)
    channel = _whole(got.get("channel"), 1, 14)
    senders = got.get("senders")
    if channel is None or not isinstance(senders, list) or len(senders) > 1000:
        return None

    def part(x: Any) -> Optional[list]:
        good = isinstance(x, list) and len(x) == 5 and _whole(x[0], -1, len(senders) - 1) \
            is not None and all(_whole(v, 0, 10 ** 9) is not None for v in x[1:])
        return x if good else None

    def second(x: Any) -> Optional[list]:
        if not isinstance(x, list) or len(x) != 2 or _whole(x[0], 0, 700) is None \
                or not isinstance(x[1], list):
            return None
        return [x[0], _each(x[1], part, 1000)]

    return {"channel": channel, "why": protocol.text(got.get("why"), 200),
            "from_ms": _whole(got.get("from_ms"), 0, 700_000) or 0,
            "to_ms": _whole(got.get("to_ms"), 0, 700_000) or 0,
            "senders": [{"key": protocol.text(_dict(s).get("key"), 40),
                         "name": protocol.text(_dict(s).get("name"), 60)} for s in senders],
            "points": _whole(got.get("points"), 0, 10 ** 6) or 0,
            "seconds": _each(got.get("seconds"), second, 700)}


__all__ = ["LONGEST", "MOST", "Recorder", "delete", "load", "new_id", "recordings", "rename",
           "save", "study_of", "valid_id"]
