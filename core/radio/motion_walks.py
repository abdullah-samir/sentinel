# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Movement radar: the walks through the rooms, as they lie on the card. ``data/state/radio/walks/``.

Nothing here is as dear as a walk: somebody has gone through all rooms for it, twice or three times. So each
has a file of its own, ``w1a2b3c.json``, and at which place of the box it was made says that place
(``motion_stands.py``), which names it:

    {"v": 2, "id": "w1a2b3c", "net": "02:00:00:00:00:01", "at": 1767186000.0, "by": "", "box": "r0c4d1e",
     "stood": {"02:00:00:00:01:01": -52}, "names": {"r0c4d1e": "Study"}, "stand": "s1a2b3c", "added": [],
     "spent": [[1, "r0c4d1e", 45, 38]], "ears": {"b": ["47aa", "r5b2c3d"]}, "lost": false,
     "rooms": {"homes": {}, "hears": {}, "ears": {}, "when": 1767186000.0,
               "looks": [[1, 1, "r0c4d1e", {"02:00:00:00:01:01": -29.1}]]}}

A room is meant by the id under which it was known then (``room_book.py``). ``names`` is what they were called: for
the day on which the list of rooms is lost. ``spent``: number of the visit, room, seconds in it, seconds in which
movement was told. ``added``: the walks that were added to this one; it keeps its id.

``draft.json`` is the walk that goes on now, written whenever a visit has ended. It has beside all that ``asked`` (the
chosen rooms), ``adds`` (the older walk to which it will be added; ``looks`` are only the new ones) and ``carried``. So
a restart, another network or a box that is carried away costs one visit at most.

**None of this happens on the engine's thread** (:class:`Desk`). A long walk is 1.6 MB, and to make that text in one
go would hold up the whole program for 60 ms, wherever it is done. So it is made look by look.

**Order.** First comes the walk, then the place that names it, and only then goes what it replaces. Whatever could not
be written is tried again (``AGAIN_S``), and when the program ends it is done at once.

**The walk of an older program** (``motion-rooms.json``) knows rooms by their words. It becomes one of these files once;
the list of rooms remembers that (``took``), so that a walk which was forgotten here does not come back. The file itself
stays as it is, for a way back.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import threading
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import (Any, Callable, Collection, Dict, Iterable, List, Mapping, NamedTuple, Optional, Set,
                    Tuple)

from core.radio import files, room_book

log = logging.getLogger("sentinel.radio")

OLD = "motion-rooms"                       # the file of the program from before the list of rooms
DRAFT, VERSION, MOST = "draft", 2, 12
AGAIN_S = 10.0                             # what the card has refused is tried again
HEAD_MAX = 200_000                         # bytes: what stands before the looks is far less
_ID = re.compile(r"w[0-9a-f]{6}")
_LOOKS = b',"rooms":{'                     # inside of a text every quote has a backslash before it


def is_id(value: Any) -> bool:
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def new_id(taken: Iterable[str] = ()) -> str:
    taken = set(taken)
    while (id_ := "w" + secrets.token_hex(3)) in taken:
        pass
    return id_


class Head(NamedTuple):
    """What is known of a walk without reading what it has taught."""
    id: str
    net: str = ""
    at: float = 0.0
    box: str = ""                          # the room of the box then
    stood: Mapping[str, int] = {}          # how strong all arrived then
    added: Tuple[str, ...] = ()
    old: bool = False                      # it was taken over from the older program, and no place has it yet
    sound: bool = True                     # it can be read
    stand: str = ""                        # the place of the box where it was made


def head(id_: str, said: Any) -> Head:
    if not isinstance(said, dict) or files.number(said.get("v"), 0) > VERSION:
        return Head(id_, sound=False)
    net, box, added, stand = (said.get(k) for k in ("net", "box", "added", "stand"))
    return Head(id_, net if isinstance(net, str) else "", files.number(said.get("at"), 0.0),
                box if room_book.is_id(box) else "", strengths(said.get("stood")),
                tuple(filter(is_id, added)) if isinstance(added, list) else (), said.get("old") is True,
                stand=stand if isinstance(stand, str) else "")


def strengths(table: Any) -> Dict[str, int]:
    return {k: v for k, v in table.items() if type(v) is int and -127 <= v < 0} if isinstance(table, dict) else {}


# --- the files -------------------------------------------------------------------------------------
class Walks:
    """Every call may take long, and may come from any thread. ``turn``: a number that grows with each decision of the
    engine. What was decided later is never undone by a piece of work that comes late."""

    def __init__(self, config: Any) -> None:
        self._config, self._lock = config, threading.Lock()
        self._done: Dict[str, int] = {}

    def _path(self, name: str) -> Path:
        return files.folder(self._config) / "walks" / f"{name}.json"

    def read(self, name: str) -> Optional[Dict[str, Any]]:
        """The whole walk, None when it is not there or cannot be read."""
        try:
            with open(self._path(name), "rb") as fh:
                said = said_by(fh.read(files.READ_MAX + 1))
        except (OSError, ValueError, RecursionError):
            return None
        return said if head(name, said).sound else None

    def write(self, name: str, said: Mapping[str, Any], turn: int) -> bool:
        """True: it is on the card. ``OSError`` when it could not be written; then the old one is still there."""
        raw = text(said)
        with self._lock:
            if turn > self._done.get(name, -1):
                files.keep(self._path(name), said, raw)
                self._done[name] = turn
        return True

    def delete(self, name: str, turn: int) -> None:
        with self._lock:
            if turn > self._done.get(name, -1):
                files.unlink(self._path(name))
                self._done[name] = turn

    def heads(self) -> Dict[str, Head]:
        """Every finished walk that there is. Asked once, at a start; so what is half written there is from before a power
        cut, and goes."""
        try:
            there = sorted(self._path(DRAFT).parent.iterdir())
        except OSError:
            return {}
        with self._lock:
            for path in there:
                if path.name.startswith(".") and path.suffix == ".tmp":
                    files.unlink(path)
        return {p.stem: self._head(p.stem) for p in there if p.suffix == ".json" and is_id(p.stem)}

    def _head(self, id_: str) -> Head:
        """From the beginning of the file: the looks are its end."""
        try:
            with open(self._path(id_), "rb") as fh:
                raw = fh.read(HEAD_MAX)
            return head(id_, json.loads(raw[:raw.index(_LOOKS)] + b"}"))
        except (OSError, ValueError, RecursionError):          # nobody but us has written it so
            return head(id_, files.read_json(self._path(id_)))

    # --- of the older program ------------------------------------------------------------------------
    def take_over(self, now: float) -> Optional[Head]:
        """The walk that an older program has made becomes one of ours, once. None when there is none that is new. Its
        rooms are words: whichever of them the list does not know becomes a room there. ``OSError`` when it could not
        be saved; then it is tried again, and nothing is there twice."""
        said = files.read_json(files.folder(self._config) / f"{OLD}.json")
        id_ = id_of_old(said)
        if not id_ or id_ in room_book.load(self._config).took:
            return None
        net = said["net"] if isinstance(said.get("net"), str) else ""
        try:
            ids = room_book.take(self._config, [(net, word) for word in sorted(old_words(said))], now) if net else {}
            walk = of_old(said, id_, {word: room for (_, word), room in ids.items()}, now)
            if walk["rooms"]["looks"]:     # else nobody knows of which home it is
                self.write(id_, walk, 0)
            room_book.took(self._config, id_)
        except room_book.NotDone as why:
            raise OSError(str(why)) from why
        log.info("movement radar: the walk of the older program was taken over")
        return head(id_, walk) if walk["rooms"]["looks"] else None

    def forget_old(self, id_: str) -> None:
        """This walk was forgotten. An older program must not bring it back."""
        path = files.folder(self._config) / f"{OLD}.json"
        if id_of_old(files.read_json(path)) == id_:
            files.keep(path, {})


def text(said: Mapping[str, Any]) -> bytes:
    """As ``files.dumps``, but look by look, so that others get their turn in between; and with the looks at the end."""
    rooms = said["rooms"]
    looks = b",".join([files.dumps(x) for x in rooms["looks"]])
    return files.dumps({k: v for k, v in said.items() if k != "rooms"})[:-1] + _LOOKS[:-1] + files.dumps(
        {k: v for k, v in rooms.items() if k != "looks"})[:-1] + b',"looks":[' + looks + b"]}}"


def said_by(raw: bytes) -> Any:
    """The way back, look by look as well. What somebody else has written is read in one go. ``ValueError`` when it makes no
    sense."""
    at = raw.find(b',"looks":[')
    try:
        said, rest = json.loads(raw[:at] + b"}}"), raw[at + 10:].decode()
        looks, read, i = [], json.JSONDecoder().raw_decode, 0
        while rest[i] != "]":
            look, i = read(rest, i)
            looks.append(look)
            i += rest[i] == ","
        if rest[i:] != "]}}":
            raise ValueError("not as we write it")
        said["rooms"]["looks"] = looks
        return said
    except (ValueError, LookupError, TypeError):
        return json.loads(raw)


# --- the walk of an older program -----------------------------------------------------------------------
def id_of_old(said: Any) -> str:
    """Made from what it has taught, so it is the same at every start. "" when there is nothing in it."""
    rooms = said.get("rooms") if isinstance(said, dict) else None
    if not isinstance(rooms, dict) or not isinstance(rooms.get("looks"), list) or not rooms["looks"]:
        return ""
    of = hashlib.sha256()
    for x in ({k: v for k, v in rooms.items() if k != "looks"}, *rooms["looks"]):
        of.update(json.dumps(x, sort_keys=True).encode())
    return "w" + of.hexdigest()[:6]


def old_words(said: Mapping[str, Any]) -> Collection[str]:
    """Every word for a room in it."""
    rooms = said["rooms"]
    looks = [x[2] for x in rooms["looks"] if isinstance(x, list) and len(x) == 4]
    tables = [x.values() for x in (rooms.get("homes"), rooms.get("ears")) if isinstance(x, dict)]
    ears = [x[1] for x in _dict(said.get("ears")).values() if isinstance(x, list) and len(x) == 2]
    return {x for table in (looks, *tables, ears) for x in table if isinstance(x, str) and x.strip()}


def of_old(said: Mapping[str, Any], id_: str, ids: Mapping[str, str], now: float) -> Dict[str, Any]:
    """The same walk as one of our files. ``ids``: word -> id of its room; what has none is left out."""
    rooms = said["rooms"]

    def table(name: str) -> Dict[str, str]:
        return {k: ids.get(v, "") for k, v in _dict(rooms.get(name)).items() if isinstance(v, str)}
    ears, when = table("ears"), files.number(rooms.get("when"), 0.0)
    return {"v": VERSION, "id": id_, "net": said.get("net") or "", "at": when or now, "by": said.get("by") or "",
            "box": ears.get("box", ""), "stood": strengths(said.get("strengths")),
            "names": {id_: word for word, id_ in ids.items() if id_}, "stand": "", "added": [], "spent": [],
            "ears": {k: [str(x[0]), ids.get(x[1], "")] for k, x in _dict(said.get("ears")).items()
                     if isinstance(x, list) and len(x) == 2}, "lost": said.get("lost") is True, "old": True,
            "rooms": {"homes": table("homes"), "hears": _dict(rooms.get("hears")), "ears": ears, "when": when,
                      "looks": [[*x[:2], ids[x[2]], x[3]] for x in rooms["looks"]
                                if isinstance(x, list) and len(x) == 4 and isinstance(x[2], str) and x[2] in ids]}}


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


# --- how many ------------------------------------------------------------------------------------------
def too_many(heads: Mapping[str, Head], used: Iterable[str], home: Callable[[str], str], keep: str = "") -> List[str]:
    """Which walks have to go, so that no more than ``MOST`` are left. ``used``: those that a place of the box names, in
    the order of use, the newest last. First goes a walk that no place names, the oldest one, then the one that was not
    used for longest. Never the last one of a home (``home``: of a router), nor ``keep``."""
    order = [x for x in used if x in heads]
    order = sorted(heads.keys() - set(order), key=lambda x: (heads[x].at, x)) + order
    out: List[str] = []
    for id_ in order:
        of = home(heads[id_].net)
        if len(heads) - len(out) <= MOST:
            break
        if id_ != keep and any(home(heads[x].net) == of for x in heads if x != id_ and x not in out):
            out.append(id_)
    return out


# --- work beside the engine ---------------------------------------------------------------------------------
@dataclass
class _Task:
    work: Callable[[], Any]
    done: Callable[[Any], None]
    keeps: bool
    due: float = 0.0


class Desk:
    """One piece of work after the other, on a thread of its own (``job``: ``box.job``). Who asks for the same thing
    again replaces what still waits. What the engine refuses because too much is going on is tried again a second
    later, what the card refuses ``AGAIN_S`` later."""

    def __init__(self, job: Callable[..., bool], mono: Callable[[], float]) -> None:
        self._job, self._mono = job, mono
        self._waits: Dict[str, _Task] = {}
        self._runs: Dict[str, _Task] = {}  # one at most
        self._over = False                 # the program ends: nothing is done beside any more
        self.failed: Set[str] = set()      # what the card has refused, and it is not there yet

    def ask(self, name: str, work: Callable[[], Any], done: Callable[[Any], None] = lambda made: None,
            keeps: bool = False) -> None:
        """``done`` gets here what ``work`` has made, None when that went wrong. ``keeps``: it brings something onto the
        card, so the program does not end without it."""
        self._waits.pop(name, None)
        self._waits[name] = _Task(work, done, keeps)
        if self._over:
            self._at_once()
        else:
            self.turn()

    def drop(self, name: str) -> None:
        self._waits.pop(name, None)
        self.failed.discard(name)

    def __contains__(self, name: str) -> bool:
        return name in self._waits or name in self._runs

    def turn(self) -> None:
        """Every second, and whenever something has ended."""
        name = next((k for k, x in self._waits.items() if x.due <= self._mono()), None)
        if self._runs or name is None:
            return
        task = self._runs[name] = self._waits.pop(name)
        if not self._job("walk", task.work, partial(self._ended, name, task)):
            del self._runs[name]
            self._waits = {name: task, **self._waits}

    def _ended(self, name: str, task: _Task, made: Any, error: Optional[Exception]) -> None:
        self._runs.pop(name, None)
        self.failed.discard(name)
        if isinstance(error, OSError) and task.keeps:
            self.failed.add(name)
            task.due = self._mono() + AGAIN_S
            self._waits.setdefault(name, task)
        else:
            if error is not None:
                log.error("movement radar: work on the walk (%s) went wrong", name, exc_info=error)
            task.done(None if error is not None else made)
        self.turn()

    def hurry(self) -> None:
        """Somebody wants what the card has refused to be tried now."""
        for name in self.failed & self._waits.keys():
            self._waits[name].due = 0.0
        self.turn()

    def end(self) -> None:
        """The program ends: what has to be on the card is written here and now, also what is just being written, and
        whatever follows from that."""
        self._over, self._waits, self._runs = True, {**self._runs, **self._waits}, {}
        self._at_once()

    def _at_once(self) -> None:
        while self._waits:
            name, task = next(iter(self._waits.items()))
            del self._waits[name]
            if task.keeps:
                try:
                    task.done(task.work())
                except OSError as why:
                    log.warning("movement radar: work on the walk (%s) could not be saved at the end: %s", name, why)
                except Exception:  # noqa: BLE001 - one of them must not cost the others
                    log.exception("movement radar: work on the walk (%s) went wrong", name)


__all__ = ["AGAIN_S", "DRAFT", "Desk", "Head", "MOST", "OLD", "VERSION", "Walks", "head", "id_of_old", "is_id", "new_id",
           "of_old", "old_words", "said_by", "strengths", "text", "too_many"]
