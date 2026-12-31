# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the signal chain has learned, kept on the card, so that it goes on where it stopped.

To learn a place takes minutes: the still picture of each device, how loud its noise is and in which
directions, how restless it is when nothing moves, and by which picture its receipts are known. None
of that changes because the power was away. Measured on 29 December 2026: the pictures of all devices
after three resets of the board were as much like those before as two halves of one minute are like
each other. So it is put on a shelf, by who a device is and not by its key in the run, and taken from
there when he is heard again.

**Nobody has to trust it.** Every file of the chain looks at the first waves before it goes on with
what was kept: when they look different, somebody has moved something, or the box, and only the noise
is a first guess. A name that does not fit the questions any more is taken back as always.

**What is not there.** Devices of other networks have no name that outlasts a run, so nothing of
them is ever on the shelf. Nothing of a person is there either: no breath, no movement, no time.

One file for each network, because the box is portable. It is a plain archive of numbers
(``numpy.load`` without pickle); one that is damaged, too big or of another version is as if there
was none.
"""
from __future__ import annotations

import io
import json
import logging
import math
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

import numpy as np

from core.radio import files

log = logging.getLogger("sentinel.radio")

VERSION = 1
BOARD = "board"                            # whose the things are that belong to no device
THINGS_MAX, OLD_MAX = 2000, 60             # so many: twelve devices at the box and at eight extra
#                                            ears; nobody has asked for it in so many runs
FILE_MAX = 40_000_000                      # bytes
NETS_MAX = 12                              # files: the networks where the box was last
FIRST_S, EVERY_S = 120.0, 1200.0           # written so long after the beginning, then so often
Thing = Dict[str, Any]                     # numbers, words and arrays, by a short name
ODD = (KeyError, ValueError, TypeError, AttributeError, IndexError)      # what a thing raises that
#                                            is not what its name says


class Shelf:
    """Things of devices. Who takes one leaves it there: it is as good for the next time."""

    def __init__(self) -> None:
        self._things: Dict[Tuple[str, str], Thing] = {}
        self._old: Dict[Tuple[str, str], int] = {}                 # runs since it was put here

    def __len__(self) -> int:
        return len(self._things)

    def put(self, ident: str, what: str, thing: Optional[Thing]) -> None:
        """``ident`` "": somebody whom nobody finds again. ``thing`` None: nothing worth it, so what
        lies there stays."""
        if ident and thing is not None:
            self._things[ident, what], self._old[ident, what] = thing, 0

    def of(self, ident: str, what: str) -> Optional[Thing]:
        return self._things.get((ident, what)) if ident else None

    def drop(self, ident: str, what: str) -> None:
        self._things.pop((ident, what), None)
        self._old.pop((ident, what), None)

    def all(self, what: str) -> List[Tuple[str, str]]:
        """``(ident, what)`` of all things whose name begins so."""
        return [k for k in self._things if k[1].startswith(what)]

    # --- the file -------------------------------------------------------------------------
    def packed(self, net: str) -> bytes:
        """All of it, the newest things first when there are too many."""
        arrays: Dict[str, np.ndarray] = {}
        things = []
        for key in sorted(self._things, key=lambda k: self._old[k])[:THINGS_MAX]:
            numbers, where = {}, {}
            for name, value in self._things[key].items():
                if isinstance(value, np.ndarray):
                    where[name] = len(arrays)
                    arrays[f"a{len(arrays)}"] = value
                else:
                    numbers[name] = value
            things.append([*key, self._old[key], numbers, where])
        index = json.dumps({"v": VERSION, "net": net, "things": things}, allow_nan=False)
        out = io.BytesIO()
        np.savez(out, index=np.frombuffer(index.encode(), np.uint8), **arrays)
        return out.getvalue()

    @classmethod
    def read(cls, path: Path, net: str) -> "Shelf":
        """What the file holds; empty when that makes no sense."""
        out = cls()
        try:
            if path.stat().st_size > FILE_MAX:
                return out
            with np.load(path, allow_pickle=False) as got:
                index = json.loads(bytes(got["index"]))
                if index["v"] != VERSION or index["net"] != net:
                    return out
                for ident, what, old, numbers, where in index["things"][:THINGS_MAX]:
                    thing = {**numbers, **{str(k): got[f"a{int(n)}"] for k, n in where.items()}}
                    if old < OLD_MAX and all(map(_sound, thing.values())):
                        out._things[str(ident), str(what)] = thing
                        out._old[str(ident), str(what)] = int(old) + 1
        except FileNotFoundError:
            pass
        except Exception as e:  # noqa: BLE001 — a torn archive can raise nearly anything
            log.warning("radar: what it had learned cannot be read: %s", e)
            return cls()
        return out


def _sound(value: Any) -> bool:
    if isinstance(value, np.ndarray):
        return value.dtype.kind in "fciu" and bool(np.isfinite(value).all())
    return value is None or isinstance(value, (str, bool)) \
        or isinstance(value, (int, float)) and math.isfinite(value)


class Keeper:
    """The file of the place where the box stands: read when the chain begins, written after two
    minutes, then three times an hour and at the end. Writing happens beside the arithmetic, because
    a card may take a second for it."""

    def __init__(self, chain: Any) -> None:
        self.chain = chain
        self._path: Optional[Path] = None
        self._net = ""
        self._due = 0.0
        self._saved: Optional[float] = None                        # steady: when it was written last
        self._writes: Optional[threading.Thread] = None

    def enter(self, place: Any, now: float) -> None:
        """``{"file": .., "net": ..}``: from now on it belongs there. With ``"fresh"`` what is there is
        thrown away. Anything else: from now on nothing is kept."""
        good = isinstance(place, Mapping) and isinstance(place.get("file"), str) \
            and isinstance(place.get("net"), str) and place["net"]
        path = Path(place["file"]) if good else None
        if path is not None and path == self._path and not place.get("fresh"):
            return
        if self._path not in (None, path):                         # carried to another network
            self.write()
        self._path, self._net = path, place["net"] if good else ""
        self._due, self._saved = now + FIRST_S, None
        if path is None:
            return
        if place.get("fresh"):
            self._join()
            files.unlink(path)
            shelf = Shelf()
        else:
            shelf = Shelf.read(path, self._net)
        for torn in path.parent.glob(f".{path.name}.*.tmp"):       # the power went while it was written
            files.unlink(torn)
        self.chain.load(shelf)

    def turn(self, now: float) -> None:
        if self._path is not None and now >= self._due:
            self._due = now + EVERY_S
            self.write()

    def end(self) -> None:
        """The last word, before the process ends."""
        if self._path is not None:
            self.write()
            self._join()

    def write(self) -> None:
        self._join()
        try:
            shelf = self.chain.put_by()
            if not len(shelf):
                return
            raw, path = shelf.packed(self._net), self._path
        except Exception:  # noqa: BLE001 — the radar goes on without it
            log.exception("radar: what it has learned cannot be packed")
            return
        self._writes = threading.Thread(target=self._to_card, args=(path, raw))
        self._writes.start()

    def _to_card(self, path: Path, raw: bytes) -> None:
        try:
            files.write_raw(path, raw, durable=True)
            self._saved = time.monotonic()
            others = sorted(path.parent.glob("*.npz"), key=lambda p: -p.stat().st_mtime)
            for old in others[NETS_MAX:]:
                files.unlink(old)
        except OSError as e:
            log.warning("radar: what it has learned cannot be written: %s", e)

    def _join(self) -> None:
        if self._writes is not None:
            self._writes.join()
            self._writes = None

    def shown(self) -> Dict[str, Any]:
        """For the radar: how many devices went on with what was kept, and how many seconds ago it was
        written last, None: not yet."""
        saved = self._saved
        return {"knew": self.chain.knew, "here": self._path is not None,
                "saved": None if saved is None else max(0, round(time.monotonic() - saved))}


__all__ = ["BOARD", "Keeper", "ODD", "Shelf", "Thing"]
