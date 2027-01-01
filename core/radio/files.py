# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Where the radio features keep things, and how.

Two places. What changes every second lives in memory and is gone after a restart
(:func:`live_dir`), so the SD card does not wear out. What must outlast a power cut is in
``data/state/radio`` (:func:`folder`): written whole, synced, then put in place, so a reader
finds the old state or the new one and never half of it.

Reading never raises. A file can be missing, damaged, too big or from another version. What cannot be
read is never written over: who writes what has to last does it with :func:`keep`, which puts such a file
aside first.
"""
from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import secrets
import stat
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional

from core.state import make_folder, new_file, to_folder_owner

log = logging.getLogger("sentinel.radio")

MEMORY = Path("/dev/shm")
READ_MAX = 4_000_000                       # bytes; no file of ours is near that


def folder(config) -> Path:
    """The durable files."""
    return Path(config.root) / "data" / "state" / "radio"


def live_dir(config) -> Path:
    """The files in memory. Every installation has its own folder, named after its root. A
    root in the folder for temporary files (every test) keeps them beside the others."""
    root = Path(config.root).resolve()
    if not MEMORY.is_dir() or root.is_relative_to(Path(tempfile.gettempdir()).resolve()):
        return folder(config) / "live"
    return MEMORY / f"sentinel-radio-{hashlib.sha256(str(root).encode()).hexdigest()[:12]}"


def ours(path: Path, config) -> bool:
    """Is this folder really one that Sentinel made? Everybody may create one in
    ``/dev/shm``, so its owner has to be root, ourselves or whom Sentinel belongs to."""
    try:
        st = os.lstat(path)
        allowed = {0, os.geteuid(), os.stat(config.root).st_uid}
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid in allowed


def make_live(config, *names: str) -> Path:
    """Create the folder in memory (and the ones below it), for its owner alone. ``OSError``
    when somebody else has put something there."""
    base = live_dir(config)
    make_folder(base.parent)
    for path in (base, *(base / n for n in names)):
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            pass
        if not ours(path, config):
            raise PermissionError(f"{path} does not belong to Sentinel")
    return base


def _plain(value: Any) -> Any:
    """The same without NaN and infinity, which JSON does not know."""
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set, frozenset)):
        return [_plain(v) for v in value]
    return value


def dumps(value: Any) -> bytes:
    try:
        text = json.dumps(value, separators=(",", ":"), allow_nan=False, default=str)
    except ValueError:
        text = json.dumps(_plain(value), separators=(",", ":"), default=str)
    return text.encode("ascii")


def write_json(path: Path, value: Any, *, durable: bool = False) -> None:
    """Replace the file in one step; see :func:`write_raw`."""
    write_raw(path, dumps(value), durable=durable)


def write_raw(path: Path, raw: bytes, *, durable: bool = False) -> None:
    """Replace the file in one step. ``durable``: it is on the card before this returns.
    Raises ``OSError`` when it could not be written; the old file is then still there."""
    if durable:
        make_folder(path.parent)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(3)}.tmp")
    fd = new_file(tmp)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            if durable:
                fh.flush()
                os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        unlink(tmp)
        raise
    if durable:
        _sync_folder(path.parent)


def stamp(path: Path) -> tuple:
    """Another one as soon as the file is another one, () when there is none: for whoever remembers something
    that was made of it."""
    try:
        st = os.stat(path)
        return st.st_mtime_ns, st.st_size, st.st_ino
    except OSError:
        return ()


_sound: Dict[str, tuple] = {}              # path -> stamp of the file that we have written or could read
_aside: Dict[str, str] = {}                # path -> what the file is called that was put aside
_odd: Dict[str, tuple] = {}                # path -> stamp of a file that could not be read at the start and is still there


def keep(path: Path, value: Any, raw: Optional[bytes] = None) -> None:
    """Replace a file that has to last; it is on the card before this returns. One that is there and cannot be
    read is not written over: see :func:`spare`. Raises ``OSError``; then nothing was replaced. ``raw``: the same as
    text, when somebody has made it already."""
    spare(path, value)
    if raw is None:
        write_json(path, value, durable=True)
    else:
        write_raw(path, raw, durable=True)
    _sound[str(path)] = stamp(path)


def spare(path: Path, value: Any) -> None:
    """Before ``value`` is written to ``path``: is a file there that this program cannot read, because it is
    damaged, too big, or from a later program (a higher ``v``)? Then it is put aside: ``rooms.json`` becomes
    ``rooms.damaged``, and with the day behind it when there is one of that name. The file is only looked at
    when it is not the one of last time."""
    now = stamp(path)
    if not now or now == _sound.get(str(path)):
        return
    if readable(path, value):
        _sound[str(path)] = now
        return
    day, n, to = time.strftime("%Y-%m-%d"), 1, path.with_suffix(".damaged")
    while os.path.lexists(to):
        to, n = path.with_suffix(f".damaged-{day}" + (f"-{n}" if n > 1 else "")), n + 1
    os.replace(path, to)
    _aside[str(path)] = to.name
    log.error("%s could not be read; it is kept as %s", path.name, to.name)


_NOTHING = object()


def readable(path: Path, like: Any) -> bool:
    """Is there no file, or one that this program can read: whole, of the same kind as ``like``, and not from a
    later program?"""
    there = read_json(path, _NOTHING)
    return not stamp(path) or type(there) is type(like) and _version(there) <= _version(like)


def _version(value: Any) -> float:
    return number(value.get("v", value.get("version")), 0) if isinstance(value, dict) else 0


def look(paths: Iterable[Path], like: Any) -> None:
    """At a start: which of these files are there and cannot be read? They are put aside only when somebody writes
    (:func:`spare`), for a later program may read them again. But what was in them is missing from now on."""
    for path in paths:
        now = stamp(path)
        if now and not readable(path, like):
            _odd[str(path)] = now
            log.error("%s cannot be read", path.name)


def unread(config) -> List[str]:
    """What could not be read since the program began, whether it was put aside or is still there: "rooms",
    "device_names"."""
    if not _aside and not _odd:
        return []
    below = Path(config.root) / "data" / "state"
    bad = {*_aside, *(p for p, was in _odd.items() if stamp(Path(p)) == was)}
    return sorted({Path(p).stem for p in bad if Path(p).is_relative_to(below)})


def _sync_folder(path: Path) -> None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def read_json(path: Path, default: Any = None, *, limit: int = READ_MAX) -> Any:
    """What the file holds; ``default`` when it is missing, damaged or too big."""
    try:
        with open(path, "rb") as fh:
            raw = fh.read(limit + 1)
        return json.loads(raw) if len(raw) <= limit else default
    except (OSError, ValueError, RecursionError):
        return default


def unlink(path: Path) -> bool:
    try:
        os.unlink(path)
        return True
    except OSError:
        return False


class Log:
    """A file of JSON lines that only grows, and the one before it. When it is full it takes
    the older one's place, so there is always between one and two times ``limit`` bytes of
    past. One writer; any number of readers."""

    def __init__(self, path: Path, limit: int) -> None:
        self.path, self.limit = path, limit
        self.older = path.with_name(f"{path.stem}.1{path.suffix}")

    def add(self, record: dict) -> None:
        """Append one record and wait until it is on the card. Raises ``OSError``."""
        line = dumps(record) + b"\n"
        make_folder(self.path.parent)
        try:
            size = os.stat(self.path).st_size
        except FileNotFoundError:
            size = 0
        if size and size + len(line) > self.limit:
            os.replace(self.path, self.older)
            size = 0
        fd = os.open(self.path, os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW
                     | os.O_CLOEXEC, 0o600)
        try:
            if not size:
                to_folder_owner(fd, self.path.parent)
            elif os.pread(fd, 1, size - 1) != b"\n":      # a power cut in the middle of a line
                line = b"\n" + line
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)

    def read(self) -> Iterator[dict]:
        """Every record, the oldest first. Lines that cannot be read are left out."""
        for path in (self.older, self.path):
            try:
                fh = open(path, "rb")
            except OSError:
                continue
            with fh:
                for line in fh:
                    try:
                        record = json.loads(line)
                    except (ValueError, RecursionError):
                        continue
                    if isinstance(record, dict):
                        yield record

    def clear(self) -> None:
        for path in (self.path, self.older):
            unlink(path)


def number(value: Any, default: Optional[float] = None) -> Optional[float]:
    """``value`` as a finite number, else ``default`` (True and False are no numbers)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    try:
        return value if math.isfinite(value) else default
    except OverflowError:                              # a whole number of hundreds of digits
        return default
