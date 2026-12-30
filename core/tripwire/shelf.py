# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the service keeps, in ``data/state/tripwire``: a file of cases for each day, what is
usual for each device, and from when to when it listened.

Written when something happened, and every ten minutes one small mark "it still listens", so
that after a power cut the page can say from when to when nobody was listening. A case that goes
on is written again; of the lines with one ``id`` the last one counts. When a day's file is full,
the others go, so no noisy case can push another one off the card.

In memory (``/run``, gone with the service) lies ``live.json``: what is so at this moment.
"""
from __future__ import annotations

import os
import re
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from core.radio import files
from core.radio.files import number
from core.state import boot_id
from core.tripwire import cases, limits, settings

RUN = Path("/run/sentinel-tripwire")        # the unit makes it (RuntimeDirectory)
SPANS = 500
_DAY = re.compile(r"cases-\d{8}\.jsonl")
OFF, NO_NET, STOPPED, UNKNOWN = "off", "network", "stopped", ""      # why it did not listen


def live_dir(config) -> Path:
    """An installation in the folder for temporary files (every test) keeps it beside the
    others."""
    root = Path(config.root).resolve()
    temporary = root.is_relative_to(Path(tempfile.gettempdir()).resolve())
    return settings.folder(config) / "live" if temporary else RUN


def _file(config, wall: float) -> Path:
    try:
        day = time.strftime("%Y%m%d", time.gmtime(wall))
    except (OverflowError, ValueError, OSError):
        day = "19700101"
    return settings.folder(config) / f"cases-{day}.jsonl"


def add(config, case: dict) -> None:
    """Keep the case as it is now. Raises ``OSError``."""
    path = _file(config, case["first"])
    try:
        full = os.stat(path).st_size > limits.DAY_BYTES
    except FileNotFoundError:
        full = False
    if full:
        _tidy(path)
    files.Log(path, sys.maxsize).add(case)


def _tidy(path: Path) -> None:
    """Only the last line of each case stays. Is that still more than half of what a day may
    have, tests go first, then the least serious cases, and of those the oldest."""
    kept, room = [], limits.DAY_BYTES // 2
    for case in sorted(read_day(path), reverse=True,
                       key=lambda c: (not c["test"], c["level"], c["last"])):
        line = files.dumps(case) + b"\n"
        room -= len(line)
        if room < 0:
            break
        kept.append(line)
    files.write_raw(path, b"".join(reversed(kept)), durable=True)


def day_files(config) -> List[Path]:
    """The files of cases, the newest day first."""
    try:
        return sorted((p for p in settings.folder(config).iterdir() if _DAY.fullmatch(p.name)),
                      reverse=True)
    except OSError:
        return []


def prune(config, wall: float) -> None:
    """Forget the days that are too old."""
    oldest = _file(config, wall - limits.KEEP_DAYS * limits.DAY).name
    for path in day_files(config):
        if path.name < oldest:
            files.unlink(path)


def read_day(path: Path) -> List[dict]:
    """The cases of one file, in no order."""
    found: Dict[str, dict] = {}
    for row in files.Log(path, 1).read():
        case = cases.clean(row)
        if case is not None:
            found[case["id"]] = case
    return list(found.values())


def stored(config, days: Optional[int] = None) -> Iterator[dict]:
    """Every stored case, in no order. ``days``: only of the newest files."""
    for path in day_files(config)[:days]:
        yield from read_day(path)


def usual_path(config) -> Path:
    return settings.folder(config) / "usual.json"


class Listened:
    """From when to when it listened: rows of [from, to, why it ended].

    A Pi has no clock of its own. After a power cut it takes up the time of the cut, until the
    internet knows better, some seconds later. So what this process has seen itself moves when
    the clock is set, and what it found on the card does not: in between lies the hole."""

    def __init__(self, config) -> None:
        self._path = settings.folder(config) / "listened.json"
        data = files.read_json(self._path)
        self._before = read_spans(data)     # as the card had it
        self._own: List[list] = []          # by this process
        #                                     Was only the service restarted, and not the box?
        self.same_boot = isinstance(data, dict) and boot_id() != "" \
            and data.get("boot") == boot_id()
        self.on = False
        self._saved = -1e9                  # steady

    @property
    def spans(self) -> List[list]:
        out = [list(row) for row in self._before]
        for row in self._own:
            _join(out, row)
        return out[-SPANS:]

    def begin(self, t: float, wall: float) -> None:
        if not self.on:
            self.on = True
            _join(self._own, [wall, wall, UNKNOWN])
            self.save(t)

    def go_on(self, t: float, wall: float) -> None:
        if self.on:
            self._own[-1][1] = max(wall, self._own[-1][0])
            if t - self._saved >= limits.ALIVE_EVERY:
                self.save(t)

    def end(self, t: float, wall: float, why: str) -> None:
        rows = self._own or self._before
        if self.on:
            self.on = False
            rows[-1][1:] = [max(wall, rows[-1][0]), why]
            self.save(t)
        elif rows and why == OFF and rows[-1][2] != OFF:
            rows[-1][2] = OFF               # switched off while it was not listening anyway
            self.save(t)

    def shift(self, by: float) -> None:
        """The clock was set."""
        for row in self._own:
            row[0] += by
            row[1] += by
        self._saved = -1e9                  # the card has it wrong

    def save(self, t: float) -> None:
        """Raises nothing: without it only the holes are known less exactly."""
        self._saved = t
        del self._own[:-SPANS]
        try:
            files.write_json(self._path, {"boot": boot_id(), "spans": self.spans}, durable=True)
        except OSError:
            pass


def _join(rows: List[list], new: list) -> None:
    """A restart is no hole. Switched off is one, however short."""
    if rows and new[0] - rows[-1][1] <= limits.HOLE and rows[-1][2] != OFF:
        rows[-1][1:] = [max(new[1], rows[-1][0]), new[2]]
    else:
        rows.append(list(new))


def read_spans(data: Any) -> List[list]:
    rows = data.get("spans") if isinstance(data, dict) else None
    out = []
    for r in rows if isinstance(rows, list) else ():
        if isinstance(r, list) and len(r) == 3 and number(r[0]) is not None \
                and number(r[1]) is not None and r[1] >= r[0]:
            out.append([r[0], r[1], r[2] if r[2] in (OFF, NO_NET, STOPPED) else UNKNOWN])
    return out[-SPANS:]


def holes(spans: List[list], since: float) -> List[dict]:
    """When it did not listen after ``since``, the oldest first."""
    return [{"from": a[1], "to": b[0], "why": a[2]} for a, b in zip(spans, spans[1:])
            if b[0] - a[1] > limits.HOLE and b[0] > since]
