# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the service keeps, in ``data/state/tripwire``: a file of cases for each day, what is
usual for each device, and from when to when it listened.

Written when something happened, and every ten minutes one small mark "it still listens", so
that after a power cut the page can say from when to when nobody was listening. A case that goes
on is written again; of the lines with one ``id`` the last one counts.

In memory (``/run``, gone with the service) lies ``live.json``: what is so at this moment.
"""
from __future__ import annotations

import re
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from core.radio import files
from core.radio.files import number
from core.tripwire import cases, limits, settings

RUN = Path("/run/sentinel-tripwire")        # the unit makes it (RuntimeDirectory)
SPANS = 500
_DAY = re.compile(r"cases-(\d{8})(\.1)?\.jsonl")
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
    files.Log(_file(config, case["first"]), limits.DAY_BYTES // 2).add(case)


def day_files(config) -> List[Path]:
    """The files of cases, the newest day first."""
    try:
        found = [p for p in settings.folder(config).iterdir() if _DAY.fullmatch(p.name)]
    except OSError:
        return []
    return sorted(found, key=lambda p: p.name[:14], reverse=True)


def prune(config, wall: float) -> None:
    """Forget the days that are too old."""
    oldest = _file(config, wall - limits.KEEP_DAYS * limits.DAY).name[:14]
    for path in day_files(config):
        if path.name[:14] < oldest:
            files.unlink(path)


def stored(config, days: Optional[int] = None) -> Iterator[dict]:
    """Every stored case, in no order. ``days``: only of the newest files."""
    names = sorted({p.name[:14] for p in day_files(config)}, reverse=True)[:days]
    for name in names:
        found: Dict[str, dict] = {}
        for row in files.Log(settings.folder(config) / f"{name}.jsonl", 1).read():
            case = cases.clean(row)
            if case is not None:
                found[case["id"]] = case
        yield from found.values()


def usual_path(config) -> Path:
    return settings.folder(config) / "usual.json"


class Listened:
    """From when to when it listened: rows of [from, to, why it ended]."""

    def __init__(self, config) -> None:
        self._path = settings.folder(config) / "listened.json"
        self.spans = read_spans(files.read_json(self._path))
        self.on = False
        self._saved = -1e9                  # steady

    def begin(self, t: float, wall: float) -> None:
        if self.on:
            return
        self.on = True
        last = self.spans[-1] if self.spans else None
        if last is not None and wall - last[1] <= limits.HOLE and last[2] != OFF:
            last[1:] = [max(wall, last[1]), UNKNOWN]        # a restart is no hole
        else:
            self.spans.append([wall, wall, UNKNOWN])
        self.save(t)

    def go_on(self, t: float, wall: float) -> None:
        if self.on:
            self.spans[-1][1] = max(wall, self.spans[-1][0])
            if t - self._saved >= limits.ALIVE_EVERY:
                self.save(t)

    def end(self, t: float, wall: float, why: str) -> None:
        if self.on:
            self.on = False
            self.spans[-1][1:] = [max(wall, self.spans[-1][0]), why]
            self.save(t)
        elif self.spans and why == OFF and self.spans[-1][2] != OFF:
            self.spans[-1][2] = OFF         # switched off while it was not listening anyway
            self.save(t)

    def shift(self, by: float) -> None:
        if self.on:
            self.spans[-1][0] += by
            self.spans[-1][1] += by

    def save(self, t: float) -> None:
        """Raises nothing: without it only the holes are known less exactly."""
        self._saved = t
        self.spans = self.spans[-SPANS:]
        try:
            files.write_json(self._path, {"spans": self.spans}, durable=True)
        except OSError:
            pass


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
