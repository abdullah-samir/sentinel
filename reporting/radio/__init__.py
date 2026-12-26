# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The section "Radio" of a report: what the radio features (``core/radio``) added to a scan.

Each feature that has something to say in a report is a file here, ``<key>.py``, with one
function::

    def view(data: dict, run: dict, extra: dict) -> dict | None

``data`` is the record the scan kept (``stats["radio"][<key>]``), ``run`` the whole run.
``extra`` is what no scan can know, as it is now: ``places`` {device key: {"place", "at"}},
``names`` {device key: name}, and ``hosts``, the report's own cards of the hosts (``target``,
``key``, ``name`` ...), so that a device is called the same everywhere. A file with ``ALWAYS =
True`` is asked for every run, with ``data`` {} when the scan kept no record. It returns plain text, which is escaped when it is drawn: ``lead`` (one to three sentences),
``facts`` [(label, value)], ``columns`` and ``rows`` of a table, ``notes``, and if it wants
``title`` and ``level``. None: nothing worth a reader's time. A feature whose table is not enough
has a template of its own, ``templates/radio/<key>.html.j2``, which gets the same as ``s``.

Without a file here a record is still shown, with its headline and reason.

The blocks are written each as if it stood alone; ``together.py`` puts them beside each other.
Two optional names in a file help it: ``LIMITS``, the notes that are the same in every report, and
``COMMON``, those that the section says once for all.
"""
from __future__ import annotations

import importlib
import logging
from pathlib import Path
from typing import Any, List, Optional

from core.radio import KEYS, NAMES
from core.radio.record import of

log = logging.getLogger("sentinel.report.radio")

_HERE = Path(__file__).parent
_TEMPLATES = _HERE.parent / "templates" / "radio"
ROWS_MAX = 100
# Three blocks are called after what they hold, not after the feature.
TITLES = {**NAMES, "ears": "How well the box could hear", "air": "What was on the air",
          "find": "Where the devices stand"}


def _plain(value: Any) -> str:
    return "" if value is None else str(value)


def _section(key: str, data: dict, run: dict, extra: dict) -> Optional[dict]:
    said: Optional[dict] = {"lead": " ".join(
        t for t in (_plain(data.get("headline")), _plain(data.get("why"))) if t)}
    if (_HERE / f"{key}.py").is_file():
        try:
            module = importlib.import_module(f"reporting.radio.{key}")
            said = module.view(data, run, extra) if data or getattr(module, "ALWAYS", False) \
                else None
        except Exception as e:  # noqa: BLE001 - one odd record must not cost the report
            log.error("the radio record %s cannot be shown (%s: %s)", key, type(e).__name__, e)
            said = {"lead": "This part of the record cannot be shown."}
    if not said:
        return None
    rows = [[_plain(v) for v in row] for row in said.get("rows") or ()]
    level = said.get("level") or data.get("level")
    return {**said, "key": key, "title": _plain(said.get("title")) or TITLES[key],
            "level": level if level in ("good", "note", "warn", "bad") else "none",
            "lead": _plain(said.get("lead")),
            "facts": [(_plain(k), _plain(v)) for k, v in said.get("facts") or ()
                      if v not in (None, "")],
            "columns": [_plain(c) for c in said.get("columns") or ()],
            "rows": rows[:ROWS_MAX], "more": max(0, len(rows) - ROWS_MAX),
            "notes": [_plain(n) for n in said.get("notes") or () if n],
            "template": f"radio/{key}.html.j2" if (_TEMPLATES / f"{key}.html.j2").is_file()
            else ""}


def sections(run: Any, extra: Optional[dict] = None) -> List[dict]:
    """What the report shows of the radio features, in their order; [] for a run without."""
    records, extra = of(run), {"places": {}, "names": {}, "hosts": [], **(extra or {})}
    out = (_section(key, records.get(key, {}), run, extra) for key in KEYS
           if key in records or (_HERE / f"{key}.py").is_file())
    return [s for s in out if s]
