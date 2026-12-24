# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the user has set for the panel itself: when the screen goes dark, and whether the end
of a scan lights it up. Kept in ``data/state/panel_prefs.json``; the button set-up has a file
of its own (display/keys.py), so that neither can damage the other."""
from __future__ import annotations

import json
import logging
import os
from dataclasses import asdict
from pathlib import Path

from display.model import Prefs

log = logging.getLogger("sentinel.panel.prefs")

SLEEPS = (60, 180, 600, 1800, 0)            # seconds without a press; 0 = the screen stays on


def path(config) -> Path:
    return Path(config.root) / "data" / "state" / "panel_prefs.json"


def load(config) -> Prefs:
    """The saved choices; for whatever is missing or makes no sense, the default."""
    try:
        said = json.loads(path(config).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return Prefs()
    except (OSError, ValueError, RecursionError) as e:
        log.warning("the panel's settings cannot be read (%s)", type(e).__name__)
        return Prefs()
    said = said if isinstance(said, dict) else {}
    sleep, wake = said.get("sleep_s"), said.get("wake")
    return Prefs(sleep if type(sleep) is int and sleep in SLEEPS else Prefs.sleep_s,
                 wake if isinstance(wake, bool) else Prefs.wake)


def save(config, prefs: Prefs) -> bool:
    target = path(config)
    new = target.with_suffix(".new")
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        new.write_text(json.dumps(asdict(prefs)), encoding="utf-8")
        os.replace(new, target)
        return True
    except OSError as e:
        log.error("the panel's settings cannot be saved: %s", type(e).__name__)
        return False
