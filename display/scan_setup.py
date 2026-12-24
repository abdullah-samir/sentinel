# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Putting a scan together: which one, where, how deep, and the start."""
from __future__ import annotations

from display.overlays import Message


def open_setup(app, workflow: str, *, target: str = "", depth: str = "") -> None:
    """Open the sheet of that scan. ``target`` and ``depth`` are chosen to begin with, when
    they are given: a device from the list, or an earlier scan that is to be repeated."""
    app.open(Message("Not possible", ("This is not built yet.",)))
