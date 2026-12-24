# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What a scan has found, opened from a row: one finding, one device, a whole scan."""
from __future__ import annotations

from display.model import Device, Issue
from display.overlays import Message


def open_issue(app, issue: Issue) -> None:
    app.open(Message(issue.title, (issue.detail or "This is not built yet.",)))


def open_device(app, device: Device) -> None:
    app.open(Message(device.name or device.address, ("This is not built yet.",)))


def open_report(app, run_id: str) -> None:
    """Read that scan in the background and show what it has found."""
    app.open(Message("Not possible", ("This is not built yet.",)))
