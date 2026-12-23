# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the panel knows, as plain values. ``display/facts.py`` fills it in from the Pi,
``display/preview.py`` with made-up data; the pages only read it.

There is no password anywhere in here, on purpose: whether one is stored is all a page
needs to know. Nothing the Pi reported is guessed at either: what could not be read is
None or empty, and the pages say so.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Optional, Tuple


UP = "HOTSPOT UP"                               # provisioning_discovery's word for it
ABSENT, IN_USE = "absent", "in use"             # an adapter that cannot carry a hotspot now


@dataclass(frozen=True)
class Join:
    """How the last attempt to join a Wi-Fi network through the setup page ended."""
    kind: str = ""                              # core.provisioning_state: success, ...
    ssid: str = ""
    at: Optional[datetime] = None


@dataclass(frozen=True)
class Hotspot:
    """One of the two master switches, and the hotspot it is about."""
    on: Optional[bool] = None                   # the switch as saved; None = not read yet
    label: str = ""                             # what the service makes of it, in words
    level: str = ""                             # "off" | "ok" | "warn"
    notes: Tuple[str, ...] = ()
    ssid: str = ""
    address: str = ""
    adapter: str = ""                           # what the chosen adapter is called now
    adapter_note: str = ""                      # ABSENT or IN_USE; "" = it is ready
    iface: str = ""                             # the one it is on the air with; "" = not said
    password_set: bool = False
    hidden: bool = False
    clients: Optional[int] = None               # devices connected now, None = unknown
    # provisioning only
    grace: int = 0                              # seconds offline before it opens
    join: Optional[Join] = None
    # management hotspot only
    share: bool = False                         # clients may use the Pi's internet

    @property
    def up(self) -> bool:
        return self.label == UP

    @property
    def lingers(self) -> bool:
        """Switched off, but its service could not take it off the air."""
        return self.on is False and self.level == "warn"


@dataclass(frozen=True)
class Scan:
    """The last scan that has ended, whoever started it."""
    title: str = ""
    target: str = ""
    at: Optional[datetime] = None               # when it ended; when it began if cut off
    devices: int = 0
    attention: int = 0                          # devices with a medium or worse finding
    grade: str = ""                             # A..F, or the dash of "not graded"
    severities: Dict[str, int] = field(default_factory=dict)
    status: str = ""                            # "complete", "stopped", "error" or ""
    reason: str = ""                            # why it ended early or scanned nothing

    @property
    def trouble(self) -> str:
        """"cut short", "failed", or "" for a scan that came to its proper end."""
        if self.status == "stopped":
            return "cut short"
        return "failed" if self.status == "error" or self.reason else ""


@dataclass(frozen=True)
class Running:
    """The scan that holds the run slot now."""
    title: str = ""
    target: str = ""
    since: Optional[datetime] = None
    stopping: bool = False                      # somebody has asked it to end
    began: str = ""                             # ``since`` as the scan itself wrote it: its name


@dataclass(frozen=True)
class System:
    addresses: Tuple[Tuple[str, str], ...] = ()         # (interface, IPv4 address)
    temperature: Optional[float] = None                 # degrees C
    load: Optional[float] = None                        # one-minute load average
    cpus: int = 4
    memory: Optional[float] = None                      # share in use, 0..1
    disk: Optional[float] = None                        # share in use, 0..1
    disk_free: Optional[int] = None                     # bytes
    uptime: Optional[int] = None                        # seconds
    throttled: Optional[int] = None                     # vcgencmd's bits
    dashboard: str = ""                                 # systemd's word for its service

    @property
    def undervoltage(self) -> str:
        """"now", "since start" or "": what the firmware noticed about the supply."""
        if not self.throttled:
            return ""
        return "now" if self.throttled & 0x1 else "since start" if self.throttled & 0x10000 else ""


@dataclass(frozen=True)
class Job:
    """What the panel is doing for its user at the moment."""
    what: str                                           # "provisioning", "mgmt", "scan", "stop"
    started: float                                      # time.monotonic()

    @property
    def busy(self) -> str:
        """For the rows that have to wait until it is done: one thing at a time."""
        return {"provisioning": "Busy: Provisioning", "mgmt": "Busy: Hotspot",
                "scan": "Busy: starting a scan", "stop": "Busy: stopping a scan"}.get(
                    self.what, "Busy")


@dataclass(frozen=True)
class Outcome:
    """How the last start of a scan from the panel went."""
    ok: bool
    text: str


@dataclass(frozen=True)
class Model:
    address: str = ""                                   # where the Pi can be reached
    interface: str = ""                                 # ... on which interface
    online: bool = False                                # is there a default route?
    provisioning: Hotspot = Hotspot()
    mgmt: Hotspot = Hotspot()
    units: Dict[str, dict] = field(default_factory=dict)    # systemd's view of the services
    scan: Optional[Scan] = None
    running: Optional[Running] = None
    system: System = System()
    name: str = ""                                      # what the owner calls this Pi
    target: str = ""                                    # what a quick scan would look at
    ready: bool = False                                 # everything was read at least once
    failed: Tuple[str, ...] = ()                        # the sources that cannot be read now
    # filled in by the panel itself
    job: Optional[Job] = None
    slide: Optional[Tuple[str, float]] = None           # a switch that just moved, and when
    outcome: Optional[Outcome] = None
    readonly: bool = False
    keys: Dict[str, int] = field(default_factory=dict)  # which pin is which key, as set up
    needs_setup: bool = False                           # nobody has said that yet ...
    setup_left: bool = False                            # ... or began to, and left it
    stuck: Tuple[int, ...] = ()                         # pins that read low without a press
    buttons: bool = True                                # is there a button driver at all?

    def hotspot(self, which: str) -> Hotspot:
        return self.provisioning if which == "provisioning" else self.mgmt
