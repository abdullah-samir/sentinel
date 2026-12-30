# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the panel knows, as plain values. ``display/facts*.py`` fill it in from the Pi,
``display/preview*.py`` with made-up data; the pages only read it.

There is no password anywhere in here, on purpose: whether one is stored is all a page
needs to know. Nothing the Pi reported is guessed at either: what could not be read is
None or empty, and the pages say so.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Optional, Tuple

from core.radio.words import Alarm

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

    @property
    def short(self) -> str:
        """Its state in a word; the details are on its own page."""
        if self.on is None:
            return "?"
        if not self.on:
            return "check" if self.lingers else "off"
        if self.up:
            return "up"
        return "ready" if self.level == "ok" else "check"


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
    # how far it is (display/facts_scan.py); empty until its first step has ended
    steps: Tuple["Step", ...] = ()
    stage: str = ""                             # what the present step is doing, in a few words
    said: Tuple[str, ...] = ()                  # the last lines of its log, the newest last
    severities: Dict[str, int] = field(default_factory=dict)        # found so far
    devices: Optional[int] = None               # ... None = nothing has been counted yet
    depth: str = ""

    @property
    def place(self) -> Tuple[int, int]:
        """(3, 13) while the third of thirteen steps is at work, or the checks that follow it;
        (0, 0) when that is not known."""
        at = [i for i, s in enumerate(self.steps, 1) if s.status == "running"] or \
            [i for i, s in enumerate(self.steps, 1) if s.status in ("ran", "error")]
        return (at[-1], len(self.steps)) if at else (0, 0)

    @property
    def done(self) -> float:
        """The share of the steps that are over, 0..1: ended, or skipped."""
        over = sum(s.status not in ("", "running") for s in self.steps)
        return over / len(self.steps) if self.steps else 0.0


@dataclass(frozen=True)
class Sending:
    """What the running scan has sent so far, as the witness counts it."""
    packets: int = 0
    now: int = 0                                # in the last second
    outside: int = 0                            # ... of all, to addresses it was not allowed to


@dataclass(frozen=True)
class Step:
    """One step of a scan's workflow."""
    title: str
    status: str = ""                            # "", "running", "ran", "skipped", "error"
    seconds: Optional[int] = None
    reason: str = ""                            # why it was skipped


# --------------------------------------------------------------------------- #
# starting a scan
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Preset:
    """A kind of scan that is offered: one of the dashboard's goals, or another workflow."""
    key: str
    title: str                                  # short enough for a row
    text: str = ""                              # what it does, in a sentence or two
    icon: str = "radar"
    workflow: str = ""
    depth: str = ""                             # the one that is chosen to begin with
    needs_target: bool = True                   # False: it listens; a target adds a scan
    listens: bool = False                       # it has steps that last as long as asked for
    goal: bool = False                          # one of the five on the dashboard's scan page
    # what a network means to it: "scan" = it is scanned, "heard" = the devices that are heard
    # in it are scanned too, "scope" = the same, and the settings name one already,
    # "traffic" = only its traffic is recorded, "" = nothing
    where: str = ""


@dataclass(frozen=True)
class Request:
    """A scan as the user has put it together: what "Start" starts. "" and 0 leave a choice
    to the scan itself, as on the dashboard's scan page."""
    workflow: str
    title: str = ""
    target: str = ""
    depth: str = ""
    speed: str = ""                             # nmap's timing, "0" to "5"
    ports: str = ""                             # "100", "1000", "all"
    listen: int = 0                             # seconds
    no_ping: bool = False                       # also what does not answer


@dataclass(frozen=True)
class Plan:
    """What a :class:`Request` would do, worked out by the engine itself."""
    request: Request
    steps: Tuple[Step, ...] = ()                # "skipped" = it cannot run now, with the reason
    effort: str = ""                            # "fast", "moderate", "slow", "very-slow"
    notes: Tuple[str, ...] = ()
    problem: str = ""                           # why it would be refused; "" = it can start
    # what "" and 0 in the request come to
    ports: str = ""                             # "all", "1000", ...; "" = no port is scanned
    speed: str = ""                             # nmap's timing, "0" to "5"
    listen: int = 0                             # seconds, of all steps that listen together


# --------------------------------------------------------------------------- #
# what scans have found
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Issue:
    """One thing that was found, as the report words it."""
    title: str
    severity: str = "info"
    where: str = ""                             # the device's name, else its address
    address: str = ""
    detail: str = ""
    fix: str = ""                               # what to do about it
    exploited: bool = False                     # known to be used in attacks (KEV)
    path: bool = False                          # several findings that make one way in
    devices: Tuple[str, ...] = ()               # their addresses, when it is on several
    about: str = ""                             # the radio feature that knows more (core.radio)


@dataclass(frozen=True)
class Port:
    number: int
    proto: str = "tcp"
    service: str = ""
    product: str = ""


@dataclass(frozen=True)
class Device:
    key: str                                    # stable: its MAC, else its address
    name: str = ""                              # the owner's name for it, else its own
    address: str = ""
    mac: str = ""
    maker: str = ""
    kind: str = ""                              # router, camera, ...
    system: str = ""
    ports: Tuple[Port, ...] = ()
    issues: Tuple[Issue, ...] = ()              # the worst first
    new: bool = False                           # the scan before did not have it
    own: bool = False                           # this Pi
    gap: str = ""                               # why its ports are not, or not all, known

    @property
    def worst(self) -> str:
        """The severity of its worst issue, "" without one."""
        return self.issues[0].severity if self.issues else ""


@dataclass(frozen=True)
class Change:
    kind: str                                   # "device" (new), "back" (or moved), "gone",
                                                # "problem", "solved", "port"
    title: str
    where: str = ""
    severity: str = ""
    good: bool = False
    address: str = ""                           # of the device, when the last scan has it
    why: str = ""                               # what the radio knows of a device that is gone


@dataclass(frozen=True)
class Changes:
    """What is different from the scan before. ``reason``: why nothing can be said."""
    before: Optional[datetime] = None
    items: Tuple[Change, ...] = ()
    reason: str = ""
    notes: Tuple[str, ...] = ()                 # what could not be compared, in sentences


@dataclass(frozen=True)
class RadioNote:
    """What one radio feature noted in a scan."""
    key: str                                    # one of core.radio.KEYS
    headline: str = ""
    level: str = "none"
    why: str = ""
    lines: Tuple[str, ...] = ()                 # who did not answer, whose hotspot, ...
    look: bool = False                          # somebody should look at it
    silent: int = 0                             # heard on the Wi-Fi, but gave no answer


@dataclass(frozen=True)
class FirstThing:
    """One of the first things to do after a scan (the page Repairs of the dashboard)."""
    title: str
    where: str = ""
    effect: str = ""                            # "Ends 4 findings. This device goes from D to B."
    severity: str = "medium"


@dataclass(frozen=True)
class Receipt:
    """What a scan has sent (reporting/receipt), counted by the witness."""
    lead: str = ""                              # everything, in two sentences
    line: Tuple[str, ...] = ()                  # the verdict in a few words, the longest first
    look: bool = False                          # something in it needs a look
    notes: Tuple[str, ...] = ()                 # what it does not cover, and why
    numbers: Tuple[Tuple[str, str], ...] = ()
    places: Tuple[str, ...] = ()                # "27 to 198.51.100.23", an address outside
    silent: Tuple[str, ...] = ()                # "camera: 95 seconds"


@dataclass(frozen=True)
class Report:
    """What one scan has found."""
    run_id: str = ""
    workflow: str = ""
    depth: str = ""
    scan: Scan = Scan()
    took: Optional[int] = None                  # seconds
    issues: Tuple[Issue, ...] = ()              # the worst first; "info" is only counted
    more: int = 0                               # issues that are left out here
    devices: Tuple[Device, ...] = ()
    changes: Changes = Changes()
    air: int = 0                                # findings about other people's Wi-Fi
    radio: Tuple[RadioNote, ...] = ()           # what needs a look first
    repairs: Tuple[FirstThing, ...] = ()            # the best first, three at most
    receipt: Optional[Receipt] = None           # None: from before there were any


@dataclass(frozen=True)
class Past:
    """A line of the history: a scan that has ended."""
    run_id: str
    workflow: str = ""
    depth: str = ""
    scan: Scan = Scan()
    took: Optional[int] = None
    began: Optional[datetime] = None
    repeats: bool = False                       # its workflow can be started again


@dataclass(frozen=True)
class Planned:
    """A scan that starts by itself. The dashboard's schedule has them."""
    title: str
    target: str = ""
    when: str = ""                              # "daily at 03:00"
    next: Optional[datetime] = None
    depth: str = ""
    problem: str = ""                           # what kept it from starting the last time
    key: str = ""                               # stable: its id in the schedule
    workflow: str = ""
    last: Optional[datetime] = None             # when it last started
    missed: int = 0                             # how often it did not start, in total
    waiting: bool = False                       # it is due, and another scan is running
    paused: bool = False                        # the dashboard is read-only: nothing starts
    repeats: bool = False                       # it can be started by hand as it is


@dataclass(frozen=True)
class Radio:
    """A Wi-Fi network that was heard."""
    name: str = ""                              # "" = it hides its name
    bssid: str = ""
    channel: str = ""
    signal: Optional[int] = None                # dBm
    security: str = ""
    own: bool = False
    clients: Optional[int] = None
    maker: str = ""
    device: str = ""                            # the device of ours it belongs to, by its name
    why: str = ""                               # what makes it one of ours
    wps: str = ""                               # "on" or "locked", "" = not announced
    issues: Tuple[Issue, ...] = ()              # what is wrong with it; only for our own
    hotspot: str = ""                           # the device of ours that opened it, by its name
    named: bool = False                         # it has our network's name, and no more is known


@dataclass(frozen=True)
class Air:
    """What the last scan that listened to Wi-Fi heard."""
    title: str = ""                             # "" = none could listen, ``note`` says why
    at: Optional[datetime] = None
    radios: Tuple[Radio, ...] = ()              # our own first, then the strongest
    alarms: Tuple[Issue, ...] = ()              # the worst first
    clients: Optional[int] = None               # devices heard on Wi-Fi
    listed: Optional[datetime] = None           # when the networks were heard: ``at``, or an
                                                # earlier scan when that one could not list them
    note: str = ""                              # why the newest attempt has no list, ...
    noted: Optional[datetime] = None            # ... and when that was
    watched: bool = True                        # a step that notices attacks took part
    hearing: Optional[Tuple[str, str]] = None   # core.radio.hearing.shown: what "No alarms" is
                                                # worth, and the sentence; None = not known


# --------------------------------------------------------------------------- #
# the Pi
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class Link:
    """A network interface."""
    name: str
    kind: str = ""                              # "Wi-Fi", "Cable", "VPN", ...
    address: str = ""
    mac: str = ""
    up: bool = False
    uplink: bool = False                        # the default route goes through it
    ssid: str = ""
    signal: Optional[int] = None                # dBm
    speed: str = ""                             # "72 Mbit/s"
    channel: str = ""
    received: Optional[int] = None              # bytes since the start
    sent: Optional[int] = None
    use: str = ""                               # what holds it now: "monitor mode", ...
    driver: str = ""


@dataclass(frozen=True)
class Network:
    gateway: str = ""
    dns: Tuple[str, ...] = ()
    internet: str = ""                          # "yes", "no", "sign in", "" = not known
    links: Tuple[Link, ...] = ()


@dataclass(frozen=True)
class Repair:
    """"Restart network": the one that runs, or how the last one went. The times are
    time.monotonic(), as the root part notes them (display/facts_net.py)."""
    installed: bool = False                     # can it be started at all?
    step: str = ""                              # what it does now: "reconnect", "services",
    #                                             "driver", "hotspot"; "" = it does not run
    since: float = 0.0
    step_since: float = 0.0
    tried: Tuple[str, ...] = ()                 # the steps so far, also the present one
    cable: bool = False                         # the way to the internet is a cable
    helped: str = ""                            # the step that brought the internet back
    fault: str = ""                             # ... or what was still missing at the end
    seconds: int = 0                            # how long it took
    ended: Optional[float] = None               # None = none has run since the Pi has started
    no_hotspot: bool = False                    # one that was up did not come back in time


@dataclass(frozen=True)
class Dropout:
    """A time without internet."""
    since: datetime
    seconds: Optional[int] = None               # None = it still lasts
    kinds: Tuple[str, ...] = ()                 # what was missing, the longest first: "link",
    #                                             "address", "router", "internet", "names", ...


@dataclass(frozen=True)
class SavedWifi:
    """A Wi-Fi network that is saved on the Pi and in reach now."""
    uuid: str                                   # of its profile: what the service knows it by
    name: str = ""
    signal: Optional[int] = None                # 0 to 100, as NetworkManager counts
    now: bool = False                           # the Pi is connected to it
    bands: Tuple[str, ...] = ()                 # "2.4", "5": where it is heard; () = not known
    way: str = ""                               # the other adapter that would join it, in words


@dataclass(frozen=True)
class WifiChange:
    """The change to another Wi-Fi network that goes on, or the last one. The times are
    time.monotonic()."""
    number: int = 0
    to: str = ""
    before: str = ""                            # the network it left, "" when there was none
    step: str = ""                              # "trying", "checking", "returning"; "" = over
    since: float = 0.0
    ended: Optional[float] = None
    ok: bool = False
    back: Optional[bool] = None                 # is it back on ``before``? None = no need
    words: str = ""                             # how it went, in the service's own words


@dataclass(frozen=True)
class Wifi:
    """What the provisioning service says about the Pi's own Wi-Fi (display/facts_wifi.py)."""
    state: str = ""                             # "ok"; "no" = no answer, ``blocked`` says why;
    #                                             "" = it was not asked yet
    name: str = ""                              # the network the Pi is connected to
    uuid: str = ""
    networks: Tuple[SavedWifi, ...] = ()        # the strongest first
    looked: Optional[datetime] = None           # when it last listened for networks
    looking: bool = False
    busy: bool = False                          # it changes the network, whoever asked for it
    blocked: str = ""                           # why it cannot be changed now, a sentence
    change: Optional[WifiChange] = None

    @property
    def changing(self) -> bool:
        return self.busy or bool(self.change and self.change.step)


@dataclass(frozen=True)
class Service:
    unit: str
    title: str
    state: str = ""                             # systemd's word; "" = not known
    installed: bool = True
    since: Optional[datetime] = None            # in this state
    wanted: bool = True                         # it is to start with the Pi
    about: str = ""                             # what it is for


@dataclass(frozen=True)
class Feed:
    """Data from outside that scans rely on: CVE records, IDS rules, ..."""
    title: str
    date: str = ""
    age: Optional[int] = None                   # days
    old: bool = False
    present: bool = True
    count: Optional[int] = None                 # records in it
    gaps: str = ""                              # what is missing from it
    about: str = ""                             # what it is for


@dataclass(frozen=True)
class Tool:
    """A module of the engine, and whether it could run now."""
    title: str
    ready: bool = True
    reason: str = ""                            # why not; or what it has to do without


@dataclass(frozen=True)
class About:
    """This Pi and the software on it, as (label, value)."""
    rows: Tuple[Tuple[str, str], ...] = ()


# What the firmware tells about the supply and the heat, by its bit in vcgencmd's answer. The bit
# 16 places higher says the same for the time since the Pi has started.
SIGNS = {"voltage": 0x1, "throttled": 0x4, "capped": 0x2, "heat": 0x8}


@dataclass(frozen=True)
class Seen:
    """How often one of :data:`SIGNS` was noticed, and when."""
    times: int = 0                              # in all, also before the last start
    here: int = 0                               # ... of these since the Pi has started
    last: Optional[datetime] = None


@dataclass(frozen=True)
class Supply:
    """What the panel has written down about them (display/facts_supply.py)."""
    since: Optional[datetime] = None            # when it began to
    seen: Dict[str, Seen] = field(default_factory=dict)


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
    def signs(self) -> Dict[str, str]:
        """Those of :data:`SIGNS` that the firmware has noticed: "now", or "earlier" since the
        Pi has started."""
        bits = self.throttled or 0
        return {sign: "now" if bits & bit else "earlier" for sign, bit in SIGNS.items()
                if bits & (bit | bit << 16)}


# How far back a graph goes, by the seconds that one of its columns stands for.
COLUMNS = 120
HOLE_S = 6                                              # between two looks there is never more, not
                                                        # even on a busy Pi: such holes are closed
SPANS = {1: "2 min", 5: "10 min", 30: "1 h", 180: "6 h", 720: "24 h"}


@dataclass(frozen=True)
class Slot:
    """What was measured during one column of a graph."""
    number: int                                         # its time, in columns since the Pi's start
    values: Dict[str, Tuple[float, float, float]]       # lowest, average, highest of each measure;
                                                        # one that is not known is not in it


@dataclass(frozen=True)
class Live:
    """What the graphs show. The measures are named in display/graphs.py. Shares go from 0 to 1,
    rates are in bytes per second."""
    now: Dict[str, float] = field(default_factory=dict)
    spans: Dict[int, Tuple[Slot, ...]] = field(default_factory=dict)    # as SPANS, newest last
    cores: Tuple[float, ...] = ()                       # how busy each one is
    memory: Optional[Tuple[int, int]] = None            # bytes in use, bytes in all


RUNS = ("fast", "close")                                # the paces of the live picture in which
                                                        # the board looks without a pause


@dataclass(frozen=True)
class RadioNow:
    """What the radio features (core/radio) show now. ``parts``: for each one its view, always
    with state, why, headline, level and at."""
    fresh: bool = False                                 # the engine in the dashboard runs
    why: str = ""                                       # ... and if it does not, why
    board: Dict[str, object] = field(default_factory=dict)
    parts: Dict[str, dict] = field(default_factory=dict)
    quick: Dict[str, dict] = field(default_factory=dict)     # see pulse()
    carried: bool = False                               # somebody walks with the box, or just did
    alarms: Tuple[Alarm, ...] = ()                      # core.radio.words.alarms
    places: Dict[str, str] = field(default_factory=dict)     # where a device stands, by its key
    brief: Dict[str, object] = field(default_factory=dict)   # see display/facts_radio.py
    far: Dict[str, object] = field(default_factory=dict)     # the ear for 5 GHz: "on", "said"

    def part(self, key: str) -> dict:
        return self.parts.get(key, {})

    def pulse(self, key: str) -> dict:
        """The quickly changing values of the feature whose sheet is open, {} without any."""
        return self.quick.get(key, {})

    @property
    def runs(self) -> bool:
        """Is the live picture open, and does the board look without a pause for it?"""
        return self.pulse("air").get("pace") in RUNS


@dataclass(frozen=True)
class Job:
    """What the panel is doing for its user at the moment."""
    what: str                                           # "provisioning", "mgmt", "scan", ...
    started: float                                      # time.monotonic()

    @property
    def busy(self) -> str:
        """For the rows that have to wait until it is done: one thing at a time."""
        return {"provisioning": "Busy: Provisioning", "mgmt": "Busy: Hotspot",
                "scan": "Busy: starting a scan", "stop": "Busy: stopping a scan",
                "update": "Busy: updating data", "restart": "Busy: restarting",
                "power": "Busy: shutting down", "network": "Busy: network",
                "wifi": "Busy: Wi-Fi"}.get(
                    self.what, "Busy")


@dataclass(frozen=True)
class Outcome:
    """How the last start of a scan from the panel went."""
    ok: bool
    text: str


@dataclass(frozen=True)
class Trip:
    """An alarm of the Tripwire: a device searched the network, or tried a false door."""
    id: str
    name: str                                           # of the device
    title: str                                          # the name and what it did
    level: int = 2                                      # 2: it searched; 3: it tried to get in
    at: float = 0.0                                     # when it became that


@dataclass(frozen=True)
class Tripwire:
    """The false doors (core/tripwire). ``alarms``: all that nobody has seen yet, the worst
    first."""
    state: str = ""                                     # "off", "on", "waiting" for a network,
    #                                                     "stopped"; "" = not known
    why: str = ""                                       # not, or "on" but deaf to a search
    open: Tuple[str, ...] = ()                          # the doors that stand open
    alarms: Tuple[Trip, ...] = ()


@dataclass(frozen=True)
class Prefs:
    """What the user has chosen for the panel itself (display/prefs.py)."""
    sleep_s: int = 180                                  # without a press; 0 = never
    wake: bool = True                                   # light up when a scan has ended, and
    #                                                     for an alarm of the Tripwire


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
    presets: Tuple[Preset, ...] = ()                    # the scans that can be started
    networks: Tuple[str, ...] = ()                      # those the Pi is in, to choose from
    report: Optional[Report] = None                     # the last scan, in full
    hosts: Optional[Report] = None                      # the last one that found devices
    history: Tuple[Past, ...] = ()                      # the newest first
    planned: Tuple[Planned, ...] = ()                   # the next first
    air: Optional[Air] = None
    network: Network = Network()
    fault: Optional[str] = None                         # what the internet lacks now, as in
    #                                                     Dropout.kinds; "" = nothing, None =
    #                                                     nobody knows
    repair: Repair = Repair()
    dropouts: Tuple[Dropout, ...] = ()                  # the newest first
    wifi: Wifi = Wifi()
    services: Tuple[Service, ...] = ()
    feeds: Tuple[Feed, ...] = ()
    updating: Optional[datetime] = None                 # since when somebody refreshes them
    tools: Tuple[Tool, ...] = ()
    about: About = About()
    supply: Supply = Supply()                           # what is known beyond ``system.signs``
    live: Live = Live()                                 # only new while a graph is on the screen
    radio: RadioNow = RadioNow()
    tripwire: Tripwire = Tripwire()
    sending: Optional[Sending] = None                   # of the running scan; None: not counted
    powers: Tuple[str, ...] = ()                        # "off", "restart", "dashboard": allowed
    ready: bool = False                                 # everything was read at least once
    failed: Tuple[str, ...] = ()                        # the sources that cannot be read now
    late: Tuple[str, ...] = ()                          # ... that have not been read yet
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
    plan: Optional[Plan] = None                         # of the scan that is being put together
    background: Tuple[str, ...] = ()                    # long jobs beside the others: "update"
    prefs: Prefs = Prefs()

    def hotspot(self, which: str) -> Hotspot:
        return self.provisioning if which == "provisioning" else self.mgmt
