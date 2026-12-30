# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pictures of the Tripwire on the panel: the alarm on the idle screen, System and Overview, and
its sheet in every state."""
from __future__ import annotations

from dataclasses import replace

from display.model import Model, Trip, Tripwire

AT = 1773497240.0                           # display.preview.NOW: 14 March 2026, 14:07:20
OPEN = ("Camera page", "Telnet", "File transfer (FTP)", "File sharing (SMB)",
        "Camera stream (RTSP)")
TRIED = Trip("a", "Lena's laptop", "Lena's laptop searched the network and then tried to sign in "
             "at the false camera page", 3, AT - 300)
SEARCHED = Trip("b", "unknown device", "A device with a changing address asked "
                "for 254 addresses in 5 seconds", 2, AT - 7200)
LONG = Trip("c", "shelf-lamp-upstairs-left-behind-the-door", "shelf-lamp-upstairs-left-behind-the-"
            "door opened 5 false doors", 2, AT - 90000)
QUIET = Tripwire("on", "", OPEN)
STATES = {"quiet": QUIET, "off": Tripwire("off"),
          "waiting": Tripwire("waiting", "The box is in two networks at once, and it is not clear "
                              "which is yours."),
          "deaf": replace(QUIET, why="The service may not listen to the network (its unit gives "
                                     "it that right)."),
          "stopped": Tripwire("stopped", "Its service does not run. Start it on the box: sudo "
                              "systemctl enable --now sentinel-tripwire"),
          "tried": replace(QUIET, alarms=(TRIED,)), "searched": replace(QUIET, alarms=(SEARCHED,)),
          "many": replace(QUIET, alarms=(TRIED, SEARCHED, LONG, replace(LONG, id="d")))}


def with_tripwire(m: Model, name: str) -> Model:
    return replace(m, tripwire=STATES[name])


def add(show, over) -> None:
    from display.preview import MODEL
    from display.preview_idle import Idle
    from display.tripwire import TripwireSheet
    for name in ("tried", "searched"):
        m = with_tripwire(MODEL, name)
        over(f"idle-tripwire-{name}", Idle, m)
        show(f"system-tripwire-{name}", "system", m)
        show(f"overview-tripwire-{name}", "overview", m)
    show("system-tripwire-row", "system", with_tripwire(MODEL, "quiet"), offset=125)
    for name in STATES:
        over(f"tripwire-{name}", TripwireSheet, with_tripwire(MODEL, name))
    over("tripwire-readonly", TripwireSheet, replace(with_tripwire(MODEL, "tried"), readonly=True))

    def end():
        sheet = TripwireSheet()
        sheet.view.offset = 999
        return sheet
    over("tripwire-many-end", end, with_tripwire(MODEL, "many"))
