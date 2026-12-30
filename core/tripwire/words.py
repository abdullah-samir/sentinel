# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the Tripwire says, in plain English: one sentence for a case, its time line, what it
usually means and what to do. Made from the stored facts, so a better word reaches old cases
too. Nothing a visitor has sent is ever part of a sentence.
"""
from __future__ import annotations

import time
from typing import List

from core.tripwire import cases, limits, shelf
from core.tripwire.cases import NOTE, SEARCHES, TRIES
from core.tripwire.table import DOORS

LEVELS = {NOTE: "A note", SEARCHES: "It searches the network", TRIES: "It tries to get in"}
SHOWN = {NOTE: "note", SEARCHES: "warn", TRIES: "bad"}
SILENCE = ("Silence proves nothing. Only who searches the network or touches this box is noticed: "
           "a quiet attack on another device is not.")
_WITH = {"browser": "with a web browser", "nmap": "with Nmap, a scan program",
         "curl": "with a command line program", "script": "with a program that runs by itself"}
_SPOKE = {"camera": "Loaded the page", "telnet": "Wrote something at the login",
          "ftp": "Wrote something at the login", "files": "Asked for the shared folders",
          "stream": "Asked for the picture", "desktop": "Asked for the desktop",
          "screen": "Asked for the screen", "shell": "Began to sign in"}
WHY_NOT = {shelf.OFF: "it was switched off", shelf.NO_NET: "the box was in no home network",
           shelf.STOPPED: "its service was stopped", shelf.UNKNOWN: "the box was off"}


def many(n: int, one: str, more: str = "") -> str:
    return f"{n} {one if n == 1 else more or one + 's'}"


def length(seconds: float) -> str:
    """"10 seconds", "4 minutes", "3 hours", "5 days"."""
    s = max(0, int(seconds + .5))
    if s < 2:
        return "a second"
    if s < 120:
        return f"{s} seconds"
    if s < 2 * limits.HOUR:
        return f"{round(s / 60)} minutes"
    if s < 2 * limits.DAY:
        return f"{round(s / limits.HOUR)} hours"
    return f"{s // limits.DAY} days"


def local(at: float, form: str) -> str:
    try:
        return time.strftime(form, time.localtime(at))
    except (OverflowError, ValueError, OSError):
        return ""


def moment(at: float, now: float, seconds: bool = False) -> str:
    """"14:02" today, else "27 Dec, 14:02"."""
    clock = local(at, "%H:%M:%S" if seconds else "%H:%M")
    return clock if local(at, "%x") == local(now, "%x") else f"{local(at, '%-d %b')}, {clock}"


# --------------------------------------------------------------------------- one case
def _doors(keys) -> str:
    """"the false camera page", "2 false doors"."""
    keys = list(keys)
    return DOORS[keys[0]].called if len(keys) == 1 else f"{len(keys)} false doors"


def did(case: dict) -> str:
    """What it did, as the end of a sentence that begins with its name."""
    doors, asked, ports = case["doors"], case["asked"], case["ports"]
    typed = [k for k, d in doors.items() if d["name"] or d["password"]]
    spoke = [k for k, d in doors.items() if d["spoke"]]
    searched = "searched the network" if asked and not case["usual"] else \
        "looked at the doors of this box" if ports else ""
    if typed:
        return (f"{searched} and then " if searched else "") + \
            f"tried to sign in at {_doors(typed)}"
    if searched and spoke:
        return f"{searched} and then tried {_doors(spoke)}"
    if asked and (not case["usual"] or not doors):
        return f"asked for {many(asked['n'], 'address', 'addresses')} in {length(asked['s'])}"
    if ports:
        return f"looked at {many(ports['n'], 'door')} of this box in {length(ports['s'])}"
    came = [k for k, d in doors.items() if d["n"]]
    return f"opened {_doors(came)}" if came else f"knocked at {_doors(doors)}"


def title(case: dict, name: str) -> str:
    """One calm sentence, without the full stop."""
    if case["crowd"]:
        return f"More than {limits.CASES_HOUR} new visitors came within an hour"
    if case["test"]:
        return f"Your test touched {_doors(case['doors'])}"
    return f"{name} {did(case)}"


def _line(case: dict, s: dict) -> str:
    do, door, n = s["do"], DOORS.get(s["door"]), s["n"]
    if do == "asked":
        return f"Asked for {many(n, 'address', 'addresses')} of the network in {length(s['s'])}"
    if do == "ports":
        return f"Looked at {many(n, 'door')} of this box in {length(s['s'])}"
    with_ = _WITH.get(case["doors"].get(s["door"], {}).get("with", ""), "")
    times = f", {n} times" if n > 1 else ""
    if do == "knock":
        return f"Knocked at {door.called}, but did not come in{times}"
    if do == "open":
        return f"Opened {door.called}{times}"
    if do == "spoke":
        return f"{_SPOKE[s['door']]}{' ' + with_ if with_ else ''}"
    if do == "refused":
        return f"Wanted more connections at once than {door.called} takes{times}"
    both = do == "password" and case["doors"].get(s["door"], {}).get("name") and not any(
        o["do"] == "name" and o["door"] == s["door"] for o in case["steps"])
    said = "a name and a password" if both else "a password" if do == "password" else "a name"
    return f"Tried to sign in with {said}{times}"


def lines(case: dict, now: float) -> List[dict]:
    """The time line: when, what, and until when if it went on."""
    return [{"at": moment(s["at"], now, True), "what": _line(case, s),
             "until": moment(s["last"], now, True)
             if s["last"] - s["at"] - s["s"] >= 1 else ""}
            for s in sorted(case["steps"], key=lambda s: s["at"])]


def why(case: dict) -> str:
    """From which observations the level comes."""
    doors, seen = case["doors"], []
    if case["crowd"]:
        return "So many different visitors are no home: the addresses are probably invented."
    if case["asked"]:
        seen.append(f"it asked for {many(case['asked']['n'], 'address', 'addresses')} in "
                    f"{length(case['asked']['s'])}")
    if case["ports"]:
        seen.append(f"it tried {many(case['ports']['n'], 'door')} of this box in "
                    f"{length(case['ports']['s'])}")
    signed = [k for k, d in doors.items() if d["name"] or d["password"]]
    spoke = [k for k, d in doors.items() if d["spoke"] and k not in signed]
    other = [k for k in doors if k not in signed and k not in spoke]
    seen += [f"it tried to sign in at {_doors(signed)}"] if signed else []
    seen += [f"it came in and spoke at {_doors(spoke)}"] if spoke else []
    seen += [f"it touched {_doors(other)}"] if other else []
    return f"{LEVELS[case['level']]}: " + ", and ".join(seen or ["it was here"]) + "."


def means(case: dict, router: bool = False) -> str:
    doors = case["doors"].values()
    if case["test"]:
        return "You pressed \"Test it myself\", and the box touched its own false doors."
    if case["crowd"]:
        return ("Somebody floods the box with invented addresses, or a program has gone wild. The "
                "single visitors are not listed.")
    if any(d["name"] or d["password"] for d in doors):
        out = ("Somebody at this device, or a program on it, wanted to get in. What was typed is "
               "not kept. If you, or a guest, did it out of curiosity, nothing has happened: there "
               "is nothing behind the door. If nobody did it, a harmful program may be on the "
               "device.")
    elif case["level"] == TRIES:
        out = ("First a search, then a look behind a door: scan programs work like this, some apps "
               "that look for devices, and harmful programs that spread by themselves.")
    elif case["usual"] and not case["doors"]:
        out = ("It asked for more addresses than most devices do. This is its first day here, so "
               "it is not known yet whether it always does so. Routers and smart home hubs do.")
    elif case["asked"]:
        out = ("It looked for all devices of the network. Apps that find printers, lamps and TVs "
               "do so, and smart home hubs. Somebody who has just got into a network does it too.")
        if router:
            out += (" This one is your router: it asks for every device by itself, above all after "
                    "a restart.")
    elif case["level"] == SEARCHES:
        out = ("It tried which services this box offers. Scan programs do so, and some apps that "
               "look for devices.")
    else:
        out = ("Nothing in a home needs this door. A single touch is often a mistake, or an app "
               "that looks for devices, so it is only noted.")
    if any(d["with"] == "nmap" for d in doors):
        out += " It calls itself Nmap, a well-known scan program."
    return out


def todo(case: dict, known: bool) -> List[str]:
    if case["test"]:
        return []
    if case["crowd"]:
        return ["Look at the cases just before this one: they may show where it comes from."]
    whose = "Was it you, or an app you use? Then say that it is all right."
    if case["level"] == NOTE:
        return [whose]
    if known:
        out = [whose, "If nobody can explain it, look at the device's page, and scan the device."]
    else:
        out = ["Find out whose device it is. The list of devices in your router can help."]
    return out + ["If it stays unexplained, take it off the Wi-Fi: block it in the router, or "
                  "change the Wi-Fi password. Then update it, or set it back to how it was "
                  "when new."]


def allowed(what: str) -> str:
    """What the owner has said is all right, after "it may"."""
    return {"all": "do anything", "search": "search the network"}.get(what) or \
        f"open {DOORS[what].called}"


def hole(h: dict, now: float) -> str:
    return (f"{moment(h['from'], now)} to {moment(h['to'], now)}: {WHY_NOT[h['why']]} "
            f"({length(h['to'] - h['from'])})")
