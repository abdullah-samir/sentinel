# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the internet connection lacks, the record of its dropouts, and "Restart network".

Whether there is internet is what the provisioning service has found out, as everywhere on the
panel. What is missing follows from what the kernel knows: no network, no address, a router
that does not answer. Only to tell "no internet behind the router" from "names are not found"
this sends something itself, because nothing else can tell the two apart: one connection to each
of two well-known addresses, closed at once, and two names; only while there is no internet, and
once a minute at most.
"""
from __future__ import annotations

import json
import select
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from core import provisioning_iface
from display import facts as F
from display import facts_pi as P
from display.dropouts import Record
from display.facts import SKIP_INTERFACES, Facts, Source
from display.model import Repair

# The parts that deploy/README.md installs, and what the root part notes for the panel.
SCRIPT = Path("/usr/local/libexec/sentinel-network-restart")
UNIT = Path("/etc/systemd/system/sentinel-network-restart.service")
STATE = Path("/run/sentinel-network/state.json")
STEPS = ("reconnect", "services", "driver", "hotspot")
LONGEST_S = 900                                 # systemd has ended it before that

PUBLIC, PORT = ("1.1.1.1", "8.8.8.8"), 443
NAMES = "connectivitycheck.gstatic.com", "one.one.one.one"      # one alone may be blocked
ASK_S = 60.0


# --------------------------------------------------------------------------- #
# Restart network
# --------------------------------------------------------------------------- #
def read_repair(facts: Facts) -> dict:
    installed = SCRIPT.is_file() and UNIT.is_file()
    try:
        said = json.loads(P._read(STATE) or "{}")
        began = float(said["began"])
    except (ValueError, TypeError, KeyError, RecursionError):
        return {"repair": Repair(installed)}
    now = facts.clock()
    step = str(said.get("step") or "start") if said.get("running") is True else ""
    fault, helped = str(said.get("fault") or ""), str(said.get("helped") or "")
    ended = said.get("ended") if isinstance(said.get("ended"), (int, float)) else None
    if step and not 0 <= now - began <= LONGEST_S:      # it ended without a word
        step, ended, fault = "", began, "" if helped else "cut off"
    if step:
        ended = None
    if facts.cache.get("repaired") != ended:            # what was found before says nothing now
        facts.cache["repaired"] = ended
        facts.cache.pop("behind the router", None)
    tried = said.get("tried") if isinstance(said.get("tried"), list) else []
    return {"repair": Repair(
        installed, step, began, float(said.get("step_began") or began),
        tuple(s for s in STEPS if s in tried), said.get("link") == "cable",
        helped if helped in STEPS else "", fault, F._count(said.get("seconds")), ended,
        said.get("hotspot") == "missing")}


# --------------------------------------------------------------------------- #
# what is missing
# --------------------------------------------------------------------------- #
def _joined() -> bool:
    """Is an adapter in a network, but without an address in it?"""
    for folder in provisioning_iface.SYS_NET.iterdir():
        if not folder.name.startswith(SKIP_INTERFACES) and (folder / "device").exists() \
                and P._read(folder / "operstate") == "up" and P._read(folder / "type") == "1" \
                and not F._address(folder.name):
            return True
    return False


def _router_answers(gateway: str) -> bool:
    """Does the kernel know which device has the router's address? It asks for that whenever
    something is sent, so without an answer the entry is empty or gone."""
    for line in P._read(F.PROC_NET / "arp").splitlines()[1:]:
        cols = line.split()
        if len(cols) > 3 and cols[0] == gateway and int(cols[2], 16) & 2:
            return True
    return not gateway                          # none is needed


def _reached(timeout: float = 2.0) -> bool:
    """Does one of the public addresses take a connection? Both are asked at the same time."""
    lines = [socket.socket(socket.AF_INET, socket.SOCK_STREAM) for _ in PUBLIC]
    try:
        for line, address in zip(lines, PUBLIC):
            line.setblocking(False)
            line.connect_ex((address, PORT))
        waiting = list(lines)
        while waiting:
            done = select.select([], waiting, [], timeout)[1]
            if any(not line.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) for line in done):
                return True
            if not done:
                return False
            waiting = [line for line in waiting if line not in done]
        return False
    except OSError:
        return False
    finally:
        for line in lines:
            line.close()


def _behind(facts: Facts) -> str:
    """The router answers and the internet does not: is it the way there, or only the names?"""
    asked, now = facts.cache.get("behind the router"), facts.clock()
    if asked is None or now - asked[0] >= ASK_S:
        found = "internet"
        if _reached():
            # With names as well there is internet, and the service has not noticed it yet.
            found = "" if F._ask(["getent", "ahostsv4", *NAMES]) else "names"
        asked = facts.cache["behind the router"] = (now, found)
    return asked[1]


def missing(facts: Facts) -> Optional[str]:
    """What the internet lacks, "" for nothing, None when nobody knows."""
    uplink = F._uplink()
    if not uplink:
        return "address" if _joined() else "link"
    said = P._internet(facts, uplink)
    if said != "no":
        facts.cache.pop("behind the router", None)
        return {"yes": "", "sign in": said}.get(said)
    return _behind(facts) if _router_answers(P._gateway(uplink)) else "router"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def read_dropouts(facts: Facts) -> dict:
    t, now = facts.clock(), _now()
    record = facts.cache.get("dropouts")
    if record is None:
        record = facts.cache["dropouts"] = Record(facts.config, t, now)
    lacks = missing(facts)
    wifi = facts.values("wifi").get("wifi")
    changed = facts.cache.setdefault("lacked", lacks) != lacks
    if changed:                                 # the pages show what these say, too
        facts.cache["lacked"] = lacks
        facts.soon("network")
        facts.soon("links")
    if changed or wifi and wifi.changing:       # does somebody choose another network just now?
        facts.soon("wifi")
    repair = facts.values("repair").get("repair")
    radio = facts.values("radio").get("radio")      # on a walk with the box there are dead spots
    record.look(lacks, facts.clock(), now, expected=bool(
        repair and repair.step or radio and radio.carried or wifi and wifi.changing))
    return {"fault": lacks, "dropouts": record.shown()}


SOURCES = (
    Source("repair", read_repair, 5, 60, ("network",), 1, direct=True),
    # It is the record, so it goes on whatever is on the screen. It reads a few small files.
    Source("dropouts", read_dropouts, 10, 10, ("network",), 5, direct=True),
)
