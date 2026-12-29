# Sentinel — © 2026 Abdullah Samir. All rights reserved.
""""Test it myself": the box touches its own false doors once, and says for every link of the
chain whether it works: the doors answer, the service notices, the case is on the card.

A note in memory tells the service that the visitor with its own address is this test. Nobody
else is asked anything. What cannot be tested from here is the hearing: the box does not hear
its own questions, so it says whether it has heard those of others.
"""
from __future__ import annotations

import logging
import socket
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from core.radio import files
from core.radio.files import number
from core.tripwire import shelf, view, words
from core.tripwire.table import DOORS

log = logging.getLogger("sentinel.tripwire")

WAIT = 4.0                                  # seconds for each door, and for the case
_LOGIN = (b"POST /login HTTP/1.1\r\nHost: test\r\nConnection: close\r\n"
          b"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 19\r\n\r\n"
          b"user=test&pass=test")


def _touch(ip: str, key: str) -> str:
    """Open the door; at the camera page also sign in with an invented name. "" or what went
    wrong."""
    try:
        with socket.create_connection((ip, DOORS[key].port), WAIT, (ip, 0)) as s:
            if key == "camera":
                s.sendall(_LOGIN)
                return "" if s.recv(64).startswith(b"HTTP/1.1 401") else "It gave no answer."
            return ""
    except OSError as e:
        return f"It does not open: {e.strerror or 'no answer'}."


def _wait(true: Callable[[], Any]) -> Any:
    end = time.monotonic() + WAIT
    while time.monotonic() < end:
        said = true()
        if said:
            return said
        time.sleep(0.02)
    return None


def _case(config, doors: List[str], began: float) -> Optional[Tuple[dict, float]]:
    """The case of this test as soon as every door is in it, and the time of day then."""
    now = view.live(config)
    for case in now.now.get("cases") or ():
        if isinstance(case, dict) and case.get("test") is True and \
                number(case.get("last"), 0.0) >= began and set(doors) <= set(case["doors"]) \
                and ("camera" not in doors or case["doors"]["camera"]["password"]):
            return case, time.monotonic()
    return None


def run(config) -> Dict[str, Any]:
    """``{"ok", "words", "links": [{"what", "ok", "words"}]}``. Takes some seconds at most."""
    now = view.live(config)
    if now.state != "on":
        return {"ok": False, "links": [], "words": {
            "off": "Switch the Tripwire on first."}.get(now.state, now.why)}
    ip, open_ = now.now["home"]["ip"], [k for k, s in now.now["doors"].items() if s == "open"]
    if not open_:
        return {"ok": False, "links": [], "words": "No false door is open. Switch one on first."}
    note = shelf.live_dir(config) / "test.json"
    links: List[dict] = []
    try:
        files.write_json(note, {"until": time.monotonic() + 30})
        began, t = time.time() - 1, time.monotonic()
        wrong = {k: why for k in open_ if (why := _touch(ip, k))}
        links.append({"what": "The false doors open", "ok": not wrong, "words": " ".join(
            f"{DOORS[k].title}: {why}" for k, why in wrong.items())
            or f"{words.many(len(open_), 'door')} answered."})
        touched, t_end = [k for k in open_ if k not in wrong], time.monotonic()
        found = _wait(lambda: _case(config, touched, began)) if touched else None
        links.append({"what": "The box notices it", "ok": bool(found),
                      "words": f"After {max(0.0, found[1] - t_end):.1f} s." if found else
                      "No case appeared. Restart its service: sudo systemctl restart "
                      f"{view.UNIT}"})
        if found:
            kept = _wait(lambda: any(c["id"] == found[0]["id"] for c in shelf.stored(config, 2)))
            links.append({"what": "The case is kept", "ok": bool(kept), "words":
                          "It is on the card, marked as a test." if kept else
                          "It cannot be stored. The disk may be full."})
        log.debug("tried out in %.2f s", time.monotonic() - t)
    except OSError as e:
        return {"ok": False, "links": links,
                "words": f"The test could not begin: {e.strerror or e}."}
    finally:
        files.unlink(note)
    ears, heard = now.now.get("ears") or {}, now.now.get("askers") or 0
    deaf = " ".join(str(e.get("why")) for e in ears.values() if not e.get("on"))
    links.append({
        "what": "It hears who searches the network", "ok": not deaf and heard > 0,
        "words": deaf or (f"{words.many(heard, 'device')} asked for others in the last hour."
                          if heard else "Nobody was heard yet. If this stays so for an hour, the "
                          "Wi-Fi keeps such questions from the box, and a search is not noticed.")})
    ok = all(link["ok"] for link in links[:3])
    return {"ok": ok, "links": links,
            "words": "The Tripwire works." if ok else "Something in the chain does not work."}
