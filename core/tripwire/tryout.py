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
from typing import Any, Callable, Dict, List, Tuple

from core.radio import files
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


def _tests(config) -> Dict[str, Tuple[int, str]]:
    """How often each door was touched by a test, and in which case: {door: (n, id)}. The
    camera page counts from its login, which comes last."""
    return {door: (d["n"], case["id"]) for case in view.fresh(view.live(config)) if case["test"]
            for door, d in case["doors"].items() if door != "camera" or d["password"]}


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
        before, t = _tests(config), time.monotonic()
        wrong = {k: why for k in open_ if (why := _touch(ip, k))}
        links.append({"what": "The false doors open", "ok": not wrong, "words": " ".join(
            f"{DOORS[k].title}: {why}" for k, why in wrong.items())
            or f"{words.many(len(open_), 'door')} answered."})
        touched, t_end = [k for k in open_ if k not in wrong], time.monotonic()

        def noticed() -> str:
            """The case, as soon as every door that was touched is in it."""
            new = {k: v[1] for k, v in _tests(config).items() if v != before.get(k)}
            return new[touched[0]] if new.keys() >= set(touched) else ""
        case, took = _wait(noticed) if touched else "", time.monotonic() - t_end
        links.append({"what": "The box notices it", "ok": bool(case),
                      "words": f"After {took:.1f} s." if case else
                      "No case appeared. Restart its service: sudo systemctl restart "
                      f"{view.UNIT}"})
        if case:
            kept = _wait(lambda: any(c["id"] == case for c in shelf.stored(config, 2)))
            links.append({"what": "The case is kept", "ok": bool(kept), "words":
                          "It is on the card, marked as a test." if kept else
                          "It cannot be stored. The disk may be full."})
        log.debug("tried out in %.2f s", time.monotonic() - t)
    except OSError as e:
        return {"ok": False, "links": links,
                "words": f"The test could not begin: {e.strerror or e}."}
    finally:
        files.unlink(note)
    deaf, heard = " ".join(view.deaf(now)), now.now.get("askers") or 0
    links.append({
        "what": "It hears who searches the network", "ok": not deaf and heard > 0,
        "words": deaf or (f"{words.many(heard, 'device')} asked for others in the last hour."
                          if heard else "Nobody was heard yet. If this stays so for an hour, the "
                          "Wi-Fi keeps such questions from the box, and a search is not noticed.")})
    ok = all(link["ok"] for link in links[:3])
    return {"ok": ok and not deaf, "links": links,
            "words": "Something in the chain does not work." if not ok else
            "The false doors work, but it does not hear who searches the network." if deaf else
            "The Tripwire works."}
