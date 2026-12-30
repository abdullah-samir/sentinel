# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Is the receipt right? A trial of the whole chain on this very box, in about two seconds.

It plays a scan that is allowed to talk to the router and to nobody else. It sends a number of
small packets there that it counts itself, some from a program that it starts, and a single one
to an address that exists only in documents. The receipt has to find exactly these, and to say
of the last one that it left the network. The router throws the packets away.

    sentinel receipt test
"""
from __future__ import annotations

import socket
import subprocess
import sys
from typing import Any, Dict, List

from core.receipt.book import KERNEL
from core.receipt.places import routers
from core.receipt.run import begin

NOWHERE = "192.0.2.1"                       # RFC 5737: for documents, nobody has it
DISCARD = 9                                 # the port whose service throws everything away
OURS, STARTED = 100, 20                     # packets: from this thread, from a program it starts
_SEND = ("import socket, sys\n"
         "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
         "print(sum(s.sendto(b'sentinel', (sys.argv[1], int(sys.argv[2]))) == 8"
         " for _ in range(int(sys.argv[3]))))\n")


def run(config) -> Dict[str, Any]:
    """{"ok": whether every number was right, "lines": what was found, in plain words}. Never
    raises."""
    try:
        return _run(config)
    except (OSError, ValueError, subprocess.SubprocessError) as e:
        return {"ok": False, "lines": [f"The trial did not get to its end: {e}"]}


def _run(config) -> Dict[str, Any]:
    router = next((r for r in sorted(routers()) if "." in r), "")
    if not router:
        return {"ok": False, "lines": ["This box has no way to a router just now, so there is "
                                       "nowhere to send the packets of the trial."]}
    # Nobody is told: a scan that runs at the same time keeps its numbers on the screens.
    receipt = begin(config, "receipt-test", [router], shown=False)
    try:
        ours = _send(router, OURS)
        started = int(subprocess.run(
            [sys.executable, "-I", "-S", "-c", _SEND, router, str(DISCARD), str(STARTED)],
            capture_output=True, text=True, timeout=10, check=True).stdout)
        nowhere = _send(NOWHERE, 1)
    finally:
        record = receipt.finish()
    if record["state"] != "ok":
        return {"ok": False, "lines": [record["why"]]}
    return _compare(record, router, ours, started, nowhere)


def _send(address: str, packets: int) -> int:
    """How many the kernel took."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        return sum(s.sendto(b"sentinel", (address, DISCARD)) == 8 for _ in range(packets))


def _compare(record: Dict[str, Any], router: str, ours: int, started: int,
             nowhere: int) -> Dict[str, Any]:
    left = {o["address"]: o["packets"] for o in record["outside"]}
    # Not from the list of devices: a router that throws the packets away without a word is not in
    # it, because it holds only those that answered.
    found = record["kinds"]["udp"] - sum(o["packets"] for o in record["outside"]
                                         if o["kind"] == "udp")
    # The kernel may have asked who has the router's address, or refused something for us.
    kernels = sum(p["packets"] for p in record["programs"] if p["name"] == KERNEL)
    extra = record["total"]["packets"] - kernels - found - sum(left.values())
    right = [found == ours + started, left == {NOWHERE: nowhere} and nowhere == 1, extra == 0]
    lines: List[str] = [
        f"To the router: {ours + started} packets sent ({ours} by this program, {started} by one "
        f"that it started), {found} counted.",
        f"To {NOWHERE}, an address that exists only in documents: {nowhere} sent, "
        f"{left.get(NOWHERE, 0)} counted"
        + (", and the receipt says that it left the network." if right[1] else ".")]
    others = sorted(set(left) - {NOWHERE})
    if others or extra:
        n = extra + sum(left[address] for address in others)
        lines.append(f"Counted, but not sent by this trial: {n} packets"
                     f"{' to ' + ', '.join(others[:3]) if others else ''}.")
    lines += [f"All that left through {c['iface']} meanwhile: {c['counted']} counted, {c['card']} "
              "by the card's own counter." for c in record["cards"] if c["counted"] or c["card"]]
    lines.append("The receipt is right." if all(right) else "The receipt is WRONG.")
    return {"ok": all(right), "lines": lines}
