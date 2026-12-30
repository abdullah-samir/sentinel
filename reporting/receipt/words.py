# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The sentences of a receipt, for readers who do not know networks and have little time.

The first sentence says everything. "Our packets" and "it fell silent" only stand side by side:
that a device stopped answering does not show why.
"""
from __future__ import annotations

from datetime import datetime
from typing import List, Optional, Tuple

from reporting.receipt.read import NONE, PARTLY, Receipt, Silence

KINDS = {"who_has": "Who has this address? (ARP)", "ping": "Are you there? (ping)",
         "knock": "Is this door open? (first packet to a port)",
         "tcp": "Talking through an open door (TCP)", "udp": "Questions to a service (UDP)",
         "other": "Something else"}
WHO_COUNTED = ("Counted by a witness in the kernel of this box, not by the scan itself: it sees "
               "every packet that leaves, and which program sent it.")
NO_BLAME = ("That a device fell silent while it was asked does not show why. It may have gone to "
            "sleep or out of range, it may protect itself against scans, or the Wi-Fi was bad for "
            "a moment.")
OWN = "This is not part of the scan. It is listed so that nothing stays hidden."
LOOKUPS = ("Questions for names (DNS) turn an address into a name and back. These went to a name "
           "server outside the network that the scan was allowed in, perhaps on the internet. "
           "Questions for the way to the router are counted with them.")
EXTERNAL = ("Switched on for this scan: checks that ask other companies on the internet. What they "
            "have sent is marked in the column Why.")
CLOSE = 50                                          # packets; or one in a hundred


def many(n: int, one: str, more: str = "") -> str:
    return f"{n:,} {one if n == 1 else more or one + 's'}"


def length(seconds: int) -> str:
    """"1 second", "95 seconds", "8 min", "13 min 32 s", "6 h 4 min"."""
    if seconds < 120:
        return many(seconds, "second")
    minutes, s = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes} min {s} s" if s else f"{minutes} min"
    return f"{minutes // 60} h {minutes % 60} min" if minutes % 60 else f"{minutes // 60} h"


def clock(at: Optional[datetime]) -> str:
    return at.strftime("%H:%M:%S") if at else ""


def data(count: int) -> str:
    """Bytes as "61 bytes", "840 kB", "1.4 MB"."""
    if count < 1000:
        return many(count, "byte")
    for unit, size in (("kB", 1e3), ("MB", 1e6), ("GB", 1e9)):
        if count < 999.5 * size or unit == "GB":
            n = count / size
            return f"{n:.0f} {unit}" if n >= 9.95 else f"{n:.1f} {unit}"
    return ""


# --------------------------------------------------------------------------- the verdict
def _sent(r: Receipt) -> str:
    """"167,830 packets, nearly all of them to 18 devices"."""
    said, asked = many(r.packets, "packet"), many(r.asked, "device")
    if not r.asked:
        empty = f"{many(r.empty, 'address', 'addresses')} where nobody answered"
        return said if not r.empty else f"{said} to {empty}" if r.to_empty >= r.packets else \
            f"{said}, {r.to_empty:,} of them to {empty}"
    if r.to_devices >= r.packets:
        return f"{said} to {asked}"
    if r.to_devices >= .95 * r.packets:
        return f"{said}, nearly all of them to {asked}"
    return f"{said}, {r.to_devices:,} of them to {asked}"


def _left(r: Receipt) -> str:
    """Whether something left the network it was allowed in, or went to another device than the
    ones it was allowed to scan."""
    if r.verdict == "outside":
        to = f", to {'at least ' if r.places_more else ''}" \
             f"{many(r.addresses, 'address', 'addresses')}" if r.places else ""
        said = f"{many(r.outside, 'packet')} went somewhere else{to}" if r.single else \
            f"{many(r.outside, 'packet')} left the network it was allowed in{to}"
        return said if r.unexplained else \
            f"{said}, for checks on the internet that were switched on"
    said = "nothing went anywhere else" if r.single else \
        "nothing left the network it was allowed in"
    return f"{said}, except {many(r.lookups, 'question')} for names" if r.lookups else said


def lead(r: Receipt) -> str:
    """Everything, in two short sentences."""
    if r.state == NONE:
        return f"This scan has no receipt of what it sent. {_sentence(r.why)}"
    if r.verdict == "listened":
        return "This receipt covers only a part of the scan. In that part it sent nothing at all." \
            if r.state == PARTLY else "This scan sent nothing at all: it only listened."
    if r.state == PARTLY:
        return f"This receipt covers only a part of the scan. In that part it sent {_sent(r)}, " \
               f"and {_left(r)}."
    return f"This scan sent {_sent(r)}. {_upper(_left(r))}."


def short(r: Receipt) -> str:
    """The same in one line, for the end of a scan on the command line."""
    if r.state == NONE:
        return f"none. {_sentence(r.why)}"
    part = "only a part was counted: " if r.state == PARTLY else ""
    return f"{part}{_sent(r)}; {_left(r)}" if r.packets else f"{part}nothing was sent"


def part(r: Receipt) -> str:
    """How much of the scan it covers, and why not all. A scan also needs some seconds before and
    after what is counted: that is no gap."""
    if r.state != PARTLY:
        return ""
    how = f"The witness counted {length(r.seconds)} of {length(r.took)}. " \
        if r.took - r.seconds > max(10, .02 * r.took) else ""
    return how + (_sentence(r.why) or "Nobody noted what is missing.")


def lost(r: Receipt) -> str:
    """Packets that are in the total, but nowhere else. A receipt that covers only a part says so
    in its reason."""
    return f"{many(r.lost, 'packet')} {'is' if r.lost == 1 else 'are'} counted without an " \
           "address, because too much happened at once." if r.lost and r.state != PARTLY else ""


def needs_look(r: Receipt) -> bool:
    """Is there something in it that somebody should read? Without a receipt there is not:
    scans worked before there were any."""
    return r.state != NONE and (r.unexplained > 0 or r.state == PARTLY or r.lost > 0
                                or any(bad for _, bad in cards(r)))


# --------------------------------------------------------------------------- the rest
def cards(r: Receipt) -> List[Tuple[str, bool]]:
    """The check from outside: for each network card a sentence, and whether it is bad news."""
    out = []
    for name, ours, own in r.cards:
        card = f"The network card {name}".strip()
        if not own and ours:
            out.append((f"{card} did not tell its own count, so there is no check from outside "
                        "for it.", False))
            continue
        apart = abs(own - ours)
        said = f"{card} counts for itself: {many(own, 'packet')}, the witness {ours:,}."
        if not apart:
            out.append((f"{said} That is the same.", False))
        elif apart <= CLOSE or apart <= .01 * own:
            out.append((f"{said} The two agree: they do not begin and end in the same moment.",
                        False))
        else:
            what = "This receipt may not hold everything." if own > ours else \
                "Some of the packets may have been dropped before the card could send them."
            out.append((f"{said} That is {apart:,} apart, more than it should be. {what}", True))
    return out


def silence(s: Silence) -> str:
    """What was asked and what came back, without a word about the reason."""
    since = f"Its last answer was at {clock(s.at)}. " if s.at else ""
    asked = f"It then got {many(s.asked, 'packet')} in {length(s.seconds)} and gave nothing back."
    return since + asked + (" After that it answered again." if s.back else
                            " It did not answer again while it was asked.")


def _sentence(why: str) -> str:
    return _upper(why.rstrip(" .")) + "." if why else ""


def _upper(said: str) -> str:
    return said[:1].upper() + said[1:]
