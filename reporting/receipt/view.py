# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The section "Scan receipt" of the report: words, rows and pictures, ready for the template.
Nothing here is HTML except the pictures, and in them every foreign word is escaped."""
from __future__ import annotations

from typing import Callable, Dict, List, Optional

from reporting.receipt import pictures, words
from reporting.receipt.read import NONE, Device, Outside, Receipt, read
from reporting.receipt.words import clock, many

ROWS = 300                                          # devices in the table
SILENT = 20
LONGEST = 40
PORT_KINDS = {"who_has": "who has this address?", "ping": "ping", "knock": "is this door open?",
              "tcp": "a connection", "udp": "a question (UDP)", "other": "something else"}


def view(run: dict, label: Callable[[str], str] = str,
         names: Optional[Dict[str, str]] = None) -> Optional[dict]:
    """None for a run without a receipt. ``label`` names a module, ``names`` the devices by
    their addresses."""
    r = read(run)
    if r is None:
        return None
    out = {"state": r.state, "lead": words.lead(r), "warn": words.needs_look(r)}
    if r.state == NONE:
        return out
    names = names or {}
    label = _short(label)
    return {**out, "warnings": [w for w in (words.part(r), words.lost(r)) if w],
            "counted": words.WHO_COUNTED, "numbers": _numbers(r, label),
            "picture": pictures.over_time(r, label), "span": _span(r),
            "where": _bars(_where(r)), "kinds": _bars((words.KINDS[k], n) for k, n in r.kinds),
            "programs": _bars(r.programs), "devices": _devices(r, label, names),
            "silent": [_silent(d, names) for d in r.silent[:SILENT]],
            "silent_more": max(0, len(r.silent) - SILENT), "silent_title":
            f"{many(len(r.silent), 'device')} fell silent", "no_blame": words.NO_BLAME,
            "outside": _outside(r, label), "own": _own(r),
            "check": [{"text": said, "warn": bad} for said, bad in words.cards(r)],
            "lookups": words.LOOKUPS if r.lookups else ""}


def _short(label: Callable[[str], str]) -> Callable[[str], str]:
    """A module's name comes from the run's file: no name is so long that it breaks a page."""
    def named(module: str) -> str:
        said = str(label(module))
        return said if len(said) <= LONGEST else said[:LONGEST - 1].rstrip() + "…"
    return named


def _numbers(r: Receipt, label: Callable[[str], str]) -> List[dict]:
    """The four numbers at the top."""
    when = ", ".join(filter(None, (clock(r.busiest_at),
                                   label(r.busiest_module) if r.busiest_module else "")))
    return [
        {"n": f"{r.packets:,}", "label": "Packets", "note": words.data(r.bytes) if r.bytes else ""},
        {"n": f"{r.asked:,}", "label": "Device" if r.asked == 1 else "Devices", "note": "and "
         f"{many(r.empty, 'address', 'addresses')} without an answer" if r.empty else ""},
        {"n": f"{r.busiest:,}", "label": "In the fastest second", "note": when},
        {"n": f"{r.outside:,}", "label": "Went somewhere else" if r.single else "Left the network",
         "note": f"besides {many(r.lookups, 'question')} for names" if r.lookups else "",
         "warn": r.unexplained > 0}]


def _span(r: Receipt) -> str:
    if not (r.begin and r.end):
        return ""
    return f"From {clock(r.begin)} to {clock(r.end)}, {words.length(r.seconds)}."


def _where(r: Receipt) -> List[tuple]:
    rows = [(f"To {many(r.asked, 'device')}", r.to_devices),
            (f"To {many(r.empty, 'address', 'addresses')} where nobody answered", r.to_empty),
            ("To everybody at once", r.to_all), ("Questions for names", r.lookups),
            ("Somewhere else" if r.single else "Out of the network", r.outside)]
    rest = r.packets - sum(n for _, n in rows)
    return rows + ([("Not told apart", rest)] if rest > 0 else [])


def _bars(rows) -> List[dict]:
    """For the report's own bars; the share is that of the longest."""
    rows = [(str(name), n) for name, n in rows if n]
    most = max((n for _, n in rows), default=1)
    return [{"label": name, "n": f"{n:,}", "pct": max(1, round(100 * n / most))}
            for name, n in rows]


def _devices(r: Receipt, label: Callable[[str], str], names: Dict[str, str]) -> Optional[dict]:
    if not r.devices:
        return None
    shown, left = r.devices[:ROWS], r.devices[ROWS:]
    more = len(left) + r.more
    return {"title": "The one device in numbers" if r.asked == 1 else
            f"All {r.asked:,} devices, one by one", "rows": [{
                "ip": d.ip, "name": names.get(d.ip, ""), "packets": d.packets,
                "busiest": d.busiest, "when": clock(d.busiest_at),
                "by": label(d.busiest_module) if d.busiest_module else "",
                "heard": d.heard, "last": clock(d.last_heard), "others": d.others,
                "silent": bool(d.silent)} for d in shown],
            "others": any(d.others for d in shown),
            "more": f"{many(more, 'more device')} with fewer packets "
                    f"{'is' if more == 1 else 'are'} not listed." if more else ""}


def _silent(d: Device, names: Dict[str, str]) -> dict:
    return {"ip": d.ip, "name": names.get(d.ip, ""), "text": words.silence(d.silent),
            "picture": pictures.fell_silent(d.silent)}


def _outside(r: Receipt, label: Callable[[str], str]) -> Optional[dict]:
    if not r.outside:
        return None
    more = r.places_more
    return {"title": "What went somewhere else" if r.single else "What left the network",
            "rows": [_place(p, label) for p in r.places],
            "more": f"{many(more, 'more address', 'more addresses')} "
                    f"{'is' if more == 1 else 'are'} not listed." if more else "",
            "note": words.EXTERNAL if any(p.allowed for p in r.places) else "",
            "warn": r.unexplained > 0}


def _place(p: Outside, label: Callable[[str], str]) -> dict:
    return {"address": p.address, "port": p.port or "", "packets": p.packets,
            "what": PORT_KINDS[p.kind], "by": ", ".join(filter(None, (
                p.program, label(p.module) if p.module else ""))), "first": clock(p.first),
            "why": "internet check, switched on" if p.allowed else "not known"}


def _own(r: Receipt) -> Optional[dict]:
    if not r.own:
        return None
    total = sum(n for _, n, _ in r.own)
    return {"title": f"What else this box sent in that time: {many(total, 'packet')}",
            "note": words.OWN, "rows": [{"label": what, "packets": n, "data": words.data(size)}
                                        for what, n, size in r.own]}
