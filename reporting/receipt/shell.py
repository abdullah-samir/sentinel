# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The receipt as text: ``sentinel receipt [RUN]``, and the line at the end of ``sentinel run``."""
from __future__ import annotations

from typing import Any, Callable, Dict, List, NamedTuple, Optional

from core import device_names
from reporting.receipt import words
from reporting.receipt.read import NONE, read
from reporting.receipt.view import view

FINE, LOOK, UNKNOWN = 0, 1, 2                       # exit status
DEVICES = 20
OLD = "This scan has no receipt: it is from before there were any."


class Shown(NamedTuple):
    status: int
    lines: List[str]
    data: Any


def of_run(run: dict) -> Optional[str]:
    """One line for the end of a scan, None when its record says nothing about a receipt."""
    r = read(run)
    return f"receipt:  {words.short(r)}" if r else None


def show(run: dict, label: Callable[[str], str] = str, names: Optional[Dict[str, str]] = None,
         every: bool = False) -> Shown:
    """``every``: all devices, not only the ones with the most packets."""
    v = view(run, label, names)
    if v is None:
        return Shown(UNKNOWN, [OLD], None)
    data = run["stats"]["receipt"]
    if v["state"] == NONE:
        return Shown(UNKNOWN, [v["lead"]], data)
    out = [v["lead"], *v["warnings"], ""]
    out += _table([(n["label"], n["n"], n["note"]) for n in v["numbers"]])
    if v["span"]:
        out += ["", v["span"]]
    sent_by = v["picture"]["legend"] if v["picture"] else []
    for title, rows in (("Where the packets went", v["where"]), ("What they were", v["kinds"]),
                        ("Which program sent them", v["programs"]), ("Which step", sent_by)):
        if rows:
            out += ["", title, *_table([(b["label"], b["n"], "") for b in rows])]
    out += _devices(v["devices"], every)
    if v["silent"]:
        out += ["", "Devices that fell silent"]
        out += [f"  {_who(s)}: {s['text']}" for s in v["silent"]]
        out += [f"  and {v['silent_more']} more"] * bool(v["silent_more"]) + ["", v["no_blame"]]
    if v["outside"]:
        o = v["outside"]
        out += ["", o["title"], *(
            f"  {p['address']}{' port ' + str(p['port']) if p['port'] else ''}: "
            f"{words.many(p['packets'], 'packet')} ({p['what']}), sent by {p['by'] or 'unknown'}"
            f"{', first at ' + p['first'] if p['first'] else ''}. Why: {p['why']}."
            for p in o["rows"]), *([f"  {o['more']}"] if o["more"] else [])]
    if v["own"]:
        out += ["", v["own"]["title"], *_table([(o["label"], f"{o['packets']:,}", o["data"])
                                                for o in v["own"]["rows"]]), v["own"]["note"]]
    out += ["", v["counted"], *(c["text"] for c in v["check"])]
    return Shown(LOOK if v["warn"] else FINE, out, data)


def names_of(run: dict, given: Dict[str, str]) -> Dict[str, str]:
    """What to call the devices of this scan, by their addresses: the owner's names, else their
    own. ``given``: ``core.device_names.load``."""
    hosts = {str(a["ip"]): a for a in run.get("assets") or [] if isinstance(a, dict)
             and a.get("ip")}
    shared = device_names.shared_in(hosts)
    found = {ip: given.get(device_names.key_of(ip, a, shared=shared))
             or device_names.clean(a.get("hostname")) for ip, a in hosts.items()}
    return {ip: name for ip, name in found.items() if name}


def _devices(d: Optional[dict], every: bool) -> List[str]:
    if d is None:
        return []
    rows = d["rows"] if every else d["rows"][:DEVICES]
    left = len(d["rows"]) - len(rows)
    out = ["", d["title"], *_table([(_who(r), f"{r['packets']:,}", (
        f"{r['busiest']:,} in its fastest second, {r['heard']:,} back"
        + (", fell silent" if r["silent"] else ""))) for r in rows])]
    if left:
        out.append(f"  and {left:,} more: --all lists them")
    return out + ([f"  {d['more']}"] if d["more"] else [])


def _who(row: dict) -> str:
    return f"{row['ip']} {row['name']}".strip()


def _table(rows: List[tuple]) -> List[str]:
    """Name, number, remark, one below the other. A very long name does not push the numbers of
    all the others away."""
    wide = min(48, max((len(name) for name, _, _ in rows), default=0))
    high = max((len(n) for _, n, _ in rows), default=0)
    return [f"  {name:<{wide}}  {n:>{high}}  {note}".rstrip() for name, n, note in rows]


def tried(result: Any) -> Shown:
    """What ``core.receipt.tryout.run`` has found out."""
    result = result if isinstance(result, dict) else {}
    lines = [str(line) for line in result.get("lines") or []] or ["The test said nothing."]
    return Shown(FINE if result.get("ok") is True else LOOK, lines, result)
