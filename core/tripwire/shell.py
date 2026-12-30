# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""``sentinel tripwire``: the page of the Tripwire as lines for a terminal."""
from __future__ import annotations

from typing import Any, List, NamedTuple

from core.radio.known import known
from core.radio.protocol import text
from core.tripwire import settings, tryout
from core.tripwire.view import view

NOTHING, LOOK, UNKNOWN = 0, 1, 2           # the exit status
VERBS = ("status", "cases", "on", "off", "test")
CASES_MOST, WIDTH = 30, 300


class Shown(NamedTuple):
    lines: List[str]
    data: Any                              # the same for --json
    status: int


def do(config, verb: str) -> Shown:
    if verb == "test":
        said = tryout.run(config)
        return Shown([f"{'ok ' if x['ok'] else '-- '} {x['what']}. {x['words']}"
                      for x in said["links"]] + [said["words"]], said,
                     NOTHING if said["ok"] else UNKNOWN)
    if verb in ("on", "off"):
        try:
            settings.switch(config, verb == "on")
        except OSError as e:
            why = f"That could not be saved: {e.strerror or e}."
            return Shown([why], {"ok": False, "why": why}, UNKNOWN)
        said = f"The Tripwire is switched {verb}."
        return Shown([said], {"ok": True, "words": said}, NOTHING)
    v = view(config, known(config))
    lines = _cases(v) if verb == "cases" else _status(v)
    status = LOOK if v["new"] else NOTHING if v["state"] == "on" else UNKNOWN
    return Shown([text(line, WIDTH) for line in lines], v, status)


def _status(v: dict) -> List[str]:
    out = [v["headline"] + ".", *filter(None, (v["why"], v["trouble"], *v["ears"]))]
    if v["state"] == "on":
        out.append(f"Listens at {v['home']['ip']} since {v['since']}.")
    out += [f"  {d['port']:>5}  {d['title']}: {d['state']}" + (f". {d['why']}" if d["why"] else "")
            for d in v["doors"] if d["on"]] if v["on"] else []
    return out + ([f"{v['new']} not seen yet: sentinel tripwire cases"] if v["new"] else [])


def _cases(v: dict) -> List[str]:
    out = []
    for c in v["cases"][:CASES_MOST]:
        about = ", ".join(filter(None, (c["ip"], c["mac"])))
        out.append(f"{c['at']}  {c['title']}  [{c['kind']}]" + (f"  ({about})" if about else ""))
    out += [f"and {len(v['cases']) - CASES_MOST} older ones"] * (len(v["cases"]) > CASES_MOST)
    out += [f"and {len(v['fine'])} that are all right, or a test"] * bool(v["fine"])
    return out or ["No case in the last 30 days.", v["silence"]]
