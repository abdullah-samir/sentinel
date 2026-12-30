# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Repairs in the report of one scan: what to do first after it, and what has been proven
repaired since."""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Tuple

from reporting.repairs import board, cases, words
from reporting.repairs.rules import load as load_rules

log = logging.getLogger("sentinel.repairs")

FIRST = 5
SINCE = 12


def first(run: dict, config, most: int = FIRST) -> Tuple[List[Dict[str, Any]], int]:
    """The best things to do after this scan alone, and how many more there are."""
    rules = load_rules()
    alone = cases.build([run], rules, keep=True, escalate=cases.escalates(config))
    nothing: Dict[str, dict] = {"accepted": {}, "done": {}, "checks": {}}
    b = board.make(alone, nothing, board.names_of(config, alone), rules=rules)
    return [{"title": e.title, "on": e.on, "ip": e.device.ip, "ends": e.ends, "moves": e.moves,
             "severity": e.case.worst, "kev": e.case.kev} for e in b.todo[:most]], \
        max(0, len(b.todo) - most)


def part(run: dict, config) -> Dict[str, Any]:
    """``{"first": [...], "more": n, "since": [...]}``; empty when something goes wrong: a
    report is worth having without it. "First" comes from this scan alone, so the report of an
    old scan stays as it was. "Since" comes from all of them."""
    out: Dict[str, Any] = {"first": [], "more": 0, "since": []}
    try:
        out["first"], out["more"] = first(run, config)
        story, rules = cases.load(config), load_rules()
        of_this = set(story.filed.get(str(run.get("run_id")), {}).values())
        number = next((r.number for r in story.moments if r.run_id == run.get("run_id")), None)
        if number is None:
            return out
        out["since"] = [{"title": r.title, "on": r.on, "at": words.day(r.period.until.at, True),
                         "back": words.day(r.returned) if r.returned else "",
                         "proof": r.proof[0]}
                        for r in board.history(story, board.names_of(config, story), rules)
                        if r.case.id in of_this and r.proof
                        and r.period.since.number <= number < r.period.until.number][:SINCE]
    except Exception as e:  # noqa: BLE001 — see above
        log.warning("the report has no part about repairs (%s: %s)", type(e).__name__, e)
    return out
