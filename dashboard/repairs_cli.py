# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""`sentinel repairs`: the same list as the page, and the same check. ``core.cli`` only
dispatches; a check runs in its one slot for scans.

Exit status of the list: 0 nothing to do, 1 something to do, 2 cannot tell. Of a check: 0
repaired and proven, 1 still there, 2 not proven or not started, 3 another scan is running."""
from __future__ import annotations

import sys
from typing import Callable, List

from core.schema import make_run_id
from dashboard import launcher
from reporting.repairs import board, cases, check, decisions, words
from reporting.repairs.board import Entry
from reporting.repairs.rules import load as load_rules

PROVEN, TO_DO, UNKNOWN = 0, 1, 2


def _entry(e: Entry) -> List[str]:
    on = e.on if e.device.ip in ("", e.on) else f"{e.on} ({e.device.ip})"
    lines = [f"  {e.id}  {e.title}, on {on}", f"            {e.ends} {e.moves}"]
    if e.verdict.value != check.UNCHECKED:
        lines.append(f"            {e.label}. {e.said}")
    return lines + ([f"            {e.left}"] if e.left else [])


def show(config, every: bool = False) -> int:
    """The list. `every`: also the small things, and those of devices that are away."""
    story = cases.load(config)
    if not story.runs:
        print("no saved scan yet, so nothing is known: sentinel run full_audit")
        return UNKNOWN
    b = board.make(story, decisions.load(config), board.names_of(config, story))
    print(f"{b.headline}. The network has grade {b.now.network.letter}, and "
          f"{words.plural(b.now.total, 'point')} on all devices together.")
    for e in b.todo:
        print("\n" + "\n".join(_entry(e)))
    groups = [("Small things", [e for _title, few in b.small for e in few]),
              ("On devices that were not there in the last scan", b.away),
              ("Left as it is", b.accepted + b.done)]
    for name, entries in groups:
        if entries and every:
            print(f"\n{name}:")
            for e in entries:
                print("\n".join(_entry(e)))
        elif entries:
            print(f"\n{name}: {len(entries)} (sentinel repairs --all)")
    if b.old:
        print(f"\n{b.old}")
    if b.todo:
        print("\nHow each is done: page Repairs of the dashboard. After a repair: "
              "sentinel repairs check ID")
    return TO_DO if b.todo else PROVEN


def run_check(config, case_id: str, scan: Callable[..., int]) -> int:
    """Check one thing to do again. `scan`: (config, workflow, target, options, run_id,
    started) -> exit status, in the appliance's one slot; it calls started() when it has it."""
    story = cases.load(config)
    case = story.find(case_id)
    if case is None:
        print(f"error: no thing to do has the id {case_id!r}; `sentinel repairs --all` lists "
              "them", file=sys.stderr)
        return UNKNOWN
    device = story.devices[case.device]
    plan = check.plan(case, device, root=config.nmap_privileged, neighbours=check.neighbours())
    if plan.why_not:
        print(f"no check: {plan.why_not}", file=sys.stderr)
        return PROVEN if not case.open else UNKNOWN
    names, rules = board.names_of(config, story), load_rules()
    print(f"checking: {words.title(case, rules)}, on {board.called(device, names)} "
          f"({plan.target}). It takes {words.about(plan.seconds)}.")
    run_id = make_run_id(plan.workflow, plan.target)

    def started() -> None:              # not before: a check that may not start proves nothing
        try:
            decisions.note_check(config, case, run_id)
        except OSError as e:
            print(f"note: which run checked it could not be stored: {e}", file=sys.stderr)
    status = scan(launcher.config_from_options(config, plan.options, plan.target, plan.workflow),
                  plan.workflow, plan.target,
                  launcher.enrichment_from_options(config, plan.workflow, plan.options), run_id,
                  started)
    if status:
        return status if status > UNKNOWN else UNKNOWN
    story = cases.load(config)
    case = story.find(case.id)
    if case is None:
        return UNKNOWN
    e = board.entry(case, story, decisions.load(config), names, rules)
    print(f"\n{e.label}. {e.said}")
    for change in words.changes(case.periods[-1].answers):
        print(f"  before: {change.before}\n  now:    {change.after}. {change.why}")
    return {check.REPAIRED: PROVEN, check.STILL: TO_DO}.get(e.verdict.value, UNKNOWN)
