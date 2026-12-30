# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What is shown about repairs, put in order: the short list, the small things, what is on
devices that are away, what was accepted, what was repaired. One view for the page, the
report, the command line and the front panel, so that they cannot disagree."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, NamedTuple, Optional, Tuple

from core import device_names
from core.identity import clean_text
from core.schema import SEVERITY_RANK
from reporting.repairs import check, decisions, whatif, words
from reporting.repairs.cases import Case, Device, Period, Story
from reporting.repairs.rules import Rules, load as load_rules
from reporting.repairs.whatif import Grade, Outcome

SMALL = SEVERITY_RANK["low"]               # up to here a thing to do is a small one


@dataclass
class Entry:
    """One thing to do, ready to be shown."""
    case: Case
    device: Device
    title: str
    on: str                                # the device, by the owner's name for it
    verdict: check.Verdict
    before: Grade                          # of the device
    after: Grade
    accepted: Optional[decisions.Accepted] = None
    done: str = ""                         # when somebody said so, for what no check can prove

    @property
    def id(self) -> str:
        return self.case.id

    @property
    def label(self) -> str:
        said, returns = words.LABEL[self.verdict.value], self.case.returns
        if self.verdict.value == check.STILL and self.verdict.gone:
            return "Partly repaired"
        return f"{said} {returns} times" if self.verdict.value == check.BACK and returns > 1 \
            else said

    @property
    def level(self) -> str:
        return words.LEVEL[self.verdict.value]

    @property
    def said(self) -> str:
        return words.verdict(self.verdict, self.case)

    @property
    def ends(self) -> str:
        return words.ends(self.case)

    @property
    def moves(self) -> str:
        return words.moves(self.before, self.after)

    @property
    def left(self) -> str:
        return words.left(self.accepted)

    @property
    def small(self) -> bool:
        return SEVERITY_RANK.get(self.case.worst, 0) <= SMALL and not self.case.kev


class Repair(NamedTuple):
    """One line of the history."""
    case: Case
    title: str
    on: str
    href: str
    period: Period
    returned: str                          # when it came back, "" = it did not

    @property
    def lasted(self) -> str:
        return words.lasted(self.period.until.when - self.period.since.when)

    @property
    def proof(self) -> List[words.Change]:
        return words.changes(self.period.answers)


@dataclass
class Board:
    todo: List[Entry] = field(default_factory=list)            # best first
    small: List[Tuple[str, List[Entry]]] = field(default_factory=list)   # one deed, its devices
    away: List[Entry] = field(default_factory=list)
    accepted: List[Entry] = field(default_factory=list)
    done: List[Entry] = field(default_factory=list)
    repaired: List[Repair] = field(default_factory=list)       # the newest first
    now: Outcome = field(default_factory=lambda: whatif.outcome(()))
    here: List[Device] = field(default_factory=list)           # whose grades count
    left_out: List[str] = field(default_factory=list)
    old: str = ""                          # how many are on devices that are long gone
    runs: int = 0
    fixed: int = 0                         # things to do that are repaired and stayed so

    @property
    def small_count(self) -> int:
        return sum(len(entries) for _title, entries in self.small)

    @property
    def headline(self) -> str:
        return words.headline(self.fixed, len(self.todo), len(self.accepted))


def names_of(config, story: Story) -> Dict[str, str]:
    """What the owner calls the devices."""
    moved = {old: d.key for d in story.devices.values() for old in d.old_keys}
    return device_names.follow(device_names.load(config), moved)


def called(device: Device, names: Mapping[str, str]) -> str:
    return names.get(device.key.lower()) or clean_text(device.title, 60)


def entry(case: Case, story: Story, data: dict, names: Mapping[str, str], rules: Rules,
          running: str = "", now: Optional[float] = None,
          before: Optional[Grade] = None) -> Entry:
    device = story.devices[case.device]
    before = before or whatif.grade(device)
    return Entry(case, device, words.title(case, rules), called(device, names),
                 check.verdict(case, story, data, running), before,
                 whatif.grade(device, {case.id}) if case.open else before,
                 decisions.accepted(data, case, now),
                 decisions.said_done(data, case) if case.action.listen_only else "")


def make(story: Story, data: dict, names: Mapping[str, str], running: str = "",
         now: Optional[float] = None, rules: Optional[Rules] = None) -> Board:
    """The whole view. `running`: the run that is going on; `now`: the time."""
    rules, now = rules or load_rules(), time.time() if now is None else now
    board = Board(runs=story.runs, here=[d for d in story.devices.values() if d.state == "here"])
    board.now = whatif.outcome(board.here)
    devices = [d for d in story.devices.values() if d.state != "old"]
    grades = {d.key: board.now.devices.get(d.key) or whatif.grade(d) for d in devices}
    small: Dict[str, List[Entry]] = {}
    for case in whatif.in_order(devices, [c for d in devices for c in d.cases.values() if c.open]):
        e = entry(case, story, data, names, rules, running, now, grades[case.device])
        if e.done:
            board.done.append(e)
        elif e.accepted and e.accepted.state == "on":
            board.accepted.append(e)
        elif e.device.state != "here":
            board.away.append(e)
        elif e.small:
            small.setdefault(case.action.id, []).append(e)
        else:
            board.todo.append(e)
    board.small = [(max((e.title for e in entries), key=[e.title for e in entries].count), entries)
                   for entries in small.values()]
    board.repaired = history(story, names, rules)
    board.fixed = sum(not c.open for c in story.cases)
    board.left_out = left_out(story, rules)
    board.old = words.old(sum(bool(c.open) for c in story.cases
                              if story.devices[c.device].state == "old"))
    return board


def history(story: Story, names: Mapping[str, str], rules: Optional[Rules] = None) -> List[Repair]:
    """Every time that something was proven gone, the newest first."""
    rules, out = rules or load_rules(), []
    for case in story.cases:
        device = story.devices[case.device]
        for n, period in enumerate(case.periods):
            if period.until is None:
                continue
            after = case.periods[n + 1] if n + 1 < len(case.periods) else None
            out.append(Repair(case, words.title(case, rules), called(device, names), device.href,
                              period, after.since.at if after and after.came_back else ""))
    return sorted(out, key=lambda r: -r.period.until.number)


def left_out(story: Story, rules: Rules) -> List[str]:
    """"182 are only information": what the last scan reported and nobody can repair."""
    events = rules.leave_out[0][0] if rules.leave_out else ""
    return [f"{n} {words.LEFT_OUT.get(reason) or events}"
            for reason, n in story.left_out.most_common() if reason]
