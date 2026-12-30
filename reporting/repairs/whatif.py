# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What would the grade be without some of the things to do, and which bring most?

The points and letters are those of the report (``reporting.risk``), over everything that is
known to be open on a device: what the deed ends is taken out, and every conclusion (attack
chain) that rests on it goes too. The whole network has the letter of its worst device, as in
the report. On a network with several bad devices that letter moves only when the last of them
is repaired, so the points of all devices together show the progress before that.
"""
from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations
from typing import Collection, Dict, Iterable, List, NamedTuple, Sequence, Tuple

from reporting import risk
from reporting.repairs.cases import Case, Device

LETTERS = "ABCDF"
FEW = 12                                   # things to do per device that `best` combines


class Grade(NamedTuple):
    letter: str
    points: int

    @property
    def rank(self) -> tuple:
        return (LETTERS.index(self.letter), self.points)


@dataclass(frozen=True)
class Outcome:
    """The grades with some things to do ended."""
    network: Grade                         # the worst device
    total: int                             # the points of all devices together
    devices: Dict[str, Grade]


def _of_device(f: dict, device: Device) -> dict:
    """A finding as one about the device, whatever address it had that day: the points count
    one CVE once per address."""
    return dict(f, target=device.key)


def grade(device: Device, without: Collection[str] = ()) -> Grade:
    """The grade of a device, from everything open on it but the cases `without` (their ids)."""
    open_items = {(where, item.key): item for where, case in device.cases.items()
                  if case.id not in without for item in case.open}
    findings = [f for item in open_items.values() for f in item.reports()] + device.alarms + [
        chain.finding for chain in device.chains.values()
        if all(group & open_items.keys() for group in chain.groups)]
    findings = [_of_device(f, device) for f in findings]
    points = risk.score(risk.base_findings(findings))
    letter, _why = risk.apply_overlay(risk.grade_for_score(points), findings,
                                      enabled=device.escalate)
    return Grade(letter, points)


def outcome(devices: Iterable[Device], without: Collection[str] = ()) -> Outcome:
    grades = {d.key: grade(d, without) for d in devices}
    worst = max(grades.values(), key=lambda g: g.rank, default=Grade("A", 0))
    return Outcome(worst, sum(g.points for g in grades.values()), grades)


def gain(device: Device, case: Case) -> Tuple[Grade, Grade]:
    """The grade of the device now, and without this one thing to do."""
    return grade(device), grade(device, {case.id})


def in_order(devices: Sequence[Device], cases: Iterable[Case]) -> List[Case]:
    """The best first: what real attackers use, then what takes most points away, then what
    is worst, then what is there for longest."""
    of = {d.key: d for d in devices}
    before = {d.key: grade(d) for d in devices}

    def key(case: Case) -> tuple:
        after = grade(of[case.device], {case.id})
        lost = before[case.device].points - after.points
        return (not case.kev, -lost, -LETTERS.index(before[case.device].letter)
                + LETTERS.index(after.letter), -risk.finding_weight(case.worst),
                case.first.when, case.id)
    return sorted(cases, key=key)


def best(devices: Sequence[Device], cases: Sequence[Case], count: int = 3) -> List[Case]:
    """The `count` things to do that bring most together: as many as possible of those that
    real attackers use, and then most points. Taking the best single one again and again is
    not enough: repeats are capped, so of three equal faults on one device the first repair
    alone may bring nothing, and all three together much. So every small set per device is
    worked out, and the sets of the devices are put together."""
    ordered = in_order(devices, cases)
    place = {c.id: n for n, c in enumerate(ordered)}
    of_device: Dict[str, List[Case]] = {}
    for case in ordered:
        of_device.setdefault(case.device, []).append(case)
    chosen: Dict[int, Tuple[tuple, Tuple[Case, ...]]] = {0: ((0, 0, 0), ())}   # by how many
    for device in devices:
        now, sets = grade(device).points, []
        for size in range(1, count + 1):
            for some in combinations(of_device.get(device.key, [])[:FEW], size):
                gained = now - grade(device, {c.id for c in some}).points
                sets.append((size, (sum(c.kev for c in some), gained,
                                    -sum(place[c.id] for c in some)), some))
        after = dict(chosen)
        for used, (value, others) in chosen.items():
            for size, more, some in sets:
                total = tuple(a + b for a, b in zip(value, more))
                if used + size <= count and total > after.get(used + size, ((-1,), ()))[0]:
                    after[used + size] = (total, others + some)
        chosen = after
    taken = max(chosen.values(), key=lambda v: v[0])[1]
    rest = [c for c in ordered if c not in taken]         # none of them brings a point more
    return sorted([*taken, *rest[:count - len(taken)]], key=lambda c: place[c.id])
