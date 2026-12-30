# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The grade without some things to do is the grade that a scan without them would get, and
the three that are named first are really the best three."""
from __future__ import annotations

import random
from itertools import combinations

import pytest

from reporting import risk
from reporting.repairs import cases, whatif
from tests.repairs.world import (FTP, PC, PC_MAC, SSH, TELNET, TV, WEB, check, cve, finding,
                                 host, scan)


def _story(run):
    story = cases.build([run])
    return story, list(story.devices.values()), {(c.device, c.action.id): c for c in story.cases}


def _home():
    kev = cve("CVE-2026-0001", 80, tags=["kev"])
    chain = finding("correlate", "kev_exposed_service", TV, "critical", "Attack chain",
                    evidence=f"- blue.vuln_match|vuln|{TV}|80/tcp", tags=["chain", "kev"])
    return scan(0, host(ports={23: TELNET, 80: WEB}),
                host(PC, PC_MAC, ports={21: FTP, 22: SSH, 80: WEB}),
                found=[kev, cve("CVE-2026-0002", 80), check("http-missing-csp", 80), chain,
                       finding("blue.ids_monitor", "ids_alert", PC, "low", "an alert")])


def test_the_grade_now_is_the_one_of_the_report():
    run = _home()
    report = risk.grade_run(run)
    _, devices, _ = _story(run)
    now = whatif.outcome(devices)
    assert (now.network.letter, now.network.points) == (report["grade"], report["score"])
    for d in devices:
        there = report["hosts"][d.ip]
        assert tuple(now.devices[d.key]) == (there["grade"], there["score"]), d.ip


def test_a_device_with_nothing_but_an_alarm_counts_in_the_grade():
    case = finding("blue.tripwire", "tripwire_search", PC, "high", "office searched the network")
    run = scan(0, host(ports={80: WEB}), host(PC, PC_MAC, ports={22: SSH}), found=[case])
    story, devices, _ = _story(run)
    now = whatif.outcome(devices)
    assert (now.network.letter, now.network.points) == (
        risk.grade_run(run)["grade"], risk.grade_run(run)["score"])
    assert [c.device for c in story.cases] == ["02:00:00:00:00:20"]       # and it is no thing to do


def test_a_grade_without_the_extra_step_for_attack_chains():
    run = scan(0, host(ports={80: WEB}), found=[cve("CVE-2026-0001", 80, severity="low",
                                                    tags=["kev"])])
    for escalate in (True, False):
        story = cases.build([run], escalate=escalate)
        assert whatif.outcome(story.devices.values()).network.letter \
            == risk.grade_run(run, enabled=escalate)["grade"]


def test_a_hole_that_is_used_but_has_no_score_yet_is_on_the_list():
    run = scan(0, host(ports={443: {"service": "https"}}), found=[
        cve("CVE-2026-0001", 443, severity="info", tags=["kev"])])
    story, devices, _ = _story(run)
    assert [(c.action.id, c.kev) for c in story.cases] == [("update", True)]
    assert whatif.outcome(devices).network.letter == risk.grade_run(run)["grade"] == "D"


def test_without_a_thing_to_do_it_is_the_grade_of_a_scan_without_its_findings():
    run = _home()
    _, devices, by = _story(run)
    update = by[("02:00:00:00:00:20", "update")]
    without = dict(run, findings=[f for f in run["findings"]
                                  if f["type"] != "vuln" and "chain" not in f["tags"]])
    report, then = risk.grade_run(without), whatif.outcome(devices, {update.id})
    assert tuple(then.devices[update.device]) == (report["hosts"][TV]["grade"],
                                                  report["hosts"][TV]["score"])
    before, after = whatif.gain(devices[0], update)
    assert before.letter == "F" and after.rank < before.rank


def test_an_alarm_stays_in_the_grade_whatever_is_repaired():
    _, devices, by = _story(_home())
    everything = {c.id for c in by.values()}
    assert whatif.outcome(devices, everything).devices[PC_MAC] == ("B", 1)


def test_what_real_attackers_use_comes_first():
    _, devices, by = _story(_home())
    order = whatif.in_order(devices, by.values())
    assert order[0].kev and order[0].action.id == "update"


def _random_home(seed):
    rnd = random.Random(seed)
    hosts, found = [], []
    for n in range(rnd.randint(1, 3)):
        ip = f"192.0.2.{40 + n}"
        ports = rnd.sample([(23, TELNET), (21, FTP), (80, WEB), (22, SSH), (3389, {
            "service": "ms-wbt-server"}), (1883, {"service": "mqtt"}), (445, {
                "service": "microsoft-ds"})], rnd.randint(1, 5))
        hosts.append(host(ip, f"02:00:00:00:00:{40 + n}", ports=dict(ports)))
        found += [cve(f"CVE-2026-00{n}{i}", 80, ip, rnd.choice(["medium", "high", "critical"]),
                      tags=["kev"] if rnd.random() < .2 else []) for i in range(rnd.randint(0, 2))]
        found += [check("tls-self-signed", 443, ip, "medium")] * rnd.randint(0, 1)
    return scan(0, *hosts, found=found)


@pytest.mark.parametrize("seed", range(12))
def test_the_best_three_are_as_good_as_the_best_of_all_combinations(seed):
    story, devices, _ = _story(_random_home(seed))
    todo = story.cases

    def worth(some):
        ids = {c.id for c in some}
        return sum(c.kev for c in some), -whatif.outcome(devices, ids).total
    top = max(worth(some) for some in combinations(todo, min(3, len(todo))))
    chosen = whatif.best(devices, todo)
    assert len(chosen) == min(3, len(todo)) and worth(chosen) == top


def test_repeats_are_capped_so_the_best_are_found_together():
    """Three medium faults count 8 points like two: the first repair brings nothing alone."""
    weak = {3389: {"service": "ms-wbt-server"}, 1883: {"service": "mqtt"},
            445: {"service": "microsoft-ds"}}
    run = scan(0, host(ports=weak), *(host(f"192.0.2.{n}", f"02:00:00:00:00:{n}",
                                           ports={80: WEB}) for n in (41, 42, 43)))
    _, devices, _ = _story(run)
    chosen = whatif.best(devices, [c for d in devices for c in d.cases.values()])
    assert {c.device for c in chosen} == {"02:00:00:00:00:20"}
