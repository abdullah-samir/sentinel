# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Pairs of scans, and what the second one proves. The number that counts: how often
"repaired" is said although nothing was repaired. It has to be none."""
from __future__ import annotations

import pytest

from reporting.repairs import cases, check
from tests.repairs.world import (FTP, MEDIA, NEW_MAC, PC, PC_MAC, SSH, TELNET, TV, TV_MAC, WEB,
                                 check as fault, cve, finding, host, recheck, scan)

WAS = host(ports={23: TELNET, 80: WEB})


def _case(runs, action="telnet", device=TV_MAC):
    story = cases.build(runs)
    return story, next(c for c in story.cases if c.action.id == action and c.device == device)


def _verdict(runs, action="telnet", device=TV_MAC, noted=True):
    story, case = _case(runs, action, device)
    data = {"accepted": {}, "done": {}, "checks": {case.id: {"run_id": runs[-1]["run_id"]}}
            if noted and runs[-1]["workflow"] == "recheck" else {}}
    return check.verdict(case, story, data)


def test_a_closed_port_is_repaired_when_the_device_answers_elsewhere():
    said = _verdict([scan(0, WAS), recheck(60, host(ports={80: WEB}), closed=[23, 2323])])
    assert said.value == "repaired" and said.at.startswith("2026-03-01T13:00")


def test_it_is_still_there():
    said = _verdict([scan(0, WAS), recheck(60, WAS, closed=[2323])])
    assert (said.value, said.gone, said.left) == ("still_there", 0, 1)


def test_nothing_was_checked_yet():
    assert _verdict([scan(0, WAS)]).value == "not_checked"
    assert _verdict([scan(0, WAS), scan(60, WAS)]).value == "not_checked"


# --- the second scan proves nothing: (what it saw, the reason it has to give) --------------
ONLY_WEB = host(ports={80: WEB})
UNPROVEN = {
    "asleep": (recheck(60), "no_answer"),
    "silent port": (recheck(60, ONLY_WEB, silent=[23]), "silent"),
    "every port is silent": (recheck(60, host(), silent=[23, 80, 2323],
                                     no_port_answer=[TV]), "no_answer"),
    "another device has the address": (
        recheck(60, host(mac=NEW_MAC, ports={80: WEB}), closed=[23]), "other_device"),
    "no hardware address was seen": (
        recheck(60, host(mac="", ports={80: WEB}), closed=[23]), "which_device"),
    "stopped half way": (
        recheck(60, ONLY_WEB, closed=[23], finished=False), "unfinished"),
    "the port scan was stopped": (
        recheck(60, ONLY_WEB, closed=[23], stopped=True), "unfinished"),
    "the port was not asked": (recheck(60, ONLY_WEB, asked="80"), "not_checked"),
    "the service was not read": (recheck(60, host(ports={
        80: WEB, 23: {"service": "ssh", "method": "table"}})), "no_detail"),
}


@pytest.mark.parametrize("name", UNPROVEN)
def test_silence_and_doubt_are_no_repair(name):
    second, why = UNPROVEN[name]
    if name == "the service was not read":            # port 23 is Telnet by its number alone
        second["findings"] = [f for f in second["findings"] if "23/tcp" not in f["title"]]
    said = _verdict([scan(0, WAS), second])
    assert (said.value, said.why, said.left) == ("not_proven", why, 1)


def test_a_silent_port_counts_as_closed_after_a_second_scan_at_another_time():
    first, again = (recheck(m, ONLY_WEB, silent=[23]) for m in (60, 62))
    assert _verdict([scan(0, WAS), first, again]).value == "not_proven"       # too soon after
    later = recheck(75, ONLY_WEB, silent=[23])
    story, case = _case([scan(0, WAS), first, later])
    assert check.verdict(case, story).value == "repaired"
    assert case.periods[-1].answers[0][2].why == "quiet_twice"


def test_a_service_that_moved_to_the_usual_other_port_is_still_there():
    moved = host(ports={2323: TELNET, 80: WEB})
    said = _verdict([scan(0, WAS), recheck(60, moved, closed=[23])])
    assert said.value == "still_there"
    # it moves about, so from now on two closed ports are not enough
    closed = {"closed": [23, 2323]}
    runs = [scan(0, WAS), recheck(60, moved, closed=[23]), recheck(120, ONLY_WEB, **closed)]
    assert _verdict(runs).why == "wanders"
    runs[-1] = recheck(120, ONLY_WEB, ports="all 65535 ports", **closed)
    assert _verdict(runs).value == "repaired"


def test_something_else_answers_there_now():
    now = host(ports={23: SSH, 80: WEB})
    second = recheck(60, now)
    second["findings"] = [f for f in second["findings"] if "23/tcp" not in f["title"]] + [
        finding("red.recon_nmap", "open_service", TV, "info", "ssh (23/tcp) open",
                "Service present", "23/tcp ssh Lab sshd")]
    story, case = _case([scan(0, WAS), second])
    assert not case.open and case.periods[-1].answers[0][2].facts["now"] == "Lab sshd 9.9"


def test_a_host_that_never_shows_a_hardware_address_needs_another_sign():
    def there(**ports):
        return host(mac="", ports={int(p[1:]): s for p, s in ports.items()})
    before = scan(0, there(p23=TELNET, p80=WEB))
    assert _verdict([before, recheck(60, there(p80=WEB), closed=[23])],
                    device=TV).value == "repaired"
    # nothing that was there before answers: it may be anybody
    said = _verdict([before, recheck(60, there(p22=SSH), closed=[23, 80])], device=TV)
    assert (said.value, said.why) == ("not_proven", "which_device")
    named = [dict(there(p23=TELNET), hostname="tvbox"), dict(there(), hostname="tvbox")]
    assert _verdict([scan(0, named[0]), recheck(60, named[1], closed=[23])],
                    device=TV).value == "repaired"
    said = _verdict([scan(0, named[0]), recheck(60, dict(there(), hostname="laptop"),
                                                closed=[23])], device=TV)
    assert said.value == "not_proven"


# --- matched by version ----------------------------------------------------------------------
CVES = [cve("CVE-2026-0001", 80), cve("CVE-2026-0002", 80)]
NEWER = dict(WEB, version="2.4.9", cpe="cpe:/a:lab:httpd:2.4.9")


def _updated(service, found=(), **over):
    return recheck(60, host(ports={80: service}), found=found, asked="80", **over)


def test_an_update_ends_every_fault_of_the_old_version():
    story, case = _case([scan(0, WAS, found=CVES), _updated(NEWER)], "update")
    answers = [a for _i, _w, a in case.periods[-1].answers]
    assert not case.open and {a.why for a in answers} == {"version"}
    assert answers[0].facts["was"].endswith("2.4.1") and answers[0].facts["now"].endswith("2.4.9")


def test_an_update_that_ends_only_some_of_them():
    said = _verdict([scan(0, WAS, found=CVES), _updated(
        NEWER, [cve("CVE-2026-0002", 80, program="lab:httpd:2.4.9")])], "update")
    assert (said.value, said.gone, said.left) == ("still_there", 1, 1)


@pytest.mark.parametrize("second, why", [
    (_updated(WEB), "cve_data"),                                    # the list changed
    (_updated(dict(WEB, version="", cpe="")), "no_version"),
    (_updated(NEWER, steps=["red.recon_nmap"]), "not_matched"),     # the CVE match did not run
    (_updated(NEWER, cves=10), "not_matched"),                      # with fewer CVEs than then
    (recheck(60, host(ports={8080: dict(WEB)}), asked="80,8080", closed=[80]), "moved"),
])
def test_what_is_no_update(second, why):
    said = _verdict([scan(0, WAS, found=CVES), second], "update")
    assert (said.value, said.why, said.gone) == ("not_proven", why, 0)


def test_a_service_on_another_port_every_time_is_one_lasting_problem():
    def day(n, port):
        return scan(n * 1440, host(ports={port: MEDIA, 80: WEB}),
                    found=[cve(f"CVE-2026-{i:04d}", port, program="lab:upnp:1.2")
                           for i in range(10)])
    runs = [day(n, 40000 + n) for n in range(4)]
    story, case = _case(runs, "update")
    assert len(story.cases) == 2                                    # and the web page
    assert len(case.open) == 10 and len(case.periods) == 1 and case.returns == 0
    assert all(list(i.places) == ["40003/tcp"] for i in case.open)
    # a check of the last port alone proves nothing: it has probably moved again
    said = _verdict([*runs, recheck(9000, ONLY_WEB, asked="80,40003", closed=[40003])], "update")
    assert (said.value, said.why) == ("not_proven", "wanders")
    # every port does
    said = _verdict([*runs, recheck(9000, ONLY_WEB, ports="all 65535 ports",
                                    closed=[40003])], "update")
    assert said.value == "repaired"


def test_on_two_ports_at_once_both_have_to_be_closed():
    both = host(ports={23: TELNET, 2323: TELNET, 80: WEB})
    said = _verdict([scan(0, both), recheck(60, host(ports={2323: TELNET, 80: WEB}),
                                            closed=[23])])
    assert said.value == "still_there"
    said = _verdict([scan(0, both), recheck(60, ONLY_WEB, closed=[23], silent=[2323])])
    assert (said.value, said.why) == ("not_proven", "silent")


# --- other checks ----------------------------------------------------------------------------
def test_a_check_that_ran_again_and_found_nothing():
    was = scan(0, WAS, found=[fault("http-missing-csp", 80)])
    assert _verdict([was, recheck(60, ONLY_WEB, asked="80")], "web_headers").value == "repaired"
    said = _verdict([was, recheck(60, ONLY_WEB, asked="80", steps=["red.recon_nmap"])],
                    "web_headers")
    assert (said.value, said.why) == ("not_proven", "not_checked")


def test_a_password_that_was_overheard_ends_with_its_service():
    login = finding("blue.capture_tshark", "cleartext_cred", TV, "high", "FTP login",
                    tags=["ftp", "credentials"])
    was = scan(0, host(ports={21: FTP, 80: WEB}), found=[login])
    story, case = _case([was], "ftp")
    assert len(case.open) == 2                                      # one deed ends both
    assert _verdict([was, recheck(60, ONLY_WEB, asked="21,80,2121", closed=[21, 2121])],
                    "ftp").value == "repaired"
    # it is still open: that nobody was heard this time proves nothing
    assert _verdict([was, recheck(60, host(ports={21: FTP, 80: WEB}))], "ftp").left == 2


def test_the_own_wifi_is_judged_by_what_is_heard():
    ap = "02:00:00:00:00:aa"

    def air(minutes, encryption, found=()):
        run = scan(minutes, workflow="wifi_scan", steps=["red.wifi_scan"], found=found)
        run["assets"] = [{"ip": ap, "kind": "wifi_ap", "mac": ap, "encryption": encryption,
                          "extra": {}}] if encryption else []
        return run
    weak = finding("red.wifi_scan", "wifi_wep", ap, "high", "WEP", tags=["wifi", "own_network"])
    story, case = _case([air(0, "WEP", [weak]), air(60, "")], "wifi_password", f"wifi:{ap}")
    assert case.open                                                # not heard is not gone
    story, case = _case([air(0, "WEP", [weak]), air(60, "WPA2 CCMP")], "wifi_password",
                        f"wifi:{ap}")
    assert not case.open and case.periods[-1].answers[0][2].facts["now"] == "WPA2 CCMP"


# --- the life of it --------------------------------------------------------------------------
def test_it_came_back_and_how_often():
    gone = [recheck(m, ONLY_WEB, closed=[23, 2323]) for m in (60, 180)]
    runs = [scan(0, WAS), gone[0], scan(120, WAS), gone[1], scan(240, WAS)]
    story, case = _case(runs)
    assert case.returns == 2 and check.verdict(case, story).value == "came_back"
    assert [bool(p.until) for p in case.periods] == [True, True, False]
    # and repaired once more
    story, case = _case([*runs, recheck(300, ONLY_WEB, closed=[23, 2323])])
    assert check.verdict(case, story).value == "repaired" and case.returns == 2


def test_a_new_fault_of_a_repaired_program_is_new_work_and_did_not_come_back():
    runs = [scan(0, WAS, found=CVES), _updated(NEWER), scan(120, host(ports={80: NEWER}), found=[
        cve("CVE-2026-0009", 80, program="lab:httpd:2.4.9")])]
    story, case = _case(runs, "update")
    assert len(case.open) == 1 and case.returns == 0
    assert check.verdict(case, story).value == "not_checked"


def test_two_scans_of_two_devices_do_not_answer_for_each_other():
    pc = host(PC, PC_MAC, ports={23: TELNET, 80: WEB})
    runs = [scan(0, WAS, pc), scan(60, ONLY_WEB, pc, not_open={TV: {"23/tcp": "closed"}})]
    assert not _case(runs)[1].open and _case(runs, device=PC_MAC)[1].open


def test_a_scan_that_did_not_look_changes_nothing():
    quick = scan(60, ONLY_WEB, ports="ports 80", steps=["red.recon_nmap"])
    assert _verdict([scan(0, WAS), quick]).value == "not_checked"
