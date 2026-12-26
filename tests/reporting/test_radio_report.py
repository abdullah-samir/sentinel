# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The radio features in a whole report, over three invented evenings: today's board and nothing
going on, the board with the radio addition and nothing going on, and a bad evening on which
everything happens at once. A reader must find the attack in the first lines, no fact three
times, no calm sentence that contradicts it, and no address of a stranger."""
from __future__ import annotations

import copy
import re

import pytest

from core.radio import record
from reporting import report_engine
from tests.radio.test_together import AP, H, T, records

LAMP, CAMERA = "00:00:5E:00:53:34", "00:00:5E:00:53:35"
LAMP_AP, NEXT_DOOR = "02:00:5E:00:53:34", "00:00:5E:00:53:C1"
STRANGERS = ["00:00:5E:00:53:D1", "02:00:5E:00:53:D2", "00:00:5E:00:53:D3"]
DAYS = ("today", "calm", "bad")

DOOR = {"id": "d1", "kind": "hotspot", "where": "left", "sure": True, "open": True,
        "imitated": False, "level": "bad", "device": {"key": LAMP.lower(), "name": "lamp",
                                                      "mac": LAMP, "ip": "192.0.2.34",
                                                      "kind": "lamp"},
        "one_of": [], "ssid": "Lamp-1234", "bssid": LAMP_AP, "channel": 1, "rssi": -60,
        "now": False, "first": T, "last": T + 900, "seen": 1, "looks": 4, "back": None,
        "users": 0, "title": "lamp opened its own hotspot", "means": "Without a password, anybody "
        "nearby can get at the device, past your router.", "todo": "Unplug it and plug it in "
        "again.", "why": "Its radio address is made from the one of this device.", "guests": ""}


def _doors(*doors) -> dict:
    return {"state": "ok", "why": "", "headline": "h", "level": "bad" if doors else "good",
            "since": T, "until": T + 2400, "doors": list(doors), "known": 6, "no_mac": 0,
            "others": 7, "own_heard": True, "unknown_point": None, "asked": {},
            "checked": {"at": T + 900, "seconds": 120, "channels": "all", "networks": 8,
                        "own_heard": True, "problem": ""}}


def _roll(*missing) -> dict:
    rows = [{"mac": mac, "key": mac.lower(), "name": name, "kind": "", "ip": ip, "signal": "fair",
             "now": False, "guess": "asleep", "short": "asleep", "scan": True,
             "why": "It was heard on your Wi-Fi, but gave no answer. It may sleep."}
            for name, mac, ip in missing]
    return {"state": "ok", "why": "", "headline": "h", "level": "note" if rows else "good",
            "source": "scan", "answered": 5, "heard": 4 + len(rows), "both": 4, "unheard": 1,
            "missing": rows, "missing_n": len(rows), "since": T, "until": T + 900,
            "listened": {"seconds": 600, "by": "adapter"},
            "unknown": {"n": 0, "proven": False, "list": []}, "asked": {"n": 0, "back": []},
            "names": {"both": [], "unheard": []}, "notes": []}


def _finding(n: int, module: str, ftype: str, severity: str, target: str, title: str,
             *tags: str) -> dict:
    return {"finding_id": f"f-{n:04}", "module": module, "type": ftype, "severity": severity,
            "target": target, "title": title, "detail": "", "evidence": "", "timestamp": "",
            "tags": ["wireless", *tags]}


def evening(day: str) -> dict:
    """A finished scan of a small network with everything that listens to the radio."""
    radio = copy.deepcopy(records(day != "today"))
    radio.update(doors=_doors(), rollcall=_roll())
    findings, silent = [], []
    assets = [{"ip": f"192.0.2.{n}", "mac": AP if n == 1 else f"00:00:5E:00:53:{n:02X}",
               "alive": True, "open_ports": [80], "extra": {}} for n in range(1, 6)]
    assets += [
        {"ip": AP, "mac": AP, "kind": "wifi_ap", "ssid": "Lab-WiFi", "channel": "6",
         "signal": "-53", "encryption": "WPA2", "extra": {"network": "own", "own_by": "address"}},
        {"ip": NEXT_DOOR, "mac": NEXT_DOOR, "kind": "wifi_ap", "ssid": "Next door",
         "channel": "11", "signal": "-80", "encryption": "WPA2", "extra": {}},
        *({"ip": mac, "mac": mac, "kind": "wifi_client", "signal": "-70",
           "extra": {"bssid": NEXT_DOOR}} for mac in STRANGERS)]
    recon = {"wireless": True, "interfaces": ["wlan0"], "hosts_alive": 5, "seconds": 600,
             "wifi_dbm": -60}
    radio["reach"].update(level="good", headline="Strong where this scan ran", here={
        "at": T, "signal": -60, "word": "strong", "network": "Lab-WiFi"})
    if day != "bad":
        radio["proof"].update(level="good", cases=[])
    else:
        recon["wifi_dbm"] = -81
        radio["reach"].update(level="note", headline="Weak where this scan ran", here={
            "at": T, "signal": -81, "word": "weak", "network": "Lab-WiFi"})
        radio["jam"].update(level="bad", disturbed_s=240, verdict="clear", spells=[
            {"from": T + 300, "to": T + 540, "verdict": "strong", "in_run": True, "cut": False,
             "lasts": False, "again": False, "pauses": [], "signs": []}], steps=["Recon (nmap)"])
        radio.update(doors=_doors(DOOR), rollcall=_roll(("camera", CAMERA, "192.0.2.35")))
        silent = [{"ip": "192.0.2.34", "mac": LAMP}, {"ip": "192.0.2.35", "mac": CAMERA}]
        assets.append({"ip": LAMP_AP, "mac": LAMP_AP, "kind": "wifi_ap", "ssid": "Lamp-1234",
                       "channel": "1", "signal": "-60", "encryption": "OPEN",
                       "extra": {"network": "neighbour", "hotspot_of": "lamp"}})
        findings = [
            _finding(1, "blue.esp_sensor", "deauth_flood_src", "critical", AP,
                     "Forged disconnect messages in the name of your access point",
                     "deauth:forged", "asset:192.0.2.1"),
            _finding(2, "blue.jam_check", "radio_jam", "medium", "Wi-Fi channel 6",
                     "Strong signals disturbed the Wi-Fi for 4 min", "radio", "asset:192.0.2.1"),
            _finding(3, "blue.side_doors", "own_device_hotspot", "high", LAMP_AP,
                     "lamp opened its own hotspot", "radio", "asset:192.0.2.1")]
    steps = [{"module": m, "status": "ran", "seconds": s} for m, s in (
        ("red.recon_nmap", 1200), ("blue.esp_sensor", 60), ("blue.jam_check", 1),
        ("blue.side_doors", 1))]
    return {"schema_version": 1, "run_id": f"20260314T140000_full_spectrum_{day}",
            "workflow": "full_spectrum", "started_at": "2026-03-14T14:00:00+00:00",
            "finished_at": "2026-03-14T14:40:00+00:00", "target": "192.0.2.0/24",
            "findings": findings, "assets": assets,
            "stats": {"status": "complete", "radio": radio, "steps": steps, "recon": recon,
                      "discovery": {"hosts": 5, "known_unresponsive": silent},
                      "rf": {"band": "quiet", "heard_seconds": 2400, "window_seconds": 2400,
                             "sweep": "done", "other_devices": 31}}}


@pytest.fixture(scope="module")
def reports() -> dict:
    """day -> (context, page as text, Markdown)"""
    out = {}
    for day in DAYS:
        context = report_engine.build_context(evening(day))
        page = report_engine.render_html(context)
        page = page.split("<body", 1)[1].split("<script", 1)[0]
        out[day] = (context, re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", page)),
                    report_engine.render_markdown(context))
    return out


@pytest.mark.parametrize("day", ["today", "calm"])
def test_a_calm_evening_warns_of_nothing(reports, day):
    context, page, text = reports[day]
    assert context["banners"] == []
    assert not [g for g in context["coverage"]["gaps"] if g["key"].startswith("radio")]
    assert not [b["key"] for b in context["radio_told"]["blocks"] if b["look"]]
    for said in (page, text):
        assert "Probably somebody nearby" not in said and "disturbed for" not in said
        assert "31" in said                                    # strangers are a number


def test_todays_board_gets_no_line_for_managers_and_the_addition_a_careful_one(reports):
    assert reports["today"][0]["exec_summary"]["radio"] is None
    line = reports["calm"][0]["exec_summary"]["radio"]
    assert line and line["text"].startswith("No attack on your Wi-Fi was heard in 40 minutes")


def test_a_bad_evening_begins_with_what_happened(reports):
    context, _page, text = reports["bad"]
    first = text.split("## Scan coverage")[0]
    assert "Forged disconnect messages in the name of your access point" in first
    assert "lamp opened its own hotspot" in first and "disturbed" in first
    assert [b["key"] for b in context["radio_told"]["blocks"]][:3] == ["proof", "jam", "doors"]
    assert any("disturbed" in b["title"] for b in context["banners"])


def test_beside_a_proven_attack_nobody_asks_whether_there_was_one():
    """The box heard badly and still proved the attack: the alarm wins."""
    run = evening("bad")
    for gone in ("jam", "doors", "rollcall"):
        run["stats"]["radio"].pop(gone)
    run["findings"] = run["findings"][:1]
    for ear in run["stats"]["radio"]["ears"]["ears"]:
        if ear["key"] == "board":
            ear["share"] = .3
    context = report_engine.build_context(run)
    text = report_engine.render_markdown(context)
    assert "whether there was a Wi-Fi attack" not in text
    gap, = [g for g in context["coverage"]["gaps"] if g["key"] == "radio_hearing"]
    assert gap["text"] == "There can have been more Wi-Fi alarms than this scan reports."
    assert "Forged disconnect messages" in text
    run["findings"], run["stats"]["radio"]["proof"]["cases"] = [], []
    assert "whether there was a Wi-Fi attack" in report_engine.render_markdown(
        report_engine.build_context(run))              # without an attack it is worth saying


def test_no_calm_sentence_contradicts_a_bad_evening(reports):
    """(The radio guard may say that none was proven: it names the hours before the scan.)"""
    for said in reports["bad"][1:]:
        for calm in ("No attack", "No Wi-Fi attack", "so this means something", "Nothing noticed",
                     "That is normal", "switched off, asleep or gone",
                     "No hotspot of your"):
            assert calm not in said, calm


@pytest.mark.parametrize("fact", [
    "10 of 32 recorded messages", "97 of 100", "11 h 48 min", "22 of 32",
    "Without a password, anybody nearby can get at the device", "Unplug it and plug it in again",
    "It may sleep", "made-up", "An attack is only named when at least two signs",
    "Repeat the scan to be sure", "may be there all the same", "The board listened on channel 6"])
def test_no_fact_stands_three_times(reports, fact):
    context, page, text = reports["bad"]
    assert 1 <= page.replace("\u00a0", " ").count(fact) <= 2, fact
    assert 1 <= text.replace("\u00a0", " ").count(fact) <= 2, fact


@pytest.mark.parametrize("day", DAYS)
def test_no_address_of_a_stranger(reports, day):
    context = reports[day][0]
    for said in (report_engine.render_html(context), reports[day][2]):
        for mac in STRANGERS:
            assert mac.lower() not in said.lower()
        assert "3 other devices were heard. Whose they are is not known" in said \
            or "3 of them only counted: whose they are is not known" in said
        assert "of other people" not in said


def test_the_missing_devices_have_their_reasons(reports):
    gap, = [g for g in reports["bad"][0]["coverage"]["gaps"] if g["key"] == "known_silent"]
    assert gap["items"][0].endswith("it has opened its own hotspot")
    assert gap["items"][1].endswith("its Wi-Fi was heard, so it is on")


@pytest.mark.parametrize("day", DAYS)
def test_without_its_records_the_report_has_no_trace_of_the_features(day):
    """A run from before the features, or one with SENTINEL_RADIO=0."""
    run = evening(day)
    run["stats"].pop("radio")
    assert record.of(run) == {}
    context = report_engine.build_context(run)
    for said in (report_engine.render_html(context), report_engine.render_markdown(context)):
        for word in ("Radio</h2>", "## Radio", "Raw alarms", "section Radio", "radio addition",
                     "What these checks cannot tell", "Roll call"):
            assert word not in said, word
    assert context["exec_summary"]["radio"] is None
