# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Where the radio features and the scans meet: the helpers that both sides use, and what one
step of a scan leaves for another."""
import json

import pytest

from core import notify
from core.baseline import why_silent
from core.config import Config
from core.radio import KEYS, NAMES, ONLY_RADIO, STEPS, known, link, parts, reach_words, record
from tests.radio import simboard as sim

LAMP = sim.LAMP


# --------------------------------------------------------------------------- #
# H3: why is a device missing?
# --------------------------------------------------------------------------- #
def _door(**more) -> dict:
    return {"kind": "hotspot", "sure": True, "imitated": False, "where": "away",
            "device": {"mac": LAMP}, **more}


def _run(**radio) -> dict:
    return {"stats": {"radio": radio}}


def test_a_device_that_opened_a_hotspot_is_called_so_before_all_else():
    run = _run(doors={"doors": [_door()]}, rollcall={"missing": [{"mac": LAMP}]})
    assert why_silent(run, LAMP) == why_silent(run, LAMP.lower()) == "hotspot"


@pytest.mark.parametrize("more", [
    {"sure": False}, {"imitated": True}, {"where": "beside"}, {"where": "back"},
    {"kind": "elsewhere"}, {"device": None}, {"device": {"mac": sim.CAMERA}}])
def test_what_is_only_probable_is_no_reason(more):
    assert why_silent(_run(doors={"doors": [_door(**more)]}), LAMP) == ""


def test_heard_without_an_answer_or_only_when_asked_again():
    assert why_silent(_run(rollcall={"missing": [{"mac": LAMP}]}), LAMP) == "heard"
    assert why_silent(_run(rollcall={"asked": {"back": [{"mac": LAMP}]}}), LAMP) == "heard"
    assert why_silent(_run(rollcall={"missing": [{"mac": LAMP}]}), sim.CAMERA) == ""


@pytest.mark.parametrize("run", [
    None, {}, {"stats": []}, {"stats": {"radio": "x"}}, _run(doors=7, rollcall=[]),
    _run(doors={"doors": [None, 3, {"device": "x"}]}, rollcall={"missing": {}, "asked": 1})])
def test_a_damaged_record_gives_no_reason(run):
    assert why_silent(run, LAMP) == why_silent(run, "") == why_silent(run, None) == ""


# --------------------------------------------------------------------------- #
# H4: one name for each
# --------------------------------------------------------------------------- #
def test_every_feature_has_one_name_and_every_step_exists():
    from core import registry
    registry.discover()
    assert tuple(NAMES) == KEYS and len(STEPS) == 7 and len(ONLY_RADIO) == 2
    assert set(STEPS) <= set(registry.all_modules())
    assert {p.key: p.title for p in parts.discover()} == NAMES


# --------------------------------------------------------------------------- #
# H5: did a radio listen?
# --------------------------------------------------------------------------- #
LISTENED = {
    "guard": {"heard_s": 60}, "proof": {"heard_s": 30}, "jam": {"listened_s": [60, 600]},
    "ears": {"ears": [{"key": "link"}, {"key": "board"}]}, "rollcall": {"listened": {"by": "both"}},
    "doors": {}, "air": {}}
SILENT = {
    "guard": {"heard_s": 0}, "proof": {"heard_s": None}, "jam": {"listened_s": [0, 600]},
    "ears": {"ears": [{"key": "link"}]}, "rollcall": {"listened": {"by": ""}},
    "reach": {"here": {"word": "good"}}, "find": {}, "motion": {}}


@pytest.mark.parametrize("key", LISTENED)
def test_a_record_with_an_ear_behind_it(key):
    assert record.heard(_run(**{key: {"state": "ok", **LISTENED[key]}}))
    assert not record.heard(_run(**{key: {"state": "unavailable", **LISTENED[key]}}))
    assert not record.heard(_run(**{key: {"state": "ok", "noted": True, **LISTENED[key]}}))


def test_ok_alone_is_no_listening():
    for key, more in SILENT.items():
        assert not record.heard(_run(**{key: {"state": "ok", **more}})), key
    for junk in (None, 7, "x", [], {}, [None], 10 ** 400):
        assert not record.heard(_run(jam={"state": "ok", "listened_s": junk},
                                     ears={"state": "ok", "ears": junk},
                                     rollcall={"state": "ok", "listened": junk}))


def _saved(config, name: str, day: int, **radio) -> None:
    folder = config.results_dir
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"{name}.json").write_text(json.dumps({
        "run_id": name, "started_at": f"2027-01-{day:02}T08:00:00Z",
        "finished_at": f"2027-01-{day:02}T08:10:00Z", "stats": {"radio": radio}}))


def test_the_newest_record_with_and_without_the_noted_ones(tmp_path):
    config = Config(root=tmp_path)
    _saved(config, "survey", 1, jam={"headline": "a"})
    _saved(config, "quick", 2, jam={"headline": "b", "noted": True})
    assert record.newest(config, "jam")[0] == "quick"
    assert record.newest(config, "jam", noted=False)[0] == "survey"
    assert record.newest(config, "air") is None
    assert known.runs(config)


# --------------------------------------------------------------------------- #
# H7: the strength of the own connection
# --------------------------------------------------------------------------- #
ROUTE = ("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n"
         "eth0\t00000000\t010200C0\t0003\t0\t0\t900\t00000000\t0\t0\t0\n"
         "wlan9\t00000000\t010200C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n")
WIRELESS = ("Inter-| sta-|   Quality        |   Discarded packets\n face | tus | link level noise\n"
            " wlan8: 0000   30.  -80.  -256        0\n wlan9: 0000   55.  -55.  -256        0\n")


def test_the_strength_belongs_to_the_interface_with_the_way_out(tmp_path):
    (tmp_path / "route").write_text(ROUTE)
    (tmp_path / "wireless").write_text(WIRELESS)
    assert link.here(tmp_path) == -55


@pytest.mark.parametrize("route, wireless", [
    (ROUTE.replace("wlan9", "eth1"), WIRELESS), ("", WIRELESS), (ROUTE, ""), (ROUTE, None),
    (ROUTE, WIRELESS.replace("-55.", "x")), (ROUTE, WIRELESS.replace("-55.", "0.")),
    (ROUTE, "a\nb\n wlan9: 0000\n")])
def test_over_a_cable_or_unknown_there_is_no_strength(tmp_path, route, wireless):
    (tmp_path / "route").write_text(route)
    if wireless is not None:
        (tmp_path / "wireless").write_text(wireless)
    assert link.here(tmp_path) is None


# --------------------------------------------------------------------------- #
# weak places
# --------------------------------------------------------------------------- #
def _spot(n, label, signal, why="", sure=True):
    return {"n": n, "label": label, "at": 1.0, "signal": signal, "ap": "", "why": why, "sure": sure,
            "big": None, "big_on": False}


def test_a_weak_place_was_measured_and_is_inside():
    test = {"id": 1, "outside": False, "began": 1.0, "end": 9.0, "network": "Lab-WiFi",
            "router": sim.ROUTER, "points": [], "ear": "adapter", "open": False, "more": 0,
            "alone": False, "touched": 9.0, "channels": [6],
            "spots": [_spot(1, "Hallway", -50), _spot(2, "Garage", -85), _spot(3, "Attic", None),
                      _spot(4, "Lab", None, sure=False), _spot(5, "Office", None, why="busy")]}
    assert reach_words.weak_places(reach_words.finished(test)) == {"garage", "attic"}
    assert not reach_words.weak_places(reach_words.finished({**test, "outside": True}))
    for junk in (None, 7, [], {}, {"outside": False, "spots": [None, {"label": 3}]}):
        assert reach_words.weak_places(junk) == frozenset()


# --------------------------------------------------------------------------- #
# H6: the message itself
# --------------------------------------------------------------------------- #
def test_an_event_goes_out_on_every_channel_and_a_failure_keeps_the_secret(monkeypatch, tmp_path):
    config = Config(root=tmp_path, alert_webhook_url="https://hook.invalid/secret",
                    alert_smtp_host="mail.invalid", alert_smtp_to="owner@example.invalid")
    sent = []
    monkeypatch.setattr(notify, "_post_webhook", lambda url, body: sent.append(body))
    monkeypatch.setattr(notify, "_send_email", lambda *a: (_ for _ in ()).throw(
        OSError("https://hook.invalid/secret")))
    items = [{"kind": "radio-attack", "severity": "high", "target": "", "title": "An attack"}]
    assert notify.channels(config) == ["webhook", "email"]
    assert notify.send_event(config, "An attack", "Look.", items) == {
        "webhook": "", "email": "OSError"}
    assert sent[0]["workflow"] == "radio" and sent[0]["items"] == items
    assert sent[0]["alert_count"] == 1 and sent[0]["run_id"] == ""
    assert notify.send_event(config, "x", "y", items, only=()) == {}
