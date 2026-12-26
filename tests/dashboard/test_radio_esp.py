# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The ESP pages with the radio features: cases instead of hundreds of raw alarms, and no pop-up
for what the own router does all day."""
from __future__ import annotations

import asyncio
import json
import time

import pytest

from dashboard import esp_control
from tests.dashboard.radio_web import EVIL, make_web, plain, save_run
from tests.dashboard.test_esp_control import FakeBridge
from tests.radio import simboard as sim

ALARM = {"t": "detection", "type": "deauth_flood_src", "severity": "high", "mac": sim.ROUTER,
         "title": "Deauth flood", "evidence": "10 in 1 s", "timestamp": "2026-12-20T10:00:00Z"}


def _case(**more) -> dict:
    now = time.time()
    return {"kind": "disconnect", "verdict": "attack", "level": "bad", "on": True, "runs": True,
            "first": now - 60, "last": now - 2, "count": 412, "source": sim.ROUTER,
            "title": "Probably an attack on your Wi-Fi", "words": "Somebody throws devices off.",
            "signs": [], "facts": [["Network", "Lab-WiFi"]], **more}


ROUTER = _case(kind="router", verdict="unclear", level="note", title="Probably your router",
               words="Probably your router sent these itself.", count=268)
EARS = {"state": "ok", "level": "good", "since": 0, "until": 600, "watched": "board",
        "ears": [{"key": "board", "share": .97, "seconds": 600, "channel": 6}]}
DEAF = {**EARS, "ears": [{**EARS["ears"][0], "share": .3}]}


def _proof(*cases, router=None) -> dict:
    return {"state": "ok", "level": "note", "incidents": list(cases), "router": router}


def _page(tmp_path, parts, alarms=()) -> str:
    web = make_web(tmp_path, parts)
    web.app_state.esp_bridge = FakeBridge(status={"channel": 6}, detections=list(alarms))
    return web.get("/esp").text


def test_without_the_features_the_page_is_the_one_of_before(tmp_path):
    page = _page(tmp_path, None, [ALARM])
    assert "Recent detections (1)" in page and "/radio#" not in page
    assert "In the name of" in page and "Offender" not in page and "What it was" not in page
    assert "Wi-Fi alarms" not in plain(page)


def test_todays_board_with_the_alarms_of_the_own_router(tmp_path):
    page = _page(tmp_path, {"proof": _proof(router=ROUTER)}, [ALARM] * 200)
    said = plain(page)
    assert "Probably your router" in said and "Raw alarms (200)" in said
    assert "your router, not proven" in said                    # behind each raw line
    assert "lv-bad" not in page and "banner warn" not in page
    assert page.index("Probably your router") < page.index("Raw alarms")


def test_an_attack_stands_first(tmp_path):
    page = _page(tmp_path, {"proof": _proof(_case(), router=ROUTER)}, [ALARM])
    assert page.index("Probably an attack") < page.index("Probably your router")
    assert "lv-bad" in page and 'href="/radio#radio-proof"' in page and "Lab-WiFi" in page


@pytest.mark.parametrize("more, title, calm", [
    ({}, "No attack detections", True),                         # nobody counted: as before
    ({"ears": EARS}, "No attack heard", True),
    ({"ears": DEAF}, "Too weak to say", False),
    ({"ears": DEAF, "jam": {"verdict": "strong"}}, "Hardly any Wi-Fi is heard now", False),
    ({"ears": EARS, "jam": {"verdict": "unclear"}}, "Hardly any Wi-Fi is heard now", False)])
def test_what_stands_there_when_no_alarm_came(tmp_path, more, title, calm):
    page = _page(tmp_path, {"proof": _proof(), **more})
    assert f"<h3>{title}</h3>" in page and page.count("<h3>") == 1
    assert ("is-plain\"" in page) is not calm


def test_a_weak_ear_is_said_above_the_routers_own_alarms_but_not_above_an_attack(tmp_path):
    page = _page(tmp_path / "a", {"proof": _proof(router=ROUTER), "ears": DEAF}, [ALARM])
    assert page.index("Too weak to say") < page.index("Probably your router")
    page = _page(tmp_path / "b", {"proof": _proof(_case()), "ears": DEAF}, [ALARM])
    assert "Too weak to say" not in page


def test_how_long_it_listened(tmp_path):
    guard = {"state": "ok", "heard_day": .97, "begun": time.time() - 5 * 86400}
    page = _page(tmp_path, {"proof": _proof(), "guard": guard})
    assert "It listened 23 of the last 24 hours." in page


def _run(web, radio=None) -> str:
    finding = {"finding_id": "f-0001", "module": "blue.esp_sensor", "type": "deauth_flood_src",
               "severity": "high", "target": sim.ROUTER, "title": "t", "evidence": "e",
               "timestamp": "2026-12-20T10:00:00Z"}
    save_run(web.config, workflow="esp_monitor", findings=[finding], radio=radio)
    return web.get("/esp").text


def test_a_finished_run_with_and_without_a_record(tmp_path):
    before = _run(make_web(tmp_path / "a"))
    assert "Recent detections (1)" in before and "Raw alarms" not in before
    record = {"proof": {"cases": [_case(on=False, runs=False)], "rows": [], "headline": "x"}}
    page = _run(make_web(tmp_path / "b"), record)
    assert "Probably an attack on your Wi-Fi" in page and "Raw alarms (1)" in page
    assert "/radio#" not in page                               # no engine runs: no link to it
    own = {"proof": {"cases": [], "rows": [{"source": sim.ROUTER, "alarms": 9, "verdict": "own"}],
                     "headline": "Your router sent them"}}
    assert "Your router sent them." in _run(make_web(tmp_path / "c"), own)


def test_words_from_the_air_stay_text(tmp_path):
    case = _case(title=EVIL, words=EVIL, facts=[["Network", EVIL]])
    page = _page(tmp_path, {"proof": _proof(case)}, [{**ALARM, "evidence": EVIL}])
    assert "<script>alert" not in page and "\u202e" not in page.split("Raw alarms")[0]


# --- the live console ---------------------------------------------------------------------- #
def _frames(said=None, frame=ALARM) -> dict:
    async def drive():
        gen = esp_control.esp_stream_events(FakeBridge(frames=[("line", json.dumps(frame))]),
                                            idle_timeout=.05, said=said)
        try:
            await gen.__anext__()
            return await gen.__anext__()
        finally:
            await gen.aclose()
    return json.loads(asyncio.run(drive()).split("data: ", 1)[1])


def _broken(frame):
    raise RuntimeError("no")


def test_the_console_says_what_an_alarm_was():
    before = _frames()
    told = _frames(lambda f: ("your router, normal", "none"))
    assert told == {**before, "text": before["text"] + " · your router, normal",
                    "said": "your router, normal", "level": "none"}
    assert "level" not in before and set(before) == {"t", "obj", "text", "heartbeat"}


@pytest.mark.parametrize("said", [None, _broken, lambda f: ("", ""), lambda f: None])
def test_when_nobody_can_say_the_line_is_the_one_of_before(said):
    assert _frames(said) == _frames()


def test_only_alarms_are_judged():
    assert "said" not in _frames(lambda f: ("x", "bad"), {"t": "scan_result", "modules": []})


def test_the_control_page_links_to_the_live_picture_only_when_it_runs(tmp_path):
    page = make_web(tmp_path / "a", {"proof": _proof()}).get("/esp/control").text
    assert "/radio#radio-air" in page and "also stops the radio guard" in page
    page = make_web(tmp_path / "b").get("/esp/control").text
    assert "/radio#" not in page and "radio guard" not in page
