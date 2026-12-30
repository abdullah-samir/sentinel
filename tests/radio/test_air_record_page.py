# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Beside the live picture: the closer look with the USB adapter, and the recordings. What stands
there without JavaScript, what the script keeps up to date, and what its buttons ask for. The
scripts run in the small browser of test_air_page.py. Everything is invented."""
from __future__ import annotations

import pytest

from core.adapters import NO_EAR
from core.radio import air_words, part_air
from tests.dashboard.test_topology_map import _Tree, needs_node
from tests.radio.air_frames import play
from tests.radio.helpers import Lab
from tests.radio.test_air_page import (  # noqa: F401  (page and web are fixtures)
    EVIL, VIEWS, browse, minute, page, row, section, web, without_script, words)

ONE, TWO, THREE = "20261226-151000-4f3a", "20261226-143000-0b0b", "20261225-201500-00aa"


def recorded(id_=ONE, **more):
    return {"id": id_, "name": "Kitchen", "at": 1798290600.0, "seconds": 60, "state": "ready",
            "line": "A microwave oven ran for 13 seconds.", "level": "none", "adapter": True,
            "bytes": 81234, **more}


SHELF = [recorded(), recorded(TWO, name="", state="studying", line="", seconds=83),
         recorded(THREE, name=EVIL[:40], state="failed", line="The file is damaged.", seconds=600)]
RUNS = {"id": ONE, "since": 5.0, "seconds": 20, "until": 60, "adapter": True, "channel": 6,
        "by": "dashboard admin"}
CLOSER = {"channel": 6, "since": 5.0, "left": 212, "listens": True, "points": 3, "note": "",
          "who": [{"key": "02:00:00:00:00:20", "name": "camera", "share": .12, "frames": 340},
                  {"key": "02:00:00:00:00:30", "name": EVIL, "share": .004, "frames": 3}],
          "others": .05, "free": .8}


def air(**more):
    return {**VIEWS["names"], **more}


# the places of _air_record.html, by `data-rec`
AT = """const rec = name => page.querySelector(`[data-rec="${name}"]`);
        const items = () => rec("list").children, press = (li, name) => li.all().find(n => n.tag === "button" && !n.gone() && n.words() === name).click();
"""


# --------------------------------------------------------------------------- without JavaScript
def test_the_recordings_stand_there_without_javascript(page):  # noqa: F811
    html = page(air(recordings=SHELF))
    part = section(html)
    text = words(part)
    for said in ("Kitchen 26 Dec, 15:10, 1 min A microwave oven ran for 13 seconds. Open",
                 "26 Dec, 14:30 1:23 min The box is studying it. Open",
                 "25 Dec, 20:15, 10 min The file is damaged. Open"):
        assert said in text
    links = [n[1]["href"] for n in _Tree(html).all("a", part)]
    assert f"/radio/recording/{ONE}" in links and f"/radio/recording/{ONE}/picture.png" in links
    assert f"/radio/recording/{ONE}/study.html" in links
    assert f"/radio/recording/{TWO}/study.html" not in links       # there is none yet
    assert f"/radio/recording/{THREE}/looks.csv" in links
    assert "<img" not in html and "49" not in text
    assert not {"button", "input", "form"} & set(without_script(part))


def test_on_a_read_only_page_recordings_can_only_be_read(page):  # noqa: F811
    part = section(page(air(recordings=SHELF), readonly=True))
    inside = _Tree("")
    assert not inside.all("button", part) and not inside.all("form", part)
    text = words(part)
    assert "Recordings Kitchen" in text and "Record it" not in text


# --------------------------------------------------------------------------- recording
@needs_node
def test_record_asks_for_what_is_chosen(page):  # noqa: F811
    out = browse(page(air()), AT + """
        const boxes = rec("begin").querySelectorAll("input").filter(n => n.attrs.name === "minutes"), said = [];
        boxes.forEach(b => { b.type = "radio"; b.value = b.attrs.value; b.checked = "checked" in b.attrs; });
        rec("name").value = "  Oven  "; const go = async () => { rec("begin").on.submit({ preventDefault() {} }); await settle(); said.push(asked.at(-1)); };
        await go(); boxes[0].checked = false; boxes[3].checked = true; rec("name").value = ""; rec("adapter").checked = true; await go();
        window.history.replaceState(0, "", "/radio?show=wifi-11"); await go();
        return said;""")
    assert out == [
        ["record", {"minutes": 1, "adapter": False, "channel": None, "name": "Oven"}],
        ["record", {"minutes": 0, "adapter": True, "channel": 6, "name": ""}],
        ["record", {"minutes": 0, "adapter": True, "channel": 11, "name": ""}]]


@needs_node
def test_a_minute_can_be_recorded_beside_the_picture_with_one_press(page):  # noqa: F811
    out = browse(page(air()), AT + """
        rec("quick").click(); await settle(); const said = [asked.at(-1)];
        send(D.v); pulse({ ...D.minute, record_left: 12 }); said.push(rec("quick").words(), rec("quickleft").words());
        rec("quick").click(); await settle(); said.push(asked.at(-1)); send(D.views.names); said.push(rec("quick").words(), rec("quickleft").words());
        return said;""", v=air(recording=RUNS), minute=minute(row()))
    assert out == [["record", {"minutes": 1, "adapter": False, "channel": None, "name": ""}],
                   "Stop recording", "Recording, 0:12 left", ["record_stop", {}],
                   "Record a minute", ""]


@needs_node
def test_the_adapter_can_only_be_ticked_when_it_is_free_and_else_it_says_why(page):  # noqa: F811
    why = "There is no second USB Wi-Fi adapter."
    out = browse(page(air()), AT + """
        rec("adapter").checked = true; const said = [rec("adapter").disabled, rec("adapterwhy").words()];
        send(D.v); said.push(rec("adapter").disabled, rec("adapter").checked, rec("adapterwhy").words());
        return said;""", v=air(adapter={"free": False, "why": why}))
    assert out == [False, "", True, False, why]


@needs_node
def test_while_it_records_the_time_left_and_stop_stand_there(page):  # noqa: F811
    out = browse(page(air()), AT + """
        const said = [], look = () => said.push([rec("begin").gone(), rec("runs").gone(), rec("runsfor").words(), Math.round(parseFloat(rec("runsbar").style.width)), rec("runswith").words()]);
        look(); send(D.runs); look(); pulse({ ...D.minute, record_left: 15 }); look();
        named("Stop and keep it").click(); await settle(); said.push(asked.at(-1));
        send(D.open); pulse({ ...D.minute, record_left: 500 }); look(); send(D.v); look();
        return said;""", runs=air(recording=RUNS), v=air(), minute=minute(row()),
        open=air(recording={**RUNS, "until": None, "adapter": False, "channel": None,
                            "seconds": 100}))
    beside = "With the USB adapter on channel 6"
    assert out[0][:2] == [False, True] and out[-1][:2] == [False, True]
    assert out[1] == [True, False, "0:40 left of 1 min", 33, beside]
    assert out[2] == [True, False, "0:15 left of 1 min", 75, beside]
    assert out[3] == ["record_stop", {}]
    assert out[4] == [True, False, "for 1:40, until you stop it", 17, ""]


# --------------------------------------------------------------------------- the list
@needs_node
def test_the_script_writes_the_list_as_the_page_did(page):  # noqa: F811
    html = page(air(recordings=SHELF))
    out = browse(html, AT + """
        const first = items().map(li => li.words()); send(D.v);
        const kept = items().slice(); send(D.v);
        return [first, items().every((li, i) => li === kept[i]), items().map(li => li.querySelectorAll("a").filter(a => !a.gone()).map(a => a.attrs.href))];
        """, v=air(recordings=SHELF))
    texts, same, links = out
    assert same and links[0] == [f"/radio/recording/{ONE}", *(
        f"/radio/recording/{ONE}/{f}" for f in ("picture.png", "looks.csv", "recording.json",
                                                "study.html"))]
    assert len(links[1]) == len(links[2]) == 4                     # no study to download
    page_said = [words(li) for li in _Tree("").all("li", section(html)) if "data-id" in li[1]]
    assert [t.replace(" Rename Delete", "") for t in texts] == page_said


@needs_node
def test_a_new_recording_is_added_and_its_sentence_follows(page):  # noqa: F811
    out = browse(page(air(recordings=SHELF[1:])), AT + """
        const said = [items().length], old = items()[0]; send(D.studies); said.push(items().length, items()[1] === old, items()[0].children[2].words());
        send(D.ready); said.push(items()[0].children[2].words()); return said;""",
        studies=air(recordings=[recorded(state="studying", line=""), *SHELF[1:]]),
        ready=air(recordings=SHELF))
    assert out == [2, 3, True, "The box is studying it.", "A microwave oven ran for 13 seconds."]


@needs_node
def test_renaming_and_deleting_with_two_presses(page):  # noqa: F811
    out = browse(page(air(recordings=SHELF)), AT + """
        const li = items()[0], form = li.querySelector("form"), box = form.querySelector("input"), said = [form.gone()];
        press(li, "Rename"); said.push(form.gone(), box.value, active === box);
        box.value = "Oven"; form.on.submit({ preventDefault() {} }); await settle(); said.push(asked.at(-1), form.gone());
        press(li, "Delete"); said.push(asked.length); later(5000);           // too slow: nothing has happened
        press(li, "Delete"); said.push(asked.length); press(li, "Really delete?"); await settle(); said.push(asked.at(-1));
        return said;""")
    assert out == [True, False, "Kitchen", True, ["record_rename", {"id": ONE, "name": "Oven"}],
                   True, 1, 1, ["record_delete", {"id": ONE}]]


# --------------------------------------------------------------------------- the closer look
@needs_node
def test_the_closer_look_is_offered_for_a_wifi_channel_only(page):  # noqa: F811
    why = "The USB Wi-Fi adapter carries the Pi's own connection."
    out = browse(page(air()), AT + """
        const said = [], look = () => said.push([rec("closer").gone(), rec("closerstart").words(), rec("closerstart").disabled, rec("closerwhy").words()]);
        look(); named("11").click(); look(); rec("closerstart").click(); await settle(); said.push(asked.at(-1));
        named("Bluetooth").click(); look(); named("Channel 6, yours").click(); send(D.busy); look(); return said;""",
        busy=air(adapter={"free": False, "why": why}))
    assert out[0][0] is True and out[1] == [False, "Listen closely on channel 11", False, ""]
    assert out[2] == ["closer", {"channel": 11}] and out[3][0] is True
    assert out[4] == [False, "Listen closely on channel 6", True, why]


@needs_node
def test_the_tab_for_5_ghz_offers_its_own_channel(page):  # noqa: F811
    """On each tab the button is for that band; what runs is shown on both."""
    out = browse(page(air()), AT + """
        const said = [], look = () => said.push([rec("closer").gone(), rec("on").words(), rec("closerstart").gone(), rec("closerstart").words(), rec("closerstart").disabled, rec("closerwhy").words()]);
        send(D.can); look(); named("5 GHz").click(); look(); rec("closerstart").click(); await settle(); said.push(asked.at(-1));
        send(D.runs); look(); named("2.4 GHz").click(); look(); send(D.none); named("5 GHz").click(); look(); return said;""",
        none=air(far={"channel": 36, "free": False, "why": NO_EAR["5"]}),
        can=air(far={"channel": 36, "free": True, "why": ""}, adapter={"free": False, "why": "In use."}),
        runs=air(far={"channel": 36, "free": True, "why": ""}, closer={**CLOSER, "channel": 36}))
    assert out[0][0] is True, "no channel of 2.4 GHz is chosen"
    assert out[1] == [False, "Wi-Fi channel 36 (5 GHz)", False,
                      "Listen closely on channel 36 (5 GHz)", False, ""]
    assert out[2] == ["closer", {"channel": 36}]
    assert out[3][:3] == out[4][:3] == [False, "Wi-Fi channel 36 (5 GHz)", True]
    assert out[5][0] is True, "without a stick nothing is in the way"


@needs_node
def test_what_the_adapter_hears(page):  # noqa: F811
    rows = [[340, .2]] * 10 + [[900, .55]] * 10 + [None] * 5 + [[100, .1]] * 200
    out = browse(page(air()), AT + """
        send(D.v); pulse({ ...D.minute, closer: { n: 1000, ms: 100, rows: D.rows } }); run(600);
        const said = [rec("share").words(), rec("frames").words(), rec("sharethen").words(), rec("framesthen").words(), rec("closerleft").words(), rec("points").words()];
        said.push(rec("who").children.map(li => [li.children[0].words(), li.children[2].words(), li.children[1].firstChild.style.width]));
        said.push(!!rec("sharegraph").getContext("2d").drawn, page.all().filter(n => n.tag === "img").length);
        named("Stop listening closely").click(); await settle(); said.push(asked.at(-1));
        send(D.ended); said.push(rec("closernow").gone(), rec("closerwhy").words());
        return said;""", v=air(closer=CLOSER), rows=rows, minute=minute(row()),
        address="?show=own",
        ended=air(adapter={"free": True, "why": air_words.NEAR["long"]}))
    assert out[:2] == ["20 %", "340"]
    assert out[2] == "Highest in these 30 seconds: 55 %"
    assert out[3] == "Highest in these 30 seconds: 900" and out[4] == "3:32 left"
    assert out[5] == "3 access points of others heard on this channel."
    who = out[6]
    assert [w[:2] for w in who] == [["camera", "12 %"], [" ".join(EVIL.split()), "under 1 %"],
                                    ["Others, not your devices", "5 %"], ["Nobody heard", "80 %"]]
    assert who[0][2] == "12%" and out[7:9] == [True, 0]
    assert out[9] == ["closer_stop", {}] and out[10:] == [True, air_words.NEAR["long"]]


@needs_node
def test_on_a_read_only_page_it_only_shows_what_runs(page):  # noqa: F811
    out = browse(page(air(), readonly=True), AT + """
        named("11").click(); send(D.v); pulse({ ...D.minute, record_left: 5 });
        return [rec("who").children.length, [rec("closer"), rec("all")].flatMap(n => n.all()).filter(n => n.tag === "button").length, asked];
        """, v=air(closer=CLOSER, recording=RUNS, recordings=SHELF), minute=minute(row()))
    assert out == [4, 0, []]


@needs_node
def test_hostile_values_break_nothing(page):  # noqa: F811
    bad = [{"recordings": EVIL, "recording": EVIL, "closer": EVIL, "adapter": EVIL},
           {"recordings": [None, 7, {"id": EVIL}, {"id": "../../x"}, {"id": ONE, "seconds": EVIL}],
            "recording": {}, "closer": {}, "adapter": {}},
           {"recording": {k: EVIL for k in RUNS}, "closer": {k: EVIL for k in CLOSER}},
           {"closer": {**CLOSER, "who": [None, EVIL, {"name": 5}, {"name": "a", "share": 1e300}]}}]
    out = browse(page(air()), AT + """
        const said = [];
        D.bad.forEach(v => { send({ ...D.views.names, ...v }); pulse({ ...D.minute, closer: v.closer, record_left: v.recording }); run(100); said.push(items().length); });
        return [said, page.all().filter(n => n.tag === "img").length, at("names").words().length > 5];
        """, bad=bad, minute=minute(row()))
    assert out == [[0, 1, 0, 0], 0, True]


# --------------------------------------------------------------------------- with the real part
@needs_node
@pytest.mark.parametrize("minutes", [1])
def test_a_real_recording_from_the_press_to_the_list(page, tmp_path, minutes):  # noqa: F811
    lab = Lab(tmp_path, part_air.AirPart, addition=True)
    play(lab, download=11)
    lab.run(6)
    lab.watch("air", 5)
    assert lab.ask("air", "record", minutes=minutes, adapter=False, name="Real one").ok
    lab.run(20)
    runs, left = lab.view("air"), lab.watch("air", 1)[-1]["record_left"]
    lab.run(45)
    after = lab.view("air")
    out = browse(page(VIEWS["never"]), AT + """
        send(D.runs); pulse({ ...D.minute, record_left: D.left }); const said = [rec("runs").gone(), rec("runsfor").words()];
        send(D.after); said.push(rec("runs").gone(), items().map(li => li.children[0].words())); return said;
        """, runs=runs, after=after, left=left, minute=minute(row()))
    assert out == [False, f"0:{left:02d} left of 1 min", True, ["Real one"]] and 30 < left < 45
