# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The large picture of the page Radar for a home with rooms: the plan and its rules (js/radar/house-draw.js), what
is lit on it (house.js), the word, the one question of the box (question.js), the cards (cards.js), editing (house-edit.js,
house-list.js), looking back. The home is the stand-in of ``house_stand_in.py``: its answers are what the page gets here."""
from __future__ import annotations

import json
import re
import subprocess

import pytest

from tests.radio.house_stand_in import BED, HALL, KITCHEN, LIVING, SCENES, STUDY, House
from tests.radio.test_base_shown import site  # noqa: F401 - a fixture
from tests.radio.test_radar_drawer import needs_node, whole
from tests.radio.test_radar_frame import CANVAS, HISTORY, HOUSE
from tests.radio.test_radar_page import STATIC, in_browser, section  # noqa: F401 - section is a fixture

JS = STATIC / "js" / "radar"
# A window in which things have a size: D.size is that of the svg, the row above it ends 66 pixels below its edge.
SCREEN = """
      Node.prototype.getBoundingClientRect = function () { const n = this.dataset.mo, [w, h] = D.size || [860, 560];
        const r = { house: [0, 0, w, h], view: [0, 0, w, h], "house-top": [0, 6, w, 60], "edit-bar": [0, 8, w, 44], "edit-tray": [0, h - 70, w, 60], "edit-sel": [0, h - 140, 400, 56] }[n] || [0, 0, 0, 10];
        return { left: r[0], top: r[1], width: r[2], height: r[3], right: r[0] + r[2], bottom: r[1] + r[3] }; };
      Node.prototype.setPointerCapture = () => {};
      phone = { ...phone, innerWidth: D.wide || 1536, requestAnimationFrame: fn => { fn(0); return 1; } };
"""
# at: the elements of the page by name; room, thing: those of the plan; box(): every order is answered; tapped: as by a mouse
ON_PLAN = CANVAS + SCREEN + HISTORY + HOUSE + """
      Object.defineProperty(globalThis, "performance", { configurable: true, value: { now: () => clock - 1e12 } });
      const svg = () => at("house"), room = id => svg().querySelector(`[data-room="${id}"]`), thing = k => svg().querySelector(`[data-thing="${k}"]`), cls = n => n.attrs.class.split(" ").slice(1);
      const texts = c => svg().querySelectorAll("." + c).map(n => n.textContent), shown = n => { const e = at(n); return !!e && !e.closest("[hidden]"); }, press = n => at(n).click();
      const tapped = n => svg().send("click", { detail: 0, target: n }), turn = async (view, pulse_) => { clock += 1000; live(view); await box(); if (pulse_ !== undefined) pulse(pulse_); };
      const open = async (view, pulse_) => { live(view); await box(); if (pulse_) pulse(pulse_); await turn(view, pulse_); };
"""


def plan(house):
    return {"ok": True, "data": house.ask("plan").data}


@pytest.fixture
def radar(section):  # noqa: F811
    """Run the page of a home: ``radar(house, scenario)``; ``answers`` beside that of the order `plan`."""
    def run(house, scenario, answers=None, **data):
        view = house.view()
        return in_browser(ON_PLAN + "await open(D.view, D.pulse);" + scenario, page=whole(section(view)), view=view, pulse=house.pulse(),
                          answers={"plan": plan(house), **(answers or {})}, **data)
    return run


# --------------------------------------------------------------------------- #
# the rules of a plan
# --------------------------------------------------------------------------- #
FLAT = {"floors": [["f1", "Ground floor"]], "things": {
            "box": {"name": "This box", "kind": "box", "room": "s", "uv": [.4, .5], "to": ""},
            "a": {"name": "A", "kind": "device", "room": "l", "uv": None, "to": "box"}, "b": {"name": "B", "kind": "device", "room": "l", "uv": [.9, .9], "to": "box"},
            "c": {"name": "C", "kind": "device", "room": "", "uv": None, "to": ""}},
        "rooms": {"l": {"name": "Living room", "floor": "f1", "at": [0, 0, 10, 6]}, "k": {"name": "Kitchen", "floor": "f1", "at": [10, 0, 6, 4]},
                  "h": {"name": "Hall", "floor": "f1", "at": [6, 4, 10, 2]}, "s": {"name": "Study", "floor": "f1", "at": [0, 6, 7, 4]}, "o": {"name": "Office", "floor": "f1", "at": None}}}


def rules(js):
    code = f"global.window = {{}}; new Function('window', 'document', require('fs').readFileSync({json.dumps(str(JS / 'house-draw.js'))}, 'utf8'))(window, {{ createElement: () => ({{}}) }});" \
           f"const H = window.RadarHouse, S = {json.dumps(FLAT)}; console.log(JSON.stringify({js}))"
    r = subprocess.run(["node", "-e", code], capture_output=True, text=True, timeout=60, check=False)
    assert r.returncode == 0, r.stderr[-800:]
    return json.loads(r.stdout)


@needs_node
def test_of_two_rooms_over_each_other_the_smaller_one_is_on_top_and_both_are_neighbours():
    assert rules("[H.layers(S, 'f1'), H.under(S, 'f1', 8, 5), H.under(S, 'f1', 2, 2), H.under(S, 'f1', 30, 2), H.beside(S, 'h').sort(), H.beside(S, 'o')]") == \
        [["l", "s", "k", "h"], "h", "l", "", ["k", "l", "s"], []]
    assert rules("[H.gap([0,0,4,4],[4,0,4,4]), H.gap([0,0,4,4],[5,1,4,4]), H.gap([0,0,4,4],[3,3,4,4]), H.gap([0,0,4,4],[4,4,2,2])]") == [0, 1, -1, None]


@needs_node
def test_a_room_that_is_let_go_one_step_beside_another_is_pulled_to_it_and_no_plan_leaves_its_limits():
    move = "(at => { S.rooms.k.at = at; H.glue(S, 'k'); return S.rooms.k.at; })"
    assert rules(f"[{move}([11,-2,6,4]), {move}([12,0,6,3]), {move}([10,0,6,4]), {move}([30,0,6,4])]") == [[10, -2, 6, 4], [12, 1, 6, 3], [10, 0, 6, 4], [30, 0, 6, 4]]
    assert rules("[H.clamp([-900, 5, 1, 99]), H.clamp([190, 199, 40, 40])]") == [[-200, 5, 2, 40], [160, 160, 40, 40]]


@needs_node
def test_a_new_room_gets_a_size_by_its_name_and_a_free_place_that_touches_what_is_there():
    size, at, free = rules("(() => { H.put(S, 'o', 'f1'); const all = H.on(S, 'f1').filter(id => id !== 'o').map(id => H.gap(S.rooms.o.at, S.rooms[id].at));"
                           " return [H.sizeOf(S, 'h'), S.rooms.o.at, all]; })()")
    assert size == [8, 3] and sorted(at[2:]) == [5, 6] and -1 not in free and 0 in free
    assert rules("(() => { const T = { floors: S.floors, rooms: { x: { name: 'X', floor: 'f1', at: null } }, things: {} }; H.put(T, 'x', 'f1'); return T.rooms.x.at; })()") == [0, 0, 6, 5]


@needs_node
def test_everything_stands_where_its_room_is_seen_also_without_a_place_of_its_own():
    at = rules("H.places(S, 'f1')")
    assert set(at) == {"box", "a", "b"} and at["box"] == [2.8, 8, True] and at["a"][2] is False
    assert at["b"][2] is True and not (6 <= at["b"][0] <= 16 and 4 <= at["b"][1] <= 6), "the hall lies over that corner"
    assert rules("(() => { const p = H.places(S, 'f1'); return ['a', 'b'].map(k => H.under(S, 'f1', p[k][0], p[k][1])); })()") == ["l", "l"]


# --------------------------------------------------------------------------- #
# the plan on the page
# --------------------------------------------------------------------------- #
@needs_node
def test_the_likely_room_is_lit_and_named_the_possible_ones_are_faint_and_the_others_say_when(radar):
    out = radar(House().scene("2"), f"""
      return [cls(room("{KITCHEN}")), cls(room("{HALL}")), cls(room("{STUDY}")), texts("pl-sub"), room("{KITCHEN}").attrs["aria-label"], thing("d5").attrs.class, thing("d9").attrs["aria-label"],
        svg().querySelectorAll(".pl-way").filter(l => l.attrs.class.includes("is-hot")).length, thing("d8").attrs.class, at("house-edit").hidden];""")
    assert out[0] == ["is-lit"] and out[1] == ["is-also"] and out[2] == []
    assert sorted(out[3]) == sorted(["likely", "or here", "19 min ago", "52 min ago", "7 min ago"]) or {"likely", "or here"} <= set(out[3])
    assert out[4] == "Kitchen, likely. Here: Speaker, Heating." and "is-hot" in out[5] and out[6] == "Camera in Bedroom."
    assert out[7] == 3 and "k-none" in out[8] and out[9] is False


@needs_node
def test_nothing_is_lit_once_the_pulse_says_that_nothing_moves(radar):
    calm = {**House().scene("1").pulse()}
    out = radar(House().scene("2"), f"""const lit = () => cls(room("{KITCHEN}")), before = lit(); pulse(D.calm); return [before, lit(), texts("pl-sub").includes("likely")];""", calm=calm)
    assert out == [["is-lit"], [], False]


@needs_node
def test_a_line_runs_to_the_ear_that_hears_it_and_changes_only_when_that_holds(radar):
    h = House().scene("2")
    other = {**h.pulse(), "by_ear": {}}
    out = radar(h, """
      const ways = () => { const g = svg().querySelectorAll(".pl-way"), k = Object.keys(window.RadarHome.house.plan().things), to = n => thing(n).attrs.transform.match(/[\\d.]+/g).map(Number);
        const ends = g.filter(l => l.attrs.x2).map(l => [+l.attrs.x2, +l.attrs.y2].join()); return ["d12", "box"].map(n => ends.filter(e => e === to(n).join()).length); };
      const out = [ways()]; pulse(D.other); clock += 1000; await turn(D.view, D.other); out.push(ways()); clock += 3000; await turn(D.view, D.other); out.push(ways()); return out;""", other=other)
    assert out[0][0] == 4 and out[1] == out[0], "a second is not enough"
    assert out[2][0] == 0 and out[2][1] == sum(out[0])


@needs_node
def test_names_are_text_cut_where_there_is_no_room_and_whole_for_the_ear(radar):
    h = House().scene("names")
    out = radar(h, f"""return [texts("pl-name"), room("{HALL}").attrs["aria-label"], thing("d3").attrs["aria-label"], svg().querySelectorAll("img").length, svg().querySelectorAll("b").length];""")
    assert '<b>Hall</b> & "door"' in out[0] and any(n.endswith("\u2026") for n in out[0])
    assert out[1].startswith('<b>Hall</b> & "door"') and out[2].startswith("<img src=x onerror=alert(1)>") and out[3:] == [0, 0]


@needs_node
def test_on_a_phone_what_stands_close_together_is_one_dot_with_a_number(radar):
    h = House("house").scene("16")
    out = radar(h, """return [svg().querySelectorAll(".pl-dot").map(d => d.attrs["aria-label"]), svg().querySelectorAll("[data-thing]").length, at("floors").hidden, at("floors").children.map(b => [b.textContent, b.attrs["aria-pressed"], b.attrs.class.includes("is-lit")]),
      el.style["--house-h"] !== undefined];""", size=[370, 470], wide=390)
    assert out[0] and all(re.match(r"\d devices in ", x) for x in out[0]) and out[2] is False
    assert out[3] == [["Upstairs", "true", True], ["Ground floor", "false", False], ["Basement", "false", False]]


@needs_node
def test_one_floor_is_large_a_tap_keeps_it_and_after_a_minute_it_follows_again(radar):
    h = House("house").scene("16")
    out = radar(h, """
      const large = () => svg().querySelectorAll("[data-floor]").filter(g => g.attrs["aria-pressed"] === "true").map(g => g.dataset.floor)[0], minis = svg().querySelectorAll("[data-floor]");
      const out = [minis.map(g => g.attrs["aria-label"]), large()]; tapped(minis[1]); out.push(large()); await turn(D.view, D.pulse); out.push(large());
      clock += 61000; await turn(D.view, D.pulse); out.push(large()); return out;""", size=[900, 560])
    assert out[0] == ["Upstairs, shown large, something moves there.", "Ground floor.", "Basement."]
    assert out[1:] == ["f3", "f2", "f2", "f3"]


@needs_node
def test_a_guess_is_dashed_few_lines_are_hatched_and_a_watched_room_has_an_eye(radar):
    look = f"""return [svg().attrs.class, cls(room("{BED}")), cls(room("{STUDY}")), svg().querySelectorAll(".pl-eye").filter(e => e.attrs.class.includes("is-on")).length, texts("pl-sub").filter(Boolean)];"""
    guess, few, watch = (radar(House().scene(s), look) for s in ("23", "4", "5"))
    assert "is-guess" in guess[0] and few[1] == ["is-few"] and few[4] == ["few lines pass here"] and "is-guess" not in few[0]
    assert "is-watching" in watch[0] and watch[2] == ["is-lit", "is-watched"] and watch[3] == 1 and few[3] == 0


@needs_node
def test_the_plan_stays_while_the_radar_is_off_whatever_picture_was_chosen(radar):
    out = radar(House().scene("8"), f"""return [el.dataset.tab, svg().attrs.class, cls(room("{HALL}")), texts("pl-sub").filter(Boolean), thing("d3").attrs.class, shown("house-edit"), shown("rest"), svg().querySelectorAll(".pl-way").filter(l => l.attrs.x2).length];""", kept="sonar")
    assert out[0] == "plan" and "is-quiet" in out[1] and out[2] == [] and out[3] == [], "nothing is said of rooms now"
    assert "k-none" not in out[4] and out[5:7] == [True, True] and out[7] == 0, "nobody hears anything, so there are no lines"


# --------------------------------------------------------------------------- #
# the word
# --------------------------------------------------------------------------- #
@needs_node
@pytest.mark.parametrize("scene, word, small, where, large, bright", [
    ("1", "Quiet now", "last movement 6 min ago", None, False, False),
    ("2", "Movement now", "a little, for 32 s", "Kitchen, likely. Or Hall.", True, True),
    ("3", "Movement now", "a little, for 4 s", "Not sure: Hall or Living room.", True, True),
    ("4", "Movement now", "a little, for 32 s", "Near the line to Speaker, Router, Lamp by the door.", False, True),
    ("5", "Movement in Study", "for 32 s", "Study, likely.", True, True),
    ("5b", "Movement elsewhere", "for 32 s", "Kitchen, likely", True, False),
    ("5c", "Movement", "for 12 s", "It cannot say in which room.", False, False),
    ("5d", "Movement", "for 9 s", "Not sure in which room. It may be Study.", True, False),
    ("21", "Movement now", "It cannot tell your rooms apart yet, so every movement is told.", "Near the line to Speaker, Router, Lamp by the door.", False, True),
    ("22", "Movement now", "a little, for 32 s", "One moment.", False, True)])
def test_the_word_says_what_is_told_and_only_that_is_bright(radar, scene, word, small, where, large, bright):
    out = radar(House().scene(scene), """return [at("word").textContent, at("small").textContent, at("where").textContent, at("named").className.includes("is-room"), at("tile").className.includes("is-moving"),
      shown("told") && at("told-say").textContent, shown("ring"), shown("told-note")];""")
    assert out[:2] == [word, small] and out[3:5] == [large, bright]
    assert where is None or out[2] == where
    assert out[5] == ("Watching only Study" if scene.startswith("5") or scene == "21" else False) and out[6] is (bright and scene != "1" or scene == "1" and out[6])
    assert out[7] is (scene in ("5", "5b", "5c", "5d"))


@needs_node
def test_whole_home_ends_the_watching_and_can_be_taken_back(radar):
    out = radar(House().scene("5b"), """press("told-all"); await box(); const out = [sent.at(-1), at("said-words").textContent]; press("said-undo"); await box(); out.push(sent.at(-1)); return out;""",
                {"watch_rooms": {"ok": True, "words": "The whole home is told."}})
    assert out == ['watch_rooms {"ids":[],"likely":false}', "The whole home is told.", f'watch_rooms {{"ids":["{STUDY}"],"likely":false}}']


# --------------------------------------------------------------------------- #
# the one question
# --------------------------------------------------------------------------- #
ASKED = """const strip = () => shown("ask") ? [at("ask-say").textContent, at("ask-then").textContent, shown("ask-yes") && at("ask-yes").textContent, shown("ask-no") && at("ask-no").textContent] : null;"""


@needs_node
def test_the_question_of_the_box_stands_there_once_and_not_where_it_is_asked_already(radar):
    out = radar(House().scene("4"), ASKED + """
      const out = [strip(), el.className.includes("has-ask")]; go("rooms").click(); run(); out.push(strip()); at("drawer-close").click(); run(); go("history").click(); run(); out.push(!!strip()); at("drawer-close").click(); run();
      let opened = 0; el.addEventListener("walk-open", () => opened++); const n = sent.length; press("ask-yes"); await box(); out.push(opened, sent.length - n);
      el.dataset.guide = "walk"; el.send("guide"); out.push(strip()); el.dataset.guide = ""; el.send("guide");
      press("ask-no"); await box(); out.push(sent.at(-1), strip(), at("said-words").textContent); return out;""", {"answer": {"ok": True}})
    assert out[:2] == [["Walk through your rooms once.", "Then the radar can say in which room something moves.", "Begin", "Not now"], True]
    assert out[2] is None and out[3] is True, "the walk is offered in Rooms as well, not in History"
    assert out[4:6] == [1, 0] and out[6] is None
    assert out[7:] == ['answer {"id":"walk","yes":false}', None, "Good. It will ask again in a month."]


@needs_node
@pytest.mark.parametrize("scene, yes, sends", [("q-moved", True, "moved"), ("q-same", False, "same"), ("q-faces", True, "faces"), ("18", True, "home"), ("q-one", True, "one:a7"), ("19", True, "draft")])
def test_an_answer_that_opens_nothing_goes_to_the_box(radar, scene, yes, sends):
    h = House().scene(scene)
    say = h.view()["question"]["say"]
    out = radar(h, ASKED + f"""const out = [strip().slice(0, 2).join(" ").trim()]; press("{'ask-yes' if yes else 'ask-no'}"); await box(); out.push(sent.at(-1), at("said-words").textContent); return out;""",
                {"answer": {"ok": True, "words": "Good."}})
    assert out == [say, f'answer {{"id":"{sends}","yes":{str(yes).lower()}}}', "Good."]


@needs_node
def test_not_saved_can_only_be_tried_again(radar):
    out = radar(House().scene("q-unsaved"), ASKED + """const out = [strip()]; press("ask-yes"); await box(); out.push(at("said-words").textContent, at("said-undo").textContent, strip()); press("said-undo"); await box(); out.push(sent.slice(-2)); return out;""",
                {"answer": {"ok": False, "words": "It could not be saved. The card may be full."}})
    assert out[0] == ["The last change is not saved.", "The card may be full.", "Try again", False]
    assert out[1:3] == ["It could not be saved. The card may be full.", "Try again"] and out[3] is not None and out[4] == ['answer {"id":"unsaved","yes":true}'] * 2


@needs_node
def test_the_room_of_the_box_is_tapped_on_the_plan(radar):
    out = radar(House().scene("7"), ASKED + f"""
      press("ask-yes"); run(); const out = [strip(), svg().attrs.class.includes("is-pick"), is()[1]]; press("ask-no"); run(); out.push(strip()[0], svg().attrs.class.includes("is-pick"));
      press("ask-yes"); run(); key("Escape"); run(); out.push(svg().attrs.class.includes("is-pick")); press("ask-yes"); run(); tapped(thing("d5")); await box(); out.push(sent.at(-1), strip(), shown("card")); return out;""",
                {"box_room": {"ok": True, "words": "The box stands in Kitchen now."}})
    assert out[:3] == [["Tap the room where the box stands.", "", False, "Cancel"], True, " #pick"] and out[3:6] == ["In which room does this box stand?", False, False]
    assert out[6:] == [f'box_room {{"id":"{KITCHEN}","carried":false}}', None, False], "a device stands in a room, so it is that room"


# --------------------------------------------------------------------------- #
# the cards
# --------------------------------------------------------------------------- #
@needs_node
def test_a_tap_opens_a_card_and_a_second_one_escape_back_or_free_ground_close_it(radar):
    out = radar(House().scene("2"), f"""
      const card = () => ["room-card", "card", "box-card", "dot-card"].filter(shown).join(), out = [];
      tapped(room("{KITCHEN}")); run(); out.push(card(), at("room-name").textContent, at("room-here").textContent, at("room-say").textContent, at("room-help").textContent, at("room-grade").attrs["data-word"], held(), is()[1], cls(room("{KITCHEN}")));
      tapped(room("{KITCHEN}")); run(); out.push(card()); tapped(room("{HALL}")); run(); key("Escape"); run(); out.push(card()); tapped(room("{HALL}")); run(); gesture(-1); out.push(card());
      tapped(thing("router")); run(); out.push(card()); tapped(room("{HALL}")); run(); out.push(card(), is()[1]); tapped(svg()); run(); out.push(card(), is()[1]); return out;""")
    assert out[0:3] == ["room-card", "Kitchen", "Here: Speaker, Heating."] and out[3] == "Noticed in 27 of 45 seconds on your walk." and out[4] == "An extra ear in Kitchen would help most."
    assert out[5:9] == ["weakly", "room-name", " #card", ["is-lit", "is-sel"]] and out[9:12] == ["", "", ""]
    assert out[12] == "card" and out[13:15] == ["room-card", " #card"] and out[15:] == ["", ""]


@needs_node
def test_a_room_is_watched_renamed_and_deleted_and_everything_can_be_taken_back(radar):
    ask = "Delete Kitchen? 2 devices will stand in no room. The radar will not name it any more. You can bring it back."
    out = radar(House().scene("2"), f"""
      const out = [], undo = async () => {{ press("said-undo"); await box(); out.push(sent.at(-1)); }}, open_ = () => {{ if (!shown("room-card")) tapped(room("{KITCHEN}")); }};
      open_(); press("room-watch"); await box(); out.push(sent.at(-1)); await undo();
      press("room-name-go"); out.push(held(), at("room-word").value); at("room-word").value = " Cooking  corner "; at("room-rename").send("submit", {{ preventDefault() {{}} }}); await box(); out.push(sent.at(-1), at("room-name").textContent); await undo();
      press("room-delete"); await box(); run(); out.push(sent.at(-1), at("room-q-say").textContent, at("room-q-then").textContent, at("room-q-yes").textContent, at("room-q").className, shown("room-watch"), held());
      key("Escape"); run(); out.push(shown("room-q"), shown("room-card")); press("room-delete"); await box(); press("room-q-yes"); await box(); out.push(sent.at(-1), shown("room-card")); await undo(); return out;""",
                {"watch_rooms": {"ok": True, "words": "Only Kitchen is told."}, "room_name": {"ok": True, "words": "It is called Cooking corner now."}, "room_back": {"ok": True, "words": "Kitchen is back."},
                 "room_gone": [{"ok": False, "words": ask, "data": {"ask": ask}}, {"ok": False, "words": ask, "data": {"ask": ask}}, {"ok": True, "words": "Kitchen is deleted."}]})
    assert out[:2] == [f'watch_rooms {{"ids":["{KITCHEN}"],"likely":false}}', 'watch_rooms {"ids":[],"likely":false}']
    assert out[2:6] == ["room-word", "Kitchen", f'room_name {{"id":"{KITCHEN}","name":"Cooking corner","was":"Kitchen"}}', "Cooking corner"]
    assert out[6] == f'room_name {{"id":"{KITCHEN}","name":"Kitchen","was":"Cooking corner"}}'
    assert out[7:12] == [f'room_gone {{"id":"{KITCHEN}","sure":false}}', "Delete Kitchen?", ask[16:], "Delete Kitchen", "rd-ask is-gone"] and out[12:14] == [False, "room-q"]
    assert out[14:16] == [False, True] and out[16:18] == [f'room_gone {{"id":"{KITCHEN}","sure":true}}', False] and out[18] == f'room_back {{"id":"{KITCHEN}"}}'


@needs_node
def test_a_room_that_was_not_on_the_walk_offers_the_walk_when_it_is_to_be_watched(radar):
    h = House().scene("2")
    h.rooms[KITCHEN].walked = False
    out = radar(h, f"""let opened = 0; el.addEventListener("walk-open", () => opened++); tapped(room("{KITCHEN}")); press("room-watch"); await box(); run(); const out = [at("room-q-say").textContent, at("room-q-yes").textContent, at("room-say").textContent];
      press("room-q-yes"); run(); out.push(opened, shown("room-card")); return out;""", {"watch_rooms": {"ok": False, "words": "Walk through it first."}})
    assert out == ["Walk through it first.", "Begin", "Not on your walk, so it is never named.", 1, False]


@needs_node
def test_two_rooms_become_one_after_a_question(radar):
    ask = "Put Hall into Kitchen? They become one room. You can undo this."
    out = radar(House().scene("2"), f"""tapped(room("{HALL}")); press("room-more-go"); press("room-join"); run(); const out = [at("room-into-rooms").children.map(b => b.textContent)];
      at("room-into-rooms").children[1].click(); await box(); run(); out.push(at("room-q-say").textContent, at("room-q-yes").textContent, at("room-q").className); press("room-q-yes"); await box(); out.push(sent.slice(-2)); return out;""",
                {"room_join": [{"ok": False, "words": ask, "data": {"ask": ask}}, {"ok": True, "words": "Hall is part of Kitchen now."}]})
    assert out[0] == ["Living room", "Kitchen", "Study", "Bedroom"] and out[1:4] == ["Put Hall into Kitchen?", "Put together", "rd-ask"], "red is only for deleting"
    assert out[4] == [f'room_join {{"id":"{HALL}","into":"{KITCHEN}","sure":{s}}}' for s in ("false", "true")]


@needs_node
def test_the_card_of_a_device_has_its_lines_its_room_and_what_can_be_done_with_it(radar):
    out = radar(House().scene("2"), """
      const about = () => [at("card-name").textContent, shown("card-room") && at("card-room").textContent, at("card-about").textContent, shown("card-lines") ? at("card-lines").children.map(l => l.textContent) : 0, shown("card-ask") && at("card-ask").attrs["aria-checked"],
        at("card-ask-say").textContent, shown("card-cannot") && at("card-cannot").textContent, ["card-off", "card-calc", "card-rest-go", "card-name-go"].filter(shown)];
      const out = []; for (const k of ["router", "d5", "d8", "d9"]) { tapped(thing(k)); out.push(about()); }
      let asked_ = null; el.addEventListener("room", e => { asked_ = e.detail; }); press("card-room"); out.push(asked_); press("card-off"); await box(); out.push(sent.at(-1), shown("card")); press("said-undo"); await box(); out.push(sent.at(-1)); return out;""",
                {"device": {"ok": True, "words": "Camera is left out."}})
    assert out[0] == ["Router", "Hall", "Something moves near its line.", ["2.4 GHz\u221254 dBm, 16 waves a secondspeaks for it now", "5 GHz\u221261 dBm, 9 waves a second"], False, "",
                      "The router sends with every question to anybody, so it is heard most of all already.", ["card-calc", "card-rest-go"]]
    assert out[1][:3] == ["Speaker", "Kitchen", "Something moves near its line."] and out[1][4:7] == ["true", "22 answers a second now.", False]
    assert out[2] == ["Heating", "Kitchen", "No line now: the box does not hear it.", 0, False, "", False, ["card-name-go"]]
    assert out[3][2] == "Its line is quiet now." and out[4] == {"key": "d9", "name": "Camera"}
    assert out[5:] == ['device {"key":"d9","on":false}', False, 'device {"key":"d9","on":true}']


@needs_node
def test_a_battery_is_asked_about_before_it_is_asked_more_often(radar):
    out = radar(House().scene("2"), """tapped(thing("d9")); const n = sent.length; press("card-ask"); run(); const out = [at("card-q-say").textContent, at("card-q-yes").textContent, at("card-q-no").textContent, sent.length - n, held()];
      press("card-q-no"); run(); out.push(shown("card-q"), sent.length - n); press("card-ask"); press("card-q-yes"); await box(); out.push(sent.at(-1)); return out;""", {"more": {"ok": True, "words": "Camera is asked more often from now on."}})
    assert out == ["This one runs on a battery.", "Ask more often", "Leave it", 0, "card-q", False, 0, 'more {"key":"d9","on":true}']


@needs_node
def test_a_tap_on_the_box_shows_how_well_it_notices_every_room_and_asks_whether_it_was_carried(radar):
    out = radar(House().scene("1"), f"""
      tapped(thing("box")); run(); const out = [svg().attrs.class.includes("is-words"), texts("pl-sub"), cls(room("{LIVING}")), room("{BED}").attrs["aria-label"], at("box-rooms").children.map(b => [b.textContent, b.attrs["aria-pressed"]]), at("box-say").textContent];
      at("box-rooms").children[0].click(); run(); out.push(shown("box-q"), sent.at(-1).startsWith("box_room")); press("box-carried"); await box(); out.push(sent.at(-1)); press("said-undo"); await box(); out.push(sent.at(-1));
      at("box-rooms").children[1].click(); press("box-wrong"); await box(); out.push(sent.at(-1)); press("said-undo"); await box(); out.push(sent.at(-1)); press("box-close"); out.push(svg().attrs.class.includes("is-words")); return out;""",
                {"box_room": {"ok": True, "words": "The box stands there now."}})
    assert out[0] is True and out[1] == ["well", "weakly", "well", "here", "hardly"] and out[2] == ["is-well"] and out[3].startswith("Bedroom, hardly.")
    assert out[4] == [["Living room", "false"], ["Kitchen", "false"], ["Hall", "false"], ["Study", "true"], ["Bedroom", "false"]] and out[5].startswith("On the plan now: how well it noticed you")
    assert out[6:8] == [True, False] and out[8:10] == [f'box_room {{"id":"{LIVING}","carried":true}}', 'box_room {"undo":true}']
    assert out[10:12] == [f'box_room {{"id":"{KITCHEN}","carried":false}}', f'box_room {{"id":"{STUDY}","carried":false}}'] and out[12] is False


@needs_node
def test_a_card_goes_when_what_it_shows_has_gone(radar):
    h = House().scene("2")
    h.ask("room_gone", id=KITCHEN, sure=True)
    without, data = h.view(), plan(h)["data"]
    out = radar(House().scene("2"), f"""tapped(room("{KITCHEN}")); run(); const out = [shown("room-card")]; words.plan = {{ ok: true, data: D.data }}; await turn(D.without, D.pulse); run(); out.push(shown("room-card"), is()[1], room("{KITCHEN}")); return out;""", without=without, data=data)
    assert out == [True, False, "", None]
