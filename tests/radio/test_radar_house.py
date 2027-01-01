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
CSS = (STATIC / "css" / "radar-house.css").read_text(encoding="utf-8")
# A window in which things have a size: D.size is that of the svg, the row above it ends 66 pixels below its edge.
SCREEN = """
      Node.prototype.getBoundingClientRect = function () { const n = this.dataset.mo, [w, h] = D.size || [860, 560];
        const r = { house: [0, 0, w, h], view: [0, 0, w, h], "house-top": [0, 6, w, 60], "edit-bar": [0, 8, w, 44], "edit-tray": [0, h - 70, w, 60], "edit-sel": [0, h - 140, 400, 56] }[n] || [0, 0, 0, 10];
        return { left: r[0], top: r[1], width: r[2], height: r[3], right: r[0] + r[2], bottom: r[1] + r[3] }; };
      Node.prototype.setPointerCapture = () => {};
      phone = { ...phone, innerWidth: D.wide || 1536, matchMedia: q => ({ matches: /max-width: ?900px/.test(q) ? (D.wide || 1536) <= 900 : !!D.phone }), requestAnimationFrame: fn => frames.push(fn) };
      let frames = []; const frame = () => frames.splice(0).forEach(fn => fn(clock - 1e12));
"""
# at: the elements of the page by name; room, thing: those of the plan; box(): every order is answered; tapped: as by a mouse
ON_PLAN = CANVAS + HISTORY + SCREEN + HOUSE + """
      Object.defineProperty(globalThis, "performance", { configurable: true, value: { now: () => clock - 1e12 } });
      g.measureText = words => ({ width: 7 * words.length });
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
        return in_browser(ON_PLAN + "await open(D.view, D.pulse); {" + scenario + "}", page=whole(section(view)), view=view, pulse=house.pulse(),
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
    assert rules(f"[{move}([11,-1,6,4]), {move}([11,0,6,4])]") == [[10, 0, 6, 4], [10, 0, 6, 4]], "to both walls at once"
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
    assert set(at) == {"box", "a", "b"} and at["box"] == [pytest.approx(2.8), 8, True] and at["a"][2] is False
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
    assert out[0] == [3, 6] and out[1] == out[0], "a second is not enough"
    assert out[2] == [0, 9]


@needs_node
def test_names_are_text_cut_where_there_is_no_room_and_whole_for_the_ear(radar):
    h = House().scene("names")
    out = radar(h, f"""return [texts("pl-name"), room("{HALL}").attrs["aria-label"], thing("d3").attrs["aria-label"], svg().querySelectorAll("img").length, svg().querySelectorAll("b").length];""")
    assert '<b>Hall</b> & "door"' in out[0] and any(n.endswith("\u2026") for n in out[0])
    assert out[1].startswith('<b>Hall</b> & "door"') and out[2].startswith("<img src=x onerror=alert(1)>") and out[3:] == [0, 0]


@needs_node
def test_an_ear_is_not_called_by_the_room_in_which_it_is_seen(radar):
    """The box calls it "Radar ear, Living room"; on a phone "Radar ear, Living r..." stood there, in the living room."""
    h = House().scene("2")
    h.things["d12"].name = "Radar ear, Living room"
    out = radar(h, """return [thing("d12").textContent, thing("d12").attrs["aria-label"]];""")
    assert out[0] == "Radar ear" and out[1].startswith("Radar ear") and "Living room" in out[1]


@needs_node
def test_a_phone_says_the_names_of_the_devices_also_while_it_is_calm(radar):
    """There stood nothing but dots, and the owner had asked to see where each device is."""
    many, names = radar(House().scene("1"), """return [svg().querySelectorAll("[data-thing]").length, texts("pl-label").filter(Boolean)];""", size=[370, 470], wide=390)
    assert many == 11 and len(names) >= 9 and {"This box", "Router", "TV", "Camera", "Printer", "Speaker", "Heating"} <= set(names), "only what finds no place keeps its dot alone"


@needs_node
def test_on_an_empty_plan_nobody_is_told_to_drag_a_room(radar):
    """The rooms wait in the tray below; the first tap puts one on the plan, and then it can be dragged."""
    h = House("one")
    h.homes[h.here].plan.rooms.clear()                         # its only room is not drawn yet
    out = radar(h, """
      const says = () => [shown("edit-hint"), at("edit-hint").textContent], out = []; window.RadarHome.house.edit(""); run(); out.push(says());
      at("edit-tray").querySelectorAll("button").find(b => b.getAttribute("data-off")).click(); run(); out.push(at("edit-hint").textContent); return out;""")
    assert out == [[True, "Tap a room below, and it is on the plan."], "Drag a room to where it lies. Tap it to change it."]


@needs_node
def test_on_a_phone_what_stands_close_together_is_one_dot_with_a_number(radar):
    h = House("house").scene("16")
    out = radar(h, """return [svg().querySelectorAll(".pl-dot").map(d => d.attrs["aria-label"]), svg().querySelectorAll("[data-thing]").length, at("floors").hidden, at("floors").children.map(b => [b.textContent, b.attrs["aria-pressed"], b.attrs.class.includes("is-lit")]),
      at("pictures").style["--house-h"]];""", size=[370, 470], wide=390)
    assert out[0] and all(re.match(r"\d devices in ", x) for x in out[0]) and out[2] is False
    assert out[3] == [["Upstairs", "true", True], ["Ground floor", "false", False], ["Basement", "false", False]]
    assert re.fullmatch(r"calc\(\d+px \+ min\(\(100vw - 20px\) \* [\d.]+, \d+px\)\)", out[4]), "the picture asks for the height that the plan needs over the whole width"


@needs_node
def test_one_floor_is_large_a_tap_keeps_it_and_after_a_minute_it_follows_again(radar):
    h = House("house").scene("16")
    out = radar(h, """
      const large = () => svg().querySelectorAll("[data-floor]").filter(g => g.attrs["aria-pressed"] === "true").map(g => g.attrs["data-floor"])[0], minis = svg().querySelectorAll("[data-floor]");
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
    ("1", "Quiet now", "last movement 6 min ago", "No line is disturbed now.", False, False),
    ("2", "Movement now", "a little, for 32 s", "Kitchen, likely. Or Hall.", True, True),
    ("3", "Movement now", "a little, for 4 s", "Not sure: Hall or Living room.", True, True),
    ("4", "Movement now", "a little, for 32 s", "Near the line to Speaker, Router, Lamp by the door.", False, True),
    ("5", "Movement in Study", "for 32 s", False, False, True),
    ("5b", "Movement elsewhere", "for 32 s", "Kitchen, likely", True, False),
    ("5c", "Movement", "for 12 s", "It cannot say in which room.", False, False),
    ("5d", "Movement", "for 9 s", "Not sure in which room. It may be Study.", False, False),
    ("21", "Movement now", "It cannot tell your rooms apart yet, so every movement is told.", "Near the line to Speaker, Router, Lamp by the door.", False, True),
    ("22", "Movement now", "a little, for 32 s", "One moment.", False, True)])
def test_the_word_says_what_is_told_and_only_that_is_bright(radar, scene, word, small, where, large, bright):
    out = radar(House().scene(scene), """return [at("word").textContent, at("small").textContent, shown("named") && at("where").textContent, at("named").className.includes("is-room"), at("tile").className.includes("is-moving"),
      shown("told") && at("told-say").textContent, shown("ring"), shown("told-note") && at("told-note").textContent, at("ring-of").textContent];""")
    assert out[:3] == [word, small, where] and out[3:5] == [large, bright]
    assert out[5] == ("Watching only Study" if scene.startswith("5") or scene == "21" else False) and out[6] is (bright or scene == "1")
    assert out[7] == ("On your walk: 11 of 12 looks there, 4 of 48 elsewhere. In daily life less there, more elsewhere." if scene in ("5", "5b", "5c", "5d") else False)
    assert out[8] == ("for movement, estimated" if bright else "of walks would show, estimated" if scene == "1" else out[8]), "never as if it were about the room"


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
    assert out[:2] == [["Take a walk through your rooms.", "Then the radar can say in which room something moves.", "Begin", "Not now"], True]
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
@pytest.mark.parametrize("wide", [390, 1536])
def test_the_three_sentences_of_the_first_visit_wait_on_a_phone_until_the_question_is_answered(radar, wide):
    """Together they left nothing of the picture, and the numbers on it belong to the sentences."""
    out = radar(House().scene("4"), ASKED + """const all = {}; globalThis.localStorage = { getItem: k => all[k] || null, setItem(k, v) { all[k] = v; } };
      const out = [], now = async q => { await turn({ ...D.view, question: q }, D.pulse); out.push([!!strip(), shown("tips")]); };
      at("tabs").children.filter(b => b.dataset.tab === "sonar")[0].click(); await now(D.view.question); await now(null); await now(D.view.question); await now(null);
      press("tips-go"); await now(null); return out;""", wide=wide)
    beside = wide > 900
    assert out == [[True, beside], [False, True], [True, beside], [False, True], [False, False]]


@needs_node
def test_what_is_told_after_an_answer_stands_above_the_next_question(radar):
    """"Then this is a new place for the box." lay on the buttons of "In which room does this box stand?" on a phone."""
    out = radar(House().scene("7"), """const out = [], low = () => at("said").style.getPropertyValue("--ask-h"); window.innerHeight = 844; let top = 595;
      at("ask").getBoundingClientRect = () => ({ left: 10, top, width: 370, height: 99 });
      at("said").hidden = false; await turn(D.view, D.pulse); out.push(low()); top = 900; await turn(D.view, D.pulse); out.push(low());
      at("ask").getBoundingClientRect = () => ({ left: 0, top: 0, width: 0, height: 0 }); await turn(D.view, D.pulse); out.push(low()); return out;""")
    assert out == ["173px", "0px", "0px"], "above its upper edge, also where the page has free room below it; a question below the window moves nothing"
    assert re.search(r"\.rd-live\.has-ask\[data-view=\"\"\][^{]*:not\(\.has-card\) \.rd-said\{bottom:calc\([^}]*var\(--ask-h", CSS), "a card takes the place of the question"


def test_a_phone_keeps_the_plan_in_sight():
    """Whoever taps the box wants to see every room with its word; and the plan is drawn while the radar is off as well."""
    assert re.search(r"\.rd-cards\[data-of=box\]\{max-height:max\(2\d\dpx,", CSS) and ".rd-cards:not([data-of=box]){max-height:max(320px," in CSS
    assert re.search(r"\.rd-live\.is-off\[data-view=\"\"\]:is\(\.has-house,\[data-mode=edit\]\) \.rd-view\{display:flex", CSS), "editing with the radar off had no room for the plan"


@needs_node
def test_two_entries_that_became_one_can_be_taken_back_from_the_message(radar):
    out = radar(House().scene("q-one"), ASKED + """press("ask-yes"); await box(); const out = [at("said-words").textContent, shown("said-undo")]; press("said-undo"); await box(); out.push(sent.at(-1)); return out;""",
                {"answer": {"ok": True, "words": "Repeater is one device now, with 2 lines.", "data": {"n": 3, "key": "a7"}}})
    assert out == ["Repeater is one device now, with 2 lines.", True, 'one_undo {"n":3}']


@needs_node
def test_not_saved_can_only_be_tried_again(radar):
    out = radar(House().scene("q-unsaved"), ASKED + """const out = [strip()]; press("ask-yes"); await box(); out.push(at("said-words").textContent, at("said-undo").textContent, strip()); press("said-undo"); await box(); out.push(sent.slice(-2)); return out;""",
                {"answer": {"ok": False, "words": "It could not be saved. The card may be full."}})
    assert out[0] == ["The last change is not saved.", "The card may be full.", "Try again", False]
    assert out[1:3] == ["It could not be saved. The card may be full.", "Try again"] and out[3] is not None and out[4] == ['answer {"id":"unsaved","yes":true}'] * 2


@needs_node
def test_a_question_that_still_stands_after_its_answer_is_there_again(radar):
    """"Try again": the box writes beside everything else, and the card may refuse it once more."""
    h = House().scene("q-unsaved")
    out = radar(h, ASKED + """press("ask-yes"); await box(); live(D.view); const out = [!!strip()]; run(); live(D.view); out.push(strip()[0]);
      press("ask-yes"); await box(); live({ ...D.view, question: null }); run(); out.push(strip()); return out;""", {"answer": {"ok": True, "words": "It is tried once more."}})
    assert out == [False, "The last change is not saved.", None]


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
def test_a_card_leads_to_the_devices_and_to_all_rooms_as_the_buttons_at_the_edge_do(radar):
    out = radar(House().scene("1"), f"""
      tapped(room("{KITCHEN}")); press("room-more-go"); press("room-devices"); run(); const out = [el.dataset.view]; go("devices").click(); run(); tapped(thing("box")); press("box-all"); run(); out.push(el.dataset.view); return out;""")
    assert out == ["devices", "rooms"]


@needs_node
def test_a_battery_is_asked_about_before_it_is_asked_more_often(radar):
    out = radar(House().scene("2"), """tapped(thing("d9")); const n = sent.length; press("card-ask"); run(); const out = [at("card-q-say").textContent, at("card-q-yes").textContent, at("card-q-no").textContent, sent.length - n, held()];
      press("card-q-no"); run(); out.push(shown("card-q"), sent.length - n); press("card-ask"); press("card-q-yes"); await box(); out.push(sent.at(-1)); return out;""", {"more": {"ok": True, "words": "Camera is asked more often from now on."}})
    assert out == ["This one runs on a battery.", "Ask more often", "Leave it", 0, "card-q", False, 0, 'more {"key":"d9","on":true}']


@needs_node
def test_a_tap_on_the_box_shows_how_well_it_notices_every_room_and_asks_whether_it_was_carried(radar):
    out = radar(House().scene("1"), f"""
      tapped(thing("box")); run(); if (at("cards").dataset.of !== "box") throw Error("the card of the box lets the plan be seen"); const out = [svg().attrs.class.includes("is-words"), texts("pl-sub"), cls(room("{LIVING}")), room("{BED}").attrs["aria-label"], at("box-rooms").children.map(b => [b.textContent, b.attrs["aria-pressed"]]), at("box-say").textContent];
      at("box-rooms").children[0].click(); run(); out.push(shown("box-q"), sent.at(-1).startsWith("box_room")); press("box-carried"); await box(); out.push(sent.at(-1)); press("said-undo"); await box(); out.push(sent.at(-1));
      at("box-rooms").children[1].click(); press("box-wrong"); await box(); out.push(sent.at(-1)); press("said-undo"); await box(); out.push(sent.at(-1)); press("box-close"); out.push(svg().attrs.class.includes("is-words")); return out;""",
                {"box_room": {"ok": True, "words": "The box stands there now."}})
    assert out[0] is True and out[1] == ["well", "hardly", "here", "weakly", "well"] and out[2] == ["is-well"] and out[3].startswith("Bedroom, hardly.")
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


# --------------------------------------------------------------------------- #
# looking back
# --------------------------------------------------------------------------- #
def seconds(house, rows):
    """An answer of the order `past`: ``rows`` as [named, also ...] for each second, None for one that was not noted."""
    ids = list(dict.fromkeys(i for r in rows for i in (r or ())))
    return {"ok": True, "data": {"keys": ["d5", "d9"], "in": ids, "names": {i: house.name(i) for i in ids} | {"r000001": "Old room"}, "events": [], "rows": [
        ["m", "0z", [], None, [], *([] if r is None else [[*(ids.index(i) for i in r), -1, -1, -1, -1][:4]])] for r in rows]}}


@needs_node
def test_looking_back_the_plan_shows_the_rooms_and_the_lines_of_that_moment(radar):
    h = House().scene("2")
    past = seconds(h, [[BED, HALL]] * 40 + [["r000001"]] * 20 + [[]] * 20 + [None] * 20)
    past["data"]["names"]["r000001"] = "Old room"
    out = radar(h, f"""
      await box(); const out = [], keys_ = (k, n) => {{ for (let i = 0; i < n; i++) at("time").send("keydown", {{ key: k, preventDefault() {{}} }}); }};
      const said = () => [at("then-lines").textContent, at("then-lines").className.includes("is-room"), cls(room("{BED}")), cls(room("{HALL}")), cls(room("{KITCHEN}")), thing("d9").attrs.class.includes("is-hot"), el.className.includes("is-back")];
      keys_("ArrowLeft", 2); out.push(said()); keys_("ArrowLeft", 5); out.push(said()); keys_("ArrowLeft", 4); out.push(said()); keys_("ArrowLeft", 5); out.push(said(), at("then-word").textContent, at("then-when").textContent.slice(0, 3)); press("now"); out.push(said().slice(2)); return out;""", {"past": past})
    assert out[0][0] == "Near the line to Camera. In which room was not noted then." and out[0][1:5] == [False, [], [], []]
    assert out[1][:2] == ["Near the line to Camera.", False] and out[2][:2] == ["Old room, likely.", True], "a deleted room keeps its name there"
    assert out[3] == ["Bedroom, likely. Or Hall.", True, ["is-lit"], ["is-also"], [], True, True] and out[4:6] == ["It moved", "at "]
    assert out[6] == [[], ["is-also"], ["is-lit"], False, False]


# --------------------------------------------------------------------------- #
# editing
# --------------------------------------------------------------------------- #
EDIT = """
      const plan_ = () => window.RadarEdit.plan(), saved = async () => { for (let i = 0; i < 6; i++) { after(); await box(); } }, puts = () => sent.filter(s => /^(plan_put|room|box_room) /.test(s)).map(s => { const i = s.indexOf(" "); return [s.slice(0, i), JSON.parse(s.slice(i + 1))]; });
      const press_key = (k, n, more = {}) => svg().send("keydown", { key: k, target: n, preventDefault() {}, ...more }), ctrl = (k, shift) => seen.keydown.forEach(fn => fn({ key: k, ctrlKey: true, shiftKey: !!shift, target: body, preventDefault() {} }));
      const esc = () => { const e = { key: "Escape", target: active, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } }; seen.keydown.forEach(fn => fn(e)); };
      const drag = (from, to, how = "mouse") => { const p = { pointerId: 7, pointerType: how, button: 0 }, s = svg(); s.send("pointerdown", { ...p, clientX: from[0], clientY: from[1] }); for (let i = 1; i <= 4; i++) s.send("pointermove", { ...p, clientX: from[0] + (to[0] - from[0]) * i / 4, clientY: from[1] + (to[1] - from[1]) * i / 4 }); frame(); s.send("pointerup", { ...p, clientX: to[0], clientY: to[1] }); };
      const P = () => window.RadarHome.house.picture, mid = (id, u = .5, v = .7) => { const r = P().rect(id); return [r[0] + u * r[2], r[1] + v * r[3]]; }, chips = () => at("edit-tray").querySelectorAll("button").map(b => b.textContent);
      press(shown("house-edit") ? "house-edit" : "ask-yes"); run(); const start = sent.length;             // without a room the question leads there
"""


@pytest.fixture
def edited(radar):
    """Editing a home whose box answers as the stand-in would: every `plan_put` counts `rev`."""
    def run(house, scenario, answers=None, **data):
        rev = house.view()["plan"]["rev"]
        said = {"plan_put": [{"ok": True, "data": {"rev": rev + i}} for i in range(1, 9)], "room": {"ok": True, "words": "It stands there now."}, "box_room": {"ok": True, "words": "The box stands there now."}}
        return radar(house, EDIT + scenario, {**said, **(answers or {})}, **data)
    return run


@needs_node
def test_a_change_is_made_at_once_and_only_what_changed_is_sent_a_moment_later(edited):
    out = edited(House().scene("1"), f"""
      const out = [el.dataset.mode, is()[1], held(), shown("tile"), puts().length]; press_key("ArrowRight", room("{KITCHEN}")); press_key("ArrowRight", room("{KITCHEN}")); out.push(plan_().rooms["{KITCHEN}"].at, puts().length, at("edit-told").textContent);
      press_key("ArrowDown", room("{KITCHEN}"), {{ shiftKey: true }}); await saved(); out.push(puts(), at("edit-saved").textContent); await saved(); out.push(puts().length); return out;""")
    assert out[0:3] == ["edit", " #edit", "edit-done"] and out[4] == 0
    assert out[5:8] == [[12, 0, 6, 4], 0, "Kitchen touches Hall."] and out[8] == [["plan_put", {"rev": 14, "rooms": {KITCHEN: ["f1", 12, 0, 6, 5]}}]] and out[9] == "Saved" and out[10] == 1


@needs_node
def test_undo_says_what_has_to_stand_there_and_a_room_goes_the_other_way_round(edited):
    out = edited(House().scene("1"), f"""
      const out = []; drag(P().at("d4"), mid("{KITCHEN}", .3, .6)); out.push(plan_().things.d4.room === "{KITCHEN}"); await saved(); out.push(puts().map(p => p[0]), puts()[0][1]);
      ctrl("z"); out.push({{ ...plan_().things.d4 }}); await saved(); out.push(puts().slice(2)); ctrl("y"); out.push(plan_().things.d4.room === "{KITCHEN}"); ctrl("z", true); return out;""")
    assert out[0] is True and out[1] == ["room", "plan_put"] and out[2] == {"key": "d4", "id": KITCHEN, "was": LIVING}
    assert out[3]["room"] == LIVING and out[3]["uv"] == [.62, .15]
    assert out[4][0] == ["room", {"key": "d4", "id": LIVING, "was": KITCHEN}] and out[4][1][1]["things"] == {"d4": [LIVING, .62, .15]} and out[4][1][1]["was"] == {"things": {"d4": None}}
    assert out[5] is True


@needs_node
def test_an_undo_while_the_change_is_on_its_way_still_says_what_has_to_stand_there(edited):
    out = edited(House().scene("1"), f"""press_key("ArrowRight", room("{KITCHEN}")); after(); ctrl("z"); await saved(); return puts();""")
    assert out == [["plan_put", {"rev": 14, "rooms": {KITCHEN: ["f1", 11, 0, 6, 4]}}],
                   ["plan_put", {"rev": 15, "rooms": {KITCHEN: ["f1", 10, 0, 6, 4]}, "was": {"rooms": {KITCHEN: ["f1", 11, 0, 6, 4]}}}]]


@needs_node
def test_a_room_is_dragged_stretched_at_its_corner_and_a_tap_moves_nothing(edited):
    out = edited(House().scene("1"), f"""
      const k = P().k, m = mid("{BED}"), out = []; drag(m, [m[0] + 4, m[1] + 3]); out.push(plan_().rooms["{BED}"].at); drag(m, [m[0] + 2 * k, m[1] + 1.1 * k]); out.push(plan_().rooms["{BED}"].at, at("sel-name").textContent);
      const r = P().rect("{BED}"), c = [r[0] + r[2] + 8, r[1] + r[3] + 8]; drag(c, [c[0] - 3 * P().k, c[1] + P().k], "touch"); out.push(plan_().rooms["{BED}"].at); esc(); out.push(shown("edit-sel"), el.dataset.mode); return out;""")
    assert out[0] == [7, 6, 9, 4] and out[1:3] == [[9, 6, 9, 4], "Bedroom"], "one step below the hall it is pulled to it"
    assert out[3] == [9, 6, 6, 5] and out[4:] == [False, "edit"], "Escape lets go, it never leaves the plan"


@needs_node
def test_the_box_in_another_room_asks_and_nothing_is_sent_before_the_answer(edited):
    move = f"""drag(P().at("box"), mid("{BED}", .5, .7)); await saved();"""
    out = edited(House().scene("1"), f"""const out = []; {move} out.push(at("edit-q-say").textContent, puts().length); esc(); out.push(plan_().things.box.room);
      {move} press("edit-q-yes"); await saved(); out.push(puts()); return out;""")
    assert out[0] == "Did you carry the box, or was the room wrong?" and out[1] == 0 and out[2] == STUDY
    assert out[3][0] == ["box_room", {"id": BED, "carried": True}] and out[3][1][0] == "plan_put" and out[3][1][1]["things"]["box"][0] == BED
    wrong = edited(House().scene("1"), f"""{move} press("edit-q-no"); await saved(); return puts()[0];""")
    assert wrong == ["box_room", {"id": BED, "carried": False}]


@needs_node
def test_what_is_not_saved_is_kept_and_tried_again_and_the_page_says_so(edited):
    out = edited(House().scene("1"), f"""
      const out = []; press_key("ArrowRight", room("{KITCHEN}")); after(); await box(); out.push(at("edit-saved").textContent, at("edit-saved").className.includes("is-bad"), plan_().rooms["{KITCHEN}"].at[0]);
      press_key("ArrowRight", room("{KITCHEN}")); after(); await box(); out.push(at("edit-saved").textContent); await saved(); out.push(at("edit-saved").textContent, puts().map(p => p[1].rooms["{KITCHEN}"][1])); return out;""",
                 {"plan_put": [{"ok": False, "lost": True, "words": "The box did not answer. Try again."}, {"ok": False, "words": "It could not be saved. The card may be full."}, {"ok": True, "data": {"rev": 15}}]})
    assert out[:3] == ["Not saved yet. The box does not answer.", True, 11] or out[0].startswith("Not saved yet.")
    assert out[3].startswith("Not saved yet.") and out[4] == "Saved" and out[5] == [11, 12, 12]


@needs_node
def test_not_saved_is_no_longer_said_when_it_has_been_saved(edited):
    """Whoever has pressed "Done" meanwhile reads it in the message of the page, which stays there by itself."""
    lost = {"ok": False, "lost": True, "words": "The box did not answer. Try again."}
    out = edited(House().scene("1"), f"""
      const out = []; press_key("ArrowRight", room("{KITCHEN}")); after(); await box(); press("edit-done"); await box(); out.push(shown("said"), at("said-words").textContent);
      await saved(); out.push(puts().length > 1, shown("said")); return out;""", {"plan_put": [lost, lost, {"ok": True, "data": {"rev": 15}}]})
    assert out[0] is True and out[1].startswith("Not saved yet.") and out[2:] == [True, False]


@needs_node
def test_a_room_that_somebody_deletes_while_its_name_is_typed_takes_the_field_along(edited):
    """The field stayed without a name above it, and "Save" did nothing and said nothing."""
    h = House().scene("1")
    gone = json.loads(json.dumps(h.view()))
    gone["rooms"]["list"] = [r for r in gone["rooms"]["list"] if r["id"] != HALL]
    out = edited(h, f"""
      tapped(room("{HALL}")); press("sel-rename"); const out = [shown("sel-form"), at("sel-name").textContent];
      for (let i = 0; i < 4; i++) await turn(D.gone); out.push(shown("edit-sel"), shown("sel-form")); return out;""", gone=gone)
    assert out == [True, "Hall", False, False]


@needs_node
def test_what_hangs_on_the_finger_is_let_go_also_when_something_new_comes_into_the_tray(edited):
    """The tray was made anew below the finger, and what hung on it stayed in the picture for ever."""
    h = House().scene("1")
    view = h.view()
    more = json.loads(json.dumps(view))
    for n, name in enumerate(("Store", "Attic")):
        (view if not n else more)["rooms"]["list"].append({**view["rooms"]["list"][0], "id": f"r00000{n}", "name": name, "things": 0, "box": False})
    more["rooms"]["list"].insert(-1, view["rooms"]["list"][-1])
    out = edited(h, """
      const turn_ = async x => { for (let i = 0; i < 3; i++) await turn(x); }, loose = () => at("edit-tray").querySelectorAll("[data-off]").map(c => c.textContent), hangs = () => el.querySelectorAll(".rd-pulled").length;
      const move = (c, type, y) => c.send(type, { pointerId: 3, button: 0, type, clientX: 200, clientY: y }), out = [];
      await turn_(D.one); out.push(loose()); const c = at("edit-tray").querySelector("[data-off]"); move(c, "pointerdown", 540); move(c, "pointermove", 300); out.push(hangs());
      await turn_(D.two); out.push(loose(), hangs()); move(c, "pointerup", 20); out.push(hangs(), loose()); return out;""", one=view, two=more)
    assert out == [["Store"], 1, ["Store"], 1, 0, ["Store", "Attic"]]


@needs_node
def test_two_pages_at_once_both_changes_are_on_the_plan(edited):
    h = House().scene("1")
    h.quicker = True
    theirs = h.ask("plan_put", rev=14, rooms={KITCHEN: ["f1", 11, 0, 6, 4]})
    assert theirs.data["other"] is True and theirs.data["rooms"][BED] == ["f1", 8, 6, 9, 4]
    out = edited(House().scene("1"), f"""const out = []; press_key("ArrowRight", room("{KITCHEN}")); after(); const p = box(); press_key("ArrowLeft", room("{STUDY}")); await p; out.push(plan_().rooms["{BED}"].at[0], plan_().rooms["{KITCHEN}"].at[0], plan_().rooms["{STUDY}"].at[0], at("said-words").textContent);
      await saved(); out.push(puts().at(-1)); return out;""", {"plan_put": [{"ok": True, "data": theirs.data}, {"ok": True, "data": {"rev": theirs.data["rev"] + 1}}]})
    assert out[:4] == [8, 11, -1, "The plan was changed somewhere else, too. Both changes are on it."]
    assert out[4] == ["plan_put", {"rev": theirs.data["rev"], "rooms": {STUDY: ["f1", -1, 6, 7, 4]}}]


@needs_node
def test_an_undo_that_somebody_else_has_overtaken_changes_nothing_and_says_so(edited):
    h = House().scene("1")
    h.ask("plan_put", rev=14, rooms={KITCHEN: ["f1", 20, 0, 6, 4]})
    whole_ = {**h.ask("plan").data, "other": True}
    out = edited(House().scene("1"), f"""press_key("ArrowRight", room("{KITCHEN}")); await saved(); ctrl("z"); await saved(); return [puts().at(-1)[1].was, plan_().rooms["{KITCHEN}"].at, at("said-words").textContent, at("edit-undo").disabled];""",
                 {"plan_put": [{"ok": True, "data": {"rev": 15}}, {"ok": False, "words": "It was changed somewhere else meanwhile.", "data": whole_}]})
    assert out == [{"rooms": {KITCHEN: ["f1", 11, 0, 6, 4]}}, [20, 0, 6, 4], "It was changed somewhere else meanwhile.", True]


@needs_node
def test_an_undo_leaves_alone_what_the_page_has_already_taken_over_from_another_one(edited):
    """Two seconds after somebody else had moved the same room the plan here showed it, and "Undo" put it back without a word."""
    h = House().scene("1")
    for rev, room, at in ((14, STUDY, (1, 6, 7, 4)), (15, KITCHEN, (11, 0, 6, 4)), (16, KITCHEN, (11, -1, 6, 4))):
        assert h.ask("plan_put", rev=rev, rooms={room: ["f1", *at]}).ok
    out = edited(House().scene("1"), f"""const out = [], now = () => ["{KITCHEN}", "{STUDY}"].map(r => plan_().rooms[r].at);
      press_key("ArrowRight", room("{STUDY}")); await saved(); press_key("ArrowRight", room("{KITCHEN}")); await saved(); out.push(now());
      words.plan = D.theirs; for (let i = 0; i < 4; i++) await turn(D.later); out.push(now()); const n = puts().length;
      ctrl("z"); await saved(); out.push(now(), at("said-words").textContent, puts().length - n); ctrl("z"); await saved(); out.push(now(), puts().at(-1)[1].rooms, at("edit-undo").disabled); return out;""",
                 later=h.view(), theirs=plan(h))
    assert out[0] == [[11, 0, 6, 4], [1, 6, 7, 4]] and out[1] == [[11, -1, 6, 4], [1, 6, 7, 4]], "the page has what the other one did"
    assert out[2:5] == [out[1], "It was changed somewhere else meanwhile.", 0]
    assert out[5] == [[11, -1, 6, 4], [0, 6, 7, 4]] and out[6] == {STUDY: ["f1", 0, 6, 7, 4]} and out[7] is True, "the step before it was about another room"


@needs_node
def test_the_first_plan_after_a_guess_carries_all_floors_and_rooms(edited):
    h = House().scene("23")
    guess = h.ask("plan").data
    out = edited(h, f"""press_key("ArrowRight", room("{KITCHEN}")); await saved(); press_key("ArrowRight", room("{KITCHEN}")); await saved(); return puts();""")
    first, second = (x[1] for x in out)
    assert first["rev"] == 0 and first["floors"] == guess["floors"] and set(first["rooms"]) == set(guess["rooms"]) and "was" not in first
    assert set(second["rooms"]) == {KITCHEN} and "floors" not in second
    answer = h.ask("plan_put", **first)
    assert answer.ok, "and the box takes it"


@needs_node
def test_rooms_added_quickly_one_after_the_other_are_all_on_the_first_plan(edited):
    """The box has the second room already when the first plan arrives, and that one does not have it. It was refused, the page
    took the guess of the box for a plan, and from then on everything was refused and thrown away: "That does not fit on the plan."."""
    h = House().scene("6")
    kitchen, hall = (h.ask("room_add", name=n) for n in ("Kitchen", "Hall"))
    early = h.ask("plan_put", rev=0, floors=[["f1", "Ground floor"]], rooms={kitchen.data["id"]: ["f1", 0, 0, 6, 5]})
    assert not early.ok and early.data["other"] is True and early.data["guess"] is True and hall.data["id"] in early.data["rooms"]
    out = edited(House().scene("6"), """
      const word = n => at("sel-extra").children.filter(b => b.textContent === n)[0]; word("Kitchen").click(); await box(); const was = Object.values(plan_().rooms)[0].at;
      word("Hall").click(); after(); await saved(); const out = [puts().map(p => p[1]), was, Object.values(plan_().rooms).map(r => [r.name, r.at]), shown("said") && at("said-words").textContent, at("edit-saved").textContent];
      press_key("ArrowDown", room(D.hall)); await saved(); out.push(puts().at(-1)[1]); return out;""",
                 {"room_add": [{"ok": a.ok, "data": a.data} for a in (kitchen, hall)],
                  "plan_put": [{"ok": early.ok, "words": early.words, "data": early.data}, {"ok": True, "data": {"rev": 1}}, {"ok": True, "data": {"rev": 2}}]}, hall=hall.data["id"])
    first, second = out[0]
    assert set(first["rooms"]) == {kitchen.data["id"]} and second["rev"] == 0 and second["floors"] == [["f1", "Ground floor"]]
    assert second["rooms"] == {kitchen.data["id"]: ["f1", *out[1]], hall.data["id"]: ["f1", *out[2][1][1]]}, "what was put stays where it was put"
    assert [n for n, _ in out[2]] == ["Kitchen", "Hall"] and out[3] is False and out[4] == "Saved"
    assert out[5]["rev"] == 1 and set(out[5]["rooms"]) == {hall.data["id"]}, "and it goes on as with every other plan"
    assert h.ask("plan_put", **second).ok, "the box takes it"


@needs_node
def test_a_room_of_which_the_page_knew_nothing_waits_in_the_tray_when_the_first_plan_is_saved(edited):
    """Somebody has added it on another page. What was drawn here stays, and it goes with all rooms."""
    h = House().scene("23")
    other = h.ask("room_add", name="Attic")
    sent = {"rev": 0, "floors": h.ask("plan").data["floors"], "rooms": {k: v for k, v in h.ask("plan").data["rooms"].items() if k != other.data["id"]}}
    early = h.ask("plan_put", **sent)
    assert not early.ok and early.data["guess"] is True
    out = edited(House().scene("23"), f"""press_key("ArrowRight", room("{KITCHEN}")); const x = plan_().rooms["{KITCHEN}"].at[0]; await saved(); return [x, puts().map(p => p[1].rooms), plan_().rooms["{KITCHEN}"].at[0]];""",
                 {"plan_put": [{"ok": False, "words": early.words, "data": early.data}, {"ok": True, "data": {"rev": 1}}]})
    assert len(out[1]) == 2 and out[1][1][other.data["id"]] is None and out[1][1][KITCHEN][1] == out[0] == out[2]


@needs_node
def test_the_tray_has_what_is_not_on_the_plan_and_a_tap_on_a_room_puts_it_there(edited):
    out = edited(House().scene("1"), f"""
      const chip = n => at("edit-tray").querySelectorAll("button").filter(b => b.textContent === n)[0], out = [chips()]; chip("Toothbrush charger").click(); out.push(shown("sel-ask"), svg().attrs.class.includes("is-pick"), chip("Toothbrush charger").attrs["aria-pressed"]);
      svg().send("click", {{ detail: 1, clientX: mid("{BED}")[0], clientY: mid("{BED}")[1] }}); await saved(); out.push(plan_().things.d10.room, plan_().things.d10.uv.map(x => Math.round(10 * x) / 10), chips(), puts().map(p => p[0]));
      press_key("Delete", room("{KITCHEN}")); out.push(chips(), at("edit-tray").textContent.includes("2 devices stand in rooms that are not on the plan.")); chip("Kitchen").click(); await saved(); out.push(plan_().rooms["{KITCHEN}"].at !== null, at("sel-name").textContent); return out;""")
    assert out[0] == ["New room", "Toothbrush charger"] and out[1:4] == [True, True, "true"]
    assert out[4] == BED and out[5] == [.5, .7] and out[6] == ["New room"] and out[7] == ["room", "plan_put"]
    assert out[8] == ["Kitchen", "New room"] and out[9:] == [True, True, "Kitchen"]


@needs_node
def test_new_rooms_are_tapped_one_after_the_other_and_lie_beside_each_other(edited):
    out = edited(House().scene("6"), """
      const word = n => at("sel-extra").children.filter(b => b.textContent === n)[0], out = [at("sel-name").textContent, at("sel-extra").children.length]; word("Kitchen").click(); await box(); word("Hall").click(); await box(); await saved();
      const S = plan_(), R_ = Object.values(S.rooms); out.push(R_.map(r => [r.name, r.at]), window.RadarHouse.beside(S, "r000001").length, !!word("Kitchen"), sent.filter(s => s.startsWith("room_add")), puts().at(-1)[1].floors); return out;""",
                 {"room_add": [{"ok": True, "data": {"id": "r000001"}}, {"ok": True, "data": {"id": "r000002"}}]})
    assert out[0] == "Which rooms are there?" and out[1] == 12
    assert out[2][0] == ["Kitchen", [0, 0, 6, 5]] and sorted(out[2][1][1][2:]) == [3, 8] and out[3] == 1 and out[4] is False
    assert out[5] == ['room_add {"name":"Kitchen"}', 'room_add {"name":"Hall"}'] and out[6] == [["f1", "Ground floor"]]


@needs_node
def test_floors_are_added_and_a_room_moves_to_another_one(edited):
    out = edited(House().scene("1"), f"""
      const pill = n => at("edit-floors").querySelectorAll("button").filter(b => b.textContent === n)[0], more = n => at("sel-extra").querySelectorAll("button").filter(b => b.textContent === n)[0];
      pill("Floor").click(); more("Upstairs").click(); const out = [at("edit-floors").children.map(b => b.textContent), svg().querySelectorAll(".ghost").length, texts("pl-none")]; pill("Ground floor").click(); tapped(room("{BED}")); press("sel-more"); more("To Upstairs").click(); await saved();
      out.push(plan_().rooms["{BED}"].floor, window.RadarEdit.floor(), svg().querySelectorAll("[data-room]").length, puts().map(p => Object.keys(p[1]).sort())); pill("Ground floor").click(); pill("Floor").click(); more("Basement").click(); out.push(plan_().floors); return out;""")
    assert out[0] == ["Upstairs", "Ground floor", "Floor"] and out[1] == 5 and out[2] == ["No room on this floor yet."]
    assert out[3:6] == ["f2", "f2", 1] and out[6] == [["floors", "rev", "rooms"]] and out[7] == [["f3", "Basement"], ["f1", "Ground floor"], ["f2", "Upstairs"]]


@needs_node
def test_as_it_was_before_and_take_that_back(edited):
    h = House().scene("1")
    h.ask("plan_put", rev=14, rooms={KITCHEN: ["f1", 12, 0, 6, 4]})
    now = h.view()
    old = House().scene("1").ask("plan").data
    out = edited(h, f"""press("edit-more"); press("edit-before"); await box(); const out = [plan_().rooms["{KITCHEN}"].at, at("said-words").textContent, at("said-undo").textContent, sent.at(-1)]; press("said-undo"); await box(); out.push(sent.at(-1)); return out;""",
                 {"plan_back": {"ok": True, "data": {**old, "rev": 16, "after": True}}})
    assert now["plan"]["rev"] == 15 and out == [[10, 0, 6, 4], "The plan is as it was before.", "Take that back", 'plan_back {"rev":15}', 'plan_back {"rev":16,"forth":true}']


@needs_node
def test_the_same_plan_as_a_list_without_a_picture(edited):
    out = edited(House().scene("1"), f"""
      press("edit-more"); press("edit-list"); const list = at("edit-aslist"), pick = (label, v) => {{ const s = list.querySelectorAll("select").filter(s => s.attrs["aria-label"] === label)[0]; s.value = v; s.send("change"); }};
      const out = [svg().attrs.hidden !== undefined, list.querySelectorAll("h2").map(h => h.textContent), list.querySelectorAll("li").length]; pick("Size of Kitchen", "large"); pick("Side, Study", "above"); pick("Beside which room, Study", "{KITCHEN}"); pick("Room of TV", "{BED}"); await saved();
      out.push(plan_().rooms["{KITCHEN}"].at, plan_().rooms["{STUDY}"].at, plan_().things.d4, puts().map(p => p[0])); press("edit-list"); out.push(svg().attrs.hidden === undefined); return out;""")
    assert out[0] is True and out[1] == ["Ground floor", "Devices and the box"] and out[2] >= 5 + 11
    assert out[3] == [10, 0, 8, 6] and out[4] == [10, -4, 7, 4] and out[5]["room"] == BED and out[5]["uv"] is None and out[6][0] == "room" and out[7] is True


@needs_node
def test_a_file_has_no_address_and_nothing_in_it_is_believed(edited):
    good = {"what": "sentinel plan", "version": 1, "floors": ["Ground floor", "Upstairs"], "rooms": [{"name": "Kitchen", "floor": 1, "at": [0, 0, 6, 4]}, {"name": "kitchen", "at": [0, 0, 6, 4]}, {"name": "Lab", "floor": 9, "at": [0, 0, 1e9, -3]}, {"name": 7}],
            "things": [{"name": "TV", "room": "Kitchen", "at": [.5, .25]}, {"name": "Nobody", "room": "Kitchen", "at": None}, {"name": "Printer", "room": "nowhere"}, {"name": "Plug", "room": "Kitchen", "at": [7, "x"]}]}
    bad = [None, {}, [], {**good, "version": 2}, {**good, "floors": []}, {**good, "rooms": []}, {**good, "floors": ["a"] * 7}]
    out = edited(House().scene("1"), """return [D.bad.map(window.RadarEdit.read), window.RadarEdit.read(D.good)];""", good=good, bad=bad)
    assert out[0] == [None] * len(bad)
    assert out[1]["floors"] == [["f1", "Ground floor"], ["f2", "Upstairs"]] and out[1]["rooms"] == [{"name": "Kitchen", "floor": "f2", "at": [0, 0, 6, 4]}, {"name": "Lab", "floor": "f1", "at": None}]
    assert [(t["name"], t["uv"]) for t in out[1]["things"]] == [("TV", [.5, .25]), ("Nobody", None), ("Plug", None)]


@needs_node
def test_leaving_closes_only_and_the_back_gesture_leaves_it_too(edited):
    out = edited(House().scene("1"), f"""
      const out = []; press_key("ArrowRight", room("{KITCHEN}")); press("edit-done"); await saved(); run(); out.push(el.dataset.mode, shown("edit-bar"), is()[1], puts().length, held(), window.RadarHome.plan.rooms["{KITCHEN}"][1]);
      press("house-edit"); run(); go("rooms").click(); run(); out.push(el.dataset.mode, is()[1]); esc(); run(); out.push(is()[1], el.dataset.mode); gesture(-1); out.push(el.dataset.mode, is()[1]); return out;""")
    assert out[:6] == ["", False, "", 1, "house-edit", 11]
    assert out[6:8] == ["edit", " #rooms #edit"] and out[9] == "edit" and out[10] == ""


# --------------------------------------------------------------------------- #
# every scene, once more, with all that can be opened on the picture
# --------------------------------------------------------------------------- #
@needs_node
@pytest.mark.parametrize("wide, part", [(1536, 0), (1536, 1), (1536, 2), (1536, 3), (390, 0)])
def test_no_scene_stops_a_script_on_the_picture(section, wide, part):  # noqa: F811
    """On a phone those in which the picture is another one there. Each needs a second or two, so they stand in parts."""
    houses = {n: House(SCENES[n].home).scene(n) for n in (list(SCENES)[part::4] if wide > 900 else ("1", "2", "4", "5b", "8", "16", "23", "30", "names", "q-one"))}
    out = in_browser(ON_PLAN + """
      Node.prototype.scrollIntoView = () => {};
      for (const [name, view, pulse_, plan_, now_] of D.all) {
        words.plan = { ok: true, data: plan_ }; await open(view, pulse_); let n = 0;
        for (const q of ["[data-room]", "[data-thing]", "[data-dot]"]) for (const e of svg().querySelectorAll(q).slice(0, 2)) { tapped(e); after(); n += shown("cards") ? 1 : 0; tapped(svg()); after(); }
        if (shown("house-edit")) { press("house-edit"); after(); for (const e of svg().querySelectorAll("[data-room]").slice(0, 2)) tapped(e); after(); press("edit-done"); after(); }
        at("tabs").children[1].click(); at("tabs").children[0].click(); out.push([name, n]); }
      return out;""", page=whole(section(House().scene("2").view())), wide=wide, size=[860, 560] if wide > 900 else [370, 420], answers={"plan_put": {"ok": True, "data": {"rev": 99}}},
                     all=[[n, h.view(), h.pulse(), h.ask("plan").data, n] for n, h in houses.items()])
    assert [n for n, _cards in out] == list(houses) and all(n >= 3 for name, n in out if name in ("1", "2", "16"))


# --------------------------------------------------------------------------- #
# a saved record: the plan of now stands behind it when it was made in this home
# --------------------------------------------------------------------------- #
@pytest.fixture
def replayed(tmp_path):
    """The page of a record of two minutes: something moves from 30 to 60. ``home``: that of its part; ``rooms``: what was noted of them."""
    from core.radio import motion_book as book
    from tests.dashboard.radio_web import make_web
    from tests.radio.radar_noted import NOON, note, points, rows
    from tests.radio.test_radar_page import _Tree
    from tests.radio.test_radar_replay import ID, PAGE, PLAYER

    def run(scenario, house=None, home="", rooms_=None, one=None, **data):
        house = house or House().scene("1")
        web = make_web(tmp_path, {"motion": house.view()})
        web.engine.ask = lambda key, verb, args, by: house.ask(verb, **args)
        keys = ["router", "d3", "d5", "d9"]
        note(web.config, NOON, rows(120, [(30, 60)]), scene=points()[:4], end="off", events=[{"at": int(NOON) + 30, "lasts": 30}])
        book.save(web.config, ID, {**book.collect(web.config, NOON, NOON + 120), "name": "Kitchen", "made": NOON})
        page, hour = web.get(PAGE), web.get(f"/api/radar/record/{ID}?from=0").json()
        assert page.status_code == 200
        for part in hour["parts"]:
            part.update(home=home or house.here, keys=keys, points=[{**p, "key": k, "name": n, **({"one": one[k]} if one and k in one else {})} for p, k, n in zip(part["points"], keys, ("Router", "Lamp by the door", "Speaker", "Camera"))], **(rooms_ or {}))
        hour.update(home=house.here, names={KITCHEN: "Cooking", HALL: "Hall", "r000001": "Old room"}, events=[{**e, "in": KITCHEN} for e in hour["events"]])
        files = [re.sub(r"^/static/js/|\?.*", "", x) for x in re.findall(r'<script src="([^"]+)"', page.text) if "/radar/" in x or "air_draw" in x]
        size = "\n".join(x for x in SCREEN.splitlines() if "frames" not in x).replace("[0, 0, 0, 10]", "[0, 0, 600, 80]") + "phone = { ...phone, innerWidth: D.wide || 1536 };"         # the frames are the player's
        return in_browser(PLAYER.replace("load(D.page);", size + "load(D.page);") + """
          const svg = () => mo(el, "house"), room = id => svg().querySelector(`[data-room="${id}"]`), cls = n => n.attrs.class.split(" ").slice(1), shown = n => { const e = mo(el, n); return !!e && !e.closest("[hidden]"); };
          const to = async n => { key("Home"); for (let i = 0; i < n / 5; i++) key("ArrowRight"); await wait(.3); timers(); };
          await box(); """ + scenario, files=files, page=_Tree(page.text).root, hours=[hour], now=NOON + 10**6, **data)
    return run


NOTED = {"in": [KITCHEN, HALL], "who": "-" * 30 + "0" * 30, "also": "-" * 90 + "1--" * 30}


@needs_node
def test_a_record_of_this_home_shows_the_plan_of_now_with_the_rooms_of_that_second(replayed):
    out = replayed(f"""
      await to(40); const out = [el.dataset.tab, shown("tabs"), shown("elsewhere"), cls(room("{KITCHEN}")), cls(room("{HALL}")), mo(el, "lines").textContent, mo(el, "lines").className.includes("is-room"), mo(el, "events").textContent.replace(/^[\\d:]+/, "")];
      await to(80); out.push(cls(room("{KITCHEN}")), mo(el, "word").textContent); mo(el, "tabs").children[1].click(); await wait(.2); out.push(el.dataset.tab, shown("from-side")); return out;""", rooms_=NOTED)
    assert out[:3] == ["plan", True, False] and out[3:5] == [["is-lit"], ["is-also"]]
    assert out[5:7] == ["Kitchen, likely. Or Hall.", True] and out[7] == "Kitchen, likely, 30 s, walking", "today's name, not that of then"
    assert out[8:10] == [[], "Quiet"] and out[10:] == ["sonar", True]


@needs_node
def test_a_record_of_another_place_has_only_the_sonar_and_says_so(replayed):
    out = replayed("""await to(40); return [el.dataset.tab, shown("tabs"), mo(el, "elsewhere").textContent, svg().children.length, mo(el, "lines").textContent];""", home="h999999", rooms_={"in": ["r000001"], "who": "-" * 30 + "0" * 30, "also": ""})
    assert out == ["sonar", False, "This was at another place, so the plan of now does not fit.", 0, "Old room, likely."]


@needs_node
def test_a_record_of_before_rooms_were_noted_shows_the_lines_and_says_so(replayed):
    out = replayed(f"""await to(40); return [el.dataset.tab, cls(room("{KITCHEN}")), mo(el, "lines").textContent];""")
    assert out[0] == "plan" and out[1] == [] and out[2].startswith("Near the line to ") and out[2].endswith("In which room was not noted then.")


@needs_node
def test_two_lines_of_one_device_are_one_dot_in_a_record(replayed):
    out = replayed("""
      await to(40); const n = k => window.RadarNow.scene.tape.share(k, 40), out = [window.RadarNow.scene.points.map(p => p.key), n("router") > 1 / 3, n("d3")];
      out.push(svg().querySelector('[data-thing="router"]').attrs.class.includes("is-hot"), svg().querySelector('[data-thing="d3"]').attrs.class.includes("k-none"), mo(el, "lines").textContent); return out;""", one={"d3": "router"})
    assert out[0] == ["router", "d5", "d9"] and out[1] is True and out[2] is None
    assert out[3:5] == [True, True] and "Router" in out[5] and "Lamp by the door" not in out[5]


def test_the_page_of_a_record_gets_the_home_of_now_without_any_address(tmp_path):
    from dashboard import radio
    from tests.dashboard.radio_web import ShownEngine
    from tests.radio.house_fields import ADDRESS
    house = House("house").scene("16")
    engine = ShownEngine({"motion": house.view()})
    engine.ask = lambda key, verb, args, by: house.ask(verb, **args)
    home = radio.home_of(engine)
    assert home["id"] == house.here and len(home["rooms"]) == 14 and set(home["plan"]) == {"guess", "floors", "rooms", "things"} and home["box"] == house.box
    assert {t["kind"] for t in home["things"]} <= {"router", "fixed", "ear"} and all(set(t) == {"key", "name", "kind", "in", "ear"} for t in home["things"])
    assert not ADDRESS.search(json.dumps(home))
    assert radio.home_of(None) == {} and radio.home_of(ShownEngine({"motion": House().scene("6").view()})) == {}
    old = {k: v for k, v in House().scene("1").view().items() if k not in ("plan", "rooms")}
    assert radio.home_of(ShownEngine({"motion": old})) == {}, "a program without rooms"
