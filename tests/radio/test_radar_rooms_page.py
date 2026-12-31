# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The walk through the rooms on the page Radar, and in which room each device stands: the page's own
scripts, run in node beside a box that only answers what a test tells it to."""
from __future__ import annotations

import shutil

import pytest

from core.radio.motion_words import UNSURE, WALK_MOVED, likely
from core.radio.motion_rooms import Guess
from tests.radio.test_radar_page import (  # noqa: F401 - section and site are fixtures
    EVIL, POINTS, find, in_browser, off, rooms, running, section, site, text)

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

PROOF = {"ok": True, "say": "Right in 31 of 45 looks of your walk. Always saying Kitchen would be right in 15.",
         "then": "From now on it names a room when it is sure.",
         "sure": "When it was sure enough to name a room, it was right in 20 of 24 looks. On other days it is right less often.",
         "short": "Rooms: right in 31 of 45 looks, always one room: 15.", "rooms": [["Kitchen", 12, 15], ["Hall", 19, 30]]}


def walk(*names, inside=None, back=False, done=False, say="Tap a room.", n=0):
    return {"rooms": [[name, n] for name in names], "in": inside, "back": back, "done": done, "say": say}


# `press`: a room's large button; `taps`: what the box was asked; `ok`: it answers; `gone`: it did not hear.
PAGE = r"""
let said = true;
phone = { confirm: () => said, navigator: { vibrate: () => 0 } };
const el = load(D.page), at = n => mo(el, n), out = [];
const shown = n => !at(n).closest("[hidden]");
const door = name => at("walk-doors").children.find(b => b.children[0].textContent === name);
const doors = () => at("walk-doors").children.map(b => [b.children[0].textContent,
  b.children[1].children.map(i => i.className || "-").join(" "), b.children[2].textContent, b.className]);
const chips = n => at(n).children.filter(b => b.getAttribute("aria-pressed") === "true").map(b => b.textContent);
const chip = (n, name) => at(n).children.find(b => b.textContent === name);
const verbs = () => asked.map(a => a[0].split("/").pop() + " " + a[1]);
const ok = async (words = "") => { reply({ ok: true, words }); await settle(); };
const no = async words => { reply({ ok: false, words }); await settle(); };
const gone = async () => { reply(Promise.reject(new Error("no JSON")), 502); await settle(); };
const timers = () => later.forEach((fn, i) => { if (fn) { delete later[i]; fn(); } });
const box = r => live({ ...D.still, rooms: r });
const inside = room => pulse({ now: "moving", rooms: { in: room, lines: {}, chances: {} } });
live(D.still);
"""


# --------------------------------------------------------------------------- #
# what the server writes
# --------------------------------------------------------------------------- #
def test_one_line_invites_to_the_walk_and_nothing_else_asks_for_rooms(section):
    part, _, _ = section(running("still"))
    assert "Walk through your rooms once, and it can tell which one." in text(part)
    assert text(part).count("Walk through") == 3, "the line and its button, and the way there under Set up"
    [box] = find(part, mo="box-room")
    assert text(box) == "Which room?"
    part, _, _ = section(running("still", rooms=rooms(say="", box="Hall")))
    assert text(part).count("Walk through") == 1 and "hidden" in next(find(part, mo="walk-invite"))[1] and text(next(find(part, mo="box-room"))) == "Hall"


def test_a_likely_room_stands_where_the_side_stood(section):
    say = likely(Guess("Kitchen", .8))
    part, _, _ = section(running("moving", where=say, rooms=rooms(say="", proof=PROOF)))
    assert text(next(find(part, mo="where"))) == say == "Kitchen, likely."


def test_the_page_says_when_the_rooms_were_never_tried_here(section):
    part, _, _ = section(running("still"))
    assert "Not tested in your home yet." in str(part)


def test_the_bars_of_the_rooms_are_not_sold_as_how_often_it_is_right(section):
    part, _, _ = section(running("still"))
    assert "They are not how often that is right" in str(part) and "chances of the rooms" not in str(part)


def test_odd_and_hostile_rooms_do_not_break_the_page(section):
    for odd in (None, 7, [], {}, {"say": 7, "box": [EVIL]}, {"say": EVIL, "box": EVIL}):
        part, _, page = section(running("still", rooms=odd))
        assert "<img src=x" not in page and "This box stands in:" in text(part), odd


# --------------------------------------------------------------------------- #
# the walk
# --------------------------------------------------------------------------- #
@needs_node
def test_the_walk_is_opened_from_the_invitation_and_begins_with_two_rooms(section):
    out = in_browser(PAGE + """
      out.push(shown("walk-invite"), shown("walk")); at("walk-open").click();
      out.push(shown("walk"), at("walk-title").textContent, at("walk-go").disabled, at("walk-count").textContent, shown("walk-invite"));
      chip("walk-rooms", "Kitchen").click(); chip("walk-rooms", "Hallway").click(); chip("walk-rooms", "Hallway").click(); out.push(at("walk-go").disabled);
      at("walk-name").value = "  My   den "; at("walk-own").send("submit", { preventDefault() {} });
      at("walk-name").value = "bedroom"; at("walk-own").send("submit", { preventDefault() {} });
      out.push(chips("walk-rooms"), at("walk-count").textContent); at("walk-go").click(); out.push(verbs());
      await ok(); box(D.walking); out.push(shown("walk-doors"), shown("walk-choose"), doors().length, shown("walk-close"));
      return out;""", page=section(running("still"))[1], still=running("still"),
                     walking=rooms(say="", walk=walk("Kitchen", "My den", "Bedroom")))
    assert out[:2] == [True, False] and out[2:5] == [True, "Walk through your rooms", True]
    assert out[5:8] == ["Choose at least two rooms.", False, True]
    assert out[8:10] == [["My den", "Kitchen", "Bedroom"], "3 rooms chosen"]
    assert out[10] == ['walk {"rooms":["Kitchen","My den","Bedroom"]}']
    assert out[11:] == [True, False, 3, False]


@needs_node
def test_a_room_with_two_spellings_is_chosen_once_and_can_be_left_out(section):
    out = in_browser(PAGE + """
      box(D.said); at("walk-open").click(); at("walk-go").click(); out.push(chips("walk-rooms"), at("walk-count").textContent);
      chip("walk-rooms", "Kitchen").click(); out.push(chips("walk-rooms"), at("walk-count").textContent);
      return out;""", page=section(running("still"))[1], still=running("still"),
                     said=rooms(box="kitchen", offer=["Kitchen", "Hall"], proof=PROOF))
    assert out == [["Kitchen", "Hall"], "2 rooms chosen", ["Hall"], "Choose at least two rooms."]


@needs_node
def test_a_tap_shows_at_once_where_somebody_is_and_the_visits_stand_as_dots(section):
    out = in_browser(PAGE + """
      box(D.walking); out.push(shown("walk"), at("walk-title").textContent);
      door("Kitchen").click(); out.push(at("walk-title").textContent, doors()[0], verbs(), at("walk-back").disabled);
      await ok(); inside("Kitchen"); box(D.in); out.push(doors(), at("walk-back").disabled, at("walk-say").textContent);
      inside("Hall"); out.push(at("walk-title").textContent);                    // tapped on another phone
      at("walk-back").click(); at("walk-back").click(); out.push(verbs().slice(1)); await ok();
      at("walk-pause").click(); out.push(verbs().at(-1)); await ok(); at("walk-done").click(); out.push(verbs().at(-1));
      return out;""", page=section(running("still"))[1], still=running("still"),
                     walking=rooms(say="", walk=walk("Kitchen", "Hall")),
                     **{"in": rooms(say="", walk=walk("Kitchen", "Hall", inside="Kitchen", back=True, n=1, say="Walk about."))})
    assert out[:3] == [True, "Where are you?", "Kitchen"], "the walk of the box opens by itself"
    assert out[3] == ["Kitchen", "now - -", "you are here", "rd-door is-in"]
    assert out[4] == ['walk_in {"room":"Kitchen","ago":0}'] and out[5] is True
    assert out[6] == [["Kitchen", "on now -", "you are here", "rd-door is-in"], ["Hall", "on - -", "", "rd-door"]]
    assert out[7:10] == [False, "Walk about.", "Hall"]
    assert out[10] == ["walk_back {}"], "pressed twice it is asked once"
    assert out[11:] == ["walk_pause {}", "walk_done {}"]


@needs_node
def test_a_tap_that_the_box_did_not_hear_is_sent_again_and_counts_from_the_touch(section):
    out = in_browser(PAGE + """
      box(D.walking); door("Kitchen").click(); await gone(); clock += 5000; box(D.walking);
      out.push(at("walk-title").textContent, shown("walk-lost"), at("walk-lost").textContent, at("walk-done").disabled);
      timers(); out.push(verbs().at(-1)); await ok(); box(D.in); out.push(shown("walk-lost"), verbs().length);
      door("Hall").click(); await gone(); door("Kitchen").click(); timers(); out.push(verbs().slice(2)); await ok(); timers(); out.push(verbs().length);
      return out;""", page=section(running("still"))[1], still=running("still"),
                     walking=rooms(say="", walk=walk("Kitchen", "Hall")),
                     **{"in": rooms(say="", walk=walk("Kitchen", "Hall", inside="Kitchen"))})
    assert out[:4] == ["Kitchen", True, "The box has not heard that yet. It is sent again.", True]
    assert out[4] == 'walk_in {"room":"Kitchen","ago":5}' and out[5:7] == [False, 2]
    assert out[7] == ['walk_in {"room":"Hall","ago":0}', 'walk_in {"room":"Kitchen","ago":0}'], \
        "the newer tap goes, the older one is not sent again"
    assert out[8] == 4


@needs_node
def test_a_tap_that_never_arrives_is_said_and_forgotten(section):
    out = in_browser(PAGE + """
      box(D.walking); door("Kitchen").click();
      for (let i = 0; i < 12; i++) { if (reply) await gone(); reply = null; clock += 1500; timers(); }
      box(D.walking); out.push(shown("walk-lost"), at("walk-lost").textContent, at("walk-title").textContent, Math.max(...asked.map(a => JSON.parse(a[1]).ago)) <= 14);
      const n = asked.length; clock += 60000; timers(); out.push(asked.length - n);
      door("Hall").click(); out.push(shown("walk-lost")); await no("Nobody walks through the rooms now."); out.push(at("walk-title").textContent);
      return out;""", page=section(running("still"))[1], still=running("still"),
                     walking=rooms(say="", walk=walk("Kitchen", "Hall")))
    assert out[:3] == [True, "The box did not hear your last tap. Tap the room again.", "Where are you?"]
    assert out[3:5] == [True, 0]
    assert out[5:] == [False, "Where are you?"], "a tap that the box refuses is not shown as if it counted"


@needs_node
def test_a_reload_or_another_phone_comes_back_into_the_walk_and_stop_asks_first(section):
    out = in_browser(PAGE + """
      box(D.in); out.push(shown("walk"), at("walk-title").textContent, doors()[0][1]);
      said = false; at("walk-stop").click(); out.push(asked.length); said = true; at("walk-stop").click(); out.push(verbs()); await ok();
      out.push(shown("walk")); box(D.in); out.push(shown("walk"));               // an old answer does not open it again
      box(D.none); box(D.in); out.push(shown("walk"));                              // a new walk does
      live({ ...D.off }); out.push(shown("walk"), shown("walk-invite"));
      return out;""", page=section(running("still"))[1], still=running("still"), off=off(), none=rooms(),
                     **{"in": rooms(say="", walk=walk("Kitchen", "Hall", inside="Hall", n=2))})
    assert out[:3] == [True, "Hall", "on on -"]
    assert out[3] == 0 and out[4] == ["walk_stop {}"] and out[5:7] == [False, False]
    assert out[7:] == [True, False, False]


@needs_node
def test_the_result_says_how_often_it_was_right_beside_chance(section):
    out = in_browser(PAGE + """
      box(D.walking); at("walk-stop").click(); await ok(); box(D.walked); at("walk-open") && el.send("walk-open");
      out.push(at("walk-title").textContent, at("walk-right").textContent, at("walk-then").textContent, at("walk-each").children.map(li => li.children.map(e => e.textContent)));
      out.push(at("walk-go").textContent, at("exact-rooms").textContent); at("walk-go").click();
      out.push(at("walk-title").textContent, chips("walk-rooms"), asked.length); at("walk-close").click(); out.push(shown("walk"));
      el.send("walk-open"); at("walk-forget").click(); out.push(verbs().at(-1)); return out;""",
                     page=section(running("still"))[1], still=running("still"),
                     walking=rooms(say="", walk=walk("Kitchen", "Hall")),
                     walked=rooms(say="", proof=PROOF, offer=["Kitchen", "Hall", "Office"]))
    assert out[:3] == ["What the walk has shown", PROOF["say"], PROOF["then"]]
    assert out[3] == [["Kitchen", "12 of 15"], ["Hall", "19 of 30"]]
    assert out[4] == "Walk once more" and out[5] == PROOF["say"] + " " + PROOF["sure"]
    assert out[6:9] == ["Walk through your rooms", ["Kitchen", "Hall"], 1], "nothing is asked before Begin"
    assert out[9:] == [False, "walk_forget {}"]


@needs_node
def test_teach_offers_people_and_rooms_side_by_side(section):
    out = in_browser(PAGE + """
      at("teach").click(); out.push(shown("guide"), shown("walk")); at("teach-rooms").click(); out.push(shown("guide"), shown("walk"));
      at("walk-people").click(); out.push(shown("guide"), shown("walk"), asked.length); return out;""",
                     page=section(running("still"))[1], still=running("still"))
    assert out == [True, False, False, True, True, False, 0]


@needs_node
def test_how_it_calculates_has_the_line_beside_its_usual_and_a_doubt_that_only_counts(section):
    view = running("moving", signals={"state": "on", "say": ""})
    out = in_browser("""Object.defineProperty(Node.prototype, "getContext", { get() {     // only the steps have a canvas here
        return (this.dataset.mo || "").startsWith("calc") ? () => ({}) : undefined; } });""" + PAGE + """
      live(D.view); el.querySelector('[data-open="details"]').click(); at("part-calc").click();
      const say = (lines, doubt) => { let t = Date.now(); while (Date.now() - t < 500);
        pulse({ now: "moving", rooms: { in: null, lines, chances: {} }, doubt }); out.push(at("calc-n8").textContent); };
      const key = at("calc-line").value; out.push(key);
      say({ [key]: [-26, -36] }, { now: false, on: false }); say({ [key]: [-41.5, -36] }, { now: true, on: false });
      say({ [key]: [-41.5, null] }, { now: true, on: true }); say({}, null); say({ [key]: ["x", {}] }, 7); return out;""",
                     page=section(view)[1], still=running("still"), view=view)
    assert out[0] == "router" and out[1] == "-26.0 decibels, 10.0 above the usual -36.0"
    assert out[2] == "-41.5 decibels, 5.5 below the usual -36.0 " \
        "All lines are far below their usual. That is only told: the movement counts."
    assert out[3] == "-41.5 decibels. What is usual here is not known yet " \
        "All lines are far below their usual: this movement is doubted."
    assert out[4] == out[5] == "Too few waves of this line just now"


# --------------------------------------------------------------------------- #
# in which room a device stands
# --------------------------------------------------------------------------- #
ROOMS_OF = [{**POINTS[0], "room": ""}, {**POINTS[1], "room": "Kitchen"}, {**POINTS[2], "room": None},
            {**POINTS[3], "room": None}]


@needs_node
def test_every_device_that_stays_has_a_room_to_press_and_phones_have_none(section):
    view = running("still", map={"points": ROOMS_OF})
    out = in_browser(PAGE + """
      const chip_of = i => at("devices").children[i].querySelector(".rd-at");
      el.querySelector('[data-open="devices"]').click(); out.push([0, 1, 2, 3].map(i => chip_of(i).hidden ? null : chip_of(i).textContent));
      chip_of(1).click(); out.push(shown("roomer"), at("roomer-title").textContent, chips("roomer-chips"), shown("roomer-none"));
      chip("roomer-chips", "Bedroom").click(); out.push(verbs(), shown("roomer")); await ok();
      chip_of(0).click(); out.push(shown("roomer-none")); at("roomer-name").value = D.evil; at("roomer-own").send("submit", { preventDefault() {} }); out.push(verbs().at(-1)); await ok();
      chip_of(1).click(); at("roomer-none").click(); out.push(verbs().at(-1)); await ok();
      at("box-room").click(); out.push(at("roomer-title").textContent); at("roomer").send("keydown", { key: "Escape", preventDefault() {} }); out.push(shown("roomer"), asked.length);
      at("box-room").click(); chip("roomer-chips", "Hallway").click(); out.push(verbs().at(-1)); return out;""",
                     page=section(view)[1], still=view, evil="<b>Attic</b>")
    assert out[0] == ["Which room?", "Kitchen", None, None]
    assert out[1:5] == [True, "In which room is lamp?", ["Kitchen"], True]
    assert out[5:8] == [['room {"key":"d1","room":"Bedroom"}'], False, False]
    assert out[8] == 'room {"key":"router","room":"<b>Attic</b>"}' and out[9] == 'room {"key":"d1","room":""}'
    assert out[10:] == ["In which room is this box?", False, 3, 'room {"key":"box","room":"Hallway"}']


@needs_node
def test_a_room_that_it_names_is_written_large_and_never_after_the_movement(section):
    named = running("moving", where="Kitchen, likely.", rooms=rooms(say="", proof=PROOF, now={"room": "Kitchen", "second": "", "keys": ["d1"]}))
    out = in_browser(PAGE + """
      const say = () => out.push([at("named").textContent.trim(), at("named").className.includes("is-room")]);
      live(D.named); say(); pulse({ now: "moving", lasts: 3 }); say(); pulse({ now: "still", moved: 1 }); say();
      pulse({ now: "moving", lasts: 1 }); say(); pulse(null); say(); 
      live({ ...D.named, rooms: D.still.rooms }); pulse({ now: "moving" }); say();       // it is not sure at this moment, but the sentence stands there
      live({ ...D.named, rooms: D.still.rooms, where: "Behind the box." }); say(); return out;""",
                     page=section(running("still"))[1], still=running("still"), named=named)
    kitchen = "Kitchen, likely."
    assert out == [[kitchen, False], [kitchen, True], [kitchen, False],
                   [kitchen, True], [kitchen, False], [kitchen, True], ["Behind the box.", False]]


@needs_node
def test_the_same_shows_with_a_script_as_without_one(section):
    unsure = running("moving", where=UNSURE, rooms=rooms(say="", proof=PROOF, unsure=True, box="Hall"))
    moved = running("still", rooms=rooms(say=WALK_MOVED))
    out = in_browser(PAGE + """
      for (const v of [D.unsure, D.moved]) { live(v); out.push([shown("walk-invite") && at("walk-ask").textContent, at("where").textContent, at("box-room").textContent]); }
      return out;""", page=section(running("still"))[1], still=running("still"), unsure=unsure, moved=moved)
    for said, v in zip(out, (unsure, moved)):
        part, _, _ = section(v)
        ask = text(next(find(part, mo="walk-ask"))) if "hidden" not in next(find(part, mo="walk-invite"))[1] else False
        assert said == [ask, text(next(find(part, mo="where"))), text(next(find(part, mo="box-room")))]
