# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The walk through the rooms on the page Radar, one that was interrupted, what it has shown, and in which room each
device stands: the page's own scripts, run in node beside a box that only answers what a test tells it to. The box means
a room by its id; the lists of rooms and devices are in ``test_radar_rooms_list.py``."""
from __future__ import annotations

import shutil

import pytest

from core.radio import motion_walk_words as walk_words
from core.radio.motion_room_words import NOT_SURE, where
from tests.radio.test_radar_page import (  # noqa: F401 - section and site are fixtures
    EVIL, POINTS, find, in_browser, off, rooms, running, section, site, text)

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

ID = {"Kitchen": "r5b2c3d", "Hall": "r77aa01", "Office": "r0c4d1e", "Attic": "r1a2b3c"}
WALKED = 1_798_650_000.0                                  # 30 December
PROOF = {"ok": True, "say": "Right in 31 of 45 looks of your walk. Always saying Kitchen would be right in 15.",
         "then": "From now on it names a room when it is sure. Daily life is harder: in invented flats 89 of 100 became 65.",
         "sure": "When it named a room, it was right in 20 of 24 looks.",
         "short": "Rooms: right in 31 of 45 looks, always one room: 15.", "right": 31, "of": 45, "at": WALKED,
         "always": {"id": ID["Kitchen"], "name": "Kitchen", "right": 15},
         "rooms": [{"id": ID["Kitchen"], "name": "Kitchen", "right": 12, "of": 15}, {"id": ID["Hall"], "name": "Hall", "right": 19, "of": 30}]}


def home(*names, box="Office", **more):
    """What the box says of its rooms: these ones."""
    said = [{"id": ID[n], "name": n, "things": 1, "lines": 1, "box": n == box, "ear": "", "word": "here" if n == box else "well",
             "say": "", "help": "", "seen": None, "apart": None, "near": 1, "walk": False} for n in names]
    return rooms(say="", list=said, ready=["Bedroom", "Bathroom"], box=box if box in names else "", box_id=ID[box] if box in names else "",
                 home={"id": "h1a2b3c", "new": False}, watched=[], gone=[], draft=None, busy=False, **more)


def visits(*names, n=0):
    return [{"id": ID[name], "name": name, "n": n} for name in names]


def walk(*names, inside="", back=False, done=False, say="Tap a room.", n=0, long=False):
    return {"rooms": visits(*names, n=n), "in": ID.get(inside, ""), "long": long, "back": back, "done": done, "say": say}


# `door`: a room's large button; `verbs`: what the box was asked; `ok`: it answers; `gone`: it did not hear; `ask`: the
# question that is open; `press`: one of its buttons.
PAGE = r"""
phone = { confirm: () => { throw new Error("a window of the browser"); }, navigator: { vibrate: () => 0 } };
Node.prototype.scrollIntoView = () => {};
const el = load(D.page), at = n => mo(el, n), out = [];
const shown = n => !at(n).closest("[hidden]");
const door = name => at("walk-doors").children.find(b => b.children[0].textContent === name);
const doors = () => at("walk-doors").children.map(b => [b.children[0].textContent,
  b.children[1].children.map(i => i.className || "-").join(" "), b.children[2].textContent, b.className]);
const chips = n => at(n).children.filter(b => b.getAttribute("aria-pressed") === "true").map(b => b.textContent);
const chip = (n, name) => at(n).children.find(b => b.textContent === name);
const buttons = () => at("walk-go").up.children.filter(b => !b.hidden).map(b => b.textContent);
const open_ = () => el.querySelectorAll('[role="alertdialog"]').find(q => !q.closest("[hidden]")) || null;       // the picture has some, too, that wait
const ask = () => { const q = open_(); return q && q.children.map(e => e.textContent); };
const press = words => open_().all().find(b => b.tag === "button" && b.textContent === words).click();
const verbs = () => asked.map(a => a[0].split("/").pop() + " " + a[1]).filter(v => !v.startsWith("plan"));
const ok = async (words = "", data = {}) => { reply({ ok: true, words, data }); await settle(); };
const no = async words => { reply({ ok: false, words }); await settle(); };
const gone = async () => { reply(Promise.reject(new Error("no JSON")), 502); await settle(); };
const timers = () => later.forEach((fn, i) => { if (fn) { delete later[i]; fn(); } });
const box = r => live({ ...D.still, rooms: r });
const inside = id => pulse({ now: "moving", rooms: { in: id, lines: {}, chances: {} } });
const ID = D.id;
live(D.still);
"""


# --------------------------------------------------------------------------- #
# what the server writes
# --------------------------------------------------------------------------- #
def test_the_way_to_the_walk_stands_under_set_up(section):
    part, _, _ = section(running("still", rooms=home("Kitchen", "Hall", "Office")))
    [row] = find(part, mo="walk-start-row")
    assert text(row).startswith("Walk through the rooms") and text(row).endswith("Tap each room when you go in. Then it can name the room.")
    assert text(next(find(part, mo="box-line"))) == "This box stands in Office"


def test_a_likely_room_stands_where_the_side_stood(section):
    say = where("Kitchen", ())
    part, _, _ = section(running("moving", where=say, rooms=rooms(say="", proof=PROOF)))
    assert text(next(find(part, mo="where"))) == say == "Kitchen, likely."


def test_the_page_says_when_the_rooms_were_never_tried_here(section):
    part, _, _ = section(running("still"))
    assert "Not tested in your home yet." in str(part)


def test_the_bars_of_the_rooms_are_not_sold_as_how_often_it_is_right(section):
    part, _, _ = section(running("still"))
    assert "They are not how often that is right" in str(part) and "chances of the rooms" not in str(part)


def test_odd_and_hostile_rooms_do_not_break_the_page(section):
    for odd in (None, 7, [], {}, {"say": 7, "box": [EVIL]}, {"say": EVIL, "box": EVIL}, {"list": [{"id": EVIL, "name": EVIL, "say": EVIL}], "box": EVIL}):
        part, _, page = section(running("still", rooms=odd))
        assert "<img src=x" not in page and "Rooms" in text(next(find(part, mo="rooms-page"))), odd


# --------------------------------------------------------------------------- #
# the walk
# --------------------------------------------------------------------------- #
@needs_node
def test_the_walk_begins_with_the_rooms_of_the_home_and_another_one_can_be_typed(section):
    out = in_browser(PAGE + """
      box(D.home); out.push(shown("walk")); el.send("walk-open"); out.push(shown("walk"), at("walk-title").textContent, chips("walk-rooms"), at("walk-count").textContent, shown("walk-box"));
      chip("walk-rooms", "Hall").click(); chip("walk-rooms", "Office").click(); out.push(at("walk-go").disabled, at("walk-count").textContent); chip("walk-rooms", "Office").click(); out.push(at("walk-go").disabled);
      at("walk-name").value = "  My   den "; at("walk-own").send("submit", { preventDefault() {} }); at("walk-name").value = "hall"; at("walk-own").send("submit", { preventDefault() {} });
      out.push(chips("walk-rooms"), at("walk-count").textContent); at("walk-go").click(); at("walk-go").click(); out.push(verbs());
      await ok(); box(D.walking); out.push(shown("walk-doors"), shown("walk-choose"), doors().length, buttons());
      return out;""", page=section(running("still"))[1], still=running("still"), home=home("Kitchen", "Hall", "Office"), id=ID,
                     walking=home("Kitchen", "Hall", "Office", walk=walk("Kitchen", "Hall", "Office")))
    assert out[:3] == [False, True, "Walk through the rooms"] and out[3:6] == [["Kitchen", "Hall", "Office"], "3 rooms, about 3 minutes.", False]
    assert out[6:9] == [True, "Choose at least two rooms.", False]
    assert out[9:11] == [["Kitchen", "Hall", "Office", "My den"], "4 rooms, about 4 minutes."]
    assert out[11] == [f'walk {{"rooms":["{ID["Kitchen"]}","{ID["Office"]}","My den","{ID["Hall"]}"]}}'], "pressed twice it is asked once"
    assert out[12:15] == [True, False, 3] and out[15] == ["Take back", "Pause", "Done", "Stop"]


@needs_node
def test_a_home_without_rooms_chooses_from_the_names_that_many_have(section):
    out = in_browser(PAGE + """
      box(D.none); el.send("walk-open"); out.push(at("walk-rooms").children.map(b => b.textContent), chips("walk-rooms"), at("walk-go").disabled); chip("walk-rooms", "Bedroom").click(); chip("walk-rooms", "Bathroom").click(); at("walk-go").click(); out.push(verbs());
      await no("Choose at least two."); out.push(shown("walk-lost"), at("walk-lost").textContent); return out;""", page=section(running("still"))[1], still=running("still"), none=home(box=""), id=ID)
    assert out[:3] == [["Bedroom", "Bathroom"], [], True] and out[3] == ['walk {"rooms":["Bedroom","Bathroom"]}']
    assert out[4:] == [True, "Choose at least two."], "on a phone the walk fills the screen, so a refusal stands in it"


@needs_node
def test_of_more_than_twelve_rooms_the_walk_takes_those_with_the_most_lines(section):
    many = [{"id": f"r0000{i:02d}", "name": f"Room {i}", "lines": i % 7, "box": i == 0, "word": "unknown"} for i in range(14)]
    out = in_browser(PAGE + """
      box(D.many); el.send("walk-open"); out.push(at("walk-rooms").children.length, chips("walk-rooms"), at("walk-count").textContent); chip("walk-rooms", "Room 7").click(); out.push(at("walk-go").disabled, at("walk-count").textContent); return out;""",
                     page=section(running("still"))[1], still=running("still"), many=rooms(say="", list=many, ready=[]), id=ID)
    assert out[0] == 14 and len(out[1]) == 12 and "Room 0" in out[1] and "Room 7" not in out[1] and out[2] == "12 rooms, about 12 minutes."
    assert out[3:] == [True, "A walk takes twelve rooms. Leave out those that matter least."]


@needs_node
def test_a_tap_shows_at_once_where_somebody_is_and_the_visits_stand_as_dots(section):
    out = in_browser(PAGE + """
      box(D.walking); out.push(shown("walk"), at("walk-title").textContent);
      door("Kitchen").click(); out.push(at("walk-title").textContent, doors()[0], verbs(), at("walk-back").disabled);
      await ok(); inside(ID.Kitchen); box(D.in); out.push(doors(), at("walk-back").disabled, at("walk-say").textContent);
      inside(ID.Hall); out.push(at("walk-title").textContent);                    // tapped on another phone
      at("walk-back").click(); at("walk-back").click(); out.push(verbs().slice(1)); await ok();
      at("walk-pause").click(); out.push(verbs().at(-1)); await ok(); at("walk-done").click(); out.push(verbs().at(-1)); await ok(); inside(null); box(D.often); out.push(doors()[1].slice(1, 3));
      return out;""", page=section(running("still"))[1], still=running("still"), id=ID,
                     walking=home("Kitchen", "Hall", walk=walk("Kitchen", "Hall")), often=home("Kitchen", "Hall", walk=walk("Kitchen", "Hall", n=3)),
                     **{"in": home("Kitchen", "Hall", walk=walk("Kitchen", "Hall", inside="Kitchen", back=True, n=1, say="Walk about."))})
    assert out[:3] == [True, "Where are you?", "You are in Kitchen"], "the walk of the box opens by itself"
    assert out[3] == ["Kitchen", "now -", "you are here", "rd-door is-in"]
    assert out[4] == [f'walk_in {{"room":"{ID["Kitchen"]}","ago":0}}'] and out[5] is True
    assert out[6] == [["Kitchen", "on now", "you are here", "rd-door is-in"], ["Hall", "on -", "", "rd-door"]]
    assert out[7:10] == [False, "Walk about.", "You are in Hall"]
    assert out[10] == ["walk_back {}"], "pressed twice it is asked once"
    assert out[11:13] == ["walk_pause {}", "walk_done {}"] and out[13] == ["on on", "3 visits"], "each room twice; more is said in words"


@needs_node
def test_a_tap_that_the_box_did_not_hear_is_sent_again_and_counts_from_the_touch(section):
    out = in_browser(PAGE + """
      box(D.walking); door("Kitchen").click(); await gone(); clock += 5000; box(D.walking);
      out.push(at("walk-title").textContent, shown("walk-lost"), at("walk-lost").textContent, at("walk-done").disabled);
      timers(); out.push(verbs().at(-1)); await ok(); box(D.in); out.push(shown("walk-lost"), verbs().length);
      door("Hall").click(); await gone(); door("Kitchen").click(); timers(); out.push(verbs().slice(2)); await ok(); timers(); out.push(verbs().length);
      return out;""", page=section(running("still"))[1], still=running("still"), id=ID,
                     walking=home("Kitchen", "Hall", walk=walk("Kitchen", "Hall")),
                     **{"in": home("Kitchen", "Hall", walk=walk("Kitchen", "Hall", inside="Kitchen"))})
    kitchen, hall = ID["Kitchen"], ID["Hall"]
    assert out[:4] == ["You are in Kitchen", True, "The box has not heard that yet. It is sent again.", True]
    assert out[4] == f'walk_in {{"room":"{kitchen}","ago":5}}' and out[5:7] == [False, 2]
    assert out[7] == [f'walk_in {{"room":"{hall}","ago":0}}', f'walk_in {{"room":"{kitchen}","ago":0}}'], \
        "the newer tap goes, the older one is not sent again"
    assert out[8] == 4


@needs_node
def test_a_tap_that_never_arrives_is_said_and_forgotten(section):
    out = in_browser(PAGE + """
      box(D.walking); door("Kitchen").click();
      for (let i = 0; i < 12; i++) { if (reply) await gone(); reply = null; clock += 1500; timers(); }
      box(D.walking); out.push(shown("walk-lost"), at("walk-lost").textContent, at("walk-title").textContent, Math.max(...asked.map(a => JSON.parse(a[1]).ago || 0)) <= 14);
      const n = verbs().length; clock += 60000; timers(); out.push(verbs().length - n);
      door("Hall").click(); out.push(shown("walk-lost")); await no("Nobody walks through the rooms now."); out.push(at("walk-title").textContent, at("walk-lost").textContent);
      return out;""", page=section(running("still"))[1], still=running("still"), id=ID,
                     walking=home("Kitchen", "Hall", walk=walk("Kitchen", "Hall")))
    assert out[:3] == [True, "The box did not hear your last tap. Tap the room again.", "Where are you?"]
    assert out[3:5] == [True, 0]
    assert out[5:] == [False, "Where are you?", "Nobody walks through the rooms now."], "a tap that the box refuses is not shown as if it counted"


@needs_node
def test_after_half_a_minute_the_room_says_go_on_and_the_phone_moves_once(section):
    out = in_browser(PAGE + """
      const moved = []; phone.navigator.vibrate = n => moved.push(n);
      const now = () => { const d = doors(); out.push(d.map(x => x[2]), d.map(x => x[1]), d.map(x => /is-long/.test(x[3])), moved.length); };
      box(D.in); now(); box(D.long); now(); box(D.long); now();                       // said once, not once a second
      door("Kitchen").click(); now();                                                 // the box still speaks of the Hall
      await ok(); inside(ID.Kitchen); box(D.next); now(); box(D.then); now();         // the quick channel has confirmed the tap
      return [out, moved];""", page=section(running("still"))[1], still=running("still"), id=ID, **{
        "in": home("Kitchen", "Hall", walk=walk("Kitchen", "Hall", inside="Hall")),
        "long": home("Kitchen", "Hall", walk=walk("Kitchen", "Hall", inside="Hall", long=True)),
        "next": home("Kitchen", "Hall", walk=walk("Kitchen", "Hall", inside="Kitchen")),
        "then": home("Kitchen", "Hall", walk=walk("Kitchen", "Hall", inside="Kitchen", long=True))})
    said, moved = out
    here, go_on = "you are here", "long enough, go on"
    assert said[:4] == [["", here], ["- -", "now -"], [False, False], 0]
    assert said[4:8] == [["", go_on], ["- -", "on -"], [False, True], 1] and said[8:12] == said[4:8]
    assert said[12:16] == [[here, ""], ["now -", "- -"], [False, False], 2], "the tap itself is felt, as before"
    assert said[16:20] == [[here, ""], ["now -", "- -"], [False, False], 2]
    assert said[20:] == [[go_on, ""], ["on -", "- -"], [True, False], 3] and moved == [[70, 90, 70], 25, [70, 90, 70]]


@needs_node
def test_a_reload_or_another_phone_comes_back_into_the_walk_and_stop_asks_first(section):
    out = in_browser(PAGE + """
      box(D.in); out.push(shown("walk"), at("walk-title").textContent, doors()[0][1]);
      at("walk-stop").click(); out.push(verbs().length, ask()); press("Go on"); out.push(ask(), shown("walk")); at("walk-stop").click(); press("Stop"); out.push(verbs()); await ok();
      out.push(shown("walk")); box(D.in); out.push(shown("walk"));               // an old answer does not open it again
      box(D.none); box(D.in); out.push(shown("walk"));                              // a new walk does
      live({ ...D.off }); out.push(shown("walk"));
      return out;""", page=section(running("still"))[1], still=running("still"), off=off(), none=home("Kitchen", "Hall"), id=ID,
                     **{"in": home("Kitchen", "Hall", walk=walk("Kitchen", "Hall", inside="Hall", n=2))})
    assert out[:3] == [True, "You are in Hall", "on on"]
    assert out[3] == 0 and out[4] == ["Stop without a result?", "The visits so far are lost.", "StopGo on"] and out[5:7] == [None, True]
    assert out[7] == ["walk_stop {}"] and out[8:10] == [False, False] and out[10:] == [True, False]


@needs_node
@pytest.mark.parametrize("address", ["", "#rooms", "#devices"])
def test_a_page_that_is_loaded_in_the_middle_of_a_walk_shows_the_doors(section, address):
    """The phone had locked its screen, or another one is taken along. The server wrote the walk into the page already, and the
    script of the drawer comes last: it has to see by itself that somebody walks. And from every other view a button leads back."""
    v = running("still", rooms=home("Kitchen", "Hall", walk=walk("Kitchen", "Hall", inside="Hall", n=1)))
    out = in_browser("""place = { hash: D.address, pathname: "/radar", search: "" };""" + PAGE + """
      out.push(el.dataset.view, shown("walk"), doors().length); edge(el, "rooms").click(); out.push(el.dataset.view, at("rooms-walk-word").textContent);
      at("rooms-walk-go").click(); out.push(el.dataset.view, shown("walk"), verbs()); return out;""", page=section(v)[1], still=v, id=ID, address=address)
    assert out == ["setup", True, 2, "rooms", "The walk goes on", "setup", True, []]


@needs_node
def test_a_walk_without_a_visit_is_stopped_at_once_and_one_that_is_put_aside_goes_on(section):
    out = in_browser(PAGE + """
      const after = () => { const all = later; later = []; all.forEach(fn => fn && fn()); }, key = k => seen.keydown.forEach(fn => fn({ key: k, target: active, preventDefault() {} }));
      box(D.walking); after(); key("Escape"); out.push(shown("walk"), verbs().length); box(D.walking); edge(el, "setup").click(); out.push(shown("walk"), at("walk-start-says").textContent, at("walk-start-row").className); at("walk-start").click(); out.push(shown("walk"));
      at("walk-stop").click(); out.push(ask(), verbs()); return out;""", page=section(running("still"))[1], still=running("still"), id=ID, walking=home("Kitchen", "Hall", walk=walk("Kitchen", "Hall")))
    assert out[:2] == [False, 0] and out[2:5] == [False, "It goes on.", "is-first"], "it goes on, and Set up says so"
    assert out[5:] == [True, None, ["walk_stop {}"]]


@needs_node
def test_a_walk_that_was_interrupted_goes_on_is_finished_or_dropped(section):
    draft = {"say": "Your walk was interrupted. You have been in 1 room twice.", "on": True, "rooms": [*visits("Kitchen", n=2), *visits("Hall", n=1), *visits("Office")]}
    out = in_browser(PAGE + """
      const visits_ = () => at("walk-visits").children.map(li => [li.className, li.attrs["aria-label"]]);
      box(D.draft); out.push(shown("walk"), at("walk-start-says").textContent); edge(el, "setup").click(); out.push(shown("walk"), at("walk-title").textContent, at("walk-say").textContent, visits_(), buttons(), shown("walk-or"));
      at("walk-later").click(); out.push(shown("walk"), verbs().length); edge(el, "setup").click(); edge(el, "setup").click(); out.push(shown("walk")); at("walk-start").click(); at("walk-on").click(); out.push(verbs().at(-1)); await no("That is not possible now."); out.push(at("walk-lost").textContent);
      at("walk-finish").click(); out.push(verbs().at(-1)); await ok(); out.push(at("walk-title").textContent, shown("walk-wait")); box(D.proof); out.push(at("walk-title").textContent);
      box(D.away); out.push(at("walk-say").textContent, buttons()); at("walk-drop").click(); out.push(ask()); press("Drop it"); out.push(verbs().at(-1)); await ok(); out.push(shown("walk"), at("said-words").textContent); return out;""",
                     page=section(running("still"))[1], still=running("still"), id=ID, draft=home("Kitchen", "Hall", "Office") | {"draft": draft},
                     proof=home("Kitchen", "Hall", "Office", proof=PROOF), away=home("Kitchen", "Hall", "Office") | {"draft": {**draft, "on": False, "say": "Your walk was interrupted. The box stands somewhere else now, so the walk cannot go on."}})
    assert out[:2] == [False, "Interrupted. You have been in 1 room twice."] and out[2:4] == [True, "Your walk was interrupted"]
    assert out[4] == "You have been in 1 room twice. Hall and Office are not done yet."
    assert out[5] == [["is-full", "Kitchen, 2 of 2 visits"], ["", "Hall, 1 of 2 visits"], ["is-none", "Office, 0 of 2 visits"]]
    assert out[6:8] == [["Go on", "Finish with what there is", "Later"], True]
    assert out[8:11] == [False, 0, False], "it does not come again by itself"
    assert out[11:14] == ['walk_more {"do":"on"}', "That is not possible now.", 'walk_more {"do":"finish"}'] and out[14:17] == ["One moment", True, "What the walk has shown"]
    assert out[17:19] == ["The box stands somewhere else now, so the walk cannot go on.", ["Finish with what there is", "Drop it", "Later"]]
    assert out[19] == ["Drop this walk?", "The visits so far are lost.", "Drop itKeep it"] and out[20:] == ['walk_more {"do":"drop"}', False, "The walk is dropped."]


@needs_node
def test_after_a_restart_the_walk_can_go_on_in_a_moment_and_nobody_is_led_to_end_it(section):
    """The box begins anew and needs half a minute. Until then the only bright button was "Finish with what there is"."""
    draft = {"say": walk_words.interrupted(1, walk_words.SOON), "on": False, "rooms": visits("Kitchen", "Hall", n=1)}
    out = in_browser(PAGE + """
      const on = () => [buttons(), at("walk-on").disabled, ["walk-on", "walk-finish"].filter(n => at(n).className.includes("primary") && !at(n).hidden), shown("walk-or")];
      box(D.soon); edge(el, "setup").click(); out.push(at("walk-say").textContent, on()); box(D.now); out.push(on()); return out;""",
                     page=section(running("still"))[1], still=running("still"), id=ID, soon=home("Kitchen", "Hall") | {"draft": draft},
                     now=home("Kitchen", "Hall") | {"draft": {**draft, "say": walk_words.interrupted(1), "on": True}})
    assert out == ["You have been in 1 room twice. Wait a moment, and it may go on.", [["Go on", "Finish with what there is", "Later"], True, ["walk-on"], True],
                   [["Go on", "Finish with what there is", "Later"], False, ["walk-on"], True]]


@needs_node
def test_when_the_box_begins_anew_in_the_middle_of_a_walk_the_phone_stays_with_the_walk(section):
    """First it says nothing of any room, then that the walk waits, then that it can go on. Whoever stands there with the phone was sent
    back to the list under Set up. A walk that was stopped on another phone is over, though."""
    draft = {"say": walk_words.interrupted(0, walk_words.SOON), "on": False, "rooms": visits("Kitchen", "Hall", n=1)}
    out = in_browser(PAGE + """
      const is = () => [shown("walk"), at("walk-title").textContent, at("walk-say").textContent];
      box(D["in"]); out.push(is()); live(D.silent); out.push(is()); live({ ...D.off, rooms: D.soon }); out.push(is()); box(D.now); out.push(is(), at("walk-on").disabled);
      box(D["in"]); live(D.silent); clock += 91000; live(D.silent); out.push(shown("walk"));
      box(D["in"]); out.push(shown("walk")); box(D.none); out.push(is().slice(0, 2)); return out;""",
                     page=section(running("still"))[1], still=running("still"), off=off(), id=ID, none=home("Kitchen", "Hall"), silent={"state": "off", "now": "off", "why": "It starts.", "can": False},
                     soon=home("Kitchen", "Hall") | {"draft": draft}, now=home("Kitchen", "Hall") | {"draft": {**draft, "say": walk_words.interrupted(0), "on": True}},
                     **{"in": home("Kitchen", "Hall", walk=walk("Kitchen", "Hall", inside="Hall", n=1))})
    assert out[0][:2] == [True, "You are in Hall"] and out[1] == [True, "One moment", "The box begins anew. Your walk waits."]
    assert out[2] == [True, "Your walk was interrupted", "You have been in no room twice yet. Wait a moment, and it may go on."]
    assert out[3][0] is True and "Wait" not in out[3][2] and out[4] is False
    assert out[5] is False, "after one and a half minutes nobody waits any more"
    assert out[6] is True and out[7] == [True, "Walk through the rooms"]


@needs_node
def test_later_puts_the_question_of_the_box_away_as_well(section):
    draft = {"say": "Your walk was interrupted. You have been in 2 rooms twice.", "on": True, "rooms": visits("Kitchen", "Hall", n=2)}
    out = in_browser(PAGE + """live(D.asks); edge(el, "setup").click(); at("walk-later").click(); out.push(verbs()); return out;""", page=section(running("still"))[1], still=running("still"), id=ID,
                     asks=running("still", rooms=home("Kitchen", "Hall") | {"draft": draft}, question={"id": "draft", "say": draft["say"], "yes": "Go on", "no": "Finish with what there is", "opens": ""}))
    assert out == [['answer {"id":"draft","yes":"later"}']]


@needs_node
def test_the_result_says_how_often_it_was_right_and_what_daily_life_makes_of_it(section):
    """Passed: what follows, and that daily life is harder. How often always the same room would be right stands in "How it
    was counted"; only when the walk was not enough does it stand in front, because it says why."""
    out = in_browser(PAGE + """
      box(D.walked); el.send("walk-open");
      out.push(at("walk-title").textContent, at("walk-right").textContent, at("walk-then").textContent, at("walk-sure").textContent, at("walk-each").children.map(li => [li.children[0].dataset.word, li.children[1].children.map(e => e.textContent), li.children[2].textContent]));
      out.push(buttons(), at("exact-rooms").textContent); at("walk-go").click();
      out.push(at("walk-title").textContent, chips("walk-rooms"), verbs().length); at("walk-close").click(); out.push(shown("walk"), at("walk-start-says").textContent);
      el.send("walk-open"); at("walk-forget").click(); out.push(ask()); press("Keep it"); at("walk-forget").click(); press("Forget the walk"); out.push(verbs().at(-1)); await ok("The walk is forgotten."); out.push(shown("walk"), at("said-words").textContent); return out;""",
                     page=section(running("still"))[1], still=running("still"), id=ID, walked=home("Kitchen", "Hall", "Office", proof=PROOF))
    assert out[:4] == ["What the walk has shown", "Right in 31 of 45 looks", PROOF["then"], "Always saying Kitchen would be right in 15. " + PROOF["sure"]]
    assert out[4] == [["well", ["Kitchen", "Noticed well"], "12 of 15"], ["well", ["Hall", "Noticed well"], "19 of 30"]]
    assert out[5] == ["Walk once more", "Forget the walk", "Close"] and out[6] == PROOF["say"] + " " + PROOF["sure"]
    assert out[7:10] == ["Walk through the rooms", ["Kitchen", "Hall", "Office"], 0], "nothing is asked before Begin"
    assert out[10:12] == [False, "Done on 30 Dec: right in 31 of 45 looks."]
    assert out[12] == ["Forget the walk?", "The radar names no room until you walk again. This cannot be taken back.", "Forget the walkKeep it"]
    assert out[13:] == ["walk_forget {}", False, "The walk is forgotten."]


@needs_node
def test_not_enough_stands_beside_chance(section):
    short = {**PROOF, "ok": False, "then": "That is not enough to tell your rooms apart, so it names none.", "sure": ""}
    out = in_browser(PAGE + """box(D.walked); el.send("walk-open"); out.push(at("walk-then").textContent, shown("walk-sure"), shown("walk-left")); return out;""",
                     page=section(running("still"))[1], still=running("still"), id=ID, walked=home("Kitchen", "Hall", proof=short))
    assert out == ["Always saying Kitchen would be right in 15. " + short["then"], False, False]


@needs_node
def test_the_result_names_the_rooms_in_which_too_little_was_noticed(section):
    """Two rooms of the walk are not in its result. Without a word they would only be missing from the list."""
    walked = home("Kitchen", "Hall", "Office", "Attic", proof=PROOF)
    for r in walked["list"]:
        r.update({"Office": {"walk": True, "seen": [3, 40], "word": "hardly"}, "Attic": {"walk": True, "seen": [0, 41], "word": "hardly"}}.get(
            r["name"], {"walk": True, "seen": [38, 40], "apart": [12, 15, "well"]}))
    out = in_browser(PAGE + """
      box(D.walked); el.send("walk-open"); const rows = () => at("walk-each").children.map(li => li.children[1].children[0].textContent + " " + li.children[2].textContent);
      out.push(shown("walk-left") && at("walk-left").textContent, rows());
      box(D.whole); out.push(shown("walk-left"), rows()); return out;""",
                     page=section(running("still"))[1], still=running("still"), id=ID, walked=walked, whole=home("Kitchen", "Hall", "Office", proof=PROOF))
    assert out[0] == "Too little was noticed in Office and Attic. Walk there once more."
    assert out[1] == ["Kitchen 12 of 15", "Hall 19 of 30", "Office not named", "Attic not named"]
    assert out[2:] == [False, ["Kitchen 12 of 15", "Hall 19 of 30"]], "a room that was not on the walk is no gap in it"


@needs_node
def test_what_the_walk_has_shown_can_be_read_while_the_radar_is_off(section):
    out = in_browser(PAGE + """live({ ...D.off, rooms: D.walked }); el.send("walk-open"); out.push(shown("walk"), buttons()); at("walk-close").click(); live({ ...D.off, rooms: D.home }); el.send("walk-open"); out.push(shown("walk")); return out;""",
                     page=section(running("still"))[1], still=running("still"), off=off(), id=ID, walked=home("Kitchen", "Hall", proof=PROOF), home=home("Kitchen", "Hall"))
    assert out == [True, ["Close"], False]


@needs_node
def test_teach_asks_for_people_and_the_walk_has_an_item_of_its_own(section):
    """The two chips People and Rooms are gone: the walk stands above Teach in the same list."""
    out = in_browser(PAGE + """
      box(D.home); edge(el, "setup").click(); at("teach").click(); out.push(shown("guide"), shown("walk")); el.send("walk-open"); out.push(shown("guide"), shown("walk"));
      at("walk-close").click(); at("teach").click(); out.push(shown("guide"), shown("walk"), verbs().length); live({ ...D.still, rooms: D.home, teach: D.done }); at("forget").click(); out.push(ask()); press("Forget them"); out.push(verbs()); return out;""",
                     page=section(running("still"))[1], still=running("still"), home=home("Kitchen", "Hall"), id=ID, done={"step": "choose", "what": "people", "n": None, "turn": 1, "proposed": None, "done": [[0, 1]], "say": ""})
    assert out[:7] == [True, False, False, True, True, False, 0]
    assert out[7] == ["Forget all examples?", "What it was taught of this place is lost. This cannot be taken back.", "Forget themKeep them"] and out[8] == ["teach_forget {}"]


@needs_node
def test_how_it_calculates_has_the_line_beside_its_usual_and_a_doubt_that_only_counts(section):
    view = running("moving", signals={"state": "on", "say": ""})
    out = in_browser("""Object.defineProperty(Node.prototype, "getContext", { get() {     // only the steps have a canvas here
        return (this.dataset.mo || "").startsWith("calc") ? () => ({}) : undefined; } });""" + PAGE + """
      live(D.view); edge(el, "details").click(); at("part-calc").click();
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


def test_what_the_card_keeps_names_the_rooms_too(section):
    """Since the rooms are noted for every second the page has to say so."""
    assert "in which room it probably was" in section(running("still"))[2]


@needs_node
def test_from_the_card_of_a_device_its_own_line_is_opened_also_the_first_time(section):
    """It was the line to the router, until somebody came a second time."""
    view = running("still", signals={"state": "on", "say": ""})
    out = in_browser("""Object.defineProperty(Node.prototype, "getContext", { get() {
        return (this.dataset.mo || "").startsWith("calc") ? () => ({}) : undefined; } });""" + PAGE + """
      live(D.view); el.send("calc", { detail: "d1" }); out.push(at("calc-line").value); live(D.view); out.push(at("calc-line").value, el.dataset.view); return out;""",
                     page=section(view)[1], still=view, view=view)
    assert out == ["d1", "d1", "calc"]


# --------------------------------------------------------------------------- #
# in which room something stands
# --------------------------------------------------------------------------- #
ROOMS_OF = [{**POINTS[0], "room": "", "in": ""}, {**POINTS[1], "room": "Kitchen", "in": ID["Kitchen"]}, {**POINTS[2], "room": None, "in": None},
            {**POINTS[3], "room": None, "in": None}]


@needs_node
def test_every_device_that_stays_has_a_room_to_press_and_phones_have_none(section):
    view = running("still", map={"points": ROOMS_OF}, rooms=home("Kitchen", "Hall", "Office"))
    out = in_browser(PAGE + """
      live(D.view); const chip_of = i => at("devices").children[i + 1].querySelector(".rd-at");          // the box is the first row
      edge(el, "devices").click(); out.push([0, 1, 2, 3].map(i => chip_of(i).hidden ? null : chip_of(i).textContent));
      chip_of(1).click(); out.push(shown("roomer"), at("roomer-title").textContent, chips("roomer-chips"), shown("roomer-none"));
      chip("roomer-chips", "Hall").click(); out.push(verbs().at(-1), shown("roomer")); await ok();
      chip_of(0).click(); out.push(shown("roomer-none")); at("roomer-name").value = D.evil; at("roomer-own").send("submit", { preventDefault() {} }); out.push(verbs().at(-1)); await ok();
      chip_of(1).click(); at("roomer-none").click(); out.push(verbs().at(-1)); await ok(); chip_of(1).click(); at("roomer-close").click(); out.push(shown("roomer")); return out;""",
                     page=section(view)[1], still=view, view=view, evil="<b>Attic</b>", id=ID)
    assert out[0] == ["Which room?", "Kitchen", None, None]
    assert out[1:5] == [True, "lamp stands in", ["Kitchen"], True]
    assert out[5:8] == [f'room {{"key":"d1","was":"{ID["Kitchen"]}","id":"{ID["Hall"]}"}}', False, False]
    assert out[8] == 'room {"key":"router","was":"","room":"<b>Attic</b>"}' and out[9] == f'room {{"key":"d1","was":"{ID["Kitchen"]}","id":""}}' and out[10] is False


@needs_node
def test_a_room_that_it_names_is_written_large_and_never_after_the_movement(section):
    named = running("moving", where="Kitchen, likely.", rooms=home("Kitchen", "Hall", proof=PROOF, now={"room": "Kitchen", "id": ID["Kitchen"], "second": "", "keys": ["d1"]}))
    out = in_browser(PAGE + """
      const say = () => out.push([at("named").textContent.trim(), at("named").className.includes("is-room")]), unsure = { ...D.named, rooms: { ...D.named.rooms, now: null } };
      live(D.named); say(); pulse({ now: "moving", lasts: 3 }); say(); pulse({ now: "still", moved: 1 }); say();
      pulse({ now: "moving", lasts: 1 }); say(); pulse(null); say();
      live(unsure); pulse({ now: "moving" }); say();       // it is not sure at this moment, but the sentence stands there
      live({ ...unsure, where: "Behind the box." }); say(); return out;""",
                     page=section(running("still"))[1], still=running("still"), named=named, id=ID)
    kitchen = "Kitchen, likely."
    # radar.js goes by the view as well: at once, and while no pulse comes; and only by the rooms that are lit, never by the sentence
    assert out == [[kitchen, True], [kitchen, True], [kitchen, False],
                   [kitchen, True], [kitchen, True], [kitchen, False], ["Behind the box.", False]]


@needs_node
def test_the_same_shows_with_a_script_as_without_one(section):
    unsure = running("moving", where=NOT_SURE, rooms=home("Kitchen", "Hall", "Office", proof=PROOF, unsure=True))
    out = in_browser(PAGE + """
      live(D.unsure); edge(el, "rooms").click(); out.push(at("where").textContent, at("box-room").textContent, at("rooms").children.length); return out;""",
                     page=section(running("still"))[1], still=running("still"), unsure=unsure, id=ID)
    part, _, _ = section(unsure)
    assert out == [text(next(find(part, mo="where"))), text(next(find(part, mo="box-room"))), len(next(find(part, mo="rooms"))[2])]
