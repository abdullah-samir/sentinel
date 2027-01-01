# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The drawer of the page Radar for a home with rooms: the views Rooms (now, and the last hour) and Devices, what
happened with the room first, and that a question stands in the page and never in a window of the browser. The page's own
scripts run in node; the box is the stand-in of ``house_stand_in.py``, whose answers are asked for beforehand."""
from __future__ import annotations

import re

import pytest

from core.radio.motion_room_words import on_the_walk
from tests.radio.house_stand_in import BED, HALL, KITCHEN, LIVING, NOT_SAVED, STUDY, House
from tests.radio.test_base_shown import site  # noqa: F401 - a fixture
from tests.radio.test_radar_drawer import needs_node, whole
from tests.radio.test_radar_frame import CANVAS, HISTORY, HOUSE
from tests.radio.test_radar_page import EVIL, STATIC, find, in_browser, section, text  # noqa: F401 - section is a fixture

# What stands in the list of rooms and in that of the devices, and the question that is open.
LIST = HOUSE + """
      Node.prototype.scrollIntoView = () => {}; Node.prototype.blur = function () { if (active === this) active = body; };
      const seen_ = e => e && !e.closest("[hidden]"), said = () => seen_(at("said")) ? [at("said-words").textContent, at("said-undo").hidden ? "" : at("said-undo").textContent] : null;
      const kid = (e, css) => e.querySelector(css), li = (list, key) => at(list).children.find(x => (x.dataset.id || x.dataset.key) === key);
      const room = id => li("rooms", id), head = id => kid(room(id), ".rd-rm-head"), act = (id, a) => kid(room(id), `[data-act="${a}"]`);
      const rooms_ = () => at("rooms").children.map(x => [x.className, (kid(x, ".rd-grade").attrs["data-word"] || "") + (kid(x, ".rd-grade").className.includes("is-guess") ? "?" : ""),
        ...[".rd-rm-name", ".rd-rm-in"].map(c => kid(x, c).children.length ? kid(x, c).children.filter(seen_).map(e => e.textContent).join(" | ") : kid(x, c).textContent)]);
      const more = id => kid(room(id), ".rd-rm-more").children.filter(seen_).map(e => e.children.length ? e.children.filter(seen_).map(b => b.textContent || b.attrs["data-act"] || b.children.map(c => c.attrs["data-act"]).join("+")).join(", ") : e.textContent);
      const open_ = () => el.querySelectorAll('[role="alertdialog"]').find(q => !q.closest("[hidden]")) || null;       // the picture has some, too, that wait
      const ask = () => { const q = open_(); return q && [...q.children.filter(p => p.className !== "r-acts").map(p => p.textContent), kid(q, ".r-acts").children.map(b => b.textContent + (b.className.includes("primary") ? "*" : b.className.includes("danger") ? "!" : ""))]; };
      const press = words_ => { const q = open_(); q.all().find(b => b.tag === "button" && b.textContent === words_).click(); };
      const type = (form, value) => { const i = kid(form, "input"); i.value = value; form.send("submit", { preventDefault() {} }); };
      const dev = key => li("devices", key), top_ = key => kid(dev(key), ".rd-dev-head"), chip = key => kid(dev(key), ".rd-at");
      const devs = () => at("devices").children.map(x => [x.className.replace("rd-dev ", ""), x.dataset.key, kid(x, ".rd-dev-head").children[1].children.filter(seen_).map(e => e.textContent).join(" "), kid(x, ".rd-dev-head").children[2].textContent, seen_(kid(x, ".rd-at")) ? kid(x, ".rd-at").textContent : null]);
      const inside_ = key => kid(dev(key), ".rd-dev-more").children.filter(seen_).map(e => e.className === "rd-lines" ? e.children.map(l => l.children.filter(seen_).map(b => b.children.length ? b.children.filter(seen_).map(c => c.textContent).join("") : b.textContent)) : e.children.length ? e.children.filter(seen_).map(b => b.textContent + (b.attrs["aria-checked"] ? " " + b.attrs["aria-checked"] : "")) : e.textContent);
"""


def said(answer) -> dict:
    return {"ok": answer.ok, "words": answer.words, "data": answer.data}


def used(section, scene, do, home="flat", views=None, first="", **answers):  # noqa: F811
    """What ``do`` (javascript) gives on the page of this scene. ``views``: name -> what the box shows later;
    ``first``: what a browser has besides; ``answers``: of the box, by the name of the order."""
    h = scene if isinstance(scene, House) else House(home).scene(scene)
    data = {"view": h.view(), "pulse": h.pulse(), **(views or {})}
    return in_browser(first + LIST + "live(D.view); await box(); if (D.pulse) pulse(D.pulse);" + do + "\n return out;", page=whole(section(h.view())), **data,
                      answers={"plan": {"ok": True, "data": h.ask("plan").data}, **answers})


OK, FULL = {"ok": True, "words": "", "data": {}}, {"ok": False, "words": NOT_SAVED, "data": {}}


# --------------------------------------------------------------------------- #
# the rooms
# --------------------------------------------------------------------------- #
@needs_node
def test_each_room_says_how_well_it_is_noticed_what_stands_there_and_where_it_moves(section):  # noqa: F811
    out = used(section, "2", """go("rooms").click(); out.push(rooms_(), at("rooms").children.map(x => kid(x, ".rd-rm-head").attrs["aria-label"]), at("box-room").textContent, seen_(at("rooms-told")));""")
    assert out[0] == [["rd-rm", "well", "Living room | 16 min ago", "Noticed well · Repeater, TV, Extra ear"],
                      ["rd-rm is-lit", "weakly", "Kitchen | likely", "Noticed weakly · Speaker, Heating"],
                      ["rd-rm is-also", "well", "Hall | or here", "Noticed well · Router, Lamp by the door"],
                      ["rd-rm", "here", "Study | 51 min ago", "The box stands here · Printer"],
                      ["rd-rm", "hardly", "Bedroom | 6 min ago", "Hardly noticed · Plug, Camera"]]
    assert out[1][1] == "Kitchen. Movement, likely. Noticed weakly. Speaker, Heating."
    assert out[1][2].startswith("Hall. Or the movement is here. ") and out[1][4].startswith("Bedroom. Movement 6 min ago. ")
    assert out[2:] == ["Study", False]


@needs_node
def test_before_a_walk_nothing_looks_measured_and_the_walk_is_offered(section):  # noqa: F811
    out = used(section, "4", """go("rooms").click(); out.push(rooms_().map(r => [r[1], r[3].split(" · ")[0]]), [at("rooms-walk-word"), at("rooms-walk-say"), at("rooms-walk-go")].map(e => e.textContent), at("rooms-walk-card").className);
      at("rooms-walk-go").click(); out.push(el.dataset.view, el.dataset.guide, at("walk-title").textContent); at("walk-close").click(); out.push(el.dataset.view);""")
    assert out[0] == [["well?", "Probably noticed"], ["unknown", "Not known yet"], ["well?", "Probably noticed"], ["here", "The box stands here"],
                      ["hardly?", "Probably often missed"]]
    assert out[1] == ["Walk through the rooms", "Then the radar can say in which room something moves.", "Begin"] and "is-first" in out[2]
    assert out[3:] == ["setup", "walk", "Walk through the rooms", "rooms"], "afterwards the page is as it was"


CARDS = {"2": ["Your walk: right in 41 of 60 looks", "Of 30 Dec. In daily life it is right less often.", "Open"],
         "22": ["One moment", "The box works out whether it can tell your rooms apart.", ""],
         "19": ["Your walk was interrupted", "You have been in 3 rooms twice. Study and Bedroom are not done yet.", "Open"],
         "19b": ["Your walk was interrupted", "The box stands somewhere else now, so the walk cannot go on.", "Open"],
         "away": ["The box stands somewhere else now", "What it learned on the walk waits until it is back.", "Open"],
         "8": ["Your walk: right in 41 of 60 looks", "Of 30 Dec. In daily life it is right less often.", "Open"]}


@needs_node
def test_the_card_of_the_walk_says_where_the_walk_is(section):  # noqa: F811
    views = {n: House().scene(n).view() for n in CARDS}
    for v in views.values():                               # the day of the walk, whatever day it is here
        if v["rooms"]["proof"]:
            v["rooms"]["proof"]["at"] = 1_798_650_000.0
    out = used(section, "2", """go("rooms").click(); for (const n of D.names) { live(D[n]); await box(); out.push([at("rooms-walk-word"), at("rooms-walk-say"), at("rooms-walk-go")].map(e => e.textContent)); }""",
               views={**views, "names": list(CARDS)})
    assert dict(zip(CARDS, out)) == CARDS


@needs_node
def test_a_row_opens_in_place_and_only_one_is_open(section):  # noqa: F811
    out = used(section, "2", """go("rooms").click(); head(D.bed).click(); out.push(more(D.bed), head(D.bed).attrs["aria-expanded"]);
      head(D.living).click(); out.push(more(D.living), seen_(kid(room(D.bed), ".rd-rm-more"))); head(D.living).click(); out.push(seen_(kid(room(D.living), ".rd-rm-more")));
      head(D.living).click(); go("rooms").click(); go("rooms").click(); out.push(at("rooms").children.some(x => x.className.includes("is-open")));""", views={"bed": BED, "living": LIVING})
    assert out[0] == ["Noticed in 12 of 45 seconds on your walk. It could hardly tell it from the other rooms.",
                      "An extra ear in Bedroom would help most. ", "Rename, Join with, Delete, up+down"]
    assert out[1] == "true" and out[2] == ["Noticed in 41 of 45 seconds on your walk.", "Rename, Join with, Delete, up+down"] and out[3:] == [False, False, False]


@needs_node
def test_a_home_of_one_room_has_nothing_to_watch_to_grade_or_to_join(section):  # noqa: F811
    out = used(section, "30", """go("rooms").click(); out.push(rooms_(), [...["rooms-lens", "rooms-walk-card", "rooms-walk-one"].map(n => seen_(at(n))), seen_(kid(room(D.living), ".rd-rm-watch"))]);
      head(D.living).click(); out.push(more(D.living));""", views={"living": LIVING})
    assert out[0] == [["rd-rm", "here", "Living room", "Router, TV"]] and out[1] == [False, False, True, False] and out[2] == ["Rename, Delete"]


@needs_node
def test_a_home_without_rooms_gets_them_with_a_touch_each(section):  # noqa: F811
    h = House().scene("6")
    full = said(h.ask("room_name", id="r000000", name="x"))
    out = used(section, h, """go("rooms").click(); out.push(at("rooms-none-word").textContent, at("rooms-ready").children.map(b => b.textContent), seen_(at("box-line")), seen_(at("rooms-walk")), seen_(at("rooms-other")));
      at("rooms-ready").children[1].click(); await box(); out.push(sent.at(-1), said()); type(at("rooms-add"), "  My   den "); await box(); out.push(sent.at(-1), said(), at("rooms-new").value);
      live(D.two); await box(); out.push(at("rooms").children.map(x => kid(x, "b").textContent), seen_(at("rooms-ready")), seen_(at("rooms-none"))); at("rooms-new").send("focus"); out.push(seen_(at("rooms-ready")));
      at("rooms-new").send("keydown", { key: "Escape", preventDefault() {} }); out.push(seen_(at("rooms-ready")));""", views={"two": House().scene("2").view()}, room_add=[OK, full])
    assert out[0] == "No rooms yet" and out[1][:3] == ["Living room", "Kitchen", "Bedroom"] and len(out[1]) == 9 and out[2:5] == [False, False, False]
    assert out[5:7] == ['room_add {"name":"Kitchen"}', None], "it is to be seen in the list, so nothing is told"
    assert out[7:10] == ['room_add {"name":"My den"}', ["There is no such room any more.", ""], "My den"], "what was refused can be corrected"
    assert out[10] == ["Living room", "Kitchen", "Hall", "Study", "Bedroom"] and out[11:] == [False, False, True, False]


# --------------------------------------------------------------------------- #
# changing them
# --------------------------------------------------------------------------- #
@needs_node
def test_a_new_name_is_typed_in_the_row_and_can_be_taken_back(section):  # noqa: F811
    h = House().scene("2")
    done = said(h.ask("room_name", id=HALL, name="Hallway"))
    out = used(section, "2", """go("rooms").click(); head(D.hall).click(); act(D.hall, "rename").click(); const form = () => kid(room(D.hall), ".rd-rename");
      out.push(kid(form(), "input").value, active === kid(form(), "input"), seen_(act(D.hall, "gone"))); key("Escape"); out.push(form(), active === act(D.hall, "rename"), sent.filter(s => s.startsWith("room_name")).length);
      act(D.hall, "rename").click(); type(form(), " Hall "); out.push(form()); act(D.hall, "rename").click(); type(form(), " The  hall "); await box(); out.push(sent.at(-1), form(), said());
      at("said-undo").click(); await box(); out.push(sent.at(-1));""", views={"hall": HALL}, room_name=[done, OK])
    assert out[:3] == ["Hall", True, False] and out[3:6] == [None, True, 0] and out[6] is None
    assert out[7] == f'room_name {{"id":"{HALL}","name":"The hall","was":"Hall"}}' and out[8:10] == [None, ["It is called Hallway now.", "Undo"]]
    assert out[10] == f'room_name {{"id":"{HALL}","name":"Hall","was":"The hall"}}'


@needs_node
def test_a_name_that_could_not_be_saved_stays_in_its_field_and_can_be_tried_again(section):  # noqa: F811
    renamed = House().scene("2")
    renamed.ask("room_name", id=HALL, name="Hallway")
    out = used(section, "27", """go("rooms").click(); head(D.hall).click(); act(D.hall, "rename").click(); const form = () => kid(room(D.hall), ".rd-rename");
      type(form(), "Hallway"); await box(); out.push(kid(form(), "input").value, kid(form(), "input").attrs["aria-invalid"], said()); after(); out.push(said());
      at("said-undo").click(); await box(); out.push(sent.at(-1).includes("Hallway")); live(D.renamed); await box(); out.push(form(), kid(room(D.hall), "b").textContent);""",
               views={"hall": HALL, "renamed": renamed.view()}, room_name=[FULL, OK])
    assert out == ["Hallway", "true", [NOT_SAVED, "Try again"], [NOT_SAVED, "Try again"], True, None, "Hallway"]


@needs_node
def test_a_name_that_another_room_has_leads_to_the_question_whether_they_are_one(section):  # noqa: F811
    h = House().scene("2")
    taken = said(h.ask("room_name", id=HALL, name="study"))
    out = used(section, "2", """go("rooms").click(); head(D.hall).click(); act(D.hall, "rename").click(); type(kid(room(D.hall), ".rd-rename"), "study"); await box();
      out.push(ask(), said(), kid(room(D.hall), ".rd-rename")); press("Put together"); await box(); out.push(sent.at(-1), ask());""", views={"hall": HALL}, room_name=taken, room_join=OK)
    assert out[:3] == [["There is a room study already.", "Put the two together? They become one room.", ["Put together*", "Keep both"]], None, None]
    assert out[3:] == [f'room_join {{"id":"{HALL}","into":"{STUDY}","sure":true}}', None]


@needs_node
def test_a_deletion_asks_in_the_row_when_something_stands_there_and_can_be_taken_back(section):  # noqa: F811
    h = House().scene("2")
    asks, done = said(h.ask("room_gone", id=BED)), said(h.ask("room_gone", id=BED, sure=True))
    out = used(section, "2", """go("rooms").click(); head(D.bed).click(); act(D.bed, "gone").focus(); act(D.bed, "gone").click(); await box(); out.push(sent.at(-1), ask(), said(), el.querySelector(".is-asking") !== null, room(D.bed).className, active === open_());
      press("Keep it"); out.push(ask(), active === act(D.bed, "gone"), el.querySelector(".is-asking")); act(D.bed, "gone").click(); await box(); key("Escape"); out.push(ask(), sent.length);
      act(D.bed, "gone").click(); await box(); press("Delete Bedroom"); await box(); out.push(sent.at(-1), said(), active === head(D.study)); live(D.after_); await box(); out.push(rooms_().at(-1).slice(0, 1), at("rooms").children.at(-1).children.map(e => e.textContent));
      at("said-undo").click(); await box(); out.push(sent.at(-1));""", views={"bed": BED, "study": STUDY, "after_": h.view()}, room_gone=[asks, asks, asks, done], room_back=OK)
    assert out[0] == f'room_gone {{"id":"{BED}"}}'
    assert out[1] == ["Delete Bedroom?", "2 devices will stand in no room. The radar will not name it any more. You can bring it back.", ["Delete Bedroom!", "Keep it"]]
    assert out[2:6] == [None, True, "rd-rm is-open is-asked", True] and out[6:9] == [None, True, None]
    assert out[9] is None and out[11] == f'room_gone {{"id":"{BED}","sure":true}}'
    assert out[12:14] == [["Bedroom is deleted.", "Undo"], True], "the focus goes to the room beside it"
    assert out[14] == ["rd-rm is-gone"] and out[15][0].startswith("Bedroomdeleted ") and out[15][1] == "Bring back"
    assert out[16] == f'room_back {{"id":"{BED}"}}'


@needs_node
def test_a_room_in_which_nothing_stands_goes_at_once(section):  # noqa: F811
    h = House().scene("2")
    h.ask("room_add", name="Attic")
    attic = h.called("Attic").id
    view = h.view()
    done = said(h.ask("room_gone", id=attic))
    h.zero = h.clock()
    out = used(section, "2", """go("rooms").click(); live(D.attic); await box(); head(D.id).click(); act(D.id, "gone").click(); await box(); out.push(ask(), said());""", views={"attic": view, "id": attic}, room_gone=done)
    assert out == [None, ["Attic is deleted.", "Undo"]]


@needs_node
def test_two_rooms_become_one_and_can_be_taken_apart(section):  # noqa: F811
    h = House().scene("2")
    asks, done = said(h.ask("room_join", id=HALL, into=LIVING)), said(h.ask("room_join", id=HALL, into=LIVING, sure=True))
    out = used(section, "2", """go("rooms").click(); head(D.hall).click(); act(D.hall, "into").click(); out.push(ask()); press("Living room"); await box(); out.push(sent.at(-1), ask());
      press("Put together"); await box(); out.push(sent.at(-1), said()); live(D.after_); await box(); out.push(rooms_().at(-1).slice(2), kid(room(D.hall), ".btn").textContent);
      kid(room(D.hall), ".btn").click(); await box(); out.push(sent.at(-1), said());""", views={"hall": HALL, "after_": h.view()}, room_join=[asks, done], room_back=said(h.ask("room_back", id=HALL)))
    assert out[0] == ["Put Hall into which room?", "Living roomKitchenStudyBedroom", ["Cancel"]]
    assert out[1:3] == [f'room_join {{"id":"{HALL}","into":"{LIVING}"}}', ["Put Hall into Living room?", "They become one room. You can undo this.", ["Put together*", "Keep both"]]]
    assert out[3:5] == [f'room_join {{"id":"{HALL}","into":"{LIVING}","sure":true}}', ["Hall is part of Living room now.", "Undo"]]
    assert out[5:7] == [["Hall", "part of Living room now"], "Take apart"] and out[7:] == [f'room_back {{"id":"{HALL}"}}', ["Hall is back.", ""]]


@needs_node
def test_deleted_rooms_rest_at_the_end_and_a_taken_name_asks(section):  # noqa: F811
    h = House().scene("2")
    for name in ("One", "Two", "Three", "Four", "Five"):
        h.ask("room_add", name=name)
        h.ask("room_gone", id=h.called(name).id)
    h.ask("room_add", name="Study two")
    h.ask("room_gone", id=h.called("Study two").id)
    old = next(r for r in h.rooms.values() if r.name == "Study two")
    old.name = "Study"
    out = used(section, "2", """go("rooms").click(); live(D.rests); await box(); const names = () => at("rooms").children.filter(x => x.className.includes("is-gone")).map(x => x.children.length > 1 ? kid(x, "b").textContent : x.textContent);
      out.push(names()); kid(at("rooms").children.at(-1), "button").click(); out.push(names().length); kid(li("rooms", D.old), ".btn").click(); await box(); out.push(ask()); press("Put together"); await box(); out.push(sent.at(-1));""",
               views={"rests": h.view(), "old": old.id}, room_back=said(h.ask("room_back", id=old.id)), room_join=OK)
    assert len(out[0]) == 4 and out[0][-1] == "3 more deleted rooms" and out[1] == 6
    assert out[2] == ["There is a room Study already.", "Put the two together? They become one room.", ["Put together*", "Keep both"]]
    assert out[3] == f'room_join {{"id":"{old.id}","into":"{STUDY}","sure":true}}'


@needs_node
def test_the_order_is_changed_with_two_buttons_and_the_focus_goes_with_the_room(section):  # noqa: F811
    out = used(section, "2", """go("rooms").click(); head(D.kitchen).click(); const up = act(D.kitchen, "up"), down = act(D.kitchen, "down"), names = () => at("rooms").children.map(x => kid(x, "b").textContent[0]).join("");
      out.push([up.attrs["aria-label"], up.disabled]); up.focus(); up.click(); out.push(names(), up.disabled, active === down); await box(); out.push(sent.at(-1)); live(D.view); out.push(names());
      down.click(); down.click(); await box(); out.push(names(), sent.at(-1)); clock += 5000; live(D.view); out.push(names());""", views={"kitchen": KITCHEN}, room_order=OK)
    assert out[:4] == [["Move Kitchen up", False], "KLHSB", True, True] and out[4] == f'room_order {{"ids":["{KITCHEN}","{LIVING}","{HALL}","{STUDY}","{BED}"]}}'
    assert out[5] == "KLHSB", "an older answer of the box does not turn it back" and out[6] == "LHKSB"
    assert out[7].startswith(f'room_order {{"ids":["{LIVING}","{HALL}","{KITCHEN}"') and out[8] == "LKHSB", "after some seconds the box counts"


# --------------------------------------------------------------------------- #
# watching only some rooms
# --------------------------------------------------------------------------- #
@needs_node
def test_a_tap_watches_a_room_and_a_card_says_what_is_told(section):  # noqa: F811
    h = House().scene("5b")
    out = used(section, "2", """go("rooms").click(); const eye = id => kid(room(id), ".rd-rm-watch"); eye(D.study).click(); out.push(eye(D.study).disabled); await box(); out.push(sent.at(-1), eye(D.study).disabled);
      live(D.told); await box(); out.push(seen_(at("rooms-told")), at("rooms-told-word").textContent, at("rooms-told-say").textContent, [eye(D.study).attrs["aria-pressed"], eye(D.study).textContent, eye(D.study).attrs["aria-label"]], said());
      eye(D.kitchen).click(); await box(); out.push(sent.at(-1)); at("rooms-told-likely").click(); await box(); out.push(sent.at(-1)); eye(D.study).click(); await box(); out.push(sent.at(-1));
      at("rooms-told-all").click(); await box(); out.push(sent.at(-1), said()); at("said-undo").click(); await box(); out.push(sent.at(-1));""",
               views={"study": STUDY, "kitchen": KITCHEN, "told": h.view()}, watch_rooms=[said(h.ask("watch_rooms", ids=[STUDY], likely=False)), OK, OK, OK, {**OK, "words": "The whole home is told."}, OK])
    assert out[:3] == [True, f'watch_rooms {{"ids":["{STUDY}"],"likely":false}}', False]
    assert out[3:7] == [True, "Only Study is told.", on_the_walk((11, 12), (4, 48)) + " It is no alarm system.", ["true", "Watching", "Watch only Study"]]
    assert out[7] is None, "the card stands there: it is not said twice"
    assert out[8:11] == [f'watch_rooms {{"ids":["{STUDY}","{KITCHEN}"],"likely":false}}', f'watch_rooms {{"ids":["{STUDY}"],"likely":true}}', 'watch_rooms {"ids":[],"likely":false}']
    assert out[11:] == ['watch_rooms {"ids":[],"likely":false}', ["The whole home is told.", "Undo"], f'watch_rooms {{"ids":["{STUDY}"],"likely":false}}']


@needs_node
def test_before_a_walk_the_card_does_not_say_that_only_this_room_is_told(section):  # noqa: F811
    out = used(section, "21", """go("rooms").click(); await box(); out.push(at("rooms-told-word").textContent, at("rooms-told-say").textContent);""")
    assert out[0].endswith(" is chosen.") and "every movement is told" in out[1]


@needs_node
def test_also_when_it_is_only_likely_says_what_that_brings_and_only_then(section):  # noqa: F811
    h = House().scene("5")
    off, _ = h.view(), h.ask("watch_rooms", ids=[STUDY], likely=True)
    out = used(section, h, """go("rooms").click(); const then = () => seen_(at("rooms-told-then")) && at("rooms-told-then").textContent;
      out.push(at("rooms-told-likely").attrs["aria-checked"], then()); live(D.off); await box(); out.push(at("rooms-told-likely").attrs["aria-checked"], then());""", views={"off": off})
    assert out == ["true", "Then more is told from there, and much from elsewhere: \"perhaps in Study\" was right in 22 of 100 seconds (invented flats).", "false", False]


@needs_node
def test_the_card_of_the_walk_names_the_rooms_that_were_left_out(section):  # noqa: F811
    """They were on the walk, and too little was noticed there: the box never names them, and a walk there helps."""
    v = House().scene("2").view()
    v["rooms"]["proof"]["at"] = 1_798_650_000.0
    for r in v["rooms"]["list"]:
        if r["id"] in (HALL, BED):
            r.update(walk=True, seen=[2, 40], apart=None, word="hardly")
    v["rooms"]["proof"]["rooms"] = [r for r in v["rooms"]["proof"]["rooms"] if r["id"] not in (HALL, BED)]
    out = used(section, "2", """live(D.left); go("rooms").click(); out.push(at("rooms-walk-say").textContent);""", views={"left": v})
    assert out == ["Of 30 Dec. Too little was noticed in Hall and Bedroom."]


@needs_node
def test_a_room_that_was_not_walked_through_leads_to_the_walk(section):  # noqa: F811
    h = House("house").scene("31")
    never = next(r.id for r in h.shown() if not r.walked)
    no = said(h.ask("watch_rooms", ids=[never], likely=False))
    out = used(section, h, """go("rooms").click(); const eye = kid(room(D.never), ".rd-rm-watch"); out.push(eye.className, rooms_().find(r => r[1] === "not walked")[3].split(" · ")[0]); eye.click(); await box(); out.push(ask()); press("Not now"); out.push(ask(), active === eye);
      head(D.never).click(); head(D.never).click(); out.push(more(D.never)); eye.click(); await box(); press("Walk once more"); out.push(el.dataset.guide, at("walk-title").textContent);""", home="house", views={"never": never}, watch_rooms=no)
    assert out[:2] == ["rd-rm-watch is-shut", "Not on your walk"]
    assert out[2] == ["Walk through it first.", "The radar names a room only after a walk through it.", ["Walk once more*", "Not now"]] and out[3:5] == [None, True]
    assert out[5][:2] == ["Not on your walk, so it is never named.", "A walk takes twelve rooms. , Walk once more"] and out[6:] == ["walk", "What the walk has shown"]


@needs_node
def test_what_could_not_be_saved_stays_said_until_it_is_tried_again(section):  # noqa: F811
    out = used(section, "2", f"""go("rooms").click(); const eye = kid(room("{HALL}"), ".rd-rm-watch"); eye.click(); await box(); out.push(said(), eye.disabled); pass(20); out.push(said()); at("said-undo").click(); await box(); out.push(sent.slice(-2), said());
      head("{HALL}").click(); act("{HALL}", "up").click(); out.push(at("rooms").children[1].dataset.id); await box(); out.push(said(), at("rooms").children[1].dataset.id); at("said-undo").click(); await box(); out.push(sent.at(-1).slice(0, 10), said());""", watch_rooms=[FULL, OK], room_order=[FULL, OK])
    assert out[:3] == [[NOT_SAVED, "Try again"], False, [NOT_SAVED, "Try again"]] and out[4] is None
    assert out[3] == [f'watch_rooms {{"ids":["{HALL}"],"likely":false}}'] * 2
    assert out[5:8] == [HALL, [NOT_SAVED, "Try again"], KITCHEN], "a room that could not be moved stands where it stood"
    assert out[8:] == ["room_order", None]


@needs_node
def test_without_a_walk_the_card_says_that_every_movement_is_told(section):  # noqa: F811
    out = used(section, "21", """go("rooms").click(); out.push(at("rooms-told-say").textContent);""")
    assert out == ["It cannot tell your rooms apart yet, so every movement is told. It is no alarm system."]


# --------------------------------------------------------------------------- #
# another place
# --------------------------------------------------------------------------- #
@needs_node
def test_a_new_place_is_asked_about_where_it_changes_something(section):  # noqa: F811
    h = House().scene("18")
    out = used(section, h, """go("rooms").click(); const box_ = at("rooms-asks").children[0], b = () => kid(box_, ".r-acts").children; out.push(box_.children.slice(0, 2).map(p => p.textContent), b().map(x => x.textContent), at("rooms-none-word").textContent, seen_(at("rooms-other")));
      b()[1].click(); out.push(b()[0].disabled); await box(); out.push(sent.at(-1), said(), b()[0].disabled); live(D.home); await box(); out.push(at("rooms-asks").children.length);""", views={"home": House().scene("2").view()}, answer=said(House().scene("18").ask("answer", id="home", yes=False)))
    assert out[:3] == [["This is a new place for the box.", "At home behind a new router? Then its rooms, plan and walk come back."], ["It is the same home", "Another place"], "No rooms here yet"]
    assert out[3:6] == [False, True, 'answer {"id":"home","yes":false}'] and out[6][0].startswith("This place has rooms of its own now.") and out[7:] == [False, 0]


@needs_node
def test_a_friends_home_gets_rooms_of_its_own_and_that_can_be_taken_back(section):  # noqa: F811
    out = used(section, "2", """go("rooms").click(); at("rooms-other-go").click(); out.push(ask(), seen_(at("rooms-other"))); press("Keep it"); out.push(seen_(at("rooms-other")), sent.length);
      at("rooms-other-go").click(); press("Another place"); await box(); out.push(sent.at(-1)); at("said-undo").click(); await box(); out.push(sent.at(-1));""", home_new=said(House().scene("2").ask("home_new")), home_same=OK)
    assert out[0] == ["Is this another place?", "It gets rooms of its own. The rooms of your home wait until the box is back there.", ["Another place", "Keep it"]]
    assert out[1:3] == [False, True] and out[4:] == ["home_new {}", 'home_same {"home":"h1a2b3c"}']


@needs_node
def test_a_place_too_many_needs_the_room_of_an_old_one_and_only_the_owner_gives_it(section):  # noqa: F811
    full = {"ok": False, "words": "24 places are the most. Forget the one used longest ago?", "data": {"full": True}}
    asks = {"ok": False, "words": "x", "data": {"ask": "Forget the place used longest ago? It has 2 rooms: Attic and Shed. This cannot be taken back.", "home": "h000001"}}
    out = used(section, "2", """go("rooms").click(); at("rooms-other-go").click(); press("Another place"); await box(); out.push(sent.slice(-2), said(), ask()); press("Keep it"); out.push(ask());
      at("rooms-other-go").click(); press("Another place"); await box(); press("Forget that place"); await box(); out.push(sent.slice(-2));""", home_new=[full, full, OK], home_gone=[asks, asks, OK])
    assert out[0] == ["home_new {}", "home_gone {}"] and out[1] is None
    assert out[2] == ["Forget the place used longest ago?", "It has 2 rooms: Attic and Shed. This cannot be taken back.", ["Forget that place!", "Keep it"]] and out[3] is None
    assert out[4] == ['home_gone {"sure":true,"home":"h000001"}', "home_new {}"], "then what was wanted is asked for again"


# --------------------------------------------------------------------------- #
# the last hour by room
# --------------------------------------------------------------------------- #
@needs_node
def test_the_last_hour_has_a_strip_for_each_room_and_one_for_what_is_not_known(section):  # noqa: F811
    h = House().scene("20")
    gone = h.last_hour()
    gone["rooms"]["r123456"], gone["names"]["r123456"] = [0] * 59 + [.5], "Old corner"
    out = used(section, h, """go("rooms").click(); const urls = () => asked.map(a => a[0]).filter(u => u.includes("/api/radar/rooms")).length, lens = n => at("rooms-lens").children[n].click();
      const strips = () => at("hour-rows").children.map(x => [x.className, x.children[0].textContent, x.children[2].textContent, x.attrs["aria-label"], ...["h-on", "h-hole"].map(c => (x.children[1].children.find(p => p.attrs.class === c).attrs.d || "").split("M").length - 1)]);
      out.push(urls()); lens(1); out.push(at("hour-word").textContent, strips().map(s => s[2]).join("")); await box(); out.push(sent.slice(-2), urls()); await box(); out.push(at("hour-word").textContent, at("hour-say").textContent, strips(), at("hour-gap").textContent, seen_(at("rooms-now")));
      after(); await box(); await box(); out.push(urls()); words.rooms = { ok: true, ...D.gone }; after(); await box(); await box(); out.push(strips().at(-2).slice(0, 3)); lens(0); after(); await box(); out.push(urls(), seen_(at("rooms-now")));""",
               views={"gone": gone}, rooms={"ok": True, **h.last_hour()}, record_flush=OK)
    assert out[:3] == [0, "One moment.", ""] and out[3:5] == [["record_flush {}", "rooms null"], 1]
    assert out[5] == "Most in Living room" and re.fullmatch(r"Movement in 1\d of the last 60 minutes\.", out[6])
    strips = {s[1]: s for s in out[7]}
    assert [s[1] for s in out[7]] == ["Living room", "Kitchen", "Hall", "Study", "Bedroom", "Room not known"]
    living = strips["Living room"]
    assert living[0] == "" and living[4] == int(living[2].split()[0]) and living[3] == f"Living room: named in {living[4]} of 60 minutes" and living[5] == 3
    assert strips["Room not known"][0] == "is-unknown" and strips["Room not known"][4] >= 1
    assert out[8:11] == ["not measured, 3 min", False, 2] and out[11] == ["", "Old corner", "1 min"]
    assert out[12:] == [3, True], "nobody looks at it: it is asked for no more"


@needs_node
def test_a_last_hour_that_does_not_come_or_is_odd_is_said_and_asked_for_again(section):  # noqa: F811
    out = used(section, "20", """go("rooms").click(); at("rooms-lens").children[1].click(); await box(); await box(); out.push([at("hour-word"), at("hour-say")].map(e => e.textContent)); after(); await box(); await box(); out.push([at("hour-word"), at("hour-say")].map(e => e.textContent), at("hour-rows").children.length);""",
               rooms=[{"ok": True, "words": "nonsense"}, {"noted": [0] * 60, "rooms": {LIVING: "x", KITCHEN: [0] * 60}, "names": 7}], record_flush=OK)
    assert out == [["The box did not answer.", "It is asked again in a minute."], ["Quiet", "No movement in the last hour."], 6]


# --------------------------------------------------------------------------- #
# the devices
# --------------------------------------------------------------------------- #
@needs_node
def test_every_device_has_one_row_and_one_room(section):  # noqa: F811
    out = used(section, "2", """go("devices").click(); out.push(devs(), at("watching").textContent, chip("d10").attrs["aria-label"], [seen_(at("choose")), seen_(at("rings")), seen_(at("chosen")), seen_(at("alike"))]);""")
    rows = {r[1]: r for r in out[0]}
    assert [r[1] for r in out[0]][:3] == ["box", "router", "d2"] and [r[1] for r in out[0]][-2:] == ["d8", "d10"]
    assert rows["box"] == ["k-box", "box", "This box", "it listens to all the others", "Study"]
    assert rows["router"] == ["k-router is-one", "router", "Router", "2 lines: 2.4 GHz, 5 GHz", "Hall"]
    assert rows["d5"] == ["k-fixed", "d5", "Speaker 25/s", "middle · 2.4 GHz", "Kitchen"]
    assert rows["d9"] == ["k-fixed", "d9", "Camera", "far · runs on a battery", "Bedroom"]
    assert rows["d12"] == ["k-ear", "d12", "Extra ear", "hears 3 devices", "Living room"]
    assert rows["d8"] == ["k-none", "d8", "Heating", "no line now", "Kitchen"] and rows["d10"][4] == "Which room?"
    assert out[1:] == ["Watching all 9 devices", "Toothbrush charger, Which room?", [True, False, False, False]]


@needs_node
def test_a_device_opens_to_its_lines_and_to_what_can_be_done_with_it(section):  # noqa: F811
    out = used(section, "2", """go("devices").click(); for (const k of ["router", "d5", "d8", "d12", "box"]) { top_(k).click(); out.push(inside_(k)); } out.push(at("devices").children.filter(x => x.className.includes("is-open")).length); top_("box").click(); out.push(at("devices").children.filter(x => x.className.includes("is-open")).length);""")
    assert out[0] == [[["Lab-WiFi, 2.4 GHz", "−54 dBm, 16 waves a second · speaks for it now"], ["Lab-WiFi, 5 GHz", "−61 dBm, 9 waves a second"]],
                      ["Put together by the box: their addresses follow each other.", "Take apart"],
                      ["The router sends with every question to anybody, so it is heard most of all already.", "Rename", "Leave out"]]
    assert out[1] == [["Ask more often true", "Rename", "Leave out"], "22 answers a second now."]
    assert out[2] == [["It is not heard now, so it cannot help. It keeps its room and its place on the plan.", "Rename"]]
    assert out[3] == [["It listens from its room and tells the box.", "Rename", "Leave out"]] and len(out[4]) == 1 and len(out[4][0]) == 1
    assert out[5:] == [1, 0]


@needs_node
def test_asking_more_often_is_a_switch_and_a_battery_asks_first(section):  # noqa: F811
    out = used(section, "2", """go("devices").click(); const turn = k => kid(dev(k), `[data-more="${k}"]`); top_("d5").click(); turn("d5").click(); await box(); out.push(sent.at(-1), said());
      top_("d9").click(); turn("d9").click(); out.push(ask(), sent.length); press("Leave it"); out.push(ask(), sent.length); turn("d9").click(); press("Ask more often"); await box(); out.push(sent.at(-1));""", more=[{**OK, "words": "Speaker is asked as usual again."}, OK])
    assert out[:2] == ['more {"key":"d5","on":false}', ["Speaker is asked as usual again.", ""]]
    assert out[2] == ["This one runs on a battery.", "Being asked often keeps it awake and empties it sooner. Ask it more often all the same?", ["Ask more often", "Leave it*"]]
    assert out[3] == out[5] and out[4] is None and out[6] == 'more {"key":"d9","on":true}'


@needs_node
def test_a_device_is_left_out_named_and_comes_back(section):  # noqa: F811
    h = House().scene("15")                              # with an access point that has no name
    left = House().scene("15")
    left.ask("device", key="d4", on=False)
    out = used(section, h, """go("devices").click(); top_("d4").click(); kid(dev("d4"), '[data-leave="d4"]').click(); await box(); out.push(sent.at(-1), said()[1]); live(D.left); await box(); out.push(devs().find(r => r[1] === "d4").slice(0, 4), inside_("d4")); kid(dev("d4"), '[data-leave="d4"]').click(); await box(); out.push(sent.at(-1));
      top_("d13").click(); out.push(devs().find(r => r[1] === "d13")[2]); kid(dev("d13"), '[data-act="rename"]').click(); const form = () => kid(dev("d13"), ".rd-rename"); out.push(kid(form(), "input").value); type(form(), "Upper radio"); await box(); out.push(sent.at(-1), form()); at("said-undo").click(); await box(); out.push(sent.at(-1));""",
               views={"left": left.view()}, device=[{**OK, "words": "TV is left out."}, OK], name=[{**OK, "words": "It is called Upper radio now."}, OK])
    assert out[:2] == ['device {"key":"d4","on":false}', "Undo"] and out[2] == ["k-fixed is-open is-off", "d4", "TV", "left out"] and out[3] == [["Rename", "Use again"]]
    assert out[4] == 'device {"key":"d4","on":true}' and out[5:7] == ["Access point, 5 GHz", ""], "it was only called by what it is"
    assert out[7:] == ['name {"key":"d13","name":"Upper radio"}', None, 'name {"key":"d13","name":"","was":"Upper radio"}']


@needs_node
def test_the_room_of_a_device_is_chosen_from_the_rooms_of_the_home(section):  # noqa: F811
    out = used(section, "2", """go("devices").click(); chip("d3").focus(); chip("d3").click(); out.push(at("roomer-title").textContent, at("roomer-chips").children.map(b => b.textContent + (b.attrs["aria-pressed"] === "true" ? "*" : "")), seen_(at("roomer-none"))); key("Escape"); out.push(seen_(at("roomer")), active === chip("d3"));
      chip("d3").click(); at("roomer-chips").children[0].click(); await box(); out.push(sent.at(-1), said()[1], seen_(at("roomer"))); at("said-undo").click(); await box(); out.push(sent.at(-1)); chip("d3").click(); at("roomer-none").click(); await box(); out.push(sent.at(-1));
      chip("d3").click(); type(at("roomer-own"), "kitchen"); await box(); out.push(sent.at(-1)); chip("d3").click(); type(at("roomer-own"), D.evil); await box(); out.push(sent.at(-1)); chip("d10").click(); out.push(seen_(at("roomer-none")));""", views={"evil": "<b>Attic</b>"}, room={**OK, "words": "It stands there now."})
    assert out[0] == "Lamp by the door stands in" and out[1] == ["Living room", "Kitchen", "Hall*", "Study", "Bedroom"] and out[2:5] == [True, False, True]
    assert out[5:8] == [f'room {{"key":"d3","was":"{HALL}","id":"{LIVING}"}}', "Undo", False] and out[8] == f'room {{"key":"d3","id":"{HALL}","was":"{LIVING}"}}'
    assert out[9:] == [f'room {{"key":"d3","was":"{HALL}","id":""}}', f'room {{"key":"d3","was":"{HALL}","id":"{KITCHEN}"}}',
                       f'room {{"key":"d3","was":"{HALL}","room":"<b>Attic</b>"}}', False]


@needs_node
def test_only_the_owner_knows_whether_the_box_was_carried(section):  # noqa: F811
    h = House().scene("2")
    carried = said(h.ask("box_room", id=KITCHEN, carried=True))
    out = used(section, "2", """go("rooms").click(); at("box-room").click(); const pick = n => at("roomer-chips").children[n].click(); out.push(at("roomer-title").textContent, seen_(at("roomer-none"))); pick(3); out.push(seen_(at("roomer")), sent.length);
      at("box-room").click(); pick(1); out.push(ask(), at("roomer-chips").children[1].attrs["aria-pressed"], seen_(at("roomer-own"))); key("Escape"); out.push(ask(), at("roomer-chips").children[3].attrs["aria-pressed"]); pick(1); press("I carried it"); await box(); out.push(sent.at(-1), said(), seen_(at("roomer")));
      at("said-undo").click(); await box(); out.push(sent.at(-1)); at("box-room").click(); pick(1); press("The room was wrong"); await box(); out.push(sent.at(-1)); at("said-undo").click(); await box(); out.push(sent.at(-1));
      at("box-room").click(); type(at("roomer-own"), "Attic"); press("The room was wrong"); await box(); out.push(sent.slice(-2)); live(D.none); await box(); go("rooms").click(); go("rooms").click(); at("box-room").click(); pick(1); await box(); out.push(ask(), sent.at(-1));""",
               views={"none": House().scene("7").view()}, box_room=[carried, OK, {**OK, "words": "The box stands in Kitchen now."}, OK, OK], room_add={**OK, "data": {"id": "r123456"}})
    assert out[:4] == ["This box stands in", False, False, 1], "the same room again asks nothing"
    assert out[4] == ["Did you carry the box, or was the room wrong?", ["I carried it", "The room was wrong"]] and out[5:7] == ["true", False] and out[7:9] == [None, "true"]
    assert out[9:12] == [f'box_room {{"id":"{KITCHEN}","carried":true}}', ["The box stands in Kitchen now. What it learned in Study waits.", "Undo"], False]
    assert out[12:15] == ['box_room {"undo":true}', f'box_room {{"id":"{KITCHEN}","carried":false}}', f'box_room {{"id":"{STUDY}","carried":false}}']
    assert out[15] == ['room_add {"name":"Attic"}', 'box_room {"id":"r123456","carried":false}'] and out[16:] == [None, f'box_room {{"id":"{KITCHEN}","carried":false}}']


@needs_node
def test_while_the_radar_is_off_rooms_and_names_can_be_changed(section):  # noqa: F811
    h = House().scene("8")
    out = used(section, h, """go("devices").click(); out.push(seen_(at("devices-off")), devs().map(r => r[1]).sort().join(" "), at("watching").textContent); top_("d3").click(); out.push(inside_("d3")); go("rooms").click(); out.push(at("rooms").children.length, seen_(at("rooms-add")));""", views={"pulse": None})
    assert out[0] is True and out[1] == "box d10 d12 d2 d3 d4 d5 d6 d7 d8 d9 router" and out[2] == "11 devices", "that it is off stands above"
    assert out[3] == [["Rename"]] and out[4:] == [5, True]


# --------------------------------------------------------------------------- #
# several entries that are one device
# --------------------------------------------------------------------------- #
@needs_node
def test_what_the_box_takes_for_one_device_is_one_card_with_two_answers(section):  # noqa: F811
    yes, no = House().scene("15"), House().scene("15")
    done, never = said(yes.ask("one_yes", id="a7")), said(no.ask("one_no", id="a7"))
    out = used(section, "15", """go("devices").click(); out.push(seen_(at("alike")), at("alike-who").textContent, at("alike-why").textContent); at("alike-no").click(); await box(); out.push(sent.at(-1), said()); at("said-undo").click(); await box(); out.push(sent.at(-1));
      at("alike-yes").click(); await box(); out.push(sent.at(-1), said()); live(D.one); await box(); out.push(seen_(at("alike")), devs().find(r => r[1] === "d2").slice(0, 4), inside_("d2")[1]);
      kid(dev("d2"), '[data-apart="d2"]').click(); await box(); out.push(sent.at(-1), said()); at("said-undo").click(); await box(); out.push(sent.at(-1));""",
               views={"one": yes.view()}, one_no=never, one_yes=done, one_undo=OK, one_apart=said(yes.ask("one_apart", key="d2")))
    assert out[:3] == [True, "Looks like one device: Repeater and Access point, 5 GHz.", "Their addresses follow each other, and they are on different bands."]
    assert out[3:6] == ['one_no {"id":"a7"}', ["Good. The box will not ask again.", "Undo"], 'one_undo {"n":1}']
    assert out[6:8] == ['one_yes {"id":"a7"}', ["Repeater is one device now, with 2 lines.", "Undo"]] and out[8] is False
    assert out[9] == ["k-fixed is-one is-open", "d2", "Repeater", "2 lines: 2.4 GHz, 5 GHz"] and out[10] == ["Put together by you.", "Take apart"]
    assert out[11:] == ['one_apart {"key":"d2"}', ["Taken apart. Each has its old name and room again.", "Undo"], 'one_undo {"n":2}']


@needs_node
def test_yes_beside_the_picture_goes_on_here_when_the_box_has_to_ask_more(section):  # noqa: F811
    h = House().scene("24")
    out = used(section, h, """go("devices").click(); el.dispatchEvent(Object.assign(new Node("x"), { type: "alike", detail: "one:a7" })); await box(); out.push(sent.at(-1), ask()[2]); press("Living room"); await box(); out.push(sent.at(-1));""", one_yes=[said(h.ask("one_yes", id="a7")), OK])
    assert out == ['one_yes {"id":"a7"}', ["Living room", "Hall", "Cancel"], f'one_yes {{"id":"a7","room":"{LIVING}"}}']


@needs_node
def test_a_device_that_may_be_two_boxes_is_asked_about_where_the_devices_stand(section):  # noqa: F811
    """O's question ``two:``, for a bond that a person has made. Beside the picture it is not asked while this view is open."""
    v = {**House().scene("2").view(), "question": {"id": "two:a9", "say": "Lamp no. 3 by the door may be two boxes. Both call the name Lab-WiFi on channel 6. One box does that only once.",
                                                   "yes": "Take apart", "no": "Leave them together", "opens": ""}}
    next(p for p in v["map"]["points"] if p["key"] == "d3")["name"] = "Lamp no. 3 by the door"
    out = used(section, "2", """go("devices").click(); out.push(seen_(at("alike"))); live(D.two); await box(); out.push(seen_(at("alike")), at("alike-who").textContent, at("alike-why").textContent, at("alike-yes").textContent, at("alike-no").textContent);
      at("alike-yes").click(); await box(); out.push(sent.at(-1), said()); at("said-undo").click(); await box(); out.push(sent.at(-1)); at("alike-no").click(); await box(); out.push(sent.at(-1), said()); at("choose").click(); out.push(seen_(at("alike")));""",
               views={"two": v}, answer=[{"ok": True, "words": "Taken apart.", "data": {"n": 7}}, {"ok": True, "words": "", "data": {"n": 8}}], one_undo=OK)
    assert out[:6] == [False, True, "Lamp no. 3 by the door may be two boxes.", "Both call the name Lab-WiFi on channel 6. One box does that only once.", "Take apart", "Leave them together"]
    assert out[6:9] == ['answer {"id":"two:a9","yes":true}', ["Taken apart.", "Undo"], 'one_undo {"n":7}']
    assert out[9:] == ['answer {"id":"two:a9","yes":false}', None, False], "and while somebody chooses nothing else is asked"


@needs_node
def test_a_bond_of_which_one_line_is_heard_can_be_taken_apart_as_well(section):  # noqa: F811
    v = House().scene("2").view()
    lamp = next(p for p in v["map"]["points"] if p["key"] == "d3")
    lamp["one"] = {"by": "you", "lines": [{"key": "d3", "band": "2.4", "name": "Lamp by the door", "dbm": -63, "rate": 1.0, "stands": True}]}
    out = used(section, "2", """live(D.alone); await box(); go("devices").click(); top_("d3").click(); out.push(devs().find(r => r[1] === "d3").slice(0, 4), inside_("d3").slice(0, 2)); kid(dev("d3"), '[data-apart="d3"]').click(); await box(); out.push(sent.at(-1));""", views={"alone": v}, one_apart=OK)
    assert out[0] == ["k-fixed is-open", "d3", "Lamp by the door", "middle \u00b7 2.4 GHz"]
    assert out[1] == [[["Lamp by the door, 2.4 GHz", "\u221263 dBm, about 1 wave a second \u00b7 speaks for it now"]], ["Put together by you. The others are not heard now.", "Take apart"]] and out[2] == 'one_apart {"key":"d3"}'


@needs_node
def test_ticked_entries_become_one_device_and_the_box_asks_when_they_stand_in_two_rooms(section):  # noqa: F811
    h = House().scene("24")
    asks, done = said(h.ask("one", keys=["d2", "d13"])), said(h.ask("one", keys=["d2", "d13"], room=HALL))
    out = used(section, "24", """go("devices").click(); at("choose").click(); const go_ = () => [at("one-go").disabled, at("chosen-go").disabled, seen_(at("chosen-n")) ? at("chosen-n").textContent : "", at("chosen-names").textContent];
      out.push(go_(), seen_(at("choose")), seen_(at("rings")), top_("d2").attrs.role, seen_(at("pickbar"))); top_("d2").click(); out.push(go_(), top_("d2").attrs["aria-checked"], devs().find(r => r[1] === "d2")[3]); top_("d13").click(); out.push(go_());
      at("one-go").click(); await box(); out.push(sent.at(-1), ask(), seen_(at("chosen-row"))); press("Cancel"); out.push(ask(), seen_(at("chosen-row"))); at("one-go").click(); await box(); press("Hall"); await box(); out.push(sent.at(-1), said(), seen_(at("chosen")), top_("d2").attrs.role || null);
      live(D.one); await box(); out.push(devs().find(r => r[1] === "d2").slice(0, 1), chip("d2").textContent);""", views={"one": h.view()}, one=[asks, asks, done])
    assert out[0] == [True, True, "", "Tap the devices you mean."] and out[1:5] == [False, True, "checkbox", False]
    assert out[5] == [True, False, "1 chosen", "Repeater"] and out[6:8] == ["true", "Living room · middle · 2.4 GHz"] and out[8] == [False, False, "2 chosen", "Repeater, Access point, 5 GHz"]
    assert out[9] == 'one {"keys":["d2","d13"]}' and out[11] is False and out[12:14] == [None, True]
    assert out[10] == ["Where does it stand?", "Repeater is in Living room, the other entry in Hall. One device has one room.", ["Living room", "Hall", "Cancel"]]
    assert out[14] == f'one {{"keys":["d2","d13"],"room":"{HALL}"}}' and out[15:18] == [["Repeater is one device now, with 2 lines.", "Undo"], False, None]
    assert out[18:] == [["k-fixed is-one is-open"], "Hall"]


@needs_node
def test_two_boxes_with_one_name_are_asked_about_and_the_careful_answer_is_the_bright_one(section):  # noqa: F811
    h = House().scene("25")
    out = used(section, "25", """go("devices").click(); at("choose").click(); top_("router").click(); top_("d2").click(); at("one-go").click(); await box(); out.push(ask()); press("Leave them"); out.push(ask(), sent.length); at("one-go").click(); await box(); press("Put together all the same"); await box(); out.push(sent.at(-1), ask()[2]); press("Hall"); await box(); out.push(sent.at(-1));""",
               one=[said(h.ask("one", keys=["router", "d2"]))] * 2 + [said(h.ask("one", keys=["router", "d2"], sure=True)), OK])
    assert out[0] == ["These look like two boxes.", "Both call the name Lab-WiFi on channel 6. One box does that only once.", ["Put together all the same", "Leave them*"]]
    assert out[1] is None and out[3] == 'one {"keys":["router","d2"],"sure":true}' and out[4] == ["Living room", "Hall", "Cancel"] or out[4] == ["Hall", "Living room", "Cancel"]
    assert out[5] == f'one {{"keys":["router","d2"],"sure":true,"room":"{HALL}"}}'


@needs_node
def test_what_is_ticked_is_watched_alone_and_what_belongs_to_others_is_never_bound(section):  # noqa: F811
    h = House("house").scene("16")
    out = used(section, h, """go("devices").click(); at("choose").click(); top_("n1").click(); top_("d2").click(); out.push([at("one-go").disabled, at("chosen-go").disabled]); top_("n1").click(); top_("d3").click(); out.push([at("one-go").disabled, at("chosen-go").disabled]);
      at("chosen-go").click(); await box(); out.push(sent.at(-1), seen_(at("chosen")), active === at("choose"));""", home="house", watch=OK)
    assert out == [[True, False], [False, False], 'watch {"only":["d2","d3"]}', False, True]


@needs_node
def test_choosing_goes_on_in_the_picture_when_the_drawer_is_closed(section):  # noqa: F811
    out = used(section, "2", """run(); go("devices").click(); run(); at("choose").click(); run(); out.push(is()); top_("d3").click(); at("drawer-close").click(); run(); out.push(is(), seen_(at("pickbar")), at("pick-go").textContent); el.send("pick", { detail: "d4" }); out.push(at("pick-go").textContent);
      go("devices").click(); run(); out.push(is(), seen_(at("pickbar")), at("chosen-names").textContent); gesture(-1); out.push(is(), seen_(at("chosen"))); gesture(-1); out.push(is());""", first=HISTORY)
    assert out[0] == ["devices", " #devices #choose"] and out[1:4] == [["", " #choose"], True, "Watch only these (1)"] and out[4] == "Watch only these (2)"
    assert out[5:8] == [["devices", " #devices #choose"], False, "Lamp by the door, TV"] and out[8:10] == [["devices", " #devices"], False] and out[10] == ["", ""]


# --------------------------------------------------------------------------- #
# the steps of the browser, and one question at a time
# --------------------------------------------------------------------------- #
@needs_node
def test_the_back_gesture_closes_what_lies_on_top(section):  # noqa: F811
    h = House().scene("2")
    out = used(section, "2", """run(); go("rooms").click(); run(); head(D.bed).click(); act(D.bed, "gone").click(); await box(); run(); out.push(is(), !!ask()); gesture(-1); out.push(is(), !!ask()); act(D.bed, "rename").click(); run(); out.push(is()); gesture(-1); out.push(is(), kid(room(D.bed), ".rd-rename"));
      at("box-room").click(); run(); at("roomer-chips").children[1].click(); run(); out.push(is()); gesture(-1); out.push(is(), !!ask(), seen_(at("roomer"))); gesture(-1); out.push(is(), seen_(at("roomer")));
      at("rooms-walk-go").click(); run(); out.push(is(), el.dataset.guide); gesture(-1); out.push(is(), el.dataset.guide); act(D.bed, "gone").click(); await box(); run(); go("devices").click(); run(); out.push(is(), !!ask(), el.querySelector(".is-asking"));""", first=HISTORY, views={"bed": BED}, room_gone=said(h.ask("room_gone", id=BED)))
    assert out[:4] == [["rooms", " #rooms #question"], True, ["rooms", " #rooms"], False] and out[4:7] == [["rooms", " #rooms #name"], ["rooms", " #rooms"], None]
    assert out[7:11] == [["rooms", " #rooms #roomer #question"], ["rooms", " #rooms #roomer"], False, True] and out[11:13] == [["rooms", " #rooms"], False]
    assert out[13:17] == [["setup", " #setup #walk"], "walk", ["rooms", " #rooms"], ""] and out[17:] == [["devices", " #devices"], False, None]


@needs_node
def test_a_new_question_closes_the_one_before(section):  # noqa: F811
    h = House().scene("2")
    out = used(section, "2", """go("rooms").click(); head(D.bed).click(); act(D.bed, "gone").click(); await box(); at("rooms-other-go").click(); out.push(ask()[0], el.all().filter(e => e.attrs.role === "alertdialog" && !e.closest("[hidden]")).length, room(D.bed).className); press("Keep it"); out.push(ask());""", views={"bed": BED}, room_gone=said(h.ask("room_gone", id=BED)))
    assert out == ["Is this another place?", 1, "rd-rm is-open", None]


def test_no_question_stands_in_a_window_of_the_browser():
    for name in sorted((STATIC / "js" / "radar").glob("*.js")):
        assert not re.search(r"\b(?:window\.)?(?:confirm|prompt|alert)\(", name.read_text(encoding="utf-8")), name


# --------------------------------------------------------------------------- #
# what happened
# --------------------------------------------------------------------------- #
@needs_node
def test_what_happened_begins_with_the_room_and_those_of_a_watched_one_stand_out(section):  # noqa: F811
    h, watched, before = House().scene("2"), House().scene("5b"), House().scene("4")
    past = {**OK, "data": {"events": [{**e, "ago": round(h.clock() - e["at"])} for e in h.events()]}}
    out = used(section, "2", """const tell_ = () => el.dispatchEvent(Object.assign(new Node("x"), { type: "happened", detail: D.events })), rows = () => at("events").children.filter(x => x.className !== "rd-day").map(x => [x.className, kid(x, ".rd-event").children[1].children.filter(e => e.tag !== "i").map(e => e.textContent).join(" | "), kid(x, ".rd-event").title || ""]);
      tell_(); out.push(rows()); live(D.watched); await box(); out.push(rows().map(r => r.slice(0, 2)).slice(0, 7)); live(D.before); await box(); out.push(rows()[3]);""", views={"events": [{**e, "at": e["at"] - 1_798_740_000 + 1e9} for e in h.events()], "watched": watched.view(), "before": before.view()}, past=past)
    assert out[0][0] == ["", "Kitchen | likely, goes on, walking", "near the line to Speaker, Router"] or out[0][0][1].startswith("Kitchen | likely")
    assert [r[0] for r in out[0]].count("is-unknown") == 2 and any(r[1].startswith("Room not known | 12 s") for r in out[0])
    assert ["is-watched", "Study"] in [[r[0], r[1].split(" | ")[0]] for r in out[1]] and out[1][0][0] == "is-else" and out[1][0][1].startswith("Elsewhere: Kitchen | ")
    assert "Room not known" not in out[2][1] and out[2][0] == "", "before a walk nothing is said about rooms"


@needs_node
def test_who_went_through_two_rooms_is_shown_with_both_and_one_of_them_may_be_watched(section):  # noqa: F811
    event = {"at": 1e9 - 300, "lasts": 24, "on": False, "much": False, "speed": "", "room": "Kitchen, Study", "in": "", "lines": ["TV"]}
    out = used(section, "2", """const row = () => { const x = at("events").children.filter(x => x.className !== "rd-day")[0]; return [x.className, kid(x, ".rd-event").children[1].textContent]; };
      el.dispatchEvent(Object.assign(new Node("x"), { type: "happened", detail: [D.event] })); out.push(row()); live(D.study); await box(); out.push(row()); live(D.bed); await box(); out.push(row());""",
               views={"event": event, **{name: (h := House().scene("2"), h.ask("watch_rooms", ids=[id_], likely=False), h.view())[2] for name, id_ in (("study", STUDY), ("bed", BED))}})
    assert out == [["", "Kitchen, Study, likely, 24 s"], ["is-watched", "Kitchen, Study, likely, 24 s"], ["is-else", "Elsewhere: Kitchen, Study, likely, 24 s"]]


# --------------------------------------------------------------------------- #
# names are text, odd data stop nothing, and nothing is written twice
# --------------------------------------------------------------------------- #
@needs_node
def test_names_of_people_are_text(section):  # noqa: F811
    h = House("odd").scene("names")
    out = used(section, h, """go("rooms").click(); out.push(at("rooms").children.map(x => kid(x, "b").textContent), at("rooms").all().filter(e => ["img", "script"].includes(e.tag)).length); go("devices").click(); out.push(devs().map(r => r[2]));""", home="odd")
    assert out[0] == [r["name"] for r in h.view()["rooms"]["list"]] and out[1] == 0 and "<img src=x onerror=alert(1)>" in out[2]


@needs_node
def test_nothing_is_written_when_nothing_has_changed(section):  # noqa: F811
    out = used(section, "15", """for (const v of ["rooms", "devices", "history", "setup", "help"]) { go(v).click(); live(D.view); written = []; live(D.view); out.push(written.filter(e => el.contains(e)).map(e => e.dataset.mo || e.className || e.tag)); }
      go("rooms").click(); head(D.bed).click(); live(D.view); written = []; live(D.view); out.push(written.length); go("devices").click(); top_("router").click(); live(D.view); written = []; live(D.view); out.push(written.length); at("choose").click(); live(D.view); written = []; live(D.view); out.push(written.length);""", views={"bed": BED})
    assert out == [[], [], [], [], [], 0, 0, 0]


ODD = [None, 7, [], {}, {"list": 7, "gone": 7, "ready": 7, "watched": 7, "home": 7, "proof": 7, "draft": 7, "walk": 7, "tells_say": 7},
       {"list": [None, 7, {}, {"id": 7, "name": "x"}, {"id": "r0c4d1e", "name": "Study"}], "gone": [None, {}, {"id": "r000001"}, {"id": "r000002", "name": EVIL, "at": "x", "into": 7}],
        "watched": [7, None, "r0c4d1e", "nowhere"], "ready": [7, "Attic"], "proof": {}, "draft": {}, "walk": {"rooms": [None, {}]}, "box": 7, "say": 7},
       {"draft": {"say": EVIL, "rooms": [{"id": "r1", "name": EVIL, "n": "x"}], "on": True}}, {"proof": {"right": "x", "of": 5, "rooms": 7, "always": 7, "at": "x", "say": EVIL}}]


@needs_node
def test_odd_answers_of_the_box_stop_nothing(section):  # noqa: F811
    v = House().scene("2").view()
    odd = [{**v, "rooms": x} for x in ODD] + [{**v, "lit": 7, "ago": 7, "alike": x, "plan": 7} for x in (7, [7], [{}], [{"id": 7, "keys": 7}], [{"id": "a", "keys": ["router", "nobody"], "why": 7}])] + \
        [{**v, "map": {"points": [None, 7, {}, {"key": "d3", "one": 7, "more": 7}, {"key": "d4", "one": {"lines": [None, {}, {"key": "d4"}, {"key": "d5", "dbm": "x", "rate": None}]}, "more": {"on": True, "asked": "x"}}]}}]
    out = used(section, "2", """for (const x of D.odd) { live(x); await box(); for (const n of ["rooms", "devices", "history", "setup", "help"]) { go(n).click(); } const all_ = at("devices").children; go("devices").click(); all_.forEach(x => kid(x, ".rd-dev-head").click()); go("devices").click(); el.send("walk-open"); out.push(el.dataset.guide); if (seen_(at("walk-close"))) at("walk-close").click(); else key("Escape"); live(D.view); await box(); } go("rooms").click(); out.push(at("rooms").children.length);""", views={"odd": odd}, walk_more=OK)
    assert out[-1] == 5 and len(out) == len(odd) + 1


# --------------------------------------------------------------------------- #
# what the server writes
# --------------------------------------------------------------------------- #
def test_without_scripts_the_rooms_stand_there_with_their_sentence(section):  # noqa: F811
    part, _, page = section(House().scene("2").view())
    [shown] = find(part, mo="rooms")
    assert text(shown).startswith("Living room Noticed in 41 of 45 seconds on your walk.") and text(next(find(part, mo="box-line"))) == "This box stands in Study"
    part, _, _ = section(House().scene("6").view())
    assert "No rooms yet" in text(next(find(part, mo="rooms-page"))) and "hidden" in next(find(part, mo="box-line"))[1]
    for odd in ODD:
        part, _, page = section({**House().scene("2").view(), "rooms": odd})
        assert "<img src=x" not in page and "None" not in text(next(find(part, mo="rooms-page")))


@pytest.mark.parametrize("view", ["rooms-page", "faq"])
def test_the_words_of_a_view_keep_the_rules(section, view):  # noqa: F811
    """Simple words: never those of a programmer, and always somewhere that it is no alarm system."""
    part, tree, _ = section(House().scene("5b").view())
    [e] = find(tree, mo=view)
    said_ = text(e) + (e[1].get("data-words") or "")
    assert not re.search(r"\b(merge|entity|entities|BSSID|alias|zones?|model)\b", said_, re.I)
    assert "alarm system" in said_
