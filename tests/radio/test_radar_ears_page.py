# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The card *Ears* on the page Radar and the steps to set one up: what the server writes, and the page's
own scripts, run in node beside a box that only answers what a test tells it to."""
from __future__ import annotations

import re
import shutil

import pytest

from core.radio import motion_ear_words as words
from core.radio.outpost_kit import NO_CHOICE, Shown, carry
from dashboard.radio import snapshot
from tests.radio.test_radar_pictures import drawn
from tests.radio.test_radar_page import (  # noqa: F401 - section and site are fixtures
    EVIL, OFFER, POINTS, find, in_browser, off, point, running, section, site, text, STATIC)

needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")

CHAIN = running("still", signals={"state": "on", "breath_in": None, "learned": 100, "say": ""})
GOOD = "It hears 6 of 9 devices that keep their place often enough. The place is good."
TO_CHOOSE = ["Kitchen", "Office", *(word for word in OFFER if word != "Kitchen")]      # of the ears, then the ready words


def ear(letter="b", room="Kitchen", **more) -> dict:
    return {"letter": letter, "room": room, "state": "on", "say": "It measures.", "since": 60,
            "devices": 7, "waves": 42, "well": 6, "of": 9, "place": GOOD, "good": True, **more}


def ears(*all_, can=True, set=None, **more) -> dict:
    return {"can": can, "full": False, "all": list(all_), "leaving": [], "set": set,
            "box": {"room": "Living room", "devices": 9, "waves": 61} if all_ else None,
            "offer": ["Kitchen", "Office"], **more}


def step(name, say="", **more) -> dict:
    said = Shown(name, say)._replace(**more)._asdict()
    return {**said, "others": [list(x) for x in said["others"]], "place": "", "good": None}


# `card`: the box says this of its ears; `ok` and `no`: it answers.
PAGE = r"""
let ticks = 1000;
phone = { confirm: () => { throw new Error("a window of the browser"); } };
globalThis.performance.now = () => ticks;
const el = load(D.page), at = n => mo(el, n), out = [];
const shown = n => !at(n).closest("[hidden]");
const rows = () => at("ears-list").children.map(li => li.children.slice(0, 2).map(e => e.textContent));
const button = (i, name) => at("ears-list").children[i].children.at(-1).children.find(b => b.textContent === name);
const chips = n => at(n).children.map(b => b.textContent);
const chip = (n, name) => at(n).children.find(b => b.textContent === name);
const verbs = () => asked.map(a => a[0].split("/").pop() + " " + a[1]);
const ok = async (words = "") => { reply({ ok: true, words }); await settle(); };
const no = async words => { reply({ ok: false, words }); await settle(); };
const card = (e, more) => live({ ...D.view, ...more, ears: e });
"""


# --------------------------------------------------------------------------- #
# what the server writes
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("state", [off(), running("still")])
def test_who_has_no_ear_sees_one_line_with_the_way_to_the_guide(section, state):
    part, _, page = section({**state, "ears": ears(can=False)})
    [card] = find(part, mo="ears")
    assert "hidden" not in card[1]
    [button] = find(card, mo="ears-add")
    assert "hidden" in button[1]
    said = text(card)
    assert "Not tried on a real board yet." in said and "What you need and how it goes" in said
    [link] = find(card, mo="ears-guide-go")
    assert link[1]["href"] == "#ears-guide" and 'id="ears-guide"' in page
    part, _, _ = section({**state, "ears": ears(can=True)})
    [button] = find(part, mo="ears-add")
    assert "hidden" not in button[1] and text(button) == "Add an ear"


def test_a_view_without_ears_shows_no_card(section):
    """The page was opened while an older program still ran."""
    part, _, _ = section(running("still"))
    [card] = find(part, mo="ears")
    assert "hidden" in card[1]


def test_the_guide_says_what_to_buy_and_what_nobody_knows(section):
    part, _, page = section(running("still", ears=ears()))
    said = " ".join(t for pair in words.GUIDE for t in pair)
    for needed in ("WROOM-1", "N16R8", "WROOM-2", "4 MB", "Not one with", "not tried on a real board",
                   "invented flats", "64 of 100 seconds with the box alone", "83 with one ear",
                   "one second before", "86 with two", "36, 60 and 71", "37 and in 30", "beside a fan"):
        assert needed in said, needed
    assert "three" not in said, "with three ears, and with ears beside a fan, nothing was measured with this program"
    assert "N16R8" in page


def test_a_reader_sees_where_the_ears_are_and_no_button(section):
    part, _, page = section(running("still", ears=ears(ear())), readonly=True)
    assert "Ears" in text(part) and "Kitchen" in text(part) and "It measures." in text(part)
    assert not list(find(part, mo="ears-add")) and "Forget" not in page and "waves a second" not in text(part)
    part, _, _ = section(running("still", ears=ears()), readonly=True)
    assert "Ears" not in text(part)


class _Engine:
    running = True

    def __init__(self, view):
        self.view = view

    def live(self):
        return {"parts": {"motion": {"state": "ok", "at": 5.0, **self.view}}, "at": 5.0,
                "board": {}, "slot": None, "titles": {}}


def test_a_read_only_snapshot_tells_the_rooms_and_nothing_that_moves():
    said = snapshot(_Engine(running("moving", ears=ears(ear()))), readonly=True)["parts"]["motion"]
    assert said["ears"] == {"all": [{"room": "Kitchen", "state": "on", "say": "It measures."}]}
    assert snapshot(_Engine({"now": "off"}), readonly=True)["parts"]["motion"]["ears"] == {"all": []}


# --------------------------------------------------------------------------- #
# the card
# --------------------------------------------------------------------------- #
@needs_node
def test_the_card_has_the_box_first_and_then_every_ear(section):
    out = in_browser(PAGE + """
      card(D.none); out.push(rows(), shown("ears-add"), at("ears-add").textContent, shown("ears-set"));
      card(D.two); out.push(rows(), at("ears-add").textContent, at("ears-list").children.map(li => li.className));
      card(D.full); out.push(at("ears-add").textContent, at("ears-add").disabled);
      card(D.gone); out.push(rows().length, at("ears-leaving").textContent);
      card(D.helpless); out.push(shown("ears-add"), shown("ears"));
      live(D.view); out.push(shown("ears"));
      return out;""", page=section(running("still", ears=ears()))[1], view=running("still"), none=ears(),
                     two=ears(ear(), ear("c", "Office", state="silent", say="Nothing was heard of it for 5 minutes.",
                                         waves=0, place="", good=None)),
                     full=ears(*[ear(x, f"Room {x}") for x in "bcdefghi"], full=True),
                     gone=ears(leaving=[words.leaving("Kitchen")]), helpless=ears(can=False))
    assert out[:4] == [[], True, "Add an ear", False]
    assert out[4] == [["This box", "Living room. Hears 9 devices, 61 waves a second."],
                      ["Kitchen", "It measures. Hears 7 devices, 42 waves a second. " + GOOD],
                      ["Office", "Nothing was heard of it for 5 minutes."]]
    assert out[5] == "Add another ear" and out[6][2] == "rd-ear is-silent"
    assert out[7:9] == ["There are eight ears, more are not possible.", True]
    assert out[9:11] == [0, words.leaving("Kitchen")]
    assert out[11:] == [False, True, False]


@needs_node
def test_an_ear_gets_another_room_also_while_the_radar_is_off(section):
    out = in_browser(PAGE + """
      card(D.ears); button(1, "Room").click();
      out.push(shown("roomer"), at("roomer-title").textContent, chips("roomer-chips"), shown("roomer-none"));
      card(D.ears); out.push(shown("roomer"));
      chip("roomer-chips", "Office").click(); out.push(verbs(), shown("roomer"));
      return out;""", page=section({**off(), "ears": ears(ear())})[1], view=off(), ears=ears(ear()))
    assert out[:4] == [True, "In which room is this ear now?", TO_CHOOSE, False]
    assert out[4:] == [True, ['ears_place {"letter":"b","room":"Office"}'], False]


@needs_node
def test_an_ear_is_put_into_a_room_of_the_home_by_its_id(section):
    home = {"list": [{"id": "r5b2c3d", "name": "Kitchen"}, {"id": "r0c4d1e", "name": "Office"}], "ready": ["Attic"]}
    here = running("still", rooms=home, ears=ears({**ear(), "in": "r5b2c3d"}))
    out = in_browser(PAGE + """
      live(D.view); button(1, "Room").click(); out.push(chips("roomer-chips")); chip("roomer-chips", "Office").click(); out.push(verbs().at(-1)); await ok("The ear stands in Office now."); out.push(at("said-words").textContent); at("said-undo").click(); out.push(verbs().at(-1));
      live({ ...D.view, ears: D.choose }); out.push(chips("ears-rooms")); chip("ears-rooms", "Office").click(); at("ears-go").click(); out.push(verbs().at(-1)); return out;""", page=section(here)[1], view=here,
                     choose=ears(set=step("choose", "This board can be an ear.", network="Lab-WiFi")))
    assert out == [["Kitchen", "Office"], 'ears_place {"letter":"b","id":"r0c4d1e"}', "The ear stands in Office now.", 'ears_place {"letter":"b","id":"r5b2c3d"}',
                   ["Kitchen", "Office"], 'ears_write {"id":"r0c4d1e"}']


@needs_node
def test_forget_asks_once_more_and_says_what_becomes_of_the_password(section):
    out = in_browser(PAGE + """
      const open_ = () => el.querySelectorAll('[role="alertdialog"]').find(q => !q.closest("[hidden]")) || null;
      const ask = () => { const q = open_(); return q && q.children.map(e => e.textContent); }, press = words => open_().all().find(b => b.tag === "button" && b.textContent === words).click();
      card(D.ears); button(1, "Forget").click(); out.push(asked.length, ask()); card(D.other); out.push(ask() !== null); press("Keep it"); out.push(ask(), asked.length);
      card(D.ears); button(1, "Forget").click(); press("Forget it"); out.push(verbs()); await ok("The ear in Kitchen is forgotten."); out.push(at("said-words").textContent);
      return out;""", page=section(running("still", ears=ears()))[1], view=running("still"), ears=ears(ear()), other=ears(ear(waves=43)))
    assert out[0] == 0 and out[1][0] == "Forget the ear in Kitchen?" and out[1][2] == "Forget itKeep it"
    assert out[1][1] == "It is told to delete the password of your Wi-Fi. If the box cannot reach it now, it keeps the password until it is plugged in again."
    assert "give your Wi-Fi a new password" in words.leaving("Kitchen"), "that stands there as long as the ear has not heard it"
    assert out[2:5] == [True, None, 0], "new numbers of the ear do not take the question away"
    assert out[5:] == [['ears_forget {"letter":"b"}'], "The ear in Kitchen is forgotten."]


# --------------------------------------------------------------------------- #
# the set-up
# --------------------------------------------------------------------------- #
@needs_node
def test_who_sets_up_an_ear_sees_nothing_else_there_and_that_costs_no_time(section):
    """What else stands in Set up steps aside. A rule with :has() did that, and a browser looked through the whole page for it at
    every change: 30 ms on this Pi, three times a second, more than all scripts together."""
    out = in_browser(PAGE + """const alone = () => el.className.split(" ").includes("has-ear-set"); card(D.none); out.push(alone()); card(D.plug); out.push(alone()); card(D.none); out.push(alone()); return out;""",
                     page=section(running("still", ears=ears()))[1], view=running("still"), none=ears(), plug=ears(set=step("plug", "Plug the new board into a free USB socket of the box.")))
    assert out == [False, True, False]
    css = (STATIC / "css" / "radar.css").read_text(encoding="utf-8")
    assert ".has-ear-set .rd-ears>:not(.rd-ear-set)" in css and ".rd-page>.mo-guide:not([hidden])~.rd-group" in css
    assert not re.search(r":has\([^)]*(mo-guide|rd-ear-set)", css)


@needs_node
def test_the_steps_lead_from_the_button_to_the_room(section):
    out = in_browser(PAGE + """
      const now = () => [at("ears-title").textContent, at("ears-say").textContent, shown("ears-go"), shown("ears-end") ? at("ears-end").textContent : ""];
      card(D.none); at("ears-add").click(); at("ears-add").click(); out.push(verbs()); await ok();
      card(D.plug); out.push(shown("ears-set"), shown("ears-add"), now());
      card(D.choose); out.push(now(), at("ears-go").textContent, at("ears-go").disabled, chips("ears-rooms"), at("ears-wifi").textContent, shown("ears-nets"), at("ears-board").textContent);
      chip("ears-rooms", "Office").click(); out.push(at("ears-go").textContent, at("ears-go").disabled);
      at("ears-name").value = " My  den "; at("ears-own").send("submit", { preventDefault() {} }); card(D.choose); out.push(at("ears-go").textContent, chips("ears-rooms"));
      at("ears-go").click(); out.push(verbs().at(-1)); await ok();
      card(D.writes); out.push(now(), at("ears-percent").textContent, at("ears-gone").style.width);
      card(D.carry); out.push([...now(), at("ears-place").textContent]); card(D.there); out.push(now(), at("ears-place").textContent);
      at("ears-end").click(); out.push(verbs().at(-1)); await ok(); card(D.none); out.push(shown("ears-set"));
      return out;""", page=section(running("still", ears=ears()))[1], view=running("still"), none=ears(),
                     plug=ears(set=step("plug", "Plug the new board into a free USB socket of the box.")),
                     choose=ears(set=step("choose", "This board can be an ear.", network="Lab-WiFi", board="ESP32-S3, 16 MB")),
                     writes=ears(set=step("writes", "It is being written. Do not pull it out.", percent=40)),
                     carry=ears(set=step("carry", carry("My den"))),
                     there=ears(ear(room="My den"), set={**step("there", "The ear in My den is connected."), "place": GOOD}))
    assert out[0] == ["ears_add {}"], "pressed twice it is asked once"
    assert out[1:4] == [True, False, ["Plug the new board in", "Plug the new board into a free USB socket of the box.",
                                      False, "Cancel"]]
    assert out[4] == ["Choose its room", "This board can be an ear.", True, "Cancel"]
    assert out[5:7] == ["Choose a room", True] and out[7] == TO_CHOOSE
    assert out[8:11] == ["It will use the Wi-Fi Lab-WiFi, like this box.", False, "ESP32-S3, 16 MB"]
    assert out[11:13] == ["Write the board for Office", False]
    assert out[13:15] == ["Write the board for My den", ["My den", *TO_CHOOSE]]
    assert out[15] == 'ears_write {"room":"My den"}'
    assert out[16:19] == [["Writing the board", "It is being written. Do not pull it out.", False, ""], "40", "40%"]
    assert out[19] == ["Carry it to its room", carry("My den"), False, "Close",
                       "Not beside a fan, an air conditioner or a washing machine: they look like "
                       "movement. This page says when it is connected."]
    assert out[20:22] == [["The ear is there", "The ear in My den is connected.", False, "Close"], GOOD]
    assert out[22:] == ["ears_stop {}", False]


@needs_node
def test_another_wifi_has_to_be_chosen_where_that_of_the_box_does_not_suit(section):
    out = in_browser(PAGE + """
      card(D.none); out.push(shown("ears-go"), at("ears-wifi").textContent); card(D.ended); card(D.choose); out.push(at("ears-go").textContent, at("ears-go").disabled, chips("ears-nets"), at("ears-wifi").textContent, at("ears-board").textContent);
      chip("ears-nets", "Shop").click(); out.push(at("ears-go").disabled, at("ears-wifi").textContent);
      at("ears-go").click(); out.push(verbs()); await no(D.why); out.push(at("ears-go").disabled);
      card(D.failed); out.push(at("ears-title").textContent, at("ears-say").textContent, at("ears-go").textContent, at("ears-end").textContent);
      at("ears-go").click(); out.push(verbs().at(-1));
      return out;""", page=section(running("still", ears=ears()))[1], view=running("still"), why=NO_CHOICE,
                     choose=ears(set=step("choose", "This board can be an ear.", network="Lab-5G", why="It is on 5 GHz only.",
                                          others=(("Shop", "This Wi-Fi has no password."), ("Lab-WiFi", "")), before="Kitchen",
                                          board="ESP32-S3, 8 MB")),
                     none=ears(set=step("choose", "This board can be an ear.", why="The box is on a cable.")), ended=ears(),
                     failed=ears(set=step("failed", "This board is locked by its maker.")))
    assert out[0] is False and out[1].startswith("The box is on a cable. The box has saved no Wi-Fi")
    out = out[2:]
    assert out[:3] == ["Choose the Wi-Fi", True, ["Shop", "Lab-WiFi"]], "its room of before is chosen"
    assert out[3] == "It is on 5 GHz only. Which Wi-Fi shall it use?"
    assert out[4] == "ESP32-S3, 8 MB. Until now this board was the ear in Kitchen."
    assert out[5:7] == [False, "It is on 5 GHz only. Which Wi-Fi shall it use? This Wi-Fi has no password."]
    assert out[7] == ['ears_write {"room":"Kitchen","network":"Shop"}'] and out[8] is False
    assert out[9:13] == ["That did not work", "This board is locked by its maker.", "Try again", "Close"]
    assert out[13] == "ears_add {}"


@needs_node
def test_odd_and_hostile_ears_do_not_stop_the_script(section):
    out = in_browser(PAGE + """
      for (const e of D.odd) { card(e); out.push(shown("ears")); }
      card(D.ears); out.push(rows().at(-1)[0]);
      return out;""", page=section(running("still", ears=ears()))[1], view=running("still"), ears=ears(ear()),
                     odd=[None, 7, [], {}, {"all": 7, "set": 7, "leaving": 7}, {"all": [None, 7, {}], "set": {}},
                          ears(ear("b", EVIL, say=EVIL, state=EVIL), set=step("choose", EVIL, network=EVIL, others=((EVIL, EVIL),))),
                          {"all": [ear()], "set": {"step": EVIL, "others": [7, None], "percent": "x"}}])
    assert out[-1] == "Kitchen" and len(out) == 9


# --------------------------------------------------------------------------- #
# the picture, and how it calculates
# --------------------------------------------------------------------------- #
EAR_POINT = point("d7", "Radar ear, Kitchen", ear="b", room="Kitchen")


@needs_node
def test_an_ear_has_a_sign_of_its_own_in_the_picture():
    out = drawn("""
      const signs = v => { const at = place("room", v); at.go(); at.go(); return [at.scene.points.map(p => p.sign), bad.length]; };
      return [signs({ map: { points: D.points } }), signs({ map: { points: [...D.points, D.ear] } }), signs({ map: { points: [{ ...D.ear, ear: 7 }] } }),
              M.short(D.ear.name, 22), M.short(D.ear.name, 14), M.short("Radar ear, Living room", 14)];""",
                points=POINTS, ear=EAR_POINT)
    assert out[3:] == ["Radar ear, Kitchen", "Ear, Kitchen", "Ear, Living r\u2026"], "the room is kept"
    assert out[0] == [["router", "fixed", "phone", "light"], 0]
    assert out[1] == [["router", "fixed", "phone", "light", "ear"], 0]
    assert out[2] == [["fixed"], 0]


@needs_node
def test_how_it_calculates_lets_one_choose_whose_waves_are_shown(section):
    out = in_browser("""Object.defineProperty(Node.prototype, "getContext", { get() {      // a canvas for the steps alone
        return (this.dataset.mo || "").startsWith("calc") ? () => ({}) : undefined; } });""" + PAGE + """
      const ear = () => at("calc-ear"), names = () => ear().children.map(o => o.textContent), last = () => verbs().filter(v => v.startsWith("inside")).at(-1);
      const beat = async p => { ticks += 1000; pulse({ now: "still", ...p }); if (reply) await ok(); };
      live(D.view); edge(el, "details").click(); at("part-calc").click(); await ok();
      at("calc-line").value = "d1"; at("calc-line").send("change"); await ok(); out.push(last());
      await beat({}); out.push(shown("calc-by"));                                  // no ear
      await beat(D.two); out.push(shown("calc-by"), names(), ear().value);
      ear().value = "b"; ear().send("change"); await ok(); out.push(last());
      await beat(D.none); out.push(ear().value, last());
      return out;""", page=section({**CHAIN, "ears": ears(ear())})[1],
                     view={**CHAIN, "ears": ears(ear())},
                     two={"by_ear": {"d1": "b"}, "heard_by": {"d1": {"": 5, "b": 9}}},
                     none={"by_ear": {}, "heard_by": {"d1": {"": 5}}})
    assert out[0] == 'inside {"key":"d1"}' and out[1:3] == [False, True]
    assert out[3] == ["this box", "the ear in Kitchen (surest now)"] and out[4] == ""
    assert out[5] == 'inside {"key":"d1","ear":"b"}'
    assert out[6:] == ["", 'inside {"key":"d1"}'], "it hears the line no more"
