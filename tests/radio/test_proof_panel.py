# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Wi-Fi alarms on the front panel: what each state of the view looks like, that a case keeps its
place under the finger, and what the keys do. The views are those of tests/radio/proof_views.py,
made with the real sentences."""
from __future__ import annotations

import copy
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from core.config import Config
from core.radio.part_proof import ProofPart
from core.radio.parts import HEADLINE_MAX, Answer
from display import preview, radio_parts
from display.gfx import WIDTH, Canvas, wrap
from display.model import Job, RadioNow, Running
from display.pages import Clock, Layout, Look
from display.radio_parts import RadioSheet
from display.radio_proof import CaseSheet, ProofPanel
from display.widgets import INNER
from tests.display.fakes import MODEL, Rig
from tests.display.test_pages import check, edges
from tests.radio.helpers import Lab
from tests.radio.proof_views import NOW, VIEWS

CLOCK = Clock(datetime.fromtimestamp(NOW, timezone.utc), 5.0)
BOARD = {"open": True, "talking": True, "why": "", "channel": 6, "addition": True}
LONG = "a-very-long-host-name-from-the-address-book.la"
SCANNING = Running("Full audit", "192.0.2.0/24", CLOCK.now - timedelta(minutes=2), began="x")


def model(view, **more):
    return replace(MODEL, radio=RadioNow(True, "", BOARD, {"proof": view}), **more)


def panel():
    return RadioSheet(ProofPanel())


def cases(view):
    """What has a sheet of its own."""
    return [*view.get("incidents", ()), *([view["router"]] if view.get("router") else [])]


def named(sheet, m, clock=CLOCK):
    return [b.name for b in sheet.blocks(m, clock)]


def said(sheet, m, clock=CLOCK):
    """Everything that is written on it, also what has to be scrolled to."""
    sheet.draw(m, clock, 0.0)
    layout = Layout(sheet.blocks(m, clock))
    c = Canvas(WIDTH, layout.height + 1)
    for block, top in layout.spots:
        block.paint(c, (3, top, WIDTH - 3, top + block.height), Look())
    assert not c.problems()
    return " ".join(what[6:-1] for what, _, _ in c.ink if what.startswith("text"))


def walk(sheet, m):
    """Down to the end and up again: nothing leaves its box, no line is cut in half, and every
    row that OK acts on gets the highlight."""
    rows = {b.name for b in sheet.blocks(m, CLOCK) if b.on_ok}
    for way in (1, -1):
        reached = set()
        for _ in range(90):
            for held in (0.0, .5):
                frame = check(sheet.draw(m, CLOCK, held))
            layout = Layout(sheet.blocks(m, CLOCK))
            assert not edges(frame.canvases[1], sheet.view.offset, layout.end(sheet.view.offset))
            reached.add(sheet.view.focus)
            before = (sheet.view.focus, sheet.view.offset)
            layout.move(sheet.view, way)
            if (sheet.view.focus, sheet.view.offset) == before:
                break
        else:
            pytest.fail("the end is never reached")
        assert reached - {""} == rows


# --------------------------------------------------------------------------- #
# how it looks
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name", VIEWS)
def test_every_state_can_be_read_to_its_end(name):
    for more in ({}, {"readonly": True}, {"running": SCANNING}, {"job": Job("scan", 0.0)}):
        walk(panel(), model(VIEWS[name], **more))
    for case in cases(VIEWS[name]):
        walk(CaseSheet(case), model(VIEWS[name]))


@pytest.mark.parametrize("name", VIEWS)
def test_the_headline_fits_its_card_on_the_page_radio(name):
    headline = VIEWS[name]["headline"]
    assert len(headline) <= HEADLINE_MAX
    assert len(wrap(headline, INNER - 9, "text", 10)) <= 2      # what the base has room for
    row, canvas = ProofPanel().row(VIEWS[name], model(VIEWS[name])), Canvas()
    row.paint(canvas, (3, 20, WIDTH - 3, 20 + row.height), Look())
    assert not canvas.problems() and "…" not in "".join(what for what, _, _ in canvas.ink)


def test_no_title_is_cut_short():
    for view in VIEWS.values():
        text = said(panel(), model(view)) + "".join(
            said(CaseSheet(c), model(view)) for c in cases(view)
            if "lan" not in str(c["facts"]))
        assert "…" not in text


def test_the_pictures_of_the_preview_are_sound():
    drawn = [(name, draw) for name, draw in preview.scenes() if name.startswith("radio-proof")]
    assert len(drawn) > 20
    for _name, draw in drawn:
        check(draw())


def test_the_same_view_makes_the_same_picture():
    m = model(VIEWS["several"])
    one, two = (panel().draw(m, CLOCK, 0.0).img.tobytes() for _ in range(2))
    assert one == two


# --------------------------------------------------------------------------- #
# what it says
# --------------------------------------------------------------------------- #
def test_a_quiet_day_is_one_sentence_its_limits_and_one_row():
    view = VIEWS["quiet"]
    names = named(panel(), model(view))
    assert names[:3] == ["headline", "limits", "router"]
    text = said(panel(), model(view))
    assert "slow or careful" in text and "Your devices 25" in text


def test_what_needs_a_look_comes_first_and_is_highlighted():
    view = VIEWS["several"]
    sheet = panel()
    sheet.draw(model(view), CLOCK, 0.0)
    first = view["incidents"][0]
    assert sheet.view.focus == f"case {first['id']}"
    names = named(sheet, model(view))
    assert "headline" not in names
    assert names.index("router") == len(view["incidents"])


def test_an_attack_that_goes_on_counts_its_time_itself():
    view = VIEWS["attack_now"]
    case, sheet = view["incidents"][0], panel()
    assert case["runs"] and case["when"] == ""
    then = datetime.fromtimestamp(case["first"], timezone.utc) + timedelta(seconds=192)
    m = model(view)
    assert "for 3:12" in said(sheet, m, Clock(then))
    assert "for 3:13" in said(sheet, m, Clock(then + timedelta(seconds=1)))
    assert "For 3:12" in said(CaseSheet(case), m, Clock(then))
    assert sheet.moving == 1.0


@pytest.mark.parametrize("name", VIEWS)
def test_the_picture_moves_only_while_something_goes_on(name):
    m = model(VIEWS[name])
    for sheet, running in [(panel(), any(c["runs"] for c in cases(VIEWS[name]))),
                           *((CaseSheet(c), c["runs"]) for c in cases(VIEWS[name]))]:
        sheet.draw(m, CLOCK, 0.0)
        assert sheet.moving == (1.0 if running else 0.0)


def test_a_silent_board_does_not_hide_an_attack():
    view = {**VIEWS["silent"], "incidents": VIEWS["attack_over"]["incidents"], "level": "bad"}
    names = named(panel(), model(view))
    assert names[0] == "why" and names[1].startswith("case ")
    assert view["why"] in said(panel(), model(view))


def test_a_headline_that_is_no_good_news_is_explained_right_below():
    for name in ("which", "starting", "heard_little", "wrong_channel"):
        view = VIEWS[name]
        assert not view["incidents"] and view["why"]
        assert named(panel(), model(view))[:2] == ["headline", "why"], name


def test_the_own_router_without_proof_stands_in_the_place_of_the_headline():
    view = VIEWS["basic"]
    names = named(panel(), model(view))
    assert names[0] == "router" and "headline" not in names
    assert {"scan", "why", "limits"} <= set(names)
    assert "Needs the radio addition" in said(panel(), model(view))


def test_an_access_point_beside_the_router_does_not_say_it_twice_either():
    view = copy.deepcopy(VIEWS["basic"])
    view["router"].update(title="Probably your access point", sheet="Your access point")
    assert named(panel(), model(view))[0] == "router"
    walk(panel(), model(view))
    walk(CaseSheet(view["router"]), model(view))


def test_a_time_below_a_title_breaks_between_its_parts_only():
    for when, lines in (("Wed 02:05, 1 h 12 min", ["Wed 02:05,", "1 h 12 min"]),
                        ("now, since Thu 12:05", ["now, since", "Thu 12:05"]),
                        ("03:12, 4 min", ["03:12, 4 min"])):
        view = copy.deepcopy(VIEWS["attack_over"])
        view["incidents"][0]["when"] = when
        frame = panel().draw(model(view), CLOCK, 0.0)
        written = [what[6:-1] for c in frame.canvases for what, _, _ in c.ink]
        assert set(lines) <= set(written), when


@pytest.mark.parametrize("name", VIEWS)
def test_nobody_is_called_the_sender_and_no_radio_slang_is_used(name):
    m = model(VIEWS[name])
    text = " ".join(said(sheet, m) for sheet in
                    [panel(), *(CaseSheet(c) for c in cases(VIEWS[name]))]).lower()
    for word in ("offender", "deauth", "bssid", "evil twin", "beacon", "rssi", "find it",
                 "all clear", "neighbour"):
        assert word not in text
    if "throws devices" in text or "threw devices" in text:
        assert "in the name of" in text and "sender unknown" in text


def test_only_ten_cases_are_listed_and_the_rest_is_counted():
    case = VIEWS["unclear"]["incidents"][0]
    many = [{**case, "id": 100 + i} for i in range(14)]
    view = {**VIEWS["unclear"], "incidents": many, "more": 3}
    names = named(panel(), model(view))
    assert sum(name.startswith("case ") for name in names) == 10
    assert "7 more in the dashboard" in said(panel(), model(view))


def test_nothing_is_said_about_other_alarms_when_there_were_none():
    view = {**VIEWS["quiet"], "others": {"devices": 0, "networks": 3}, "cleared": []}
    text = said(panel(), model(view))
    assert "Your devices" not in text and "Other networks 3" in text
    view["others"] = {"devices": 0, "networks": 0}
    assert "Other alarms" not in said(panel(), model(view))


# --------------------------------------------------------------------------- #
# one case
# --------------------------------------------------------------------------- #
def test_a_case_says_what_happened_then_what_to_do_then_why():
    view = VIEWS["attack_now"]
    case = view["incidents"][0]
    names = named(CaseSheet(case), model(view))
    assert names[:3] == ["words", "do", "signs"] and names[3].startswith("facts")
    text = said(CaseSheet(case), model(view))
    assert "What to do" in text and case["asks"] in text and "in the name of" in text
    for sign in case["signs"]:
        assert sign["short"] in text


def test_an_unclear_alarm_leads_to_a_scan_and_an_attack_does_not():
    unclear, attack = VIEWS["unclear"], VIEWS["attack_now"]
    assert "scan" in named(CaseSheet(unclear["incidents"][0]), model(unclear))
    assert "scan" not in named(CaseSheet(attack["incidents"][0]), model(attack))


def test_the_sheet_follows_its_case_when_the_verdict_changes():
    before = VIEWS["unclear"]
    case = before["incidents"][0]
    sheet = CaseSheet(case)
    sheet.draw(model(before), CLOCK, 0.0)
    assert sheet.title == "Unclear"
    now = {**VIEWS["attack_over"]["incidents"][0], "id": case["id"]}
    other = {**now, "id": 999, "sheet": "Another"}
    text = said(sheet, model({**before, "incidents": [other, now]}))
    assert sheet.title == "Attack" and "threw devices off" in text


def test_a_case_that_was_cleared_meanwhile_says_so():
    case = VIEWS["attack_over"]["incidents"][0]
    sheet = CaseSheet(case)
    sheet.draw(model(VIEWS["attack_over"]), CLOCK, 0.0)
    assert "not in the list any more" in said(sheet, model(VIEWS["quiet"]))
    assert sheet.title == "Attack" and sheet.moving == 0.0


@pytest.mark.parametrize("name", [LONG, "شبكة المختبر الطويلة جدا جدا جدا", "\U0001F600" * 8,
                                  "No attack seen", "<b>\u202ex\x00\n"])
def test_long_and_hostile_names_stay_inside_the_screen(name):
    view = copy.deepcopy(VIEWS["attack_now"])
    case = view["incidents"][0]
    case["facts"] = [["Since", "14:04"], ["Network", name], ["Most went to", name]]
    case["notes"] = [f"Most went to \"{name}\"."]
    walk(CaseSheet(case), model(view))
    if name == LONG:
        shown = said(CaseSheet(case), model(view)).replace(" ", "")
        assert shown.count(LONG) == 3               # whole, on as many lines as it needs


@pytest.mark.parametrize("scene, title", [("attack", "Attack"), ("twin", "Second Wi-Fi")])
def test_what_the_engine_really_shows_can_be_drawn(tmp_path, scene, title):
    """The views above are prepared. These come from the part itself, in the simulated air."""
    lab = Lab(tmp_path, ProofPart, addition=True)
    lab.run(60)
    lab.air.scene(scene)
    lab.run(30)
    view = lab.view("proof")
    then = Clock(datetime.fromtimestamp(lab.time, timezone.utc))
    assert title in [c["sheet"] for c in view["incidents"]]
    for sheet in [panel(), *(CaseSheet(c) for c in cases(view))]:
        check(sheet.draw(model(view), then, 0.0))
        assert "cannot be shown" not in said(sheet, model(view), then)


# --------------------------------------------------------------------------- #
# odd data
# --------------------------------------------------------------------------- #
def test_the_first_moment_has_the_headline_until_the_rest_is_read():
    """On the page "Radio" the panel reads only these four fields of each feature."""
    short = {k: VIEWS["attack_now"][k] for k in ("state", "why", "headline", "level")}
    sheet = panel()
    assert "Probably an attack" in said(sheet, model(short))
    assert named(sheet, model(short)) == ["headline", "waiting"] and sheet.moving == 4.0


def test_without_an_engine_the_sheet_says_why():
    gone = {"state": "unavailable", "why": "The dashboard is not running.",
            "headline": "Not running", "level": "none", "at": 0.0}
    sheet = panel()
    assert "The dashboard is not running." in said(sheet, model(gone))
    assert sheet.moving == 0.0
    case = VIEWS["attack_now"]["incidents"][0]
    assert "not in the list" in said(CaseSheet(case), model(gone))


@pytest.mark.parametrize("change", [
    {"incidents": [{}]}, {"incidents": 5}, {"incidents": None}, {"router": {"id": 0}},
    {"others": {"devices": "x"}}, {"more": "x"}, {"limits": None, "others": None}])
def test_a_view_of_another_version_costs_no_more_than_the_sheet(change):
    view = {**VIEWS["several"], **change}
    sheet = panel()
    try:
        frame = sheet.draw(model(view), CLOCK, 0.0)
    except Exception as e:  # noqa: BLE001
        pytest.fail(f"the sheet raised {e!r}")
    check(frame)


# --------------------------------------------------------------------------- #
# the keys
# --------------------------------------------------------------------------- #
@pytest.fixture
def rig(tmp_path):
    (tmp_path / "data" / "state").mkdir(parents=True)
    rig = Rig(Config(root=tmp_path)).begin()
    # "for 3:12" is counted by the panel's own clock: let it be that of the views
    rig.app._now = lambda: CLOCK.now + timedelta(seconds=rig.t - 1000.0)
    return rig


@pytest.fixture
def asked(monkeypatch):
    """What the engine was asked; ``asked.answer`` is what it says."""
    class Asked(list):
        answer = Answer(True, "Cleared. What still goes on stays.")
    asked = Asked()

    def ask(config, key, verb, args=None, by="", timeout=8.0):
        asked.append((key, verb, args))
        return asked.answer
    monkeypatch.setattr(radio_parts.client, "ask", ask)
    return asked


def shows(rig, view, **more):
    rig.facts_are(radio=RadioNow(True, "", BOARD, {"proof": view}), **more)


def opened(rig, view, **more):
    shows(rig, view, **more)
    rig.app.open(panel())
    rig.wait(.1)
    return rig.app.overlay


def to(rig, name):
    """DOWN until that row is highlighted."""
    for _ in range(30):
        if rig.app.overlay.view.focus == name:
            return
        rig.tap("down")
    pytest.fail(f"{name} cannot be reached")


def test_the_page_radio_leads_to_the_sheet_and_a_row_to_its_case(rig):
    shows(rig, VIEWS["several"])
    rig.go("radio")
    while rig.app.view().focus != "proof":
        rig.tap("down")
    rig.tap("ok")
    assert rig.app.overlay.title == "Wi-Fi alarms"
    rig.tap("ok")
    case = VIEWS["several"]["incidents"][0]
    assert isinstance(rig.app.overlay, CaseSheet) and rig.app.overlay.title == case["sheet"]
    assert rig.app.sheet.shows == "radio-proof"         # so the data stays four times a second
    rig.tap("left", "left")
    assert rig.overlay == "" and rig.app.page.name == "radio"


def test_the_highlight_stays_on_its_case_when_a_new_one_appears_above(rig):
    view = VIEWS["several"]
    sheet = opened(rig, {**view, "incidents": view["incidents"][1:]})
    second = f"case {view['incidents'][2]['id']}"
    to(rig, second)
    shows(rig, view)
    rig.wait(.3)
    assert sheet.view.focus == second
    rig.tap("ok")
    assert rig.app.overlay.title == view["incidents"][2]["sheet"]


def test_the_list_is_cleared_by_holding_ok_and_the_panel_says_so(rig, asked):
    opened(rig, VIEWS["attack_over"])
    to(rig, "clear")
    rig.tap("ok")
    rig.finish_jobs()
    assert asked == []                                  # a short press is no yes
    rig.down("ok")
    rig.wait(1.6)
    assert "Busy" in said(rig.app.overlay, rig.app.model())
    rig.finish_jobs()
    rig.up("ok")
    assert asked == [("proof", "clear", {})]
    assert rig.overlay == "Message" and rig.app.overlay.good
    assert rig.app.overlay.texts == ["Cleared. What still goes on stays."]


def test_a_refusal_is_shown_too(rig, asked):
    asked.answer = Answer(False, "There is nothing to clear.")
    opened(rig, VIEWS["attack_over"])
    to(rig, "clear")
    rig.down("ok")
    rig.wait(1.6)
    rig.finish_jobs()
    assert rig.overlay == "Message" and not rig.app.overlay.good
    assert rig.app.overlay.texts == ["There is nothing to clear."]


def test_a_case_that_ends_while_ok_is_held_is_not_cleared_unseen(rig, asked):
    view = VIEWS["attack_over"]
    going_on = {**view["incidents"][0], "id": 900, "on": True}
    opened(rig, {**view, "incidents": [going_on, *view["incidents"]]})
    to(rig, "clear")
    rig.down("ok")
    rig.wait(.8)
    shows(rig, {**view, "incidents": [{**going_on, "on": False}, *view["incidents"]]})
    rig.wait(2)
    rig.finish_jobs()
    assert asked == []


def test_a_scan_is_one_press_away_and_asks_for_itself(rig):
    opened(rig, VIEWS["basic"])
    to(rig, "scan")
    rig.tap("ok")
    assert rig.overlay == "SetupSheet" and rig.app.overlay.workflow == "wireless_survey"
    assert not rig.starting


def test_while_a_scan_runs_it_is_said_and_not_offered():
    for m in (model({**VIEWS["basic"], "scanning": True}),
              model(VIEWS["basic"], running=SCANNING)):
        row = next(b for b in panel().blocks(m, CLOCK) if b.name == "scan")
        assert row.on_ok is None and "A scan is running." in said(panel(), m)


@pytest.mark.parametrize("name", VIEWS)
def test_a_read_only_panel_offers_nothing_that_changes_something(name):
    m = model(VIEWS[name], readonly=True)
    sheets = [panel(), *(CaseSheet(c) for c in cases(VIEWS[name]))]
    for blocks in (sheet.blocks(m, CLOCK) for sheet in sheets):
        assert not [b.name for b in blocks if b.hold or b.name == "scan" and b.on_ok]


def test_the_screen_may_go_dark_while_it_is_open():
    assert not panel().awake(model(VIEWS["attack_now"]))


# --- the stick for 5 GHz ------------------------------------------------------------------------
def test_what_is_watched_on_5_ghz_stands_at_the_end_and_only_with_a_stick():
    assert "far" not in named(panel(), model(VIEWS["quiet"]))
    words = "5 GHz is watched too, on channel 36."
    m = model({**VIEWS["attack_now"], "far": {"on": True, "channel": 36, "words": words}})
    assert "far" in named(panel(), m) and words in said(panel(), m)
    walk(panel(), m)
