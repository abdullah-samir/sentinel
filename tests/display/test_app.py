# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the five keys do, with a clock the test moves."""
from __future__ import annotations

import threading
from dataclasses import replace

import pytest

from core.hardware.base import ButtonEvent
from display import actions, app as app_mod, overlays
from display.app import NEWS_S, STOP
from display.keys import KEYS, load_mapping
from display.model import Model, Outcome, Plan, Request, Running
from display.pages import Block, Page
from tests.display.fakes import MODEL, NOW, PINS, SCAN, Rig

QUICK = Request("quick_recon", "Quick scan")


@pytest.fixture
def switched(monkeypatch):
    """The changes that were asked for, instead of making them."""
    calls = []

    def switch(config, which, turn_on, *, readonly=False):
        calls.append((which, turn_on))
        return actions.Answer(True)
    monkeypatch.setattr(actions, "switch", switch)
    return calls


@pytest.fixture(autouse=True)
def planned(monkeypatch):
    """Nobody asks the engine what a scan would do."""
    monkeypatch.setattr(actions, "plan", lambda config, request: Plan(request))


def shown(rig):
    """What is written on the present page."""
    return str([c.ink for c in rig.app.frame(rig.app.model(), rig.t).canvases])


def ask(rig, page="hotspot"):
    """Open the question on a switch page, and take the finger off OK."""
    rig.go(page).tap("ok")
    assert rig.overlay == "Dialog"
    return rig


# --------------------------------------------------------------------------- #
# pages
# --------------------------------------------------------------------------- #
def test_left_and_right_go_round_the_pages(rig):
    names, seen = [p.name for p in rig.app.pages], []
    # the order the owner asked for; the pages for reading follow
    assert names[:5] == ["system", "network", "scan", "hotspot", "provisioning"]
    assert names[5:8] == ["live", "radio", "overview"] and names[-1] == "data"
    for _ in range(len(names) + 1):
        seen.append(rig.app.page.name)
        rig.tap("right")
    assert seen == [*names, "system"]
    rig.tap("left", "left")
    assert rig.app.page.name == "data"


def test_holding_left_goes_to_system_and_a_short_press_does_not(rig):
    rig.go("scan")
    rig.down("left")
    rig.wait(.9)
    rig.up("left")
    rig.wait(2)
    assert rig.app.page.name == rig.beside("scan", -1)
    rig.go("data").down("left")
    rig.wait(1)
    assert rig.app.page.name == "system"
    rig.wait(1.5)                                       # held on: nothing more happens
    assert rig.app.page.name == "system" and rig.panel.restarts == 0


def test_holding_left_on_system_starts_the_screen_again(rig):
    """The way out when a dip in the supply has turned the panel white."""
    rig.down("left")
    rig.wait(1)
    assert rig.app.page.name == "system" and rig.panel.restarts == 1


def test_down_reaches_the_last_row_and_ok_acts_on_it(rig):
    rig.go("system")
    while rig.app.view().focus != "off":
        rig.tap("down")
    rig.tap("ok")
    assert rig.overlay == "Power"


def test_ok_only_acts_on_a_row_that_can_be_seen(rig):
    """At the top of the System page the services are below the edge."""
    rig.tap("ok")
    assert rig.overlay == "Menu"
    rig.tap("left", "down", "ok")
    assert rig.overlay == "SupplySheet"


def test_up_and_down_move_between_the_switch_and_the_join_code(rig):
    rig.go("hotspot").tap("down")
    assert rig.app.view().focus == "code"
    rig.tap("up")
    assert rig.app.view().focus == "switch"
    rig.tap("right", "left")
    assert rig.app.view().focus == "switch"


# --------------------------------------------------------------------------- #
# the question before a switch moves
# --------------------------------------------------------------------------- #
def test_holding_ok_for_a_second_and_a_half_confirms(rig, switched):
    ask(rig).down("ok")
    rig.wait(1.45)
    assert not rig.jobs
    rig.wait(.1)
    assert len(rig.jobs) == 1 and rig.overlay == ""
    rig.finish_job()
    assert switched == [("mgmt", False)]
    rig.wait(3)                                         # still held: it does not go on
    assert switched == [("mgmt", False)] and not rig.jobs


def test_letting_go_early_cancels_the_hold_and_the_bar_starts_again(rig, switched):
    ask(rig)
    for _ in range(4):
        rig.down("ok")
        rig.wait(1.4)
        rig.up("ok")
        rig.wait(.1)
    assert not rig.jobs and rig.overlay == "Dialog"     # 5.6 s in all, never 1.5 at a time


def test_the_press_that_opened_the_question_cannot_answer_it(rig, switched):
    rig.go("hotspot").down("ok")
    assert rig.overlay == "Dialog"
    rig.wait(5)
    assert not rig.jobs and rig.overlay == "Dialog"
    rig.up("ok")
    rig.down("ok")                                      # a new one can
    rig.wait(1.6)
    assert len(rig.jobs) == 1


def test_a_press_from_before_the_question_was_on_the_screen_does_not_count(rig, switched):
    """Drawing takes time: a second press can already wait in the queue."""
    rig.go("hotspot")

    def slow():
        if rig.overlay == "Dialog" and not rig.app.fresh(rig.t):
            rig.t += .05
            rig.pressed_at = rig.t
            rig.buttons.low.add(PINS["ok"])
            rig.app.queue.put(ButtonEvent(PINS["ok"], False, rig.t - .02))
            rig.app.queue.put(ButtonEvent(PINS["ok"], True, rig.t))
            rig.t += .05                                # the picture is complete only now
    rig.panel.on_show = slow
    rig.down("ok")
    rig.panel.on_show = lambda: None
    assert not rig.app.fresh(rig.pressed_at) and rig.app.fresh(rig.t + .01)
    rig.wait(5)
    assert not rig.jobs


def test_a_question_that_never_reached_the_screen_cannot_be_answered(rig, switched):
    rig.go(rig.beside("scan", -1))
    rig.panel.works = False
    rig.tap("ok")
    rig.down("ok")
    rig.wait(3)
    assert not rig.jobs


def test_a_lost_release_does_not_confirm(rig, switched):
    """The button's real level is read at every turn, not only its events."""
    ask(rig).down("ok")
    rig.wait(.5)
    rig.up("ok", lost=True)
    rig.wait(3)
    assert not rig.jobs


@pytest.mark.parametrize("how", ["left", "nobody"])
def test_cancelling(rig, switched, how):
    ask(rig)
    if how == "left":
        rig.tap("left")
    else:
        rig.wait(19)
        assert rig.overlay == "Dialog"
        rig.tap("up")                                   # any press: somebody is there
        rig.wait(19)
        assert rig.overlay == "Dialog"
        rig.wait(1.5)
    assert rig.overlay == "" and rig.app.page.name == "hotspot"
    rig.down("ok")                                      # opens the question anew, no more
    rig.wait(2)
    assert not rig.jobs


def test_other_keys_neither_confirm_nor_cancel(rig, switched):
    ask(rig)
    for key in ("up", "down", "right"):
        rig.down(key)
        rig.wait(2)
        rig.up(key)
    assert rig.overlay == "Dialog" and not rig.jobs


OTHERS = [key for key in KEYS if key != "ok"]


@pytest.mark.parametrize("key", OTHERS)
@pytest.mark.parametrize("after", [.2, .7, 1.2, 1.45])
def test_another_key_during_the_hold_ends_it(rig, switched, key, after):
    """LEFT says cancel, and the others are no yes either, however long OK stays down."""
    ask(rig).down("ok")
    rig.wait(after)
    rig.tap(key)
    assert rig.overlay == ("" if key == "left" else "Dialog")
    rig.wait(4)
    assert not rig.jobs and rig.app.page.name == "hotspot"
    rig.up("ok")
    if key == "left":
        rig.tap("ok")
    rig.down("ok")                                      # a new and undisturbed hold counts
    rig.wait(1.6)
    assert len(rig.jobs) == 1


NEWS = overlays.Message("News", ["Something else has ended."])


@pytest.mark.parametrize("busy", [False, True])
@pytest.mark.parametrize("page, happens, starts", [
    ("hotspot", lambda app: app.open(NEWS), 0), ("hotspot", lambda app: app.close(), 0),
    ("hotspot", lambda app: app.go_home(), 0),
    ("hotspot", lambda app: app.tell(NEWS), 1),         # waits: the question is still there
    ("scan", lambda app: app.tell(NEWS), 0), ("scan", lambda app: app.go_home(), 0)])
def test_a_hold_ends_when_something_else_comes_on_the_screen(rig, switched, page, happens,
                                                             starts, busy):
    """``busy``: the loop gets no time to draw it before the hold is over."""
    (ask if page == "hotspot" else Rig.set_up)(rig).down("ok")
    rig.wait(.7)
    happens(rig.app)
    if busy:
        rig.t += 2
        rig.app.step()
    rig.wait(4)
    rig.finish_jobs() if page == "scan" else None       # it may work out the plan again
    assert len(rig.jobs) == starts and not rig.starting


def test_only_the_open_question_can_be_answered(rig, switched):
    """Whatever calls it: a question that has gone is not asked any more."""
    question = ask(rig).app.overlay
    rig.app.close()
    question._confirmed(rig.app)
    rig.app.open(overlays.Message("News", ["Something else ended."]))
    question._confirmed(rig.app)
    assert not rig.jobs and rig.overlay == "Message"


def test_a_button_that_let_go_for_a_moment_was_not_held(rig, switched):
    """Neither the release nor the new press was reported; the level tells all the same."""
    ask(rig).down("ok")
    rig.wait(.5)
    rig.up("ok", lost=True)
    rig.wait(.2)
    rig.pin(PINS["ok"], True, lost=True)
    rig.wait(4)
    assert not rig.jobs


def test_a_hold_ends_when_the_screen_stops_taking_pictures(rig, switched):
    """The user no longer sees what is asked, nor the bar."""
    ask(rig).down("ok")
    rig.wait(.5)
    rig.panel.works = False
    rig.wait(.2)
    rig.panel.works = True
    rig.wait(5)
    assert not rig.jobs and rig.overlay == "Dialog"
    rig.up("ok")
    rig.down("ok")
    rig.wait(1.6)
    assert len(rig.jobs) == 1


def test_a_white_screen_does_not_stop_the_key_that_starts_it_again(rig):
    rig.panel.works = False
    rig.down("left")
    rig.wait(1)
    assert rig.panel.restarts == 1


def test_a_question_whose_facts_change_is_asked_anew(rig, switched):
    """The network goes while "Turn off?" is open: the answer would now lock the owner out."""
    ask(rig).down("ok")
    rig.wait(1)
    assert not rig.app.overlay.question.warning
    rig.facts_are(online=False, provisioning=replace(MODEL.provisioning, label="NO HOTSPOT"))
    assert "cable" in rig.app.overlay.question.warning
    rig.wait(3)
    assert not rig.jobs and rig.overlay == "Dialog"     # that press was for the other text
    rig.up("ok")
    rig.down("ok")
    rig.wait(1.6)
    assert len(rig.jobs) == 1


def test_a_question_that_somebody_else_has_answered_goes_away(rig, switched):
    """In the dashboard. "Turn off?" must not become "Turn on?" under the finger."""
    ask(rig).down("ok")
    rig.wait(1)
    rig.facts_are(mgmt=replace(MODEL.mgmt, on=False, label="OFF"))
    assert rig.overlay == ""
    rig.wait(3)
    assert not rig.jobs


def test_other_news_does_not_disturb_the_answer(rig, switched):
    ask(rig).down("ok")
    rig.wait(1)
    rig.facts_are(system=replace(MODEL.system, temperature=61.0), scan=None)
    rig.wait(.6)
    assert len(rig.jobs) == 1


def test_the_bar_fills_while_ok_is_held(rig, switched, monkeypatch):
    ask(rig)
    shares = []
    monkeypatch.setattr(overlays.w, "hold_bar",
                        lambda c, box, label, share, colour: shares.append(share))
    rig.down("ok")
    rig.wait(1.4)
    assert len(shares) > 20 and shares == sorted(shares) and shares[0] < .1 < .9 < shares[-1]


# --------------------------------------------------------------------------- #
# buttons that are stuck
# --------------------------------------------------------------------------- #
def test_a_stuck_ok_can_never_confirm(config, switched):
    rig = Rig(config)
    rig.buttons.low.add(PINS["ok"])                     # down from the start
    rig.begin()
    rig.go("hotspot")
    rig.app.ask_switch("mgmt")
    rig.app.step()
    rig.pin(PINS["ok"], True)                           # and it even says so
    rig.wait(15)
    assert not rig.jobs
    assert rig.app.model().stuck == (PINS["ok"],)


def test_ten_seconds_is_no_press_but_a_defect(rig, switched):
    rig.down("up")
    rig.wait(9)
    assert rig.app.model().stuck == ()
    rig.wait(1.1)
    assert rig.app.model().stuck == (PINS["up"],)
    rig.up("up")
    rig.wait(1.1)
    assert rig.app.model().stuck == ()


# --------------------------------------------------------------------------- #
# the idle screen
# --------------------------------------------------------------------------- #
def test_three_minutes_without_a_press_and_the_press_that_wakes(rig, switched):
    rig.go("hotspot")
    rig.wait(179)
    assert not rig.app.asleep
    rig.wait(2)
    assert rig.app.asleep and rig.facts.looked_at[-1] == ("", True)
    rig.down("ok")
    assert not rig.app.asleep and rig.overlay == ""
    rig.wait(5)
    rig.up("ok")
    assert rig.overlay == "" and rig.app.page.name == "hotspot"
    rig.tap("ok")
    assert rig.overlay == "Dialog"


@pytest.mark.parametrize("key", ["left", "right"])
def test_the_waking_press_does_not_turn_the_page_either(rig, key):
    rig.go("scan")
    rig.wait(181)
    rig.down(key)
    rig.wait(3)
    assert rig.app.page.name == "scan" and rig.panel.restarts == 0


def test_the_idle_screen_changes_once_a_minute(rig):
    rig.wait(181)
    count = len(rig.panel.pictures)
    rig.wait(600)
    assert 9 <= len(rig.panel.pictures) - count <= 11


# --------------------------------------------------------------------------- #
# the button set-up
# --------------------------------------------------------------------------- #
@pytest.fixture
def new(config):
    """A panel that has never been set up."""
    return Rig(config, mapped=False).begin()


def hit(rig, *pins):
    for pin in pins:
        rig.pin(pin, True)
        rig.wait(.1)
        rig.pin(pin, False)
        rig.wait(.1)


def test_the_first_press_starts_the_set_up_and_five_more_end_it(new):
    assert new.app.model().needs_setup and new.app.page.name == "system"
    hit(new, 19)
    assert new.overlay == "Setup" and new.app.overlay.found == {}
    hit(new, *(PINS[key] for key in KEYS))
    assert new.app.overlay.found == PINS and new.app.overlay.wanted == ""
    assert load_mapping(new.config) is None             # not before it was tried and confirmed
    new.pin(PINS["ok"], True)
    new.wait(1.6)
    assert load_mapping(new.config) == PINS
    assert new.overlay == "" and new.app.page.name == "system"
    new.pin(PINS["ok"], False)
    new.go("hotspot")                                   # and the keys work at once
    assert not new.app.model().needs_setup


def test_the_same_button_twice_is_refused(new):
    hit(new, 5, 5)
    assert new.app.overlay.found == {"left": 5}
    hit(new, 5, 5)
    assert new.app.overlay.found == {"left": 5} and new.app.overlay.refused == "left"
    hit(new, 6)
    assert new.app.overlay.found == {"left": 5, "right": 6} and not new.app.overlay.refused


def test_a_set_up_left_alone_saves_nothing(new):
    hit(new, 19, 5, 6)
    new.wait(58)
    assert new.overlay == "Setup"
    new.wait(3)
    assert new.overlay == "" and new.app.page.name == "system"
    assert load_mapping(new.config) is None and new.app.model().needs_setup


def test_after_a_set_up_that_was_left_any_button_turns_the_pages(new):
    """One dead or stuck button, and the set-up can never be finished. The panel is still of
    use: every button shows the next page, and holding one starts the set-up again."""
    hit(new, 19)
    new.wait(61)
    assert new.overlay == "" and new.app.model().setup_left
    seen = []
    for pin in (5, 6, 13, 21, 19):
        hit(new, pin)
        seen.append(new.app.page.name)
    names = [p.name for p in new.app.pages]
    assert seen == [*names, *names][1:6] and new.overlay == ""
    new.pin(6, True)
    new.wait(1.1)
    assert new.overlay == "Setup" and new.app.overlay.found == {}
    new.pin(6, False)                                   # the press that started it is no answer
    hit(new, *(PINS[key] for key in KEYS))
    new.pin(PINS["ok"], True)
    new.wait(1.6)
    assert load_mapping(new.config) == PINS and not new.app.model().needs_setup
    new.pin(PINS["ok"], False)
    here = new.app.page.name
    new.tap("left")
    assert new.app.page.name == new.beside(here, -1)    # and now each key does its own


def test_turning_the_pages_without_a_set_up_changes_nothing(new, switched):
    """OK is among the buttons that nobody knows yet: none of them may act on a row."""
    hit(new, 19)
    new.wait(61)
    for pin in (19, 5, 6, 13, 21) * 3:
        new.pin(pin, True)
        new.wait(.9)
        new.pin(pin, False)
        new.wait(.1)
        assert new.overlay == ""
    assert not new.jobs


def test_a_button_that_is_stuck_during_the_set_up_is_named_on_the_screen(config):
    new = Rig(config, mapped=False)
    new.buttons.low.add(PINS["ok"])
    new.begin()
    hit(new, 5, *(PINS[key] for key in KEYS if key != "ok"))
    assert new.app.overlay.wanted == "ok"

    def written(frame):
        return str([what for canvas in frame.canvases for what, _, _ in canvas.ink])
    text = written(new.app.frame(new.app.model(), new.t))
    assert "GPIO19 is stuck" in text and "without a press" not in text
    new.wait(61)                                        # nobody can finish it: back to System
    assert new.overlay == "" and new.app.page.name == "system"
    assert "GPIO19 is stuck" in written(new.app.frame(new.app.model(), new.t))
    new.pin(PINS["ok"], False)
    new.wait(2)
    assert "stuck" not in written(new.app.frame(new.app.model(), new.t))


def test_the_try_out_can_start_again_and_a_short_ok_saves_nothing(new):
    hit(new, 5, *(PINS[key] for key in KEYS))
    hit(new, PINS["up"])
    assert new.app.overlay.lit == "up"
    hit(new, PINS["ok"])
    assert load_mapping(new.config) is None and new.overlay == "Setup"
    new.pin(PINS["left"], True)
    new.wait(1.1)
    assert new.app.overlay.found == {}
    new.pin(PINS["left"], False)
    hit(new, PINS["left"])
    assert new.app.overlay.found == {"left": PINS["left"]}


def test_a_set_up_that_cannot_be_saved_says_so_and_stays(new, monkeypatch):
    monkeypatch.setattr(app_mod, "save_mapping", lambda config, mapping: False)
    hit(new, 5, *(PINS[key] for key in KEYS))
    new.pin(PINS["ok"], True)
    new.wait(1.6)
    assert new.overlay == "Setup" and new.app.overlay.failed


def test_it_can_be_done_again_and_the_old_keys_work_until_it_is_saved(rig):
    other = dict(zip(KEYS, (5, 6, 13, 19, 21)))
    rig.app.start_setup()
    rig.wait(.1)
    hit(rig, *(other[key] for key in KEYS))
    assert load_mapping(rig.config) == PINS
    rig.pin(other["ok"], True)
    rig.wait(1.6)
    assert load_mapping(rig.config) == other == rig.app.mapping


# --------------------------------------------------------------------------- #
# jobs, messages, the join code
# --------------------------------------------------------------------------- #
def test_while_a_change_runs_no_other_can_start(rig, switched):
    ask(rig).down("ok")
    rig.wait(1.6)
    rig.up("ok")
    assert rig.app.model().job.what == "mgmt"
    rig.tap("ok")
    assert rig.overlay == ""
    rig.go("provisioning").tap("ok")
    assert rig.overlay == "" and len(rig.jobs) == 1
    rig.app.start(QUICK)
    assert len(rig.jobs) == 1
    rig.finish_job()
    assert rig.app.model().job is None and rig.facts.refreshed == [
        ("switches", "status", "clients")]
    rig.tap("ok")
    assert rig.overlay == "Dialog"


def test_the_page_never_assumes_that_a_change_worked(rig, switched):
    """It shows what the facts say, whatever the answer was."""
    ask(rig).down("ok")
    rig.wait(1.6)
    rig.finish_job()
    assert rig.app.model().mgmt.on is True              # the facts still say on
    rig.facts_are(mgmt=replace(MODEL.mgmt, on=False, label="OFF", level="off"))
    assert rig.app.model().mgmt.on is False and rig.app.model().slide[0] == "mgmt"


def test_a_refusal_is_shown_until_somebody_closes_it(rig, monkeypatch):
    monkeypatch.setattr(actions, "switch", lambda *a, **k: actions.Answer(False, ("Because.",)))
    ask(rig).down("ok")
    rig.wait(1.6)
    rig.up("ok")
    rig.finish_job()
    message = rig.app.overlay
    assert rig.overlay == "Message" and message.texts == ["Because."]
    rig.wait(400)                                       # nobody is there
    assert rig.app.asleep and rig.app.overlay is message
    rig.tap("ok")                                       # wakes
    assert rig.app.overlay is message
    rig.tap("ok")
    assert rig.overlay == ""


def test_a_message_waits_until_the_join_code_is_closed(rig, monkeypatch):
    monkeypatch.setattr(actions, "switch", lambda *a, **k: actions.Answer(False, ("Because.",)))
    rig.app.do_switch("mgmt", False)
    rig.app.open(overlays.Code(actions.JoinCode("Lab", ((True, False), (False, True))), "mgmt"))
    rig.finish_job()
    assert rig.overlay == "Code"
    rig.wait(.1)                                        # it is on the screen before the press
    rig.tap("up")
    assert rig.overlay == "Message"


def test_a_job_that_breaks_ends_all_the_same(rig, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("unexpected")
    monkeypatch.setattr(actions, "switch", broken)
    rig.app.do_switch("mgmt", False)
    with pytest.raises(RuntimeError):
        rig.finish_job()
    rig.app.step()
    assert rig.app.job is None and rig.overlay == "Message"


@pytest.mark.parametrize("key", KEYS)
def test_any_key_closes_the_join_code_and_does_nothing_else(rig, monkeypatch, key):
    code = actions.JoinCode("Lab", ((True, False), (False, True)))
    monkeypatch.setattr(actions, "join_code", lambda config, which: code)
    rig.go("hotspot").tap("down", "ok")
    assert rig.overlay == "Code"
    rig.tap(key)
    assert rig.overlay == "" and rig.app.page.name == "hotspot"


def test_the_second_half_of_a_double_press_closes_nothing(rig, monkeypatch):
    """Else a reason why not, or the code, would only flash up."""
    code = actions.JoinCode("Lab", ((True, False), (False, True)))
    monkeypatch.setattr(actions, "join_code", lambda config, which: code)
    rig.go("hotspot").tap("down")
    rig.twice("ok")
    assert rig.overlay == "Code"
    rig.tap("ok")
    assert rig.overlay == ""

    def none(config, which):
        raise actions.NoCode("There is a reason.")
    monkeypatch.setattr(actions, "join_code", none)
    rig.twice("ok")
    assert rig.overlay == "Message"
    rig.tap("ok")
    assert rig.overlay == ""
    rig.facts_are(mgmt=replace(MODEL.mgmt, on=False, label="OFF", password_set=False))
    rig.wait(.1)
    rig.twice("ok")
    assert rig.overlay == "Dialog" and rig.app.overlay.question.blocked
    rig.tap("ok")
    assert rig.overlay == ""


def test_the_set_up_counts_a_press_only_for_the_key_it_was_asking_for(config):
    """A double press starts the set-up and is not LEFT as well; nor is it LEFT and then an
    answer to the next question."""
    rig = Rig(config, mapped=False).begin()
    rig.twice("left")
    assert rig.overlay == "Setup" and rig.app.overlay.found == {}
    rig.twice("left")
    assert rig.app.overlay.found == {"left": PINS["left"]} and rig.app.overlay.refused == ""


def test_the_join_code_goes_when_the_hotspot_is_switched_off(rig, monkeypatch):
    code = actions.JoinCode("Lab", ((True, False), (False, True)))
    monkeypatch.setattr(actions, "join_code", lambda config, which: code)
    rig.go("hotspot").tap("down", "ok")
    rig.facts_are(address="192.0.2.99")
    assert rig.overlay == "Code"
    rig.facts_are(mgmt=replace(MODEL.mgmt, on=False, label="OFF"))
    assert rig.overlay == ""


def test_the_reason_why_there_is_no_code_is_shown(rig, monkeypatch):
    def none(config, which):
        raise actions.NoCode("Because.", "Do this.")
    monkeypatch.setattr(actions, "join_code", none)
    rig.go("hotspot").tap("down", "ok")
    assert rig.overlay == "Message" and rig.app.overlay.texts == ["Because.", "Do this."]


def test_the_join_code_goes_away_after_a_minute(rig, monkeypatch):
    code = actions.JoinCode("Lab", ((True, False), (False, True)))
    monkeypatch.setattr(actions, "join_code", lambda config, which: code)
    rig.go("hotspot").tap("down", "ok")
    rig.wait(59)
    assert rig.overlay == "Code"
    rig.wait(2)
    assert rig.overlay == ""


# --------------------------------------------------------------------------- #
# a scan
# --------------------------------------------------------------------------- #
def test_a_scan_starts_only_after_a_long_press(rig, monkeypatch):
    monkeypatch.setattr(actions, "scan", lambda *a: Outcome(True, "Finished."))
    rig.set_up().down("ok")
    rig.wait(1.4)
    rig.up("ok")
    assert not rig.jobs and rig.overlay == "SetupSheet"
    rig.down("ok")
    rig.wait(1.6)
    rig.up("ok")
    assert len(rig.jobs) == 1 and rig.app.model().job.what == "scan"
    assert (rig.app.page.name, rig.overlay) == ("scan", "")     # it shows how it goes
    rig.finish_job()
    assert rig.app.model().outcome.text == "Finished." and rig.app.model().job is None
    rig.wait(app_mod.OUTCOME_S + 1)
    assert rig.app.model().outcome is None


@pytest.mark.parametrize("key", OTHERS)
@pytest.mark.parametrize("after", [.2, .7, 1.2, 1.45])
def test_no_scan_starts_after_another_key(rig, key, after):
    """It started on whatever LEFT had led to."""
    rig.set_up().down("ok")
    rig.wait(after)
    rig.tap(key)
    rig.wait(4)
    assert not rig.starting and rig.app.page.name == "scan"
    assert rig.overlay == ("" if key == "left" else "SetupSheet")


def test_a_row_that_was_never_on_the_screen_cannot_be_held(rig):
    rig.go("scan")
    rig.panel.works = False
    rig.set_up().down("ok")
    rig.wait(2)
    rig.up("ok")
    rig.tap("ok")
    assert rig.overlay == "SetupSheet" and not rig.starting
    rig.down("ok")
    rig.wait(.2)
    rig.panel.works = True                              # it appears under the finger: too late
    rig.wait(4)
    assert not rig.starting
    rig.up("ok")
    rig.down("ok")
    rig.wait(1.6)
    assert rig.starting


def test_a_press_from_before_the_sheet_was_on_the_screen_starts_no_scan(rig):
    """Drawing takes time: OK twice in one move, the second time before the sheet has
    appeared, and then held."""
    rig.go("scan")

    def slow():
        rig.panel.on_show = lambda: None
        rig.t += .05
        rig.app.queue.put(ButtonEvent(PINS["ok"], False, rig.t - .02))
        rig.app.queue.put(ButtonEvent(PINS["ok"], True, rig.t))
        rig.t += .05                                    # the picture is complete only now
    rig.panel.on_show = slow
    rig.down("ok")
    rig.wait(4)
    assert rig.overlay == "SetupSheet" and not rig.starting


def test_the_row_must_still_be_there_when_the_hold_is_done(rig, monkeypatch):
    """Somebody starts a scan in the dashboard while OK is held on "Start"."""
    asked = []
    monkeypatch.setattr(app_mod.App, "start", lambda *a: asked.append(1))
    rig.set_up().down("ok")
    rig.wait(.7)
    rig.facts_are(running=Running("Full audit", "192.0.2.0/24", None))
    rig.wait(2)
    assert not asked


@pytest.fixture
def scanned(monkeypatch):
    """The networks for which a scan was started."""
    scanned = []
    monkeypatch.setattr(actions, "scan", lambda config, request: (
        scanned.append(request.target), Outcome(True, "Finished."))[1])
    return scanned


def test_the_network_that_the_page_names_is_the_one_that_is_scanned(rig, scanned):
    """Not one that the command line would work out again a moment later. So without a name
    there is no start."""
    for target in ("192.0.2.0/24", "198.51.100.0/24", ""):
        rig.facts_are(target=target)
        rig.set_up().down("ok")
        rig.wait(1.6)
        rig.up("ok")
        rig.finish_jobs()
    assert scanned == ["192.0.2.0/24", "198.51.100.0/24"]


@pytest.mark.parametrize("told", [True, False])
def test_a_hold_that_began_for_one_network_scans_no_other(rig, scanned, told):
    """Somebody plugs the Pi in elsewhere meanwhile. ``told``: the loop has heard of it.
    When it has not, the news comes after the last picture, just before the hold is done."""
    rig.facts_are(target="192.0.2.0/24")
    rig.set_up().down("ok")
    rig.wait(1.4)
    if told:
        rig.facts_are(target="198.51.100.0/24")
        assert rig.app._hold is None                    # the bar goes with the old name
    else:
        rig.facts.value = replace(rig.facts.value, target="198.51.100.0/24")
        rig.t += .2
        rig.app.step()
    rig.wait(4)
    assert not rig.starting
    rig.up("ok")
    rig.down("ok")
    rig.wait(1.6)
    rig.finish_jobs()
    assert scanned == ["198.51.100.0/24"]


def test_a_press_that_was_meant_for_the_network_before_does_not_count(rig, scanned):
    """The new name is known to the panel, but the picture still shows the old one."""
    rig.facts_are(target="192.0.2.0/24")
    rig.set_up()

    def slow():
        rig.panel.on_show = lambda: None
        rig.t += .05
        rig.buttons.low.add(PINS["ok"])
        rig.app.queue.put(ButtonEvent(PINS["ok"], True, rig.t))
        rig.t += .05
    rig.panel.on_show = slow
    rig.facts_are(target="198.51.100.0/24")
    rig.wait(4)
    assert not rig.starting


def test_the_facts_can_be_newer_than_the_picture(rig, scanned):
    """The press comes between the two: it was meant for what the picture says."""
    rig.facts_are(target="192.0.2.0/24")
    rig.set_up()
    rig.facts.value = replace(rig.facts.value, target="198.51.100.0/24")
    rig.down("ok")
    rig.wait(4)
    assert not rig.starting


@pytest.mark.parametrize("ran", [0, .5, 1.4])
def test_a_busy_pi_does_not_make_ok_mean_another_network(rig, scanned, ran):
    """The loop gets no time from ``ran`` seconds after the press until the hold is over, so
    no picture comes in between. What the facts say by then was never on the screen."""
    rig.facts_are(target="192.0.2.0/24")
    rig.set_up()
    rig.buttons.low.add(PINS["ok"])
    rig.app.queue.put(ButtonEvent(PINS["ok"], True, rig.t))
    if ran:
        rig.wait(ran)
        assert rig.app._hold is not None
    rig.facts.value = replace(rig.facts.value, target="198.51.100.0/24")
    rig.t += 2
    rig.app.step()
    rig.wait(4)
    assert not rig.starting


@pytest.mark.parametrize("page, moves, shows", [
    ("before scan", [("right", True), ("ok", True)], ("scan", "SetupSheet")),   # only opens it
    ("scan", [("ok", True), ("ok", False), ("ok", True)], ("scan", "SetupSheet")),
    ("hotspot", [("ok", True), ("ok", False), ("ok", True)], ("hotspot", "Dialog"))])
def test_a_busy_pi_does_not_count_what_was_never_on_the_screen(rig, page, moves, shows):
    """Quick fingers, and a loop that hears of them only when the hold is over."""
    rig.go(rig.beside("scan", -1) if page == "before scan" else page)
    for key, down in moves:
        rig.t += .05
        (rig.buttons.low.add if down else rig.buttons.low.discard)(PINS[key])
        rig.app.queue.put(ButtonEvent(PINS[key], down, rig.t))
    rig.t += 2
    rig.app.step()
    assert (rig.app.page.name, rig.overlay) == shows
    rig.wait(4)
    assert rig.app.job is None


def test_a_row_that_is_not_highlighted_yet_cannot_be_held(config):
    """DOWN and OK in one move, on a page with two rows that can be held."""
    done = []

    class Two(Page):
        name, title = "two", "Two"

        def blocks(self, m, clock):
            return [Block(n, 20, lambda c, box, look: None, hold=True, ok="go",
                          on_ok=lambda app, n=n: done.append(n)) for n in ("first", "second")]
    rig = Rig(config, pages=[Two()]).begin()

    def slow():
        rig.panel.on_show = lambda: None
        rig.t += .05
        rig.buttons.low.add(PINS["ok"])
        rig.app.queue.put(ButtonEvent(PINS["ok"], True, rig.t))
        rig.t += .05
    rig.panel.on_show = slow
    rig.tap("down")
    rig.wait(4)
    assert done == []
    rig.up("ok")
    rig.down("ok")
    rig.wait(1.6)
    assert done == ["second"]


def test_while_the_panel_is_busy_holding_ok_on_the_scan_row_shows_no_bar(rig):
    """A bar that fills promises something."""
    rig.set_up()
    rig.app.do_switch("mgmt", False)
    rig.wait(.1)
    rig.down("ok")
    rig.wait(.7)
    assert rig.app._hold is None and "Busy: Hotspot" in shown(rig)
    rig.wait(4)
    assert rig.app.job.what == "mgmt"                   # the switch, and no scan


CUT = replace(SCAN, status="stopped", reason="Stopped early: the disk is nearly full.")


@pytest.mark.parametrize("before, after, said", [
    (SCAN, CUT, None),                                  # the new record says it all
    (SCAN, replace(SCAN, title="Newer"), "The scan was stopped."),
    (SCAN, SCAN, "The scan was stopped."),              # killed: it left no record ...
    (CUT, CUT, "The scan was stopped."),                # ... and the old one's reason is old
    (None, None, "The scan was stopped."), (CUT, None, "The scan was stopped.")])
def test_what_the_record_tells_the_panel_does_not_tell_again(config, monkeypatch, before, after,
                                                             said):
    monkeypatch.setattr(actions, "scan",
                        lambda *a: Outcome(False, "The scan was stopped."))
    rig = Rig(config, replace(MODEL, scan=before)).begin()
    rig.app.start(QUICK)
    rig.facts.on_refresh = lambda: setattr(rig.facts, "value",
                                           replace(rig.facts.value, scan=after))
    rig.finish_job()
    assert (rig.app.outcome and rig.app.outcome.text) == said and rig.app.job is None


@pytest.mark.parametrize("after, said", [(replace(SCAN, at=NOW), None), (SCAN, "Finished.")])
def test_finished_is_only_said_when_the_result_does_not_show_it(rig, monkeypatch, after, said):
    monkeypatch.setattr(actions, "scan", lambda *a: Outcome(True, "Finished."))
    rig.app.start(QUICK)
    rig.facts.on_refresh = lambda: setattr(rig.facts, "value",
                                           replace(rig.facts.value, scan=after))
    rig.finish_job()
    assert (rig.app.outcome and rig.app.outcome.text) == said


def test_a_message_goes_when_the_next_scan_has_ended(rig, monkeypatch):
    monkeypatch.setattr(actions, "scan", lambda *a: Outcome(False, "Another one ran."))
    rig.app.start(QUICK)
    rig.finish_job()
    rig.facts_are(running=Running("Full audit", "", None))
    rig.facts_are(address="192.0.2.99")
    assert rig.app.model().outcome.text == "Another one ran."
    rig.facts_are(running=None, scan=replace(SCAN, title="Full audit"))
    assert rig.app.model().outcome is None


def test_no_scan_is_offered_while_one_runs(rig):
    rig.facts_are(running=Running("Full audit", "192.0.2.0/24", None, stopping=True))
    rig.go("scan").down("ok")
    rig.wait(2)
    rig.app.start(QUICK)
    assert not rig.jobs


FULL = Running("Full audit", "192.0.2.0/24", NOW, began="2026-03-14T14:07:00Z")


@pytest.fixture
def ended(monkeypatch):
    """The scans that were asked to stop, by the time they began at."""
    ended = []
    monkeypatch.setattr(actions, "stop_scan", lambda config, began: ended.append(began) or True)
    return ended


def test_the_running_scan_is_asked_to_stop_after_a_long_press(rig, ended):
    """Whoever started it."""
    rig.facts_are(running=FULL)
    rig.go("scan").down("ok")
    rig.wait(1.4)
    rig.up("ok")
    assert not rig.jobs
    rig.down("ok")
    rig.wait(1.6)
    rig.up("ok")
    assert len(rig.jobs) == 1 and "Stopping" in shown(rig) and "Stop scan" not in shown(rig)
    rig.facts.on_refresh = lambda: setattr(rig.facts, "value", replace(
        rig.facts.value, running=replace(FULL, stopping=True)))
    rig.finish_job()
    assert ended == [FULL.began] and rig.facts.refreshed == [("scan",)]
    assert "Stopping" in shown(rig) and rig.overlay == "" and rig.app.job is None
    rig.down("ok")                                      # asking once is enough
    rig.wait(4)
    assert not rig.jobs


@pytest.mark.parametrize("key", OTHERS)
def test_no_scan_is_stopped_after_another_key(rig, ended, key):
    rig.facts_are(running=FULL)
    rig.go("scan").down("ok")
    rig.wait(.7)
    rig.tap(key)
    rig.wait(4)
    assert not rig.jobs and not ended


@pytest.mark.parametrize("told", [True, False])
def test_a_hold_that_began_for_one_scan_stops_no_other(rig, ended, told):
    """The scan ends by itself meanwhile, and the next one begins."""
    rig.facts_are(running=FULL)
    rig.go("scan").down("ok")
    rig.wait(1.4)
    after = replace(FULL, title="Quick scan", began="2026-03-14T14:09:00Z")
    if told:
        rig.facts_are(running=after)
    else:
        rig.facts.value = replace(rig.facts.value, running=after)
        rig.t += .2
        rig.app.step()
    rig.wait(4)
    assert not rig.jobs and not ended


def test_the_hold_that_started_a_scan_does_not_stop_it_again(rig, scanned, ended):
    """The row appears under the finger."""
    rig.set_up().down("ok")
    rig.wait(1.6)
    assert rig.app.job.what == "scan"
    rig.facts_are(running=FULL)
    assert "Stop scan" in shown(rig)
    rig.wait(4)
    assert len(rig.jobs) == 1 and not ended


@pytest.mark.parametrize("still, said", [(FULL, "Message"), (None, ""),
                                         (replace(FULL, began="later"), "")])
def test_a_scan_that_could_not_be_asked_is_named_unless_it_is_over(rig, monkeypatch, still, said):
    monkeypatch.setattr(actions, "stop_scan", lambda config, began: False)
    rig.facts_are(running=FULL)
    rig.app.stop_scan(FULL.began)
    rig.facts.on_refresh = lambda: setattr(rig.facts, "value",
                                           replace(rig.facts.value, running=still))
    rig.finish_job()
    assert rig.overlay == said and rig.app.job is None


def test_the_word_starting_goes_when_the_scan_shows_itself(rig, monkeypatch):
    rig.app.start(QUICK)
    assert rig.app.model().job.what == "scan"
    rig.facts_are(running=Running("Quick recon", "192.0.2.0/24", None))
    assert rig.app.model().job is None


def test_a_read_only_panel_starts_and_switches_nothing(config, switched):
    rig = Rig(config, readonly=True).begin()
    ask(rig).down("ok")                                 # says why not; a key closes it
    rig.wait(2)
    rig.up("ok")
    assert rig.overlay == "" and not rig.jobs
    rig.go("scan").down("ok")
    rig.wait(2)
    rig.app.start(QUICK)
    rig.app.do_switch("mgmt", False)
    rig.facts_are(running=FULL)
    assert "Stop scan" not in shown(rig)
    rig.app.stop_scan(FULL.began)
    assert not rig.jobs and not switched


# --------------------------------------------------------------------------- #
# things that go wrong
# --------------------------------------------------------------------------- #
class Bad(Page):
    name, title, order = "bad", "Bad", 1

    def blocks(self, m, clock):
        raise KeyError("hosts")


def test_a_page_that_breaks_costs_only_itself_and_one_log_entry(config, caplog):
    rig = Rig(config, pages=[Bad(), *app_mod.discover()]).begin()
    good = overlays.broken("Bad", (0, len(rig.app.pages))).img
    assert rig.panel.pictures[-1].tobytes() == good.tobytes()
    rig.tap("ok", "down", "up")
    rig.wait(300)
    rig.tap("up", "up")
    rig.go("hotspot").tap("ok")
    assert rig.overlay == "Dialog"
    assert [r.message for r in caplog.records if "page bad" in r.message] == [
        "the page bad failed: KeyError (logged once)"]


def test_an_overlay_that_breaks_is_closed(rig, monkeypatch, caplog):
    rig.go("hotspot")
    monkeypatch.setattr(overlays.Dialog, "draw", lambda *a: 1 / 0)
    rig.tap("ok")
    assert rig.overlay == "" and "ZeroDivisionError" in caplog.text
    rig.tap("right")
    assert rig.app.page.name == rig.beside("hotspot")


def test_a_page_whose_data_cannot_be_read_says_so(rig):
    rig.go("scan")
    rig.facts_are(failed=("scan",))
    assert rig.panel.pictures[-1].tobytes() == overlays.broken(
        "Scan", (rig.app.at, len(rig.app.pages))).img.tobytes()
    rig.down("ok")
    rig.wait(2)
    assert not rig.jobs
    rig.up("ok")
    rig.tap("right")
    assert rig.app.page.name == rig.beside("scan")


def test_without_a_button_driver_the_pages_are_still_shown(config):
    rig = Rig(config, buttons=False, mapped=False).begin()
    rig.wait(400)
    assert rig.app.asleep and not rig.app.model().needs_setup and rig.panel.pictures


def test_the_first_picture_waits_for_data_but_not_for_ever(config):
    rig = Rig(config, Model()).begin()
    rig.tap("right")
    assert rig.app.page.name == "system"                  # nothing to press on yet
    rig.facts_are(ready=True)
    rig.tap("right")
    assert rig.app.page.name == rig.beside("system")
    rig = Rig(config, Model()).begin()
    rig.wait(11)
    rig.tap("right")
    assert rig.app.page.name == rig.beside("system")


def test_an_idle_page_is_drawn_once_a_minute(rig):
    """What keeps the load down: no picture and no turn of the loop without a reason."""
    rig.go("scan")
    drawn, turns, step = len(rig.panel.pictures), [], rig.app.step
    rig.app.step = lambda: turns.append(1) or step()
    rig.wait(120)
    assert len(rig.panel.pictures) - drawn <= 3 and len(turns) <= 8


# --------------------------------------------------------------------------- #
# the real loop
# --------------------------------------------------------------------------- #
def test_new_data_brings_ten_pictures_a_second_at_most_and_a_key_waits_for_none(rig):
    rig.wait(5)
    shown = len(rig.panel.pictures)
    for i in range(100):                                        # fifty times a second
        rig.facts.value = replace(rig.facts.value, name=str(i))
        rig.app.news()
        rig.wait(.02)
    assert 18 <= len(rig.panel.pictures) - shown <= 20
    rig.wait(NEWS_S)
    rig.app.news()
    rig.app.step()
    shown = len(rig.panel.pictures)
    rig.app.news()
    assert 0 < rig.app.step() <= NEWS_S + 1e-6 and len(rig.panel.pictures) == shown
    rig.down("right")                                           # in the middle of that time
    assert len(rig.panel.pictures) == shown + 1
    rig.up("right")


def test_news_while_the_idle_screen_is_up_let_the_loop_sleep(rig):
    rig.wait(300)
    assert rig.app.asleep
    rig.app.news()
    assert rig.app.step() > 1 and not rig.app._new


def test_the_loop_sleeps_wakes_for_a_press_and_ends(config):
    rig = Rig(config)                                   # the wall clock stands at a full minute
    real = app_mod.App(config, rig.panel, rig.buttons, rig.facts, now=lambda: NOW)
    waited, get = [], real.queue.get

    class Queue:
        """The real queue, noting how long the loop was ready to sleep."""
        put, empty = real.queue.put, real.queue.empty

        @staticmethod
        def get(timeout=None):
            waited.append(timeout)
            return get(timeout=timeout)
    real.queue = Queue()
    thread = threading.Thread(target=real.run)
    thread.start()
    real.queue.put(ButtonEvent(PINS["right"], True, app_mod.time.monotonic()))
    real.queue.put(STOP)
    thread.join(5)
    assert not thread.is_alive() and real.page is real.pages[1]
    assert waited and max(w for w in waited if w) > .5
