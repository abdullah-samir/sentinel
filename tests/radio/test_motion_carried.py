# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What stays when the board restarts, the radar is off, the power goes, the box is in another network or in another
room, and what comes back with it: the promise of the house view, cell by cell, by the whole radar with the simulated
board. The home and all strengths are invented (``simstands.py``); a minute of measuring is six seconds here."""
import json
from types import SimpleNamespace

import pytest

from core.radio import files, motion_do_stands, motion_math, motion_stands, motion_words as words, room_book
from core.radio.motion_place import PLACE, WISH
from core.radio.motion_run import TAUGHT
from core.radio.motion_stands import FILE as STANDS
from tests.radio.simstands import HOME, HOME_2, LATE, MINUTE, OFFICE, SOON, SPOTS, Carried, quick

KNOWN = MINUTE + 6                         # by then the strengths are known, and it has looked once more
MOVED = MINUTE + 9                         # by then it knows that it was carried
AWHILE = 3 * MINUTE                        # it has stood there for a while: what is usual is what is there


@pytest.fixture
def make(tmp_path, monkeypatch):
    quick(monkeypatch)

    def make(**how):
        box = Carried(tmp_path, **how)
        for other in ("home", "draft", "walk", "plan"):    # what the other parts would like to know first
            box.part.kept.put_away(other)
        return box
    return make


@pytest.fixture
def box(make):
    """Somebody has said and taught everything that belongs to a place."""
    box = make().learns()
    box.learned = box.has()
    assert box.learned == {
        "room": "Study", "angles": {box.macs[0].lower(): 90.0}, "hand": {box.macs[-1].lower(): (.5, .5)}, "north": 12.0,
        "faces": False, "walk": "w1a2b3c", "tests": {"alone": (9, 10)}, "taught": True, "beside": True}
    return box


def whole(box):
    """All of it is there, counts, and is on the card."""
    kept = {s["id"]: s for s in box.card(STANDS)["list"]}[box.stand.id]
    lessons = box.card(TAUGHT) if box.part.teacher.taught else None
    return box.has() == box.learned and kept["walk"] == "w1a2b3c" and kept["room"] == "Study" \
        and kept["tests"] == {"alone": [9, 10]} and bool(lessons and lessons["people"]) and not box.rooms() \
        and box.part.kept.rests("plan")


def asks(box, id_):
    return (box.question or {}).get("id") == id_


def empty(box):
    """A place of which nothing is known: nothing of the old one counts here."""
    return box.has() == {"room": "", "angles": {}, "hand": {}, "north": None, "faces": False, "walk": "", "tests": {},
                         "taught": False, "beside": False}


# --------------------------------------------------------------------------- the box stays where it is
def test_a_restart_of_the_board_changes_nothing_and_compares_nothing(box):
    box.to("Kitchen")                                      # not even that is asked in the first seconds
    for _ in range(3):
        box.lab.board.restart()
        box.run(3)
        assert whole(box) and box.part.run.stood == {}
    box.to("Study").run(4)
    assert whole(box) and box.question is None


@pytest.mark.parametrize("how", ["off and on", "the program", "the power"])
def test_after_a_restart_the_place_counts_from_the_first_second_on(box, how):
    if how == "off and on":
        assert box.ask("off").ok
        assert whole(box)
        assert box.ask("on").ok
    else:
        box.restart(power=how == "the power")
    assert box.run(1).part.run is not None and whole(box)
    box.until(lambda: box.part.teacher.here).run(1)
    assert whole(box) and box.question is None and box.part.teacher.here


def test_while_the_radar_is_off_it_is_all_there_too(box):
    box.ask("off")
    box.restart()
    assert box.part.run is None and whole(box) and box.question is None


def test_begin_anew_forgets_only_what_was_learned_of_the_waves(box):
    before = box.part.run
    assert box.ask("anew").ok and box.part.run is not before and box.lab.signals.place["fresh"] is True
    assert whole(box)
    box.until(lambda: not box.part.run.stood).run(1)
    assert whole(box) and box.question is None


def look_round(box, angles, north=77.0):
    """Somebody has turned round with the box, and this is what came of it."""
    run, keys = box.part.run, {x.ident: k for k, x in box.part.run.lines.all.items()}
    run.round = SimpleNamespace(go=lambda at: True, sure={keys[i]: a for i, a in angles.items()}, of=4, north=north, ended=None,
                                say="", view=lambda: {}, turning=False, stop=lambda at: None)
    box.part._look_round(run, "")
    run.round = None


def test_looking_round_renews_the_directions_and_nothing_else(box):
    look_round(box, {box.macs[1].lower(): 45.0})
    want = {**box.learned, "angles": {box.macs[1].lower(): 45.0}, "north": 77.0}
    assert box.has() == want and box.card(STANDS)["list"][-1]["north"] == 77.0
    box.restart().run(1)
    assert box.has() == want


def test_neither_begins_during_a_walk(box, monkeypatch):
    monkeypatch.setattr(type(box.part.walk), "walking", True)
    for verb in ("anew", "round"):
        said = box.ask(verb)
        assert (said.ok, said.words) == (False, words.WALK_FIRST)


# --------------------------------------------------------------------------- carried away and back
def carried_away(box, to="Kitchen"):
    assert box.leaves(to).stand.moved
    return box.run(1)


def test_carried_away_everything_rests_and_the_owner_is_asked(box):
    study = box.stand
    carried_away(box)
    assert empty(box) and box.rooms() == ["Study"] and box.question == {
        "id": "moved", "say": "Was the box carried? What it learned in Study waits until it is back.", "yes": "Yes",
        "no": "No, it is still in Study", "opens": ""}
    assert "moved" in box.view["hint"]
    rests = {s["id"]: s for s in box.card(STANDS)["list"]}[study.id]
    assert rests["walk"] == "w1a2b3c" and rests["taught"]["people"] and rests["tests"] == {"alone": [9, 10]}
    assert rests["hand"] and rests["angles"] and box.card(TAUGHT) == {}
    assert box.card(PLACE)["nets"][HOME]["room"] == "" and box.card(PLACE)["nets"][HOME]["stand"] == box.stand.id


@pytest.mark.parametrize("answered", [True, False])
def test_carried_away_and_back_it_knows_the_place_again(box, answered):
    study = box.stand
    carried_away(box)
    if answered:
        assert box.answer("moved", True).words == "Then this is a new place for the box."
        assert box.run(1).question["id"] == "box-room"     # he is here and answers, so it asks on
    box.run(AWHILE).to("Study").back()
    assert box.stand is study and box.part.news[0] == "The box is back in Study. Its walk counts again."
    assert box.has() == {**box.learned, "angles": {}, "hand": {}, "north": None, "faces": True}
    assert box.run(1).question["id"] == "faces" and box.view["looked"] is False
    assert box.answer("faces", True).words == "The directions count again."
    assert whole(box) and box.run(1).question is None and box.view["looked"] is True


def without_a_room(box):
    """Nobody has ever said in which room it stands, but all else is there."""
    assert box.ask("box_room", id="").ok
    box.learned = box.has()
    assert box.learned["room"] == "" and box.learned["walk"]
    return box.stand


def test_a_wrong_moved_from_a_place_without_a_room(box):
    """He says the room before he answers. That says nothing of whether it was carried, so the question stays."""
    old = without_a_room(box)
    carried_away(box)
    assert box.question["say"] == "Was the box carried? What it learned at its old place waits until it is back."
    assert box.ask("box_room", id=box.room("Study")).ok and box.run(1).question["id"] == "moved"
    assert box.answer("moved", False).words == "The box is still in Study. All that it learned there counts."
    assert box.stand is old and box.has() == {**box.learned, "room": "Study"} and box.rooms() == []


def test_a_place_without_a_room_is_known_again_after_he_has_said_the_room(box):
    old = without_a_room(box)
    box.behind(OFFICE).behind(HOME)
    assert box.ask("box_room", id=box.room("Study")).ok
    box.until(lambda: box.stand is old).run(1)
    assert box.stand is old and box.stand.room == "Study" and box.answer("faces").ok
    assert box.has() == {**box.learned, "room": "Study"}


def test_put_back_at_once_it_is_known_again_too(box):
    """It was only on the table for a moment: the new place has not even been measured."""
    carried_away(box)
    box.answer("moved", True)
    box.to("Study").back()
    assert box.stand.room == "Study" and box.stand.walk == "w1a2b3c"


@pytest.mark.parametrize("while_", ["the radar runs", "the radar is off", "the power was away"])
def test_a_wrong_moved_costs_one_tap(box, while_):
    """The strengths have changed and stay so, but nobody has touched the box."""
    study = box.stand
    carried_away(box)
    if while_ == "the radar is off":
        box.ask("off")
        box.restart()
    elif while_ == "the power was away":
        box.restart(power=True)
    said = box.answer("moved", False)
    assert said.ok and said.words == "The box is still in Study. All that it learned there counts."
    assert box.stand.id == study.id and whole(box)         # the directions, too: nobody has carried it
    if while_ == "the radar is off":
        box.ask("on")
    box.until(lambda: box.stand.stood)
    box.ask("off")
    box.ask("on")
    box.until(lambda: not box.part.run.stood).run(4)
    assert whole(box) and not box.stand.moved, "its strengths are those of now, so nobody asks again"


def test_the_other_way_to_say_so(box):
    carried_away(box)
    assert not box.ask("stand", faces=True).ok and not box.ask("stand").ok
    assert box.ask("stand", same=True).ok and whole(box)
    assert not box.ask("stand", same=True).ok              # nothing is asked any more


def test_carried_while_it_had_no_power(box):
    box.to("Kitchen").restart(power=True)
    assert whole(box)                                      # nobody can know it yet
    box.until(lambda: box.stand.moved).run(1)
    assert empty(box) and box.question["id"] == "moved"
    box.to("Study").restart(power=True).back().run(1)
    assert box.stand.room == "Study" and box.question["id"] == "faces"


@pytest.mark.parametrize("put_down", ["Study", "Kitchen"])
def test_after_a_walk_with_the_box_the_strengths_decide_as_after_a_start(box, monkeypatch, put_down):
    """"Find it" and the Reach test: for minutes every device arrives as it does on the way, and not at one place."""
    box.run(MINUTE)
    monkeypatch.setattr(type(box.part), "_carried", lambda self: True)
    for spot in ("Hall", "Attic", "Kitchen") * 2:
        box.to(spot).run(4)
    assert whole(box) and box.view["now"] == "paused"
    monkeypatch.undo()
    quick(monkeypatch)
    box.to(put_down).run(1).until(lambda: not box.part.run.stood).run(2)
    if put_down == "Study":
        assert whole(box) and box.run(MINUTE).question is None
    else:
        assert empty(box) and box.question["id"] == "moved" and box.answer("moved", False).ok and whole(box)


def test_three_places_and_each_one_is_known_again(box):
    ids = {"Study": box.stand.id}
    for name in ("Kitchen", "Hall"):
        assert box.leaves(name).stand.moved and box.ask("box_room", id=box.room(name)).ok
        assert not box.stand.moved                         # who says another room has answered that, too
        ids[name] = box.stand.id
        box.stand.walk = f"w{name.lower()[:1].encode().hex():0>6}"
        box.run(AWHILE)
    assert len(set(ids.values())) == 3
    for name in ("Kitchen", "Study", "Hall", "Study"):
        box.to(name).until(lambda: box.stand.id == ids[name]).run(AWHILE)
        assert (box.stand.id, box.stand.room) == (ids[name], name)
    assert box.answer("faces").ok and box.has() == box.learned and sorted(box.rooms()) == ["Hall", "Kitchen"]


def test_carried_in_the_first_moments_after_a_start(box):
    """What is usual changes with it, so nothing seems to have moved: the strengths of the place itself say so."""
    study = box.stand.id
    box.restart().until(lambda: not box.part.run.stood)
    for x in box.part.run.lines.all.values():
        x.fit = motion_math.Fit()                          # only seconds are known yet
    box.to("Kitchen").until(lambda: box.stand.id != study).run(1)
    assert box.stand.moved and box.answer("moved", False).ok and whole(box)


def test_who_says_little_is_written_down_later(box, monkeypatch):
    """The router is known after a minute and a lamp that sleeps after five. Without the lamps the place would never be known
    again; and a run of one minute does not forget them."""
    lamps = {m.lower() for m in box.macs}
    box.until(lambda: lamps <= set(box.stand.stood))
    assert lamps < set(box.stand.stood)
    box.ask("off")
    real = type(box.part)._strengths
    monkeypatch.setattr(type(box.part), "_strengths", staticmethod(lambda run: {
        k: v for k, v in real(run).items() if k not in lamps}))
    box.ask("on")
    box.run(AWHILE).ask("off")
    assert lamps < set(box.stand.stood)


OTHERS = (1, 2, 4, 5)                      # lamps that arrive quite differently there, and nobody else does


def carried_without_power(make, wait=0.0):
    """It is another place, but the router and two lamps arrive there as they did in the study, and nobody else is heard yet.
    So it seems to be the study."""
    box = make(devices=6).learns()
    box.learned = box.has()
    box.until(lambda: len(box.stand.stood) == 7)
    for n in OTHERS:
        box.lab.air.radios[box.macs[n]].rssi += 20 if n % 4 in SPOTS["Kitchen"] else -20
    return box.silent(*OTHERS).restart(power=True).run(wait)


@pytest.mark.parametrize("wait", [0, LATE + 4])
def test_who_is_known_one_after_the_other_still_shows_that_it_was_carried(make, wait):
    """The others say something else, but each of them becomes known by itself, in the first minutes or an hour later, when a
    scan has met them. That must not be taken, one by one, for what is usual in the study."""
    box = carried_without_power(make, wait)
    study = box.stand
    box.silent(2, 4, 5).run(3).silent(4, 5).run(3).silent(5).until(lambda: not box.part.run.stood, 12)
    assert box.stand is study, "it was compared, and one of those who were known by then is not enough"
    box.until(lambda: box.stand.moved, 70)
    assert box.stand.moved and box.run(1).question["id"] == "moved", "three of six"
    assert box.answer("moved", False).ok and box.stand.id == study.id and whole(box)


def test_a_minute_after_it_was_put_down_the_card_knows_how_strong_they_arrive(box):
    """Somebody takes its battery out and puts it somewhere else. It must not say that it stands in the kitchen."""
    box.leaves("Kitchen").run(1)
    assert box.ask("box_room", id=box.room("Kitchen"), carried=True).ok
    kitchen = box.stand.id
    box.until(lambda: len(box.stand.stood) == 5).run(1)
    assert [len(x["stood"]) for x in box.card(STANDS)["list"] if x["id"] == kitchen] == [5]
    box.to("Hall").restart(power=True).until(lambda: box.stand.id != kitchen).run(1)
    assert box.stand.moved and box.question["id"] == "moved"


def test_known_again_by_the_first_few_it_listens_to_those_who_come_later(make, monkeypatch):
    """Four of six lamps are known in the attic, and on average they arrive as they did in the study. The others say that it
    is not the study. As long as they are on their way it waits two minutes, and when they come later it asks."""
    box = make(devices=6).learns()
    study = box.until(lambda: len(box.stand.stood) == 7).stand
    was, later, real = dict(study.stood), {m.lower() for m in box.macs[3:5]}, type(box.part)._strengths
    monkeypatch.setattr(type(box.part), "_strengths", staticmethod(lambda run: {
        k: dbm for k, dbm in real(run).items() if k not in later}))
    box.leaves("Kitchen").answer("moved")
    monkeypatch.setattr(motion_do_stands, "SOON_S", 2 * SOON)
    box.behind(OFFICE, 20).to("Attic").behind(HOME)
    box.lab.air.radios[box.macs[0]].rssi += 4              # 16 dB weaker than in the study, and the other three are the same
    while box.lab.steady - box.part._since < 2 * SOON - 3: # it looks once more before it may ask him anything
        box.run(1)
    assert len(box.part._strengths(box.part.run)) == 5 and box.stand is not study, "two are still on their way"
    box.until(lambda: box.stand is study)
    assert box.stand is study and study.stood[box.macs[0].lower()] == was[box.macs[0].lower()], "nothing is written over"
    monkeypatch.setattr(type(box.part), "_strengths", staticmethod(real))
    box.until(lambda: box.stand is not study).run(1)
    assert box.stand.moved and box.question["id"] == "moved", "three of six"


def test_without_a_single_strength_it_does_not_take_the_other_place_of_that_room(box):
    """Two spots in the study, and a walk belongs to one of them. The box stands at the other one, begins again and hears
    nobody: that says nothing, also after ten minutes."""
    study = box.stand
    assert box.leaves("Kitchen").ask("box_room", id=box.room("Study"), carried=False).ok
    window = box.run(LATE + 4).stand
    assert window is not study and window.in_ == study.in_ and len(window.stood) == 5
    window.before = ""                                     # it came there by way of a third spot, or from a trip
    assert box.part._keep_stand()
    box.silent(0, 1, 2, 3)
    box.lab.air.radios[HOME].on = False
    box.restart(power=True).run(2 * LATE)
    assert box.stand.id == window.id and [s.id for s in box.part.stands.list] == [study.id, window.id]


def test_it_does_not_wait_for_who_is_left_out_and_never_measured(make):
    """He is heard, but the radar does not listen to him. And nobody is asked for the room while it is still looking."""
    box = make(devices=6).learns()
    study = box.until(lambda: len(box.stand.stood) == 7).stand
    assert box.ask("device", key=box.part.things.key(box.macs[5].lower()), on=False).ok
    box.leaves("Kitchen").answer("moved")
    box.behind(OFFICE, 20).to("Study").behind(HOME)
    asked = set()
    while box.stand is not study and box.lab.steady - box.part._since < SOON + 4:
        asked.add((box.run(1).question or {}).get("id"))
    assert box.stand is study and box.lab.steady - box.part._since < SOON and not asked & {"box-room", "walk"}


def test_switched_off_before_it_was_noticed_the_place_keeps_its_own_strengths(make):
    """Else the next start would find that all is as it was."""
    box = carried_without_power(make, LATE + 4)
    study, was = box.stand, dict(box.stand.stood)
    box.part._place_due = box.lab.steady + 1000            # it looks once a minute, and the minute is not over
    box.silent().run(MINUTE + 8)
    assert box.stand is study and not study.moved and len(box.part._strengths(box.part.run)) == 7
    box.ask("off")
    assert box.stand.stood == was
    box.restart().ask("on")
    box.until(lambda: box.stand.moved)
    assert box.question["id"] == "moved" and box.answer("moved", False).ok and box.stand.id == study.id and whole(box)


def test_where_it_stands_is_not_forgotten_when_hardly_anybody_is_heard_for_hours(make):
    """Behind a new router nobody knows an address of the lamps, so they cannot be asked before a scan has met them."""
    box = make(devices=6).learns()
    box.learned = box.has()
    box.until(lambda: len(box.stand.stood) == 7)
    box.silent(0, 1, 2, 3, 4, 5).restart(power=True).run(LATE + 4)
    was = box.stand.stood.keys()
    assert len(box.part._strengths(box.part.run)) < 2 and len(was) == 7
    box.part._stands_so(box.part.run)                      # as every half hour
    assert box.stand.stood.keys() == was
    box.silent(0).until(lambda: len(box.part._strengths(box.part.run)) == 6)
    box.part._stands_so(box.part.run)
    assert was - box.stand.stood.keys() == {box.macs[0].lower()}, "most are heard, and who is not has gone"
    now = box.stand.stood
    box.stand.stood = {**now, **{f"00:00:5e:00:57:{n:02x}": -60 for n in range(20)}}       # lamps that were all thrown away
    box.part._stands_so(box.part.run)
    assert box.stand.stood.keys() == now.keys(), "or the list would grow for years"


def test_one_metre_aside_it_is_the_same_place_and_small_moves_lose_nothing(box):
    """Six times 4 dB: each step is the same place. Whether the walk still counts its own strengths say."""
    study = box.stand.id
    for n in range(1, 7):
        box.to("Study", beside=4 * n).run(3)
        for x in box.part.run.lines.all.values():          # as if five minutes had passed: what is usual is what is there
            x.fit = motion_math.Fit()
        box.run(KNOWN)
        box.part._stands_so(box.part.run)                  # as every half hour
        assert box.stand.id == study and not box.stand.moved
    box.restart().until(lambda: not box.part.run.stood).run(1)
    assert whole(box) and box.question is None


# --------------------------------------------------------------------------- "I carried it"
def test_i_carried_it_begins_another_place_and_can_be_undone_for_ten_seconds(box):
    study, kitchen = box.stand, box.room("Kitchen")
    said = box.ask("box_room", id=kitchen, carried=True)
    assert said.ok and said.words == "The box stands in Kitchen now. What it learned in Study waits."
    assert box.stand is not study and box.has() == {**box.learned, "room": "Kitchen", "angles": {}, "hand": {}, "north": None,
                                                    "walk": "", "tests": {}, "taught": False, "beside": False}
    box.run(8)
    said = box.ask("box_room", undo=True)
    assert said.ok and said.words == "The box stands in Study as before." and box.stand is study and whole(box)
    assert not box.ask("box_room", undo=True).ok
    box.ask("box_room", id=kitchen, carried=True)
    box.run(11)
    said = box.ask("box_room", undo=True)
    assert not said.ok and "no longer" in said.words and box.stand.room == "Kitchen" and box.rooms() == ["Study"]


def test_who_says_it_first_and_carries_it_then_is_not_asked(box):
    box.ask("box_room", id=box.room("Kitchen"), carried=True)
    kitchen = box.stand
    box.run(MINUTE + 3).to("Kitchen").run(MOVED)
    assert box.stand is kitchen and not kitchen.moved and not asks(box, "moved")
    box.run(LATE).leaves("Hall").run(1)
    assert box.question["id"] == "moved" and "Kitchen" in box.question["say"]


def test_carried_to_a_room_where_it_has_stood_before(box):
    """What he says is believed: in between it is that place, and only the directions are asked about."""
    study = box.stand
    box.ask("box_room", id=box.room("Kitchen"), carried=True)
    box.to("Kitchen").run(AWHILE)
    box.stand.walk = "w00beef"
    assert box.ask("box_room", id=box.room("Study"), carried=True).words == \
        "The box stands in Study now. What it learned in Kitchen waits."
    box.to("Study", beside=7).until(lambda: box.stand is study).run(1)
    assert box.stand is study and box.question["id"] == "faces" and box.stand.walk == "w1a2b3c"
    assert [(s.room, s.walk) for s in box.part.stands.list] == [("Kitchen", "w00beef"), ("Study", "w1a2b3c")]


def test_carried_to_another_spot_of_the_same_room(box):
    study = box.stand
    assert box.ask("box_room", id=box.room("Study"), carried=True).ok
    box.to("Hall").run(MOVED + LATE)
    assert box.stand is not study and box.stand.room == "Study" and not box.stand.walk
    assert box.rooms() == ["Study"], "the desk waits while the box stands on the shelf"


def test_i_carried_it_by_mistake_where_few_devices_tell_a_place(make):
    """Two lamps never say for certain that it is the old place. So he is asked, or what it learned there would wait for ever."""
    box = make(devices=2).learns()
    study, learned = box.stand, box.has()
    assert box.ask("box_room", id=box.room("Kitchen"), carried=True).ok
    box.run(12)
    assert box.ask("box_room", id=box.room("Study")).ok and box.stand is not study
    box.until(lambda: asks(box, "same"), 2 * LATE)
    assert box.question["say"] == "Does the box stand in Study again?" and box.answer("same").ok
    assert box.stand is study and box.stand.walk == learned["walk"] and box.rooms() == []
    # Really carried, to another spot of the same room: nobody asks, and the desk waits.
    assert box.ask("box_room", id=box.room("Study"), carried=True).ok
    box.to("Kitchen").run(MOVED + 2 * LATE)
    assert box.stand is not study and not asks(box, "same") and box.rooms() == ["Study"]


def test_the_room_was_wrong_changes_the_room_and_nothing_else(box):
    said = box.ask("box_room", id=box.room("Attic"))
    assert said.ok and said.words == "The box stands in Attic now."
    assert box.has() == {**box.learned, "room": "Attic"} and box.rooms() == []
    assert box.part._box_in("").words == "The box has no room now." and box.stand.in_ == ""
    assert box.run(1).question["id"] == "box-room"


def test_with_the_radar_off_the_box_gets_its_room_too(make):
    box = make(on=False).run(2)
    study = box.room("Study")
    assert box.run(1).question["id"] == "box-room"
    assert box.ask("box_room", id=study).ok and box.run(1).question is None or box.question["id"] != "box-room"
    assert box.ask("box_room", id=box.room("Kitchen"), carried=True).ok
    box.restart()
    assert box.stand.room == "Kitchen" and box.rooms() == ["Study"]
    assert box.card(PLACE)["nets"][HOME]["room"] == "Kitchen"


def test_an_order_that_makes_no_sense_changes_nothing(box):
    before = json.dumps(box.part.stands.written())
    for args in ({}, {"id": 5}, {"id": "r999999"}, {"id": ["r1"], "carried": True}, {"undo": True}, {"carried": True},
                 {"id": "", "carried": True}, {"id": None, "undo": "yes"}):
        assert not box.ask("box_room", **args).ok, args
    for args in ({}, {"same": True}, {"same": "yes"}, {"faces": False}, {"faces": 1}):
        assert not box.ask("stand", **args).ok, args
    assert json.dumps(box.part.stands.written()) == before
    study = box.stand.in_
    box.behind(OFFICE)                                     # a room of another home is no room here
    assert not box.ask("box_room", id=study).ok and not box.ask("box_room", id=study, carried=True).ok
    assert box.ask("box_room", id=box.room("Desk")).ok and box.ask("box_room", id="").words == "The box has no room now."


def test_a_home_that_is_forgotten_takes_the_places_there_along(box):
    box.behind(OFFICE)
    box.part.places.forget_rooms([HOME, OFFICE])
    assert box.rooms() == [] and box.part.stands.list == [box.stand] and box.part._keep_stand()
    assert [s["net"] for s in box.card(STANDS)["list"]] == [OFFICE]


# --------------------------------------------------------------------------- another network
def test_another_network_and_back_with_the_radar_on(box):
    study = box.stand
    box.run(MINUTE).behind(OFFICE)
    assert empty(box) and (box.question or {"id": "look"})["id"] == "look"
    box.behind(HOME)
    assert empty(box) and box.stand is not study           # it was carried: the strengths have to say where it stands
    box.back().run(1)
    assert box.stand is study and box.question["id"] == "faces" and not box.has()["hand"]
    box.answer("faces")
    assert whole(box)


def test_a_long_journey_through_other_networks_costs_the_home_nothing(box):
    """The box keeps the keys of twelve networks. Who stands beside whom is written down by them: with others it would be said
    of the wrong devices."""
    keys = dict(box.part.place.keys)
    for n in range(14):
        box.behind(f"02:00:00:00:98:{n:02X}", 1)
    assert len(box.card(PLACE)["nets"]) <= 12 and HOME in box.card(PLACE)["nets"]
    box.behind(HOME).back().run(1)
    assert dict(box.part.place.keys) == keys and box.answer("faces").ok and box.has() == box.learned


def test_another_network_and_back_with_the_radar_off(box):
    study = box.stand.id
    box.ask("off")
    box.behind(OFFICE)
    assert empty(box)
    box.restart()
    box.behind(OFFICE).behind(HOME)
    assert box.question == {"id": "same", "say": "Does the box stand in Study again?", "yes": "Yes", "no": "No", "opens": ""}
    said = box.answer("same")
    assert said.ok and said.words == "The box is back in Study. Its walk counts again." and box.stand.id == study
    assert box.run(1).question["id"] == "faces" and box.answer("faces").ok and whole(box)
    box.ask("on")
    box.until(lambda: not box.part.run.stood).run(1)
    assert whole(box) and not box.stand.moved


def test_a_trip_while_the_box_had_no_power_is_noticed(box):
    box.router(OFFICE).restart(power=True)
    assert empty(box)
    box.router(HOME).restart(power=True)
    assert box.stand.room == ""
    box.back().run(1)
    assert box.stand.room == "Study" and box.question["id"] == "faces"


def test_put_somewhere_else_at_home_after_a_trip_it_is_not_said_to_be_back(box):
    box.behind(OFFICE)
    box.to("Attic").behind(HOME).until(lambda: box.stand.stood).run(SOON)
    assert empty(box) and box.question["id"] == "box-room"
    assert box.ask("box_room", id=box.room("Attic")).ok and box.rooms() == ["Study"]


def test_beside_its_place_after_a_trip_the_owner_is_asked_and_nothing_counts_before(box):
    study = box.stand
    box.behind(OFFICE)
    box.to("Study", beside=8).behind(HOME).until(lambda: box.stand.stood)
    assert empty(box) and not asks(box, "same")
    box.run(SOON)
    assert empty(box) and box.question["id"] == "same" and box.question["say"] == "Does the box stand in Study again?"
    yes = json.dumps(box.part.stands.written())
    assert box.answer("same", False).ok and box.stand is not study
    box.run(LATE)
    assert not asks(box, "same"), "he has said it"
    box.restart().until(lambda: not box.part.run.stood).run(SOON)
    assert not asks(box, "same"), "and it is not forgotten"
    assert study.id in yes and box.rooms() == ["Study"]


def test_a_scan_in_the_first_minutes_does_not_count_as_waiting(box):
    """Ten minutes in which nothing was heard say nothing of who does not come."""
    box.behind(OFFICE)
    box.lab.scan = {"id": 1}
    box.behind(HOME).run(LATE + 10)
    box.lab.scan = None
    box.until(lambda: box.stand.stood or box.stand.room, 20)
    assert not asks(box, "same") and not asks(box, "box-room")
    box.back()
    assert box.stand.room == "Study"


def test_beside_its_place_after_a_trip_and_the_owner_says_yes(box):
    study = box.stand
    box.behind(OFFICE)
    box.to("Study", beside=8).behind(HOME).until(lambda: asks(box, "same"))
    assert box.answer("same").ok and box.stand is study and box.answer("faces").ok and whole(box)
    box.ask("off")
    box.ask("on")
    box.until(lambda: not box.part.run.stood).run(1)
    assert whole(box) and box.question is None


def test_two_buildings_with_a_place_each(box):
    home = box.stand.id
    box.behind(OFFICE).to("Hall")
    desk = box.room("Desk")
    assert box.ask("box_room", id=desk).ok
    box.stand.walk = "w00beef"
    box.run(AWHILE)
    office = box.stand.id
    for _ in range(2):
        box.to("Study").behind(HOME).back()
        assert box.stand.id == home and room_book.load(box.lab.config).named("Desk") is None
        box.run(MINUTE).to("Hall").behind(OFFICE).back("Desk")
        assert (box.stand.id, box.stand.walk) == (office, "w00beef")


# --------------------------------------------------------------------------- a new router at home
def joins(box, net=HOME_2, home_of=HOME):
    """As the list of rooms does it: this network belongs to that home."""
    config, one = box.lab.config, room_book.load(box.lab.config).home_of(home_of)

    def change(book):
        homes = [h for h in book.homes if net not in h.nets]
        return book._replace(homes=tuple(room_book.replace(h, nets=(*h.nets, net)) if h.id == one.id else h for h in homes))
    room_book._change(config, change)
    box.part.things.look()
    box.part._each("enter", box.part.run, box.part.places.net)


@pytest.mark.parametrize("on", [True, False], ids=["radar on", "radar off"])
def test_behind_a_new_router_everything_goes_along(box, on):
    study, keys = box.stand, dict(box.part.place.keys)
    if not on:
        box.ask("off")
    box.behind(HOME_2)
    assert empty(box)                                      # nobody knows yet that it is the same home
    joins(box)
    assert box.stand is study and box.stand.net == HOME_2 and box.has() == box.learned
    assert box.card(STANDS)["now"][HOME_2] == study.id
    if on:
        assert {k: v for k, v in box.part.place.keys.items() if k in keys} == keys
        box.until(lambda: not box.part.run.stood).run(1)
        assert box.stand is study and box.question is None
        box.restart()
        assert whole(box)
    else:
        box.restart()
        assert box.has() == box.learned


def test_a_new_router_and_he_says_the_room_before_anybody_knows_the_home(box):
    without_a_room(box)
    box.behind(HOME_2)
    assert box.ask("box_room", id=box.room("Study")).ok
    config, made = box.lab.config, room_book.load(box.lab.config).home_of(HOME_2)

    def change(book):                                      # the home that was made here goes into the known one
        home = book.home_of(HOME)
        rooms = [room_book.replace(r, into=book.named("Study", home.id).id, gone=1.0) if r.home == made.id else r for r in book.rooms]
        rooms = [room_book.replace(r, home=home.id) if r.home == made.id else r for r in rooms]
        return book._replace(rooms=tuple(rooms), homes=tuple(h for h in book.homes if h.id != made.id))
    room_book._change(config, change)
    joins(box)
    assert box.has() == {**box.learned, "room": "Study"}


def test_a_new_router_while_the_box_had_no_power(box):
    box.router(HOME_2).restart(power=True)
    assert empty(box)
    joins(box)
    assert box.has() == box.learned


def test_a_new_router_and_the_box_was_carried_as_well(box):
    study = box.stand
    box.to("Kitchen").behind(HOME_2)
    joins(box)
    assert box.stand is study                              # as after a start
    box.until(lambda: box.stand is not study).run(1)
    assert box.stand is not study and box.question["id"] == "moved" and set(box.rooms()) == {"Study"}


@pytest.mark.parametrize("learned", [False, True], ids=["nothing learned there", "something learned there"])
def test_with_two_routers_in_turn_it_stands_where_it_was_put_and_not_where_it_came_from(box, learned):
    """The box was carried out of the study, and nobody has touched it since. So the place where it stands goes along behind
    each of the two, the study has nothing of it, and nobody is asked a second time. He may call both spots one room."""
    study = box.stand
    box.behind(HOME_2)
    joins(box)
    box.until(lambda: not study.twin).leaves("Kitchen").answer("moved")
    spot, was = box.stand, {k: v for k, v in motion_stands._written(study).items() if k != "net"}
    if learned:
        assert box.ask("box_room", id=box.room("Study")).ok
        spot.looked({box.macs[1].lower(): 30.0}, 99.0)
        spot.tests["two"] = (1, 2)
        assert box.part._keep_stand()
    box.run(MINUTE)
    for net in (HOME, HOME_2, HOME):
        box.behind(net)
        assert box.stand is spot and not spot.moved and bool(spot.tests) == bool(spot.in_) == learned
        box.until(lambda: not box.part.run.stood).run(1)
        assert box.stand is spot and not spot.moved and (box.question or {"id": ""})["id"] not in ("moved", "faces")
        assert {k: v for k, v in motion_stands._written(study).items() if k != "net"} == was
    assert study in box.part.stands.list and box.to("Study").until(lambda: box.stand is study).stand is study


def test_as_soon_as_the_strengths_say_so_it_is_one_place_only(box):
    box.behind(HOME_2)
    joins(box)
    assert box.rooms() == ["Study"] and box.stand.twin     # as it was behind the old router, in case that it was a wrong tap
    box.until(lambda: not box.stand.twin)
    box.part._keep_stand()
    assert box.rooms() == [] and not box.stand.twin and whole(box)


@pytest.mark.parametrize("on", [True, False], ids=["radar on", "radar off"])
def test_a_wrong_tap_on_the_same_home_and_then_another_place(box, on):
    """At a friend's: "It is the same home", some things are done there, and then "This is another place"."""
    study, config = box.stand.id, box.lab.config
    if not on:
        box.ask("off")
    for lamp in box.macs:
        box.lab.air.radios[lamp].on = False                # none of them is there
    box.behind(OFFICE)
    joins(box, OFFICE)
    assert box.stand.id == study and box.has() == box.learned
    assert box.ask("box_room", id=box.room("Attic")).ok
    box.part.stand.directions.hand["00:00:5e:00:54:77"] = (.1, .9)
    home = room_book.load(config).home_of(HOME)

    def change(book):                                      # the network leaves, and one room is made there
        homes = [room_book.replace(h, nets=(HOME,)) if h.id == home.id else h for h in book.homes]
        made = room_book.Home("h0000aa", (OFFICE,), own=True)
        return book._replace(homes=(*homes, made), rooms=(*book.rooms, room_book.Room("r0000aa", "Desk", "h0000aa")))
    room_book._change(config, change)
    box.part.things.look()
    assert box.ask("box_room", id="r0000aa").ok
    box.part._each("enter", box.part.run, OFFICE)
    assert box.stand.id != study and (box.stand.room, box.stand.in_) == ("Desk", "r0000aa")
    assert box.has() == {**box.learned, "room": "Desk", "angles": {}, "hand": {"00:00:5e:00:54:77": (.1, .9)}, "north": None,
                         "walk": "", "tests": {}, "taught": False, "beside": False}
    for lamp in box.macs:
        box.lab.air.radios[lamp].on = True
    box.behind(HOME)
    if on:
        box.back()
    else:
        assert box.answer("same").ok
    assert box.stand.id == study and box.run(1).answer("faces").ok and whole_but_office(box)


def whole_but_office(box):
    return box.has() == box.learned and box.rooms() == ["Desk"]


def test_neighbours_keep_their_devices_when_these_get_other_keys(box):
    """Behind the other router the keys were given in another order."""
    part, (a, b) = box.part, (box.macs[0].lower(), box.macs[1].lower())
    old = dict(part.place.keys)
    part.place.beside.forget("d1")
    for _ in range(9):
        part.place.beside.second([old[a], old[b]])
    box.ask("off")
    box.behind(HOME_2)
    part.place.keys.clear()
    part.place.keys.update({b: old[a], a: "d77"})
    joins(box)
    assert box.stand.beside.near("d77", old[a]) == 1 and box.stand.beside.near(old[a], old[b]) < 1


# --------------------------------------------------------------------------- small homes
def test_a_router_and_one_lamp(make):
    box = make(devices=1).learns()
    learned = box.has()
    box.restart().until(lambda: not box.part.run.stood)
    assert box.has() == learned                            # the only one says that it stands there
    box.behind(OFFICE).behind(HOME).until(lambda: box.stand.stood)
    assert box.stand.room == "" and not asks(box, "same")  # one lamp proves nothing
    box.until(lambda: asks(box, "same"))
    assert box.answer("same").ok and box.stand.walk == "w1a2b3c"


def test_no_lamp_at_all(make):
    """Nobody can tell the place, so the owner says the room, and is believed."""
    box = make(devices=0)
    assert box.ask("box_room", id=box.room("Study")).ok
    box.part.trial.results["alone"] = (9, 10)
    box.until(lambda: box.stand.stood)
    study = box.stand
    box.behind(OFFICE).behind(HOME).until(lambda: asks(box, "box-room"))
    assert asks(box, "box-room") and box.ask("box_room", id=box.room("Study")).ok
    box.until(lambda: box.stand is study)
    assert box.stand is study and box.part.trial.results == {"alone": (9, 10)}


def test_with_half_of_the_devices_switched_off(make):
    box = make(devices=6).learns()
    learned, six = box.has(), dict(box.stand.stood)
    box.ask("off")
    box.silent(0, 1, 2)
    box.ask("on")
    box.until(lambda: not box.part.run.stood).run(1)
    assert box.has() == learned and box.question is None   # after a start
    box.behind(OFFICE)
    box.part.stands.list[0].stood = dict(six)              # it was left before they were switched off
    box.behind(HOME).until(lambda: box.stand.stood).run(4)
    assert box.stand.room == ""                            # three of six are not more than half of them
    box.until(lambda: asks(box, "same"))
    assert box.answer("same").ok and box.stand.walk == "w1a2b3c"


def test_seven_spots_in_one_evening(box):
    spots = ("Kitchen", "Hall", "Attic", "Kitchen", "Hall", "Attic", "Kitchen")
    for spot in spots:
        box.leaves(spot).until(lambda: box.stand.stood)
        assert box.stand.room == "" and box.rooms() == ["Study"]
    box.run(MINUTE).to("Study").back().run(1)
    assert box.stand.room == "Study" and box.answer("faces").ok and whole(box)


def test_the_clock_that_jumps_five_hours_after_the_start(box, tmp_path):
    box.restart(power=True)
    box.lab.engine.clock_set = tmp_path / "none"
    box.lab.set_clock(5 * 3600)
    box.until(lambda: box.part.run and not box.part.run.stood).run(1)
    assert whole(box) and box.question is None
    box.ask("box_room", id=box.room("Kitchen"), carried=True)
    box.lab.set_clock(-9 * 3600)
    assert box.ask("box_room", undo=True).ok and box.has() == box.learned


# --------------------------------------------------------------------------- the card
def full(monkeypatch):
    """The card is full; the names that were tried."""
    tried = []

    def no(path, value, durable=False):
        if durable:
            tried.append(path.stem)
            raise OSError("full")
    monkeypatch.setattr(files, "write_json", no)
    return tried


def test_what_is_not_on_the_card_does_not_count(box, monkeypatch):
    kitchen, study = box.room("Kitchen"), box.stand
    with monkeypatch.context() as patch:
        full(patch)
        for args in ({"id": kitchen}, {"id": kitchen, "carried": True}):
            said = box.ask("box_room", **args)
            assert not said.ok and "could not be saved" in said.words
            assert box.stand is study and box.has() == box.learned
        assert not box.ask("test_forget").ok and box.part.trial.results == {"alone": (9, 10)}
        assert box.part.unsaved == {}                      # an order says it itself
    assert box.ask("box_room", id=kitchen, carried=True).ok
    with monkeypatch.context() as patch:
        full(patch)
        assert not box.ask("box_room", undo=True).ok and box.stand.room == "Kitchen"
    assert box.ask("box_room", undo=True).ok and whole(box)


def test_an_answer_that_cannot_be_saved_is_asked_again(box, monkeypatch):
    carried_away(box)
    for yes in (True, False):
        with monkeypatch.context() as patch:
            full(patch)
            said = box.answer("moved", yes)
            assert not said.ok and "could not be saved" in said.words and box.stand.moved and empty(box)
        assert box.run(1).question["id"] == "moved"
    assert box.answer("moved", False).ok and whole(box)


def test_what_the_box_could_not_save_by_itself_is_said_and_tried_again(box, monkeypatch):
    with monkeypatch.context() as patch:
        full(patch)
        carried_away(box)
        assert box.question == {"id": "unsaved", "say": "The last change is not saved. The card may be full.",
                                "yes": "Try again", "no": "", "opens": ""}
        assert not box.answer("unsaved").ok and box.question["id"] == "unsaved"
        assert box.card(STANDS)["list"][-1]["room"] == "Study"
    assert box.answer("unsaved").words == "It is saved." and box.run(1).question["id"] == "moved"
    assert box.card(STANDS)["list"][-1]["moved"] is True
    with monkeypatch.context() as patch:
        full(patch)
        box.part.stand.at += 1                             # something is another one
        box.part._keep_or_tell()
        assert "stands" in box.part.unsaved
    box.run(12)
    assert box.part.unsaved == {} and box.question["id"] == "moved"


@pytest.mark.parametrize("off", [True, False], ids=["off", "on"])
def test_when_the_file_of_the_networks_cannot_be_read_the_box_stands_where_it_stood(box, off):
    """Its places stand in a file of their own, and that one says where it was last. Who stands beside whom is written down by
    the keys of the page, and these are lost."""
    if off:
        box.ask("off")
    box.lab.engine.close()
    (files.folder(box.lab.config) / f"{PLACE}.json").write_bytes(b'{"nets": {')
    box.restart().run(1)
    assert box.has() == {**box.learned, "beside": False} and box.view["unread"].startswith("What was known of the place of the box")


@pytest.mark.parametrize("what", ["the radar is switched on", "a lesson is over"])
def test_what_nobody_waits_for_is_told_as_well_when_it_cannot_be_saved(box, monkeypatch, what):
    """That the radar is wanted, and what somebody has taught it a moment ago: with the next power cut both would be gone."""
    part = box.part
    with monkeypatch.context() as patch:
        full(patch)
        if what == "a lesson is over":
            box.teaches(9)
            patch.setattr(part.teacher, "second", lambda now, strengths, at: "learned")
            box.run(1)
            patch.setattr(part.teacher, "second", lambda now, strengths, at: "")
            want = json.loads(json.dumps(part._lessons_now()))
        else:
            box.ask("off")
            assert box.part.wish.on is False
        assert box.run(1).question["id"] == "unsaved"
        assert box.card(WISH)["on"] is True
    box.run(11)
    assert box.part.unsaved == {} and not asks(box, "unsaved")
    assert box.card(TAUGHT) == want if what == "a lesson is over" else box.card(WISH)["on"] is False


def test_lessons_that_cannot_be_deleted_are_still_there(box, monkeypatch):
    with monkeypatch.context() as patch:
        full(patch)
        said = box.ask("teach_forget")
        assert not said.ok and "could not be saved" in said.words and box.part.teacher.taught
    assert box.ask("teach_forget").ok and box.card(TAUGHT) == {} and not box.part.teacher.taught


@pytest.mark.parametrize("stops_after", [0, 1, 2, 3])
def test_a_power_cut_between_two_files_loses_nothing(box, monkeypatch, stops_after):
    """The places, the networks, the lessons: after each of them the power may go."""
    real, wrote = files.write_json, []

    def writes(path, value, durable=False):
        if durable and len(wrote) >= stops_after:
            raise OSError("the power is gone")
        wrote.append(path.stem) if durable else None
        real(path, value, durable=durable)
    monkeypatch.setattr(files, "write_json", writes)
    box.part._box_moved(box.part.run)
    assert wrote == [STANDS, PLACE, TAUGHT][:stops_after]
    monkeypatch.setattr(files, "write_json", real)
    box.restart(power=True).back().run(1)
    assert box.stand.room == "Study"
    if box.stand.faces:
        assert box.answer("faces").ok
    assert whole(box)


@pytest.mark.parametrize("raw", [b"{", b"", b'{"v": 99, "list": []}'], ids=["damaged", "empty", "of a later program"])
def test_a_list_that_cannot_be_read_is_kept_and_the_place_of_now_is_known_from_the_other_file(box, raw):
    id_, path = box.stand.id, files.folder(box.lab.config) / f"{STANDS}.json"
    box.lab.engine.close()
    path.write_bytes(raw)
    box.restart(power=True)
    assert path.with_suffix(".damaged").read_bytes() == raw and box.card(STANDS)["list"][0]["id"] == id_
    assert box.has() == {**box.learned, "walk": "", "tests": {}}       # the walk finds its place by itself when nobody names it
    assert box.view["unread"] == "The list of places of the box could not be read. It was kept."


def test_nothing_is_written_while_nothing_happens(box, monkeypatch):
    wrote, real = [], box.part.box.store
    monkeypatch.setattr(box.part.box, "store", lambda name, value: wrote.append(name) or real(name, value))
    box.run(20)
    assert wrote == []


# --------------------------------------------------------------------------- what is asked
def test_look_round_is_offered_last_and_only_when_it_would_help(make):
    box = make()
    assert box.run(1).question == {"id": "look", "say": "Look round once, then the directions are right.", "yes": "Begin",
                                   "no": "Not now", "opens": "look"}
    assert box.ask("answer", id="look", yes=False).ok and box.run(1).question is None
    assert "Look round" not in box.view["hint"]            # "Not now": nor does a sentence go on asking for it
    box.restart().run(5)
    assert box.question is None                            # it was put away
    del box.part.kept._said.later["look"]
    assert box.run(1).question["id"] == "look"
    box.part.stand.looked({box.macs[0].lower(): 90.0}, None)
    assert box.run(1).question is None


def test_the_hint_does_not_ask_for_a_round_that_may_not_be_needed(box):
    carried_away(box)
    assert box.view["hint"] == "The box was moved, or so it seems. What it learned there waits."
    box.answer("moved", True)
    assert "Look round" in box.run(1).view["hint"]
    box.to("Study").back().run(1)
    assert box.question["id"] == "faces" and "Look round" not in box.view["hint"] and "moved" not in box.view["hint"]


def test_no_address_is_in_what_is_said(box):
    carried_away(box)
    text = json.dumps([box.view, box.lab.watch("motion", 1)[-1]]).upper()
    assert HOME not in text and not [m for m in box.macs if m in text] and box.stand.id.upper() not in text
