# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the study of a recording of 5 GHz says, and what it leaves unsaid. The air is invented."""
import json

import pytest

from core.radio import air_five_study, air_record, air_study
from core.radio.air_five_record import Tape
from core.radio.air_five import Picture
from tests.radio import simboard as sim
from tests.radio.air_five_world import STRANGER, World
from tests.radio.test_air_five import known, own

ID = "20270115-080000-ab12"


def recorded(world, seconds=60, note="", channel=36):
    """As it lies on the disk after somebody has recorded this world."""
    rounds, picture = world.rounds(known(), own(channel), (channel,)), Picture()
    tape = Tape(ID, 1_800_000_000.0, world.now, most=seconds, own_channel=channel)
    for _ in range(int(seconds)):
        visits = world.run(rounds, 1)
        picture.add(visits)
        tape.add(visits, rounds.senders, picture.networks())
    return air_record.checked(json.loads(json.dumps(tape.contents(world.now, note))), ID)


def test_an_evening_with_one_big_sender():
    world = World().network().network(STRANGER, 149, "Next door").sends(36, 80, .4) \
        .sends(149, 80, .1, STRANGER, to="02:00:00:00:77:02")
    found = air_study.study(recorded(world, note="Ended early: a scan began."))
    assert found["band"] == "5" and found["sentence"].startswith("Most was sent on channels 36 to 48")
    assert found["sentence"].endswith("Your Wi-Fi is there.")
    text = " ".join(found["more"])
    assert "Next: channels 149 to 161, at least" in text and "Sam's phone used" in text
    assert "Channels 149 to 161 were calmer than 36 to 48" in text
    assert text.endswith("Ended early: a scan began.") and "Next door" not in json.dumps(found)
    at = {c["channel"]: c for c in found["channels"]}
    assert at[44]["busy"] == pytest.approx(.4, abs=.06) and at[100]["busy"] == 0
    assert at[36]["own"] == [sim.OWN_NAME] and at[149]["others"] == 1
    assert found["rounds"] in (6, 7)
    assert not any(w in text.lower() for w in ("bluetooth", "oven", "microwave", "free"))


def test_a_silent_band():
    found = air_study.study(recorded(World().network(), 30))
    assert found["sentence"] == "Hardly anything was heard on 5 GHz."
    assert not any("clearly" in line or "calmer" in line for line in found["more"])


def test_what_changed_in_the_middle_is_told_only_when_it_is_clear():
    world = World().network().sends(36, 80, .05).sends(36, 80, .5, since=160)
    found = air_study.study(recorded(world, 120))
    assert any("busier in the second half: channel 36 went" in line or "clearly busier in the "
               "second half" in line for line in found["more"])
    calm = air_study.study(recorded(World().network().sends(36, 80, .3), 120))
    assert not any("clearly" in line for line in calm["more"])


def test_what_the_adapter_could_not_read_is_told():
    world = World(antennas=1).network().sends(36, 80, .5, streams=2)
    assert any(line.startswith("More than that was sent on channel") for line in
               air_study.study(recorded(world, 30))["more"])


def test_two_recordings_are_compared_only_on_the_same_band():
    a = recorded(World().network().sends(36, 80, .5), 90)
    b = recorded(World().network().sends(36, 80, .05), 90)
    got = air_study.compare(a, b)
    at = {r["channel"]: r for r in got["wifi"]}
    assert at[36]["clear"] and at[36]["after"] < at[36]["before"] and not at[100]["clear"]
    assert "calmer in the second recording" in got["sentence"]
    same = air_study.compare(a, a)
    assert not any(r["clear"] for r in same["wifi"]) and same["sentence"].startswith("No channel")
    with pytest.raises(ValueError):
        air_study.compare(a, {**b, "band": "2.4"})


def test_nothing_in_it_and_a_short_one():
    empty = {**recorded(World().network(), 2), "visits": []}
    found = air_five_study.study(empty)
    assert found["channels"] == [] and "very short" in found["sentence"]
