# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The sentences about side doors: short enough, honest, and none that leads into a hotspot."""
import itertools
import re
from dataclasses import replace

import pytest

from core.radio import doors_words as words
from core.radio.doors_rules import Door, Spot
from core.radio.known import Device
from tests.radio.helpers import START, sim

TRAP = re.compile(r"\bjoin|connect to|log in|\b(enter|type)\b", re.I)
CLAIM = re.compile(r"\bsafe\b|all clear|nobody is here|missing|\bgone\b|is open\b|!", re.I)
HOSTILE = "<b>x</b>\u202e\n\0 \U0001F600\"'" * 4
LAMP = Device("lamp", sim.LAMP, "192.0.2.30", "lamp", "smart_device", "Espressif",
              last_seen=START - 40 * 86400)
SPOT = Spot(sim.LAMP_HOTSPOT, "lamp fallback", 1, True, -81)
LEFT = Door("hotspot", LAMP, SPOT, True, "left", signs=("next", "named", "missing"))


def entry(door, **more):
    return words.entry(door, **{"first": START - 60, "last": START, "seen": 1, "looks": 2, **more})


def sentences(e):
    return [e[k] for k in ("title", "means", "todo", "why", "guests")]


def test_the_usual_case_word_for_word():
    e = entry(LEFT, seen=12, looks=20)
    assert e["title"] == "lamp opened its own hotspot, without a password"
    assert e["means"] == (
        "Smart devices do this by themselves when they cannot reach the Wi-Fi. Without a "
        "password, anybody nearby can get at the device, past your router.")
    assert e["todo"] == (
        "Unplug it and watch the Wi-Fi list on your phone. Its hotspot goes away? Plug it in "
        "again, nearer to the router. It stays? Then it is not from this device: leave it "
        "alone. It happens often: the Wi-Fi may be too weak in its place.")
    assert e["why"] == (
        "Its radio address is made from the one of this device. It is named like the device. "
        "The device did not answer that scan of your network.")
    assert (e["level"], e["now"], e["channel"], e["ssid"]) == ("bad", False, 1, "lamp fallback")
    assert e["device"] == {"key": "lamp", "name": "lamp", "mac": sim.LAMP, "ip": "192.0.2.30",
                           "kind": "smart_device"}
    assert e["id"].isalnum() and entry(LEFT)["id"] == e["id"]
    assert words.headline([e]) == "Open hotspot: lamp"


NAMES = ("lamp", "shelf-lamp-upstairs-left-behind-the-door-in-the-cellar", HOSTILE, "")
SIGNS = ("next", "named", "answered", "channel", "strength", "pushed")


def _doors():
    for where, sure, open_, sort, name, one, former, imitated in itertools.product(
            ("left", "beside", "back", "unknown", "elsewhere"), (True, False),
            (True, False, None), ("smart_device", "phone"), NAMES, (False, True), (True, False),
            (True, False)):
        device = replace(LAMP, name=name, kind=sort)
        spot = replace(SPOT, open=open_, ssid="FOREIGN")
        if where == "elsewhere":
            yield Door("elsewhere", device, spot, sure, "left", signs=("other",))
        elif one:
            yield Door("hotspot", None, spot, sure, where, imitated, SIGNS, (device, LAMP), 2)
        else:
            yield Door("hotspot", device, spot, sure, where, imitated, SIGNS, users=2,
                       former=former)


def test_every_door_there_can_be_has_fitting_words():
    for count, door in enumerate(_doors()):
        e = entry(door, seen=count % 5, minutes=count % 3 * 40, pushed=count % 2 == 0,
                  now=count % 7 == 0)
        head = words.headline([e])
        assert 0 < len(head) <= words.HEADLINE, head
        name = words.name_of(door.device) if door.device else ""
        for said in (head, *sentences(e)):
            assert said.isprintable() and not TRAP.search(said), said
            assert not CLAIM.search(said.replace(name, "") if name else said), said
            assert "FOREIGN" not in said                  # it stands in its own field only
        if door.kind == "hotspot" and door.spot.open \
                and getattr(door.device, "kind", "") != "phone":
            assert "nplug" in e["todo"]


@pytest.mark.parametrize("door, title", [
    (replace(LEFT, sure=False), "lamp probably opened its own hotspot, without a password"),
    (replace(LEFT, where="beside", sure=False, spot=replace(SPOT, open=False)),
     "lamp offers its own hotspot"),
    (replace(LEFT, device=None, sure=False, one_of=(LAMP, replace(LAMP, name="hall sensor"))),
     "One of 2 devices probably opened its own hotspot, without a password"),
    (replace(LEFT, kind="elsewhere"), "lamp was heard on another Wi-Fi")])
def test_titles(door, title):
    assert entry(door)["title"] == title


def test_an_imitated_hotspot_is_never_said_to_be_opened_by_the_device():
    beside = entry(replace(LEFT, sure=False, where="beside", imitated=True,
                           signs=("next", "joined", "channel")))
    assert "opened" not in beside["title"]
    assert beside["means"].startswith("It was in your network at the same time. Either it always "
                                      "offers a hotspot, or somebody imitates it.")
    apart = entry(replace(LEFT, sure=False, imitated=True, signs=("next", "missing", "strength")))
    assert apart["title"].startswith("lamp probably opened")
    assert "Either it cannot reach the Wi-Fi, or somebody imitates it." in apart["means"]
    assert "they hardly stand in one place" in apart["why"]


def test_a_printer_that_sleeps_was_not_in_the_network_at_the_same_time():
    printer = replace(LEFT, sure=False, where="beside", device=replace(LAMP, kind="printer"))
    asleep, awake = (entry(replace(printer, signs=("marked", sign)))["means"]
                     for sign in ("missing", "answers"))
    assert asleep.startswith("Printers, TVs and some switches always offer a hotspot.")
    assert awake.startswith("It was in your network at the same time. Printers, TVs")


def test_one_of_two_names_both():
    e = entry(replace(LEFT, device=None, sure=False, signs=("next",),
                      one_of=(LAMP, replace(LAMP, name="hall sensor"))))
    assert e["device"] is None and e["one_of"] == ["lamp", "hall sensor"]
    assert e["why"] == "Which one? lamp or hall sensor: their addresses are too much alike."
    assert words.headline([e]) == "Open hotspot: one of 2 devices"


def test_the_reasons_tell_who_looked_and_when():
    def why(*signs, **more):
        return entry(replace(LEFT, sure=False, signs=("next", *signs)), **more)["why"]
    assert "nobody has looked whether" in why() and "nobody has looked whether" in why("channel")
    assert "nobody has looked" not in why("answered") + why("silent") + why("searching")
    assert "Its hotspot was heard 65 min later." in why("answered", minutes=65)
    assert "The device answered that scan as well." in why("answered")
    assert why("missing", pushed=True).endswith("The scan may have pushed it off.")


def test_a_device_that_is_back_or_long_gone():
    assert entry(replace(LEFT, where="back", sure=False, signs=("next", "answers")))[
        "means"].endswith("It answers in your network again.")
    assert re.search(r"It was last in your network on \d+ \w{3}( \d{4})?\. Does somebody else have "
                     r"it now\?$", entry(replace(LEFT, former=True))["means"])


def test_phones_and_laptops_are_asked_to_switch_it_off_not_to_be_unplugged():
    e = entry(replace(LEFT, device=replace(LAMP, name="Sam's laptop", kind="computer")))
    assert "when somebody shares their internet" in e["means"]
    assert e["todo"] == "Not wanted? Switch the hotspot off on the device." and e["level"] == "note"


def test_only_what_is_heard_now_is_in_the_present():
    door = replace(LEFT, users=1)
    assert entry(door)["guests"] == "1 device was using it."
    assert entry(door, now=True)["guests"] == "1 device is using it."
    assert entry(replace(LEFT, users=3), now=True)["guests"] == "3 devices are using it."
    assert entry(LEFT)["guests"] == ""


def test_a_device_without_a_name_of_its_own_gets_the_end_of_its_address():
    plain = replace(LAMP, name="Espressif smart-home device", vendor="Espressif Inc.")
    assert words.name_of(plain) == "Espressif smart-home device .30"
    assert words.name_of(replace(plain, named=True)) == "Espressif smart-home device"
    assert words.name_of(replace(plain, ip="")) == "Espressif smart-home device 53:34"
    assert len(words.name_of(replace(LAMP, name="x" * 90))) == 40


# --------------------------------------------------------------------------- #
# all of them
# --------------------------------------------------------------------------- #
def _entries(*levels, kind="hotspot", open_=False):
    return [{**entry(replace(LEFT, kind=kind, spot=replace(SPOT, open=open_))), "level": x}
            for x in levels]


def test_headlines_for_several():
    two, other = _entries("bad", "warn", open_=True), _entries("note", kind="elsewhere")
    assert words.headline(two + _entries("note")) == "2 open hotspots, 3 in all"
    assert words.headline(_entries("warn") * 3) == "3 hotspots of your devices"
    assert words.headline(_entries("warn") + other) == "2 side doors"
    assert words.headline(other) == "On another Wi-Fi: lamp"
    for many in (_entries("bad", open_=True) * 64, _entries("note") * 64, other * 64):
        assert len(words.headline(many)) <= words.HEADLINE


GOOD = {"at": START, "seconds": 120, "channels": "all", "networks": 9, "own_heard": True,
        "problem": ""}
ON = {"state": "on", "channel": 6}


def picture(doors=(), checked=GOOD, known=29, now=START + 7200, **more):
    p = words.picture(list(doors), checked, known, now=now, **more)
    assert len(p["headline"]) <= words.HEADLINE and (p["state"] == "ok" or p["why"])
    return p["state"], p["headline"], p["level"], p["why"]


def test_nothing_heard_is_good_only_after_a_fresh_look_at_all_channels():
    assert picture() == ("ok", "None heard, all channels", "good", "")
    assert picture(now=START + 25 * 3600)[2] == "good"
    old = picture(now=START + 27 * 3600)
    assert old[1].startswith("Listened 15 Jan") and old[2] == "none"
    assert picture(now=START - 9 * 86400)[2] == "none"           # the clock was wrong
    assert picture(now=START + 9 * 86400, live=ON)[1:3] == ("Channel 6: none", "none")
    one = {**GOOD, "channels": [6]}
    assert picture(checked=one)[1:3] == ("Channel 6: none", "none")
    assert picture(checked=one, live=ON)[2] == "none"
    assert picture(checked={**GOOD, "channels": []})[1].startswith("Listened")


def test_an_ear_that_heard_badly_says_so():
    assert picture(checked={**GOOD, "networks": 0, "own_heard": False})[1:3] == (
        "Heard no Wi-Fi at all", "warn")
    assert picture(checked={**GOOD, "own_heard": False})[1:] == (
        "Not at home? Own Wi-Fi not heard", "none", 
        "Your own Wi-Fi was not heard. Is the router on, and the box at home?")
    assert picture(checked={**GOOD, "problem": "no adapter was free. Try again."}) == (
        "ok", "Not checked", "none", "The last scan could not listen: no adapter was free.")


def test_before_anything_was_heard():
    assert picture(ready=False)[:2] == ("waiting", "Reading the scans")
    assert picture(known=0)[:2] == ("waiting", "No known devices yet")
    never = {"checked": None, "listened": False}
    assert picture(**never)[:2] == ("waiting", "Not listened yet")
    assert picture(**never, problem="the adapter is busy")[::3] == (
        "unavailable", "The last scan could not listen: the adapter is busy.")
    assert picture(**never, live=ON)[:3] == ("ok", "Channel 6: none", "none")
    assert picture(**never, live={"state": "none", "channel": None})[0] == "waiting"


def test_doors_and_bursts_come_before_how_well_we_listened():
    deaf = {**GOOD, "networks": 0, "problem": "x"}
    assert picture(_entries("warn", "bad"), deaf)[1:3] == ("2 hotspots of your devices", "bad")
    assert picture(burst=words.burst("router", 5, START))[1:3] == (
        "5 hotspots, your router was away", "note")
    assert picture(burst=words.burst("copies", 29, START))[1:3] == (
        "29 hotspots at once: imitation?", "warn")
    assert picture(_entries("bad"), burst=words.burst("many", 10, START))[1:3] == (
        "10 hotspots of your devices", "bad")
    assert picture(burst=words.burst("router", 1, START))[1] == "1 hotspot, your router was away"


def test_the_sentence_when_nothing_was_heard():
    assert words.none_words(GOOD, 29) == (
        "No hotspot of your 29 known devices was heard. "
        "Listened for 2 min over all 2.4 GHz channels.")
    assert words.none_words({**GOOD, "seconds": None}, 29).endswith(
        "Listened over all 2.4 GHz channels.")
    assert words.none_words({**GOOD, "seconds": 45, "channels": [6]}, 1).endswith(
        "Listened for 45 s on channel 6 only.")
    assert words.none_words({**GOOD, "seconds": 150, "channels": [1, 6, 11]}, 2).endswith(
        "Listened for 2 min 30 s on channels 1, 6 and 11 only.")
    assert words.none_words({**GOOD, "channels": [], "seconds": None}, 2).endswith("Listened.")
    deaf = words.none_words({**GOOD, "networks": 0}, 29)
    assert deaf == "Listened for 2 min over all 2.4 GHz channels."      # so it proves nothing
    assert words.none_words(None, 29) == ""


def test_who_listens_between_two_scans():
    on = words.between("on", 6)
    assert "on channel 6 only" in on and "often open their hotspot on channel 1" in on
    assert "often" not in words.between("on", 1)                  # that is the one it hears
    assert "Needs the radio addition on the board." in words.between("none")
    for state in ("on", "new", "none", "version", "silent", "board", "off", "fault", "odd"):
        assert words.between(state).endswith(
            " No ear for 5 GHz. To listen there, plug in a USB stick for 5 GHz.")
        assert words.between(state, why="It is busy.").endswith(" It is busy.")
        assert words.between(state, 6, 36).endswith(
            " On 5 GHz a USB adapter listens on channel 36 only.")
        assert "nobody listens" not in words.between(state, 6, 36) \
            or "nobody listens on 2.4 GHz" in words.between(state, 6, 36)


FIVE = [36, 40, 44, 48, 149, 153, 157]


@pytest.mark.parametrize("checked, said", [
    ({"five": FIVE, "bands": {"2.4": "listened", "5": "listened"}},
     "Listened for 2 min over all 2.4 GHz channels and on 7 channels of 5 GHz"),
    ({"five": [36], "bands": {"2.4": "listened", "5": "listened"}, "channels": [6]},
     "Listened for 2 min on channel 6 and on channel 36 (5 GHz)"),
    ({"five": [36], "bands": {"2.4": "none", "5": "listened"}, "channels": []},
     "Listened for 2 min on channel 36 (5 GHz) only"),
    ({"five": [36, 40], "bands": {"2.4": "none", "5": "listened"}, "channels": []},
     "Listened for 2 min on channels 36 and 40 of 5 GHz only"),
    ({"five": FIVE, "bands": {"2.4": "listened", "5": "searched"}},
     "Listened for 2 min over all 2.4 GHz channels, and looked for networks on 5 GHz"),
    ({"five": FIVE, "bands": {"2.4": "searched", "5": "searched"}, "seconds": None},
     "Looked for networks on 2.4 and 5 GHz, but could not listen"),
    ({"five": [], "bands": {"2.4": "searched", "5": "none"}, "seconds": None},
     "Looked for networks on 2.4 GHz, but could not listen")])
def test_how_it_listened_names_the_bands(checked, said):
    assert words.how({**GOOD, **checked}) == said


def test_good_news_need_time_on_every_channel():
    both = {**GOOD, "five": FIVE, "bands": {"2.4": "listened", "5": "listened"}}
    assert picture(checked=both)[1:3] == ("None heard, all channels", "good")
    assert picture(checked={**both, "seconds": 30})[2] == "none"       # divided among twenty
    assert picture(checked={**both, "seconds": 30,
                            "bands": {"2.4": "listened", "5": "searched"}})[2] == "good"
    searched = {**both, "seconds": None, "bands": {"2.4": "searched", "5": "searched"}}
    assert picture(checked=searched)[1:3] == (f"Searched {words.day(START, START)}", "none")
    assert picture(checked={**searched, "networks": 0})[3] == (
        "The last search found no Wi-Fi network at all.")


def test_a_question_and_the_bursts():
    assert words.question(5) == ("5 of your devices use an access point that is not known as "
                                 "yours. Is it yours?")
    assert words.question(1).startswith("1 of your devices uses ")
    for kind in ("router", "copies", "many"):
        b = words.burst(kind, 7, START)
        assert (b["kind"], b["count"], b["at"]) == (kind, 7, START) and b["title"] and b["means"]
        assert not TRAP.search(b["title"] + b["means"] + b["todo"])
    assert words.burst("many", 7, START)["todo"].startswith("Was the name or the password")
