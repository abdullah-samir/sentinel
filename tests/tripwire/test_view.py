"""What the owner reads: names, sentences, alarms, "that is all right", messages, the test of
the chain, and the command line."""
import asyncio
import json
import os
import time

import pytest

from core.config import Config
from core.radio import files
from core.radio.known import Device, Known
from core.state import boot_id
from core.tripwire import (cases, limits, notices, settings, shelf, shell, tryout, view, who,
                           words)
from core.tripwire.search import Found

from .conftest import HOME

NOW = time.time()                          # read again for every test, see this_moment
LAMP, PHONE, NEW = "02:00:00:00:00:01", "02:00:00:00:00:02", "00:00:5E:00:53:07"
BOOK = Known(devices=(
    Device(LAMP, LAMP, "192.0.2.20", "Hall lamp", "smart_home", named=True),
    Device("192.0.2.30", "", "192.0.2.30", "evil\x1b[31m<b>", "computer")))


@pytest.fixture(autouse=True)
def this_moment():
    """A run of all tests reads this file long before it comes to it, and after half an hour an
    alarm is too old for a message."""
    global NOW
    NOW = time.time()


def case(id_="aaaa", mac=LAMP, ip="192.0.2.20", ago=60.0, asked=0, doors=(), typed=False,
         spoke=False, usual=False, over=True):
    at, book = NOW - ago, cases.Book(lambda: id_)
    if asked:
        book.asked(0, at, ip, mac, Found(asked, 8.0, usual))
    for door in doors:
        book.opened(0, at, ip, mac, door)
        if spoke or typed:
            book.spoke(0, at, ip, mac, door, "nmap" if spoke else "")
        if typed:
            book.typed(0, at, ip, mac, door, True, True)
    (c,) = book.changed()
    c.update(id=id_, over=over)
    return json.loads(json.dumps(c))


def running(config, *found, on=True, **more):
    """As if the service ran and had these cases."""
    settings.switch(config, on)
    folder = shelf.live_dir(config)
    folder.mkdir(parents=True, exist_ok=True)
    files.write_json(folder / "live.json", {
        "at": time.time(), "pid": os.getpid(), "boot": boot_id(), "root": str(config.root),
        "on": on, "home": {"ip": "192.0.2.10", "iface": "wlan0", "net": "192.0.2.0/24",
                           "size": 254, "router": "192.0.2.1"},
        "doors": {"camera": "open", "telnet": "taken"}, "since": NOW - 5 * limits.DAY,
        "ears": {"ask": {"on": True, "why": ""}, "knock": {"on": True, "why": ""}},
        "askers": 9, "learning": 0, "trouble": "", "cases": list(found), **more})


# --------------------------------------------------------------------------- names
def test_a_name_comes_from_the_exact_hardware_address_only(config):
    assert who.who(config, BOOK, "192.0.2.99", LAMP)["name"] == "Hall lamp"
    stranger = who.who(config, BOOK, "192.0.2.20", "00:00:5E:00:53:01")
    assert stranger["name"].startswith("An unknown device") and not stranger["known"]
    assert "belonged to Hall lamp" in stranger["hint"]
    private = who.who(config, BOOK, "", "02:00:00:00:00:77")
    assert private["name"] == who.CHANGING
    nobody = who.who(config, None, "192.0.2.3", "")
    assert nobody["name"] == who.UNKNOWN and nobody["hint"]


def test_a_name_from_the_network_is_cleaned_and_never_sent(config):
    book = Known(devices=(Device(PHONE, PHONE, "", "bad\x1b[31m\u202ename", "phone"),))
    p = who.who(config, book, "", PHONE)
    assert "\x1b" not in p["name"] and "\u202e" not in p["name"]
    assert "name" not in p["plain"]                     # what a device calls itself stays here


# --------------------------------------------------------------------------- sentences
@pytest.mark.parametrize("c, said", [
    (case(doors=["telnet"]), "Hall lamp opened the false Telnet login"),
    (case(asked=254), "Hall lamp asked for 254 addresses in 8 seconds"),
    (case(doors=["camera"], typed=True), "Hall lamp tried to sign in at the false camera page"),
    (case(asked=254, doors=["files"], spoke=True),
     "Hall lamp searched the network and then tried the false file share"),
    (case(asked=254, doors=["files", "ftp"], typed=True),
     "Hall lamp searched the network and then tried to sign in at 2 false doors"),
    (case(doors=["camera", "ftp", "telnet"]), "Hall lamp opened 3 false doors"),
    (case(asked=30, usual=True), "Hall lamp asked for 30 addresses in 8 seconds"),
])
def test_one_sentence_says_what_happened(c, said):
    assert words.title(c, "Hall lamp") == said


def test_every_case_has_a_reason_a_meaning_and_a_step(config):
    for c in (case(doors=["telnet"]), case(asked=254), case(asked=30, usual=True),
              case(doors=["camera"], typed=True), case(asked=99, doors=["ftp"], spoke=True)):
        assert words.why(c).startswith(words.LEVELS[c["level"]]) and words.means(c)
        assert words.todo(c, True) and words.lines(c, NOW)
    crowd = {**case(doors=["ftp"]), "crowd": 9, "level": 2}
    assert "30 new visitors" in words.title(crowd, "x") and words.means(crowd)
    c = case(doors=["screen", "desktop", "shell", "stream", "files", "ftp", "telnet", "camera"],
             spoke=True)
    assert len(words.lines(c, NOW)) == 16


@pytest.mark.parametrize("s, said", [
    (0, "a second"), (45, "45 seconds"), (600, "10 minutes"), (3 * 3600, "3 hours"),
    (3 * 86400 + 5, "3 days")])
def test_lengths(s, said):
    assert words.length(s) == said


# --------------------------------------------------------------------------- the page
def test_the_headline(config):
    settings.switch(config, False)
    assert view.view(config)["headline"] == "The Tripwire is switched off"
    settings.switch(config, True)
    v = view.view(config)
    assert v["state"] == "stopped" and "systemctl" in v["why"]
    running(config)
    assert view.view(config)["headline"] == "Nobody has touched it for 5 days"
    running(config, case(ago=3 * limits.DAY, doors=["ftp"]))
    assert view.view(config)["headline"] == "Nobody has touched it for 3 days"
    running(config, case(doors=["ftp"]), case("bbbb", ago=600, doors=["ftp"], typed=True))
    v = view.view(config, BOOK)
    assert v["level"] == "bad" and v["headline"].endswith(
        "Hall lamp tried to sign in at the false FTP login")
    running(config, since=time.time())
    assert view.view(config)["headline"] == "It has begun to listen"


def test_an_old_file_or_one_of_another_box_does_not_count(config):
    running(config, at=NOW - 60)
    assert view.live(config).state == "stopped"
    running(config, root="/elsewhere")
    assert view.live(config).state == "stopped"
    running(config, boot="another")
    assert view.live(config).state == "stopped"


@pytest.mark.parametrize("broken", [[], {"cases": 5}, {"home": 7}, {"doors": []}, {"ears": 3},
                                    {"since": "x", "askers": None, "learning": []}])
def test_a_broken_file_shows_something_calm(config, broken):
    running(config, **broken if isinstance(broken, dict) else {})
    if broken == []:
        files.write_json(shelf.live_dir(config) / "live.json", [])
    assert view.view(config, BOOK)["headline"]
    assert view.own_doors(config) is not None


def test_that_is_all_right(config):
    running(config, case(asked=254))
    assert len(view.alarms(config)) == 1
    settings.expect(config, LAMP, "search", "Hall lamp", NOW)
    v = view.view(config, BOOK)
    assert not v["cases"] and len(v["fine"]) == 1 and not v["new"] and not view.alarms(config)
    assert v["headline"].startswith("Nobody has touched it")
    assert v["expected"][0]["may"] == [{"key": "search", "text": "search the network"}]
    running(config, case(asked=254, doors=["ftp"], typed=True))
    assert len(view.alarms(config)) == 1                # that was not meant
    settings.expect(config, LAMP, "all", "", NOW)
    assert not view.alarms(config) and [e.what for e in settings.load(config).expected] == ["all"]
    settings.forget(config, LAMP)
    assert view.alarms(config)


def test_an_alarm_that_was_seen_comes_back_only_when_it_gets_worse(config):
    running(config, case(asked=254, ago=60))
    settings.looked(config, NOW - 30)
    assert not view.alarms(config) and view.view(config)["cases"]
    later = {**case(asked=254, ago=60), "last": NOW}
    running(config, later)
    assert not view.alarms(config)                      # it only goes on
    running(config, {**case(asked=254, doors=["ftp"], typed=True, ago=5)})
    assert view.alarms(config)
    settings.looked(config, NOW + 10 * limits.DAY)      # the clock was wrong then
    assert view.alarms(config)
    settings.looked(config, NOW - 1)
    assert settings.load(config).seen == NOW - 1 and not view.alarms(config)
    settings.looked(config, NOW - 500)                  # a page that was open for longer
    assert settings.load(config).seen == NOW - 1


def test_seen_means_the_alarms_that_were_shown(config):
    running(config, case(asked=254, ago=60))
    shown = view.view(config)["newest"]
    running(config, case(asked=254, ago=60), case("bbbb", PHONE, doors=["ftp"], typed=True, ago=30))
    settings.looked(config, shown)                      # the button of the page before
    assert [c["id"] for c in view.alarms(config)] == ["bbbb"]
    settings.looked(config, view.view(config)["newest"])
    assert not view.alarms(config) and view.view(config)["newest"] == 0


def test_a_tripwire_that_cannot_hear_does_not_call_the_network_calm(config):
    why = "The service may not listen to the network (its unit gives it that right)."
    ears = {"ask": {"on": False, "why": why}, "knock": {"on": False, "why": why}}
    running(config, ears=ears)
    v = view.view(config)
    assert (v["headline"], v["level"]) == ("The Tripwire does not hear everything", "warn")
    assert v["ears"] == [why]                           # one reason, said once
    assert why in " ".join(shell.do(config, "status").lines)
    running(config, case(doors=["ftp"], typed=True), ears=ears)
    assert "tried to sign in" in view.view(config)["headline"]          # an alarm goes first
    settings.looked(config, NOW)
    assert view.view(config)["level"] == "warn"
    for broken in (None, [], {"ask": 5}, {"knock": {}}):
        running(config, ears=broken)
        assert view.view(config)["level"] == "good"


def test_only_the_day_that_has_changed_is_read_again(config, monkeypatch):
    settings.switch(config, True)
    for days in range(20):
        shelf.add(config, case(f"day-{days}", ago=days * limits.DAY + 60, asked=60))
    read, real = [], shelf.read_day
    monkeypatch.setattr(shelf, "read_day", lambda p: read.append(p.name) or real(p))
    assert len(view.view(config)["cases"]) == 20 and len(read) == 20
    shelf.add(config, case("today", ago=60, asked=60))
    assert len(view.view(config)["cases"]) == 21 and len(read) == 21
    files.unlink(shelf.day_files(config)[-1])
    assert len(view.view(config)["cases"]) == 20 and len(read) == 21


def test_what_root_has_switched_on_the_dashboard_can_switch_off(config, monkeypatch):
    """"sudo sentinel tripwire on" makes the files, and the lock is one of them."""
    given = []
    settings.folder(config).mkdir(parents=True)
    monkeypatch.setattr("os.geteuid", lambda: 0)
    monkeypatch.setattr("os.fchown", lambda fd, *_owner: given.append(
        os.readlink(f"/proc/self/fd/{fd}").rsplit("/", 1)[-1]))
    settings.switch(config, True)
    assert {p.name for p in settings.folder(config).iterdir()} == {".settings.lock", "settings.json"}
    assert ".settings.lock" in given and any(g.startswith(".settings.json") for g in given)


def test_the_page_asks_after_the_third_search_of_a_known_device(config):
    three = [case(f"aaa{i}", ago=i * 7200 + 60, asked=60) for i in range(3)]
    running(config, *three[:2])
    assert view.view(config, BOOK)["suggest"] == []
    running(config, *three)
    assert view.view(config, BOOK)["suggest"] == [{"id": "aaa0", "name": "Hall lamp", "n": 3}]
    assert view.view(config, None)["suggest"] == []     # a stranger is never suggested
    running(config, *three, case("bbbb", ago=60, doors=["ftp"]))
    assert view.view(config, BOOK)["suggest"] == []


def test_its_own_false_doors(config):
    assert view.own_doors(config) == ("", {})
    running(config)
    assert view.own_doors(config) == ("192.0.2.10", {8080: "Camera page"})
    running(config, on=False)
    assert view.own_doors(config) == ("", {})


# --------------------------------------------------------------------------- settings
@pytest.mark.parametrize("held", ["", "[]", "{", '{"on": 1, "doors": [], "expected": {}}',
                                  '{"expected": [5, {"mac": "x", "what": "all"}]}'])
def test_settings_that_cannot_be_read_mean_off(config, held):
    settings.folder(config).mkdir(parents=True)
    settings.path(config).write_text(held)
    s = settings.load(config)
    assert not s.on and s.expected == () and s.door("camera") and not s.door("shell")


def test_nonsense_cannot_be_chosen(config):
    with pytest.raises(ValueError):
        settings.switch_door(config, "../x", True)
    for mac, what in (("", "all"), (LAMP, "everything"), ("nonsense", "all")):
        with pytest.raises(ValueError):
            settings.expect(config, mac, what, "", NOW)


# --------------------------------------------------------------------------- messages
@pytest.fixture
def sent():
    return []


@pytest.fixture
def teller(tmp_path, monkeypatch, sent):
    config = Config(root=tmp_path, alert_enabled=True)
    monkeypatch.setattr(notices.notify, "channels", lambda cfg: ["webhook", "email"])
    monkeypatch.setattr(notices.known, "known", lambda cfg: BOOK)
    clock = [0.0]                                       # so many seconds from now
    t = notices.Teller(config, clock=lambda: time.time() + clock[0], send=lambda cfg, title, detail, items, **k:
                       sent.append((title, detail, items, k)) or t.answer)
    t.answer, t.clock = {}, clock
    return t


def test_a_message_once_and_again_when_it_gets_worse(teller, sent):
    config = teller.config
    running(config, case(asked=254))
    teller.turn()
    teller.turn()
    assert [k["only"] for *_x, k in sent] == [("webhook",), ("email",)]
    assert sent[0][0].endswith("Hall lamp asked for 254 addresses in 8 seconds")
    assert sent[0][3]["workflow"] == "tripwire" and sent[0][2][0]["severity"] == "medium"
    assert "192.0.2" not in str(sent) and LAMP not in str(sent)
    assert view.names(config) == {"aaaa": "Hall lamp"}
    assert view.news(config)[0]["title"] == "Hall lamp asked for 254 addresses in 8 seconds"
    running(config, case(asked=254, doors=["ftp"], typed=True, ago=1))
    teller.turn()
    assert len(sent) == 4 and sent[-1][2][0]["severity"] == "high"
    again = notices.Teller(config, send=teller._send)     # a restart
    again.turn()
    assert len(sent) == 4


def test_no_message_for_a_note_what_is_all_right_what_is_old_or_when_switched_off(teller, sent):
    config = teller.config
    running(config, case(doors=["ftp"]), case("bbbb", asked=254, ago=limits.LATE + 60))
    teller.turn()
    settings.expect(config, LAMP, "search", "", NOW)
    running(config, case("cccc", asked=254))
    teller.turn()
    settings.forget(config, LAMP)
    settings.tell(config, False)
    teller.turn()
    assert sent == []
    settings.tell(config, True)
    teller.turn()
    assert len(sent) == 2


def test_three_a_day_and_the_last_one_says_so(teller, sent):
    for i in range(6):
        running(teller.config, case(f"aaa{i}", asked=254))
        teller.turn()
    assert len(sent) == 2 * limits.MESSAGES_DAY
    assert [notices.LAST in detail for _t, detail, *_x in sent] == [False] * 4 + [True] * 2


def test_what_could_not_be_sent_is_tried_again(teller, sent):
    running(teller.config, case(asked=254))
    teller.answer = {"webhook": "no answer", "email": "no answer"}
    teller.turn()
    n = len(sent)
    teller.turn()
    assert len(sent) == n                               # not at once
    teller.clock[0] += 31
    running(teller.config, case(asked=254), at=time.time() + 31)
    teller.answer = {}
    teller.turn()
    assert len(sent) == n + 2


# --------------------------------------------------------------------------- the owner's test
def test_the_owners_test_goes_through_the_whole_chain(config, ports, running):
    async def go():
        async with running(("camera", "telnet", "shell")):
            for _ in range(2):                          # a second time in the same case
                said = await asyncio.to_thread(tryout.run, config)
                assert [x["ok"] for x in said["links"][:3]] == [True] * 3, said
                assert said["ok"] == ("works." in said["words"]) != ("does not hear" in said["words"])
            v = view.view(config)
            assert not v["cases"] and not v["new"] and v["fine"][0]["test"]
            assert v["fine"][0]["title"] == "Your test touched 3 false doors"
            # A test has no right to hear the network, unless root runs it.
            assert v["headline"].startswith(("It has begun", "Nobody", "The Tripwire does not hear"))
            settings.switch_door(config, "telnet", False)
        return await asyncio.to_thread(tryout.run, config)
    said = asyncio.run(asyncio.wait_for(go(), 60))
    assert not said["ok"] and "systemctl" in said["words"]
    assert HOME.ip not in said["words"]


def test_the_test_says_which_link_is_broken(config, monkeypatch):
    monkeypatch.setattr(tryout, "WAIT", .1)
    settings.switch(config, False)
    assert tryout.run(config)["words"] == "Switch the Tripwire on first."
    running(config, home={"ip": "127.0.0.1"})           # the service says it, but it is not so
    said = tryout.run(config)
    assert not said["ok"] and not said["links"][0]["ok"]
    assert not (shelf.live_dir(config) / "test.json").exists()


# --------------------------------------------------------------------------- the command line
def test_the_command_line(config, monkeypatch):
    monkeypatch.setattr(shell, "known", lambda cfg: BOOK)
    assert shell.do(config, "off").status == 0
    said = shell.do(config, "status")
    assert said.status == shell.UNKNOWN and "switched off" in said.lines[0]
    assert shell.do(config, "on").status == 0 and settings.load(config).on
    running(config, case(asked=254), case("bbbb", mac="", ip="192.0.2.30", doors=["ftp"]))
    said = shell.do(config, "status")
    assert said.status == shell.LOOK and any("taken" in x for x in said.lines)
    said = shell.do(config, "cases")
    assert len(said.lines) == 2 and "\x1b" not in "".join(said.lines) and json.dumps(said.data)
    running(config)
    assert shell.do(config, "status").status == 0
    assert shell.do(config, "cases").lines[-1] == words.SILENCE
