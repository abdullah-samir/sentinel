# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Another Wi-Fi network from the panel: what the service says about it, the row, the list, the
question, and how a change goes and ends. The service here is a stand-in with a socket of its own;
the last test has the real one, with a stand-in for the radio."""
from __future__ import annotations

import json
import socket
import threading
import time
from dataclasses import replace
from datetime import timedelta, timezone

import pytest

from core import provisioning_ipc as ipc
from core import wifi_choice
from core.provisioning_backend import MockBackend
from core.provisioning_net import JoinResult
from core.provisioning_service import ProvisioningService
from display import actions_pi, facts_wifi as W
from display import idle, net_sheets, wifi_sheets
from display import facts as F
from display import facts_net as N
from display.actions import Answer
from display.facts import Facts
from display.gfx import Canvas
from display.model import (Dropout, Job, Model, Network, Repair, Running, SavedWifi, Wifi,
                           WifiChange)
from display.pages import Clock, Look, View, compose
from tests.display.fakes import NOW, Rig
from tests.display.test_facts import asked, sysfs  # noqa: F401 - fixtures
from tests.display.test_net import READY, T, gone, here, text_of  # noqa: F401 - a fixture too
from tests.display.test_pi import hold, machine, page, shown, walk, words  # noqa: F401

CLOCK = Clock(NOW, T)
HOME, LAB, HALL = "Workshop", "Example Lab", "Hall"
SAVED = (SavedWifi("u1", HOME, 78, True), SavedWifi("u2", LAB, 64), SavedWifi("u3", HALL, 31))
KNOWN = Wifi("ok", HOME, "u1", SAVED, NOW)
USUAL = replace(READY, wifi=KNOWN)
SCANNING = Running("Full audit", "192.0.2.0/24", NOW, began="2026-03-14T14:07:00Z")


def having(m=USUAL, **more):
    return replace(m, wifi=replace(m.wifi, **more))


def change(step="", ok=True, back=None, words="", since=T - 9, number=3, to=LAB):
    return WifiChange(number, to, HOME, step, since, None if step else T - 2, ok, back, words)


def at(name, uuid, **more):
    """Connected to that network."""
    return {"name": name, "uuid": uuid, "networks": tuple(
        replace(n, now=n.uuid == uuid) for n in SAVED), **more}


# --------------------------------------------------------------------------- #
# what the service says
# --------------------------------------------------------------------------- #
class Service:
    """A socket that answers each action with what ``answers`` has for it: a dict, bytes, or None
    for nothing at all."""

    def __init__(self, path):
        self.answers, self.heard, self._held = {}, [], []
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.bind(str(path))
        self.socket.listen(8)
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        while True:
            try:
                line = self.socket.accept()[0]
            except OSError:
                return
            asked = json.loads(line.makefile("rb").readline())
            self.heard.append(asked)
            said = self.answers.get(asked["action"], {"ok": False, "error": ipc.UNKNOWN_ACTION})
            if callable(said):
                said = said()
            if said is None:
                self._held.append(line)             # it stays open, without a word
                continue
            line.sendall(said if isinstance(said, bytes) else json.dumps(said).encode() + b"\n")
            line.close()


@pytest.fixture
def service(tmp_path, monkeypatch):
    path = tmp_path / "service.sock"
    monkeypatch.setenv("SENTINEL_PROV_SOCKET", str(path))
    service = Service(path)
    yield service
    service.socket.close()


def network(ssid, signal, saved="", **more):
    return {"ssid": ssid, "signal": signal, "security": "WPA2", "open": False, "saved": saved,
            "now": False, "login": False, **more}


FULL = {"ok": True, "iface": "wlan0", "now": {"ssid": HOME, "uuid": "u1", "signal": 78},
        "networks": [network("Next door", 90), network(HALL, 31, "u3"), network(LAB, 64, "u2"),
                     network(HOME, 78, "u1", now=True), network("Office", 60, login=True)],
        "looked_at": NOW.timestamp(), "busy": "", "blocked": "", "change": None}


def read(config, clock=lambda: T):
    facts = Facts(config, sources=W.SOURCES, clock=clock)
    facts.refresh("wifi")
    assert not facts.model().failed
    return facts


def test_the_saved_ones_in_reach_the_strongest_first(config, service):
    service.answers["wifi"] = FULL
    got = read(config).model().wifi
    assert got == replace(KNOWN, looked=NOW.astimezone(timezone.utc))
    assert service.heard == [{"action": "wifi"}]        # the question makes nobody listen anew


def test_the_present_one_is_there_even_if_the_list_is_older(config, service):
    service.answers["wifi"] = {**FULL, "networks": FULL["networks"][:3]}
    got = read(config).model().wifi
    assert [(n.name, n.now) for n in got.networks] == [(HOME, True), (LAB, False), (HALL, False)]
    assert got.networks[0].signal == 78
    service.answers["wifi"] = {**FULL, "now": {**FULL["now"], "signal": 0}, "networks": []}
    assert read(config).model().wifi.networks == (SavedWifi("u1", HOME, None, True),)
    service.answers["wifi"] = {**FULL, "now": None, "networks": []}
    got = read(config).model().wifi
    assert (got.state, got.name, got.networks) == ("ok", "", ())


def test_a_service_that_is_older_and_one_that_is_not_there(config, service, monkeypatch):
    assert read(config).model().wifi == Wifi("no", blocked=wifi_choice.RESTART_ONCE)
    silent = Wifi("no", blocked=wifi_choice.SILENT)
    monkeypatch.setattr(W, "ASK_S", .3)
    for answer in ({"ok": False, "error": "internal error"}, None, b"", b"{\n", b"[]\n"):
        service.answers["wifi"] = answer
        assert read(config).model().wifi == silent
    monkeypatch.setenv("SENTINEL_PROV_SOCKET", "/nonexistent/here.sock")
    assert read(config).model().wifi == silent


def test_the_times_of_a_change_do_not_jump_with_the_clock(config, service, monkeypatch):
    """The Pi has no clock of its own: with the internet behind the new network the time of day
    can jump by months."""
    wall, t = [1000.0], [500.0]
    monkeypatch.setattr(W.time, "time", lambda: wall[0])
    going = {"id": 3, "to": LAB, "from": HOME, "state": "trying", "since": 990.0, "at": 990.0,
             "result": "", "back": None, "words": ""}
    service.answers["wifi"] = lambda: {**FULL, "busy": "changing", "change": going}
    facts = read(config, lambda: t[0])
    c = facts.model().wifi.change
    assert (c.number, c.to, c.before, c.step, c.since, c.ended) == (3, LAB, HOME, "trying", 490.0,
                                                                     None)
    wall[0], t[0] = 9e6, 503.0
    going.update(state="checking")
    facts.refresh("wifi")
    assert facts.model().wifi.change.since == 490.0 and facts.model().wifi.changing
    going.update(state="done", at=9e6 - 1, result="ok", words="It works.")
    service.answers["wifi"] = {**FULL, "change": going}
    facts.refresh("wifi")
    w = facts.model().wifi
    assert (w.change.step, w.change.ended, w.change.ok, w.changing) == ("", 502.0, True, False)
    t[0] += 60
    facts.refresh("wifi")
    assert facts.model().wifi == w                      # nothing that would draw a new picture


@pytest.mark.parametrize("odd", [
    {"networks": None, "now": "x", "change": [], "looked_at": "soon", "busy": 7, "blocked": None},
    {"networks": [None, 3, {}, {"saved": 5}, {"saved": "a", "ssid": 7, "signal": "x"},
                  {"saved": "a"}], "now": {"uuid": 9, "ssid": None}, "looked_at": 1e300},
    {"networks": {"a": 1}, "now": {"uuid": "u", "signal": 10**400}, "looked_at": -1e18},
    {"change": {"id": "x", "to": 4, "state": "asleep", "since": None, "at": float("inf"),
                "back": "no", "words": 3}},
    {"change": {"state": "trying", "since": -1e308}, "busy": "changing"}])
def test_an_answer_that_makes_no_sense(config, service, odd):
    service.answers["wifi"] = {**FULL, **odd}
    m = replace(USUAL, wifi=read(config).model().wifi)
    assert m.wifi.state == "ok"
    for sheet in (wifi_sheets.WifiSheet(), wifi_sheets.Use("u2")):
        sheet.draw(m, CLOCK, 0.0)
    shown("network", m)


def test_how_often_it_is_asked(config, service):
    source, = W.SOURCES
    assert source.late and source.every >= 600 and source.pages == ("network",)
    service.answers["wifi"] = FULL
    facts = read(config)
    assert W.pace(facts) == W.OPEN_S
    for more in ({"busy": "looking"}, {"busy": "changing"}):
        service.answers["wifi"] = {**FULL, **more}
        facts.refresh("wifi")
        assert W.pace(facts) == W.MOVES_S
    del service.answers["wifi"]
    facts.refresh("wifi")
    assert W.pace(facts) == W.SILENT_S > W.ASK_S


def test_a_service_that_hangs_keeps_nobody_waiting(config, service, monkeypatch):
    """The panel reads its data beside the drawing; a page only gets what is known."""
    assert W.ASK_S <= 5
    monkeypatch.setattr(W, "ASK_S", 2.0)
    service.answers["wifi"] = None
    facts = Facts(config, sources=(F.Source("now", lambda facts: {}, 1, 1), *W.SOURCES))
    facts.start()
    try:
        end = time.monotonic() + 20
        while not service.heard and time.monotonic() < end:
            time.sleep(.01)
        assert service.heard
        began = time.monotonic()
        m = facts.model()
        facts.look_at("network")
        assert time.monotonic() - began < W.ASK_S / 2
        assert m.ready and m.late == ("wifi",) and m.wifi == Wifi()
        while facts.model().late and time.monotonic() < end:
            time.sleep(.02)
        assert facts.model().wifi.state == "no"
    finally:
        facts.stop()


def test_a_change_of_the_network_is_no_dropout(config, here):  # noqa: F811
    moves = [False]

    def wifi(facts):
        return {"wifi": Wifi("ok", busy=moves[0])}
    # as it is while another page is open: nobody would look for a quarter of an hour
    facts = Facts(config, sources=(F.Source("wifi", wifi, 900, 900, direct=True), N.SOURCES[1]),
                  clock=lambda: here.t)
    facts.cache.update(here.facts.cache)

    def pass_(seconds):
        for _ in range(seconds // 10):
            here.t += 10
            facts.read_due()
    route = here.folder / "proc" / "net" / "route"
    there = route.read_text()
    pass_(20)
    moves[0] = True                                     # somebody asked for it in the dashboard
    route.write_text("Iface\tDestination\n")
    pass_(60)
    assert facts.model().wifi.changing and facts.model().fault == "link"
    route.write_text(there)
    moves[0] = False
    pass_(60)
    assert not facts.model().wifi.changing and facts.model().dropouts == ()
    route.write_text("Iface\tDestination\n")            # without anybody's doing it is one
    pass_(60)
    assert len(facts.model().dropouts) == 1


# --------------------------------------------------------------------------- #
# what the panel asks for
# --------------------------------------------------------------------------- #
def test_the_service_is_asked_for_exactly_this(service, monkeypatch):
    monkeypatch.setattr(actions_pi.time, "sleep", lambda s: None)
    service.answers = {"wifi_look": {"ok": True, "state": "looking"},
                       "wifi_use": {"ok": True, "state": "changing", "id": 4}}
    assert actions_pi.look_for_wifi() == Answer(True)
    seen = [KNOWN, having(change=change(number=3)).wifi, having(change=change("trying",
            number=4)).wifi, Wifi("no"), having(change=change("returning", number=4)).wifi,
            having(change=change(number=4, ok=False, back=True)).wifi]
    uuid = "00000000-0000-4000-8000-000000000002"
    assert actions_pi.use_wifi(uuid, lambda: seen.pop(0)) == Answer(True) and not seen
    assert service.heard == [{"action": "wifi_look"},
                             {"action": "wifi_use", "uuid": uuid, "stay": False}]
    for heard in service.heard:                         # and the real one takes it as it is
        assert ipc.validate_request(heard) == (True, "", heard)


@pytest.mark.parametrize("answer, said", [
    ({"ok": False, "error": "A scan is running."}, "A scan is running."),
    ({"ok": False, "error": ipc.UNKNOWN_ACTION}, "restarted once"),
    (b"", "does not answer"), ({"ok": False}, "does not answer"), ({}, "does not answer")])
def test_a_no_is_said_in_words(service, answer, said):
    service.answers = {"wifi_use": answer, "wifi_look": answer}
    for got in (actions_pi.use_wifi("u2", lambda: pytest.fail("nothing was begun")),
                actions_pi.look_for_wifi()):
        assert not got.ok and said in " ".join(got.lines)


@pytest.mark.parametrize("now, waited", [
    (having(change=change("trying")).wifi, actions_pi.WIFI_WAIT_S),     # it hangs
    (KNOWN, actions_pi.WIFI_LOST_S),                                    # it has forgotten it
    (Wifi("no"), actions_pi.WIFI_WAIT_S)])
def test_nobody_waits_for_ever(service, monkeypatch, now, waited):
    t = [0.0]
    monkeypatch.setattr(actions_pi.time, "monotonic", lambda: t[0])
    monkeypatch.setattr(actions_pi.time, "sleep", lambda s: t.__setitem__(0, t[0] + s))
    monkeypatch.setattr(wifi_choice, "use", lambda uuid, **more: {"ok": True, "id": 3})
    got = actions_pi.use_wifi("u2", lambda: now)
    assert not got.ok and "did not say" in got.lines[0] and waited <= t[0] <= waited + 1


# --------------------------------------------------------------------------- #
# the row and the list
# --------------------------------------------------------------------------- #
def rows(m):
    return {b.name: b for b in page("network").blocks(m, CLOCK)}


def test_the_row_names_the_present_network_and_stands_below_restart():
    names = list(rows(USUAL))
    assert names.index("wifi") == names.index("restart") + 1
    assert f"Wi-Fi {HOME}" in shown("network", USUAL)
    assert "Wi-Fi not connected" in shown("network", gone("link", having(name="", uuid="")))
    # without the service, the interfaces say it
    assert "Wi-Fi Workshop" in shown("network", replace(USUAL, wifi=Wifi("no")))
    m = gone("link", replace(USUAL, wifi=Wifi()))
    m = replace(m, network=replace(m.network, links=(replace(m.network.links[0], ssid=""),)))
    assert "Wi-Fi not connected" in shown("network", m)
    assert "not connected" not in shown("network", replace(USUAL, wifi=Wifi(), network=Network()))
    # it is there whatever is wrong, and on a panel that changes nothing
    for m in (gone("link", USUAL), replace(USUAL, readonly=True), replace(USUAL, wifi=Wifi("no")),
              replace(USUAL, repair=Repair())):
        assert rows(m)["wifi"].on_ok
    assert "wifi" not in rows(replace(USUAL, repair=Repair(True, "services", T)))


def test_the_list_marks_the_present_one_and_offers_the_others():
    sheet = wifi_sheets.WifiSheet()
    text = words(sheet, USUAL)
    assert f"Saved, in reach 14:07 {HOME} connected {LAB} strong {HALL} weak" in text
    assert "page Interfaces" in text
    offered = [b.name for b in sheet.blocks(USUAL, CLOCK) if b.on_ok]
    assert offered == ["network u2", "network u3"]


def test_a_read_only_panel_shows_it_and_changes_nothing(config, monkeypatch):
    asked_for = []
    for action in ("look", "use"):
        monkeypatch.setattr(wifi_choice, action, lambda *a, action=action, **more: asked_for.append(
            action) or {"ok": True})
    rig = Rig(config, USUAL, readonly=True).begin().go("network")
    text = shown("network", rig.app.model())
    assert "Wi-Fi" in text and "Restart" not in text
    press_on(rig, "wifi")
    rig.finish_jobs()
    assert asked_for == ["look"]                        # to look is no change
    said = words(rig.app.overlay, rig.app.model())
    assert LAB in said and "read-only" in said
    assert not any(b.on_ok for b in rig.app.overlay.blocks(rig.app.model(), CLOCK))
    wifi_sheets.use(rig.app, "u2")                      # not even if somebody got that far
    assert not rig.jobs and asked_for == ["look"]


def test_without_the_service_the_list_says_why():
    sheet, m = wifi_sheets.WifiSheet(), replace(USUAL, wifi=Wifi(
        "no", blocked=wifi_choice.RESTART_ONCE))
    assert "restarted once" in words(sheet, m) and not any(b.on_ok for b in sheet.blocks(m, CLOCK))
    assert "Reading" in words(sheet, replace(USUAL, wifi=Wifi()))
    assert "does not answer" in words(sheet, replace(USUAL, wifi=Wifi(), failed=("wifi",)))


def test_while_it_cannot_be_changed_the_reason_is_there_instead():
    m = having(blocked="A scan is running.")
    for sheet in (wifi_sheets.WifiSheet(), wifi_sheets.Use("u2")):
        assert "A scan is running." in words(sheet, m) and LAB in words(sheet, m)
        assert not any(b.on_ok for b in sheet.blocks(m, CLOCK))


def test_no_saved_network_in_reach():
    empty = having(name="", uuid="", networks=())
    assert "No saved network is in reach" in words(wifi_sheets.WifiSheet(), empty)
    looking = words(wifi_sheets.WifiSheet(), having(empty, looking=True))
    assert "Looking" in looking and "No saved network" not in looking


def test_the_list_does_not_move_when_the_look_is_over():
    sheet = wifi_sheets.WifiSheet()
    heights = [[b.height for b in sheet.blocks(m, CLOCK)] for m in (
        USUAL, having(looking=True), having(looked=None))]
    assert heights[0] == heights[1] == heights[2]


# --------------------------------------------------------------------------- #
# with the buttons
# --------------------------------------------------------------------------- #
def press_on(rig, name):
    for _ in range(40):
        if rig.app._shown().focus == name:
            rig.tap("ok")
            return
        rig.tap("down")
    raise AssertionError(name)


def on_screen(rig):
    return text_of(rig.app.frame(rig.app.model(), rig.t))


@pytest.fixture
def rig(config, monkeypatch):
    """On the page Network. ``rig.asked`` has what the service was asked for; ``rig.sees``: what
    it says about itself, one for each look, while a change goes on."""
    rig = Rig(config, USUAL).begin()
    rig.asked, rig.sees = [], []
    rig.answer = {"ok": True, "state": "changing", "id": 3}

    def look(*, timeout):
        rig.asked.append("look")
        return {"ok": True}

    def use(uuid, *, timeout):
        rig.asked.append(uuid)
        return rig.answer

    def refresh():
        if rig.app.job and rig.sees:
            rig.facts.value = replace(rig.facts.value, **rig.sees.pop(0))
    rig.facts.on_refresh = refresh
    monkeypatch.setattr(wifi_choice, "look", look)
    monkeypatch.setattr(wifi_choice, "use", use)
    monkeypatch.setattr(actions_pi.time, "sleep", lambda s: None)
    return rig.go("network")


def ends(rig, name=LAB, uuid="u2", **more):
    """The service works, and ends like that."""
    now = rig.t
    rig.sees = [{"wifi": replace(KNOWN, **at("", ""), change=change("trying", since=now))},
                {"wifi": replace(KNOWN, **at(name, uuid), change=replace(
                    change(**more), since=now, ended=now))}]


def test_each_opening_asks_for_a_fresh_look_once(rig):
    press_on(rig, "wifi")
    assert rig.overlay == "WifiSheet" and rig.asked == []       # nothing on the panel's own thread
    assert "Looking" in on_screen(rig) and LAB in on_screen(rig)
    assert rig.app._rate(rig.app.model(), rig.t) == 4
    rig.finish_job()
    assert rig.asked == ["look"] and ("wifi",) in rig.facts.refreshed
    rig.wait(.2)
    assert "Saved, in reach" in on_screen(rig) and not rig.app.overlay.moving
    press_on(rig, "network u3")
    rig.tap("left")
    assert rig.overlay == "WifiSheet" and not rig.jobs          # back on the list
    rig.tap("left")
    press_on(rig, "wifi")
    rig.finish_jobs()
    assert rig.asked == ["look"] * 2
    rig.tap("left")
    rig.facts_are(wifi=replace(KNOWN, busy=True))
    assert "wifi" not in [b.name for b in rig.app._layout().blocks if b.ok]
    wifi_sheets.open_list(rig.app)
    assert not rig.jobs                                         # not while it changes


def choose(rig, uuid="u2"):
    press_on(rig, "wifi")
    rig.finish_jobs()
    rig.asked.clear()
    press_on(rig, f"network {uuid}")
    assert rig.overlay == "Use"


def test_it_is_held_and_then_shows_how_it_goes_and_how_it_went(rig):
    choose(rig)
    text = on_screen(rig)
    assert LAB in text and f"goes back to {HOME}" in " ".join(text.split())
    rig.tap("ok", "right")
    rig.wait(3)
    assert not rig.jobs and rig.overlay == "Use"                # a short press does nothing
    ends(rig, words=f"The box is on {LAB} now.")
    hold(rig, "use")
    assert rig.overlay == "WifiSheet" and rig.app.job.what == "wifi" and not rig.asked
    assert "Changing" in on_screen(rig) and rig.app._rate(rig.app.model(), rig.t) == 4
    assert not any(b.name.startswith("network") and b.on_ok for b in rig.app._layout().blocks)
    rig.finish_job()
    assert rig.asked == ["u2"] and rig.app.job is None
    assert rig.overlay == "WifiSheet"                           # it says it itself
    text = on_screen(rig)
    assert "The box is on Example Lab now." in text.replace("  ", " ") and "Changing" not in text
    assert ("network", "links", "dropouts", "wifi") in rig.facts.refreshed


@pytest.mark.parametrize("leave", [1, 2, 3])
def test_who_has_left_the_list_gets_a_message(rig, leave):
    choose(rig)
    ends(rig, HOME, "u1", ok=False, back=True, words=f"The password is wrong. Back on {HOME}.")
    hold(rig, "use")
    rig.tap(*("left", "left", "right")[:leave])
    if leave == 1:
        assert rig.app.page.name == "network" and "Changing" in on_screen(rig)
        assert "Restart" not in on_screen(rig)
    rig.wait(rig.app.prefs.sleep_s + 1)
    assert rig.app.asleep
    rig.finish_job()
    assert not rig.app.asleep and rig.app.overlay.title == "Not changed"
    assert "The password is wrong" in on_screen(rig).replace("  ", " ")
    rig.wait(.1)
    rig.tap("ok")
    assert rig.overlay == ""


def test_stuck_on_the_new_network_is_told_in_the_list(rig):
    choose(rig)
    ends(rig, ok=False, back=False, words="There is no internet. It cannot go back.")
    hold(rig, "use")
    rig.finish_job()
    assert rig.overlay == "WifiSheet" and "It cannot go back." in " ".join(on_screen(rig).split())


def test_the_screen_stays_on_while_the_list_shows_a_change(rig):
    choose(rig)
    ends(rig)
    hold(rig, "use")
    rig.wait(rig.app.prefs.sleep_s + 30)
    assert not rig.app.asleep


def test_a_refusal_is_told(rig):
    choose(rig)
    rig.answer = {"ok": False, "error": "A scan is running."}
    hold(rig, "use")
    rig.finish_job()
    assert rig.app.overlay.title == "Not changed" and "A scan is running." in on_screen(rig)
    rig.wait(.1)
    rig.tap("ok")
    assert rig.overlay == "WifiSheet"


@pytest.mark.parametrize("begun", [True, False])
def test_what_nobody_knows_is_not_said(rig, begun, monkeypatch):
    """The service has said nothing about the end, or was gone again right after it."""
    unknown = Answer(True) if begun else Answer(False, (actions_pi.WIFI_UNKNOWN,))
    choose(rig)
    rig.sees = [{"wifi": Wifi("no")}]
    monkeypatch.setattr(actions_pi, "use_wifi", lambda uuid, see: unknown)
    hold(rig, "use")
    rig.finish_job()
    assert rig.app.overlay.title == "Wi-Fi" and "did not say how it went" in " ".join(
        on_screen(rig).split())


def test_work_that_breaks_is_told(rig, monkeypatch):
    def broken(*args, **more):
        raise RuntimeError
    monkeypatch.setattr(actions_pi, "use_wifi", broken)
    choose(rig)
    hold(rig, "use")
    with pytest.raises(RuntimeError):
        rig.finish_job()
    rig.app.step()
    assert rig.app.overlay.title == "Not changed" and rig.app.job is None


@pytest.mark.parametrize("more", [
    {"running": SCANNING}, {"updating": NOW}, {"wifi": replace(KNOWN, **at(HALL, "u3"))},
    {"wifi": replace(KNOWN, networks=SAVED[:1])}, {"wifi": replace(KNOWN, looking=True)},
    {"wifi": replace(KNOWN, blocked="Not now.")}, {"wifi": Wifi("no")}])
def test_what_changes_under_the_finger_stops_it(rig, more):
    choose(rig)
    while rig.app._shown().focus != "use":
        rig.tap("down")
    rig.down("ok")
    rig.wait(1)
    rig.facts_are(**more)
    rig.wait(2)
    rig.up("ok")
    assert not rig.jobs and rig.app.job is None


def test_the_question_when_it_cannot_be_asked():
    ask = wifi_sheets.Use("u2")

    def offered(m):
        return any(b.on_ok for b in ask.blocks(m, CLOCK))
    assert offered(USUAL)
    for m, said in ((having(networks=SAVED[:1]), "not in reach any more"),
                    (having(**at(LAB, "u2")), "is connected to it"),
                    (having(looking=True), "Still looking"),
                    (having(busy=True), "It changes now"),
                    (replace(USUAL, job=Job("mgmt", 0)), "Busy: Hotspot"),
                    (replace(USUAL, job=Job("scan", 0)), "Connect Busy If"),
                    (replace(USUAL, repair=Repair(True, "driver", T)), "Restarting now")):
        assert not offered(m) and said in words(ask, m)


CHIP = "the built-in Wi-Fi chip (wlan2)"


def test_the_bands_come_from_the_service(config, service):
    service.answers["wifi"] = {**FULL, "networks": [
        network(HOME, 78, "u1", now=True, bands={"5": 40, "2.4": 78}, iface=""),
        network(LAB, 64, "u2", bands={"5": 64}, iface="wlan2", **{"with": CHIP}),
        network(HALL, 31, "u3", bands="odd")]}
    got = read(config).model().wifi.networks
    assert [(n.name, n.bands, n.way) for n in got] == [
        (HOME, ("2.4", "5"), ""), (LAB, ("5",), CHIP), (HALL, (), "")]
    # where nobody hears 5 GHz the band goes without saying
    service.answers["wifi"] = {**FULL, "networks": [
        network(HOME, 78, "u1", now=True, bands={"2.4": 78}, iface="")]}
    assert [n.bands for n in read(config).model().wifi.networks] == [()]


def test_a_network_that_only_the_other_adapter_hears():
    """The question names that adapter, and says that the box stays where it is if it fails."""
    m = having(networks=(replace(SAVED[0], bands=("2.4", "5")),
                         replace(SAVED[1], bands=("5",), way=CHIP),
                         replace(SAVED[2], bands=("2.4", "5"))))
    listed = words(wifi_sheets.WifiSheet(), m)
    assert "weak, 2.4+5" in listed and "5 GHz" in listed
    asked = words(wifi_sheets.Use("u2"), m)
    assert f"The box joins it with {CHIP}." in asked and "It is on 5 GHz." in asked
    assert f"If it does not work, the box stays on {HOME}." in asked and "goes back" not in asked
    before = words(wifi_sheets.Use("u2"), USUAL)
    assert "GHz" not in before and "goes back to" in before


def test_the_question_says_what_it_costs():
    ask = wifi_sheets.Use("u2")
    assert "The update of the data breaks off." in words(ask, replace(USUAL, updating=NOW))
    assert "The setup hotspot closes" not in words(ask, USUAL)
    assert "The setup hotspot closes" in words(ask, replace(USUAL, provisioning=replace(
        USUAL.provisioning, label="HOTSPOT UP")))
    alone = words(ask, having(name="", uuid="", networks=SAVED[1:]))
    assert "goes back" not in alone and "The dashboard is away" in alone
    for m in (USUAL, replace(USUAL, updating=NOW)):             # in view without a press
        sheet = wifi_sheets.Use("u2")
        assert sheet.draw(m, CLOCK, 0.0).asks and sheet.view.focus == "use"


# --------------------------------------------------------------------------- #
# how it goes and how it went
# --------------------------------------------------------------------------- #
def test_the_steps():
    def text(step):
        m = having(**at("", ""), change=change(step, since=T - 47))
        said = shown("network", m)
        assert "Restart " not in said and "not connected to any network" not in said
        assert page("network").moving(m)
        return words(wifi_sheets.WifiSheet(), m)
    assert text("trying").startswith(f"Changing 0:47 {LAB} Is there internet?")
    assert text("checking").startswith(f"Changing 0:47 {LAB} Is there internet?")
    assert text("returning").startswith(f"Returning 0:47 {LAB} {HOME}")
    # the order is given, and the service has not said a word yet
    begins = replace(USUAL, job=Job("wifi", T - 1))
    assert words(wifi_sheets.WifiSheet(), begins).startswith("Changing 0:01 The new network")
    for m in (begins, replace(begins, wifi=Wifi("no", blocked="It does not answer."))):
        assert "Changing" in shown("network", m) and "wifi" in rows(m)


def test_everywhere_else_it_is_no_fault():
    """On System and on the dark screen, as while Restart is at work."""
    m = replace(gone("link", USUAL, dropouts=(Dropout(NOW, None, ("link",)),)),
                wifi=replace(KNOWN, **at("", ""), change=change("trying")))
    for text in (shown("system", m), text_of(idle.picture(m, CLOCK))):
        assert "Reconnecting" in text and "since" not in text and "No network" not in text


def test_restart_waits_until_it_is_over():
    row = net_sheets.Ask().blocks(having(busy=True), CLOCK)[0]
    assert row.name == "restart" and row.on_ok is None
    assert "Busy: Wi-Fi" in words(net_sheets.Ask(), having(busy=True))
    assert "Busy: Wi-Fi" == Job("wifi", 0).busy


def result(m, t=T):
    said = wifi_sheets.outcome(m, Clock(NOW, t))
    return said and (said.ok, " ".join(said.lines))


def test_the_result_stays_until_it_is_old_news():
    good = having(**at(LAB, "u2"), change=change(words="It works."))
    assert result(good) == (True, "It works.") and result(having(good, looking=True))
    assert result(having(good, **at(HALL, "u3"))) is None       # another change since
    assert result(good, T + 3600) is None and result(good, T - 60) is None
    assert result(having(good, busy=True)) is None
    bad = having(change=change(ok=False, back=True, words="No."))
    assert result(bad) == (False, "No.") and result(USUAL) is None
    assert result(having(bad, **at(LAB, "u2"))) is None         # it worked later after all
    stuck = having(**at(LAB, "u2"), change=change(ok=False, back=False, words="It cannot go back."))
    assert result(stuck) == (False, "It cannot go back.")
    for m in (having(good, change=change()), having(change=change(ok=False))):
        assert LAB in result(m)[1]                              # the service had no words


@pytest.mark.parametrize("now, ok, back, title", [
    ((LAB, "u2"), True, None, "Wi-Fi changed"), ((HOME, "u1"), False, True, "Not changed"),
    ((HOME, "u1"), False, None, "Not changed"),                 # it never left it
    ((HALL, "u3"), False, False, "Wi-Fi"), ((LAB, "u2"), False, False, "Wi-Fi"),
    (("", ""), False, False, "Not connected"),
    (("", ""), False, None, "Not connected")])                  # there was none before
def test_the_title_of_the_message(now, ok, back, title):
    m = having(**at(*now), change=change(ok=ok, back=back))
    got = wifi_sheets.at_the_end(wifi_sheets.outcome(m, CLOCK), m.wifi.change, m.wifi.name)
    assert (got.title, got.good) == (title, ok)
    assert any(what == f"text {title!r}" for what, _, _ in got.draw(m, CLOCK, 0.0).canvases[0].ink)


# --------------------------------------------------------------------------- #
# odd data
# --------------------------------------------------------------------------- #
LONG = "W" * 32
MANY = tuple(SavedWifi(f"n{i}", LONG if i % 3 else "مقهى \U0001F4F6\x00", i * 5, i == 4)
             for i in range(20))
ODD = {
    "never asked": Wifi(), "empty": Wifi("ok"), "no names": Wifi("ok", networks=(
        SavedWifi("a"), SavedWifi("b", now=True))),
    "many": Wifi("ok", LONG, "n4", MANY, NOW - timedelta(days=400), blocked="Words " * 60),
    "looks": Wifi("ok", LONG, "n4", MANY, looking=True),
    "changes": Wifi("ok", LONG, "n4", MANY, change=WifiChange(1, LONG, LONG, "returning", -10**9)),
    "changed": Wifi("ok", LONG, "n4", MANY, NOW, change=WifiChange(
        1, LONG, LONG, "", 0.0, T - 1, True, None, f"{LONG} works. " * 9)),
}


@pytest.mark.parametrize("name", ODD)
@pytest.mark.parametrize("base", [USUAL, replace(USUAL, readonly=True), Model(ready=True)],
                         ids=["usual", "read-only", "empty"])
def test_everything_stays_in_its_box(name, base):
    m, view, chosen = replace(base, wifi=ODD[name]), View(), page("network")
    walk(lambda: chosen.blocks(m, CLOCK),
         lambda held: compose(chosen, m, CLOCK, view, place=(2, 13), held=held), view)
    for sheet in (wifi_sheets.WifiSheet(), wifi_sheets.Use("n4"), wifi_sheets.Use("n5"),
                  wifi_sheets.Use("a")):
        walk(lambda: sheet.blocks(m, CLOCK), lambda held: sheet.draw(m, CLOCK, held), sheet.view)


def test_a_name_that_is_too_long_ends_in_dots_in_the_list_and_is_whole_in_the_question():
    m = having(name=LONG, uuid="n4", networks=(SavedWifi("n4", LONG, 50, True),
                                               SavedWifi("n5", "V" * 32, 40)))
    c = Canvas()
    block = next(b for b in wifi_sheets.WifiSheet().blocks(m, CLOCK) if b.name == "network n5")
    block.paint(c, (3, 3, 125, 3 + block.height), Look())
    assert any("VV" in what and "…" in what for what, _, _ in c.ink)
    asked_ = words(wifi_sheets.Use("n5"), m)
    assert "…" not in asked_ and "V" * 32 in asked_.replace(" ", "")


# --------------------------------------------------------------------------- #
# with the real service, whose radio is a stand-in
# --------------------------------------------------------------------------- #
IDS = [f"00000000-0000-4000-8000-00000000000{i}" for i in range(4)]


class Radio(MockBackend):
    """As a real adapter: it leaves its network before it tries another one."""

    def activate(self, uuid, ifname, timeout):
        self.client_links.pop(ifname, None)
        return super().activate(uuid, ifname, timeout)


@pytest.fixture
def real(config, tmp_path, monkeypatch):
    """The provisioning service on a socket of its own, connected to HOME; LAB is saved too."""
    path = tmp_path / "real.sock"
    monkeypatch.setenv("SENTINEL_PROV_SOCKET", str(path))

    def saved(name, i):
        return {"uuid": IDS[i], "ssid": name, "key": "wpa-psk", "hidden": False}

    def heard(name, signal, here=False):
        return {"ssid": name, "signal": signal, "security": "WPA2", "in_use": here}
    radio = Radio(
        client_links={"wlan0": IDS[1]}, saved=[saved(HOME, 1), saved(LAB, 2), saved("Far away", 3)],
        scan_networks=[heard(HOME, 78, True), heard(LAB, 64), heard("Next door", 50)])
    service = ProvisioningService(config, backend=radio, captive_dns_path=None)
    service.wifi._sleep = lambda s: None
    stop = threading.Event()
    serving = threading.Thread(target=ipc.serve, args=(str(path), service.handle), daemon=True,
                               kwargs={"stop_event": stop})
    serving.start()
    end = time.monotonic() + 10
    while W.wifi_choice.state()["ok"] is not True and time.monotonic() < end:
        time.sleep(.02)
    yield radio
    stop.set()
    serving.join(timeout=5)


def test_the_panel_and_the_service_understand_each_other(config, real):
    facts = Facts(config, sources=W.SOURCES)

    def see():
        facts.refresh("wifi")
        return facts.model().wifi
    w = see()
    assert (w.state, w.name, w.blocked, w.change, w.looked) == ("ok", HOME, "", None, None)
    assert [(n.name, n.signal, n.now) for n in w.networks] == [(HOME, 78, True), (LAB, 64, False)]
    assert actions_pi.look_for_wifi().ok
    end = time.monotonic() + 10
    while (see().looking or not see().looked) and time.monotonic() < end:
        time.sleep(.02)
    assert see().looked

    def change_to(uuid):
        answer = actions_pi.use_wifi(uuid, see, wait_s=20, every_s=.02)
        said = wifi_sheets.outcome(replace(USUAL, wifi=see()), Clock(NOW, time.monotonic()))
        return answer, said and said.ok, see().name, " ".join(said.lines) if said else ""
    assert change_to(IDS[2])[:3] == (Answer(True), True, LAB)
    real.activate_results = [JoinResult(rc=4, why="password")]
    _, good, name, text = change_to(IDS[1])
    assert (good, name) == (False, LAB) and "password" in text and f"back on {LAB}" in text
    answer, _, name, _ = change_to(IDS[0])              # nothing with this uuid is saved
    assert not answer.ok and name == LAB and "not saved" in answer.lines[0]
