# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What the internet lacks, the record of dropouts, and "Restart network" on the page Network."""
from __future__ import annotations

import json
import re
import socket
import subprocess
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from core import provisioning_iface, provisioning_state
from display import actions_pi, dropouts, facts as F
from display import facts_net as N
from display import idle, net_sheets, records
from display.actions import Answer
from display.dropouts import Record
from display.facts import Facts
from display.gfx import WARN, Canvas
from display.model import UP, Dropout, Hotspot, Job, Network, RadioNow, Repair, Running
from display.pages import Clock, Layout, Look, View, compose
from display.preview_alarms import JAM, with_radio
from tests.display.fakes import MODEL, NOW, Rig
from tests.display.test_facts import asked, sysfs  # noqa: F401 - fixtures
from tests.display.test_pages import CLOCK as PAGE_CLOCK
from tests.display.test_pi import (USUAL, hold, links, machine, page, shown, walk,  # noqa: F401
                                   words)

ROOT = Path(__file__).resolve().parents[2]
T = PAGE_CLOCK.t                                # the steady clock of the pictures
CLOCK = Clock(NOW, T)
READY = replace(USUAL, repair=Repair(installed=True), mgmt=Hotspot(on=False, label="OFF"))
SCANNING = Running("Full audit", "192.0.2.0/24", NOW, began="2026-03-14T14:07:00Z")
WIFI = replace(USUAL.network.links[0], up=True, uplink=False, address="")
BACK = {"fault": "", "online": True, "network": USUAL.network}      # the internet is there again


def gone(fault, m=READY, **more):
    linked = fault in ("router", "internet", "names", "sign in")
    return replace(m, **{"online": linked, "fault": fault, "network": Network(
        internet="sign in" if fault == "sign in" else "no",
        links=m.network.links if linked else (WIFI,)), **more})


def text_of(frame):
    return " ".join(what[6:-1] for c in frame.canvases for what, _, _ in c.ink
                    if what.startswith("text"))


def idle_text(m):
    return text_of(idle.picture(m, CLOCK))


# --------------------------------------------------------------------------- #
# what is missing
# --------------------------------------------------------------------------- #
ARP = ("IP address       HW type     Flags       HW address            Mask     Device\n"
       "192.0.2.1        0x1         {}         02:00:00:00:00:99     *        wlan0\n")


@pytest.fixture
def here(config, machine, monkeypatch):  # noqa: F811
    """The made-up Pi, and Provisioning, which has run for a day: ``here.internet(...)``."""
    facts = Facts(config, sources=(), clock=lambda: here.t)
    facts.cache["provisioning began"] = datetime.now(timezone.utc) - timedelta(days=1)
    (machine / "proc" / "net" / "arp").write_text(ARP.format("0x2"))
    here = type("Here", (), {"facts": facts, "t": 5000.0, "reached": 0, "folder": machine})()
    here.internet = lambda phase, detail="": provisioning_state.set_phase(config, phase, detail)

    def reached():
        here.reached += 1
        return here.public
    here.public = False
    monkeypatch.setattr(N, "_reached", reached)
    here.internet("online")
    return here


def no_route(here):
    (here.folder / "proc" / "net" / "route").write_text("Iface\tDestination\n")


def test_nothing_is_missing_or_nobody_knows(here):
    assert N.missing(here.facts) == ""
    here.facts.cache["provisioning began"] = None               # its service does not run
    assert N.missing(here.facts) is None
    assert not here.reached


def test_no_network_and_no_address_are_two_things(here, monkeypatch):
    no_route(here)
    net = provisioning_iface.SYS_NET
    assert N.missing(here.facts) == "link"          # the uplink has an address still, no route
    monkeypatch.setattr(F, "_address", lambda name: "10.42.1.1" if name == "wlan1" else "")
    assert N.missing(here.facts) == "link"          # no real adapter at the other end
    (net / "wlan0" / "device").mkdir()
    assert N.missing(here.facts) == "address"
    (net / "wlan0" / "operstate").write_text("dormant")     # not joined yet
    assert N.missing(here.facts) == "link"
    (net / "eth0" / "operstate").write_text("up")           # a cable
    assert N.missing(here.facts) == "address"
    assert not here.reached


@pytest.mark.parametrize("flags", ["0x0", None])
def test_a_router_that_does_not_answer(here, flags):
    here.internet("no_hotspot", "")
    arp = here.folder / "proc" / "net" / "arp"
    arp.write_text(ARP.format(flags) if flags else ARP.splitlines()[0])
    assert N.missing(here.facts) == "router" and not here.reached


def test_no_internet_and_no_names_are_told_apart_once_a_minute(here, asked):  # noqa: F811
    here.internet("no_hotspot", "")
    assert [N.missing(here.facts) for _ in range(5)] == ["internet"] * 5
    assert here.reached == 1 and not asked.argv
    here.public, here.t = True, here.t + 61
    assert N.missing(here.facts) == "names"
    # Both at once, and one is enough: a filter may block the other.
    assert asked.argv == [["getent", "ahostsv4", *N.NAMES]] and len(set(N.NAMES)) == 2
    asked.answers["getent ahostsv4"], here.t = "198.51.100.7 STREAM x", here.t + 61
    assert N.missing(here.facts) == ""              # the service has not noticed it yet
    here.internet("online")
    assert N.missing(here.facts) == "" and here.reached == 3


def test_what_the_others_have_read_is_read_again_when_something_else_is_missing(config, here):
    """Awake, "links" is read every quarter of an hour, and says whether there is internet."""
    read = []

    def quiet(name):
        return F.Source(name, lambda facts: read.append(name) or {}, 900, 900)
    facts = Facts(config, sources=(quiet("network"), N.SOURCES[1], quiet("links")),
                  clock=lambda: here.t)
    facts.cache.update(here.facts.cache)

    def later():
        read.clear()
        here.t += 10
        for _ in range(3):
            facts.read_due()
        return read
    later()
    assert later() == []
    no_route(here)
    assert sorted(later()) == ["links", "network"] and facts.model().fault == "link"
    assert later() == []


def test_nothing_is_missing_and_nobody_knows_are_two_things(config, here):
    facts = Facts(config, sources=N.SOURCES, clock=lambda: here.t)
    facts.cache.update(here.facts.cache)
    facts.refresh("dropouts")
    assert facts.model().fault == ""
    facts.cache["provisioning began"] = None                    # its service does not run
    facts.refresh("dropouts")
    assert facts.model().fault is None


def test_a_connection_that_is_taken_and_two_that_are_not(monkeypatch):
    monkeypatch.setattr(N, "PUBLIC", ("127.0.0.1", "127.0.0.2"))
    server = socket.create_server(("127.0.0.2", 0))
    monkeypatch.setattr(N, "PORT", server.getsockname()[1])
    assert N._reached()
    server.close()
    assert not N._reached()


# --------------------------------------------------------------------------- #
# the record
# --------------------------------------------------------------------------- #
def file(config):
    return records.path(config, "dropouts")


class Watch:
    """A record that is asked every ten seconds, with both clocks."""

    def __init__(self, config, t=5000.0, now=NOW):
        self.config, self.t, self.now, self.writes = config, t, now, 0
        self.again()

    def again(self):
        self.record = Record(self.config, self.t, self.now)
        write = self.record.file._write
        self.record.file._write = lambda content: (setattr(self, "writes", self.writes + 1),
                                                   write(content))

    def see(self, missing, seconds, **more):
        for _ in range(int(seconds) // 10):
            self.record.look(missing, self.t, self.now, **more)
            self.pass_(10)
        return self

    def pass_(self, seconds):
        self.t, self.now = self.t + seconds, self.now + timedelta(seconds=seconds)

    @property
    def shown(self):
        return self.record.shown()


def test_a_dropout_from_its_first_moment_to_its_last(config):
    w = Watch(config).see("", 60)
    began = w.now
    w.see("link", 50)
    assert w.shown == (Dropout(began, None, ("link",)),)
    w.see("address", 200)
    assert w.shown[0].seconds is None and w.shown[0].kinds == ("address", "link")
    w.see("", 60)
    assert w.shown == (Dropout(began, 250, ("address", "link")),)
    assert w.writes == 2                            # when it had begun, and at its end
    text = file(config).read_text()
    assert set(json.loads(text)["dropouts"][0]) == {"since", "seconds", "open", "kinds"}
    w.again()                                       # what the next start of the panel reads
    assert w.shown == (Dropout(began, 250, ("address", "link")),)


def test_what_is_short_does_not_count_and_a_short_pause_does_not_split(config):
    w = Watch(config).see("link", 20).see("", 60)
    assert w.shown == () and not w.writes
    w.see("router", 60).see("", 10).see("router", 60).see("", 60)
    assert [d.seconds for d in w.shown] == [130]


def test_the_card_is_written_to_every_five_minutes_at_most(config):
    w = Watch(config).see("internet", 3600)
    assert 10 <= w.writes <= 13


def test_the_first_minutes_after_the_start_of_the_pi_do_not_count(config):
    w = Watch(config, t=10.0).see("link", 100).see("", 30)
    assert w.shown == ()
    w = Watch(config, t=10.0).see("address", 200)           # but this one has lasted
    assert w.shown[0].since == NOW


def test_a_restart_of_the_network_is_no_dropout_unless_it_stays_away(config):
    w = Watch(config).see("link", 90, expected=True)
    assert w.shown == ()
    w.see("", 30).see("link", 90, expected=True).see("link", 10)
    assert len(w.shown) == 1
    w.see("link", 60, expected=True)                        # begun before: it goes on
    assert w.shown[0].seconds is None


def test_the_clock_of_the_pi_is_set_when_the_internet_is_back(config):
    w = Watch(config, now=NOW - timedelta(days=40)).see("link", 600)
    w.now += timedelta(days=40)
    w.see("", 60)
    assert w.shown == (Dropout(NOW, 600, ("link",)),)


def test_a_start_of_the_panel_in_the_middle(config):
    w = Watch(config).see("address", 400)
    began = w.shown[0].since
    w.pass_(60)
    w.again()
    w.see("address", 100).see("", 60)
    assert len(w.shown) == 1 and w.shown[0].since == began
    assert 550 <= w.shown[0].seconds <= 570
    w.see("link", 60)
    w.pass_(7200)                                           # switched off for two hours
    w.again()
    assert [d.seconds is None for d in w.shown] == [False, False] and w.shown[0].seconds < 60


def test_when_nobody_knows_any_more_it_ends_with_the_last_that_was_known(config):
    w = Watch(config).see("internet", 300).see(None, 600)
    assert w.shown[0].seconds is None
    w.see(None, 400)
    assert w.shown[0].seconds == 290


def test_only_the_last_ones_are_kept(config):
    w = Watch(config)
    for _ in range(dropouts.MOST + 8):
        w.see("link", 30).see("", 30)
    assert len(w.shown) == dropouts.MOST == len(json.loads(file(config).read_text())["dropouts"])
    assert file(config).stat().st_size < 10_000


@pytest.mark.parametrize("text", [
    "", "{", "[]", '{"dropouts": 5}', '{"dropouts": [1, {}, {"since": "x", "seconds": 1}]}',
    '{"dropouts": [{"since": "2026-03-14T10:00:00", "seconds": NaN}]}',
    '{"dropouts": [{"since": "2026-03-14T10:00:00", "seconds": -5}]}', "[" * 100_000])
def test_a_file_that_makes_no_sense_is_as_good_as_none(config, text):
    file(config).write_text(text)
    w = Watch(config).see("link", 60).see("", 60)
    assert [d.seconds for d in w.shown] == [60]


def test_a_part_of_the_file_that_makes_sense_is_kept(config):
    file(config).write_text(json.dumps({"dropouts": [
        {"since": "2026-03-14T10:00:00", "seconds": 60, "kinds": {"link": 60, "nonsense": 3}},
        {"since": None}]}))
    assert Watch(config).shown == (Dropout(datetime(2026, 3, 14, 10, tzinfo=timezone.utc), 60,
                                           ("link",)),)


def test_a_full_disk_costs_the_file_and_nothing_else(config, monkeypatch, caplog):
    def full(*_args, **_more):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(records.os, "replace", full)
    w = Watch(config).see("link", 900).see("", 60)
    assert w.shown[0].seconds == 900
    assert caplog.text.count("cannot be saved") == 1


def test_the_panel_records_by_itself_whatever_page_is_open(config, here, monkeypatch):
    real = {s.name: s for s in N.SOURCES}
    assert real["dropouts"].asleep <= 10 and real["dropouts"].every <= 10
    monkeypatch.setattr(N, "STATE", here.folder / "none.json")
    facts = Facts(config, sources=N.SOURCES, clock=lambda: here.t)
    facts.cache.update(here.facts.cache)
    no_route(here)
    for _ in range(6):
        facts.read_due()
        here.t += 10
    m = facts.model()
    assert m.fault == "link" and m.dropouts[0].kinds == ("link",) and not m.failed
    assert file(config).exists()


# --------------------------------------------------------------------------- #
# what the root part has noted
# --------------------------------------------------------------------------- #
@pytest.fixture
def noted(config, tmp_path, monkeypatch):
    """``noted(state)``: the model's Repair, 5000 s after the start of the Pi."""
    for name in ("SCRIPT", "UNIT", "STATE"):
        monkeypatch.setattr(N, name, tmp_path / name)
    (tmp_path / "SCRIPT").write_text("")
    (tmp_path / "UNIT").write_text("")
    facts = Facts(config, sources=N.SOURCES[:1], clock=lambda: 5000.0)

    def read(state=None):
        if state is not None:
            N.STATE.write_text(state if isinstance(state, str) else json.dumps(state))
        facts.refresh("repair")
        assert not facts.model().failed
        return facts.model().repair
    read.facts = facts
    return read


def test_whether_it_is_installed(noted):
    assert noted() == Repair(installed=True)
    N.UNIT.unlink()
    assert noted() == Repair(installed=False)


def test_a_run_and_its_end(noted):
    state = {"version": 1, "running": True, "step": "services", "began": 4950.0,
             "step_began": 4990.0, "link": "wifi", "tried": ["reconnect", "services"],
             "helped": "", "fault": "", "seconds": 0, "ended": 0, "hotspot": "", "driver": ""}
    r = noted(state)
    assert (r.step, r.since, r.step_since, r.ended) == ("services", 4950.0, 4990.0, None)
    assert r.tried == ("reconnect", "services") and not r.cable
    r = noted({**state, "running": False, "step": "", "helped": "services", "seconds": 24.4,
               "ended": 4980.0, "hotspot": "missing"})
    assert (r.step, r.helped, r.seconds, r.ended, r.no_hotspot) == ("", "services", 24, 4980.0,
                                                                    True)


def test_a_run_that_was_killed_does_not_run_for_ever(noted):
    r = noted({"running": True, "step": "driver", "began": 4000.0})
    assert (r.step, r.fault) == ("", "cut off")
    r = noted({"running": True, "step": "driver", "began": 4500.0})
    assert r.step == "driver"                       # a driver that hangs takes so long


def test_after_a_run_it_is_looked_anew_what_is_missing(noted):
    """What was found shortly before its end would be the opposite of what it says."""
    state = {"running": True, "step": "services", "began": 4950.0}
    noted(state)
    cache = noted.facts.cache
    cache["behind the router"] = (4995.0, "internet")
    noted(state)
    assert "behind the router" in cache
    done = {**state, "running": False, "helped": "services", "ended": 4999.0}
    noted(done)
    assert "behind the router" not in cache
    cache["behind the router"] = (5000.0, "names")
    noted(done)
    assert "behind the router" in cache                         # once for each run


@pytest.mark.parametrize("text", ["", "{", "[]", "null", '{"running": true}', '{"began": "x"}',
                                  '{"began": 4990, "running": true, "tried": 5, "step": 7}'])
def test_a_note_that_makes_no_sense(noted, text):
    assert noted(text).installed


# --------------------------------------------------------------------------- #
# the same words on Network, on System and on the idle screen
# --------------------------------------------------------------------------- #
OPEN = (Dropout(NOW - timedelta(minutes=65), None, ("link",)), Dropout(NOW, 45, ("link",)))


def on_system(m):
    return next(b for b in page("system").blocks(m, CLOCK) if b.name == "internet")


@pytest.mark.parametrize("fault, short", net_sheets.SHORT.items())
def test_what_is_missing_has_one_name_everywhere(fault, short):
    assert set(net_sheets.SHORT) == set(net_sheets.MISSING) == set(dropouts.KINDS)
    m = gone(fault, dropouts=OPEN)
    assert net_sheets.MISSING[fault][:30] in shown("network", m)
    for text in (shown("system", m), idle_text(m)):
        assert short in text and "since 13:02" in text and "…" not in text
    assert "since" not in shown("system", gone(fault)) + idle_text(gone(fault))


def test_what_is_missing_without_the_exact_answer():
    """Its source has not looked yet, or fails: then there is what the others know."""
    linked, alone = replace(READY, network=gone("router").network), gone(None, READY)
    assert (net_sheets.lacks(READY), net_sheets.lacks(linked)) == ("", "internet")
    assert net_sheets.lacks(alone) == "link" and "No network" in shown("system", alone)
    assert "the internet does not answer" in shown("network", linked)     # the router: unknown
    for m in (replace(alone, ready=False), replace(alone, failed=("network",))):
        assert not net_sheets.offline(m)
    assert net_sheets.lacks(gone("names", ready=False)) == "names"


def test_it_is_back_everywhere_as_soon_as_nothing_is_missing():
    """What is missing is looked at every ten seconds; the links, which say the same less exactly,
    every quarter of an hour."""
    m = replace(READY, fault="", network=replace(USUAL.network, internet="no"),
                dropouts=(Dropout(NOW, 100, ("internet",)),))
    assert net_sheets.state(m)[0] == "works" and "works" in shown("system", m)
    assert "lost 1x" in idle_text(m)
    for text in (shown("network", m), shown("system", m), idle_text(m)):
        assert "No internet" not in text and "no internet" not in text
    assert net_sheets.lacks(replace(m, online=False)) == "link"         # newer still


def test_the_time_beside_what_is_wrong_is_whole_whatever_it_is():
    for days in (0, 1, 3, 5, 6, 7, 45, 320, 700):
        for hour, minute in ((0, 0), (10, 48), (20, 44)):
            began = (NOW - timedelta(days=days)).replace(hour=hour, minute=minute)
            m = gone("link", dropouts=(Dropout(began, None, ("link",)),))
            for text in (shown("system", m), idle_text(m)):
                assert "since " in text and "…" not in text, (text, began)
    assert "since 8 Mar" in shown("system", gone("link", dropouts=(
        Dropout(NOW - timedelta(days=6), None),)))


def test_while_it_reconnects_the_time_of_the_dropout_is_not_beside_it():
    m = gone("link", dropouts=OPEN, repair=Repair(True, "driver", T - 5))
    for text in (shown("system", m), idle_text(m)):
        assert "Reconnecting" in text and "since" not in text


@pytest.mark.parametrize("m, system, idle_", [
    (READY, "Internet works", "online"),
    (replace(READY, dropouts=OPEN[1:]), "Internet works lost 1x today", "lost 1x"),
    (replace(READY, dropouts=OPEN[1:] * 23), "lost 23x today", "lost 23x"),
    (replace(READY, dropouts=OPEN[1:] * 50), "lost 50+ today", "lost 50+"),
    (replace(READY, dropouts=(Dropout(NOW - timedelta(days=1), 45),)), "Internet works", "online"),
    (replace(READY, network=replace(USUAL.network, internet="")), "Internet unknown", ""),
    (gone("address", repair=Repair(True, "services")), "Reconnecting", "Reconnecting"),
    (replace(READY, job=Job("network", 0)), "Reconnecting", "Reconnecting")])
def test_how_the_internet_is_and_how_often_it_was_gone_today(m, system, idle_):
    text = shown("system", m)
    assert system in " ".join(text.split()) and "…" not in text
    assert ("today" in text) is ("today" in system)
    said = idle_text(m)
    assert idle_ in said and ("lost" in said) is ("lost" in idle_)
    assert ("online" in said) is (idle_ == "online")


def test_only_what_is_wrong_has_an_edge_beside_the_highlight():
    def edge(m):
        c = Canvas()
        on_system(m).paint(c, (3, 3, 125, 40), Look())
        return c.img.getpixel((60, 3))
    fine, bad = edge(READY), edge(gone("router"))
    assert bad == WARN != fine
    assert edge(replace(READY, job=Job("network", 0))) == fine      # cyan is the highlight's


# --------------------------------------------------------------------------- #
# the page
# --------------------------------------------------------------------------- #
def rows(m):
    return {b.name: b for b in page("network").blocks(m, CLOCK)}


def test_restart_is_there_also_when_the_interfaces_cannot_be_read(config, monkeypatch):
    asked_for = []
    monkeypatch.setattr(actions_pi, "restart_network", lambda: asked_for.append(1) or Answer(True))
    rig = Rig(config, gone("link", network=Network(), failed=("links",))).begin().go("network")
    text = shown("network", rig.app.model())
    assert "cannot be read" in text and "not connected to any network" in text
    hold(rig, "restart")
    rig.finish_job()
    assert asked_for


def test_the_row_stands_out_while_there_is_no_internet():
    names = list(rows(READY))
    assert names[:2] == ["internet", "restart"] and rows(READY)["restart"].hold
    for fault, said in (("link", "not connected to any network"), ("address", "no address"),
                        ("router", "The router does not answer"), ("internet", "has no internet"),
                        ("names", "Names (DNS) are not found")):
        m = gone(fault)
        assert list(rows(m))[:3] == ["internet", "why", "restart"] and said in shown("network", m)
        frame = compose(page("network"), m, CLOCK, View())
        assert "hold OK" in " ".join(what for what, _, _ in frame.canvases[0].ink) or \
            frame.asks == ("restart", " False")         # in view, without a press


def test_ordinary_states_are_shown_whole():
    for m in (READY, gone("names"), replace(READY, mgmt=USUAL.mgmt), replace(
            READY, dropouts=(Dropout(NOW, None, ("link",)),) * 60)):
        assert "…" not in shown("network", m)


def test_phones_on_a_hotspot_are_warned():
    assert "Phones" not in shown("network", READY)
    for m in (replace(READY, mgmt=Hotspot(on=True, label=UP)),
              replace(READY, provisioning=Hotspot(on=True, label=UP))):
        assert "Phones on a hotspot may drop out briefly." in shown("network", m)
        assert "Phones" in words(net_sheets.Ask(), m)


def test_nothing_is_offered_that_cannot_be_done():
    assert "restart" not in rows(replace(READY, readonly=True))
    busy = rows(replace(READY, job=Job("mgmt", 0.0)))["restart"]
    assert busy.on_ok is None and "Busy: Hotspot" in shown("network", replace(
        READY, job=Job("mgmt", 0.0)))
    assert Job("network", 0).busy == "Busy: network"
    missing = replace(READY, repair=Repair())
    assert "not set up yet" in shown("network", missing) and not rows(missing)["restart"].hold
    assert "deploy/README.md" in words(net_sheets.NotInstalled(), missing)
    assert "Restart network on the panel" in (ROOT / "deploy" / "README.md").read_text()


@pytest.fixture
def rig(config, monkeypatch):
    """On the page Network; ``rig.done`` has what was asked of the system."""
    rig = Rig(config, gone("address")).begin()
    rig.done, rig.answer = [], Answer(True)
    monkeypatch.setattr(actions_pi, "restart_network",
                        lambda: rig.done.append("network") or rig.answer)
    return rig.go("network")


def test_it_is_held_and_then_shows_how_it_goes(rig):
    rig.tap("ok")
    rig.wait(3)
    assert not rig.jobs                             # a short press does nothing
    hold(rig, "restart")
    assert rig.app.job.what == "network" and page("network").moving(rig.app.model())
    assert "Restarting" in shown("network", rig.app.model())
    rig.finish_job()
    assert rig.done == ["network"] and rig.app.job is None and rig.app.overlay is None
    assert ("network", "repair", "links", "dropouts") in rig.facts.refreshed


@pytest.mark.parametrize("change, said", [
    ({"running": SCANNING}, "A scan is running and uses the network"),
    ({"updating": NOW}, "The update of the data breaks off")])
def test_there_is_a_question_first_while_something_uses_the_network(rig, change, said):
    while rig.app.view().focus != "restart":
        rig.tap("down")
    rig.down("ok")
    rig.wait(1)
    rig.facts_are(**change)                         # it begins under the finger
    rig.wait(2)
    rig.up("ok")
    assert not rig.jobs
    rig.tap("ok")
    assert rig.overlay == "Ask" and said in words(rig.app.overlay, rig.app.model())
    hold(rig, "restart")
    assert rig.app.overlay is None and rig.app.page.name == "network"
    rig.finish_job()
    assert rig.done == ["network"]


@pytest.mark.parametrize("change", [{"running": SCANNING}, {"updating": NOW}])
def test_the_question_shows_what_it_asks_without_a_press(change):
    """Also with a hotspot: what it says about phones comes after the row."""
    m, sheet = replace(READY, mgmt=Hotspot(on=True, label=UP), **change), net_sheets.Ask()
    frame = sheet.draw(m, CLOCK, 0.0)
    assert "network + hotspot" in text_of(frame) and sheet.view.focus == "restart"
    assert frame.asks and "Phones on a hotspot" in words(sheet, m)


def visible(rig):
    """What can be read on the page without a press, from top to bottom."""
    m = rig.app.model()
    column, view = rig.app.frame(m, rig.t).canvases[1], rig.app.view()
    end = Layout(rig.app.page.blocks(m, Clock(NOW, rig.t))).end(view.offset)
    return " ".join(what[6:-1] for what, (_, top, _, bottom), _ in column.ink
                    if what.startswith("text") and view.offset <= top and bottom <= end)


@pytest.mark.parametrize("fault", ["internet", "router", "names", "address"])
def test_how_it_goes_and_how_it_went_stay_in_view(rig, fault):
    """After an earlier try, the advice stands between the internet and the row that is held."""
    failed = gone(fault, dropouts=(Dropout(NOW, None, (fault,)),), repair=Repair(
        True, fault=fault, ended=rig.t - 9, seconds=171))
    rig.app.views.clear()                           # the page is opened anew, from its top
    rig.facts_are(**{key: getattr(failed, key) for key in (
        "fault", "online", "network", "repair", "dropouts")})
    hold(rig, "restart")
    rig.facts_are(repair=Repair(True, "services", rig.t - 20, rig.t - 5, ("reconnect",)))
    rig.wait(.3)
    assert "Restarting" in visible(rig) and "Reload the driver" in visible(rig)
    rig.wait(.1)
    rig.tap("ok")                                   # nothing to agree to, and nothing happens
    assert rig.overlay == "" and "Restarting" in visible(rig)
    rig.facts_are(repair=Repair(True, fault=fault, ended=rig.t, seconds=171))
    rig.finish_job()
    rig.wait(.3)
    assert net_sheets.ADVICE[fault] in visible(rig)


def test_the_steps_stay_in_view_when_the_wifi_is_joined_meanwhile(rig):
    rig.facts_are(dropouts=(Dropout(NOW, None, ("address",)),))
    hold(rig, "restart")
    joined = gone("internet")
    rig.facts_are(repair=Repair(True, "services", rig.t - 20, rig.t - 5, ("reconnect",)),
                  fault=joined.fault, online=joined.online, network=joined.network)
    rig.wait(.3)
    assert "Restarting" in visible(rig)


def test_who_has_turned_to_another_page_gets_a_message(rig):
    for repair, title, said in (
            (Repair(True, helped="reconnect", seconds=6), "Online again", "after 6 s"),
            (Repair(True, fault="address", seconds=170), "Still offline",
             "The router gives no address. Restart the router.")):
        rig.go("network")
        hold(rig, "restart")
        rig.tap("right")
        rig.facts_are(repair=replace(repair, ended=rig.t), **(BACK if repair.helped else {}))
        rig.finish_job()
        assert rig.app.overlay.title == title
        assert said in " ".join(rig.app.overlay.texts)
        assert "…" not in text_of(rig.app.frame(rig.app.model(), rig.t))
        rig.wait(.1)
        rig.tap("ok")
        rig.facts_are(fault="address", online=False, network=gone("address").network)


@pytest.mark.parametrize("page_, ok, title", [
    ("network", True, ""), ("system", True, "Online again"),
    ("network", False, "Not restarted")])
def test_the_screen_lights_up_at_the_end_for_who_has_waited(rig, page_, ok, title):
    """It can take longer than the screen stays on."""
    hold(rig, "restart")
    if page_ == "system":
        rig.tap("left")
    rig.answer = Answer(ok, () if ok else ("No.",))
    rig.wait(rig.app.prefs.sleep_s + 1)
    assert rig.app.asleep
    rig.facts_are(repair=Repair(True, helped="driver", seconds=190, ended=rig.t), **BACK)
    assert rig.app.asleep
    rig.finish_job()
    assert not rig.app.asleep and rig.app.page.name == page_
    assert (rig.app.overlay.title if rig.app.overlay else "") == title
    if not title:
        assert "Connected again after 3 min" in text_of(rig.app.frame(rig.app.model(), rig.t))
    rig.wait(rig.app.prefs.sleep_s - 5)
    assert not rig.app.asleep                       # as long as after a press
    rig.wait(10)
    assert rig.app.asleep


def test_a_refusal_is_told_everywhere(rig):
    rig.answer = Answer(False, ("No.",))
    hold(rig, "restart")
    rig.finish_job()
    assert rig.app.overlay.title == "Not restarted"


def at_work(step, *tried, **more):
    return replace(gone("address"), repair=Repair(True, step, T - 47, T - 9, (*tried, step),
                                                  **more))


def test_the_steps_while_it_runs():
    m = at_work("services", "reconnect")
    text = shown("network", m)
    assert "Restarting" in text and "0:47" in text and "Reload the driver" in text
    assert not rows(m)["restart"].hold and "why" not in rows(m)
    assert "driver" not in shown("network", at_work("services", "reconnect", cable=True))
    assert "Hotspot returns" in shown("network", at_work("hotspot", "services",
                                                         helped="services"))


@pytest.mark.parametrize("seconds, time", [(47, "0:47"), (589, "9:49"), (600, "10:00"),
                                           (889, "14:49")])
def test_the_time_is_whole_however_long_it_takes(seconds, time):
    """Ten minutes and more: only when the driver hangs and systemd has to end it."""
    m = at_work("driver", "reconnect", "services")
    m = replace(m, repair=replace(m.repair, since=T - seconds))
    assert f" {time} " in f" {shown('network', m)} "


@pytest.mark.parametrize("seconds", [9, 47, 589])
def test_the_dots_touch_neither_the_word_nor_the_time(seconds):
    m = at_work("driver", "reconnect", "services")
    m = replace(m, repair=replace(m.repair, since=T - seconds))
    ink = compose(page("network"), m, Clock(NOW, T), View()).canvases[1].ink
    word, time = (next(box for what, box, _ in ink if said in what) for said in ("Restarting", ":"))
    dots = [box for what, box, _ in ink
            if what == "shape" and box[2] - box[0] == box[3] - box[1] == 5]
    assert len(dots) == 3
    assert dots[0][0] - word[2] >= 3 and time[0] - dots[-1][2] >= 3


def result(m, t=T):
    said = net_sheets.outcome(m, Clock(NOW, t))
    return said and (said.ok, " ".join(said.lines))


def test_the_result_stays_until_it_is_old_news():
    good = replace(READY, repair=Repair(True, helped="reconnect", seconds=6, ended=T - 9))
    assert result(good) == (True, "Connected again after 6 s. It only had to connect again.")
    assert "Connected again after 6 s" in shown("network", good)
    assert result(replace(good, fault="link")) is None          # gone again since
    assert result(good, T + 3600) is None
    assert result(good, T - 20) is None                # noted before the Pi has started
    bad = gone("address", repair=Repair(True, fault="address", seconds=170, ended=T - 9))
    assert result(bad) == (False, "The router gives no address. Restart the router.")
    assert "why" not in rows(bad) and rows(bad)["restart"].hold
    assert result(replace(bad, **BACK)) is None
    assert "cable" in result(replace(bad, repair=replace(
        bad.repair, cable=True, fault="link")))[1]
    for fault in ("link", "address", "router", "internet", "names", "sign in", "none", "cut off",
                  "services", "adapter", "something new"):
        assert result(replace(bad, repair=replace(bad.repair, fault=fault)))[1].endswith((".", "?"))


def test_names_that_are_not_found_can_be_the_fault_of_the_pi():
    """Its own resolver, say. Then a restart of the router alone helps nothing."""
    said = result(gone("names", repair=Repair(True, fault="names", seconds=68, ended=T - 9)))[1]
    assert said.endswith("Restart the router, then the Pi.")


def test_a_hotspot_is_missed_only_until_it_is_back():
    up, down, off = (Hotspot(on=True, label=UP), Hotspot(on=True, label="READY"),
                     Hotspot(on=False, label="OFF"))

    def missed(repair, **more):
        m = replace(gone("address") if repair.fault else READY, repair=replace(
            repair, no_hotspot=True, ended=T - 9), **more)
        return "hotspot is not back" in result(m)[1]
    good, bad = Repair(True, helped="services", seconds=60), Repair(True, fault="address")
    for repair in (good, bad):
        assert missed(repair, mgmt=down, provisioning=off)
        assert not missed(repair, mgmt=up, provisioning=off)
        assert not missed(repair, mgmt=off, provisioning=off)           # not wanted any more
    assert missed(bad, mgmt=up, provisioning=down)
    assert not missed(good, mgmt=up, provisioning=down)     # that one is for a Pi without internet


def test_the_root_part_and_the_panel_know_the_same_words():
    text = (ROOT / "deploy" / "sentinel-network-restart").read_text()
    assert set(net_sheets.ADVICE) == {*dropouts.KINDS, "none", "services", "adapter", "cut off"}
    for word in (*N.STEPS, *net_sheets.ADVICE):
        assert f'"{word}"' in text
    assert set(net_sheets.STEPS) == set(net_sheets.HELPED) < set(N.STEPS)
    assert str(N.STATE) == "/run/sentinel-network/state.json" and str(N.STATE)[1:] in text


def test_the_last_dropouts_and_the_number_today():
    assert "Dropouts" not in shown("network", READY)
    day = timedelta(days=1)
    m = replace(READY, dropouts=(
        Dropout(NOW - timedelta(minutes=5), None, ("address", "link")),
        Dropout(NOW - timedelta(hours=3), 45, ("link",)), Dropout(NOW - day, 7900, ("names",)),
        Dropout(NOW - 30 * day, 300, ())))
    text = shown("network", m)
    assert "2 today" in text and "ongoing" in text and "45 s" in text and "2 h 11 min" in text
    assert "5 min" not in text                      # only the last three
    everything = words(net_sheets.Dropouts(), m)
    assert "No address from the router. Also: not connected to a network." in everything
    assert "5 min" in everything and "The reason is not known." in everything
    many = replace(m, dropouts=m.dropouts[1:2] * dropouts.MOST)
    assert "50+" in shown("network", many)          # those that came before are not kept
    assert "30 older ones" in words(net_sheets.Dropouts(), many)


def test_the_list_opens_from_the_page(rig):
    rig.facts_are(dropouts=(Dropout(NOW, 60, ("link",)),))
    while rig.app.view().focus != "dropouts":
        rig.tap("down")
    rig.tap("ok")
    assert rig.overlay == "Dropouts"


LONG = "W" * 32
ODD = {
    "running": lambda m: replace(m, repair=Repair(True, "driver", 0.0, 0.0, N.STEPS)),
    "starting": lambda m: replace(m, repair=Repair(True, "start", T + 5000)),
    "strange": lambda m: replace(m, repair=Repair(True, LONG, -10**9), fault=LONG),
    "failed": lambda m: replace(m, fault="names", repair=Repair(
        True, fault=LONG, no_hotspot=True, ended=T - 1, seconds=10**7)),
    "helped": lambda m: replace(m, repair=Repair(
        True, helped="driver", no_hotspot=True, ended=T - 1, seconds=10**7)),
    "many": lambda m: replace(m, repair=Repair(True), running=SCANNING, updating=NOW,
                              dropouts=tuple(
        Dropout(NOW - timedelta(days=400), 10**8, () if i % 9 else dropouts.KINDS)
        for i in range(60))),
}


@pytest.mark.parametrize("change", ODD)
@pytest.mark.parametrize("base", [MODEL, READY, gone("internet"), gone("link")],
                         ids=["empty", "ready", "linked", "alone"])
def test_everything_stays_in_its_box(change, base):
    m, view, chosen = ODD[change](base), View(), page("network")
    walk(lambda: chosen.blocks(m, CLOCK),
         lambda held: compose(chosen, m, CLOCK, view, place=(2, 13), held=held), view)
    for make in (net_sheets.Ask, net_sheets.NotInstalled, net_sheets.Dropouts):
        sheet = make()
        walk(lambda: sheet.blocks(m, CLOCK), lambda held: sheet.draw(m, CLOCK, held), sheet.view)


# --------------------------------------------------------------------------- #
# what it may do
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("code, said, words_", [
    (0, "", ""), (4, "Failed to start sentinel-network-restart.service: Interactive "
                     "authentication required.", "52-sentinel-panel- network.rules"),
    (1, "Job for sentinel-network-restart.service failed.", "log has it")])
def test_the_system_is_asked_for_exactly_this(monkeypatch, code, said, words_):
    calls = []

    def run(argv, **more):
        calls.append((argv, more["timeout"]))
        return subprocess.CompletedProcess(argv, code, "", said)
    monkeypatch.setattr(actions_pi.subprocess, "run", run)
    answer = actions_pi.restart_network()
    assert answer.ok is (code == 0) and words_ in " ".join(answer.lines)
    (argv, timeout), = calls
    assert argv == ["systemctl", "--no-ask-password", "start", "sentinel-network-restart.service"]
    # systemd answers when the unit has ended: after what it may take, then to stop, then to
    # put the driver back. Only then a state that says "running" is that of a run that is gone.
    unit = (ROOT / "deploy" / "systemd" / "sentinel-network-restart.service").read_text()
    start, stop = (int(re.search(rf"Timeout{what}Sec=(\d+)", unit)[1])
                   for what in ("Start", "Stop"))
    assert start + 2 * stop < timeout <= N.LONGEST_S


def test_the_rule_allows_the_panel_this_and_nothing_else():
    path = ROOT / "deploy" / "polkit" / "52-sentinel-panel-network.rules"
    text = path.read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.startswith("//"))
    assert set(re.findall(r'"([^"]+)"', code)) == {
        "sentinel-panel.service", "sentinel", "org.freedesktop.systemd1.manage-units", "unit",
        "sentinel-network-restart.service", "verb", "start",
        "/usr/bin/test", "-f", str(N.UNIT)}
    assert not re.search(r"indexOf|match|test\(|startsWith|isInGroup", code)    # whole names only
    assert code.count("polkit.Result.YES") == 1
    assert actions_pi.NETWORK_RULES.replace(" ", "") == str(path.relative_to(ROOT))
    assert str(N.UNIT).endswith(f"/{actions_pi.NETWORK_UNIT}")
    unit = (ROOT / "deploy" / "systemd" / actions_pi.NETWORK_UNIT).read_text(encoding="utf-8")
    assert f"ExecStart={N.SCRIPT}\n" in unit


# --------------------------------------------------------------------------- #
# the radio features
# --------------------------------------------------------------------------- #
def test_the_dead_spots_of_a_walk_are_no_dropouts(config, here):
    def radio(facts):
        return {"radio": RadioNow(True, carried=walking)}
    facts = Facts(config, sources=(F.Source("radio", radio, 3, 3), N.SOURCES[1]),
                  clock=lambda: here.t)
    facts.cache.update(here.facts.cache)

    def pass_(seconds):
        for _ in range(seconds // 10):
            here.t += 10
            facts.read_due()
    route = here.folder / "proc" / "net" / "route"
    there, walking = route.read_text(), True
    for _ in range(3):
        no_route(here)
        pass_(90)
        route.write_text(there)
        pass_(60)
    assert facts.model().dropouts == ()
    walking = False                                     # ten minutes after the walk
    no_route(here)
    pass_(90)
    assert len(facts.model().dropouts) == 1


def test_a_restart_is_not_praised_while_the_radio_is_disturbed():
    lost = gone("internet")
    names = list(rows(with_radio(lost, JAM)))
    assert names.index("disturbed") == names.index("restart") - 1
    assert "a cable can" in shown("network", with_radio(lost, JAM)).replace(" | ", " ")
    wired = replace(lost, network=replace(lost.network, links=(
        replace(lost.network.links[0], kind="Cable", signal=None),)))
    for m in (with_radio(lost), with_radio(READY, JAM), lost, with_radio(wired, JAM)):
        assert "disturbed" not in rows(m)


def test_the_reach_test_stands_below_the_dropouts_and_leads_there_and_back(config):
    m = with_radio(READY, {"reach": {"headline": "6 spots, 2 weak"}})
    rig = Rig(config, m).begin().go("network")
    assert "6 spots, 2 weak" in shown("network", m)
    rig.app._shown().focus = "radio-reach"
    rig.tap("ok")
    assert rig.app.overlay.part.key == "reach"
    rig.tap("left")
    assert rig.app.page.name == "network" and rig.app._shown().focus == "radio-reach"
    assert "radio-reach" not in rows(READY)
