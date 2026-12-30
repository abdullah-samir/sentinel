"""The service as a whole, on localhost: what it does when the power fails in the middle of a
case, when the clock is set, when the card is full, when a port is taken, and when nobody is
at home."""
import asyncio
import dataclasses
import ipaddress
import json
import re
import socket
import time
from pathlib import Path

import pytest

from core.radio import files
from core.tripwire import ears, limits, settings, shelf, view
from core.tripwire.service import Service

from .conftest import HOME, LAPTOP, PHONE

NOWHERE = (None, "The box is in no network.")


def run(coroutine):
    return asyncio.run(asyncio.wait_for(coroutine, 60))


async def touch(box, door="telnet", who=LAPTOP):
    c = await box.visit(door, who)
    await box.until(lambda: any(x["ip"] == who and door in x["doors"] and x["doors"][door]["n"]
                                for x in box.cases))
    c.close()


def stored(config):
    return {c["id"]: c for c in shelf.stored(config)}


def test_switched_off_it_holds_no_socket_and_on_again_it_listens(config, ports, running):
    async def go():
        async with running(("telnet",)) as box:
            assert view.live(config).state == "on"
            settings.switch(config, False)
            await box.until(lambda: box.service.home is None)
            assert not box.service.doors._servers and not box.service._ears
            with pytest.raises(OSError):
                await box.visit("telnet")
            await box.until(lambda: view.live(config).now.get("on") is False)
            settings.switch(config, True)
            await box.until(lambda: box.service.doors.state["telnet"] == "open")
            settings.switch_door(config, "telnet", False)
            await box.until(lambda: box.service.doors.state["telnet"] == "off")
            assert view.live(config).state == "on"
    run(go())
    assert view.live(config).state == "stopped"         # and it said so when it ended
    spans = shelf.read_spans(files.read_json(settings.folder(config) / "listened.json"))
    assert [s[2] for s in spans][-1] == "stopped"


def test_a_port_that_is_taken_does_not_stop_the_others(config, ports, running):
    taken = socket.create_server(("127.0.0.1", ports["ftp"]))

    async def go():
        async with running(("telnet",)) as box:
            settings.switch_door(config, "ftp", True)
            await box.until(lambda: box.service.doors.state["ftp"] == "taken")
            await touch(box)
            shown = {d["key"]: d for d in view.view(config)["doors"]}
            assert "Another program" in shown["ftp"]["why"] and not shown["telnet"]["why"]
            taken.close()
            box.service._next["again"] = 0              # ten seconds later
            await box.until(lambda: box.service.doors.state["ftp"] == "open")
    run(go())


def test_the_power_fails_in_the_middle_of_a_case(config, ports, running, monkeypatch):
    async def begin():
        settings.switch(config, True)
        service = Service(config, find=lambda: (HOME, ""))
        task = asyncio.create_task(service.run())
        while service.doors.state["telnet"] != "open":
            await asyncio.sleep(.01)
        _r, w = await asyncio.open_connection("127.0.0.1", ports["telnet"], local_addr=(LAPTOP, 0))
        while not stored(config):                       # it is on the card at once
            await asyncio.sleep(.01)
        w.close()
        task.cancel()                                   # no goodbye
        monkeypatch.setattr(service, "close", None)
        with pytest.raises((asyncio.CancelledError, TypeError)):
            await task
        await service.doors.set(None, ())
    run(begin())
    (id_, before), = stored(config).items()
    assert not before["over"]

    async def after():
        async with running(("telnet",)) as box:
            await touch(box)
            assert [c["id"] for c in box.cases] == [id_]
            await box.until(lambda: box.cases[0]["doors"]["telnet"]["n"] == 2)
    run(after())
    assert stored(config)[id_]["doors"]["telnet"]["n"] == 2


def test_a_line_that_was_cut_off_by_the_power_harms_nothing(config, ports, running):
    path = settings.folder(config) / f"cases-{time.strftime('%Y%m%d', time.gmtime())}.jsonl"
    path.parent.mkdir(parents=True)
    path.write_bytes(b'{"id": "abc-def", "first": 17' + b"\0" * 300)

    async def go():
        async with running(("telnet",)) as box:
            await touch(box)
    run(go())
    assert len(stored(config)) == 1


@pytest.mark.parametrize("by", [86_400 * 400, -86_400 * 400])
def test_the_clock_is_set(config, ports, running, by):
    real, off = time.time, [0.0]

    async def go():
        async with running(("telnet",), clock=lambda: real() + off[0]) as box:
            await touch(box)
            off[0] = by
            await touch(box, "telnet", LAPTOP)
            await touch(box, "telnet", PHONE)
            await box.until(lambda: len(box.cases) == 2)
            for case in box.cases:
                assert abs(case["last"] - real() - by) < 10 and case["last"] - case["first"] < 10
            assert box.service.listened.spans[-1][1] - box.service.listened.spans[-1][0] < 10
    run(go())


def test_the_card_is_full(config, ports, running, monkeypatch):
    real, full = files.Log.add, [True]

    def add(self, record):
        if full[0]:
            raise OSError(28, "No space left on device")
        real(self, record)
    monkeypatch.setattr(files.Log, "add", add)

    async def go():
        async with running(("telnet",)) as box:
            await touch(box)
            await box.until(lambda: view.view(config)["trouble"])
            v = view.view(config)
            assert "No space left" in v["trouble"] and len(v["cases"]) == 1      # still shown
            full[0] = False
            box.service._no_store = 0                   # half a minute later
            await box.until(lambda: not view.view(config)["trouble"])
    run(go())
    assert len(stored(config)) == 1


def test_nobody_at_home_opens_nothing_and_says_why(config, ports, running):
    where = [NOWHERE]

    async def go():
        async with running(("telnet",), find=lambda: where[0]) as box:
            await box.until(lambda: view.live(config).state == "waiting")
            assert view.live(config).why == NOWHERE[1]
            assert not box.service.doors._servers and not box.service._ears
            assert view.view(config)["headline"].endswith("no home network to listen to")
            where[0] = (HOME, "")
            box.service._next["network"] = 0
            await box.until(lambda: view.live(config).state == "on")
    run(go())


def test_only_the_home_network_is_talked_to(config, ports, running):
    small = dataclasses.replace(HOME, net=ipaddress.IPv4Network("127.0.0.0/24"))

    async def go():
        async with running(("telnet",), find=lambda: (small, "")) as box:
            c = await box.visit("telnet", "127.0.1.5")
            with pytest.raises((ConnectionError, asyncio.IncompleteReadError)):
                await c.until(b"login")
            own = await box.visit("telnet", "127.0.0.1")        # nor to the box itself
            with pytest.raises((ConnectionError, asyncio.IncompleteReadError)):
                await own.until(b"login")
            await touch(box)
            assert len(box.cases) == 1
    run(go())


def test_what_is_too_old_is_forgotten_and_a_days_file_does_not_grow_for_ever(config, monkeypatch):
    now = 1_800_000_000.0
    for days in (0, 5, 29, 31, 400):
        shelf.add(config, {"id": f"abcd-{days}", "first": now - days * 86400, "last": now})
    assert len(shelf.day_files(config)) == 5
    shelf.prune(config, now)
    assert len(list(shelf.stored(config))) == 3
    monkeypatch.setattr(limits, "DAY_BYTES", 20_000)
    for i in range(2000):
        shelf.add(config, {"id": f"aaaa-{i}", "first": now, "last": now})
    assert sum(p.stat().st_size for p in shelf.day_files(config)) < 25_000


def test_a_noisy_case_pushes_no_other_one_off_the_card(config, monkeypatch):
    now = 1_800_000_000.0
    monkeypatch.setattr(limits, "DAY_BYTES", 20_000)
    login = {"id": "login-1", "first": now, "last": now, "doors": {"camera": {"password": True}}}
    shelf.add(config, login)
    for i in range(3000):                               # one that goes on for days, or 25 at once
        shelf.add(config, {"id": f"noisy-{i % 25}", "first": now, "last": now + i,
                           "doors": {"ftp": {"n": i}}})
        assert shelf.day_files(config)[0].stat().st_size < 21_000
    found = stored(config)
    assert len(found) == 26 and found["login-1"]["level"] == 3
    assert found["noisy-24"]["doors"]["ftp"]["n"] == 2999       # the last line of each counts


def test_a_day_with_too_many_cases_keeps_the_serious_ones(config, monkeypatch):
    now = 1_800_000_000.0
    monkeypatch.setattr(limits, "DAY_BYTES", 20_000)
    typed = {"camera": {"password": True}}
    shelf.add(config, {"id": "login-1", "first": now, "last": now, "doors": typed})
    for i in range(500):
        shelf.add(config, {"id": f"test-{i}", "first": now, "last": now + i, "doors": typed,
                           "test": True})
        shelf.add(config, {"id": f"note-{i}", "first": now, "last": now + i})
    found = stored(config)
    assert "login-1" in found and "note-499" in found and "note-1" not in found


HOUR = 3600


def test_a_power_cut_and_a_clock_that_is_set_a_moment_later(config, ports, running, monkeypatch):
    """A Pi has no clock of its own: it starts with the time of the cut. The hole must be there
    all the same, and what happened before the cut keeps its time."""
    boot, cut = ["first"], 1_800_000_000.0
    monkeypatch.setattr(shelf, "boot_id", lambda: boot[0])
    before = shelf.Listened(config)
    before.begin(0, cut - 24 * HOUR)
    before.go_on(24 * HOUR, cut)                        # and no goodbye
    shelf.add(config, {"id": "before-1", "first": cut - 60, "last": cut - 30, "ip": LAPTOP,
                       "rose": cut - 40, "doors": {"camera": {"password": True}}})
    boot[0] = "second"
    began, off = time.monotonic(), [5.0]

    async def go():
        async with running(("telnet",), clock=lambda: cut + time.monotonic() - began + off[0]
                           ) as box:
            await touch(box)                            # the same device, by the old clock
            assert not shelf.holes(box.service.listened.spans, 0)
            off[0] = 8 * HOUR
            await box.until(lambda: shelf.holes(box.service.listened.spans, 0))
            await box.until(lambda: shelf.holes(shelf.read_spans(files.read_json(
                settings.folder(config) / "listened.json")), 0))         # on the card as well
            return box.service.listened.spans
    spans = asyncio.run(asyncio.wait_for(go(), 60))
    (hole,) = shelf.holes(spans, 0)
    assert hole["from"] == cut and 0 <= hole["to"] - cut - 8 * HOUR < 30
    assert spans[0][0] == cut - 24 * HOUR
    old, new = sorted(stored(config).values(), key=lambda c: c["last"])
    assert (old["id"], old["first"], old["last"], old["rose"], old["over"]) == (
        "before-1", cut - 60, cut - 30, cut - 40, True)
    assert 0 <= new["first"] - cut - 8 * HOUR < 30 and new["doors"]["telnet"]["n"] == 1


def asker(config, router, monkeypatch):
    """A service that hears questions, without a socket. ``router``: what the kernel knows."""
    monkeypatch.setattr("core.tripwire.home.neighbours", lambda _iface: dict(router))
    home = [dataclasses.replace(HOME, ip="192.0.2.10", net=ipaddress.IPv4Network("192.0.2.0/24"),
                                router="192.0.2.1")]
    service = Service(config, find=lambda: (home[0], ""))
    service.settings = settings.Settings(on=True)
    service._look_around()

    def ask(mac, ip, n):
        for i in range(n):
            service._asked(ears.Asked(mac, ip, f"192.0.2.{i + 20}"))
        return service.book.changed()
    return service, home, ask


ROUTER, OTHER = "02:00:00:00:00:01", "02:00:00:00:00:02"


def test_the_router_stays_the_router_while_it_restarts(config, monkeypatch):
    """The kernel forgets its hardware address for a moment, and just then it asks for all."""
    router = {"192.0.2.1": ROUTER}
    service, home, ask = asker(config, router, monkeypatch)
    del router["192.0.2.1"]
    service._look_around()
    assert ask(ROUTER, "192.0.2.1", 90) == []
    where, home[0] = home[0], None                      # and the Wi-Fi was gone with it
    service._look_around()
    home[0] = where
    service._look_around()
    assert ask(ROUTER, "192.0.2.1", 90) == []
    assert ask(OTHER, "192.0.2.1", 25)[0]["mac"] == OTHER      # who only borrows its address
    home[0] = dataclasses.replace(where, net=ipaddress.IPv4Network("192.0.2.0/25"))
    service._look_around()                              # another network has another router
    assert ask(ROUTER, "192.0.2.9", 90)


def test_until_the_kernel_knows_the_router_its_address_says_who_it_is(config, monkeypatch):
    service, _home, ask = asker(config, {}, monkeypatch)
    assert ask(ROUTER, "192.0.2.1", 90) == []
    assert ask(OTHER, "192.0.2.77", 25) and ask("02:00:00:00:00:03", "", 25)


def test_when_it_listened():
    class C:
        root = "/nonexistent"
    x = shelf.Listened(C)
    x.save = lambda t: None
    x.begin(0, 1000)
    x.go_on(500, 1500)
    assert x.spans == [[1000, 1500, ""]]
    x.on = False                                        # the power fails, for a minute
    x.begin(560, 1560)
    assert len(x.spans) == 1
    x.end(600, 1600, "off")
    x.begin(610, 1610)                                  # switched off is a hole, however short
    x.go_on(700, 1700)
    x.on = False
    x.begin(9000, 9000)
    assert shelf.holes(x.spans, 0) == [{"from": 1700, "to": 9000, "why": ""}]
    assert shelf.read_spans({"spans": [5, [1, 2], ["a", 1, ""], [5, 1, ""], [1, 5, "<b>"]]}) \
        == [[1, 5, ""]]


def test_what_it_shows_is_json_without_anything_of_a_visitor(config, ports, running):
    async def go():
        async with running(("telnet",)) as box:
            await touch(box)
            await box.until(lambda: view.live(config).now.get("cases"))
            said = json.loads((shelf.live_dir(config) / "live.json").read_text())
            assert set(said) == {
                "at", "pid", "boot", "root", "on", "why", "home", "doors", "ears", "askers",
                "trouble", "since", "learning", "cases"}
    run(go())


def test_the_unit_makes_its_own_folder_at_the_very_first_start():
    """systemd looks for the folders of BindPaths before ExecStartPre has made them, too."""
    unit = (Path(__file__).parents[2] / "deploy/systemd/sentinel-tripwire.service").read_text()
    (folder,) = re.findall(r"^ExecStartPre=.*/mkdir -p (\S+)$", unit, re.M)
    assert f"\nBindPaths=-{folder}\n" in unit
