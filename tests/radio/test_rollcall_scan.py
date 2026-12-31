# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The roll call inside a scan (``blue.roll_call``) and its block in the report. The network is
simulated (``FakeLAN``), the ears are invented, no program is started and nothing is sent."""
from __future__ import annotations

import copy
import json
import re
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from core import airodump, bands, ears_words, hostdisc, orchestrator, registry
from core.config import Config
from core.context import RunContext
from core.device_kinds import maker
from core.enrichment import options_for_profile
from core.kb import KnowledgeBase, RunKB
from core.module import Manifest, Module
from core.radio import client as client_
from core.radio.known import Device, Home, Known, Link, Point
from core.radio.parts import Answer
from core.radio.rollcall_run import read_run
from core.schema import RunResult, moment
from core.store import Store
from plugins.blue import roll_call as rc
from reporting import report_engine
from reporting.radio import sections
from tests.core.test_hostdisc import FakeLAN
from tests.radio import simboard as sim
from tests.radio.helpers import Lab

NET, ROUTER, REPEATER = "192.0.2.0/24", "00:00:5E:00:53:01", "00:00:5E:00:53:F0"
NEIGHBOUR = "00:00:5E:00:53:A1"
PI = ("00:00:5E:00:53:E1", "00:00:5E:00:53:E2")
STARTED = "2027-01-15T08:00:00Z"
NOW = moment(STARTED) + 1000                # recon 600 s, Kismet 90, Wi-Fi scan 30, then us
EVIL = '"><b onmouseover=alert(1)>x</b>'


def mac(n: int) -> str:
    """The device that lives at 192.0.2.<n>."""
    return f"00:00:5E:00:53:{n:02X}"


def host(n: int, signal=None, *, confirmed=True, ports=(), **more) -> dict:
    """A host of the scan. ``signal``: None = no ear noted it, "" = only spoken to."""
    extra = {"discovery": {"confirmed": confirmed}}
    if signal is not None:
        extra["wifi"] = {"role": "client", "ap": ROUTER, "ssid": "Lab-WiFi", "signal": signal,
                         "seen_by": "airodump-ng"}
    return {"ip": f"192.0.2.{n}", "mac": mac(n).lower(), "alive": True, "extra": extra,
            "discovered_by": ["arp-sweep" if confirmed else "passive"],
            "open_ports": list(ports), **more}


def client(address: str, signal="-60", ap=ROUTER) -> dict:
    """A device on the air that is no host of the scan."""
    return {"ip": address, "mac": address, "kind": "wifi_client", "alive": True, "signal": signal,
            "extra": {"observed_by": "kismet", "bssid": ap}}


ROUTER_HOST = {**host(1), "mac": ROUTER.lower(),
               "extra": {"discovery": {"confirmed": True},
                         "wifi": {"role": "access point", "ap": ROUTER}}}


def device(n: int, name="", **more) -> Device:
    return Device(mac(n).lower(), mac(n), f"192.0.2.{n}", name or f"device {n}", "smart_device",
                  **{"here": True, **more})


def home(**points) -> Home:
    """The own network; ``points``: channel of its router (6) and of its repeater (none)."""
    at = {ROUTER: Point(ROUTER, "Lab-WiFi", points.get("router", 6), "linked")}
    if "repeater" in points:
        at[REPEATER] = Point(REPEATER, "Lab-WiFi", points["repeater"], "router")
    return Home(at, frozenset({"Lab-WiFi"}), ("192.0.2.1", ROUTER), frozenset(PI),
                Link("wlan9", ROUTER, "Lab-WiFi", points.get("router", 6), uplink=True), True)


def steps(*names: str) -> list:
    took = {"red.recon_nmap": 600.0, "blue.kismet_monitor": 90.0, "red.wifi_scan": 30.0}
    return [{"module": n, "status": "ran", "seconds": took[n], "chain_seconds": 0.0}
            for n in names]


class Adapter:
    """The USB adapters that may be borrowed, or not."""

    NoAdapter = type("NoAdapter", (RuntimeError,), {})

    def __init__(self) -> None:
        self.table = None                   # what it hears; None: there is no adapter
        self.error = None
        self.asked = []                     # the channels it was put on
        self.back = False
        self.ears = {"2.4": "wlan7"}        # who can listen on which band
        self.lasted = []

    def choose(self, _config, channels):
        iface = self.ears.get(bands.band(channels[0]))
        return ([iface], "") if iface else ([], "No ear.")

    def borrow(self, _config, key, _title, work, channel=6):
        iface = self.ears.get(bands.band(channel))
        if self.table is None or not iface:
            raise self.NoAdapter("There is no second USB Wi-Fi adapter.")
        assert key == "rollcall"
        return work(iface)

    def wanted_back(self, _config) -> bool:
        return self.back

    def listen(self, iface, seconds, channels, stopping):
        self.asked.append(channels)
        self.lasted.append(seconds)
        if self.error:
            raise self.error
        if stopping():
            raise airodump.Stopped(self.table, 20.0)
        return self.table


class House:
    """One run on an invented network, up to the step of the roll call."""

    def __init__(self, root: Path, monkeypatch) -> None:
        self.root, self.mp = root, monkeypatch
        self.config = Config(root=root)
        self.assets = [ROUTER_HOST]
        self.steps = steps("red.recon_nmap", "blue.kismet_monitor", "red.wifi_scan")
        self.known, self.home = [], home()
        self.first = False                  # no earlier scan has asked this network
        self.lan = FakeLAN({}, net=NET, gateway="192.0.2.1", own="192.0.2.2")
        self.adapter, self.board, self.questions = Adapter(), None, []
        self.scope, self.stopped, self.new = [NET], False, None
        self.target, self.wifi = NET, None
        self.time = SimpleNamespace(time=lambda: NOW)
        monkeypatch.setattr(hostdisc, "default_backend", lambda: self.lan)
        monkeypatch.setattr(rc, "time", self.time)
        monkeypatch.setattr(rc, "adapter", self.adapter)
        monkeypatch.setattr(rc, "airodump", SimpleNamespace(
            listen=self.adapter.listen, Stopped=airodump.Stopped, takes=airodump.takes))
        monkeypatch.setattr(rc, "client", SimpleNamespace(ask=self._board))
        monkeypatch.setattr(rc, "known", SimpleNamespace(
            known=lambda _c: Known(tuple(self.known), ready=True, census={} if self.first else {
                "id": "run-0", "at": NOW - 90000, "end": NOW - 89000}),
            home=lambda _c, _b: self.home))

    def _board(self, _config, key, verb, args, by=""):
        self.questions.append((key, verb, args, by))
        return self.board or Answer(False, "The dashboard is not running.")

    def answers(self, *numbers: int, at=None) -> None:
        """These devices answer from now on; ``at``: another address than their own."""
        for n in numbers:
            self.lan.hosts[f"192.0.2.{at or n}"] = {"mac": mac(n).lower(), "broadcast": False}

    def call(self) -> "House":
        run = RunResult(run_id="2027-01-15_08-00_test_000001", workflow="full_spectrum",
                        started_at=STARTED, target=self.target)
        self.store = Store(run, self.root / "run.json")
        for a in copy.deepcopy(self.assets):
            self.store.add_asset(**a)
        recon = any(s["module"] == "red.recon_nmap" for s in self.steps)
        for key, value in {
                "network": {"gateway": "192.0.2.1", "scanner_ips": ["192.0.2.2"], "lans": [NET]},
                "steps": [*self.steps, {"module": "blue.roll_call", "status": "running"}],
                **({"recon": {"stages": {"discovery": 95.0}, "hosts_alive": 1},
                    "discovery": {"rounds": [{"new": 1}]}} if recon else {})}.items():
            self.store.annotate(key, value)
        if self.wifi:
            self.store.annotate("wifi", self.wifi)
        if self.new is not None:
            self.store.set("radio.new", self.new)
        self.kb = RunKB(KnowledgeBase(self.root / "kb.sqlite"), "r1")
        self.lines = []
        log = SimpleNamespace(**{k: lambda text, *a: self.lines.append(text % a)
                                 for k in ("info", "error", "warning", "debug")})
        ctx = RunContext(NET, "full_spectrum", self.config, self.store, log, None, None,
                         kb=self.kb, should_stop=lambda: self.stopped, scope=self.scope)
        before = {a.ip for a in self.store.assets()}
        rc.RollCall().run(ctx)
        self.added = sorted({a.ip for a in self.store.assets()} - before)
        self.record = (self.store.annotation("radio") or {}).get("rollcall")
        self.findings = self.store.findings()
        json.dumps(self.record)                                 # it goes into the run's file
        return self

    @property
    def asked(self) -> list:
        """The addresses that got any question."""
        return sorted({ip for call in self.lan.probe_calls for ip, _mac in call}
                      | set(self.lan.poked))

    def report(self, **more) -> dict:
        run = {**self.store.to_dict(), "finished_at": "2027-01-15T08:20:00Z", **more}
        return sections(run)[0]


@pytest.fixture
def house(tmp_path, monkeypatch) -> House:
    return House(tmp_path, monkeypatch)


def silent(house: House, *numbers: int, **more) -> None:
    """Known devices that the ears of the run have heard, but that gave no answer."""
    for n in numbers:
        house.assets.append(client(mac(n)))
        house.known.append(device(n, **more))


# --------------------------------------------------------------------------- #
# the comparison
# --------------------------------------------------------------------------- #
# Counted in the three full scans that were saved in December 2026; the addresses are invented.
@pytest.mark.parametrize("heard,spoken,quiet,overheard,want", [
    (9, 8, 6, 2, (24, 12, 2)), (9, 9, 4, 0, (23, 10, 0)), (14, 6, 4, 0, (25, 15, 0))])
def test_the_real_scans_give_their_numbers(house, heard, spoken, quiet, overheard, want):
    n = iter(range(10, 100))
    house.assets += [host(next(n), "-60") for _ in range(heard)]
    house.assets += [host(next(n), said) for said in ("", "-1") * (spoken // 2)]
    house.assets += [host(next(n), "") for _ in range(spoken % 2)]
    house.assets += [host(next(n)) for _ in range(quiet)]
    house.assets += [host(next(n), "-70", confirmed=False) for _ in range(overheard)]
    # what a careless comparison calls silent: the own repeater, the box, strangers, and known
    # devices that nobody has heard themselves
    house.home = home(repeater=6)
    house.known = [device(i) for i in range(10, 105)]
    house.assets += [client(REPEATER), *(client(m) for m in PI),
                     *(client(f"02:00:00:00:00:{i:02X}", ap=NEIGHBOUR) for i in range(11)),
                     client(mac(103), "-1")]
    house.call()
    r = house.record
    assert (r["answered"], r["heard"], r["missing_n"]) == want
    assert r["answered"] == r["both"] + r["unheard"] and r["only_spoken"] == spoken
    assert r["heard"] == r["both"] + r["missing_n"] and r["overheard"] == overheard
    assert r["listened"] == {"seconds": 9, "by": "adapter"}     # 120 s over 13 channels
    assert house.report()["facts"][:2] == [("Answered", str(want[0])),
                                           ("Heard on Wi-Fi", str(want[1]))]
    assert [f.type for f in house.findings] == ["radio_missing_in_scan"] * bool(want[2])


def test_who_asked_nobody_misses_nobody(house):
    """A Wi-Fi survey: it listens, and its goal says that nobody is asked."""
    house.steps = steps("blue.kismet_monitor", "red.wifi_scan")
    house.assets = [client(mac(40)), client(mac(41))]
    house.known, house.adapter.table = [device(40), device(41)], ([], [])
    house.call()
    r = house.record
    assert (r["state"], r["headline"], r["level"]) == ("ok", "Nothing to compare", "none")
    assert (r["answered"], r["heard"], r["both"]) == (None, 2, None)
    assert not (house.findings or house.asked or house.adapter.asked or house.questions)
    assert house.store.get("rollcall.missing") == {}
    assert house.report()["lead"] == ("This scan listened, but asked nobody, so there is nothing "
                                      "to compare. 2 devices were heard on your Wi-Fi.")


def test_a_scan_of_one_address_is_no_roll_call(house):
    """It asked one device, so it must not say of the others that they gave no answer."""
    silent(house, 40)
    house.assets += [host(10, "-60"), client(mac(77))]         # and one that nobody knows
    house.adapter.table, house.target = ([], []), "192.0.2.10"
    house.call()
    assert house.record["headline"] == "Nothing to compare"
    assert not (house.findings or house.asked or house.adapter.asked or house.questions)
    assert house.report()["lead"] == (
        "This scan asked only a part of your network, so there is nothing to compare. 3 devices "
        "were heard on your Wi-Fi.")


BOTH = [NET, "198.51.100.0/24"]


@pytest.mark.parametrize("lans, target, whole", [
    ([NET], NET, True), ([NET], "192.0.0.0/16", True), ([NET], "192.0.2.0/25", False),
    (BOTH, NET, False), (BOTH, ",".join(BOTH), True), (None, NET, True),
    (None, "192.0.2.10", False), (["junk", 5], NET, True), ([NET], "", True),
    ([NET], "camera.lan", False)])
def test_did_the_scan_ask_the_whole_network(lans, target, whole):
    """The declared scope is only the limit: a scan of one device in it asked one device."""
    for scope in ([], [NET]):
        run = {"target": target, "stats": {"network": {"lans": lans}, "scope": scope}}
        assert read_run(run).whole is whole


def test_what_the_guard_has_noted_on_a_host_is_no_ear_of_the_run(house):
    """The board has heard it, not the adapter: that one still has to listen for a minute."""
    marked = host(10, "-60")
    marked["extra"]["wifi"]["seen_by"] = "the sensor board"
    house.steps, house.assets = steps("red.recon_nmap"), [host(1), marked]
    house.adapter.table = ([ap_row()], [])
    house.call()
    assert house.adapter.asked == [[6]] and house.record["listened"] == {
        "seconds": 60, "by": "adapter"}
    assert house.record["heard"] == 1                          # the router


def test_a_run_without_an_ear_says_so(house):
    house.steps, house.known = steps("red.recon_nmap"), [device(40)]
    house.assets = [{**host(1), "mac": ROUTER.lower()}]         # nobody has heard its beacons
    house.call()
    assert house.record["headline"] == "Nothing to compare" and not house.findings
    assert house.report()["lead"] == ("Nothing listened to your Wi-Fi in this scan, so there is "
                                      "nothing to compare.")
    house.steps = steps("red.recon_nmap", "red.wifi_scan")      # it did, and was deaf
    house.call()
    assert house.record["headline"] == "Nothing to compare" and not house.asked
    assert house.report()["lead"].startswith("Not a single Wi-Fi device was heard in this scan")


def test_an_unknown_wifi_is_no_reason_to_blame_anybody(house):
    silent(house, 40)
    house.home = Home(ready=True)
    house.call()
    assert (house.record["state"], house.record["headline"]) == \
        ("waiting", "Your Wi-Fi is not known")
    assert not house.findings and not house.asked
    assert house.report()["lead"].startswith("It is not known which Wi-Fi is yours")


# --------------------------------------------------------------------------- #
# the ears
# --------------------------------------------------------------------------- #
def ap_row(address=ROUTER, beacons=500) -> dict:
    return {"bssid": address, "essid": "Lab-WiFi", "channel": "6", "signal": "-50",
            "beacons": beacons}


def test_one_more_minute_on_the_own_channel(house):
    house.steps, house.home = steps("red.recon_nmap"), home(router=6, repeater=11)
    house.known = [device(40), device(41)]
    house.adapter.table = ([ap_row()], [
        {"mac": mac(40), "bssid": ROUTER, "signal": "-70"},
        {"mac": mac(41), "bssid": ROUTER, "signal": ""},            # only spoken to
        {"mac": mac(77), "bssid": NEIGHBOUR, "signal": "-40"}])     # somebody else's
    house.call()
    assert house.adapter.asked == [[6, 11]]
    assert [m["mac"] for m in house.record["missing"]] == [mac(40)]
    assert house.record["listened"] == {"seconds": 30, "by": "adapter"}     # each


def test_only_channels_of_2_4_ghz_are_worth_a_minute(house):
    house.home, house.adapter.table = home(router=None), ([], [])
    house.call()
    assert house.adapter.asked == [] and house.record["state"] == "ok"


@pytest.mark.parametrize("why", ["broken off", "airodump missing", "no adapter"])
def test_the_record_is_written_without_the_extra_minute(house, why):
    silent(house, 40)
    house.adapter.table = None if why == "no adapter" else (
        [], [{"mac": mac(41), "bssid": ROUTER, "signal": "-60"}])
    house.known.append(device(41))
    house.adapter.back = why == "broken off"
    if why == "airodump missing":
        house.adapter.error = RuntimeError("airodump-ng cannot be started")
    house.call()
    heard = {m["mac"] for m in house.record["missing"]}
    assert heard == ({mac(40), mac(41)} if why == "broken off" else {mac(40)})
    assert house.record["listened"]["seconds"] == (29 if why == "broken off" else 9)


# --- both bands ------------------------------------------------------------------------
FAR = "00:00:5E:00:53:05"                   # the router's radio on 5 GHz


def two_bands(house, *ears) -> None:
    house.home = home(router=6)
    house.home.points[FAR] = Point(FAR, "Lab-WiFi", 36, "router")
    house.adapter.ears = dict(ears)
    house.known = [device(40), device(41)]
    house.adapter.table = ([ap_row(), {**ap_row(FAR), "channel": "36"}], [
        {"mac": mac(40), "bssid": ROUTER, "signal": "-70"},
        {"mac": mac(41), "bssid": FAR, "signal": "-60"}])


def test_two_adapters_listen_for_a_minute_each_at_the_same_time(house):
    two_bands(house, ("2.4", "wlan7"), ("5", "wlan8"))
    house.steps = steps("red.recon_nmap")
    house.call()
    assert sorted(house.adapter.asked) == [[6], [36]] and house.adapter.lasted == [60, 60]
    r = house.record
    assert r["bands"] == {"2.4": "listened", "5": "listened"} and r["listened"]["seconds"] == 60
    assert {m["mac"]: m["band"] for m in r["missing"]} == {mac(40): "2.4", mac(41): "5"}
    assert "on=2.4 and 5 GHz" in house.findings[0].evidence and r["where"] == "a cable"


def test_one_adapter_for_both_gives_each_band_its_minute(house):
    two_bands(house, ("2.4", "wlan8"), ("5", "wlan8"))
    house.steps = steps("red.recon_nmap")
    house.call()
    assert house.adapter.asked == [[6, 36]] and house.adapter.lasted == [120]
    assert house.record["listened"]["seconds"] == 60


def test_without_an_ear_for_5_ghz_everything_is_as_before(house):
    two_bands(house, ("2.4", "wlan7"))
    house.steps = steps("red.recon_nmap")
    house.call()
    assert house.adapter.asked == [[6]] and house.adapter.lasted == [60]
    assert house.record["bands"] == {"2.4": "listened", "5": "none"}
    assert house.record["where"] == "a cable or 5\u00a0GHz" and "on=" not in house.findings[0].evidence


def test_the_stick_has_listened_all_the_time_beside_the_board(house):
    two_bands(house, ("2.4", "wlan7"), ("5", "wlan8"))
    house.board = Answer(True, "", {
        "rows": [heard_by_board(41, bssid=FAR, band="5", ears=["adapter"])], "seconds": 950,
        "more": False, "bands": {"2.4": "listened", "5": "listened"},
        "each": {"2.4": 100, "5": 950}})
    house.call()
    assert house.adapter.asked == [[6]]                         # only the board needs help
    assert house.record["listened"] == {"seconds": 950, "by": "both"}


def test_what_the_steps_of_the_run_have_heard_on_5_ghz(house):
    """Two adapters for 60 seconds, one over 13 channels, the other over 25."""
    two_bands(house, ("2.4", "wlan7"))
    house.adapter.table = None
    house.assets += [
        {"ip": FAR, "kind": "wifi_ap", "mac": FAR, "channel": "36", "extra": {}},
        client(mac(40)), client(mac(41), ap=FAR)]
    house.wifi = {"bands": {"2.4": "listened", "5": "listened"}, "seconds": 60,
                  "channels": {"2.4": [6], "5": [36]}, "each": {"2.4": 4.6, "5": 2.4}}
    house.call()
    r = house.record
    assert r["listened"] == {"seconds": 4, "by": "adapter"} and r["bands"]["5"] == "listened"
    assert {m["mac"]: m["band"] for m in r["missing"]} == {mac(40): "2.4", mac(41): "5"}


def test_searching_is_not_listening(house):
    silent(house, 40)
    house.wifi = {"bands": {"2.4": "listened", "5": "searched"}, "seconds": 30,
                  "channels": {"2.4": [6], "5": [36]}, "each": {"2.4": 2.3, "5": 0}}
    house.adapter.table = None
    house.call()
    assert house.record["bands"]["5"] == ears_words.SEARCHED
    assert house.record["where"] == "a cable or 5\u00a0GHz"


def heard_by_board(n: int, **more) -> dict:
    return {"mac": mac(n), "bssid": ROUTER, "ssid": "Lab-WiFi", "rssi": -72,
            "first": NOW - 900, "last": NOW - 5, "ears": ["board"], "itself": True,
            "then": "here", "quiet": .7, "proven": True, **more}


def test_the_board_has_listened_all_the_time(house):
    house.adapter.table = ([], [])
    house.known = [device(40, "lamp"), device(41)]
    house.board = Answer(True, "", {"rows": [
        heard_by_board(40), heard_by_board(41, then="later", last=NOW - 990)],
        "seconds": 990, "more": True})
    house.call()
    assert house.adapter.asked == []                            # no need for the extra minute
    (key, verb, args, by), = house.questions
    assert (key, verb, by) == ("rollcall", "heard", "scan")
    assert args == {"asked": [[moment(STARTED), moment(STARTED) + 95]]}
    r = house.record
    assert [(m["name"], m["guess"]) for m in r["missing"]] == [("lamp", "rare")]
    assert (r["since_run"], r["more"], r["listened"]) == \
        (1, True, {"seconds": 990, "by": "both"})


def test_a_short_time_of_the_board_is_not_enough(house):
    house.adapter.table = ([], [])
    house.board = Answer(True, "", {"rows": [], "seconds": 200, "more": False})
    house.call()
    assert house.adapter.asked == [[6]]
    assert house.record["listened"] == {"seconds": 200, "by": "both"}


def test_with_the_real_engine_and_the_addition(house, tmp_path):
    """Four devices are on the air all the time, the lamp among them; three have answered."""
    from core.radio.part_rollcall import RollcallPart
    lab = Lab(tmp_path / "lab", RollcallPart, addition=True)
    assert lab.time == moment(STARTED)
    lab.run(1000, step=1)
    house.mp.setattr(rc, "client", SimpleNamespace(
        ask=lambda _c, key, verb, args, by="": lab.ask(key, verb, **json.loads(json.dumps(args)))))
    house.known, house.home = list(lab.known.devices), lab.home
    house.assets += [{**host(n), "mac": m} for n, m in (
        (20, sim.PHONE), (40, sim.CAMERA), (50, sim.LAPTOP))]
    house.call()
    r = house.record
    assert [(m["name"], m["ip"]) for m in r["missing"]] == [("lamp", "192.0.2.30")]
    assert (r["answered"], r["heard"], r["both"], r["since_run"]) == (4, 5, 4, 0)
    assert r["listened"]["by"] == "both" and r["listened"]["seconds"] > 600


def test_with_the_firmware_of_today_the_ears_of_the_run_are_used(house, tmp_path):
    from core.radio.part_rollcall import RollcallPart
    lab = Lab(tmp_path / "lab", RollcallPart).run(700, step=1)
    house.mp.setattr(rc, "client", SimpleNamespace(
        ask=lambda _c, key, verb, args, by="": lab.ask(key, verb, **args)))
    silent(house, 40)
    house.call()
    assert house.record["missing_n"] == 1 and house.record["listened"]["by"] == "adapter"
    assert any("Needs the radio addition on the board" in line for line in house.lines)


# --------------------------------------------------------------------------- #
# the second question
# --------------------------------------------------------------------------- #
def test_who_answers_now_becomes_a_host_and_nobody_else(house):
    silent(house, 40, 41)
    house.assets += [host(n, "-60") for n in range(10, 14)]
    house.answers(40)
    house.call()
    assert house.added == ["192.0.2.40"]                        # and .41 is no asset
    new = next(a for a in house.store.assets() if a.ip == "192.0.2.40")
    assert new.alive and new.mac == mac(40).lower() and new.discovered_by == ["radio"]
    assert "discovery" not in new.extra
    assert new.extra["wifi"] == {"role": "client", "ap": ROUTER, "ssid": "Lab-WiFi",
                                 "channel": "6", "signal": "-60", "seen_by": "kismet"}
    fact, = house.kb.get_facts("host")
    assert fact.attributes["ip"] == "192.0.2.40" and fact.attributes["in_scope"] is True
    r = house.record
    assert r["asked"] == {"n": 2, "left": 0, "back": [
        {"mac": mac(40), "key": mac(40).lower(), "name": "device 40", "ip": "192.0.2.40"}]}
    assert (r["answered"], r["heard"], r["missing_n"]) == (6, 7, 1)
    assert r["missing"][0]["why"] == "It was asked twice and did not answer."
    assert house.store.get("rollcall.missing") == {
        mac(41): {"name": "device 41", "ip": "192.0.2.41", "guess": "", "asked": True}}
    assert "roll_call: 6 answered, 7 heard, 1 heard without an answer" in house.lines
    assert not (house.root / "data" / "state" / "known_hosts.json").exists()
    assert not Path("unused").exists()


def test_somebody_else_has_the_old_address(house):
    silent(house, 40)
    house.assets += [host(n, "-60") for n in range(10, 14)]
    house.answers(0x70, at=40)
    house.lan.hosts["192.0.2.40"]["broadcast"] = True           # the camera answers there
    house.call()
    assert house.added == [] and house.kb.get_facts("host") == []
    row, = house.record["missing"]
    assert (row["guess"], row["scan"]) == ("moved", False)
    assert row["why"].startswith("Another device has its old address now.")


@pytest.mark.parametrize("why", ["no scope", "outside the scope", "stopped", "found elsewhere",
                                 "switched off"])
def test_who_may_not_be_asked_is_not_asked(house, why):
    silent(house, 40, here=why != "found elsewhere")
    house.answers(40)
    house.scope = {"no scope": None, "outside the scope": ["192.0.2.0/28"]}.get(why, [NET])
    house.stopped = why == "stopped"
    house.config.nmap_discovery_memory = why != "switched off"
    house.call()
    assert house.asked == [] and house.added == [] and house.record["asked"]["n"] == 0


def test_stop_ends_the_question_and_closes_the_campaign(house, monkeypatch):
    silent(house, 40, 41, 42)
    closed, real = [], hostdisc.Campaign.close
    monkeypatch.setattr(hostdisc.Campaign, "close",
                        lambda self: (closed.append(1), real(self))[1])
    probe = house.lan.neigh_probe

    def stop(iface, pairs):
        house.stopped = True
        return probe(iface, pairs)

    house.lan.neigh_probe = stop
    house.call()
    assert closed == [1] and house.lan.poked == []
    assert house.record["asked"]["n"] == 0                      # nobody knows who was asked
    assert {m["why"] for m in house.record["missing"]} == {"It did not answer."}


def test_forty_silent_devices_are_not_all_asked(house):
    house.assets += [host(n, "-60") for n in range(10, 60)]
    silent(house, *range(100, 140))
    house.call()
    assert len(house.asked) == 16 and house.lan.t < 30          # seconds of the network's clock
    assert house.record["asked"]["n"] == 16 and house.record["asked"]["left"] == 24
    assert "24 were not asked again: 16 at most in one scan." in house.record["notes"]
    finding, = house.findings
    assert finding.title == "40 devices on your Wi-Fi did not answer the scan"
    assert "And 30 more." in finding.detail and finding.detail.count("(last at ") == 10


def test_when_nobody_answers_there_is_one_cause(house):
    silent(house, *range(40, 60))
    house.call()
    r = house.record
    assert r["apart"] and r["headline"] == "Most did not answer"
    assert (r["missing"], r["missing_n"], r["heard"]) == ([], 20, 21)
    assert len(house.asked) == 3 and r["asked"]["left"] == 0 and not house.findings
    block = house.report()
    assert block["lead"] == (
        "21 devices were heard on your Wi-Fi, but only 1 answered. Your access point seems to "
        "keep devices apart, so a scan cannot reach them.")
    assert block["rows"] == []


# --------------------------------------------------------------------------- #
# findings
# --------------------------------------------------------------------------- #
def test_the_finding_names_who_was_silent_and_what_to_do(house):
    silent(house, 40, name="lamp")
    house.assets += [host(10, "-60")]
    house.call()
    f, = house.findings
    assert (f.type, f.severity, f.target) == ("radio_missing_in_scan", "info", NET)
    assert f.title == "1 device on your Wi-Fi did not answer the scan"
    assert f.detail == (
        "So the list of devices of this scan is not complete. lamp (last at 192.0.2.40): It was "
        "asked twice and did not answer. Wake it, then scan again.")
    assert f.evidence == "answered=2; heard=3; both=2; listened=about 9 s; by=USB adapter"
    assert {"radio", "rollcall", "asset:192.0.2.1"} <= set(f.tags) and "skipped" not in f.tags


def test_an_unknown_device_is_reported_once(house):
    house.assets += [host(n, "-60") for n in range(10, 14)]
    house.assets += [client(mac(98)), client("02:00:00:00:21:01")]          # and a visitor
    house.call()
    f, = house.findings
    assert (f.type, f.severity, f.target) == ("radio_new_device", "info", mac(98))
    assert f.title == "An unknown device talks to your access point"
    assert f.detail.endswith("It was heard, but not while this scan looked for devices, so "
                             "nothing on it was checked.")
    assert "it is not known whether it got in" in f.detail      # the adapter cannot tell
    assert house.asked == [] and house.record["private"] == 1
    assert house.record["headline"] == "1 unknown device heard"

    assert house.report()["lead"].startswith("1 device was heard at your access point, but did")

    house.new = {mac(98): {"at": NOW}}                          # the radio guard was first
    house.call()
    assert not house.findings and "1 unknown device: see Radio guard." in house.record["notes"]
    block = house.report()
    assert block["rows"] == [] and "1 unknown device: see Radio guard." in block["notes"]
    assert block["lead"] == ("1 device was heard at your access point, but did not answer this "
                             "scan. Nothing on it was checked.")


def test_a_mistake_in_here_does_not_end_the_scan(house, monkeypatch):
    monkeypatch.setattr(rc, "read_run", lambda run: 1 / 0)
    house.call()
    f, = house.findings
    assert (f.type, f.module) == ("module_error", "blue.roll_call")
    assert rc.RollCall().is_available(None) == (True, "")


# --------------------------------------------------------------------------- #
# in the real chain, without a dashboard
# --------------------------------------------------------------------------- #
def test_the_usual_checks_follow(tmp_path, monkeypatch):
    house = House(tmp_path, monkeypatch)
    house.known = [device(40), device(41)]
    house.answers(40)
    monkeypatch.setattr("core.scope._iface_networks", lambda: [("lan0", NET)])
    monkeypatch.setattr("core.scope.local_ips", lambda: {"192.0.2.2"})
    monkeypatch.setattr(rc, "client", client_)                  # the real one: nobody is there
    monkeypatch.setattr(rc, "time", time)
    scanned = []

    def stand_in(name, work):
        class Double(Module):
            manifest = Manifest(name=name, category=name.split(".")[0], title=name,
                                description="stand-in")

            def is_available(self, ctx):
                return True, ""

            def run(self, ctx):
                work(ctx)
        monkeypatch.setitem(registry._REG, name, Double)

    def recon(ctx):
        if ctx.trigger:
            scanned.append(ctx.trigger["targets"])
            return
        ctx.store.add_asset(**copy.deepcopy(ROUTER_HOST))
        ctx.store.set("recon.hosts", ["192.0.2.1"])

    def listen(ctx):
        for n in (40, 41):
            ctx.store.add_asset(**client(mac(n)))

    registry.discover()
    stand_in("red.recon_nmap", recon)
    stand_in("blue.kismet_monitor", listen)
    (tmp_path / "workflows").mkdir()
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "flow: {steps: [red.recon_nmap, blue.kismet_monitor, blue.roll_call]}\n")
    repo = Path(__file__).resolve().parents[2]
    (tmp_path / "workflows" / "triggers.yaml").write_text(
        (repo / "workflows" / "triggers.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    run = orchestrator.run_workflow("flow", NET, config=house.config,
                                    options=options_for_profile("standard")).run
    assert scanned == [["192.0.2.40"]]
    row = run.stats["steps"][-1]
    assert (row["module"], row["status"], row["triggered"]) == ("blue.roll_call", "ran", 1)
    assert run.stats["radio"]["rollcall"]["asked"]["back"][0]["ip"] == "192.0.2.40"
    assert "192.0.2.41" not in {a.ip for a in run.assets}


# --------------------------------------------------------------------------- #
# the report
# --------------------------------------------------------------------------- #
def finished(house: House, *more: dict, **stats) -> dict:
    """The run as it was saved in the end; ``more``: hosts that later steps added."""
    run = house.store.to_dict()
    run["assets"] += more
    run["stats"].update(stats)
    return {**run, "finished_at": "2027-01-15T08:30:00Z"}


def test_an_unknown_device_that_got_in(house):
    house.assets += [host(10, "-60")]
    house.board = Answer(True, "", {"rows": [heard_by_board(98, proven=True)], "seconds": 990})
    f, = house.call().findings
    assert (f.severity, f.title) == ("low", "A device on your Wi-Fi that no scan has found yet")
    assert f.detail.endswith("It did not answer, so nothing on it was checked.")
    assert house.record["silent"] == [mac(98)] and house.record["first"] is False


def test_the_maker_is_written_as_the_live_part_writes_it(house):
    house.mp.setattr(rc, "maker_for", lambda _mac, _config: "Tuya Smart Inc.")
    house.board = Answer(True, "", {"rows": [heard_by_board(98, proven=True)], "seconds": 990})
    f, = house.call().findings
    assert house.record["unknown"]["list"][0]["maker"] == maker("Tuya Smart Inc.") in f.evidence


def test_the_first_scan_reports_no_strangers(house):
    house.first = True
    house.assets += [client(mac(n)) for n in (40, 41, 42)]
    r = house.call().record
    assert (r["headline"], r["unmet"], r["unknown"]["n"], r["first"]) == (
        "3 heard, no\u00a0answer", 3, 0, True)
    assert not house.findings and r["silent"] == [mac(n) for n in (40, 41, 42)]
    block = house.report()
    assert block["lead"].startswith("3 devices were heard on your Wi-Fi, but did not answer")
    assert "3 did not answer. This was the first scan here, so they are not known yet." \
        in block["notes"]


def test_only_the_router_was_heard(house):
    house.assets += [host(n) for n in range(10, 20)]
    house.call()
    assert house.report()["lead"] == ("Only your router was heard on your Wi-Fi, so this says "
                                      "nothing about the other devices.")


def test_an_access_point_with_answers_keeps_nobody_apart(house):
    house.assets += [host(n, "-60") for n in (10, 11, 12)]
    silent(house, 40, 41, 42, 43, 44)
    r = house.call().record
    assert not r["apart"] and len(r["missing"]) == 5 and r["asked"]["n"] == 5


def test_a_silent_device_that_only_the_router_speaks_to_is_mentioned(house):
    house.assets += [host(10, "-60"), client(mac(40), "-1")]
    house.known = [device(40, "lamp")]
    assert "1 gave no answer; only your router was heard speaking to it." \
        in house.call().record["notes"]


def test_behind_a_repeater_nobody_has_moved(house):
    house.home = home(repeater=6)
    house.assets += [{**host(0xF0), "ip": "192.0.2.3"}, {**host(40), "mac": REPEATER.lower()},
                     client(mac(40), ap=REPEATER)]
    house.known = [device(40, "lamp")]
    r = house.call().record
    assert (r["missing_n"], r["behind"]) == (0, 1) and not house.findings
    assert r["heard"] == r["both"] + 1


def test_who_came_later_was_asked_once(house):
    house.known = [device(40, "phone")]
    house.board = Answer(True, "", {"rows": [heard_by_board(40, then="later", quiet=None)],
                                    "seconds": 990})
    row, = house.call().record["missing"]
    assert row["why"] == "It did not answer when it was asked again."


@pytest.mark.parametrize("quiet, last", [
    ((.05,), "Scan again later."), ((.7,), "Wake it, then scan again."),
    ((None, .7), "Wake them, then scan again."),
    ((.05, .7), "Wake those that may be asleep, then scan again.")])
def test_the_advice_of_the_finding_fits_its_reasons(house, quiet, last):
    house.known = [device(40 + i) for i in range(len(quiet))]
    house.board = Answer(True, "", {"rows": [heard_by_board(40 + i, quiet=q)
                                             for i, q in enumerate(quiet)], "seconds": 990})
    assert house.call().findings[0].detail.endswith(last)


def test_the_block(house):
    house.assets += [host(10, "-60", hostname="tv"), host(11, hostname="printer")]
    silent(house, 40, name="lamp")
    silent(house, 41, name="heating")
    house.known.append(device(11, "Office printer"))
    house.answers(41)
    house.call()
    block, = sections(finished(house))
    assert block["title"] == "Roll call" and block["level"] == "note"
    assert block["lead"] == ("1 device was heard on your Wi-Fi, but did not answer this scan. "
                             "Nothing on it was checked.")
    assert block["facts"] == [
        ("Answered", "4"), ("Heard on Wi-Fi", "4"), ("Both", "3"),
        ("Listened", "about 9 s on your channel, by the USB adapter"),
        ("Asked again", "2 devices, 1 answered")]
    assert block["rows"] == [
        ["lamp", "192.0.2.40", "It was asked twice and did not answer.", "strong"],
        ["heating", "192.0.2.41",
         "It answered when asked again. Its ports were not checked.", "strong"]]
    assert block["notes"][1] == "Not heard: Office printer."
    assert block["notes"][-1] == "This appliance itself is not counted."


def test_a_device_that_was_scanned_after_the_record_did_answer(house):
    house.assets += [host(10, "-60")]
    silent(house, 40, name="lamp")
    house.call()
    assert house.record["missing_n"] == 1
    run = finished(house, host(40, ports=[6053]))
    block, = sections(run)
    assert block["lead"] == "All 3 devices that were heard on your Wi-Fi answered this scan."
    assert dict(block["facts"])["Answered"] == "3" and block["level"] == "none"
    (name, ip, did, _signal), = block["rows"]
    assert (name, ip) == ("lamp", "192.0.2.40") and "answered when asked again" in did


def test_the_depth_decides_whether_the_ports_were_checked(house):
    silent(house, 40, name="lamp")
    house.answers(40)
    house.call()
    quick = finished(house, enrichment={"profile": "quick"})
    assert sections(quick)[0]["rows"][0][2].endswith("Its ports were not checked at this depth.")
    scanned = finished(house, enrichment={"profile": "deep"})
    lamp = next(a for a in scanned["assets"] if a["ip"] == "192.0.2.40")
    lamp.update(open_ports=[80], ports=[{"port": 80, "proto": "tcp", "state": "open"}])
    context = report_engine.build_context(scanned)
    assert context["radio"][0]["rows"][0][2].endswith("Its ports were checked.")


def test_names_from_the_air_are_text_in_html_and_markdown(house):
    house.assets += [host(10, "-60"), host(11, "-60")]
    silent(house, 40, name=EVIL + "y" * 60)
    house.assets.append(client(mac(98)))
    house.call()
    context = report_engine.build_context(finished(house))
    html, text = report_engine.render_html(context), report_engine.render_markdown(context)
    assert 'id="radio-rollcall"' in html and "### Roll call" in text
    for page in (html, text):
        assert "<b onmouseover" not in page and "asked twice" in page and mac(98) in page
    block = json.dumps(context["radio"][0]) + " ".join(
        f.title + f.detail for f in house.findings)
    assert not re.search(r"\b(missing|gone|safe)\b", block, re.I)


def test_the_owner_has_renamed_a_device_since(house):
    silent(house, 40, name="device 40")
    house.call()
    context = report_engine.build_context(finished(house), own_names={
        mac(40).lower(): "Kitchen lamp"})
    assert context["radio"][0]["rows"][0][0] == "Kitchen lamp"


ODD = [{}, {"state": "ok"}, {"state": "ok", "answered": "x", "heard": None, "listened": 5},
       {"state": "ok", "answered": 3, "heard": 2, "both": 2, "unheard": 1, "missing": [1, {}],
        "missing_n": 4, "unknown": {"n": 3, "list": [None]}, "names": {"unheard": [{"name": []}]},
        "asked": {"n": 2, "back": "x"}, "listened": None, "notes": 7}]


@pytest.mark.parametrize("record", ODD)
def test_a_damaged_record_is_shown_as_far_as_it_goes(record):
    for stats in ({}, {"steps": None}, {"steps": [None, {"module": "red.recon_nmap"}]}):
        block, = sections({"stats": {"radio": {"rollcall": {**record, "level": 3}}, **stats},
                           "assets": [None, {"ip": 5}]})
        assert block["lead"] and block["lead"] != "This part of the record cannot be shown."
