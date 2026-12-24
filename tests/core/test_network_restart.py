"""deploy/sentinel-network-restart against a made-up Pi: its adapters, NetworkManager, the
services that own the hotspots, and a clock that does not wait."""
import ast
import ctypes
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import types
from pathlib import Path

import pytest

DEPLOY = Path(__file__).resolve().parents[2] / "deploy"
SCRIPT = DEPLOY / "sentinel-network-restart"
HOME, OTHER, SETUP, MGMT, WIRE = (f"{n}0000000-0000-4000-8000-000000000000" for n in "12345")
NETWORK_NAME = "Example Home"


def load():
    module = types.ModuleType("network_restart")        # leaves no compiled copy beside it
    exec(compile(SCRIPT.read_text(), str(SCRIPT), "exec"), module.__dict__)
    return module


class Pi:
    """`fault` is what is wrong with the uplink until the step `cure` was taken. `others` says the
    same of adapters with which it is something else."""

    def __init__(self, module, root, fault="address", cure="reconnect"):
        self.m, self.root, self.fault, self.cure = module, root, fault, cure
        self.t, self.count, self.ran = 1000.0, 7, []
        self.answers = True             # NetworkManager
        self.ready = 0.0                # ... and from when on
        self.known = {"wlan0", "wlan1", "wlan2"}
        self.up = {}                    # adapter -> [profile, id of the attempt, since when]
        self.adapters = {}
        self.others, self.metrics = {}, {}
        self.listeners = set()          # adapters that a program listens on
        self.modules = {"brcmfmac_cyw", "brcmfmac"}
        self.owners = {}                # services that run -> the hotspot each of them owns
        self.owners_late = 0            # how much later than the uplink they raise it again
        self.refuse = set()             # profiles that cannot be used
        self.blocked = set()            # names that a filter does not answer
        self.pending = None             # an attempt that begins soon
        self.events = []                # (when, what) else happens meanwhile
        self.takes = {}                 # how long a command takes, by its first words
        self.late = 0                   # ... of that, what is left when nobody waits any more
        self.networks_at = self.hotspots_at = None      # when they come up by themselves
        self.taken_out = 0
        self.profiles = {
            HOME: dict(type="802-11-wireless", auto="yes", rank=0, used=900, name=NETWORK_NAME,
                       bound="wlan0", mode="infrastructure"),
            SETUP: dict(type="802-11-wireless", auto="no", rank=0, used=500, name="sentinel-ap",
                        bound="wlan1", mode="ap"),
            MGMT: dict(type="802-11-wireless", auto="no", rank=0, used=600,
                       name="sentinel-mgmt-ap", bound="wlan2", mode="ap")}
        for name, driver in (("wlan0", "brcmfmac"), ("wlan1", "usbwifi"), ("wlan2", "usbwifi")):
            self.plug(name, driver)
        self.plug("eth0", "", wireless=False)
        (root / "sys/class/net/lo").mkdir(parents=True)
        self.tick(0)

    # the made-up folders

    def plug(self, name, driver, wireless=True):
        at = self.root / "sys/class/net" / name
        (at / "device/driver").mkdir(parents=True)
        self.index = getattr(self, "index", 1) + 1
        (at / "ifindex").write_text(f"{self.index}\n")
        if driver:
            module = self.root / "sys/module" / driver
            (module / "holders").mkdir(parents=True, exist_ok=True)
            if driver == "brcmfmac":
                (module / "holders/brcmfmac_cyw").mkdir(exist_ok=True)
            (at / "device/driver/module").symlink_to(module)
        if wireless:
            (at / "wireless").mkdir()
        self.adapters[name] = {"driver": driver, "type": "1"}
        (at / "type").write_text("1\n")
        (at / "carrier").write_text("0\n")

    def unplug(self, name):
        shutil.rmtree(self.root / "sys/class/net" / name)
        self.adapters.pop(name)
        self.up.pop(name, None)

    def tick(self, seconds):
        self.t += seconds
        lines = ["Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask"]
        for event in [e for e in self.events if self.t >= e[0]]:
            self.events.remove(event)
            event[1]()
        if self.pending and self.t >= self.pending[0]:
            self.activate(*self.pending[1:])
            self.pending = None
        if self.answers and self.t >= self.ready:
            self.by_themselves()
        for name in sorted(self.adapters):
            state = self.state(name)
            at = self.root / "sys/class/net" / name
            (at / "operstate").write_text("up\n" if state >= 70 else "dormant\n")
            if state == 100 and self.profile(name)["mode"] != "ap":
                metric = self.metric(name)
                lines += [f"{name}\t00000000\t010200C0\t0003\t0\t0\t{metric}\t00000000",
                          f"{name}\t000200C0\t00000000\t0001\t0\t0\t{metric}\t00FFFFFF"]
        (self.root / "proc/net").mkdir(parents=True, exist_ok=True)
        (self.root / "proc/net/route").write_text("\n".join(lines) + "\n")
        rows = ["sk               RefCnt Type Proto  Iface R Rmem   User   Inode"]
        for name in sorted(self.adapters):
            index = (self.root / "sys/class/net" / name / "ifindex").read_text().strip()
            for kind in ("888e", "0003") if name in self.listeners else ("888e",):
                rows.append(f"0000000000000000 3      3    {kind}   {index}     1 0      0      7")
        (self.root / "proc/net/packet").write_text("\n".join(rows) + "\n")

    def metric(self, name):
        return self.metrics.get(name, 100 if name == "eth0" else 600)

    def way(self):
        """The adapter that is used for the internet, as the kernel sees it."""
        return min((n for n in self.up if n in self.adapters and self.state(n) == 100
                    and self.profile(n)["mode"] != "ap"), key=lambda n: (self.metric(n), n),
                   default="")

    def wrong(self):
        return self.others.get(self.way(), self.fault)

    # NetworkManager and the services

    def profile(self, name):
        return self.profiles[self.up[name][0]]

    def state(self, name):
        if not self.answers or self.t < self.ready or name not in self.known:
            return 0
        if name not in self.up:
            return 30 if name != "eth0" or self.adapters[name].get("carrier") else 20
        waited, fault = self.t - self.up[name][2], self.others.get(name, self.fault)
        if self.profile(name)["mode"] == "ap" or fault not in ("link", "address"):
            return 50 if waited < 2 else 70 if waited < 4 else 100
        if fault == "link":
            limit, late = 25, 50
        else:
            limit, late = 48, 70
        if waited < 2:
            return 50
        if waited < limit:
            return late
        del self.up[name]
        return 30

    def activate(self, uuid, name):
        for at in [n for n, now in self.up.items() if now[0] == uuid or n == name]:
            del self.up[at]
        self.count += 1
        self.up[name] = [uuid, f"/ActiveConnection/{self.count}", self.t]
        self.metrics.pop(name, None)    # "device modify" is for the connection that is up

    def by_themselves(self):
        """What happens after a restart without being asked for."""
        if self.networks_at and self.t >= self.networks_at:
            self.networks_at = None
            for uuid, p in self.profiles.items():
                free = [n for n in sorted(self.adapters) if n in self.known and n not in self.up
                        and p["bound"] in ("", n)]
                if p["auto"] == "yes" and free and uuid not in {u for u, *_ in self.up.values()}:
                    self.activate(uuid, free[0])
        if self.hotspots_at and self.t >= self.hotspots_at:
            self.hotspots_at = None
            for service, uuid in self.owners.items():
                where = self.profiles[uuid]["bound"]
                if where not in self.up and (service != "sentinel-provisioning.service"
                                             or self.fault):
                    self.activate(uuid, where)

    def cured_by(self, step):
        if step == self.cure:
            self.fault = ""

    # the commands

    def run(self, *argv, limit=15):
        words = " ".join(argv)
        self.ran.append(words)
        takes = next((s for first, s in self.takes.items() if words.startswith(first)), 0.1)
        self.tick(min(takes, limit))
        self.late = max(0, takes - limit)
        code, out = getattr(self, f"do_{argv[0]}")(*argv[1:])
        self.tick(0)
        return (124, "") if takes > limit else (code, out)

    def do_nmcli(self, *argv):
        if not self.answers or self.t < self.ready:
            return 8, ""
        words = [w for w in argv if w not in ("-t", "-f", "--wait")]
        if words[-1] == "general":
            return 0, "running\n"
        if words[1:3] == ["device", "show"]:
            name = words[3]
            if name not in self.known:
                return 10, ""
            state, now = self.state(name), self.up.get(name, ["", "", 0])
            return 0, (f"GENERAL.STATE:{state} (some words)\nGENERAL.CON-PATH:{now[1]}\n"
                       f"GENERAL.CON-UUID:{now[0]}\n")
        if words[-1] == "--active":
            key = {"UUID": lambda u: u, "NAME": lambda u: self.profiles[u]["name"]}[words[0]]
            return 0, "".join(f"{key(now[0])}\n" for now in self.up.values())
        if words[1:] == ["connection", "show"]:
            where = {now[0]: name for name, now in self.up.items()}
            return 0, "".join(
                f"{u}:{p['type']}:{p['auto']}:{p['rank']}:{p['used']}:{where.get(u, '')}:"
                f"{p['name']}\n" for u, p in self.profiles.items())
        if words[1:4] == ["connection", "show", "uuid"]:
            p = self.profiles[words[4]]
            more = f"802-11-wireless.mode:{p['mode']}\n" if p["mode"] else ""
            return 0, f"connection.interface-name:{p['bound']}\n{more}"
        if words[:2] == ["device", "modify"]:
            assert words[3::2] == ["ipv4.route-metric", "ipv6.route-metric"], words
            assert self.state(words[2]) == 100 and words[4] == words[6]
            self.metrics[words[2]] = int(words[4])
            return 0, ""
        assert words[1:4] == ["connection", "up", "uuid"], words
        name = words[6]
        if words[4] in self.refuse or name not in self.known:
            return 4, ""
        self.cured_by("reconnect")
        if name in self.up:             # the connection from before ends first
            self.pending = (self.t + 1.5, words[4], name)
        else:
            self.activate(words[4], name)
        return 0, ""

    def do_systemctl(self, *argv):
        if argv[0] == "--quiet":
            return (0 if argv[2] in self.owners else 3), ""
        assert argv == ("restart", "wpa_supplicant.service", "NetworkManager.service")
        self.cured_by("services")
        for name in self.known & set(self.adapters):
            self.adapters[name]["down"] = True          # NetworkManager ends
        self.answers, self.up = True, {}
        self.ready = self.t + self.late + 2
        self.networks_at = self.ready + 3
        self.hotspots_at = self.networks_at + self.owners_late
        self.known = {n for n, a in self.adapters.items() if a["type"] == "1"}
        for name in self.known:
            self.adapters[name]["down"] = False         # ... and starts again
        return 0, ""

    def do_rmmod(self, *argv):
        assert self.saved()["driver"] == "brcmfmac"     # noted before it is taken out
        self.taken_out += 1
        return max(self.take_out(module) for module in argv), ""

    def take_out(self, module):
        """As the kernel does it: the adapter goes with the first of the two, and the second one
        cannot go before it."""
        assert module in ("brcmfmac_cyw", "brcmfmac")
        if module not in self.modules or module == "brcmfmac" and "brcmfmac_cyw" in self.modules:
            return 1
        self.modules.remove(module)
        if "wlan0" in self.adapters:
            self.unplug("wlan0")
        self.known.discard("wlan0")
        at = self.root / "sys/module/brcmfmac"
        shutil.rmtree(at if module == "brcmfmac" else at / "holders/brcmfmac_cyw")
        return 0

    def do_modprobe(self, *argv):
        assert argv == ("brcmfmac",)
        if "brcmfmac" in self.modules:
            return 0, ""                # it is loaded, so there is nothing to do
        self.modules |= {"brcmfmac_cyw", "brcmfmac"}
        self.cured_by("driver")
        self.plug("wlan0", "brcmfmac")
        self.known.add("wlan0")
        self.networks_at = self.t + 3
        return 0, ""

    def do_ip(self, *argv):
        if argv[:2] == ("-4", "neigh"):
            return 0, "192.0.2.1 lladdr 02:00:00:00:00:01 " + (
                "FAILED" if self.wrong() == "router" else "REACHABLE")
        assert argv[:2] == ("link", "set")
        assert argv[3] == "up" or argv[2] not in self.listeners     # a scan goes on
        self.adapters[argv[2]]["down"] = argv[3] == "down"
        return 0, ""

    def do_iw(self, *argv):
        name, kind = argv[1], argv[4]
        assert self.adapters[name]["down"] and name not in self.listeners
        self.set_type(name, {"monitor": "803", "managed": "1"}[kind])
        return 0, ""

    def set_type(self, name, number):
        self.adapters[name]["type"] = number
        (self.root / "sys/class/net" / name / "type").write_text(number + "\n")

    def do_ping(self, *argv):
        return (1 if self.wrong() == "router" else 0), ""

    def do_getent(self, *argv):
        if self.wrong() in ("router", "internet", "names") or argv[1] in self.blocked:
            return 2, ""
        return 0, f"198.51.100.7    STREAM {argv[1]}\n"

    def page(self, _address, port):
        return {"sign in": 302 if port == 80 else 0}.get(self.wrong(), 204)

    def reach(self, _address, _port):
        return self.wrong() in ("", "names")

    # what a test asks

    def saved(self):
        return json.loads((self.root / "run/sentinel-network/state.json").read_text())

    def changes(self):
        """The commands that change something, in order, without the ones that only look."""
        looks = ("show", "general", "is-active", "ping", "getent", "--active")
        return [c for c in self.ran if not any(word in c.split() for word in looks)]


@pytest.fixture
def world(tmp_path, monkeypatch):
    module = load()

    def make(**how):
        pi = Pi(module, tmp_path, **how)
        monkeypatch.setattr(module, "ROOT", tmp_path)
        monkeypatch.setattr(module, "PATH", str(tmp_path / "bin"))
        monkeypatch.setattr(module, "run", pi.run)
        monkeypatch.setattr(module, "now", lambda: pi.t)
        monkeypatch.setattr(module, "sleep", pi.tick)
        monkeypatch.setattr(module, "page", pi.page)
        monkeypatch.setattr(module, "reach", pi.reach)
        monkeypatch.setattr(signal, "signal", lambda *_: None)
        return pi
    return make


UP = f"nmcli --wait 0 connection up uuid {HOME} ifname wlan0"
RESTART = "systemctl restart wpa_supplicant.service NetworkManager.service"


# ---- the steps ------------------------------------------------------------------------------

def test_a_paused_uplink_only_has_to_be_asked(world):
    pi = world(cure="reconnect")
    assert pi.m.main([]) == 0
    assert pi.changes() == [UP]
    state = pi.saved()
    assert (state["running"], state["step"], state["tried"]) == (False, "", ["reconnect"])
    assert (state["helped"], state["fault"], state["link"]) == ("reconnect", "", "wifi")
    assert 4 <= state["seconds"] <= 10


def test_an_uplink_that_is_fine_connects_again_and_the_old_connection_does_not_count(world):
    pi = world(fault="")
    pi.activate(HOME, "wlan0")
    pi.tick(60)
    pi.m.main([])
    assert pi.changes() == [UP]
    assert pi.saved()["seconds"] >= 4           # not answered by what was there before


def test_the_services_come_second(world):
    pi = world(cure="services")
    pi.m.main([])
    # NetworkManager connects by itself after its start, so nothing more is asked of it.
    assert pi.changes() == [UP, RESTART]
    state = pi.saved()
    assert state["tried"] == ["reconnect", "services"] and state["helped"] == "services"


def test_the_driver_comes_last(world):
    pi = world(cure="driver")
    pi.m.main([])
    assert [c for c in pi.changes() if c != UP] == [
        RESTART, "rmmod brcmfmac_cyw brcmfmac", "modprobe brcmfmac"]
    state = pi.saved()
    assert state["helped"] == "driver" and state["driver"] == ""


@pytest.mark.parametrize("fault", ["link", "address", "router"])
def test_what_no_step_helps_against_is_named_and_everything_ends_in_time(world, fault):
    pi = world(fault=fault, cure="never")
    began = pi.t
    pi.m.main([])
    state = pi.saved()
    assert state["tried"] == ["reconnect", "services", "driver"]
    assert (state["fault"], state["helped"], state["running"]) == (fault, "", False)
    assert "wlan0" in pi.adapters               # the driver is back
    assert pi.t - began <= pi.m.TOTAL < limits()[0]


def test_names_that_are_not_found_are_no_matter_for_the_driver(world):
    pi = world(fault="names", cure="never")
    pi.m.main([])
    state = pi.saved()
    assert state["tried"] == ["reconnect", "services"] and state["fault"] == "names"
    assert not pi.taken_out


def test_without_internet_behind_the_router_no_hotspot_is_cut_off_for_nothing(world):
    pi = world(fault="internet", cure="never")
    pi.activate(SETUP, "wlan1")
    pi.activate(MGMT, "wlan2")
    pi.owners = {"sentinel-provisioning.service": SETUP, "sentinel-mgmt-ap.service": MGMT}
    pi.tick(10)
    hotspots = [list(pi.up["wlan1"]), list(pi.up["wlan2"])]
    pi.m.main([])
    state = pi.saved()
    assert state["tried"] == ["reconnect"] and state["fault"] == "internet"
    assert pi.changes() == [UP]
    assert [pi.up["wlan1"], pi.up["wlan2"]] == hotspots and state["hotspot"] == ""


def test_a_filter_that_blocks_the_name_it_asks_for_is_no_missing_dns(world):
    pi = world(fault="")
    pi.activate(HOME, "wlan0")
    pi.tick(10)
    pi.blocked = {"connectivitycheck.gstatic.com"}
    assert pi.m.missing("wlan0") == ""
    pi.blocked.add("one.one.one.one")
    assert pi.m.missing("wlan0") == "names"


def test_a_network_that_wants_a_sign_in_ends_it_at_once(world):
    pi = world(fault="sign in", cure="never")
    pi.m.main([])
    assert pi.changes() == [UP]
    assert pi.saved()["fault"] == "sign in" and pi.saved()["helped"] == ""


def test_http_answered_by_somebody_else_is_no_sign_in_while_https_works(world):
    pi = world(fault="")
    pi.page = lambda _address, port: 302 if port == 80 else 204
    pi.m.page = pi.page
    pi.activate(HOME, "wlan0")
    pi.tick(10)
    assert pi.m.missing("wlan0") == ""


def test_without_a_saved_network_nothing_is_changed(world):
    pi = world()
    del pi.profiles[HOME]
    pi.m.main([])
    assert pi.changes() == []
    assert pi.saved()["fault"] == "none" and pi.saved()["running"] is False


def test_the_next_saved_network_gets_its_turn(world):
    pi = world(cure="reconnect")
    pi.profiles[OTHER] = {**pi.profiles[HOME], "used": 950, "name": "Example Office"}
    pi.refuse = {OTHER}
    pi.m.main([])
    assert pi.changes() == [UP.replace(HOME, OTHER), UP]
    assert pi.saved()["helped"] == "reconnect"


def test_a_network_that_must_not_connect_by_itself_is_not_used(world):
    pi = world()
    pi.profiles[HOME]["auto"] = "no"
    pi.m.main([])
    assert pi.changes() == [] and pi.saved()["fault"] == "none"


def test_a_network_manager_that_does_not_answer_is_restarted(world):
    pi = world(cure="services")
    pi.answers = False
    pi.m.main([])
    assert pi.changes() == [RESTART]
    assert pi.saved()["tried"] == ["services"] and pi.saved()["helped"] == "services"


def test_a_network_manager_that_hangs_gets_the_time_it_needs(world):
    """systemd kills it after 90 seconds, and starts it only then."""
    pi = world(cure="services")
    pi.answers = False
    pi.takes = {"systemctl restart": 94}
    pi.m.main([])
    assert pi.changes() == [RESTART] and pi.saved()["helped"] == "services"


def test_a_network_manager_that_does_not_come_back_is_not_a_missing_network(world):
    pi = world()
    pi.answers = False
    pi.do_systemctl = lambda *_: (1, "")
    pi.m.main([])
    assert pi.changes() == [RESTART]            # without it, nothing else can help
    assert pi.saved()["fault"] == "services"


def test_what_network_manager_has_connected_itself_is_not_asked_for_again(world):
    pi = world(fault="router", cure="never")
    pi.m.main([])
    assert pi.changes() == [UP, RESTART, "rmmod brcmfmac_cyw brcmfmac", "modprobe brcmfmac"]
    assert pi.saved()["fault"] == "router"


# ---- more than one way to the internet ------------------------------------------------------

def second(pi, fault="", name="wlan1"):
    """A second saved network, on an adapter of its own."""
    pi.profiles[OTHER] = {**pi.profiles[HOME], "bound": name, "name": "Example Office"}
    pi.others = {name: fault}


def cable(pi, fault=""):
    pi.profiles[WIRE] = dict(type="802-3-ethernet", auto="yes", rank=-999, used=10,
                             name="Wired connection 1", bound="eth0", mode="")
    pi.known.add("eth0")
    pi.others = {"eth0": fault}

    def plugged_in():
        pi.adapters["eth0"]["carrier"] = True
        (pi.root / "sys/class/net/eth0/carrier").write_text("1\n")
        pi.activate(WIRE, "eth0")
    return plugged_in


def test_the_network_with_internet_keeps_its_place_before_one_without(world):
    """The provisioning service has put the second network first. A new connection undoes that."""
    pi = world(fault="internet", cure="never")
    second(pi)
    pi.activate(HOME, "wlan0")
    pi.activate(OTHER, "wlan1")
    pi.metrics = {"wlan0": 600, "wlan1": 49}
    pi.tick(10)
    pi.m.main([])
    assert pi.changes() == [
        f"nmcli --wait 0 connection up uuid {OTHER} ifname wlan1",
        "nmcli device modify wlan1 ipv4.route-metric 599 ipv6.route-metric 599"]
    assert pi.saved()["helped"] == "reconnect" and pi.way() == "wlan1"


def test_a_cable_that_is_plugged_in_meanwhile_ends_it(world):
    pi = world(fault="address", cure="never")
    pi.events = [(pi.t + 12, cable(pi))]
    pi.m.main([])
    state = pi.saved()
    assert pi.changes() == [UP]                 # nothing is cut off any more
    assert (state["helped"], state["link"]) == ("reconnect", "cable") and state["seconds"] < 20


def test_a_cable_that_leads_nowhere_ends_nothing_and_does_not_stand_in_the_way(world):
    pi = world(fault="address", cure="services")
    pi.events = [(pi.t + 12, cable(pi, fault="internet"))]
    pi.m.main([])
    assert pi.changes() == [
        UP, RESTART, "nmcli device modify wlan0 ipv4.route-metric 99 ipv6.route-metric 99"]
    state = pi.saved()
    assert (state["helped"], state["link"]) == ("services", "wifi") and pi.way() == "wlan0"


def test_a_second_network_with_internet_spares_the_steps_that_would_cut_it(world):
    pi = world(fault="router", cure="never")
    second(pi)
    pi.activate(HOME, "wlan0")
    pi.activate(OTHER, "wlan1")
    pi.metrics = {"wlan1": 601}
    pi.tick(10)
    pi.cured_by = lambda _step: setattr(pi, "fault", "address")     # it only gets worse
    pi.m.main([])
    assert pi.changes() == [UP] and pi.saved()["helped"] == "reconnect"


def test_a_cable_that_works_is_not_given_up_for_the_wifi_behind_it(world):
    """While the cable connects again, the way over the Wi-Fi is there and has internet."""
    pi = world(fault="")
    pi.activate(HOME, "wlan0")
    cable(pi)()
    pi.tick(10)
    pi.m.main([])
    assert pi.changes() == [f"nmcli --wait 0 connection up uuid {WIRE} ifname eth0"]
    state = pi.saved()
    assert (state["helped"], state["link"]) == ("reconnect", "cable") and pi.way() == "eth0"


# ---- cable, driver, adapters ----------------------------------------------------------------

def test_a_cable_works_too_and_the_wifi_driver_is_none_of_its_business(world):
    pi = world(fault="address", cure="never")
    cable(pi, fault="address")()
    pi.up.clear()
    pi.m.main([])
    state = pi.saved()
    assert pi.changes()[0] == f"nmcli --wait 0 connection up uuid {WIRE} ifname eth0"
    assert state["link"] == "cable" and state["tried"] == ["reconnect", "services"]


def test_the_driver_stays_while_something_else_uses_it(world):
    pi = world(cure="never")
    pi.plug("uap0", "brcmfmac")
    pi.m.main([])
    assert not pi.taken_out and pi.saved()["tried"] == ["reconnect", "services"]


def test_a_built_in_adapter_that_has_vanished_comes_back_with_its_driver(world):
    pi = world(cure="driver")
    pi.unplug("wlan0")
    pi.known.discard("wlan0")
    pi.m.main([])
    assert pi.saved()["helped"] == "driver" and "wlan0" in pi.adapters


# ---- what was there before ------------------------------------------------------------------

def test_a_management_hotspot_is_back_before_it_says_that_it_is_done(world, capsys):
    pi = world(cure="services")
    pi.activate(MGMT, "wlan2")
    pi.owners = {"sentinel-mgmt-ap.service": MGMT}
    pi.owners_late = 15
    pi.tick(10)
    pi.m.main([])
    assert pi.saved()["hotspot"] == "back" and pi.up["wlan2"][0] == MGMT
    # Its service did that, nobody else.
    assert pi.changes() == [UP, RESTART]
    assert "waiting for the hotspot" in capsys.readouterr().out


def test_a_hotspot_that_does_not_come_back_is_reported(world):
    pi = world(cure="services")
    pi.activate(MGMT, "wlan2")
    pi.owners = {"sentinel-mgmt-ap.service": MGMT}
    pi.owners_late = 1000
    pi.tick(10)
    pi.m.main([])
    state = pi.saved()
    assert (state["helped"], state["hotspot"]) == ("services", "missing")


@pytest.mark.parametrize("cure, hotspot", [("services", ""), ("never", "back")])
def test_the_setup_hotspot_is_awaited_only_while_there_is_no_internet(world, cure, hotspot):
    pi = world(cure=cure)
    pi.activate(SETUP, "wlan1")
    pi.owners = {"sentinel-provisioning.service": SETUP}
    pi.owners_late = 130                        # some seconds after the last step
    pi.tick(10)
    pi.m.main([])
    assert pi.saved()["hotspot"] == hotspot


def test_a_hotspot_that_the_first_step_takes_down_is_not_forgotten(world):
    """The only adapter: the setup hotspot is on it, and the uplink needs it to connect."""
    pi = world(fault="address", cure="never")
    pi.profiles[SETUP]["bound"] = "wlan0"
    pi.activate(SETUP, "wlan0")
    pi.owners = {"sentinel-provisioning.service": SETUP}
    pi.owners_late = 1000
    pi.tick(10)
    pi.m.main([])
    assert pi.changes()[0] == UP and pi.saved()["hotspot"] == "missing"


def test_a_hotspot_whose_adapter_the_uplink_has_now_is_not_awaited(world):
    """The management hotspot does not go anywhere else, so it cannot come back."""
    pi = world(cure="reconnect")
    pi.profiles[MGMT]["bound"] = "wlan0"
    pi.activate(MGMT, "wlan0")
    pi.owners = {"sentinel-mgmt-ap.service": MGMT}
    pi.tick(10)
    pi.m.main([])
    state = pi.saved()
    assert (state["helped"], state["hotspot"]) == ("reconnect", "") and state["seconds"] < 15


def test_a_hotspot_without_a_service_is_raised_from_here(world):
    pi = world(cure="services")
    pi.activate(MGMT, "wlan2")
    pi.tick(10)
    pi.m.main([])
    assert pi.changes() == [
        UP, RESTART, f"nmcli --wait 10 connection up uuid {MGMT} ifname wlan2"]
    assert pi.saved()["hotspot"] == "back"


def test_a_scan_that_listens_goes_on_undisturbed(world):
    pi = world(cure="services")
    pi.set_type("wlan2", "803")
    pi.listeners = {"wlan2"}
    pi.m.main([])
    # Only this: NetworkManager takes its adapters down when it ends.
    assert pi.changes() == [UP, RESTART, "ip link set wlan2 up"]
    assert pi.adapters["wlan2"] == {"driver": "usbwifi", "type": "803", "down": False}


def test_an_adapter_that_a_scan_has_left_in_monitor_mode_can_be_used_again(world):
    pi = world(cure="services")
    pi.set_type("wlan2", "803")
    pi.m.main([])
    assert pi.changes() == [
        UP, "ip link set wlan2 down", "iw dev wlan2 set type managed", "ip link set wlan2 up",
        RESTART]
    # NetworkManager knows it, and neither it nor a hotspot finds it in monitor mode.
    assert "wlan2" in pi.known
    assert pi.adapters["wlan2"] == {"driver": "usbwifi", "type": "1", "down": False}


def test_only_a_program_that_wants_every_packet_is_a_listener(world):
    pi = world()
    pi.listeners = {"wlan2"}
    pi.tick(0)
    # wlan1 has the socket that wpa_supplicant keeps on every adapter.
    assert pi.m.somebody_listens("wlan2") and not pi.m.somebody_listens("wlan1")
    assert not pi.m.somebody_listens("wlan7")


def test_the_first_step_leaves_every_other_adapter_alone(world):
    pi = world(cure="reconnect")
    pi.set_type("wlan2", "803")
    pi.activate(SETUP, "wlan1")
    before = list(pi.up["wlan1"])
    pi.tick(10)
    pi.m.main([])
    assert pi.changes() == [UP]
    assert pi.up["wlan1"] == before and pi.adapters["wlan2"]["type"] == "803"


# ---- cut off in the middle ------------------------------------------------------------------

@pytest.mark.parametrize("parts", [["brcmfmac_cyw"], ["brcmfmac_cyw", "brcmfmac"]])
def test_a_stop_while_the_driver_is_out_puts_it_back(world, parts):
    pi = world(cure="never")

    def stopped(*argv):
        if argv != ("brcmfmac_cyw", "brcmfmac"):
            return Pi.do_rmmod(pi, *argv)
        for part in parts:
            pi.take_out(part)
        raise SystemExit(1)

    pi.do_rmmod = stopped
    with pytest.raises(SystemExit):
        pi.m.main([])
    assert "wlan0" in pi.adapters
    state = pi.saved()
    assert (state["running"], state["driver"], state["fault"]) == (False, "", "cut off")


def test_a_stop_while_the_driver_is_on_its_way_back_is_made_good_afterwards(world):
    pi = world(cure="never")

    def stopped(*_):
        raise SystemExit(1)

    pi.do_modprobe = stopped
    with pytest.raises(SystemExit):
        pi.m.main([])
    assert "wlan0" not in pi.adapters
    state = pi.saved()
    assert (state["running"], state["driver"], state["fault"]) == (False, "brcmfmac", "cut off")
    del pi.do_modprobe
    pi.m.main(["put-back"])                     # systemd does that after every run
    assert "wlan0" in pi.adapters and pi.saved()["driver"] == ""


def half(pi):
    """rmmod takes out the two parts of the driver one after the other. Here it is killed in
    between: the adapter is gone, and the driver itself still there."""
    def do_rmmod(*argv):
        if len(argv) == 1:
            return Pi.do_rmmod(pi, *argv)
        pi.take_out("brcmfmac_cyw")
        return 124, ""
    pi.do_rmmod = do_rmmod


def test_a_driver_that_was_only_half_taken_out_is_loaded_again_all_the_same(world):
    pi = world(cure="driver")
    half(pi)
    pi.m.main([])
    assert [c for c in pi.changes() if c != UP] == [
        RESTART, "rmmod brcmfmac_cyw brcmfmac", "modprobe brcmfmac",    # which does nothing
        "rmmod brcmfmac", "modprobe brcmfmac"]
    state = pi.saved()
    assert (state["helped"], state["driver"]) == ("driver", "") and "wlan0" in pi.adapters


def killed(pi, *parts):
    """What is left of a run that was killed while it took out the driver."""
    at = pi.root / "run/sentinel-network/state.json"
    at.parent.mkdir(parents=True, exist_ok=True)
    at.write_text(json.dumps({"running": True, "step": "driver", "driver": "brcmfmac",
                              "tried": ["reconnect", "services", "driver"]}))
    for part in parts:
        pi.take_out(part)


@pytest.mark.parametrize("parts, needed", [
    (["brcmfmac_cyw", "brcmfmac"], ["modprobe brcmfmac"]),
    (["brcmfmac_cyw"], ["modprobe brcmfmac", "rmmod brcmfmac", "modprobe brcmfmac"])])
def test_put_back_repairs_what_a_killed_run_left(world, parts, needed):
    pi = world(cure="never")
    killed(pi, *parts)
    assert pi.m.main(["put-back"]) == 0
    assert pi.changes() == needed and "wlan0" in pi.adapters
    assert pi.saved()["fault"] == "cut off" and not pi.saved()["running"]
    pi.ran.clear()
    pi.m.main(["put-back"])                     # after every run: nothing more to do
    assert pi.ran == []


def test_the_next_run_begins_with_what_a_killed_one_left(world):
    pi = world(cure="reconnect")
    killed(pi, "brcmfmac_cyw")
    pi.m.main([])
    assert pi.changes() == ["modprobe brcmfmac", "rmmod brcmfmac", "modprobe brcmfmac", UP]
    assert pi.saved()["helped"] == "reconnect" and pi.saved()["driver"] == ""


def test_a_built_in_wifi_that_does_not_come_back_has_a_name_of_its_own(world):
    pi = world(cure="driver")
    pi.do_modprobe = lambda *_: (0, "")
    pi.m.main([])
    state = pi.saved()
    assert (state["fault"], state["helped"], state["running"]) == ("adapter", "", False)
    assert state["driver"] == "brcmfmac"        # for the next run
    # The advice is to restart the Pi, so nothing must hold that up now.
    pi.ran.clear()
    pi.m.main(["put-back"])
    assert pi.ran == []
    del pi.do_modprobe
    pi.m.main([])
    assert pi.changes()[0] == "modprobe brcmfmac" and "wlan0" in pi.adapters
    assert pi.saved()["helped"] and pi.saved()["driver"] == ""


def limits():
    unit = (DEPLOY / "systemd/sentinel-network-restart.service").read_text()
    return [int(re.search(rf"^Timeout{what}Sec=(\d+)$", unit, re.M).group(1))
            for what in ("Start", "Stop")]


@pytest.mark.parametrize("answers", [True, False])
@pytest.mark.parametrize("fault", ["address", "router"])
def test_systemd_does_not_end_it_while_everything_takes_as_long_as_it_can(
        world, monkeypatch, fault, answers):
    """A driver that hangs in both parts, a router and names that never answer, a hotspot that
    does not come back."""
    pi = world(fault=fault, cure="never")
    pi.activate(MGMT, "wlan2")
    pi.owners = {"sentinel-mgmt-ap.service": MGMT}
    pi.owners_late = 1000
    pi.tick(10)
    pi.answers = answers
    pi.takes = {word: 1000 for word in ("rmmod", "modprobe", "getent", "ping", "systemctl r")}
    for name, seconds in (("page", 8), ("reach", 3)):
        monkeypatch.setattr(pi.m, name, lambda *_, s=seconds: pi.tick(s) or 0)
    half(pi)
    began = pi.t
    pi.m.main([])
    assert not pi.saved()["running"] and "wlan0" in pi.adapters
    assert pi.t - began < limits()[0]


def test_nor_while_it_puts_the_driver_back(world):
    pi = world(cure="never")
    killed(pi, "brcmfmac_cyw")
    pi.takes = {"rmmod": 1000, "modprobe": 1000}
    began = pi.t
    pi.m.main(["put-back"])
    assert "wlan0" in pi.adapters and pi.t - began < limits()[1]


@pytest.mark.parametrize("text", ["", "{", "[]", '{"driver": "something_else"}'])
def test_a_state_that_makes_no_sense_is_no_reason_for_anything(world, text):
    pi = world()
    at = pi.root / "run/sentinel-network/state.json"
    at.parent.mkdir(parents=True)
    at.write_text(text)
    assert pi.m.main(["put-back"]) == 0 and pi.ran == []


def test_a_state_that_cannot_be_written_does_not_stop_the_repair(world, capsys):
    pi = world(cure="reconnect")
    (pi.root / "run").write_text("in the way")
    assert pi.m.main([]) == 0
    assert "connected after" in capsys.readouterr().out


# ---- what it may do -------------------------------------------------------------------------

ALLOWED = [
    r"nmcli -t -f [\w.,-]+ (general|device show \w+|connection show( --active| uuid [\w-]+)?)",
    r"nmcli --wait (0|10) connection up uuid [\w-]+( ifname \w+)?",
    r"nmcli device modify \w+ ipv4\.route-metric (\d+) ipv6\.route-metric \1",
    re.escape(RESTART), r"systemctl --quiet is-active sentinel-(provisioning|mgmt-ap)\.service",
    r"rmmod( brcmfmac_cyw)? brcmfmac", r"modprobe brcmfmac",
    r"ip link set wlan2 (up|down)", r"iw dev wlan2 set type (managed|monitor)",
    r"ip -4 neigh show to [\d.]+ dev \w+", r"ping -n -c 1 -W 2 -I \w+ [\d.]+",
    r"getent ahostsv4 (connectivitycheck\.gstatic\.com|one\.one\.one\.one)"]


@pytest.mark.parametrize("fault", ["link", "address", "router", "internet", "names", "sign in"])
@pytest.mark.parametrize("cure", ["reconnect", "services", "driver", "never"])
def test_only_these_commands_and_no_name_or_address_in_what_it_writes(world, capsys, fault, cure):
    pi = world(fault=fault, cure=cure)
    pi.set_type("wlan2", "803")
    pi.activate(SETUP, "wlan1")
    pi.owners = {"sentinel-provisioning.service": SETUP}
    pi.tick(10)
    pi.m.main([])
    for command in pi.ran:
        assert any(re.fullmatch(how, command) for how in ALLOWED), command
    written = capsys.readouterr().out + json.dumps(pi.saved())
    for private in (NETWORK_NAME, "sentinel-ap", HOME, "192.0.2", "02:00:00"):
        assert private not in written
    assert not pi.saved()["running"]


def test_an_argument_it_does_not_know_does_nothing(world, capsys):
    pi = world()
    assert pi.m.main(["driver"]) == 2 and pi.ran == []


def test_it_uses_nothing_that_the_user_can_write_to():
    text = SCRIPT.read_text()
    assert text.startswith("#!/usr/bin/python3 -I\n")       # no PYTHONPATH, no folder of its own
    assert os.access(SCRIPT, os.X_OK)
    imports = {name.name.split(".")[0] if isinstance(node, ast.Import) else node.module
               for node in ast.walk(ast.parse(text)) for name in getattr(node, "names", ())
               if isinstance(node, (ast.Import, ast.ImportFrom))}
    assert imports <= set(sys.stdlib_module_names)
    assert "shell=True" not in text and "environ" not in text
    assert "/home" not in text and "data/" not in text


def test_the_unit_runs_a_file_of_roots_without_arguments():
    unit = (DEPLOY / "systemd/sentinel-network-restart.service").read_text()
    lines = [line for line in unit.splitlines() if line and line[0] not in "#["]
    settings = dict(line.split("=", 1) for line in lines)
    assert settings["ExecStart"] == "/usr/local/libexec/sentinel-network-restart"
    assert settings["ExecStopPost"] == "/usr/local/libexec/sentinel-network-restart put-back"
    assert settings["Type"] == "oneshot" and settings["User"] == "root"
    assert settings["RuntimeDirectory"] == "sentinel-network"
    # Nothing that ties it to what it restarts, nothing from outside, nothing at start-up.
    for key in settings:
        assert key not in ("After", "Wants", "Requires", "BindsTo", "PartOf", "EnvironmentFile",
                           "Environment", "WantedBy", "WorkingDirectory")
    assert "[Install]" not in unit


# ---- who may start it -----------------------------------------------------------------------

RULE = DEPLOY / "polkit/52-sentinel-panel-network.rules"
UNIT = "sentinel-network-restart.service"
DUKTAPE = next(Path("/usr/lib").glob("*/libduktape.so.2*"), None)
ASK = """
var rules = [], looked = [], given = %s;
var polkit = {Result: {YES: "yes", NOT_HANDLED: "not handled"},
              addRule: function(f) { rules.push(f); },
              spawn: function(argv) { looked.push(argv.join(" "));
                                      if (!given.unit_there) { throw new Error("status 1"); } }};
%s
JSON.stringify([rules.map(function(f) {
    return f({id: given.id, lookup: function(key) { return given[key]; }}, given.subject);
}), looked]);
"""


def rule(unit_there=True, **asked):
    """What the rule answers, and what it looked at. It runs in the engine that polkit uses."""
    subject = {"system_unit": "sentinel-panel.service", "user": "sentinel"}
    subject.update((key, asked.pop(key)) for key in list(asked) if key in subject)
    given = {"id": "org.freedesktop.systemd1.manage-units", "unit": UNIT, "verb": "start",
             **asked, "subject": subject, "unit_there": unit_there}
    engine = ctypes.CDLL(str(DUKTAPE))
    engine.duk_create_heap.restype = ctypes.c_void_p
    engine.duk_eval_raw.argtypes = (ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
                                    ctypes.c_uint)
    engine.duk_safe_to_lstring.argtypes = (ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p)
    engine.duk_safe_to_lstring.restype = ctypes.c_char_p
    engine.duk_destroy_heap.argtypes = (ctypes.c_void_p,)
    heap = engine.duk_create_heap(None, None, None, None, None)
    try:                                        # the flags are those of duk_peval_string()
        source = (ASK % (json.dumps(given), RULE.read_text(encoding="utf-8"))).encode()
        failed = engine.duk_eval_raw(heap, source, 0, 0b111010001000)
        said = engine.duk_safe_to_lstring(heap, -1, None).decode()
    finally:
        engine.duk_destroy_heap(heap)
    assert not failed, said
    (answer,), looked = json.loads(said)
    return answer, looked


needs_duktape = pytest.mark.skipif(DUKTAPE is None, reason="needs the engine that polkit uses")


@needs_duktape
def test_the_panel_may_start_it_and_nothing_else():
    assert rule()[0] == "yes"
    for other in ({"verb": "stop"}, {"verb": "restart"}, {"verb": "set-property"}, {"verb": None},
                  {"unit": "ssh.service"}, {"unit": f"x-{UNIT}"}, {"unit": f"{UNIT}\n"},
                  {"unit": None}, {"id": "org.freedesktop.systemd1.manage-unit-files"},
                  {"system_unit": "sentinel-dashboard.service"}, {"system_unit": ""},
                  {"user": "somebody"}):
        assert rule(**other) == ("not handled", []), other


@needs_duktape
def test_nobody_may_start_it_while_the_unit_is_not_installed():
    """For a name without a file, whoever may start it could say what it runs, as root:
    systemd-run --unit=sentinel-network-restart.service COMMAND asks for the same permission."""
    assert rule(unit_there=False) == ("not handled", [
        f"/usr/bin/test -f /etc/systemd/system/{UNIT}"])


# ---- the parts that talk to the outside -----------------------------------------------------

def test_the_status_of_a_page_and_no_answer():
    module = load()
    server = socket.create_server(("127.0.0.1", 0))
    port = server.getsockname()[1]
    asked = []

    def answer():
        for reply in (b"HTTP/1.1 204 No Content\r\n\r\n", b"nonsense"):
            line, _ = server.accept()
            asked.append(line.recv(500))
            line.sendall(reply)
            line.close()

    work = threading.Thread(target=answer, daemon=True)
    work.start()
    assert module.page("127.0.0.1", port) == 204
    assert module.page("127.0.0.1", port) == 0
    work.join(5)
    server.close()
    assert module.page("127.0.0.1", port) == 0 and not module.reach("127.0.0.1", port)
    assert asked[0].startswith(b"GET /generate_204 HTTP/1.1\r\nHost: connectivitycheck")
    assert b"User-Agent" not in asked[0]


def test_a_command_that_hangs_or_is_not_there(tmp_path, monkeypatch):
    module = load()
    monkeypatch.setattr(module, "PATH", str(tmp_path))
    assert module.run("nmcli") == (127, "")
    slow = tmp_path / "slow"
    slow.write_text("#!/bin/sh\nexec /bin/sleep 20\n")
    slow.chmod(0o755)
    assert module.run("slow", limit=0.3) == (124, "")


def test_as_a_program_with_stand_in_commands_and_a_made_up_root(tmp_path):
    """The real file in a process of its own: real commands, files, time and a real SIGTERM."""
    root, tools = tmp_path / "root", tmp_path / "tools"
    tools.mkdir()
    net = root / "sys/class/net/wlan0"
    (net / "device/driver").mkdir(parents=True)
    (net / "wireless").mkdir()
    (net / "type").write_text("1\n")
    (net / "operstate").write_text("dormant\n")
    (root / "proc/net").mkdir(parents=True)
    head = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n"
    (root / "proc/net/route").write_text(head)
    (tools / "nmcli").write_text(f"""#!/bin/sh
echo "$*" >> {tmp_path}/ran
case "$*" in
  *general) echo running ;;
  *"device show wlan0")
    if [ -e {tmp_path}/up ]; then
      printf 'GENERAL.STATE:100 (connected)\\nGENERAL.CON-PATH:/a/2\\nGENERAL.CON-UUID:{HOME}\\n'
    else printf 'GENERAL.STATE:30 (disconnected)\\nGENERAL.CON-PATH:\\nGENERAL.CON-UUID:\\n'; fi ;;
  *"connection show uuid "*)
    printf 'connection.interface-name:wlan0\\n802-11-wireless.mode:infrastructure\\n' ;;
  *"connection show") echo '{HOME}:802-11-wireless:yes:0:900::{NETWORK_NAME}: 2' ;;
  *"connection up uuid {HOME} ifname wlan0")
    [ -e {tmp_path}/deaf ] && exit 0
    : > {tmp_path}/up
    printf '{head.strip()}\\nwlan0 00000000 010200C0 0003 0 0 600 00000000 0 0 0\\n' \
      > {root}/proc/net/route ;;
  *) exit 2 ;;
esac
""")
    (tools / "getent").write_text("#!/bin/sh\necho '198.51.100.7 STREAM a.example'\n")
    for tool in tools.iterdir():
        tool.chmod(0o755)
    start = tmp_path / "start.py"
    start.write_text(f"""
import pathlib, sys, types
m = types.ModuleType("network_restart")
exec(pathlib.Path({str(SCRIPT)!r}).read_text(), m.__dict__)
m.ROOT, m.PATH = pathlib.Path({str(root)!r}), {str(tools)!r}
m.page = lambda address, port: 204 if address == "198.51.100.7" else 0
m.reach = lambda address, port: False
sys.exit(m.main(sys.argv[1:]))
""")
    done = subprocess.run([sys.executable, "-I", str(start)], capture_output=True, text=True,
                          timeout=60)
    assert (done.returncode, done.stderr) == (0, "")
    assert done.stdout.splitlines()[0] == "step: reconnect"
    at = root / "run/sentinel-network/state.json"
    state = json.loads(at.read_text())
    assert state["helped"] == "reconnect" and not state["running"]
    assert at.stat().st_mode & 0o777 == 0o644 and list(at.parent.iterdir()) == [at]

    # The same, but stopped from outside while it waits for the connection.
    (tmp_path / "up").unlink()
    (tmp_path / "deaf").touch()
    (root / "proc/net/route").write_text(head)
    work = subprocess.Popen([sys.executable, "-I", str(start)], stdout=subprocess.PIPE, text=True)
    assert work.stdout.readline() == "step: reconnect\n"
    work.send_signal(signal.SIGTERM)
    work.communicate(timeout=30)
    assert work.returncode == 1
    state = json.loads(at.read_text())
    assert (state["running"], state["fault"]) == (False, "cut off")
