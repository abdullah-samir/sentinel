"""deploy/sentinel-network-restart against a made-up Pi: its adapters, NetworkManager, the
services that own the hotspots, and a clock that does not wait."""
import ast
import json
import os
import re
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
    """`fault` is what is wrong with the uplink until the step `cure` was taken."""

    def __init__(self, module, root, fault="address", cure="reconnect"):
        self.m, self.root, self.fault, self.cure = module, root, fault, cure
        self.t, self.count, self.ran = 1000.0, 7, []
        self.answers = True             # NetworkManager
        self.ready = 0.0                # ... and from when on
        self.known = {"wlan0", "wlan1", "wlan2"}
        self.up = {}                    # adapter -> [profile, id of the attempt, since when]
        self.adapters = {}
        self.owners = {}                # services that run -> what they last looked for
        self.refuse = set()             # profiles that cannot be used
        self.pending = None             # an attempt that begins soon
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
        import shutil
        shutil.rmtree(self.root / "sys/class/net" / name)
        self.adapters.pop(name)
        self.up.pop(name, None)

    def tick(self, seconds):
        self.t += seconds
        lines = ["Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask"]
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
                lines += [f"{name}\t00000000\t010200C0\t0003\t0\t0\t600\t00000000",
                          f"{name}\t000200C0\t00000000\t0001\t0\t0\t600\t00FFFFFF"]
        (self.root / "proc/net").mkdir(parents=True, exist_ok=True)
        (self.root / "proc/net/route").write_text("\n".join(lines) + "\n")

    # NetworkManager and the services

    def profile(self, name):
        return self.profiles[self.up[name][0]]

    def state(self, name):
        if not self.answers or self.t < self.ready or name not in self.known:
            return 0
        if name not in self.up:
            return 30 if name != "eth0" or self.adapters[name].get("carrier") else 20
        waited = self.t - self.up[name][2]
        if self.profile(name)["mode"] == "ap" or self.fault not in ("link", "address"):
            return 50 if waited < 2 else 70 if waited < 4 else 100
        if self.fault == "link":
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

    def by_themselves(self):
        """What happens after a restart without being asked for."""
        if not getattr(self, "fresh", False) or self.t < self.ready + 3:
            return
        for uuid, p in self.profiles.items():
            free = [n for n in sorted(self.adapters) if n in self.known and n not in self.up
                    and p["bound"] in ("", n)]
            if p["auto"] == "yes" and free and uuid not in {u for u, *_ in self.up.values()}:
                self.activate(uuid, free[0])
        self.fresh = False
        for service, uuid in self.owners.items():
            if service != "sentinel-provisioning.service" or self.fault:
                self.activate(uuid, self.profiles[uuid]["bound"])

    def cured_by(self, step):
        if step == self.cure:
            self.fault = ""

    # the commands

    def run(self, *argv, limit=15):
        self.ran.append(" ".join(argv))
        self.tick(0.1)
        code, out = getattr(self, f"do_{argv[0]}")(*argv[1:])
        self.tick(0)
        return code, out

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
        self.answers, self.fresh, self.up = True, True, {}
        self.ready = self.t + 2
        self.known = {n for n, a in self.adapters.items() if a["type"] == "1"}
        return 0, ""

    def do_rmmod(self, *argv):
        assert argv == ("brcmfmac_cyw", "brcmfmac")
        assert self.saved()["driver"] == "brcmfmac"     # noted before it is taken out
        self.taken_out += 1
        if "wlan0" in self.adapters:
            self.unplug("wlan0")
        self.known.discard("wlan0")
        return 0, ""

    def do_modprobe(self, *argv):
        assert argv == ("brcmfmac",)
        self.cured_by("driver")
        if "wlan0" not in self.adapters:
            self.plug("wlan0", "brcmfmac")
        self.known.add("wlan0")
        self.fresh, self.ready = True, self.t
        return 0, ""

    def do_ip(self, *argv):
        if argv[:2] == ("-4", "neigh"):
            return 0, "192.0.2.1 lladdr 02:00:00:00:00:01 " + (
                "FAILED" if self.fault == "router" else "REACHABLE")
        assert argv[:2] == ("link", "set")
        self.adapters[argv[2]]["down"] = argv[3] == "down"
        return 0, ""

    def do_iw(self, *argv):
        name, kind = argv[1], argv[4]
        assert self.adapters[name]["down"]
        self.set_type(name, {"monitor": "803", "managed": "1"}[kind])
        return 0, ""

    def set_type(self, name, number):
        self.adapters[name]["type"] = number
        (self.root / "sys/class/net" / name / "type").write_text(number + "\n")

    def do_ping(self, *argv):
        return (1 if self.fault == "router" else 0), ""

    def do_getent(self, *argv):
        if self.fault in ("router", "internet", "names"):
            return 2, ""
        return 0, "198.51.100.7    STREAM connectivitycheck.gstatic.com\n"

    def page(self, _address, port):
        return {"sign in": 302 if port == 80 else 0}.get(self.fault, 204)

    def reach(self, _address, _port):
        return self.fault in ("", "names")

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
    unit = (DEPLOY / "systemd/sentinel-network-restart.service").read_text()
    limit = int(re.search(r"^TimeoutStartSec=(\d+)$", unit, re.M).group(1))
    assert pi.t - began <= pi.m.TOTAL < limit


@pytest.mark.parametrize("fault", ["internet", "names"])
def test_behind_the_router_the_driver_is_left_alone(world, fault):
    pi = world(fault=fault, cure="never")
    pi.m.main([])
    state = pi.saved()
    assert state["tried"] == ["reconnect", "services"] and state["fault"] == fault
    assert not pi.taken_out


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


def test_a_cable_works_too_and_the_wifi_driver_is_none_of_its_business(world):
    pi = world(fault="address", cure="never")
    pi.profiles[WIRE] = dict(type="802-3-ethernet", auto="yes", rank=-999, used=10,
                             name="Wired connection 1", bound="eth0", mode="")
    pi.adapters["eth0"]["carrier"] = True
    (pi.root / "sys/class/net/eth0/carrier").write_text("1\n")
    pi.known.add("eth0")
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
    pi.tick(10)
    pi.by_themselves = lambda: "wlan0" in pi.up or pi.activate(HOME, "wlan0")
    pi.m.main([])
    state = pi.saved()
    assert (state["helped"], state["hotspot"]) == ("services", "missing")


def test_the_setup_hotspot_is_awaited_only_while_there_is_no_internet(world):
    for cure, hotspot in (("services", ""), ("never", "back")):
        pi = world(cure=cure) if cure == "services" else pi
        if cure == "never":
            pi.fault, pi.cure = "address", "never"
        pi.activate(SETUP, "wlan1")
        pi.owners = {"sentinel-provisioning.service": SETUP}
        pi.tick(10)
        pi.m.main([])
        assert pi.saved()["hotspot"] == hotspot


def test_a_hotspot_without_a_service_is_raised_from_here(world):
    pi = world(cure="services")
    pi.activate(MGMT, "wlan2")
    pi.tick(10)
    pi.m.main([])
    assert pi.changes() == [
        UP, RESTART, f"nmcli --wait 10 connection up uuid {MGMT} ifname wlan2"]
    assert pi.saved()["hotspot"] == "back"


def test_an_adapter_that_listens_for_a_scan_listens_again_and_stays_known(world):
    pi = world(cure="services")
    pi.set_type("wlan2", "803")
    pi.m.main([])
    assert pi.changes() == [
        UP, "ip link set wlan2 down", "iw dev wlan2 set type managed", "ip link set wlan2 up",
        RESTART,
        "ip link set wlan2 down", "iw dev wlan2 set type monitor", "ip link set wlan2 up"]
    assert pi.adapters["wlan2"] == {"driver": "usbwifi", "type": "803", "down": False}
    assert "wlan2" in pi.known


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

def test_a_stop_while_the_driver_is_out_puts_it_back(world):
    pi = world(cure="never")
    take_out = pi.do_rmmod

    def stopped(*argv):
        take_out(*argv)
        raise SystemExit(1)

    pi.do_rmmod = stopped
    with pytest.raises(SystemExit):
        pi.m.main([])
    assert "wlan0" in pi.adapters
    state = pi.saved()
    assert (state["running"], state["driver"], state["fault"]) == (False, "", "cut off")


def test_put_back_repairs_what_a_killed_run_left(world):
    pi = world(cure="never")
    at = pi.root / "run/sentinel-network/state.json"
    at.parent.mkdir(parents=True)
    at.write_text(json.dumps({"running": True, "step": "driver", "driver": "brcmfmac",
                              "tried": ["reconnect", "services", "driver"]}))
    pi.unplug("wlan0")
    assert pi.m.main(["put-back"]) == 0
    assert pi.changes() == ["modprobe brcmfmac"] and "wlan0" in pi.adapters
    assert pi.saved()["fault"] == "cut off" and not pi.saved()["running"]
    pi.ran.clear()
    pi.m.main(["put-back"])                     # after every run: nothing more to do
    assert pi.ran == []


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
    re.escape(RESTART), r"systemctl --quiet is-active sentinel-(provisioning|mgmt-ap)\.service",
    r"rmmod brcmfmac_cyw brcmfmac", r"modprobe brcmfmac",
    r"ip link set wlan2 (up|down)", r"iw dev wlan2 set type (managed|monitor)",
    r"ip -4 neigh show to [\d.]+ dev \w+", r"ping -n -c 1 -W 2 -I \w+ [\d.]+",
    r"getent ahostsv4 connectivitycheck\.gstatic\.com"]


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
