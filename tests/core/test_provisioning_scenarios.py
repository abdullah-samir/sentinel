# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Phase P1 — whole stories: the real service, monitor, join and nmcli backend against a
small model of NetworkManager (what its manual says) and of the networks around the Pi.
They ask what the owner would notice: is the Pi online, is its hotspot there, does a link
he uses stay up? No command is run and nothing real is touched.
"""
from __future__ import annotations

import subprocess
from dataclasses import dataclass

import pytest

import core.state as cstate
from core import provisioning as P
from core import provisioning_net as N
from core import provisioning_state as pstate
from core.config import Config
from core.provisioning_service import ProvisioningService

NEVER = float("inf")
HOUR = 3600
PSK = "plum-tea-otter"


@dataclass
class Net:
    air: float = 0.0            # can be received from this second on
    wan: float = 0.0            # its internet line works from this second on
    page: bool = False          # answers everything with a page to sign in on
    blocked: bool = False       # the internet works, only the test address does not answer
    deaf: tuple = ()            # adapters that do not receive it (another band)
    dhcp: float = 0.0           # gives out addresses from this second on


class FakeNm:
    """Adapters, saved profiles, routes and the name servers of the hotspots. A profile taken
    down by name is not joined by itself any more; ``device wifi connect`` without a name
    writes into a saved profile; an adapter that is in use is not connected by itself; after
    four attempts that brought no address there is a pause of five minutes."""

    def __init__(self, nets, saved=(), wifi=("wlan0",), cable=None, awake=0.0, late=0):
        self.t, self.nets, self.wifi = 0.0, nets, wifi
        self.awake = awake      # NetworkManager connects nothing by itself before this
        self.late = late        # so many starts of a hotspot take longer than nmcli waits
        self.tables = {}        # name -> rules: what nft was told
        self.profiles = {}      # uuid -> {"name", "ssid", "psk", "auto", "used", "ifn", ...}
        self.dev = {ifn: "" for ifn in wifi}        # ifname -> uuid, name of an AP, or ""
        self.ready, self.metric, self.links_lost = {}, {}, []
        self.open, self.ap_broken = set(), False
        self.aps = {}           # name -> {"ifn", "ip", "reads_at", "names"} of the hotspots
        self.names_dir = None   # the directory every shared connection's dnsmasq reads
        self.asked = []         # every command, without the options for reading it
        self.changed = set()    # the profiles somebody has changed or deleted
        for one in saved:       # a name, or (name, the adapter it is saved for)
            ssid, ifn = one if isinstance(one, tuple) else (one, "")
            self.profiles[self._save(ssid, ssid, PSK)]["ifn"] = ifn
        if cable is not None:
            self.nets["(cable)"] = cable
            self.dev["eth0"] = self._save("Wired", "(cable)", PSK)
            self.ready["eth0"], self.metric["eth0"] = 0.0, 100
        self.settle()

    def _save(self, name, ssid, psk):
        uuid = f"u{len(self.profiles)}-{name}".replace(" ", "-")
        self.profiles[uuid] = {"name": name, "ssid": ssid, "psk": psk, "auto": True,
                               "used": len(self.profiles), "ifn": "", "tries": 0, "rest": 0.0}
        return uuid

    def profile(self, ssid):
        return next(p for p in self.profiles.values() if p["ssid"] == ssid)

    # ── what NetworkManager does by itself ─────────────────────────────────────
    def tick(self, seconds):
        self.t += seconds
        self.settle()

    def heard(self, ifn, ssid):
        net = self.nets.get(ssid)
        return bool(net and ssid != "(cable)" and net.air <= self.t and ifn not in net.deaf)

    def settle(self):
        for ap in self.aps.values():                            # a little after "up"
            if ap["names"] is None and self.t >= ap["reads_at"] and self.names_dir:
                ap["names"] = sorted(ln for f in self.names_dir.iterdir()
                                     for ln in f.read_text().splitlines() if ln[:1] != "#")
        for ifn, uuid in self.dev.items():
            p = self.profiles.get(uuid)
            if p and self.nets[p["ssid"]].air > self.t:
                self.dev[ifn] = ""                              # out of range
            elif p and p["psk"] != PSK and self.t >= self.ready[ifn]:
                self.dev[ifn], p["auto"] = "", False            # wrong password
            elif p and self.nets[p["ssid"]].dhcp > self.t >= self.ready[ifn] + 45:
                self.dev[ifn], p["tries"] = "", p["tries"] + 1  # no address
                p["rest"] = self.t + (300 if p["tries"] % 4 == 0 else 0)
        for ifn in self.wifi:                                   # the last one used comes first
            for uuid, p in sorted(self.profiles.items(), key=lambda kv: -kv[1]["used"]):
                if not self.dev[ifn] and p["auto"] and uuid not in self.dev.values() \
                        and self.heard(ifn, p["ssid"]) and p["ifn"] in ("", ifn) \
                        and self.t >= max(self.awake, p["rest"]):
                    self._start(ifn, uuid)

    def _start(self, ifn, uuid):
        self.dev[ifn], self.ready[ifn] = uuid, self.t + 8
        self.profiles[uuid]["used"] = int(self.t) + 100
        self.metric[ifn] = 600 + len(self.links_lost)

    def _free(self, ifn):
        if self.dev[ifn] in self.profiles:
            self.links_lost.append(self.profiles[self.dev[ifn]]["name"])
        self.dev[ifn] = ""

    # ── what is true ───────────────────────────────────────────────────────────
    def network(self, ifn):
        """The network an adapter is on, None while it is not."""
        p = self.profiles.get(self.dev.get(ifn, ""))
        net = self.nets[p["ssid"]] if p else None
        return net if net and self.t >= max(self.ready[ifn], net.dhcp) else None

    def first(self):
        """The adapter with the default route."""
        up = [i for i in self.dev if self.network(i)]
        return min(up, key=self.metric.get) if up else None

    def online(self):
        net = self.network(self.first())
        return bool(net and net.wan <= self.t and not net.page)

    def hotspot(self, name=N.AP_CON_NAME):
        return next((i for i, what in self.dev.items() if what == name), "")

    def dns_answers(self, name, ip):
        return any(f"address=/{name}/{ip}" in (ap["names"] or ()) for ap in self.aps.values()
                   if ap["ip"] == ip)

    def probe(self, url, timeout, ifname=""):
        net = self.network(ifname or self.first())
        if net is None or net.wan > self.t or net.blocked:
            return N.NO_ANSWER
        return N.SIGN_IN if net.page else N.ONLINE

    # ── the commands ───────────────────────────────────────────────────────────
    def nmcli(self, args, timeout=20.0):
        self.asked.append([a for a in args if a not in ("-t", "-f", "-g")])
        rc, out = self._run(self.asked[-1])
        self.settle()
        if self.late and self.asked[-1][:2] == ["connection", "up"]:
            self.late -= 1                                       # and it comes up all the same
            self.aps[self.asked[-1][2]]["reads_at"] += timeout
            self.tick(timeout)
            raise subprocess.TimeoutExpired(args, timeout)
        return subprocess.CompletedProcess(args, rc, out, "refused" if rc else "")

    def nft(self, args, text=""):
        if args[0] == "delete":
            return self.tables.pop(args[-1], None) is not None
        self.tables[text.split()[2]] = text                      # "table inet NAME"
        return True

    def _run(self, a):
        line = " ".join(a)
        if line == "CONNECTIVITY general status":
            return 0, "full" if self.first() else "none"
        if line.endswith("device status"):
            return 0, "\n".join(
                f"{i}:{'ethernet' if i == 'eth0' else 'wifi'}:" + (
                    "disconnected::" if not what else
                    f"connected:u-ap:{what}" if what not in self.profiles else
                    f"{'connected' if self.network(i) else 'connecting (prepare)'}:{what}:"
                    f"{self.profiles[what]['name']}") for i, what in self.dev.items())
        if a[:2] == ["device", "modify"]:
            self.metric[a[2]] = int(a[4])
            return 0, ""
        if a[0] == "WIFI-PROPERTIES.AP":
            return 0, "yes"
        if a[1:4] == ["dev", "wifi", "list"]:
            self.t += 3
            return 0, "" if self.dev[a[5]] in N.OUR_CON_NAMES else "\n".join(
                f"{ssid}:70:WPA2:" for ssid in self.nets if self.heard(a[5], ssid))
        if "connect" in a:
            return self._join(a)
        if a[0].startswith("UUID,TYPE"):
            return 0, "\n".join(
                f"{u}:802-{'3-ethernet' if p['ssid'] == '(cable)' else '11-wireless'}:yes:0:"
                f"{p['used']}:"
                f"{next((i for i, w in self.dev.items() if w == u), '')}:{p['name']}"
                for u, p in self.profiles.items())
        if a[0].startswith("connection.interface-name"):
            p = self.profiles[a[-1]]
            return 0, (f"connection.interface-name:{p['ifn']}\n802-11-wireless.ssid:{p['ssid']}\n"
                       "802-11-wireless.mode:infrastructure\n802-11-wireless.hidden:no\n"
                       "802-11-wireless.mac-address:")
        if a[0] == "NAME":
            active = {self.profiles.get(w, {}).get("name", w) for w in self.dev.values() if w}
            return 0, "\n".join(active if "--active" in a else
                                [p["name"] for p in self.profiles.values()])
        return self._connection(a)

    def _connection(self, a):
        if a[:1] == ["--wait"]:                                  # --wait 0 connection up uuid U
            uuid, ifn = a[5], a[7]
            if not self.heard(ifn, self.profiles[uuid]["ssid"]):
                return 4, ""
            if self.dev[ifn] != uuid:
                self._free(ifn)
                self._start(ifn, uuid)
            self.profiles[uuid].update(auto=True, rest=0.0)
            return 0, ""
        verb, name = a[1], a[-1]
        self.changed |= {name} if verb == "delete" else {a[2]} if verb == "modify" else set()
        if verb == "add":
            self.aps[a[a.index("con-name") + 1]] = {
                "ifn": a[a.index("ifname") + 1], "ip": "", "reads_at": NEVER, "names": None}
        elif verb == "modify":
            self.aps[a[2]]["ip"] = a[a.index("ipv4.addresses") + 1].split("/")[0]
        elif verb == "up":
            ap = self.aps[name]
            self._free(ap["ifn"])
            if self.ap_broken:
                return 4, ""
            self.dev[ap["ifn"]] = name
            ap["reads_at"], ap["names"] = self.t + 1, None
        elif verb == "delete":
            gone = [u for u, p in self.profiles.items() if p["name"] == name]
            for uuid in gone:
                for ifn in [i for i, w in self.dev.items() if w == uuid]:
                    self.dev[ifn] = ""
                del self.profiles[uuid]
            return (0 if gone else 10), ""
        elif verb == "down":
            for ifn, what in self.dev.items():
                if self.profiles.get(what, {}).get("name", what) == name and what:
                    self._free(ifn)
                    if what in self.profiles:
                        self.profiles[what]["auto"] = False      # until the next boot
                    return 0, ""
            return 10, ""
        return 0, ""

    def _join(self, a):
        ssid, ifn = a[5], a[a.index("ifname") + 1]
        psk = a[a.index("password") + 1] if "password" in a else ""
        self.t += 10
        old = [u for u, p in self.profiles.items() if p["ssid"] == ssid]
        if "name" not in a and old:
            uuid = old[0]
            self.profiles[uuid]["psk"] = psk
        else:
            uuid = self._save(a[a.index("name") + 1] if "name" in a else ssid, ssid, psk)
        if max(self.nets[ssid].air, self.nets[ssid].dhcp) > self.t or psk != PSK:
            self.profiles[uuid]["auto"] = False
            return 4, ""
        self._start(ifn, uuid)
        self.ready[ifn] = self.t
        return 0, ""


class Pi:
    def __init__(self, tmp_path, monkeypatch, nm):
        self.nm, self.dns = nm, tmp_path / "names" / "sentinel-captive.conf"
        self.dns.parent.mkdir()
        nm.names_dir = self.dns.parent
        self.cfg = Config(root=tmp_path)
        settings = dict(P.DEFAULTS, provisioning_enabled=True, ap_password="walnut-river-blue-7")
        be = N.NmcliBackend(lambda: settings, self.cfg)
        be._nmcli, be._sleep, be.ap_clients = nm.nmcli, nm.tick, lambda ifn: 0
        be._nft = nm.nft
        be.traffic = lambda ifname="": {c for c in nm.open if ifname in ("", c[0])}
        monkeypatch.setattr(N, "run_probe", nm.probe)
        monkeypatch.setattr(N, "dns_answers", nm.dns_answers)
        monkeypatch.setattr(N, "ssh_session_ifaces", lambda: set())
        monkeypatch.setattr(N.iface_mod, "wifi_adapters", lambda: {
            i: {"mac": "", "usb": i != "wlan0"} for i in nm.wifi})
        monkeypatch.setattr(N, "default_route", lambda: nm.first() or "")
        monkeypatch.setattr(cstate, "ssh_iface", lambda: "")
        self.svc = ProvisioningService(self.cfg, backend=be, settings_fn=lambda: settings,
                                       captive_dns_path=str(self.dns), now_fn=lambda: nm.t,
                                       spawn_fn=lambda fn, *a: fn(*a))
        self.cut_off = 0            # longest time in a row with neither internet nor hotspot
        self.pauses = 0

    def run(self, seconds, until=None):
        """Let time pass, at most until something has happened, and then it must have.
        Returns the seconds it took."""
        start = lit = self.nm.t
        before = None
        while self.nm.t < start + seconds:
            action = self.svc.monitor.step()["action"]
            self.pauses += action in ("retry_saved", "retry_in_vain")
            up = self.nm.hotspot()
            if (action, up) != before:                           # what others go by is true
                phase = pstate.get_phase(self.cfg)
                assert bool(up) is (N.NmcliBackend.NFT_TABLE in self.nm.tables)
                assert (phase["phase"] == "ap_up") is bool(up)
                assert phase.get("iface", "") == up
                self.names_are_right()
            before = (action, up)
            self.nm.tick(5)
            if self.nm.online() or self.nm.hotspot():
                lit = self.nm.t
            self.cut_off = max(self.cut_off, self.nm.t - lit)
            if until and until():
                return self.nm.t - start
        assert not until, "it did not happen"
        return seconds

    def names_are_right(self):
        """Every name leads to the setup page, and nobody else's dnsmasq learns that."""
        if self.nm.hotspot():
            assert self.nm.aps[N.AP_CON_NAME]["names"] == [
                "address=/#/10.42.0.1", "address=/sentinel.local/10.42.0.1"]
        assert not self.dns.exists()

    def portal(self, ssid, password=PSK):
        """What somebody does on the setup page. Returns what it says afterwards."""
        assert self.nm.hotspot()
        assert self.svc.handle({"action": "join", "ssid": ssid, "password": password})["ok"]
        self.names_are_right()
        return pstate.get_last_result(self.cfg)["kind"]


@pytest.fixture
def story(tmp_path, monkeypatch):
    return lambda nets, **kw: Pi(tmp_path, monkeypatch, FakeNm(nets, **kw))


# ── the router reboots ─────────────────────────────────────────────────────────
def test_hotspot_stays_while_the_router_is_back_without_internet(story):
    """The Pi's only adapter carries the hotspot and lets the known network try from time
    to time. That network can be joined, but its line is dead: the hotspot has to return."""
    pi = story({"Home": Net(air=60, wan=NEVER)}, saved=["Home"])
    pi.run(180, until=pi.nm.hotspot)
    pi.cut_off = 0
    pi.run(2 * HOUR)
    assert pi.pauses > 14 and pi.cut_off <= 75


@pytest.mark.parametrize("wan", [400, HOUR])
def test_online_again_soon_after_the_internet_is_back(story, wan):
    pi = story({"Home": Net(air=60, wan=wan)}, saved=["Home"])
    pi.run(wan)
    pi.run(420, until=pi.nm.online)
    lost = list(pi.nm.links_lost)
    pi.run(900)
    assert pi.nm.online() and not pi.nm.hotspot() and pi.nm.links_lost == lost


def test_trying_the_known_network_too_soon_does_not_block_it(story):
    """The owner taps Home on the setup page while its line is still dead."""
    pi = story({"Home": Net(air=60, wan=1000)}, saved=["Home"])
    pi.run(180, until=pi.nm.hotspot)
    assert pi.portal("Home") == pstate.NO_INTERNET and pi.nm.hotspot()
    pi.run(1000)
    pi.run(420, until=pi.nm.online)


def test_a_mistyped_password_does_not_spoil_the_saved_network(story):
    pi = story({"Home": Net(air=60, wan=600)}, saved=["Home"])
    pi.run(180, until=pi.nm.hotspot)
    assert pi.portal("Home", "a-typing-mistake") == pstate.WRONG_CRED and pi.nm.hotspot()
    assert [p["psk"] for p in pi.nm.profiles.values()] == [PSK]
    pi.run(600)
    pi.run(420, until=pi.nm.online)


def test_every_known_network_gets_its_turn(story):
    """NetworkManager always takes its favourite, and that one has no internet."""
    pi = story({"Dead": Net(air=60, wan=NEVER), "Good": Net(air=60, wan=600)},
               saved=["Good", "Dead"])
    pi.run(180, until=pi.nm.hotspot)
    assert pi.run(HOUR, until=pi.nm.online) < 1200


def test_no_pause_when_no_known_network_can_come(story):
    """Its only network is already in use, by another adapter: a pause would be in vain."""
    pi = story({"Home": Net(wan=NEVER)}, saved=["Home"], wifi=("wlan0", "wlan1"))
    pi.run(180, until=pi.nm.hotspot)
    assert pi.nm.hotspot() == "wlan1"
    pi.run(HOUR)
    assert pi.pauses == 0 and pi.nm.links_lost == []


# ── links the Pi has are left alone ────────────────────────────────────────────
@pytest.mark.parametrize("home", [Net(wan=NEVER), Net(page=True), Net(blocked=True)],
                         ids=["no internet", "sign-in page", "test address blocked"])
def test_the_only_uplink_is_never_dropped(story, home):
    """Whatever the test address says, or does not: somebody may be using that link."""
    pi = story({"Home": home}, saved=["Home"])
    pi.run(HOUR)
    assert pi.nm.links_lost == [] and pi.nm.first() == "wlan0" and not pi.nm.hotspot()
    assert "default route" in pstate.get_phase(pi.cfg)["detail"]


def test_a_link_that_programs_get_through_is_not_dropped_either(story):
    """After an outage the network is back, and so is the tunnel. Only the test address
    does not answer there. Taking the adapter back for the hotspot would end the tunnel."""
    pi = story({"Home": Net(air=60, blocked=True)}, saved=["Home"])
    pi.run(180, until=pi.nm.hotspot)
    pi.nm.open = {("wlan0", "an old connection, dead since the outage")}
    pi.run(HOUR, until=lambda: pi.nm.network("wlan0") is not None)
    pi.nm.open |= {("wlan0", "the tunnel, back again")}
    lost = list(pi.nm.links_lost)
    pi.run(HOUR)
    assert pi.nm.links_lost == lost and pi.nm.first() == "wlan0"


def test_a_connection_from_before_the_outage_proves_nothing(story):
    """Until it times out, it looks alive to the kernel."""
    pi = story({"Home": Net(air=60, wan=NEVER)}, saved=["Home"])
    pi.nm.open = {("wlan0", "an old connection")}
    pi.run(180, until=pi.nm.hotspot)
    pi.cut_off = 0
    pi.run(HOUR)
    assert pi.pauses and pi.cut_off <= 75


def test_link_comes_back_when_the_hotspot_does_not_start(story):
    """The adapter lent to a known network is wanted back, but the driver has given up."""
    pi = story({"Home": Net(air=60, wan=NEVER)}, saved=["Home"])
    pi.run(180, until=pi.nm.hotspot)
    pi.nm.ap_broken = True
    pi.run(900)
    assert pi.nm.first() == "wlan0"
    lost = list(pi.nm.links_lost)
    pi.run(HOUR)
    assert pi.nm.links_lost == lost                              # not again and again


def test_a_start_that_takes_longer_than_nmcli_waits(story):
    """NetworkManager goes on with it. What comes up then would be open to every network, and
    no name would lead to the setup page."""
    pi = story({"Cafe": Net()}, late=2)
    pi.run(300, until=lambda: pi.nm.hotspot() and not pi.nm.late)
    pi.nm.late = 1
    assert pi.portal("Cafe", "a-typing-mistake") == pstate.WRONG_CRED
    pi.run(60)
    assert pi.nm.hotspot()


# ── two adapters ───────────────────────────────────────────────────────────────
def test_the_link_with_internet_is_used_and_not_taken_for_the_hotspot(story):
    """The cable leads to a dead line and has the default route; the Wi-Fi is fine."""
    pi = story({"Home": Net()}, saved=["Home"], cable=Net(wan=NEVER))
    assert not pi.nm.online()
    pi.run(HOUR, until=pi.nm.online)
    assert pi.nm.links_lost == [] and pi.nm.first() == "wlan0"
    pi.run(900)
    assert pi.nm.online() and not pi.nm.hotspot()


def test_route_of_a_line_that_only_blocks_the_test_address_is_kept(story):
    """The tunnel gets through on the cable. Neither its route nor the Wi-Fi is touched."""
    pi = story({"Home": Net()}, saved=["Home"], cable=Net(blocked=True))
    pi.run(20)
    pi.nm.open = {("eth0", "the tunnel")}
    pi.run(HOUR)
    assert pi.nm.first() == "eth0" and pi.nm.links_lost == [] and not pi.nm.hotspot()


def test_network_joined_on_the_second_adapter_brings_the_pi_online(story):
    pi = story({"Dead": Net(wan=NEVER), "Phone": Net()}, saved=["Dead"],
               wifi=("wlan0", "wlan1"))
    pi.run(180, until=pi.nm.hotspot)
    assert pi.nm.hotspot() == "wlan1"
    assert pi.portal("Phone") == pstate.OK
    pi.run(900)
    assert pi.nm.online() and pi.nm.first() == "wlan1" and not pi.nm.hotspot()


def test_a_sign_in_network_is_not_remembered(story):
    pi = story({"Hotel": Net(page=True)})
    pi.run(180, until=pi.nm.hotspot)
    assert pi.portal("Hotel") == pstate.NO_INTERNET
    assert pi.nm.profiles == {} and pi.nm.hotspot()
