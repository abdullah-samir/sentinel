# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Phase P2 — whole stories of the management hotspot: the real supervisor and nmcli backend
against the small model of NetworkManager that the setup hotspot's stories use. They ask what
the owner would notice: does the Pi get back to its own network although the hotspot wants the
same adapter, is there a way in away from home, and is a phone on the hotspot left alone?
"""
from __future__ import annotations

import pytest

import core.state as cstate
from core import mgmt_ap as cfgmod
from core import mgmt_ap_service as S
from core import provisioning as P
from core import provisioning_net as N
from core.config import Config
from core.provisioning_service import ProvisioningService
from tests.core.test_provisioning_scenarios import HOUR, NEVER, PSK, FakeNm, Net

NAME = cfgmod.MGMT_AP_CON_NAME
MACS = {"wlan0": "02:00:00:00:00:0a", "wlan1": "02:00:00:00:00:0b", "wlan2": "02:00:00:00:00:0c"}
WAIT = S.WAIT_SECONDS
MOMENT = 60                     # a look around, or one turn of a saved network, and some slack


class Pi:
    """The hotspot's adapter was wlan1 when it was chosen, and is called ``now_called``
    since this boot. NetworkManager connects nothing before 30 s after power-on; the
    hotspot's service is faster."""

    def __init__(self, tmp_path, monkeypatch, nets, now_called="wlan0", since=13.8, **kw):
        self.nm = nm = FakeNm(nets, **{"awake": 30.0, **kw})
        nm.tick(since)                                          # the service starts
        nm.names_dir = tmp_path / "names"
        nm.names_dir.mkdir()
        self.phones, self.ssh, self.cuts = 0, set(), 0
        self.aired = self.cut_off = 0   # on the air; longest time without hotspot and network
        self.setup = None               # the other hotspot's service, when it runs as well
        self.cfg = Config(root=tmp_path)
        self.settings = dict(cfgmod.DEFAULTS, mgmt_ap_enabled=True, mgmt_ap_ifname="wlan1",
                             mgmt_ap_iface_mac=MACS[now_called],
                             mgmt_ap_password="walnut-river-blue-7")
        monkeypatch.setattr(N, "default_route", lambda: nm.first() or "")
        monkeypatch.setattr(N, "ssh_session_ifaces", lambda: self.ssh)
        monkeypatch.setattr(N, "dns_answers", nm.dns_answers)
        monkeypatch.setattr(N, "run_probe", nm.probe)
        monkeypatch.setattr(N.iface_mod, "wifi_adapters", lambda: {
            i: {"mac": MACS[i], "usb": i != "wlan0"} for i in nm.wifi})
        monkeypatch.setattr(cstate, "ssh_iface", lambda: "")
        self.registry = cstate.InterfaceRegistry(tmp_path / "interfaces.json")
        self.sup = S.MgmtApSupervisor(
            self.backend(S.MgmtApBackend), self.cfg, settings_fn=lambda: self.settings,
            registry=self.registry, present_fn=lambda: set(nm.wifi),
            adapters_fn=lambda: {i: {"mac": MACS[i]} for i in nm.wifi},
            dns_path=str(nm.names_dir / "sentinel-mgmt.conf"), now_fn=lambda: nm.t)

    def backend(self, cls):
        be = cls(lambda: dict(P.DEFAULTS), self.cfg)
        be._nmcli, be._sleep, be._nft = self.nm.nmcli, self.nm.tick, self.nm.nft
        be.ap_clients = lambda ifn: self.phones if cls is S.MgmtApBackend else 0
        be.traffic = lambda ifname="": set()
        look = be.scan

        def scan(ifn, want=()):                     # takes a while, so somebody may be reading
            self.page_is_true()
            return look(ifn, want)

        be.scan = scan
        return be

    def add_setup_hotspot(self, **settings):
        settings = dict(P.DEFAULTS, provisioning_enabled=True, ap_password="walnut-river-blue-7",
                        **settings)
        self.setup = ProvisioningService(
            self.cfg, backend=self.backend(N.NmcliBackend), settings_fn=lambda: settings,
            registry=self.registry, now_fn=lambda: self.nm.t,
            captive_dns_path=str(self.nm.names_dir / "sentinel-captive.conf"))
        return self.setup

    def hotspot(self):
        return self.nm.hotspot(NAME)

    def page_is_true(self):
        said = self.said()
        assert (said.get("state") == "up") is bool(self.hotspot())
        assert said.get("iface", "") == self.hotspot()

    def run(self, seconds, until=None):
        """Let time pass, at most until something has happened, and then it must have.
        Returns the seconds it took. ``cuts`` counts how often a phone lost the hotspot."""
        start, pace = self.nm.t, 5 if seconds < HOUR else 20
        lit = start
        while self.nm.t < start + seconds:
            before = len(self.nm.asked)
            assert "error" not in self.sup.step()
            self.cuts += self.phones * self.nm.asked[before:].count(["connection", "down", NAME])
            self.page_is_true()
            assert bool(self.hotspot()) is (S.MgmtApBackend.NFT_TABLE in self.nm.tables)
            if self.setup:
                assert "error" not in self.setup.monitor.step()
            self.aired += pace * bool(self.hotspot())
            self.nm.tick(pace)
            if self.hotspot() or self.nm.online():
                lit = self.nm.t
            self.cut_off = max(self.cut_off, self.nm.t - lit)
            if until and until():
                return self.nm.t - start
        assert not until, "it did not happen"
        return seconds

    def said(self):
        return cfgmod.get_status(self.cfg)


@pytest.fixture
def pi(tmp_path, monkeypatch):
    def make(nets, **kw):
        made.append(Pi(tmp_path, monkeypatch, nets, **kw))
        return made[-1]

    made = []
    yield make
    for one in made:                            # the owner's saved networks stay as they are
        assert one.nm.changed <= {NAME, N.AP_CON_NAME}


HOME = [("Home", "wlan0")]                      # saved for the adapter called wlan0


# ── at home ────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("router", [0, 200, 330])
def test_home_network_gets_its_adapter_after_a_boot_with_other_names(pi, router):
    """The hotspot's adapter is called wlan0 this time, the name the home network is saved
    for. Right after a power cut the router may need some minutes."""
    p = pi({"Home": Net(air=router)}, saved=HOME, wifi=("wlan0", "wlan1", "wlan2"))
    p.run(20)
    assert not p.hotspot() and "Home" in p.said()["detail"] and "wlan0" in p.said()["detail"]
    p.run(max(0, router - 30) + 60, until=p.nm.online)
    p.run(HOUR)
    assert p.nm.online() and not p.nm.links_lost and "default route" in p.said()["detail"]


def test_router_that_takes_longer_than_the_hotspot_waits(pi):
    """The only adapter there is. Nobody is on the hotspot, so it looks from time to time."""
    p = pi({"Home": Net(air=2 * HOUR)}, saved=HOME)
    assert p.run(WAIT + MOMENT, until=p.hotspot) > WAIT - 30
    p.run(2 * HOUR - p.nm.t)
    assert p.hotspot() == "wlan0" and "Home" in p.said()["warning"]
    p.run(WAIT + MOMENT, until=p.nm.online)
    p.run(HOUR)
    assert p.nm.online() and not p.hotspot()


def test_service_that_starts_long_after_the_pi_looks_for_the_network_first(pi):
    """The Pi is offline because NetworkManager has given up on it."""
    p = pi({"Home": Net()}, saved=HOME, awake=NEVER, since=HOUR)
    p.run(5)
    assert p.registry.busy_reason("wlan0", "a-scan")       # no scan may take it meanwhile
    p.run(MOMENT, until=p.nm.online)
    p.run(10)
    assert NAME not in p.nm.aps and not p.registry.busy_reason("wlan0", "a-scan")


def test_link_that_drops_now_and_then_is_not_taken_over(pi):
    p = pi({"Home": Net()}, saved=HOME, wifi=("wlan0", "wlan1"))
    p.run(HOUR)
    for away in (20, 300):                      # NetworkManager may pause for five minutes
        p.nm.nets["Home"].air = p.nm.t + away
        p.run(away + 20, until=p.nm.online)
    assert NAME not in p.nm.aps


@pytest.mark.parametrize("names", [["Home"], ["Home", "Home-2"]], ids=" and ".join)
def test_a_router_that_gives_out_no_addresses_leaves_the_hotspot_its_time(pi, names):
    """NetworkManager goes on trying after the hotspot has left, with two networks for ever."""
    p = pi({n: Net(dhcp=NEVER) for n in names}, saved=[(n, "wlan0") for n in names])
    p.run(2 * WAIT, until=p.hotspot)
    p.aired = p.cut_off = 0
    p.run(2 * HOUR)
    assert p.cut_off < 5 * 60 and p.aired > HOUR
    for n in names:
        p.nm.nets[n].dhcp = 0
    p.run(WAIT + MOMENT, until=p.nm.online)


def test_a_router_that_gives_out_addresses_late(pi):
    """NetworkManager tries for some minutes, and the hotspot lets it, also after a look."""
    p = pi({"Home": Net(dhcp=500)}, saved=HOME)
    p.run(500 + MOMENT - p.nm.t, until=p.nm.online)
    assert NAME not in p.nm.aps


def test_one_saved_network_does_not_let_the_pi_in_but_the_next_one_does(pi):
    p = pi({"Cafe": Net(), "Home": Net()}, saved=HOME + [("Cafe", "wlan0")], awake=NEVER)
    p.nm.profile("Cafe")["psk"] = "the-old-one"
    p.run(WAIT + MOMENT, until=p.nm.online)
    assert NAME not in p.nm.aps


def test_the_cable_is_pulled_while_the_hotspot_is_on_the_home_networks_adapter(pi):
    """With the cable in there is no need to wait: the Pi can be reached."""
    p = pi({"Home": Net()}, saved=HOME, cable=Net())
    p.run(10, until=p.hotspot)
    p.run(HOUR)
    assert p.hotspot() == "wlan0" and not p.said()["warning"]
    p.nm.nets["(cable)"].air = NEVER
    p.run(WAIT + MOMENT, until=p.nm.online)
    assert p.nm.first() == "wlan0" and not p.hotspot()


# ── away from home the hotspot is the only way in ──────────────────────────────
@pytest.mark.parametrize("around", [{}, {"Neighbour": Net()}], ids=["silence", "neighbours"])
def test_away_from_home_the_hotspot_comes_up_and_a_phone_stays_on_it(pi, around):
    p = pi(dict(around), saved=HOME)
    p.run(WAIT + 2 * MOMENT, until=p.hotspot)
    p.cut_off = 0
    p.run(3 * WAIT)
    assert p.cut_off <= (10 if around else MOMENT)      # it sees at once that Home is not there
    p.phones = 1
    p.run(4 * HOUR)
    assert p.hotspot() == "wlan0" and p.cuts == 0


def test_a_phone_is_not_thrown_off_for_a_look(pi):
    """No other adapter could tell that the home network is back."""
    p = pi({"Home": Net(air=HOUR)}, saved=HOME)
    p.run(WAIT + 2 * MOMENT, until=p.hotspot)
    p.phones = 1
    p.run(3 * HOUR)
    assert p.hotspot() and p.cuts == 0 and "while no device" in p.said()["warning"]
    p.phones = 0
    p.run(WAIT + MOMENT, until=p.nm.online)


# ── another adapter does the listening ─────────────────────────────────────────
def test_network_heard_by_another_adapter_ends_the_hotspot_also_with_a_phone_on_it(pi):
    """A phone that knows the hotspot stays on it for hours when it is at home."""
    p = pi({"Home": Net(air=2 * HOUR)}, saved=HOME, wifi=("wlan0", "wlan1", "wlan2"))
    p.run(WAIT + 2 * MOMENT, until=p.hotspot)
    p.phones = 1
    p.run(2 * HOUR - p.nm.t)
    assert p.cuts == 0
    p.run(WAIT + MOMENT, until=p.nm.online)
    assert p.nm.first() == "wlan0" and p.cuts == 1


def test_network_that_keeps_the_pi_out_does_not_throw_a_phone_off_again_and_again(pi):
    """Its password was changed on the router. The hotspot is where the owner puts that right."""
    p = pi({"Home": Net()}, saved=HOME, wifi=("wlan0", "wlan1"))
    p.nm.profile("Home")["psk"] = "the-old-one"
    p.run(WAIT + 2 * MOMENT, until=p.hotspot)
    p.phones = 1
    p.run(6 * HOUR)
    assert p.hotspot() and p.cuts <= 6
    p.run(HOUR)
    p.nm.profile("Home")["psk"] = PSK           # and then it does not take the rest of the day
    p.run(16 * WAIT + 2 * MOMENT, until=p.nm.online)
    p.nm.nets["Home"].air = p.nm.t + HOUR       # nor is the trouble remembered
    p.run(HOUR)
    assert p.hotspot()
    p.run(WAIT + MOMENT, until=p.nm.online)


def test_hours_without_the_home_network_do_not_count_as_refusals(pi):
    p = pi({"Home": Net(air=4 * HOUR)}, saved=HOME, wifi=("wlan0", "wlan1"))
    p.run(4 * HOUR - p.nm.t)
    # the other adapter listens, so the hotspot itself need not look that often
    assert p.nm.asked.count(["connection", "down", NAME]) <= 4 * HOUR / (3 * WAIT)
    p.phones = 1
    p.run(WAIT + MOMENT, until=p.nm.online)


def test_somebody_logged_in_over_the_hotspot_is_left_alone(pi):
    p = pi({"Home": Net(air=HOUR)}, saved=HOME, wifi=("wlan0", "wlan1"))
    p.run(WAIT + 2 * MOMENT, until=p.hotspot)
    p.phones, p.ssh = 1, {"wlan0"}
    p.run(3 * HOUR)
    assert p.hotspot() and p.cuts == 0
    p.ssh = set()
    p.run(WAIT + MOMENT, until=p.nm.online)


def test_a_hotspot_that_drops_now_and_then_still_looks_for_the_network(pi):
    p = pi({"Home": Net()}, saved=HOME, awake=NEVER)
    p.nm.profile("Home")["psk"] = "the-old-one"
    p.run(WAIT + 2 * MOMENT, until=p.hotspot)
    p.nm.profile("Home")["psk"] = PSK
    for _ in range(4):
        p.run(WAIT / 4)
        p.nm.dev["wlan0"] = p.nm.dev["wlan0"].replace(NAME, "")
    p.run(MOMENT, until=p.nm.online)


def test_the_other_adapter_does_not_receive_every_band(pi):
    p = pi({"Home": Net(air=HOUR, deaf=("wlan1",))}, saved=HOME, wifi=("wlan0", "wlan1"))
    p.run(WAIT + 2 * MOMENT, until=p.hotspot)
    p.run(HOUR + 3 * WAIT + 2 * MOMENT, until=p.nm.online)


def test_another_adapter_in_use_by_a_scan_is_not_asked(pi):
    p = pi({"Home": Net(air=HOUR)}, saved=HOME, wifi=("wlan0", "wlan1"))
    p.registry.claim("wlan1", "a-scan", label="wifi scan")
    p.run(WAIT + 2 * MOMENT, until=p.hotspot)
    p.run(HOUR, until=p.nm.online)
    assert not [a for a in p.nm.asked if "wlan1" in a]


def test_the_hotspots_adapter_does_not_look_around_while_a_scan_uses_it(pi):
    p = pi({"Home": Net()}, saved=HOME, awake=NEVER)
    p.registry.claim("wlan0", "a-scan", label="wifi scan")
    p.run(HOUR)
    assert "in use by wifi scan" in p.said()["detail"]
    assert not [a for a in p.nm.asked if "wlan0" in a]
    p.registry.release("wlan0", "a-scan")
    p.run(MOMENT, until=p.nm.online)


# ── networks that do not need the hotspot's adapter ────────────────────────────
def test_the_usual_setup_is_not_touched(pi):
    """Home on wlan0, the hotspot on an adapter of its own: a dead router changes nothing."""
    p = pi({"Home": Net()}, saved=HOME, now_called="wlan1", wifi=("wlan0", "wlan1"))
    p.run(10, until=p.hotspot)
    p.run(120, until=p.nm.online)
    p.nm.nets["Home"].air = p.nm.t + 2 * HOUR
    p.phones = 1
    p.run(3 * HOUR)
    assert p.nm.online() and p.hotspot() == "wlan1" and p.cuts == 0
    assert [a for a in p.nm.asked if "down" in a] == []


@pytest.mark.parametrize("wifi,waits", [(("wlan0", "wlan1"), False), (("wlan0",), True)])
def test_a_network_saved_for_any_adapter_needs_this_one_only_without_another(pi, tmp_path, wifi,
                                                                             waits):
    """A power cut has left the setup hotspot's reservation behind. That proves nothing."""
    (tmp_path / "interfaces.json").write_text(
        '{"wlan1": {"run_id": "provisioning", "mode": "ap", "pid": 1, "boot": "before"}}')
    p = pi({"Home": Net()}, saved=["Home"], wifi=wifi)
    p.run(10)
    assert bool(p.hotspot()) is not waits
    p.run(120, until=p.nm.online)
    assert bool(p.hotspot()) is not waits


def test_a_network_that_the_other_adapter_does_not_receive(pi):
    """It is saved for any adapter, but on a band that the free one does not know."""
    p = pi({"Home": Net(deaf=("wlan1",))}, saved=["Home"], wifi=("wlan0", "wlan1"))
    p.run(10, until=p.hotspot)
    p.run(3 * WAIT + 2 * MOMENT, until=p.nm.online)


# ── with the setup hotspot on the other adapter ────────────────────────────────
@pytest.mark.parametrize("away", [WAIT, 3 * WAIT + 50, 2000])
def test_both_hotspots_are_where_they_were_after_the_router_was_off(pi, away):
    """The home network is saved for any adapter. The setup hotspot gives it its adapter back,
    and the management hotspot stays."""
    p = pi({"Home": Net()}, saved=["Home"], now_called="wlan1", wifi=("wlan0", "wlan1"))
    p.add_setup_hotspot()
    p.run(120, until=p.nm.online)
    p.nm.nets["Home"].air = p.nm.t + away
    p.run(away)
    assert N.AP_CON_NAME in p.nm.aps and p.hotspot() == "wlan1"
    p.run(WAIT + MOMENT, until=p.nm.online)
    p.run(HOUR)
    assert p.nm.first() == "wlan0" and p.hotspot() == "wlan1" and not p.nm.hotspot()


@pytest.mark.parametrize("saved,deaf,looks", [("", ("wlan0",), 3), ("wlan1", (), 1)],
                         ids=["receives", "is saved for"])
def test_a_network_that_only_the_management_hotspots_adapter(pi, saved, deaf, looks):
    p = pi({"Home": Net(deaf=deaf)}, saved=[("Home", saved)], now_called="wlan1",
           wifi=("wlan0", "wlan1"))
    p.add_setup_hotspot()
    p.run(looks * WAIT + 2 * MOMENT, until=p.nm.online)
    p.nm.nets["Home"].air = p.nm.t + 2000
    p.run(2000)
    p.run(looks * WAIT + 2 * MOMENT, until=p.nm.online)


def test_the_management_hotspot_need_not_wait_beside_the_setup_hotspot(pi):
    p = pi({}, saved=["Home"], now_called="wlan1", wifi=("wlan0", "wlan1"))
    p.settings["mgmt_ap_enabled"] = False
    p.add_setup_hotspot()
    p.run(120, until=p.nm.hotspot)
    p.settings["mgmt_ap_enabled"] = True
    p.run(5)
    assert p.hotspot() == "wlan1" and p.nm.hotspot() == "wlan0"


def test_silent_networkmanager_is_no_permission(pi):
    p = pi({"Home": Net()}, saved=HOME)
    real, p.nm.awake = p.sup.backend._ask, NEVER
    p.sup.backend._ask = lambda args, **kw: None if "connection" in args else real(args, **kw)
    p.run(HOUR)
    assert NAME not in p.nm.aps and "NetworkManager does not say" in p.said()["detail"]


# ── while it makes way ─────────────────────────────────────────────────────────
def test_the_adapter_stays_reserved_while_the_hotspot_makes_way(pi):
    p = pi({"Home": Net(air=2 * HOUR)}, saved=HOME)
    p.run(WAIT + 2 * MOMENT, until=p.hotspot)
    p.nm.profile("Home")["psk"] = "the-old-one"
    p.nm.nets["Home"].air = 0
    p.run(WAIT + MOMENT, until=lambda: not p.hotspot())
    assert p.registry.busy_reason("wlan0", "a-scan") and "own Wi-Fi link" in p.said()["detail"]
    p.settings["mgmt_ap_enabled"] = False
    p.sup.step()
    assert not p.registry.busy_reason("wlan0", "a-scan") and p.said()["state"] == "off"


def test_another_adapter_is_chosen_while_the_hotspot_makes_way(pi):
    p = pi({}, saved=HOME, wifi=("wlan0", "wlan1"))
    p.run(WAIT + MOMENT, until=lambda: "looking" in p.said()["detail"])
    p.settings["mgmt_ap_iface_mac"] = MACS["wlan1"]
    p.run(15, until=p.hotspot)
    assert p.hotspot() == "wlan1"


def test_a_newly_chosen_adapter_is_left_to_its_network_first(pi):
    p = pi({"Home": Net(air=200)}, saved=HOME, now_called="wlan1", wifi=("wlan0", "wlan1"))
    p.run(10, until=p.hotspot)
    p.settings["mgmt_ap_iface_mac"] = MACS["wlan0"]
    p.run(5)
    assert not p.hotspot() and "left free" in p.said()["detail"]
    p.run(200, until=p.nm.online)


# ── a start that takes longer than nmcli waits ─────────────────────────────────
def test_a_hotspot_that_comes_up_late_is_not_without_its_rules(pi):
    """NetworkManager goes on with the start. ``run`` compares the rules with the air."""
    p = pi({}, late=2)
    p.run(5 * MOMENT, until=lambda: p.hotspot() and not p.nm.late)
    p.run(HOUR)
    assert p.hotspot()


# ── the names both hotspots give out ───────────────────────────────────────────
@pytest.mark.parametrize("first", ["setup", "management"])
def test_neither_hotspot_learns_the_others_names(pi, first):
    """NetworkManager gives both the same directory to read, once, a little after it has said
    that the hotspot is up. A power cut has left the setup hotspot's entry there."""
    p = pi({}, now_called="wlan1", wifi=("wlan0", "wlan1"))
    (p.nm.names_dir / "sentinel-captive.conf").write_text("address=/#/10.42.0.1\n")
    steps = [p.add_setup_hotspot(grace_seconds=0).monitor.step, p.sup.step]
    for step in steps if first == "setup" else reversed(steps):
        assert step()["action"] == "ap_raised"
    assert p.nm.aps[N.AP_CON_NAME]["names"] == [
        "address=/#/10.42.0.1", "address=/sentinel.local/10.42.0.1"]
    assert p.nm.aps[NAME]["names"] == ["address=/sentinel.local/10.42.1.1"]
    assert list(p.nm.names_dir.iterdir()) == []          # for any other shared connection
