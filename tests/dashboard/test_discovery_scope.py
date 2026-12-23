"""The scan page's "Scan for hosts": it keeps to the declared scope as a scan does, and it
does not run beside one. Every address it asks is noted by a simulated LAN."""
from __future__ import annotations

import ipaddress
import re
import shutil
from types import SimpleNamespace

import pytest

from core import hostdisc as hd
from core import orchestrator, readiness
from core.config import Config
from dashboard import discovery as disc
from tests.dashboard.test_discovery import FakeLAN
from tests.dashboard.test_v5_launcher import (login, make_env, needs_node, run_page_script,
                                              store_launch)

LAN = "10.0.0.0/24"


@pytest.fixture
def site(tmp_path, monkeypatch):
    """The dashboard of an appliance on 10.0.0.0/24, where .9 and .200 answer."""
    lan = FakeLAN({"10.0.0.9": ("arp", "unicast"), "10.0.0.200": ("arp", "unicast")})
    lan.net = ipaddress.ip_network(LAN)

    def ping(**kw):
        return lambda specs, hints: lan.touched.extend(specs) or hd.PingHosts()

    monkeypatch.setattr(hd, "default_backend", lambda: lan)
    monkeypatch.setattr(hd, "nmap_ping_cli", ping)
    monkeypatch.setattr(shutil, "which", lambda name: f"/usr/bin/{name}")
    monkeypatch.setattr(disc.scope_mod, "local_ips", lambda: set())
    monkeypatch.setattr(disc.scope_mod, "uplink_network", lambda: LAN)
    monkeypatch.setattr(disc.scope_mod, "_iface_networks", lambda: [("eth0", LAN)])
    monkeypatch.setattr(disc.scope_mod, "_uplink_iface", lambda: "eth0")

    def build(**config):
        cfg, web = make_env(tmp_path, **config)
        csrf = login(web)

        def look(subnet="", **form):
            lan.touched.clear()
            r = web.post("/discover/nmap", data={"csrf": csrf, "subnet": subnet, **form})
            return r.status_code, r.json()

        def box(**query):
            page = web.get("/scan", params={"workflow": "quick_recon", **query}).text
            return re.search(r'id="disc_subnet"[^>]*\bvalue="([^"]*)"', page, re.S).group(1)

        return SimpleNamespace(cfg=cfg, web=web, look=look, box=box, lan=lan, csrf=csrf)
    return build


def _asked_only_in(site, net):
    asked = [ipaddress.ip_network(t) for t in site.lan.touched]
    return bool(asked) and all(a.subnet_of(ipaddress.ip_network(net)) for a in asked)


def _memory(site):
    path = hd.KnownHosts.path_for(site.cfg)
    return path.read_text(encoding="utf-8") if path.exists() else ""


# --- the declared scope ------------------------------------------------------
def test_nothing_outside_the_declared_scope_is_asked(site):
    s = site(scope=["10.0.0.0/28"])
    status, said = s.look(LAN)
    assert status == 400 and s.lan.touched == [] and _memory(s) == ""
    # refused in the words a scan of that network is refused with
    assert said["error"] == orchestrator.launch_scope(LAN, ["10.0.0.0/28"]).error != ""
    page = s.web.post("/run/quick_recon", data={"csrf": s.csrf, "target": LAN})
    assert page.status_code == 400 and said["error"].split(".")[0] in page.text
    for inside, net in (("10.0.0.8/29", "10.0.0.8/29"), ("", "10.0.0.0/28")):
        status, said = s.look(inside)
        assert status == 200 and [t["value"] for t in said["targets"]] == ["10.0.0.9"]
        assert _asked_only_in(s, net)


@pytest.mark.parametrize("subnet", ["", LAN, "10.0.0.9"])
def test_a_scope_that_cannot_be_read_stops_the_search(site, monkeypatch, subnet):
    monkeypatch.setenv("SENTINEL_SCOPE", "10.0.0.0/99")
    s = site()
    status, said = s.look(subnet)
    assert status == 400 and "SENTINEL_SCOPE is not a list of networks" in said["error"]
    assert s.lan.touched == [] and _memory(s) == "" and s.box() == ""
    # a scope typed on the page is what counts then, as it does for a scan
    assert s.look(subnet, scope=LAN)[0] == 200


@pytest.mark.parametrize("scope,offered", [
    ([], LAN), (["10.0.0.0/16"], LAN), (["10.0.0.0/28"], "10.0.0.0/28"),
    (["10.0.0.9"], "10.0.0.9/32"), (["10.0.7.0/24"], "10.0.7.0/24"),
    (["10.0.7.0/24", "10.0.8.0/24"], ""), (["10.0.0.5-10.0.0.9"], ""), (["nas.lab.example"], "")])
def test_the_box_starts_inside_the_scope_and_a_blank_one_stays_there(site, monkeypatch, scope,
                                                                     offered):
    monkeypatch.setattr(orchestrator, "_resolve_host", lambda name: ["10.0.0.9"])
    s = site(scope=scope)
    assert s.box() == offered
    status, said = s.look("")
    if offered:
        assert status == 200 and said["subnet"] == offered and _asked_only_in(s, offered)
        # a scan with a blank target goes to the same place
        assert s.web.app.state.scheduler.prepare_fn("quick_recon", "", {}) == offered
    else:
        assert status == 400 and "enter the" in said["error"] and s.lan.touched == []


@pytest.mark.parametrize("scope,offered", [
    (["nas.lab.example"], ""), (["nas.lab.example", "10.0.0.0/28"], ""),
    (["nas.lab.example", f" {LAN} "], LAN)])
@pytest.mark.parametrize("workflow", ["quick_recon", "wifi_scan"])
def test_the_page_looks_up_no_name_of_the_scope(site, monkeypatch, scope, offered, workflow):
    # a resolver that does not answer would hold up the page each time
    names = []
    monkeypatch.setattr(orchestrator, "_resolve_host",
                        lambda name: names.append(name) or ["10.0.0.9"])
    assert site(scope=scope).box(workflow=workflow) == offered and names == []


@pytest.mark.parametrize("names,offered", [(["nas.lab.example", "tv.lab.example"], "10.0.0.9/32"),
                                           (["tv.lab.example", "pc.lab.example"], "")])
def test_a_lab_of_a_single_device_is_offered_when_a_name_of_the_scope_is_that_device(
        site, monkeypatch, names, offered):
    monkeypatch.setattr(orchestrator, "_resolve_host",
                        lambda name: ["10.0.0.9" if name.startswith("nas") else "10.0.0.200"])
    assert site(scope=names, lab_subnet="10.0.0.9").box() == offered


def test_the_scope_on_the_page_counts(site):
    s = site(scope=["10.0.0.0/28"])
    assert s.look(LAN, scope=LAN)[0] == 200                       # widened there, as advised
    assert s.look(LAN, scope="10.0.0.0/25")[0] == 400 and s.lan.touched == []
    status, said = s.look(LAN, scope="10.0.0.0/99")
    assert status == 400 and "10.0.0.0/99" in said["error"] and s.lan.touched == []
    # the page of a scan that is to be repeated starts with that scan's scope
    store_launch(s.cfg, {"scope": ["10.0.0.0/27"]}, target="10.0.0.0/27")
    assert s.box(rerun="run-x") == "10.0.0.0/27"
    store_launch(s.cfg, {"scope": "10.0.0.0/99"}, target="10.0.0.0/27", run_id="run-y")
    assert s.box(rerun="run-y") == ""


@needs_node
def test_the_button_sends_the_scope_field(site):
    page = site().web.get("/scan?workflow=quick_recon").text
    out = run_page_script(page, "disc_nmap_btn", """
      el("disc_subnet").value = "10.0.0.0/24"; el("scan_scope").value = "10.0.0.0/25";
      //RUN
      reply = { ok: false, error: "no" }; fire("disc_nmap_btn", "click"); await settle();
      console.log(JSON.stringify(sent));
    """)
    (url, form), = out
    assert url == "/discover/nmap" and "scope=10.0.0.0%2F25" in form


# --- a scan is running -------------------------------------------------------
class HeldLAN(FakeLAN):
    """What a running scan does to the neighbour table: the entry of a device that has left
    stays valid, because the scan keeps writing it."""
    def neigh_show(self, iface):
        return [*super().neigh_show(iface), ("10.0.0.77", "02:00:00:00:00:4d", "REACHABLE")]


@pytest.mark.parametrize("where", ["here", "elsewhere"])
def test_it_waits_for_a_running_scan(site, monkeypatch, where):
    s = site()
    s.look(LAN)
    before = _memory(s)
    assert "10.0.0.9" in before
    held = HeldLAN(s.lan.hosts)
    monkeypatch.setattr(hd, "default_backend", lambda: held)

    def refused():
        status, said = s.look(LAN)
        assert status == 409 and "a scan is running" in said["error"]
        assert held.touched == [] and _memory(s) == before        # nor is anybody "seen now"

    if where == "elsewhere":                                      # front panel, shell
        with readiness.run_lock(s.cfg, "quick_recon", LAN):
            refused()
    else:
        run_state = s.web.app.state.run_state
        run_state.try_start("quick_recon", LAN, "run-1")
        refused()
        run_state.finish()
    monkeypatch.setattr(hd, "default_backend", lambda: s.lan)
    status, said = s.look(LAN)
    assert status == 200 and [t["value"] for t in said["targets"]] == ["10.0.0.9", "10.0.0.200"]
    assert "10.0.0.77" not in _memory(s)


def test_the_page_says_that_it_waits(site):
    page = site().web.get("/scan?workflow=quick_recon").text
    assert "Works only while no scan is running" in page


# --- every caller ------------------------------------------------------------
def test_the_check_is_in_the_search_itself(tmp_path):
    lan = FakeLAN()
    res = disc.discover_hosts(LAN, config=Config(root=tmp_path, scope=["10.0.0.0/28"]),
                              backend=lan, nmap_ping=lambda specs, hints: {})
    assert not res["ok"] and "scope" in res["error"] and lan.touched == []
