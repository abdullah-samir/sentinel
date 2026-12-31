# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The card "Wi-Fi network" of the page Interfaces and its routes: who may use them, what they
pass on to the provisioning service, and what is left when that service is old or away. The
service here is a stand-in on a socket in a temporary folder."""
from __future__ import annotations

import logging
import re
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core import mgmt_ap
from core import provisioning_ipc as ipc
from core import wifi_choice
from tests.dashboard.test_interfaces_panel import login, login_csrf, make_env, stub_host

DASHBOARD = Path(wifi_choice.__file__).resolve().parent.parent / "dashboard"
STATE = {"ok": True, "iface": "wlan0", "now": {"ssid": "Example Wi-Fi", "uuid": "u-1",
                                               "signal": 70},
         "networks": [{"ssid": "Example Wi-Fi", "signal": 70, "security": "WPA2", "open": False,
                       "saved": "u-1", "now": True, "login": False}],
         "looked_at": 1_790_000_000, "busy": "", "blocked": "", "change": None}


@pytest.fixture
def service(tmp_path_factory, monkeypatch):
    """What has arrived at the service. ``answers``: what it says to each action."""
    class Service:
        asked: list = []
        answers = {"wifi": STATE, "wifi_look": {"ok": True, "state": "looking"},
                   "wifi_use": {"ok": True, "state": "changing", "id": 4}}

    one, stop = Service(), threading.Event()
    one.asked = []
    sock = str(tmp_path_factory.mktemp("s") / "p.sock")

    def handle(req):
        one.asked.append(req)
        return one.answers[req["action"]]

    t = threading.Thread(target=ipc.serve, args=(sock, handle), kwargs={"stop_event": stop})
    t.start()
    # Until it answers, not only until the socket is there: while that is made, the whole process
    # makes folders that nobody can enter.
    while not ipc.send_request(sock, {"action": "wifi"}, timeout=5).get("ok"):
        pass
    one.asked.clear()
    monkeypatch.setenv("SENTINEL_PROV_SOCKET", sock)
    yield one
    stop.set()
    t.join(5)


def client(tmp_path, monkeypatch, signed_in=True, **kw):
    stub_host(monkeypatch)
    cfg, _, app = make_env(tmp_path, **kw)
    c = TestClient(app)
    c.cfg = cfg
    c.csrf = login_csrf(c) if signed_in else ""
    return c


def test_only_for_whoever_is_signed_in(tmp_path, monkeypatch, service):
    c = client(tmp_path, monkeypatch, signed_in=False)
    assert c.get("/api/wifi").status_code == 401
    for path in ("/api/wifi/look", "/api/wifi/use"):
        assert c.post(path, data={"ssid": "Cafe"}).status_code == 401
    assert service.asked == []


def test_what_the_page_asks_for(tmp_path, monkeypatch, service):
    c = client(tmp_path, monkeypatch)
    r = c.get("/api/wifi")
    assert r.headers["cache-control"] == "no-store" and abs(r.json().pop("clock")) > 1e9
    assert {k: r.json()[k] for k in STATE} == STATE and r.json()["error"] == ""
    assert c.post("/api/wifi/look", data={"csrf": c.csrf}).json()["state"] == "looking"
    assert [q["action"] for q in service.asked] == ["wifi", "wifi_look"]


def test_a_change_is_passed_on_as_it_was_written(tmp_path, monkeypatch, service, caplog):
    c = client(tmp_path, monkeypatch)
    name, password = "-Joe's \"5:6\" \\ شبكة ", "-p '\"\\:&=+% x"
    with caplog.at_level(logging.DEBUG):
        said = c.post("/api/wifi/use", data={"csrf": c.csrf, "ssid": name, "password": password,
                                             "hidden": "1", "stay": ""}).json()
    assert said["ok"] and said["id"] == 4
    assert service.asked == [{"action": "wifi_use", "ssid": name, "password": password,
                              "hidden": True, "stay": False}]
    assert password not in caplog.text and repr(password) not in caplog.text
    c.post("/api/wifi/use", data={"csrf": c.csrf, "uuid": "0a1b2c3d-1111-2222-3333-444455556666",
                                  "stay": "1"})
    assert service.asked[1] == {"action": "wifi_use", "stay": True,
                                "uuid": "0a1b2c3d-1111-2222-3333-444455556666"}


def test_the_reason_of_a_refusal_reaches_the_page(tmp_path, monkeypatch, service):
    c = client(tmp_path, monkeypatch)
    service.answers = {"wifi_use": {"ok": False, "error": "Cafe needs a password."}}
    said = c.post("/api/wifi/use", data={"csrf": c.csrf, "ssid": "Cafe"})
    assert said.status_code == 200 and not said.json()["ok"]
    assert said.json()["error"] == "Cafe needs a password."
    said = c.post("/api/wifi/use", data={"csrf": c.csrf, "ssid": "Cafe", "password": "short"})
    assert "8" in said.json()["error"] and len(service.asked) == 1       # never sent to it


def test_a_change_needs_the_pages_token(tmp_path, monkeypatch, service):
    c = client(tmp_path, monkeypatch)
    for data in ({}, {"csrf": "0" * 64}):
        for path in ("/api/wifi/look", "/api/wifi/use"):
            assert c.post(path, data={"ssid": "Cafe", **data}).status_code == 403
    assert c.get("/api/wifi/use").status_code in (404, 405)
    assert c.post("/api/wifi/forget", data={"csrf": c.csrf}).status_code == 404
    assert service.asked == []


def test_read_only_shows_and_changes_nothing(tmp_path, monkeypatch, service):
    c = client(tmp_path, monkeypatch, readonly=True)
    assert c.get("/api/wifi").json()["now"]["ssid"] == "Example Wi-Fi"
    for path in ("/api/wifi/look", "/api/wifi/use"):
        r = c.post(path, data={"csrf": c.csrf, "ssid": "Cafe"})
        assert r.status_code == 403 and "read-only" in r.json()["error"]
    assert [q["action"] for q in service.asked] == ["wifi"]
    page = c.get("/interfaces").text
    assert 'data-readonly="1"' in page and "data-look " not in page and "data-other" not in page


def test_an_older_service_and_a_silent_one(tmp_path, monkeypatch, service):
    c = client(tmp_path, monkeypatch)
    service.answers = {a: {"ok": False, "error": ipc.UNKNOWN_ACTION} for a in service.answers}
    seen = c.get("/api/wifi").json()
    assert not seen["ok"] and seen["networks"] == [] and "restarted once" in seen["blocked"]
    monkeypatch.setenv("SENTINEL_PROV_SOCKET", str(tmp_path / "none.sock"))
    r = c.get("/api/wifi")
    assert r.status_code == 200 and "does not answer" in r.json()["blocked"]
    assert "does not answer" in c.post("/api/wifi/look", data={"csrf": c.csrf}).json()["error"]
    assert c.get("/interfaces").status_code == 200


def test_the_card_is_the_first_on_the_page_and_does_not_wait(tmp_path, monkeypatch, service):
    c = client(tmp_path, monkeypatch)
    page = c.get("/interfaces").text
    assert service.asked == []                              # the page asks by itself afterwards
    assert page.index('id="wifi"') < page.index("Live view of network interfaces")
    assert f'data-csrf="{c.csrf}"' in page and 'data-hotspot=""' in page
    for path in re.findall(r'"(/static/(?:js|css)/wifi-card\.[a-z]+)\?', page):
        assert c.get(path).status_code == 200
    assert page.count("/wifi-card.") == 2


def test_the_page_knows_the_management_hotspot_beforehand(tmp_path, monkeypatch, service):
    """When the box is away it is too late to ask for it."""
    c = client(tmp_path, monkeypatch)
    monkeypatch.setattr(mgmt_ap, "load_mgmt_ap", lambda config=None: dict(
        mgmt_ap.DEFAULTS, mgmt_ap_enabled=True, mgmt_ap_ssid='Box "1"',
        mgmt_ap_password="plum-tea-otter"))
    page = c.get("/interfaces").text
    assert "Box &#34;1&#34;" in page and "plum-tea-otter" not in page


def test_names_off_the_air_are_only_ever_text():
    code = (DASHBOARD / "static/js/wifi-card.js").read_text(encoding="utf-8")
    for way in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert way not in code


def test_the_bands_of_a_network_reach_the_page(tmp_path, monkeypatch, service):
    """One row per name, with a strength for each band; and which adapter joins one that only
    another adapter hears."""
    row = {**STATE["networks"][0], "bands": {"2.4": 70, "5": 41}, "iface": "", "with": ""}
    service.answers = {**service.answers, "wifi": {**STATE, "networks": [row]}}
    seen = client(tmp_path, monkeypatch).get("/api/wifi").json()
    assert seen["networks"] == [row]
    script = (DASHBOARD / "static/js/wifi-card.js").read_text(encoding="utf-8")
    assert 'n.bands || {}' in script                        # an older service does not say it
    assert "It is only on 5 GHz. The box joins it with" in script and '"stays on "' in script


def test_a_visitor_from_the_network_that_the_box_leaves(tmp_path, monkeypatch, service):
    """Somebody at http://sentinel.local stays behind in the old network: the page says so."""
    from dashboard import lan
    monkeypatch.setattr(lan, "address_of", {"wlan0": ("192.0.2.10", "255.255.255.0")}.get)
    there = client(tmp_path, monkeypatch)
    assert there.get("/api/wifi").json()["beside"] is False
    there.base_url = "http://192.0.2.10"
    assert there.get("/api/wifi", headers={"Cookie": "; ".join(
        f"{k}={v}" for k, v in there.cookies.items())}).json()["beside"] is True
    script = (DASHBOARD / "static/js/wifi-card.js").read_text(encoding="utf-8")
    assert "if (last.beside)" in script and "let it join the new one too" in script


def test_the_page_says_beforehand_what_will_happen():
    code = (DASHBOARD / "static/js/wifi-card.js").read_text(encoding="utf-8")
    for words in ("away for up to a minute", "goes back to", "public address",
                  "management hotspot", "front panel", "has no internet"):
        assert words in code


# ── the page, the panel and the real service together ──────────────────────────
def test_the_page_and_the_panel_with_the_real_service(tmp_path, monkeypatch):
    """A change that the page asks for is seen on the panel, and the other way round."""
    from core import provisioning as P
    from core.config import Config
    from core.provisioning_backend import JoinResult, MockBackend
    from core.provisioning_service import ProvisioningService
    from display import actions_pi, facts_wifi
    from display.facts import Facts
    monkeypatch.setattr(wifi_choice.iface_mod, "wifi_adapters", lambda: {"wlan0": {"usb": False}})
    be = MockBackend(client_links={"wlan0": "u-home"}, route="wlan0", saved=[
        {"uuid": f"u-{n.lower()}", "ssid": n, "hidden": False, "key": "wpa-psk"}
        for n in ("Home", "Work")], scan_networks=[
        {"ssid": n, "signal": s, "security": "WPA2", "in_use": n == "Home"}
        for n, s in (("Home", 70), ("Work", 50), ("Cafe", 40))])
    svc = ProvisioningService(Config(root=tmp_path / "box"), backend=be,
                              settings_fn=lambda: dict(P.DEFAULTS))
    svc.wifi._sleep = lambda s: None
    sock = tmp_path / "p.sock"
    t = threading.Thread(target=svc.run, args=(str(sock),), kwargs={"poll_interval": 0.05})
    t.start()
    try:
        monkeypatch.setenv("SENTINEL_PROV_SOCKET", str(sock))
        for _ in range(500):
            if wifi_choice.state()["ok"]:
                break
            threading.Event().wait(0.01)
        c = client(tmp_path, monkeypatch)
        facts = Facts(c.cfg, sources=facts_wifi.SOURCES)

        def panel():
            facts.refresh("wifi")
            return facts.model().wifi

        def page(number=0):
            for _ in range(500):
                seen = c.get("/api/wifi").json()
                if not seen["busy"] and (seen["change"] or {"id": 0})["id"] == number:
                    return seen
                threading.Event().wait(0.01)
            raise AssertionError("no outcome")

        def use(**fields):
            return c.post("/api/wifi/use", data={"csrf": c.csrf, **fields}).json()

        assert c.post("/api/wifi/look", data={"csrf": c.csrf}).json()["state"] == "looking"
        assert [(n["ssid"], n["saved"]) for n in page()["networks"]] == [
            ("Home", "u-home"), ("Work", "u-work"), ("Cafe", "")]
        assert [n.name for n in panel().networks] == ["Home", "Work"]

        assert use(uuid="u-work")["id"] == 1 and page(1)["change"]["result"] == "ok"
        assert (panel().name, panel().change.ok, panel().change.number) == ("Work", True, 1)

        be.join_results = [JoinResult(rc=4, reason="no", why="password")]
        assert use(ssid="Cafe", password="plum-tea-otter")["id"] == 2
        assert page(2)["change"]["result"] == "password" and not panel().change.ok
        assert panel().name == "Work" and "plum-tea-otter" not in "".join(
            p.read_text() for p in (tmp_path / "box").rglob("*.json"))

        assert actions_pi.use_wifi("u-home", panel, wait_s=20, every_s=.02).ok
        seen = page(3)
        assert seen["now"]["ssid"] == "Home" and seen["change"]["result"] == "ok"
        assert "not saved" in use(uuid="u-none")["error"]
    finally:
        svc.stop()
        t.join(10)
