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
    while not Path(sock).exists():
        pass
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


def test_the_page_says_beforehand_what_will_happen():
    code = (DASHBOARD / "static/js/wifi-card.js").read_text(encoding="utf-8")
    for words in ("away for up to a minute", "goes back to", "public address",
                  "management hotspot", "front panel", "has no internet"):
        assert words in code
