# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The launcher and the page Interfaces with the radio features: what to know before a scan, and
an adapter that a feature has borrowed."""
from __future__ import annotations

import html
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core.radio import link
from core.state import LOAN
from core.workflows import load_workflows
from dashboard import discovery, interfaces, launcher
from tests.dashboard.radio_web import make_web, plain
from tests.dashboard.test_interfaces_panel import login, login_csrf, make_env, stub_host

WALK = "You are walking with the box. The reach test waits until the scan has ended."


def _notes(page: str) -> str:
    return html.unescape(re.search(r'<div id="option_notes"[^>]*>(.*?)</div>\n', page, re.S)[1])


@pytest.fixture
def weak(monkeypatch):
    monkeypatch.setattr(link, "here", lambda *a: -81)


def test_every_workflow_has_its_name_and_icon(tmp_path):
    web = make_web(tmp_path, {})
    page = plain(web.get("/scan").text)
    assert "Roll call" in page and "Radio check" in page
    source = (Path(launcher.__file__).parent / "templates" / "scan.html").read_text("utf-8")
    for name in load_workflows(web.config):
        assert f"'{name}': (" in source, name


def test_what_to_know_before_a_scan(tmp_path, weak):
    web = make_web(tmp_path, {"reach": {"state": "ok", "running": {"n": 1}}})
    notes = _notes(web.get("/scan?workflow=quick_recon").text)
    assert WALK in notes and "Your Wi-Fi is weak at this place (\u221281 dBm)." in notes
    told = web.post("/api/scan/estimate", data={"workflow": "quick_recon", "target": "192.0.2.1"})
    assert WALK in told.json()["notes"]                      # stays when an option is changed
    assert "weak" not in _notes(web.get("/scan?workflow=wifi_scan").text)   # needs no network


def test_find_it_and_a_good_connection_need_no_word(tmp_path, monkeypatch):
    monkeypatch.setattr(link, "here", lambda *a: -60)
    web = make_web(tmp_path, {"reach": {"state": "ok", "running": None}, "find": {"active": True}})
    web.engine.carried = True
    assert not _notes(web.get("/scan?workflow=quick_recon").text).strip()


def test_without_an_engine_the_launcher_says_nothing_about_radio(tmp_path, weak):
    assert "weak at this place" not in make_web(tmp_path).get("/scan?workflow=quick_recon").text


@pytest.mark.parametrize("sent, kept", [("30", 30), ("0", 0), ("abc", None), ("", 0)])
def test_how_long_kismet_listens(tmp_path, sent, kept):
    web = make_web(tmp_path)
    try:
        options = launcher.parse_options(web.config, "kismet_monitor",
                                         {"kismet_duration_seconds": sent})
    except ValueError:
        assert kept is None and sent                          # refused, as every other field
        return
    config = launcher.config_from_options(web.config, options)
    assert config.kismet_duration_seconds == kept          # 0: worked out when it runs


# --- a borrowed adapter ------------------------------------------------------------------- #
@pytest.fixture
def borrowed(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    _, _, app = make_env(tmp_path)
    app.state.iface_registry.claim("wlan1", f"{LOAN}find", "monitor", label="Find it")
    web = TestClient(app)
    web.token = login_csrf(web)
    return web


def test_a_scan_may_choose_a_borrowed_adapter(borrowed):
    page = borrowed.get("/scan?workflow=wifi_scan").text
    option = re.search(r'<option value="wlan1"[^>]*>(.*?)</option>', page, re.S)
    assert "disabled" not in option.group(0)
    assert "in use by Find it, which gives it back when a scan starts" in option.group(1)


def test_nobody_else_may(borrowed):
    page = borrowed.get("/interfaces").text
    assert re.search(r'<option value="wlan1"\s+disabled', page)
    assert "gives it back when a scan starts" in plain(page)
    registry, config = borrowed.app.state.iface_registry, None
    assert all(c["iface"] != "wlan1" or not c["selectable"]
               for c in interfaces.monitor_interface_choices(config, registry))
    assert discovery.pick_free_monitor_iface(config, registry) != "wlan1"


def test_a_loan_is_not_a_stuck_reservation(borrowed):
    page = borrowed.get("/interfaces").text
    assert "Force release</button>" not in page
    said = borrowed.post("/interfaces/release", data={"csrf": borrowed.token, "iface": "wlan1"})
    assert "Find it gives it back by itself. Stop it on the page Radio." in said.text
    held = borrowed.app.state.iface_registry.reservations()["wlan1"]
    assert held["alive"] and held["run_id"] == f"{LOAN}find"


def test_a_scan_that_holds_an_adapter_keeps_it_from_the_launcher(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    _, _, app = make_env(tmp_path)
    app.state.iface_registry.claim("wlan1", "run-7", "monitor", label="Wi-Fi scan")
    web = TestClient(app)
    login(web)
    assert re.search(r'<option value="wlan1"[^>]*disabled', web.get("/scan?workflow=wifi_scan").text)
