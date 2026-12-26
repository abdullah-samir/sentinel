# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The map with what the radio features know: where a device stands, and why one is missing."""
from __future__ import annotations

import copy

import pytest

from core.radio import places
from dashboard import topology_data
from tests.dashboard.radio_web import EVIL, LAMP_KEY, lamp, make_web, save_run
from tests.radio import simboard as sim

ROUTER = {"ip": "192.0.2.1", "mac": sim.ROUTER, "hostname": "gw", "open_ports": [80]}
SECOND = {"started_at": "2026-12-21T10:00:00+00:00", "finished_at": "2026-12-21T10:05:00+00:00"}
ID2 = "20261221T100000_quick_recon_bbbbbb"


def _map(web, ref: str = "latest", **query) -> dict:
    return web.get("/api/topology", params={"run": ref, **query}).json()


def _lamp(data: dict) -> dict:
    return next(r for r in [*data["hosts"], *data["changes"]["missing"]] if r["ip"] == "192.0.2.30")


@pytest.fixture
def web(tmp_path):
    web = make_web(tmp_path)
    save_run(web.config, assets=[ROUTER, lamp()])
    return web


def test_a_new_place_shows_without_a_new_scan(web):
    assert _lamp(_map(web))["place"] == ""
    places.set_place(web.config, LAMP_KEY, "Garage")
    assert _lamp(_map(web))["place"] == "Garage"                 # the map before was cached
    assert _lamp(_map(web, "20261220T100000_quick_recon_aaaaaa"))["place"] == "Garage"
    places.set_place(web.config, LAMP_KEY, "")
    assert _lamp(_map(web))["place"] == ""


def test_the_shared_map_is_not_changed(web):
    places.set_place(web.config, LAMP_KEY, "Garage")
    data = topology_data.payload(web.config)
    before = copy.deepcopy(data)
    topology_data.with_keys(data, [], {}, {})
    assert data == before


def test_a_place_follows_the_device_not_the_address(web):
    places.set_place(web.config, LAMP_KEY, "Garage")
    data = topology_data.payload(web.config)
    run = data["run"]["run_id"]
    other = [{"key": "02:00:00:00:00:77", "history": [{"run_id": run, "ip": "192.0.2.30"}]}]
    assert _lamp(topology_data.with_keys(data, other, {}, places.places(web.config)))["place"] == ""


def test_a_hostile_place_does_not_break_out_of_the_page(web):
    places.set_place(web.config, LAMP_KEY, EVIL)
    page = web.get("/topology")
    assert page.status_code == 200 and "<script>alert" not in page.text


@pytest.mark.parametrize("fields, says, not_says", [
    ({}, "It may be switched off", "hotspot"),
    ({"own_hotspot": True, "heard_on_wifi": True}, "It has opened its own hotspot.", "switched off"),
    ({"heard_on_wifi": True}, "Its Wi-Fi radio was heard", "hotspot")])
def test_why_a_device_is_missing(web, monkeypatch, fields, says, not_says):
    save_run(web.config, ID2, assets=[ROUTER], **SECOND)
    hosts = topology_data.baseline.Comparison.host_changes

    def told(self, *a, **k):
        found = hosts(self, *a, **k)
        for h in found["missing_hosts"]:
            h.update({"own_hotspot": False, "heard_on_wifi": False, **fields})
        return found
    monkeypatch.setattr(topology_data.baseline.Comparison, "host_changes", told)
    note = _lamp(_map(web))["change"]["notes"][0]
    assert says in note and not_says not in note


@pytest.mark.parametrize("unknown, note", [
    ({"n": 1, "proven": True}, "1 unknown device was heard on your Wi-Fi but did not answer, so "
                               "it is not drawn."),
    ({"n": 2, "proven": True}, "2 unknown devices were heard on your Wi-Fi but did not answer, so "
                               "they are not drawn."),
    ({"n": 0}, ""), (5, ""), ({"n": "x"}, ""), (None, "")])
def test_an_unknown_device_is_told_of_and_not_drawn(tmp_path, unknown, note):
    web = make_web(tmp_path)
    save_run(web.config, assets=[ROUTER], radio={"rollcall": {"state": "ok", "unknown": unknown}})
    notes = [n for n in _map(web)["notes"] if "unknown" in n]
    assert notes == ([note] if note else [])


def test_a_scan_that_only_listened_says_where_it_stands(tmp_path):
    web = make_web(tmp_path)
    save_run(web.config, "20261220T100000_radio_check_aaaaaa", workflow="radio_check", assets=[
        {"ip": "00:00:5E:00:53:31", "mac": "00:00:5E:00:53:31", "kind": "wifi_ap", "ssid": "x"}])
    said = _map(web, "20261220T100000_radio_check_aaaaaa")["empty"]
    assert said["key"] == "radio" and said["text"].endswith("What it heard is in its report.")
