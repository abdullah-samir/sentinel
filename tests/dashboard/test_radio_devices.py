# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A device's page and the list of devices with the radio features: where it stands, whether it
is on the Wi-Fi now, and the way to find it. And who on "Wi-Fi nearby" is not a neighbour."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

import pytest

from core.radio import places
from dashboard import asset_view
from tests.dashboard.radio_web import EVIL, LAMP_KEY, lamp, make_web, plain, save_run
from tests.radio import simboard as sim

HERE = f"/assets/{LAMP_KEY}"
STRANGER, GUEST = "00:00:5E:00:53:77", "00:00:5E:00:53:78"


def _views(**more) -> dict:
    return {"guard": {"state": "ok", "devices": [
        {"key": LAMP_KEY, "name": "lamp", "now": True, "known": True, "signal": "strong"},
        {"key": STRANGER.lower(), "name": "Sam's secret phone", "now": True, "known": False}]},
        "find": {"state": "ok", "candidates": [{"key": LAMP_KEY, "name": "lamp"}]}, **more}


def _web(tmp_path, parts=None, **options):
    web = make_web(tmp_path, parts, **options)
    save_run(web.config, assets=[lamp(), {"ip": "192.0.2.1", "mac": sim.ROUTER, "hostname": "gw",
                                          "open_ports": []}])
    return web


def _save(web, place: str, key: str = LAMP_KEY, **more):
    return web.post("/assets/place", data={"csrf": web.token, "key": key, "place": place, **more},
                    follow_redirects=False)


def test_a_place_is_written_shown_searched_and_forgotten(tmp_path):
    web = _web(tmp_path)
    assert "<dt>Place</dt>" not in web.get(HERE).text
    said = _save(web, "  Cupboard,\n room 2 ")
    assert said.status_code == 303 and said.headers["location"].lower() == HERE
    page = web.get(HERE).text
    assert re.search(r"<dt>Place</dt><dd>Cupboard, room 2.*?written down \d+ \w+", page)
    assert 'value="Cupboard, room 2"' in page
    row = re.search(r'<li class="dev [^>]*data-search="([^"]*)"[^>]*>(?=(?:(?!</li>).)*>lamp<)'
                    r'(.*?)</li>', web.get("/assets").text, re.S)
    assert "cupboard, room 2" in row.group(1) and "Cupboard, room 2" in plain(row.group(2))
    assert _save(web, "").status_code == 303
    assert "<dt>Place</dt>" not in web.get(HERE).text and places.places(web.config) == {}


def test_a_place_moves_with_its_device(tmp_path):
    web = make_web(tmp_path)
    save_run(web.config, assets=[lamp(mac="")])
    _save(web, "Garage", key="192.0.2.30")
    assert places.places(web.config)["192.0.2.30"]["place"] == "Garage"
    save_run(web.config, "20261221T100000_quick_recon_bbbbbb", assets=[lamp()],
             started_at="2026-12-21T10:00:00+00:00", finished_at="2026-12-21T10:05:00+00:00")
    assert "Garage" in plain(web.get(HERE).text)
    assert places.places(web.config)[LAMP_KEY]["place"] == "Garage"


def test_who_may_write_a_place(tmp_path):
    web = _web(tmp_path / "a")
    assert _save(web, "x", csrf="wrong").status_code == 403
    assert _save(web, "x", key="nobody").status_code == 404
    web.cookies.clear()
    assert _save(web, "x").headers["location"] == "/login"
    assert places.places(web.config) == {}
    web = _web(tmp_path / "b", readonly=True)
    places.set_place(web.config, LAMP_KEY, "Garage")
    assert _save(web, "x").status_code == 403
    page = web.get(HERE).text
    assert "Garage" in page and "/assets/place" not in page


def test_a_hostile_place_stays_text(tmp_path):
    web = _web(tmp_path)
    _save(web, EVIL)
    for page in (HERE, "/assets"):
        assert "<script>alert" not in web.get(page).text


def test_the_way_to_find_it_only_for_a_device_that_can_be_looked_for(tmp_path):
    web = _web(tmp_path, _views())
    link = f'href="/radio?find={LAMP_KEY}#radio-find"'
    assert link in web.get(HERE).text.replace("%3A", ":")
    assert "/radio?find=" not in web.get(f"/assets/{sim.ROUTER.lower()}").text
    assert web.engine.asked == []


def test_what_the_radio_says_about_a_device(tmp_path):
    page = plain(_web(tmp_path, _views()).get(HERE).text)
    assert "Wi-Fi now: On your Wi-Fi now, signal strong." in page
    assert "Sam's secret phone" not in page


def test_without_an_engine_no_trace(tmp_path):
    web = _web(tmp_path, radio_enabled=False)
    for page in ("/assets", HERE, "/assets?view=wifi"):
        text = web.get(page).text
        assert "/radio?" not in text and "/radio#" not in text and "Wi-Fi now" not in text
    assert "own-place" not in web.get(HERE).text
    places.set_place(web.config, LAMP_KEY, "Garage")            # the owner's own words stay
    assert "own-place" in web.get(HERE).text and "Garage" in web.get("/assets").text


def test_heard_now_stands_only_at_a_device_that_the_scan_did_not_find():
    now = datetime(2026, 12, 21, tzinfo=timezone.utc)
    row = {"key": LAMP_KEY, "href": HERE, "ip": "192.0.2.30", "mac": sim.LAMP, "hostname": "lamp",
           "last_seen": (now - timedelta(days=1)).isoformat(), "first_seen": now.isoformat()}
    made = asset_view.page({"hosts": [row]}, now, heard={LAMP_KEY: "strong"},
                           stands={LAMP_KEY: {"place": "Garage", "at": 1.0}})
    device = made["groups"][0]["devices"][0]
    assert (device["on_air"], device["place"], device["place_at"]) == ("strong", "Garage", 1.0)


@pytest.mark.parametrize("state, shown", [("here", False), ("away", True)])
def test_the_list_says_heard_now_only_when_away(tmp_path, monkeypatch, state, shown):
    monkeypatch.setattr(asset_view, "_state", lambda *a: state)
    assert ("heard on Wi-Fi now" in _web(tmp_path, _views()).get("/assets").text) is shown


# --- Wi-Fi nearby -------------------------------------------------------------------------- #
def _client(mac: str, bssid: str) -> dict:
    return {"ip": mac, "mac": mac, "kind": "wifi_client", "extra": {"bssid": bssid}}


def _air(tmp_path, parts):
    web = make_web(tmp_path, parts)
    save_run(web.config, assets=[
        lamp(), _client(STRANGER, sim.ROUTER), _client(GUEST, "00:00:5E:00:53:99"),
        _client("00:00:5E:00:53:79", ""),
        {"ip": "00:00:5E:00:53:31", "mac": "00:00:5E:00:53:31", "kind": "wifi_ap",
         "ssid": "Lamp Fallback", "channel": 1, "extra": {
             "hotspot_of": "hall lamp", "hotspot_of_key": LAMP_KEY, "own_by": "address",
             "packets": 7, "beacons": 9, "wps": "on"}}])
    return web


def test_who_talks_to_the_own_access_point_is_no_neighbour(tmp_path):
    page = _air(tmp_path, _views()).get("/assets?view=wifi").text
    said = plain(page)
    assert "On your Wi-Fi, never scanned (1)" in said
    assert "Other people's phones and computers (2)" in said
    assert "Nothing here is part of your network." not in said
    assert page.index(STRANGER) < page.index(GUEST)
    assert re.search(r'Wi-Fi nearby <span class="n">4</span>', page)     # nobody counted twice


def test_without_the_features_everybody_stays_where_he_was(tmp_path):
    said = plain(_air(tmp_path, None).get("/assets?view=wifi").text)
    assert "never scanned" not in said and "phones and computers (3)" in said
    assert "Nothing here is part of your network." in said


def test_whose_hotspot_a_network_is(tmp_path):
    web = _air(tmp_path, _views())
    page = web.get("/assets?view=wifi").text
    assert "hotspot of" in page and ">hall lamp</a>" in page
    facts = plain(web.get("/assets/00:00:5e:00:53:31").text)
    assert "Hotspot of hall lamp" in facts and "Wps on" in facts
    for word in ("Hotspot of key", "Own by", "Packets", "Beacons"):
        assert word not in facts
