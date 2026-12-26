# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""All pages beside /radio at once: no trace of the radio features while nothing runs, no page
that a damaged view breaks, no name from the air that becomes HTML, and nothing that a look at a
page starts."""
from __future__ import annotations

import re

import pytest

from core.radio import KEYS, places
from core.radio.parts import discover
from tests.dashboard.radio_web import EVIL, LAMP_KEY, lamp, make_web, plain, save_run
from tests.dashboard.test_esp_control import FakeBridge
from tests.radio import simboard as sim
from tests.radio.helpers import Lab

RUN = "20261220T100000_quick_recon_aaaaaa"
DEVICE = f"/assets/{LAMP_KEY}"
PAGES = ("/", "/runs", "/assets", "/assets?view=wifi", DEVICE, "/topology", "/esp", "/esp/control",
         "/scan", "/schedule", "/interfaces", "/health", "/settings", "/modules", f"/run/{RUN}")
HTML = {"accept": "text/html"}
FINDING = {"finding_id": "f-0001", "module": "red.recon_nmap", "type": "open_service",
           "severity": "high", "target": "192.0.2.30", "title": "Telnet (23/tcp) open"}


@pytest.fixture(scope="module")
def views(tmp_path_factory) -> dict:
    """What the real features show: the board with the addition, in the middle of an attack."""
    lab = Lab(tmp_path_factory.mktemp("lab"), *(p if isinstance(p, type) else type(p)
                                                for p in discover()), addition=True)
    lab.run(400)
    lab.air.scene("attack")
    lab.run(40)
    parts = dict(lab.engine.live()["parts"])
    assert set(parts) == set(KEYS) and parts["proof"]["level"] == "bad"
    return parts


def _web(tmp_path, parts, **options):
    web = make_web(tmp_path, parts, **options)
    web.app_state.esp_bridge = FakeBridge(status={"channel": 6}, detections=[
        {"t": "detection", "type": "deauth_flood_src", "mac": sim.ROUTER, "severity": "high"}])
    save_run(web.config, RUN, assets=[lamp(), {"ip": "192.0.2.1", "mac": sim.ROUTER,
                                               "hostname": "gw", "open_ports": [80]}],
             findings=[FINDING])
    return web


def _all(web, status: int = 200) -> dict:
    out = {}
    for page in PAGES:
        said = web.get(page, headers=HTML)
        assert said.status_code == status, page
        out[page] = said.text
    return out


@pytest.mark.parametrize("options", [{}, {"radio_enabled": False}])
def test_no_trace_while_nothing_runs(tmp_path, options):
    for page, text in _all(_web(tmp_path, None, **options)).items():
        assert not re.search(r'id="radio-alarm"(?![^>]* hidden)', text), page
        links = re.findall(r'href="(/radio[#?][^"]*)"', text)
        # the hidden bar's link goes to the page itself; Settings names the page Radio
        assert not links or page == "/settings", (page, links)


def test_a_look_at_a_page_asks_nobody(tmp_path, views):
    web = _web(tmp_path, views)

    def ask(*a, **k):
        raise AssertionError("a page asked for something")
    web.engine.ask = ask
    pages = _all(web)
    for path in ("/api/status", "/api/radio", "/api/topology", "/api/interfaces"):
        assert web.get(path).status_code == 200
    assert "Probably an attack" in pages["/runs"]
    assert web.app_state.esp_bridge.sent == []


def _with(value, sample):
    """The view with every text (or everything) replaced, in the same shape."""
    if isinstance(value, dict):
        return {k: v if k in ("state", "level", "kind", "verdict", "key", "mac", "source", "at")
                else _with(v, sample) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_with(v, sample) for v in value]
    return sample if isinstance(value, str) else value


def test_names_from_the_air_are_only_text(tmp_path, views):
    web = _web(tmp_path, {k: _with(v, EVIL) for k, v in views.items()})
    places.set_place(web.config, LAMP_KEY, EVIL)
    for page, text in _all(web).items():
        assert "<script>alert" not in text, page
    assert "alert(1)" in _all(web)["/runs"]                        # it did get there


@pytest.mark.parametrize("junk", [None, 5, "x", [], {}, [None], {"state": 5, "level": []},
                                  10 ** 400], ids=lambda j: repr(j)[:10])
def test_damaged_views_break_no_page(tmp_path, views, junk):
    web = _web(tmp_path, dict.fromkeys(KEYS, junk))
    _all(web)
    web.engine.parts = {k: {f: junk if f not in ("state",) else x for f, x in v.items()}
                        for k, v in views.items()}
    _all(web)
    assert web.get("/api/status").status_code == 200


def test_read_only_offers_nothing(tmp_path, views):
    web = _web(tmp_path, {**views, "motion": {"state": "ok", "level": "none", "now": "moving"}},
               readonly=True)
    pages = _all(web)
    assert "/assets/place" not in pages[DEVICE]
    for path in ("/assets/place", "/settings/radio"):
        said = web.post(path, data={"csrf": web.token, "key": LAMP_KEY, "place": "x", "jam": "1"},
                        follow_redirects=False)
        assert said.status_code in (303, 403)
    assert places.places(web.config) == {} and web.engine.asked == []


def test_nobody_reads_on_an_old_page_whether_something_moves(tmp_path, views):
    moving = {"state": "ok", "level": "none", "headline": "Movement", "now": "moving",
              "why": "Something is moving"}
    before, after = (_all(_web(tmp_path / name, {**views, "motion": m})) for name, m in (
        ("a", {"state": "off", "level": "none", "now": "off"}), ("b", moving)))
    for page in PAGES:
        words = [re.findall(r"(?i)mov(?:ing|ement)[^.]*", plain(p[page])) for p in (before, after)]
        assert words[0] == words[1] or page == "/health", page
    assert "moving" not in plain(after["/health"])


def test_a_place_is_the_same_everywhere(tmp_path, views):
    web = _web(tmp_path, views)
    places.set_place(web.config, LAMP_KEY, "Garage")
    pages = _all(web)
    for page in ("/", "/assets", DEVICE, "/topology"):
        assert "Garage" in pages[page], page
