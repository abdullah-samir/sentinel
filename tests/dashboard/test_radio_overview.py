# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The overview with the radio features: one tile, and the way to a thing that needs a look."""
from __future__ import annotations

import re
import time

import pytest

from core.radio import places
from tests.dashboard.radio_web import EVIL, LAMP_KEY, lamp, make_web, plain, save_run

FINDING = {"finding_id": "f-0001", "module": "red.recon_nmap", "type": "open_service",
           "severity": "high", "target": "192.0.2.30", "title": "Telnet (23/tcp) open",
           "timestamp": "2026-12-20T10:00:00+00:00"}


def _guard(**more) -> dict:
    return {"guard": {"state": "ok", "level": "good", "word": "Listening", "devices_now": 21,
                      "headline": "Listening since 1 Dec", "heard_day": .97,
                      "begun": time.time() - 5 * 86400, **more}}


def _tile(page: str) -> str:
    found = re.search(r'<a class="ov-tile ov-radio".*?</a>', page, re.S)
    return found.group(0) if found else ""


def _page(tmp_path, parts, scanned: bool = True, **options) -> str:
    web = make_web(tmp_path, parts, **options)
    if scanned:
        save_run(web.config, assets=[lamp()], findings=[FINDING])
        places.set_place(web.config, LAMP_KEY, "Garage")
    return web.get("/").text


def test_the_tile_before_and_after_the_first_scan(tmp_path):
    for name, scanned in (("a", False), ("b", True)):
        page = _page(tmp_path / name, _guard(), scanned)
        assert plain(_tile(page)) == "21 heard on your Wi-Fi Listened 23 of the last 24 hours"
        assert page.count('<a class="ov-tile') == (5 if scanned else 1)


def test_todays_board_has_no_number(tmp_path):
    tile = plain(_tile(_page(tmp_path, _guard(devices_now=None, heard_day=None, level="note",
                                              headline="Listening for attacks only"))))
    assert tile == "Radio guard: listening Listening for attacks only"


@pytest.mark.parametrize("key", ["proof", "jam", "doors", "ears"])
def test_a_warning_takes_the_line(tmp_path, key):
    parts = {**_guard(), key: {"state": "ok", "level": "warn", "headline": f"Look at {key}"}}
    tile = _tile(_page(tmp_path, parts))
    assert f"Look at {key}" in tile and f'href="/radio#radio-{key}"' in tile and "ov-dot" in tile


def test_no_trace_without_an_engine(tmp_path):
    for name, scanned in (("a", False), ("b", True)):
        page = _page(tmp_path / name, None, scanned)
        assert not _tile(page) and "/radio#" not in page and "/radio?" not in page
        assert page.count('<a class="ov-tile') == (4 if scanned else 0)


def test_what_needs_a_look_says_where_it_stands(tmp_path):
    find = {"state": "ok", "candidates": [{"key": LAMP_KEY}]}
    page = _page(tmp_path / "a", {**_guard(), "find": find})
    look = page[page.index("Needs a look"):]
    assert "Garage" in look and "/radio?find=" in look
    look = _page(tmp_path / "b", _guard())
    assert "/radio?find=" not in look


def test_movement_and_names_from_the_air(tmp_path):
    parts = {**_guard(headline=EVIL, heard_day=None), "motion": {"state": "ok", "now": "moving"}}
    page = _page(tmp_path, parts)
    assert "moving" not in plain(page) and "ovement" not in plain(page)
    assert "<script>alert" not in page


def test_damaged_views(tmp_path):
    for n, parts in enumerate(({"guard": 5}, {"guard": {}}, {k: [None] for k in (
            "guard", "proof", "jam", "find", "rollcall")})):
        assert "Overview" in _page(tmp_path / str(n), parts)
