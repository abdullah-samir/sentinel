"""The menu at the left: whoever has a low window reaches every page and the way out."""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import dashboard
from tests.dashboard.test_interfaces_panel import login_csrf, make_env, stub_host

STATIC = Path(dashboard.__file__).parent / "static" / "css"
PAGES = ["/", "/scan", "/schedule", "/runs", "/assets", "/repairs", "/topology", "/radar",
         "/tripwire", "/radio", "/esp/control", "/interfaces", "/modules", "/settings", "/health"]


@pytest.fixture()
def menu(tmp_path, monkeypatch):
    stub_host(monkeypatch)
    _cfg, _dc, app = make_env(tmp_path)
    client = TestClient(app)
    login_csrf(client)

    def show(path="/modules"):
        page = client.get(path, headers={"Accept": "text/html"})   # as a browser asks
        assert page.status_code == 200
        return re.search(r'<aside class="sidebar".*?</aside>', page.text, re.S)[0]
    return show


def test_every_page_is_in_the_part_that_scrolls_and_the_way_out_is_not(menu):
    side = menu()
    inside, below = re.search(r'<nav class="nav-list"[^>]*>(.*?)</nav>(.*)', side, re.S).groups()
    links = [h for h in re.findall(r'<a class="nav [^"]*" href="([^"]+)"', inside)
             if h != "/terminal"]                    # that one is there only where it is allowed
    assert links == PAGES
    assert 'class="nav ' not in below and 'action="/logout"' in below
    assert 'action="/logout"' not in inside and side.count('action="/logout"') == 1


def test_the_open_page_is_marked_so_that_it_can_be_brought_into_sight(menu):
    side = menu("/health")
    assert re.findall(r'<a class="nav active" href="([^"]+)"', side) == ["/health"]


def test_the_list_may_scroll_and_the_foot_keeps_its_place():
    css = (STATIC / "sentinel.css").read_text(encoding="utf-8")
    rule = re.search(r"\.nav-list\{([^}]*)\}", css)[1]
    assert "min-height:0" in rule and "flex:1 1 auto" in rule
    assert re.search(r"overflow:[^;]*auto", rule)
    assert re.search(r"\.nav-foot\{flex:none", css)


def test_the_large_radar_is_as_high_as_the_rows_leave_it():
    """It was as high as the whole screen although a row stood above it: its lower edge was cut off."""
    css = (STATIC / "radar.css").read_text(encoding="utf-8")
    large = re.search(r"\.rd-view:fullscreen\{([^}]*)\}", css)[1]
    assert "--high:100%" in large and "vh" not in large
    for page in ("radar.html", "radar_record.html"):      # the same button says how to get out
        text = (STATIC.parents[1] / "templates" / page).read_text(encoding="utf-8")
        assert re.search(r'data-mo="large" hidden><span>Large</span><span class="rd-less">', text)
