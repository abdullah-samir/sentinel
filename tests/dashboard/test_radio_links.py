# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Links from and to the page Radio: each leads somewhere, and none starts anything."""
from __future__ import annotations

import html
import re
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

import dashboard
from core import goals as goals_mod
from core.radio import KEYS
from core.workflows import load_workflows
from tests.dashboard.radio_web import EVIL, make_web
from tests.radio.air_recorded import recording, save

HERE = Path(dashboard.__file__).parent


def _target(page: str) -> str:
    return html.unescape(re.search(r'<input[^>]*name="target"[^>]*value="([^"]*)"', page).group(1))


@pytest.fixture
def web(tmp_path):
    return make_web(tmp_path, {k: {"state": "ok", "level": "none"} for k in KEYS})


def test_scan_this_device_scans_this_device(web):
    page = web.get("/scan?workflow=vuln_audit&target=192.0.2.30").text
    assert _target(page) == "192.0.2.30" and "The address in the link" not in page
    assert _target(web.get("/scan?workflow=vuln_audit").text) == ""


@pytest.mark.parametrize("bad", ['x"><script>', "a" * 5000, "192.0.2.300", "192.0.2.50-10", " ",
                                 "-oN/tmp/x", EVIL])
def test_a_bad_address_is_said_and_not_dropped_in_silence(web, bad):
    said = web.get("/scan", params={"workflow": "vuln_audit", "target": bad})
    assert said.status_code == 200 and _target(said.text) == ""
    assert "The address in the link is not valid. Enter the target yourself." in said.text
    assert "x\"><script>" not in said.text


def test_a_run_that_is_repeated_keeps_its_own_target(web, monkeypatch):
    from dashboard import launcher
    monkeypatch.setattr(launcher, "load_launch", lambda config, run_id: {
        "workflow": "quick_recon", "target": "192.0.2.0/28", "options": {}})
    url = "/scan?rerun=20261220T100000_quick_recon_aaaaaa&target=192.0.2.30"
    assert _target(web.get(url).text) == "192.0.2.0/28"


def test_opening_a_link_starts_nothing(web):
    web.get("/scan?workflow=vuln_audit&target=192.0.2.30")
    web.get("/radio?find=02:00:00:00:00:30")
    assert web.engine.asked == [] and not web.app_state.run_state.is_active()


def _links(rec_id: str) -> set:
    """Every address in the page's files. What a template or script puts in is cut off, but for
    the id of a recording: that is this one."""
    def words(file: Path) -> str:
        text = file.read_text(encoding="utf-8").replace("{{ file }}", "looks.csv")
        return re.sub(r"/radio/recording/(\{\{ r\.id \}\})?", f"/radio/recording/{rec_id}", text)
    found = set()
    for file in (HERE / "templates" / "radio").glob("*.html"):
        found |= set(re.findall(r'href="([^"]+)"', words(file)))
    for file in (HERE / "static" / "js" / "radio").glob("*.js"):
        found |= set(re.findall(r'"(/(?:scan|radio|schedule|assets|run)\b[^"]*)"', words(file)))
    return {html.unescape(re.sub(r"\{\{.*?\}\}", "", link)) for link in found}


def test_every_link_of_the_radio_page_leads_somewhere(web):
    links = _links(save(web.config, recording(3)))
    workflows = load_workflows(web.config)
    assert any("vuln_audit" in link for link in links)
    for link in sorted(links):
        url = urlsplit(link)
        if url.fragment:
            assert url.fragment.removeprefix("radio-") in KEYS, link
        asked = parse_qs(url.query)
        for name in asked.get("workflow", ()):
            assert name in workflows, link
        for goal in asked.get("goal", ()):
            assert goal in goals_mod.GOALS, link
        if url.path and url.path not in ("/run/", "/assets/"):
            assert web.get(link).status_code == 200, link


def test_every_section_is_on_the_page(web):
    page = web.get("/radio").text
    for key in KEYS:
        assert f'id="radio-{key}"' in page
