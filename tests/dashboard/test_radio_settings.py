# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Settings, panel "Radio": every switch of the radio features in one place."""
from __future__ import annotations

import re

import pytest

from core.radio import settings
from core.radio.parts import Answer
from dashboard import radio as radio_mod
from tests.dashboard.radio_web import EVIL, make_web, plain

MINE, OTHER = "00:00:5E:00:53:11", "00:00:5E:00:53:12"


@pytest.fixture
def web(tmp_path):
    return make_web(tmp_path)


def _form(web, **changes) -> dict:
    """The form as a browser sends it when nothing was touched."""
    now = settings.load(web.config)
    form = {"csrf": web.token, "keep_days": str(now.keep_days),
            "quiet_from": now.quiet_hours[:5], "quiet_to": now.quiet_hours[6:]}
    for name in ("guard", "jam", "find_ping", "notify", "far_ear"):
        form[f"{name}_was"] = str(int(getattr(now, name)))
        if getattr(now, name):
            form[name] = "1"
    return {k: v for k, v in {**form, **changes}.items() if v is not None}


def _save(web, **changes) -> str:
    """Send it; which message the page shows then."""
    said = web.post("/settings/radio", data=_form(web, **changes), follow_redirects=False)
    assert said.status_code == 303 and said.headers["location"].endswith("#radio")
    return re.search(r"msg=(\w+)", said.headers["location"]).group(1)


def _panel(web, query: str = "") -> str:
    page = web.get(f"/settings{query}").text
    return page[page.index('id="radio"'):page.index('id="provisioning"')]


def test_the_page_shows_what_holds(web):
    settings.save(web.config, jam=False, keep_days=30, quiet_hours="22:00-07:00")
    panel = _panel(web)
    assert re.search(r'name="guard" value="1"[^>]*checked', panel, re.S)
    assert not re.search(r'name="jam" value="1"[^>]*checked', panel, re.S)
    assert 'value="30"' in panel and 'value="22:00"' in panel and 'value="07:00"' in panel
    assert "this would have been 0 messages." in panel
    assert "no webhook or mail server is set up" in panel and "switched off" in panel


@pytest.mark.parametrize("name", ["guard", "jam", "find_ping", "notify", "far_ear"])
def test_each_switch(web, name):
    before = getattr(settings.load(web.config), name)
    assert _save(web, **{name: None if before else "1"}) == "radiosaved"
    assert getattr(settings.load(web.config), name) is not before
    assert "Radio settings saved." in web.get("/settings?msg=radiosaved").text


def test_an_old_page_moves_no_switch_back(web):
    old = _form(web)
    settings.save(web.config, jam=False)                    # on the panel, in the meantime
    web.post("/settings/radio", data=old)
    assert settings.load(web.config).jam is False


def test_a_page_that_does_not_know_the_switch_for_5_ghz_leaves_it(web):
    assert _save(web, far_ear=None, far_ear_was=None) == "radiosaved"
    assert settings.load(web.config).far_ear is True
    assert _save(web, far_ear=None, far_ear_was="") == "radiosaved"      # touched
    assert settings.load(web.config).far_ear is False


@pytest.mark.parametrize("start, end, kept", [
    ("22:00", "07:00", "22:00-07:00"), ("", "", ""), ("22:00", "", None), ("", "07:00", None),
    ("25:00", "07:00", None), ("22:00", "22:00", None), (EVIL, "07:00", None)])
def test_quiet_hours(web, start, end, kept):
    settings.save(web.config, quiet_hours="01:00-02:00")
    said = _save(web, quiet_from=start, quiet_to=end)
    assert said == ("radioinvalid" if kept is None else "radiosaved")
    assert settings.load(web.config).quiet_hours == ("01:00-02:00" if kept is None else kept)


@pytest.mark.parametrize("days, ok", [("1", True), ("90", True), ("0", False), ("91", False),
                                      ("", False), ("-3", False), ("x", False), ("\u0663", False),
                                      ("9" * 6000, False)])
def test_how_long_the_history_is_kept(web, days, ok):
    assert _save(web, keep_days=days, jam=None) == ("radiosaved" if ok else "radioinvalid")
    now = settings.load(web.config)
    assert (now.keep_days == int(days) and not now.jam) if ok else (now.keep_days, now.jam) == (
        7, True)                                             # all of it or nothing


def test_an_answer_about_an_access_point_can_be_taken_back(web):
    settings.save(web.config, mine=(MINE,), not_mine=(OTHER,))
    assert "yours" in plain(_panel(web)) and "not yours" in plain(_panel(web))
    for mac in (MINE, OTHER, "junk"):
        web.post("/settings/radio", data={"csrf": web.token, "forget": mac})
    now = settings.load(web.config)
    assert now.mine == () == now.not_mine and now.jam is True
    assert "You are asked on the page Radio" in _panel(web)


def test_the_guard_is_asked_when_it_runs(tmp_path):
    web = make_web(tmp_path, {"guard": {"state": "ok"}})
    _save(web, guard=None)
    assert web.engine.asked == [("guard", "off", {}, "dashboard admin")]
    assert settings.load(web.config).guard is True          # the guard writes it itself
    web.engine.answer = Answer(False, "Not saved.")
    _save(web, guard=None)
    assert settings.load(web.config).guard is False         # ... or the file, when it cannot
    web.engine.asked.clear()
    _save(web)
    assert web.engine.asked == []                           # not touched, not asked


def test_nothing_is_written_in_read_only_mode(tmp_path):
    web = make_web(tmp_path, readonly=True)
    said = web.post("/settings/radio", data={**_form(web), "jam": "", "keep_days": "9"},
                    follow_redirects=False)
    assert "msg=readonly" in said.headers["location"]
    assert not settings.path(web.config).exists()
    switches = re.findall(r"<(?:input|button)(?![^>]*hidden)[^>]*>", _panel(web), re.S)
    assert switches and all("disabled" in s for s in switches)


def test_it_needs_a_login_and_the_token(web):
    assert web.post("/settings/radio", data={**_form(web), "csrf": "x"}).status_code == 403
    web.cookies.clear()
    said = web.post("/settings/radio", data={"csrf": "x"}, follow_redirects=False)
    assert said.headers["location"] == "/login" and not settings.path(web.config).exists()


def test_a_full_disk_is_said(web, monkeypatch):
    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(settings, "save", full)
    assert _save(web) == "radionotsaved"
    assert "the disk may be full" in web.get("/settings?msg=radionotsaved").text


def test_switched_off_as_a_whole(tmp_path):
    web = make_web(tmp_path, radio_enabled=False)
    panel = _panel(web)
    assert radio_mod.NOT_RUNNING in panel and "<form" not in panel
