# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A planned scan waits while somebody walks around with the box."""
from __future__ import annotations

from tests.dashboard.radio_web import make_web

WALK = "Waiting until the walk with the box is over"
SCAN = "Waiting for the running scan to finish"


def _queued(tmp_path, monkeypatch, parts, carried: bool):
    web = make_web(tmp_path, parts)
    if web.engine is not None:
        web.engine.carried = carried
    planned = {"id": "a", "workflow": "quick_recon", "target": "", "when": "daily",
               "next_run_text": "", "next_run_iso": "", "queued": True, "details": []}
    monkeypatch.setattr(web.app_state.scheduler, "list", lambda: [planned])
    return web


def test_the_scheduler_asks_whether_somebody_walks(tmp_path):
    web = make_web(tmp_path, {})
    ask = web.app_state.scheduler.wait_fn
    assert ask() == ""
    web.engine.carried = True
    assert ask() == "the walk with the box"
    web.engine.running = False                          # an engine that ended knows nothing
    assert ask() == ""
    web.app_state.radio = None
    assert ask() == ""


def test_the_page_says_what_it_waits_for(tmp_path, monkeypatch):
    web = _queued(tmp_path / "a", monkeypatch, {}, True)
    assert WALK in web.get("/schedule").text
    web.app_state.run_state.try_start("quick_recon", "")            # now a scan is in the way
    page = web.get("/schedule").text
    assert SCAN in page and WALK not in page


def test_without_a_walk_the_words_of_before(tmp_path, monkeypatch):
    for name, parts in (("a", {}), ("b", None)):
        page = _queued(tmp_path / name, monkeypatch, parts, False).get("/schedule").text
        assert SCAN in page and WALK not in page
