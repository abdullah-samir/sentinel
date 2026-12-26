# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Health and the start of the dashboard with the radio features."""
from __future__ import annotations

import re

from fastapi.testclient import TestClient

from core.radio import notices
from tests.dashboard.radio_web import make_web, plain

HTML = {"accept": "text/html"}


def _page(web) -> str:
    return plain(web.get("/health", headers=HTML).text)


def test_the_guard_is_always_listed(tmp_path):
    guard = {"guard": {"state": "ok", "level": "good", "why": ""}}
    assert "Radio guard listening" in _page(make_web(tmp_path / "a", guard))
    assert re.search(r"Radio guard not running.*?Restart the dashboard\.",
                     _page(make_web(tmp_path / "b")))
    assert "Radio guard switched off" in _page(make_web(tmp_path / "c", radio_enabled=False))


def test_a_pulled_cable_is_one_row(tmp_path):
    silent = {"state": "unavailable", "level": "warn", "headline": "No sensor board", "why": "w"}
    said = _page(make_web(tmp_path, dict.fromkeys(("guard", "ears", "jam", "proof"), silent)))
    assert said.count("no sensor board") == 1 and "Ear check" not in said


def test_nobody_reads_there_whether_somebody_is_at_home(tmp_path):
    parts = {"guard": {"state": "ok"}, "motion": {"state": "ok", "now": "moving"}}
    for name, readonly in (("a", False), ("b", True)):
        said = _page(make_web(tmp_path / name, parts, readonly=readonly))
        assert "Movement radar on" in said and "moving" not in said and "still" not in said


def test_the_public_answer_says_nothing_new(tmp_path):
    web = make_web(tmp_path, {"guard": {"state": "ok"}}, sign_in=False)
    assert set(web.get("/health").json()) == {"status", "version", "modules", "runs",
                                              "free_disk_bytes"}


# --- messages ----------------------------------------------------------------------------- #
class _Sender:
    made: list = []

    def __init__(self, config):
        self.did = []
        self.made.append(self)

    def told(self, event):
        self.did.append(event)

    def start(self):
        self.did.append("start")

    def stop(self):
        self.did.append("stop")


def _life(web, monkeypatch) -> list:
    """Starts and ends the dashboard; what happened in between, in order."""
    monkeypatch.setattr(notices, "Sender", _Sender)
    _Sender.made = []
    engine, order = web.app_state.radio, []
    if engine is not None:
        monkeypatch.setattr(engine, "start", lambda: order.append("engine starts"))
        monkeypatch.setattr(engine, "stop", lambda: order.append(list(_Sender.made[0].did)))
    with TestClient(web.app):
        for told in engine.on_event if engine is not None else ():
            told({"kind": "attack"})
    return order


def test_messages_start_after_the_engine_and_end_before_it(tmp_path, monkeypatch):
    order = _life(make_web(tmp_path), monkeypatch)
    assert order == ["engine starts", ["start", {"kind": "attack"}, "stop"]]


def test_no_engine_no_messages(tmp_path, monkeypatch):
    assert _life(make_web(tmp_path, radio_enabled=False), monkeypatch) == [] == _Sender.made
