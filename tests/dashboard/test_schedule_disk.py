# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A disk that takes no more data must not take the dashboard down with it: it starts, says
so on the Schedule page, and scheduled scans go on. Only somebody who creates or deletes a
schedule is told that it did not work."""
from __future__ import annotations

import errno
import json
import os
import re
import time
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import core.orchestrator as orch
from core.config import Config
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig
from dashboard.schedule import Scheduler

PW = "correct-horse-battery-staple"
PW_HASH = hash_password(PW)
FULL = OSError(errno.ENOSPC, os.strerror(errno.ENOSPC), "/somewhere/schedules.tmp")


@pytest.fixture
def disk(monkeypatch):
    """Set ``error`` and no schedule can be written any more."""
    state = SimpleNamespace(error=None)
    save = Scheduler._save

    def _save(self):
        if state.error:
            raise state.error
        save(self)
    monkeypatch.setattr(Scheduler, "_save", _save)
    return state


@pytest.fixture
def app(tmp_path):
    cfg = Config(root=tmp_path)
    cfg.esp_bridge_enabled = False        # its default would open the real serial port
    (tmp_path / "workflows").mkdir()
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "quick_recon: { profile: quick, steps: [red.recon_nmap] }\n", encoding="utf-8")
    return create_app(cfg, DashConfig(user="admin", password_hash=PW_HASH, readonly=False,
                                      secret="fixed-test-secret-0123456789abcdef",
                                      path=tmp_path / "data" / "dashboard.json"))


def sign_in(c):
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', c.get("/login").text).group(1)
    c.post("/login", data={"username": "admin", "password": PW, "csrf": csrf})
    return csrf


def words(response):
    return " ".join(re.sub(r"<[^>]+>", " ", response.text).split())


def stored(tmp_path):
    return json.loads((tmp_path / "data" / "schedules.json").read_text(encoding="utf-8"))


@pytest.mark.parametrize("error, says", [
    (FULL, "the disk is full"),
    (OSError(errno.EROFS, os.strerror(errno.EROFS), "/somewhere/schedules.tmp"),
     os.strerror(errno.EROFS))])
def test_the_dashboard_starts_when_nothing_can_be_written(tmp_path, app, disk, error, says):
    sched = app.state.scheduler
    nightly = sched.create("quick_recon", "192.0.2.5", {}, "interval", every_hours=24)
    nightly["next_run"] = time.time() - 3600             # one run missed, at any time of day
    disk.error = error
    with TestClient(app) as c:                               # what the start of the service does
        sign_in(c)
        page = words(c.get("/schedule"))
        assert f"The schedules could not be saved: {says}." in page
        assert "1 missed in total" in page and "schedules.tmp" not in page
        disk.error = None                                    # there is room again
        sched.tick()
        assert "could not be saved" not in words(c.get("/schedule"))
    assert stored(tmp_path)[0]["missed"] == 1


def test_scheduled_scans_go_on(tmp_path, app, disk, monkeypatch, caplog):
    def refused(*args, **kwargs):
        raise ValueError("not this one")
    monkeypatch.setattr(orch, "run_workflow", refused)
    sched, runs = app.state.scheduler, app.state.run_state
    s = sched.create("quick_recon", "192.0.2.5", {}, "interval", every_hours=1)
    s["next_run"] = time.time()
    disk.error = FULL
    launch, launched = sched.launch_fn, []
    sched.launch_fn = lambda *a: launched.append(launch(*a)) or launched[-1]
    sched.tick()
    for _ in range(500):
        if s.get("last_problem"):
            break
        time.sleep(0.01)
    assert len(launched) == 1 and launched[0]
    assert s["last_problem"] == "could not start: not this one"     # told by the run's thread
    sched.start_failed(launched[0], "not this one")          # here an exception would show
    for _ in range(500):
        if not runs.is_active():
            break
        time.sleep(0.01)
    sched.tick()
    sched.tick()
    assert sched.save_problem == "the disk is full" and not sched.queue
    assert len([r for r in caplog.records if "schedules not saved" in r.message]) == 1
    disk.error = None
    sched.tick()                                             # nothing is due, but not saved yet
    assert sched.save_problem == "" and stored(tmp_path)[0]["last_problem"] == s["last_problem"]


def test_creating_and_deleting_say_that_they_failed(tmp_path, app, disk):
    sched = app.state.scheduler
    kept = sched.create("quick_recon", "192.0.2.5", {}, "daily", at="03:00")
    kept["next_run"] = time.time()
    app.state.run_state.try_start("another", "", "other-run")
    sched.tick()                                             # it now waits for that one
    c = TestClient(app)
    csrf = sign_in(c)
    disk.error = FULL
    r = c.post("/schedule", data={"csrf": csrf, "workflow": "quick_recon", "kind": "daily",
                                  "target": "192.0.2.7", "at": "04:00"})
    assert r.status_code == 500
    assert "That schedule was not saved: the disk is full." in words(r)
    r = c.post(f"/schedule/{kept['id']}/delete", data={"csrf": csrf})
    assert r.status_code == 500
    assert "That schedule was not deleted: the disk is full." in words(r)
    # and so it is: the refused one will not run, the other one will
    assert [(s["id"], s["queued"]) for s in sched.list()] == [(kept["id"], True)]
    disk.error = None
    sched._keep()
    assert [s["id"] for s in stored(tmp_path)] == [kept["id"]]
