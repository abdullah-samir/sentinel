# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Which saved scan is the newest, how a scan from before v5 is known to have been stopped,
and what the pages do with a result that cannot be read."""
from __future__ import annotations

import json
import os
import re
from dataclasses import asdict

import pytest

import dashboard.app as app_mod
from core import cli
from core.config import Config
from core.schema import Asset, RunResult, run_end
from dashboard import topology_data
from reporting import report_engine
from tests.dashboard.test_v5_dashboard import login, make_env, seed_run

DEVICE = {"ip": "10.77.0.8", "mac": "", "vendor": "", "hostname": "", "open_ports": [80],
          "os_guess": ""}


def words(html):
    return re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", html))


def row(c, run_id):
    return words(re.search(rf'<tr class="runrow" data-id="{run_id}">.*?</tr>',
                           c.get("/runs").text, re.S).group(0))


# --- the newest one --------------------------------------------------------------------
def test_marking_an_old_run_does_not_make_it_the_latest(tmp_path):
    cfg, _, _ = make_env(tmp_path)
    seed_run(cfg, "run-new", started="2026-12-01T10:00:00Z", assets=[DEVICE])
    seed_run(cfg, "run-old", started="2026-11-01T10:00:00Z", finished_at="", assets=[DEVICE])
    os.utime(cfg.results_dir / "run-old.json", (1000, 1000))

    def latest():
        return (report_engine.load_run("latest", cfg)["run_id"],
                topology_data.payload(cfg, "latest")["run"]["run_id"])
    assert latest() == ("run-new", "run-new")
    assert app_mod._mark_cut_off_runs(cfg) == 1
    old, new = (cfg.results_dir / f"run-{n}.json" for n in ("old", "new"))
    assert old.stat().st_mtime_ns > new.stat().st_mtime_ns       # its PDF has to be made anew
    assert latest() == ("run-new", "run-new")


def test_a_run_without_a_start_time_is_never_the_latest(tmp_path):
    cfg, _, _ = make_env(tmp_path)
    seed_run(cfg, "run-a", started="2026-12-01T10:00:00Z")
    seed_run(cfg, "run-z", started="", finished_at="2026-12-20T10:00:00Z")
    assert report_engine.load_run("latest", cfg)["run_id"] == "run-a"


def test_a_result_that_somebody_called_latest_is_only_a_file(tmp_path):
    cfg, _, _ = make_env(tmp_path)
    seed_run(cfg, "run-a")
    (cfg.results_dir / "run-a.json").rename(cfg.results_dir / "latest.json")
    assert report_engine.load_run("latest", cfg)["run_id"] == "run-a"


# --- stopped, before v5 ----------------------------------------------------------------
NOTE = {"finding_id": "f-0001", "module": "orchestrator", "type": "module_status",
        "severity": "info", "target": "", "title": "Run stopped by operator",
        "detail": "Stopped before step blue.ids_monitor; 5 step(s) not run.", "evidence": "",
        "timestamp": "2026-11-01T10:05:00Z", "tags": ["orchestrator", "stopped"]}


def test_a_stopped_scan_from_before_v5_is_called_stopped_everywhere(tmp_path):
    cfg, _, app = make_env(tmp_path)
    seed_run(cfg, "run-old", findings=[NOTE])
    c, _ = login(app)
    assert "stopped early" in row(c, "run-old")
    page = words(c.get("/run/run-old").text)
    assert "This scan was stopped early" in page
    assert "Stopped before step blue.ids_monitor; 5 step(s) not run." in page
    assert "This run was stopped before it finished." in c.get("/run/run-old/report").text
    _, rows = report_engine.generate_index(cfg, regenerate=False)
    assert [r["ended"] for r in rows] == ["stopped early"]


@pytest.mark.parametrize("run,how", [
    ({"finished_at": "x"}, ""), ({"finished_at": ""}, "unfinished"), ({}, "unfinished"),
    ({"finished_at": "x", "stats": {"status": "complete"}, "findings": [NOTE]}, "complete"),
    ({"finished_at": "", "stats": {"status": "complete"}}, "unfinished"),
    ({"finished_at": "", "stats": {"status": "error"}}, "error"),
    ({"finished_at": "x", "findings": [{**NOTE, "module": "red.recon_nmap"}]}, ""),
    ({"finished_at": "x", "stats": [], "findings": [None, 3, {"tags": "stopped"}]}, "")])
def test_how_a_run_ended(run, how):
    assert run_end(run)[0] == how


# --- a result that cannot be read ------------------------------------------------------
WHOLE = json.dumps(asdict(RunResult(run_id="run-bad", workflow="quick_recon",
                                    target="10.77.0.0/24", started_at="2026-12-20T10:00:00Z",
                                    assets=[Asset(ip=f"10.77.0.{n}") for n in range(1, 9)])),
                   indent=2)                             # as the engine writes it
DAMAGE = {"cut in half": WHOLE[:len(WHOLE) // 2].encode(), "empty": b"", "zeros": bytes(400),
          "a list": b"[1, 2]", "null": b"null", "another file": b'{"name": "x"}',
          "no findings": WHOLE.replace('"findings": []', '"findings": 5').encode(),
          "not text": b"\xff\xfe\x00" + WHOLE.encode(), "too deep": b"[" * 200_000,
          "locked": WHOLE.encode()}


@pytest.fixture(params=sorted(DAMAGE))
def bad(request, tmp_path):
    """An appliance whose newest result is damaged, or closed to the user it runs as."""
    cfg, dc, app = make_env(tmp_path)
    seed_run(cfg, "run-ok", started="2026-12-01T10:00:00Z")
    path = cfg.results_dir / "run-bad.json"
    path.write_bytes(DAMAGE[request.param])
    if request.param == "locked":
        path.chmod(0)
        if os.access(path, os.R_OK):
            pytest.skip("this user can read everything")
    return cfg, dc, app, path


def test_every_page_of_a_damaged_result_says_so_and_can_delete_it(bad):
    cfg, _, app, path = bad
    locked = not os.access(path, os.R_OK)
    c, csrf = login(app)
    for path_ in ("", "/report", "/live", "/export/html", "/export/md", "/export/pdf"):
        r = c.get(f"/run/run-bad{path_}", follow_redirects=False)
        assert r.status_code == 422, path_
        assert "This result cannot be read" in r.text
        assert 'action="/run/run-bad/delete"' in r.text and csrf in r.text
    assert c.get("/api/run/run-bad").status_code == 422
    assert "error" in c.get("/api/run/run-bad").json()
    raw = c.get("/run/run-bad/export/json")              # somebody may want to repair it
    assert raw.status_code == 422 if locked else raw.content == path.read_bytes()
    for page in ("/", "/runs"):
        assert '<a class="mono" href="/run/run-bad">run-bad</a>' in c.get(page).text
        assert 'data-id="run-bad"' not in c.get(page).text
    assert c.get("/topology?run=run-bad").status_code == 200

    r = c.post("/run/run-bad/delete", data={"csrf": csrf}, follow_redirects=False)
    assert r.status_code == 303 and not path.exists()
    assert "cannot be read" not in c.get("/runs").text


def test_the_latest_report_passes_over_a_damaged_result_with_a_note(bad, monkeypatch, capsys, caplog):
    cfg, _, _, path = bad
    monkeypatch.setattr(Config, "from_env", classmethod(lambda cls: cfg))
    monkeypatch.setattr(cli, "setup_logging", lambda **kw: None)
    newest = path.rename(path.with_name("2026-12-23_14-37_quick-recon_x.json")).stem
    seed_run(cfg, "2026-12-01_10-00_quick-recon_x", started="2026-12-01T10:00:00Z")
    (cfg.results_dir / "run-ok.json").unlink()
    assert cli.main(["report", "latest"]) == 0
    assert "report for 2026-12-01_10-00_quick-recon_x" in capsys.readouterr().out
    assert f"{newest} is newer, but its result cannot be read" in caplog.text

    assert cli.main(["report", newest]) == 2
    err = capsys.readouterr().err
    assert err.startswith(f"error: the result {newest} cannot be read: ") and "Traceback" not in err
    (cfg.results_dir / "2026-12-01_10-00_quick-recon_x.json").unlink()
    assert cli.main(["report", "latest"]) == 2
    err = capsys.readouterr().err
    assert err.startswith("error: none of the results in ") and err.endswith(f" can be read: {newest}\n")
    path.with_name(f"{newest}.json").unlink()
    assert cli.main(["report", "latest"]) == 2
    assert "no runs found" in capsys.readouterr().err


@pytest.mark.parametrize("name", ["2026-11-01_10-00_quick-recon_x", "20261101T100000_quick_recon_x",
                                  "notes"])
def test_an_old_damaged_result_is_no_news(tmp_path, caplog, name):
    cfg, _, _ = make_env(tmp_path)
    seed_run(cfg, "2026-12-01_10-00_quick-recon_x", started="2026-12-01T10:00:00Z")
    (cfg.results_dir / f"{name}.json").write_text("{", encoding="utf-8")
    assert report_engine.load_run("latest", cfg)["run_id"].startswith("2026-12-01")
    assert "cannot be read" not in caplog.text


def test_every_newer_damaged_result_is_named(tmp_path, caplog):
    """One that lost its first lines, one that lost its last ones, in either form of the id."""
    cfg, _, _ = make_env(tmp_path)
    seed_run(cfg, "20261201T100000_quick_recon_x", started="2026-12-01T10:00:00Z")
    late = WHOLE.replace("2026-12-20T10", "2026-12-20T11")
    for name, text in (("20261202T100000_quick_recon_x", ""), ("2026-12-20_11-00_quick-recon_x", late[:-9])):
        (cfg.results_dir / f"{name}.json").write_text(text, encoding="utf-8")
    assert report_engine.load_run("latest", cfg)["run_id"].startswith("20261201")
    said = [r.getMessage() for r in caplog.records if "cannot be read" in r.getMessage()]
    assert [s.split()[0] for s in said] == ["2026-12-20_11-00_quick-recon_x", "20261202T100000_quick_recon_x"]


def test_read_only_mode_offers_no_delete_button(tmp_path):
    cfg, _, app = make_env(tmp_path, readonly=True)
    (cfg.results_dir / "run-bad.json").write_text("{", encoding="utf-8")
    c, _ = login(app)
    page = c.get("/run/run-bad").text
    assert "This result cannot be read" in page and "/delete" not in page


def test_nobody_learns_about_a_damaged_result_without_signing_in(tmp_path):
    cfg, _, app = make_env(tmp_path)
    (cfg.results_dir / "run-bad.json").write_text("{", encoding="utf-8")
    c = login(app)[0]
    c.cookies.clear()
    for path in ("/run/run-bad", "/run/run-bad/report", "/run/run-bad/live", "/run/run-bad/export/md",
                 "/api/run/run-bad"):
        r = c.get(path, follow_redirects=False)
        assert r.status_code in (303, 401) and "cannot be read" not in r.text


def test_a_result_that_can_be_read_again_is_listed_again(tmp_path):
    cfg, _, app = make_env(tmp_path)
    seed_run(cfg, "run-x")
    path = cfg.results_dir / "run-x.json"
    path.chmod(0)
    if os.access(path, os.R_OK):
        pytest.skip("this user can read everything")
    c, _ = login(app)
    assert 'href="/run/run-x">run-x</a>' in c.get("/runs").text
    path.chmod(0o644)                                    # which leaves size and time as they are
    page = c.get("/runs").text
    assert 'data-id="run-x"' in page and "cannot be read" not in page


# --- a result that can be read, with values in it that no page expects ------------------
TELNET = {**NOTE, "module": "red.recon_nmap", "type": "open_service", "severity": "high",
          "target": DEVICE["ip"], "title": "Telnet (23/tcp) open", "tags": ["cleartext"]}
ENDLESS = float("inf")
ODD = {"no number": {"stats": {"steps": [{"module": "red.recon_nmap", "status": "ran",
                                          "seconds": float("nan")}]}},
       "an endless port": {"assets": [{**DEVICE, "open_ports": [ENDLESS],
                                       "ports": [{"port": ENDLESS, "service": "http"}]}]},
       "half a character": {"assets": [{**DEVICE, "hostname": "tv \ud83d"}],
                            "findings": [{**TELNET, "title": "half \udc00"}]},
       "ports that are no list": {"assets": [{**DEVICE, "open_ports": 3}]},
       "tags that are no list": {"assets": [DEVICE], "findings": [{**TELNET, "tags": 3}]}}


@pytest.mark.parametrize("values", ODD.values(), ids=ODD)
def test_odd_values_in_a_result_break_no_page(tmp_path, values):
    cfg, _, app = make_env(tmp_path)
    seed_run(cfg, "run-odd", **values)
    c, _ = login(app)
    for page in ("/", "/runs", "/assets", "/topology", "/run/run-odd", "/run/run-odd/report",
                 "/run/run-odd/export/html", "/run/run-odd/export/md"):
        assert c.get(page).status_code == 200, page
    assert c.get("/api/run/run-odd").json()["run_id"] == "run-odd"
    assert report_engine.generate_index(cfg)[1][0]["run_id"] == "run-odd"
