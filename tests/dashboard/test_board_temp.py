# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""How warm the sensor board is, everywhere where the temperature of the Pi stands: Health, the
running scan, the ESP pages, the page Radio, the report. While nobody knows it, nothing shows."""
from __future__ import annotations

import asyncio
import html as markup
import json
import os
import re
import time

import pytest

from core.radio import files, heat
from core.radio.parts import complete
from dashboard import esp_control, health, radio_shown, run_sampler
from reporting import report_engine
from reporting.resource_graph import render_resource_svgs
from tests.dashboard.radio_web import EVIL, make_web, plain, save_run
from tests.dashboard.test_esp_control import FakeBridge
from tests.dashboard.test_topology_map import needs_node
from tests.radio import test_air_page as browser

HTML = {"accept": "text/html"}
TEMPS = [(53, "ok"), (heat.WARM, "warm"), (heat.HOT, "hot")]


def _web(tmp_path, temp=53, **more):
    web = make_web(tmp_path, {}, **more)
    web.engine.board["temp"] = temp
    web.app_state.esp_bridge = FakeBridge(status={"channel": 6})
    return web


# --------------------------------------------------------------------------- one answer for all
@pytest.mark.parametrize("temp, level", TEMPS)
def test_one_function_says_it_for_every_page(temp, level):
    live = {"running": True, "board": {"temp": temp}}
    assert radio_shown.warmth(live) == {"c": temp, "text": f"{temp} °C", "level": level}


@pytest.mark.parametrize("live", [
    None, {}, {"running": False, "board": {"temp": 50}}, {"running": True}, {"running": True, "board": 5},
    *({"running": True, "board": {"temp": t}} for t in (None, EVIL, "53", True, 900, []))])
def test_what_is_not_a_temperature_is_not_known(live):
    assert radio_shown.warmth(live) is None


# --------------------------------------------------------------------------- Health
@pytest.mark.parametrize("temp, level, note", [
    (53, "ok", "normal"), (heat.WARM, "warn", "warm, still fine"),
    (heat.HOT, "bad", "too hot: give the box more air")])
def test_the_meter_beside_that_of_the_pi(tmp_path, temp, level, note):
    web = _web(tmp_path, temp)
    m = web.get("/api/health/meters").json()["board"]
    assert (m["value"], m["level"], m["note"]) == (f"{temp} °C", level, note) and 50 < m["pct"] < 100
    page = web.get("/health", headers=HTML).text
    card = re.search(r'data-meter="board"(.*?)</div>\s*</div>', page, re.S).group(1)
    assert not card.startswith(" hidden") and f"Sensor board</div><div class=\"n\">{temp} °C" in card


def test_no_meter_while_it_is_not_known(tmp_path):
    for name, web in (("a", _web(tmp_path / "a", None)), ("b", make_web(tmp_path / "b"))):
        assert set(web.get("/api/health/meters").json()) == {"cpu", "temp", "mem", "disk"}
        assert 'data-meter="board" hidden>' in web.get("/health", headers=HTML).text, name
    assert set(health.meters({})) == {"cpu", "temp", "mem", "disk"}


@needs_node
def test_the_meter_comes_and_goes_with_the_answers():
    """A pulled cable takes it away; a dashboard that does not answer changes nothing."""
    import subprocess
    script = (browser.DASHBOARD / "static/js/health-page.js").read_text(encoding="utf-8")
    js = """
      const parts = {}, part = k => parts[k] = parts[k] || { dataset: {}, style: {}, setAttribute() {}, textContent: "" };
      const card = { hidden: true, querySelector: s => part(s) }; part(".bar").firstElementChild = part("i");
      const box = { querySelector: s => s.includes("board") ? card : null };
      let answer = null, ask = null; const said = [];
      const document = { hidden: false, getElementById: id => id === "meters" ? box : null, addEventListener() {} };
      const fetch = () => Promise.resolve({ status: 200, ok: !!answer, json: () => Promise.resolve(answer) });
      new Function("document", "fetch", "setInterval", "clearInterval", "window", SCRIPT)(document, fetch, fn => { ask = ask || fn; }, () => {}, {});
      const cpu = { pct: 1, value: "", note: "", level: "ok" };
      (async () => { for (const a of [{ cpu }, { cpu, board: { pct: 56, value: "53 °C", note: "normal", level: "ok" } }, null, { cpu }]) {
        answer = a; ask(); for (let i = 0; i < 9; i++) await null; said.push([card.hidden, part(".n").textContent]); }
        console.log(JSON.stringify(said)); })();"""
    r = subprocess.run(["node", "-e", f"const SCRIPT = {json.dumps(script)};{js}"], text=True,
                       capture_output=True, timeout=30, check=False)
    assert json.loads(r.stdout or "0") == [[True, ""], [False, "53 °C"], [False, "53 °C"],
                                           [True, "53 °C"]], r.stderr


# --------------------------------------------------------------------------- the running scan
def test_the_running_scan_shows_it_beside_the_pi(tmp_path):
    web = _web(tmp_path, 91)
    d = web.get("/api/resources").json()
    assert (d["board_temp_c"], d["board_temp_level"]) == (91, "hot") and "temp_c" in d
    web.engine.board["temp"] = None
    d = web.get("/api/resources").json()
    assert (d["board_temp_c"], d["board_temp_level"]) == (None, "")
    web.app_state.run_state.try_start("quick_recon", "192.0.2.0/24", "run-1")
    page = web.get("/run/run-1/live").text
    assert re.search(r'<span id="r-board"[^>]* hidden>Sensor board <strong', page)


# --------------------------------------------------------------------------- the ESP pages
@pytest.mark.parametrize("temp, level", TEMPS)
def test_the_esp_page_has_a_card_for_it(tmp_path, temp, level):
    web = _web(tmp_path, temp)
    said = plain(web.get("/esp").text)
    assert f"{temp} °C Sensor board" + ("" if level == "ok" else f", {level}") in said
    web.engine.board["temp"] = None
    assert "°C" not in web.get("/esp").text


def test_a_recorded_run_does_not_show_the_warmth_of_today(tmp_path):
    web = _web(tmp_path)
    web.app_state.esp_bridge = None
    save_run(web.config, run_id="20261220T100000_esp_monitor_aaaaaa", workflow="esp_monitor")
    assert "°C" not in web.get("/esp").text


def test_the_console_starts_with_it_and_every_heartbeat_brings_it(tmp_path):
    web = _web(tmp_path, 76)
    page = web.get("/esp/control").text
    seed = json.loads(re.search(r'id="esp-seed"[^>]*>(.*?)</script>', page, re.S).group(1))
    assert seed["warmth"] == {"c": 76, "text": "76 °C", "level": "warm"}
    assert re.search(r'<span id="esp-warmth"[^>]* hidden>Sensor board <b', page)

    beat = {"t": "heartbeat", "uptime_ms": 5}
    fake = FakeBridge(frames=[beat, {"t": "ack", "cmd": "stop"}], status={})

    async def drive(**more):
        gen = esp_control.esp_stream_events(fake, idle_timeout=0.05, **more)
        try:
            return [await gen.__anext__() for _ in range(3)]
        finally:
            await gen.aclose()
    first, heartbeat, ack = asyncio.run(drive(warmth=lambda: seed["warmth"]))
    assert '"warmth": {"c": 76' in heartbeat and "warmth" not in first + ack
    assert "warmth" not in "".join(asyncio.run(drive()))


# --------------------------------------------------------------------------- the page Radio
def test_the_line_of_the_board_says_it_and_who_brings_it(tmp_path):
    web = _web(tmp_path, 91)
    page = web.get("/radio").text
    assert 'class="rb-temp hot" id="rb-temp"><b>91 °C</b> inside the chip<span>, hot</span>' in page
    web.engine.board.update(temp=None, addition=False)
    page = web.get("/radio").text
    assert 'id="rb-temp" hidden>' in page and "°C" not in plain(page.split('id="rb-temp"')[0])
    assert "the board's temperature is not known. How to install it:" in markup.unescape(plain(page))


@needs_node
def test_the_script_keeps_it_up_to_date(tmp_path):
    web = _web(tmp_path, None)
    web.engine.parts["air"] = browser.VIEWS["names"]
    states = [{"talking": True, "addition": True, "channel": 6, "temp": t}
              for t in (53, heat.WARM, heat.HOT, None)] + [{"talking": True, "addition": False}]
    out = browser.browse(web.get("/radio").text, """
        return D.states.map(board => {
          streams.at(-1).on.live({ data: JSON.stringify({ running: true, at: 5, board, parts: {} }) });
          const el = document.getElementById("rb-temp"); return [el.hidden, el.words(), el.className, document.getElementById("rb-about").words()]; });
        """, states=states)
    assert [o[:3] for o in out] == [
        [False, "53 °C inside the chip", "rb-temp"], [False, "75 °C inside the chip , warm", "rb-temp warm"],
        [False, "90 °C inside the chip , hot", "rb-temp hot"], [True, "", "rb-temp hot"], [True, "", "rb-temp hot"]]
    assert "temperature" not in out[3][3]
    web.engine.board = states[4]                                   # and it says what the page says
    assert out[4][3] in markup.unescape(plain(web.get("/radio").text))


# --------------------------------------------------------------------------- the report
def _samples(*temps):
    return [{"t": i * 3.0, "step": "red.recon_nmap", "cpu": 10, "temp": 45, "mem": 8, "load": .2,
             **({} if t is None else {"board": t})} for i, t in enumerate(temps)]


def test_a_run_samples_it_from_what_the_engine_shows(tmp_path, monkeypatch):
    web = _web(tmp_path)
    monkeypatch.setattr(run_sampler, "read_resources", lambda **k: {"cpu_percent": 1.0})
    sampler = run_sampler.ResourceSampler(None, web.config, "r")
    files.make_live(web.config)
    path = files.live_dir(web.config) / "live.json"

    def shown(temp, **more):
        files.write_json(path, {"at": time.time(), "pid": os.getpid(), "board": {"temp": temp},
                                "parts": {"air": complete({}, 0.0)}, **more})
        sampler._sample()
        return sampler._samples[-1].get("board", "nothing")
    assert shown(53) == 53 and shown(None) == shown(EVIL) == "nothing"
    assert shown(53, at=time.time() - 60) == "nothing"             # the engine has stopped
    path.unlink()
    sampler._sample()
    assert "board" not in sampler._samples[-1]


def test_the_report_has_its_curve_only_when_the_run_has_samples_of_it(tmp_path):
    web = _web(tmp_path)
    run_id = save_run(web.config)["run_id"]

    def report(*temps):
        web.config.reports_dir.mkdir(parents=True, exist_ok=True)
        (web.config.reports_dir / f"{run_id}.resources.json").write_text(
            json.dumps({"duration_s": 9.0, "samples": _samples(*temps)}), encoding="utf-8")
        out, context = report_engine.generate_report(run_id, web.config)
        return out["html"].read_text(encoding="utf-8"), context["resource_graph"]["metrics"]
    html, metrics = report(51, 53, None, 58)
    assert "Sensor board over the run, peak 58°C" in html
    assert [m["label"] for m in metrics] == ["CPU", "Temp", "RAM", "Load", "Sensor board"]
    html, metrics = report(None, None, None, None)
    assert "Sensor board" not in html and len(metrics) == 4


def test_a_run_without_it_is_drawn_as_before():
    old = render_resource_svgs({"duration_s": 9.0, "samples": _samples(None, None, None)})
    new = render_resource_svgs({"duration_s": 9.0, "samples": _samples(50, 51, 52)})
    assert old["metrics"] == new["metrics"][:4] and old["legend"] == new["legend"]
