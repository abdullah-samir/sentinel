# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The frames around the radio features: the page of the dashboard, the page of the panel and
the section of the report. The features themselves have tests of their own."""
import asyncio
import json
import re
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from core.config import Config
from core.radio import KEYS, record
from core.radio.parts import Answer
from dashboard import radio as radio_mod
from display import page_radio, parts, radio_parts
from display.model import Model, RadioNow
from display.pages import Clock, View, compose
from reporting import report_engine
from reporting.radio import sections
from tests.radio.helpers import Lab
from tests.radio.test_base_engine import Listener

CLOCK = Clock(datetime(2027, 1, 15, 9, 0, tzinfo=timezone.utc))
EVIL = "<img src=x onerror=alert(1)>\"'`"


# --------------------------------------------------------------------------- #
# the dashboard
# --------------------------------------------------------------------------- #
@pytest.fixture
def site(tmp_path):
    from dashboard.app import create_app
    from dashboard.auth import hash_password
    from dashboard.config import DashConfig
    config = Config(root=tmp_path)
    config.results_dir.mkdir(parents=True)
    dash = DashConfig(user="admin", password_hash=hash_password("pw"), secret="s" * 32,
                      readonly=False,
                      path=tmp_path / "data" / "dashboard.json")
    app = create_app(config, dash)
    web = TestClient(app)
    page = web.get("/login").text
    token = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
    web.post("/login", data={"username": "admin", "password": "pw", "csrf": token})
    web.token, web.state = token, app.state
    return web


def _csrf(web) -> str:
    return re.search(r'data-csrf="([^"]+)"', web.get("/radio").text).group(1)


def test_the_page_needs_a_login(tmp_path, site):
    site.cookies.clear()
    assert site.get("/radio", follow_redirects=False).status_code == 303
    assert site.get("/api/radio").status_code == 401
    assert site.get("/api/radio/stream").status_code == 401
    assert site.post("/api/radio/guard/on", data={}).status_code == 401


def test_the_page_says_when_nothing_runs(site):
    page = site.get("/radio")
    assert page.status_code == 200 and "The radio features are not running." in page.text
    assert site.get("/api/radio").json()["running"] is False


class _Running:
    """An engine that shows what the test wants."""
    running, turn, beat, pulses = True, 1, 1, {"find": {"level": 3}, "air": {"seq": 1}}
    quick = False

    def __init__(self, parts):
        self.parts_, self.asked, self.watched_ = parts, [], []

    def live(self):
        return {"at": 5.0, "slot": None, "parts": self.parts_, "titles": {"guard": "Radio guard"},
                "board": {"open": True, "talking": True, "channel": 6, "addition": False}}

    def ask(self, key, verb, args, by):
        self.asked.append((key, verb, args, by))
        return Answer(True, "Done.", {"n": 1})

    def watch(self, key):
        self.watched_.append(key)


def test_a_section_for_every_feature_that_has_one(tmp_path, monkeypatch):
    (tmp_path / "templates" / "radio").mkdir(parents=True)
    (tmp_path / "templates" / "radio" / "guard.html").write_text("")
    monkeypatch.setattr(radio_mod, "_HERE", tmp_path)
    found = radio_mod.sections(radio_mod.snapshot(_Running({"guard": _view()})))
    assert [(s["key"], s["title"], s["js"], s["css"]) for s in found] == [
        ("guard", "Radio guard", False, False)]
    assert found[0]["v"]["headline"] == "All well"


def test_what_comes_from_the_air_is_never_html(site):
    site.state.radio = _Running({"guard": _view(EVIL)})
    assert "<img" not in site.get("/radio").text
    assert site.get("/api/radio").json()["parts"]["guard"]["headline"] == EVIL


def test_a_button_needs_the_token_and_plain_arguments(site):
    site.state.radio = engine = _Running({})
    token = _csrf(site)
    assert site.post("/api/radio/find/start", data={"args": "{}"}).status_code == 403
    for args in ("[1]", "{", "x" * 9000):
        assert site.post("/api/radio/find/start",
                         data={"csrf": token, "args": args}).status_code == 400
    said = site.post("/api/radio/find/start", data={"csrf": token, "args": '{"mac": "x"}'})
    assert said.json() == {"ok": True, "words": "Done.", "data": {"n": 1}}
    assert engine.asked == [("find", "start", {"mac": "x"}, "dashboard admin")]


def test_a_read_only_dashboard_changes_nothing(site):
    site.state.radio = engine = _Running({})
    token = _csrf(site)
    site.state.dash_config.readonly = True
    assert site.post("/api/radio/find/start", data={"csrf": token}).status_code == 403
    assert engine.asked == []


def test_the_stream_sends_everything_first_then_what_somebody_looks_at():
    engine = _Running({"find": {"state": "ok"}})

    async def first(n):
        out, source = [], radio_mod.stream(engine, ["find", "nonsense"])
        async for item in source:
            out.append(item)
            if len(out) == n:
                await source.aclose()
                return out
    live, pulse = asyncio.run(first(2))
    assert live.startswith("event: live\n") and '"find"' in live
    assert json.loads(pulse.split("data: ")[1]) == {"find": {"level": 3}}
    assert engine.watched_ == ["find"]


def test_later_only_what_has_changed_travels():
    engine = _Running({"find": {"state": "ok", "at": 1.0}, "air": {"state": "ok", "at": 1.0}})

    async def two():
        source = radio_mod.stream(engine, [])
        first = await source.__anext__()
        engine.turn, engine.parts_ = 2, {"find": {"state": "off", "at": 2.0},
                                         "air": {"state": "ok", "at": 2.0}}
        second = await source.__anext__()
        await source.aclose()
        return [json.loads(e.split("data: ")[1])["parts"] for e in (first, second)]
    first, second = asyncio.run(two())
    assert set(first) == {"find", "air"} and set(second) == {"find"}


def test_the_features_can_be_switched_off(tmp_path):
    assert radio_mod.make_engine(Config(root=tmp_path, radio_enabled=False), None) is None
    assert radio_mod.snapshot(None)["why"] == radio_mod.NOT_RUNNING
    assert not radio_mod.ask(None, "find", "start", {}, "x").ok


# --------------------------------------------------------------------------- #
# the panel
# --------------------------------------------------------------------------- #
class Demo(radio_parts.RadioPart):
    key, title, icon, order = "find", "Find it", "target", 40

    def blocks(self, v, m, clock):
        if v["headline"] == "broken":
            raise KeyError("odd data")
        return [*self.trouble(v), radio_parts.level_bar(
            "bar", m.radio.pulse("find").get("share"), "Warm", "warn"),
            parts.text("name", v["headline"])]


def _view(headline="All well", state="ok", why="", level="good"):
    return {"state": state, "why": why, "headline": headline, "level": level, "at": 1.0}


def _model(**more):
    now = RadioNow(True, "", {"talking": True, "channel": 6, "addition": False},
                   {k: _view() for k in KEYS} | more, {"find": {"share": .6}})
    return Model(radio=now, ready=True)


@pytest.mark.parametrize("view", [
    _view(), _view("broken"), _view(EVIL * 4), _view("Not there", "not_installed",
                                                    "Needs the radio addition on the board.", "none"),
    _view("Waiting", "waiting", "The board was just connected.", "none"),
    _view("Silent", "unavailable", "The sensor board is connected but says nothing.", "warn")])
def test_a_sheet_draws_every_state_inside_the_screen(view):
    sheet = radio_parts.RadioSheet(Demo())
    frame = sheet.draw(_model(find=view), CLOCK, 0.0)
    assert [p for c in frame.canvases for p in c.problems()] == []
    assert sheet.shows == "radio-find"


def test_a_sheet_does_not_jump_when_a_message_lay_over_it():
    whole = {"state": "ok", "why": "", "headline": "Near", "level": "good", "at": 5, "share": .5}
    short = {k: whole[k] for k in ("state", "why", "headline", "level")}
    sheet = radio_parts.RadioSheet(Demo())
    assert sheet._seen(_model(find=whole)) == whole == sheet._seen(_model(find=short))
    assert "share" not in sheet._seen(_model(find={**short, "headline": "Far"}))


def test_the_page_lists_the_features_and_says_when_nothing_runs():
    page = page_radio.RadioPage()
    page.features = [Demo()]
    for m in (_model(), Model(), Model(radio=RadioNow(False, "The dashboard is not running.")),
              Model(radio=RadioNow(True, "", {"talking": False, "why": ""}, {}))):
        frame = compose(page, m, CLOCK, View())
        assert [p for c in frame.canvases for p in c.problems()] == []
    names = [b.name for b in page.blocks(_model(), CLOCK)]
    assert names == ["board", "find"]


class _App:
    readonly, config, sheet = False, None, None

    def __init__(self):
        self.told, self.opened = [], []

    def do(self, what, work, done, **_more):
        done(work())
        return True

    def tell(self, message):
        self.told.append(message)

    def open(self, sheet):
        self.opened.append(sheet)


def test_a_refusal_is_shown_and_an_answer_handed_on(monkeypatch):
    app, got = _App(), []
    monkeypatch.setattr(radio_parts.client, "ask", lambda *a, **k: Answer(False, "Not now."))
    Demo().ask(app, "start", mac="x")
    assert len(app.told) == 1
    monkeypatch.setattr(radio_parts.client, "ask",
                        lambda *a, **k: Answer(True, "", {"args": a[3]}))
    Demo().ask(app, "start", lambda _app, a: got.append(a.data), mac="x")
    assert got == [{"args": {"mac": "x"}}] and len(app.told) == 1
    app.readonly = True
    assert not Demo().ask(app, "start") and len(app.told) == 2


def test_the_facts_come_from_the_engine(tmp_path):
    from display import facts_radio
    from display.facts import Facts

    lab = Lab(tmp_path, Listener).run(6)
    facts = Facts(lab.config, sources=facts_radio.SOURCES)
    lab.engine.now = __import__("time").time
    lab.engine._due["beat"] = lab.engine._due["publish"] = 0
    lab.engine._publish(lab.engine.now(), 1e9)
    facts.refresh("radio")
    radio = facts.model().radio
    assert radio.fresh and radio.part("guard")["headline"] and radio.pulse("guard") == {}


# --------------------------------------------------------------------------- #
# the report
# --------------------------------------------------------------------------- #
def _run(**radio):
    return {"run_id": "2027-01-15_08-00_test_000001", "workflow": "wireless_survey",
            "started_at": "2027-01-15T08:00:00Z", "finished_at": "2027-01-15T08:10:00Z",
            "target": "", "findings": [], "assets": [], "stats": {"radio": radio}}


def test_a_record_without_a_view_of_its_own_is_shown_with_its_words(tmp_path, monkeypatch):
    import reporting.radio as r
    monkeypatch.setattr(r, "_HERE", tmp_path)
    run = _run(guard=_view(EVIL), nonsense=_view(), jam="damaged")
    found = sections(run)
    assert [(s["key"], s["lead"]) for s in found] == [("guard", EVIL)]
    html = report_engine.render_html(report_engine.build_context(run))
    assert 'id="radio-guard"' in html and EVIL not in html and "<img src=x" not in html
    text = report_engine.render_markdown(report_engine.build_context(run))
    assert "## Radio" in text and "<img" not in text


def test_a_view_that_breaks_costs_only_its_own_block(tmp_path, monkeypatch):
    import types

    import reporting.radio as r
    for key in ("guard", "ears"):
        (tmp_path / f"{key}.py").write_text("")
    good = types.SimpleNamespace(view=lambda data, run, extra: {
        "lead": "Fine.", "facts": [("Hours", 3), ("Empty", None)], "columns": ["Ear", "Share"],
        "rows": [["board", .97]] * 150, "notes": ["Small print."]})
    bad = types.SimpleNamespace(view=lambda data, run, extra: 1 / 0)
    monkeypatch.setattr(r, "_HERE", tmp_path)
    monkeypatch.setattr(r.importlib, "import_module",
                        lambda name: good if name.endswith("ears") else bad)
    run = _run(guard=_view(), ears=_view())
    guard, ears = sections(run)
    assert guard["lead"] == "This part of the record cannot be shown."
    assert ears["facts"] == [("Hours", "3")] and len(ears["rows"]) == 100 and ears["more"] == 50
    html = report_engine.render_html(report_engine.build_context(run))
    assert "Small print." in html and "50 more rows" in html
    assert "| board | 0.97 |" in report_engine.render_markdown(report_engine.build_context(run))


def test_a_report_without_radio_looks_as_before():
    run = {**_run(), "stats": {}}
    assert "Radio</h2>" not in report_engine.render_html(report_engine.build_context(run))
    assert sections({}) == sections({"stats": {"radio": []}}) == []


def test_what_is_written_down_after_the_scan_is_in_the_report(tmp_path, monkeypatch):
    import types

    import reporting.radio as r
    (tmp_path / "find.py").write_text("")
    module = types.SimpleNamespace(ALWAYS=True, view=lambda data, run, extra: {
        "lead": ", ".join(p["place"] for p in extra["places"].values())}
        if extra["places"] else None)
    monkeypatch.setattr(r, "_HERE", tmp_path)
    monkeypatch.setattr(r.importlib, "import_module", lambda name: module)
    context = report_engine.build_context(_run(), places={"x": {"place": "cupboard", "at": 1}})
    assert [s["lead"] for s in context["radio"]] == ["cupboard"]
    assert report_engine.build_context(_run())["radio"] == []


def test_other_pages_are_not_drawn_anew_for_a_time_that_nobody_sees(tmp_path):
    from display import facts_radio
    from display.facts import Facts

    lab = Lab(tmp_path, Listener).run(6)
    lab.engine.now = __import__("time").time
    facts = Facts(lab.config, sources=facts_radio.SOURCES)
    models = []
    for _ in range(2):
        lab.engine._due["beat"] = lab.engine._due["publish"] = 0
        lab.run(6)
        facts.refresh("radio")
        models.append(facts.model())
    assert models[0].radio.fresh and models[0] == models[1] or \
        models[0].radio.part("guard")["headline"] != models[1].radio.part("guard")["headline"]


def test_a_record_is_complete_and_only_of_a_known_feature():
    class Store:
        kept = {}

        def annotate(self, key, value):
            self.kept[key] = value

        def annotation(self, key):
            return self.kept.get(key)
    store = Store()
    record.put(store, "ears", {"state": "ok", "headline": "97 of 100"}, 3.0)
    record.put(store, "guard", {})
    assert record.of({"stats": store.kept})["ears"]["at"] == 3.0
    assert list(record.of({"stats": store.kept})) == ["guard", "ears"]
    with pytest.raises(ValueError):
        record.put(store, "weather", {})


def test_a_feature_keeps_its_name_while_the_engine_is_stopped(monkeypatch):
    from core.radio.parts import PARTS
    monkeypatch.setitem(PARTS, "guard", Listener)
    assert radio_mod.snapshot(None)["titles"]["guard"] == "Listener"
