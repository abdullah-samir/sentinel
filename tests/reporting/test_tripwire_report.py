# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The Tripwire in the report: a small section, honest about the time nobody listened."""
import pytest

from reporting import report_engine
from reporting.tripwire import view

NOW = 1_800_000_000.0
CASE = {"level": 3, "name": "The <b>camera</b>", "ip": "192.0.2.21", "host": "192.0.2.77",
        "last": NOW - 60, "did": "tried to sign in at the false camera page"}


def run(**more):
    rec = {"since": NOW - 7200, "until": NOW, "heard_s": 7200, "window_s": 7200, "cases_n": 0,
           "expected_n": 0, "cases": [], **more}
    return {"run_id": "r", "workflow": "full_audit", "target": "192.0.2.0/24", "started_at": "",
            "finished_at": "", "findings": [], "assets": [], "stats": {"tripwire": rec}}


def test_a_case_stands_in_the_report_and_is_escaped():
    context = report_engine.build_context(run(cases_n=21, cases=[CASE], expected_n=2))
    html, text = report_engine.render_html(context), report_engine.render_markdown(context)
    assert '<div class="sec" id="tripwire">' in html and "&lt;b&gt;camera" in html
    assert "<b>camera" not in html
    for said in ("21 cases since", "tried to sign in at the false camera page",
                 "It tries to get in", "20 more are not shown here", "192.0.2.77",
                 "Not listed: 2 cases that you have called all right"):
        assert said in html and said in text


def test_silence_is_told_with_its_limits():
    calm = view(run())
    assert not calm["warn"] and "nobody it could hear" in calm["lead"]
    assert calm["lead"].endswith("It listened all the time.")
    assert "no proof" in calm["notes"][0]
    half = view(run(heard_s=600))
    assert half["warn"] and "most of the time is unknown" in half["lead"]
    deaf = view(run(deaf=True))
    assert deaf["warn"] and "nobody touched a false door" in deaf["lead"]
    assert "could not hear who searches" in deaf["lead"] and "it could hear" not in deaf["lead"]
    none = view(run(heard_s=0))
    assert none["warn"] and none["lead"].startswith("It did not listen")


@pytest.mark.parametrize("rec", [None, [], {}, {"window_s": "x"}])
def test_without_a_record_there_is_no_section(rec):
    assert view({"stats": {"tripwire": rec}}) is None and view({"stats": []}) is None


def test_a_damaged_record_is_no_error():
    shown = view(run(cases=[1, {"level": "x", "last": "y", "did": 5}], cases_n="z", heard_s=None))
    assert shown["rows"][0][3] == "A note" and shown["rows"][0][0]
