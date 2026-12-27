# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The descriptions of the radio features: complete, true to the modules, and on both pages."""
import re

import pytest

from core import registry
from core.radio import KEYS, NAMES, STEPS
from core.radio.about import ABOUT
from tests.dashboard.radio_web import make_web


def test_every_feature_is_described_completely():
    assert tuple(ABOUT) == KEYS
    for key, a in ABOUT.items():
        assert a.what and a.how and a.hardware and len(a.use) >= 3 and a.limits, key
        for text in (a.what, a.how, a.limits, *a.use):
            assert text.endswith("."), (key, text)
            assert "!" not in text and "  " not in text, (key, text)
        assert len(a.what) <= 130 and len(a.how) <= 460, key


def test_the_named_modules_exist_and_none_is_forgotten():
    registry.discover()
    named = {a.step for a in ABOUT.values() if a.step}
    assert named == set(STEPS) and named <= set(registry.all_modules())


def test_the_buttons_that_are_named_are_on_the_page():
    from dashboard import radio
    here = radio._HERE
    for key, a in ABOUT.items():
        files = [*(here / "templates/radio").glob(f"*{key}*.html"),
                 *(here / "static/js/radio").glob(f"{key}*.js"),
                 *([here / "templates/radar.html"] if key == "motion" else [])]
        page = re.sub(r"\s+", " ", " ".join(f.read_text(encoding="utf-8") for f in files))
        for name in re.findall(r'[Pp]ress "([^"]+)"', " ".join(a.use)):
            if name == "Listen now":                      # "Listen {{ again or now }}"
                assert "Listen {{" in page
            else:
                assert name in page, (key, name)


@pytest.mark.parametrize("path, parts", [("/radio", None), ("/modules", {})])
def test_the_pages_show_them(tmp_path, path, parts):
    page = make_web(tmp_path, parts).get(path).text       # Radio explains itself at any time
    for key, a in ABOUT.items():
        what = a.what.replace('"', "&#34;").replace("'", "&#39;")
        assert NAMES[key] in page and what in page and f"about-{key}" in page, key
    if path == "/radio":                                  # the movement radar does it on its own page
        assert page.count("How to use it") == page.count("Good to know") == len(KEYS) - 1
        assert page.count('href="/radar#about-motion"') == 1
        page = make_web(tmp_path / "radar", parts).get("/radar").text
        a = ABOUT["motion"]
        assert page.count("How to use it") == 1 and 'id="about-motion"' in page
        assert all(step[:40].split('"')[0] in page for step in a.use) and a.what in page


def test_modules_says_nothing_of_them_while_they_do_not_run(tmp_path):
    assert "What the radio modules do" not in make_web(tmp_path, None).get("/modules").text
