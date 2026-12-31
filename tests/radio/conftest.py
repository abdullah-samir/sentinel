# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The tests of a feature's page ask what the feature says now. So they see its section without the
fixed description above it (``core/radio/about.py``), which has tests of its own: "none on 5 GHz"
in there is no value that was forgotten on the page."""
import os
import sys

# Before numpy is loaded: on a busy Pi its four threads wait for each other most of the time. The
# signal chain runs with one in its own process, too.
for _name in ("OPENBLAS_NUM_THREADS", "OMP_NUM_THREADS"):
    os.environ.setdefault(_name, "1")

import pytest  # noqa: E402

from dashboard import radio  # noqa: E402


@pytest.fixture(scope="module", autouse=True)
def without_the_descriptions(request):
    if not request.module.__name__.endswith("_page"):
        yield
        return
    kept, radio.ABOUT = radio.ABOUT, {}
    yield
    radio.ABOUT = kept


@pytest.fixture(autouse=True)
def no_field_given_twice():
    """Six files give fields for the view of the movement radar (``motion_run.join``). Two that give the same one
    are found by whichever test shows it."""
    yield
    module = sys.modules.get("core.radio.motion_run")
    twice = set(module.twice) if module else set()
    if twice:
        module.twice.clear()
        pytest.fail(f"two parts of the movement radar give the same field: {', '.join(sorted(twice))}", pytrace=False)
