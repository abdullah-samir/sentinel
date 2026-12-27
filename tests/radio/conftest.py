# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The tests of a feature's page ask what the feature says now. So they see its section without the
fixed description above it (``core/radio/about.py``), which has tests of its own: "none on 5 GHz"
in there is no value that was forgotten on the page."""
import os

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
