# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The tests of a feature's page ask what the feature says now. So they see its section without the
fixed description above it (``core/radio/about.py``), which has tests of its own: "none on 5 GHz"
in there is no value that was forgotten on the page."""
import pytest

from dashboard import radio


@pytest.fixture(scope="module", autouse=True)
def without_the_descriptions(request):
    if not request.module.__name__.endswith("_page"):
        yield
        return
    kept, radio.ABOUT = radio.ABOUT, {}
    yield
    radio.ABOUT = kept
