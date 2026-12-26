# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The colour behind "nothing was heard", the same in every place (``core/radio/hearing.py``,
``shown``): green only when enough was heard, amber only when it was measured and is too little,
otherwise neither."""
from __future__ import annotations

import pytest

from core.radio import hearing


def _record(window=None, **ear) -> dict:
    return {"ears": [{"key": "board", "channel": 6, **ear}], "watched": "board", "since": 1000,
            "until": 1000 + (window or ear.get("seconds") or 0)}


@pytest.mark.parametrize("colour, record", [
    (None, None), (None, {}), (None, {"ears": []}), (None, {"ears": 5}), (None, []),
    (None, _record(seconds=None, share=None)),              # today's board: nothing is counted
    (None, _record(seconds=0, share=.9)),
    (None, {"ears": [{"key": "adapter", "seconds": 90, "share": .9}]}),    # not the watching ear
    (None, {**_record(seconds=600, share=.9), "alarms_s": None}),          # no alarm was read
    ("open", _record(seconds=30, share=None)),              # a scan with today's board
    ("open", _record(seconds=30, share=.97)),
    ("open", _record(seconds=30, share=.1)),                # too short to blame the ear
    ("open", _record(seconds=600, share=None)),
    ("open", _record(seconds=600, share=.97, window=6000)),
    ("open", _record(seconds=600, share=10 ** 400)),
    (None, _record(seconds=10 ** 400, share=.9)),
    ("well", _record(seconds=600, share=.97)),
    ("well", _record(seconds=600, share=.6)),
    ("bad", _record(seconds=600, share=.3)),
    ("bad", _record(seconds=600, share=0)),
])
def test_the_colour(colour, record):
    got = hearing.shown(record)
    assert (got and got[0]) == colour
    if got:
        assert got[1].endswith(".") and "\n" not in got[1]


def test_the_sentence_is_the_one_of_said():
    for share in (.97, .6, .3):
        record = _record(seconds=600, share=share)
        assert hearing.shown(record)[1] == hearing.said(record)[1]


def test_the_thing_that_was_not_heard_can_be_named():
    assert "No disturbance was heard" in hearing.shown(_record(seconds=600, share=.9),
                                                       "disturbance")[1]
