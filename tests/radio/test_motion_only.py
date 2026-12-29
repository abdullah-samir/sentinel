# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Only the signal processing decides, unless the owner wants the board's old simple score as a
backup (settings.radar_simple, the switch on the page Radar)."""
import pytest

from core.radio import motion_words as words, settings
from core.radio.motion_lines import Heard, Line
from core.radio.part_motion import MotionPart
from tests.radio.helpers import Lab
from tests.radio.simsignals import answer, line

KEYS = ("router", "d1", "d2", "d3")


def lab_(root, says=None, **more) -> Lab:
    lab = Lab(root, MotionPart, addition=True, simple=False, **more)
    lab.run(8)
    lab.signals.says = says
    assert lab.ask("motion", "on").ok
    return lab


def view(lab):
    return lab.view("motion")


def test_it_is_off_until_somebody_wants_it():
    assert settings.Settings().radar_simple is False


@pytest.mark.parametrize("said, share", [
    (None, None), (Heard(0.0, False), None), (Heard(0.0, True), 0.0), (Heard(.7, False), .7),
    (Heard(.7, True), .7)])
def test_a_line_says_only_what_the_signal_processing_says(said, share):
    x = Line("d1", "d1", 0.0, simple=False)
    x._score = 1.0                                     # the board is sure that something moves
    x.hears(said)
    assert x.share == share and x.loud == share
    x.second(5.0, -50)
    assert x.level is None if share is None else x.level == pytest.approx(3 * share, rel=1)


def test_the_board_alone_never_says_movement(tmp_path):
    """The lines tremble, but the chain has not learned any of them yet."""
    lab = lab_(tmp_path, answer({k: line(learned=.4) for k in KEYS}))
    seen = set()
    for _ in range(90):
        lab.run(1)
        seen.add(view(lab)["now"])
    assert not seen & {"moving", "still"}
    assert view(lab)["headline"].startswith("Still learning, ") and view(lab)["simple"] is False


def test_lines_that_are_known_but_get_too_few_waves_are_not_called_unknown(tmp_path):
    lab = lab_(tmp_path, answer({k: line(rate=.5) for k in KEYS})).run(5)
    assert (view(lab)["now"], view(lab)["headline"]) == ("begins", "Listening")
    assert "learning" not in view(lab.run(30))["headline"] and view(lab)["now"] == "unsure"


def test_the_answer_is_back_with_the_first_second_that_is_measured_after_a_restart(tmp_path):
    lab = lab_(tmp_path, answer({k: line() for k in KEYS})).run(60)
    lab.board.slow = True
    for _ in range(4):
        lab.board.restart()
        lab.signals.says = answer({k: line(rate=.5) for k in KEYS})        # the waves come slowly
        lab.run(8)
        assert view(lab)["now"] == "begins"
        lab.signals.says = answer({k: line() for k in KEYS})
        assert view(lab.run(2))["now"] == "still"


def test_it_is_quiet_when_the_lines_are_known_and_moves_when_the_chain_says_so(tmp_path):
    lab = lab_(tmp_path, answer({k: line() for k in KEYS})).run(60)
    assert view(lab)["now"] == "still"
    lab.signals.says = answer({**{k: line() for k in KEYS}, "d1": line(80, .99)})
    assert view(lab.run(3))["now"] == "moving"


@pytest.mark.parametrize("state", ["cannot", "waits"])
def test_when_the_processing_is_gone_it_says_so_and_never_quiet(tmp_path, state):
    lab = lab_(tmp_path, answer({k: line() for k in KEYS})).run(60)
    lab.signals.state = state
    lab.run(40)
    assert view(lab)["now"] not in ("still", "moving")
    assert view(lab)["headline"] == words.NO_CHAIN[state][0] == "The signal processing is not running"


def test_the_switch_works_at_once_and_is_kept(tmp_path):
    lab = lab_(tmp_path, answer({k: line(learned=.4) for k in KEYS})).run(60)
    assert lab.ask("motion", "simple", on=True).words == words.SIMPLE_ON
    lab.run(40)
    assert view(lab)["simple"] is True and view(lab)["now"] in ("still", "moving")
    assert settings.load(lab.config).radar_simple is True
    assert lab.ask("motion", "simple", on=False).words == words.SIMPLE_OFF
    lab.run(20)
    assert view(lab)["simple"] is False and view(lab)["now"] not in ("still", "moving")
    assert not lab.ask("motion", "simple", on="yes").ok


def test_it_can_be_switched_while_the_radar_is_off(tmp_path):
    lab = Lab(tmp_path, MotionPart, addition=True, simple=False).run(8)
    assert lab.ask("motion", "simple", on=True).ok
    assert view(lab.run(10))["simple"] is True
