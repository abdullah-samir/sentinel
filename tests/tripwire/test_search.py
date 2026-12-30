"""Who searches? Invented sequences of questions, as devices of a home and scan programs ask
them. deploy/TRIPWIRE.md shows the same table. Nothing here was recorded in a real home."""
from pathlib import Path

import pytest

from core.tripwire import limits
from core.tripwire.search import Search, Usual
from core.tripwire.table import DOORS

M, H, D = limits.MINUTE, limits.HOUR, limits.DAY


def every(seconds, n, begin=0.0, first=1):
    """n different addresses, one every so many seconds."""
    return [(begin + i * seconds, first + i) for i in range(n)]


def again(seconds, n, addresses, begin=0.0):
    """The same few addresses, all of them n times."""
    return [(begin + i * seconds, a) for i in range(n) for a in addresses]


# (what it is, the questions, is it the router?, is it a search?)
SEQUENCES = {
    "a quick search: 254 addresses in 5 seconds": (every(.02, 254), False, True),
    "a usual search: 254 in 30 seconds": (every(.12, 254), False, True),
    "a gentle one: one address every 2 seconds": (every(2, 254), False, True),
    "a slow one: one address every 30 seconds": (every(30, 254), False, True),
    "a patient one: one address every 5 minutes": (every(300, 254), False, True),
    "a very patient one: one address every 15 minutes": (every(900, 254), False, False),
    "a phone that joins: its router and 8 others": (every(.5, 9), False, False),
    "a TV that asks for 12 devices, every minute": (again(60, 600, range(12)), False, False),
    "a laptop that uses 15 devices in a day": (every(5000, 15), False, False),
    "the router, 60 devices every hour": (again(H, 24, range(60)), True, False),
    "the router after a restart: 90 at once": (every(.05, 90), True, False),
    "the router, all 254 at once": (every(.05, 254), True, True),
    "a smart home hub, 18 devices every 5 minutes": (again(300, 288, range(18)), False, False),
    "a smart home hub, 40 devices every 5 minutes": (again(300, 288, range(40)), False, True),
}


def run(sequence, router=False, **how):
    s = Search(limits.ASKED, limits.ASKED_MOST)
    return [(t, found) for t, thing in sorted(sequence, key=lambda x: x[0])
            if (found := s.ask("lamp", thing, t, router=router, **how)[0])]


@pytest.mark.parametrize("name", SEQUENCES)
def test_which_sequences_are_a_search(name):
    sequence, router, wanted = SEQUENCES[name]
    assert bool(run(sequence, router)) == wanted


def test_the_document_says_the_same():
    text = (Path(__file__).parents[2] / "deploy" / "TRIPWIRE.md").read_text(encoding="utf-8")
    for name, (_sequence, _router, wanted) in SEQUENCES.items():
        assert f"| {name} | {'yes' if wanted else 'no'} |" in text
    for (_within, any_), (_same, most) in zip(limits.ASKED, limits.ASKED_MOST):
        assert f"| {any_} | {most} |" in text
    for door in DOORS.values():
        assert f"| {door.title} | {door.port} | " in text
        row = text.split(f"| {door.title} |")[1].split("\n")[0]
        assert row.endswith("| on |" if door.first else "| off |")


def test_it_is_noticed_early_and_counted_from_its_beginning():
    found = run(every(.12, 254, begin=100))
    t, first = found[0]
    assert first.n == 20 and t == pytest.approx(100 + 19 * .12)
    assert found[-1][1].n == 254 and found[-1][1].seconds == pytest.approx(253 * .12)


def test_what_a_hub_does_on_its_first_day_is_learned_but_a_whole_network_never():
    usual, s = Usual(), Search(limits.ASKED, limits.ASKED_MOST)
    first = None
    for t, a in again(300, 288, range(40)):
        learning = usual.learning("hub", 1e9 + t)
        assert learning == (t < D)
        found, counts = s.ask("hub", a, t, usual=None, learning=learning)
        usual.note("hub", counts, 1e9 + t, learning)
        first = first or found
    assert first.usual                                  # noted, but not called a search
    assert usual.of("hub") == [40, 40, 40]
    t = 2 * D
    assert not usual.learning("hub", 1e9 + t)
    quiet = [s.ask("hub", a, t + i * 300, usual=usual.of("hub"))[0]
             for i in range(12) for a in range(40)]
    assert not any(quiet)
    more = [s.ask("hub", a, t + H + 3700 + a * .1, usual=usual.of("hub"))[0] for a in range(254)]
    assert any(more) and not more[-1].usual
    # Also on the first day nobody may ask for everything.
    all_ = run(every(.1, 254), learning=True)
    assert all_[0][1].usual and not all_[-1][1].usual


def test_a_small_network_has_a_small_limit():
    s = Search(limits.ASKED, limits.ASKED_MOST, 14)
    assert [bool(s.ask("x", a, a * .1)[0]) for a in range(14)].index(True) == 7


def test_after_the_search_the_ordinary_day_goes_on():
    s = Search(limits.ASKED, limits.ASKED_MOST)
    for t, a in every(.1, 254):
        s.ask("laptop", a, t)
    assert not s.ask("laptop", 1, 60)[0]                # its router, again
    assert not any(s.ask("laptop", a, 1000 + a)[0] for a in range(5))


def test_ports_five_in_a_minute():
    s = Search(limits.PORTS)
    assert [bool(s.ask("x", p, i)[0]) for i, p in enumerate((80, 443, 22, 25, 110))] == \
        [False] * 4 + [True]


def test_a_flood_of_invented_devices_stays_small():
    s, usual = Search(limits.ASKED, limits.ASKED_MOST), Usual()
    for i in range(3 * limits.ASKERS):
        usual.learning(f"m{i}", 1e9 + i)
        s.ask(f"m{i}", 1, i)
    assert len(s._askers) == len(usual.rows) == limits.ASKERS


def test_a_flood_of_invented_devices_does_not_make_it_forget_the_real_ones():
    usual = Usual({f"known{i}": {"since": 1e9, "most": [30, 40, 50]} for i in range(20)})
    at = 1e9 + 10 * D
    usual.learning("hub", at)                           # a real one, on its first day
    usual.note("hub", [18, 18, 18], at, True)
    for i in range(3 * limits.ASKERS):
        usual.learning(f"m{i}", at + 1 + i * .01)
        usual.note(f"m{i}", [1, 1, 1], at + 1 + i * .01, True)
    assert "hub" in usual.rows and all(f"known{i}" in usual.rows for i in range(20))
    assert len(usual.rows) == limits.ASKERS and len(usual._new) <= limits.ASKERS


def test_a_first_day_that_began_by_a_wrong_clock_is_a_whole_day():
    """The box was in a drawer for a week. For some seconds it believes it is still that day."""
    old = {"since": 1e9 - 30 * D, "most": [5, 5, 5], "last": 1e9}
    usual = Usual({"lamp": dict(old)})
    assert usual.learning("hub", 1e9 + 20) and not usual.learning("lamp", 1e9 + 20)
    usual.shift(7 * D)
    assert usual.learning("hub", 1e9 + 7 * D + 23 * H) and usual.rows["lamp"]["since"] == old["since"]
    assert not usual.learning("hub", 1e9 + 8 * D + 21)


def test_what_was_stored_is_read_with_care():
    good = {"since": 1e9, "most": [1, 2, 3]}
    u = Usual({"a": good, "b": {}, "c": 5, "d": {"since": "x", "most": [1, 2, 3]},
               "e": {"since": 1e9, "most": [1, 2]}, "f": {"since": 1e9, "most": [1, 2, "3"]}})
    assert list(u.rows) == ["a"] and u.of("zz") is None
    assert Usual([1]).rows == {}
    # A clock that was set back: the first day begins again, what was learned stays.
    assert u.learning("a", 1e9 - 2 * H) and u.of("a") == [1, 2, 3]
