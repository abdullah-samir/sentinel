"""Stories: what belongs to one case, how serious it is, and what survives a file."""
import itertools
import json

import pytest

from core.tripwire import cases, limits
from core.tripwire.cases import NOTE, SEARCHES, TRIES, Book
from core.tripwire.search import Found

LAMP, MAC, W = "192.0.2.20", "02:00:00:00:00:01", 1_800_000_000.0


@pytest.fixture
def book():
    n = itertools.count()
    return Book(lambda: f"{next(n):06d}")


def only(book):
    changed = book.changed()
    assert len(changed) == 1
    return changed[0]


def test_one_door_is_a_note_with_one_line(book):
    book.knock(0, W, LAMP, MAC, "telnet")
    assert only(book)["steps"][0]["do"] == "knock"
    book.opened(.1, W + .1, LAMP, MAC, "telnet")
    c = only(book)
    assert c["level"] == NOTE and [s["do"] for s in c["steps"]] == ["open"]
    for i in range(50):
        book.knock(1, W + 1, LAMP, MAC, "telnet")
        book.opened(1, W + 1, LAMP, MAC, "telnet")
    c = only(book)
    assert len(c["steps"]) == 1 and c["steps"][0]["n"] == c["doors"]["telnet"]["n"] == 51


def test_three_doors_are_a_search_and_a_password_is_more(book):
    for i, door in enumerate(("telnet", "ftp", "camera")):
        assert (book.changed() or [{"level": NOTE}])[0]["level"] == NOTE
        book.opened(i, W + i, LAMP, MAC, door)
    c = only(book)
    assert c["level"] == SEARCHES and c["rose"] == W + 2
    book.typed(9, W + 9, LAMP, MAC, "camera", True, True)
    c = only(book)
    assert c["level"] == TRIES and c["rose"] == W + 9
    book.typed(10, W + 10, LAMP, MAC, "camera", True, True)
    assert only(book)["rose"] == W + 9                  # it did not get worse


def test_a_search_and_then_a_word_at_a_door(book):
    book.asked(0, W, LAMP, MAC, Found(20, 5.0))
    c = only(book)
    assert c["level"] == SEARCHES and c["first"] == W - 5
    book.asked(20, W + 20, LAMP, MAC, Found(254, 25.0))
    c = only(book)
    assert c["asked"] == {"n": 254, "s": 25.0} and len(c["steps"]) == 1
    book.opened(30, W + 30, LAMP, MAC, "files")
    assert only(book)["level"] == SEARCHES              # only a look whether it is open
    book.spoke(31, W + 31, LAMP, MAC, "files", "nmap")
    c = only(book)
    assert c["level"] == TRIES and c["doors"]["files"]["with"] == "nmap"


def test_what_a_first_day_shows_is_a_note(book):
    book.asked(0, W, LAMP, MAC, Found(25, 5.0, True))
    assert only(book)["level"] == NOTE
    book.asked(1, W, LAMP, MAC, Found(120, 6.0, False))
    assert only(book)["level"] == SEARCHES


def test_a_pause_ends_a_case_and_a_day_does_too(book):
    book.opened(0, W, LAMP, MAC, "ftp")
    book.tick(limits.GAP)
    assert not only(book)["over"]
    book.tick(limits.GAP + 1)
    assert only(book)["over"] and not book.open
    for i in range(0, 90_000, 300):
        book.asked(1000 + i, W + 1000 + i, LAMP, MAC, Found(60, 9.0))
        book.tick(1000 + i)
    assert sum(c["over"] for c in book.changed()) == 1 and len(book.open) == 1


def test_who_belongs_together(book):
    book.opened(0, W, LAMP, "", "ftp")                  # the hardware address comes later
    book.opened(1, W, LAMP, MAC, "telnet")
    assert only(book)["mac"] == MAC
    book.opened(2, W, "192.0.2.77", MAC, "telnet")      # it has got a new address
    book.opened(3, W, LAMP, "02:00:00:00:00:02", "telnet")          # and another has the old one
    book.opened(4, W, LAMP, MAC, "telnet", True)        # a test is never part of a case
    assert len(book.changed()) == 3


def test_a_flood_becomes_one_case(book):
    for i in range(5000):
        book.knock(i * .01, W, f"192.0.2.{i % 250}", f"02:00:00:00:{i >> 8:02x}:{i & 255:02x}", "ftp")
    crowd = [c for c in book.changed() if c["crowd"]]
    assert len(crowd) == 1 and crowd[0]["level"] == SEARCHES
    assert len(book.open) == limits.CASES_HOUR + 1
    book.opened(60, W, "", "", "ftp", True)             # the owner's test still works
    assert only(book)["test"]


def test_after_a_restart_it_goes_on_or_is_over(book):
    book.opened(0, W, LAMP, MAC, "ftp")
    stored = json.loads(json.dumps(only(book)))
    after = Book()
    after.go_on(cases.clean(stored), 5000, W + 60)
    after.opened(5001, W + 61, LAMP, MAC, "ftp")
    c = only(after)
    assert c["id"] == stored["id"] and c["doors"]["ftp"]["n"] == 2
    late = Book()
    late.go_on(cases.clean(stored), 0, W + limits.GAP + 1)
    assert only(late)["over"] and not late.open
    booted = Book()                                     # the whole box was restarted
    booted.go_on(cases.clean(stored), 0, W + 60, same_boot=False)
    c = only(booted)
    assert c["over"] and c["last"] == W and not booted.open


def test_the_clock_is_set_while_a_case_goes_on(book):
    book.opened(0, W, LAMP, MAC, "ftp")
    book.shift(1000)
    book.opened(1, W + 1001, LAMP, MAC, "ftp")
    c = only(book)
    assert (c["first"], c["last"], c["rose"]) == (W + 1000, W + 1001, W + 1000)
    assert c["steps"][0]["at"] == W + 1000


def test_what_the_owner_calls_all_right(book):
    book.asked(0, W, LAMP, MAC, Found(254, 5.0))
    book.opened(1, W, LAMP, MAC, "camera")
    c = only(book)
    assert not cases.expected(c, frozenset())
    assert not cases.expected(c, frozenset({"search"}))
    assert not cases.expected(c, frozenset({"camera"}))
    assert cases.expected(c, frozenset({"search", "camera"}))
    assert cases.expected(c, frozenset({"all"}))
    assert not cases.expected({**c, "crowd": 5}, frozenset({"all"}))


@pytest.mark.parametrize("broken", [
    None, [], {}, {"id": 5}, {"id": "../../x"}, {"id": "abcd"},
    {"id": "abcd", "first": "x", "last": 1}, {"id": "abcd", "first": float("nan"), "last": 1}])
def test_a_line_that_is_no_case(broken):
    assert cases.clean(broken) is None


def test_a_line_that_is_half_a_case():
    c = cases.clean({
        "id": "abcd", "first": 5, "last": 2, "mac": "<b>", "ip": "<script>", "rose": 99,
        "doors": {"evil": {}, "ftp": {"n": -4, "with": "<b>", "password": "yes"}, "files": 7},
        "asked": {"n": 1e99}, "ports": "x", "crowd": "many", "over": "no", "level": 3,
        "steps": [5, {"do": "x"}, {"do": "open", "at": 3, "door": "evil", "n": True}]})
    assert (c["first"], c["last"], c["rose"], c["mac"], c["ip"]) == (5, 5, 5, "", "")
    assert list(c["doors"]) == ["ftp"] and c["doors"]["ftp"]["with"] == ""
    assert not c["doors"]["ftp"]["password"] and not c["over"]
    assert c["steps"][0]["door"] == "" and json.dumps(c)
