# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The box is portable. Somebody takes it to twenty other places, one after the other, and says a word in each; in between
he is at home. Whatever he has said and made there has to be as he left it, each time: the rooms, the plan, the walk, the
place of the box, who has which key. And the other places keep their word. By the whole radar (``simhouse.py``)."""
import pytest

from core.radio import files, room_book
from core.radio.motion_place import NETS_MAX, PLACE
from tests.radio.simhouse import CABLE, HOME, House
from tests.radio.simstands import quick

NETS = [f"02:00:00:00:A0:{n:02X}" for n in range(20)]


def at_home(tmp_path) -> House:
    """Rooms, a plan, a walk, and all that belongs to the place of the box."""
    h = House(tmp_path)
    h.makes("Kitchen", "Lab", "Hall").puts("box", "Hall")
    for n, room in enumerate(("Kitchen", "Lab", "Hall")):
        h.puts(n, room)
    h.draws({"Kitchen": ["f1", 0, 0, 6, 5], "Lab": ["f1", 6, 0, 6, 5], "Hall": ["f1", 0, 5, 7, 3]}, {0: ["Kitchen", .1, .2]})
    h.calls(0, "Kettle").switches(True).walks().learns()
    h.mind.one = [[CABLE, "router, 5 GHz"]]
    assert h.wrong() == []
    return h


@pytest.mark.parametrize("on", [True, False], ids=["the radar is on", "the radar is off"])
def test_after_each_of_twenty_other_places_all_is_as_it_was_at_home(tmp_path, monkeypatch, on):
    quick(monkeypatch)
    h = at_home(tmp_path)
    if not on:
        h.switches(False)
    spot, keys = h.mind.spot, {n: h.key(n) for n in range(6)}
    for n, net in enumerate(NETS):
        h.travels(net, way=40 if on else 1).is_behind(net)
        assert h.view["rooms"]["list"] == [] and h.view["rooms"]["proof"] is None, "nothing of the home is said here"
        h.makes(f"Word {n}")
        h.travels(HOME, way=40 if on else 1).is_behind(HOME)
        if not on:                                         # nothing can be compared, so he is asked
            assert h.question["id"] == "same" and "Hall" in h.question["say"]
            h.does("answer", id="same", yes=True)
        h.finds(spot)
        assert h.wrong() == [] and {k: h.key(k) for k in keys} == keys, f"back from place {n}"
    assert len(files.read_json(files.folder(h.lab.config) / f"{PLACE}.json")["nets"]) == NETS_MAX < len(NETS)
    for n, net in enumerate(NETS):
        h.travels(net, way=1)
        assert [r["name"] for r in h.view["rooms"]["list"]] == [f"Word {n}"]
    h.travels(HOME, way=1)
    assert [r["name"] for r in h.view["rooms"]["list"]] == ["Kitchen", "Lab", "Hall"]
    book = room_book.load(h.lab.config)
    assert len(book.homes) == 21 and [len(x.nets) for x in book.homes] == [1] * 21, "no two of them were taken for one"
    h.lab.engine.close()
