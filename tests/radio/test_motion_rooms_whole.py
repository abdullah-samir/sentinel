# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Which room, from one end to the other: somebody walks through an invented flat, the waves are
made by physics, the real arithmetic hears them, he taps on the page, and the page names the room.
The flat was chosen easy, with a device in every room. It shows that all the pieces fit together,
and nothing about a real home."""
from __future__ import annotations

from core.radio.part_motion import MotionPart
from tests.radio import simwaves
from tests.radio.helpers import Lab, sim
from tests.radio.simsignals import real
from tests.radio.test_radar_page import find, section, site, text  # noqa: F401 - two are fixtures

# In which part of the flat somebody walks about when he is in this room.
ROOMS = {"Kitchen": ((.8, 3.6), (2.2, 5.2)), "Lab": ((6.8, .8), (8.2, 2.2)),
         "Hall": ((6.8, 3.8), (8.2, 5.2))}


class Flat:
    """The box in the middle, and one who goes from room to room."""

    def __init__(self, root) -> None:
        self.place = simwaves.Place(
            {sim.ROUTER: simwaves.Device((7.8, 5.0, 1.2), 4.0, how="r"),
             sim.LAMP: simwaves.Device((1.0, 5.0, 1.0), 0.0),
             sim.CAMERA: simwaves.Device((7.8, 1.0, 1.5), 0.0)},
            [], box=(4.4, 3.0, .8), room=simwaves.Room((9.0, 6.0, 2.6)), seed=5)
        self.lab = lab = Lab(root, MotionPart, addition=True)
        lab.board._listen = lambda passed: None
        lab.air.radios = {m: r for m, r in lab.air.radios.items()
                          if m in (sim.PI, *self.place.devices)}
        real(lab, self.place)
        lab.run(8)
        assert lab.ask("motion", "on").ok

    def goes(self, room: str, seconds: float) -> dict:
        """He is in this room for so long; "": he is out. What the radar shows then."""
        self.place.people[:] = [simwaves.Walker(
            way=ROOMS[room], begin=self.lab.board.uptime / 1000)] if room else []
        self.lab.run(seconds)
        return self.lab.view("motion")


def test_from_the_waves_of_a_flat_to_the_room_on_the_page(tmp_path, section):  # noqa: F811
    flat = Flat(tmp_path)
    lab = flat.lab
    before = flat.goes("", 45)
    assert before["now"] == "still" and before["rooms"]["proof"] is None
    assert "Which room" not in text(next(find(section(before)[0], mo="where")))

    assert lab.ask("motion", "walk", rooms=list(ROOMS)).ok
    for _ in range(3):
        for room in ROOMS:
            assert lab.ask("motion", "walk_in", room=room).ok
            during = flat.goes(room, 12)
            walk = during["rooms"]["walk"]                     # rooms are ids, and each has its name beside it
            assert {x["id"]: x["name"] for x in walk["rooms"]}[walk["in"]] == room and "likely" not in during["where"]
    assert during["now"] == "moving"
    flat.goes("", .5)
    assert lab.ask("motion", "walk_done").ok

    proof = flat.goes("", 15)["rooms"]["proof"]
    rights, looks = (sum(row[k] for row in proof["rooms"]) for k in ("right", "of"))
    assert proof["ok"] and looks >= 30 and rights > .7 * looks, proof
    shown, _, _ = section(lab.view("motion"))
    assert text(next(find(shown, mo="exact-rooms"))).startswith(
        f"Right in {rights} of {looks} looks of your walk.")

    named = []
    for room in ROOMS:
        view = flat.goes(room, 14)
        assert view["now"] == "moving"
        named.append(text(next(find(section(view)[0], mo="where"))))
        out = flat.goes("", 22)
        assert out["now"] == "still" and "likely" not in out["where"]
    assert sum(said.startswith(f"{room}, likely") for room, said in zip(ROOMS, named)) == 3, named

    events = lab.ask("motion", "past", events=True).data["events"]
    assert [e["room"] for e in events[:3]] == [said.split(",")[0] for said in reversed(named)], \
        "and it is kept with what happened"
