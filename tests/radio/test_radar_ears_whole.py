# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An extra ear, from one end to the other: somebody walks through an invented flat, the waves are
made by physics, once as they arrive at the box and once in the far room. The ear there sends its
waves in signed packets, the receiver opens them, the radar gives each to the line of its device,
the real arithmetic hears them, he taps on the page, and the page names the room. It shows that all
the pieces fit together, and nothing about a real home."""
from __future__ import annotations

from dataclasses import replace

from core.radio import motion_walk_words as walk_words, room_book
from tests.radio import simwaves
from tests.radio.earlab import EarLab
from tests.radio.helpers import sim
from tests.radio.simears import Own
from tests.radio.simsignals import real
from tests.radio.test_radar_page import find, section, site, text  # noqa: F401 - two are fixtures

# In which part of the flat somebody walks about when he is in this room. The box stands in the
# living room, the ear in the study, and what stands in the study is too far away for the box.
ROOMS = {"Living room": ((.8, 1.0), (3.0, 4.8)), "Study": ((7.4, 1.0), (9.4, 4.8))}
BOX, EAR = (1.8, 3.0, .8), (8.6, 3.0, 1.4)
LAMP = simwaves.Device((9.4, 5.2, 1.0), 6.0)
DEVICES = {sim.ROUTER: simwaves.Device((1.0, 5.2, 1.2), 4.0, how="r"),
           sim.CAMERA: simwaves.Device((3.2, .8, 1.5), 0.0)}


class Flat:
    def __init__(self, root) -> None:
        room = simwaves.Room((10.0, 6.0, 2.6))
        self.place = simwaves.Place(dict(DEVICES), [], box=BOX, room=room, seed=5)
        # The ear hears the lamp beside it well, and of the living room only the router.
        self.far = replace(self.place, box=EAR, chip=Own(seed=51), people=[], devices={
            sim.ROUTER: replace(DEVICES[sim.ROUTER], rate=8.0), sim.LAMP: LAMP})
        self.lab = lab = EarLab(root, {"b": "Study"}, places={"b": self.far},
                                keys={mac: mac for mac in self.far.devices})
        lab.board._listen = lambda passed: None
        lab.air.radios = {m: r for m, r in lab.air.radios.items()
                          if m in (sim.PI, *self.place.devices)}
        real(lab, self.place)
        lab.run(8)
        assert lab.ask("motion", "on").ok
        assert lab.ask("motion", "room", key="box", room="Living room").ok

    def goes(self, room: str, seconds: float) -> dict:
        """He is in this room for so long; "": he is out. What the radar shows then."""
        for place, now in ((self.place, self.lab.board.uptime / 1000), (self.far, self.lab.steady)):
            place.people[:] = [simwaves.Walker(way=ROOMS[room], begin=now)] if room else []
        self.lab.run(seconds)
        return self.lab.view("motion")


def test_from_the_packets_of_an_ear_to_the_room_on_the_page(tmp_path, section):  # noqa: F811
    flat = Flat(tmp_path)
    lab = flat.lab
    calm = flat.goes("", 75)
    [ear] = calm["ears"]["all"]
    assert calm["now"] == "still" and ear["state"] == "on" and ear["waves"] > 8
    lamp = lab.line(sim.LAMP)
    assert lamp.number is None and lamp.counts, "only the ear hears it, and it is a line"
    assert lab.motion.signals.by_ear[lamp.key] == "b"

    assert lab.ask("motion", "walk", rooms=list(ROOMS)).ok
    for _ in range(3):
        for room in ROOMS:
            assert lab.ask("motion", "walk_in", room=room).ok
            assert flat.goes(room, 14)["rooms"]["walk"]["in"] == room_book.load(lab.config).named(room).id
    flat.goes("", .5)
    assert lab.ask("motion", "walk_done").ok
    view = flat.goes("", 15)
    proof, alone = lab.motion.walk.rooms.proof, lab.motion.walk.rooms.proof.alone
    assert view["rooms"]["proof"]["ok"] and proof.right > .8 * proof.of and alone.of == proof.of
    shown = text(next(find(section(view)[0], mo="exact-rooms")))
    assert f"Right in {proof.right} of {proof.of} looks" in shown and "Always saying" in shown
    assert f"With the box alone it would have been {alone.right} of {alone.of}" in shown

    for room in ROOMS:
        view = flat.goes(room, 16)
        assert view["now"] == "moving"
        assert text(next(find(section(view)[0], mo="where"))).startswith(f"{room}, likely")
        if room == "Study":
            assert view["sure_say"].startswith("The ear in Study shows it") or view["sure"]["word"]
        assert flat.goes("", 22)["now"] == "still"

    # Its charger is pulled out: the box goes on alone, and says so.
    lab.flat.ears["b"].die()
    view = flat.goes("", 25)
    assert view["ears"]["all"][0]["state"] == "silent" and view["now"] == "still"
    assert lab.ask("motion", "ears_forget", letter="b").ok
    lab.run(3)
    assert lab.view("motion")["rooms"]["say"] == walk_words.EAR_FORGOTTEN
    assert lab.view("motion")["rooms"]["proof"]["of"] == proof.of, "what the box has heard on the walk goes on counting"
