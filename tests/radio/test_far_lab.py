# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Both ears in one engine, in the laboratory: who hears whom, and that a device that changes the
band is one device."""
from __future__ import annotations

from core.radio import history
from core.radio.parts import Part
from core.radio.presence import Seen, _both
from tests.radio.helpers import Lab, sim
from tests.radio.simfar import HIGH


class Old(Part):
    key, title = "jam", "Old part"

    def view(self, now) -> dict:
        return {"state": "ok"}


class New(Old):
    key, title, ears = "guard", "New part", ("2.4", "5")


def test_both_ears_listen_and_a_part_of_today_sees_only_its_own(tmp_path):
    lab = Lab(tmp_path, Old, New, addition=True).run(20)
    old, new = (lab.engine.parts[k].box for k in ("jam", "guard"))
    assert set(new.presence.seen) == set(old.presence.seen) and not new.ears()["5"].on
    assert lab.engine.live()["far"]["state"] == "none"
    lab.plug()
    lab.run(60)
    ears = new.ears()
    assert ears["5"].on and ears["5"].channel == 36 and ears["2.4"].channel == 6
    assert ears["2.4"].on and lab.engine.live()["far"]["channel"] == 36
    assert HIGH in new.presence.seen and HIGH not in old.presence.seen
    assert new.presence.seen[HIGH].bands == ("5",)
    lab.unplug()
    lab.run(30)
    assert not new.ears()["5"].on and "plug in" in new.ears()["5"].why


def test_a_device_that_changes_the_band_is_one_device(tmp_path):
    lab = Lab(tmp_path, New, addition=True)
    lab.plug()
    lab.run(60)
    presence, phone = lab.engine.parts["guard"].box.presence, lab.air.radios[sim.PHONE]
    first = presence.seen[sim.PHONE]
    assert first.band == "2.4" and first.channel == 6
    phone.channel, phone.bssid = 36, HIGH
    lab.run(45)
    seen = presence.seen[sim.PHONE]
    assert (seen.band, seen.channel, seen.bssid) == ("5", 36, HIGH)
    assert seen.first == first.first and seen.bands == ("2.4", "5") and seen.connected
    assert seen.on("2.4").channel == 6 and seen.on("5").channel == 36
    for i in range(20):                                    # to and fro, twice a second
        phone.channel, phone.bssid = (6, sim.ROUTER) if i % 2 else (36, HIGH)
        lab.run(.5)
        assert sum(m == sim.PHONE for m in presence.seen) == 1
    lab.engine.presence.forget("2.4")
    assert presence.seen[sim.PHONE].band == "5" and sim.LAMP not in presence.seen


def test_what_was_heard_on_5_ghz_has_a_record_of_its_own(tmp_path):
    lab = Lab(tmp_path, New, addition=True)
    lab.plug()
    lab.run(1500, 1)
    rows = history.diary(lab.config, lab.time - 1400, band="5")
    assert rows
    assert history.diary(lab.config, lab.time - 1400)
    lab.unplug()
    lab.run(3000, 5)
    assert len(history.diary(lab.config, lab.time - 5000, band="5")) <= len(rows) + 2


def test_who_only_looks_or_knocks_on_5_ghz_is_still_where_it_was():
    def one(band, last, bssid="", connected=False, **more):
        return Seen(sim.PHONE, 0.0, last, bssid=bssid, band=band, connected=connected, **more)
    low = one("2.4", 100.0, sim.ROUTER, True)
    for high in (one("5", 110.0), one("5", 110.0, sim.NEIGHBOUR)):
        assert (_both(low, high).band, _both(low, high).last) == ("2.4", 110.0)
    assert _both(low, one("5", 110.0, HIGH, True)).band == "5"
    assert _both(low, one("5", 300.0)).band == "5", "nobody knows where it is meanwhile"
