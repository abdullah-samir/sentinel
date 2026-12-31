# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Setting up an extra ear from the dashboard, all the way: the page's orders, root's helper, an
invented board that is written, and that board on the air afterwards."""
from __future__ import annotations

import hashlib
import json
import os
import socket
import threading
import time

import pytest

from core import device_names
from core.radio import outpost as o, outpost_book as book, outpost_kit as kit_, places
from core.state import set_esp_bridge_override
from tests.radio.simear import IMAGE, LAMP, ROUTER, Flat, SimEar, Way, key_of
from tests.radio.simusb import SECRET, SENSOR, Board, Usb, Wifi

HEAD = b"\xe9" + bytes(11) + b"\x09\0"
FILES = {"boot.bin": (0x0, HEAD + bytes(9000)), "table.bin": (0x8000, b"table" * 300),
         "start.bin": (0x9000, b"\xff" * 0x7000), "ear.bin": (0x10000, HEAD + b"ear" * 9000)}
MAC = "02:00:00:00:0B:01"


def image(folder, version=1, files=FILES):
    folder.mkdir(parents=True, exist_ok=True)
    for name, (_at, data) in files.items():
        (folder / name).write_bytes(data)
    (folder / "ear.json").write_text(json.dumps({"version": version, "files": [
        {"name": n, "at": at, "size": len(d), "sha256": hashlib.sha256(d).hexdigest()}
        for n, (at, d) in files.items()]}))
    return folder


class Place:
    """The dashboard, the helper behind its socket, and a box to plug boards into."""

    def __init__(self, root) -> None:
        self.usb = Usb(root / "box")
        self.usb.plug(SENSOR, "1-1.4")
        self.usb.read_by_dashboard("1-1.4")
        self.flat = Flat(root / "home", {})
        set_esp_bridge_override(True, self.flat.config)
        self.helper, self.path = self.usb.kit(), str(root / "kit.sock")
        self.door = socket.socket(socket.AF_UNIX)
        self.door.bind(self.path)
        self.door.listen(4)
        self.door.settimeout(.05)
        self.open, self.speaks = True, True
        self.servant = threading.Thread(target=self.serve)
        self.servant.start()
        self.kit = kit_.Kit(self.flat.config, self.flat.outposts, path=self.path,
                            image=image(root / "image"), router=lambda: ROUTER,
                            mono=lambda: self.flat.at + time.monotonic() - self.began)
        self.began = time.monotonic()

    def serve(self) -> None:
        """What systemd does: one helper for each knock."""
        while self.open:
            try:
                line, _ = self.door.accept()
            except TimeoutError:
                continue
            self.helper.serve(self.helper.Line(line))
            line.close()

    def until(self, step: str, limit: float = 20.0) -> kit_.Shown:
        end = time.monotonic() + limit
        while time.monotonic() < end:
            if self.speaks:
                self.kit.sensor_said({"t": "heartbeat"})
            s = self.kit.state()
            if s.step == step:
                return s
            assert s.step != "failed", s.say
            time.sleep(.02)
        raise AssertionError(f"not {step}: {s}")

    def said(self, text: str) -> None:
        end = time.monotonic() + 20
        while text not in self.kit.state().say:
            if self.speaks:
                self.kit.sensor_said({"t": "heartbeat"})
            assert time.monotonic() < end, self.kit.state()
            time.sleep(.02)

    def begin(self) -> None:
        assert self.kit.begin() == ""
        self.said(self.helper.WAITS)

    def close(self) -> None:
        self.kit.stop()
        self.open = False
        self.servant.join(20)
        self.door.close()
        self.usb.close()


@pytest.fixture
def place(tmp_path, monkeypatch):
    monkeypatch.setattr(kit_, "LATER_S", .05)
    monkeypatch.setattr(kit_, "TURN_S", .02)
    place = Place(tmp_path)
    yield place
    place.close()


NEW = Board("new", serial="5A00000002", mac=MAC.lower())


def test_from_the_plug_to_the_first_waves(place):
    kit, flat = place.kit, place.flat
    assert kit.state() == kit_.Shown("off", "") and kit.installed
    place.begin()
    s = kit.state()
    assert (s.step, s.network, s.why, s.others) == ("plug", "Example Wi-Fi", "", ())
    assert kit.begin() == kit_.BUSY and kit.write("Kitchen") == kit_.NOT_NOW
    place.usb.plug(NEW, "1-1.3")
    s = place.until("choose")
    assert (s.board, s.before) == ("ESP32-S3, 16 MB", "")
    assert kit.write("  ") == book.NO_ROOM and kit.write("Kitchen", "Nobody's") == kit_.NO_CHOICE
    assert kit.write("Kitchen") == ""
    s = place.until("carry")
    assert (s.letter, s.room, s.percent) == ("b", "Kitchen", 100)
    assert s.say == "It is ready. Pull it out, and plug it into a phone charger in this room: " \
                    "Kitchen."
    (ear,) = book.load(flat.config).ears
    assert (ear.mac, ear.network, ear.wifi) == (MAC, ROUTER, "Example Wi-Fi")
    assert device_names.load(flat.config) == {MAC.lower(): "Radar ear, Kitchen"}
    assert book.load(flat.config).sensor["usb"] == "1-1.4"

    # The board has what it needs: it is started with what stands in its memory.
    s = o.settings_of(place.usb.memory(NEW)[o.SETTINGS_AT:])
    assert s.password.decode() == SECRET and s.key == ear.key
    assert not any(SECRET.encode() in p.read_bytes()
                   for p in flat.config.root.rglob("*") if p.is_file())
    flat.to_box["b"], flat.to_ear["b"] = Way(), Way()
    flat.ears["b"] = SimEar(s.key, flat._sends("b"), rates={ROUTER: 10, LAMP: 6}, mac=MAC)
    flat.outposts.want({0: (ROUTER, True), 1: (LAMP, False)})
    flat.ears["b"].begin(flat.at)                          # it runs at once, still at the box
    flat.run(5)
    place.said("The box hears it already. It is ready. Pull it out")
    flat.ears["b"].die()
    flat.run(20)
    assert kit.state().say.startswith("It is ready.")
    flat.ears["b"].begin(flat.at)
    flat.run(10)
    s = place.until("there")
    assert s.say == "The ear in Kitchen is connected. It measures."
    assert {w.number for w in flat.outposts.take()} == {0, 1}
    kit.stop()
    assert kit.state().step == "off"


def test_one_that_starts_only_in_its_room(place):
    place.begin()
    place.usb.plug(NEW, "1-1.3")
    place.until("choose")
    place.kit.write("Office")
    place.until("carry")
    flat, key = place.flat, book.load(place.flat.config).ears[0].key
    flat.to_box["b"], flat.to_ear["b"] = Way(), Way()
    flat.ears["b"] = SimEar(key, flat._sends("b"), rates={}, mac=MAC)
    flat.run(40)
    flat.ears["b"].begin(flat.at)
    flat.run(5)
    assert place.until("there").say.startswith("The ear in Office is connected.")


def test_the_same_board_once_more_and_a_failure_that_changes_nothing(place):
    was = book.add(place.flat.config, key_of(1), "Kitchen", mac=MAC, network=ROUTER)
    place.begin()
    place.usb.plug(Board("new", serial="2", mac=MAC.lower(), mood="weak"), "1-1.3")
    assert place.until("choose").before == "Kitchen"
    place.kit.write("Office")
    end = time.monotonic() + 20
    while place.kit.state().step != "failed":
        assert time.monotonic() < end
        time.sleep(.02)
    assert place.kit.state().say == place.helper.NOT_WRITTEN
    assert book.load(place.flat.config).ears == (was,)
    assert places.places(place.flat.config)[MAC.lower()]["place"] == "Kitchen"
    place.kit.stop()
    place.usb.unplug("1-1.3")
    place.begin()
    place.usb.plug(NEW, "1-1.3")
    place.until("choose")
    place.kit.write("Office")
    assert place.until("carry").letter == "b"
    (ear,) = book.load(place.flat.config).ears
    assert ear.room == "Office" and ear.key != was.key


def test_a_new_board_that_failed_leaves_nothing(place):
    place.begin()
    place.usb.plug(Board("new", serial="2", mood="weak"), "1-1.3")
    place.until("choose")
    place.kit.write("Office")
    end = time.monotonic() + 20
    while place.kit.state().step != "failed" and time.monotonic() < end:
        time.sleep(.02)
    assert book.load(place.flat.config).ears == ()
    assert device_names.load(place.flat.config) == {}
    assert places.places(place.flat.config) == {}


def test_without_a_word_of_the_sensor_board_nothing_begins(place):
    place.speaks, place.helper.PROOF_S = False, .5
    place.kit.begin()
    place.said(place.helper.PROVES)
    place.usb.plug(NEW, "1-1.3")
    end = time.monotonic() + 20
    while place.kit.state().step != "failed" and time.monotonic() < end:
        time.sleep(.02)
    assert place.kit.state().say == place.helper.SENSOR_SILENT and place.usb.touched == []


def test_an_old_word_of_the_sensor_board_is_no_proof(place, monkeypatch):
    monkeypatch.setattr(kit_, "LATER_S", 5.0)
    place.helper.PROOF_S, place.speaks = .6, False
    place.kit.sensor_said({"t": "heartbeat"})
    place.kit.begin()
    place.said(place.helper.PROVES)
    place.kit.sensor_said({"t": "heartbeat"})              # too soon: it may have waited in line
    place.said(place.helper.SENSOR_SILENT)


def test_with_the_sensor_board_switched_off(place):
    set_esp_bridge_override(False, place.flat.config)
    place.speaks = False
    place.begin()
    place.usb.plug(NEW, "1-1.3")
    place.until("choose")


def test_another_wifi_than_that_of_the_box(place):
    place.usb.wifis["u2"] = Wifi("Example 2.4", password="another one")
    place.usb.sight = [("Example Wi-Fi", 5180), ("Example 2.4", 2412)]
    place.begin()
    place.usb.plug(NEW, "1-1.3")
    s = place.until("choose")
    assert "2.4 GHz" in s.why and s.others == (("Example 2.4", ""),)
    assert place.kit.write("Kitchen") == kit_.NO_CHOICE
    assert place.kit.write("Kitchen", "Example 2.4") == ""
    place.until("carry")
    assert book.load(place.flat.config).ears[0].wifi == "Example 2.4"
    assert o.settings_of(place.usb.memory(NEW)[o.SETTINGS_AT:]).name == b"Example 2.4"


def test_stop_ends_it_in_every_step(place):
    for plugged in (False, True):
        place.begin()
        if plugged:
            place.usb.plug(NEW, "1-1.3")
            place.until("choose")
        place.kit.stop()
        place.until("off")
        assert book.load(place.flat.config).ears == ()


def test_the_helper_is_not_installed_or_dies(place, monkeypatch):
    other = kit_.Kit(place.flat.config, place.flat.outposts, path=place.path + ".not")
    assert not other.installed and other.begin() == kit_.NOT_INSTALLED
    monkeypatch.setattr(place.helper, "serve", lambda line: None)
    place.kit.begin()
    end = time.monotonic() + 20
    while place.kit.state().step != "failed" and time.monotonic() < end:
        time.sleep(.02)
    assert place.kit.state().say == kit_.BROKE_OFF


def test_eight_ears_are_enough(place):
    for n in range(8):
        book.add(place.flat.config, key_of(n), "Hall", mac=f"02:00:00:00:0C:0{n}", network=ROUTER)
    assert place.kit.begin() == book.FULL


# --- the files ------------------------------------------------------------------------------------
def test_the_program_is_compared_with_its_check_sums(tmp_path):
    folder = image(tmp_path / "a", 7)
    ready = kit_.program(folder)
    assert ready.version == kit_.version(folder) == 7 and ready.image == FILES["ear.bin"][1]
    said = json.loads((folder / "ear.json").read_text())
    for f in said["files"]:                                # as others may write it
        f["offset"] = hex(f.pop("at"))
    (folder / "ear.json").write_text(json.dumps(said))
    assert kit_.program(folder) == ready
    (folder / "ear.bin").write_bytes(b"x" + ready.image[1:])
    with pytest.raises(book.NotDone, match="damaged"):
        kit_.program(folder)
    with pytest.raises(book.NotDone, match="not on the box"):
        kit_.program(tmp_path)
    for raw in ("", "[]", '{"version": 1}', '{"version": 0, "files": []}', '{"files": [5]}'):
        (folder / "ear.json").write_text(raw)
        with pytest.raises(book.NotDone):
            kit_.program(folder)
    assert kit_.version(folder) == 0


def test_the_real_program_when_it_is_there():
    if not (kit_.IMAGE / "ear.json").exists():
        pytest.skip("the finished program is not in this tree yet")
    ready = kit_.program()
    assert ready.version >= 1 and len(ready.image) < 1_200_000
    for at in (0x0, 0x10000):
        assert ready.files[at][:1] == b"\xe9" and ready.files[at][12:14] == b"\x09\0"
    from tests.radio.simusb import load
    for at, data in ready.files.items():
        assert 0 < len(data) <= load().PLACES[at]


# --- the place, and new programs ------------------------------------------------------------------
def test_a_good_place(tmp_path):
    flat = Flat(tmp_path, {"b": "Kitchen"})
    flat.outposts.want({0: (ROUTER, True), 1: (LAMP, False)})
    flat.run(30)
    assert kit_.judged(flat.ear(), [0, 1])[2] == ""        # too early
    flat.run(60)
    assert kit_.judged(flat.ear(), [0, 1]) == (
        2, 2, "It hears 2 of 2 devices that keep their place often enough. The place is good.")
    well, many, say = kit_.judged(flat.ear(), [1, 5, 6, 7])
    assert (well, many) == (1, 4) and "Try another place" in say
    assert kit_.judged(flat.ear(), []) == (0, 0, "")


@pytest.fixture
def two(tmp_path):
    flat = Flat(tmp_path, {"b": "Kitchen", "c": "Office"})
    flat.outposts.want({1: (LAMP, False)})
    files = {**FILES, "ear.bin": (0x10000, IMAGE)}
    ups = kit_.Updates(flat.outposts, mono=lambda: flat.at, image=image(tmp_path / "i", 2, files))
    return flat, ups


def test_one_ear_after_the_other_gets_the_new_program(two):
    flat, ups = two
    flat.run(20)
    assert ups.turn(False) == ""
    log = []
    for _ in range(500):
        letter = ups.turn(True)
        if letter:
            log.append((letter, flat.at))
        assert sum(e.state == "updates" for e in flat.outposts.ears()) <= 1
        flat.run(1, step=.1)
    assert [x[0] for x in log] == ["b", "c"] and log[1][1] - log[0][1] >= kit_.BETWEEN_S
    assert [e.program for e in flat.outposts.ears()] == [2, 2]


def test_a_program_that_fails_on_one_is_not_given_to_the_others(two):
    flat, ups = two
    flat.ears["b"].good = False
    flat.run(20)
    given = []
    for _ in range(700):
        given += [x for x in [ups.turn(True)] if x]
        flat.run(1, step=.1)
    assert given == ["b"] and [e.program for e in flat.outposts.ears()] == [1, 1]
    assert [e.state for e in flat.outposts.ears()] == ["on", "on"]


def test_no_newer_program_no_reading(two, monkeypatch):
    flat, ups = two
    flat.run(20)
    for e in flat.ears.values():
        e.program = 3                                      # newer than the tree: left alone
    flat.run(6)
    monkeypatch.setattr(kit_, "program", lambda *_: pytest.fail("it was read"))
    assert ups.turn(True) == ""
    os.remove(ups._image / "ear.json")
    flat.at += 100
    flat.run(6)
    assert ups.turn(True) == ""
