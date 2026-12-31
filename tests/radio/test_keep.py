# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What cannot be read is never written over: one function for every file that has to last."""
import json
import types

import pytest

from core.radio import files
from core.radio.motion_place import PLACE
from tests.radio.helpers import Lab


@pytest.fixture
def config(tmp_path):
    return types.SimpleNamespace(root=tmp_path)


def beside(path):
    return sorted(p.name for p in path.parent.iterdir())


@pytest.mark.parametrize("there", [
    '{"v": 1, "rooms": [{"id": "r0', "", "[1, 2]", '"a word"', '{"v": 2, "rooms": []}', "\x00" * 50,
    '{"v": 1, "long": "' + "x" * files.READ_MAX + '"}'],
    ids=["cut off", "empty", "a list", "a word", "a later program", "zeros", "too big"])
def test_a_file_that_cannot_be_read_is_put_aside_before_the_first_write(config, there, caplog):
    path = files.folder(config) / "rooms.json"
    path.parent.mkdir(parents=True)
    path.write_text(there)
    assert files.unread(config) == []
    files.keep(path, {"v": 1, "rooms": []})
    files.keep(path, {"v": 1, "rooms": [1]})                       # this one is ours
    assert json.loads(path.read_text()) == {"v": 1, "rooms": [1]}
    assert path.with_name("rooms.damaged").read_text() == there and len(beside(path)) == 2
    assert files.unread(config) == ["rooms"] and "it is kept as rooms.damaged" in caplog.text
    assert files.unread(types.SimpleNamespace(root=config.root / "another")) == []


def test_what_can_be_read_is_simply_replaced(config):
    path = files.folder(config) / "motion-more.json"
    files.keep(path, {"v": 1})
    path.write_text('{"at": 5}')                                   # an earlier program did not write a `v`
    files.keep(path, {"v": 1, "nets": {}})
    assert beside(path) == ["motion-more.json"] and files.unread(config) == []


def test_every_damaged_file_stays(config, monkeypatch):
    path = files.folder(config) / "places.json"
    path.parent.mkdir(parents=True)
    monkeypatch.setattr(files.time, "strftime", lambda how: "2026-12-31")
    for n in range(4):
        path.write_text(f"damaged {n}")
        files.keep(path, {})
    kept = {p.name: p.read_text() for p in path.parent.iterdir() if p != path}
    assert kept == {"places.damaged": "damaged 0", "places.damaged-2026-12-31": "damaged 1",
                    "places.damaged-2026-12-31-2": "damaged 2", "places.damaged-2026-12-31-3": "damaged 3"}


def test_the_file_is_looked_at_once_and_not_at_every_write(config, monkeypatch):
    path, read = files.folder(config) / "walk.json", []
    files.write_json(path, {"looks": 1}, durable=True)
    real = files.read_json
    monkeypatch.setattr(files, "read_json", lambda p, *a, **k: read.append(p) or real(p, *a, **k))
    for n in range(3):
        files.keep(path, {"looks": n})
    assert read == [path]
    path.write_text("somebody else was here")
    files.keep(path, {"looks": 9})
    assert len(read) == 2 and path.with_name("walk.damaged").exists()


def test_when_it_cannot_be_put_aside_nothing_is_written(config, monkeypatch):
    path = files.folder(config) / "rooms.json"
    path.parent.mkdir(parents=True)
    path.write_text("damaged")
    monkeypatch.setattr(files.os, "replace", lambda *a: (_ for _ in ()).throw(OSError(30, "read-only")))
    with pytest.raises(OSError):
        files.keep(path, {})
    assert path.read_text() == "damaged" and beside(path) == ["rooms.json"]


def test_the_engine_lends_the_same_to_every_part(tmp_path):
    lab = Lab(tmp_path)
    path = files.folder(lab.config) / f"{PLACE}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('{"nets": {"02:00:00:00:00:01": {"ke')
    box = lab.engine.parts["motion"].box
    assert box.load(PLACE) is None and box.store(PLACE, {"nets": {}})
    assert path.with_name(f"{PLACE}.damaged").exists() and box.load(PLACE) == {"nets": {}}
