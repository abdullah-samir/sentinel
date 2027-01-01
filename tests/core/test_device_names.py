"""Names the owner gives to devices."""
import json
import threading

import pytest

from core import device_names as names
from core.device_match import SELF, Sighting, assign, clean_mac


class Cfg:
    def __init__(self, root):
        self.root = root


def test_save_load_and_take_away(tmp_path):
    cfg = Cfg(tmp_path)
    assert names.load(cfg) == {}
    assert names.save(cfg, "00:00:5E:00:53:01", "  Sam\u2019s\n phone\x07 ") == "Sam\u2019s phone"
    names.save(cfg, "192.0.2.7", "x" * 99)
    assert names.load(cfg) == {"00:00:5e:00:53:01": "Sam\u2019s phone",
                               "192.0.2.7": "x" * names.MAX_LENGTH}
    assert names.save(cfg, "00:00:5e:00:53:01", "   ") == ""
    assert list(names.load(cfg)) == ["192.0.2.7"]
    assert [p.name for p in names.path(cfg).parent.iterdir()] == ["device_names.json"]


@pytest.mark.parametrize("text", ["", "{", "[1]", "null", '{"a": 5, "b": ["x"], "c": " "}'])
def test_a_damaged_file_means_no_names(tmp_path, text):
    cfg = Cfg(tmp_path)
    names.path(cfg).parent.mkdir(parents=True)
    names.path(cfg).write_text(text)
    assert names.load(cfg) == {}
    names.save(cfg, "192.0.2.7", "Lamp")
    assert names.load(cfg) == {"192.0.2.7": "Lamp"}


def test_limits(tmp_path, monkeypatch):
    cfg = Cfg(tmp_path)
    for key in ("", "  ", "k" * 201):
        with pytest.raises(ValueError):
            names.save(cfg, key, "Lamp")
    monkeypatch.setattr(names, "_MAX_NAMES", 2)
    names.save(cfg, "a", "1"), names.save(cfg, "b", "2")
    with pytest.raises(ValueError):
        names.save(cfg, "c", "3")
    names.save(cfg, "b", "renamed")                       # changing one is always possible
    assert names.load(cfg) == {"a": "1", "b": "renamed"}


def test_a_failed_write_keeps_the_old_names(tmp_path, monkeypatch):
    cfg = Cfg(tmp_path)
    names.save(cfg, "a", "old")
    monkeypatch.setattr(names.files.os, "replace", lambda *a: (_ for _ in ()).throw(OSError("full")))
    with pytest.raises(OSError):
        names.save(cfg, "a", "new")
    assert names.load(cfg) == {"a": "old"}
    assert [p.name for p in names.path(cfg).parent.iterdir()] == ["device_names.json"]


def test_a_list_that_cannot_be_read_is_kept_beside_the_new_one(tmp_path):
    """Cut off in the middle of a name: before, the next name that somebody gave cost all the others."""
    cfg = Cfg(tmp_path)
    names.save(cfg, "a", "Lamp"), names.save(cfg, "b", "Printer")
    whole = names.path(cfg).read_text()
    names.path(cfg).write_text(whole[:-9])
    assert names.load(cfg) == {}
    names.save(cfg, "c", "Clock")
    assert names.load(cfg) == {"c": "Clock"}
    assert names.path(cfg).with_name("device_names.damaged").read_text() == whole[:-9]


def test_two_people_naming_at_once_lose_nothing(tmp_path):
    cfg = Cfg(tmp_path)
    crew = [threading.Thread(target=names.save, args=(cfg, f"dev{i}", f"n{i}")) for i in range(24)]
    [t.start() for t in crew], [t.join() for t in crew]
    assert json.loads(names.path(cfg).read_text()) == {f"dev{i}": f"n{i}" for i in range(24)}


def test_a_name_moves_with_its_device(tmp_path, monkeypatch):
    cfg = Cfg(tmp_path)
    names.save(cfg, "192.0.2.7", "Lamp"), names.save(cfg, "192.0.2.8", "Old name")
    names.save(cfg, "00:00:5e:00:53:08", "Printer"), names.save(cfg, "192.0.2.9", "Clock")
    now = {"00:00:5e:00:53:07": "Lamp", "00:00:5e:00:53:08": "Printer", "192.0.2.9": "Clock"}
    moves = {"192.0.2.7": "00:00:5E:00:53:07", "192.0.2.8": "00:00:5e:00:53:08"}
    assert names.follow(names.load(cfg), moves) == now            # the name of the MAC counts
    assert "192.0.2.7" in names.load(cfg)
    with monkeypatch.context() as m:                               # a full disk loses nothing
        m.setattr(names.files.os, "replace", lambda *a: (_ for _ in ()).throw(OSError("full")))
        assert names.move(cfg, moves) == now
    assert "192.0.2.7" in names.load(cfg)
    assert names.move(cfg, moves) == now == names.load(cfg)
    written = names.path(cfg).stat().st_mtime_ns
    assert names.move(cfg, moves) == now and names.path(cfg).stat().st_mtime_ns == written


def test_the_key_of_a_device_within_one_scan():
    """Its MAC, else its address: when the scan saw no MAC, or one that a repeater puts on
    everything behind it. The inventory, which goes by all scans, says the same of one."""
    behind = "00-00-5e-00-53-09"
    hosts = {"192.0.2.1": {"mac": "00:00:5E:00:53:01"}, "192.0.2.2": {"mac": ""}, "192.0.2.3": {},
             **{f"192.0.2.{n}": {"mac": behind} for n in (7, 8, 9)}}
    shared = names.shared_in(hosts)
    keys = {ip: names.key_of(ip, a, shared=shared) for ip, a in hosts.items()}
    assert shared == {"00:00:5e:00:53:09"}
    assert keys == {"192.0.2.1": "00:00:5e:00:53:01", **{ip: ip for ip in list(hosts)[1:]}}
    assert list(keys.values()) == assign(
        [Sighting(0, 0.0, ip, clean_mac(a.get("mac")), asset=a) for ip, a in hosts.items()])
    assert names.key_of("192.0.2.1", hosts["192.0.2.1"], own=True) == SELF
    assert names.key_of("2001:DB8::0:1", {"mac": 7}) == "2001:db8::1"
