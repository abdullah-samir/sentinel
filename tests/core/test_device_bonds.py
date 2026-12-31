# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Several entries that are one device: put together, taken apart, never asked again, and nothing is lost."""
import json
import random

import pytest

from core import device_bonds as bonds, device_names
from core.config import Config
from core.device_bonds import BOX, Bonds, change, load
from core.radio import places

CABLE, LOW, HIGH, SECOND = ("00:00:5e:00:53:01", "02:00:00:77:10:20", "02:00:00:77:10:21", "02:00:00:9a:44:08")


@pytest.fixture
def config(tmp_path):
    return Config(root=tmp_path)


def test_bound_they_have_one_lead_and_it_is_the_one_that_the_scans_know(config):
    b = change(config, Bonds.bind, [LOW, HIGH.upper(), CABLE], at=5.0, scanned=[CABLE])
    assert b.of(HIGH) == (CABLE, LOW, HIGH) and b.lead(LOW) == b.lead(CABLE) == CABLE
    assert load(config) == b and b.lead(SECOND) == SECOND and b.of(SECOND) == (SECOND,)
    assert json.loads(bonds.path(config).read_text())["one"] == [{"of": [CABLE, LOW, HIGH], "by": "you", "at": 5.0}]


def test_the_name_and_the_place_are_those_of_the_first_that_has_one_and_come_back_afterwards(config):
    device_names.save(config, CABLE, "Hall router")
    places.set_place(config, SECOND, "Kitchen", 1.0)
    b = change(config, Bonds.bind, [CABLE, LOW, SECOND])
    names, rooms = device_names.load(config), {k: v["place"] for k, v in places.places(config).items()}
    assert b.first(names, LOW) == "Hall router" and b.first(rooms, LOW) == "Kitchen"
    device_names.save(config, b.lead(LOW), "Router")               # a new name is written at the lead
    places.set_place(config, b.lead(LOW), "Hall", 2.0)
    b, names = change(config, Bonds.take_apart, [SECOND]), device_names.load(config)
    rooms = {k: v["place"] for k, v in places.places(config).items()}
    assert b.first(names, LOW) == "Router" and b.first(names, SECOND) is None
    assert b.first(rooms, SECOND) == "Kitchen", "what it had before is there again"
    assert b.first(rooms, LOW) == "Hall"


def test_two_places_that_differ_are_noticed_before_somebody_binds():
    assert Bonds().differ({CABLE: "Hall", LOW: "Hall", SECOND: "Kitchen"}, [CABLE, LOW, SECOND]) == ["Hall", "Kitchen"]


def test_taken_apart_the_box_never_puts_them_together_again_but_the_owner_can(config):
    change(config, Bonds.bind, [LOW, HIGH, SECOND], BOX)
    b = change(config, Bonds.take_apart, [SECOND])
    assert b.of(LOW) == (LOW, HIGH) and not b.may([LOW, SECOND]) and not b.may([HIGH, SECOND]) and b.may([LOW, HIGH])
    b = change(config, Bonds.bind, [LOW, SECOND])
    assert b.of(SECOND) == (LOW, HIGH, SECOND) and b.may([HIGH, SECOND]), "the owner has changed their mind"
    b = change(config, Bonds.take_apart, [LOW, HIGH, SECOND])
    assert b.one == () and not b.may([LOW, HIGH])


def test_no_is_remembered_and_breaks_no_bond(config):
    change(config, Bonds.bind, [CABLE, LOW])
    b = change(config, Bonds.never, [CABLE, LOW, SECOND])
    assert b.of(LOW) == (CABLE, LOW) and b.may([CABLE, LOW]) and not b.may([LOW, SECOND])
    assert not load(config).may([CABLE, SECOND])


def test_the_lead_leaves_and_the_next_one_leads(config):
    change(config, Bonds.bind, [CABLE, LOW, HIGH])
    assert change(config, Bonds.take_apart, [CABLE]).lead(HIGH) == LOW


def test_a_device_whose_key_changes_keeps_its_bond(config):
    change(config, Bonds.bind, ["192.0.2.1", LOW])
    change(config, Bonds.never, ["192.0.2.1", SECOND])
    b = bonds.move(config, {"192.0.2.1": CABLE.upper()})
    assert b.of(LOW) == (CABLE, LOW) and not b.may([CABLE, SECOND]) and load(config) == b
    assert bonds.move(config, {CABLE: LOW}).one == (), "it was the same one: nothing is left to bind"


def test_what_makes_no_sense_is_refused_with_a_sentence(config):
    for keys in ([], [LOW], [LOW, LOW.upper()], [None, LOW]):
        with pytest.raises(ValueError, match="at least two"):
            change(config, Bonds.bind, keys)
    with pytest.raises(ValueError, match="box itself"):
        change(config, Bonds.bind, [LOW, "self"])
    assert not bonds.path(config).exists()


@pytest.mark.parametrize("raw", [b"", b"[]", b"{", b'{"v":1,"one":7,"not":{}}', b'{"v":1,"one":[{"of":["a"]},3,{"of":[1,2]}],"not":[["a"],7]}'])
def test_a_damaged_file_is_as_if_nothing_were_bound(config, raw):
    bonds.path(config).parent.mkdir(parents=True)
    bonds.path(config).write_bytes(raw)
    assert load(config) == Bonds()


def test_a_file_that_cannot_be_read_is_kept_with_every_no_of_the_owner(config):
    """Else the first bond that the box makes by itself would cost all of them."""
    assert bonds.readable(config)
    change(config, Bonds.bind, [LOW, HIGH])
    change(config, Bonds.never, [CABLE, SECOND])
    whole = bonds.path(config).read_text()
    bonds.path(config).write_text(whole[:-4])
    assert not bonds.readable(config) and load(config) == Bonds()
    change(config, Bonds.bind, [CABLE, LOW], BOX)
    assert bonds.path(config).with_name("device_bonds.damaged").read_text() == whole[:-4] and bonds.readable(config)


def test_whatever_somebody_does_everybody_is_in_one_bond_at_most():
    r, keys = random.Random(3), [f"02:00:00:00:00:{i:02x}" for i in range(9)]
    b = Bonds()
    for _ in range(3000):
        some = r.sample(keys, r.randint(2, 4))
        what = r.choice(["bind", "apart", "never", "move"])
        b = b.bind(some) if what == "bind" else b.take_apart(some[:r.randint(1, 4)]) if what == "apart" else \
            b.never(some) if what == "never" else b.follow({some[0]: some[1]})
        members = [k for x in b.one for k in x.of]
        assert len(members) == len(set(members)) and all(len(x.of) > 1 for x in b.one)
        assert bonds.read(json.loads(json.dumps(b.written()))) == b
        for x in b.one:
            assert all(b.lead(k) == x.of[0] for k in x.of)
