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


def test_two_bonds_of_one_device_become_one_when_its_address_is_known(config):
    """First only its network address was there, and somebody had put that together with something else."""
    change(config, Bonds.bind, ["192.0.2.1", LOW], BOX)
    change(config, Bonds.bind, [CABLE, HIGH], at=7.0)
    b = bonds.move(config, {"192.0.2.1": CABLE})
    assert b.of(HIGH) == b.of(LOW) and set(b.of(LOW)) == {CABLE, LOW, HIGH} and len(b.one) == 1
    assert (b.one[0].by, b.one[0].at) == (bonds.YOU, 7.0), "what a person has said counts more"


def test_the_one_that_has_led_goes_on_when_two_of_them_are_in_the_scans():
    b = Bonds().bind([CABLE, LOW]).bind([SECOND, LOW], scanned=[SECOND, CABLE])
    assert b.of(SECOND)[0] == CABLE


def test_one_order_is_taken_back_and_nothing_else(config):
    before, after = bonds.step(config, Bonds.bind, [CABLE, LOW], at=1800000023.99998)
    change(config, Bonds.bind, [HIGH, SECOND], BOX)
    change(config, Bonds.never, [CABLE, SECOND])
    b = change(config, Bonds.undone, before, after)
    assert b.of(CABLE) == (CABLE,) and b.of(HIGH) == (HIGH, SECOND) and not b.may([CABLE, SECOND])
    with pytest.raises(ValueError, match="somewhere else"):
        change(config, Bonds.undone, before, after)        # it is not there any more


def test_taking_apart_and_a_no_can_be_taken_back(config):
    change(config, Bonds.bind, [CABLE, LOW, HIGH], BOX, 3.0)
    was = load(config)
    for how, keys in ((Bonds.take_apart, [HIGH]), (Bonds.take_apart, [CABLE, LOW, HIGH]), (Bonds.never, [LOW, SECOND])):
        before, after = bonds.step(config, how, keys)
        assert before == was != after
        assert change(config, Bonds.undone, before, after) == was and load(config) == was


def test_an_order_is_not_taken_back_when_somebody_has_gone_on_with_these():
    before = Bonds()
    after = before.bind([CABLE, LOW])
    now = after.bind([LOW, HIGH])
    with pytest.raises(ValueError, match="somewhere else"):
        now.undone(before, after)


def test_the_box_takes_back_its_own_bond_without_a_no(config):
    b = change(config, Bonds.bind, [CABLE, LOW], BOX)
    b = change(config, Bonds.loosen, b.one[0])
    assert b.one == () and b.may([CABLE, LOW])


def test_somebody_who_knows_that_they_look_like_two_is_not_told_again(config):
    b = change(config, Bonds.bind, [LOW, SECOND])
    b = change(config, Bonds.known_as_two, b.one[0])
    assert b.one[0].sure and load(config) == b
    assert change(config, Bonds.bind, [LOW, HIGH]).one[0].sure, "also when one more joins them"
    assert change(config, Bonds.bind, [CABLE, "02:00:00:00:00:77"], sure=True).one[-1].sure


def test_a_list_that_was_put_aside_is_remembered(config):
    assert not bonds.put_aside(config)
    bonds.path(config).parent.mkdir(parents=True)
    bonds.path(config).write_text("{")
    assert not bonds.put_aside(config) and not bonds.readable(config)
    change(config, Bonds.bind, [CABLE, LOW])
    assert bonds.put_aside(config) and bonds.readable(config)
