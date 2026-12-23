"""core/vantage.py — which host of a scan is the appliance itself."""
from __future__ import annotations

from core.vantage import appliance_addresses, is_loopback, own_addresses, recorded


def host(ip, mac="", **kw):
    return {"ip": ip, "mac": mac, "kind": "host", **kw}


def lan(*extra, n=4):
    """A run with n neighbours whose MAC is known, plus `extra`."""
    return {"target": "192.0.2.0/24", "assets": [
        *(host(f"192.0.2.{i}", f"00:00:5e:00:53:{i:02x}", open_ports=[80]) for i in range(1, n + 1)),
        *extra]}


def test_the_only_scanned_host_without_a_mac_is_the_appliance():
    run = lan(host("192.0.2.99", open_ports=[22, 80]))
    assert appliance_addresses([run]) == [{"192.0.2.99"}]


def test_each_run_has_its_own_answer():
    first = lan(host("192.0.2.99", open_ports=[22]))
    later = lan(host("192.0.2.80", device_type="Computer"))
    assert appliance_addresses([later, first]) == [{"192.0.2.80"}, {"192.0.2.99"}]


def test_what_the_run_recorded_wins():
    run = lan(host("192.0.2.99", open_ports=[22]))
    run["stats"] = {"network": {"scanner_ips": ["192.0.2.7", ""]}}
    assert recorded(run) == {"192.0.2.7"} and appliance_addresses([run]) == [{"192.0.2.7"}]


def test_an_overheard_host_is_not_the_appliance():
    # Sensors that only listen never record a MAC, so its absence says nothing.
    heard = host("192.0.2.50", open_ports=[443], extra={"observed_by": "zeek"})
    assert appliance_addresses([lan(heard)]) == [set()]
    both = dict(heard, device_type="Computer / general-purpose host")       # scanned as well
    assert appliance_addresses([lan(both)]) == [{"192.0.2.50"}]


def test_no_answer_without_enough_neighbours():
    # An unprivileged scan, or one through a router, sees no MAC at all.
    assert appliance_addresses([lan(host("192.0.2.99", open_ports=[22]), n=2)]) == [set()]
    routed = {"target": "198.51.100.0/24", "assets": [host("198.51.100.9", open_ports=[22])]}
    assert appliance_addresses([routed]) == [set()]


def test_two_possible_hosts_are_settled_by_what_is_known_elsewhere():
    two = lan(host("192.0.2.99", open_ports=[22]), host("192.0.2.70", open_ports=[53]))
    assert appliance_addresses([two]) == [set()]                       # unclear: nobody
    assert appliance_addresses([two], ["192.0.2.99"]) == [{"192.0.2.99"}]
    clear = lan(host("192.0.2.70", open_ports=[53]))
    assert appliance_addresses([two, clear]) == [{"192.0.2.70"}, {"192.0.2.70"}]


def test_one_run_answers_from_its_record_then_from_its_hosts_then_from_today():
    mine, today = host("192.0.2.99", open_ports=[22]), ["192.0.2.50", ""]
    said = {**lan(mine), "stats": {"network": {"scanner_ips": ["192.0.2.7"]}}}
    assert own_addresses(said, today) == ({"192.0.2.7"}, True)
    assert own_addresses(lan(mine), today) == ({"192.0.2.99"}, False)
    unclear = lan(mine, n=2)
    assert own_addresses(unclear) == (set(), False)
    assert own_addresses(unclear, today) == ({"192.0.2.50"}, False)


def test_an_address_that_another_device_had_is_not_the_appliances():
    theirs = lan(host("192.0.2.99", "00:00:5e:00:53:99", open_ports=[22]), n=2)
    assert own_addresses(theirs, ["192.0.2.99", "198.51.100.4"]) == ({"198.51.100.4"}, False)
    away = lan(host("192.0.2.99", "00:00:5e:00:53:99", alive=False), n=2)     # did not answer
    assert own_addresses(away, ["192.0.2.99"]) == ({"192.0.2.99"}, False)
    for odd in ({}, {"assets": None}, {"assets": [None, 5, {"ip": None, "mac": 7}]}):
        assert own_addresses(odd, ["192.0.2.99"]) == ({"192.0.2.99"}, False)


def test_odd_runs_do_no_harm():
    good = lan(host("192.0.2.99", open_ports=[22]))
    odd = [{}, {"assets": None}, {"assets": [None, 5, {"ip": None}]}, {"stats": {"network": 3}},
           {"stats": {"network": {"scanner_ips": 7}}}]
    assert appliance_addresses([*odd, good]) == [set()] * len(odd) + [{"192.0.2.99"}]
    assert is_loopback("127.0.0.1") and is_loopback("::1")
    assert not is_loopback("192.0.2.1") and not is_loopback(None)
