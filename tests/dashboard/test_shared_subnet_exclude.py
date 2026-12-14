"""Regression: a hotspot must not clash with its OWN NM profile.

Once the management hotspot has been provisioned, NetworkManager keeps a shared
``sentinel-mgmt-ap`` connection on 10.42.1.1/24. The clash scan used to include
that profile, so re-enabling the hotspot at the same subnet failed against itself
("clashes with an existing network") and the master switch never stuck. Each save
route now excludes its own profile by name.
"""
from __future__ import annotations

from dashboard import provisioning_discovery as PD


# A fake `nmcli -g/-f` that models two connections: a normal Wi-Fi uplink and the
# hotspot's own shared profile.
_CONNS = {
    "SamirNet2.4G": {"ipv4.method": "auto", "ipv4.addresses": ""},
    "sentinel-mgmt-ap": {"ipv4.method": "shared", "ipv4.addresses": "10.42.1.1/24"},
}


def _fake_nmcli(args, timeout=5.0):
    if args[:4] == ["-f", "NAME", "connection", "show"]:
        return list(_CONNS.keys())
    if args[:3] == ["-g", "ipv4.method", "connection"]:
        return [_CONNS.get(args[-1], {}).get("ipv4.method", "")]
    if args[:3] == ["-g", "ipv4.addresses", "connection"]:
        return [_CONNS.get(args[-1], {}).get("ipv4.addresses", "")]
    return []


def test_own_profile_counts_as_clash_without_exclude(monkeypatch):
    monkeypatch.setattr(PD, "_nmcli", _fake_nmcli)
    # No exclusion -> the hotspot's own subnet is reported (the old, buggy behavior
    # that made the subnet clash with itself).
    assert PD.existing_shared_subnets() == ["10.42.1.1/24"]


def test_excluding_own_profile_clears_self_clash(monkeypatch):
    monkeypatch.setattr(PD, "_nmcli", _fake_nmcli)
    # Excluding our own profile removes the self-clash entirely.
    assert PD.existing_shared_subnets(exclude_names=["sentinel-mgmt-ap"]) == []


def test_exclude_keeps_other_shared_networks(monkeypatch):
    # A DIFFERENT shared network must still be reported so cross-AP clashes are caught.
    conns = dict(_CONNS)
    conns["some-other-ap"] = {"ipv4.method": "shared", "ipv4.addresses": "10.42.9.1/24"}

    def fake(args, timeout=5.0):
        if args[:4] == ["-f", "NAME", "connection", "show"]:
            return list(conns.keys())
        if args[:3] == ["-g", "ipv4.method", "connection"]:
            return [conns.get(args[-1], {}).get("ipv4.method", "")]
        if args[:3] == ["-g", "ipv4.addresses", "connection"]:
            return [conns.get(args[-1], {}).get("ipv4.addresses", "")]
        return []

    monkeypatch.setattr(PD, "_nmcli", fake)
    got = PD.existing_shared_subnets(exclude_names=["sentinel-mgmt-ap"])
    assert got == ["10.42.9.1/24"]


def test_settings_discovery_forwards_exclude(monkeypatch):
    monkeypatch.setattr(PD, "_nmcli", _fake_nmcli)
    monkeypatch.setattr(PD, "ap_capable_interfaces", lambda config=None: {})
    _, shared = PD.settings_discovery(exclude_names=["sentinel-mgmt-ap"])
    assert shared == []
