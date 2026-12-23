# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Which physical adapter is meant: permanent MAC -> present name. A fake /sys tree."""
from __future__ import annotations

from core import provisioning_iface as I

A, B, C = "02:00:00:00:00:0a", "02:00:00:00:00:0b", "02:00:00:00:00:0c"


def _nic(root, name, *, mac, phy=None, assign="0", kind="1", usb="", driver="drv", wifi=True):
    port = root / "devices" / (usb or "soc") / name
    port.mkdir(parents=True)
    if usb:
        (port.parent / "idVendor").write_text("0000\n")
    (root / "drivers" / driver).mkdir(parents=True, exist_ok=True)
    (port / "driver").symlink_to(root / "drivers" / driver)
    d = root / "net" / name
    d.mkdir(parents=True)
    (d / "device").symlink_to(port)
    (d / "address").write_text(mac + "\n")
    (d / "addr_assign_type").write_text(assign + "\n")
    (d / "type").write_text(kind + "\n")
    if wifi:
        (d / "phy80211").mkdir()
        if phy:
            (d / "phy80211" / "macaddress").write_text(phy + "\n")
    return root / "net"


def test_adapters_are_read_from_sysfs(tmp_path):
    _nic(tmp_path, "eth0", mac=C, wifi=False)
    _nic(tmp_path, "wlan0", mac=A, phy=A, driver="onboardfmac")
    net = _nic(tmp_path, "wlan1", mac="02:ff:ff:ff:ff:01", phy=B, assign="3", usb="1-1.3",
               driver="dongle")
    got = I.wifi_adapters(net)
    assert set(got) == {"wlan0", "wlan1"}
    # a randomised address is not the adapter's identity
    assert got["wlan1"] == {"mac": B, "driver": "dongle", "usb": True, "path": "1-1.3"}
    assert got["wlan0"]["usb"] is False and got["wlan0"]["driver"] == "onboardfmac"


def test_no_identity_is_better_than_a_wrong_one(tmp_path):
    _nic(tmp_path, "wlan0", mac=A, assign="0")            # burnt in: fine without a phy file
    net = _nic(tmp_path, "wlan1", mac=B, assign="3")      # set by software: means nothing
    got = I.wifi_adapters(net)
    assert got["wlan0"]["mac"] == A and got["wlan1"]["mac"] == ""
    assert I.norm_mac("00:00:00:00:00:00") == "" and I.norm_mac("junk") == ""


def test_monitor_interface_is_not_offered(tmp_path):
    net = _nic(tmp_path, "wlan1mon", mac=B, phy=B, kind="803")
    assert I.wifi_adapters(net) == {}


def test_missing_sysfs_is_harmless(tmp_path):
    assert I.wifi_adapters(tmp_path / "nope") == {}


def test_resolve_follows_the_mac():
    now = {"wlan0": {"mac": B}, "wlan1": {"mac": A}}
    assert I.resolve("wlan1", B, now) == "wlan0"          # the names were swapped
    assert I.resolve("wlan1", B.upper(), now) == "wlan0"
    assert I.resolve("wlan1", C, now) == ""               # unplugged: NOT wlan1
    assert I.resolve("wlan1", "", now) == "wlan1"         # saved before MACs were stored


def test_resolve_does_not_guess_between_twins():
    twins = {"wlan1": {"mac": A}, "wlan2": {"mac": A}}
    assert I.resolve("wlan2", A, twins) == "wlan2"
    assert I.resolve("wlan0", A, twins) == ""
