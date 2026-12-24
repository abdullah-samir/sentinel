"""This appliance's own addresses and its router, from the kernel's files."""
from __future__ import annotations

from core.this_device import own_macs, router

ROUTE = """Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
wlan0\t00000000\t0100000A\t0003\t0\t0\t600\t00000000\t0\t0\t0
eth0\t00000000\t0101000A\t0003\t0\t0\t100\t00000000\t0\t0\t0
eth0\t0001000A\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0
"""
ARP = """IP address       HW type     Flags       HW address            Mask     Device
10.0.0.1         0x1         0x2         02:00:00:00:00:05     *        wlan0
10.0.1.1         0x1         0x2         {mac}     *        eth0
"""


def _proc(tmp_path, route=ROUTE, mac="02:00:00:00:00:0a"):
    (tmp_path / "route").write_text(route)
    (tmp_path / "arp").write_text(ARP.format(mac=mac))
    return tmp_path


def test_the_preferred_router(tmp_path):
    assert router(_proc(tmp_path)) == ("10.0.1.1", "02:00:00:00:00:0A")


def test_no_router_known(tmp_path):
    assert router(tmp_path / "missing") == ("", "")
    assert router(_proc(tmp_path, mac="00:00:00:00:00:00")) == ("", "")       # never answered
    assert router(_proc(tmp_path, route=ROUTE.splitlines()[0])) == ("", "")
    assert router(_proc(tmp_path, route="x\nwlan0 00000000 zz 3 0 0 0 00000000")) == ("", "")


def test_own_addresses(tmp_path):
    for name, mac in (("lo", "00:00:00:00:00:00"), ("wlan0", "02:00:00:00:00:0b"), ("ppp0", "")):
        (tmp_path / name).mkdir()
        (tmp_path / name / "address").write_text(mac + "\n")
    assert own_macs(tmp_path) == {"02:00:00:00:00:0B"}
