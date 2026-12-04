"""core/oui.py (E6): OUI parsing, vendor lookup, device typing, rogue detection.
Pure; absent-tolerant."""
from __future__ import annotations

from core.oui import (device_type_for, is_rogue, load_oui, normalize_oui,
                      vendor_for)

_MANUF = """# comment line
00:11:22\tAcmeShort\tAcme Networks Inc
AA-BB-CC\tHikShort\tHikvision Digital
DE:AD:BE\tEspShort\tEspressif Inc
"""


def _db(tmp_path):
    p = tmp_path / "manuf"
    p.write_text(_MANUF, encoding="utf-8")
    return load_oui(str(p))


def test_normalize_oui():
    assert normalize_oui("00:11:22:33:44:55") == "001122"
    assert normalize_oui("aabbcc") == "AABBCC"
    assert normalize_oui("xy") == ""


def test_load_and_vendor_lookup(tmp_path):
    db = _db(tmp_path)
    assert vendor_for("00:11:22:33:44:55", db) == "Acme Networks Inc"
    assert vendor_for("AA:BB:CC:00:00:01", db) == "Hikvision Digital"
    assert vendor_for("99:99:99:00:00:00", db) == ""        # unknown prefix


def test_load_missing_file_is_empty():
    assert load_oui("") == {} and load_oui("/no/such/file") == {}


def test_device_type_mapping():
    assert device_type_for("Hikvision Digital") == "camera"
    assert device_type_for("Espressif Inc") == "iot"
    assert device_type_for("Cisco Systems") == "router"
    assert device_type_for("", "office-printer-01") == "printer"   # hostname hint
    assert device_type_for("Totally Unknown Co") == ""


def test_is_rogue():
    assert is_rogue("Evil Corp", ["Acme Networks", "Cisco"]) is True
    assert is_rogue("Acme Networks Inc", ["Acme Networks"]) is False   # substring match
    assert is_rogue("Anything", []) is False               # no allow-list -> never rogue
    assert is_rogue("", ["Acme"]) is False
