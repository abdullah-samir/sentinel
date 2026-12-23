"""core/oui.py (E6): OUI parsing, vendor lookup, device typing, rogue detection.
Pure; absent-tolerant."""
from __future__ import annotations

import gzip
import os

import pytest

import core.oui as oui
from core import cli
from core.config import Config
from core.oui import (device_type_for, hosts_by_mac, is_private_mac, is_rogue, is_small_device,
                      list_path, load_oui, mac_key, maker_for, maker_lists, normalize_oui,
                      save_list, vendor_for)
from core.schema import Asset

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


def test_registered_spellings_of_well_known_makers():
    # a keyword is a whole word, so the longer registered spelling needs its own entry
    assert device_type_for("ASUSTek COMPUTER INC.") == "pc"
    assert device_type_for("XenSource, Inc.") == "virtual"


def test_is_rogue():
    assert is_rogue("Evil Corp", ["Acme Networks", "Cisco"]) is True
    assert is_rogue("Acme Networks Inc", ["Acme Networks"]) is False   # substring match
    assert is_rogue("Anything", []) is False               # no allow-list -> never rogue
    assert is_rogue("", ["Acme"]) is False


def test_file_is_parsed_once_per_process(tmp_path, monkeypatch):
    p = tmp_path / "manuf"
    p.write_text(_MANUF, encoding="utf-8")
    parsed, real = [], oui._parse_oui
    monkeypatch.setattr(oui, "_parse_oui", lambda path: parsed.append(path) or real(path))
    assert load_oui(str(p)) is load_oui(p) and len(parsed) == 1
    p.write_text("02:00:00\tNew\tNew Maker\n", encoding="utf-8")
    os.utime(p, ns=(1, 1))
    assert vendor_for("02:00:00:00:00:01", load_oui(p)) == "New Maker" and len(parsed) == 2
    p.unlink()
    assert load_oui(p) == {}


def test_ieee_address_lines_are_not_vendors(tmp_path):
    p = tmp_path / "oui.txt"
    p.write_text("00-11-22   (hex)\t\tAcme Inc.\n"
                 "001122     (base 16)\t\tAcme Inc.\n"
                 "\t\t\t\tDECADE 12\n"
                 "\t\t\t\tBad Eaton  08034\n"
                 "AA-BB-CC   (hex)\t\tIEEE Registration Authority\n"
                 "00-11-23   (hex)\t\tPrivate\n", encoding="utf-8")
    assert load_oui(p) == {"001122": "Acme Inc."}


def test_longest_registered_prefix_wins(tmp_path):
    p = tmp_path / "prefixes"
    p.write_text("0055DA0 Small One\n0055DA1 Small Two\n001BC5000 Tiny\n"
                 "00:50:C2:12:30:00/36\tT\tTinier\n0050C2 Block Owner\n", encoding="utf-8")
    db = load_oui(p)
    assert vendor_for("00:55:DA:1F:00:01", db) == "Small Two"
    assert vendor_for("00:55:DA:9F:00:01", db) == ""          # an unlisted piece is unknown
    assert vendor_for("00-1b-c5-00-01-02", db) == "Tiny"
    assert vendor_for("00:50:C2:12:3F:FF", db) == "Tinier"
    assert vendor_for("00:50:C2:FF:FF:FF", db) == "Block Owner"


# --- the lists on this appliance ---------------------------------------------
def _appliance(tmp_path, monkeypatch, *, downloaded="", configured="", nmap=""):
    cfg = Config(root=tmp_path)
    list_path(cfg).parent.mkdir(parents=True)
    for path, text in ((list_path(cfg), downloaded), (tmp_path / "ieee.txt", configured),
                       (tmp_path / "nmap.txt", nmap)):
        if text:
            path.write_text(text, encoding="utf-8")
    cfg.oui_db_path = str(tmp_path / "ieee.txt")
    monkeypatch.setattr(oui, "_NMAP_LIST", str(tmp_path / "nmap.txt"))
    return cfg


def test_an_older_list_is_read_only_for_what_the_better_one_does_not_know(tmp_path, monkeypatch):
    cfg = _appliance(tmp_path, monkeypatch, downloaded="00:11:22\tNow\tNow Inc\n",
                     configured="00-11-22   (hex)\t\tThen Inc\n00-33-44   (hex)\t\tOld Inc\n",
                     nmap="005566 Nmap Knows\n")
    read, real = [], oui._parse_oui
    monkeypatch.setattr(oui, "_parse_oui",
                        lambda path: read.append(os.path.basename(path)) or real(path))
    assert maker_for("00:11:22:00:00:01", cfg) == "Now Inc" and read == ["makers.txt"]
    assert maker_for("02:11:22:00:00:01", cfg) == "" and read == ["makers.txt"]   # made up
    assert maker_for("00:33:44:00:00:01", cfg) == "Old Inc"
    assert maker_for("00:55:66:00:00:01", cfg) == "Nmap Knows"
    assert maker_for("00:77:88:00:00:01", cfg) == ""
    assert read == ["makers.txt", "ieee.txt", "nmap.txt"]


def test_without_any_list_nobody_has_a_maker(tmp_path, monkeypatch):
    cfg = _appliance(tmp_path, monkeypatch)
    list_path(cfg).write_text("", encoding="utf-8")
    assert maker_lists(cfg) == [] and maker_for("00:11:22:00:00:01", cfg) == ""


def test_a_made_up_address_belongs_to_nobody_but_a_virtual_machine_is_known(tmp_path, monkeypatch):
    cfg = _appliance(tmp_path, monkeypatch, downloaded="0A:11:22\tX\tSome Protocol Block\n"
                                                       "08:00:27\tPCS\tPCS Systemtechnik GmbH\n")
    assert maker_for("0A:11:22:00:00:01", cfg) == ""
    assert "QEMU" in maker_for("52:54:00:00:00:01", cfg)
    assert device_type_for(maker_for("08:00:27:00:00:01", cfg)) == "virtual"


def _list_of(entries):
    return "".join(f"{n >> 14 << 2:02X}:{n >> 8 & 63:02X}:{n & 255:02X}\tM{n}\tMaker {n}\n"
                   for n in range(entries)).encode()


@pytest.mark.parametrize("pack", [bytes, gzip.compress])
def test_a_downloaded_list_is_kept_and_used(tmp_path, monkeypatch, pack):
    monkeypatch.setattr(oui, "_LEAST_ENTRIES", 300)
    cfg = _appliance(tmp_path, monkeypatch)
    assert save_list(cfg, pack(_list_of(300))) == 300
    assert maker_for("00:01:2B:00:00:01", cfg) == "Maker 299"
    assert os.listdir(list_path(cfg).parent) == ["makers.txt"]
    assert list_path(cfg).stat().st_mode & 0o777 == 0o644


@pytest.mark.parametrize("payload, why", [
    (b"", "no list of makers"), (b"<html>404</html>", "no list of makers"),
    (_list_of(299), "299 entries"), (gzip.compress(_list_of(300))[:-20], "damaged"),
    (gzip.compress(b"x" * 5000), "too large"), (b"x" * 5000, "too large")])
def test_what_is_no_list_of_makers_replaces_nothing(tmp_path, monkeypatch, payload, why):
    monkeypatch.setattr(oui, "_LEAST_ENTRIES", 300)
    monkeypatch.setattr(oui, "_MOST_BYTES", 4999 if b"x" * 9 in gzip_or(payload) else 1 << 20)
    cfg = _appliance(tmp_path, monkeypatch, downloaded="00:11:22\tA\tAcme\n")
    with pytest.raises(ValueError, match=why):
        save_list(cfg, payload)
    assert maker_for("00:11:22:00:00:01", cfg) == "Acme"
    assert os.listdir(list_path(cfg).parent) == ["makers.txt"]


def gzip_or(payload):
    try:
        return gzip.decompress(payload)
    except (OSError, EOFError):
        return payload


def test_the_list_is_fetched_at_most_once_a_week(tmp_path, monkeypatch, capsys):
    """Its publisher asks for that. A download that fails leaves the one from before."""
    monkeypatch.setattr(oui, "_LEAST_ENTRIES", 300)
    cfg = _appliance(tmp_path, monkeypatch)
    monkeypatch.setattr(cli.Config, "from_env", classmethod(lambda cls: cfg))
    asked, answer = [], [_list_of(300)]

    def fetch(url, **kw):
        asked.append(url)
        if isinstance(answer[0], Exception):
            raise answer[0]
        return answer[0]
    monkeypatch.setattr("core.vuln.sync.fetch_http", fetch)
    assert cli.main(["oui-update"]) == 0 and "300 address blocks" in capsys.readouterr().out
    assert cli.main(["oui-update"]) == 0 and "kept" in capsys.readouterr().out
    assert asked == [oui.LIST_URL]
    week_ago = list_path(cfg).stat().st_mtime - 7 * 86400
    os.utime(list_path(cfg), (week_ago, week_ago))
    answer[0] = OSError("no route to host")
    assert cli.main(["oui-update"]) == 1
    out = capsys.readouterr().out
    assert "no route to host" in out and "stays in use" in out and len(asked) == 2
    assert maker_for("00:01:2B:00:00:01", cfg) == "Maker 299"


def test_private_macs():
    assert is_private_mac("02:00:00:00:00:01") and is_private_mac("da-a1-19-00-00-01")
    assert not is_private_mac("00:11:22:33:44:55")
    assert not is_private_mac("03:00:00:00:00:01")            # a group address, not a device
    for other in ("", None, "02", "01:00:5e:00:00:01", "10.0.0.2", "zz", "03:x"):
        assert not is_private_mac(other), other


def test_hosts_by_mac_joins_ip_hosts_only():
    a = Asset(ip="10.0.0.5", mac="02:00:00:00:00:05")
    b = Asset(ip="10.0.0.6", mac="02-00-00-00-00-05")
    radio = Asset(ip="02:00:00:00:00:05", mac="02:00:00:00:00:05", kind="wifi_client")
    assert hosts_by_mac([a, b, radio, Asset(ip="10.0.0.7")]) == {"02:00:00:00:00:05": [a, b]}
    assert mac_key("02-00-00-aa-bb-cc") == "02:00:00:AA:BB:CC" and mac_key("esp:cam") == ""


def test_device_words_are_whole_words():
    assert device_type_for("Panasonic Corporation") == ""            # not a "nas"
    assert device_type_for("Example Manufacturing Ltd") == ""        # not a "ring"
    assert device_type_for("", "nas-01") == "nas" and device_type_for("", "printer2") == "printer"


@pytest.mark.parametrize("vendor", [
    "Espressif Inc.", "Tuya Smart Inc.", "Shelly", "Allterco Robotics", "ITEAD Intelligent Systems",
    "Sonoff", "Beken Corporation", "Bouffalo Lab (Nanjing) Co., Ltd.", "Ai-Thinker Technology",
    "WIZnet Co., Ltd.", "Particle Industries, Inc."])
def test_makers_of_microcontrollers_are_small_devices(vendor):
    assert is_small_device(vendor) is True
    assert is_small_device(vendor=vendor.upper(), device_type="", open_ports=[80]) is True


def test_one_sign_is_enough_for_a_small_device():
    # a private MAC names no maker: the other signs must do
    assert is_small_device(device_type="IoT device (ESPHome)")
    assert is_small_device("Private", facts={"esphome": {"platform": "ESP32"}})
    for port in (6053, 8266, 3232, 6668, 56800):
        assert is_small_device(open_ports=[80, port]) and is_small_device(open_ports={port})


def test_an_ordinary_host_is_not_a_small_device():
    assert not is_small_device("Dell Inc.", "Windows computer", [22, 80, 443, 445],
                               {"smb_os": "Windows 10", "esphome": {}})
    assert not is_small_device("Realtek Semiconductor", "Router / access point")
    # unknown is not a sign, however it is spelled
    assert not is_small_device() and not is_small_device(None, None, None, None)
    assert not is_small_device("", "", [None, "x"], ["esphome"])
