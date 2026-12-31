"""dashboard/asset_view.py — the inventory as the Assets page shows it. Synthetic data."""
from __future__ import annotations

import datetime as dt
from collections import Counter

import pytest

from dashboard import asset_view as view

NOW = dt.datetime(2026, 3, 20, 12, 0, tzinfo=dt.timezone.utc)
LAST, BEFORE, LONG_AGO = "2026-03-20T10:00:00+00:00", "2026-03-10T10:00:00+00:00", "2026-01-01T10:00:00+00:00"


def host(ip, mac="", seen=(LAST, BEFORE), **kw):
    """An inventory row; `seen` are the times it appeared, newest first (or (time, ip))."""
    history = [{"run_id": f"run-{s if isinstance(s, str) else s[0]}",
                "started_at": s if isinstance(s, str) else s[0],
                "ip": ip if isinstance(s, str) else s[1], "worst": "info", "scanned": True,
                "open_ports": [], "workflow": "quick_recon"} for s in seen]
    row = {"key": mac or ip, "href": f"/assets/{mac or ip}", "kind": "host", "ip": ip,
           "ips": sorted({h["ip"] for h in history}), "mac": mac, "vendor": "", "hostname": "",
           "os_guess": "", "device_type": "", "names": [], "services": [], "open_ports": [],
           "scan": {"run_id": "run-x", "started_at": LAST}, "current_worst": "info", "worst": "info",
           "times_seen": len(history), "last_seen": history[0]["started_at"],
           "first_seen": history[-1]["started_at"], "history": history}
    row.update(kw)
    return row


def ap(mac, ssid="", **kw):
    return {"key": mac, "href": f"/assets/{mac}", "kind": "wifi_ap", "label": "Wi-Fi access point",
            "ssid": ssid, "last_seen": LAST, "times_seen": 1, "signal": "-60", **kw}


def svc(port, service="", proto="tcp"):
    return {"port": port, "proto": proto, "service": service, "version": ""}


def scan(when, *networks):
    return {"run_id": f"run-{when}", "started_at": when, "networks": networks or ["192.0.2.0/24"]}


def searches(*hosts):
    """The scans behind these hosts: a time at which several were seen was a scan of the
    whole network, a single one a scan of that host."""
    times = Counter(h["started_at"] for x in hosts for h in x["history"])
    return [scan(t) for t, n in sorted(times.items(), reverse=True) if n > 1]


def show(*hosts, wireless=(), scans=None, **kw):
    p = view.page({"hosts": list(hosts), "wireless": list(wireless), "sensors": [],
                   "scans": searches(*hosts) if scans is None else scans}, NOW, **kw)
    every = [d for g in p["groups"] for d in g["devices"]] + p["old"]
    return p, {d["key"]: d for d in every}


ROUTER = host("192.0.2.1", "00:00:5e:00:53:01", device_type="Router / gateway", vendor="TP-Link Technologies")


def test_groups_come_in_a_fixed_order_and_every_device_once():
    p, d = show(host("192.0.2.9", "00:00:5e:00:53:09", device_type="IoT device (ESPHome)"), ROUTER,
                host("192.0.2.3", "00:00:5e:00:53:03", device_type="Windows computer"),
                host("192.0.2.4", "00:00:5e:00:53:04"))
    assert [g["key"] for g in p["groups"]] == ["network", "computers", "smart_home", "unknown"]
    assert sum(len(g["devices"]) for g in p["groups"]) == 4 == p["counts"]["devices"]


@pytest.mark.parametrize("fields,title", [
    ({"hostname": "hall-lamp.local"}, "hall-lamp"), ({"hostname": "Hall lamp 2"}, "Hall lamp 2"),
    ({"hostname": ".local"}, ".local"),
    ({"names": [{"name": "nas.fritz.box", "source": "dns"}]}, "nas"),
    ({"device_type": "Router / gateway", "vendor": "TP-Link Technologies"}, "TP-Link router"),
    ({"device_type": "Printer", "vendor": "Shenzhen Example Electronic Co.,Ltd"}, "Example printer"),
    ({"open_ports": [8123]}, "Home Assistant"), ({"device_type": "IP camera"}, "Camera"),
    ({"vendor": "Example Corp"}, "Example device"), ({}, "Unidentified device"),
])
def test_every_device_has_a_title(fields, title):
    _, d = show(host("192.0.2.5", "00:00:5e:00:53:05", **fields))
    assert d["00:00:5e:00:53:05"]["title"] == title


def test_the_line_below_never_repeats_the_title():
    _, d = show(host("192.0.2.5", "a0:00:5e:00:53:05", vendor="Intel", device_type="Computer"),
                host("192.0.2.2", "a0:00:5e:00:53:02", device_type="Home-automation hub (Home Assistant)"),
                host("192.0.2.6", "a0:00:5e:00:53:06", device_type="Specialized device",
                     vendor="Espressif Inc.", os_guess="Some other smart plug"))
    assert d["a0:00:5e:00:53:05"]["title"] == "Intel computer" and d["a0:00:5e:00:53:05"]["what"] == ""
    assert (d["a0:00:5e:00:53:02"]["title"], d["a0:00:5e:00:53:02"]["what"]) == \
        ("Home Assistant", "Home-automation hub")
    assert d["a0:00:5e:00:53:06"]["what"] == ""         # not nmap's guess at another product


def test_an_address_belongs_to_the_device_that_had_it_last():
    old = host("192.0.2.100", "da:00:00:00:00:01", seen=(BEFORE,))
    now = host("192.0.2.100", "da:00:00:00:00:02", seen=(LAST, (BEFORE, "192.0.2.101")))
    _, d = show(old, now, ROUTER)
    assert d["da:00:00:00:00:02"]["ip_now"] and not d["da:00:00:00:00:01"]["ip_now"]
    assert d["da:00:00:00:00:02"]["former_ips"] == ["192.0.2.101"]


def test_the_appliance_is_one_row_at_its_present_address():
    me = host("192.0.2.80", is_self=True, key="self",
              seen=(BEFORE, (LONG_AGO, "192.0.2.96"), (LONG_AGO, "127.0.0.1")))
    p, d = show(me, ROUTER, host("192.0.2.7", "00:00:5e:00:53:07"),
                current_ips=["203.0.113.5", "192.0.2.99"])
    a = d["self"]
    assert (a["title"], a["kind"], a["ip"], a["state"]) == ("This appliance", "appliance", "192.0.2.99", "here")
    assert a["former_ips"] == ["192.0.2.80", "192.0.2.96"] and a["ip_now"] and not a["new"]
    assert p["groups"][0]["devices"][0]["key"] == "self"
    assert show(me, ROUTER)[1]["self"]["ip"] == "192.0.2.80"             # nothing better known


def test_here_away_and_old():
    p, d = show(ROUTER, host("192.0.2.5", "00:00:5e:00:53:05", seen=(LAST,)),
                host("192.0.2.6", "00:00:5e:00:53:06", seen=(BEFORE,)),
                host("192.0.2.7", "00:00:5e:00:53:07", seen=(LONG_AGO,)))
    assert [d[f"00:00:5e:00:53:0{i}"]["state"] for i in (1, 5, 6, 7)] == ["here", "here", "away", "old"]
    assert p["counts"] == {"devices": 3, "here": 2, "attention": 0, "new": 1, "old": 1, "all": 4}
    assert [x["key"] for x in p["old"]] == ["00:00:5e:00:53:07"]


def test_a_month_without_a_scan_is_not_a_month_without_devices():
    later = NOW + dt.timedelta(days=45)
    hosts = [ROUTER, host("192.0.2.7", "00:00:5e:00:53:07", seen=(LONG_AGO,)),
             host("192.0.2.5", "00:00:5e:00:53:05", seen=(LAST,))]
    inv = {"hosts": hosts, "scans": searches(*hosts),
           "wireless": [ap("a4:00:00:00:00:09", "Home")], "sensors": []}
    p = view.page(inv, later)
    assert (p["counts"]["devices"], p["counts"]["here"], p["counts"]["old"]) == (2, 2, 1)
    assert p["counts"]["new"] == 0 and p["wifi"]["networks"][0]["recent"]
    clock_was_wrong = view.page(inv, NOW - dt.timedelta(days=300))         # runs "in the future"
    assert clock_was_wrong["counts"]["all"] == 3


def test_a_scan_of_one_host_does_not_make_the_others_disappear():
    later = "2026-03-20T11:00:00+00:00"
    _, d = show(ROUTER, host("192.0.2.5", "00:00:5e:00:53:05", seen=(LAST,)),
                host("192.0.2.6", "00:00:5e:00:53:06", seen=(later, LAST)))
    assert {x["state"] for x in d.values()} == {"here"}


def test_only_a_search_of_its_network_can_tell_that_a_device_is_gone():
    lamp = host("192.0.2.5", "00:00:5e:00:53:05", seen=(BEFORE,))
    key = lamp["key"]
    def state(*scans):
        return show(ROUTER, lamp, scans=scans)[1][key]["state"]
    assert state(scan(LAST), scan(BEFORE)) == "away"
    assert state(scan(BEFORE)) == "here"                      # newer runs only listened
    assert state(scan(LAST, "192.0.2.1/32"), scan(BEFORE)) == "here"        # looked elsewhere
    assert state(scan(LAST, "192.0.2.0/29"), scan(BEFORE)) == "away"        # a part, but its part
    # nobody ever searched (listeners only): what was heard last is what is there
    assert state() == "away" and show(ROUTER, scans=[])[1][ROUTER["key"]]["state"] == "here"


def test_a_device_of_another_network_is_not_missing_from_this_one():
    away = host("198.51.100.7", "00:00:5e:00:53:07", seen=(BEFORE,))
    p, d = show(ROUTER, away, scans=[scan(LAST), scan(BEFORE, "198.51.100.0/24")])
    a = d[away["key"]]
    assert (a["state"], a["elsewhere"]) == ("away", True)
    assert not a["new"]                                      # it was there in the first look
    assert p["scan"]["started_at"] == LAST
    assert not d[ROUTER["key"]]["elsewhere"]
    # the same network scanned in pieces is one network
    part = host("192.0.2.200", "00:00:5e:00:53:c8", seen=(BEFORE,))
    _, d = show(ROUTER, part, scans=[scan(LAST, "192.0.2.0/25"), scan(BEFORE, "192.0.2.0/24")])
    assert (d[part["key"]]["state"], d[part["key"]]["elsewhere"]) == ("here", False)


def test_new_means_an_earlier_search_did_not_find_it():
    lamp = host("192.0.2.5", "00:00:5e:00:53:05", seen=(LAST,))
    assert show(ROUTER, lamp, scans=[scan(LAST), scan(BEFORE)])[1][lamp["key"]]["new"]
    assert not show(ROUTER, lamp, scans=[scan(LAST)])[1][lamp["key"]]["new"]
    assert not show(ROUTER, lamp, scans=[scan(LAST), scan(BEFORE, "198.51.100.0/24")])[1][
        lamp["key"]]["new"]


def test_nothing_is_new_in_the_very_first_scan():
    p, _ = show(host("192.0.2.1", "00:00:5e:00:53:01", seen=(LAST,)), host("192.0.2.2", "00:00:5e:00:53:02", seen=(LAST,)))
    assert p["counts"]["new"] == 0


def test_attention_starts_at_medium():
    p, d = show(host("192.0.2.1", "00:00:5e:00:53:01", current_worst="low"),
                host("192.0.2.2", "00:00:5e:00:53:02", current_worst="medium"),
                host("192.0.2.3", "00:00:5e:00:53:03", current_worst="critical"))
    assert p["counts"]["attention"] == 2 and not d["00:00:5e:00:53:01"]["attention"]


def test_services_the_telling_ones_first_and_background_chatter_left_out():
    row = host("192.0.2.5", "00:00:5e:00:53:05", services=[
        svc(22, "ssh"), svc(135, "msrpc"), svc(139, "netbios-ssn"), svc(445, "microsoft-ds"),
        svc(3389, "ms-wbt-server"), svc(5353, "mdns", "udp"), svc(49668), svc(3, "", "icmp")])
    _, d = show(row)
    got = d["00:00:5e:00:53:05"]
    assert [(c["word"], c["ports"]) for c in got["chips"]] == [
        ("Remote Desktop", [3389]), ("File sharing", [139, 445]), ("SSH", [22])]
    assert got["more_ports"] == 2                         # 135 and 49668, not mDNS or "icmp"
    only = host("192.0.2.6", "00:00:5e:00:53:06", services=[svc(5353, "mdns", "udp")])
    assert [c["word"] for c in show(only)[1]["00:00:5e:00:53:06"]["chips"]] == ["Discovery"]


def test_two_devices_of_one_name_point_at_each_other_but_stay_two():
    _, d = show(host("192.0.2.5", "00:00:5e:00:53:05", hostname="STUDY-PC"),
                host("192.0.2.6", "00:00:5e:00:53:06", hostname="study-pc.local"),
                host("192.0.2.7", "a0:00:5e:00:53:07", vendor="Intel", device_type="Computer"),
                host("192.0.2.8", "a0:00:5e:00:53:08", vendor="Intel", device_type="Computer"))
    assert d["00:00:5e:00:53:05"]["twin"]["ip"] == "192.0.2.6"
    assert d["00:00:5e:00:53:06"]["twin"]["ip"] == "192.0.2.5"
    assert d["a0:00:5e:00:53:07"]["twin"] is None          # "Intel computer" is not a name


# ── Wi-Fi ──────────────────────────────────────────────────────────────────────────
def test_a_twin_without_a_mac_is_the_same_device_at_another_address():
    pc = [host("192.0.2.5", "00:00:5e:00:53:05", hostname="study-pc"),
          host("192.0.2.9", hostname="study-pc")]
    _, d = show(ROUTER, *pc)
    assert d["192.0.2.9"]["twin"] == {"ip": "192.0.2.5", "href": pc[0]["href"],
                                      "why": "the same device at another address"}
    _, d = show(ROUTER, pc[0], host("192.0.2.9", "00:00:5e:00:53:09", hostname="study-pc"))
    assert d["00:00:5e:00:53:09"]["twin"]["why"] == "its second network adapter"


def test_the_search_box_finds_what_the_row_does_not_show():
    nas = host("192.0.2.5", "00:00:5e:00:53:05", hostname="nas", current_worst="high", services=[
        svc(21, "ftp"), svc(22, "ssh"), svc(80, "http"), svc(445, "microsoft-ds"),
        {**svc(9091, "transmission"), "version": "Transmission BitTorrent 4.0"}])
    d = show(ROUTER, nas)[1][nas["key"]]
    assert "Transmission" not in str(d["chips"]) and d["more_ports"]
    for typed in ("9091", "transmission", "bittorrent 4.0", "file sharing", "00-00-5e-00-53-05",
                  "00005e005305", "00:00:5e:00:53:05", "192.0.2.5", "nas", "high"):
        assert typed in d["search"], typed


def test_a_router_heard_as_a_client_is_no_neighbour():
    second = ap("00:00:5e:00:53:03", kind="wifi_client", label="Wi-Fi client")
    phone = ap("00:00:5e:00:53:99", kind="wifi_client", label="Wi-Fi client")
    lamp = host("192.0.2.5", "00:00:5e:00:53:98", device_type="IoT device (ESPHome)")
    p, d = show(ROUTER, lamp, wireless=[second, phone])
    assert [r["key"] for r in d[ROUTER["key"]]["radios"]] == [second["key"]]
    assert [c["key"] for c in p["wifi"]["clients"]] == [phone["key"]]        # next to a lamp, no radio of it
    assert not d[ROUTER["key"]]["provides"]


def test_a_device_and_its_radio_are_one_device():
    p, d = show(ROUTER, wireless=[
        ap("00:00:5E:00:53:01", "Home"), ap("02:00:5e:00:53:02", "Home"),      # the router's own
        ap("a4:00:00:00:00:01", "Neighbour", signal="-70"), ap("a4:00:00:00:00:02", "Neighbour"),
        ap("a4:00:00:00:00:09"),
        {"key": "c4:00:00:00:00:01", "href": "/x", "kind": "wifi_client", "last_seen": LAST}])
    assert len(d["00:00:5e:00:53:01"]["radios"]) == 2 == p["wifi"]["joined"]
    assert d["00:00:5e:00:53:01"]["provides"] == ["Home"]
    assert [(n["ssid"], len(n["radios"]), n["signal"]) for n in p["wifi"]["networks"]] == [("Neighbour", 2, -60)]
    assert len(p["wifi"]["hidden"]) == 1 and len(p["wifi"]["clients"]) == 1 and p["wifi"]["count"] == 3


def test_only_an_access_point_may_have_a_neighbouring_address():
    # Two phones of one maker can have consecutive addresses.
    p, d = show(host("192.0.2.5", "a4:00:00:00:00:05"), wireless=[
        {"key": "a4:00:00:00:00:06", "href": "/x", "kind": "wifi_client", "last_seen": LAST}])
    assert d["a4:00:00:00:00:05"]["radios"] == [] and len(p["wifi"]["clients"]) == 1


def test_the_appliances_own_radio_is_no_neighbour():
    mine = ["a4:00:00:00:00:20", "00:e0:00:00:00:01"]
    heard = [ap("a6:00:00:00:00:21", "Sentinel"),
             {"key": "A4:00:00:00:00:20", "href": "/x", "kind": "wifi_client", "last_seen": LAST}]
    me = host("192.0.2.99", is_self=True, key="self")
    p, d = show(me, ROUTER, wireless=heard, own_macs=mine)
    assert p["wifi"]["count"] == 0 and p["wifi"]["joined"] == 2 and len(d["self"]["radios"]) == 2
    p, _ = show(ROUTER, wireless=heard, own_macs=mine)         # never scanned itself
    assert p["wifi"]["count"] == 0 == p["wifi"]["joined"]
    assert show(me, ROUTER, wireless=heard)[0]["wifi"]["count"] == 2


def test_a_small_device_is_named_after_its_emergency_hotspot():
    esp = host("192.0.2.62", "a4:00:00:00:00:3a", vendor="Espressif Inc.")
    named = host("192.0.2.63", "a4:00:00:00:10:3a", vendor="Espressif Inc.", hostname="Porch")
    _, d = show(esp, named, wireless=[ap("a4:00:00:00:00:3b", "Hallway Fallback Hotspot"),
                                      ap("a4:00:00:00:10:3b", "Other Fallback Hotspot")])
    assert d["a4:00:00:00:00:3a"]["title"] == "Hallway" and "hallway" in d["a4:00:00:00:00:3a"]["search"]
    assert d["a4:00:00:00:10:3a"]["title"] == "Porch"       # it has said its name


@pytest.mark.parametrize("dbm,word", [(-40, "very strong"), (-65, "strong"), (-70, "fair"), (-90, "weak"), (None, "")])
def test_signal_words(dbm, word):
    assert view.signal_word(dbm) == word


@pytest.mark.parametrize("vendor,short", [
    ("Realme Chongqing Mobile Telecommunications", "Realme"), ("Raspberry Pi Trading", "Raspberry Pi"),
    ("TP-Link Technologies", "TP-Link"), ("Intel Corporate", "Intel"), ("Espressif Inc.", "Espressif"),
    ("Technologies", "Technologies"), ("", ""), (None, "")])
def test_maker_names_are_short(vendor, short):
    assert view.maker(vendor) == short


def test_odd_and_empty_data():
    p, _ = show()
    assert p["groups"] == [] and p["scan"] is None and p["counts"]["all"] == 0
    odd = host("not-an-ip", last_seen="?", first_seen=None, services=[{"port": None}], history=[], names=[{}])
    p, d = show(odd, wireless=[ap("zz", None, signal="strong", last_seen=None)])
    assert d["not-an-ip"]["state"] == "old" and p["wifi"]["count"] == 1
    assert view.detail({"kind": "wifi_ap", "key": "x"}, {"hosts": []}) == {"dev": None, "owner": None}


def test_the_reason_is_the_one_that_decided():
    """The scan's words belong to the scan's verdict: "no open ports observed" must not
    explain a phone recognised by its maker, next to a list of open ports."""
    phone = host("192.0.2.23", "00:00:5e:00:53:23", vendor="Realme Mobile", device_type="Host",
                 device_reasoning="no open ports observed (heuristic)", device_confidence="low",
                 open_ports=[10150])
    _, d = show(phone, host("192.0.2.31", "00:00:5e:00:53:31", device_type="Windows computer",
                            device_reasoning="it exposes Windows services", device_confidence="high"))
    assert d[phone["key"]]["why"] == "Judged by its maker, Realme Mobile."
    assert d["00:00:5e:00:53:31"]["why"] == "It exposes Windows services. Confidence: high."


def test_the_owners_name_comes_first():
    phone = host("192.0.2.40", "a6:00:00:00:00:40")
    names = {"192.0.2.2": "nobody", ROUTER["key"]: "Hall router", phone["key"]: "Sam's phone"}
    heard = [ap("00:00:5E:00:53:02", "Hall Lamp Fallback Hotspot")]
    _, d = show(ROUTER, phone, wireless=heard, names=names)
    assert d[ROUTER["key"]]["title"] == "Hall router"
    assert d[ROUTER["key"]]["what"].startswith("TP-Link router")       # still says what it is
    assert d[phone["key"]]["title"] == "Sam's phone" and d[phone["key"]]["given"] == "Sam's phone"
    assert "sam's phone" in d[phone["key"]]["search"] and "phone or tablet" in d[phone["key"]]["search"]
    _, d = show(ROUTER, phone, names={})
    assert d[phone["key"]]["given"] == "" and d[phone["key"]]["title"] == "Phone or tablet"
    # named the same by the owner on purpose: no hint that they may be one computer
    twins = [host(f"192.0.2.{n}", f"00:00:5e:00:53:{n}", hostname="studio") for n in (50, 51)]
    _, d = show(*twins)
    assert all(d[t["key"]]["twin"] for t in twins)
    _, d = show(*twins, names={t["key"]: "studio" for t in twins})
    assert not any(d[t["key"]]["twin"] for t in twins)


def test_the_page_of_one_entry():
    inv = {"hosts": [ROUTER], "wireless": [ap("00:00:5E:00:53:01", "Home"), ap("a4:00:00:00:00:09")],
           "sensors": []}
    d = view.detail(ROUTER, inv, NOW)
    assert d["dev"]["title"] == "TP-Link router" and d["owner"] is None
    own, other = (view.detail(w, inv, NOW) for w in inv["wireless"])
    assert own["dev"] is None and own["owner"]["key"] == ROUTER["key"] and other["owner"] is None


def test_a_router_on_both_bands_is_one_access_point():
    """It has an address of its own on each band. Two of them with one name are two."""
    def net(*channels):
        p, _ = show(ROUTER, wireless=[ap(f"02:00:00:00:00:{n:02x}", "Lab-WiFi", channel=c)
                                      for n, c in enumerate(channels, 0x10)])
        (n,) = p["wifi"]["networks"]
        return n["channels"], n["bands"], n["points"]
    assert net("36", "6") == (["6", "36"], ["2.4", "5"], 1)
    assert net("149") == (["149"], ["5"], 1)
    assert net("6", "149", "11", "36", "") == (["6", "11", "36", "149"], ["2.4", "5"], 3)
    # on 2.4 GHz as ever: no word about bands, and every address is one
    assert net("6", "11", "") == (["6", "11"], [], 3) and net("") == ([], [], 1)
    assert net("36HT80")[1:] == (["5"], 1) and net("odd")[1:] == ([], 1)
