# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The places of the devices in the report ("Where the devices stand"), drawn by the real
report from a saved run and the saved list of places."""
from __future__ import annotations

import html
import json
import re
import time

import pytest

from core import device_names, scope
from core.config import Config
from core.radio import places
from reporting import report_engine as eng
from reporting.radio import find
from tests.radio.simboard import CAMERA, LAMP, LAPTOP, PHONE, ROUTER

NET = "192.0.2."
MARCH = 1_773_480_600.0                       # 14 Mar 2026, 09:30 UTC
EVIL = "\"><img src=x onerror=alert(1)>|`"


def host(last, mac="", *ports, **more):
    return {"ip": f"{NET}{last}", "mac": mac.lower(), "alive": True, "kind": "host",
            "open_ports": list(ports), "ports": [
                {"port": p, "proto": "tcp", "state": "open"} for p in ports], **more}


def problem(last, severity="medium"):
    return {"finding_id": f"f-{last}-{severity}", "module": "red.recon_nmap", "tags": ["network"],
            "type": "open_service", "severity": severity, "target": f"{NET}{last}",
            "title": "Telnet (23/tcp) open", "detail": "", "evidence": "23/tcp telnet"}


def scan(*hosts, findings=(), **more):
    return {"schema_version": 1, "run_id": "2026-03-15_10-00_quick-recon_made-up",
            "workflow": "quick_recon", "target": f"{NET}0/24",
            "started_at": "2026-03-15T10:00:00Z", "finished_at": "2026-03-15T10:20:00Z",
            "assets": list(hosts), "findings": list(findings),
            "stats": {"network": {"gateway": f"{NET}1", "scanner_ips": [f"{NET}10"]}}, **more}


@pytest.fixture
def config(tmp_path, monkeypatch):
    monkeypatch.setenv("TZ", "UTC")
    time.tzset()
    monkeypatch.setattr(scope, "local_ips", lambda: set())     # never those of the real box
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True)
    yield cfg
    monkeypatch.undo()
    time.tzset()


def report(config, run):
    """(the block or None, the HTML, the Markdown) of a saved run."""
    path = config.results_dir / f"{run['run_id']}.json"
    path.write_text(json.dumps(run), encoding="utf-8")
    out, context = eng.generate_report(run["run_id"], config, want_md=True)
    block = next((s for s in context["radio"] if s["key"] == "find"), None)
    return block, out["html"].read_text(encoding="utf-8"), out["md"].read_text(encoding="utf-8")


def stand(config, **where):
    for name, text in where.items():
        places.set_place(config, {"lamp": LAMP, "camera": CAMERA, "laptop": LAPTOP,
                                  "phone": PHONE}[name], text, now=MARCH)


# --------------------------------------------------------------------------- #
# which devices are in it
# --------------------------------------------------------------------------- #
def test_without_a_place_there_is_no_block(config):
    block, page, text = report(config, scan(host(34, LAMP), findings=[problem(34)]))
    assert block is None
    assert "Where the devices stand" not in page + text and "Find it" not in page + text


def test_the_places_stand_in_the_report_sorted_like_a_walk(config):
    device_names.save(config, LAPTOP, "Old laptop")
    stand(config, lamp="Kitchen, in a cupboard", camera="hallway", laptop="Kitchen, in a cupboard")
    block, page, text = report(config, scan(
        host(1, ROUTER), host(34, LAMP, hostname="lamp"), host(40, CAMERA, hostname="Camera"),
        host(50, LAPTOP, hostname="host-50")))
    assert block["columns"] == ["Device", "Address", "Place", "Written down"]
    assert block["rows"] == [
        ["Camera", f"{NET}40", "hallway", "14 Mar 2026"],
        ["lamp", f"{NET}34", "Kitchen, in a cupboard", "14 Mar 2026"],
        ["Old laptop", f"{NET}50", "Kitchen, in a cupboard", "14 Mar 2026"]]
    assert block["lead"] == ("3 of the 4 devices of this scan have a place. A person wrote it "
                             "down, so it can be out of date.")
    assert block["level"] == "none" and block["notes"] == []
    assert '<h3 id="radio-find">Where the devices stand</h3>' in page
    assert "<td>Kitchen, in a cupboard</td><td>14 Mar 2026</td>" in page
    assert "### Where the devices stand" in text
    assert f"| lamp | {NET}34 | Kitchen, in a cupboard | 14 Mar 2026 |" in text


@pytest.mark.parametrize("hosts, lead", [
    ([host(34, LAMP), host(40, CAMERA)], "1 of the 2 devices of this scan has a place."),
    ([host(34, LAMP)], "The one device of this scan has a place.")])
def test_one_place_is_said_in_the_singular(config, hosts, lead):
    stand(config, lamp="Kitchen")
    assert report(config, scan(*hosts))[0]["lead"].startswith(lead + " A person")


def test_a_device_that_this_scan_did_not_find_is_not_listed(config):
    stand(config, lamp="Kitchen", camera="Hallway", laptop="Office")
    block = report(config, scan(host(34, LAMP), host(40, CAMERA, alive=False)))[0]
    assert [row[1] for row in block["rows"]] == [f"{NET}34"]
    assert report(config, scan(host(40, CAMERA, alive=False)))[0] is None


def test_a_device_with_two_addresses_is_one_device(config):
    stand(config, lamp="Kitchen")
    twice = [host(34, LAMP, hostname="lamp"), host(35, LAMP, hostname="lamp")]
    block = report(config, scan(*twice, host(40, CAMERA)))[0]
    assert [row[1] for row in block["rows"]] == [f"{NET}34"]
    assert block["lead"].startswith("1 of the 2 devices")
    # ... also when it is one that somebody should look for
    stand(config, lamp="", camera="Hallway")
    block = report(config, scan(*twice, host(40, CAMERA), findings=[problem(35)]))[0]
    assert block["notes"][0].endswith("This device needs a look and has no place yet: lamp")


def test_the_box_itself_is_no_device_of_the_scan(config):
    places.set_place(config, "self", "In my bag", now=MARCH)
    stand(config, lamp="Kitchen")
    block = report(config, scan(host(10, "", 23), host(34, LAMP), host(40, CAMERA),
                                findings=[problem(10, "high")]))[0]
    assert [row[1] for row in block["rows"]] == [f"{NET}34"]
    assert block["lead"].startswith("1 of the 2 devices") and block["notes"] == []


def test_a_device_without_a_name_is_called_what_it_is(config):
    stand(config, camera="Hallway", laptop="Office")
    block = report(config, scan(host(40, CAMERA, 554), host(50, LAPTOP)))[0]
    assert [row[:2] for row in block["rows"]] == [["Camera", f"{NET}40"],
                                                  [f"{NET}50", f"{NET}50"]]


# --------------------------------------------------------------------------- #
# whom to look for
# --------------------------------------------------------------------------- #
def test_the_note_names_the_devices_that_need_a_look_and_have_no_place(config):
    stand(config, lamp="Kitchen")
    block, page, text = report(config, scan(
        host(34, LAMP, 23), host(40, CAMERA, 23, hostname="Camera"), host(50, LAPTOP, 23),
        host(60, "00:00:5E:00:53:60", 80),
        findings=[problem(34, "high"), problem(40), problem(50, "critical"), problem(60, "low")]))
    note = ("\u201cFind it\u201d (front panel, or dashboard, page Radio) can lead to devices on "
            "Wi-Fi, not to one on a cable; on 5 GHz it needs a USB stick that listens there. These "
            f"2 devices need a look and have no place yet: Camera, {NET}50")
    assert block["notes"] == [note]
    assert note in html.unescape(page) and note in text


def test_the_note_leaves_out_whoever_find_it_does_not_follow(config):
    """A phone, a made-up address, no hardware address, one that several devices share."""
    stand(config, lamp="Kitchen")
    behind = "00:00:5E:00:53:77"
    hosts = [host(34, LAMP), host(21, PHONE, 23), host(22, "", 23),
             host(23, "00:00:5E:00:53:23", 62078), *(host(n, behind, 23) for n in (71, 72, 73))]
    block = report(config, scan(*hosts, findings=[
        problem(n, "high") for n in (21, 22, 23, 71, 72, 73)]))[0]
    assert block["lead"].startswith("1 of the 7 devices") and block["notes"] == []


@pytest.mark.parametrize("many, end", [(5, "device 5"), (6, "device 5 and 1 more"),
                                       (9, "device 5 and 4 more")])
def test_the_note_names_five_and_counts_the_others(config, many, end):
    stand(config, lamp="Kitchen")
    others = [host(100 + n, f"00:00:5E:00:53:{n:02X}", 23, hostname=f"device {n}")
              for n in range(1, many + 1)]
    note = report(config, scan(host(34, LAMP), *others, findings=[
        problem(100 + n) for n in range(1, many + 1)]))[0]["notes"][0]
    assert f"These {many} devices need" in note
    assert note.endswith("device 1, device 2, device 3, device 4, " + end)


# --------------------------------------------------------------------------- #
# odd data
# --------------------------------------------------------------------------- #
def test_hostile_names_and_places_stay_text(config):
    stand(config, lamp=EVIL)
    block, page, text = report(config, scan(
        host(34, LAMP, hostname=f"a{EVIL}"), host(40, CAMERA, 23, hostname=f"b{EVIL}\n# head"),
        findings=[problem(40)]))
    assert block["rows"][0][:3] == [f"a{EVIL}", f"{NET}34", EVIL]
    assert block["notes"][0].endswith(f"b{EVIL} # head")
    assert "<img src=x" not in page and "<img" not in text
    row = next(line for line in text.splitlines()
               if "14 Mar 2026" in line and line.startswith("|"))
    assert len(re.findall(r"(?<!\\)\|", row)) == 5             # four cells, no more
    assert "\n# head" not in text


def test_a_name_without_end_is_cut_and_one_of_nothing_is_no_name(config):
    stand(config, lamp="Kitchen", camera="Kitchen")
    block = report(config, scan(host(34, LAMP, hostname="x" * 300),
                                host(40, CAMERA, hostname="\u202e\x07")))[0]
    assert [row[0] for row in block["rows"]] == [f"{NET}40", "x" * 40]


@pytest.mark.parametrize("at, day", [(MARCH + 15 * 3600, "15 Mar 2026"), (0, ""), ("soon", ""),
                                     (-5, ""), (1e300, "")])
def test_the_day_is_the_one_of_this_appliance_or_is_left_out(config, monkeypatch, at, day):
    monkeypatch.setenv("TZ", "<+02>-2")
    time.tzset()
    stand(config, lamp="Kitchen")
    kept = json.loads(places.path(config).read_text())
    kept[LAMP.lower()]["at"] = at
    places.path(config).write_text(json.dumps(kept))
    block, page, _text = report(config, scan(host(34, LAMP)))
    assert block["rows"][0][3] == day
    assert f"<td>Kitchen</td><td>{day or '—'}</td>" in page


def test_an_old_run_shows_the_places_of_today(config):
    """Also one that says neither ``alive`` nor ``kind`` nor which network it was in."""
    old = scan({"ip": f"{NET}34", "mac": LAMP, "open_ports": [80]}, stats={})
    assert report(config, old)[0] is None
    stand(config, lamp="Kitchen")
    assert report(config, old)[0]["rows"] == [[f"{NET}34", f"{NET}34", "Kitchen", "14 Mar 2026"]]


def test_runs_without_hosts_and_a_damaged_list_have_no_block(config):
    stand(config, lamp="Kitchen")
    assert report(config, scan())[0] is None
    assert report(config, scan({"kind": "wifi_client", "mac": LAMP, "ip": ""}))[0] is None
    places.path(config).write_text('{"cut of')
    assert report(config, scan(host(34, LAMP)))[0] is None


def test_the_block_can_do_without_what_only_the_report_knows():
    assert find.ALWAYS
    assert find.view({}, scan()) is find.view({}, {}, {}) is None
    assert find.view({}, scan(), {"places": {}, "names": {}, "hosts": []}) is None
