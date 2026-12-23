# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""core/store.py + core/schema.py — Scan Engine v5 additions.

Three promises are pinned here:

* asset merge: nothing a module recorded is erased by another module (or a later
  pass of the same one) saying less — ``ports`` is a keyed list, dict fields merge
  key-wise, list fields union, scalars overwrite only on a non-empty value;
* run-level annotations (``Store.annotate``) are saved with the run under
  ``stats`` and survive the final ``compute_stats()``;
* a run JSON written BEFORE these fields existed still loads everywhere the code
  base reads run JSONs back.
"""
from __future__ import annotations

import copy
import dataclasses
import json
import logging
from types import SimpleNamespace

import pytest

from core import store as store_mod
from core.config import Config
from core.schema import Asset, Finding, RunResult
from core.store import Store

IP = "10.0.0.5"


def _store(tmp_path, scope=None, run_id="t", target="10.0.0.0/24") -> Store:
    run = RunResult(run_id=run_id, workflow="w", target=target,
                    started_at="2026-01-01T00:00:00Z")
    store = Store(run, tmp_path / f"{run_id}.json")
    if scope is not None:
        store.set_scope(scope)
    return store


def _port(port, proto="tcp", **more) -> dict:
    return {"port": port, "proto": proto, **more}


# --------------------------------------------------------------------------- #
# ports: a keyed list
# --------------------------------------------------------------------------- #
def test_a_second_observation_of_a_port_updates_it_in_place(tmp_path):
    s = _store(tmp_path)
    s.add_asset(IP, ports=[_port(22, state="open", service="ssh", product="", version=""),
                           _port(80, state="open", service="http")])
    # the service pass comes back later with a product and a version for 22/tcp
    s.add_asset(IP, ports=[_port(22, state="open", service="ssh", product="OpenSSH",
                                 version="9.2p1", cpe="cpe:/a:openbsd:openssh:9.2p1")])
    (asset,) = s.assets()
    assert asset.ports == [
        {"port": 22, "proto": "tcp", "state": "open", "service": "ssh", "product": "OpenSSH",
         "version": "9.2p1", "cpe": "cpe:/a:openbsd:openssh:9.2p1"},
        {"port": 80, "proto": "tcp", "state": "open", "service": "http"}]


def test_a_later_pass_that_knows_less_erases_nothing(tmp_path):
    s = _store(tmp_path)
    rich = _port(443, state="open", service="https", product="nginx", version="1.18.0",
                 banner="nginx 1.18.0", conf=10, cpes=["cpe:/a:igor_sysoev:nginx:1.18.0"],
                 tls={"subject": "commonName=nas.lab.example"})
    s.add_asset(IP, ports=[copy.deepcopy(rich)])
    # a plain port sweep sees the same port again: state only, everything else empty
    s.add_asset(IP, ports=[_port(443, state="open", service="", product="", version=None,
                                 banner="", cpes=[], tls={})])
    assert s.assets()[0].ports == [rich]
    s.add_asset(IP, ports=[_port(443)])                      # ... or nothing but the key
    assert s.assets()[0].ports == [rich]


def test_newer_non_empty_values_win_per_key(tmp_path):
    s = _store(tmp_path)
    s.add_asset(IP, ports=[_port(8080, state="open", service="http-proxy", product="old", conf=3)])
    s.add_asset(IP, ports=[_port(8080, service="http", product="Jetty", conf=10, hint="new key")])
    assert s.assets()[0].ports == [{"port": 8080, "proto": "tcp", "state": "open",
                                    "service": "http", "product": "Jetty", "conf": 10,
                                    "hint": "new key"}]


def test_zero_and_false_are_values_not_unknown(tmp_path):
    # "empty" means None / "" / [] / {} — a real 0 or False is an observation
    s = _store(tmp_path)
    s.add_asset(IP, ports=[_port(22, conf=10, tunnel_ok=True)])
    s.add_asset(IP, ports=[_port(22, conf=0, tunnel_ok=False)])
    assert s.assets()[0].ports == [{"port": 22, "proto": "tcp", "conf": 0, "tunnel_ok": False}]


def test_a_service_that_answered_drops_what_was_only_guessed_about_its_port(tmp_path):
    s = _store(tmp_path)
    s.add_asset(IP, ports=[_port(8123, service="http", service_nmap="polipo", method="table",
                                 service_source="port-table", hint="Home Assistant")])
    s.add_asset(IP, ports=[_port(8123, state="open", method="table")])       # no better informed
    assert s.assets()[0].ports[0]["hint"] == "Home Assistant"
    s.add_asset(IP, ports=[_port(8123, service="http", product="nginx", method="probed")])
    assert s.assets()[0].ports == [_port(8123, state="open", service="http", product="nginx",
                                         method="probed")]
    # what the host itself said about the port comes WITH the answer, and stays
    s.add_asset(IP, ports=[_port(8123, method="probed", service_source="mdns", hint="Lab Home")])
    assert s.assets()[0].ports[0]["hint"] == "Lab Home"


def test_the_key_is_port_and_protocol(tmp_path):
    s = _store(tmp_path)
    s.add_asset(IP, ports=[_port(53, "udp", service="domain"), _port(53, "tcp", service="domain")])
    s.add_asset(IP, ports=[_port(53, "tcp", product="dnsmasq"), _port(161, "udp", service="snmp"),
                           _port(53, "udp", product="dnsmasq-udp")])
    assert s.assets()[0].ports == [
        {"port": 53, "proto": "udp", "service": "domain", "product": "dnsmasq-udp"},
        {"port": 53, "proto": "tcp", "service": "domain", "product": "dnsmasq"},
        {"port": 161, "proto": "udp", "service": "snmp"}]    # first-seen order is kept


def test_the_same_port_twice_in_one_call_is_one_row(tmp_path):
    s = _store(tmp_path)
    s.add_asset(IP, ports=[_port(22, service="ssh"), _port(22, product="Dropbear"),
                           _port(22, version="2012.55", product="")])
    assert s.assets()[0].ports == [{"port": 22, "proto": "tcp", "service": "ssh",
                                    "product": "Dropbear", "version": "2012.55"}]


def test_many_passes_never_grow_the_port_table(tmp_path):
    s = _store(tmp_path)
    for i in range(50):
        s.add_asset(IP, ports=[_port(p, state="open", seen=i) for p in (22, 80, 443)])
    ports = s.assets()[0].ports
    assert [(p["port"], p["proto"]) for p in ports] == [(22, "tcp"), (80, "tcp"), (443, "tcp")]
    assert all(p["seen"] == 49 for p in ports)


def test_one_record_or_a_tuple_of_records_is_accepted(tmp_path):
    s = _store(tmp_path)
    s.add_asset(IP, ports=_port(22, service="ssh"))          # one record, not wrapped in a list
    s.add_asset(IP, ports=(_port(22, product="OpenSSH"), _port(80)))
    assert s.assets()[0].ports == [{"port": 22, "proto": "tcp", "service": "ssh",
                                    "product": "OpenSSH"}, {"port": 80, "proto": "tcp"}]


def test_an_update_never_rewrites_the_record_a_caller_still_holds(tmp_path):
    s = _store(tmp_path)
    first = _port(22, service="ssh")
    second = _port(22, product="OpenSSH")
    s.add_asset(IP, ports=[first])
    s.add_asset(IP, ports=[second])
    assert first == {"port": 22, "proto": "tcp", "service": "ssh"}
    assert second == {"port": 22, "proto": "tcp", "product": "OpenSSH"}
    assert s.assets()[0].ports == [{"port": 22, "proto": "tcp", "service": "ssh",
                                    "product": "OpenSSH"}]


def test_entries_that_are_not_records_are_kept_once(tmp_path):
    s = _store(tmp_path)
    s.add_asset(IP, ports=[_port(22), 8080, "weird"])
    s.add_asset(IP, ports=[8080, "weird", _port(22, service="ssh"), 9090])
    assert s.assets()[0].ports == [{"port": 22, "proto": "tcp", "service": "ssh"},
                                   8080, "weird", 9090]


def test_open_ports_stays_the_simple_union_beside_the_keyed_table(tmp_path):
    s = _store(tmp_path)
    s.add_asset(IP, open_ports=[80, 22], ports=[_port(80), _port(22)])
    s.add_asset(IP, open_ports=[22, 443, 80], ports=[_port(443), _port(22, service="ssh")])
    a = s.assets()[0]
    assert a.open_ports == [80, 22, 443]
    assert [(p["port"], p.get("service", "")) for p in a.ports] == [(80, ""), (22, "ssh"), (443, "")]


# --------------------------------------------------------------------------- #
# dict fields: key-wise merge
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("field", ["extra", "scripts", "tls", "http"])
def test_dict_fields_merge_key_wise(tmp_path, field):
    s = _store(tmp_path)
    s.add_asset(IP, **{field: {"a": "first", "keep": "me"}})
    s.add_asset(IP, **{field: {"a": "second", "b": "new"}})
    assert getattr(s.assets()[0], field) == {"a": "second", "keep": "me", "b": "new"}
    s.add_asset(IP, **{field: {}})                           # saying nothing erases nothing
    s.add_asset(IP, **{field: None})
    assert getattr(s.assets()[0], field) == {"a": "second", "keep": "me", "b": "new"}


@pytest.mark.parametrize("field", ["extra", "scripts", "tls", "http"])
def test_an_empty_value_inside_a_dict_field_erases_nothing(tmp_path, field):
    # regression: only a whole empty dict was ignored, so scripts={"nbstat": ""} erased the
    # script's recorded output and extra={"identity": {}} the host's identity
    s = _store(tmp_path)
    s.add_asset(IP, **{field: {"text": "NetBIOS name: NAS", "record": {"names": ["nas"]},
                               "rows": [1, 2], "flag": True, "count": 3}})
    known = copy.deepcopy(getattr(s.assets()[0], field))
    for empty in (None, "", [], {}):
        s.add_asset(IP, **{field: {key: empty for key in known}})
        assert getattr(s.assets()[0], field) == known, empty
    # 0 and False are observations, and the rest of the same dict still counts
    s.add_asset(IP, **{field: {"text": "", "flag": False, "count": 0, "rows": [3]}})
    known.update(flag=False, count=0, rows=[3])
    assert getattr(s.assets()[0], field) == known
    # a key nobody has filled in yet is recorded even when it is empty, and filled in later
    s.add_asset(IP, **{field: {"title": ""}})
    assert getattr(s.assets()[0], field) == {**known, "title": ""}
    s.add_asset(IP, **{field: {"title": "Lab NAS"}})
    assert getattr(s.assets()[0], field) == {**known, "title": "Lab NAS"}


def test_modules_no_longer_wipe_each_others_extra(tmp_path):
    # before v5 every extra= REPLACED the dict: pd_scan's {"pd_scanned": True}
    # erased the identity recon had just recorded
    s = _store(tmp_path)
    s.add_asset(IP, extra={"identity": {"names": [{"name": "nas", "source": "mdns"}]},
                           "discovery": {"methods": ["arp-sweep"]}})
    s.add_asset(IP, extra={"pd_scanned": True})
    s.add_asset(IP, extra={"in_scope": True, "observed_by": "passive"})
    assert s.assets()[0].extra == {
        "identity": {"names": [{"name": "nas", "source": "mdns"}]},
        "discovery": {"methods": ["arp-sweep"]},
        "pd_scanned": True, "in_scope": True, "observed_by": "passive"}


def test_script_output_from_every_pass_is_kept(tmp_path):
    s = _store(tmp_path)
    s.add_asset(IP, scripts={"nbstat": "NetBIOS name: NAS", "http-title (80/tcp)": "Old title"})
    s.add_asset(IP, scripts={"ssl-cert (443/tcp)": "Subject: commonName=nas.lab.example",
                             "http-title (80/tcp)": "New title"})
    assert s.assets()[0].scripts == {
        "nbstat": "NetBIOS name: NAS", "http-title (80/tcp)": "New title",
        "ssl-cert (443/tcp)": "Subject: commonName=nas.lab.example"}


def test_the_merge_is_per_top_level_key(tmp_path):
    # a nested value is ONE value: the newer one replaces it whole, so a module must
    # send its complete nested record
    s = _store(tmp_path)
    s.add_asset(IP, extra={"identity": {"names": ["a"], "facts": {"x": 1}}, "other": 1})
    s.add_asset(IP, extra={"identity": {"facts": {"y": 2}}})
    assert s.assets()[0].extra == {"identity": {"facts": {"y": 2}}, "other": 1}


def test_merging_builds_a_new_dict_and_leaves_the_callers_alone(tmp_path):
    s = _store(tmp_path)
    mine, theirs = {"a": 1}, {"b": 2}
    s.add_asset(IP, extra=mine)
    s.add_asset(IP, extra=theirs)
    assert mine == {"a": 1} and theirs == {"b": 2}
    assert s.assets()[0].extra == {"a": 1, "b": 2}


# --------------------------------------------------------------------------- #
# list fields + discovered_by
# --------------------------------------------------------------------------- #
def test_discovered_by_exists_and_defaults_to_an_empty_list():
    a, b = Asset(ip=IP), Asset(ip="10.0.0.6")
    assert a.discovered_by == [] and a.discovered_by is not b.discovered_by
    assert "discovered_by" in {f.name for f in dataclasses.fields(Asset)}
    assert dataclasses.asdict(a)["discovered_by"] == []


def test_discovered_by_unions_the_evidence_of_every_pass(tmp_path):
    s = _store(tmp_path)
    s.add_asset(IP, alive=True, discovered_by=["arp-unicast"])
    s.add_asset(IP, discovered_by=["nmap-ping", "arp-unicast"])
    s.add_asset(IP, discovered_by=("passive", "nmap-ping"))
    s.add_asset(IP, discovered_by="neighbour")               # one token, not nine letters
    s.add_asset(IP, discovered_by=[])
    s.add_asset(IP, discovered_by=None)
    assert s.assets()[0].discovered_by == ["arp-unicast", "nmap-ping", "passive", "neighbour"]
    assert s.assets()[0].alive is True


def test_discovered_by_is_saved_with_the_asset(tmp_path):
    s = _store(tmp_path)
    s.add_asset(IP, alive=True, discovered_by=["arp-sweep", "passive"])
    s.add_asset("10.0.0.6", alive=True)
    saved = json.loads(s.save().read_text(encoding="utf-8"))
    by_ip = {a["ip"]: a for a in saved["assets"]}
    assert by_ip[IP]["discovered_by"] == ["arp-sweep", "passive"]
    assert by_ip["10.0.0.6"]["discovered_by"] == []


def test_list_fields_union_in_first_seen_order(tmp_path):
    s = _store(tmp_path)
    s.add_asset(IP, open_ports=[443, 22])
    s.add_asset(IP, open_ports=[22, 8080, 443, 80])
    s.add_asset(IP, open_ports=9090)                         # a single value
    s.add_asset(IP, open_ports={7})                          # any collection
    s.add_asset(IP, open_ports=[])
    assert s.assets()[0].open_ports == [443, 22, 8080, 80, 9090, 7]


def test_a_union_does_not_alias_the_callers_list(tmp_path):
    s = _store(tmp_path)
    mine = [22, 80]
    s.add_asset(IP, open_ports=mine)
    mine.append(31337)
    assert s.assets()[0].open_ports == [22, 80]


# --------------------------------------------------------------------------- #
# scalars
# --------------------------------------------------------------------------- #
def test_scalars_overwrite_only_on_a_non_empty_value(tmp_path):
    s = _store(tmp_path)
    s.add_asset(IP, hostname="nas", vendor="Acme", mac="02:00:00:00:00:05", os_guess="Linux 5.x",
                device_type="NAS", device_confidence="medium", os_accuracy=96)
    for empty in (None, "", [], {}):
        s.add_asset(IP, hostname=empty, vendor=empty, mac=empty, os_guess=empty,
                    device_type=empty, device_confidence=empty, os_accuracy=empty)
    a = s.assets()[0]
    assert (a.hostname, a.vendor, a.mac, a.os_guess) == ("nas", "Acme", "02:00:00:00:00:05",
                                                         "Linux 5.x")
    assert (a.device_type, a.device_confidence, a.os_accuracy) == ("NAS", "medium", 96)
    s.add_asset(IP, hostname="nas.lab.example", device_confidence="high")
    a = s.assets()[0]
    assert (a.hostname, a.device_confidence, a.vendor) == ("nas.lab.example", "high", "Acme")


def test_false_and_zero_overwrite_a_scalar(tmp_path):
    # a module that watched a device go away must be able to say so
    s = _store(tmp_path)
    s.add_asset("esp:lab", kind="esp_sensor", alive=True, os_accuracy=90)
    s.add_asset("esp:lab", alive=False, os_accuracy=0)
    a = s.assets()[0]
    assert a.alive is False and a.os_accuracy == 0 and a.kind == "esp_sensor"


def test_unknown_fields_are_ignored_and_the_rest_still_applies(tmp_path, caplog):
    s = _store(tmp_path)
    with caplog.at_level(logging.WARNING, logger="sentinel.store"):
        asset = s.add_asset(IP, hostname="nas", not_a_field=1, discoveredby=["typo"])
    assert asset.hostname == "nas" and not hasattr(asset, "not_a_field")
    assert "not_a_field" in caplog.text and "discoveredby" in caplog.text
    assert asset.discovered_by == []


def test_one_asset_per_address_and_the_stored_object_is_returned(tmp_path):
    s = _store(tmp_path)
    first = s.add_asset(IP, hostname="nas")
    again = s.add_asset(IP)                                  # no fields: a no-op
    assert again is first and [a.ip for a in s.assets()] == [IP]
    assert dataclasses.asdict(first) == dataclasses.asdict(Asset(ip=IP, hostname="nas"))
    s.add_asset("10.0.0.6", ports=[_port(22)])
    assert [a.ip for a in s.assets()] == [IP, "10.0.0.6"]
    assert first.ports == []                                 # no state shared between assets


def test_the_scope_gate_still_keeps_out_of_scope_hosts_out(tmp_path):
    s = _store(tmp_path, scope=["10.0.0.0/24"])
    ghost = s.add_asset("192.168.77.7", alive=True, discovered_by=["passive"],
                        ports=[_port(22)], extra={"k": 1})
    # the caller still gets a usable object back, but nothing foreign is stored
    assert ghost.discovered_by == ["passive"] and ghost.ports == [_port(22)]
    assert s.assets() == []
    s.add_asset(IP, discovered_by=["arp-sweep"])
    assert [a.ip for a in s.assets()] == [IP]


# --------------------------------------------------------------------------- #
# run-level annotations
# --------------------------------------------------------------------------- #
DISCOVERY = {"plan": "standard", "hosts": 3, "elapsed_s": 41.5,
             "by_method": {"arp-unicast": 2, "arp-sweep": 1},
             "known_unresponsive": [{"ip": "10.0.0.99", "mac": "02:00:00:00:00:99"}],
             "notes": ["passive listener unavailable"], "late": []}


def test_annotate_lands_under_stats_and_reads_back(tmp_path):
    s = _store(tmp_path)
    assert s.annotation("discovery") is None
    assert s.annotation("discovery", {}) == {} and s.annotation("discovery", "dflt") == "dflt"
    s.annotate("discovery", DISCOVERY)
    assert s.run.stats["discovery"] == DISCOVERY
    assert s.annotation("discovery") == DISCOVERY
    assert s.annotation("discovery", "dflt") == DISCOVERY
    s.annotate("discovery", {"plan": "quick"})               # the newest record replaces it
    assert s.annotation("discovery") == {"plan": "quick"}
    s.annotate(7, "numbered")                                # keys are always strings in JSON
    assert s.annotation("7") == "numbered" and s.annotation(7) == "numbered"
    assert "7" in s.run.stats and 7 not in s.run.stats


def test_annotations_survive_compute_stats(tmp_path):
    s = _store(tmp_path)
    s.annotate("discovery", DISCOVERY)
    s.annotate("recon", {"timed_out": ["10.0.0.6"], "rescans": []})
    s.add_asset(IP, alive=True)
    s.add_asset("10.0.0.6", alive=False)
    s.add_finding("red.recon_nmap", "open_service", "high", IP, "telnet (23/tcp) open")
    s.add_finding("red.recon_nmap", "open_service", "bogus-severity", IP, "x (1/tcp) open")
    s.run.compute_stats()
    assert s.run.stats == {
        "hosts_up": 1, "assets_total": 2, "findings_total": 2,
        "findings_by_severity": {"info": 1, "low": 0, "medium": 0, "high": 1, "critical": 0},
        "discovery": DISCOVERY, "recon": {"timed_out": ["10.0.0.6"], "rescans": []}}
    # a later recompute (the orchestrator finalises once more) keeps them, and the
    # counters follow the data instead of going stale
    s.add_asset("10.0.0.7", alive=True)
    s.run.compute_stats()
    assert s.run.stats["hosts_up"] == 2 and s.run.stats["assets_total"] == 3
    assert s.annotation("discovery") == DISCOVERY and s.annotation("recon")["timed_out"] == ["10.0.0.6"]


def test_an_annotation_cannot_shadow_a_core_counter(tmp_path):
    s = _store(tmp_path)
    for key in ("hosts_up", "assets_total", "findings_total", "findings_by_severity"):
        s.annotate(key, "spoofed")
    s.add_asset(IP, alive=True)
    s.run.compute_stats()
    assert s.run.stats == {"hosts_up": 1, "assets_total": 1, "findings_total": 0,
                           "findings_by_severity": {"info": 0, "low": 0, "medium": 0,
                                                    "high": 0, "critical": 0}}


def test_compute_stats_without_annotations_is_exactly_the_four_counters(tmp_path):
    # a run that annotates nothing serialises as it always did
    s = _store(tmp_path)
    s.add_asset(IP, alive=True)
    s.run.compute_stats()
    assert list(s.run.stats) == ["hosts_up", "assets_total", "findings_total",
                                 "findings_by_severity"]
    run = RunResult(run_id="r", workflow="w", target="", started_at="x")
    run.stats = None                                         # a hand-built / odd run object
    run.compute_stats()
    assert run.stats["assets_total"] == 0


def test_annotations_survive_save_and_reload(tmp_path):
    s = _store(tmp_path)
    s.annotate("discovery", DISCOVERY)
    s.annotate("unicode", {"note": "Büro-Drucker — 客厅", "tuple": (1, 2)})
    s.add_asset(IP, alive=True, discovered_by=["arp-sweep"])
    path = s.save()                                          # a mid-run checkpoint
    mid = json.loads(path.read_text(encoding="utf-8"))
    assert mid["stats"]["discovery"] == DISCOVERY
    s.run.compute_stats()                                    # ... then the final save
    saved = json.loads(s.save().read_text(encoding="utf-8"))
    assert saved["stats"]["discovery"] == DISCOVERY
    assert saved["stats"]["unicode"] == {"note": "Büro-Drucker — 客厅", "tuple": [1, 2]}
    assert saved["stats"]["hosts_up"] == 1
    # what was saved is what a fresh process reads back, and the same store agrees
    assert saved["stats"] == json.loads(json.dumps(s.to_dict()["stats"]))
    assert [p.name for p in tmp_path.iterdir()] == ["t.json"]   # atomic: no temp files left


def test_half_a_character_is_replaced_and_everything_else_kept(tmp_path):
    s = _store(tmp_path)                                     # json.dumps would write it as it is
    s.annotate("texts", ["a\ud800b", "\udfff", "\U0001f600", "\\ud800", "\\\ud83d", "Büro\\\\"])
    text = s.save().read_text(encoding="utf-8")
    read = json.loads(text)["stats"]["texts"]
    assert read == ["a\ufffdb", "\ufffd", "\U0001f600", "\\ud800", "\\\ufffd", "Büro\\\\"]
    "".join(read).encode("utf-8")                            # what every page has to do


def test_scratch_space_is_not_saved_but_annotations_are(tmp_path):
    s = _store(tmp_path)
    s.set("recon.hosts", ["10.0.0.5"])                       # cross-module handoff only
    s.annotate("recon", {"hosts": ["10.0.0.5"]})
    text = s.save().read_text(encoding="utf-8")
    assert "recon.hosts" not in text
    assert json.loads(text)["stats"] == {"recon": {"hosts": ["10.0.0.5"]}}
    assert s.get("recon.hosts") == ["10.0.0.5"] and s.annotation("recon.hosts") is None


def test_results_of_a_long_step_are_saved_along_the_way(tmp_path, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(store_mod.time, "monotonic", lambda: clock[0])
    st = _store(tmp_path)

    def on_disk():
        data = json.loads(st.path.read_text())
        return len(data["assets"]), len(data["findings"])
    clock[0] += 500
    st.add_asset(ip="10.0.0.1")
    assert not st.path.exists()                       # nobody has asked for a file yet
    st.save()
    clock[0] += store_mod.AUTOSAVE_SECONDS - 1
    st.add_asset(ip="10.0.0.2")
    assert on_disk() == (1, 0)
    clock[0] += 1
    st.add_finding("m", "t", "low", "10.0.0.2", "a")
    assert on_disk() == (2, 1)
    st.add_asset(ip="10.0.0.3")
    assert on_disk() == (2, 1)                        # not after every result
    clock[0] += store_mod.AUTOSAVE_SECONDS
    st.add_asset(ip="10.0.0.1", hostname="nas")       # news about a known host counts too
    assert on_disk() == (3, 1)


def test_a_failing_autosave_neither_breaks_the_step_nor_repeats(tmp_path, monkeypatch):
    clock, tries = [1000.0], []
    monkeypatch.setattr(store_mod.time, "monotonic", lambda: clock[0])
    st = _store(tmp_path)
    st.save()

    def full(*a):
        tries.append(1)
        raise OSError("no space left")
    monkeypatch.setattr(store_mod.os, "replace", full)
    clock[0] += store_mod.AUTOSAVE_SECONDS
    for n in range(5):
        st.add_asset(ip=f"10.0.0.{n + 1}")
    assert len(tries) == 1 and len(st.assets()) == 5
    with pytest.raises(OSError):
        st.save()                                     # a checkpoint still says so


def test_saving_twice_overwrites_atomically(tmp_path):
    s = _store(tmp_path)
    s.annotate("recon", {"pass": 1})
    s.save()
    s.annotate("recon", {"pass": 2})
    s.add_asset(IP, ports=[_port(22)])
    saved = json.loads(s.save().read_text(encoding="utf-8"))
    assert saved["stats"]["recon"] == {"pass": 2} and saved["assets"][0]["ports"] == [_port(22)]
    assert sorted(p.name for p in tmp_path.iterdir()) == ["t.json"]


# --------------------------------------------------------------------------- #
# a run JSON written before v5 still loads
# --------------------------------------------------------------------------- #
# Exactly as the pre-v5 engine wrote it: assets without discovered_by, stats with
# the four counters only. The second asset is older still (no enriched fields).
OLD_RUN = {
    "schema_version": 1,
    "run_id": "2026-11-01_09-00_quick-recon_10.0.0.0-24_0ld001",
    "workflow": "quick_recon", "target": "10.0.0.0/24",
    "started_at": "2026-11-01T09:00:00Z", "finished_at": "2026-11-01T09:03:00Z",
    "findings": [
        {"finding_id": "f-0001", "module": "red.recon_nmap", "type": "open_service",
         "severity": "high", "target": "10.0.0.8", "title": "telnet (23/tcp) open",
         "detail": "cleartext credentials", "evidence": "23/tcp telnet",
         "timestamp": "2026-11-01T09:01:00Z", "tags": ["network", "open_service"]}],
    "assets": [
        {"ip": "10.0.0.8", "alive": True, "mac": "02:00:00:00:00:08", "vendor": "Acme",
         "hostname": "", "open_ports": [23, 80], "os_guess": "Linux", "os_accuracy": 90,
         "device_type": "Networked host", "device_confidence": "low", "device_reasoning": "x",
         "ports": [{"port": 23, "proto": "tcp", "state": "open", "service": "telnet",
                    "product": "", "version": "", "extrainfo": "", "banner": ""},
                   {"port": 80, "proto": "tcp", "state": "open", "service": "http",
                    "product": "lighttpd", "version": "1.4.59", "extrainfo": "",
                    "banner": "lighttpd 1.4.59"}],
         "scripts": {}, "tls": {}, "http": {}, "kind": "host", "ssid": "", "channel": "",
         "encryption": "", "signal": "", "extra": {}},
        {"ip": "10.0.0.9", "alive": True, "mac": "", "vendor": "", "hostname": "",
         "open_ports": [22], "os_guess": ""}],
    "stats": {"hosts_up": 2, "assets_total": 2, "findings_total": 1,
              "findings_by_severity": {"info": 0, "low": 0, "medium": 0, "high": 1,
                                       "critical": 0}},
}


def _config(tmp_path) -> Config:
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    return cfg


def _write_old(cfg) -> None:
    (cfg.results_dir / f"{OLD_RUN['run_id']}.json").write_text(json.dumps(OLD_RUN),
                                                               encoding="utf-8")


def _new_run(cfg) -> Store:
    """Today's run of the same workflow + target, written by the v5 store."""
    run = RunResult(run_id="2026-12-22_10-00_quick-recon_10.0.0.0-24_new001",
                    workflow="quick_recon", target="10.0.0.0/24",
                    started_at="2026-12-22T10:00:00Z")
    store = Store(run, cfg.results_dir / f"{run.run_id}.json")
    store.add_asset("10.0.0.8", alive=True, open_ports=[23, 80, 6053],
                    discovered_by=["arp-unicast", "nmap-ping"],
                    ports=[_port(23, state="open", service="telnet"),
                           _port(80, state="open", service="http", product="lighttpd",
                                 version="1.4.76"),
                           _port(6053, state="open", service="esphome-api")])
    store.add_asset("10.0.0.31", alive=True, open_ports=[6053], discovered_by=["passive"])
    store.add_finding("red.recon_nmap", "open_service", "high", "10.0.0.8", "telnet (23/tcp) open")
    store.annotate("discovery", DISCOVERY)
    run.finished_at = "2026-12-22T10:05:00Z"
    run.compute_stats()
    store.save()
    return store


def test_old_assets_and_runs_still_construct_with_every_new_field_defaulted():
    full, minimal = (Asset(**a) for a in OLD_RUN["assets"])
    assert full.discovered_by == [] and minimal.discovered_by == []
    assert (minimal.ports, minimal.scripts, minimal.extra, minimal.kind) == ([], {}, {}, "host")
    assert minimal.os_accuracy is None and minimal.device_type == ""
    run = RunResult(**{**OLD_RUN, "assets": [full, minimal],
                       "findings": [Finding(**f) for f in OLD_RUN["findings"]]})
    before = dict(run.stats)
    run.compute_stats()
    assert run.stats == before                               # nothing new appears in old stats
    # and a re-serialised old run only GAINS the additive field
    again = dataclasses.asdict(run)
    assert again["assets"][1]["discovered_by"] == []
    assert {k: v for k, v in again["assets"][0].items() if k != "discovered_by"} == OLD_RUN["assets"][0]


def test_the_store_can_continue_from_old_assets(tmp_path):
    run = RunResult(run_id="t", workflow="w", target="10.0.0.0/24", started_at="x",
                    assets=[Asset(**a) for a in OLD_RUN["assets"]])
    s = Store(run, tmp_path / "t.json")
    s.add_asset("10.0.0.8", discovered_by=["arp-sweep"],
                ports=[_port(80, version="1.4.76"), _port(6053, service="esphome-api")])
    a = s.assets()[0]
    assert a.discovered_by == ["arp-sweep"] and a.open_ports == [23, 80]
    assert [(p["port"], p.get("version", "")) for p in a.ports] == [(23, ""), (80, "1.4.76"),
                                                                     (6053, "")]
    assert a.ports[1]["product"] == "lighttpd"               # kept from the old record


def test_old_run_json_loads_through_the_report_loader(tmp_path):
    from reporting import report_engine
    cfg = _config(tmp_path)
    _write_old(cfg)
    assert report_engine.load_run(OLD_RUN["run_id"], cfg) == OLD_RUN
    assert report_engine.load_run("latest", cfg) == OLD_RUN
    new = _new_run(cfg)
    loaded = report_engine.load_run(new.run.run_id, cfg)
    assert loaded["assets"][0]["discovered_by"] == ["arp-unicast", "nmap-ping"]
    assert loaded["stats"]["discovery"] == DISCOVERY and loaded["stats"]["hosts_up"] == 2
    # readers use .get() with a default: the same line works on both generations
    old = report_engine.load_run(OLD_RUN["run_id"], cfg)
    for run in (old, loaded):
        for asset in run["assets"]:
            assert isinstance(asset.get("discovered_by", []), list)
        assert isinstance(run["stats"].get("discovery", {}), dict)
    with pytest.raises(FileNotFoundError):
        report_engine.load_run("no-such-run", cfg)


def test_old_and_new_runs_load_together_and_diff(tmp_path):
    from reporting import history
    cfg = _config(tmp_path)
    _write_old(cfg)
    new = _new_run(cfg)
    (cfg.results_dir / "corrupt.json").write_text("{ not json", encoding="utf-8")
    (cfg.results_dir / ".tmp-half-written.json").write_text("{}", encoding="utf-8")
    runs = history.load_all_runs(cfg)
    assert [r["run_id"] for r in runs] == [new.run.run_id, OLD_RUN["run_id"]]   # newest first
    current = new.to_dict()
    assert history.previous_run(current, cfg) == OLD_RUN
    diff = history.diff_runs(current, OLD_RUN)
    assert diff["has_previous"] is True and diff["previous_run_id"] == OLD_RUN["run_id"]
    assert diff["new"] == 0 and diff["resolved"] == 0        # the same telnet finding
    assert history.previous_run(OLD_RUN, cfg) is None        # nothing older than the old one


def test_baseline_diffs_a_v5_run_against_a_pre_v5_run(tmp_path):
    from core import baseline
    cfg = _config(tmp_path)
    _write_old(cfg)
    new = _new_run(cfg)
    summary = baseline.compute_changes(new.to_dict(), OLD_RUN)
    assert summary["has_previous"] is True and summary["previous_run_id"] == OLD_RUN["run_id"]
    assert summary["new_hosts"] == ["10.0.0.31"]
    assert {"host": "10.0.0.8", "port": "6053"} in summary["new_services"]
    assert {"host": "10.0.0.8", "port": "23"} not in summary["new_services"]
    assert summary["changed_versions"] == [{"host": "10.0.0.8", "port": "80",
                                            "from": "lighttpd 1.4.59", "to": "lighttpd 1.4.76"}]
    # the other way round (an old run "after" a new one) must not raise either
    back = baseline.compute_changes(OLD_RUN, new.to_dict())
    assert back["new_hosts"] == ["10.0.0.9"]

    # the terminal pass itself: finds the old run on disk and records the changes
    ctx = SimpleNamespace(config=cfg, store=new, log=logging.getLogger("test.baseline"))
    baseline.run_baseline(ctx)
    changes = {(f.type, f.target) for f in new.findings() if f.module == "core.baseline"}
    assert ("change_new_host", "10.0.0.31") in changes
    assert ("change_service_version", "10.0.0.8") in changes
    assert new.get("baseline")["previous_run_id"] == OLD_RUN["run_id"]
    assert new.annotation("discovery") == DISCOVERY          # untouched by the pass


def test_old_and_new_runs_load_into_the_dashboards_inventory(tmp_path):
    from dashboard import assets
    cfg = _config(tmp_path)
    _write_old(cfg)
    _new_run(cfg)
    by_ip = {h["ip"]: h for h in assets.compute(cfg)}
    assert set(by_ip) == {"10.0.0.8", "10.0.0.9", "10.0.0.31"}
    assert by_ip["10.0.0.9"]["open_ports"] == [22]           # only the pre-v5 run saw it
    assert by_ip["10.0.0.31"]["last_seen"] == "2026-12-22T10:00:00Z"
    old = json.loads((cfg.results_dir / f"{OLD_RUN['run_id']}.json").read_text(encoding="utf-8"))
    assert old == OLD_RUN                                    # reading never rewrites a run
