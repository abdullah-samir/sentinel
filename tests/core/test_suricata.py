"""Suricata eve.json parser + ruleset updater (S2), fixture-driven; no network."""
from __future__ import annotations

import shutil
from pathlib import Path

import json

import pytest

from core.config import Config
from core.scope import HostFilter
from core.suricata import (load_eve, parse_eve, read_eve, ruleset_meta, ruleset_present,
                           update_ruleset)

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "suricata"
RULES = FIX / "rules" / "suricata.rules"


def _events():
    return load_eve(FIX / "eve.json")


OWN = "10.0.0.99"
SCOPE = ["10.0.0.0/24"]
ATTACK, POLICY = "Web Application Attack", "Potential Corporate Privacy Violation"


def _alert(src, dst, *, category=POLICY, sig="ET TEST rule", sid=1, proto="TCP", **over):
    (sip, sport), (dip, dport) = src, dst
    return {"event_type": "alert", "src_ip": sip, "src_port": sport, "dest_ip": dip,
            "dest_port": dport, "proto": proto,
            "alert": {"signature": sig, "signature_id": sid, "category": category,
                      "severity": 2, **over.pop("alert", {})}, **over}


def _parse(*events, scope=SCOPE, **kw):
    return parse_eve(events, scope=scope,
                     hosts=HostFilter(scope, own=[OWN], networks=["10.0.0.0/24"]), **kw)


def _target(*args, **kw):
    (f,) = _parse(_alert(*args, **kw)).findings
    return f["target"]


def test_only_alerts_parsed_with_severity_map():
    r = parse_eve(_events(), scope=["10.0.0.0/24"])
    assert len(r.findings) == 2                 # the two alerts; stats/dns ignored
    by_target = {f["target"]: f for f in r.findings}
    assert by_target["10.0.0.5"]["severity"] == "high"    # alert.severity 1
    # An informational alert about a DNS query is filed under the machine that asked,
    # not under the public resolver it asked.
    assert by_target["10.0.0.9"]["severity"] == "low"      # alert.severity 3
    assert by_target["10.0.0.5"]["type"] == "ids_alert"


def test_non_alert_events_ignored():
    # only-stats/dns input -> nothing
    r = parse_eve([{"event_type": "stats"}, {"event_type": "dns"}])
    assert r.findings == [] and r.observations == []


def test_payload_redacted_from_evidence():
    r = parse_eve(_events())
    blob = " ".join(f["evidence"] for f in r.findings)
    assert "etc/passwd" not in blob             # payload_printable never copied
    assert "SID=2034567" in blob                # signature id IS shown


def test_scope_and_service_facts():
    r = parse_eve(_events(), scope=["10.0.0.0/24"])
    by_ip = {h["ip"]: h for h in r.hosts}
    assert by_ip["10.0.0.5"]["in_scope"] is True
    assert "8.8.8.8" not in by_ip               # external: not in this inventory
    assert [(s["host"], s["port"], s["name"]) for s in r.services] == [("10.0.0.5", 80, "http")]


def test_max_records_cap():
    r = parse_eve(_events(), max_records=1)
    assert len(r.findings) == 1


# --- who an alert is about ---------------------------------------------------
def test_alert_is_filed_under_the_machine_it_is_about():
    a, b, ext = ("10.0.0.7", 40000), ("10.0.0.5", 80), ("8.8.8.8", 443)
    assert _target(a, b, category=ATTACK) == "10.0.0.5"        # the attacked server
    assert _target(a, b, category=POLICY) == "10.0.0.7"        # who did it
    assert _target(a, ("10.0.0.255", 57621), category=ATTACK) == "10.0.0.7"
    assert _target(a, ("224.0.0.251", 5353)) == "10.0.0.7"
    assert _target(ext, b, category=ATTACK) == "10.0.0.5"
    assert _target(a, ext, category=ATTACK) == "10.0.0.7"      # the only one in scope
    assert _target(ext, ("8.8.4.4", 53)) == "(network)"        # nobody's in particular


def test_alert_on_a_reply_is_about_the_client_that_asked():
    reply = _alert(("10.0.0.5", 80), ("10.0.0.7", 40000), direction="to_client",
                   category="Malware Command and Control Activity Detected")
    r = _parse(reply)
    assert r.findings[0]["target"] == "10.0.0.7"
    # and the service is the server's port, not the client's 40000
    assert [(s["host"], s["port"]) for s in r.services] == [("10.0.0.5", 80)]


def test_rule_that_names_its_target_wins():
    assert _target(("10.0.0.7", 40000), ("10.0.0.5", 80), category=ATTACK,
                   alert={"target": {"ip": "10.0.0.7", "port": 40000}}) == "10.0.0.7"
    assert _target(("10.0.0.7", 40000), ("10.0.0.5", 80), category=ATTACK,
                   alert={"target": {"ip": "8.8.8.8"}}) == "10.0.0.5"


def test_alerts_set_off_by_the_appliance_are_counted_not_reported():
    r = _parse(_alert((OWN, 46509), ("10.0.0.1", 53), proto="UDP"),
               _alert((OWN, 50000), ("10.0.0.5", 80), category=ATTACK),
               _alert(("8.8.8.8", 40000), (OWN, 22), category=ATTACK))
    assert (r.alerts, r.own) == (3, 2)
    # An attack ON the appliance is reported, without making it a host.
    assert [f["target"] for f in r.findings] == ["(appliance)"]
    assert r.hosts == []


def test_repeats_become_one_finding_with_a_count():
    same = [_alert(("10.0.0.7", 40000 + i), ("10.0.0.5", 80), category=ATTACK)
            for i in range(4)]
    r = _parse(*same, _alert(("10.0.0.8", 40000), ("10.0.0.5", 80), category=ATTACK))
    assert len(r.findings) == 2 and r.alerts == 5
    assert sorted("seen=4x" in f["evidence"] for f in r.findings) == [False, True]


# --- hosts and services out of alerts ---------------------------------------
@pytest.mark.parametrize("event,hosts,services", [
    # the sender exists; whether the other side does is unknown until it answers
    (_alert(("10.0.0.7", 40000), ("10.0.0.5", 80)), ["10.0.0.7"], []),
    (_alert(("10.0.0.7", 40000), ("10.0.0.5", 80), flow={"pkts_toclient": 3}),
     ["10.0.0.5", "10.0.0.7"], [("10.0.0.5", 80)]),
    # an ephemeral port is the client's end, whatever direction eve gives
    (_alert(("10.0.0.5", 53), ("10.0.0.7", 58846), proto="UDP", flow={"pkts_toclient": 1}),
     ["10.0.0.5", "10.0.0.7"], []),
    (_alert(("10.0.0.7", 57621), ("10.0.0.255", 57621), proto="UDP"), ["10.0.0.7"], []),
    (_alert(("0.0.0.0", 68), ("255.255.255.255", 67), proto="UDP"), [], []),
    # Suricata 7 names the flow's real client and server
    (_alert(("10.0.0.5", 80), ("10.0.0.7", 40000),
            flow={"src_ip": "10.0.0.7", "src_port": 40000, "dest_ip": "10.0.0.5",
                  "dest_port": 80, "pkts_toclient": 2}),
     ["10.0.0.5", "10.0.0.7"], [("10.0.0.5", 80)]),
])
def test_hosts_and_services_from_alerts(event, hosts, services):
    r = _parse(event)
    assert [h["ip"] for h in r.hosts] == hosts
    assert [(s["host"], s["port"]) for s in r.services] == services


# --- reading eve.json --------------------------------------------------------
def test_alert_after_thousands_of_other_events_is_not_lost(tmp_path, caplog):
    p = tmp_path / "eve.json"
    with p.open("w") as fh:
        for _ in range(6000):
            fh.write('{"event_type":"flow","src_ip":"10.0.0.7","flow":{"alerted":false}}\n')
        fh.write("{broken alert line\n")
        for i in range(3):
            fh.write(json.dumps(_alert(("10.0.0.7", 40000), ("10.0.0.5", 80 + i))) + "\n")
        fh.write('{"event_type":"stats","stats":{"decoder":{"pkts":10}}}\n')
        fh.write(json.dumps({"event_type": "stats", "stats": {
            "decoder": {"pkts": 6100}, "capture": {"kernel_drops": 7},
            "detect": {"engines": [{"id": 0, "rules_loaded": 53640}]}}}) + "\n")
    eve = read_eve(p, max_alerts=5000)
    assert (len(eve.alerts), eve.total, eve.dropped) == (3, 3, 0)
    assert (eve.packets, eve.packets_lost, eve.rules) == (6100, 7, 53640)   # the last one
    # The cap counts alerts, and hitting it is said out loud.
    eve = read_eve(p, max_alerts=2)
    assert (len(eve.alerts), eve.total, eve.dropped) == (2, 3, 1)
    assert "only the first 2" in caplog.text


def test_missing_eve_is_distinguishable_from_an_empty_one(tmp_path):
    assert read_eve(tmp_path / "eve.json").present is False
    (tmp_path / "eve.json").write_text("")
    eve = read_eve(tmp_path / "eve.json")
    assert eve.present is True and eve.packets is None and eve.rules is None


# --- ruleset updater (ids-update engine) ----------------------------------
def test_update_ruleset_installs_and_meta(tmp_path):
    cfg = Config(root=tmp_path)
    cfg.ids_ruleset_dir = "data/state/suricata-rules"

    def fetch(stage):
        shutil.copy(RULES, stage / "suricata.rules")

    report = update_ruleset(cfg, fetch=fetch, now="2026-12-04T00:00:00Z")
    assert report["status"] == "ok"
    assert report["count"] == 2                 # two non-comment/non-blank rules
    assert ruleset_present(cfg) is True
    assert ruleset_meta(cfg)["date"] == "2026-12-04T00:00:00Z"


def test_failing_update_keeps_prior(tmp_path):
    cfg = Config(root=tmp_path)
    # seed a prior cache
    dest = tmp_path / "data" / "state" / "suricata-rules"
    dest.mkdir(parents=True)
    (dest / "suricata.rules").write_text("alert ip any any -> any any (sid:1;)\n",
                                         encoding="utf-8")

    def boom(stage):
        raise RuntimeError("suricata-update failed (offline)")

    report = update_ruleset(cfg, fetch=boom)
    assert report["status"] == "error"
    assert report["kept_prior"] is True
    assert (dest / "suricata.rules").exists()   # prior cache untouched


def test_empty_fetch_is_error(tmp_path):
    cfg = Config(root=tmp_path)
    report = update_ruleset(cfg, fetch=lambda stage: None)   # no rules written
    assert report["status"] == "error"
