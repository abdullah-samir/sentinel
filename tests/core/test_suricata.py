"""Suricata eve.json parser + ruleset updater (S2), fixture-driven; no network."""
from __future__ import annotations

import shutil
from pathlib import Path

from core.config import Config
from core.suricata import (load_eve, parse_eve, ruleset_meta, ruleset_present,
                           update_ruleset)

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "suricata"
RULES = FIX / "rules" / "suricata.rules"


def _events():
    return load_eve(FIX / "eve.json")


def test_only_alerts_parsed_with_severity_map():
    r = parse_eve(_events(), scope=["10.10.1.0/24"])
    assert len(r.findings) == 2                 # the two alerts; stats/dns ignored
    by_target = {f["target"]: f for f in r.findings}
    assert by_target["10.10.1.5"]["severity"] == "high"    # alert.severity 1
    assert by_target["8.8.8.8"]["severity"] == "low"       # alert.severity 3
    assert by_target["10.10.1.5"]["type"] == "ids_alert"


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
    r = parse_eve(_events(), scope=["10.10.1.0/24"])
    by_ip = {h["ip"]: h for h in r.hosts}
    assert by_ip["10.10.1.5"]["in_scope"] is True
    assert by_ip["8.8.8.8"]["in_scope"] is False
    svc = {(s["host"], str(s["port"])) for s in r.services}
    assert ("10.10.1.5", "80") in svc


def test_max_records_cap():
    r = parse_eve(_events(), max_records=1)
    assert len(r.findings) == 1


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
