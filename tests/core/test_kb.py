"""Knowledge base (core/kb.py) — add/merge/dedup, confidence rules, attribute
backfill, per-run isolation, incremental reads, WAL round-trip, and the
fact_added event. No network/hardware; pure SQLite in a tmp path."""
from __future__ import annotations

from core.events import EventBus
from core.kb import FACT_KINDS, Fact, KnowledgeBase, RunKB, make_key


def _kb(tmp_path, events=None) -> KnowledgeBase:
    return KnowledgeBase(tmp_path / "state" / "kb.sqlite", events=events)


# --- key derivation -------------------------------------------------------
def test_make_key_per_kind():
    assert make_key("host", {"ip": "10.0.0.5"}) == "10.0.0.5"
    assert make_key("service", {"host": "10.0.0.5", "port": 443, "proto": "tcp"}) == "10.0.0.5|443|tcp"
    assert make_key("web_app", {"host": "h", "port": 80, "path": "/admin"}) == "h|80|/admin"
    assert make_key("tls_cert", {"host": "h", "port": 8443}) == "h|8443"
    assert make_key("wifi_ap", {"bssid": "AA:BB"}) == "AA:BB"
    assert make_key("ble_device", {"mac": "11:22"}) == "11:22"
    assert make_key("observation", {"type": "note", "hash": "abc"}, "blue.x") == "blue.x|note|abc"


def test_make_key_missing_parts_are_empty_not_fabricated():
    # absent port/proto -> empty segments, stable + comparable
    assert make_key("service", {"host": "h"}) == "h||"


# --- insert ---------------------------------------------------------------
def test_add_returns_stored_fact(tmp_path):
    kb = _kb(tmp_path)
    f = kb.add_fact("runA", "host", {"ip": "10.0.0.1"}, source_module="red.recon_nmap",
                    confidence=0.9)
    assert isinstance(f, Fact)
    assert f.key == "10.0.0.1" and f.seq >= 1 and f.id is not None
    assert f.first_seen and f.last_seen and f.confidence == 0.9
    kb.close()


def test_add_rejects_unknown_kind(tmp_path):
    kb = _kb(tmp_path)
    try:
        kb.add_fact("runA", "banana", {"x": 1})
        assert False, "expected ValueError for unknown kind"
    except ValueError:
        pass
    kb.close()


# --- merge / dedup per key ------------------------------------------------
def test_dedup_by_identity_for_every_kind(tmp_path):
    kb = _kb(tmp_path)
    samples = {
        "host": {"ip": "10.0.0.1"},
        "service": {"host": "10.0.0.1", "port": 22, "proto": "tcp"},
        "web_app": {"host": "10.0.0.1", "port": 80, "path": "/"},
        "tls_cert": {"host": "10.0.0.1", "port": 443},
        "wifi_ap": {"bssid": "AA:BB:CC"},
        "ble_device": {"mac": "DE:AD:BE"},
        "observation": {"type": "t", "hash": "h"},
        "vuln": {"host": "10.0.0.1", "port": 443, "cve": "CVE-2021-41773"},
    }
    assert set(samples) == set(FACT_KINDS)
    for kind, attrs in samples.items():
        kb.add_fact("runA", kind, attrs, source_module="m")
        kb.add_fact("runA", kind, attrs, source_module="m")   # re-add same identity
        got = kb.get_facts("runA", kind)
        assert len(got) == 1, f"{kind} did not dedup"
    kb.close()


def test_merge_backfills_missing_attributes(tmp_path):
    kb = _kb(tmp_path)
    kb.add_fact("runA", "host", {"ip": "10.0.0.1"}, confidence=0.5)
    kb.add_fact("runA", "host", {"ip": "10.0.0.1", "os_guess": "Linux", "mac": "AA"},
                confidence=0.5)
    f = kb.get_facts("runA", "host")[0]
    assert f.attributes["os_guess"] == "Linux" and f.attributes["mac"] == "AA"
    kb.close()


def test_merge_never_downgrades_confidence(tmp_path):
    kb = _kb(tmp_path)
    kb.add_fact("runA", "host", {"ip": "10.0.0.1"}, confidence=0.9)
    kb.add_fact("runA", "host", {"ip": "10.0.0.1"}, confidence=0.2)
    f = kb.get_facts("runA", "host")[0]
    assert f.confidence == 0.9           # stays at the higher value
    kb.close()


def test_merge_does_not_overwrite_higher_confidence_attribute(tmp_path):
    kb = _kb(tmp_path)
    kb.add_fact("runA", "host", {"ip": "10.0.0.1", "os_guess": "Linux"}, confidence=0.9)
    # lower-confidence contradictory value must NOT win
    kb.add_fact("runA", "host", {"ip": "10.0.0.1", "os_guess": "Windows"}, confidence=0.3)
    f = kb.get_facts("runA", "host")[0]
    assert f.attributes["os_guess"] == "Linux"
    # higher-confidence contradictory value DOES win
    kb.add_fact("runA", "host", {"ip": "10.0.0.1", "os_guess": "BSD"}, confidence=0.95)
    f = kb.get_facts("runA", "host")[0]
    assert f.attributes["os_guess"] == "BSD" and f.confidence == 0.95
    kb.close()


def test_confidence_clamped(tmp_path):
    kb = _kb(tmp_path)
    f = kb.add_fact("runA", "host", {"ip": "1.1.1.1"}, confidence=5.0)
    assert f.confidence == 1.0
    g = kb.add_fact("runA", "host", {"ip": "2.2.2.2"}, confidence=-3.0)
    assert g.confidence == 0.0
    kb.close()


# --- per-run isolation ----------------------------------------------------
def test_per_run_isolation(tmp_path):
    kb = _kb(tmp_path)
    kb.add_fact("runA", "host", {"ip": "10.0.0.1"})
    kb.add_fact("runB", "host", {"ip": "10.0.0.2"})
    a = kb.get_facts("runA")
    b = kb.get_facts("runB")
    assert [f.attributes["ip"] for f in a] == ["10.0.0.1"]
    assert [f.attributes["ip"] for f in b] == ["10.0.0.2"]
    # same identity in two runs are two distinct rows
    kb.add_fact("runA", "host", {"ip": "9.9.9.9"})
    kb.add_fact("runB", "host", {"ip": "9.9.9.9"})
    assert len(kb.get_facts("runA", "host")) == 2
    assert len(kb.get_facts("runB", "host")) == 2
    kb.close()


# --- incremental reads ----------------------------------------------------
def test_facts_since_incremental(tmp_path):
    kb = _kb(tmp_path)
    f1 = kb.add_fact("runA", "host", {"ip": "10.0.0.1"})
    f2 = kb.add_fact("runA", "host", {"ip": "10.0.0.2"})
    # everything after f1
    after = kb.facts_since("runA", f1.seq)
    assert [f.attributes["ip"] for f in after] == ["10.0.0.2"]
    # nothing after the latest
    assert kb.facts_since("runA", f2.seq) == []
    # a merge bumps seq so the updated fact resurfaces for re-evaluation
    watermark = kb.max_seq("runA")
    kb.add_fact("runA", "host", {"ip": "10.0.0.1", "os_guess": "Linux"})
    resurfaced = kb.facts_since("runA", watermark)
    assert [f.attributes["ip"] for f in resurfaced] == ["10.0.0.1"]
    kb.close()


def test_get_facts_attribute_filter(tmp_path):
    kb = _kb(tmp_path)
    kb.add_fact("runA", "service", {"host": "h", "port": 22, "proto": "tcp", "name": "ssh"})
    kb.add_fact("runA", "service", {"host": "h", "port": 443, "proto": "tcp", "name": "https"})
    https = kb.get_facts("runA", "service", name="https")
    assert len(https) == 1 and https[0].attributes["port"] == 443
    # int filter matches stringified stored value
    by_port = kb.get_facts("runA", "service", port=22)
    assert len(by_port) == 1 and by_port[0].attributes["name"] == "ssh"
    kb.close()


# --- WAL open/close round-trip --------------------------------------------
def test_wal_round_trip_persists(tmp_path):
    path = tmp_path / "state" / "kb.sqlite"
    kb = KnowledgeBase(path)
    kb.add_fact("runA", "host", {"ip": "10.0.0.1", "os_guess": "Linux"}, confidence=0.7)
    kb.close()
    # reopen the same file — facts survive, WAL journal mode active
    kb2 = KnowledgeBase(path)
    got = kb2.get_facts("runA", "host")
    assert len(got) == 1 and got[0].attributes["os_guess"] == "Linux"
    mode = kb2._conn.execute("PRAGMA journal_mode").fetchone()[0]
    assert str(mode).lower() == "wal"
    ver = kb2._conn.execute("PRAGMA user_version").fetchone()[0]
    assert ver == 1
    kb2.close()


# --- events ---------------------------------------------------------------
def test_fact_added_event_emitted(tmp_path):
    seen = []
    bus = EventBus()
    bus.subscribe("fact_added", lambda topic, payload: seen.append(payload))
    kb = _kb(tmp_path, events=bus)
    kb.add_fact("runA", "host", {"ip": "10.0.0.1"})
    kb.add_fact("runA", "host", {"ip": "10.0.0.1", "mac": "AA"})   # merge
    assert len(seen) == 2
    assert seen[0]["merged"] is False and seen[0]["kind"] == "host"
    assert seen[1]["merged"] is True
    kb.close()


# --- per-run facade -------------------------------------------------------
def test_run_kb_facade_binds_run_id(tmp_path):
    kb = _kb(tmp_path)
    run = RunKB(kb, "runA")
    run.add_fact("host", {"ip": "10.0.0.1"})
    assert run.run_id == "runA"
    assert [f.attributes["ip"] for f in run.get_facts("host")] == ["10.0.0.1"]
    assert run.get_facts() and run.max_seq() >= 1
    # the bound run never sees another run's facts
    kb.add_fact("runB", "host", {"ip": "10.0.0.2"})
    assert len(run.get_facts("host")) == 1
    kb.close()
