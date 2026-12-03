"""Trigger engine (core/triggers.py): load/validate, rule matching, task
construction, deterministic proposal order, and every guardrail (scope-lock
fail-closed, budgets, dedup, offensive gate, fanout). No real scans."""
from __future__ import annotations

import pytest

from core import registry
from core.config import Config
from core.kb import Fact
from core.triggers import (
    Rule,
    TriggerConfigError,
    TriggerEngine,
    TriggerGuardrails,
    TriggerTask,
    build_task,
    load_rules,
    rule_matches,
    scope_lock_ok,
)

# A real, registered, non-offensive module to use as a rule's run target.
REAL_MODULE = "blue.capture_tshark"


@pytest.fixture(scope="module")
def registered():
    return set(registry.discover(force=True))


def _write(tmp_path, text: str):
    p = tmp_path / "triggers.yaml"
    p.write_text(text, encoding="utf-8")
    return p


def _fact(kind, attrs, key=None):
    from core.kb import make_key
    return Fact(run_id="r", kind=kind, key=key or make_key(kind, attrs), attributes=attrs)


# --- load / validate ------------------------------------------------------
def test_missing_file_is_empty_ruleset(tmp_path, registered):
    assert load_rules(Config(), registered, path=tmp_path / "nope.yaml") == []


def test_empty_file_is_empty_ruleset(tmp_path, registered):
    assert load_rules(Config(), registered, path=_write(tmp_path, "")) == []
    assert load_rules(Config(), registered, path=_write(tmp_path, "rules: []")) == []
    assert load_rules(Config(), registered, path=_write(tmp_path, "rules:\n")) == []


def test_shipped_triggers_yaml_loads(registered):
    # the shipped file must parse cleanly against the real registry; from P2 it
    # ships detection + vuln rules, every one targeting a registered module
    rules = load_rules(Config(), registered)
    by_id = {r.id: r for r in rules}
    assert {"detect-web-service", "detect-tls-service", "vuln-match-service"} <= set(by_id)
    assert by_id["vuln-match-service"].run == "blue.vuln_match"
    assert all(r.run in registered for r in rules)


def test_unregistered_run_module_rejected_at_load(tmp_path, registered):
    text = ("rules:\n"
            "  - id: bad\n"
            "    when: {kind: service, match: {name: {in: [https]}}}\n"
            "    run: red.does_not_exist\n")
    with pytest.raises(TriggerConfigError) as e:
        load_rules(Config(), registered, path=_write(tmp_path, text))
    assert "not registered" in str(e.value)


def test_unknown_kind_rejected_at_load(tmp_path, registered):
    text = (f"rules:\n  - id: bad\n    when: {{kind: banana}}\n    run: {REAL_MODULE}\n")
    with pytest.raises(TriggerConfigError) as e:
        load_rules(Config(), registered, path=_write(tmp_path, text))
    assert "when.kind" in str(e.value)


def test_malformed_rules_rejected_at_load(tmp_path, registered):
    # missing id
    with pytest.raises(TriggerConfigError):
        load_rules(Config(), registered, path=_write(
            tmp_path, f"rules:\n  - when: {{kind: host}}\n    run: {REAL_MODULE}\n"))
    # missing when
    with pytest.raises(TriggerConfigError):
        load_rules(Config(), registered, path=_write(
            tmp_path, f"rules:\n  - id: x\n    run: {REAL_MODULE}\n"))
    # rules not a list
    with pytest.raises(TriggerConfigError):
        load_rules(Config(), registered, path=_write(tmp_path, "rules: {a: 1}"))
    # duplicate ids
    text = (f"rules:\n"
            f"  - id: dup\n    when: {{kind: host}}\n    run: {REAL_MODULE}\n"
            f"  - id: dup\n    when: {{kind: host}}\n    run: {REAL_MODULE}\n")
    with pytest.raises(TriggerConfigError):
        load_rules(Config(), registered, path=_write(tmp_path, text))


def test_well_formed_rule_parses(tmp_path, registered):
    text = (f"rules:\n"
            f"  - id: good\n"
            f"    when:\n"
            f"      kind: service\n"
            f"      match: {{name: {{in: [https, http-proxy]}}}}\n"
            f"    run: {REAL_MODULE}\n"
            f"    target_from: host\n"
            f"    port_from: port\n"
            f"    options: {{quick: true}}\n"
            f"    tags: [tls]\n"
            f"    max_fanout: 5\n")
    rules = load_rules(Config(), registered, path=_write(tmp_path, text))
    assert len(rules) == 1
    r = rules[0]
    assert r.id == "good" and r.when_kind == "service" and r.run == REAL_MODULE
    assert r.target_from == "host" and r.port_from == "port"
    assert r.options == {"quick": True} and r.tags == ["tls"] and r.max_fanout == 5


# --- matching -------------------------------------------------------------
def test_rule_matches_in_operator():
    r = Rule(id="r", when_kind="service", run="m", match={"name": {"in": ["https"]}})
    assert rule_matches(r, _fact("service", {"host": "h", "port": 443, "name": "https"}))
    assert not rule_matches(r, _fact("service", {"host": "h", "port": 22, "name": "ssh"}))
    # wrong kind never matches
    assert not rule_matches(r, _fact("host", {"ip": "h"}))


def test_rule_matches_any_of_is_or():
    r = Rule(id="r", when_kind="service", run="m",
             any_of=[{"name": {"eq": "https"}}, {"port": {"in": [8443]}}])
    assert rule_matches(r, _fact("service", {"host": "h", "port": 9000, "name": "https"}))
    assert rule_matches(r, _fact("service", {"host": "h", "port": 8443, "name": "x"}))
    assert not rule_matches(r, _fact("service", {"host": "h", "port": 22, "name": "ssh"}))


def test_rule_matches_present_and_port_int_vs_str():
    r = Rule(id="r", when_kind="service", run="m",
             match={"version": {"present": True}, "port": {"in": [443]}})
    assert rule_matches(r, _fact("service", {"host": "h", "port": 443, "version": "1.1"}))
    assert not rule_matches(r, _fact("service", {"host": "h", "port": 443}))


# --- task construction ----------------------------------------------------
def test_build_task_pulls_target_port_options():
    r = Rule(id="r", when_kind="service", run="red.tls", match={}, target_from="host",
             port_from="port", options={"quick": True}, tags=["tls"])
    f = _fact("service", {"host": "10.0.0.5", "port": 443, "name": "https"})
    t = build_task(r, f, depth=1)
    assert t.module == "red.tls" and t.target == "10.0.0.5" and t.port == 443
    assert t.options == {"quick": True} and t.depth == 1 and t.tags == ["tls"]
    assert t.fact_key == f.key and t.fact_kind == "service"
    assert t.provenance()["rule"] == "r"


def test_build_task_default_target_from_per_kind():
    r = Rule(id="r", when_kind="service", run="m")   # no target_from/port_from
    t = build_task(r, _fact("service", {"host": "10.0.0.9", "port": 80}), depth=1)
    assert t.target == "10.0.0.9" and t.port == 80   # service defaults: host/port


def test_propose_deterministic_order():
    rules = [Rule(id="a", when_kind="service", run="mod-b", match={}),
             Rule(id="b", when_kind="service", run="mod-a", match={})]
    eng = TriggerEngine(rules)
    facts = [_fact("service", {"host": "10.0.0.2", "port": 443}),
             _fact("service", {"host": "10.0.0.1", "port": 22})]
    tasks = eng.propose(facts, depth=1)
    # sorted by (depth, module, target, port) -> module then target
    order = [(t.module, t.target) for t in tasks]
    assert order == sorted(order)
    assert order[0][0] == "mod-a"


def test_empty_engine_proposes_nothing():
    assert TriggerEngine([]).propose([_fact("host", {"ip": "1.2.3.4"})], depth=1) == []


# --- scope-lock (fail-closed) --------------------------------------------
def test_scope_lock_ip_in_cidr():
    assert scope_lock_ok("10.10.1.8", "10.10.1.0/24")[0] is True
    assert scope_lock_ok("10.10.2.8", "10.10.1.0/24")[0] is False


def test_scope_lock_exact_host_match():
    assert scope_lock_ok("10.10.1.8", "10.10.1.8")[0] is True
    assert scope_lock_ok("host.lab", "host.lab")[0] is True


def test_scope_lock_hostname_vs_ip_rejected_both_ways():
    # original is a hostname, fact is an IP -> cannot decide -> reject
    assert scope_lock_ok("10.10.1.8", "host.lab")[0] is False
    # original is a CIDR, fact is a hostname -> cannot decide -> reject
    assert scope_lock_ok("web.lab", "10.10.1.0/24")[0] is False


def test_scope_lock_empty_is_rejected():
    assert scope_lock_ok("10.10.1.8", "")[0] is False     # wireless/no-scope run
    assert scope_lock_ok("", "10.10.1.0/24")[0] is False


def test_scope_lock_family_mismatch_rejected():
    assert scope_lock_ok("::1", "10.10.1.0/24")[0] is False


# --- guardrails -----------------------------------------------------------
def _guard(**kw):
    defaults = dict(launch_target="10.10.1.0/24", max_tasks=50, max_depth=3,
                    wall_clock_seconds=600, authorized_run=False, authorized_lab=False,
                    is_offensive=lambda name: False)
    defaults.update(kw)
    return TriggerGuardrails(**defaults)


def _task(module="red.probe", target="10.10.1.5", port=443, depth=1, rule_id="r",
          fact_key="k"):
    return TriggerTask(rule_id=rule_id, module=module, target=target, port=port,
                       options={}, depth=depth, fact_key=fact_key, fact_kind="service")


def test_guard_in_scope_allowed():
    g = _guard()
    ok, reason = g.check(_task())
    assert ok and reason == ""


def test_guard_out_of_scope_rejected_failclosed():
    g = _guard()
    ok, reason = g.check(_task(target="8.8.8.8"))
    assert not ok and "scope-lock" in reason


def test_guard_depth_budget():
    g = _guard(max_depth=2)
    assert g.check(_task(depth=2))[0] is True
    ok, reason = g.check(_task(depth=3))
    assert not ok and "max_trigger_depth" in reason


def test_guard_task_count_budget_is_sticky():
    g = _guard(max_tasks=1)
    t1 = _task(target="10.10.1.5")
    assert g.check(t1)[0] is True
    g.record(t1)
    ok, reason = g.check(_task(target="10.10.1.6"))
    assert not ok and "max_triggered_tasks" in reason
    # sticky: once stopped, even an otherwise-fine task is refused
    assert g.check(_task(target="10.10.1.7"))[0] is False


def test_guard_wall_clock_budget():
    clock = {"t": 1000.0}
    g = _guard(wall_clock_seconds=10, started_monotonic=1000.0,
               now_fn=lambda: clock["t"])
    assert g.check(_task())[0] is True
    clock["t"] = 1011.0                       # 11s elapsed > 10s cap
    ok, reason = g.check(_task())
    assert not ok and "chain_wall_clock_seconds" in reason


def test_guard_dedup_already_queued():
    g = _guard()
    t = _task()
    assert g.check(t)[0] is True
    g.record(t)
    ok, reason = g.check(_task())            # same identity
    assert not ok and "dedup" in reason


def test_guard_offensive_refused_unless_authorized():
    g = _guard(is_offensive=lambda name: True)
    ok, reason = g.check(_task())
    assert not ok and "offensive module refused" in reason
    # both authorizations present -> allowed
    g2 = _guard(is_offensive=lambda name: True, authorized_run=True, authorized_lab=True)
    assert g2.check(_task())[0] is True


def test_guard_fanout_cap():
    g = _guard()
    t1 = _task(target="10.10.1.5")
    assert g.check(t1, max_fanout=1)[0] is True
    g.record(t1)
    ok, reason = g.check(_task(target="10.10.1.6"), max_fanout=1)
    assert not ok and "fanout" in reason


def test_guard_already_evaluated_fact_rule_pair():
    g = _guard()
    t = _task(rule_id="r1", fact_key="f1")
    assert not g.already_evaluated(t)
    g.mark_evaluated(t)
    assert g.already_evaluated(_task(rule_id="r1", fact_key="f1"))
    assert not g.already_evaluated(_task(rule_id="r1", fact_key="f2"))
