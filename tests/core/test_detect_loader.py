"""Detection template loader + schema validation (core/detect/loader.py,
schema.py). Load-time failures are loud; a missing dir yields an empty set."""
from __future__ import annotations

import pytest

from core.detect.loader import load_templates
from core.detect.schema import TemplateError, parse_template

GOOD = """
id: http-test
info: {name: Test, severity: low, description: d, tags: [http]}
match: {protocol: http, port_hints: [80, 443]}
request: {method: GET, path: /}
matchers:
  - {type: status, values: [200]}
"""


def _write(d, name, text):
    p = d / name
    p.write_text(text, encoding="utf-8")
    return p


def test_missing_dir_is_empty(tmp_path):
    assert load_templates(tmp_path / "nope") == []


def test_empty_dir_is_empty(tmp_path):
    (tmp_path / "detections").mkdir()
    assert load_templates(tmp_path / "detections") == []


def test_loads_good_template(tmp_path):
    d = tmp_path / "det"
    d.mkdir()
    _write(d, "a.yaml", GOOD)
    tmpls = load_templates(d)
    assert len(tmpls) == 1 and tmpls[0].id == "http-test"
    assert tmpls[0].severity == "low" and tmpls[0].port_hints == [80, 443]


def test_sorted_recursive_order(tmp_path):
    # Recursion picks up subdirs; order is the deterministic sorted relative path.
    d = tmp_path / "det"
    (d / "sub").mkdir(parents=True)
    _write(d, "a.yaml", GOOD.replace("http-test", "a-id"))
    _write(d, "b.yaml", GOOD.replace("http-test", "b-id"))
    _write(d / "sub", "c.yaml", GOOD.replace("http-test", "c-id"))
    ids = [t.id for t in load_templates(d)]
    assert ids == ["a-id", "b-id", "c-id"]   # sorted by relative path, recursive


def test_unknown_protocol_rejected():
    raw = {"id": "x", "info": {"name": "x", "severity": "low"},
           "match": {"protocol": "gopher"}, "matchers": [{"type": "status", "values": [1]}]}
    with pytest.raises(TemplateError) as e:
        parse_template(raw)
    assert "protocol" in str(e.value)


def test_unknown_matcher_type_rejected():
    raw = {"id": "x", "info": {"name": "x", "severity": "low"},
           "match": {"protocol": "http"}, "matchers": [{"type": "sqli"}]}
    with pytest.raises(TemplateError) as e:
        parse_template(raw)
    assert "matcher type" in str(e.value)


def test_missing_matchers_rejected():
    raw = {"id": "x", "info": {"name": "x", "severity": "low"},
           "match": {"protocol": "http"}, "matchers": []}
    with pytest.raises(TemplateError):
        parse_template(raw)


def test_bad_severity_rejected():
    raw = {"id": "x", "info": {"name": "x", "severity": "spicy"},
           "match": {"protocol": "http"}, "matchers": [{"type": "status", "values": [1]}]}
    with pytest.raises(TemplateError) as e:
        parse_template(raw)
    assert "severity" in str(e.value)


def test_bad_regex_rejected_at_load():
    raw = {"id": "x", "info": {"name": "x", "severity": "low"},
           "match": {"protocol": "http"},
           "matchers": [{"type": "regex", "part": "body", "pattern": "("}]}
    with pytest.raises(TemplateError) as e:
        parse_template(raw)
    assert "regex" in str(e.value)


def test_nonstrict_skips_bad_and_keeps_good(tmp_path):
    # Production (strict=False) must not let one broken template disable detection.
    d = tmp_path / "det"
    d.mkdir()
    _write(d, "a_good.yaml", GOOD.replace("http-test", "good-1"))
    _write(d, "b_bad.yaml", "id: x\ninfo: {name: x, severity: spicy}\n"
                            "match: {protocol: http}\nmatchers: [{type: status, values: [1]}]")
    _write(d, "c_unparseable.yaml", "key: [unterminated")
    _write(d, "d_good.yaml", GOOD.replace("http-test", "good-2"))
    ids = [t.id for t in load_templates(d, strict=False)]
    assert ids == ["good-1", "good-2"]
    # the same directory still fails loud under strict=True (tests/CI)
    with pytest.raises(TemplateError):
        load_templates(d, strict=True)


def test_duplicate_id_rejected(tmp_path):
    d = tmp_path / "det"
    d.mkdir()
    _write(d, "a.yaml", GOOD)
    _write(d, "b.yaml", GOOD)            # same id http-test
    with pytest.raises(TemplateError) as e:
        load_templates(d)
    assert "duplicate" in str(e.value)
