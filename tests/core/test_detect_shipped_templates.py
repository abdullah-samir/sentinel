"""Every shipped detection template under detections/ must load, validate, and
be well-formed (non-intrusive, known protocol, compiled matchers)."""
from __future__ import annotations

from pathlib import Path

from core.config import Config
from core.detect.loader import load_from_config, load_templates
from core.detect.schema import MATCHER_TYPES, PROTOCOLS
from core.schema import SEVERITY_RANK

REPO = Path(__file__).resolve().parents[2]


def test_shipped_templates_load():
    tmpls = load_templates(REPO / "detections")
    assert len(tmpls) >= 10, "expected the curated starter set"
    ids = [t.id for t in tmpls]
    assert len(ids) == len(set(ids))                 # unique ids
    for t in tmpls:
        assert t.protocol in PROTOCOLS
        assert t.severity in SEVERITY_RANK
        assert t.matchers, f"{t.id} has no matchers"
        for m in t.matchers:
            assert m.type in MATCHER_TYPES
            if m.pattern:
                assert m.regex is not None            # compiled at load


def test_shipped_templates_are_all_non_intrusive():
    for t in load_templates(REPO / "detections"):
        assert t.intrusive is False, f"{t.id} is intrusive — curated set must be read-only"


def test_expected_starter_ids_present():
    ids = {t.id for t in load_templates(REPO / "detections")}
    expected = {
        "tls-cert-expired", "tls-cert-expiring-soon", "tls-self-signed",
        "tls-deprecated-protocol", "tls-weak-cipher",
        "http-missing-hsts", "http-missing-csp", "http-missing-x-frame-options",
        "http-missing-x-content-type-options", "http-tech-fingerprint",
        "http-git-head-exposed", "http-apache-server-status",
    }
    assert expected <= ids


def test_load_from_config_resolves_repo_detections():
    cfg = Config(root=REPO)
    assert load_from_config(cfg)                      # default dir "detections"
