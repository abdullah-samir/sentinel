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


def _hits(resp, **where):
    from core.detect.match import evaluate_matchers, select_templates
    pool = select_templates(load_templates(REPO / "detections"), protocol=resp.protocol, **where)
    return {t.id for t in pool if evaluate_matchers(resp, t)}


def test_shipped_templates_are_not_tied_to_port_numbers():
    for t in load_templates(REPO / "detections"):
        assert not t.port_hints and t.service_hints, t.id


def test_header_advice_is_given_for_pages_only():
    from core.detect.match import Response
    where = dict(port=8123, also=["http"])
    page = _hits(Response("http", status=200, headers={"content-type": "text/html"}), **where)
    assert {"http-missing-csp", "http-missing-x-frame-options",
            "http-missing-x-content-type-options"} <= page
    api = _hits(Response("http", status=200, headers={"content-type": "application/json"}), **where)
    assert api == {"http-missing-x-content-type-options"}
    moved = _hits(Response("http", status=301, headers={"content-type": "text/html",
                                                        "location": "https://10.0.0.5/"}), **where)
    assert moved == set()


def test_csp_frame_ancestors_replaces_x_frame_options():
    from core.detect.match import Response
    found = _hits(Response("http", status=200, headers={
        "content-type": "text/html", "content-security-policy": "frame-ancestors 'none'"}),
        port=80, also=["http"])
    assert "http-missing-x-frame-options" not in found and "http-missing-csp" not in found


def test_hsts_is_only_asked_of_https():
    from core.detect.match import Response
    resp = Response("http", status=200)
    assert "http-missing-hsts" in _hits(resp, port=8006, also=["https", "tls"])
    assert "http-missing-hsts" not in _hits(resp, port=443, also=["http"])


def test_an_empty_server_header_advertises_nothing():
    from core.detect.match import Response

    def told(**headers):
        return "http-tech-fingerprint" in _hits(Response("http", status=200, headers={
            k.replace("_", "-"): v for k, v in headers.items()}), port=8123, also=["http"])
    assert not told(server="") and not told(server=" ", x_powered_by="") and not told()
    assert told(server="uvicorn") and told(server="", x_powered_by="PHP/8.2")
