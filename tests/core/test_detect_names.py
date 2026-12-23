"""core/detect/names.py: the names a run already knows for a host. Pure; no network."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from core.detect.names import dns_name, known_names, redirect_name
from core.kb import KnowledgeBase, RunKB
from core.schema import RunResult
from core.store import Store


@pytest.fixture
def ctx(tmp_path):
    store = Store(RunResult(run_id="r", workflow="w", target="10.0.0.0/24", started_at="t"),
                  tmp_path / "r.json")
    return SimpleNamespace(store=store, kb=RunKB(KnowledgeBase(tmp_path / "kb.sqlite"), "r"))


@pytest.mark.parametrize("raw,name", [
    ("NAS.Lab.Test.", "nas.lab.test"), ("*.lab.test", "lab.test"), ("nas", ""),
    ("Living Room", ""), ("10.0.0.5", ""), ("", ""), (None, ""),
    ("a.test\r\nX-Injected:1", ""), ("-bad.test", ""), ("a..test", ""), ("ünï.test", "")])
def test_dns_name(raw, name):
    assert dns_name(raw) == name


@pytest.mark.parametrize("location,name", [
    ("https://portal.lab.test:8443/login", "portal.lab.test"), ("/login", ""),
    ("https://10.0.0.5/", ""), ("http://[bad", ""), (None, "")])
def test_redirect_name(location, name):
    assert redirect_name(location) == name


def test_names_come_from_the_device_then_its_certificate_then_its_redirects(ctx):
    ctx.store.add_asset(ip="10.0.0.5", hostname="KITCHEN", extra={"identity": {"names": [
        {"name": "Kitchen display", "source": "mdns"}, {"name": "KITCHEN", "source": "netbios"}]}})
    ctx.kb.add_fact("tls_cert", {"host": "10.0.0.5", "port": 443, "subject_cn": "kd.lab.test",
                                 "san": "*.cloud.example,kd.lab.test"})
    ctx.kb.add_fact("web_app", {"host": "10.0.0.5", "port": 80, "path": "/",
                                "location": "https://display.lan/"})
    assert known_names(ctx, "10.0.0.5") == [
        {"name": "Kitchen display", "source": "mdns"}, {"name": "KITCHEN", "source": "netbios"},
        {"name": "kd.lab.test", "source": "tls"}, {"name": "display.lan", "source": "http"}]
    assert known_names(ctx, "10.0.0.6") == []


def test_a_public_sign_in_page_or_a_wildcard_does_not_name_the_host(ctx):
    ctx.kb.add_fact("web_app", {"host": "10.0.0.5", "port": 80, "path": "/",
                                "location": "https://login.example.com/oauth"})
    ctx.kb.add_fact("tls_cert", {"host": "10.0.0.5", "port": 8009, "san": ["*.example.com"]})
    assert known_names(ctx, "10.0.0.5") == []
