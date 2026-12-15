"""core/discovery.py (E4): hostname extraction + in-scope, deduped vhost
candidate generation. Pure; no network."""
from __future__ import annotations

from core.discovery import (clean_hostname, cert_hostnames, host_hostname,
                            ip_in_scope, vhost_candidates)

LT = "10.10.1.0/24"


# --------------------------- cleaning / extraction -------------------------
def test_clean_hostname():
    assert clean_hostname("*.Example.COM") == "example.com"
    assert clean_hostname("host.lab.test.") == "host.lab.test"
    assert clean_hostname("10.0.0.1") == ""          # IPs are not vhosts
    assert clean_hostname("nodot") == "" and clean_hostname("") == ""


def test_cert_hostnames_cn_and_san_string_or_list():
    a = {"subject_cn": "www.lab.test", "san": "www.lab.test,api.lab.test,*.cdn.lab.test"}
    assert cert_hostnames(a) == ["www.lab.test", "api.lab.test", "cdn.lab.test"]
    b = {"subject_cn": "one.lab.test", "subject_alt_names": ["two.lab.test", "one.lab.test"]}
    assert cert_hostnames(b) == ["one.lab.test", "two.lab.test"]


def test_cert_hostnames_dn_subject_and_server_name():
    # Zeek carries a DN-form subject ("CN=...") alongside a clean SNI server_name;
    # the CN= label must be stripped and the bogus "cn=host" never leak through.
    a = {"subject": "CN=shop.lab.test,O=Acme,C=US", "server_name": "shop.lab.test"}
    assert cert_hostnames(a) == ["shop.lab.test"]
    # CN need not be the first RDN.
    b = {"subject": "O=Acme,CN=mail.lab.test"}
    assert cert_hostnames(b) == ["mail.lab.test"]
    # A raw un-parsed DN component must not survive as a hostname.
    assert clean_hostname("cn=shop.lab.test") == ""


def test_host_hostname():
    assert host_hostname({"hostname": "Box.Lab.Test."}) == "box.lab.test"
    assert host_hostname({"hostname": ""}) == ""


# --------------------------- in-scope predicate ----------------------------
def test_ip_in_scope():
    assert ip_in_scope("10.10.1.7", LT) is True
    assert ip_in_scope("8.8.8.8", LT) is False
    assert ip_in_scope("8.8.8.8", LT, scope=["8.8.8.0/24"]) is True   # passive scope
    assert ip_in_scope("", LT) is False


# --------------------------- candidate generation --------------------------
def test_candidates_in_scope_cert_only():
    certs = [{"host": "10.10.1.7", "port": 443, "subject_cn": "www.lab.test",
              "san": "api.lab.test"}]
    out = vhost_candidates(certs, [], launch_target=LT)
    assert {c.vhost for c in out} == {"www.lab.test", "api.lab.test"}
    assert all(c.ip == "10.10.1.7" and c.port == 443 and c.scheme == "https" for c in out)


def test_candidates_out_of_scope_cert_dropped():
    certs = [{"host": "8.8.8.8", "port": 443, "subject_cn": "evil.example.com"}]
    assert vhost_candidates(certs, [], launch_target=LT) == []


def test_candidates_honor_in_scope_marker():
    certs = [{"host": "203.0.113.5", "port": 443, "subject_cn": "obs.lab.test",
              "in_scope": True}]                         # sensor-marked, outside CIDR
    out = vhost_candidates(certs, [], launch_target=LT)
    assert [c.vhost for c in out] == ["obs.lab.test"]


def test_candidates_dns_host():
    hosts = [{"ip": "10.10.1.9", "hostname": "nas.lab.test"}]
    out = vhost_candidates([], hosts, launch_target=LT)
    assert len(out) == 1 and out[0].vhost == "nas.lab.test" and out[0].source == "dns"


def test_candidates_dedup_against_known_and_self():
    certs = [{"host": "10.10.1.7", "port": 443, "subject_cn": "www.lab.test"},
             {"host": "10.10.1.7", "port": 443, "san": "www.lab.test"}]  # dup
    known = {"10.10.1.7|443|old.lab.test"}
    out = vhost_candidates(certs, [], launch_target=LT, known=known)
    assert [c.vhost for c in out] == ["www.lab.test"]    # de-duplicated, once
    # a known candidate is never re-added
    out2 = vhost_candidates([{"host": "10.10.1.7", "port": 443, "subject_cn": "old.lab.test"}],
                            [], launch_target=LT, known=known)
    assert out2 == []


def test_candidates_deterministic_order():
    certs = [{"host": "10.10.1.7", "port": 443, "san": "b.lab.test,a.lab.test"}]
    out = vhost_candidates(certs, [], launch_target=LT)
    assert [c.vhost for c in out] == ["a.lab.test", "b.lab.test"]
