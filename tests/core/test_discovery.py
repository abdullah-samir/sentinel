"""core/discovery.py (E4): host names out of certificates. Pure; no network. (Which
hosts are asked for them, scope and duplicates: tests/red/test_vhost_enum.py.)"""
from __future__ import annotations

from core.discovery import cert_hostnames, clean_hostname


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
