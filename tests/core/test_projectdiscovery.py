"""ProjectDiscovery JSONL parsers (S4), fixture-driven; no network."""
from __future__ import annotations

from pathlib import Path

from core.config import Config
from core.projectdiscovery import (load_jsonl, parse_httpx, parse_nuclei,
                                    parse_tlsx, templates_dir, templates_present)

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "pd"


def _load(name):
    return load_jsonl((FIX / name).read_text(encoding="utf-8"))


def test_load_jsonl_skips_malformed():
    recs = _load("httpx.jsonl")
    assert len(recs) == 1          # the "not-json-line" is skipped


def test_parse_httpx():
    w = parse_httpx(_load("httpx.jsonl"))
    assert len(w) == 1
    assert w[0]["host"] == "10.10.1.5" and str(w[0]["port"]) == "8443"
    assert w[0]["scheme"] == "https"
    assert w[0]["server"] == "Apache/2.4.49"
    assert w[0]["title"] == "Admin Portal"
    assert "PHP" in w[0]["tech"]


def test_parse_tlsx_findings():
    res = parse_tlsx(_load("tlsx.jsonl"))
    assert len(res["certs"]) == 1
    ftypes = {f["type"]: f for f in res["findings"]}
    assert ftypes["tls_expired"]["severity"] == "high"
    assert ftypes["tls_self_signed"]["severity"] == "medium"
    assert "tls_deprecated_protocol" in ftypes


def test_parse_nuclei_cve_and_plain():
    recs = parse_nuclei(_load("nuclei.jsonl"))
    by_id = {r["template_id"]: r for r in recs}
    cve = by_id["CVE-2021-41773"]
    assert cve["severity"] == "high"
    assert cve["cves"] == ["CVE-2021-41773"]
    assert cve["host"] == "10.10.1.5" and cve["port"] == "8443"
    assert by_id["tech-detect"]["cves"] == []
    assert by_id["tech-detect"]["severity"] == "info"


def test_templates_present(tmp_path):
    cfg = Config(root=tmp_path)
    assert templates_present(cfg) is False
    d = templates_dir(cfg)
    d.mkdir(parents=True)
    (d / "cve.yaml").write_text("id: x\n", encoding="utf-8")
    assert templates_present(cfg) is True
