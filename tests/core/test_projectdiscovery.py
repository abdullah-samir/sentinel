"""ProjectDiscovery tools (S4): finding them, running them, and their JSONL output
(fixture-driven); no network."""
from __future__ import annotations

import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.config import Config
from core.projectdiscovery import (STOPPED, TIMED_OUT, find_tool, load_jsonl, parse_httpx,
                                    parse_nuclei, parse_tlsx, run_tool, templates_dir,
                                    templates_present)

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "pd"


def _load(name):
    return load_jsonl((FIX / name).read_text(encoding="utf-8"))


def test_load_jsonl_skips_malformed():
    recs = _load("httpx.jsonl")
    assert len(recs) == 1          # the "not-json-line" is skipped


def test_parse_httpx():
    w = parse_httpx(_load("httpx.jsonl"))
    assert len(w) == 1
    assert w[0]["host"] == "10.77.1.5" and str(w[0]["port"]) == "8443"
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
    assert cve["host"] == "10.77.1.5" and cve["port"] == "8443"
    assert by_id["tech-detect"]["cves"] == []
    assert by_id["tech-detect"]["severity"] == "info"


def test_templates_present(tmp_path):
    cfg = Config(root=tmp_path)
    assert templates_present(cfg) is False
    d = templates_dir(cfg)
    d.mkdir(parents=True)
    (d / "cve.yaml").write_text("id: x\n", encoding="utf-8")
    assert templates_present(cfg) is True


def test_redirect_target_and_certificate_names_are_kept():
    web, = parse_httpx([{"host": "10.0.0.5", "port": 80, "status_code": 301,
                         "location": "https://portal.lab.test/"}])
    assert web["location"] == "https://portal.lab.test/"
    certs = parse_tlsx([{"host": "10.0.0.5", "port": 443, "subject_an": ["a.test", None]},
                        {"host": "10.0.0.6", "port": 443, "subject_an": "not-a-list"}])["certs"]
    assert [c["san"] for c in certs] == [["a.test"], []]


# --- which program is started ----------------------------------------------
def _program(folder, name, text="\x7fELF"):
    folder.mkdir(exist_ok=True)
    path = folder / name
    path.write_text(text + "\n", encoding="utf-8")
    path.chmod(0o755)
    return str(path)


# The Python HTTP client's command as pip writes it, also for a path too long for a "#!".
_CLIENT = ["#!/opt/venv/bin/python3.13\nimport sys",
           "#!/bin/sh\n'''exec' \"/opt/a venv/bin/python3\" \"$0\" \"$@\""]


@pytest.mark.parametrize("client", _CLIENT)
def test_the_python_client_is_passed_over_for_the_scanner(tmp_path, monkeypatch, client):
    venv, tools = tmp_path / "venv", tmp_path / "tools"
    beside_python = _program(venv, "httpx", client)
    monkeypatch.setenv("PATH", f"{venv}:{tools}")
    assert find_tool(Config(root=tmp_path), "httpx") == (
        "", "httpx not installed (the one on PATH is the Python client; set "
            "SENTINEL_HTTPX_PATH)")
    scanner = _program(tools, "httpx")
    assert find_tool(Config(root=tmp_path), "httpx") == (scanner, "")
    # a path somebody configured is taken at its word
    assert find_tool(Config(root=tmp_path, httpx_path=beside_python), "httpx") == \
        (beside_python, "")


def test_a_wrapper_script_and_another_name_are_fine(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path / "bin"))
    wrapper = _program(tmp_path / "bin", "nuclei", "#!/bin/sh\nexec /opt/pd/nuclei \"$@\"")
    renamed = _program(tmp_path / "bin", "httpx-toolkit")
    assert find_tool(Config(root=tmp_path), "nuclei") == (wrapper, "")
    assert find_tool(Config(root=tmp_path, httpx_path="httpx-toolkit"), "httpx") == (renamed, "")


def test_a_missing_tool_is_said_in_the_words_readiness_knows(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    assert find_tool(Config(root=tmp_path), "tlsx") == ("", "tlsx not installed")
    assert find_tool(Config(root=tmp_path, tlsx_path="/no/such/tlsx"), "tlsx") == \
        ("", "tlsx not installed")
    assert find_tool(SimpleNamespace(), "httpx") == find_tool(None, "httpx") == \
        ("", "httpx not installed")


# --- the subprocess layer (a real child process, no network) ----------------
def _py(code):
    return [sys.executable, "-c", code]


def test_what_a_killed_tool_had_printed_is_kept():
    rc, out = run_tool(_py("import time; print('one', flush=True); time.sleep(60)"), timeout=1)
    assert (rc, out) == (TIMED_OUT, "one\n")


def test_a_tool_that_ignores_being_asked_is_ended():
    started = time.monotonic()
    rc, out = run_tool(_py("import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN);"
                           "print('x', flush=True); time.sleep(60)"), timeout=1)
    assert rc == TIMED_OUT and out == "x\n" and time.monotonic() - started < 20


def test_the_operators_stop_ends_a_running_tool():
    started = time.monotonic()
    rc, out = run_tool(_py("import time; print('one', flush=True); time.sleep(60)"), timeout=60,
                       should_stop=lambda: time.monotonic() - started > 2)
    assert (rc, out) == (STOPPED, "one\n") and time.monotonic() - started < 20


def test_what_a_tool_complained_about_last_is_kept():
    run = run_tool(_py("import sys; print('[INF] loading', file=sys.stderr);"
                       "print('[\\x1b[1;31mFTL\\x1b[0m] no templates provided', file=sys.stderr);"
                       "print(file=sys.stderr); sys.exit(1)"), timeout=20)
    assert run == (1, "") and run.error == "no templates provided"
    assert run_tool(_py("print('ok')"), timeout=20).error == ""
    assert "No such file" in run_tool(["/no/such/tool"], timeout=5).error


def test_normal_end_and_missing_tool():
    assert run_tool(_py("import sys; print('ok'); sys.exit(3)"), timeout=20) == (3, "ok\n")
    assert run_tool(["/no/such/tool"], timeout=5) == (1, "")
    assert run_tool([""], timeout=5) == run_tool([], timeout=5) == (1, "")


def test_parse_nuclei_keeps_what_matched():
    def one(**over):
        return parse_nuclei([{"template-id": "t", "matched-at": "http://10.0.0.5:80",
                              "info": {"name": "x", "tags": over.pop("tags", ["tech"])}, **over}])[0]
    assert one()["matcher"] == "" and one()["extracted"] == []
    assert one(**{"matcher-name": "x-frame-options"})["matcher"] == "x-frame-options"
    said = one(**{"extracted-results": ["1.2\n\x1b[31m", "y" * 500, None, *"abcdef"]})["extracted"]
    assert said[0] == "1.2 [31m" and len(said) == 4 and max(map(len, said)) == 80
    # what such a template extracts is the secret itself
    assert one(**{"extracted-results": ["AKIA"]}, tags="exposure,token")["extracted"] == []
    hashes, = parse_nuclei([{"template-id": "t", "extracted-results": ["md5abc"],
                             "matcher-name": "users", "info": {"severity": "high"}}])
    assert hashes["extracted"] == [] and hashes["matcher"] == "users"
