"""core.vuln.templates: which nuclei CVE templates test the flaw itself, and which only
read the version a service reports. The shapes are those of real templates (named beside
them) with synthetic products; nothing is run and no network is touched."""
from __future__ import annotations

import pytest
import yaml

from core.vuln.templates import nuclei_ignores, read_template, template_index


def dsl(*expressions, condition="and", **more):
    return {"type": "dsl", "dsl": list(expressions), "condition": condition, **more}


def words(*texts, part="body", condition="or", **more):
    return {"type": "word", "words": list(texts), "part": part, "condition": condition, **more}


def regex(*texts, condition="or", **more):
    return {"type": "regex", "regex": list(texts), "condition": condition, **more}


def step(*matchers, every=False, path="/x", **more):
    return {"method": "GET", "path": ["{{BaseURL}}" + path], "matchers": list(matchers),
            **({"matchers-condition": "and"} if every else {}), **more}


STATUS = {"type": "status", "status": [200]}
CALLBACK = words("dns", part="interactsh_protocol")
OLD = "compare_versions(version, '< 1.5.10')"
GATE = step(dsl(OLD, 'contains(body, "Acme")', internal=True), path="/readme.txt")
VERSION_STEP = step(dsl(OLD, "status_code == 200"), path="/readme.txt")
EXPLOIT = step(regex("root:.*:0:0:"), path="/x?f=../../etc/passwd")


def judge(tmp_path, tags="cve,acme", tid="CVE-2021-1234", **sections):
    path = tmp_path / f"{tid}.yaml"
    path.write_text(yaml.safe_dump({"id": tid, "info": {"tags": tags}, **sections}),
                    encoding="utf-8")
    return read_template(path, tmp_path, nuclei_ignores(tmp_path))


@pytest.mark.parametrize("matcher_step", [
    # a version comparison decides, whatever stands beside it
    step(dsl(OLD, 'contains(body, "Acme")', "status_code == 200")),
    step(words("Acme"), dsl(OLD), STATUS, every=True),
    step(dsl("to_number(rcversion) < 10512 || to_number(rcversion) >= 10600")),  # 2025-68461
    step(dsl("contains(raw, 'AcmeFTPd')", "contains(version, '1.0.48')")),       # 2020-35359
    step(words("8.8.15", "9.0", part="version"), STATUS, every=True),            # 2022-27924
    step(dsl('version_verdict == "true"')),                                      # 2026-109618
    # a version is what is searched for in the page
    step(dsl("status_code == 404", 'contains(body, "Acme Server/")',             # 2023-45648
             r'regex("Acme Server/(8\\.5\\.(0|[1-9])|9\\.0\\.(0(-M\\d+)?|[1-9]))(?:[^0-9]|$)", body)')),
    step(words("10.3.6.0", "12.1.3.0"), words("AcmeLogic"), STATUS, every=True),  # 2020-2551
    step(regex(r"15\.0\.0\.(4571|5275)", r"16\.0\.0\.(10337|10364)")),            # 2020-16952
    step(regex(r"\(v4\.4\.", r"\(v5\.", r"\(v7\.1[0-2]\.")),                      # 2019-11581
    step(regex(r'"subTitle":"Acme (v8\.(?:(?:1|0)\.[0-9]|2\.[0-2]))'), words("Acme"),
         path="/%7B%7Balert(1)%7D%7D", every=True),                               # 2021-41174
    step(words("AcmeProviderFactory", "ServerVersion=11.6.0", condition="and")),  # 2020-11853
    step(dsl("success == true", "contains(response, '220 AcmeFTPD 1.3.3c')")),    # 2010-20103
    step(words("2.2.5", negative=True), words("Changelog"), every=True),          # 2019-15858
    {"path": ["{{BaseURL}}/hub/"], "extractors": [regex(r"Acme Hub\s+9\.0-[1-8]")]},  # 2010-1870
    # any one matcher is enough, and one of them is the version
    step(dsl(OLD), CALLBACK),
    step(dsl("duration >= 6 || " + OLD)),
])
def test_a_check_of_the_reported_version_proves_nothing(tmp_path, matcher_step):
    t = judge(tmp_path, http=[matcher_step])
    assert t.usable and not t.proves


@pytest.mark.parametrize("matcher_step", [
    step(regex("root:.*:0:0:"), STATUS, every=True),
    step(words('"db_password":', '"db_user":', condition="and")),            # an exposed file
    step(dsl("status_code == 404")),                                         # a blind check
    step(dsl('contains(body, "{{randstr}}")')),
    # a version check that also needs an effect only the flaw can have
    step(dsl(OLD, 'contains(interactsh_protocol, "dns")', "status_code == 500")),  # 2023-43208
    step(CALLBACK, dsl(OLD), every=True),                                          # 2025-34299
    step(dsl("duration_2>=6", "status_code_1 == 200 && " + OLD)),                  # 2022-22897
    # dotted numbers and the word "version" in a page are not a version check
    step(dsl(r'regex("HTTP/1\\.[01] 200 Sending file", header)')),                 # 2014-0780
    step(words("Base.1.0.Created")),                                               # 2021-29203
    step(words('"jsonrpc":"2.0"', "http://127.0.0.1:11235/health", condition="and")),
    step(words("CommunicationException: 127.0.0.1:1389")),                         # 2018-1000130
    step(words("BUILD", "VERSION", "OSTYPE", condition="and")),                    # 2021-22017
    step(dsl('contains_all(body, "\\"plugins\\":", "\\"version\\":")')),
    step(words("major ver=", "minor ver=", condition="and")),                      # 2000-0114
    {"path": ["{{BaseURL}}/log"], "extractors": [regex('"username":"([^"]+)"')]},  # 2023-43261
])
def test_a_check_of_behaviour_or_content_is_a_verification(tmp_path, matcher_step):
    t = judge(tmp_path, http=[matcher_step])
    assert t.usable and t.proves


@pytest.mark.parametrize("needs, matcher_step", [
    (True, step(CALLBACK)), (True, step(CALLBACK, STATUS, every=True)),
    (True, step(dsl(OLD, 'contains(interactsh_protocol, "dns")', condition="and"))),
    (True, step(CALLBACK, words("uid=", part="interactsh_request"))),
    (False, step(CALLBACK, regex("uid=[0-9]+"))),                     # either will do
    (False, step(dsl('contains(interactsh_protocol, "dns") || contains(body, "uid=")'))),
    (False, step(dsl('contains(body, "interactsh_protocol")'))),       # only a text
    (False, step(words("dns", part="interactsh_protocol", negative=True), STATUS, every=True)),
    (False, EXPLOIT), (False, step(STATUS)),
])
def test_a_template_that_waits_for_an_outside_server_is_known(tmp_path, needs, matcher_step):
    assert judge(tmp_path, http=[matcher_step]).callback is needs
    # one step that can report by itself is enough
    assert judge(tmp_path, http=[matcher_step, EXPLOIT]).callback is False
    assert judge(tmp_path, http=[GATE, matcher_step]).callback is needs


def test_steps_that_cannot_report_do_not_count(tmp_path):
    # the usual shape: an internal version gate, then the exploit
    assert judge(tmp_path, flow="http(1) && http(2)", http=[GATE, EXPLOIT]).proves
    # a gate alone never prints a result, so running it would look like a negative one
    assert not judge(tmp_path, http=[GATE]).usable
    # without `internal` the version step makes the template match by itself
    assert not judge(tmp_path, flow="http(1) || http(2)", http=[VERSION_STEP, EXPLOIT]).proves
    assert not judge(tmp_path, flow="http(1) || http(2)", http=[EXPLOIT, VERSION_STEP]).proves


def test_every_kind_of_step_is_looked_at(tmp_path):
    banner = {"host": ["{{Hostname}}"], "matchers": [dsl(OLD)]}
    for kind in ("tcp", "network", "javascript", "ssl", "websocket", "requests"):
        assert not judge(tmp_path, **{kind: [banner]}).proves
    mixed = judge(tmp_path, http=[EXPLOIT], tcp=[banner])
    assert mixed.usable and mixed.web and not mixed.proves
    assert not judge(tmp_path, tcp=[banner]).web


@pytest.mark.parametrize("tags", ["cve,passive", "cve, Passive ,kev", ["cve", "passive"],
                                  "cve,vd", "cve,version-detect"])
def test_a_template_tagged_as_version_detection_is_taken_at_its_word(tmp_path, tags):
    assert not judge(tmp_path, tags=tags, http=[step(words('"databaseVendor":'))]).proves


def test_the_terrapin_check_is_decisive_although_it_is_tagged_passive(tmp_path):
    # it looks at the algorithms the server offers, which a patched package changes
    script = {"code": "Export(IsVulnerable())", "extractors": [dsl("response")]}
    assert judge(tmp_path, tid="CVE-2023-48795", tags="cve,ssh,passive", javascript=[script]).proves
    assert not judge(tmp_path, tid="CVE-2023-9999", tags="cve,ssh,passive",
                     javascript=[script]).proves


@pytest.mark.parametrize("sections", [
    {"http": [EXPLOIT], "code": [{"engine": ["sh"], "source": "id"}]},     # runs code here
    {"http": [EXPLOIT], "headless": [{"steps": []}]},
    {"file": [{"extensions": ["all"]}]},
    {"http": [EXPLOIT], "self-contained": True},                           # another target
    {"http": [EXPLOIT], "tags": "cve,dos"}, {"http": [EXPLOIT], "tags": "cve,dast"},
    {"http": [EXPLOIT], "tags": "cve,listed-tag"}, {"http": []}, {},
])
def test_what_cannot_be_run_against_a_service_is_not_usable(tmp_path, sections):
    (tmp_path / ".nuclei-ignore").write_text("tags:\n  - listed-tag\n", encoding="utf-8")
    assert not judge(tmp_path, **sections).usable


def test_a_file_on_nucleis_ignore_list_is_not_usable(tmp_path):
    assert judge(tmp_path, http=[EXPLOIT]).usable
    (tmp_path / ".nuclei-ignore").write_text("files:\n  - CVE-2021-1234.yaml\n", encoding="utf-8")
    assert not judge(tmp_path, http=[EXPLOIT]).usable


@pytest.mark.parametrize("text", ["id: [unclosed", "just text", "", "- a\n- b\n", "\x00"])
def test_an_unreadable_template_is_none(tmp_path, text):
    path = tmp_path / "CVE-2021-1234.yaml"
    path.write_text(text, encoding="utf-8")
    assert read_template(path, tmp_path, nuclei_ignores(tmp_path)) is None
    assert read_template(tmp_path / "gone.yaml", tmp_path, nuclei_ignores(tmp_path)) is None


def test_odd_values_do_not_raise(tmp_path):
    odd = {"matchers": [None, "text", {"type": "word", "words": "single 1.2.3"},
                        {"type": "dsl", "dsl": [True, 7]}], "extractors": None}
    t = judge(tmp_path, tags=None, http=[odd, None, "text"])
    assert t.usable and not t.proves                       # "single 1.2.3" is enough to match
    assert judge(tmp_path, info="not a mapping", http=[EXPLOIT]).proves


def test_index_finds_files_in_any_case_and_folder(tmp_path):
    for name in ("http/cves/2021/CVE-2021-1234.yaml", "network/cve-2021-1234.yml",
                 "http/Cve-2021-12345-rce.yaml", ".git/CVE-2021-1234.yaml", "x/other.yaml",
                 "http/CVE-2021-1234.txt"):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("id: x\n", encoding="utf-8")
    index = template_index(tmp_path)
    assert sorted(index) == ["CVE-2021-1234", "CVE-2021-12345"]
    assert [p.name for p in index["CVE-2021-1234"]] == ["CVE-2021-1234.yaml", "cve-2021-1234.yml"]
    assert template_index(tmp_path / "none") == {}
