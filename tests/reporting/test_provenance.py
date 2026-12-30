"""reporting/provenance.py (E8): discovery chains + asset relationships + the
additive report section (renders only with data; existing sections unchanged)."""
from __future__ import annotations

from reporting.provenance import (build_discovery, provenance_chain,
                                   relationships)
from reporting.report_engine import build_context, render_html, render_markdown


def test_provenance_chain_by_type_and_tags():
    assert "nuclei verification" in provenance_chain({"type": "vuln_confirmed"})
    assert "Exploit-DB" in provenance_chain({"type": "exploit_available"})
    # a DNS-sourced vhost refines the chain wording
    dns = provenance_chain({"type": "vhost_fingerprint", "tags": ["vhost", "dns"]})
    assert "DNS name" in dns and "cert SAN" not in dns
    assert provenance_chain({"type": "open_service"})            # non-empty
    assert provenance_chain({"type": "something_routine"}) == ""


def test_relationships_name_subnet_vendor():
    findings = [{"type": "vhost_fingerprint", "target": "10.77.1.7",
                 "tags": ["vhost", "vhost:www.lab.test"]}]
    assets = [{"ip": "10.77.1.7", "vendor": "Acme"}, {"ip": "10.77.1.8", "vendor": "Acme"},
              {"ip": "10.77.2.9", "vendor": "Other"}]
    rel = relationships(assets, findings)
    assert {"name": "www.lab.test", "ip": "10.77.1.7"} in rel["name_to_ip"]
    assert any(s["subnet"] == "10.77.1.0/24" for s in rel["subnets"])
    assert any(v["vendor"] == "Acme" and len(v["hosts"]) == 2 for v in rel["vendors"])


def test_build_discovery_empty_is_absent():
    d = build_discovery([], [])
    assert d["present"] is False and d["provenance"] == [] and d["relationships"] == {}


def test_build_discovery_ranks_by_severity():
    findings = [
        {"type": "vuln", "title": "low cve", "target": "10.0.0.1", "severity": "low"},
        {"type": "vuln_confirmed", "title": "crit", "target": "10.0.0.2", "severity": "critical"},
    ]
    d = build_discovery(findings, [])
    assert d["present"] and d["provenance"][0]["severity"] == "critical"


# --- report integration: additive, existing sections unchanged -------------
_BASE_RUN = {
    "schema_version": 1, "run_id": "20260101T000000_quick_recon_abcdef",
    "workflow": "quick_recon", "target": "10.77.1.0/24",
    "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:01:00+00:00",
    "findings": [{"finding_id": "f-0001", "module": "red.recon_nmap", "type": "open_service",
                  "severity": "high", "target": "10.77.1.8", "title": "Telnet open",
                  "detail": "", "evidence": "", "timestamp": "2026-01-01T00:00:30+00:00",
                  "tags": ["network"]}],
    "assets": [{"ip": "10.77.1.8", "open_ports": [23]}],
    "stats": {"hosts_up": 1, "findings_by_severity": {"high": 1}},
}


def test_report_plain_recon_omits_section():
    # a routine open_service recon run isn't "interesting" -> section stays absent.
    html = render_html(build_context(_BASE_RUN))
    assert "Discovery &amp; relationships" not in html      # additive: nothing to show
    assert "Executive summary" in html                      # existing section intact


def test_report_shows_section_for_interesting_finding():
    run = dict(_BASE_RUN,
               findings=[{"finding_id": "f-9", "module": "red.cve_verify",
                          "type": "vuln_confirmed", "severity": "critical",
                          "target": "10.77.1.8", "title": "CVE-2024-1 confirmed",
                          "detail": "", "evidence": "", "timestamp": "t", "tags": []}])
    html = render_html(build_context(run))
    assert "Discovery &amp; relationships" in html and "How we found this" in html
    assert "nuclei verification" in html


def test_report_truly_empty_run_omits_discovery():
    run = dict(_BASE_RUN, findings=[], assets=[],
               stats={"hosts_up": 0, "findings_by_severity": {}})
    html = render_html(build_context(run))
    assert "Discovery &amp; relationships" not in html      # nothing to show
    assert "Executive summary" in html                      # existing sections still render


def test_report_shows_relationships_when_present():
    run = dict(_BASE_RUN,
               findings=[{"finding_id": "f-1", "module": "red.vhost_enum",
                          "type": "vhost_fingerprint", "severity": "info",
                          "target": "10.77.1.7", "title": "vhost www.lab.test",
                          "detail": "", "evidence": "", "timestamp": "t",
                          "tags": ["vhost", "vhost:www.lab.test"]}],
               assets=[{"ip": "10.77.1.7"}, {"ip": "10.77.1.8"}])
    html = render_html(build_context(run))
    assert "Asset relationships" in html and "www.lab.test" in html


def test_the_list_starts_with_exploited_cves_and_says_what_it_leaves_out():
    rows = [{"finding_id": f"f-{n}", "module": "blue.vuln_match", "type": "vuln",
             "title": f"cve {n}", "target": "10.77.1.1", "severity": "critical", "tags": []}
            for n in range(14)]
    kev = dict(rows[0], finding_id="f-99", title="exploited", target="10.77.1.20",
               severity="high", tags=["kev"])
    d = build_discovery([*rows, kev], [])
    assert len(d["provenance"]) == 12 and d["provenance_more"] == 3
    assert d["provenance"][0]["title"] == "exploited"
    ctx = build_context(dict(_BASE_RUN, findings=[*rows, kev]))
    for text in (render_html(ctx), render_markdown(ctx)):
        assert "And 3 more, listed under each host." in text
    assert build_discovery(rows[:2], [])["provenance_more"] == 0


# --- what the radio features know about the holes of a scan ----------------
_LAMP, _CAMERA, _PLUG = (f"00:00:5E:00:53:{n}" for n in ("34", "35", "36"))
_TODAY = ("Seen on this network in an earlier scan; switched off, asleep or gone this time.")


def _run(radio=None, silent=(), **stats) -> dict:
    return {**_BASE_RUN, "stats": {
        **_BASE_RUN["stats"], "discovery": {"hosts": 1, "known_unresponsive": [
            {"ip": f"10.77.1.{n}", "mac": mac} for n, mac in enumerate(silent, 30)]},
        "radio": radio or {}, **stats}}


def _gaps(run: dict) -> dict:
    return {g["key"]: g for g in build_context(run)["coverage"]["gaps"]}


def _heard(*macs) -> dict:
    return {"rollcall": {"state": "ok", "missing": [{"mac": m} for m in macs]}}


def _hotspot(mac) -> dict:
    return {"doors": {"state": "ok", "doors": [{"kind": "hotspot", "sure": True, "where": "left",
                                                "imitated": False, "device": {"mac": mac}}]}}


def test_a_silent_device_that_nobody_heard_is_told_as_ever():
    for radio in (None, _heard(), _heard(_PLUG), {"rollcall": "junk", "doors": [None]}):
        gap = _gaps(_run(radio, [_LAMP, _CAMERA]))["known_silent"]
        assert gap["text"] == _TODAY
        assert gap["items"] == [f"10.77.1.30 · {_LAMP}", f"10.77.1.31 · {_CAMERA}"]


def test_a_device_that_was_heard_is_not_called_switched_off():
    start = "Seen on this network in an earlier scan. "
    some = _gaps(_run(_heard(_LAMP), [_LAMP, _CAMERA, _PLUG]))["known_silent"]
    assert some["text"] == start + ("1 of them was heard on Wi-Fi, so it is on; the others are "
                                    "switched off, asleep or gone.")
    assert some["items"][0].endswith("its Wi-Fi was heard, so it is on")
    assert some["items"][1].endswith(_CAMERA)
    both = _gaps(_run(_heard(_LAMP, _CAMERA), [_LAMP, _CAMERA]))["known_silent"]
    assert both["text"] == start + ("All were heard on Wi-Fi, so they are on, but they gave no "
                                    "answer.")
    one = _gaps(_run(_heard(_LAMP), [_LAMP]))["known_silent"]
    assert one["text"] == start + "It was heard on Wi-Fi, so it is on, but it gave no answer."


def test_a_device_with_its_own_hotspot_is_told_so():
    alone = _gaps(_run(_hotspot(_LAMP), [_LAMP]))["known_silent"]
    assert alone["text"].endswith("earlier scan. It has opened its own hotspot.")
    mixed = _gaps(_run({**_hotspot(_LAMP), **_heard(_CAMERA)},
                       [_LAMP, _CAMERA, _PLUG]))["known_silent"]
    assert mixed["items"][0].endswith("it has opened its own hotspot")
    assert mixed["text"].endswith("1 of them was heard on Wi-Fi, so it is on; 1 of them has "
                                  "opened its own hotspot; the other is switched off, asleep or "
                                  "gone.")


def _jam(**more) -> dict:
    return {"jam": {"state": "ok", "level": "none", "began": 1000, "until": 2000,
                    "disturbed_s": 0, "silent_s": 0, "spells": [], **more}}


def _spell(verdict: str) -> dict:
    return {"from": 1100, "to": 1340, "verdict": verdict, "in_run": True, "pauses": []}


_STEPS = [{"module": "red.recon_nmap", "status": "ran", "seconds": 600},
          {"module": "blue.esp_sensor", "status": "ran", "seconds": 30}]


def test_a_disturbed_radio_is_a_hole_and_a_banner_when_it_hit_the_network_scan():
    run = _run(_jam(disturbed_s=240, spells=[_spell("strong")]), steps=_STEPS)
    gap = _gaps(run)["radio_disturbed"]
    assert gap["warn"] and gap["title"] == "The radio was disturbed for 4\u00a0min"
    assert gap["text"].startswith("These steps ran meanwhile: Network scan (nmap). Devices on")
    assert any("radio was disturbed" in b["title"] for b in build_context(run)["banners"])
    later = _run(_jam(disturbed_s=240, spells=[{**_spell("strong"), "from": 1605, "to": 1640}]),
                 steps=_STEPS)
    text = _gaps(later)["radio_disturbed"]["text"]
    assert text.startswith("These steps ran meanwhile") and "Network scan" not in text
    assert not any("disturbed" in b["title"] for b in build_context(later)["banners"])
    assert "radio_disturbed" not in _gaps(_run(_jam(disturbed_s=59)))


def test_a_silent_radio_does_not_say_why():
    run = _run(_jam(silent_s=240, spells=[_spell("unclear")]), steps=_STEPS)
    gap = _gaps(run)["radio_silent"]
    assert gap["warn"] and "cannot be told" in gap["text"]
    assert not any("Wi-Fi" in b["title"] for b in build_context(run)["banners"])
    assert _gaps(_run(_jam(silent_s=240)))["radio_silent"]["warn"] is False


def test_a_silence_on_5_ghz_is_a_gap_of_its_own_and_never_called_a_disturbance():
    run = _run(_jam(far={"state": "ok", "silent_s": 40, "reserved_s": 80}))
    gap = _gaps(run)["radio_silent_5"]
    assert gap["title"] == "Almost nothing was heard on 5 GHz for 2\u00a0min" and not gap["warn"]
    assert "cannot be told" in gap["text"] and "radio_disturbed" not in _gaps(run)
    for far in (None, "x", {}, {"silent_s": 59}, {"silent_s": "x", "reserved_s": None}):
        assert not {"radio_silent_5", "radio_silent"} & set(_gaps(_run(_jam(far=far)))), far


def _ears(share, seconds=600) -> dict:
    return {"ears": {"state": "ok", "watched": "board", "since": 1000, "until": 1000 + seconds,
                     "alarms_s": seconds, "ears": [{"key": "board", "channel": 6, "share": share,
                                                    "seconds": seconds}]}}


def test_an_ear_that_heard_badly_is_a_hole():
    run = _run(_ears(.3))
    assert "30 of 100 calls" in _gaps(run)["radio_hearing"]["text"]
    assert ("Radio hearing", "Hears badly") in \
        build_context(run)["coverage"]["facts"]
    good = build_context(_run(_ears(.97)))["coverage"]
    assert not any(g["key"].startswith("radio") for g in good["gaps"])
    assert dict(good["facts"])["Radio hearing"] == "Hears well"


def test_a_weak_place_is_a_hole_and_a_good_one_is_a_word():
    weak = _run(recon={"wireless": True, "interfaces": ["wlan0"], "wifi_dbm": -81})
    assert "with −81\u00a0dBm" in _gaps(weak)["radio_weak"]["text"]
    fine = _run(recon={"wireless": True, "interfaces": ["wlan0"], "wifi_dbm": -64})
    assert "radio_weak" not in _gaps(fine)
    facts = dict(build_context(fine)["coverage"]["facts"])
    assert facts["Interface"] == "wlan0 (Wi-Fi, −64\u00a0dBm, strong)"
    old = _run(recon={"wireless": True, "interfaces": ["wlan0"]})
    assert dict(build_context(old)["coverage"]["facts"])["Interface"] == "wlan0 (Wi-Fi)"
    cable = _run(recon={"wireless": False, "interfaces": ["eth0"], "wifi_dbm": -81})
    assert "radio_weak" not in _gaps(cable)


def test_a_calm_scan_with_todays_board_has_not_one_new_hole():
    """The board listens for 30 seconds then, and its calls are not counted."""
    before = build_context(_run(silent=[_LAMP]))["coverage"]
    radio = {**_ears(None, 30), **_jam(), **_heard(),
             "guard": {"state": "ok", "mode": "basic", "heard_s": 30000, "window_s": 36000}}
    after = build_context(_run(radio, silent=[_LAMP]))["coverage"]
    assert after["gaps"] == before["gaps"] and after["facts"] == before["facts"]


def test_damaged_radio_records_cost_no_coverage():
    for junk in (None, "x", 10 ** 400, [None], [{"key": "board", "share": 10 ** 400}],
                 [{"from": 1, "to": 2, "verdict": "strong", "in_run": True, "pauses": [1, [2]]}]):
        run = _run({"jam": {k: junk for k in ("disturbed_s", "silent_s", "spells", "began",
                                              "until")},
                    "ears": {"ears": junk, "alarms_s": junk}, "reach": {"here": junk}},
                   recon={"wireless": True, "wifi_dbm": junk}, silent=[_LAMP])
        assert _gaps(run)["known_silent"]
    spells = [None, {}, {**_spell("strong"), "from": "x"}, {**_spell("strong"), "pauses": 5}]
    assert _gaps(_run(_jam(disturbed_s=99, spells=spells), steps=_STEPS))["radio_disturbed"]["hit"]


def test_the_way_a_device_was_found_has_words():
    from reporting.provenance import method_label
    assert method_label("radio") == "Heard on Wi-Fi, then asked"
