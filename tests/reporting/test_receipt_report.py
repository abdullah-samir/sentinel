# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The scan receipt in the report and as text: the first sentence says everything, nothing in it
is louder than the numbers, and a damaged or hostile record is no error."""
import copy
import re

import pytest

from reporting import report_engine
from reporting.receipt import now, pictures, read, shell, view, words

BAD = '<img src=x onerror=alert(1)>"\'`|\n# h‮\x00'
SILENT = {"from": "2026-12-01T09:00:40+00:00", "seconds": 95, "back": True, "asked": 420,
          "before": 60, "points": [[s, 4, 3 if s <= 0 or s >= 95 else 0] for s in range(-60, 100)]}


def device(ip, packets=100, **more):
    return {"ip": ip, "packets": packets, "bytes": packets * 60, "busiest": 12, "busiest_at":
            "2026-12-01T09:00:20+00:00", "busiest_module": "red.recon_nmap", "kinds": {},
            "heard": 90, "last_heard": "2026-12-01T09:01:50+00:00", "others": 0, "silent": None,
            **more}


def record(devices=2, lookups=0, outside=(), **more):
    found = [device(f"192.0.2.{i + 10}") for i in range(devices)]
    n = 100 * devices
    out = sum(o["packets"] for o in outside)
    return {"version": 1, "state": "ok", "why": "", "from": "2026-12-01T09:00:00+00:00",
            "to": "2026-12-01T09:02:00+00:00", "seconds": 120,
            "verdict": "outside" if out else "lookups" if lookups else "inside",
            "total": {"packets": n + lookups + out, "bytes": 60 * n, "to_devices": n, "to_empty": 0,
                      "to_all": 0, "lookups": lookups, "outside": out, "busiest": {
                          "packets": 40, "at": "2026-12-01T09:00:20+00:00",
                          "module": "red.recon_nmap"}},
            "kinds": {"knock": n}, "programs": [{"name": "nmap", "packets": n}],
            "steps": [{"module": "red.recon_nmap", "packets": n, "seconds": 100, "busiest": 40},
                      {"module": "blue.vuln_match", "packets": 0, "seconds": 20, "busiest": 0}],
            "devices": found, "devices_more": 0, "empty": {"addresses": 0, "packets": 0},
            "outside": list(outside), "outside_more": 0,
            "own": [{"key": "clock", "label": "The clock", "packets": 4, "bytes": 1600}],
            "timeline": {"step": 2, "packets": [20, 40, 0, 40], "modules": ["", "red.recon_nmap"],
                         "module": [1, 1, 0, 1]},
            "cards": [{"iface": "wlan0", "counted": n + 4, "card": n + 6}], "lost": 0, **more}


def place(packets, why="", **more):
    return {"address": "198.51.100.23", "port": 443, "kind": "knock", "program": "nuclei",
            "module": "red.pd_scan", "packets": packets, "first": "2026-12-01T09:01:00+00:00",
            "why": why, **more}


def run(rec, target="192.0.2.0/24"):
    return {"run_id": "r", "workflow": "full_audit", "target": target,
            "started_at": "2026-12-01T09:00:00+00:00", "finished_at": "2026-12-01T09:04:00+00:00",
            "findings": [], "assets": [{"ip": "192.0.2.10", "hostname": "lamp <i>"}],
            "stats": {"receipt": rec} if rec != "missing" else {}}


def both(rec, **more):
    context = report_engine.build_context(run(rec, **more))
    return report_engine.render_html(context), report_engine.render_markdown(context)


# --------------------------------------------------------------------------- the first sentence
@pytest.mark.parametrize("rec, target, said", [
    (record(), "192.0.2.0/24", "This scan sent 200 packets to 2 devices. Nothing left the network "
                               "it was allowed in."),
    (record(100, lookups=180), "192.0.2.0/24",
     "This scan sent 10,180 packets, nearly all of them to 100 devices. Nothing left the network "
     "it was allowed in, except 180 questions for names."),
    (record(1), "192.0.2.10", "This scan sent 100 packets to 1 device. Nothing went anywhere "
                              "else."),
    (record(outside=[place(31)]), "192.0.2.0/24",
     "This scan sent 231 packets, 200 of them to 2 devices. 31 packets left the network it was "
     "allowed in, to 1 address."),
    (record(outside=[place(4, "external_checks")]), "192.0.2.0/24",
     "4 packets left the network it was allowed in, to 1 address, for checks on the internet that "
     "were switched on."),
    (record(state="partly", why="the witness stopped"), "192.0.2.0/24",
     "This receipt covers only a part of the scan. In that part it sent 200 packets to 2 devices, "
     "and nothing left the network it was allowed in."),
    (record(0), "192.0.2.0/24", "This scan sent nothing at all: it only listened."),
    ({"version": 1, "state": "none", "why": "The witness is not installed on this box"}, "",
     "This scan has no receipt of what it sent. The witness is not installed on this box."),
])
def test_the_first_sentence_says_everything(rec, target, said):
    assert said in words.lead(read(run(rec, target)))


def test_addresses_are_counted_not_rows():
    """One address asked at three ports has three rows."""
    rec = record(outside=[place(1, port=n) for n in (80, 81, 82)])
    assert "3 packets left the network it was allowed in, to 1 address." in words.lead(read(run(rec)))
    v = view(run({**rec, "outside_more": 7}))
    assert "to at least 1 address." in v["lead"] and v["outside"]["more"].startswith("7 more rows")


def test_what_nobody_answered_is_not_all_that_was_sent():
    rec = record(0, empty={"addresses": 1, "packets": 3})
    rec["total"].update(packets=103, to_empty=3, to_all=100)
    assert "103 packets, 3 of them to 1 address where nobody answered" in words.lead(read(run(rec)))
    rec["total"].update(packets=3, to_all=0)
    assert "sent 3 packets to 1 address where nobody answered" in words.lead(read(run(rec)))


@pytest.mark.parametrize("ours, own, said", [
    (12000, 10000, "may have been dropped before the card"), (10000, 12000, "may not hold")])
def test_a_card_that_says_something_else(ours, own, said):
    (text, bad), = words.cards(read(run(record(cards=[
        {"iface": "wlan0", "counted": ours, "card": own}]))))
    assert bad and said in text


def test_only_what_nobody_switched_on_needs_a_look():
    look = {name: view(run(rec))["warn"] for name, rec in {
        "calm": record(lookups=9), "asked for": record(outside=[place(4, "external_checks")]),
        "mixed": record(outside=[place(4, "external_checks"), place(1)]),
        "partly": record(state="partly"), "lost": record(lost=3), "none": {"state": "none"},
        "card": record(100, cards=[{"iface": "wlan0", "counted": 10000, "card": 12000}])}.items()}
    assert look == {"calm": False, "asked for": False, "mixed": True, "partly": True,
                    "lost": True, "none": False, "card": True}


def test_the_numbers_win_over_a_verdict_that_does_not_fit():
    hidden = record(outside=[place(5)], verdict="inside")
    hidden["total"]["outside"] = 0
    assert read(run(hidden)).outside == 5 and view(run(hidden))["warn"]
    assert words.lead(read(run(record(verdict="outside")))).endswith("is damaged.")


# --------------------------------------------------------------------------- the report
def test_the_section_stands_in_both_reports_and_names_are_escaped():
    rec = record(3, lookups=2, outside=[place(31, program=BAD), place(4, "external_checks")])
    rec["devices"][1]["silent"] = copy.deepcopy(SILENT)
    html, text = both(rec)
    assert '<h2>Scan receipt</h2>' in html and "\n## Scan receipt\n" in text
    assert html.index('id="receipt"') > html.index("Executive summary")
    for said in ("35 packets left the network", "198.51.100.23", "lamp &lt;i&gt;",
                 "It then got 420 packets in 95 seconds and gave nothing back. After that it "
                 "answered again.", "does not show why", "The clock", "Is this door open?",
                 "internet check, switched on"):
        assert said in html and said in text, said
    assert html.count("This scan sent 337 packets") == 2 == text.count("This scan sent 337 packets")
    for page in (html, text):
        assert "<img src=x" not in page and "‮" not in page and "\x00" not in page


def test_no_word_says_that_the_scan_was_the_reason():
    rec = record()
    rec["devices"][0]["silent"] = copy.deepcopy(SILENT)
    v = view(run(rec))
    said = " ".join([v["silent"][0]["text"], v["no_blame"]]).lower()
    assert not re.search(r"because|caused|crash|overload|too much|our fault|knocked", said)


def test_an_old_run_has_no_section_and_none_is_one_grey_line():
    html, text = both("missing")
    assert 'id="receipt"' not in html and "receipt" not in text.lower()
    html, text = both({"version": 1, "state": "none", "why": f"No kernel {BAD}"})
    assert "<h2>Scan receipt" not in html and "Packets a second" not in html
    assert "What the scan sent" not in html + text
    line = re.search(r'<p class="muted sec" id="receipt">(.*?)</p>', html).group(1)
    assert line.startswith("This scan has no receipt of what it sent. No kernel &lt;img")
    assert "## Scan receipt" not in text and "\n_This scan has no receipt" in text


def test_markdown_tables_stay_tables():
    text = both(record(3, lookups=2, outside=[place(31, program=BAD)]))[1]
    part = text[text.index("## Scan receipt"):].split("\n## ")[0]
    tables = [t.splitlines() for t in part.split("\n\n") if t.lstrip().startswith("|")]
    assert len(tables) == 8
    for table in tables:
        bars = {len(re.findall(r"(?<!\\)\|", row)) for row in table}
        assert len(bars) == 1 and set(table[1]) <= set("|-:"), table


# --------------------------------------------------------------------------- much, little, broken
def test_much():
    rec = record(1100, devices_more=76)
    for d in rec["devices"][:30]:
        d["silent"] = copy.deepcopy(SILENT)
    rec["devices"] = [{**d, "ip": f"10.0.{i // 250}.{i % 250 + 1}"}
                      for i, d in enumerate(rec["devices"])]
    rec["total"].update(packets=11_207_018, to_devices=11_207_018)
    v = view(run(rec, "10.0.0.0/16"))
    assert v["lead"].startswith("This scan sent 11,207,018 packets to 1,100 devices.")
    assert len(v["devices"]["rows"]) == 300 and v["devices"]["more"].startswith("800 more devices")
    assert len(v["silent"]) == 20 and v["silent_more"] == 10
    assert len(both(rec, target="10.0.0.0/16")[0]) < 700_000


def test_little():
    rec = record(1, seconds=2, to="2026-12-01T09:00:02+00:00",
                 timeline={"step": 1, "packets": [60, 40], "modules": ["red.recon_nmap"],
                           "module": [0, 0]})
    v = view(run(rec, "192.0.2.10"))
    assert v["devices"]["title"] == "The one device in numbers"
    assert v["span"].endswith(", 2 seconds.") and v["picture"]["ticks"][0]["text"] == "0"
    assert v["numbers"][1]["label"] == "Device" and v["silent"] == [] and v["outside"] is None


def test_the_picture_never_repeats_a_colour_for_another_step():
    names = [f"red.step_{i}" for i in range(12)]
    rec = record(steps=[{"module": m, "packets": 10 + i} for i, m in enumerate(names)],
                 timeline={"step": 1, "packets": [5] * 12, "modules": names,
                           "module": list(range(12))})
    p = pictures.over_time(read(run(rec)), str)
    inks = [entry["ink"] for entry in p["legend"]]
    assert len(set(inks)) == len(inks) == len(pictures.INKS) + 1
    assert p["legend"][-1]["label"] == "4 others"
    rec["timeline"]["modules"][0] = BAD
    assert "&lt;img" in (svg := pictures.over_time(read(run(rec)), str)["svg"])
    assert "<img" not in svg and "style" not in svg


@pytest.mark.parametrize("rec", [
    [], "x", 5, {}, {"state": "ok"}, {"state": "ok", "total": []}, {"state": 7, "total": {}},
    {"version": 2, "state": "ok", "total": {"packets": 3}}, {"state": "none", "why": [1]}])
def test_a_damaged_or_newer_record_says_so(rec):
    v = view(run(rec))
    assert v["state"] == "none" and not v["warn"] and v["lead"].count(".") == 2
    both(rec)


def test_every_single_value_may_be_nonsense():
    whole = record(2, lookups=2, outside=[place(3)], lost=2)
    whole["devices"][0]["silent"] = copy.deepcopy(SILENT)

    def spoil(value, path=()):
        """The record with each of its values replaced, one at a time."""
        for key in (value if isinstance(value, dict) else range(len(value))
                    if isinstance(value, list) else ()):
            yield path + (key,)
            if not (path and path[-1] == "points" and key > 1):
                yield from spoil(value[key], path + (key,))

    places = list(spoil(whole))
    assert len(places) > 90
    for path in places:
        for bad in (None, BAD, -5, 1e300, [], {}, [None, 3, [1]], True):
            rec = copy.deepcopy(whole)
            at = rec
            for key in path[:-1]:
                at = at[key]
            at[path[-1]] = bad
            shown = view(run(rec))
            assert shown is None or shown["lead"], path
    for bad in (BAD, 1e300, {}):                         # the templates, for a few of them
        for key in whole:
            html, text = both({**copy.deepcopy(whole), key: bad})
            assert "<img src=x" not in html and "<img src=x" not in text, key


def test_what_a_partly_receipt_says_about_the_rest():
    def notes(**more):
        return view(run(record(state="partly", **more)))["warnings"]
    assert notes(why="It stopped after 2 minutes, the rest was not counted.") == [
        "The witness counted 2 min of 4 min. It stopped after 2 minutes, the rest was not counted."]
    assert notes(why="Not counted: what left through tun0", seconds=236, lost=3) == [
        "Not counted: what left through tun0."]                 # 4 seconds are no gap
    assert view(run(record(lost=1)))["warnings"][0].startswith("1 packet is counted without")


def test_the_longest_silence_comes_first():
    rec = record(3)
    for d, seconds in zip(rec["devices"], (30, 95, 60)):
        d["silent"] = {**SILENT, "seconds": seconds, "points": SILENT["points"] if seconds > 50
                       else []}
    v = view(run(rec))
    assert [s["ip"][-2:] for s in v["silent"]] == ["11", "12", "10"]
    assert v["silent_title"] == "3 devices fell silent" and v["silent"][2]["picture"] is None
    both(rec)


def test_the_receipt_of_a_running_scan():
    assert now({"packets": 12, "now": "x", "outside": -3, "state": "odd"}) == \
        now({"packets": 12, "state": "ok"})
    assert now(None) is None and now([1]) is None


# --------------------------------------------------------------------------- as text
def test_as_text():
    rec = record(30, outside=[place(31)])
    shown = shell.show(run(rec), names={"192.0.2.10": "lamp"})
    text = "\n".join(shown.lines)
    assert shown.status == shell.LOOK and shown.data is rec
    assert "192.0.2.10 lamp" in text and "and 10 more: --all lists them" in text
    assert "198.51.100.23 port 443: 31 packets (is this door open?), sent by nuclei" in text
    assert len(shell.show(run(rec), every=True).lines) == len(shown.lines) + 9
    assert shell.show(run(record())).status == shell.FINE
    assert shell.show(run("missing")) == (shell.UNKNOWN, [shell.OLD], None)
    assert shell.show(run({"state": "none"})).status == shell.UNKNOWN


def test_the_line_at_the_end_of_a_scan():
    assert shell.of_run(run("missing")) is None
    assert shell.of_run(run(record())) == "receipt:  200 packets to 2 devices; nothing left the " \
                                          "network it was allowed in"
    assert shell.of_run(run({"state": "none", "why": "no root"})) == "receipt:  none. No root."


def test_what_the_trial_has_found_out():
    assert shell.tried({"ok": True, "lines": ["fine"]})[:2] == (shell.FINE, ["fine"])
    assert shell.tried({"ok": 1}).status == shell.LOOK and shell.tried(None).lines


def test_names_come_from_the_owner_first():
    r = run(record())
    r["assets"] = [{"ip": "192.0.2.10", "mac": "02:00:00:00:00:01", "hostname": "esp"},
                   {"ip": "192.0.2.11", "hostname": "tv\n"}, 5, {"hostname": "x"}]
    assert shell.names_of(r, {"02:00:00:00:00:01": "lamp"}) == {"192.0.2.10": "lamp",
                                                                "192.0.2.11": "tv"}
