# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The pages Results, Devices and Changes and the sheets they open: drawn with nothing, the
usual and far too much, and used with the buttons."""
from __future__ import annotations

from dataclasses import replace
from datetime import timedelta

import pytest

from display import report_sheets as S
from display import scan_setup
from display.facts_report import ON_CLIENTS
from display.gfx import WIDTH, Canvas
from display.model import (Change, Changes, Device, FirstThing, Issue, Model, Port, RadioNote,
                           Report, Running, Scan)
from display.page_changes import ROWS, compared
from display.pages import Clock, Layout, Look, View, compose, discover
from display.preview_alarms import DOOR, LAMP, ROUTER, door, with_radio
from display.preview_report import CAMERA, OWN, PHONE, PRINTER, SSH, TELNET, WAY_IN, WPS, report
from tests.display.fakes import MODEL, NOW, SCAN, Rig
from tests.display.test_pages import check
from tests.display.test_report import a_run, put

CLOCK = Clock(NOW, 5.0)
PAGES = {p.name: p for p in discover() if p.name in ("results", "devices", "changes")}
USUAL = report(SCAN)
LONG = "Vulnerability-in-a-very-long-word" * 2 + " and words after that" * 5
ODD = "Ünïcôdé 网络 \U0001F4F6 مقهى\n\t\x00\u202e"


def _much(words: str, n: int) -> Report:
    ports = tuple(Port(65535 - i, ("tcp", "udp", "sctp")[i % 3],
                         words if words == LONG else "Web", words) for i in range(44))
    issues = tuple(Issue(f"{i} {words}", ("critical", "high", "medium", "low")[i * 4 // n], words,
                         "255.255.255.255", words * 3, words * 3, True, bool(i % 2),
                         tuple(f"192.168.178.{x}" for x in range(15)) if i % 3 else ())
                   for i in range(n))
    devices = tuple(Device(f"key{i}", words * (i % 2), f"192.168.178.{i}", "02:00:00:00:00:01",
                           words, words, words, ports[:i * 2], issues[:i], True, not i, words)
                    for i in range(33))
    changes = Changes(NOW, tuple(Change(kind, words, words, "high", False, "192.168.178.3")
                                 for kind in ("problem", "device", "gone", "solved", "port",
                                              "back") for _ in range(12)), "", (words,) * 2)
    return Report("x", "w", words, Scan(words, words, NOW, 99999, 88888, "F", dict.fromkeys(
        ("critical", "high", "medium", "low", "info"), 123456), "stopped", words), 10**9, issues,
        99999, devices, changes, 99999,
        repairs=(FirstThing(words, words, words, "critical"),) * 3)


def _model(r: Report, **more) -> Model:
    return replace(MODEL, scan=r.scan, report=r, hosts=r, **more)


EMPTY = Report(scan=Scan("", "", None, 0, 0, "–", {"high": None}, "", ""))
MODELS = {
    "never-scanned": MODEL,
    "reading": replace(MODEL, late=("report",)),
    "usual": _model(USUAL),
    "scanning": _model(USUAL, running=Running("Full audit", "", NOW)),
    "read-only": _model(USUAL, readonly=True),
    "empty": _model(EMPTY),
    "nothing-in-them": _model(replace(EMPTY, issues=(Issue(""),), devices=(Device("x"),),
                                      changes=Changes(items=(Change("port", ""),)))),
    "only-wifi": replace(MODEL, report=replace(USUAL, devices=(), issues=(WPS,))),
    "no-comparison": _model(replace(USUAL, changes=Changes(reason=LONG))),
    "too-much": _model(_much(LONG, 8)),
    "odd-letters": _model(_much(ODD, 4)),
}


def walk(blocks, draw):
    """Down to the end, and up again. Every row is reached and every line is seen."""
    layout, view = Layout(blocks), View()
    rows = {b.name for b in layout.blocks if b.on_ok}
    assert len({b.name for b in layout.blocks}) == len(layout.blocks), "a name is used twice"
    for way in (1, -1):
        seen, reached = set(), set()
        for _ in range(160):
            check(draw(view))
            seen |= set(range(view.offset, layout.end(view.offset)))
            reached.add(view.focus)
            before = (view.focus, view.offset)
            layout.move(view, way)
            if before == (view.focus, view.offset):
                break
        else:
            pytest.fail("it never comes to an end")
        assert seen >= set(range(layout.height)) and rows <= reached


@pytest.mark.parametrize("name", MODELS)
@pytest.mark.parametrize("page", PAGES)
def test_pages_with_any_data(page, name):
    m = MODELS[name]
    walk(PAGES[page].blocks(m, CLOCK), lambda view: compose(PAGES[page], m, CLOCK, view))


def _sheets(r: Report):
    done = S.ReportSheet()
    done.show(r)
    return [S.ReportSheet(), done, S.DevicesSheet(r), S.RepairsSheet(r),
            *(S.IssueSheet(i, r) for i in r.issues[:2]),
            *(S.IssueSheet(i, None, True) for i in r.issues[:1]),
            *(S.DeviceSheet(d, r) for d in (*r.devices[:2], *r.devices[-1:]))]


@pytest.mark.parametrize("name", [n for n, m in MODELS.items() if m.report])
def test_sheets_with_any_data(name):
    m = MODELS[name]
    for sheet in _sheets(m.report):
        def draw(view):
            sheet.view = view
            return sheet.draw(m, CLOCK, 0.0)
        walk(sheet.blocks(m, CLOCK), draw)


def words(blocks):
    """Everything that is written on them."""
    out = []

    class Listening(Canvas):
        def text(self, x, baseline, text, **style):
            out.append(str(text))
            return super().text(x, baseline, text, **style)
    for b in blocks:
        b.paint(Listening(WIDTH, b.height + 4), (3, 0, WIDTH - 3, b.height), Look())
    return " ".join(" ".join(out).split())


def said(page, m):
    return words(PAGES[page].blocks(m, CLOCK))


# --------------------------------------------------------------------------- #
# what they say
# --------------------------------------------------------------------------- #
def test_results_say_the_grade_the_counts_and_the_worst_first():
    text = said("results", _model(replace(USUAL, more=12)))
    assert "Worth a look" in text and "3 need attention" in text and "12 more" in text
    assert text.index("Critical") < text.index("High") < text.index("Medium") < text.index("Low")


def test_what_to_do_first():
    r = replace(USUAL, repairs=(FirstThing("Switch off Telnet", "tvbox", "Ends 2 findings."),))
    assert "What to do first Switch off Telnet" in said("results", _model(r))
    assert "What to do first" not in said("results", _model(replace(USUAL, repairs=())))
    sheet = words(S.RepairsSheet(r).blocks(_model(r), CLOCK))
    assert "1. Switch off Telnet" in sheet and "tvbox" in sheet and "Ends 2 findings." in sheet


@pytest.mark.parametrize("status, reason, expected", [
    ("stopped", "The disk is nearly full.", "The disk is nearly full."),
    ("stopped", "", "This scan was cut short."), ("error", "", "This scan failed.")])
def test_a_scan_that_did_not_end_well_says_so_on_top(status, reason, expected):
    r = replace(USUAL, scan=replace(SCAN, status=status, reason=reason))
    assert said("results", _model(r)).startswith(expected)


def test_nothing_found_is_said_only_after_a_whole_scan():
    good = replace(USUAL, issues=(), scan=replace(SCAN, grade="A", attention=0))
    assert "Nothing that needs attention" in said("results", _model(good))
    cut = replace(good, scan=replace(good.scan, status="stopped"))
    assert "Nothing that needs attention" not in said("results", _model(cut))


def test_found_but_not_looked_at_is_not_called_good():
    """A scan that only looks for devices has no grade, and nothing to say about problems."""
    found = replace(USUAL, issues=(), devices=(PHONE,), scan=replace(
        SCAN, grade="–", attention=0, severities={}))
    text = said("results", _model(found))
    assert "not all checked" in text and "were not checked for problems" in text
    assert "nothing serious" not in text and "Nothing that needs attention" not in text


def test_a_short_scan_took_seconds():
    assert "Took 41 s" in said("results", _model(replace(USUAL, took=41)))
    assert "Took unknown" not in said("results", _model(replace(USUAL, took=None)))


def test_findings_about_other_peoples_wifi_are_named_as_such():
    r = replace(USUAL, air=4, scan=replace(SCAN, severities={"low": 1}))
    assert "4 findings about other people's Wi-Fi" in said("results", _model(r))


def test_not_checked_is_never_shown_as_nothing_open():
    sheet = words(S.DeviceSheet(PHONE, USUAL).blocks(_model(USUAL), CLOCK))
    assert PHONE.gap.split()[-1] in sheet
    assert "No open port" not in sheet and "No problem found" not in sheet
    assert S.ports_words(PHONE) == "not checked"
    assert S.ports_words(replace(PHONE, gap="")) == "no open port"


def test_a_row_says_what_a_device_without_a_name_is():
    unnamed = replace(PHONE, new=False, kind="Phone or tablet")
    row = words([S.device_row("x", unnamed, None)])
    assert "Phone or tablet" in row and "not checked" in row


def test_an_issue_says_whether_attacks_are_known():
    m = _model(USUAL)
    assert "Known to be used in real attacks" in words(S.IssueSheet(WAY_IN, USUAL).blocks(m, CLOCK))
    assert "Not listed as used in real attacks" in words(S.IssueSheet(SSH, USUAL).blocks(m, CLOCK))
    clients = replace(SSH, detail=f"{ON_CLIENTS} CVE-2016-7406.")
    assert "Not listed" not in words(S.IssueSheet(clients, USUAL).blocks(m, CLOCK))
    # for what is no hole in a piece of software nobody keeps such a list
    assert "attacks" not in words(S.IssueSheet(TELNET, USUAL).blocks(m, CLOCK))


def test_changes_name_both_scans_and_leave_nothing_out_in_silence():
    text = said("changes", _model(USUAL))
    assert "Quick scan, 2 h ago" in text and "Scan before 1 d ago" in text
    assert "Not checked again" in text
    many = Changes(NOW, tuple(Change("device", f"Lamp {i}") for i in range(ROWS + 4)))
    assert "4 more in the dashboard" in said("changes", _model(replace(USUAL, changes=many)))
    same = replace(USUAL, changes=Changes(NOW))
    assert "Nothing has changed" in said("changes", _model(same))
    unsure = replace(USUAL, changes=Changes(NOW, notes=("3 more changes in the dashboard.",)))
    text = said("changes", _model(unsure))
    assert text.endswith("3 more changes in the dashboard. Nothing else has changed.")


def test_a_look_at_the_wifi_does_not_hide_the_changes_of_the_network():
    wifi = replace(USUAL, run_id="wifi", changes=Changes(NOW))
    m = replace(_model(USUAL), report=wifi)
    assert compared(m) is USUAL
    assert compared(replace(m, hosts=wifi)) is wifi


# --------------------------------------------------------------------------- #
# with the buttons
# --------------------------------------------------------------------------- #
@pytest.fixture
def rig(config):
    return Rig(config, _model(USUAL)).begin()


def focus(rig, name):
    """DOWN until that row is highlighted."""
    view = rig.app.overlay.view if rig.app.overlay else rig.app.view()
    for _ in range(60):
        if view.focus == name:
            return rig
        rig.tap("down")
    pytest.fail(f"{name} is not reached, the last one is {view.focus!r}")


def test_from_a_problem_to_its_device_and_back(rig):
    rig.go("results")
    focus(rig, "issue1").tap("ok")
    assert rig.app.overlay.issue is SSH
    focus(rig, "device").tap("ok")
    assert rig.app.overlay.device is CAMERA
    focus(rig, "issue1").tap("ok")                      # here its device is not offered again
    assert not any(b.on_ok for b in rig.app.overlay.blocks(rig.app.model(), CLOCK))
    rig.tap("left", "left", "left")
    assert rig.overlay == "" and rig.app.view().focus == "issue1"


def test_scan_this_device(rig, monkeypatch):
    asked = []
    monkeypatch.setattr(scan_setup, "open_setup",
                        lambda app, workflow, **more: asked.append((workflow, more)))
    S.open_device(rig.app, CAMERA)
    focus(rig, "scan").tap("ok")
    assert asked == [("vuln_audit", {"target": "192.0.2.40"})]


@pytest.mark.parametrize("why, device, r, more", [
    ("this Pi", OWN, USUAL, {}), ("read-only", CAMERA, USUAL, {"readonly": True}),
    ("an earlier scan", CAMERA, replace(USUAL, run_id="old"), {})])
def test_when_a_device_cannot_be_scanned_from_here(why, device, r, more):
    m = _model(USUAL, **more)
    assert "scan" not in [b.name for b in S.DeviceSheet(device, r).blocks(m, CLOCK)]


def test_the_way_to_what_a_newer_scan_says(rig):
    old = replace(USUAL, run_id="old", scan=replace(SCAN, at=NOW - timedelta(days=9)))
    S.open_device(rig.app, PRINTER, old)
    focus(rig, "newer").tap("ok")
    assert rig.app.overlay.report is USUAL and rig.app.overlay.device is PRINTER


def test_which_devices_are_shown_is_chosen(rig):
    rig.go("devices")

    def shown():
        return [b.name for b in rig.app.page.blocks(rig.app.model(), CLOCK)
                if b.name.startswith("device ")]
    assert len(shown()) == len(USUAL.devices)
    rig.tap("ok", "down", "ok")
    assert rig.overlay == "" and len(shown()) == 3
    rig.tap("ok")
    focus(rig, "option2").tap("ok")
    assert shown() == [f"device {CAMERA.key}", f"device {PHONE.key}"]
    rig.facts_are(hosts=replace(USUAL, devices=(OWN,)))
    assert shown() == []
    assert "No device is new" in words(rig.app.page.blocks(rig.app.model(), CLOCK))


def test_a_change_leads_to_its_device(rig):
    """A new problem of several devices leads to the problem, which names them."""
    everywhere = Change("problem", TELNET.title, "2 devices", "high")
    rig.facts_are(report=replace(USUAL, changes=replace(USUAL.changes, items=(
        everywhere, *USUAL.changes.items))))
    rig.go("changes")
    focus(rig, "problem0").tap("ok")
    assert rig.app.overlay.issue is TELNET
    rig.tap("left")
    focus(rig, "solved0").tap("ok")
    assert rig.app.overlay.device.address == "192.0.2.31"


@pytest.mark.parametrize("readonly", [False, True])
def test_an_earlier_scan_is_read_in_the_background(config, readonly):
    run = a_run()
    put(config, run)
    rig = Rig(config, MODEL, readonly=readonly).begin()
    S.open_report(rig.app, run["run_id"])
    rig.wait(.1)
    assert "Reading" in words(rig.app.overlay.blocks(rig.app.model(), CLOCK))
    # nothing has to wait for it: a scan can be started meanwhile
    assert not rig.app.model().background and rig.app.model().job is None
    rig.finish_job()
    assert rig.app.overlay.report.run_id == run["run_id"] and not rig.app.overlay.moving
    focus(rig, "devices").tap("ok")
    assert rig.overlay == "DevicesSheet"


@pytest.mark.parametrize("wrong", ["../../etc/passwd", "gone", ""])
def test_an_earlier_scan_that_cannot_be_read_says_so(rig, wrong):
    S.open_report(rig.app, wrong)
    rig.finish_job()
    assert "cannot be read" in words(rig.app.overlay.blocks(rig.app.model(), CLOCK))


def test_a_sheet_closed_while_it_is_read_stays_closed(rig):
    put(rig.config, a_run())
    S.open_report(rig.app, a_run()["run_id"])
    rig.tap("left")
    rig.finish_job()
    assert rig.overlay == ""


def test_an_earlier_scan_opens_while_the_panel_does_something_else(rig):
    put(rig.config, a_run())
    assert rig.app.do("mgmt", lambda: None, lambda result: None)
    S.open_report(rig.app, a_run()["run_id"])
    rig.jobs.pop(1)()                                   # the reading ends first
    rig.app.step()
    assert rig.app.overlay.report and rig.app.job.what == "mgmt"
    rig.finish_job()
    assert rig.app.job is None


def test_dots_only_while_it_is_read():
    for page in PAGES.values():
        assert page.moving(MODELS["reading"]) and not page.moving(MODELS["usual"])
        assert "Reading" in words(page.blocks(MODELS["reading"], CLOCK))


# --------------------------------------------------------------------------- #
# what the radio features know of a device
# --------------------------------------------------------------------------- #
LIGHT = Device(LAMP, "kitchen lamp", "192.0.2.30", LAMP.upper(), "Espressif", "Lamp",
               ports=(Port(80),))
WEAK = {"reach": {"last": {"outside": False, "spots": [
    {"label": "Garage", "tone": "weak", "state": "ok", "word": "Weak"}]}}}
HEARD = {"guard": {"devices": [{"key": LAMP, "now": True, "signal": "strong"}]}}


def _sheet(m, device=LIGHT):
    return S.DeviceSheet(device, USUAL).blocks(m, CLOCK)


def _with(*changes, places=((LAMP, "Garage"),), page="devices", **more):
    return with_radio(_model(USUAL, **more), *changes, places=places, page=page)


def test_a_device_sheet_says_where_it_stands_and_leads_there():
    m = _with(DOOR, WEAK, HEARD)
    blocks = _sheet(m)
    names = [b.name for b in blocks]
    assert names[:5] == ["who", "weak", "door", "scan", "find"]
    said = words(blocks)
    for word in ("Garage", "Wi-Fi now", "strong", "Its place is weak in your", "Its hotspot",
                 "without password", "Find this", "Scan this"):
        assert word in said, word
    walk(blocks, lambda v: _draw(blocks, m, v))


def _draw(blocks, m, view):
    sheet = S.Sheet()
    sheet.view, sheet.blocks = view, lambda m, clock: blocks
    return sheet.draw(m, CLOCK, 0.0)


@pytest.mark.parametrize("device", [CAMERA, PRINTER, PHONE, OWN])
def test_a_device_that_the_radio_knows_nothing_of_looks_as_before(device):
    sheet = S.DeviceSheet(device, USUAL)
    calm, old = _with(places=()), _model(USUAL)
    assert sheet.draw(calm, CLOCK, 0.0).img.tobytes() == sheet.draw(old, CLOCK, 0.0).img.tobytes()
    assert [b.name for b in sheet.blocks(calm, CLOCK)] == [b.name for b in
                                                           sheet.blocks(old, CLOCK)]


def test_what_is_not_known_is_not_said():
    away = {"guard": {"devices": [{"key": LAMP, "now": False, "signal": "strong"}]}}
    said = words(_sheet(_with(away, places=())))
    for word in ("Wi-Fi now", "Place", "weak", "heard", "hotspot"):
        assert word not in said, word
    assert "Wi-Fi now" not in words(_sheet(_with(HEARD, page="system")))    # not in the model


@pytest.mark.parametrize("is_open, said", [(True, "without password"), (False, "has a password"),
                                           (None, "")])
def test_its_hotspot_says_whether_it_has_a_password(is_open, said):
    m = _with({"doors": {"doors": [door(open=is_open, level="bad" if is_open else "warn")]}})
    row = next(b for b in _sheet(m) if b.name == "door")
    assert said in words([row]) and row.height == (31 if said else 19)


def test_a_read_only_panel_and_a_device_that_cannot_be_looked_for_have_no_find_it():
    assert "find" not in [b.name for b in _sheet(_with(readonly=True))]
    phone = replace(LIGHT, key="02:00:00:00:00:12")
    assert "find" not in [b.name for b in _sheet(_with(), phone)]


def test_the_reach_test_is_offered_at_the_router():
    router = replace(LIGHT, key=ROUTER, address="192.0.2.1")
    m = _with(network=replace(MODEL.network, gateway="192.0.2.1"))
    assert "radio-reach" in [b.name for b in _sheet(m, router)]
    assert "radio-reach" not in [b.name for b in _sheet(m)]
    assert "radio-reach" not in [b.name for b in _sheet(_with(), replace(router, address=""))]


@pytest.mark.parametrize("place", ["In a cupboard above the washing machine", ODD, "x" * 64])
def test_a_long_or_odd_place_stays_in_its_card(place):
    m = _with(DOOR, HEARD, places=((LAMP, place),))
    blocks = _sheet(m)
    walk(blocks, lambda v: _draw(blocks, m, v))
    assert "…" not in words(blocks)


def test_the_place_is_there_without_an_engine_and_in_an_earlier_scan():
    m = replace(_with(), radio=replace(MODEL.radio, places={LAMP: "Garage"}))
    old = replace(USUAL, run_id="old")
    said = words(S.DeviceSheet(LIGHT, old).blocks(m, CLOCK))
    assert "Garage" in said and "Find" not in said


def test_from_a_device_to_its_hotspot_and_back(rig):
    rig.facts_are(radio=_with(DOOR).radio)
    S.open_device(rig.app, LIGHT, USUAL)
    focus(rig, "door").tap("ok")
    assert rig.app.overlay.part.key == "doors"
    rig.tap("left")
    assert rig.app.overlay.device is LIGHT and rig.app.overlay.view.focus == "door"


# --------------------------------------------------------------------------- #
# from a problem to the feature, and what a scan has noted
# --------------------------------------------------------------------------- #
FORGED = Issue("Forged disconnects", "high", "Lab-WiFi", ROUTER.upper(), "Words.", "Do this.",
               about="proof")


def test_a_problem_leads_to_the_feature_that_knows_more_and_never_to_find_it(rig):
    rig.facts_are(radio=with_radio(MODEL).radio)
    S.open_issue(rig.app, FORGED, USUAL)
    names = [b.name for b in rig.app.overlay.blocks(rig.app.model(), CLOCK)]
    assert "feature" in names and "find" not in names
    focus(rig, "feature").tap("ok")
    assert rig.app.overlay.part.key == "proof"
    rig.tap("left")
    assert rig.app.overlay.issue is FORGED


@pytest.mark.parametrize("issue, m", [
    (FORGED, MODEL), (replace(FORGED, about=""), with_radio(MODEL)),
    (replace(FORGED, about="nonsense"), with_radio(MODEL))])
def test_without_an_engine_or_a_feature_the_problem_looks_as_before(issue, m):
    sheet = S.IssueSheet(issue, USUAL)
    plain = S.IssueSheet(replace(issue, about=""), USUAL)
    assert sheet.draw(m, CLOCK, 0.0).img.tobytes() == plain.draw(MODEL, CLOCK, 0.0).img.tobytes()


NOTED = (RadioNote("doors", "1 open hotspot", "bad", "", ("lamp opened its own hotspot",), True),
         RadioNote("jam", "The Wi-Fi was disturbed for 3 minutes", "warn", "Why.", (), True),
         RadioNote("rollcall", "2 did not answer", "note", "", ("lamp: Heard.", "fan: Heard."),
                   False, 2),
         RadioNote("guard", "Listened all the time"))


def test_results_has_one_row_for_the_radio(rig):
    r = replace(USUAL, radio=NOTED)
    rig.facts_are(**{k: getattr(_model(r), k) for k in ("scan", "report", "hosts")})
    rig.go("results")
    row = next(b for b in rig.app.page.blocks(rig.app.model(), CLOCK) if b.name == "radio")
    assert "2 of 4 to look at" in words([row])
    focus(rig, "radio").tap("ok")
    blocks = rig.app.overlay.blocks(rig.app.model(), CLOCK)
    assert [b.name for b in blocks] == ["radio doors", "radio jam", "radio rollcall",
                                        "radio guard", "origin"]
    walk(blocks, lambda v: _draw(blocks, MODEL, v))
    rig.tap("left")
    assert rig.app.page.name == "results" and rig.app.view().focus == "radio"


@pytest.mark.parametrize("notes, sub", [
    (NOTED[2:], "2 did not answer"), (NOTED[3:], None),
    ((replace(NOTED[2], silent=120),), "120 no answer"), ((), "")])
def test_what_the_row_says_below(notes, sub):
    row = [b for b in S.results(replace(USUAL, radio=notes), CLOCK) if b.name == "radio"]
    assert bool(row) is bool(notes)
    assert not sub or sub in words(row)
    assert sub is not None or row[0].height == 19


def test_a_scan_of_before_the_radio_looks_as_it_did_and_an_earlier_one_has_its_notes():
    assert not any(b.name.startswith("radio") for b in S.results(USUAL, CLOCK, past=True))
    assert any(b.name == "radio" for b in S.results(replace(USUAL, radio=NOTED), CLOCK, past=True))


@pytest.mark.parametrize("odd", [LONG, ODD])
def test_long_and_odd_notes_stay_in_their_cards(odd):
    note = RadioNote("doors", odd, "bad", odd, (odd,) * 12, True)
    blocks = [S._noted(note), S._noted(replace(note, key="motion", level="[]"))]
    walk(blocks, lambda v: _draw(blocks, MODEL, v))


def test_a_device_that_is_gone_has_its_reason_on_a_line_of_its_own():
    gone = Changes(NOW, (Change("gone", "hall lamp", "192.0.2.44", why="heard on Wi-Fi"),
                         Change("gone", "192.0.2.45", why="opened a hotspot"),
                         Change("gone", "fan", "192.0.2.46")))
    blocks = PAGES["changes"].blocks(_model(replace(USUAL, changes=gone)), CLOCK)
    said = words(blocks)
    assert "heard on Wi-Fi" in said and "opened a hotspot" in said
    first, second, third = [b.height for b in blocks if b.name.startswith("gone")]
    assert first > second == third and "…" not in said


@pytest.mark.parametrize("new, silent", [(0, 0), (1, 0), (0, 1), (12, 12)])
def test_who_is_missing_from_the_devices_has_a_row(new, silent):
    m = _with({"guard": {"new_now": new}, "rollcall": {"missing_n": silent}})
    blocks = PAGES["devices"].blocks(m, CLOCK)
    names = [b.name for b in blocks]
    assert ("unknown" in names, "silent" in names) == (bool(new), bool(silent))
    assert names[:2] == ["which", "origin"]                 # the first key press lands as ever
    assert not new or f"{new}" in words([blocks[2]])
    if not new and not silent:
        assert names == [b.name for b in PAGES["devices"].blocks(_model(USUAL), CLOCK)]


def test_these_rows_lead_to_their_features_and_back(rig):
    rig.facts_are(radio=_with({"guard": {"new_now": 1}, "rollcall": {"missing_n": 1}}).radio)
    rig.go("devices")
    for row, key in (("unknown", "guard"), ("silent", "rollcall")):
        focus(rig, row).tap("ok")
        assert rig.app.overlay.part.key == key
        rig.tap("left")
        assert rig.app.page.name == "devices" and rig.app.view().focus == row
