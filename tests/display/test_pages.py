# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Every page and overlay with missing, broken and extreme data: nothing is drawn outside
its box, no text over another, and everything can be reached with UP and DOWN."""
from __future__ import annotations

import re
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

import display
from display import actions, gfx, overlays, pages, words
from display.actions import UNITS, JoinCode, Question, question
from display.gfx import HEIGHT, TOKENS, WIDTH, Canvas
from display.keys import KEYS
from display.model import (ABSENT, IN_USE, Hotspot, Job, Join, Model, Outcome, Running, Scan,
                           System)
from display.pages import Block, Clock, Layout, View, compose, discover
from tests.display.fakes import MGMT, MODEL, NOW, PINS, SCAN, SETUP

CLOCK = Clock(NOW, 5.0)
WIDE = "W" * 32
NOTES = tuple(f"{i}. The hotspot is not on the air because sentinel-provisioning.service, which "
              "is needed for it, was stopped by somebody and has not been started again since, "
              "see /home/sentinel/sentinel/deploy/README.md#provisioning-and-the-setup-page."
              for i in range(5))
FULL = Hotspot(on=True, label="ON, BUT NOT INSTALLED", level="warn", notes=NOTES, ssid=WIDE,
               address="255.255.255.255", adapter="wlx00c0ca123456", password_set=True,
               clients=9999, grace=86400, share=True,
               join=Join("wrong_credentials", WIDE, NOW - timedelta(days=4000)))
MODELS = {
    "nothing-known": Model(),
    "nothing-there": Model(ready=True, provisioning=Hotspot(on=False), mgmt=Hotspot(on=False)),
    "usual": MODEL,
    "full": Model(
        "255.255.255.255", "enxb827eb123456", True, FULL, replace(FULL, label="HOTSPOT UP"), {},
        Scan("Full spectrum " * 9, "2001:db8::/32", NOW, 99999, 88888, "F",
             dict.fromkeys(gfx.SEVERITIES, 123456), "stopped", "Stopped before it was done."), None,
        System(tuple((f"enxb827eb12345{i}", "255.255.255.255") for i in range(9)), -40.0, 399.9,
               64, 1.0, 1.0, 10**15, 10**9, 0xFFFFFFFF, "deactivating"),
        name=WIDE, ready=True, stuck=(5, 6, 13, 19, 21), readonly=True,
        outcome=Outcome(False, "Not started: " + "x" * 160)),
    "odd-letters": replace(
        MODEL, provisioning=replace(SETUP, ssid="Ünïcôdé 网络 \U0001F4F6 مقهى", notes=(
            "a\tb\nc\x00d\u202e", "", " ")), mgmt=replace(MGMT, ssid="\u200b\u200b"),
        scan=replace(SCAN, title="", grade="–", severities={"high": None})),
    "off-but-on-the-air": replace(MODEL, **{which: replace(
        h, on=False, label="OFF, BUT STILL ON THE AIR", level="warn", notes=NOTES[:1],
        iface="wlx00c0ca123456") for which, h in (("provisioning", SETUP), ("mgmt", MGMT))}),
    "scanning": replace(MODEL, running=Running("Full audit " * 5, WIDE, NOW - timedelta(days=9))),
    "scan-without-start": replace(MODEL, running=Running("", "", None, True)),
    "working": replace(MODEL, job=Job("mgmt", 0.0), slide=("mgmt", 4.9)),
    "working-read-only": replace(MODEL, job=Job("provisioning", 0.0), readonly=True),
    "long-addresses": replace(
        MODEL, address="192.168.178.234", target="192.168.178.0/24",
        provisioning=replace(SETUP, address="192.168.178.234", grace=3600, join=Join(
            "wrong_credentials", "Workshop-WiFi", NOW - timedelta(minutes=48))),
        mgmt=replace(MGMT, address="192.168.178.234", adapter_note=ABSENT, clients=142),
        scan=replace(SCAN, target="192.168.178.0/24", devices=254, attention=142,
                     at=NOW - timedelta(hours=23), severities=dict.fromkeys(gfx.SEVERITIES, 142)),
        system=replace(MODEL.system, addresses=(("eth0", "192.168.178.234"),
                                                ("tailscale0", "100.101.102.103")))),
    "over-an-hour": replace(MODEL, running=Running("Quick scan", "192.168.178.0/24",
                                                   NOW - timedelta(minutes=72))),
    "thousands": replace(MODEL, scan=replace(
        SCAN, devices=1254, attention=1142, severities=dict.fromkeys(gfx.SEVERITIES, 12540))),
    "stuck-button": replace(MODEL, stuck=(PINS["up"],), keys=PINS),
    "set-up-left": replace(MODEL, needs_setup=True, setup_left=True, stuck=(5, 13)),
    "no-buttons": replace(MODEL, buttons=False),
    "starting-a-scan": replace(MODEL, job=Job("scan", 0.0)),
    "cut-short": replace(MODEL, name="Lab box", scan=replace(
        SCAN, status="stopped", reason="Stopped early: the disk is nearly full.")),
    "nothing-scanned": replace(MODEL, scan=replace(
        SCAN, grade="–", devices=0, reason="Nothing was scanned: " + "a very long reason, " * 9)),
    "first-start": replace(MODEL, needs_setup=True, scan=None),
    "clock-from-1970": replace(MODEL, scan=replace(SCAN, at=NOW + timedelta(days=999))),
}


def check(frame):
    assert frame.img.size == (WIDTH, HEIGHT) and frame.img.mode == "RGB"
    problems = [p for canvas in frame.canvases for p in canvas.problems()]
    assert not problems, "\n".join(problems[:5])
    return frame


# --------------------------------------------------------------------------- #
# the pages
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name", MODELS)
@pytest.mark.parametrize("page", discover(), ids=lambda p: p.name)
def test_nothing_leaves_its_box_wherever_the_page_is_scrolled(page, name):
    m = MODELS[name]
    view = View()
    for _ in range(90):
        for held in (0.0, .5, 1.0):
            check(compose(page, m, CLOCK, view, place=(2, 5), held=held))
        before = (view.focus, view.offset)
        Layout(page.blocks(m, CLOCK)).move(view, 1)
        if (view.focus, view.offset) == before:
            return
    pytest.fail("DOWN never comes to an end")


@pytest.mark.parametrize("name", MODELS)
@pytest.mark.parametrize("page", discover(), ids=lambda p: p.name)
def test_down_and_up_show_everything_and_reach_every_row(page, name):
    """Each pixel line of the page comes into view, and each row that OK acts on gets the
    highlight, on the way down and on the way up. The arrows in the hint say so."""
    m = MODELS[name]
    layout, view = Layout(page.blocks(m, CLOCK)), View()
    rows = {b.name for b in layout.blocks if b.on_ok}
    for way in (1, -1):
        seen, reached = set(), set()
        for _ in range(90):
            layout.settle(view)
            seen |= set(range(view.offset, layout.end(view.offset)))
            block = layout.focused(view)
            if block is not None:
                reached.add(block.name)
                top = next(t for b, t in layout.spots if b is block)
                assert view.offset <= top and \
                    top + block.height <= layout.end(view.offset), "the highlight is hidden"
            before, can = (view.focus, view.offset), layout.can(view, way)
            layout.move(view, way)
            assert ((view.focus, view.offset) != before) is can
        assert seen >= set(range(layout.height)) and reached == rows


def edges(canvas, offset, end):
    """The texts on a scrolled column that the upper or the lower edge of the screen cuts."""
    return [what for what, (_, top, _, bottom), _ in canvas.ink if what.startswith("text")
            and not (offset <= top and bottom <= end or bottom <= offset or end <= top)]


@pytest.mark.parametrize("name", MODELS)
@pytest.mark.parametrize("page", discover(), ids=lambda p: p.name)
def test_no_line_of_text_is_cut_in_half_wherever_the_page_is_scrolled(page, name):
    m, view = MODELS[name], View()
    for way in (1, -1):
        for _ in range(90):
            frame = compose(page, m, CLOCK, view)
            layout = Layout(page.blocks(m, CLOCK))
            assert not edges(frame.canvases[1], view.offset, layout.end(view.offset))
            if not layout.can(view, way):
                break
            layout.move(view, way)


def test_a_tall_block_without_rows_can_still_be_scrolled_through():
    layout, view = Layout([Block("tall", 700, lambda c, box, look: None)]), View()
    seen = set()
    while layout.can(view, 1):
        seen |= set(range(view.offset, layout.end(view.offset)))
        layout.move(view, 1)
    seen |= set(range(view.offset, layout.end(view.offset)))
    assert seen == set(range(layout.height))


def everything_written(page, m):
    """Every text of a page, from the top to the bottom."""
    view, texts = View(), []
    while True:
        texts.append(written(page.name, m, view.offset))
        layout = Layout(page.blocks(m, CLOCK))
        if not layout.can(view, 1):
            return " | ".join(texts)
        layout.move(view, 1)


@pytest.mark.parametrize("name", ["usual", "long-addresses", "over-an-hour", "thousands",
                                  "stuck-button", "set-up-left", "no-buttons"])
@pytest.mark.parametrize("page", discover(), ids=lambda p: p.name)
def test_ordinary_values_are_shown_whole(page, name):
    """Half an address or half a time is of no use. Only names may be shortened."""
    text = everything_written(page, MODELS[name])
    assert "…" not in text
    m = MODELS[name]
    if page.name == "home":
        assert m.address in text
        assert ("1 h 12 min" if m.running else words.ago(m.scan.at, NOW)) in text
    if page.name in ("provisioning", "hotspot"):
        assert "| " + m.hotspot({"hotspot": "mgmt"}.get(page.name, page.name)).address in text
    if page.name == "system":
        assert all(f"| {address}" in text for _, address in m.system.addresses)
    if page.name == "scan":
        assert (m.running or m.scan).target in text


@pytest.mark.parametrize("kind, shown", [
    ("success", "Connected"), ("wrong_credentials", "Wrong password"),
    ("joined_no_internet", "No internet"), ("anything else", "Failed")])
@pytest.mark.parametrize("before", [timedelta(minutes=48), timedelta(hours=23),
                                    timedelta(days=400)])
def test_how_the_last_join_ended_is_told_in_full(kind, shown, before):
    h = replace(SETUP, join=Join(kind, "Workshop-WiFi", NOW - before))
    text = written("provisioning", replace(MODEL, provisioning=h), 999)
    for word in ("Last join", shown, "Workshop-WiFi", words.ago(h.join.at, NOW)):
        assert f"| {word}" in text, word


def test_the_same_page_model_and_time_give_the_same_picture():
    for page in discover():
        a, b = (compose(page, MODEL, CLOCK, View(), place=(0, 5)).img.tobytes() for _ in "ab")
        assert a == b


def test_every_page_says_what_the_keys_do():
    for page in discover():
        frame = compose(page, MODEL, CLOCK, View(), place=(0, 5))
        texts = [what for what, box, _ in frame.canvases[0].ink if box[1] >= HEIGHT - 13]
        assert "text 'page'" in texts, page.name


def hint(page, m, **view):
    """The line at the bottom: its words, and how many arrows are drawn there."""
    chosen = next(p for p in discover() if p.name == page)
    ink = [(what, box) for what, box, _ in compose(chosen, m, CLOCK, View(**view)).canvases[0].ink
           if box[1] >= HEIGHT - 13]
    return (" ".join(what[6:-1] for what, _ in ink if what.startswith("text")),
            sum(what == "shape" and box[2] - box[0] < 9 for what, box in ink))


@pytest.mark.parametrize("page, words, arrows", [
    ("home", "OK menu page", 2), ("provisioning", "OK switch page", 4), ("hotspot", "OK switch page", 4),
    ("scan", "OK open page", 4), ("system", "OK open page", 4)])
def test_the_hint_names_every_key_that_does_something(page, words, arrows):
    assert hint(page, MODEL) == (words, arrows)


def test_when_the_hint_is_full_words_go_and_no_key():
    m = replace(MODEL, running=Running("Quick scan", "192.0.2.0/24", NOW), outcome=Outcome(
        False, "Not started: no network."))
    assert hint("scan", m) == ("hold OK : stop", 4)
    assert hint("provisioning", MODEL, focus="code") == ("OK show page", 4)


def test_a_read_only_panel_says_so_where_the_switch_is():
    m = replace(MODEL, readonly=True)
    assert hint("hotspot", m)[0].startswith("OK why")
    assert "Read-only panel" in written("hotspot", m)
    assert hint("scan", m) == ("OK results page", 2) and "192.0.2.0/24" in written("scan", m)
    assert "Quick scan | 2 h ago" in written("scan", m) and "Watch" not in written("scan", m)


@pytest.mark.parametrize("page", discover(), ids=lambda p: p.name)
def test_without_buttons_every_page_says_that_instead_of_what_keys_do(page):
    m = replace(MODEL, buttons=False)
    assert hint(page.name, m) == ("Buttons not available", 0)
    assert "Buttons not available" in str(overlays.broken("Scan", None, m).canvases[0].ink)


@pytest.mark.parametrize("page", discover(), ids=lambda p: p.name)
def test_before_the_set_up_every_page_says_how_to_start_it(page):
    m = replace(MODEL, needs_setup=True)
    assert hint(page.name, m)[0] == "Press any button to set up"
    assert hint(page.name, replace(m, setup_left=True))[0] == "Press: page. Hold: set up"


@pytest.mark.parametrize("job, words", [
    ("mgmt", "Busy: Hotspot"), ("provisioning", "Busy: Provisioning"),
    ("scan", "Busy: starting a scan")])
def test_while_the_panel_is_busy_the_other_rows_say_so_and_offer_nothing(job, words):
    m = replace(MODEL, job=Job(job, 0.0))
    for page, own in (("provisioning", "provisioning"), ("hotspot", "mgmt")):
        text = written(page, m)
        assert (words in text) is (job != own), page
        assert "OK" not in hint(page, m)[0]
    # the kinds of scan can be looked at meanwhile: their sheets say that they cannot start
    assert ("Starting" in written("scan", m)) is (job == "scan") is ("OK" not in hint("scan", m)[0])
    assert "Working" in written("hotspot", replace(MODEL, job=Job("mgmt", 0.0)))


def test_the_scan_page_names_the_network_that_is_scanned():
    now = replace(MODEL, target="198.51.100.0/24", running=Running(
        "Quick scan", "203.0.113.0/24", NOW))
    text = written("scan", now)
    assert "203.0.113.0/24" in text and "198.51.100.0/24" not in text


@pytest.mark.parametrize("page", ["home", "scan"])
def test_a_scan_that_was_asked_to_stop_says_so(page):
    m = replace(MODEL, running=Running("Quick scan", "192.0.2.0/24", NOW))
    assert "Scanning" in written(page, m) and "Stopping" not in written(page, m)
    text = written(page, replace(m, running=replace(m.running, stopping=True)))
    assert "Stopping" in text and "Scanning" not in text


def test_a_switch_that_was_not_read_is_a_question_mark():
    text = written("home", replace(MODEL, mgmt=Hotspot(), provisioning=Hotspot()))
    assert text.count("| ?") == 2


def test_a_stuck_button_is_named_as_the_user_knows_it():
    text = everything_written(next(p for p in discover() if p.name == "system"),
                              MODELS["stuck-button"])
    assert "The UP button" in text and f"GPIO{PINS['up']}" in text
    m = replace(MODEL, stuck=(5, 13), keys=PINS)
    text = written("system", m).replace(" | ", " ")
    assert "The buttons" in text and "are stuck" in text
    # before anybody has said which button is which only the pin tells, also on Home
    lost = replace(MODEL, needs_setup=True, setup_left=True, stuck=(21,))
    assert "GPIO21 is stuck" in written("home", lost)
    assert "GPIO21" not in written("home", replace(lost, needs_setup=False))


def drawn(page, m, offset=0, now=NOW):
    chosen = next(p for p in discover() if p.name == page)
    return compose(chosen, m, Clock(now, 5.0), View("", offset), place=(0, 5)).canvases


def written(page, m, offset=0, now=NOW):
    return " | ".join(re.findall(r"text ['\"](.*?)['\"](?= \||$)", " | ".join(
        what for canvas in drawn(page, m, offset, now) for what, _, _ in canvas.ink)))


def pixels(page, m, colour):
    return sum(n for canvas in drawn(page, m) for n, c in canvas.img.getcolors(WIDTH * HEIGHT)
               if c == colour)


def test_the_switch_pages_show_the_data_the_owner_asked_for():
    text = written("provisioning", replace(MODEL, provisioning=replace(
        SETUP, join=Join("success", "Cafe", NOW - timedelta(hours=3)))))
    for word in ("ON", "READY", "Lab-Setup", "10.42.0.1", "wlan0", "45 s", "Join code"):
        assert word in text, word
    text = written("provisioning", replace(MODEL, provisioning=replace(
        SETUP, join=Join("success", "Cafe", NOW - timedelta(hours=3)))), 99)
    for word in ("Last join", "Connected", "Cafe", "3 h ago"):
        assert word in text, word
    text = written("hotspot", MODEL)
    for word in ("ON", "HOTSPOT UP", "Lab-Panel", "10.42.1.1", "wlan1", "not shared", "2"):
        assert word in text, word


@pytest.mark.parametrize("label, shown", [
    (word, word) for word in ("READY", "HOTSPOT UP", "HOTSPOT PAUSED", "NO HOTSPOT")] + [
    ("ON, " + word, word) for word in ("NOT ANSWERING", "STATE UNKNOWN")] + [
    ("ON, BUT " + word, word) for word in ("NOT INSTALLED", "NOT RUNNING")])
def test_every_word_of_the_services_is_shown_in_full(label, shown):
    """The words of dashboard.provisioning_discovery.service_status."""
    for page, h in (("provisioning", SETUP), ("hotspot", MGMT)):
        m = replace(MODEL, provisioning=replace(h, label=label), mgmt=replace(h, label=label))
        assert f"| {shown} |" in f"| {written(page, m)} |"


def test_a_hotspot_that_does_not_go_down_does_not_look_switched_off():
    stays = dict(on=False, label="OFF, BUT STILL ON THE AIR", level="warn", iface="wlan2")
    gone = dict(on=False, label="OFF", level="off")
    for page, field, h, off in (("provisioning", "provisioning", SETUP, "No setup hotspot"),
                                ("hotspot", "mgmt", MGMT, "Not on the air")):
        said = f"| {written(page, replace(MODEL, **{field: replace(h, **stays)}))} |"
        assert "| OFF |" in said and "| STILL ON THE AIR |" in said and off not in said
        assert "| wlan2 |" in said                              # and with which adapter
        said = f"| {written(page, replace(MODEL, **{field: replace(h, **gone)}))} |"
        assert off in said and "STILL" not in said
        home = replace(MODEL, provisioning=replace(SETUP, **gone), mgmt=replace(MGMT, **gone))
        assert "check" not in written("home", home)
        lit = replace(home, **{field: replace(h, **stays)})
        assert "check" in written("home", lit)
        assert pixels("home", lit, gfx.WARN) > pixels("home", home, gfx.WARN)
        # the idle screen has a mark for everything that is on the air
        assert overlays.ambient(home, CLOCK).img.tobytes() != \
            overlays.ambient(lit, CLOCK).img.tobytes()


def test_the_adapter_shown_is_the_one_the_hotspot_is_on():
    """The chosen one may be unplugged or in use; another free one carries it then."""
    up = replace(SETUP, label="HOTSPOT UP", adapter="wlan0")
    for note in ("", ABSENT, IN_USE):
        said = written("provisioning", replace(MODEL, provisioning=replace(
            up, adapter_note=note, iface="wlan2")))
        assert "wlan2" in said and "wlan0" not in said and "unplugged" not in said
    assert "unplugged" in written("provisioning", replace(MODEL, provisioning=replace(
        up, adapter_note=ABSENT)))


def test_a_switch_that_is_on_without_effect_does_not_look_fine():
    m = replace(MODEL, mgmt=replace(MGMT, label="ON, BUT NOT RUNNING", level="warn"))
    assert "NOT RUNNING" in written("hotspot", m)
    assert "check" in written("home", m) and "ready" in written("home", m)


def test_the_join_code_is_offered_only_when_it_leads_somewhere():
    for change in ({"on": False, "label": "OFF"}, {"password_set": False}):
        assert "Join code" not in written("hotspot", replace(MODEL, mgmt=replace(
            MGMT, **change)))


def test_home_shows_a_running_scan_instead_of_the_last_one():
    text = written("home", replace(MODEL, running=Running(
        "Full audit", "", NOW - timedelta(minutes=12, seconds=34))))
    assert "Scanning" in text and "12:34" in text and "devices" not in text


def test_home_has_the_name_the_owner_gave():
    assert "Sentinel" in written("home", MODEL)
    text = written("home", replace(MODEL, name="Lab box"))
    assert "Lab box" in text and "Sentinel" not in text


SCAN_PAGE = next(p for p in discover() if p.name == "scan")
CUT = replace(SCAN, status="stopped", reason="Stopped early: the disk is nearly full.")
FAILED = replace(SCAN, status="error", reason="Ended by an error. The dashboard has the details.")
FINISHED, REFUSED = Outcome(True, "Finished."), Outcome(False, "Not started: no network.")


@pytest.mark.parametrize("scan, label", [(CUT, "cut short"), (FAILED, "failed"),
                                         (replace(CUT, status="complete"), "failed")])
def test_a_scan_that_fell_short_says_so_on_both_pages(scan, label):
    """Whoever started it, and for as long as it is the last one."""
    text = everything_written(SCAN_PAGE, replace(MODEL, scan=scan))
    assert label in text and scan.reason.split()[0] in text and "info" not in text
    assert label.capitalize() + ", 2 h ago" in written("home", replace(MODEL, scan=scan))
    for page in ("home", "scan"):
        said = everything_written(next(p for p in discover() if p.name == page), MODEL)
        assert not {"cut short", "failed"} & set(said.lower().split(" | "))


@pytest.mark.parametrize("scan", [CUT, FAILED])
def test_one_message_about_a_scan_and_never_finished_beside_cut_short(scan):
    text = everything_written(SCAN_PAGE, replace(MODEL, scan=scan, outcome=FINISHED))
    assert "Finished." not in text and scan.reason.split()[0] in text
    text = everything_written(SCAN_PAGE, replace(MODEL, scan=scan, outcome=REFUSED))    # only ours
    assert "Not started" in text and scan.reason.split()[0] not in text
    assert "Finished." in written("scan", replace(MODEL, outcome=FINISHED))


def test_while_a_scan_runs_nothing_is_said_about_the_one_before_it():
    now = replace(MODEL, running=Running("Full audit", "", NOW), scan=CUT)
    assert "disk" not in written("scan", now)
    assert "Finished." not in written("scan", replace(now, scan=SCAN, outcome=FINISHED))
    assert "Not started" in written("scan", replace(now, outcome=REFUSED))
    assert "disk" not in written("scan", replace(MODEL, scan=CUT, job=Job("scan", 0.0)))


def test_a_long_message_ends_in_an_ellipsis():
    m = replace(MODELS["nothing-scanned"], readonly=True)       # then it is at the top
    height = next(b.height for b in SCAN_PAGE.blocks(m, CLOCK) if b.name == "message")
    text = written("scan", m)
    assert height == 9 + 12 * 6 and "a very | long" in text and text.count("…") == 1


# --------------------------------------------------------------------------- #
# overlays
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("which", UNITS)
@pytest.mark.parametrize("online", [True, False])
@pytest.mark.parametrize("on", [True, False, None])
@pytest.mark.parametrize("label", ["HOTSPOT UP", "OFF", "READY"])
@pytest.mark.parametrize("units", [{}, {"x": {}}, {u: {"installed": True, "active": True}
                                                  for u in UNITS.values()}])
def test_every_question_fits_above_its_bar(which, online, on, label, units):
    for ssid in ("Lab", WIDE, "a b " * 8, ""):
        for clients in (None, 0, 1, 9999):
            h = replace(FULL, on=on, label=label, ssid=ssid, clients=clients)
            m = replace(MODELS["full"], provisioning=h, mgmt=h, online=online, units=units,
                        readonly=False)
            q = question(which, m)
            frame = check(overlays.Dialog(q).draw(m, CLOCK, 0.0))
            texts = [b for what, b, _ in frame.canvases[0].ink if what.startswith("text")]
            limit = HEIGHT - 13 if q.blocked else HEIGHT - 35
            body = [b for b in texts if b[1] > 34 and b[0] == min(t[0] for t in texts
                                                                  if t[1] > 34)]
            assert all(b[3] <= limit for b in body if b[1] < HEIGHT - 45)


def test_a_long_message_can_be_scrolled_to_its_end():
    """Every line of it is seen whole, and OK closes it from anywhere."""
    class App:
        closed = 0

        def close(self):
            self.closed += 1

        @staticmethod
        def fresh(at):
            return at > 0.0
    message, app = overlays.Message("Not changed " * 5, [*NOTES, "", "The end."]), App()
    layout, seen = message._layout(), set()
    for key in ["down"] * 60 + ["up"] * 60 + ["down"] * 60:
        frame = check(message.draw(MODEL, CLOCK, 0.0))
        offset, end = message.view.offset, layout.end(message.view.offset)
        assert not edges(frame.canvases[1], offset, end)
        seen |= set(range(offset, end))
        message.press(app, key, 1.0)
    assert seen == set(range(layout.height)) and layout.height > HEIGHT and end == layout.height
    message.press(app, "ok", 0.0)
    assert not app.closed                               # pressed before it was on the screen
    message.press(app, "ok", 1.0)
    assert app.closed == 1


def test_a_short_message_uses_large_letters_and_a_long_one_the_screen():
    def sizes(*lines):
        frame = overlays.Message("Not changed", lines).draw(MODEL, CLOCK, 0.0)
        return {allowed[3] - allowed[1] for what, _, allowed in frame.canvases[1].ink
                if what.startswith("text")}
    large, small = (gfx.line_top(s) + gfx.line_bottom(s) for s in (12, 10))
    assert sizes("The disk is full.") == {large} and sizes(*NOTES) == {small}


@pytest.mark.parametrize("count", [21, 25, 29, 33, 37, 41, 45, 49, 57])
def test_a_join_code_is_as_large_as_fits_with_a_light_edge(count):
    """Whole-pixel modules, at least two light modules on every side, black on white."""
    rows = tuple(tuple((x * 7 + y * 3) % 2 == 0 or x in (0, count - 1) or y in (0, count - 1)
                       for x in range(count)) for y in range(count))
    img = check(overlays.Code(JoinCode(WIDE, rows), "mgmt").draw(MODEL, CLOCK, 0.0)).img
    code = img.crop((0, 0, WIDTH, HEIGHT - overlays.Code.TEXT))     # three lines are below it
    ink = gfx.ImageChops.invert(code).getbbox()
    scale = (ink[2] - ink[0]) // count
    assert scale == (HEIGHT - overlays.Code.TEXT) // (count + 4) >= 2
    # 25 is the smallest that holds a name and a password: then the width alone decides
    assert scale == WIDTH // (count + 4) or count == 21
    assert (ink[2] - ink[0], ink[3] - ink[1]) == (count * scale, count * scale)
    assert ink[0] >= 2 * scale and WIDTH - ink[2] >= 2 * scale and ink[1] >= 2 * scale
    for y in range(count):
        for x in range(count):
            block = code.crop((ink[0] + x * scale, ink[1] + y * scale,
                               ink[0] + (x + 1) * scale, ink[1] + (y + 1) * scale))
            assert block.getcolors() == [(scale * scale, (0, 0, 0) if rows[y][x] else
                                          (255, 255, 255))]
    below = img.crop((0, ink[3], WIDTH, ink[3] + 2 * scale))
    assert below.getcolors() == [(WIDTH * 2 * scale, (255, 255, 255))]


def test_the_code_says_what_it_is_for_and_how_to_close_it():
    def words_of(which, **change):
        m = replace(MODEL, **{which: replace(MODEL.hotspot(which), **change)})
        code = overlays.Code(JoinCode("Lab-Panel", ((True,),)), which)
        return str([what for what, _, _ in code.draw(m, CLOCK, 0.0).canvases[0].ink])
    text = words_of("mgmt")
    assert "Scan with a phone to join" in text and "Lab-Panel" in text and "Any key" in text
    for which, change in (("mgmt", {"label": "NO HOTSPOT"}), ("provisioning", {})):
        text = words_of(which, **change)                # it is not on the air now
        assert "Works once it is up" in text and "Scan with" not in text


@pytest.mark.parametrize("steps", range(6))
def test_the_set_up_pictures(steps):
    s = overlays.Setup()
    s.found = dict(zip(KEYS[:steps], (5, 6, 13, 19, 21)))
    for refused in ("", *KEYS):
        for lit in ("", *KEYS):
            s.refused, s.lit = refused if steps < 5 else "", lit
            for held in (0.0, .5):
                check(s.draw(MODEL, CLOCK, held))
    s.failed = True
    check(s.draw(MODEL, CLOCK, 0.0))


@pytest.mark.parametrize("name", MODELS)
def test_the_ambient_page_is_nearly_black_and_wanders(name):
    places = set()
    for minute in range(60):
        now = Clock(NOW + timedelta(minutes=minute), 0)
        frame = check(overlays.ambient(MODELS[name], now))
        histogram = frame.img.convert("L").histogram()
        assert sum(histogram[:8]) > .85 * WIDTH * HEIGHT
        assert sum(histogram[170:]) == 0
        places.add(frame.img.getbbox()[:2])
    assert len(places) >= 5


def test_the_other_pictures():
    check(overlays.splash(CLOCK))
    check(overlays.broken(WIDE, (4, 5)))


# --------------------------------------------------------------------------- #
# pages as drop-in files
# --------------------------------------------------------------------------- #
GOOD = '''
from display.pages import Block, Page, page

@page
class Battery(Page):
    name, title, order = "battery", "Battery", 115

    def blocks(self, m, clock):
        return [Block("level", 20, lambda c, box, look: c.text(9, box[1] + 14, "80 %", width=60))]
'''


def test_a_page_is_added_by_dropping_in_a_file(tmp_path, monkeypatch, caplog):
    import sys
    (tmp_path / "page_battery.py").write_text(GOOD)
    (tmp_path / "page_wrong.py").write_text("import a_module_that_is_not_there")
    (tmp_path / "helper.py").write_text("raise SystemExit('not a page, must not be loaded')")
    monkeypatch.setattr(display, "__path__", [*display.__path__, str(tmp_path)])
    monkeypatch.setattr(pages, "PAGES", dict(pages.PAGES))
    try:
        found = discover()
    finally:
        sys.modules.pop("display.page_battery", None)
    names = [p.name for p in found]
    at = names.index("battery")
    assert names[0] == "home" and names[at - 1] == "hotspot" and names[-1] == "system"
    check(compose(found[at], MODEL, CLOCK))
    assert "page_wrong.py cannot be loaded" in caplog.text


def test_two_pages_with_one_name_are_a_mistake(monkeypatch):
    monkeypatch.setattr(pages, "PAGES", dict(pages.PAGES))
    with pytest.raises(ValueError):
        pages.page(type("Other", (pages.Page,), {"name": "home", "__module__": "elsewhere"}))


# --------------------------------------------------------------------------- #
# colours, fonts, words
# --------------------------------------------------------------------------- #
def css_colours():
    css = (gfx.FONT_DIR.parent / "css" / "sentinel.css").read_text(encoding="utf-8")
    return {name: value.lower() for name, value in
            re.findall(r"--([a-z0-9-]+):\s*(#[0-9a-fA-F]{6})\b", css)}


def test_the_colours_are_the_dashboards():
    css = css_colours()
    ours = {name: "#%02x%02x%02x" % colour for name, colour in TOKENS.items()}
    assert ours == {name: css[name] for name in ours}


def _light(colour):
    parts = [v / 255 / 12.92 if v <= 10 else ((v / 255 + .055) / 1.055) ** 2.4 for v in colour]
    return .2126 * parts[0] + .7152 * parts[1] + .0722 * parts[2]


@pytest.mark.parametrize("back", ["BG", "CARD", "CARD_ON"])
def test_every_text_colour_stands_out(back):
    for name in ("INK", "DIM", "MUTED", "CYAN", "OK", "WARN", "DANGER"):
        a, b = _light(getattr(gfx, name)), _light(getattr(gfx, back))
        ratio = (max(a, b) + .05) / (min(a, b) + .05)
        assert ratio >= 4.0, f"{name} on {back}: {ratio:.1f}"


def test_no_text_is_smaller_than_ten_pixels():
    with pytest.raises(ValueError):
        Canvas().text(0, 20, "tiny", width=50, size=9)


def test_the_checker_itself_finds_mistakes():
    """problems() is what the tests above trust."""
    c = Canvas()
    c.text(100, 20, "x", width=60)
    assert not c.problems()
    c.rect((120, 0, 140, 9), fill=(1, 1, 1))
    c.text(10, 60, "one text", width=80)
    c.text(20, 62, "another", width=80)
    c.text(4, 164, "below the edge", width=80)
    assert len(c.problems()) == 3


def test_ink_stays_on_its_line():
    """Letters that hang out to the left are moved, piles of accents are cut."""
    c = Canvas()
    for i, text in enumerate(("fjord", "12", "Ünïcôdé", "Z" + "\u0300\u0323" * 30, "jÅg")):
        for face in ("text", "strong", "mono", "title"):
            c.text(0, 20 + 28 * i, text, width=WIDTH, face=face, size=17)
    assert not [p for p in c.problems() if "leaves" in p]


def test_text_that_does_not_fit_is_shortened_or_wrapped():
    for face in ("text", "strong", "mono", "title"):
        for width in range(0, 120, 7):
            short = gfx.fit("Interface 'wlan1' was not found", width, face, 11)
            assert gfx.text_width(short, face, 11) <= width or short == ""
        lines = gfx.wrap(NOTES[0], 70, face, 11)
        assert all(gfx.text_width(line, face, 11) <= 70 for line in lines)
        assert "".join(lines).replace(" ", "") == NOTES[0].replace(" ", "")


def test_letters_the_fonts_lack_come_from_the_spare_font_or_become_a_question_mark():
    ours, spare = gfx.font("text", 12), gfx._spare_font(12)
    assert gfx._runs("aé", "text", 12) == [("aé", ours)]
    assert gfx._runs("a\U0001F4F6b", "text", 12) == [("a?b", ours)]     # no box, no gap
    if spare is not None:                                       # Debian's DejaVu Sans
        assert gfx._runs("Łódź", "text", 12)[0][1] is spare


@pytest.mark.parametrize("message, start", [
    ("no network; pass --target CIDR", "no network"), ("No network.", "No network"),
    ("bad target 192.0.2.0/24 (see the README). Try again", "bad target 192.0.2.0/24"),
    ("use --target", ""), ("one\n  two", "one two"), (";", ""), ("", "")])
def test_only_the_start_of_a_message_for_a_shell(message, start):
    assert words.first_clause(message) == start


@pytest.mark.parametrize("seconds, said", [
    (0, "just now"), (59, "just now"), (60, "1 min ago"), (3599, "59 min ago"),
    (3600, "1 h ago"), (86399, "23 h ago"), (86400, "1 d ago"), (6 * 86400, "6 d ago"),
    (7 * 86400, "7 Mar"), (400 * 86400, "7 Feb 2025"), (-300, "just now"),
    (-86400 * 30, "13 Apr 2026")])
def test_times_in_words(seconds, said):
    assert words.ago(NOW - timedelta(seconds=seconds), NOW) == said


def test_elapsed_and_duration():
    assert [words.elapsed(NOW - timedelta(seconds=s), NOW) for s in (0, 249, 4350, -5)] == [
        "0:00", "4:09", "1 h 12 min", "0:00"]
    assert words.elapsed(None, NOW) == "–:––"
    assert [words.duration(s) for s in (None, 0, 360, 7860, 273600)] == [
        "unknown", "0 min", "6 min", "2 h 11 min", "3 d 4 h"]
    assert [words.size(n) for n in (None, 0, 840 * 10**6, 4_300_000_000, 61 * 10**9)] == [
        "unknown", "0 MB", "840 MB", "4.3 GB", "61 GB"]
    late = datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert words.ago(None, late) == "time unknown"


def test_a_question_is_plain_data():
    q = Question("mgmt", True, ("One.",))
    assert not q.blocked and actions.NAMES[q.which] == "Hotspot"
