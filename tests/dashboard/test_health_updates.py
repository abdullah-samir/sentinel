# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The Health page's sections "Downloaded data" and "Tools": what they say, who may see them, and
their buttons. The machine and the internet are the stand-ins of tests/core/test_tools.py.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from core import readiness, tools, updates
from dashboard import updates_view
from tests.core.test_tools import GONE, pi, stocked  # noqa: F401 - pi and stocked are fixtures
from tests.dashboard.test_interfaces_panel import login_csrf, make_env, stub_host

HTML = {"Accept": "text/html,application/xhtml+xml,*/*;q=0.8"}
JSON = {"Accept": "application/json"}
BUTTONS = ("/health/tools/check", "/health/tools/update", "/health/data/update")


@pytest.fixture(autouse=True)
def _quiet(monkeypatch):
    monkeypatch.setattr(updates, "daily", lambda: {})


@pytest.fixture
def known(stocked):  # noqa: F811
    """A machine whose tools have been looked at, online too."""
    tools.check(stocked.config)
    return stocked


def record(config, kind, state, message="", steps=(), output="", **more):
    """The note of a job that is over, or was cut short."""
    updates.write_json(updates.folder(config) / f"{kind}.json", {
        "kind": kind, "title": f"The {kind} job", "pid": 1, "boot": updates.boot_id(),
        "started_at": "2026-12-24T10:00:00Z", "clock": 0, "message": message,
        "finished_at": "" if state == "interrupted" else "2026-12-24T10:05:00Z",
        "ok": state == "done", "steps": list(steps), **more})
    (updates.folder(config) / f"{kind}.log").write_text(output)


def step(name, state, before="", after="", why=""):
    return {"name": name.lower(), "title": name, "kind": "release", "state": state,
            "started_at": "2026-12-24T10:00:00Z", "from": before, "to": after, "why": why}


class at_work:
    """A job that runs in this process while the block does."""

    def __init__(self, config, kind, steps=()):
        self.config, self.kind, self.steps = config, kind, steps
        self.on, self.off = threading.Event(), threading.Event()

    def _work(self):
        with updates.job(self.config, self.kind, "A job") as now:
            now.plan([(s, s, "release") for s in self.steps])
            print("halfway <b>there</b>")
            self.on.set()
            self.off.wait(20)
            now.end(True, "Good.")

    def __enter__(self):
        self.thread = threading.Thread(target=self._work)
        self.thread.start()
        assert self.on.wait(10)

    def __exit__(self, *_):
        self.off.set()
        self.thread.join(10)


# --------------------------------------------------------------------------- #
# in words
# --------------------------------------------------------------------------- #
def test_small_words():
    assert [updates_view.count(n, "tool has", "tools have") for n in (1, 2)] == \
        ["1 tool has", "2 tools have"]
    assert [updates_view.listed(x) for x in ([], ["a"], ["a", "b"], ["a", "b", "c"])] == \
        ["", "a", "a and b", "a, b and c"]
    assert updates_view.when("") is None and updates_view.when("soon") is None
    at = updates_view.when("2026-12-24T10:00:00Z")
    assert re.fullmatch(r"2[345] Dec 2026, \d\d:\d\d", at["text"]) and at["iso"].endswith("Z")


def test_what_the_tools_section_says(known):
    seen = updates_view.tools_section(known.config)
    assert seen["lead"].startswith("3 tools have an update. 1 tool has a newer version, but is "
                                   "updated by hand. ")
    assert "damaged or not installed." in seen["lead"]                  # tshark and others
    assert seen["chosen"] == "httpx" and "needs root" in seen["permission"]
    scan, _security, connection = seen["groups"]
    rows = {r["name"]: r for r in scan["tools"]}
    assert rows["nmap"]["needs_permission"] and not rows["nmap"]["notes"]     # said once, above
    assert rows["httpx"]["can_update"] and rows["httpx"]["button"] == "Update"
    assert rows["kismet"]["notes"][0].startswith("These parts of a scan go without it: ")
    assert scan["open"] and not connection["open"]
    assert "3 with an update" in scan["summary"] and "not installed" in scan["summary"]
    assert "1 with a newer version, updated by hand" in connection["summary"]
    assert seen["system"]["said"].startswith("2 packages have an update waiting, 1 of them for")
    assert "Wi-Fi monitor driver built again" in seen["system"]["said"]


def test_a_tool_that_is_missing_or_done_by_hand_says_what_to_do(known):
    """The command stands last, after the words that lead to it."""
    known.program("ngrok", "ngrok version 3.39.11")
    rows = {r["name"]: r for g in updates_view.tools_section(_read_again(known))["groups"]
            for r in g["tools"]}
    assert rows["tshark"]["notes"][-1] == "To install it, in the terminal:"
    assert rows["tshark"]["command"] == "sudo apt install tshark"
    assert rows["kismet"]["notes"][-1].startswith("How to install it") and not \
        rows["kismet"]["command"]
    assert rows["ngrok"]["notes"][-1].endswith("is not checked from here.")
    assert rows["ngrok"]["command"] == "sudo ngrok update"


def test_a_group_says_in_short_what_is_known(known):
    def summary(*rows):
        return updates_view._summary([{"state": state, "newest": newest, "newer": False}
                                      for state, newest in rows])
    assert summary(("current", "1"), ("manual", "2")) == "2 tools, up to date"
    assert summary(("current", "1"), ("manual", "")) == "2 tools, nothing newer is known"
    assert summary(("manual", "")) == "1 tool, versions only"
    assert summary(("current", "1"), ("unknown", "")) == "2 tools, 1 with unknown version"


def test_before_anybody_has_looked(stocked):  # noqa: F811
    tools.read_versions(stocked.config)
    seen = updates_view.tools_section(stocked.config)
    assert seen["lead"] == "Nobody has looked for newer versions yet." and not seen["chosen"]
    assert seen["groups"][-1]["summary"] == "1 tool, versions only"      # and not "nothing newer"
    assert "not checked yet" in seen["groups"][0]["summary"] and seen["checked"] is None
    assert "known after a look" in seen["system"]["said"]


def test_nothing_is_called_up_to_date_without_knowing(known):
    """The first line of the section is the one that a look for updates ends with, too."""
    for changed in (lambda: None, lambda: known.program("ngrok", "ngrok version 3.39.11")):
        changed()
        assert updates_view.tools_section(_read_again(known))["lead"] == \
            tools.outlook(known.config)
    known.update_says, known.releases = (100, "E: broken\n"), {}
    (updates.folder(known.config) / "newest.json").unlink()
    tools.check(known.config)
    assert updates_view.tools_section(known.config)["lead"] == \
        "No look for newer versions has got an answer yet."


def test_a_damaged_tool_can_be_repaired(known):
    known.program("nuclei", "")
    row = next(r for r in updates_view.tools_section(_read_again(known))["groups"][0]["tools"]
               if r["name"] == "nuclei")
    assert row["button"] == "Repair" and row["can_update"] and row["label"] == "damaged"


def _read_again(machine):
    tools.read_versions(machine.config)
    return machine.config


@pytest.mark.parametrize("state,label,level", [
    ("done", "done", "ok"), ("failed", "partly done", "warn"),
    ("interrupted", "cut short", "bad")])
def test_how_a_job_ended(known, state, label, level):
    record(known.config, "update", state, "Why.", [
        step("A", "done", "1", "2", "Updated."), step("B", "failed", "1", "1", "No room."),
        step("C", "skipped" if state != "interrupted" else "running", why="Later.")])
    job = updates_view.tools_section(known.config)["job"]
    assert (job["label"], job["level"], job["elapsed"]) == (label, level, None)
    assert [(s["version"], s["label"], s["why"]) for s in job["steps"]] == \
        [("1 → 2", "done", ""), ("1", "failed", "No room."),
         ("", "left out" if state != "interrupted" else "cut short", "Later.")]
    assert "cut short" in job["message"] if state == "interrupted" else job["message"] == "Why."


def test_the_message_is_enough_when_all_went_the_same_way(known):
    for steps in ([step("A", "done", "1", "2", "Updated.")] * 2,
                  [step("A", "failed", why="No room.")],
                  [step("A", "done", "1", "2", "Updated, with 2 packages that it needs.")]):
        record(known.config, "update", "done", "All said. No room.", steps)
        assert updates_view.tools_section(known.config)["job"]["steps"] == []
    # what else there was to say about one that went well is not left out
    record(known.config, "update", "done", "Updated: A 2.", [
        step("A", "done", "1", "2", "Updated. /usr/bin/b may no longer capture without root.")])
    (said,) = updates_view.tools_section(known.config)["job"]["steps"]
    assert "may no longer capture" in said["why"]


def test_an_update_of_which_a_part_worked_has_not_failed(known):
    record(known.config, "update", "failed", "Updated: A 2. Not updated: B.", [
        step("A", "done", "1", "2", "Updated."), step("B", "failed", "1", "1", "No room.")])
    job = updates_view.tools_section(known.config)["job"]
    assert (job["label"], job["level"]) == ("partly done", "warn")
    assert job["tell"] == "The update job: partly done. Updated: A 2. Not updated: B."
    record(known.config, "update", "failed", "Not updated: B. No room.", [
        step("B", "failed", "1", "1", "No room.")])
    job = updates_view.tools_section(known.config)["job"]
    assert (job["label"], job["level"], job["steps"]) == ("failed", "bad", [])


def test_after_the_end_no_step_waits(known):
    record(known.config, "update", "interrupted", "", [
        step("A", "done", "1", "2"), step("B", "running"), step("C", "waiting")])
    job = updates_view.tools_section(known.config)["job"]
    assert [s["label"] for s in job["steps"]] == ["done", "cut short", "not begun"]
    assert (job["label"], job["level"]) == ("cut short", "bad")


def test_a_look_that_not_every_source_answered_has_not_failed(known):
    known.releases = {}
    ok, said = tools.check(known.config)
    record(known.config, "check", "failed", said)
    seen = updates_view.tools_section(known.config)
    assert not ok and (seen["look"]["label"], seen["look"]["level"]) == ("not complete", "warn")
    (problem,) = seen["problems"]
    assert "from GitHub:" in problem["said"] and problem["last_good"]


def test_without_internet_one_line_is_enough(known):
    path = updates.folder(known.config) / "newest.json"
    noted = updates.read_json(path)
    for source, day in (("apt", "03"), ("github", "02")):
        noted["sources"][source] = {"at": f"2026-12-{day}T10:00:00Z", "why":
                                    "it cannot be reached; perhaps there is no internet"}
    updates.write_json(path, noted)
    (problem,) = updates_view.tools_section(known.config)["problems"]
    assert problem["said"] == "No source could be reached, perhaps there is no internet."
    assert problem["last_good"]["iso"] == "2026-12-02T10:00:00Z"              # of the oldest


@pytest.mark.parametrize("now,words", [
    ({}, "could not be read"),
    ({"installed": False, "active": False, "next": "", "tools": False}, "no daily update"),
    ({"installed": True, "active": False, "next": "", "tools": True}, "switched off"),
    ({"installed": True, "active": True, "next": "2026-12-25T03:12:00Z", "tools": True},
     "Once a day the Pi refreshes by itself what is at least 6 days old, and looks for newer"),
    ({"installed": True, "active": True, "next": "2026-12-25T03:12:00Z", "tools": False},
     "does not look for newer tools yet: copy sentinel-feeds.service once more")])
def test_when_the_daily_update_runs(known, monkeypatch, now, words):
    monkeypatch.setattr(updates, "daily", lambda: now)
    said = updates_view.data_section(known.config)["daily"]
    assert words in said["said"] and bool(said.get("next")) == bool(now.get("next"))


# --------------------------------------------------------------------------- #
# the page
# --------------------------------------------------------------------------- #
@pytest.fixture
def site(known, monkeypatch):
    """``open(readonly=False)``: a signed-in browser, with its ``csrf``; ``started``: the jobs
    that its buttons asked for."""
    stub_host(monkeypatch)
    started = []

    def open_(readonly=False):
        cfg, _dash, app = make_env(known.config.root, readonly=readonly)
        for name in ("httpx_path", "tlsx_path", "nuclei_path", "exploitdb_path"):
            setattr(cfg, name, getattr(known.config, name))
        client = TestClient(app)
        client.csrf, client.app_ = login_csrf(client), app
        return client
    monkeypatch.setattr(updates, "start", lambda config, kind, names=(): started.append(
        (kind, list(names))) or open_.answer)
    open_.started, open_.answer, open_.config = started, updates.Started(True), known.config
    return open_


def buttons(text):
    """{id: can it be pressed} of the buttons in the two sections."""
    return {m[1]: "disabled" not in m[2] for m in
            re.finditer(r'<button class="btn [\w ]*" type="submit" id="do-([\w-]+)"([^>]*)>', text)}


def test_the_page_lists_the_tools(site):
    text = site().get("/health", headers=HTML).text
    assert "3 tools have an update." in text and "Exploit-DB" in text
    assert re.search(r'"Installed">1\.13\.0<.*?"Newest">1\.13\.1<span class="from">GitHub<', text,
                     re.S)
    assert re.search(r'"Newest">7\.96<span class="from">packages<', text)
    assert buttons(text) == {"data": True, "check": True, "all": True, "httpx": True}
    assert text.count("needs root, which is not set up yet") == 1
    assert text.count(">needs root<") == 2
    assert 'data-confirm="Update httpx? No scan can start until that is done."' in text
    assert "http-equiv" not in text                                # nothing runs: no reloading


def test_the_same_part_alone_for_the_script(site):
    client = site()
    part = client.get("/api/health/updates")
    assert part.headers["cache-control"] == "no-store" and "<html" not in part.text
    page = client.get("/health", headers=HTML).text
    ids = re.findall(r'id="([\w-]+)" data-part', part.text)
    assert len(ids) == 12 and ids == re.findall(r'id="([\w-]+)" data-part', page)
    # where each button lets the script look for its job
    assert set(re.findall(r'data-shows="([\w-]+)"', page)) == {"data-job", "tools-job",
                                                                "tools-look"} <= set(ids)
    assert page.count("data-tells") == 2


def test_a_first_visit_does_not_wait_for_the_versions(stocked, monkeypatch):  # noqa: F811
    stub_host(monkeypatch)
    gate = threading.Event()
    read = tools.read_versions
    monkeypatch.setattr(tools, "read_versions", lambda config: gate.wait(20) and read(config))
    monkeypatch.setattr(updates_view.time, "time", lambda: 1700000000.5)
    client = TestClient(make_env(stocked.config.root)[2])
    login_csrf(client)
    try:
        text = client.get("/health", headers=HTML).text
        assert "The installed tools are being looked at." in text and 'data-busy="reading"' in text
        assert ('<noscript><meta http-equiv="refresh" content="3; url=/health?at=1700000000">'
                '</noscript>') in text
        assert re.findall(r'id="([\w-]+)" data-part', text)[-1] == "tools-system"  # to be filled in
    finally:
        gate.set()
    deadline = time.monotonic() + 20
    while "Nobody has looked" not in text and time.monotonic() < deadline:
        text = client.get("/api/health/updates").text
        time.sleep(0.05)
    assert "Nobody has looked" in text


def test_a_running_update_is_shown_and_nothing_can_be_pressed(site):
    client = site()
    with at_work(site.config, "update", ["httpx", "nuclei"]):
        text = client.get("/health?at=1", headers=HTML).text
        assert 'data-busy="job"' in text
        # Another address each time: to a place in the same page a browser only scrolls.
        assert re.search(r'http-equiv="refresh" content="10; url=/health\?at=\d+#tools"', text)
        assert re.search(r'id="tools-job" data-part data-tell="A job: running." data-elapsed="\d+"',
                         text)
        assert "halfway &lt;b&gt;there&lt;/b&gt;" in text and text.count(">waiting<") == 2
        assert not any(buttons(text).values())
        assert text.count("an update of the tools is running") == 1       # at the other section
    text = client.get("/health", headers=HTML).text
    assert 'data-busy=""' in text and "Good." in text and all(buttons(text).values())
    assert 'data-tell="A job: done. Good."' in text and "http-equiv" not in text
    with at_work(site.config, "data"):
        assert '#data"></noscript>' in client.get("/health", headers=HTML).text


def test_while_a_scan_runs_only_a_look_is_possible(site):
    client = site()
    with readiness.run_lock(site.config, "quick_recon", ""):
        text = client.get("/api/health/updates").text
    assert buttons(text) == {"data": False, "check": True, "all": False, "httpx": False}
    assert text.count("A scan is running") == 2


def test_read_only_shows_everything_and_has_no_button(site):
    client = site(readonly=True)
    text = client.get("/health", headers=HTML).text
    assert "1.13.1" in text and "Read-only mode" in text and buttons(text) == {}
    assert text.count("is the newest that the package sources of this Pi offer") == 1
    assert "Update with: sentinel" in text                         # there is no button for it
    assert "Update with:" not in site().get("/health", headers=HTML).text
    assert not any(path in text for path in BUTTONS)
    for path in BUTTONS:
        r = client.post(path, data={"csrf": client.csrf, "tool": "httpx"})
        assert r.status_code == 403 and "Read-only mode" in r.text
    assert not site.started


# --------------------------------------------------------------------------- #
# the buttons
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("path,tool,asked,back", [
    ("/health/tools/check", "", ("check", []), "/health#tools"),
    ("/health/tools/update", "httpx", ("update", ["httpx"]), "/health#tools"),
    ("/health/tools/update", "all", ("update", ["httpx"]), "/health#tools"),    # what is offered
    ("/health/data/update", "", ("data", []), "/health#data")])
def test_a_button_starts_its_job(site, path, tool, asked, back):
    client = site()
    form = {"csrf": client.csrf, "tool": tool}
    r = client.post(path, data=form, headers=HTML, follow_redirects=False)
    assert (r.status_code, r.headers["location"]) == (303, back)
    r = client.post(path, data=form, headers=JSON)
    assert r.json() == {"ok": True, "message": ""} and site.started == [asked, asked]


def test_why_a_job_did_not_start(site):
    client, site.answer = site(), updates.Started(False, "The disk is <too> full.")
    form = {"csrf": client.csrf}
    r = client.post("/health/tools/check", data=form, headers=JSON)
    assert r.status_code == 409 and r.json() == {"ok": False, "message": "The disk is <too> full."}
    r = client.post("/health/tools/check", data=form, headers=HTML)
    assert r.status_code == 409 and "The disk is &lt;too&gt; full." in r.text


@pytest.mark.parametrize("tool", ["", "bash", "../nmap", "nmap httpx", "--check", "all,nmap"])
def test_only_tools_of_the_list(site, tool):
    client = site()
    r = client.post("/health/tools/update", data={"csrf": client.csrf, "tool": tool}, headers=JSON)
    assert r.status_code == 404 and not r.json()["ok"] and not site.started


@pytest.mark.parametrize("tool,why", [
    ("cloudflared", "updated by hand"), ("nmap", "needs root"), ("nuclei", "No update of Nuclei"),
    ("kismet", "not installed")])
def test_only_what_the_page_offers(site, tool, why):
    client = site()
    r = client.post("/health/tools/update", data={"csrf": client.csrf, "tool": tool}, headers=JSON)
    assert r.status_code == 409 and why in r.json()["message"] and not site.started


def test_all_when_there_is_nothing_to_update(site, monkeypatch):
    client = site()
    monkeypatch.setattr(tools, "_is_newer", lambda *a: False)
    r = client.post("/health/tools/update", data={"csrf": client.csrf, "tool": "all"}, headers=JSON)
    assert r.status_code == 409 and "nothing to update" in r.json()["message"] and not site.started


def test_strangers_see_and_start_nothing(site):
    client = site()
    stranger = TestClient(client.app_)
    assert stranger.get("/api/health/updates").status_code == 401
    assert "1.13.0" not in stranger.get("/health").text
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', stranger.get("/login").text)[1]
    for path in BUTTONS:
        r = stranger.post(path, data={"csrf": csrf, "tool": "httpx"}, headers=HTML,
                          follow_redirects=False)
        assert (r.status_code, r.headers["location"]) == (303, "/login")
        assert stranger.post(path, data={"csrf": csrf}, headers=JSON).status_code == 401
        for form in ({}, {"csrf": "0" * 32, "tool": "httpx"}):              # signed in, forged
            assert client.post(path, data=form).status_code == 403
        assert client.get(path).status_code == 405
    assert not site.started


# --------------------------------------------------------------------------- #
# scans meanwhile
# --------------------------------------------------------------------------- #
def test_no_scan_starts_while_a_tool_is_replaced(site):
    client = site()
    with at_work(site.config, "update"):
        r = client.post("/run/wifi_scan", data={"csrf": client.csrf, "target": ""}, headers=HTML,
                        follow_redirects=False)
        assert r.status_code == 409 and "the tools are being updated" in r.text
        # A scheduled one is not lost: it stays first in line, as behind another scan.
        assert client.app_.state.scheduler.launch_fn("wifi_scan", "", {}) is None
    assert not client.app_.state.run_state.is_active()


def test_a_silent_source_is_named_on_the_page(site, known):
    known.releases = {name: GONE for name in ("httpx", "nuclei", "cloudflared")}
    tools.check(known.config)
    text = site().get("/health", headers=HTML).text
    assert "No complete answer from GitHub: it cannot be reached; perhaps there is no" in text
    assert "What is known from there is from <time" in text and "1.13.1" in text   # still stands


# --------------------------------------------------------------------------- #
# the script of the page
# --------------------------------------------------------------------------- #
needs_node = pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
SCRIPT = Path(updates_view.__file__).parent / "static" / "js" / "health-page.js"

# As much of a browser as the script needs. The pages are those of the server.
BROWSER = r"""
let active = null, moved = false;
class El {
  constructor(tag, attrs, up) {
    Object.assign(this, { tagName: tag.toUpperCase(), attrs, parentNode: up, kids: [], html: "",
      textContent: "", on: {}, hidden: "hidden" in attrs, open: "open" in attrs,
      classList: { toggle() {} } });
  }
  get id() { return this.attrs.id || ""; }
  get dataset() { return { shows: this.attrs["data-shows"] }; }
  get disabled() { return "disabled" in this.attrs; }
  set disabled(yes) {
    if (yes) this.attrs.disabled = ""; else delete this.attrs.disabled;
    if (yes && active === this) active = null;             // for good: seen in Chromium
  }
  getAttribute(k) { return this.attrs[k] ?? null; }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  removeAttribute(k) { delete this.attrs[k]; }
  addEventListener(k, f) { this.on[k] = f; }
  contains(el) { return !!el && (el === this || this.contains(el.parentNode)); }
  focus(how) { active = this; moved = !(how && how.preventScroll); }
  all() { return this.kids.flatMap(k => [k, ...k.all()]); }
  is(what) {
    const [, tag, id, cls, attr] =
      what.match(/^(\w+)?(?:#([\w-]+))?(?:\.([\w-]+))?(?:\[([\w-]+)\])?$/);
    return (!tag || this.tagName === tag.toUpperCase()) && (!id || this.id === id) &&
      (!cls || (this.attrs.class || "").split(" ").includes(cls)) && (!attr || attr in this.attrs);
  }
  querySelectorAll(what) {
    const [first, child] = what.split(">"), found = this.all().filter(e => e.is(first));
    return child ? found.flatMap(e => e.kids.filter(k => k.is(child))) : found;
  }
  querySelector(what) { return this.querySelectorAll(what)[0] || null; }
  closest(what) { return this.is(what) ? this : this.parentNode && this.parentNode.closest(what); }
  get innerHTML() { return this.html; }
  set innerHTML(html) {
    this.kids.forEach(k => { k.parentNode = null; });
    this.html = html; this.kids = [];
    let at = this;
    for (const m of html.matchAll(/<(\/?)([a-z]\w*)([^>]*)>/g)) {
      if (m[1]) { at.html = html.slice(at.from, m.index); at = at.parentNode; continue; }
      const attrs = {};
      for (const a of m[3].matchAll(/([\w-]+)(?:="([^"]*)")?/g)) attrs[a[1]] = a[2] ?? "";
      const el = new El(m[2], attrs, at);
      at.kids.push(el);
      if (m[2] !== "input") { el.from = m.index + m[0].length; at = el; }
    }
  }
}
const [script, started, pages] = JSON.parse(require("fs").readFileSync(0, "utf8"));
const body = new El("body", {}, null), timers = [];
body.innerHTML = pages.shift();
globalThis.document = { hidden: false, body, addEventListener() {},
  getElementById: id => body.querySelector("#" + id), querySelector: w => body.querySelector(w),
  get activeElement() {
    return active && body.contains(active) && !active.disabled ? active : body;
  } };
globalThis.DOMParser = class { parseFromString(html) {
  const root = new El("html", {}, null);
  root.innerHTML = html;
  return { getElementById: id => root.querySelector("#" + id) };
} };
globalThis.window = { DOMParser };
globalThis.FormData = class { *[Symbol.iterator]() {} };
globalThis.setInterval = () => 0;
globalThis.setTimeout = f => { timers[0] = f; };
globalThis.clearTimeout = () => {};
globalThis.fetch = () => Promise.resolve({ ok: true, status: 200,
  json: () => Promise.resolve(started), text: () => Promise.resolve(pages.shift() || "") });
eval(script);
const settle = async () => { for (let i = 0; i < 30; i++) await null; };
const look = async () => { timers[0](); await settle(); };           // the time has come to ask
const press = async id => {
  const button = document.getElementById(id);
  button.focus();
  document.getElementById("updates").on.submit({ target: button.closest("form"),
                                                 preventDefault() {} });
  await settle();
};
const now = () => {
  const el = document.activeElement;
  return [el.id || (el === body ? "" : el.tagName + " of " + el.parentNode.id),
          body.querySelectorAll("[data-tells]").map(e => e.textContent).filter(Boolean).join()];
};
"""


def in_browser(does, pages, started=None):
    """What the script does with these answers of the server: ``does`` is JavaScript that
    returns it. The first one is the page that is opened."""
    js = BROWSER + "(async () => { " + does + " })().then(r => console.log(JSON.stringify(r)));"
    r = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=30, check=False,
                       input=json.dumps([SCRIPT.read_text(encoding="utf-8"),
                                         started or {"ok": True, "message": ""}, pages]))
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)


@needs_node
@pytest.mark.parametrize("button,kind,part", [
    ("do-check", "check", "tools-look"), ("do-httpx", "update", "tools-job"),
    ("do-data", "data", "data-job")])
def test_a_button_leads_to_its_job_and_the_job_is_told(site, button, kind, part):
    """For those who use the keyboard, or do not see the page. Both the button and the row it is
    in are replaced while the job runs."""
    client = site()

    def page():
        return client.get("/api/health/updates").text
    pages = [page()]
    with at_work(site.config, kind, ["httpx"]):
        pages.append(page())
    pages += [page()] * 2
    seen = in_browser(f"await press('{button}'); const seen = [now(), moved]; await look(); "
                      f"seen.push(now()); return seen;", pages)
    assert seen == [[part, "A job: running."], True, [part, "A job: done. Good."]]
    # one that ends at once, and as the last one did
    assert in_browser(f"await press('{button}'); return now();", pages[2:]) == \
        [part, "A job: done. Good."]


@needs_node
def test_a_refusal_leaves_the_keyboard_at_the_button(site):
    text = site().get("/api/health/updates").text
    seen = in_browser("await press('do-check'); const said = body.querySelectorAll('.said')[1]; "
                      "return [...now(), said.textContent, said.hidden];", [text, text],
                      {"ok": False, "message": "Not now."})
    assert seen == ["do-check", "", "Not now.", False]


@needs_node
def test_the_keyboard_keeps_its_place_when_a_part_changes(site):
    """Somebody else has started a job: the buttons of this page can no longer be pressed."""
    client = site()
    pages = [client.get("/api/health/updates").text]
    with at_work(site.config, "update", ["httpx"]):
        pages.append(client.get("/api/health/updates").text)
    for place, after in (("#fold-scan>summary", "SUMMARY of fold-scan"), ("#do-all", "tools-top"),
                         ("#do-httpx", "tools-scan"), ("#nowhere", "")):
        seen = in_browser(f"const el = document.querySelector('{place}'); if (el) el.focus(); "
                          "await look(); return now()[0];", pages)
        assert seen == after
