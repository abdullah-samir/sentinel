# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The frame of the page Radar for a home with rooms: which picture is shown, what the browser's steps close, the sheet
"More" of a phone, and home.js, which knows the rooms and the plan for the picture and for the drawer. The home is the
stand-in of ``house_stand_in.py``; the page of a box without rooms is in ``test_radar_page.py``, unchanged."""
from __future__ import annotations

import json
import re
import subprocess

from tests.radio.house_stand_in import HALL, KITCHEN, SCENES, STUDY, House
from tests.radio.test_base_shown import site  # noqa: F401 - a fixture
from tests.radio.test_radar_drawer import DRAWER, needs_node, whole
from tests.radio.test_radar_page import RUNS, STATIC, find, in_browser, section, text  # noqa: F401 - section is a fixture

# The answers of the box: every order that the page sends is answered by D.answers[verb], in turn, the last one again.
HOUSE = DRAWER + """
      const words = { ...D.answers }, sent = []; let done = 0;
      const box = async () => { for (let i = 0; i < 9; i++) { await settle(); if (done === asked.length) return;
        const [url, args] = asked[done++], verb = url.split("/").at(-1), all = [].concat(words[verb] || { ok: true });
        sent.push(verb + " " + args); if (all.length > 1) words[verb] = all.slice(1); replies[done - 1]({ words: "", ...all[0] }); } };
"""
# A browser with a history: `steps` [address, state], `go` as somebody presses back and forward.
HISTORY = """
      const steps = [[D.hash || "", null]]; let at_ = 0, backs = 0;
      place = { hash: D.hash || "", pathname: "/radar", search: "" };
      const put = url => { place.hash = url.includes("#") ? url.slice(url.indexOf("#")) : ""; return place.hash; };
      phone = { history: { get state() { return steps[at_][1]; }, pushState: (s, _, u) => { steps.length = ++at_; steps.push([put(u), s]); },
          replaceState: (s, _, u) => { steps[at_] = [put(u), s]; }, back() { this.go(-1); }, go: n => { backs -= n; at_ += n; place.hash = steps[at_][0]; moved = true; } },
        matchMedia: () => ({ matches: !!D.phone }) };
      let moved = false; const came = () => { while (moved) { moved = false; sensors.popstate(); sensors.hashchange(); after(); } };
      const run = () => { after(); came(); }, is = () => [el.dataset.view, steps.slice(0, at_ + 1).map(s => s[0]).join(" ")];
      const gesture = n => { at_ += n; place.hash = steps[at_][0]; sensors.popstate(); sensors.hashchange(); run(); };
"""


def of(house):
    """The page as this home's box writes it."""
    return house.view()


# --------------------------------------------------------------------------- #
# which picture
# --------------------------------------------------------------------------- #
FIRST = """const out = {}; for (const [name, [cls, tab]] of Object.entries(D)) { const radar = { dataset: {}, className: cls };
  new Function("document", "location", "localStorage", CODE)({ getElementById: () => radar }, { hash: "" }, { getItem: () => { if (tab === 0) throw 1; return tab; } });
  out[name] = radar.dataset.tab; } console.log(JSON.stringify(out));"""


@needs_node
def test_the_plan_is_there_before_anything_is_drawn_unless_somebody_chose_another_picture(section):  # noqa: F811
    [radar] = find(whole(section(of(House().scene("2")))), part="motion")
    assert "has-house" in radar[1]["class"].split()
    for name in ("6", "30"):
        assert "has-house" not in next(find(whole(section(of(House().scene(name)))), part="motion"))[1]["class"], "fewer than two rooms"
    [first] = [n for n in radar[2] if not isinstance(n, str) and n[0] == "script"]
    cases = {"a plan": ["rd-live has-house", None], "none": ["rd-live", None], "waves": ["rd-live has-house", "waves"], "sonar": ["rd-live has-house", "sonar"],
             "a plan that is gone": ["rd-live", "plan"], "no memory": ["rd-live has-house", 0], "nonsense": ["rd-live", "<b>"]}
    r = subprocess.run(["node", "-e", f"const D = {json.dumps(cases)}, CODE = {json.dumps(''.join(first[2]))};" + FIRST], capture_output=True, text=True,
                       timeout=60, check=False)
    assert r.returncode == 0, r.stderr[-500:]
    assert json.loads(r.stdout) == {"a plan": "plan", "none": "sonar", "waves": "waves", "sonar": "sonar", "a plan that is gone": "sonar",
                                    "no memory": "plan", "nonsense": "sonar"}


CANVAS = """
      const g = new Proxy({}, { get: (me, k) => k in me ? me[k] : k === "measureText" ? () => ({ width: 9 }) : /Gradient$/.test(k) ? () => ({ addColorStop() {} }) : () => {}, set: (me, k, v) => (me[k] = v, true) });
      Node.prototype.getContext = () => g; globalThis.localStorage = { kept: D.kept || null, getItem() { return this.kept; }, setItem(_, v) { this.kept = v; } };
      phone = { ...phone, devicePixelRatio: 1, requestAnimationFrame: () => 1, matchMedia: phone && phone.matchMedia || (() => ({ matches: false })) };
"""


@needs_node
def test_who_has_drawn_his_only_room_sees_it_after_done_and_the_next_time(section):  # noqa: F811
    """A studio is a home as well: "Done" showed the Sonar, and so did every visit after it."""
    none, one = of(House().scene("6")), of(House().scene("30"))
    one["plan"] = {**one["plan"], "rooms": 1, "guess": False, "rev": 3}
    assert none["plan"]["rooms"] == 0
    keeps = "const all = D.all || {}; globalThis.localStorage = { getItem: k => all[k] || null, setItem(k, v) { all[k] = v; } };"
    first = CANVAS + keeps + DRAWER + "const tab = () => el.dataset.tab; live(D.none); out.push(tab());"
    out = in_browser(first + """ el.dataset.mode = "edit"; el.send("mode"); el.dataset.mode = ""; el.send("mode"); out.push(all.sentinel_radar_tab); live(D.one); out.push(tab()); live(D.none); return out;""",
                     page=whole(section(none)), none=none, one=one)
    assert out == ["sonar", "plan", "plan"]
    assert in_browser(first + "live(D.one); out.push(tab()); live(D.none); return out;", page=whole(section(none)), none=none, one=one,
                      all={"sentinel_radar_tab": "plan"}) == ["sonar", "plan"]


@needs_node
def test_the_plan_is_chosen_by_itself_as_soon_as_there_are_two_rooms_and_a_choice_wins(section):  # noqa: F811
    out = in_browser(CANVAS + DRAWER + """
      const tab = () => [el.dataset.tab, at("tabs").children.filter(b => b.getAttribute("aria-pressed") === "true").map(b => b.textContent).join(), at("from-side").hidden, at("hot").hidden];
      out.push(tab()); live(D.two); out.push(tab()); live(D.none); out.push(tab()); live(D.two);
      at("tabs").children[1].click(); out.push(tab(), localStorage.kept); at("from-side").click(); out.push(at("from-side").getAttribute("aria-pressed")); live(D.none); live(D.two); out.push(tab());
      at("tabs").children[0].click(); live(D.none); out.push(tab()[0]);                    // chosen just now: it stays, and says that there is no room
      el.dataset.guide = "round"; el.send("guide"); out.push(el.dataset.tab); el.dataset.guide = ""; el.send("guide"); out.push(el.dataset.tab);
      return out;""", page=whole(section(of(House().scene("6")))), none=of(House().scene("6")), two=of(House().scene("2")))
    assert out == [["sonar", "Sonar", False, False], ["plan", "Plan", True, True], ["sonar", "Sonar", False, False],
                   ["sonar", "Sonar", False, False], "sonar", "true", ["sonar", "Sonar", False, False], "plan", "sonar", "plan"]


@needs_node
def test_a_page_of_a_box_without_rooms_is_as_it_was(section):  # noqa: F811
    out = in_browser(CANVAS + DRAWER + """
      live(D.view); out.push(el.dataset.tab, el.className.includes("has-house"), asked.filter(a => a[0].endsWith("/plan")).length);
      at("tabs").children[2].click(); out.push(el.dataset.tab); return out;""", page=whole(section(RUNS["still"])), view=RUNS["still"], answers={})
    assert out == ["sonar", False, 1, "waves"], "the plan is asked for once: somebody may want to begin one"


# --------------------------------------------------------------------------- #
# what lies over a view, and the steps of the browser
# --------------------------------------------------------------------------- #
@needs_node
def test_what_lies_over_a_view_is_closed_by_escape_and_by_the_back_gesture_the_last_one_first(section):  # noqa: F811
    out = in_browser(HISTORY + DRAWER + """
      const shut = [], S = window.RadarSteps, over = (n, stays) => S.over(n, () => shut.push(n), stays);
      over("card"); run(); out.push(is()); over("ask"); run(); out.push(is());
      gesture(-1); out.push(is(), shut.splice(0)); key("Escape"); run(); out.push(is(), shut.splice(0));
      go("rooms").click(); run(); over("ask"); run(); out.push(is()); S.done("ask"); run(); out.push(is(), shut.splice(0));      // its own button: nobody calls it
      over("ask"); run(); at("drawer-close").click(); run(); out.push(is(), shut.splice(0));                                  // the drawer goes, and it with it
      go("rooms").click(); run(); over("ask"); run(); go("devices").click(); run(); out.push(is(), shut.splice(0));
      gesture(-1); out.push(is());
      over("edit", true); run(); go("rooms").click(); run(); out.push(is(), shut.splice(0)); gesture(-1); out.push(is(), shut.splice(0)); gesture(-1); out.push(is());
      return out;""", page=whole(section(RUNS["still"])))
    assert out[:2] == [["", " #card"], ["", " #card #ask"]]
    assert out[2:4] == [["", " #card"], ["ask"]] and out[4:6] == [["", ""], ["card"]]
    assert out[6] == ["rooms", " #rooms #ask"] and out[7:9] == [["rooms", " #rooms"], []]
    assert out[9:11] == [["", ""], ["ask"]] and out[11:13] == [["devices", " #devices"], ["ask"]] and out[13] == ["", ""]
    assert out[14:16] == [["rooms", " #rooms #edit"], []], "editing goes on beside an open drawer"
    assert out[16:18] == [["rooms", " #rooms"], ["edit"]] and out[18] == ["", ""]


@needs_node
def test_a_page_that_began_with_a_view_in_its_address_never_leaves_itself(section):  # noqa: F811
    out = in_browser(HISTORY + DRAWER + """
      run(); out.push(is(), backs); window.RadarSteps.over("ask", () => {}); run(); out.push(is()); gesture(-1); out.push(is());
      at("drawer-close").click(); run(); out.push(is(), backs); go("help").click(); run(); go("help").click(); run(); out.push(is(), backs);
      return out;""", page=whole(section(RUNS["still"])), hash="#rooms")
    assert out == [["rooms", "#rooms"], 0, ["rooms", "#rooms #ask"], ["rooms", "#rooms"], ["", ""], 0, ["", ""], 1]


@needs_node
def test_more_holds_what_the_bar_of_a_phone_has_no_room_for(section):  # noqa: F811
    page = whole(section(RUNS["still"]))
    out = in_browser(HISTORY + DRAWER + """
      const open = () => [at("more-sheet").hidden, at("more").getAttribute("aria-expanded")], press = n => at("more-sheet").querySelector(`[data-open="${n}"]`).click();
      live(D.view); out.push(open()); at("more").click(); run(); out.push(open(), held(), is()); key("Escape"); run(); out.push(open(), held(), is());
      at("more").click(); run(); press("help"); run(); out.push(open(), held(), is()); at("drawer-close").click(); run(); out.push(open(), held(), is());
      at("more").click(); run(); gesture(-1); out.push(open()); at("more").click(); run(); at("more-sheet").send("click", { target: at("more-sheet") }); run(); out.push(open(), is());
      at("more").click(); run(); at("sheet-off").click(); run(); out.push(open()[0], asked.at(-1)[0]);
      return out;""", page=page, view=RUNS["still"], phone=True)
    assert out[0] == [True, "false"] and out[1:4] == [[False, "true"], "details", ["", " #more"]]
    assert out[4:7] == [[True, "false"], "more", ["", ""]]
    assert out[7:10] == [[True, "true"], "rd-help", ["help", " #help"]], "Help is in there, so its button is pressed"
    assert out[10:13] == [[True, "false"], "more", ["", ""]] and out[13] == [True, "false"]
    assert out[14:16] == [[True, "false"], ["", ""]] and out[16:] == [True, "/api/radio/motion/off"]
    [sheet] = find(page, mo="more-sheet")
    assert [text(c) for c in sheet[2] if not isinstance(c, str)] == ["Details", "Help", "Switch the radar off"]


# --------------------------------------------------------------------------- #
# home.js: the rooms and the plan, for both halves
# --------------------------------------------------------------------------- #
@needs_node
def test_the_plan_is_asked_for_once_and_again_only_when_it_is_another_one(section):  # noqa: F811
    h = House().scene("2")
    before, plan = h.view(), h.ask("plan").data
    h.ask("room_name", id=KITCHEN, name="<b>Cooking</b>")
    named, two = h.view(), h.ask("plan").data
    h.ask("plan_put", rev=plan["rev"], rooms={KITCHEN: ["f1", 11, 0, 6, 4]})
    moved, three = h.view(), h.ask("plan").data
    out = in_browser(HOUSE + """
      const H = window.RadarHome; let told = 0; el.addEventListener("plan", () => told++);
      const seen_ = () => [sent.filter(s => s === "plan {}").length, told, H.plan && H.plan.rooms[D.kitchen][1], H.name(D.kitchen)];
      live(D.before); await box(); live(D.before); await box(); out.push(seen_()); live(D.named); await box(); out.push(seen_());
      live(D.moved); await box(); out.push(seen_()); H.took({ rev: 99 }); live({ ...D.moved, plan: { ...D.moved.plan, rev: 99 } }); await box(); out.push(seen_());
      H.took(D.answers.plan[0].data); out.push(seen_());
      return out;""", page=whole(section(before)), before=before, named=named, moved=moved, kitchen=KITCHEN,
                     answers={"plan": [{"ok": True, "data": d} for d in (plan, two, three)]})
    assert out == [[1, 1, 10, "Kitchen"], [2, 2, 10, "<b>Cooking</b>"], [3, 3, 11, "<b>Cooking</b>"], [3, 3, 11, "<b>Cooking</b>"], [3, 4, 10, "<b>Cooking</b>"]]


@needs_node
def test_everything_that_stands_somewhere_is_there_with_and_without_a_line_and_while_it_is_off(section):  # noqa: F811
    h, off = House().scene("2"), House().scene("8")
    out = in_browser(HOUSE + """
      const all = () => window.RadarHome.things().map(t => [t.key, t.name, t.kind, t.in, t.ear, t.line].join("|"));
      live(D.view); await box(); out.push(all()); live(D.off); await box(); out.push(all()); return out;""", page=whole(section(h.view())), view=h.view(),
                     off={**off.view(), "records": None}, answers={"plan": [{"ok": True, "data": x.ask("plan").data} for x in (h, off)]})
    on, dark = out
    assert on[0] == f"box|This box|box|{STUDY}||true" and f"router|Router|router|{HALL}||true" in on
    assert "d12|Extra ear|ear|r1a2b3c|b|true" in on and f"d8|Heating|fixed|{KITCHEN}||false" in on and "d10|Toothbrush charger|fixed|||false" in on
    assert len(dark) == len(on) and [x for x in dark if x.endswith("true")] == [on[0]] and "d12|Extra ear|ear|r1a2b3c|b|false" in dark


@needs_node
def test_the_message_says_what_came_of_an_order_and_takes_it_back(section):  # noqa: F811
    h = House().scene("2")
    out = in_browser(HOUSE + """
      const H = window.RadarHome, said = () => [at("said").hidden, at("said-words").textContent, at("said-undo").hidden ? "" : at("said-undo").textContent, at("said").className];
      live(D.view); await box(); out.push(said()[0]);
      H.order("room_name", { id: "x", name: "Lab" }, () => H.order("room_name", { id: "x", name: "Hall", was: "Lab" })); await box(); out.push(said());
      at("said-undo").click(); await box(); out.push(sent.at(-1), said().slice(1, 3));
      after(); out.push(said()[0]);                                                      // ten seconds have passed
      H.order("room_add", {}); await box(); out.push(said()); after(); out.push(said()[0]); at("said-undo").click(); await box(); out.push(sent.at(-1), said()[0]);
      const a = H.order("room_gone", { id: "x" }); await box(); out.push((await a).data.ask, said()[0], document.getElementById("radio-said").hidden);
      H.order("room_back", { id: "x" }); await box(); out.push(said());                                       // refused: to try again would not help
      return out;""", page=whole(section(h.view())), view=h.view(), answers={
                         "plan": {"ok": True, "data": h.ask("plan").data}, "room_name": [{"ok": True, "words": "It is called Lab now."}, {"ok": True, "words": "Back."}],
                         "room_add": [{"ok": False, "words": "It could not be saved. The card may be full."}, {"ok": True}],
                         "room_gone": {"ok": False, "words": "Delete it?", "data": {"ask": "Delete it?"}},
                         "room_back": {"ok": False, "words": "There is no such room any more."}})
    assert out[0] is True and out[1] == [False, "It is called Lab now.", "Undo", "rd-msg rd-said has-undo"]
    assert out[2:4] == ['room_name {"id":"x","name":"Hall","was":"Lab"}', ["Back.", ""]] and out[4] is True
    assert out[5] == [False, "It could not be saved. The card may be full.", "Try again", "rd-msg rd-said is-bad"] and out[6] is False, "it stays until it is answered"
    assert out[7:9] == ["room_add {}", True] and out[9:12] == ["Delete it?", True, True], "a question is no message"
    assert out[12] == [False, "There is no such room any more.", "", "rd-msg rd-said"]


@needs_node
def test_a_file_that_could_not_be_read_is_told_once_in_each_browser(section):  # noqa: F811
    h, calm = House().scene("unread"), House().scene("2")
    out = in_browser(CANVAS + HOUSE + """
      const said = () => at("said").hidden ? "" : at("said-words").textContent;
      live(D.view); out.push(said()); window.RadarHome.hush(); live(D.view); out.push(said()); live(D.calm); live(D.view); out.push(said());
      return out;""", page=whole(section(calm.view())), view=h.view(), calm=calm.view(), answers={})
    assert out == ["The list of names could not be read. It was kept.", "", "The list of names could not be read. It was kept."]


@needs_node
def test_no_scene_of_the_home_stops_a_script(section):  # noqa: F811
    """Every state that the page is built for, one after the other on the same page."""
    names = list(SCENES)
    houses = {n: House().scene(n) for n in names}
    for n in ("2", "8", "names", "31"):
        shown = text(next(find(section(houses[n].view())[0], mo="rooms-page")))
        assert "None" not in shown and "{" not in shown
    out = in_browser(HOUSE + """
      Node.prototype.scrollIntoView = () => {}; const seen_ = [];
      for (const [view, pulse_, plan] of D.all) { words.plan = { ok: true, data: plan }; live(view); await box(); if (pulse_) pulse(pulse_);
        for (const v of ["rooms", "history", "devices", "setup", "help"]) { go(v).click(); after(); } go("help").click(); after();
        seen_.push([at("rooms").children.length, el.dataset.view]); }
      return seen_;""", page=whole(section(houses["2"].view())), answers={}, all=[[h.view(), h.pulse(), h.ask("plan").data] for h in houses.values()])
    assert len(out) == len(names) and {v for _, v in out} == {""}


def test_every_place_says_whose_it_is_and_the_files_are_loaded(section):  # noqa: F811
    from dashboard.radio import RADAR
    page = section(of(House().scene("2")))[2]
    sheets = re.findall(r'href="/static/css/(radar[\w-]*)\.css', page)
    assert sheets == ["radar", "radar-shared", "radar-house", "radar-rooms"]
    scripts = re.findall(r'src="/static/js/radar/([\w-]+)\.js', page)
    assert tuple(scripts) == RADAR and scripts.index("home") < scripts.index("house") and scripts[-1] == "drawer"
    record = (STATIC.parent / "templates" / "radar_record.html").read_text(encoding="utf-8")
    assert "radar-house.css" in record and "radar-rooms" not in record, "a saved record has the plan, and no drawer"
    [shown] = find(section(of(House().scene("2")))[0], mo="rooms")
    assert text(shown).startswith("Living room Noticed in 41 of 45 seconds on your walk.") and shown[2][0][1]["data-id"] == "r1a2b3c"


def test_the_page_comes_packed_and_a_browser_may_keep_it(section, site):  # noqa: F811
    """With all that its drawers can show it is 130 kB, on every opening."""
    section(of(House().scene("2")))
    packed, plain = site.get("/radar"), site.get("/radar", headers={"Accept-Encoding": "identity"})
    assert packed.headers["content-encoding"] == "gzip" and int(packed.headers["content-length"]) < 50_000 < len(packed.content)
    assert "content-encoding" not in plain.headers and int(plain.headers["content-length"]) == len(plain.content)
    assert not any("no-store" in x.headers.get("cache-control", "") for x in (packed, plain)) and packed.headers["vary"] == "Accept-Encoding"
