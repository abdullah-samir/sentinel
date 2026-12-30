# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The bar on every page: an attack on the Wi-Fi, or a disturbed radio."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

import dashboard
from tests.dashboard.radio_web import EVIL, make_web, save_run
from tests.radio import simboard as sim

PAGES = ("/", "/runs", "/assets", "/scan", "/schedule", "/health", "/settings", "/esp", "/modules")


def _attack(ago: float = 0, **more) -> dict:
    last = time.time() - ago
    return {"proof": {"state": "ok", "level": "bad", "incidents": [{
        "kind": "disconnect", "verdict": "attack", "level": "bad", "on": not ago, "last": last,
        "first": last - 60, "source": sim.ROUTER, "words": "w", "count": 5,
        "title": "Probably an attack on your Wi-Fi", **more}]}}


JAM = {"jam": {"state": "ok", "level": "bad", "headline": "Your Wi-Fi is disturbed",
               "since": time.time() - 60}}


def _bar(page: str) -> str:
    """The bar as it stands on the page; "" when nobody sees it."""
    found = re.search(r'<div class="radio-bar banner err" id="radio-alarm"(.*?)</div>', page, re.S)
    return "" if not found or " hidden" in found.group(1).split(">")[0] else found.group(1)


def test_every_page_shows_it(tmp_path):
    web = make_web(tmp_path, _attack())
    for page in PAGES:
        bar = _bar(web.get(page, headers={"accept": "text/html"}).text)
        assert "Probably an attack on your Wi-Fi" in bar, page
        assert 'href="/radio#radio-proof"' in bar, page


@pytest.mark.parametrize("parts, title", [
    # how long ago; the time itself is taken in the test, which may run long after this line
    (14 * 60, "Probably an attack"), (16 * 60, ""),
    (_attack(verdict="own"), ""), (_attack(verdict="unclear", level="note"), ""),
    (JAM, "Your Wi-Fi is disturbed"), ({**JAM, **_attack()}, "Probably an attack"),
    ({"proof": 5, "jam": None}, ""), ({}, "")])
def test_what_it_is_for(tmp_path, parts, title):
    web = make_web(tmp_path, _attack(parts) if isinstance(parts, int) else parts)
    bar, told = _bar(web.get("/runs").text), web.get("/api/status").json()["radio"]
    assert (title in bar) if title else not bar
    assert bool(told) is bool(title) and (not told or title in told["title"])
    assert ("may be cut off" in bar) is title.startswith("Your Wi-Fi is")


def test_not_on_the_terminal_and_not_where_the_thing_itself_stands(tmp_path):
    web = make_web(tmp_path, _attack())
    assert 'id="radio-alarm"' not in web.get("/terminal").text
    assert 'id="radio-alarm"' not in web.get("/radio").text


def test_nobody_else_is_told(tmp_path):
    web = make_web(tmp_path, _attack(), sign_in=False)
    assert "radio-alarm" not in web.get("/login").text
    assert web.get("/api/status").status_code == 401


def test_without_an_engine_there_is_no_trace_of_it(tmp_path):
    web = make_web(tmp_path, radio_enabled=False)
    save_run(web.config)
    for page in PAGES:
        assert "radio-alarm" not in web.get(page).text
    assert web.get("/api/status").json()["radio"] is None


def test_words_from_the_air_stay_text(tmp_path):
    web = make_web(tmp_path, _attack(title=EVIL))
    assert "<script>alert" not in _bar(web.get("/runs").text)


# --- the script ---------------------------------------------------------------------------- #
_PAGE = """
function el(sel){return {textContent:"",hidden:false,a:{},writes:0,
  set text(v){}, getAttribute:function(k){return k in this.a?this.a[k]:null;},
  hasAttribute:function(k){return k in this.a;}, addEventListener:function(){},
  querySelector:function(){return null;}, classList:{toggle:function(){}},
  set href(v){this.a.href=v;}, get href(){return this.a.href;}};}
var parts={"[data-title]":el(),"[data-when]":el(),"[data-more]":el(),"a":el()};
var bar=el(); bar.hidden=true; bar.querySelector=function(s){return parts[s];};
var ids={"live-indicator":el(),"radio-alarm":WITH_BAR?bar:null};
var polls=[], timers=[];
global.window={addEventListener:function(){}}; global.CustomEvent=function(){};
global.location={pathname:"/runs"};
global.document={hidden:false,body:{classList:{toggle:function(){}}},
  getElementById:function(i){return ids[i]||null;}, querySelectorAll:function(){return [];},
  addEventListener:function(){}, dispatchEvent:function(){polls.push(1);}};
global.setInterval=function(f,ms){timers.push([f,ms]);return 1;}; global.clearInterval=function(){};
global.fetch=function(){var d=ANSWERS.shift();
  return Promise.resolve({ok:true,status:200,json:function(){return Promise.resolve(d);}});};
eval(require("fs").readFileSync(FILE,"utf8"));
var poll=timers.filter(function(t){return t[1]===8000;})[0][0], out=[];
(async function(){ while(ANSWERS.length){ poll(); await new Promise(function(r){setTimeout(r,5);});
  out.push({hidden:bar.hidden,title:parts["[data-title]"].textContent,
    when:parts["[data-when]"].textContent,href:parts["a"].a.href||"",polls:polls.length}); }
  console.log(JSON.stringify(out)); })();
"""


def _polls(*answers, bar: bool = True) -> list:
    file = Path(dashboard.__file__).parent / "static" / "js" / "status.js"
    head = (f"var WITH_BAR={json.dumps(bar)}, FILE={json.dumps(str(file))}, "
            f"ANSWERS={json.dumps(list(answers))};")
    ran = subprocess.run(["node", "-e", head + _PAGE], capture_output=True, text=True, timeout=30,
                         check=False)
    assert ran.returncode == 0, ran.stderr
    return json.loads(ran.stdout)


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_the_script_shows_changes_and_hides_it():
    on = {"active": None, "radio": {"title": "<b>Attack</b>", "since": 1_800_000_000,
                                    "until": None, "href": "/radio#radio-proof", "more": ""}}
    over = {**on, "radio": {**on["radio"], "until": 1_800_000_600, "href": "javascript:x"}}
    quiet, old_server = {"active": None, "radio": None}, {"active": None}
    first, second, third, fourth = _polls(on, over, quiet, old_server)
    assert first["title"] == "<b>Attack</b>" and not first["hidden"]        # text, not HTML
    assert first["when"].startswith("since ") and first["href"] == "/radio#radio-proof"
    assert second["when"].startswith("from ") and " to " in second["when"]
    assert second["href"] == "/radio#radio-proof"                            # only our own page
    assert third["hidden"] and fourth["hidden"] and fourth["polls"] == 4
    assert [p["polls"] for p in _polls(on, quiet, bar=False)] == [1, 2]      # a page without it
