"""The page Tripwire: who may see and press what, what stands on it, and that nothing a visitor
or a device calls itself becomes part of the page."""
import asyncio
import json
import shutil
import subprocess
import time
from pathlib import Path

import pytest

import dashboard
from core.radio import files
from core.tripwire import settings, shelf, view
from dashboard import tripwire
from tests.tripwire import test_view as shown

from .radio_web import EVIL, make_web, plain, save_run

LAPTOP = "02:00:00:00:00:21"


@pytest.fixture
def web(tmp_path):
    w = make_web(tmp_path)
    save_run(w.config, assets=[{"ip": "192.0.2.20", "mac": shown.LAMP, "hostname": "hall-lamp",
                                "open_ports": [80]},
                               {"ip": "192.0.2.21", "mac": LAPTOP, "hostname": EVIL,
                                "open_ports": [80]}])
    return w


def press(web, verb, as_json=True, **fields):
    fields.setdefault("csrf", web.token)
    return web.post(f"/api/tripwire/{verb}", data=fields, follow_redirects=False,
                    headers={"accept": "application/json" if as_json else "text/html"})


def test_only_who_is_signed_in(tmp_path):
    web = make_web(tmp_path, sign_in=False)
    assert web.get("/tripwire", follow_redirects=False).status_code == 303
    for path in ("page", "news"):
        assert web.get(f"/api/tripwire/{path}").status_code == 401
    assert press(web, "switch", on="1").status_code == 401
    assert press(web, "switch", as_json=False, on="1").status_code == 303
    assert not settings.load(web.config).on


def test_a_foreign_page_and_a_read_only_dashboard_change_nothing(web, tmp_path):
    assert press(web, "switch", on="1", csrf="x").status_code == 403
    calm = make_web(tmp_path / "ro", readonly=True)
    assert press(calm, "switch", on="1").status_code == 403
    page = calm.get("/tripwire").text
    assert 'action="/api/tripwire/switch"' in page and page.count(" disabled>") >= 9
    assert not settings.load(web.config).on and not settings.load(calm.config).on


def test_it_is_off_until_somebody_switches_it_on(web):
    page = web.get("/tripwire").text
    assert "The Tripwire is switched off" in page and 'href="/tripwire"' in web.get("/").text
    assert press(web, "switch", on="1").json() == {"ok": True,
                                                   "words": "The Tripwire is switched on."}
    page = plain(web.get("/tripwire").text)
    assert "The Tripwire does not run" in page and "systemctl enable --now" in page
    assert press(web, "door", key="ftp", on="0").json()["ok"]
    assert not settings.load(web.config).door("ftp")
    assert not press(web, "door", key="evil", on="1").json()["ok"]
    assert not press(web, "nonsense").json()["ok"]


def test_the_story_of_a_case(web):
    shown.running(web.config, shown.case(asked=254, doors=["camera"], typed=True))
    page = web.get("/tripwire").text
    words = plain(page)
    assert "hall-lamp searched the network and then tried to sign in at the false camera page" \
        in words
    for said in ("What it usually means", "What to do", "It may do anything", "Another program"):
        assert said in words
    assert f'/assets/{shown.LAMP.lower()}' in page.lower().replace("%3a", ":")
    assert "target=192.0.2.20" in page and "http://192.0.2.10:8080" in page


def test_a_name_from_the_network_never_becomes_html(web):
    shown.running(web.config, shown.case(mac=LAPTOP, ip="192.0.2.21", asked=254))
    for path in ("/tripwire", "/api/tripwire/page", "/runs"):
        page = web.get(path).text
        assert "<script>alert" not in page and "\u202e" not in page
        assert "asked for 254 addresses" in page
    assert "&lt;script&gt;alert(1)" in web.get("/tripwire").text


def test_that_is_all_right_and_taking_it_back(web):
    shown.running(web.config, shown.case(asked=254))
    said = press(web, "expect", id="aaaa", what="search").json()
    assert said["ok"] and said["words"].startswith("hall-lamp may do that")
    page = plain(web.get("/tripwire").text)
    assert "It may search the network." in page and "1 that is all right" in page
    assert not press(web, "expect", id="gone", what="all").json()["ok"]
    assert not press(web, "expect", id="aaaa", what="<b>").json()["ok"]
    assert press(web, "forget", mac=shown.LAMP, what="search").json()["ok"]
    assert settings.load(web.config).expected == ()


def test_an_alarm_stands_on_every_page_until_it_was_seen(web):
    shown.running(web.config, shown.case(asked=254))
    files.write_json(view.names_path(web.config), {"aaaa": "Hall lamp"})
    bar = web.get("/runs").text.split('id="radio-alarm"')[1].split("</div>")[0]
    assert "Hall lamp asked for 254 addresses" in bar and 'href="/tripwire"' in bar
    alarm = web.get("/api/status").json()["radio"]
    assert alarm["href"] == "/tripwire" and alarm["look"] == "warn"
    assert " hidden>" in web.get("/tripwire").text.split('id="radio-alarm"')[1][:200]
    seen = web.get("/tripwire").text.split('name="newest" value="')[1].split('"')[0]
    shown.running(web.config, shown.case(asked=254), shown.case(
        "bbbb", doors=["camera"], typed=True, ago=5))   # while the page was on its way
    assert press(web, "seen", newest=seen).json()["ok"]
    assert "tried to sign in" in web.get("/api/status").json()["radio"]["title"]
    seen = web.get("/tripwire").text.split('name="newest" value="')[1].split('"')[0]
    assert press(web, "seen", newest=seen).json()["ok"]
    assert web.get("/api/status").json()["radio"] is None


@pytest.mark.parametrize("newest", [None, "", "x", "nan", "inf", "0", "-5"])
def test_seen_without_saying_what_ends_no_alarm(web, newest):
    shown.running(web.config, shown.case(asked=254))
    said = press(web, "seen", **({} if newest is None else {"newest": newest})).json()
    assert not said["ok"] and "Load it again" in said["words"]
    assert web.get("/api/status").json()["radio"]


def test_a_browser_without_javascript_gets_the_page(web):
    r = press(web, "switch", as_json=False, on="1")
    assert r.status_code == 200 and "<h1>Tripwire</h1>" in r.text
    assert "The Tripwire is switched on." in r.text
    r = press(web, "test", as_json=False)
    assert "sudo systemctl" in r.text and r.status_code == 200
    assert press(web, "switch", as_json=False, on="1", csrf="").status_code == 403


def test_a_full_disk_is_said(web, monkeypatch):
    def full(*_a, **_k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(files, "write_json", full)
    assert press(web, "switch", on="1").json() == {"ok": False, "words": tripwire.FULL}


def test_the_news_come_when_something_changed_and_only_then(web, monkeypatch):
    monkeypatch.setattr(tripwire, "LOOK", .01)
    config = web.config

    async def go():
        shown.running(config)
        source = tripwire.news(config)
        first = await anext(source)
        assert first
        shown.running(config, askers=99)                # only counted on
        assert await anext(source) == ""
        shown.running(config, shown.case(doors=["ftp"]))
        second = await asyncio.wait_for(anext(source), 5)
        assert second and second != first
        settings.looked(config, time.time())
        assert await asyncio.wait_for(anext(source), 5) not in ("", second)
        await source.aclose()
    asyncio.run(go())


SCRIPT = """
const fs=require('fs');
function el(tag){return {tag,dataset:{},classList:{add(){},remove(){}},hidden:true,childNodes:[],
  querySelectorAll(){return []},querySelector(){return null},contains(){return false},
  replaceChildren(...n){this.childNodes=n;puts++},insertBefore(){},addEventListener(){},
  set innerHTML(h){this.childNodes=[h]}}}
let puts=0, fetches=0, code=200, body='a'; const root=el('div'), lost=el('p'), on={}, sources=[];
global.document={hidden:false,activeElement:null,createElement:el,addEventListener(n,f){on[n]=f},
  getElementById:i=>i==='tw'?root:lost};
global.location={reload(){reloads++}}; let reloads=0;
global.window={fetch:1,EventSource:1,addEventListener(n,f){on[n]=f}};
global.fetch=()=>{fetches++;return Promise.resolve({status:code,ok:code===200,text:()=>Promise.resolve(body)})};
global.EventSource=class{constructor(){sources.push(this);this.on={};this.readyState=1}
  addEventListener(n,f){this.on[n]=f} close(){}};
eval(fs.readFileSync(process.argv[1],'utf8'));
const rest=ms=>new Promise(r=>setTimeout(r,ms));
(async()=>{
  for(let i=0;i<50;i++){sources[0].on.news();} await rest(900);
  const burst=[fetches,puts];
  body='b'; sources[0].on.news(); await rest(800); const second=[fetches,puts];
  document.hidden=true; sources[0].on.news(); await rest(800); const hid=fetches;
  document.hidden=false; on.visibilitychange(); await rest(800); const back=fetches;
  sources[0].onerror(); const said=lost.hidden; sources[0].onopen();
  code=401; sources[0].on.news(); await rest(800);
  console.log(JSON.stringify({burst,second,hid,back,said,after:lost.hidden,reloads}));
  process.exit(0);
})();
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_script_asks_seldom_during_a_flood_and_not_at_all_while_hidden():
    file = Path(dashboard.__file__).parent / "static" / "js" / "tripwire.js"
    p = subprocess.run(["node", "-e", SCRIPT, str(file)], capture_output=True, text=True,
                       timeout=300)
    assert p.returncode == 0, p.stderr
    said = json.loads(p.stdout)
    assert said["burst"] == [2, 1]                      # fifty news, two questions, one new page
    assert said["second"] == [3, 2] and said["hid"] == 3 and said["back"] == 4
    assert said["said"] is False and said["after"] is True and said["reloads"] == 1


def test_the_live_file_of_another_user_is_not_believed(web, monkeypatch):
    shown.running(web.config, shown.case(asked=254))
    monkeypatch.setattr(files, "ours", lambda path, config: False)
    assert view.live(web.config).state == "stopped"
    assert shelf.live_dir(web.config).name == "live"
