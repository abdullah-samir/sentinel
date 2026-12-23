"""Web-terminal tests: gating (off by default, auth, read-only) + a functional
PTY round-trip. No network; the shell runs locally as the test user.

The last section pins how the terminal behaves today, down to what an open shell
survives. Changes to that are the owner's decision and have not been made yet."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import threading
import time

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from core.config import Config
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig

PW = "hunter2-correct-horse"
SECRET = "fixed-test-secret-0123456789abcdef"


def make_env(tmp_path, shell_enabled=False, readonly=False):
    cfg = Config(root=tmp_path)
    cfg.esp_bridge_enabled = False        # its default would open the real serial port
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    wf = tmp_path / "workflows"
    wf.mkdir(parents=True, exist_ok=True)
    (wf / "workflows.yaml").write_text("quick_recon: { steps: [red.recon_nmap] }\n",
                                       encoding="utf-8")
    dc = DashConfig(user="admin", password_hash=hash_password(PW), secret=SECRET,
                    readonly=readonly, path=tmp_path / "data" / "dashboard.json",
                    shell_enabled=shell_enabled)
    return cfg, dc, create_app(cfg, dc)


def login(client):
    r = client.get("/login")
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', r.text).group(1)
    client.post("/login", data={"username": "admin", "password": PW, "csrf": csrf},
                follow_redirects=False)


TERM_PW = "term-pass-9999"


def _csrf(client, path="/terminal"):
    r = client.get(path)
    return re.search(r'name="csrf" value="([0-9a-f]+)"', r.text).group(1)


def unlock_terminal(client, pw=TERM_PW):
    """First-use setup: set the terminal password, which also unlocks (sets the
    short-lived terminal cookie that the TestClient then carries)."""
    csrf = _csrf(client, "/terminal")
    client.post("/terminal/unlock", data={"new": pw, "confirm": pw, "csrf": csrf},
                follow_redirects=False)


# --- gating ---------------------------------------------------------------
def test_terminal_requires_auth(tmp_path):
    _, _, app = make_env(tmp_path, shell_enabled=True)
    r = TestClient(app).get("/terminal", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_terminal_disabled_by_default(tmp_path):
    _, _, app = make_env(tmp_path)                 # shell_enabled defaults False
    client = TestClient(app)
    login(client)
    r = client.get("/terminal")
    assert r.status_code == 200
    assert "disabled" in r.text.lower()
    # nav link hidden when disabled
    assert 'href="/terminal"' not in r.text


def test_terminal_ws_rejected_when_disabled(tmp_path):
    _, _, app = make_env(tmp_path, shell_enabled=False)
    client = TestClient(app)
    login(client)
    with pytest.raises(Exception):                 # handshake refused (close 1008)
        with client.websocket_connect("/ws/terminal"):
            pass


def test_terminal_ws_rejected_without_auth(tmp_path):
    _, _, app = make_env(tmp_path, shell_enabled=True)
    client = TestClient(app)                        # no login
    with pytest.raises(Exception):
        with client.websocket_connect("/ws/terminal"):
            pass


def test_terminal_disabled_in_readonly(tmp_path):
    _, _, app = make_env(tmp_path, shell_enabled=True, readonly=True)
    client = TestClient(app)
    login(client)
    r = client.get("/terminal")
    assert r.status_code == 200 and "read-only" in r.text.lower()
    with pytest.raises(Exception):
        with client.websocket_connect("/ws/terminal"):
            pass


def test_terminal_enabled_prompts_to_set_password(tmp_path):
    # Enabled + logged in, but no terminal password yet -> setup prompt, not xterm.
    _, _, app = make_env(tmp_path, shell_enabled=True)
    client = TestClient(app)
    login(client)
    r = client.get("/terminal")
    assert r.status_code == 200
    assert "/static/vendor/xterm.js" not in r.text
    assert "set a terminal password" in r.text.lower()
    assert 'href="/terminal"' in r.text            # nav link shown when enabled


def test_terminal_locked_without_unlock(tmp_path):
    # Terminal password already set, but this session has not unlocked -> locked.
    cfg, dc, app = make_env(tmp_path, shell_enabled=True)
    dc.terminal_password_hash = hash_password(TERM_PW)
    client = TestClient(app)
    login(client)
    r = client.get("/terminal")
    assert r.status_code == 200
    assert "/static/vendor/xterm.js" not in r.text
    assert "terminal locked" in r.text.lower()
    # WS refused while locked, even with a valid session
    with pytest.raises(Exception):
        with client.websocket_connect("/ws/terminal"):
            pass


def test_terminal_unlock_wrong_password_rejected(tmp_path):
    cfg, dc, app = make_env(tmp_path, shell_enabled=True)
    dc.terminal_password_hash = hash_password(TERM_PW)
    client = TestClient(app)
    login(client)
    csrf = _csrf(client, "/terminal")
    r = client.post("/terminal/unlock",
                    data={"password": "wrong-password", "csrf": csrf},
                    follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/terminal?e=bad"
    # still locked -> WS refused
    with pytest.raises(Exception):
        with client.websocket_connect("/ws/terminal"):
            pass


def test_terminal_setup_then_open_renders_xterm(tmp_path):
    _, _, app = make_env(tmp_path, shell_enabled=True)
    client = TestClient(app)
    login(client)
    unlock_terminal(client)                        # sets password + unlocks
    r = client.get("/terminal")
    assert r.status_code == 200
    assert "/static/vendor/xterm.js" in r.text
    assert "/terminal/lock" in r.text              # lock button present when open


def test_terminal_open_has_mobile_keybar(tmp_path):
    # The open terminal ships the on-screen control-key bar so a phone keyboard
    # (no Ctrl/Esc/arrows) can still send ^C/^Z/^D, Esc, Tab, arrows, and — via the
    # sticky Ctrl modifier — Ctrl+<any letter>.
    _, _, app = make_env(tmp_path, shell_enabled=True)
    client = TestClient(app)
    login(client)
    unlock_terminal(client)
    body = client.get("/terminal").text
    assert 'id="keybar"' in body
    assert 'id="kb-ctrl"' in body          # sticky Ctrl modifier
    assert 'data-k="C"' in body and 'data-k="esc"' in body   # quick keys
    assert "toCtrl" in body                # control-char mapping present


def test_terminal_lock_relocks(tmp_path):
    _, _, app = make_env(tmp_path, shell_enabled=True)
    client = TestClient(app)
    login(client)
    unlock_terminal(client)
    assert "/static/vendor/xterm.js" in client.get("/terminal").text   # open
    csrf = _csrf(client, "/terminal")
    client.post("/terminal/lock", data={"csrf": csrf}, follow_redirects=False)
    r = client.get("/terminal")
    assert "terminal locked" in r.text.lower()     # back to locked after lock
    with pytest.raises(Exception):
        with client.websocket_connect("/ws/terminal"):
            pass


# --- functional PTY round-trip -------------------------------------------
@pytest.mark.skipif(not os.path.exists("/bin/bash"), reason="no /bin/bash")
def test_terminal_ws_echo_roundtrip(tmp_path):
    _, _, app = make_env(tmp_path, shell_enabled=True)
    client = TestClient(app)
    login(client)
    unlock_terminal(client)                        # unlock before the WS handshake
    marker = "sentinel_marker_abc123"
    with client.websocket_connect("/ws/terminal") as ws:
        ws.send_text(json.dumps({"type": "resize", "cols": 100, "rows": 30}))
        ws.send_text(json.dumps({"type": "input", "data": "echo %s\n" % marker}))
        buf = ""
        deadline = time.time() + 10
        while time.time() < deadline and marker not in buf:
            buf += ws.receive_text()
    assert marker in buf


# --- as it is today: pinned until the owner decides otherwise --------------
needs_bash = pytest.mark.skipif(not os.path.exists("/bin/bash"), reason="no /bin/bash")


def _env(tmp_path, **kw):
    cfg, dc, app = make_env(tmp_path, shell_enabled=True, **kw)
    dc.terminal_password_hash = hash_password(TERM_PW)
    c = TestClient(app)
    login(c)
    return cfg, dc, app, c


def _post(c, path, **data):
    """Where a form leads, with whatever CSRF token this browser has."""
    r = c.post(path, data={"csrf": c.cookies.get("sentinel_csrf"), **data},
               follow_redirects=False)
    return r.headers["location"]


def _refused(c) -> bool:
    try:
        with c.websocket_connect("/ws/terminal"):
            return False
    except WebSocketDisconnect as e:
        return e.code == 1008


def _runs(ws, word) -> bool:
    """The shell behind this socket still executes what is typed. (The quotes: what comes
    back must be the output, not the echo of the typing.)"""
    ws.send_text(json.dumps({"type": "input", "data": f"echo {word[:3]}\'\'{word[3:]}\n"}))
    out = {"text": ""}

    def read():
        try:
            while word not in out["text"]:
                out["text"] += ws.receive_text()
        except WebSocketDisconnect:
            pass
    t = threading.Thread(target=read, daemon=True)
    t.start()
    t.join(10)
    return word in out["text"]


def _new_password(c, dc):
    assert "pwchanged" in _post(c, "/settings/password", current=PW, new="brand-new-pass-1",
                                confirm="brand-new-pass-1")


def _new_terminal_password(c, dc):
    assert "termpwchanged" in _post(c, "/settings/terminal_password", current=TERM_PW,
                                    new="brand-new-pass-1", confirm="brand-new-pass-1")


@needs_bash
@pytest.mark.parametrize("action,opens_again", [
    (lambda c, dc: _post(c, "/terminal/lock"), False),
    (lambda c, dc: _post(c, "/logout"), False),
    (_new_password, False),
    (_new_terminal_password, True),
    (lambda c, dc: _post(c, "/settings/config", readonly="1"), False),
], ids=["lock", "logout", "password", "terminal password", "read-only"])
def test_an_open_shell_lives_as_long_as_its_page(tmp_path, monkeypatch, action, opens_again):
    monkeypatch.delenv("SENTINEL_DASH_READONLY", raising=False)
    _, dc, app, _ = _env(tmp_path)
    with TestClient(app) as c:                           # one event loop for all of it
        login(c)
        assert _post(c, "/terminal/unlock", password=TERM_PW) == "/terminal"
        with c.websocket_connect("/ws/terminal") as ws:
            assert _runs(ws, "before")
            action(c, dc)
            assert _refused(c) is not opens_again        # decides about the next one only
            assert _runs(ws, "after")


@needs_bash
@pytest.mark.parametrize("hours,page", [(0.55, "terminal locked"), (13, "/login")],
                         ids=["unlock expired", "login expired"])
def test_time_does_not_end_an_open_shell(tmp_path, monkeypatch, hours, page):
    _, _, app, _ = _env(tmp_path)
    now = time.time
    with TestClient(app) as c:
        login(c)
        _post(c, "/terminal/unlock", password=TERM_PW)
        with c.websocket_connect("/ws/terminal") as ws:
            assert _runs(ws, "before")
            monkeypatch.setattr(time, "time", lambda: now() + hours * 3600)
            r = c.get("/terminal", follow_redirects=False)
            assert page in (r.headers.get("location") or r.text.lower())
            assert _refused(c) and _runs(ws, "after")    # also after all this idling
            monkeypatch.undo()


def test_an_unlock_outlives_the_login_it_was_made_in(tmp_path):
    cfg, dc, app, c = _env(tmp_path)
    _post(c, "/terminal/unlock", password=TERM_PW)
    _post(c, "/logout")
    assert c.get("/terminal", follow_redirects=False).headers["location"] == "/login"
    login(c)
    assert "xterm.js" in c.get("/terminal").text
    again = TestClient(create_app(cfg, dc), cookies=dict(c.cookies))      # and a restart
    assert "xterm.js" in again.get("/terminal").text


def test_an_unlock_from_before_an_update_is_still_good(tmp_path):
    _, _, _, c = _env(tmp_path)
    for minutes, text in ((29, "xterm.js"), (31, "terminal locked")):
        payload = f"term|admin|{int(time.time()) - minutes * 60}"
        mac = hmac.new(SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
        c.cookies.set("sentinel_term",
                      base64.urlsafe_b64encode(f"{payload}|{mac}".encode()).decode())
        assert text in c.get("/terminal").text.lower()


def test_wrong_terminal_passwords_lock_the_unlock_form_and_nothing_else(tmp_path):
    _, dc, app, c = _env(tmp_path)
    assert [_post(c, "/terminal/unlock", password="nope") for _ in range(5)] == \
        ["/terminal?e=bad"] * 5
    assert _post(c, "/terminal/unlock", password=TERM_PW) == "/terminal?e=locked"
    login(TestClient(app))                               # signing in is not affected ...
    new = {"new": "another-pass-1", "confirm": "another-pass-1"}
    for i in range(12):                                  # ... and Settings does not count
        assert "badtermcurrent" in _post(c, "/settings/terminal_password",
                                         current=f"guess-{i}", **new)
    assert "termpwchanged" in _post(c, "/settings/terminal_password", current=TERM_PW, **new)
    assert _post(c, "/terminal/unlock", password="another-pass-1") == "/terminal?e=locked"
    limiter, now = app.state.limiter, time.time
    limiter._clock = lambda: now() + 15 * 60 + 1
    assert _post(c, "/terminal/unlock", password="another-pass-1") == "/terminal"


def test_failed_sign_ins_do_not_lock_the_terminal(tmp_path):
    _, _, app, c = _env(tmp_path)
    stranger = TestClient(app)
    csrf = _csrf(stranger, "/login")
    for _ in range(6):
        r = stranger.post("/login", data={"username": "admin", "password": "x", "csrf": csrf})
    assert "Too many failed attempts" in r.text
    assert _post(c, "/terminal/unlock", password=TERM_PW) == "/terminal"


def test_the_settings_form_checks_the_current_terminal_password_first(tmp_path):
    _, _, _, c = _env(tmp_path)
    go = lambda **d: _post(c, "/settings/terminal_password", **d)  # noqa: E731
    assert "badtermcurrent" in go(current="nope", new="", confirm="")
    assert "termtooshort" in go(current=TERM_PW, new="", confirm="")
    assert "termmismatch" in go(current=TERM_PW, new="long-enough-1", confirm="other")
    page = c.get("/settings?msg=termpwchanged").text
    assert '<div class="banner ">Terminal password set.</div>' in page


def test_the_unlock_cookie_is_the_same_on_every_path(tmp_path):
    _, _, app, _ = _env(tmp_path)
    for base in ("http://testserver", "https://testserver"):
        c = TestClient(app, base_url=base)
        login(c)
        r = c.post("/terminal/unlock", data={"csrf": c.cookies.get("sentinel_csrf"),
                                             "password": TERM_PW}, follow_redirects=False)
        attributes = r.headers["set-cookie"].split("; ")[1:]
        assert attributes == ["HttpOnly", "Max-Age=1800", "Path=/", "SameSite=strict"]
