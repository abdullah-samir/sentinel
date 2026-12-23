# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Dashboard fixes of Scan Engine v5: one guarded way to check the dashboard password,
sessions that really end, deletes that take exactly one run's files, a Stop that is
acknowledged at once, blank targets that resolve, a live stream that sends increments,
a service that can be stopped, and schedules that say what they missed.

The web terminal is not part of it: it behaves as it always did (test_terminal.py)."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import html
import json
import logging
import os
import random
import re
import shutil
import socket
import subprocess
import threading
import time
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import core.orchestrator as orch
import dashboard.app as app_mod
import dashboard.auth as auth_mod
from core import notify, readiness, scope as scope_mod
from core.config import Config
from core.schema import RunResult, utcnow_iso
from core.store import Store
from dashboard import cli as dcli
from dashboard import discovery as discovery_mod
from dashboard import launcher, manage
from dashboard.app import create_app
from dashboard.auth import (AccountThrottle, PasswordGuard, RateLimiter, SessionRegistry,
                            TrustedProxyMiddleware, client_bucket, hash_password,
                            make_session, open_session)
from dashboard.config import DashConfig
from dashboard.live import LiveRun, dur_text, run_facts
from dashboard.schedule import Scheduler, describe_when
from dashboard.state import RunState
from reporting import report_engine, risk

PW = "correct-horse-battery-staple"
PW_HASH = hash_password(PW)     # costs ~80 ms on a Pi and never changes: do it once
SECRET = "fixed-test-secret-0123456789abcdef"
REPO = Path(__file__).resolve().parents[2]


def make_env(tmp_path, *, readonly=False, direct_ports=()):
    cfg = Config(root=tmp_path)
    cfg.esp_bridge_enabled = False        # its default would open the real serial port
    for d in (cfg.results_dir, cfg.reports_dir, cfg.captures_dir, tmp_path / "workflows"):
        Path(d).mkdir(parents=True, exist_ok=True)
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "quick_recon: { profile: quick, steps: [red.recon_nmap] }\n"
        "deep_recon: { profile: max, steps: [red.recon_nmap] }\n"
        "wifi_scan: { steps: [red.wifi_scan] }\n", encoding="utf-8")
    dc = DashConfig(user="admin", password_hash=PW_HASH, secret=SECRET, readonly=readonly,
                    path=tmp_path / "data" / "dashboard.json")
    return cfg, dc, create_app(cfg, dc, direct_ports=direct_ports)


def csrf_of(c):
    return re.search(r'name="csrf" value="([0-9a-f]+)"', c.get("/login").text).group(1)


def attempt(c, csrf, pw, headers=None, user="admin"):
    return c.post("/login", data={"username": user, "password": pw, "csrf": csrf},
                  headers=headers or {}, follow_redirects=False)


def login(app, **kw):
    c = TestClient(app, **kw)
    csrf = csrf_of(c)
    assert attempt(c, csrf, PW).status_code == 303
    # the token is kept in a cookie, so it stays the same for this client
    return c, csrf


def seed_run(cfg, run_id, started="2026-01-01T00:00:00Z", stats=None, **extra):
    run = {"schema_version": 1, "run_id": run_id, "workflow": "quick_recon",
           "target": "10.0.0.0/24", "started_at": started, "finished_at": started,
           "findings": [], "assets": [],
           "stats": {"hosts_up": 1, "findings_total": 0, "findings_by_severity": {},
                     **(stats or {})}, **extra}
    (cfg.results_dir / f"{run_id}.json").write_text(json.dumps(run), encoding="utf-8")


def test_a_run_without_a_real_start_time_is_not_the_latest(tmp_path):
    from dashboard.manage import RunSummaries
    cfg = Config(root=tmp_path)
    cfg.results_dir.mkdir(parents=True)
    seed_run(cfg, "b", "2026-01-02T10:00:00+02:00")
    seed_run(cfg, "a", "2026-01-02T09:00:00Z")
    seed_run(cfg, "z", "yesterday")
    rows = RunSummaries(lambda run: {k: run[k] for k in ("run_id", "started_at")}).rows(cfg)
    assert [r["run_id"] for r in rows] == ["a", "b", "z"]


# --------------------------------------------------------------------------- #
# who is asking
# --------------------------------------------------------------------------- #
def _through_proxy(peer, port=8000, headers=(), direct_ports=(), kind="http"):
    seen = {}

    async def app(scope, receive, send):
        seen.update(client=scope["client"], scheme=scope["scheme"])

    scope = {"type": kind, "client": peer, "server": ("127.0.0.1", port),
             "scheme": "ws" if kind == "websocket" else "http",
             "headers": [(k.encode(), v.encode()) for k, v in headers]}
    asyncio.run(TrustedProxyMiddleware(app, direct_ports)(scope, None, None))
    return seen


def test_forwarded_header_is_believed_from_loopback_and_only_its_last_entry():
    # The tunnel APPENDS what it saw; everything in front of that came from the visitor.
    seen = _through_proxy(("127.0.0.1", 4000), headers=[
        ("x-forwarded-for", "203.0.113.9, 198.51.100.7"), ("x-forwarded-proto", "https")])
    assert seen["client"][0] == "198.51.100.7" and seen["scheme"] == "https"
    ws = _through_proxy(("127.0.0.1", 4000), kind="websocket",
                        headers=[("x-forwarded-proto", "https")])
    assert ws["scheme"] == "wss"


@pytest.mark.parametrize("peer,port,direct", [
    (("10.0.0.7", 4000), 8000, ()),              # not a proxy of ours at all
    (("127.0.0.1", 4000), 8001, (8001,)),        # the hotspot's header-less forwarder
])
def test_forwarded_header_is_ignored_where_no_proxy_sits(peer, port, direct):
    seen = _through_proxy(peer, port, [("x-forwarded-for", "203.0.113.9"),
                                       ("x-forwarded-proto", "https")], direct)
    assert seen["client"] == peer and seen["scheme"] == "http"


def test_garbage_forwarded_header_keeps_the_socket_address():
    seen = _through_proxy(("127.0.0.1", 4000), headers=[
        ("x-forwarded-for", "10.0.0.9, not\nan-ip"), ("x-forwarded-proto", "gopher")])
    assert seen["client"][0] == "127.0.0.1" and seen["scheme"] == "http"


def test_ipv6_is_counted_per_subscriber_not_per_address():
    assert client_bucket("2001:db8:1:2::a") == client_bucket("2001:db8:1:2:ffff::b")
    assert client_bucket("2001:db8:1:2::a") != client_bucket("2001:db8:1:3::a")
    assert client_bucket("::ffff:10.0.0.9") == "10.0.0.9"


# --------------------------------------------------------------------------- #
# guessing a password
# --------------------------------------------------------------------------- #
def test_one_visitors_lockout_does_not_touch_another(tmp_path):
    # Both arrive over the tunnel, i.e. from 127.0.0.1.
    _, _, app = make_env(tmp_path)
    c = TestClient(app, client=("127.0.0.1", 4000))
    csrf = csrf_of(c)
    for _ in range(5):
        attempt(c, csrf, "nope", {"x-forwarded-for": "203.0.113.9"})
    r = attempt(c, csrf, PW, {"x-forwarded-for": "203.0.113.9"})
    assert "Too many failed attempts" in r.text
    assert attempt(c, csrf, PW, {"x-forwarded-for": "198.51.100.7"}).status_code == 303


class _Now:
    def __init__(self, t=10_000.0):
        self.t = t

    def __call__(self):
        return self.t


def test_brake_serves_newcomers_and_spaces_everyone_else():
    now = _Now()
    th = AccountThrottle(free=3, fresh=2, most=6, every=30, window=900, clock=now)
    engaged = [th.record_failure("x", c) for c in ("a", "a", "b")]
    assert engaged == [False, False, True]               # said once, when it starts
    assert th.wait("x", "a") > 0                         # failed twice already
    assert th.wait("x", "b") == 0 == th.wait("x", "new") # b once, new never
    assert th.wait("other lane", "a") == 0
    now.t += 31
    assert th.wait("x", "a") == 0                        # its turn; then it waits again
    assert th.record_failure("x", "a") is False
    assert 0 < th.wait("x", "a") <= 31
    for c in ("c", "d"):                                 # rotating: the newcomers' share
        assert th.wait("x", c) == 0
        th.record_failure("x", c)
    assert th.wait("x", "e") > 0                         # ... is used up at 6 failures
    now.t += 901
    assert th.wait("x", "a") == 0                        # quiet for a window: brake off
    assert [th.record_failure("x", c) for c in "abc"] == [False, False, True]


def _guard(monkeypatch, now, brake=True):
    monkeypatch.setattr(auth_mod, "verify_password", lambda pw, stored: pw == stored)
    return PasswordGuard(RateLimiter(clock=now), AccountThrottle(clock=now) if brake else None,
                         logger=logging.getLogger("test.guard"))


def test_nobody_is_refused_who_would_have_been_let_in_before(monkeypatch):
    # Without the second port. Random sign-ins from a few addresses, some from browsers
    # that are recognised, next to the lockout as it always was: per address, no more.
    now, rng = _Now(), random.Random(5)
    guard, before = _guard(monkeypatch, now, brake=False), RateLimiter(clock=now)
    spared = refused = 0
    for _ in range(5000):
        now.t += rng.choice((1, 5, 40, 200))
        who = {"client": f"203.0.113.{rng.randrange(4)}",
               "device": rng.choice(("", "", "mine", "yours")), "lane": "tunnel"}
        right = rng.random() < 0.15
        was_locked, locked = before.blocked(who["client"]), guard.wait(**who) > 0
        assert was_locked or not locked
        refused += locked
        spared += was_locked and not locked
        if not was_locked:
            before.reset(who["client"]) if right else before.record_failure(who["client"])
        if not locked:
            assert guard.check("right" if right else "wrong", "right", **who) is right
    assert refused > 100 and spared > 100                # both rules were at work


def test_a_recognised_browser_gets_a_few_tries_of_its_own_not_endless_ones(monkeypatch):
    now = _Now()
    guard = _guard(monkeypatch, now, brake=False)
    tries = 0
    while not guard.wait("127.0.0.1", device="mine"):
        tries += 1
        guard.check("wrong", "right", client="127.0.0.1", device="mine")
    assert tries == 10                                   # the address's five, then its own
    assert guard.wait("127.0.0.1", device="yours") == 0 < guard.wait("127.0.0.1")
    now.t += 15 * 60 + 1
    assert guard.wait("127.0.0.1", device="mine") == 0


def test_a_steady_attack_does_not_keep_the_owner_out(monkeypatch):
    # 12 addresses, a guess every 3 s for 50 minutes: each one respects the per-address
    # lockout. The owner signs in from places never seen before.
    now = _Now()
    guard = _guard(monkeypatch, now)
    guesses, refused_owner = 0, 0
    for i in range(1000):
        now.t += 3
        thief = f"203.0.113.{i % 12}"
        if not guard.wait(thief, lane="tunnel"):
            guesses += 1
            guard.check("wrong", "right", client=thief, lane="tunnel")
        if i % 20 == 10:
            me = f"198.51.100.{i // 20}"
            if guard.wait(me, lane="tunnel"):
                refused_owner += 1
            else:
                assert guard.check("right", "right", client=me, lane="tunnel")
    assert refused_owner == 0
    assert guesses < 230                                 # of 1000: the brake does brake


def test_rotating_addresses_does_not_buy_unlimited_guesses(monkeypatch, caplog):
    now = _Now()
    guard = _guard(monkeypatch, now)
    guesses = 0
    for i in range(900):                                 # a new address every second
        now.t += 1
        thief = f"10.{i // 250}.{i % 250}.9"
        if not guard.wait(thief, lane="tunnel"):
            guesses += 1
            guard.check("wrong", "right", client=thief, lane="tunnel")
    assert guesses <= 100 + 900 // 30 + 1
    assert sum("AUTH brake on" in r.getMessage() for r in caplog.records) == 1
    # Somebody new on that side has to wait now. Nobody else is affected: not the local
    # side, not a browser that has signed in before.
    assert guard.wait("198.51.100.7", lane="tunnel") > 0
    assert guard.wait("127.0.0.1", lane="local") == 0
    assert guard.wait("198.51.100.7", device="abc", lane="tunnel") == 0


def test_one_ipv6_customer_is_one_newcomer(monkeypatch):
    now = _Now()
    guard = _guard(monkeypatch, now)
    for i in range(40):                                  # one /48, a new /64 every time
        now.t += 1
        thief = client_bucket(f"2001:db8:1:{i:x}::1")
        if not guard.wait(thief, lane="tunnel"):
            guard.check("wrong", "right", client=thief, lane="tunnel")
    assert guard.wait(client_bucket("2001:db8:1:ff::1"), lane="tunnel") > 0
    assert guard.wait(client_bucket("2001:db8:2:1::1"), lane="tunnel") == 0


def test_wrong_passwords_from_anywhere_never_lock_the_owner_elsewhere(tmp_path, monkeypatch):
    # One port for everything, the default. Many addresses can be a real attack through the
    # tunnel or one hotspot visitor inventing them; either way only they are locked.
    monkeypatch.setattr(auth_mod, "verify_password", lambda pw, stored: pw == PW)
    _, _, app = make_env(tmp_path)
    csrf = csrf_of(TestClient(app))

    def sign_in(pw, address=None):                       # each time a browser never seen here
        c = TestClient(app, client=("127.0.0.1", 4000), cookies={"sentinel_csrf": csrf})
        r = attempt(c, csrf, pw, {"x-forwarded-for": address} if address else None)
        return "locked" if "Too many" in r.text else r.status_code == 303

    for i in range(300):
        sign_in("nope", f"203.0.{i % 150}.9")
    for _ in range(4):                                   # and a few slips of one's own
        sign_in("typo", "198.51.100.7")
    assert sign_in(PW, "198.51.100.7") is True           # over the tunnel
    assert sign_in(PW) is True                           # on the hotspot: no header
    for _ in range(5):
        sign_in("nope", "2001:db8:1:2::a")
    assert sign_in(PW, "2001:db8:1:2::a") == "locked"
    assert sign_in(PW, "2001:db8:1:2::b") is True        # its neighbour is somebody else


def test_a_known_browser_gets_in_although_others_locked_the_shared_address(tmp_path):
    _, _, app = make_env(tmp_path)                       # the hotspot: everyone is 127.0.0.1
    phone, csrf = login(app, client=("127.0.0.1", 4000))
    phone.post("/logout", data={"csrf": csrf})
    stranger = TestClient(app, client=("127.0.0.1", 4001))
    theirs = csrf_of(stranger)
    for _ in range(5):
        attempt(stranger, theirs, "nope")
    assert "Too many failed attempts" in attempt(stranger, theirs, PW).text
    assert attempt(phone, csrf_of(phone), PW).status_code == 303
    assert "Too many failed attempts" in attempt(stranger, theirs, PW).text   # still theirs


def _exhaust(app, lane):
    """Leave one side of the dashboard as a rotating attack would."""
    th = app.state.guard.throttle
    for i in range(th.most):
        th.record_failure(lane, f"203.0.113.{i}")


def test_an_attack_through_the_tunnel_leaves_the_local_side_alone(tmp_path):
    _, _, app = make_env(tmp_path, direct_ports=(8001,))
    c = TestClient(app, client=("127.0.0.1", 4000))
    csrf = csrf_of(c)
    _exhaust(app, "tunnel")
    r = attempt(c, csrf, PW, {"x-forwarded-for": "198.51.100.7"})
    assert "Too many failed attempts" in r.text
    assert attempt(c, csrf, PW).status_code == 303       # the hotspot adds no header


@pytest.mark.parametrize("change", ["nothing", "in settings", "on the command line"])
def test_a_known_browser_gets_in_during_an_attack(tmp_path, change):
    # ... also when the password was changed elsewhere since: that is exactly when it has
    # to sign in again.
    cfg, dc, app = make_env(tmp_path, direct_ports=(8001,))
    phone, csrf = login(app)
    pw = PW
    if change == "in settings":
        other, other_csrf = login(app)
        pw = "brand-new-pass-1"
        _change(other, other_csrf, "/settings/password", current=PW, new=pw, confirm=pw)
    elif change == "on the command line":
        pw = "brand-new-pass-1"
        dc.password_hash = hash_password(pw)
        app = create_app(cfg, dc, direct_ports=(8001,))  # takes effect with a restart
        phone = TestClient(app, cookies=dict(phone.cookies))
    else:
        phone.post("/logout", data={"csrf": csrf})
    assert not _signed_in(phone)
    _exhaust(app, "local")
    stranger = TestClient(app)
    assert "Too many failed attempts" in attempt(stranger, csrf_of(stranger), pw).text
    assert attempt(phone, csrf_of(phone), pw).status_code == 303


def _change(c, csrf, path, **data):
    r = c.post(path, data={"csrf": csrf, **data}, follow_redirects=False)
    return r.headers["location"]


def test_login_password_cannot_be_guessed_through_settings(tmp_path):
    _, dc, app = make_env(tmp_path)
    c, csrf = login(app)
    new = {"new": "another-pass-1", "confirm": "another-pass-1"}
    for _ in range(5):
        assert "badcurrent" in _change(c, csrf, "/settings/password", current="nope", **new)
    assert "pwlocked" in _change(c, csrf, "/settings/password", current=PW, **new)
    assert dc.password_hash == PW_HASH
    assert "Too many wrong passwords" in c.get("/settings?msg=pwlocked").text
    # the count belongs to the login, wherever its cookie is used from ...
    copy = TestClient(app, cookies=dict(c.cookies), client=("203.0.113.9", 1))
    assert "pwlocked" in _change(copy, csrf, "/settings/password", current=PW, **new)
    # ... so it locks no sign-in, and a fresh login starts afresh
    again, csrf = login(app)
    assert "pwchanged" in _change(again, csrf, "/settings/password", current=PW, **new)


def test_a_locked_address_does_not_stop_the_owner_from_changing_the_password(tmp_path):
    _, dc, app = make_env(tmp_path)
    c, csrf = login(app)
    c.cookies.delete("sentinel_device")                  # signed in before the update
    for _ in range(5):
        attempt(TestClient(app, cookies=dict(sentinel_csrf=csrf)), csrf, "nope")
    assert "pwchanged" in _change(c, csrf, "/settings/password", current=PW,
                                  new="another-pass-1", confirm="another-pass-1")


def test_a_request_that_changes_nothing_does_not_confirm_a_guess(tmp_path):
    _, _, app = make_env(tmp_path)
    c, csrf = login(app)
    hit = _change(c, csrf, "/settings/password", current=PW, new="", confirm="")
    miss = _change(c, csrf, "/settings/password", current="wrong", new="", confirm="")
    assert hit == miss


def test_password_checks_are_logged_without_what_was_typed(tmp_path, caplog):
    _, _, app = make_env(tmp_path)
    caplog.set_level(logging.INFO)
    c = TestClient(app, client=("127.0.0.1", 4000))
    csrf = csrf_of(c)
    xff = {"x-forwarded-for": "203.0.113.9"}
    attempt(c, csrf, "Typed-Wrong-1", xff)
    attempt(c, csrf, "Typed-Wrong-2", xff, user="Typed-Into-Username")
    attempt(c, csrf, PW, xff)
    _change(c, csrf, "/settings/password", current="Typed-Wrong-3", new="x" * 9,
            confirm="x" * 9)
    text = "\n".join(r.getMessage() for r in caplog.records)
    assert text.count("AUTH FAILED") == 3 and text.count("AUTH ok") == 1
    assert "sign-in from 203.0.113.9" in text and "settings from 127.0.0.1" in text
    assert "Typed" not in text and PW not in text


# --------------------------------------------------------------------------- #
# sessions really end
# --------------------------------------------------------------------------- #
def _with_cookie(app, name, value, **more):
    c = TestClient(app)
    c.cookies.set(name, value)
    for k, v in more.items():
        c.cookies.set(k, v)
    return c


def _signed_in(c) -> bool:
    return c.get("/api/status").status_code == 200


def test_logout_ends_a_copied_session_even_after_a_restart(tmp_path):
    cfg, dc, app = make_env(tmp_path)
    c, csrf = login(app)
    other, _ = login(app)
    copied = c.cookies.get("sentinel_session")
    assert _signed_in(_with_cookie(app, "sentinel_session", copied))
    c.post("/logout", data={"csrf": csrf})
    assert not _signed_in(_with_cookie(app, "sentinel_session", copied))
    assert _signed_in(other)                             # only that login
    app2 = create_app(cfg, dc)
    assert not _signed_in(_with_cookie(app2, "sentinel_session", copied))
    stored = tmp_path / "data" / "dashboard_sessions.json"
    assert stored.stat().st_mode & 0o077 == 0
    assert copied not in stored.read_text()


def test_a_respelled_cookie_is_the_same_session():
    # base64 decoding ignores stray characters, so one token has many spellings.
    tok = make_session("admin", SECRET)
    odd = tok[:10] + "\n" + tok[10:]
    assert base64.urlsafe_b64decode(odd) == base64.urlsafe_b64decode(tok)
    assert open_session(odd, SECRET).sid == open_session(tok, SECRET).sid
    # and two logins in the same second are two sessions
    assert open_session(make_session("admin", SECRET), SECRET).sid \
        != open_session(tok, SECRET).sid


def test_revocations_are_forgotten_once_the_token_has_expired(tmp_path):
    now = {"t": 1000.0}
    reg = SessionRegistry(tmp_path / "s.json", clock=lambda: now["t"])
    reg.revoke("a", ttl=100)
    now["t"] = 1050
    assert reg.is_revoked("a")
    now["t"] = 1200
    reg.revoke("b", ttl=100)
    assert json.loads((tmp_path / "s.json").read_text())["revoked"].keys() == {"b"}
    for odd in ("x", {}, {"until": "x"}, 5):              # must not cost the list above
        (tmp_path / "s.json").write_text(json.dumps({"revoked": {"b": 1300}, "old_cookies": odd}))
        assert SessionRegistry(tmp_path / "s.json", clock=lambda: 1200).is_revoked("b")
    (tmp_path / "s.json").write_text("{broken")
    assert SessionRegistry(tmp_path / "s.json").is_revoked("b") is False   # no crash


def test_password_change_ends_sessions_even_with_a_pinned_secret(tmp_path):
    # SENTINEL_DASH_SECRET puts the old secret back at every start, so rotating it is
    # not enough: the key is bound to the password too.
    cfg, dc, app = make_env(tmp_path)
    c, csrf = login(app)
    stolen = login(app)[0].cookies.get("sentinel_session")
    _change(c, csrf, "/settings/password", current=PW, new="brand-new-pass-1",
            confirm="brand-new-pass-1")
    assert _signed_in(c) and not _signed_in(_with_cookie(app, "sentinel_session", stolen))
    dc.secret = SECRET
    assert not _signed_in(_with_cookie(create_app(cfg, dc), "sentinel_session", stolen))


def _old_cookie(who="admin", age=0, secret=SECRET):
    """A cookie as the version before this one signed it."""
    payload = f"{who}|{int(time.time()) - age}"
    mac = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return base64.urlsafe_b64encode(f"{payload}|{mac}".encode()).decode()


def test_an_update_signs_nobody_out(tmp_path):
    cfg, dc, app = make_env(tmp_path)
    old = _old_cookie(age=3600)
    c = _with_cookie(app, "sentinel_session", old)
    assert _signed_in(c)
    assert _signed_in(_with_cookie(create_app(cfg, dc), "sentinel_session", old))  # restart
    # it ends like any other: by itself ...
    assert not _signed_in(_with_cookie(app, "sentinel_session", _old_cookie(age=12 * 3600 + 5)))
    # ... and by signing out, also a copy of it, also after a restart
    c.post("/logout", data={"csrf": csrf_of(c)})
    for a in (app, create_app(cfg, dc)):
        assert not _signed_in(_with_cookie(a, "sentinel_session", old))


@pytest.mark.parametrize("how", ["in settings", "on the command line"])
def test_an_old_cookie_does_not_outlive_the_password(tmp_path, how):
    # The secret may be pinned in the environment, so a restart brings the old one back.
    cfg, dc, app = make_env(tmp_path)
    old = _old_cookie()
    if how == "in settings":
        c = _with_cookie(app, "sentinel_session", old)
        assert "pwchanged" in _change(c, csrf_of(c), "/settings/password", current=PW,
                                      new="brand-new-pass-1", confirm="brand-new-pass-1")
        assert _signed_in(c)                             # this browser got a new one
        assert not _signed_in(_with_cookie(app, "sentinel_session", old))
        dc.secret = SECRET
    else:
        dc.password_hash = hash_password("brand-new-pass-1")
    assert not _signed_in(_with_cookie(create_app(cfg, dc), "sentinel_session", old))


def test_old_cookies_are_accepted_once_not_for_ever(tmp_path):
    cfg, dc, app = make_env(tmp_path)
    assert _signed_in(_with_cookie(app, "sentinel_session", _old_cookie()))
    # 12 hours after the first start none can be left: whoever shows up with one made it
    app.state.sessions._clock = lambda: time.time() + 12 * 3600 + 1
    assert not _signed_in(_with_cookie(app, "sentinel_session", _old_cookie()))
    stored = tmp_path / "data" / "dashboard_sessions.json"
    data = json.loads(stored.read_text())
    data["old_cookies"]["until"] = time.time() - 1
    stored.write_text(json.dumps(data))
    assert not _signed_in(_with_cookie(create_app(cfg, dc), "sentinel_session", _old_cookie()))


@pytest.mark.parametrize("cookie", [
    _old_cookie("eve"),                                  # not the dashboard's user
    _old_cookie("term|admin"),                           # the terminal unlock, same secret
    _old_cookie(secret="something else"), "x", ""])
def test_nothing_else_passes_for_an_old_cookie(tmp_path, cookie):
    _, _, app = make_env(tmp_path)
    assert not _signed_in(_with_cookie(app, "sentinel_session", cookie))


def test_cookies_are_secure_over_the_tunnel_and_usable_on_the_hotspot(tmp_path):
    _, _, app = make_env(tmp_path)
    c = TestClient(app, client=("127.0.0.1", 4000))
    csrf = csrf_of(c)
    over_tls = attempt(c, csrf, PW, {"x-forwarded-for": "203.0.113.9",
                                     "x-forwarded-proto": "https"})
    plain = attempt(TestClient(app, cookies=dict(c.cookies)), csrf, PW)
    tls = [h for h in over_tls.headers.get_list("set-cookie") if "sentinel_session" in h]
    http = [h for h in plain.headers.get_list("set-cookie") if "sentinel_session" in h]
    assert "Secure" in tls[0] and "HttpOnly" in tls[0]
    assert http and "Secure" not in http[0]


# --------------------------------------------------------------------------- #
# deleting runs
# --------------------------------------------------------------------------- #
_SIDE = (".html", ".md", ".pdf", ".launch.json", ".meta.json", ".console.txt",
         ".resources.json")


def _run_with_files(cfg, run_id):
    seed_run(cfg, run_id)
    for suffix in _SIDE:
        (cfg.reports_dir / f"{run_id}{suffix}").write_text("{}", encoding="utf-8")
    (cfg.captures_dir / f"{run_id}.pcap").write_bytes(b"\xd4\xc3\xb2\xa1")
    return ([cfg.results_dir / f"{run_id}.json", cfg.captures_dir / f"{run_id}.pcap"]
            + [cfg.reports_dir / f"{run_id}{s}" for s in _SIDE])


def test_delete_takes_all_of_one_run_and_nothing_else(tmp_path):
    cfg, _, app = make_env(tmp_path)
    mine, neighbour = _run_with_files(cfg, "run-1"), _run_with_files(cfg, "run-10")
    index = cfg.reports_dir / "index.html"
    index.write_text("all reports", encoding="utf-8")
    c, csrf = login(app)
    r = c.post("/run/run-1/delete", data={"csrf": csrf}, follow_redirects=False)
    assert "deleted=1" in r.headers["location"]
    assert [p for p in mine if p.exists()] == []
    assert all(p.exists() for p in neighbour) and index.exists()
    assert c.get("/run/run-1/capture").status_code == 404


@pytest.mark.parametrize("bad", ["index", "INDEX", "latest", "..", "a/../b", "/etc/passwd",
                                 "run-1\n", "run 1", "", "x" * 300])
def test_reserved_and_crafted_ids_are_not_runs(tmp_path, bad):
    cfg, _, _ = make_env(tmp_path)
    (cfg.reports_dir / "index.html").write_text("all reports", encoding="utf-8")
    assert not manage.valid_run_id(bad)
    assert manage.run_files(cfg, bad) == []
    with pytest.raises(ValueError):
        manage.delete_run(cfg, bad)
    with pytest.raises(ValueError):
        manage.save_meta(cfg, bad, name="x")
    assert (cfg.reports_dir / "index.html").exists()


def test_index_cannot_be_deleted_over_http(tmp_path):
    cfg, _, app = make_env(tmp_path)
    (cfg.reports_dir / "index.html").write_text("all reports", encoding="utf-8")
    c, csrf = login(app)
    assert c.post("/run/index/delete", data={"csrf": csrf},
                  follow_redirects=False).status_code == 400
    c.post("/runs/delete", data={"csrf": csrf, "run_ids": "index"})
    assert (cfg.reports_dir / "index.html").exists()


def test_a_capture_that_belongs_to_no_run_is_not_deletable(tmp_path):
    cfg, _, _ = make_env(tmp_path)
    keep = cfg.captures_dir / "lab-sample.pcap"
    keep.write_bytes(b"x")
    assert manage.delete_run(cfg, "lab-sample") is False
    assert keep.exists()


def test_the_running_scan_is_not_deletable(tmp_path):
    cfg, _, app = make_env(tmp_path)
    seed_run(cfg, "run-now")
    seed_run(cfg, "run-old")
    app.state.run_state.try_start("quick_recon", "10.0.0.0/24", "run-now")
    c, csrf = login(app)
    assert c.post("/run/run-now/delete", data={"csrf": csrf},
                  follow_redirects=False).status_code == 409
    r = c.post("/runs/delete", data={"csrf": csrf, "run_ids": "run-now,run-old"},
               follow_redirects=False)
    assert "deleted=1&failed=1" in r.headers["location"]
    assert (cfg.results_dir / "run-now.json").exists()
    assert not (cfg.results_dir / "run-old.json").exists()


class _Forms(HTMLParser):
    """Which form each control ends up in, the way a browser decides it: a <form>
    start tag inside an open form is ignored."""

    def __init__(self):
        super().__init__()
        self.open, self.nested, self.owner = None, 0, {}

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            if self.open is not None:
                self.nested += 1
            else:
                self.open = a.get("action", "")
        elif tag in ("input", "button") and a.get("name"):
            self.owner.setdefault(a["name"], []).append(self.open)

    def handle_endtag(self, tag):
        if tag == "form":
            self.open = None


@pytest.mark.parametrize("path", ["/", "/runs"])
def test_rename_posts_to_rename_for_every_row(tmp_path, path):
    cfg, _, app = make_env(tmp_path)
    for i in (1, 2, 3):
        seed_run(cfg, f"run-{i}", started=f"2026-01-0{i}T00:00:00Z")
    c, csrf = login(app)
    forms = _Forms()
    forms.feed(c.get(path).text)
    assert forms.nested == 0
    assert forms.owner["name"] == [f"/run/run-{i}/rename" for i in (3, 2, 1)]
    assert forms.owner["run_ids"] == ["/runs/delete"]
    c.post("/run/run-3/rename", data={"csrf": csrf, "name": "<b>Lab</b>", "tags": "t"})
    body = c.get(path).text
    assert "&lt;b&gt;Lab&lt;/b&gt;" in body and "<b>Lab</b>" not in body


# --------------------------------------------------------------------------- #
# stop
# --------------------------------------------------------------------------- #
def test_stop_is_acknowledged_everywhere_at_once(tmp_path):
    _, _, app = make_env(tmp_path)
    live = app.state.run_state.try_start("quick_recon", "10.0.0.0/24", "run-s")
    c, csrf = login(app)
    assert c.get("/api/status").json()["active"]["stop_requested"] is False
    r = c.post("/scan/stop", data={"csrf": csrf}, headers={"accept": "application/json"})
    assert r.json()["ok"] is True and r.json()["active"]["stop_requested"] is True
    assert c.get("/api/status").json()["active"]["stop_requested"] is True
    assert live.progress()["stopping"] is True
    assert [e["event"] for e in live.log] == ["run.stopping"]
    c.post("/scan/stop", data={"csrf": csrf})            # pressed again: said once
    assert len(live.log) == 1
    page = c.get("/settings").text
    assert "Stopping" in page and "Scan running" not in page
    assert re.search(r'id="li-stop" hidden', page)


def test_stop_without_javascript_says_what_happened(tmp_path):
    _, _, app = make_env(tmp_path)
    c, csrf = login(app)
    r = c.post("/scan/stop", data={"csrf": csrf, "next": "/runs?sort=date"},
               follow_redirects=False)
    assert r.headers["location"] == "/runs?sort=date&stopped=0"
    assert "nothing to stop" in c.get(r.headers["location"]).text
    app.state.run_state.try_start("quick_recon", "10.0.0.0/24", "run-s")
    assert "Stop requested" in c.post("/scan/stop", data={"csrf": csrf}).text


def test_stop_reaches_the_orchestrators_predicate(tmp_path, monkeypatch):
    _, _, app = make_env(tmp_path)
    started, seen = threading.Event(), {}

    def fake_run(wf, target, should_stop=None, events=None, run_id=None, **k):
        started.set()
        deadline = time.time() + 5
        while not should_stop() and time.time() < deadline:
            time.sleep(0.01)
        seen["stopped"] = should_stop()
        events.publish("run.done", {"run_id": run_id, "status": "stopped",
                                    "status_reason": "stopped by the operator"})

    monkeypatch.setattr(orch, "run_workflow", fake_run)
    sched = app.state.scheduler
    sched.create("quick_recon", "10.0.0.5", {}, "interval", every_hours=1)["next_run"] = time.time()
    sched.tick()
    assert started.wait(5)
    c, csrf = login(app)
    c.post("/scan/stop", data={"csrf": csrf})
    for _ in range(100):
        if not app.state.run_state.is_active():
            break
        time.sleep(0.05)
    assert seen["stopped"] is True
    done = app.state.run_state.live().progress()
    assert done["status"] == "stopped" and done["reason"] == "stopped by the operator"


def test_live_page_has_its_own_stop_and_no_floating_indicator(tmp_path):
    _, _, app = make_env(tmp_path)
    app.state.run_state.try_start("quick_recon", "10.0.0.0/24", "run-s")
    c, _ = login(app)
    page = c.get("/run/run-s/live").text
    assert 'id="stopform"' in page
    assert re.search(r'id="live-indicator"[^>]*\bhidden\b[^>]*\bdata-hide\b', page, re.S)
    assert '<body class="has-live">' not in page
    assert '<body class="has-live">' in c.get("/settings").text


# --------------------------------------------------------------------------- #
# blank target
# --------------------------------------------------------------------------- #
def _capture_runs(monkeypatch):
    calls = []
    monkeypatch.setattr(orch, "run_workflow",
                        lambda wf, target, **k: calls.append((wf, target, k["config"])))
    return calls


def test_blank_target_is_the_local_network_from_the_dashboard(tmp_path, monkeypatch):
    cfg, _, app = make_env(tmp_path)
    calls = _capture_runs(monkeypatch)
    monkeypatch.setattr(discovery_mod, "default_subnet", lambda: "10.0.0.0/24")
    c, csrf = login(app)
    r = c.post("/run/quick_recon", data={"csrf": csrf, "target": " "}, follow_redirects=False)
    assert calls[0][:2] == ("quick_recon", "10.0.0.0/24")
    run_id = r.headers["location"].split("/")[2]
    sidecar = json.loads((cfg.reports_dir / f"{run_id}.launch.json").read_text())
    assert sidecar["target"] == "10.0.0.0/24"            # a re-run repeats the same network
    c.post("/run/wifi_scan", data={"csrf": csrf, "target": ""})
    assert calls[1][:2] == ("wifi_scan", "")             # nothing to resolve for Wi-Fi


def test_blank_target_is_resolved_when_a_schedule_fires(tmp_path, monkeypatch):
    _, _, app = make_env(tmp_path)
    done = threading.Event()
    calls = []

    def fake_run(wf, target, **k):
        calls.append(target)
        done.set()

    monkeypatch.setattr(orch, "run_workflow", fake_run)
    monkeypatch.setattr(discovery_mod, "default_subnet", lambda: "10.0.7.0/24")
    s = app.state.scheduler.create("quick_recon", "", {}, "interval", every_hours=1)
    assert s["target"] == ""                             # follows the appliance around
    s["next_run"] = time.time()
    app.state.scheduler.tick()
    assert done.wait(5) and calls == ["10.0.7.0/24"]


def test_blank_target_without_a_network_is_an_error_not_an_empty_run(tmp_path, monkeypatch):
    _, _, app = make_env(tmp_path)
    calls = _capture_runs(monkeypatch)
    monkeypatch.setattr(discovery_mod, "default_subnet", lambda: "")
    monkeypatch.setattr(scope_mod, "this_network", lambda cfg=None: ["10.0.0.0/8"])  # too wide
    c, csrf = login(app)
    r = c.post("/run/quick_recon", data={"csrf": csrf, "target": ""})
    assert r.status_code == 400 and "10.0.0.0/8 is too large" in r.text and calls == []
    sched = app.state.scheduler
    bad = sched.create("quick_recon", "", {}, "interval", every_hours=1)
    good = sched.create("quick_recon", "10.0.0.5", {}, "interval", every_hours=1)
    bad["next_run"] = good["next_run"] = time.time()
    sched.tick()
    # recorded on the schedule, and not left at the head of the queue for ever
    assert "10.0.0.0/8 is too large" in sched.list()[0]["last_problem"]
    assert sched.queue == [] and good["last_run_id"]
    for _ in range(250):                                 # it runs in a thread: one that asks
        if calls:                                        # after this test starts a real scan
            break
        time.sleep(0.02)
    assert [target for _, target, _ in calls] == ["10.0.0.5/32"]


def _networks(monkeypatch, uplink="10.0.1.0/24", here=("10.0.1.0/24",)):
    monkeypatch.setattr(discovery_mod, "default_subnet", lambda: uplink)
    monkeypatch.setattr(scope_mod, "this_network", lambda cfg=None: list(here))
    monkeypatch.setattr(orch, "_resolve_host", lambda name: ["10.0.1.7"])


@pytest.mark.parametrize("scope,here,want", [
    ("10.0.0.0/16", ["10.0.1.0/24"], "10.0.1.0/24"),     # covers the network we are on
    ("10.0.9.0/24", ["10.0.1.0/24"], "10.0.9.0/24"),     # somewhere else
    ("10.0.1.7", ["10.0.1.0/24"], "10.0.1.7/32"),        # one host of this network
    ("10.0.1.0/25", ["10.0.1.0/24"], "10.0.1.0/25"),     # half of it
    ("printer.lab", ["10.0.1.0/24"], "printer.lab"),
    ("10.0.9.0/24", ["10.0.9.0/24"], "10.0.9.0/24"),     # "This network" with a lab port
    ("10.0.9.0/24, 10.0.5.0/24", ["10.0.9.0/24"], "10.0.9.0/24")])
def test_blank_target_stays_inside_the_scope(tmp_path, monkeypatch, scope, here, want):
    _, _, app = make_env(tmp_path)
    calls = _capture_runs(monkeypatch)
    _networks(monkeypatch, here=here)
    c, csrf = login(app)
    c.post("/run/quick_recon", data={"csrf": csrf, "target": "", "scope": scope})
    sched = app.state.scheduler
    s = sched.create("quick_recon", "", {"scope": scope.split(", ")}, "interval", every_hours=1)
    s["next_run"] = time.time()
    sched.tick()
    for _ in range(100):
        if len(calls) == 2:
            break
        time.sleep(0.02)
    assert [t for _, t, _ in calls] == [want, want] and "last_problem" not in s
    for _, target, config in calls:                      # what the orchestrator will say
        assert orch.launch_scope(target, config.scope).error == ""


@pytest.mark.parametrize("scope,why", [
    ("10.0.8.0/24, 10.0.9.0/24", "names several places (10.0.8.0/24, 10.0.9.0/24)"),
    ("10.8.0.0/16", "too large")])
def test_blank_target_that_the_scope_leaves_open_is_asked_for(tmp_path, monkeypatch, scope, why):
    cfg, _, app = make_env(tmp_path)
    calls = _capture_runs(monkeypatch)
    _networks(monkeypatch)
    c, csrf = login(app)
    r = c.post("/run/quick_recon", data={"csrf": csrf, "target": "", "scope": scope})
    assert r.status_code == 400 and why in r.text
    sched = app.state.scheduler
    s = sched.create("quick_recon", "", {"scope": scope.split(", ")}, "interval", every_hours=1)
    s["next_run"] = time.time()
    sched.tick()
    assert why in s["last_problem"] and s["last_run_id"] == ""
    assert calls == [] and not app.state.run_state.is_active()
    assert list(cfg.reports_dir.iterdir()) == []


def test_blank_target_keeps_to_the_configured_lab(tmp_path, monkeypatch):
    cfg, _, app = make_env(tmp_path)
    calls = _capture_runs(monkeypatch)
    monkeypatch.setattr(discovery_mod, "default_subnet", lambda: "10.0.1.0/24")
    c, csrf = login(app)
    cfg.lab_subnet = "10.0.9.0/24"
    c.post("/run/quick_recon", data={"csrf": csrf, "target": ""})
    cfg.lab_subnet, cfg.scope = "", ["10.0.5.0/24"]      # SENTINEL_SCOPE; field left empty
    monkeypatch.setattr(scope_mod, "this_network", lambda cfg=None: ["10.0.1.0/24"])
    c.post("/run/quick_recon", data={"csrf": csrf, "target": "", "scope": ""})
    assert [t for _, t, _ in calls] == ["10.0.9.0/24", "10.0.5.0/24"]


def test_a_configured_scope_that_cannot_be_read_stops_every_run(tmp_path, monkeypatch):
    # it used to count as "no limits": any target was accepted
    monkeypatch.setenv("SENTINEL_SCOPE", "10.0.1.0/99")
    _, _, app = make_env(tmp_path)
    calls = _capture_runs(monkeypatch)
    _networks(monkeypatch)
    c, csrf = login(app)
    for workflow, target in (("quick_recon", "10.0.1.7"), ("quick_recon", ""), ("wifi_scan", "")):
        r = c.post(f"/run/{workflow}", data={"csrf": csrf, "target": target})
        assert r.status_code == 400 and "SENTINEL_SCOPE is not a list" in r.text
        assert "The scope cannot be read" in r.text
    said = c.post("/api/scan/estimate", data={"csrf": csrf, "workflow": "quick_recon",
                                              "target": "10.0.1.7"}).json()
    assert "SENTINEL_SCOPE" in said["problem"]["text"]
    sched = app.state.scheduler
    s = sched.create("quick_recon", "10.0.1.7", {}, "interval", every_hours=1)
    s["next_run"] = time.time()
    sched.tick()
    assert "SENTINEL_SCOPE" in s["last_problem"] and calls == []
    # what somebody typed on the page for this run limits it
    c.post("/run/quick_recon", data={"csrf": csrf, "target": "10.0.1.7", "scope": "10.0.1.0/24"})
    assert [target for _, target, _ in calls] == ["10.0.1.7/32"]


def test_a_target_outside_the_scope_is_refused_before_anything_starts(tmp_path, monkeypatch):
    cfg, _, app = make_env(tmp_path)
    calls = _capture_runs(monkeypatch)
    c, csrf = login(app)
    form = {"csrf": csrf, "target": "10.0.1.0/24", "scope": "10.0.9.0/24"}
    r = c.post("/run/quick_recon", data=form)
    assert r.status_code == 400 and "outside the declared scope (10.0.9.0/24" in r.text
    r = c.post("/schedule", data={**form, "workflow": "quick_recon", "every_hours": "6"})
    assert r.status_code == 400 and "outside the declared scope" in r.text
    assert calls == [] and app.state.scheduler.list() == []
    assert not app.state.run_state.is_active() and list(cfg.reports_dir.iterdir()) == []


# --------------------------------------------------------------------------- #
# a run that fails before it has a result
# --------------------------------------------------------------------------- #
def test_a_run_that_never_got_a_result_says_why_and_leaves_nothing(tmp_path, monkeypatch):
    cfg, _, app = make_env(tmp_path)

    def refuse(wf, target, **k):
        logging.getLogger("sentinel.run").warning("something for the console")
        raise ValueError("ruleset <b>broken</b>")

    monkeypatch.setattr(orch, "run_workflow", refuse)
    c, csrf = login(app)
    r = c.post("/run/quick_recon", data={"csrf": csrf, "target": "10.0.0.5"})
    assert r.status_code == 200 and str(r.url).endswith("/live")       # not "Run not found"
    snap = json.loads(re.search(r'id="snap">(.*?)</script>', r.text, re.S).group(1))
    assert (snap["status"], snap["saved"]) == ("error", False)
    assert snap["error"] == "ruleset <b>broken</b>" and "<b>broken" not in r.text
    assert 'id="stopform"' not in r.text
    assert list(cfg.reports_dir.iterdir()) == []


def test_a_run_that_fails_later_keeps_its_result_and_console(tmp_path, monkeypatch):
    cfg, _, app = make_env(tmp_path)

    def crash(wf, target, run_id=None, **k):
        seed_run(cfg, run_id, stats={"status": "error"})
        logging.getLogger("sentinel.run").warning("got this far")
        raise RuntimeError("boom")

    monkeypatch.setattr(orch, "run_workflow", crash)
    c, csrf = login(app)
    r = c.post("/run/quick_recon", data={"csrf": csrf, "target": "10.0.0.5"})
    assert "This scan failed" in r.text                  # the live address led to the run
    run_id = str(r.url).rsplit("/", 1)[1]
    assert "got this far" in (cfg.reports_dir / f"{run_id}.console.txt").read_text()
    assert (cfg.reports_dir / f"{run_id}.launch.json").exists()


def test_a_schedule_shows_that_its_run_could_not_start(tmp_path, monkeypatch):
    _, _, app = make_env(tmp_path)
    outcome = {"error": ""}

    def run(wf, target, **k):
        if outcome["error"]:
            raise ValueError(outcome["error"])

    monkeypatch.setattr(orch, "run_workflow", run)
    sched = app.state.scheduler
    s = sched.create("quick_recon", "10.0.0.5", {}, "interval", every_hours=1)

    def fire():
        s["next_run"] = time.time()
        sched.tick()
        for _ in range(100):
            if not app.state.run_state.is_active():
                break
            time.sleep(0.02)
        time.sleep(0.05)
    fire()
    good = s["last_run_id"]
    assert good and "last_problem" not in s
    outcome["error"] = "malformed ruleset"
    fire()
    assert s["last_run_id"] == good                      # "view" still opens a real run
    assert s["last_problem"] == "could not start: malformed ruleset"
    outcome["error"] = ""
    fire()
    assert s["last_run_id"] != good and "last_problem" not in s


# --------------------------------------------------------------------------- #
# live view
# --------------------------------------------------------------------------- #
def test_ticks_carry_counters_and_reconnects_only_what_is_missing():
    live = LiveRun("r", "quick_recon", "10.0.0.0/24")
    for i in range(250):
        live.on_log("sentinel.run", f"line {i} " + "x" * 100)
    full, tick = json.dumps(live.snapshot()), json.dumps(live.progress())
    assert "log" not in live.progress() and len(tick) < 1500 < 20000 < len(full)
    rest = live.snapshot(since=live.progress()["seq"] - 3)["log"]
    assert [e["message"].split()[1] for e in rest] == ["247", "248", "249"]


def test_live_state_follows_stages_steps_and_the_chain():
    live = LiveRun("r", "deep", "10.0.0.0/24")
    live.on_event("run.start", {"run_id": "r", "steps_total": 2})
    live.on_event("step.start", {"name": "red.recon_nmap", "index": 1, "total": 2})
    live.on_log("sentinel.run", "recon: two-phase scan of 10.0.0.0/24 (x) — stages")
    assert live.progress()["stage"]["label"] == "Host discovery"
    live.on_log("sentinel.run", "recon: stage 1 — 23 live host(s) found in 44s")
    assert live.progress()["hosts_done"] == 23           # known before the step is over
    live.on_log("sentinel.run", "recon: stage 3 — port sweep of 23 host(s): all ports")
    st = live.progress()["stage"]
    assert (st["n"], st["label"]) == (3, "Port sweep") and st["text"].startswith("port sweep of 23")
    live.on_event("step.done", {"name": "red.recon_nmap", "index": 1, "status": "done",
                                "assets": 23})
    live.on_event("trigger_queued", {"module": "red.nse_enum", "target": "10.0.0.5"})
    live.on_event("trigger_done", {"module": "red.nse_enum", "status": "ran"})
    live.on_event("trigger_queued", {"module": "red.detect", "target": "10.0.0.5", "port": 443})
    skip = {"rule": "r1", "module": "red.detect", "target": "10.0.0.6", "port": 80,
            "reason": "dedup: red.detect 10.0.0.6:80"}
    live.on_event("trigger_skipped", skip)
    live.on_event("trigger_skipped", skip)               # proposed again: still one
    assert live.progress()["activity"] == "follow-up checks after red.recon_nmap"
    live.on_event("step.skip", {"name": "red.pd_scan", "index": 2, "status": "skipped",
                                "reason": "nuclei not installed"})
    p = live.progress()
    assert p["stage"] is None
    assert p["chain"]["ran"] == 1 and p["chain"]["current"] == "red.detect on 10.0.0.5:443"
    assert list(p["chain"]["skipped"].values()) == [1]
    assert [(s["module"], s["status"], s["reason"]) for s in p["steps"]] == [
        ("red.recon_nmap", "done", ""), ("red.pd_scan", "skipped", "nuclei not installed")]
    live.on_event("run.done", {"run_id": "r"})
    assert live.progress()["status"] == "complete"


def _one_step_run():
    live = LiveRun("r", "quick_recon", "10.0.0.0/24")
    live._began -= 60
    live.on_event("run.start", {"run_id": "r", "steps_total": 1})
    live.on_event("step.start", {"name": "red.recon_nmap", "index": 1, "total": 1})
    live.on_event("step.done", {"name": "red.recon_nmap", "index": 1, "status": "done"})
    return live


def test_a_run_busy_with_follow_ups_is_not_about_to_finish():
    live = _one_step_run()
    p = live.progress()                                  # correlation, comparison, saving
    assert p["activity"] == "finishing up"
    assert p["eta"]["state"] == "estimating" and p["eta"]["fraction"] < 1
    task = {"module": "red.recon_nmap", "target": "10.0.0.5"}
    live.on_event("trigger_queued", task)
    live.on_log("sentinel.run", "recon: stage 4 — service/OS detail for 1 host(s)")
    assert live.progress()["stage"]["n"] == 4            # a rescan shows its own stages
    live.on_event("trigger_done", {**task, "status": "ran"})
    live.on_event("trigger_queued", {"module": "red.detect", "target": "10.0.0.6"})
    p = live.progress()
    assert p["stage"] is None and p["chain"]["current"] == "red.detect on 10.0.0.6"
    assert p["activity"] == "follow-up checks after red.recon_nmap"
    assert live.running_module == "red.detect"           # what the resource graph records
    assert (p["eta"]["state"], p["eta"]["remaining"]) == ("estimating", None)
    assert p["eta"]["fraction"] < 1
    live.on_event("run.done", {"run_id": "r", "status": "complete"})
    p = live.progress()
    assert p["eta"]["fraction"] == 1.0 and p["activity"] == ""


def test_progress_never_goes_back_when_follow_ups_end():
    live = LiveRun("r", "deep", "10.0.0.0/24")
    live._began -= 60
    live.on_event("run.start", {"run_id": "r", "steps_total": 3})
    seen = []
    for i in (1, 2, 3):
        live.on_event("step.start", {"name": f"red.s{i}", "index": i})
        seen.append(live.eta()["fraction"])
        live.on_event("step.done", {"name": f"red.s{i}", "index": i})
        live.on_event("trigger_queued", {"module": "red.detect", "target": "10.0.0.5"})
        seen.append(live.eta()["fraction"])
        live.on_event("trigger_done", {"module": "red.detect", "status": "ran"})
        seen.append(live.eta()["fraction"])
    assert seen == sorted(seen) and seen[-1] < 1
    live.on_event("step.start", {"name": "red.s3", "index": 3})
    assert live.progress()["chain"]["current"] == ""


def test_follow_ups_that_could_not_run_are_not_counted_as_run():
    live = _one_step_run()
    for i in range(3):
        task = {"rule": "r1", "module": "red.pd_scan", "target": f"10.0.0.{i}", "port": 80}
        live.on_event("trigger_queued", task)            # the orchestrator's own order
        live.on_event("trigger_skipped", {**task, "reason": "module-unavailable: no nuclei"})
        live.on_event("trigger_done", {**task, "status": "skipped"})
    chain = live.progress()["chain"]
    assert chain["ran"] == 0 and list(chain["skipped"].values()) == [3]
    assert chain["current"] == ""
    live.on_event("trigger_queued", {"module": "red.detect", "target": "10.0.0.5"})
    live.on_event("trigger_done", {"module": "red.detect", "status": "error"})
    assert live.progress()["chain"]["ran"] == 1          # it ran, and failed


def test_the_live_view_hears_when_a_follow_up_ends(tmp_path, monkeypatch):
    _, _, app = make_env(tmp_path)

    def run(wf, target, events=None, **k):
        events.publish("trigger_queued", {"module": "red.detect", "target": "10.0.0.5"})
        events.publish("trigger_done", {"module": "red.detect", "status": "ran"})

    monkeypatch.setattr(orch, "run_workflow", run)
    c, csrf = login(app)
    c.post("/run/quick_recon", data={"csrf": csrf, "target": "10.0.0.5"})
    assert app.state.run_state.live().progress()["chain"]["ran"] == 1


def _asgi_stream(app, path, cookies, during):
    """Drive one streaming GET against the app itself (TestClient waits for the end of
    a response, and these have none). Returns (seconds until it ended, body)."""
    async def go():
        body = []
        first = asyncio.Event()

        async def receive():
            await asyncio.sleep(3600)

        async def send(msg):
            if msg["type"] == "http.response.body":
                body.append(msg.get("body", b"").decode())
                first.set()

        path_only, _, query = path.partition("?")
        scope = {"type": "http", "asgi": {"version": "3.0", "spec_version": "2.4"},
                 "http_version": "1.1", "method": "GET", "path": path_only,
                 "raw_path": path_only.encode(), "query_string": query.encode(),
                 "root_path": "", "scheme": "http", "client": ("10.0.0.2", 1),
                 "server": ("testserver", 80), "state": {},
                 "headers": [(b"cookie", "; ".join(f"{k}={v}" for k, v in
                                                   cookies.items()).encode())]}
        task = asyncio.ensure_future(app(scope, receive, send))
        await asyncio.wait_for(first.wait(), 5)
        t0 = time.monotonic()
        during()
        await asyncio.wait_for(task, 5)
        return time.monotonic() - t0, "".join(body)
    return asyncio.run(go())


def test_event_stream_resumes_after_the_last_line(tmp_path):
    _, _, app = make_env(tmp_path)
    live = app.state.run_state.try_start("quick_recon", "10.0.0.0/24", "run-e")
    for i in range(5):
        live.on_log("sentinel.run", f"line-{i}")
    c, _ = login(app)
    _, body = _asgi_stream(app, "/events/run-e?since=3", dict(c.cookies), live.finalize)
    snap = json.loads(re.search(r"event: snapshot\ndata: (.*)", body).group(1))
    assert [e["message"] for e in snap["log"]] == ["line-3", "line-4"]
    done = json.loads(re.search(r"event: done\ndata: (.*)", body).group(1))
    assert done["status"] == "complete" and "log" not in done
    assert "\nid: " in body                              # the browser's own reconnect


@pytest.mark.parametrize("path", ["/events/run-e", "/esp/stream"])
def test_open_streams_end_when_the_service_stops(tmp_path, path):
    _, _, app = make_env(tmp_path)
    app.state.run_state.try_start("quick_recon", "10.0.0.0/24", "run-e")
    c, _ = login(app)
    took, _ = _asgi_stream(app, path, dict(c.cookies), app.state.begin_shutdown)
    assert took < 2
    assert app.state.run_state.stop_requested()          # and the scan was told


def _logout(c, csrf, dc):
    c.post("/logout", data={"csrf": csrf})


def _new_password(c, csrf, dc):
    _change(c, csrf, "/settings/password", current=PW, new="brand-new-pass-1",
            confirm="brand-new-pass-1")


def _changed_behind_its_back(c, csrf, dc):
    dc.password_hash = "changed"            # nothing tells the stream: it has to look


@pytest.mark.parametrize("path", ["/events/run-e", "/esp/stream"])
@pytest.mark.parametrize("action", [_logout, _new_password, _changed_behind_its_back])
def test_open_streams_end_with_the_login(tmp_path, monkeypatch, path, action):
    monkeypatch.setattr(app_mod, "STREAM_RECHECK_SECONDS",
                        0.2 if action is _changed_behind_its_back else 60.0)
    _, dc, app = make_env(tmp_path)
    live = app.state.run_state.try_start("quick_recon", "10.0.0.0/24", "run-e")
    c, csrf = login(app)

    def during():
        action(c, csrf, dc)
        live.on_log("sentinel.run", "found after the login ended")
    took, body = _asgi_stream(app, path, dict(c.cookies), during)
    assert took < 3 and "event: snapshot" in body
    assert "found after" not in body or action is _changed_behind_its_back
    assert live._listeners == [] and not live.done       # let go of, and the scan goes on


def test_a_stream_survives_somebody_elses_logout(tmp_path, monkeypatch):
    monkeypatch.setattr(app_mod, "STREAM_RECHECK_SECONDS", 0.05)
    _, _, app = make_env(tmp_path)
    live = app.state.run_state.try_start("quick_recon", "10.0.0.0/24", "run-e")
    c, _ = login(app)
    other, other_csrf = login(app)

    def during():
        other.post("/logout", data={"csrf": other_csrf})
        live.on_log("sentinel.run", "still here")
        threading.Timer(0.5, live.finalize).start()      # several re-checks later
    _, body = _asgi_stream(app, "/events/run-e", dict(c.cookies), during)
    assert "still here" in body and "event: done" in body


def test_no_scan_starts_while_the_service_is_stopping(tmp_path, monkeypatch):
    _, _, app = make_env(tmp_path)
    calls = _capture_runs(monkeypatch)
    c, csrf = login(app)
    app.state.begin_shutdown()
    r = c.post("/run/quick_recon", data={"csrf": csrf, "target": "10.0.0.5"})
    assert r.status_code == 409 and calls == []


def test_server_is_configured_to_stop_and_to_leave_headers_to_the_app(tmp_path, monkeypatch):
    seen = {}

    def fake_run(self, sockets=None):
        seen.update(config=self.config, sockets=sockets, on_stop=self._on_stop)
        self.started = True

    monkeypatch.setattr(dcli.uvicorn.Server, "run", fake_run)
    monkeypatch.delenv("SENTINEL_DASH_DIRECT_PORT", raising=False)
    monkeypatch.delenv("SENTINEL_DASH_SECRET", raising=False)
    cfg = Config(root=tmp_path)
    dcli.setpass(cfg, _prompt=lambda _: "a-long-password")
    assert dcli.dashboard(core_config=cfg) == 0
    assert seen["config"].proxy_headers is False
    assert 0 < seen["config"].timeout_graceful_shutdown <= 10
    # nothing but the one address it always had, unless a second port is asked for
    assert (seen["config"].host, seen["config"].port, seen["sockets"]) == ("127.0.0.1", 8000, None)
    assert seen["config"].app.state.guard.throttle is None
    monkeypatch.setenv("SENTINEL_DASH_DIRECT_PORT", "8005")
    monkeypatch.setattr(dcli, "_listen_direct", lambda port: f"also {port}")
    monkeypatch.setattr(dcli.uvicorn.Config, "bind_socket", lambda self: self.port)
    assert dcli.dashboard(core_config=cfg) == 0 and seen["sockets"] == [8000, "also 8005"]
    assert seen["config"].app.state.guard.throttle is not None
    monkeypatch.setattr(dcli, "_listen_direct", lambda port: None)      # taken: as if not set
    assert dcli.dashboard(core_config=cfg) == 0 and seen["sockets"] is None
    assert seen["config"].app.state.guard.throttle is None

    async def signalled():
        hit = []
        server = dcli.DashboardServer(seen["config"], lambda: hit.append(1))
        server.handle_exit(15, None)
        assert hit == []                # not inside the handler: it may hold any lock
        await asyncio.sleep(0)
        return hit, server.should_exit
    assert asyncio.run(signalled()) == ([1], True)


@pytest.mark.parametrize("raw,want", [("8005", 8005), (" 8001 ", 8001), ("", None),
                                      ("off", None), ("0", None), ("8000", None),
                                      ("abc", None), ("70000", None)])
def test_direct_port_setting(monkeypatch, raw, want):
    monkeypatch.setenv("SENTINEL_DASH_DIRECT_PORT", raw)
    assert dcli.direct_port(8000) == want
    monkeypatch.delenv("SENTINEL_DASH_DIRECT_PORT")
    assert dcli.direct_port(8000) is None                # only on request


def test_both_listeners_serve_and_end_with_the_service(tmp_path):
    # With a second port configured the server gets two sockets. (Unix sockets here:
    # nothing touches the network.)
    _, _, app = make_env(tmp_path)
    socks = []
    for name in ("a", "b"):
        socks.append(socket.socket(socket.AF_UNIX, socket.SOCK_STREAM))
        socks[-1].bind(str(tmp_path / name))
    server = dcli.DashboardServer(dcli.uvicorn.Config(app, log_level="error"),
                                  app.state.begin_shutdown)
    t = threading.Thread(target=server.run, kwargs={"sockets": socks}, daemon=True)
    t.start()
    try:
        deadline = time.time() + 10
        while not server.started and time.time() < deadline:
            time.sleep(0.05)
        for name in ("a", "b"):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(5)
                s.connect(str(tmp_path / name))
                s.sendall(b"GET /login HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                assert s.recv(64).startswith(b"HTTP/1.1 200")
    finally:
        server.should_exit = True
        t.join(10)
    assert not t.is_alive()


# --------------------------------------------------------------------------- #
# the run lists
# --------------------------------------------------------------------------- #
def test_only_changed_results_are_read_again(tmp_path, monkeypatch):
    cfg, _, app = make_env(tmp_path)
    for i in range(4):
        seed_run(cfg, f"run-{i}", started=f"2026-01-0{i + 1}T00:00:00Z")
    (cfg.results_dir / "broken.json").write_text("{nope", encoding="utf-8")
    c, _ = login(app)
    c.get("/runs")
    reads = []
    real = Path.read_text
    monkeypatch.setattr(Path, "read_text", lambda self, *a, **k: (
        reads.append(self.name) if self.parent == cfg.results_dir else None,
        real(self, *a, **k))[1])
    c.get("/runs")
    assert reads == []
    seed_run(cfg, "run-2", started="2026-02-01T00:00:00Z", workflow="renamed_wf")
    (cfg.results_dir / "run-0.json").unlink()
    body = c.get("/runs").text
    assert reads == ["run-2.json"]
    assert "Renamed wf" in body and "run-0" not in body
    assert re.findall(r'<tr class="runrow" data-id="(run-\d)">', body) == ["run-2", "run-3", "run-1"]


def test_the_list_grades_a_run_like_its_report(tmp_path):
    cfg, _, app = make_env(tmp_path)
    # two findings of one host add up; a finding on nobody's address does not count
    low = {"severity": "low", "target": "10.0.0.5", "module": "red.detect",
           "type": "exposure", "title": "x"}
    seed_run(cfg, "run-g", assets=[{"ip": "10.0.0.5", "open_ports": [80]}], findings=[low])
    seed_run(cfg, "run-none")                            # no host was assessed
    c, _ = login(app)
    grades = {r["run_id"]: r["grade"] for r in c.get("/api/runs").json()["runs"]}
    for run_id, grade in grades.items():
        _, ctx = report_engine.generate_report(run_id, cfg)
        assert grade == risk.grade_run(report_engine.load_run(run_id, cfg))["grade"]
        assert ctx["diff"]["grade_to"] == grade
    assert grades["run-g"] == "B" and grades["run-none"] == risk.NOT_GRADED


def test_the_list_counts_findings_like_the_report(tmp_path):
    """The list said 63 notes where the report said 38: it also counted what the engine had
    written about the scan itself, and what had changed since the scan before."""
    cfg, _, app = make_env(tmp_path)
    at = {"target": "10.0.0.5", "module": "red.recon_nmap", "tags": []}
    radio = {"target": "02:00:00:00:00:99", "module": "red.wifi_scan", "severity": "medium"}
    seed_run(cfg, "run-n", assets=[{"ip": "10.0.0.5", "open_ports": [80, 445]}], findings=[
        dict(at, severity="medium", type="open_service", title="microsoft-ds (445/tcp) open"),
        dict(at, severity="info", type="open_service", title="http (80/tcp) open"),
        dict(at, severity="low", type="change_new_service", title="new", module="core.baseline"),
        dict(at, severity="low", type="module_error", title="a script failed"),
        dict(radio, type="wifi_open", title="a neighbour without a password", tags=["wifi"]),
        dict(radio, type="wifi_wep", title="our own WEP", tags=["wifi", "own_network"])])
    c, _ = login(app)
    row = c.get("/api/runs").json()["runs"][0]
    _, ctx = report_engine.generate_report("run-n", cfg)
    assert row["by_severity"] == ctx["stats"]["by_severity"] == {
        "critical": 0, "high": 0, "medium": 2, "low": 0, "info": 1}
    assert row["findings_total"] == 3


def test_runs_without_a_grade_are_listed_last_either_way(tmp_path):
    rows = [{"grade": g} for g in (risk.NOT_GRADED, "B", "F", risk.NOT_GRADED, "A")]
    order = {d: "".join(r["grade"] for r in app_mod._sorted_rows(rows, "grade", d))
             for d in ("asc", "desc")}
    assert order == {"asc": "ABF" + 2 * risk.NOT_GRADED, "desc": "FBA" + 2 * risk.NOT_GRADED}
    cfg, _, app = make_env(tmp_path)
    seed_run(cfg, "run-none")                            # nothing was graded at all
    c, _ = login(app)
    page = c.get("/?sort=grade&dir=desc").text
    assert page.count(f'background:#8B98AB">{risk.NOT_GRADED}</span>') == 2   # last scan, its row


@pytest.mark.parametrize("hosts,escalate,in_subject,in_body", [
    (True, True, "(grade D)", "Grade: D"), (True, False, "(grade C)", "Grade: C"),
    (False, True, "(not graded)", "Grade: not graded")])
def test_an_alert_says_the_grade_the_list_shows(tmp_path, monkeypatch, hosts, escalate,
                                                in_subject, in_body):
    cfg, _, app = make_env(tmp_path)
    cfg.correlate_risk_escalation = escalate             # a setting that changes the grade
    cfg.alert_enabled, cfg.alert_smtp_host, cfg.alert_smtp_to = True, "smtp.example", "a@example"
    sent = []
    monkeypatch.setattr(notify, "_send_email", lambda smtp, subject, body: sent.append(
        (subject, body)))
    store = Store(RunResult(run_id="run-a", workflow="quick_recon", target="10.0.0.0/24",
                            started_at="2026-01-01T00:00:00Z"), cfg.results_dir / "run-a.json")
    if hosts:
        store.add_asset("10.0.0.5", alive=True, open_ports=[80])
    store.add_finding("blue.vuln_match", "vuln", "medium", "10.0.0.5" if hosts else "somewhere",
                      "CVE-2021-41773", tags=["vuln", "kev", "cve:CVE-2021-41773"])
    notify.run_alerts(SimpleNamespace(config=cfg, store=store, log=logging.getLogger("t")))
    store.save()
    c, _ = login(app)
    listed = c.get("/api/runs").json()["runs"][0]["grade"]
    assert listed == (in_body[-1] if hosts else risk.NOT_GRADED)
    (subject, body), = sent
    assert subject.endswith(in_subject) and in_body in body.splitlines()[1]


def test_status_signature_ignores_checkpoints_of_the_running_scan(tmp_path):
    cfg, _, app = make_env(tmp_path)
    seed_run(cfg, "run-old")
    app.state.run_state.try_start("quick_recon", "10.0.0.0/24", "run-now")
    c, _ = login(app)
    before = c.get("/api/status").json()
    seed_run(cfg, "run-now")
    assert c.get("/api/status").json()["runs"] == before["runs"]
    app.state.run_state.finish()
    after = c.get("/api/status").json()
    assert after["active"] is None and after["runs"] != before["runs"]
    assert TestClient(app).get("/api/status").status_code == 401


def test_overview_is_short_and_runs_are_paged_and_searchable(tmp_path):
    cfg, _, app = make_env(tmp_path)
    for i in range(60):
        seed_run(cfg, f"run-{i:03d}", started=f"2026-01-01T00:{i:02d}:00Z",
                 target="10.0.9.0/24" if i == 0 else "10.0.0.0/24")
    c, _ = login(app)
    rows = lambda path: re.findall(r'<tr class="runrow" data-id="(run-\d+)"',  # noqa: E731
                                   c.get(path).text)
    assert rows("/") == [f"run-{i:03d}" for i in range(59, 34, -1)]
    assert "All 60 scans" in c.get("/").text and "location.reload(); }, 10000" not in c.get("/").text
    assert len(rows("/runs")) == 50 and rows("/runs?page=2")[-1] == "run-000"
    assert rows("/runs?page=99") == rows("/runs?page=2") and rows("/runs?page=x")
    assert rows("/runs?q=10.0.9") == ["run-000"]         # found although on page 2
    evil = c.get('/runs?q="><script>x').text
    assert "<script>x" not in evil and "Nothing matches" in evil


# --------------------------------------------------------------------------- #
# a finished run's page
# --------------------------------------------------------------------------- #
V5_STATS = {
    "status": "stopped", "status_reason": "stopped by the operator before <i>x</i>",
    "recon": {"seconds": 387.4, "stages": {"discovery": 44.3, "port_sweep": 242.6}},
    "steps": [{"module": "red.recon_nmap", "status": "done", "seconds": 387.4},
              {"module": "red.pd_scan", "status": "skipped", "reason": "<img src=x>"}],
    "chain": {"ran": 7, "skipped": {"duplicate": 12, "task-budget": 3}, "seconds": 61.0,
              "stopped_reason": "", "not_run_total": 3}}


def test_run_page_explains_how_a_v5_run_went(tmp_path):
    cfg, _, app = make_env(tmp_path)
    seed_run(cfg, "run-v5", stats=V5_STATS)
    seed_run(cfg, "run-old")
    c, _ = login(app)
    page = c.get("/run/run-v5").text
    assert "This scan was stopped early" in page and "Port sweep" in page
    assert "4 min 03 s" in page and "task budget used up" in page and "3 left out" in page
    assert "&lt;img src=x&gt;" in page and "<img src=x>" not in page
    assert "<i>x</i>" not in page
    old = c.get("/run/run-old").text
    assert "How this scan ran" not in old and "stopped early" not in old
    assert "stopped early" in c.get("/runs").text


def test_run_page_tells_a_dead_run_from_a_running_one(tmp_path):
    cfg, _, app = make_env(tmp_path)
    seed_run(cfg, "run-d", finished_at="",
             stats={"steps": [{"module": "red.recon_nmap", "status": "running"}],
                    "chain": {"enabled": False, "ran": 0, "skipped": {}}})
    c, _ = login(app)
    page = c.get("/run/run-d").text
    assert "This scan never finished" in page
    assert "Automatic follow-up checks" not in page      # they were switched off
    app.state.run_state.try_start("quick_recon", "10.0.0.0/24", "run-d")
    page = c.get("/run/run-d").text
    assert "never finished" not in page and "This scan is still running" in page


def test_a_run_cut_off_by_a_restart_is_marked_at_the_next_start(tmp_path):
    cfg, dc, app = make_env(tmp_path)
    ok, dead, bare, now = (cfg.results_dir / f"run-{n}.json" for n in ("ok", "dead", "bare", "now"))
    for p in (ok, dead, bare, now):
        seed_run(cfg, p.stem, stats={"steps": [{"module": "red.recon_nmap", "status": "running"}]})
        run = json.loads(p.read_text())
        if p != ok:
            run["finished_at"] = ""
        if p == bare:
            del run["stats"]
        p.write_text(json.dumps(run, indent=2), encoding="utf-8")
        p.chmod(0o640)
    (cfg.results_dir / "broken.json").write_text("{nope", encoding="utf-8")
    was = {p: p.read_text() for p in cfg.results_dir.iterdir()}

    with readiness.run_lock(cfg, "quick_recon"):         # somebody else is scanning
        readiness.name_run(cfg, "run-now")
        with TestClient(app) as c:                       # a start of the service
            attempt(c, csrf_of(c), PW)
            page = c.get("/run/run-dead").text
            assert "This scan failed" in page and "Cut off before it finished" in page
            assert "failed</span>" in c.get("/runs").text
    for p in (dead, bare):
        run, old = json.loads(p.read_text()), json.loads(was[p]).get("stats", {})
        assert run["stats"].pop("status") == "error"
        why = run["stats"].pop("status_reason")
        assert run == {**json.loads(was[p]), "stats": run["stats"]}      # and nothing else
        for step in old.get("steps", []):                # the one at work is over
            step.update(status="stopped", reason=why, seconds=None)
        assert why and run["stats"] == old
        assert p.stat().st_mode & 0o777 == 0o640
    assert all(p.read_text() == text for p, text in was.items() if p not in (dead, bare))
    assert {p.name for p in cfg.results_dir.iterdir()} == {p.name for p in was}
    before = dead.stat().st_mtime_ns
    with TestClient(create_app(cfg, dc)):                # the next one has nothing to add
        pass
    assert dead.stat().st_mtime_ns == before


def test_a_scan_on_the_command_line_is_not_taken_for_a_dead_one(tmp_path):
    cfg, _, _ = make_env(tmp_path)

    def status(run_id):
        return run_facts(json.loads((cfg.results_dir / f"{run_id}.json").read_text()))["status"]

    seed_run(cfg, "run-old", finished_at="")
    with readiness.run_lock(cfg, "quick_recon"):         # what `sentinel run` holds
        seed_run(cfg, "run-cli", started=utcnow_iso(), finished_at="")
        assert app_mod._mark_cut_off_runs(cfg) == 1
        assert (status("run-old"), status("run-cli")) == ("error", "unfinished")
        # a scan that does not say since when: any of them may be its own
        (tmp_path / "data" / "state" / "run.lock").write_text("")
        seed_run(cfg, "run-old", finished_at="")
        assert app_mod._mark_cut_off_runs(cfg) == 0
    assert app_mod._mark_cut_off_runs(cfg) == 2          # nobody is scanning any more


def test_a_scan_that_starts_during_the_check_is_not_marked(tmp_path, monkeypatch):
    cfg, _, _ = make_env(tmp_path)
    seed_run(cfg, "run-old", finished_at="")
    asked = readiness.active_run

    def then_one_starts(config):
        answer = asked(config)
        seed_run(cfg, "run-new", started=utcnow_iso(), finished_at="")
        return answer
    monkeypatch.setattr(app_mod.readiness_mod, "active_run", then_one_starts)
    assert app_mod._mark_cut_off_runs(cfg) == 1
    assert "status" not in json.loads((cfg.results_dir / "run-new.json").read_text())["stats"]


def test_around_an_open_terminal_the_page_behaves_as_it_always_did(tmp_path):
    """Leaving the page ends the shell, so Health opens beside it; and a scan that starts
    meanwhile does not put its box over the line somebody is typing on."""
    cfg, dc, _ = make_env(tmp_path)
    dc.shell_enabled = True
    c, _ = login(create_app(cfg, dc))
    for path in ("/terminal", "/runs"):
        page = c.get(path).text
        health = re.search(r'<a class="nav[^>]*href="/health"[^>]*>', page).group(0)
        box = re.search(r'<div id="live-indicator".*?>', page, re.S).group(0)
        assert ('target="_blank"' in health) is (path == "/terminal")
        assert ("data-stay-hidden" in box) is (path == "/terminal")


@pytest.mark.parametrize("stats", [None, [], "x", {"steps": "x", "recon": [], "chain": 5},
                                   {"steps": [None, 3, {}], "status": "weird",
                                    "recon": {"stages": {"a": "b", "c": -1, "d": True}},
                                    "chain": {"ran": "x", "skipped": {"a": None}}}])
def test_run_facts_survive_unexpected_data(stats):
    facts = run_facts({"stats": stats, "finished_at": "2026-12-01T10:00:00Z"})
    assert facts["status"] == "" and facts["stages"] == []
    assert run_facts({"stats": stats})["status"] == "unfinished"


def test_duration_text():
    assert [dur_text(x) for x in (None, 0.6, 44.3, 242.6, 7384)] == [
        "", "0.6 s", "44 s", "4 min 03 s", "2 h 03 min"]


def test_reports_can_be_saved_from_the_dashboard(tmp_path, monkeypatch):
    cfg, _, app = make_env(tmp_path)
    seed_run(cfg, "run-x")
    c, _ = login(app)
    page = c.get("/run/run-x").text
    for fmt, kind in (("html", "application/octet-stream"), ("md", "text/markdown"),
                      ("json", "application/json")):
        assert f'/run/run-x/export/{fmt}"' in page
        r = c.get(f"/run/run-x/export/{fmt}")
        assert r.status_code == 200 and r.headers["content-type"].startswith(kind)
        assert f'filename="run-x.{fmt}"' in r.headers["content-disposition"]
    assert c.get("/run/run-x/export/json").json()["run_id"] == "run-x"
    assert c.get("/run/run-x/export/exe").status_code == 404
    assert c.get("/run/index/export/html").status_code == 404
    assert c.get("/run/none/export/html").status_code == 404
    r = TestClient(app).get("/run/run-x/export/json", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"


def test_pdf_is_made_once_per_version_of_a_run(tmp_path, monkeypatch):
    cfg, _, app = make_env(tmp_path)
    seed_run(cfg, "run-x")
    c, _ = login(app)
    made = []

    def write_pdf(html, path):
        assert "10.0.0.0/24" in html and path == cfg.reports_dir / "run-x.pdf"
        made.append(1)
        path.write_bytes(b"%PDF-1")
        return ""

    monkeypatch.setattr(report_engine, "write_pdf", write_pdf)
    assert c.get("/run/run-x/export/pdf").content == b"%PDF-1"
    assert c.get("/run/run-x/export/pdf").status_code == 200 and len(made) == 1
    later = time.time() + 5
    os.utime(cfg.results_dir / "run-x.json", (later, later))
    c.get("/run/run-x/export/pdf")
    assert len(made) == 2                                # the run changed


def test_a_pdf_that_could_not_be_made_says_the_real_reason(tmp_path, monkeypatch):
    cfg, _, app = make_env(tmp_path)
    seed_run(cfg, "run-x")
    c, _ = login(app)
    pdf = cfg.reports_dir / "run-x.pdf"

    def failing(problem):
        def write_pdf(html, path):
            path.write_bytes(b"%PDF-half")               # what a full disk leaves behind
            if isinstance(problem, Exception):
                raise problem
            return problem
        monkeypatch.setattr(report_engine, "write_pdf", write_pdf)
        page = c.get("/run/run-x/export/pdf").text
        assert "run/run-x/export/html" in page and not pdf.exists()
        return page

    assert "Install them" in failing(report_engine._PDF_HELP)
    full = failing("PDF not written: no space left <x>. The HTML report is complete.")
    assert "no space left &lt;x&gt;" in full and "libpango" not in full
    other = failing(RuntimeError("secret detail"))
    assert "reason is in the" in other and "secret detail" not in other
    assert "libpango" not in other


def test_rerun_keeps_the_original_budgets_and_categories(tmp_path):
    cfg, _, app = make_env(tmp_path)
    c, csrf = login(app)
    preset = c.get("/scan?workflow=deep_recon").text
    (cfg.reports_dir / "run-r.launch.json").write_text(json.dumps({
        "workflow": "deep_recon", "target": "10.0.0.5",
        "options": {"profile": "deep", "max_depth": 13, "max_total_tasks": 285,
                    "wall_clock_seconds": 4321, "nse_categories": ["broadcast", "safe"],
                    "enabled_categories": ["fixpoint_loop"]}}), encoding="utf-8")
    page = c.get("/scan?rerun=run-r").text

    def value(name, text):
        tag = re.search(rf'<input[^>]*name="{name}"[^>]*>', text).group(0)
        return re.search(r'value="([^"]*)"', tag).group(1)
    assert value("en_max_depth", page) == "13" != value("en_max_depth", preset)
    assert value("en_max_total_tasks", page) == "285"
    assert value("en_wall_clock_seconds", page) == "4321"
    assert sorted(value("en_nse_categories", page).split(",")) == ["broadcast", "safe"]
    assert value("en_categories", page) == "fixpoint_loop"


# --------------------------------------------------------------------------- #
# schedules
# --------------------------------------------------------------------------- #
def _scheduler(tmp_path, clock, launch=None):
    cfg = Config(root=tmp_path)
    (tmp_path / "workflows").mkdir(parents=True, exist_ok=True)
    (tmp_path / "workflows" / "workflows.yaml").write_text(
        "quick_recon: { steps: [red.recon_nmap] }\n", encoding="utf-8")
    lock = threading.RLock()
    rs = RunState(lock=lock)
    n = {"i": 0}

    def default(wf, target, opts):
        n["i"] += 1
        live = rs.try_start(wf, target, f"run-{n['i']}")
        return live.run_id if live else None

    class _Dash:
        readonly = False
    return rs, Scheduler(cfg, rs, _Dash(), lock, launch or default, clock=clock)


def test_a_schedule_waits_in_the_queue_once(tmp_path):
    now = {"t": 10_000.0}
    rs, sched = _scheduler(tmp_path, lambda: now["t"])
    s = sched.create("quick_recon", "10.0.0.5", {}, "interval", every_hours=1)
    rs.try_start("other", "10.0.0.9", "web-run")
    for _ in range(4):
        now["t"] += 3601
        sched.tick()
    assert len(sched.queue) == 1 and sched.list()[0]["queued"] is True
    rs.finish()
    sched.tick()
    assert sched.queue == [] and s["last_run_id"] == "run-1"
    now["t"] += 3601                                     # due while its own run is on
    sched.tick()
    assert sched.queue == [] and "previous run was still going" in s["last_problem"]
    rs.finish()
    now["t"] += 3601
    sched.tick()
    assert s["last_run_id"] == "run-2" and "last_problem" not in s


def test_a_run_waiting_in_the_queue_at_a_restart_is_reported(tmp_path):
    now = {"t": 10_000.0}
    rs, sched = _scheduler(tmp_path, lambda: now["t"])
    s = sched.create("quick_recon", "10.0.0.5", {}, "daily", at="03:00")
    rs.try_start("other", "10.0.0.9", "web-run")
    now["t"] = s["next_run"] + 1
    sched.tick()
    assert sched.queue and s["next_run"] > now["t"]

    now["t"] += 600                                      # the service restarts
    _, again = _scheduler(tmp_path, lambda: now["t"])
    again.prime()
    row = again.list()[0]
    assert row["missed"] == 1 and "restarted while it was waiting" in row["last_problem"]
    assert row["next_run"] == s["next_run"] and again.queue == []

    now["t"] += 600                                      # and again: counted once
    _, third = _scheduler(tmp_path, lambda: now["t"])
    third.prime()
    assert third.list()[0]["missed"] == 1


def test_a_run_that_left_the_queue_is_not_reported_as_missed(tmp_path):
    now = {"t": 10_000.0}
    rs, sched = _scheduler(tmp_path, lambda: now["t"])
    s = sched.create("quick_recon", "10.0.0.5", {}, "interval", every_hours=1)
    rs.try_start("other", "10.0.0.9", "web-run")
    now["t"] += 3601
    sched.tick()
    rs.finish()
    sched.tick()
    assert s["last_run_id"] == "run-1"
    _, again = _scheduler(tmp_path, lambda: now["t"])
    again.prime()
    assert not again.list()[0].get("missed") and not again.list()[0].get("last_problem")


def test_looking_up_a_target_does_not_hold_up_the_dashboard(tmp_path):
    rs, sched = _scheduler(tmp_path, lambda: 10_000.0)
    s = sched.create("quick_recon", "printer.lab", {}, "interval", every_hours=1)
    s["next_run"] = 10_000.0
    seen = []

    def slow_lookup(workflow, target, options):
        def page():                                      # every page asks for the active run
            got = sched.lock.acquire(timeout=1)
            seen.append(got)
            if got:
                sched.delete(s["id"])                    # and this one deletes the schedule
                sched.lock.release()
        t = threading.Thread(target=page)
        t.start()
        t.join(3)
        return target
    sched.prepare_fn = slow_lookup
    sched.tick()
    assert seen == [True]
    assert not rs.is_active() and sched.queue == []      # deleted meanwhile: not launched


def test_deleting_a_schedule_takes_it_out_of_the_queue(tmp_path):
    rs, sched = _scheduler(tmp_path, lambda: 10_000.0)
    s = sched.create("quick_recon", "10.0.0.5", {}, "interval", every_hours=1)
    s["next_run"] = 10_000.0
    rs.try_start("other", "10.0.0.9", "web-run")
    sched.tick()
    assert len(sched.queue) == 1
    sched.delete(s["id"])
    rs.finish()
    sched.tick()
    assert not rs.is_active()


def test_runs_missed_while_off_are_counted_and_shown(tmp_path):
    cfg, _, app = make_env(tmp_path)
    sched = app.state.scheduler
    s = sched.create("quick_recon", "10.0.0.5", {}, "interval", every_hours=2)
    s["next_run"] = time.time() - 5 * 3600               # 5 h, 3 h and 1 h ago
    sched.prime()
    assert s["missed"] == 3 and s["next_run"] > time.time()
    assert not app.state.run_state.is_active()
    c, _ = login(app)
    page = c.get("/schedule").text
    assert "3 runs missed: the appliance was off, the dashboard was stopped or read-only, or " \
           "the clock was wrong" in page and "3 missed in total" in page


def test_schedule_page_describes_each_schedule(tmp_path):
    _, _, app = make_env(tmp_path)
    c, csrf = login(app)
    _change(c, csrf, "/schedule", workflow="quick_recon", target="10.0.0.0/24",
            kind="weekly", dow="4", at="03:33", profile="deep", scope="10.0.0.0/24",
            alert="1", alert_conditions="kev")
    page = c.get("/schedule").text
    table = page[page.index("<tbody>"):page.index("</tbody>")]
    assert "weekly, Friday at 03:33" in table and "None" not in table
    assert "depth deep · scope 10.0.0.0/24 · alerts on kev" in table
    assert re.search(r'<input type="radio" name="kind" value="weekly">', page)
    # local wall-clock time, always with its offset
    row = app.state.scheduler.list()[0]
    assert re.search(r"T03:33[+-]\d\d:\d\d$", row["next_run_iso"])
    assert datetime.fromisoformat(row["next_run_iso"]).timestamp() == row["next_run"]
    assert re.search(r"Fri \d{4}-\d\d-\d\d 03:33 \(UTC[+-]\d\d:\d\d\)", page)


def test_schedule_page_uses_names_people_know(tmp_path):
    cfg, _, app = make_env(tmp_path)
    c, _ = login(app)
    page = html.unescape(c.get("/schedule?workflow=quick_recon").text)
    form = page[page.index("New schedule"):page.index("Create schedule")]
    assert ">Quick recon</option>" in form and "Options: Recon (nmap)" in form
    assert "red.recon_nmap" not in form and "auto /24" not in form
    assert launcher.workflow_descriptions(cfg)["quick_recon"] in form


@pytest.mark.parametrize("sched,text", [
    ({"kind": "interval", "every_hours": 1}, "every hour"),
    ({"kind": "interval", "every_hours": 6}, "every 6 hours"),
    ({"kind": "interval", "every_hours": None}, "invalid (no interval)"),
    ({"kind": "daily", "at": "03:00"}, "daily at 03:00"),
    ({"kind": "weekly", "at": None, "dow": "x"}, "weekly, ? at ?"),
    ({}, "invalid (no interval)")])
def test_schedule_wording(sched, text):
    assert describe_when(sched) == text


# --------------------------------------------------------------------------- #
# ESP polling, topology
# --------------------------------------------------------------------------- #
def test_status_polling_is_not_forwarded_twice_nor_logged(tmp_path, caplog):
    _, _, app = make_env(tmp_path)
    sent = []

    class _Bridge:
        def send_command(self, cmd):
            sent.append(cmd)
            return True
    c, csrf = login(app)
    app.state.esp_bridge = _Bridge()
    caplog.set_level(logging.INFO)
    send = lambda cmd: c.post("/esp/command", data={"csrf": csrf, "cmd": cmd}).json()  # noqa: E731
    assert send("status")["ok"] and send("status")["cached"]
    send("scan 5")
    assert "cached" not in send("status")                # something changed in between
    assert sent == ["status", "scan 5", "status"]
    logged = [r.getMessage() for r in caplog.records if "esp command" in r.getMessage()]
    assert len(logged) == 1 and "scan 5" in logged[0]


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_topology_fits_a_phone():
    # The map draws groups of devices now, on a phone from top to bottom, so there are no rings
    # in a box of a fixed height to check any more: it may get long, but never wider than the
    # screen. Same widths and as many devices as before; all other sizes: test_topology_map.py.
    js = r"""
      const L = require(process.argv[1]);
      const groups = [19, 12, 8].map((n, g) => ({ key: "g" + g, label: "Smart home and IoT",
        short: "Smart home", items: Array.from({ length: n }, (_, i) => ({ id: g + "." + i })) }));
      console.log(JSON.stringify([[250, 440], [302, 520], [340, 560], [570, 560], [1100, 700]].map(([w, h]) => {
        const p = L.layout({ width: w, height: h, groups: groups, widest: 8.5 });   // "255.255.255.255"
        const boxes = p.nodes.concat(p.chips, p.internet, p.router).map(x => x.box);
        return { width: w, drawn: p.nodes.length, faults: L.faults(p),
                 outside: boxes.filter(b => b.x < 0 || b.y < 0 || b.x + b.w > w || b.y + b.h > p.height).length };
      })));
    """
    r = subprocess.run(["node", "-e", js,
                        str(REPO / "dashboard" / "static" / "js" / "topology-layout.js")],
                       capture_output=True, text=True, timeout=30, check=False)
    assert r.returncode == 0, r.stderr
    rows = json.loads(r.stdout)
    assert [row["width"] for row in rows] == [250, 302, 340, 570, 1100]
    assert [row for row in rows if row["drawn"] != 39 or row["faults"] or row["outside"]] == []


def test_pages_reference_only_scripts_that_exist(tmp_path):
    cfg, _, app = make_env(tmp_path)
    seed_run(cfg, "run-x")
    c, _ = login(app)
    for path in ("/", "/topology", "/schedule", "/run/run-x"):
        page = c.get(path).text
        assert "sw.js" not in page
        for src in re.findall(r'<script src="([^"]+)"', page):
            assert c.get(src).status_code == 200, src
