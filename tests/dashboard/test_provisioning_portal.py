# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Phase P1 — captive portal routes. Fake IPC send_fn (no sockets, no network); the
portal never calls nmcli and never logs a password.
"""
from __future__ import annotations

import asyncio
import html
import http.client
import re
import socket
import threading
import time
from urllib.parse import urlencode

import pytest
import uvicorn
from starlette.testclient import TestClient

from core.config import Config
from core import provisioning as P
from core import provisioning_state as pstate
from dashboard import portal
from dashboard.app import create_app
from dashboard.auth import TrustedProxyMiddleware, hash_password
from dashboard.config import DashConfig
from dashboard.portal import create_portal_app, dashboard_link, forwarded_head


def _cfg(tmp_path, **prov_over):
    cfg = Config(root=tmp_path)
    (tmp_path / "data" / "state").mkdir(parents=True, exist_ok=True)
    IFACE = {"wlan0": {"exists": True, "ap_capable": True, "reserved_reason": ""}}
    base = {"ap_ssid": "Sentinel-Setup", "ap_password": "a-strong-psk", "ap_ifname": "wlan0",
            "ap_ip": "10.42.0.1", "ap_prefix": 24}
    base.update(prov_over)
    P.save_provisioning(cfg, base, iface_info=IFACE)
    return cfg


def _client(cfg, sent=None):
    def send(req):
        if sent is not None:
            sent.append(req)
        return {"ok": True, "state": "attempting"}
    app = create_portal_app(cfg, send_fn=send)
    return TestClient(app), send


# ── dashboard link logic (localhost-only dashboard per discovery) ───────────────
def test_dashboard_link_hidden_unless_opted_in():
    assert dashboard_link({"show_dashboard_link": True, "dashboard_on_ap": False}) is None
    link = dashboard_link({"show_dashboard_link": True, "dashboard_on_ap": True,
                           "friendly_hostname": "sentinel.local", "dashboard_port": 8000})
    assert link == "http://sentinel.local:8000/"            # carries the dashboard port
    assert dashboard_link({"show_dashboard_link": False, "dashboard_on_ap": True}) is None


def test_landing_hides_link_by_default(tmp_path):
    cfg = _cfg(tmp_path)                                    # dashboard_on_ap default False
    c, _ = _client(cfg)
    body = c.get("/").text
    assert "Sentinel is offline" in body and "Wi-Fi setup" in body
    assert "Open Dashboard" not in body                    # hidden (localhost-only)


def test_landing_shows_link_when_opted_in(tmp_path):
    cfg = _cfg(tmp_path, dashboard_on_ap=True, show_dashboard_link=True,
               friendly_hostname="sentinel.local", dashboard_port=8000)
    c, _ = _client(cfg)
    body = c.get("/").text
    assert 'href="http://sentinel.local:8000/"' in body and "Open Dashboard" in body


# ── network list ───────────────────────────────────────────────────────────────
def test_wifi_list_renders_and_escapes(tmp_path):
    cfg = _cfg(tmp_path)
    pstate.set_networks(cfg, [
        {"ssid": "Home", "signal": 80, "security": "WPA2", "in_use": False},
        {"ssid": "<script>x</script>", "signal": 40, "security": "--", "in_use": False},
    ])
    c, _ = _client(cfg)
    body = c.get("/wifi").text
    assert "Home" in body
    assert "<script>x</script>" not in body                # escaped
    assert "&lt;script&gt;" in body
    assert "open" in body                                  # the open network label


# ── probe URLs -> 302, never 204 ────────────────────────────────────────────────
def test_probe_urls_redirect_never_204(tmp_path):
    cfg = _cfg(tmp_path)
    c, _ = _client(cfg)
    for path in ("/generate_204", "/gen_204", "/hotspot-detect.html",
                 "/connecttest.txt", "/ncsi.txt", "/anything/unknown"):
        r = c.get(path, follow_redirects=False)
        assert r.status_code == 302, path
        assert r.headers["location"] == "/"
        assert r.status_code != 204


# ── join forwards validated request, never logs password ────────────────────────
def test_join_forwards_to_ipc_and_shows_switching(tmp_path):
    cfg = _cfg(tmp_path)
    sent = []
    c, _ = _client(cfg, sent)
    r = c.post("/join", data={"ssid": "MyNet", "password": "hunter2secret", "hidden": "1"},
               follow_redirects=False)
    assert r.status_code == 200 and "switching off" in r.text
    assert sent == [{"action": "join", "ssid": "MyNet",
                     "password": "hunter2secret", "hidden": True}]


def test_the_setup_page_only_ever_joins_and_rescans(tmp_path):
    """Anybody on the setup hotspot can reach it. The requests that change the network of a box
    that is connected are for the dashboard and the front panel."""
    sent = []
    c, _ = _client(_cfg(tmp_path), sent)
    more = {"action": "wifi_use", "uuid": "0a1b2c3d-1111-2222-3333-444455556666", "stay": "1"}
    c.post("/join", data={"ssid": "Example Wi-Fi", "password": "plum-tea-otter", **more})
    c.post("/rescan", data=more)
    for path in ("/api/wifi", "/api/wifi/use", "/api/wifi/look", "/wifi_use", "/wifi"):
        c.get(path, params=more, follow_redirects=False)
        c.post(path, data=more, follow_redirects=False)
    assert sent == [{"action": "join", "ssid": "Example Wi-Fi", "password": "plum-tea-otter",
                     "hidden": False}, {"action": "rescan"}]


def test_join_empty_ssid_redirects(tmp_path):
    cfg = _cfg(tmp_path)
    sent = []
    c, _ = _client(cfg, sent)
    r = c.post("/join", data={"ssid": "", "password": "x"}, follow_redirects=False)
    assert r.status_code == 303 and sent == []             # not forwarded


def test_join_result_shown_on_landing_after_reraise(tmp_path):
    cfg = _cfg(tmp_path)
    pstate.set_last_result(cfg, pstate.WRONG_CRED, "MyNet",
                           "couldn't join MyNet — Secrets were required")
    c, _ = _client(cfg)
    body = c.get("/").text
    assert "Couldn’t join" in body and "MyNet" in body     # persisted result surfaced


def test_portal_does_not_import_nmcli_backend_path():
    # structural: the portal talks to IPC, never runs nmcli / subprocess itself.
    import dashboard.portal as portal
    text = open(portal.__file__, encoding="utf-8").read()
    assert "import subprocess" not in text
    assert "subprocess.run" not in text
    assert "NmcliBackend" not in text
    assert "provisioning_net" not in text


# ── names with special characters ───────────────────────────────────────────────
@pytest.mark.parametrize("ssid", ["John's iPhone", "AT&T Wifi", "Cafe+Bar", "50% off #1",
                                  'The "Lab"', "a=b;c/d?e", "Müller <3", " spaced "])
def test_tapping_a_network_fills_in_exactly_its_name(tmp_path, ssid):
    cfg = _cfg(tmp_path)
    pstate.set_networks(cfg, [{"ssid": ssid, "signal": 50, "security": "WPA2"}])
    sent = []
    c, _ = _client(cfg, sent)
    href = html.unescape(re.search(r'<li class="net"><a href="([^"]*)"', c.get("/wifi").text)[1])
    form = c.get(href).text                                     # what a phone would do
    filled = html.unescape(re.search(r'name="ssid" value="([^"]*)"', form)[1])
    assert filled == ssid
    c.post("/join", data={"ssid": filled, "password": "plum-tea-otter"})
    assert sent[0]["ssid"] == ssid


def test_refused_rescan_says_why(tmp_path):
    app = create_portal_app(_cfg(tmp_path), send_fn=lambda r: {"ok": False, "error": "busy <now>"})
    body = TestClient(app).post("/rescan").text
    assert "busy &lt;now&gt;" in body and "Reconnect to" not in body


def test_pages_name_the_hotspot_as_configured(tmp_path):
    c, _ = _client(_cfg(tmp_path, ap_ssid="Lab & Co"))
    assert "<b>Lab &amp; Co</b>" in c.post("/rescan").text


# ── the running service ─────────────────────────────────────────────────────────
def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _get(port, path="/", tries=200, host="127.0.0.1"):
    for _ in range(tries):
        try:
            con = http.client.HTTPConnection(host, port, timeout=3)
            con.request("GET", path)
            r = con.getresponse()
            return r.status, r.read().decode()
        except OSError:
            time.sleep(0.02)
    return None, ""


def _gone(port, tries=300, host="127.0.0.1"):
    for _ in range(tries):
        with socket.socket() as s:
            if s.connect_ex((host, port)) != 0:
                return True
        time.sleep(0.02)
    return False


@pytest.fixture
def running(tmp_path, monkeypatch):
    """run_portal on loopback, in a thread, looking at its settings often."""
    for name in ("OFF_POLL", "BUSY_POLL", "WATCH_POLL"):
        monkeypatch.setattr(portal, name, 0.03)
    stop, threads = threading.Event(), []

    def start(cfg, port, **kw):
        t = threading.Thread(target=portal.run_portal, args=(cfg, stop),
                             kwargs={"port": port, **kw}, daemon=True)
        t.start()
        threads.append(t)
        return t

    yield start
    stop.set()
    for t in threads:
        t.join(timeout=8)
        assert not t.is_alive()                                 # it does stop when told


def test_socket_does_not_need_the_hotspot_address(tmp_path):
    with socket.socket() as plain:                              # TEST-NET, not ours
        with pytest.raises(OSError):
            plain.bind(("192.0.2.1", 0))
    portal.listen_on("192.0.2.1", 0).close()


def test_service_waits_while_off_and_follows_the_switch(tmp_path, running, caplog):
    caplog.set_level("INFO")
    cfg, port = _cfg(tmp_path, ap_ip="127.0.0.1"), _free_port()
    t = running(cfg, port)
    time.sleep(0.4)
    assert t.is_alive() and _gone(port, tries=1)                # no listener, no exit
    assert caplog.text.count("switched off") == 1               # and no flood of log lines
    P.save_provisioning(cfg, {"provisioning_enabled": True})
    status, body = _get(port)
    assert status == 200 and "Sentinel is offline" in body
    P.save_provisioning(cfg, {"provisioning_enabled": False})
    assert _gone(port) and t.is_alive()


def test_taken_port_is_waited_for(tmp_path, running, caplog):
    cfg, port = _cfg(tmp_path, ap_ip="127.0.0.1", provisioning_enabled=True), _free_port()
    other = socket.socket()
    other.bind(("0.0.0.0", port))
    other.listen()
    try:
        t = running(cfg, port)
        time.sleep(0.4)
        assert t.is_alive() and caplog.text.count("another web server") == 1
    finally:
        other.close()
    assert _get(port)[0] == 200


HOTSPOT = "127.0.0.2"          # stands for the hotspot's address; the dashboard is on .1


def test_dashboard_is_passed_on_only_when_ticked(tmp_path, running):
    dash = socket.create_server(("127.0.0.1", 0))

    def answer():
        while True:
            try:
                con, _ = dash.accept()
            except OSError:
                return
            with con:
                con.recv(4096)
                con.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nlogin")

    threading.Thread(target=answer, daemon=True).start()
    port, dash_port = _free_port(), dash.getsockname()[1]
    cfg = _cfg(tmp_path, ap_ip=HOTSPOT, provisioning_enabled=True, dashboard_port=dash_port)
    try:
        running(cfg, port)
        assert "Open Dashboard" not in _get(port, host=HOTSPOT)[1]
        assert _gone(dash_port, tries=1, host=HOTSPOT)
        P.save_provisioning(cfg, {"dashboard_on_ap": True})
        assert _get(dash_port, host=HOTSPOT) == (200, "login")
        assert "Open Dashboard" in _get(port, host=HOTSPOT)[1]
        P.save_provisioning(cfg, {"dashboard_on_ap": False})
        assert _gone(dash_port, host=HOTSPOT)
    finally:
        dash.close()


# ── who the dashboard takes a hotspot visitor for ──────────────────────────────
# The dashboard believes an X-Forwarded-For that comes from this machine, since the public
# tunnel runs here and writes it, and takes a connection without one for the Pi itself.
@pytest.fixture
def hotspot():
    """The forwarder in front of a real web server. Returns ``ask(raw)``, which sends bytes
    like a visitor and gives back all that comes, and the two addresses."""
    running = []

    def start(app, http="h11"):
        dash = socket.create_server(("127.0.0.1", 0))
        listen = portal.listen_on(HOTSPOT, 0)
        server = uvicorn.Server(uvicorn.Config(app, http=http, lifespan="off", proxy_headers=False,
                                               log_level="error", timeout_graceful_shutdown=1))

        async def both():
            fwd = await portal._forward(listen, dash.getsockname()[1], "10.42.0.1")
            try:
                await server.serve(sockets=[dash])
            finally:
                fwd.close()

        thread = threading.Thread(target=lambda: asyncio.run(both()), daemon=True)
        thread.start()
        running.append((server, thread))
        assert _wait(lambda: not _gone(listen.getsockname()[1], tries=1, host=HOTSPOT))

        def ask(raw):
            with socket.create_connection(listen.getsockname(), timeout=5) as con:
                con.sendall(raw)
                return b"".join(iter(lambda: con.recv(65536), b""))
        return ask, listen.getsockname(), dash.getsockname()

    yield start
    for server, thread in running:
        server.should_exit = True
        thread.join(timeout=8)
        assert not thread.is_alive()


def _wait(what, tries=300):
    for _ in range(tries):
        if what():
            return True
        time.sleep(0.02)
    return False


def _recorder(seen):
    async def app(scope, receive, send):
        body, more = b"", True
        while more:
            part = await receive()
            body, more = body + part.get("body", b""), part.get("more_body")
        seen.append((scope["type"], scope["client"][0], scope["scheme"], scope["path"], body))
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"content-length", b"4")]})
        await send({"type": "http.response.body", "body": b"fine"})
    return TrustedProxyMiddleware(app)


SERVERS = pytest.mark.parametrize("http", ["h11", "httptools"])     # what uvicorn may use


@SERVERS
def test_hotspot_visitor_cannot_pass_for_somebody_else(hotspot, http):
    seen = []
    ask, _, _ = hotspot(_recorder(seen), http)
    for claim in ("", "X-Forwarded-For: 127.0.0.1", "X-Forwarded-For: 203.0.113.9",
                  "x-forwarded-for: 203.0.113.9, nonsense", "Forwarded: for=203.0.113.9",
                  "X-Forwarded-For: 203.0.113.9\r\nX-FORWARDED-FOR: 127.0.0.1",
                  "X-Real-IP: 203.0.113.9", "X-Forwarded-Proto: https"):
        lines = ["GET /login HTTP/1.1", "Host: x", *filter(None, [claim]), "", ""]
        got = ask("\r\n".join(lines).encode())
        assert got.startswith(b"HTTP/1.1 200") and got.endswith(b"fine"), claim
        assert seen.pop() == ("http", "10.42.0.1", "http", "/login", b""), claim
    assert seen == []


@pytest.mark.parametrize("head", [
    "GET / HTTP/1.1\r\nX-A: 1\r\n X-Forwarded-For: 203.0.113.9",
    "GET / HTTP/1.1\r\nX-A: 1\nX-Forwarded-For: 203.0.113.9",
    "GET / HTTP/1.1\r\nX-A: 1\rX-Forwarded-For: 203.0.113.9",
    "GET / HTTP/1.1\r\nX-Forwarded-For : 203.0.113.9",
    "GET / HTTP/1.1\r\nX-A: 1\0",
    "GET / HTTP/1.1\nX-Forwarded-For: 203.0.113.9",
    "GET http://127.0.0.1/ HTTP/1.1", "CONNECT 127.0.0.1:22 HTTP/1.1", "GET / HTTP/2.0",
    "POST / HTTP/1.1\r\nTransfer-Encoding: chunked",
    "POST / HTTP/1.1\r\nContent-Length: 0\r\nContent-Length: 44",
    "POST / HTTP/1.1\r\nContent-Length: +5", "POST / HTTP/1.1\r\nContent-Length: 5, 5"])
def test_what_two_servers_could_read_differently_is_refused(head):
    with pytest.raises(ValueError):
        forwarded_head(head.encode(), "10.42.0.1")


def test_refused_request_does_not_reach_the_dashboard(hotspot):
    seen = []
    ask, _, _ = hotspot(_recorder(seen))
    got = ask(b"GET / HTTP/1.1\r\nHost: x\r\nX-A: 1\r\n X-B: 2\r\n\r\n")
    assert got.startswith(b"HTTP/1.1 400") and seen == []


def _passed_on(*parts):
    """What arrives at the dashboard's port when a visitor sends this and hangs up."""
    async def visit():
        got, end = bytearray(), asyncio.Event()

        async def dashboard(reader, writer):
            while data := await reader.read(65536):
                got.extend(data)
            end.set()
            writer.close()

        listen = portal.listen_on(HOTSPOT, 0)
        dash = await asyncio.start_server(dashboard, "127.0.0.1", 0)
        fwd = await portal._forward(listen, dash.sockets[0].getsockname()[1], "10.42.0.1")
        _, writer = await asyncio.open_connection(*listen.getsockname())
        for part in parts:
            writer.write(part)
            await writer.drain()
            await asyncio.sleep(0.05)
        writer.close()
        await asyncio.wait_for(end.wait(), 5)
        fwd.close()
        dash.close()
        return bytes(got)

    return asyncio.run(visit())


def test_one_request_per_connection():
    """A second one would reach the dashboard without the visitor's address in it."""
    second = b"GET /second HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 127.0.0.1\r\n\r\n"
    got = _passed_on(b"GET /first HTTP/1.1\r\nHost: x\r\n\r\n" + second, second)
    assert got.startswith(b"GET /first ") and b"/second" not in got
    got = _passed_on(b"POST /first HTTP/1.1\r\nHost: x\r\nContent-Length: 11\r\n\r\nhello",
                     b" world" + second, second)
    assert got.endswith(b"\r\nConnection: close\r\n\r\nhello world")


def test_no_websocket_passes():
    """So the web terminal is not opened to a network it was not open to before."""
    got = _passed_on(b"GET /live HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\n"
                     b"Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\r\n")
    assert got.startswith(b"GET /live ") and b"pgrade" not in got


@pytest.mark.parametrize("path", [
    "/terminal", "/terminal?x=1", "/terminal/unlock", "/%74erminal", "/ws/terminal", "//terminal",
    "/settings/terminal_password", "/settings/%74erminal_password"])
def test_the_web_terminal_is_not_offered_on_the_hotspot(hotspot, path):
    """Neither its page nor the forms that unlock it and change its password."""
    with pytest.raises(portal.NotOffered):
        forwarded_head(f"POST {path} HTTP/1.1\r\nHost: x".encode(), "10.42.0.1")
    seen = []
    ask, _, _ = hotspot(_recorder(seen))
    assert ask(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode()).startswith(b"HTTP/1.1 403")
    assert seen == []


def test_what_a_browser_needs_is_passed_on_unchanged():
    head, length = forwarded_head(
        "POST /login?next=/a%20b HTTP/1.1\r\nHost: sentinel.local:8000\r\nCookie: a=b; c=d\r\n"
        "Origin: http://sentinel.local:8000\r\nUser-Agent: Ph\xf6ne\r\nContent-Length: 12\r\n"
        "Accept:\r\nConnection: keep-alive".encode("latin-1"), "10.42.0.1")
    assert length == 12 and head.decode("latin-1").split("\r\n") == [
        "POST /login?next=/a%20b HTTP/1.1", "Host: sentinel.local:8000", "Cookie: a=b; c=d",
        "Origin: http://sentinel.local:8000", "User-Agent: Ph\xf6ne", "Content-Length: 12",
        "Accept:", "X-Forwarded-For: 10.42.0.1", "Connection: close", "", ""]


def test_live_updates_pass_and_end_with_the_visitor(hotspot):
    left = threading.Event()

    async def stream(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"data: 1\n\n", "more_body": True})
        while (await receive())["type"] != "http.disconnect":
            pass
        left.set()

    _, addr, _ = hotspot(stream)
    with socket.create_connection(addr, timeout=5) as con:
        con.sendall(b"GET /events HTTP/1.1\r\nHost: x\r\n\r\n")
        got = b""
        while b"data: 1" not in got:                    # before the answer is complete
            got += con.recv(4096)
        assert not left.is_set()
    assert left.wait(5)                                 # nothing stays open behind it


def test_dashboard_that_is_not_running_is_named_as_the_reason():
    async def visit():
        listen, nobody = portal.listen_on(HOTSPOT, 0), socket.socket()
        nobody.bind(("127.0.0.1", 0))                   # taken, but not listening
        server = await portal._forward(listen, nobody.getsockname()[1], "10.42.0.1")
        reader, writer = await asyncio.open_connection(*listen.getsockname())
        writer.write(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        got = await asyncio.wait_for(reader.read(), 5)
        writer.close()
        server.close()
        nobody.close()
        return got

    got = asyncio.run(visit())
    assert got.startswith(b"HTTP/1.1 502") and b"dashboard does not answer" in got


def test_wrong_passwords_on_the_hotspot_lock_out_the_hotspot_alone(tmp_path, hotspot):
    """With the real dashboard: signing in works, a new invented address for every guess
    does not help, and nobody on the Pi or on the tunnel is shut out by it."""
    cfg = _cfg(tmp_path)
    cfg.results_dir.mkdir(parents=True, exist_ok=True)
    right = "plum-tea-otter"
    app = create_app(cfg, DashConfig(user="admin", password_hash=hash_password(right),
                                     secret="fixed-test-secret-0123456789abcdef", readonly=False,
                                     path=tmp_path / "data" / "dashboard.json"))
    _, visitors, itself = hotspot(app)

    def sign_in(addr, password, **headers):
        con = http.client.HTTPConnection(*addr, timeout=10)
        con.request("GET", "/login", headers=headers)
        r = con.getresponse()
        cookies = "; ".join(c.split(";")[0] for c in r.headers.get_all("set-cookie") or ())
        csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', r.read().decode())[1]
        con.close()
        con.request("POST", "/login", urlencode({"username": "admin", "password": password,
                                                 "csrf": csrf}),
                    {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookies,
                     "Origin": f"http://{addr[0]}:{addr[1]}", **headers})
        r = con.getresponse()
        return r.status, r.read().decode()

    assert sign_in(visitors, right)[0] == 303
    for n in range(5):
        assert "Invalid" in sign_in(visitors, "a guess",
                                    **{"X-Forwarded-For": f"203.0.113.{n + 1}"})[1]
    assert "Too many failed attempts" in sign_in(visitors, right,
                                                 **{"X-Forwarded-For": "203.0.113.99"})[1]
    assert sign_in(itself, right)[0] == 303                                 # on the Pi
    assert sign_in(itself, right, **{"X-Forwarded-For": "203.0.113.1"})[0] == 303  # tunnel


def test_link_is_hidden_when_the_dashboard_cannot_be_reached(tmp_path):
    cfg = _cfg(tmp_path, dashboard_on_ap=True)
    app = create_portal_app(cfg, send_fn=lambda r: {}, dashboard_ok=lambda: False)
    body = TestClient(app).get("/").text
    assert "Open Dashboard" not in body and "cannot be opened over this hotspot" in body
    assert "to show it" not in body                    # it is ticked; that is not the reason
