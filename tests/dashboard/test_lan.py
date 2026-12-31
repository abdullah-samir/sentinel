# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""http://sentinel.local: the dashboard's own server at the box's addresses (dashboard.lan).

The box of these tests has addresses of the loopback network, so nothing leaves the machine.
"""
from __future__ import annotations

import asyncio
import http.client
import logging
import re
import socket
import threading
import time
from types import SimpleNamespace
from urllib.parse import urlencode

import pytest

from core import provisioning
from core.config import Config
from dashboard import cli as dcli
from dashboard import health, lan
from dashboard.app import create_app
from tests.dashboard.test_v5_dashboard import PW, REPO, make_env

NAMED = "sentinel.local"


# --------------------------------------------------------------------------- #
# at which addresses
# --------------------------------------------------------------------------- #
ADAPTERS = {
    "lo": ("127.0.0.1", "255.0.0.0"),
    "eth0": ("10.20.0.7", "255.255.0.0"),
    "wlan0": ("192.168.1.20", "255.255.255.0"),
    "wlan1": ("10.42.1.1", "255.255.255.0"),            # the management hotspot: whoever is on it
    "wlan2": ("10.42.0.1", "255.255.255.0"),            # the set-up hotspot: port 80 is its page's
    "wlan3": ("", ""),                                  # in no network
    "wlan4": ("192.168.1.20", "255.255.255.0"),         # the same address again
    "wlan5": ("169.254.7.7", "255.255.0.0"),            # nobody gave it one
    "tailscale0": ("100.64.1.2", "255.255.255.255"),
    "wg0": ("10.8.0.2", "255.255.255.0"),
    "docker0": ("172.17.0.1", "255.255.0.0"),
    "ppp0": ("198.51.100.4", "255.255.255.0"),
    "eth1": ("8.8.4.4", "255.255.255.0"),               # straight on the internet
}


def test_private_networks_only_and_not_the_set_up_hotspot(tmp_path, monkeypatch):
    monkeypatch.setattr(lan.socket, "if_nameindex", lambda: list(enumerate(ADAPTERS, 1)))
    monkeypatch.setattr(lan, "address_of", ADAPTERS.get)
    config = Config(root=tmp_path)
    assert lan.addresses(config) == ["10.20.0.7", "192.168.1.20", "10.42.1.1"]
    monkeypatch.setattr(lan.provisioning, "load_provisioning", lambda config: {"ap_ip": "10.20.0.7"})
    assert lan.addresses(config) == ["192.168.1.20", "10.42.1.1", "10.42.0.1"]


def test_the_set_up_page_keeps_its_port(tmp_path):
    """Its address is left out by the name of the setting: this is the one it uses."""
    assert provisioning.load_provisioning(Config(root=tmp_path))["ap_ip"] == "10.42.0.1"


def test_the_machines_own_adapters_can_be_read():
    found = lan.addresses()
    assert "127.0.0.1" not in found and all(re.fullmatch(r"[\d.]+", ip) for ip in found)


# --------------------------------------------------------------------------- #
# the running server
# --------------------------------------------------------------------------- #
def until(true, seconds=10.0):
    end = time.monotonic() + seconds
    while not true():
        assert time.monotonic() < end, "it did not happen"
        time.sleep(0.01)


def ask(ip, port, path="/login", method="GET", body=None, headers=None):
    c = http.client.HTTPConnection(ip, port, timeout=10)
    c.request(method, path, body, headers or {})
    return c, c.getresponse()


def answers(ip, port) -> bool:
    try:
        c, r = ask(ip, port)
        c.close()
        return r.status == 200
    except OSError:
        return False


@pytest.fixture
def box(tmp_path, monkeypatch):
    """The dashboard's server as the service runs it, and a box whose addresses the test sets."""
    _, _, app = make_env(tmp_path)
    here = []
    monkeypatch.setattr(lan, "LOOK_EVERY", 0.02)
    monkeypatch.setattr(lan, "addresses", lambda config=None: list(here))
    monkeypatch.setattr(lan, "name", lambda: NAMED)
    with socket.socket() as s:
        s.bind(("127.0.0.2", 0))
        port = s.getsockname()[1]
    app.state.lan = lan.Lan(port)
    main = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    main.bind(str(tmp_path / "main"))
    server = dcli.DashboardServer(dcli.uvicorn.Config(app, log_level="error",
                                                      timeout_graceful_shutdown=5),
                                  app.state.begin_shutdown, app.state.lan)
    thread = threading.Thread(target=server.run, kwargs={"sockets": [main]}, daemon=True)
    thread.start()

    def stop() -> float:
        began = time.monotonic()
        app.state.begin_shutdown()                       # what a signal to the service does
        server.should_exit = True
        thread.join(15)
        assert not thread.is_alive()
        return time.monotonic() - began
    until(lambda: server.started)
    yield SimpleNamespace(app=app, here=here, port=port, lan=app.state.lan, server=server, stop=stop)
    stop()


def test_it_moves_along_with_the_box(box):
    assert not box.lan.open and not answers("127.0.0.2", box.port)
    box.here.append("127.0.0.2")
    until(lambda: box.lan.open)
    assert answers("127.0.0.2", box.port) and not answers("127.0.0.3", box.port)
    box.here[:] = ["127.0.0.3", "127.0.0.4"]             # another Wi-Fi, and a cable
    until(lambda: set(box.lan.open) == {"127.0.0.3", "127.0.0.4"})
    assert answers("127.0.0.3", box.port) and answers("127.0.0.4", box.port)
    assert not answers("127.0.0.2", box.port)
    assert len(box.server.servers) == 3                  # the main one and these: no old ones
    box.here.clear()
    until(lambda: not box.lan.open)
    box.here.append("127.0.0.2")                         # the first one again
    until(lambda: box.lan.open)
    assert answers("127.0.0.2", box.port)


def test_one_signs_in_there_and_an_open_page_does_not_hold_the_service(box):
    box.here.append("127.0.0.2")
    until(lambda: box.lan.open)
    c, r = ask("127.0.0.2", box.port)
    page = r.read().decode()
    cookie = r.getheader("set-cookie").split(";")[0]
    c.close()
    csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', page)[1]
    form = {"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie,
            "Host": NAMED, "X-Forwarded-Proto": "http"}
    c, r = ask("127.0.0.2", box.port, "/login", "POST",
               urlencode({"username": "admin", "password": PW, "csrf": csrf}), form)
    given = [v for k, v in r.getheaders() if k.lower() == "set-cookie"]
    session = next(v for v in given if v.startswith("sentinel_session="))
    c.close()
    assert r.status == 303 and "secure" not in session.lower()     # or it would not come back
    c, r = ask("127.0.0.2", box.port, "/esp/stream", headers={"Cookie": session.split(";")[0]})
    assert r.status == 200 and "event-stream" in r.getheader("content-type")
    assert box.stop() < 4                                # the endless answer has ended by itself
    assert not answers("127.0.0.2", box.port)
    c.close()


def test_a_port_that_is_taken_is_said_once_and_tried_again(box, caplog):
    other = socket.socket()
    other.bind(("127.0.0.2", box.port))
    other.listen()
    with caplog.at_level(logging.INFO, logger="sentinel.dashboard"):
        box.here[:] = ["127.0.0.2", "127.0.0.3"]
        until(lambda: box.lan.why and box.lan.open)
        time.sleep(0.2)                                  # ten more looks
        assert set(box.lan.open) == {"127.0.0.3"} and answers("127.0.0.3", box.port)
        assert box.lan.why == {"127.0.0.2": f"another program uses port {box.port}"}
        said = [r.getMessage() for r in caplog.records if "127.0.0.2" in r.getMessage()]
        assert len(said) == 1 and "another program uses port" in said[0]
        other.close()
        until(lambda: "127.0.0.2" in box.lan.open)
    assert answers("127.0.0.2", box.port) and not box.lan.why


def test_a_look_that_fails_ends_nothing(box, monkeypatch, caplog):
    box.here.append("127.0.0.2")
    until(lambda: box.lan.open)
    real = lan.addresses

    def broken(config=None):
        raise OSError("no such thing")
    with caplog.at_level(logging.WARNING, logger="sentinel.dashboard"):
        monkeypatch.setattr(lan, "addresses", broken)
        time.sleep(0.2)
    assert answers("127.0.0.2", box.port)
    assert sum("no such thing" in r.getMessage() for r in caplog.records) == 1
    monkeypatch.setattr(lan, "addresses", real)
    box.here[:] = ["127.0.0.3"]
    until(lambda: set(box.lan.open) == {"127.0.0.3"})


def test_a_server_that_takes_no_more_sockets_leaves_none_behind(monkeypatch):
    """Another uvicorn, say: the main port serves on, and the reason is on the Health page."""
    monkeypatch.setattr(lan, "addresses", lambda config=None: ["127.0.0.2"])
    given = []

    async def refuses(sock):
        given.append(sock)
        raise AttributeError("no http_protocol_class")
    door = lan.Lan(0)
    asyncio.run(door.look(refuses))
    assert given[0].fileno() == -1 and not door.open
    assert door.words() == {"level": "warn", "note": "It cannot be opened in your network: "
                                                     "no http_protocol_class."}


# --------------------------------------------------------------------------- #
# what is said about it
# --------------------------------------------------------------------------- #
def shut():
    pass


@pytest.mark.parametrize("port,named,opened,why,level,note", [
    (80, NAMED, ["192.0.2.10"], {}, "ok",
     "In your network: http://sentinel.local, or http://192.0.2.10 where a device does not find "
     "that name."),
    (8080, NAMED, ["192.0.2.9", "192.0.2.10"], {}, "ok",
     "In your network: http://sentinel.local:8080, or http://192.0.2.10:8080 or "
     "http://192.0.2.9:8080 where a device does not find that name."),
    (80, "", ["192.0.2.10"], {}, "ok", "In your network: http://192.0.2.10."),
    (80, "", ["192.0.2.10", "192.0.2.9"], {}, "ok",
     "In your network: http://192.0.2.10 and http://192.0.2.9."),
    (80, NAMED, ["192.0.2.10"], {"192.0.2.9": "x"}, "ok",
     "In your network: http://sentinel.local, or http://192.0.2.10 where a device does not find "
     "that name."),
    (80, NAMED, [], {"192.0.2.10": "another program uses port 80"}, "warn",
     "It cannot be opened in your network: another program uses port 80."),
    (80, NAMED, [], {}, "ok", "The box is in no network now, so only the Pi itself reaches it.")])
def test_in_words(monkeypatch, port, named, opened, why, level, note):
    monkeypatch.setattr(lan, "name", lambda: named)
    door = lan.Lan(port)
    door.open, door.why = dict.fromkeys(opened, shut), why
    assert door.words() == {"level": level, "note": note}
    row, tunnel = health.services(False, {}, lan=door.words())[:2]
    assert (row["name"], row["label"], row["level"], row["notes"]) == ("Dashboard", "running", level, [note])
    assert "Pi itself" not in tunnel["notes"][0]


def test_a_port_that_only_root_may_use_leads_to_the_guide():
    why = lan.Lan(80)._reason(PermissionError(13, "Permission denied"))
    assert why.startswith("only root may use port 80 on this system (deploy/README.md")
    heading = re.search(r'"(.+)"', why)[1]
    assert f"\n## {heading}\n" in (REPO / "deploy" / "README.md").read_text(encoding="utf-8")


def test_the_name_is_the_one_that_is_announced(tmp_path, monkeypatch):
    monkeypatch.setattr(lan.socket, "gethostname", lambda: "Sentinel.home")
    monkeypatch.setattr(lan, "AVAHI", tmp_path / "socket")
    assert lan.name() == ""                              # nobody would find it
    (tmp_path / "socket").touch()
    assert lan.name() == "sentinel.local"


def test_the_health_page_says_where_it_is(tmp_path, monkeypatch):
    from tests.dashboard.test_health_page import HTML
    from tests.dashboard.test_interfaces_panel import stub_host
    from tests.dashboard.test_v5_dashboard import login
    stub_host(monkeypatch)
    monkeypatch.setattr(lan, "name", lambda: NAMED)
    _, _, app = make_env(tmp_path)
    c, _ = login(app)
    assert NAMED not in c.get("/health", headers=HTML).text        # not offered there
    app.state.lan = lan.Lan(80)
    app.state.lan.open["192.0.2.10"] = shut
    assert "In your network: http://sentinel.local, or http://192.0.2.10" in \
        c.get("/health", headers=HTML).text


# --------------------------------------------------------------------------- #
# switched on and off
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("raw,want", [("80", 80), (" 8080 ", 8080), ("", None), ("0", None),
                                      ("off", None), ("no", None), ("x", None), ("70000", None)])
def test_the_setting(monkeypatch, raw, want):
    monkeypatch.setenv("SENTINEL_DASH_LAN_PORT", raw)
    assert dcli.lan_port() == want
    monkeypatch.delenv("SENTINEL_DASH_LAN_PORT")
    assert dcli.lan_port() is None                       # only on request


def test_the_service_offers_it_there_when_it_is_told_to(tmp_path, monkeypatch):
    seen = {}

    def fake_run(self, sockets=None):
        seen.update(server=self, app=self.config.app, sockets=sockets)
        self.started = True
    monkeypatch.setattr(dcli.uvicorn.Server, "run", fake_run)
    for name in ("SENTINEL_DASH_DIRECT_PORT", "SENTINEL_DASH_SECRET", "SENTINEL_DASH_LAN_PORT"):
        monkeypatch.delenv(name, raising=False)
    config = Config(root=tmp_path)
    dcli.setpass(config, _prompt=lambda _: "a-long-password")
    assert dcli.dashboard(core_config=config) == 0
    assert seen["server"]._lan is None and seen["app"].state.lan is None
    monkeypatch.setenv("SENTINEL_DASH_LAN_PORT", "80")
    assert dcli.dashboard(core_config=config) == 0
    assert seen["server"]._lan is seen["app"].state.lan and seen["app"].state.lan.port == 80
    assert seen["server"].config.host == "127.0.0.1" and seen["sockets"] is None  # as ever
    assert dcli.dashboard("0.0.0.0", core_config=config) == 0     # it is on every address already
    assert seen["server"]._lan is None


def test_what_the_service_needs_for_port_80_is_in_the_code():
    example = (REPO / "deploy" / "sentinel.env.example").read_text(encoding="utf-8")
    port = int(re.search(r"(?m)^SENTINEL_DASH_LAN_PORT=(\d+)$", example)[1])
    allowed = (REPO / "deploy" / "sysctl" / "60-sentinel-lan.conf").read_text(encoding="utf-8")
    first = re.search(r"(?m)^net\.ipv4\.ip_unprivileged_port_start = (\d+)$", allowed)[1]
    assert port == int(first) == 80


def test_an_app_without_the_service_is_not_offered_anywhere(tmp_path):
    assert make_env(tmp_path)[2].state.lan is None and callable(create_app)
