# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Captive provisioning PORTAL (Phase P1) — unprivileged, offline-safe, minimal deps.

Runs as a dedicated web service bound ONLY to ap_ip:80, an address that exists while the
AP is up, and that a firewall rule of the root service closes to everybody but the AP's
own clients. It never runs nmcli and never writes NetworkManager config; it forwards a
strictly-validated join to the root service over the Unix socket
(:mod:`core.provisioning_ipc`). All device-supplied strings (SSIDs) are HTML-escaped; a
submitted password is NEVER logged or persisted. A catch-all 302s every OS
captivity-probe URL and any unknown host/path to the portal and never returns 204, so
the captive popup fires.

``create_portal_app(config, send_fn=...)`` builds a Starlette app; ``send_fn`` defaults
to the real IPC client and is injected with a fake in tests (no sockets, no network).
Because the single radio drops the AP during a join/rescan, those actions are
fire-and-forget: the root service ACKs immediately, the portal shows a "switching…"
page, and the RESULT is read back from the shared store once the AP re-raises.

``run_portal`` is what the service runs. It stays quietly in the background while the
feature is off, and follows a changed address by itself. With "Expose the dashboard on
the hotspot" ticked it also passes requests to ap_ip:<dashboard port> on to the
dashboard, whose own listener stays on 127.0.0.1, and tells it where they come from (see
``forwarded_head``).
"""
from __future__ import annotations

import asyncio
import contextlib
import html
import logging
import re
import socket
import threading
from typing import Callable, Optional
from urllib.parse import quote, unquote_to_bytes

from starlette.applications import Starlette
from starlette.responses import HTMLResponse, RedirectResponse
from starlette.routing import Route

from core import provisioning as prov
from core import provisioning_ipc as ipc
from core import provisioning_state as pstate
from dashboard.forms import STRANGER_BYTES, read_form

log = logging.getLogger("sentinel.provisioning.portal")

# OS captive-detection probe paths — must 302 to the portal, never 204.
PROBE_PATHS = frozenset({
    "/hotspot-detect.html", "/library/test/success.html",      # Apple
    "/generate_204", "/gen_204",                               # Android
    "/connecttest.txt", "/ncsi.txt", "/redirect",              # Windows
})

_RESULT_STYLE = {
    pstate.OK: ("ok", "Connected"),
    pstate.WRONG_CRED: ("err", "Couldn’t join"),
    pstate.NO_INTERNET: ("warn", "No internet"),
    pstate.ERROR: ("err", "Error"),
}


def dashboard_link(settings: dict):
    """The dashboard URL to show, or None to HIDE the link. The dashboard binds
    localhost-only (discovery), so the link appears ONLY when the user has opted in
    via dashboard_on_ap (which makes run_portal pass that port on) AND
    show_dashboard_link is on. The link carries the dashboard's own port, so that
    auth/CSRF/SSE stay same-origin."""
    if not settings.get("show_dashboard_link"):
        return None
    if not settings.get("dashboard_on_ap"):
        return None
    host = settings.get("friendly_hostname", "sentinel.local")
    port = settings.get("dashboard_port", 8000)
    return f"http://{html.escape(str(host))}:{int(port)}/"


# ── HTML rendering (no CDN; inline minimal CSS; all device text escaped) ────────
def _page(title: str, body: str) -> str:
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        f"<title>{html.escape(title)}</title><style>"
        ":root{color-scheme:dark}"
        "body{margin:0;background:#0a0e14;color:#e6edf3;"
        "font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;line-height:1.5}"
        ".wrap{max-width:560px;margin:0 auto;padding:20px 16px}"
        "h1{font-size:20px;margin:6px 0 2px}.brand{color:#22D3EE;font-weight:700}"
        ".muted{color:#9aa7b8;font-size:13px}"
        ".card{background:#121823;border:1px solid #23304a;border-radius:12px;padding:14px 16px;margin:14px 0}"
        ".res.ok{border-left:4px solid #34D399}.res.err{border-left:4px solid #f87171}"
        ".res.warn{border-left:4px solid #FF9B3D}"
        "a.btn,button.btn{display:inline-block;background:#1b2535;border:1px solid #2b3a57;color:#e6edf3;"
        "border-radius:10px;padding:11px 16px;font-size:15px;text-decoration:none;cursor:pointer;margin:4px 0}"
        "a.btn.primary,button.btn.primary{background:#0e7490;border-color:#22D3EE}"
        "ul.nets{list-style:none;padding:0;margin:0}"
        "li.net{display:flex;justify-content:space-between;align-items:center;gap:10px;"
        "padding:10px 0;border-bottom:1px solid #1b2535}"
        "input,select{width:100%;box-sizing:border-box;background:#0a0e14;border:1px solid #2b3a57;"
        "color:#e6edf3;border-radius:8px;padding:10px;font-size:15px;margin:6px 0}"
        "label{font-size:13px;color:#9aa7b8}"
        ".lock{font-size:12px;color:#9aa7b8}"
        "</style></head><body><div class=\"wrap\">"
        "<div class=\"brand\">Sentinel<span style=\"color:#e6edf3\">.</span> setup</div>"
        f"{body}</div></body></html>"
    )


def _result_card(config) -> str:
    r = pstate.get_last_result(config)
    if not r:
        return ""
    cls, head = _RESULT_STYLE.get(r.get("kind"), ("", "Last attempt"))
    return (f"<div class=\"card res {cls}\"><b>{html.escape(head)}</b>"
            f"<div class=\"muted\">{html.escape(str(r.get('message', '')))}</div></div>")


def create_portal_app(config=None, *, send_fn=None,
                      socket_path: str = ipc.DEFAULT_SOCKET_PATH,
                      dashboard_ok: Callable[[], bool] = lambda: True) -> Starlette:
    """``dashboard_ok``: is the dashboard really reachable from the hotspot now?"""
    if config is None:
        from core.config import Config
        config = Config.from_env()
    # The service answers at once and works afterwards, so a long wait means trouble.
    send = send_fn or (lambda req: ipc.send_request(socket_path, req, timeout=8.0))

    def settings():
        return prov.load_provisioning(config)

    def _own_name() -> str:
        return html.escape(str(settings().get("ap_ssid") or "Sentinel-Setup"))

    async def landing(request):
        s = settings()
        link = dashboard_link(s) if dashboard_ok() else None
        parts = [_result_card(config), "<h1>Sentinel is offline</h1>",
                 "<p class=\"muted\">Connect it to a Wi-Fi network, or open the "
                 "dashboard.</p>", "<div class=\"card\">"]
        if link:
            parts.append(f"<a class=\"btn primary\" href=\"{link}\">Open Dashboard</a><br>")
        elif dashboard_link(s):
            parts.append("<div class=\"muted\">The dashboard cannot be opened over this "
                         "hotspot right now.</div>")
        else:
            parts.append("<div class=\"muted\">The dashboard link is hidden "
                         "(enable “Expose the dashboard on the hotspot” in settings "
                         "to show it).</div>")
        parts.append("<a class=\"btn\" href=\"/wifi\">Wi-Fi setup →</a></div>")
        return HTMLResponse(_page("Sentinel setup", "".join(parts)))

    async def wifi(request):
        cache = pstate.get_networks(config)
        nets = cache.get("networks", [])
        rows = []
        for n in nets:
            ssid = str(n.get("ssid", ""))
            sig = html.escape(str(n.get("signal", "")))
            sec = str(n.get("security", "") or "")
            lock = "password" if sec and sec not in ("--", "", "none") else "open"
            # URL-encode the name itself, escape it only where it is text
            rows.append(
                f"<li class=\"net\"><a href=\"/wifi?ssid={quote(ssid, safe='')}\">"
                f"{html.escape(ssid)}</a>"
                f"<span class=\"lock\">{html.escape(lock)} · {sig}</span></li>")
        listing = ("<ul class=\"nets\">" + "".join(rows) + "</ul>") if rows else \
            "<div class=\"muted\">No networks cached yet — tap Rescan.</div>"
        prefill = html.escape(request.query_params.get("ssid", ""))
        body = (
            _result_card(config) +
            "<h1>Wi-Fi setup</h1>"
            "<form method=\"post\" action=\"/rescan\"><button class=\"btn\" "
            "type=\"submit\">Rescan</button> <span class=\"muted\">briefly drops the "
            "hotspot to scan, then it returns — reconnect after a few seconds.</span></form>"
            "<div class=\"card\">" + listing + "</div>"
            "<div class=\"card\"><form method=\"post\" action=\"/join\">"
            "<label>Network name (SSID)</label>"
            f"<input name=\"ssid\" value=\"{prefill}\" maxlength=\"32\" required>"
            "<label>Password (blank for an open network)</label>"
            "<input name=\"password\" type=\"password\" maxlength=\"63\" autocomplete=\"off\">"
            "<label><input type=\"checkbox\" name=\"hidden\" value=\"1\" "
            "style=\"width:auto\"> Hidden network</label>"
            "<p class=\"muted\"><b>Heads up:</b> if this works, the Sentinel hotspot "
            "disappears and the Pi joins your network — reconnect your phone to that "
            "network to reach it again.</p>"
            "<button class=\"btn primary\" type=\"submit\">Join network</button>"
            "</form></div>"
            "<a class=\"btn\" href=\"/\">← Back</a>")
        return HTMLResponse(_page("Wi-Fi setup", body))

    async def join(request):
        form = await read_form(request, STRANGER_BYTES)
        ssid = str(form.get("ssid", ""))         # as it is: a space can belong to it
        password = str(form.get("password", ""))
        hidden = str(form.get("hidden", "")) in ("1", "on", "true")
        if not ssid:
            return RedirectResponse("/wifi", status_code=303)
        # Forward the validated request; NEVER log the password.
        resp = send({"action": "join", "ssid": ssid, "password": password,
                     "hidden": hidden})
        log.info("portal join forwarded for ssid=%r accepted=%s",
                 ssid, bool(resp.get("ok")))
        if resp.get("ok"):
            body = (f"<h1>Joining {html.escape(ssid)}…</h1>"
                    "<div class=\"card\"><p>The hotspot is switching off to try your "
                    "network.</p><p class=\"muted\">If it works, this hotspot vanishes "
                    "and the Pi goes online — reconnect your phone to your own network. "
                    f"If it fails, the <b>{_own_name()}</b> hotspot comes back in a moment with "
                    "the result — reconnect to it and refresh.</p></div>")
        else:
            body = ("<h1>Couldn’t start the join</h1><div class=\"card res err\">"
                    f"<div class=\"muted\">{html.escape(str(resp.get('error', 'error')))}"
                    "</div></div><a class=\"btn\" href=\"/wifi\">← Try again</a>")
        return HTMLResponse(_page("Joining", body))

    async def rescan(request):
        resp = send({"action": "rescan"})
        body = ("<h1>Rescanning…</h1><div class=\"card\"><p class=\"muted\">The hotspot "
                f"briefly drops to scan, then returns. Reconnect to <b>{_own_name()}</b> in a "
                "few seconds and reopen Wi-Fi setup.</p></div>"
                "<a class=\"btn\" href=\"/wifi\">← Back</a>")
        if not resp.get("ok"):
            body = ("<h1>Couldn’t start the rescan</h1><div class=\"card res err\">"
                    f"<div class=\"muted\">{html.escape(str(resp.get('error', 'error')))}"
                    "</div></div><a class=\"btn\" href=\"/wifi\">← Back</a>")
        return HTMLResponse(_page("Rescanning", body))

    async def catch_all(request):
        # Every OS probe URL and any unknown host/path -> 302 to the portal. NEVER 204.
        return RedirectResponse("/", status_code=302)

    routes = [
        Route("/", landing, methods=["GET"]),
        Route("/wifi", wifi, methods=["GET"]),
        Route("/join", join, methods=["POST"]),
        Route("/rescan", rescan, methods=["POST"]),
        Route("/{path:path}", catch_all, methods=["GET", "POST"]),
    ]
    return Starlette(routes=routes)


# ── the service ────────────────────────────────────────────────────────────────
PORTAL_PORT = 80
OFF_POLL = 15.0            # seconds between two looks at the settings while switched off
BUSY_POLL = 30.0           # ... while another program has the port
WATCH_POLL = 3.0           # ... while serving
_IP_FREEBIND = 15          # linux/in.h; not in the socket module
_MAX_FORWARDS = 64
_MAX_HEAD = 32768          # bytes of request line and headers passed on to the dashboard
_HEAD_WAIT = 20.0          # seconds for them to arrive


def listen_on(ip: str, port: int) -> socket.socket:
    """A listening socket on ``ip`` whether or not that address exists yet. It comes and
    goes with the hotspot; the socket simply starts to receive when it is there."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.IPPROTO_IP, _IP_FREEBIND, 1)
        sock.bind((ip, port))
    except OSError:
        sock.close()
        raise
    return sock


def _wanted(settings: dict) -> Optional[tuple]:
    """``(ip, dashboard port or 0)`` to serve on; None while provisioning is off."""
    if not settings.get("provisioning_enabled"):
        return None
    return (str(settings.get("ap_ip", "10.42.0.1")),
            int(settings.get("dashboard_port", 8000)) if settings.get("dashboard_on_ap") else 0)


_REQUEST_LINE = re.compile(rb"[A-Z]+ /[!-~\x80-\xff]* HTTP/1\.[01]")
_HEADER = re.compile(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]+):([\t -~\x80-\xff]*)")
# The web terminal: its page, its password forms and its connection.
_TERMINAL = re.compile(rb"/+(terminal|ws|settings/+terminal)", re.IGNORECASE)
# Said by the visitor about the connection, or about who he is.
_NOT_PASSED_ON = frozenset({b"connection", b"keep-alive", b"proxy-connection", b"upgrade",
                            b"forwarded", b"x-real-ip"})


class NotOffered(ValueError):
    """A part of the dashboard that the hotspot does not get."""


def forwarded_head(head: bytes, visitor: str) -> tuple:
    """``(request line and headers for the dashboard, length of the body)``.

    The dashboard believes the X-Forwarded-For of a connection from this machine, since
    the public tunnel runs here and writes it, and takes a connection without one for the
    Pi itself. So a hotspot visitor's own X-Forwarded-For is taken out and ``visitor``
    put in. That is one address for the whole hotspot: with each phone's own, somebody
    could get around the sign-in lockout by changing it. What is not beyond doubt, such
    as a line that another server might split in two, is refused with ValueError; the web
    terminal with NotOffered."""
    first, *lines = head.split(b"\r\n")
    if not _REQUEST_LINE.fullmatch(first):
        raise ValueError("request line")
    if _TERMINAL.match(unquote_to_bytes(first.split(b" ")[1])):
        raise NotOffered("the web terminal")
    out, length = [first], None
    for line in lines:
        m = _HEADER.fullmatch(line)
        if not m:
            raise ValueError("header line")
        name, value = m[1].lower(), m[2].strip()
        if name == b"transfer-encoding":
            raise ValueError("body of unknown length")
        if name == b"content-length":
            if length is not None or not value.isdigit():
                raise ValueError("content-length")
            length = int(value)
        if name not in _NOT_PASSED_ON and not name.startswith(b"x-forwarded"):
            out.append(line)
    out += [b"X-Forwarded-For: " + visitor.encode("ascii"), b"Connection: close", b"", b""]
    return b"\r\n".join(out), length or 0


def _refusal(status: str, text: str) -> bytes:
    return (f"HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {len(text)}"
            f"\r\nConnection: close\r\n\r\n{text}").encode("ascii")


async def _relay(reader, writer, head: bytes, length: int, target_port: int) -> None:
    """One request to the dashboard, and its answer back, however long that lasts (an
    event stream has no end)."""
    up_reader, up_writer = await asyncio.wait_for(
        asyncio.open_connection("127.0.0.1", target_port), 5)

    async def request():
        left = length
        up_writer.write(head)
        while data := await reader.read(65536):      # until the visitor has gone
            up_writer.write(data[:left])             # nothing beyond this one request
            left -= len(data[:left])
            await up_writer.drain()

    async def answer():
        while data := await up_reader.read(65536):
            writer.write(data)
            await writer.drain()

    both = [asyncio.ensure_future(request()), asyncio.ensure_future(answer())]
    try:
        await asyncio.wait(both, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for task in both:
            task.cancel()
        await asyncio.gather(*both, return_exceptions=True)
        up_writer.close()


async def _forward(listen: socket.socket, target_port: int, visitor: str) -> asyncio.Server:
    """Pass requests on to the dashboard on this machine, one per connection. Neither the
    web terminal nor any WebSocket gets through: ``Upgrade`` is a header that is left out."""
    slots = asyncio.Semaphore(_MAX_FORWARDS)

    async def handle(reader, writer):
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), _HEAD_WAIT)
            head, length = forwarded_head(raw[:-4], visitor)
        except NotOffered as e:
            log.info("request from the hotspot refused: %s", e)
            writer.write(_refusal("403 Forbidden", "The web terminal is not offered here."))
        except (ValueError, asyncio.LimitOverrunError) as e:
            log.info("request from the hotspot refused: %s", e)
            writer.write(_refusal("400 Bad Request", "This request was not understood."))
        except (OSError, EOFError):
            pass                                     # gone, or nothing was asked in time
        else:
            try:
                async with slots:
                    await _relay(reader, writer, head, length, target_port)
            except OSError as e:
                log.info("dashboard not reachable on 127.0.0.1:%d (%s)", target_port, e)
                writer.write(_refusal("502 Bad Gateway", "The dashboard does not answer."))
        finally:
            writer.close()

    return await asyncio.start_server(handle, sock=listen, limit=_MAX_HEAD)


async def _serve(app, sock: socket.socket, forward: Optional[tuple],
                 keep_going: Callable[[], bool]) -> None:
    import uvicorn

    class _Server(uvicorn.Server):
        def capture_signals(self):               # run_portal's caller handles them
            return contextlib.nullcontext()

    server = _Server(uvicorn.Config(app, log_level="warning", access_log=False,
                                    proxy_headers=False, timeout_graceful_shutdown=3))

    async def watch():
        while keep_going():
            await asyncio.sleep(WATCH_POLL)
        server.should_exit = True

    fwd = await _forward(*forward) if forward else None
    watcher = asyncio.create_task(watch())
    try:
        await server.serve(sockets=[sock])
    finally:
        watcher.cancel()
        if fwd is not None:
            fwd.close()


def run_portal(config, stop: threading.Event, *, socket_path: str = ipc.DEFAULT_SOCKET_PATH,
               port: int = PORTAL_PORT) -> None:
    """Serve until ``stop``. Never ends because of the state of the hotspot, so systemd
    has nothing to restart: it waits while the feature is off or the port is taken."""
    said = ""

    def say(level: int, text: str) -> None:
        nonlocal said
        if text != said:                         # once per change, not on every look
            said = text
            log.log(level, text)

    def wanted() -> Optional[tuple]:
        return _wanted(prov.load_provisioning(config))

    while not stop.is_set():
        want = wanted()
        if want is None:
            say(logging.INFO, "provisioning is switched off; the portal waits")
            stop.wait(OFF_POLL)
            continue
        ip, dash_port = want
        try:
            sock = listen_on(ip, port)
        except OSError as e:
            say(logging.WARNING, f"cannot serve on {ip}:{port} ({e.strerror or e}); is another "
                                 "web server, such as lighttpd, using that port? Trying again "
                                 "quietly.")
            stop.wait(BUSY_POLL)
            continue
        forward = None
        if dash_port:
            try:
                forward = (listen_on(ip, dash_port), dash_port, ip)
            except OSError as e:
                log.warning("cannot offer the dashboard on %s:%d: %s", ip, dash_port, e)
        app = create_portal_app(config, socket_path=socket_path,
                                dashboard_ok=lambda f=forward: f is not None)
        say(logging.INFO, f"portal ready on {ip}:{port}"
                          + (f", dashboard on {ip}:{dash_port}" if forward else ""))
        try:
            asyncio.run(_serve(app, sock, forward,
                               lambda w=want: not stop.is_set() and wanted() == w))
        finally:
            sock.close()
            if forward:
                forward[0].close()


def main(argv=None) -> int:
    """systemd ExecStart for the unprivileged portal. Binds ONLY to ap_ip:80 (needs
    CAP_NET_BIND_SERVICE as a non-root user)."""
    import os
    from core.config import Config
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s")
    stop = threading.Event()
    ipc.stop_on_signal(stop.set)
    run_portal(Config.from_env(), stop,
               socket_path=os.environ.get("SENTINEL_PROV_SOCKET", ipc.DEFAULT_SOCKET_PATH))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
