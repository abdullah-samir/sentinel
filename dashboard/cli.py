# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""CLI entry points for the dashboard: `sentinel dashboard` and
`sentinel dashboard-setpass`. All logic lives here; core.cli only dispatches."""
from __future__ import annotations

import asyncio
import getpass
import os
import socket
import sys
from typing import Optional

import uvicorn

from core.config import Config
from dashboard.auth import hash_password
from dashboard.config import load_dash_config, save_dash_config
from dashboard.lan import Lan, limited

_LOCAL = {"127.0.0.1", "localhost", "::1", ""}

# A stop or restart waits this long for open requests. Live views and the ESP
# console are endless responses, so without a limit one forgotten phone tab holds
# the service until systemd kills it (90 s), skipping every cleanup.
SHUTDOWN_GRACE_SECONDS = 5


def setpass(core_config: Optional[Config] = None,
            _prompt=None) -> int:
    """Prompt for a password and store only its scrypt hash in the config file
    (creating the file + session secret if needed)."""
    core_config = core_config or Config.from_env()
    cfg = load_dash_config(core_config)      # ensures a persisted secret exists
    prompt = _prompt or getpass.getpass
    pw1 = prompt("New dashboard password: ")
    pw2 = prompt("Confirm password: ")
    if not pw1:
        print("Password must not be empty.", file=sys.stderr)
        return 1
    if pw1 != pw2:
        print("Passwords do not match.", file=sys.stderr)
        return 1
    cfg.password_hash = hash_password(pw1)
    save_dash_config(cfg)
    print(f"Dashboard password set for user '{cfg.user}'. Config: {cfg.path}")
    return 0


def direct_port(port: int) -> Optional[int]:
    """Optional second loopback port, for a forwarder that adds no headers, such as the
    management-hotspot proxy. Forwarded headers are never believed there: on that path
    only the visitor could have written them. OFF unless SENTINEL_DASH_DIRECT_PORT names
    a port; the forwarder has to be pointed at the same one, or it reaches nobody.
    Without it everything arrives at the main port, tunnel and hotspot alike, and the
    sign-in lockout goes by address alone (see create_app). None when off or unusable."""
    return _port_set_by("SENTINEL_DASH_DIRECT_PORT", taken=port)


def lan_port() -> Optional[int]:
    """The port on which the dashboard also answers in the network the box is in
    (dashboard.lan). OFF unless SENTINEL_DASH_LAN_PORT names one; 80 is what a browser
    asks for when only http://sentinel.local is typed."""
    return _port_set_by("SENTINEL_DASH_LAN_PORT")


def _port_set_by(variable: str, taken: int = 0) -> Optional[int]:
    raw = (os.environ.get(variable) or "").strip().lower()
    if raw in ("", "off", "no", "0"):
        return None
    try:
        n = int(raw)
    except ValueError:
        n = 0
    if not (1 <= n <= 65535) or n == taken:
        print(f"WARNING: {variable}={raw!r} is not usable - ignored.", file=sys.stderr)
        return None
    return n


class DashboardServer(uvicorn.Server):
    """uvicorn, plus two things. It tells the app the moment a stop is requested: uvicorn
    runs the app's own shutdown only AFTER every open connection has ended, which is too
    late to end the endless ones. And while it runs it can answer at further sockets,
    which is how the dashboard follows the box from network to network (`lan`)."""

    def __init__(self, config: "uvicorn.Config", on_stop, lan: Optional[Lan] = None) -> None:
        super().__init__(config)
        self._on_stop = on_stop
        self._lan = lan
        self._following: Optional[asyncio.Task] = None

    async def startup(self, sockets=None) -> None:
        await super().startup(sockets=sockets)
        if self.started and self._lan is not None:
            self._following = asyncio.create_task(self._lan.run(self.listen))

    async def shutdown(self, sockets=None) -> None:
        if self._following is not None:
            self._following.cancel()
        await super().shutdown(sockets=sockets)

    async def listen(self, sock: socket.socket):
        """Answer at one more socket, the way uvicorn's own start does it: its connections
        are this server's, so they end with the service like all others. One device gets
        only so many of them. Returns what closes the socket again."""
        config = self.config
        visit = limited(config.http_protocol_class)
        more = await asyncio.get_running_loop().create_server(
            lambda: visit(config=config, server_state=self.server_state,
                          app_state=self.lifespan.state),
            sock=sock, backlog=config.backlog)
        self.servers.append(more)

        def close() -> None:
            self.servers.remove(more)
            more.close()
        return close

    def handle_exit(self, sig, frame) -> None:
        # A signal handler interrupts the event loop's own code, which may hold any
        # lock: only schedule the work, never do it here.
        try:
            asyncio.get_running_loop().call_soon_threadsafe(self._on_stop)
        except RuntimeError:
            pass
        super().handle_exit(sig, frame)


def _listen_direct(port: int) -> Optional[socket.socket]:
    sock = socket.socket(socket.AF_INET)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind(("127.0.0.1", port))
    except OSError as e:
        # The main port still serves everyone; losing this one must not stop that.
        print(f"WARNING: cannot listen on 127.0.0.1:{port} ({e}) - continuing without it.",
              file=sys.stderr)
        sock.close()
        return None
    return sock


def dashboard(host: str = "127.0.0.1", port: int = 8000,
              core_config: Optional[Config] = None) -> int:
    """Launch the dashboard via uvicorn. Refuses to start if no admin password
    is configured (never runs unauthenticated)."""
    core_config = core_config or Config.from_env()
    cfg = load_dash_config(core_config)
    if not cfg.configured:
        print("No admin password set — run `sentinel dashboard-setpass` first.",
              file=sys.stderr)
        return 1

    if host not in _LOCAL:
        print(f"WARNING: binding to {host} — the dashboard is exposed on the network. "
              "Ensure auth is set, prefer the Tailscale IP, and treat this as lab use only.",
              file=sys.stderr)
    print(f"Sentinel dashboard on http://{host}:{port}  (user: {cfg.user})")

    from dashboard.app import create_app
    extra = direct_port(port)
    second = _listen_direct(extra) if extra else None
    if second:
        print(f"For the hotspot proxy: 127.0.0.1:{extra} (forwarded addresses ignored)")
    app = create_app(core_config, cfg, direct_ports=(extra,) if second else ())
    in_network = lan_port() if host in _LOCAL else None      # else it is there already
    app.state.lan = Lan(in_network, core_config) if in_network else None
    config = uvicorn.Config(
        app, host=host, port=port, log_level="info",
        # The app reads the tunnel's forwarded headers itself (TrustedProxyMiddleware):
        # uvicorn would believe them from every loopback peer, on the second port too.
        proxy_headers=False,
        timeout_graceful_shutdown=SHUTDOWN_GRACE_SECONDS)
    server = DashboardServer(config, app.state.begin_shutdown, app.state.lan)
    try:
        server.run(sockets=[config.bind_socket(), second] if second else None)
    except KeyboardInterrupt:
        pass
    return 0 if server.started else 3
