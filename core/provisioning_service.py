# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Root provisioning SERVICE (Phase P1) — the privileged half.

Runs as root (systemd ``sentinel-provisioning.service``). It owns the only things that
touch the network: the monitor loop (:class:`ProvisioningMonitor`) and the IPC handler
that the unprivileged portal calls. The portal forwards only validated
``{action, ssid, password, hidden}`` over the Unix socket; this service dispatches them,
and refuses to act on any of them while the master switch is off.

Because the single radio drops the AP during a join/rescan (which would kill the
portal's HTTP connection), those actions are FIRE-AND-FORGET: the handler ACKs
immediately and does the work in a worker, one at a time, coordinating with the monitor
via pause/resume so they never fight over the radio. The outcome is persisted for the
portal to read once the AP re-raises. Afterwards the monitor checks that the AP really
is back, and keeps trying when it is not.

The IPC dispatch is unit-tested with a MockBackend + synchronous spawn + a fake join;
the real nmcli path runs only in the supervised live test.
"""
from __future__ import annotations

import logging
import os
import threading
import time
from typing import Callable, Optional

from core import provisioning as prov
from core import provisioning_ipc as ipc
from core import provisioning_net as net
from core import provisioning_state as pstate
from core.provisioning_join import attempt_join
from core.provisioning_monitor import ProvisioningMonitor

log = logging.getLogger("sentinel.provisioning.service")

STOP_WAIT_SECONDS = 45.0        # below TimeoutStopSec= of the unit


def _thread_spawn(fn: Callable, *args) -> None:
    def run():
        try:
            fn(*args)
        except Exception as e:  # noqa: BLE001
            log.error("provisioning worker failed: %s", e)
    threading.Thread(target=run, daemon=True).start()


class ProvisioningService:
    def __init__(self, config, *, backend=None, settings_fn=None, registry=None,
                 captive_dns_path: Optional[str] = net.CAPTIVE_DNS_PATH,
                 join_fn: Callable = attempt_join,
                 spawn_fn: Callable = _thread_spawn,
                 now_fn: Callable[[], float] = time.monotonic):
        self.config = config
        self.settings_fn = settings_fn or (lambda: prov.load_provisioning(config))
        self.backend = backend or net.NmcliBackend(self.settings_fn, config)
        self.monitor = ProvisioningMonitor(
            self.backend, config, settings_fn=self.settings_fn, registry=registry,
            now_fn=now_fn, captive_dns_path=captive_dns_path)
        self._join_fn = join_fn
        self._spawn = spawn_fn
        self._radio = threading.Lock()         # held by the one join/rescan running
        self._stop = threading.Event()

    # ── IPC handler (req is ALREADY validated by provisioning_ipc.serve) ───────
    def handle(self, req: dict) -> dict:
        action = req.get("action")
        if action == "ping":
            return {"ok": True}
        if action == "status":
            return {"ok": True,
                    "phase": pstate.get_phase(self.config),
                    "result": pstate.get_last_result(self.config),
                    "networks": pstate.get_networks(self.config).get("networks", [])}
        if action not in ("join", "rescan"):
            return {"ok": False, "error": "unhandled action"}
        # While the master switch is off this service touches nothing, whoever asks.
        if not self.settings_fn().get("provisioning_enabled"):
            return {"ok": False, "error": "Wi-Fi provisioning is switched off in Settings"}
        if not self._radio.acquire(blocking=False):
            return {"ok": False, "error": "another join or scan is still running; "
                                          "wait a moment and try again"}
        job = (self._do_rescan,) if action == "rescan" else (
            self._do_join, req["ssid"], req.get("password", ""), bool(req.get("hidden")))
        self._spawn(self._work, *job)          # releases the radio when done
        return {"ok": True, "state": "attempting" if action == "join" else "rescanning"}

    # ── workers (coordinate with the monitor over the shared radio) ────────────
    def _work(self, fn: Callable, *args) -> None:
        try:
            self.monitor.pause()
            try:
                fn(*args)
            finally:
                self.monitor.resume()
        finally:
            self._radio.release()

    def _in_use(self, settings: dict) -> str:
        """Reason to leave the adapter alone. The portal is only reachable through the
        AP, so with the AP down a request did not come from a phone on it, and the
        adapter may be the Pi's uplink."""
        if self.monitor.ap_active:
            return ""
        return self.backend.self_link_reason(str(settings.get("ap_ifname", "")))

    def _do_join(self, ssid: str, password: str, hidden: bool = False) -> None:
        settings = self.monitor.live_settings()
        busy = self._in_use(settings)
        if busy:
            log.warning("join refused: %s", busy)
            pstate.set_last_result(self.config, pstate.ERROR, ssid, f"not tried: {busy}")
            return
        result: dict = {}
        try:
            result = self._join_fn(self.backend, settings, ssid, password, self.config,
                                   hidden=hidden, raise_ap=self.monitor.start_ap)
        finally:
            if (result or {}).get("kind") == pstate.OK:
                self.monitor.joined()          # online: AP down, adapter handed over
            elif not self.monitor.restore_ap():
                log.error("no hotspot after the failed join; the monitor keeps trying")

    def _do_rescan(self) -> None:
        settings = self.monitor.live_settings()
        busy = self._in_use(settings)
        if busy:
            log.warning("rescan refused: %s", busy)
            return
        try:
            self.backend.ap_down()
            nets = self.backend.scan(str(settings.get("ap_ifname", "wlan0")))
            if nets:
                pstate.set_networks(self.config, nets)
        finally:
            # ALWAYS bring the AP back, even if the scan raised — otherwise a scan error
            # strands the operator's phone with no provisioning AP to reconnect to.
            if not self.monitor.restore_ap():
                log.error("no hotspot after the rescan; the monitor keeps trying")

    # ── lifecycle (systemd entrypoint) ─────────────────────────────────────────
    def run(self, socket_path: str = ipc.DEFAULT_SOCKET_PATH,
            poll_interval: float = 5.0, socket_group: str = "") -> None:
        mon_thread = threading.Thread(
            target=self.monitor.run, args=(self._stop,),
            kwargs={"poll_interval": poll_interval}, daemon=True)
        mon_thread.start()
        try:
            ipc.serve(socket_path, self.handle, stop_event=self._stop, group=socket_group)
        finally:
            self._stop.set()
            mon_thread.join(timeout=STOP_WAIT_SECONDS)     # it takes the AP down

    def stop(self) -> None:
        self._stop.set()


def main(argv=None) -> int:
    """systemd ExecStart. Fail-safe: on ANY exit, the monitor's cleanup leaves the
    interface usable; here we also remove the captive DNS snippet."""
    logging.basicConfig(level=logging.INFO,
                        format="%(asctime)s %(name)s %(levelname)s %(message)s")
    from core.config import Config
    from core.state import get_interface_registry
    config = Config.from_env()
    # InterfaceRegistry(path) expects a filesystem path, not a Config — passing the
    # Config raised TypeError before the try below and crash-looped the root service
    # on every boot. Use the shared factory, exactly as mgmt_ap_service does.
    svc = ProvisioningService(config, registry=get_interface_registry(config))
    sock = os.environ.get("SENTINEL_PROV_SOCKET", ipc.DEFAULT_SOCKET_PATH)
    ipc.stop_on_signal(svc.stop)
    try:
        svc.run(socket_path=sock, socket_group=os.environ.get("SENTINEL_PROV_GROUP", ""))
        return 0
    finally:
        try:
            net.remove_dns(net.CAPTIVE_DNS_PATH)
        except Exception:  # noqa: BLE001
            pass


if __name__ == "__main__":
    raise SystemExit(main())
