# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Choose the Wi-Fi: the networks in reach, and a change from one to another.

The dashboard and the front panel ask for it (:func:`state`, :func:`look`, :func:`use`), the
root provisioning service does it. They talk over the socket of :mod:`core.provisioning_ipc`.
"""
from __future__ import annotations

import os

from core import provisioning_ipc as ipc

# ── the dashboard's and the panel's side ───────────────────────────────────────
RESTART_ONCE = "The box has to be restarted once before its Wi-Fi can be chosen here."
SILENT = ("The network service of the box (sentinel-provisioning) does not answer, so its Wi-Fi "
          "cannot be chosen here.")

# Every answer of state() has these keys, whatever the service said.
_NOTHING = {"iface": "", "now": None, "networks": [], "looked_at": None, "busy": "",
            "blocked": "", "change": None}


def _ask(req: dict, socket_path: str, timeout: float) -> dict:
    """The service's answer; ``error`` is a sentence for a person, and ``old`` is True when the
    service is from before it could do this."""
    path = socket_path or os.environ.get("SENTINEL_PROV_SOCKET") or ipc.DEFAULT_SOCKET_PATH
    answer = ipc.send_request(path, req, timeout=timeout)
    if answer.get("ok"):
        return {**answer, "error": "", "old": False}
    said = str(answer.get("error") or "")
    old = said == ipc.UNKNOWN_ACTION
    if old:
        said = RESTART_ONCE
    elif not said or said in ("internal error", "bad response", "unparseable response") \
            or "provisioning service" in said:
        said = SILENT
    return {"ok": False, "error": said, "old": old}


def state(socket_path: str = "", timeout: float = 8.0) -> dict:
    """What the box is connected to, the networks in reach, and how the last change went.
    Answers at once and never scans. All keys are always there: when the service cannot answer,
    ``ok`` is False, the lists are empty, and ``error`` and ``blocked`` say why."""
    answer = {**_NOTHING, **_ask({"action": "wifi"}, socket_path, timeout)}
    if not answer["ok"]:
        answer["blocked"] = answer["error"]
    return answer


def look(socket_path: str = "", timeout: float = 8.0) -> dict:
    """Look for networks now: ``{"ok", "state", "error", "old"}``. The list comes with a later
    :func:`state`, once its ``busy`` is no longer "looking"."""
    return _ask({"action": "wifi_look"}, socket_path, timeout)


def use(uuid: str = "", *, ssid: str = "", password: str = "", hidden: bool = False,
        stay: bool = False, socket_path: str = "", timeout: float = 8.0) -> dict:
    """Connect the box to a saved network (``uuid``) or to another one (``ssid``, ``password``):
    ``{"ok", "state", "id", "error", "old"}``. The outcome comes with a later :func:`state`, as
    the ``change`` with this ``id``. ``stay``: keep the network also without internet."""
    req: dict = {"action": "wifi_use", "stay": stay}
    if uuid:
        req["uuid"] = uuid
    else:
        req.update(ssid=ssid, password=password, hidden=hidden)
    return _ask(req, socket_path, timeout)
