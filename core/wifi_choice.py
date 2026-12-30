# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Choose the Wi-Fi: the networks in reach, and a change from one to another.

The dashboard and the front panel ask for it (:func:`state`, :func:`look`, :func:`use`), the
root provisioning service does it (:class:`WifiChoice`), also while the switch "Provisioning" is
off: a person has asked for it by hand. They talk over the socket of
:mod:`core.provisioning_ipc`.

What a change keeps to:
  * It uses the adapter with the Pi's own Wi-Fi link, else the built-in one if that is free.
    Never one that a scan has or that carries the management hotspot. The setup hotspot makes
    way for it and comes back when the change fails. A cable or a second link stays as it is.
  * A network that only another free adapter can hear, because it is on a band that this one
    does not have, is joined with that one. The link before stays up until the new one works,
    and only then ends.
  * When the new network does not let the Pi in, gives no address or has no internet, the Pi
    goes back to the one before. Without internet it stays only when that was asked for, or when
    there was none before either.
  * A profile is deleted only if this change has made it, and then only if it did not work.
  * What was going on is on the disk, without the password. After a power cut in the middle the
    service finishes the change (:meth:`WifiChoice.recover`).
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from pathlib import Path
from typing import Optional

from core import adapters
from core import provisioning_iface as iface_mod
from core import provisioning_ipc as ipc
from core import provisioning_state as pstate
from core import readiness
from core.mgmt_ap import load_mgmt_ap
from core.provisioning_monitor import RUN_ID as MONITOR
from core.provisioning_net import AP_CON_NAME, OUR_CON_NAMES
from core.state import LOAN, LOAN_WAIT

log = logging.getLogger("sentinel.wifi_choice")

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


# ── the root service's side ────────────────────────────────────────────────────
RUN_ID = "wifi-choice"          # in the register of the adapters
LABEL = "a change of the Wi-Fi network"
OLD_LIST = 600.0                # after so many seconds a look says nothing about now
MOST = 80                       # networks in one answer
ANSWER_FIRST = 1.5              # the answer has to reach the browser before the link goes
RETURN_TRIES = 3
READY_TRIES = 10                # seconds for NetworkManager to see an adapter that was lent
WAKE_SECONDS = 60               # NetworkManager's time after a start to join something itself
NM_SILENT = "NetworkManager does not answer."
NO_ADAPTER = "The box has no Wi-Fi adapter that can join a network."
SCAN_RUNS = "A scan is running. The Wi-Fi network can be changed when it has ended."
CUT_OFF = "The box or its network service restarted in the middle of this change."


def state_file(config) -> Path:
    return pstate.networks_path(config).with_name("wifi_choice.json")


def _is_open(security: str) -> bool:
    """Does a network with this SECURITY (nmcli's word) let everybody in? OWE encrypts without
    a password."""
    return all(word.startswith("OWE") for word in security.split() if word != "--")


class WifiChoice:
    """The list and the change. The service runs one job at a time, holds its lock for that and
    pauses the monitor meanwhile. :meth:`view` may be called at any time."""

    def __init__(self, backend, config, monitor, settings_fn, registry=None):
        self.backend, self.config, self.monitor = backend, config, monitor
        self._settings_fn, self._reg = settings_fn, registry
        self._sleep, self._clock = time.sleep, time.time
        self._lock = threading.Lock()           # for what is on the disk
        try:
            kept = json.loads(state_file(config).read_text(encoding="utf-8"))
            self._looked_at, self._networks = kept["looked_at"], list(kept["networks"])
            self._change, self._notes = kept["change"], dict(kept["notes"])
            if self._change is not None and not (
                    type(self._change["id"]) is int and isinstance(self._change["state"], str)
                    and {"to", "from", "since", "at", "words"} <= set(self._change)):
                raise ValueError("not a change")
        except (OSError, ValueError, LookupError, TypeError):
            self._looked_at, self._networks, self._change, self._notes = None, [], None, {}

    # ── what is written down ───────────────────────────────────────────────────
    def _save(self) -> None:
        pstate._write(state_file(self.config), {
            "looked_at": self._looked_at, "networks": self._networks,
            "change": self._change, "notes": self._notes})

    def _say(self, state: str, words: str, **more) -> None:
        with self._lock:
            self._change = {**self._change, "state": state, "words": words,
                            "at": round(self._clock()), **more}
            self._save()

    def _done(self, result: str, back: Optional[bool], words: str) -> None:
        log.log(logging.INFO if result == "ok" else logging.WARNING, "Wi-Fi change to %r: %s. %s",
                self._change["to"], result, words)
        self._notes = {}
        self._say("done", words, result=result, back=back)

    # ── which adapter, and may it be used now? ─────────────────────────────────
    def _row(self, ifname: str) -> dict:
        """What NetworkManager says of one adapter, {} when it says nothing."""
        return next((r for r in self.backend.wifi_devices() or () if r["ifname"] == ifname), {})

    def _adapter(self) -> tuple[dict, str]:
        """(the adapter as :meth:`_row` gives it, why it cannot be used). {}: there is none."""
        rows = self.backend.wifi_devices()
        if rows is None:
            return {}, NM_SILENT
        own = [r for r in rows if r["uuid"] and r["name"] not in OUR_CON_NAMES
               and r["state"].startswith("connect")]
        if own:
            try:
                first = self.backend.uplink()
            except (OSError, ValueError):
                first = ""
            row = min(own, key=lambda r: (r["ifname"] != first, r["state"] != "connected",
                                          r["ifname"]))
            return row, self._held(row["ifname"])
        adapters, why = iface_mod.wifi_adapters(), NO_ADAPTER
        for name in sorted([n for n, a in adapters.items() if not a.get("usb")] or adapters):
            row = next((r for r in rows if r["ifname"] == name), None)
            if row is not None and self._lent(name):     # it is given back to whoever claims it
                return row, ""
            if row is None or row["state"].startswith("unmanaged"):
                why = f"NetworkManager does not manage the Wi-Fi adapter {name}."
            elif row["state"].startswith("unavailable"):
                why = f"The Wi-Fi adapter {name} is switched off or not ready."
            elif row["name"] in OUR_CON_NAMES and row["name"] != AP_CON_NAME:
                why = f"The Wi-Fi adapter {name} carries the management hotspot."
            else:
                why = self._held(name)
                if not why:
                    return row, ""
        return {}, why

    def _held(self, ifname: str) -> str:
        """Who has the adapter, "" when nobody else has. A radio feature gives it back at once,
        and the monitor belongs to this service."""
        held = (self._reg.reservations().get(ifname) if self._reg is not None else None) or {}
        who = str(held.get("run_id") or "")
        if not held.get("alive") or who in (RUN_ID, MONITOR) or who.startswith(LOAN):
            return ""
        return f"The Wi-Fi adapter {ifname} is in use by {held.get('label') or 'a scan'}."

    def _lent(self, ifname: str) -> bool:
        """Has a radio feature it? NetworkManager leaves it alone for so long."""
        held = (self._reg.reservations().get(ifname) if self._reg is not None else None) or {}
        return bool(held.get("alive")) and str(held.get("run_id") or "").startswith(LOAN)

    def _claim_ready(self, ifname: str) -> str:
        """The same for an adapter that may come from a radio feature: then NetworkManager needs a
        moment to take it over again."""
        lent = self._lent(ifname)
        why = self._claim(ifname)
        for _ in range(READY_TRIES if lent and not why else 0):
            if self._row(ifname).get("state", "").startswith("disconnected"):
                break
            self._sleep(1)
        return why

    def _claim(self, ifname: str) -> str:
        """Nobody else gets the adapter from now on. Returns why that is not possible."""
        for _ in range(int(LOAN_WAIT)):
            held = (self._reg.reservations().get(ifname) if self._reg is not None else None) or {}
            if self._reg is None or held.get("alive") and held.get("run_id") == MONITOR:
                return ""
            if self._reg.claim(ifname, RUN_ID, mode="managed", label=LABEL)[0]:
                return ""
            if self._held(ifname):
                break
            self._sleep(1)                       # a radio feature is giving it back
        return self._held(ifname) or f"The Wi-Fi adapter {ifname} is in use."

    def _release(self, ifname: str) -> None:
        if self._reg is not None:
            self._reg.release(ifname, RUN_ID)

    @staticmethod
    def _lacks(ifname: str) -> set:
        """The bands on which this adapter hears nothing; none when nobody knows."""
        a = adapters.abilities().get(ifname)
        return {"2.4", "5", "6"} - set(a.bands()) if a and a.channels else set()

    def _others(self, ifname: str) -> dict:
        """{name: the bands that only it has} of the free adapters that can look for networks
        where ``ifname`` cannot. An ear for 5 GHz is never among them: a look sends. One that a
        radio feature has is: it is given back to whoever claims it."""
        there, lacks, out = adapters.abilities(), self._lacks(ifname), {}
        if len(there) < 2 or not lacks:
            return out
        for r in self.backend.wifi_devices() or ():
            a = there.get(r["ifname"])
            if a and a.search and lacks.intersection(a.bands()) \
                    and (r["state"].startswith("disconnected") or self._lent(r["ifname"])) \
                    and not self._held(r["ifname"]):
                out[r["ifname"]] = lacks.intersection(a.bands())
        return out

    @staticmethod
    def _called(ifname: str) -> str:
        a = adapters.abilities().get(ifname)
        return f"the {a.name} ({ifname})" if a else f"the adapter {ifname}"

    def refusal(self) -> str:
        """Why nothing can be done now, "" when it can."""
        return self._adapter()[1] or self._scan_runs()

    def _scan_runs(self) -> str:
        return SCAN_RUNS if readiness.active_run(self.config) is not None else ""

    # ── the list ───────────────────────────────────────────────────────────────
    def view(self, busy: str = "") -> dict:
        """The answer to ``wifi``. ``busy``: what the service is doing with the radio now."""
        row, why = self._adapter()
        ifname = row.get("ifname", "")
        now, networks = self._list(row, self.backend.saved_wifi(ifname) or []) if row \
            else (None, [])
        change = self._change
        if change and change["state"] != "done" and busy != "changing":
            change = {**change, "state": "done", "result": "error", "words": CUT_OFF}
        return {"ok": True, "iface": ifname, "now": now, "networks": networks[:MOST],
                "looked_at": self._looked_at, "busy": busy, "blocked": why or self._scan_runs(),
                "change": change}

    def _list(self, row: dict, saved: list) -> tuple[Optional[dict], list]:
        """(what the adapter is connected to, the networks in reach)."""
        now, mine = None, next((n for n in saved if n["uuid"] == row["uuid"]), None)
        heard = self.backend.heard(row["ifname"])
        if row["uuid"] and row["state"].startswith("connected") \
                and row["name"] not in OUR_CON_NAMES:
            now = {"ssid": mine["ssid"] if mine else row["name"], "uuid": row["uuid"],
                   "signal": next((n["signal"] for n in heard if n["in_use"]), 0)}
        known: dict = {}
        if self._looked_at and 0 <= self._clock() - self._looked_at <= OLD_LIST:
            known = {n["ssid"]: n for n in self._networks}
        if row["name"] == AP_CON_NAME:           # deaf while it serves, but it has just looked
            known = {n["ssid"]: n for n in pstate.get_networks(self.config)["networks"]}
        self._add(known, heard, self._lacks(row["ifname"]))
        others = self._others(row["ifname"]) if any(
            n.get("iface", "") not in ("", row["ifname"]) for n in known.values()) else {}
        if now:
            known.setdefault(now["ssid"], {"ssid": now["ssid"], "signal": now["signal"],
                                           "security": "WPA" if mine and mine["key"] else ""})
        own, out, saved_there = self._own_names() - {now and now["ssid"]}, [], {}
        for n in sorted(known.values(), key=lambda n: -n.get("signal", 0)):
            name, security = n["ssid"], n.get("security", "").replace("--", "")
            # a name that no request could carry is of no use in the list
            if name in own or not ipc.validate_request({"action": "wifi_use", "ssid": name})[0]:
                continue
            other = "" if n.get("iface", "") == row["ifname"] else n.get("iface", "")
            if other and other not in others:
                continue                         # nobody here can join it now
            if other and other not in saved_there:
                saved_there[other] = self.backend.saved_wifi(other) or []
            out.append({"ssid": name, "signal": n.get("signal", 0), "security": security,
                        "open": _is_open(security), "login": "802.1X" in security,
                        "now": bool(now) and name == now["ssid"],
                        "saved": now["uuid"] if now and name == now["ssid"] else
                        self._match(saved_there[other] if other else saved, name,
                                    _is_open(security)).get("uuid", ""),
                        "bands": n.get("bands", {}), "iface": other,
                        "with": self._called(other) if other else ""})
        return now, out

    @staticmethod
    def _add(known: dict, heard: list, elsewhere: set) -> None:
        """Put what an adapter hears now over what is known by name. ``elsewhere``: the bands that
        only another adapter has; what that one has heard there stays."""
        for n in heard:
            before = known.get(n["ssid"], {}).get("bands", {})
            known[n["ssid"]] = {**n, "bands": {
                **{b: s for b, s in before.items() if b in elsewhere}, **n.get("bands", {})}}

    @staticmethod
    def _match(saved: list, ssid: str, is_open: Optional[bool] = None) -> dict:
        """The saved network with this name that was used last, {} without one. One that is saved
        with a password does not fit an open network that only has the same name."""
        return next((n for n in saved if n["ssid"] == ssid
                     and is_open in (None, n["key"] in ("", "owe"))), {})

    def _own_names(self) -> set:
        """The names of the box's own hotspots, those that are switched on."""
        setup, mgmt = self._settings_fn(), load_mgmt_ap(self.config)
        return {str(s.get(name)) for s, on, name in (
            (setup, "provisioning_enabled", "ap_ssid"),
            (mgmt, "mgmt_ap_enabled", "mgmt_ap_ssid")) if s.get(on)}

    def look(self) -> None:
        """Look for networks. A link stays up meanwhile; the setup hotspot makes way if it is on
        this adapter, as it does for the setup page."""
        hotspot, lent = self.monitor.ap_active, ""
        try:
            row, why = self._adapter()
            if not why and self._lent(row["ifname"]):
                why = self._claim_ready(row["ifname"])
                lent = "" if why else row["ifname"]
            if why:
                return
            if row["name"] == AP_CON_NAME:
                self.backend.ap_down()
            found = self.backend.scan(row["ifname"])
            if found and row["name"] == AP_CON_NAME:
                pstate.set_networks(self.config, found)
            for other, only in self._others(row["ifname"]).items():
                found = self._look_with(other, only, found)
            with self._lock:
                self._networks, self._looked_at = found, int(self._clock())      # never ahead
                self._save()
        finally:
            if lent:
                self._release(lent)
            if hotspot and not self.monitor.restore_ap():
                log.error("no hotspot after looking for networks; the monitor keeps trying")

    def _look_with(self, other: str, only: set, found: list) -> list:
        """The same list with what another adapter hears on the bands that ``only`` it has."""
        if self._claim_ready(other):
            return found
        try:
            heard = self.backend.scan(other)
        finally:
            self._release(other)
        known = {n["ssid"]: n for n in found}
        for n in heard:
            there = {b: s for b, s in n.get("bands", {}).items() if b in only}
            here = known.get(n["ssid"])
            if there and here:
                known[n["ssid"]] = {**here, "bands": {**here.get("bands", {}), **there}}
            elif there:
                known[n["ssid"]] = {**n, "signal": max(there.values()), "in_use": False,
                                    "bands": there, "iface": other}
        return sorted(known.values(), key=lambda n: -n["signal"])

    # ── a change ───────────────────────────────────────────────────────────────
    def prepare(self, req: dict) -> tuple[str, dict]:
        """(why it cannot be done, the job for :meth:`change`). From here on the change is
        shown. ``req`` is a checked ``wifi_use``."""
        row, why = self._adapter()
        why = why or self._scan_runs()
        saved = self.backend.saved_wifi(row["ifname"]) if not why else []
        if why or saved is None:
            return why or NM_SILENT, {}
        now, networks = self._list(row, saved)
        want = {"uuid": "", "password": "", "hidden": False, "open": False, **req}
        if want["uuid"]:
            seen = next((n for n in networks if n["saved"] == want["uuid"]), {})
            if seen.get("iface"):
                saved = self.backend.saved_wifi(seen["iface"]) or []
            known = next((n for n in saved if n["uuid"] == want["uuid"]), {})
            if not known:
                return "That network is not saved on the box any more. Look again.", {}
        else:
            name, known = want["ssid"], {}
            if name in self._own_names():
                return f"{name} is a hotspot of the box itself.", {}
            seen = next((n for n in networks if n["ssid"] == name), {})
            if seen.get("iface"):
                saved = self.backend.saved_wifi(seen["iface"]) or []
            if not want["password"]:
                known = self._match(saved, name, seen.get("open"))
            if not known and seen.get("login"):
                return (f"{name} asks for a user name. Such a network cannot be set up here.", {})
            if not known and seen and not seen["open"] and not want["password"]:
                return f"{name} needs a password.", {}
            want["open"] = not want["password"]
        if known:
            want.update(uuid=known["uuid"], ssid=known["ssid"], hidden=known["hidden"],
                        open=known["key"] in ("", "owe"))
        want["iface"], way = seen.get("iface", ""), seen.get("with", "")
        with self._lock:
            self._notes = {}
            self._change = {"id": self.change_id + 1, "to": want["ssid"],
                            "from": now["ssid"] if now else "", "state": "trying",
                            "since": round(self._clock()), "at": round(self._clock()),
                            "result": "", "back": None,
                            "words": f"Connecting to {want['ssid']}"
                                     f"{' with ' + way if way else ''}."}
            self._save()
        return "", want

    def change(self, want: dict) -> None:
        """Do it, and go back when it does not work. Never raises."""
        ifname = ""
        try:
            row, why = self._adapter()
            beside = ""                          # the adapter whose link stays up meanwhile
            if not why and want.get("iface") and want["iface"] != row["ifname"]:
                beside = row["ifname"] if row["uuid"] and row["name"] not in OUR_CON_NAMES else ""
                if want["iface"] not in self._others(row["ifname"]):
                    why = f"The Wi-Fi adapter {want['iface']} is not free any more."
                row = self._row(want["iface"])
            ifname = row.get("ifname", "")
            why = why or self._claim_ready(ifname)
            before = self.backend.profiles() if not why else None
            if why or before is None:
                self._done("error", None, f"{why or NM_SILENT} Nothing was changed.")
                return
            hotspot, here = self.monitor.ap_active, row["name"] == AP_CON_NAME
            old = "" if here else row["uuid"]
            if old and old == want["uuid"] and row["state"].startswith("connected"):
                self._done("ok", None, f"The box is on {want['ssid']} already.")
                return
            # "internet": without it the new network is no good. Not so when there was none
            # before, unless the setup hotspot was: that one is a way in, so it comes back.
            self._notes = {
                "ifname": ifname, "mac": iface_mod.stable_mac(ifname), "old": old,
                "uuid": want["uuid"], "before": sorted(before), "beside": beside,
                "internet": not want.get("stay") and (
                    here or self._online(ifname if old else ""))}
            with self._lock:
                self._save()                     # before anything is touched, for recover()
            try:
                result, words = self._join(want, ifname, here)
            except Exception as e:  # noqa: BLE001 — and its text could hold the password
                log.error("the Wi-Fi change failed: %s", type(e).__name__)
                result, words = "error", f"The connection to {want['ssid']} did not work."
            back = None
            if result != "ok":
                back, where = self._back(ifname)
                self._release(ifname)
                again = hotspot and self.monitor.restore_ap()
                if here:
                    where = "The setup hotspot is on again." if again else \
                        "The setup hotspot did not come back yet; the box keeps trying."
                words = f"{words} {where}".strip()
                self._done(result, back, words)
                return
            words = f"{words}{self._let_go()}"
            if here or not hotspot and self._settings_fn().get("provisioning_enabled"):
                self.monitor.joined()            # one that was here, or was to come, is not needed
            self._done(result, back, words)
        except Exception as e:  # noqa: BLE001
            log.error("the Wi-Fi change failed: %s", type(e).__name__)
            self._done("error", None, "The change failed. Look at what the box is connected to "
                                      "now.")
        finally:
            if ifname:
                self._release(ifname)

    def _online(self, ifname: str) -> bool:
        """Is there internet before the change? One lost answer does not mean that there is
        none: the box would then stay on a new network without internet, out of reach."""
        if self.backend.probe(ifname):
            return True
        self._sleep(2)
        return self.backend.probe(ifname)

    def _join(self, want: dict, ifname: str, here: bool) -> tuple[str, str]:
        """(result, words) of the attempt itself."""
        ssid, timeout = want["ssid"], int(self._settings_fn().get("join_timeout", 30))
        if here and not self.backend.ap_down():
            return "error", "The setup hotspot could not be switched off."
        if want["uuid"] and not want["hidden"] and all(
                n["ssid"] != ssid for n in self.backend.scan(ifname, want=(ssid,))):
            return "gone", f"{ssid} is not in reach."      # and the link was not touched
        if self._scan_runs():
            return "error", "A scan has started, so nothing was changed."
        self._sleep(max(0.0, min(ANSWER_FIRST,
                                 self._change["since"] + ANSWER_FIRST - self._clock())))
        if want["uuid"]:
            res = self.backend.activate(want["uuid"], ifname, timeout)
        else:
            res = self.backend.join(ssid, want["password"], ifname, timeout,
                                    **({"hidden": True} if want["hidden"] else {}))
        if res.rc != 0:
            log.info("no connection to %r: %s", ssid, res.reason)
            if res.why == "gone":
                return "gone", f"{ssid} is not in reach."
            if res.why == "address":
                return "address", f"{ssid} let the box in but gave it no address."
            if res.why == "password" and not want["open"]:
                return "password", (f"{ssid} did not let the box in. The "
                                    f"{'saved ' if want['uuid'] else ''}password is probably "
                                    "wrong.")
            return "error", f"The connection to {ssid} did not work."
        self._say("checking", f"Connected to {ssid}. Checking whether there is internet.")
        return self._check(ifname, ssid)

    def _check(self, ifname: str, ssid: str) -> tuple[str, str]:
        """Linked. Is this network any good? Asked through this adapter, because the default
        route can lead over a cable."""
        for wait in (0, 2, 3):
            self._sleep(wait)
            if self.backend.probe(ifname):
                return "ok", f"The box is on {ssid} now."
        if not self.backend.has_address(ifname):
            return "address", f"{ssid} let the box in but gave it no address."
        page = self.backend.behind_sign_in_page(ifname)
        lack = (f"{ssid} shows a page to sign in on, which the box cannot do." if page else
                f"There is no internet on {ssid}.")
        if not self._notes["internet"]:
            return "ok", f"The box is on {ssid} now. {lack}"
        return "internet", lack

    def _back(self, ifname: str) -> tuple[Optional[bool], str]:
        """After a failure: delete what this change has made, and return to the network before.
        (True, False, or None when there was nothing to return to or the link was never left;
        a sentence that says where the box is)."""
        old, name = self._notes["old"], self._change["from"] or "the network before"
        beside = self._notes.get("beside")
        if beside and not old:
            self._forget_new(ifname)
            self.backend.leave(ifname)
            on = self._row(beside).get("state", "").startswith("connected")
            return None, f"The box stayed on {name}." if on else \
                f"The box was cut off from {name} meanwhile. It goes back by itself."
        row = self._row(ifname)
        stayed = old and row.get("uuid") == old and row["state"].startswith("connected")
        self._forget_new(ifname)
        if stayed:
            return None, f"The box stayed on {name}."
        if not old:
            row = self._row(ifname)              # a saved network stays: better than none
            on = row.get("uuid") and row["uuid"] == self._notes["uuid"] \
                and row["state"].startswith("connected")
            return None, f"The box is still on {self._change['to']}." if on else ""
        self._say("returning", f"Going back to {name}.")
        timeout = max(30, int(self._settings_fn().get("join_timeout", 30)))
        for attempt in range(RETURN_TRIES):
            if attempt:
                self._sleep(3)
            row = self._row(ifname)              # NetworkManager may have been faster
            if row.get("uuid") == old and row["state"].startswith("connected") \
                    or self.backend.activate(old, ifname, timeout).rc == 0:
                self._forget_new(ifname)         # if there was no answer the first time
                return True, f"The box is back on {name}."
        self._forget_new(ifname)
        row = self._row(ifname)
        if row.get("uuid") and row["state"].startswith("connected"):
            return False, f"The box could not get back to {name}. It is on {row['name']} now."
        return False, (f"The box could not get back to {name} yet. It keeps trying by itself"
                       + (", and its setup hotspot comes up if that does not help."
                          if self._settings_fn().get("provisioning_enabled") else "."))

    def _let_go(self) -> str:
        """The new network works, on another adapter than the one before: that link ends now.
        Returns what has to be added to the result."""
        beside = self._notes.get("beside")
        if not beside or self.backend.leave(beside):
            return ""
        return f" It is still on {self._change['from']} as well."

    def _new(self, ifname: str) -> list:
        """The saved networks that this change has made."""
        return [n["uuid"] for n in self.backend.saved_wifi(ifname) or ()
                if n["ssid"] == self._change["to"] and n["uuid"] not in self._notes["before"]]

    def _forget_new(self, ifname: str) -> None:
        for uuid in self._new(ifname):
            self.backend.forget(uuid)

    @property
    def change_id(self) -> int:
        return (self._change or {}).get("id", 0)

    # ── a change that was cut off ──────────────────────────────────────────────
    @property
    def unfinished(self) -> bool:
        """Did the last run of the service end in the middle of a change?"""
        return bool(self._change) and self._change.get("state") != "done"

    def recover(self) -> None:
        """Bring a change to its end that a power cut or a restart has cut off: nobody has
        checked the network that the box may be on now. Never raises."""
        ifname = ""
        try:
            if not self._notes:                  # nothing had been touched yet
                self._done("error", None, f"{CUT_OFF} Nothing was changed.")
                return
            self._say("checking", f"{CUT_OFF} Checking what the box is connected to.")
            notes = self._notes
            for wait in range(0, WAKE_SECONDS, 3):
                ifname = iface_mod.resolve(notes["ifname"], notes["mac"],
                                           iface_mod.wifi_adapters() if notes["mac"] else {})
                row = self._row(ifname)
                if row.get("uuid") and row["state"].startswith("connected"):
                    break
                self._sleep(3)
            else:
                row = {}
            if not ifname or self._claim(ifname):
                self._done("error", None, CUT_OFF)
                return
            here, to = row.get("uuid", ""), self._change["to"]
            result, words = "error", CUT_OFF
            if here and here in (notes["uuid"], *self._new(ifname)):
                result, words = self._check(ifname, to)
            back = None
            if result != "ok":
                back, where = self._back(ifname)
                words = f"{words} {where}".strip()
            else:
                words = f"{words}{self._let_go()}"
            self._done(result, back, words)
        except Exception as e:  # noqa: BLE001
            log.error("the interrupted Wi-Fi change could not be finished: %s", type(e).__name__)
            self._done("error", None, CUT_OFF)
        finally:
            if ifname:
                self._release(ifname)
