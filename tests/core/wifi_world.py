# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""A box whose Wi-Fi is chosen by hand: the real provisioning service and nmcli backend against
the small model of NetworkManager that the hotspots' stories use, with what a choice needs more:
names of any kind, kinds of keys, nmcli's own words for what went wrong. No command is run."""
from __future__ import annotations

import subprocess
from dataclasses import dataclass

import core.state as cstate
from core import provisioning as P
from core import provisioning_net as N
from core.config import Config
from core.provisioning_service import ProvisioningService
from core.wifi_nmcli import WifiBackend
from tests.core.test_provisioning_scenarios import NEVER, PSK, FakeNm, Net

EPOCH = 1_790_000_000           # the time of day when a story begins
SECRETS = "Error: Connection activation failed: Secrets were required, but not provided."
# nmcli says this below the error of "connection up"
HINT = "Hint: use 'journalctl -xe NM_CONNECTION=u-1 + NM_DEVICE=wlan0' to get more details."


@dataclass
class Wifi(Net):
    security: str = "WPA2"
    signal: int = 70
    hidden: bool = False
    five: int = 0               # its strength on 5 GHz; an adapter for 2.4 GHz never hears that
    only: str = ""              # "5": it has no radio on 2.4 GHz


def terse(text) -> str:
    return str(text).replace("\\", "\\\\").replace(":", "\\:")


class WifiNm(FakeNm):
    """``silent``: NetworkManager gives no answer from now on."""

    def __init__(self, nets, **kw):
        self.silent, self.scans, self.stuck, self.made = False, 0, {}, 0
        self.high = set()                            # the adapters that also have 5 GHz
        self.resting = set()                         # told to disconnect: nothing by itself
        super().__init__(nets, **kw)

    def _save(self, name, ssid, psk):
        uuid = super()._save(name, ssid, psk)
        self.made += 1                               # an identifier without the name in it
        self.profiles[f"u-{self.made}"] = self.profiles.pop(uuid)
        return f"u-{self.made}"

    def nmcli(self, args, timeout=20.0):
        if self.silent:
            self.asked.append(list(args))
            self.tick(timeout)
            raise subprocess.TimeoutExpired(["nmcli", *args], timeout)
        self.said = ""
        out = super().nmcli(args, timeout)
        if out.returncode and self.said:
            hint = "" if "connect" in args else HINT + "\n"
            out.stderr = f"Warning: something else.\n{self.said}\n{hint}"
        return out

    settling = False

    def settle(self):
        self.settling = True
        super().settle()
        self.settling = False
        for ifn in [i for i, u in self.stuck.items() if self.dev[i] != u]:
            del self.stuck[ifn]

    def _run(self, a):
        line = " ".join(a)
        if line.endswith("device status"):
            rc, out = super()._run(a)
            rows = [ln if ln.split(":")[0] not in self.stuck else
                    ln.replace("connecting (prepare)", self.doing(ln.split(":")[0]))
                    for ln in out.splitlines()]
            return rc, "\n".join([*rows, "p2p-dev-wlan0:wifi-p2p:disconnected::"])
        if a[1:4] == ["dev", "wifi", "list"]:
            fresh = a[-1] == "yes"
            self.scans, self.t = self.scans + fresh, self.t + 3 * fresh
            if self.dev[a[5]] in N.OUR_CON_NAMES:
                return 0, ""
            on = self.profiles.get(self.dev[a[5]], {}).get("ssid") if self.network(a[5]) else ""
            return 0, "\n".join(
                f"{'' if n.hidden and s != on else terse(s)}:{strength}:{terse(n.security)}:"
                f"{'*' if s == on else ' '}:{mhz} MHz"
                for s, n in self.nets.items() if self.heard(a[5], s)
                and (fresh or s in self.lately or s == on)
                for mhz, strength in ((2437, 0 if n.only else n.signal), (5180, n.five))
                if strength and (mhz < 5000 or a[5] in self.high))
        if line == "UUID,TYPE,TIMESTAMP,NAME connection show":
            return 0, "\n".join(
                [f"{u}:802-{'3-ethernet' if p['ssid'] == '(cable)' else '11-wireless'}:"
                 f"{p['used']}:{terse(p['name'])}" for u, p in self.profiles.items()]
                + [f"u-{name}:802-11-wireless:9:{name}" for name in self.aps])
        if line == "UUID connection show":
            return 0, "\n".join([*self.profiles, *(f"u-{name}" for name in self.aps)])
        if a[0].startswith("connection.uuid"):
            return 0, "\n\n".join(
                f"connection.uuid:{u}\nconnection.interface-name:{p['ifn']}\n"
                f"802-11-wireless.ssid:{terse(p['ssid'])}\n802-11-wireless.mode:infrastructure\n"
                f"802-11-wireless.hidden:{'yes' if self.nets[p['ssid']].hidden else 'no'}\n"
                "802-11-wireless.mac-address:" + (
                    f"\n802-11-wireless-security.key-mgmt:{p.get('key', 'wpa-psk')}"
                    if p.get("key", "wpa-psk") else "")
                for u, p in ((u, self.profiles[u]) for u in a[4::2]))
        if a[:2] == ["device", "disconnect"]:
            self._free(a[2])
            self.resting.add(a[2])
            return 0, ""
        if a[:3] == ["connection", "delete", "uuid"]:
            self.changed.add(a[3])
            for ifn in [i for i, w in self.dev.items() if w == a[3]]:
                self.dev[ifn] = ""
            return (0 if self.profiles.pop(a[3], None) else 10), ""
        return super()._run(a)

    lately: tuple = ()          # what a list without a scan still knows

    def heard(self, ifn, ssid):
        return super().heard(ifn, ssid) and (ifn in self.high or not self.nets[ssid].only) \
            and not (ifn in self.resting and self.settling)

    def doing(self, ifn):
        return "connecting (getting IP configuration)"

    def _refused(self, ssid, ifn, psk, wait):
        """What stands in the way of this network: (exit code, nmcli's words), or None."""
        net = self.nets.get(ssid)
        if net is None or not self.heard(ifn, ssid):
            return 10, "Error: Connection activation failed: The Wi-Fi network could not be found."
        if psk != PSK and net.security not in ("", "--"):
            return 4, SECRETS
        if net.dhcp > self.t + wait:
            return 3, f"Error: Timeout {wait} sec expired."
        return None

    def _go(self, ifn, uuid, wait):
        """An activation that nmcli waits for."""
        p = self.profiles[uuid]
        self._free(ifn)
        self.resting.discard(ifn)
        self._start(ifn, uuid)
        p.update(auto=True, rest=0.0)
        no = self._refused(p["ssid"], ifn, p["psk"], wait)
        if no is None:
            self.t += 6
            self.ready[ifn] = self.t
            return 0, ""
        rc, self.said = no
        if rc == 3:                                  # NetworkManager goes on with it
            self.t += wait
            self.stuck[ifn] = uuid
        else:
            self.t += 12
            self.dev[ifn], p["auto"] = "", rc != 4
        return rc, ""

    def _connection(self, a):
        if a[0] == "--wait" and a[1] != "0":
            return self._go(a[7], a[5], int(a[1])) if a[5] in self.profiles else (10, "")
        return super()._connection(a)

    def _join(self, a):
        ssid, ifn = a[5], a[a.index("ifname") + 1]
        psk = a[a.index("password") + 1] if "password" in a else ""
        if not self.heard(ifn, ssid) or self.nets[ssid].hidden and "hidden" not in a:
            self.said = f"Error: No network with SSID '{ssid}' found."
            return 10, ""
        uuid = self._save(a[a.index("name") + 1], ssid,
                          PSK if self.nets[ssid].security in ("", "--") else psk)
        self.profiles[uuid].update(ifn=ifn, key="wpa-psk" if psk else "")
        return self._go(ifn, uuid, int(a[1]))


class Box:
    """The service on a box with these networks around it."""

    def __init__(self, folder, monkeypatch, nets, *, nm=None, registry=True, **kw):
        self.nm = nm or WifiNm(nets, **kw)
        self.folder, self.cfg = folder, Config(root=folder)
        self.settings = dict(P.DEFAULTS, ap_password="walnut-river-blue-7")
        self.captive = folder / "names" / "sentinel-captive.conf"
        self.captive.parent.mkdir(parents=True, exist_ok=True)
        self.nm.names_dir = self.captive.parent
        self.adapters = {i: {"mac": "", "usb": i != "wlan0"} for i in self.nm.wifi}
        for name, fake in (("run_probe", self.nm.probe), ("dns_answers", self.nm.dns_answers),
                           ("ssh_session_ifaces", lambda: set()),
                           ("default_route", lambda: self.nm.first() or ""),
                           ("_own_addresses", lambda: {f"192.0.2.{n}": i for n, i in enumerate(
                               self.nm.dev, 10) if self.nm.network(i)})):
            monkeypatch.setattr(N, name, fake)
        monkeypatch.setattr(N.iface_mod, "wifi_adapters", lambda: self.adapters)
        monkeypatch.setattr(N.iface_mod, "stable_mac", lambda ifn, *a: "")
        monkeypatch.setattr(cstate, "ssh_iface", lambda: "")
        self.registry = cstate.InterfaceRegistry(folder / "interfaces.json") if registry else None
        self.start()

    def start(self):
        """The service starts, or starts again."""
        be = WifiBackend(lambda: self.settings, self.cfg)
        be._nmcli, be._sleep, be._nft = self.nm.nmcli, self.nm.tick, self.nm.nft
        be.ap_clients, be.traffic = lambda ifn: 0, lambda ifname="": set()
        self.jobs = []
        self.svc = ProvisioningService(
            self.cfg, backend=be, settings_fn=lambda: self.settings, registry=self.registry,
            captive_dns_path=str(self.captive), now_fn=lambda: self.nm.t,
            spawn_fn=lambda fn, *a: self.jobs.append((fn, a)))
        self.svc.wifi._sleep, self.svc.wifi._clock = self.nm.tick, lambda: EPOCH + self.nm.t
        self.be = be

    def work(self):
        while self.jobs:
            fn, args = self.jobs.pop(0)
            fn(*args)

    def view(self):
        return self.svc.handle({"action": "wifi"})

    def look(self):
        answer = self.svc.handle({"action": "wifi_look"})
        self.work()
        return answer

    def use(self, uuid="", **fields):
        """Ask for a network, and wait for the outcome. Returns the change, or the refusal."""
        req = {"uuid": uuid} if uuid else {"password": "", "hidden": False, **fields}
        req = {"action": "wifi_use", "stay": False, **fields, **req}
        answer = self.svc.handle(req)
        if not answer["ok"]:
            return answer["error"]
        self.work()
        change = self.view()["change"]
        assert change["id"] == answer["id"] and change["state"] == "done"
        return change

    def uuid(self, name):
        return next(u for u, p in self.nm.profiles.items() if p["name"] == name)

    def on(self, ifn="wlan0"):
        """The name of the network the adapter is on, "" when it is on none."""
        p = self.nm.profiles.get(self.nm.dev[ifn])
        return p["ssid"] if p and self.nm.network(ifn) else ""

    def saved(self):
        return sorted(p["name"] for p in self.nm.profiles.values())

    def names(self):
        return [n["ssid"] for n in self.view()["networks"]]
