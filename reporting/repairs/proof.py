# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Does a later scan prove that a finding is gone?

``core.baseline`` answers this for the report's list of changes, and its rule "not seen is
not gone" holds here too. "Repaired, proven" promises more than "no longer listed", so this
module asks for more before it says so:

* The device answered in that scan, and it is the same device. Another hardware address at
  its network address is another device, and none at all leaves it open.
* A device with several network addresses answers at the one where the fault was found.
* A closed port refused the connection. A port that gives no answer may be behind a
  firewall, or the answer was lost on the Wi-Fi: that takes a second scan with the same
  result.
* A service that takes another port each time counts as gone only when every port was asked.
* A CVE that was matched by the version is gone when the version changed. That the list of
  CVEs changed repairs nothing, and a range ("3.X - 4.X") is no other version.
* What several modules found, each of them has to miss.
* What was only overheard (a password, a hotspot) ends when what it was heard of has ended.

Pure. The answer always comes with a reason, which ``words`` turns into a sentence.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from functools import cached_property
from typing import Any, Collection, Dict, List, NamedTuple, Optional, Sequence, Tuple

from core.baseline import (EPHEMERAL_FROM, RunRecord, _EVENT_MODULES, _recognised, _service_of,
                           _version_change, exact_version, unusable_reason)
from core.device_match import SELF, _own_names, _says_other, clean_ip, clean_mac

Port = Tuple[int, str]                     # (23, "tcp")
GONE, QUIET, UNPROVEN, UNSEEN = "gone", "quiet", "unproven", "unseen"
_WEAKEST = (UNPROVEN, UNSEEN, QUIET, GONE)      # of several answers, the first of these counts
SECOND_LOOK = 600.0                        # seconds between two scans that count as two
_WIFI = ("wifi_open", "open_wifi", "wifi_wep", "wifi_wps")


class Answer(NamedTuple):
    """``gone``: proven. ``quiet``: not found, and that is all; twice is a proof.
    ``unproven``: somebody looked and cannot tell. ``unseen``: this scan was not about it."""
    value: str
    why: str = ""
    facts: Dict[str, Any] = {}

    @property
    def proven(self) -> bool:
        return self.value == GONE


@dataclass
class Look:
    """One device in one scan, at one of its addresses: what may be concluded from it."""
    record: RunRecord
    ip: str
    key: str                               # the device's lasting key (core.device_match)
    mac: str                               # as this scan saw it
    when: float
    number: int                            # of the run, counted from the oldest
    found: Collection[str] = field(default_factory=set)    # the actions it found something for
    programs: Dict[Port, str] = field(default_factory=dict)   # port -> "maker:product"
    beside: Collection[str] = ()           # its other addresses in this scan
    opened: Collection[Port] = ()          # all ports that a scan up to now found open on it

    @cached_property
    def asset(self) -> dict:
        return self.record.hosts.get(self.ip) or {}

    @cached_property
    def broken(self) -> str:
        """Why nothing may be concluded from the whole scan; "" when it ran to its end."""
        return unusable_reason(self.record.run) or (
            "it was stopped early" if self.record.recon.get("stopped") else "")

    @cached_property
    def states(self) -> Dict[str, str]:
        """"23/tcp" -> "closed" | "filtered", for the ports that recon was asked about."""
        said = self.record.recon.get("not_open")
        return dict((said if isinstance(said, dict) else {}).get(self.ip) or {})

    @cached_property
    def open(self) -> Dict[Port, dict]:
        """The ports where something answered in this very scan."""
        return {k: p for k, p in self.record.services(self.ip).items() if not p["_passive"]}

    @cached_property
    def answered(self) -> bool:
        """Did the device answer any question about a port? Silence proves nothing."""
        recon = self.record.recon
        if self.open or "closed" in self.states.values():
            return True
        silent = {str(ip) for name in ("no_port_answer", "not_port_scanned", "not_reached",
                                       "sweep_timed_out") for ip in recon.get(name) or ()}
        return "hosts_port_scanned" in recon and self.ip not in silent \
            and self.record.scan_status(self.ip) == "scanned"

    @cached_property
    def every_port(self) -> bool:
        """Were all 65535 TCP ports of the device asked? (61001 is on no short list.)"""
        return self.record.port_checked(self.ip, 61001, "tcp") is True

    def same_device(self, then: "Look", port: Optional[Port]) -> bool:
        """Is it the device that `then` saw? Its hardware address says so. Where no scan ever
        learned one, it needs the name it had, or another service that it offered before."""
        if self.key == SELF:
            return True
        if clean_mac(self.key):
            return self.mac == self.key
        if self.mac != then.mac or _says_other(then.asset, self.asset):
            return False
        return bool(_own_names(then.asset) & _own_names(self.asset)
                    or (set(then.open) - {port}) & set(self.open))


@dataclass
class Held:
    """A finding that waits for an answer: where it was, and in which scan."""
    finding: dict
    seen: Look
    port: Optional[Port] = None
    program: str = ""                      # "maker:product" of the software it is about
    wanders: bool = False                  # its service was seen to change its port
    action: str = ""
    usual_ports: Tuple[Port, ...] = ()     # where such a service usually is
    quiet: List[float] = field(default_factory=list)      # when scans did not find it

    @property
    def moves(self) -> bool:
        return self.wanders or (self.port is not None and self.port[0] >= EPHEMERAL_FROM)


def ask(held: Held, looks: Sequence[Look], elsewhere: bool = False,
        reports: Sequence[dict] = ()) -> Answer:
    """What a scan that does not report the finding at this place says about it. `looks`: the
    device in that scan, at each of its addresses. `elsewhere`: the scan reports the same fault
    of the same device at another place. `reports`: all that was said about the fault there."""
    each: Dict[str, dict] = {}
    for f in reports or [held.finding]:
        each.setdefault(str(f.get("module")), f)
    answers = [_at_its_address(replace(held, finding=f), looks, elsewhere) for f in each.values()]
    # In another version of the program, what was found in the old one is history.
    answer = next((a for a in answers if a.proven and a.why == "version"), None) or \
        _weakest(answers)
    if answer.value != QUIET:
        return answer
    when = looks[0].when
    earlier = [t for t in held.quiet if SECOND_LOOK <= abs(when - t) < float("inf")]
    held.quiet.append(when)
    if not earlier:
        return Answer(UNPROVEN, answer.why, answer.facts)
    return Answer(GONE, "address_left" if answer.why == "address" else "quiet_twice", answer.facts)


def _weakest(answers: Sequence[Answer]) -> Answer:
    return min(answers, key=lambda a: _WEAKEST.index(a.value))


def _at_its_address(held: Held, looks: Sequence[Look], elsewhere: bool) -> Answer:
    """Ask where it was found. A device that has another address since is asked at that one.
    An address that it had already beside the one of the finding knows nothing about it."""
    if not clean_ip(held.finding.get("target")):              # about a radio
        return _ask(held, looks[0], elsewhere)
    there = [look for look in looks if look.ip == held.seen.ip] or \
            [look for look in looks if look.ip not in held.seen.beside]
    if there:
        return _weakest([_ask(held, look, elsewhere) for look in there])
    now, facts = looks[0], {"was": held.seen.ip}
    if now.broken:
        return Answer(UNPROVEN, "unfinished", {"reason": now.broken})
    return Answer(QUIET if now.answered and now.record.searched(held.seen.ip) else UNPROVEN,
                  "address", facts)


def _ask(held: Held, now: Look, elsewhere: bool) -> Answer:
    f, module = held.finding, str(held.finding.get("module") or "")
    if now.broken:
        return Answer(UNPROVEN, "unfinished", {"reason": now.broken})
    if f.get("type") in _WIFI:
        return _on_air(f, now)
    if f.get("type") == "own_device_hotspot":
        return Answer(GONE, "rejoined") if now.record.settles(f, now.ip, held.seen.record) \
            else Answer(UNSEEN)
    if not now.same_device(held.seen, held.port):
        known = bool(now.mac) and bool(held.seen.mac)
        return Answer(UNPROVEN, "other_device" if known else "which_device")
    if module in _EVENT_MODULES:
        return _overheard(held, now)
    if held.port is None:
        return _by_module(held, now)
    here = now.open.get(held.port)
    if here is None:
        return _not_open(held, now, elsewhere)
    if f.get("type") == "open_service":
        return _other_service(held, now, here)
    if module in ("blue.vuln_match", "red.cve_verify"):
        return _other_version(held, now, here)
    return _by_module(held, now)


def _not_open(held: Held, now: Look, elsewhere: bool = False) -> Answer:
    """The port where it was is not open any more."""
    port, proto = held.port
    state = now.states.get(f"{port}/{proto}", "")
    if not state and now.record.port_checked(now.ip, port, proto) is not True:
        return Answer(UNSEEN)                          # nobody asked, or the scan does not say
    facts = {"port": port, "proto": proto}
    if not now.answered:
        return Answer(UNPROVEN, "no_answer", facts)
    if elsewhere:
        if held.moves:                                 # it has only taken another port
            return Answer(GONE, "moved_on", facts)
    else:
        moved = _same_program_at(held, now)
        if moved:
            return Answer(UNPROVEN, "moved", {**facts, "now": moved[0]})
        if held.moves and not now.every_port:
            return Answer(UNPROVEN, "wanders", facts)
    if state == "closed":
        return Answer(GONE, "closed", facts)
    return Answer(QUIET, "silent" if state else "not_open", facts)


def _same_program_at(held: Held, now: Look) -> List[int]:
    """Other ports where the same program answers, in a version that is not known to be
    another one. (Recon looks at every open port itself, so what it says needs no help.)"""
    if held.finding.get("type") == "open_service":
        return []
    then = held.seen.open.get(held.port) or {}
    product = str(then.get("product") or "").lower()

    def same(port: Port, rec: dict) -> bool:
        return bool(held.program) and now.programs.get(port) == held.program \
            or bool(product) and str(rec.get("product") or "").lower() == product
    return sorted(p[0] for p, rec in now.open.items()
                  if p != held.port and same(p, rec) and not _version_change(then, rec))


def _other_service(held: Held, now: Look, here: dict) -> Answer:
    """The port is open, but recon does not say the same about it as before."""
    then = held.seen.open.get(held.port) or {}
    read = _recognised(here) and here.get("method") != "table" \
        and bool(here.get("product")) >= bool(then.get("product"))
    told = [f for f in now.record.findings if f.get("module") == "red.recon_nmap"
            and f.get("type") == "open_service" and str(f.get("target")) == now.ip
            and _service_of(f) == held.port]
    if not told or not read:
        return Answer(UNPROVEN, "no_detail", {"port": held.port[0]})
    return Answer(GONE, "other_service", {"port": held.port[0], "now": _name(here),
                                          "says": str(told[0].get("detail") or "")})


def _other_version(held: Held, now: Look, here: dict) -> Answer:
    """The program still answers there. Matched by its version, a fault cannot be gone from
    the same one."""
    f, then = held.finding, held.seen.open.get(held.port) or {}
    facts = {"port": held.port[0], "was": _name(then), "now": _name(here),
             "tested": now.record.tested_negative(f, now.ip)}
    change = _version_change(then, here)
    if not change:
        if f.get("module") == "red.cve_verify" and facts["tested"]:
            return Answer(GONE, "tested_negative", facts)
        if not exact_version(here):
            return Answer(UNPROVEN, "no_version", facts)
        if not exact_version(then):
            return Answer(UNPROVEN, "no_old_version", facts)
        ran = now.record.module_checked("blue.vuln_match", now.ip, str(held.port[0]))
        return Answer(UNPROVEN, "cve_data", facts) if ran else Answer(UNSEEN)
    matched = dict(f, module="blue.vuln_match", type="vuln")
    if now.record.settles(matched, now.ip, held.seen.record) is not True:
        return Answer(UNPROVEN, "not_matched", facts)
    return Answer(GONE, "version", {**facts, "was": change[0], "now": change[1]})


def _by_module(held: Held, now: Look) -> Answer:
    """A check of a module that looks at the service itself: did it look again?"""
    looked = now.record.looked_at(held.finding, now.ip, held.seen.record)
    facts = {"port": held.port[0] if held.port else 0}
    if looked is None:
        return Answer(UNSEEN)
    if looked and not now.answered:
        return Answer(UNPROVEN, "no_answer", facts)
    return Answer(GONE, "tested", facts) if looked else Answer(UNPROVEN, "not_checked", facts)


def _overheard(held: Held, now: Look) -> Answer:
    """A password was heard on the way to this device. That none is heard proves nothing;
    but the service that took it can be closed. (Older scans filed a login to a server on the
    internet under the device that signed in, and its own port says nothing about that one.)"""
    ports = held.usual_ports
    if held.action in now.found or not set(ports) & set(now.opened):
        return Answer(UNSEEN)
    answers = [Answer(UNPROVEN, "overheard") if port in now.open else
               _not_open(Held(held.finding, held.seen, port), now) for port in ports]
    if all(a.value == UNSEEN for a in answers):
        return Answer(UNSEEN)
    if not all(a.proven or a.value == QUIET for a in answers):
        return next(a for a in answers if not a.proven and a.value != QUIET
                    and a.value != UNSEEN) if any(
            a.value == UNPROVEN for a in answers) else Answer(UNPROVEN, "overheard")
    return Answer(GONE, "service", {"port": ports[0][0]}) if any(a.proven for a in answers) \
        else Answer(QUIET, "not_open", {"port": ports[0][0]})


def _on_air(f: dict, now: Look) -> Answer:
    """How the own Wi-Fi is protected, as this scan heard it."""
    still = now.record.still_on_air(f)
    if still is None:
        return Answer(UNSEEN)
    if still:
        return Answer(UNPROVEN, "on_air")
    radio = now.record.others.get(str(f.get("target", "")).lower()) or {}
    facts = {"now": str(radio.get("encryption") or "")}
    # A weak signal can lose the part that announces WPS; a password cannot be misheard.
    return Answer(QUIET, "not_heard", facts) if f.get("type") == "wifi_wps" \
        else Answer(GONE, "protected", facts)


def _name(record: dict) -> str:
    """"Apache httpd 2.4.49", or the kind of service where nothing more is known."""
    said = " ".join(str(record.get(k) or "") for k in ("product", "version")).strip()
    return said or str(record.get("service") or record.get("name") or "")
