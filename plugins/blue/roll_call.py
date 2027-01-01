# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""blue.roll_call — who answered this scan, and who was only heard on the own Wi-Fi?

A sleeping lamp, a phone in a pocket: a scan asks for a minute or two and goes on, and a device
that did not answer is not on its list. But its radio can be heard. This step holds the two lists
against each other, asks the silent ones once more, and hands over who answers now, so that the
follow-up checks of the scan's depth reach them.

It uses every ear there is: the board's big antenna, if the dashboard runs and the board has the
radio addition, and the stick for 5 GHz that listens beside it; what Kismet and the Wi-Fi scan of
this run noted; and on a band where neither has listened for ten minutes, one more minute of a
USB adapter on the own channel, because those two hop over all channels and spend only seconds
there. Whatever is missing, the rest goes on.

What it is careful about. A device is asked only at an address that this run or the address book
ties to it, inside the scope, and only if nobody else has that address now. An answer counts only
from the same hardware address. And nobody is handed over without an answer: a host in the store
or a ``host`` fact brings a device to life that may be switched off. A run that looked for no
hosts (a Wi-Fi survey), or only at a part of the own network, blames nobody and asks nobody.

The comparison itself is ``core/radio/rollcall_match.py``, which the live part uses as well.
"""
from __future__ import annotations

import ipaddress
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Collection, Dict, List, Sequence, Tuple

from core import airodump, bands, ears_words, hostdisc
from core.baseline import RunRecord
from core.device_kinds import maker
from core.module import Manifest, Module
from core.oui import mac_key, maker_for
from core.radio import adapter, client, known, record
from core.radio import rollcall_words as words
from core.radio.rollcall_match import (ASK_MAX, HERE, STATIONS_MAX, Call, Heard, ask_again, merge,
                                       settle)
from core.radio.rollcall_run import (EARS, Lists, call_of, from_rows, from_table, listened, ours,
                                     own_points, read_run, reasons)
from core.registry import register
from core.schema import Severity, moment
from core.scope import in_scope

KEY, TITLE = "rollcall", "Roll call"
LAP_S = 60                                 # of an adapter, on the own channel of a band alone
LAP_CHANNELS = 2                           # own access points on more share the minute badly
ASK_FEW = 3                                # asked again when nearly nobody answered
ASK_S = 20.0                               # after which no further call begins
NAMED = 10                                 # devices a finding names

# One direct question to each, then one call to everybody who is still silent. No nmap, no
# listening: this is a second question and not a second search.
PLAN = hostdisc.Plan(name="roll call", min_rounds=1, max_rounds=1, budget_s=ASK_S,
                     sweep_rate=10.0, passive=False, nmap=False)
_SIGNED = {ear: program for program, ear in EARS.items()}      # as the Wi-Fi modules sign


class _Book(hostdisc.KnownHosts):
    """The pairs of address and hardware address to ask for, in memory. What the roll call
    supposes must not get into the memory that every scan relies on."""

    def __init__(self, networks: Sequence[Any], pairs: Dict[str, str]) -> None:
        super().__init__(Path("unused"))
        for network in networks:
            self.record(network, "", [hostdisc.HostEvidence(ip=ip, mac=mac)
                                      for ip, mac in pairs.items()])

    def load(self) -> None:
        self._lans = {}

    def save(self) -> bool:
        return True


@dataclass
class _Ear:
    """What one ear heard on the own access points (or all of them together), and how long it
    was on their channel on each band."""
    rows: List[Heard] = field(default_factory=list)
    each: Dict[str, float] = field(default_factory=dict)
    more: bool = False                     # there were more devices than it could list
    by: str = ""                           # "board", "adapter", "both"; "": nobody listened
    bands: Dict[str, str] = field(default_factory=dict)    # what was done on each

    @property
    def seconds(self) -> float:
        return max(self.each.values(), default=0.0)


@register
class RollCall(Module):
    manifest = Manifest(
        name="blue.roll_call",
        category="blue",
        title=TITLE,
        description="Compares who answered with who was heard on your Wi-Fi, and asks the "
                    "silent ones once more.",
        provides=["roll_call"], phase="R",
        consumes=["host"],
        produces=["host"],
        display=TITLE,
    )

    def is_available(self, ctx) -> Tuple[bool, str]:
        if getattr(getattr(ctx, "config", None), "radio_enabled", True) is False:
            return False, "the radio features are switched off (SENTINEL_RADIO=0)"
        return True, ""                    # without an ear it says so in its record

    def run(self, ctx) -> None:
        try:
            self._run(ctx)
        except Exception as e:  # noqa: BLE001 - a roll call that fails must not end the scan
            ctx.log.error("roll_call failed: %s", e)
            ctx.store.add_finding(
                module=self.manifest.name, type="module_error", severity=Severity.LOW,
                target=ctx.target, title="Roll call failed", detail=str(e) or type(e).__name__,
                tags=["radio", KEY, "error"])

    def _run(self, ctx) -> None:
        run = ctx.store.to_dict()
        lists, book = read_run(run), known.known(ctx.config)
        home = known.home(ctx.config, book)
        points, searched = own_points(home), lists.whole and _searched(run)
        ctx.store.set("rollcall.missing", {})
        if not points:
            self._put(ctx, lists, moment(run["started_at"]),
                      {**words.without(*words.NOT_KNOWN[:3], time.time()), "source": "scan"})
            ctx.log.info("roll_call: it is not known which Wi-Fi is the own one")
            return
        ear = self._listen(ctx, lists, home, points, searched)
        call = call_of(ear.rows, lists, home, book)
        said = {"seconds": ear.seconds, "by": ear.by, "more": ear.more, "bands": ear.bands,
                "first": not book.census, "maker": lambda mac: maker(maker_for(mac, ctx.config))}
        facts = words.facts_of(call, lists, book, home, **said)
        if not searched or not ear.by:
            self._keep(ctx, run, lists, facts, {}, nobody_asked=not searched)
            ctx.log.info("roll_call: nothing to compare")
            return
        pairs, left = self._whom(ctx, call, lists, book, facts["apart"])
        asked, back = self._ask(ctx, pairs, lists)
        for s in (*call.silent, *call.later, *call.hinted):
            if s.mac in back:
                self._hand_over(ctx, s, back[s.mac], home)
        call = settle(call, asked, back, time.time())
        facts = words.facts_of(call, lists, book, home, asked=asked, back=back, left=left, **said)
        new = {s.mac: s.then for s, _device, guess in reasons(call.silent, call, lists, book)
               if guess == "new"}
        # Who was silent, for the live part: after a restart it remembers nobody.
        noted = {"first": not book.census, "silent": [s.mac for s in call.silent][:STATIONS_MAX]}
        self._tell(ctx, run, lists, facts, new, asked, noted)

    # --- listening ----------------------------------------------------------
    def _listen(self, ctx, lists: Lists, home: known.Home, points: Collection[str],
                searched: bool) -> _Ear:
        """All ears together. For a run that asked nobody, what it has noted is enough."""
        board = self._board(ctx, lists) if searched else _Ear()
        laps = self._laps(ctx, home, points, board.each) if searched else []
        run, by = listened(lists)
        ears = {"board", "adapter"} if by == "both" else {by} - {""}
        ears |= {"board"} if board.each.get("2.4") else set()
        ears |= {"adapter"} if board.each.get("5") or any(lap.seconds for lap in laps) else set()
        # Those who listen all day do it at the same time as the others: not added.
        each = {b: max(board.each.get(b, 0.0),
                       run[b] + sum(lap.each.get(b, 0.0) for lap in laps)) for b in bands.BANDS}
        did = {b: ears_words.LISTENED if board.each.get(b) or any(lap.each.get(b) for lap in laps)
               else lists.bands[b] for b in bands.BANDS}
        return _Ear(merge(ours(lists, points), board.rows, *(lap.rows for lap in laps)),
                    each, board.more, "both" if len(ears) > 1 else next(iter(ears), ""), did)

    def _board(self, ctx, lists: Lists) -> _Ear:
        """Everybody that the big antenna, and the stick for 5 GHz, have heard since this scan
        began to ask."""
        if not lists.asked:
            return _Ear()
        said = client.ask(ctx.config, KEY, "heard", {"asked": [list(t) for t in lists.asked]},
                          by="scan")
        if not said.ok:
            ctx.log.info("roll_call: no list from the sensor board: %s", said.words)
            return _Ear()
        each = said.data.get("each")       # a dashboard from before 5 GHz does not say it
        each = {b: _seconds(each.get(b)) for b in bands.BANDS} if isinstance(each, dict) \
            else {"2.4": _seconds(said.data.get("seconds"))}
        return _Ear(from_rows(said.data.get("rows")), each, said.data.get("more") is True)

    def _laps(self, ctx, home: known.Home, points: Collection[str],
              heard: Dict[str, float]) -> List[_Ear]:
        """One more minute where the own devices are, on each band that nobody has listened to
        for long enough. Two adapters do it at the same time; one for both takes two minutes, so
        that 2.4 GHz has its whole one."""
        want = {b: there for b in bands.BANDS if heard.get(b, 0.0) < words.LEARN_S
                and (there := _channels(home, points, b))}
        if not want or ctx.should_stop():
            return []
        low, high = want.get("2.4"), want.get("5")
        if low and high:
            first = [next(iter(adapter.choose(ctx.config, there[:1])[0]), "")
                     for there in (low, high)]
            if first[0] == first[1] != "":
                return [self._lap(ctx, [*low, *high], points, 2 * LAP_S)]
        with ThreadPoolExecutor(2, "roll-call") as pool:
            return list(pool.map(lambda there: self._lap(ctx, there, points, LAP_S),
                                 want.values()))

    def _lap(self, ctx, channels: List[int], points: Collection[str], wanted: int) -> _Ear:
        ctx.log.info("roll_call: listening for %d s on channel %s", wanted,
                     " and ".join(map(str, channels)))
        # Only for 5 GHz it matters which adapter that is.
        high = next((c for c in channels if bands.band(c) == "5"), None)

        def stopping() -> bool:
            return ctx.should_stop() or adapter.wanted_back(ctx.config)

        try:
            table, seconds = adapter.borrow(
                ctx.config, KEY, TITLE,
                lambda iface: airodump.listen(iface, wanted, channels, stopping),
                **({"channel": high} if high else {})), float(wanted)
        except airodump.Stopped as e:
            table, seconds = e.table, e.seconds
        except (RuntimeError, OSError, ValueError) as e:       # also NoAdapter
            ctx.log.info("roll_call: the USB adapter did not listen: %s", e)
            return _Ear()
        # Two channels share the time: on each one it has listened for half of it.
        return _Ear(from_table(table, seconds, points, time.time()),
                    {bands.band(c): seconds / len(channels) for c in channels})

    # --- asking once more ---------------------------------------------------
    def _whom(self, ctx, call: Call, lists: Lists, book: known.Known, apart: bool
              ) -> Tuple[Dict[str, str], int]:
        """``({address: MAC}, how many more there was no room for)``. When nearly nobody
        answered, a few are enough to see whether that is still so. The switch "Remember hosts
        between scans" is about just this: whom earlier scans have found is asked by address."""
        if ctx.should_stop() or not ctx.config.nmap_discovery_memory:
            return {}, 0
        rows = reasons([*call.silent, *call.later, *call.hinted], call, lists, book)
        pairs: List[Tuple[str, str]] = []
        while batch := ask_again(rows, call.places):           # each one is cut at ASK_MAX
            pairs += batch
            done = {mac for _ip, mac in batch}
            rows = [row for row in rows if row[0].mac not in done]
        pairs = [(ip, mac) for ip, mac in pairs if in_scope(ip, ctx.scope or [])]
        return dict(pairs[:ASK_FEW if apart else ASK_MAX]), \
            0 if apart else max(0, len(pairs) - ASK_MAX)

    def _ask(self, ctx, pairs: Dict[str, str], lists: Lists) -> Tuple[List[str], Dict[str, str]]:
        """``(the MACs that were asked, {MAC: address} of those that answered)``. Who has an
        address that turns out to be another device's is noted in ``lists.taken``."""
        if not pairs:
            return [], {}
        backend = hostdisc.default_backend()
        near = [n.network for n in backend.local_networks() if n.arp]
        pairs = {ip: mac for ip, mac in pairs.items()
                 if any(ipaddress.ip_address(ip) in n for n in near)}
        if not pairs:
            return [], {}
        ctx.log.info("roll_call: asking %d silent device%s once more", len(pairs),
                     "s" if len(pairs) > 1 else "")
        camp = hostdisc.Campaign(list(pairs), plan=PLAN, backend=backend,
                                 known=_Book(near, pairs), hold=ctx.hold,
                                 should_stop=ctx.should_stop)
        try:
            found = {ip: mac_key(h.mac) for ip, h in camp.run().hosts.items() if h.confirmed}
        finally:
            camp.close()
        lists.taken.update({ip: mac for ip, mac in found.items() if mac})
        back = {mac: ip for ip, mac in pairs.items() if found.get(ip) == mac}
        # Broken off: nobody knows who was asked by then, so only who answered counts as asked.
        return list(back) if ctx.should_stop() else list(pairs.values()), back

    def _hand_over(self, ctx, s: Heard, ip: str, home: known.Home) -> None:
        """It answered: from now on it is a host of this run like any other. No word about how
        it was found that only recon uses (``arp-unicast``, ``extra["discovery"]``): the rule
        that scans such hosts takes those for already scanned."""
        point = home.points.get(s.bssid)
        wifi = {"role": "client", "ap": s.bssid, "ssid": s.ssid or (point.ssid if point else ""),
                "channel": str(point.channel or "") if point else "",
                "signal": "" if s.rssi is None else str(s.rssi),
                "seen_by": _SIGNED.get(s.ears[-1], "") if s.ears else ""}
        ctx.store.add_asset(ip, alive=True, mac=s.mac.lower(), discovered_by=["radio"],
                            extra={"wifi": {k: v for k, v in wifi.items() if v}})
        if ctx.kb is not None:
            ctx.kb.add_fact("host", {"ip": ip, "mac": s.mac.lower(), "in_scope": True},
                            source_module=self.manifest.name, confidence=0.9)

    # --- telling ------------------------------------------------------------
    def _tell(self, ctx, run: dict, lists: Lists, facts: Dict[str, Any], new: Dict[str, str],
              asked: Collection[str], noted: Dict[str, Any]) -> None:
        """The record, what side doors wants to know, one line in the log, the findings. ``new``:
        the unknown ones, and where each was when the scan asked. A device in ``radio.new`` has
        been reported by the radio guard."""
        reported = {mac_key(mac) for mac in ctx.store.get("radio.new") or ()}
        self._keep(ctx, run, lists, facts, noted,
                   guarded=bool(new) and reported.issuperset(new))
        ctx.store.set("rollcall.missing", {
            r["mac"]: {"name": r["name"], "ip": r["ip"], "guess": r["guess"],
                       "asked": r["mac"] in asked} for r in facts["missing"]})
        ctx.log.info("roll_call: %d answered, %d heard, %d heard without an answer",
                     facts["answered"], facts["heard"],
                     facts["missing_n"] + facts["unmet"] + facts["unknown"]["n"])
        if facts["missing"]:
            self._silent(ctx, facts)
        for device in facts["unknown"]["list"]:
            if device["mac"] not in reported:
                self._unknown(ctx, device, facts, new.get(device["mac"]) == HERE)

    def _keep(self, ctx, run: dict, lists: Lists, facts: Dict[str, Any],
              noted: Dict[str, Any], **how: bool) -> None:
        now, began = time.time(), moment(run["started_at"])
        self._put(ctx, lists, began, {**noted, **words.finish(
            facts, now, run={"id": run["run_id"], "at": began, "end": now,
                             "workflow": run["workflow"]}, source="scan", **how)})

    @staticmethod
    def _put(ctx, lists: Lists, began: float, view: Dict[str, Any]) -> None:
        since = lists.asked[0][0] if lists.asked else began
        record.put(ctx.store, KEY, {**view, "since": since, "until": time.time()})

    def _silent(self, ctx, facts: Dict[str, Any]) -> None:
        n, rows = facts["missing_n"], facts["missing"][:NAMED]
        text = " ".join(f"{_called(r)}: {r['why']}" for r in rows)
        more = f" And {n - len(rows)} more." if n > len(rows) else ""
        # Waking helps one that may be asleep, not one that refuses or has another address.
        sleepy = sum(r["guess"] in ("", "rare") for r in rows)
        advice = "Scan again later." if not sleepy else "Wake it, then scan again." if n == 1 \
            else "Wake them, then scan again." if sleepy == len(rows) \
            else "Wake those that may be asleep, then scan again."
        ctx.store.add_finding(
            module=self.manifest.name, type="radio_missing_in_scan", severity=Severity.INFO,
            target=ctx.target,
            title=f"{n} device{'s' if n > 1 else ''} on your Wi-Fi did not answer the scan",
            detail=f"So the list of devices of this scan is not complete. {text}{more} "
                   f"{advice}",
            evidence=f"answered={facts['answered']}; heard={facts['heard']}; "
                     f"both={facts['both']}; {_listening(facts)}",
            tags=record.tags(ctx.store, KEY))

    def _unknown(self, ctx, device: Dict[str, str], facts: Dict[str, Any], here: bool) -> None:
        """``here``: it was heard while the scan looked for devices, so it was asked. Only
        encrypted data proves that it is on the Wi-Fi; a wrong password is heard as well."""
        proven = facts["unknown"]["proven"]
        seen = [f"maker={device['maker']}"] if device["maker"] else []
        seen += [f"signal={device['signal']}"] if device["signal"] else []
        ctx.store.add_finding(
            module=self.manifest.name, type="radio_new_device",
            severity=Severity.LOW if proven else Severity.INFO, target=device["mac"],
            title="A device on your Wi-Fi that no scan has found yet" if proven
            else "An unknown device talks to your access point",
            detail=words.unknown_why(1, proven) + (
                " It did not answer, so nothing on it was checked." if here else
                " It was heard, but not while this scan looked for devices, so nothing on it was "
                "checked."),
            evidence="; ".join([*seen, _listening(facts)]),
            tags=record.tags(ctx.store, KEY))


# --------------------------------------------------------------------------- #
# small helpers
# --------------------------------------------------------------------------- #
def _searched(run: dict) -> bool:
    """Did this run look for hosts, and to the end? The rule by which runs are compared, which
    asks for a finished run; what is missing here is only its last line."""
    return RunRecord({**run, "finished_at": run.get("finished_at") or "now"}).looked_for_hosts


def _seconds(value: Any) -> float:
    return float(value) if isinstance(value, (int, float)) and value > 0 else 0.0


def _channels(home: known.Home, points: Collection[str], band: str) -> List[int]:
    """Where the own access points send on this band, the one of the Pi's own connection
    first."""
    return list(dict.fromkeys(p.channel for p in home.points_on(band) if p.bssid in points
                              and p.channel and airodump.takes(p.channel)))[:LAP_CHANNELS]


def _called(row: Dict[str, Any]) -> str:
    return f"{row['name']} (last at {row['ip']})" if row["ip"] not in ("", row["name"]) \
        else row["name"]


def _listening(facts: Dict[str, Any]) -> str:
    said = facts["listened"]
    there = [b for b in bands.BANDS if facts["bands"][b] == ears_words.LISTENED]
    return f"listened={words.heard_for(said)}; by={words.EARS[said['by']]}" + (
        f"; on={' and '.join(there)} GHz" if "5" in there else "")
