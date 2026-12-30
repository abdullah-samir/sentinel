# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Every sentence about repairs, in one place: the page, the report, the command line and the
front panel say the same. Plain text: whoever shows it escapes it."""
from __future__ import annotations

import math
from collections import Counter
from datetime import datetime
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Tuple

from core.baseline import _is_kev
from core.device_kinds import describe, in_sentence, maker
from core.device_match import SELF
from core.identity import clean_text
from core.schema import NO_TIME, SEVERITY_RANK, moment
from reporting.repairs import check
from reporting.repairs.cases import OLD_DAYS, Case, Device, Item, port_text
from reporting.repairs.proof import Answer
from reporting.repairs.rules import Rules, sort_of
from reporting.repairs.whatif import Grade

LABEL = {check.REPAIRED: "Repaired, proven", check.STILL: "Still there",
         check.UNPROVEN: "Not proven", check.BACK: "Came back",
         check.UNCHECKED: "Not checked yet", check.RUNNING: "Check is running"}
LEVEL = {check.REPAIRED: "ok", check.STILL: "bad", check.UNPROVEN: "warn", check.BACK: "bad",
         check.UNCHECKED: "", check.RUNNING: "run"}
SHOWN = 12                                 # findings that a list names before "and 4 more"

# Proven gone: what is there now, and why that is a proof.
_GONE = {
    "closed": ("port {port} is closed",
               "The device answered at other ports in the same scan, so it was there."),
    "quiet_twice": ("no answer at port {port}, in two scans",
                    "The device answered at other ports both times."),
    "version": ("{now}", "The list of known holes has none of them for this version. The version "
                "numbers were compared; the holes themselves were not tried out."),
    "tested_negative": ("tested, and the hole is not there",
                        "The test for this hole ran again on the device itself."),
    "tested": ("the same check finds nothing", "The check that had found it ran again."),
    "other_service": ("{now} answers at port {port}", "Something else uses this port now."),
    "service": ("port {port} is closed", "The service that took the password is closed. That a "
                "password is no longer heard would not be a proof."),
    "protected": ("the network is protected with {now}", "It was heard on the air."),
    "rejoined": ("the device is in your network", "Its own hotspot is not needed any more."),
    "moved_on": ("nothing at port {port}", "The service has moved to another port."),
    "address_left": ("nothing at {was}, in two scans",
                     "The device answered at another address both times."),
}
# Not proven: the reason, and what helps.
_WHY = {
    "unfinished": "The check did not get to its end: {reason}. Start it again.",
    "other_device": "Another device has this address now, so its answers say nothing about this "
                    "one. An ordinary scan of the network finds out where this one is.",
    "which_device": "Something answered at this address, but nothing shows that it is the same "
                    "device as before.",
    "no_answer": "The device did not answer. It may be asleep, switched off or away. Silence is "
                 "not a repair: switch it on and check again.",
    "moved": "The same program answers at port {now} now. It has only moved.",
    "wanders": "This service takes another port each time it starts, and this scan did not ask "
               "all of them.",
    "silent": "Port {port} gave no answer, but did not say that it is closed either. One silent "
              "scan proves nothing. Check again in ten minutes or later: a second one counts.",
    "not_open": "Port {port} was not found open, but this scan did not note whether it said that "
                "it is closed. Check again in ten minutes or later: a second scan counts.",
    "cve_data": "The software is still the same version ({now}). Only the list of known holes "
                "has changed since.",
    "address": "It was found at {was}, another address of this device, and this scan got no "
               "answer from there. Check again.",
    "no_version": "The program did not say its exact version this time, so there is nothing to "
                  "compare with {was}.",
    "no_old_version": "The earlier scan did not learn the exact version, so there is nothing to "
                      "compare {now} with.",
    "no_detail": "Port {port} is still open, and it could not be recognised what answers there.",
    "not_matched": "The version has changed from {was} to {now}, but it was not compared with the "
                   "list of known holes, or that list was shorter than before.",
    "not_checked": "This scan did not run the check that found it.",
    "overheard": "This was heard on the network when somebody used it. The service is still "
                 "there, and that nobody used it during a scan proves nothing.",
    "on_air": "The network is still heard with the same setting.",
    "not_heard": "The setting was not heard this time. A weak signal can cause that, so a second "
                 "scan has to say the same.",
}
# What is no thing to do, by the answer of Rules.why_left_out; events have theirs in the table.
LEFT_OUT = {
    "notes": "only for information, for example a service that is open as it should be",
    "neighbours": "about Wi-Fi networks of other people",
    "conclusions": "drawn from the findings above, and gone when they are",
}


class Change(NamedTuple):
    """One line of the proof: before and after."""
    count: int                             # of the findings that it ends
    before: str
    after: str
    why: str


class _Facts(dict):
    def __missing__(self, key: str) -> str:
        return "unknown"


def _fill(text: str, facts: Dict[str, Any]) -> str:
    known = {k: clean_text(str(v), 120) for k, v in facts.items() if v not in (None, "")}
    return text.format_map(_Facts(known))


def why_not(answer_why: str, facts: Dict[str, Any]) -> str:
    return _fill(_WHY.get(answer_why, "This scan could not tell."), facts)


def plural(n: int, one: str, many: str = "") -> str:
    return f"{n} {one if n == 1 else many or one + 's'}"


def day(at: str, clock: bool = False) -> str:
    """"30 Dec 2026", in the time of the place."""
    when = moment(at)
    if when == NO_TIME:
        return "an unknown day"
    said = datetime.fromtimestamp(when)
    return f"{said.day} {said:%b %Y}" + (f", {said:%H:%M}" if clock else "")


def lasted(seconds: float) -> str:
    """How long something was open."""
    if not math.isfinite(seconds):                 # a scan without a readable time
        return "an unknown time"
    minutes = max(0, int(seconds // 60))
    if minutes < 60:
        return "less than an hour"
    if minutes < 48 * 60:
        return plural(minutes // 60, "hour")
    return plural(minutes // 1440, "day")


def about(seconds: float) -> str:
    """How long a check takes: never more exact than it is known."""
    minutes = round(seconds / 60)
    return "about a minute" if minutes <= 1 else f"about {minutes} minutes"


# --------------------------------------------------------------------------- #
# the thing to do
# --------------------------------------------------------------------------- #
def _services(case: Case) -> Dict[str, dict]:
    """What recon knew about the ports where the open (else all known) faults were."""
    items = case.open or [i for p in case.periods for i, _t, _a in p.answers]
    out: Dict[str, dict] = {}
    for item in items:
        for place in item.places.values():
            out.setdefault(port_text(place.held.port),
                           place.held.seen.open.get(place.held.port) or {})
    return out


def _software(case: Case, rules: Rules) -> str:
    """"the web server (Lab httpd)", as far as the scans know it."""
    if not case.subject:
        return "the software of this device"
    recs = list(_services(case).values())
    word = next((rules.words[r["service"]] for r in recs if r.get("service") in rules.words), "")
    product = next((str(r.get("product")) for r in recs if r.get("product")), "") \
        or case.subject.rpartition(":")[2].replace("_", " ")
    product = clean_text(product, 50)
    return f"{word} ({product})" if word and product else word or product or "this program"


def title(case: Case, rules: Rules) -> str:
    sample = max((i.sample for i in case.items.values()), default={},
                 key=lambda f: SEVERITY_RANK.get(str(f.get("severity")), 0))
    text = case.action.title
    if "{software}" in text:
        text = text.replace("{software}", _software(case, rules))
    return text.replace("{finding}", clean_text(str(sample.get("title") or "a finding"), 90))


def ends(case: Case) -> str:
    """"Ends 14 findings, one of them is used by real attackers." """
    count, used = len(case.reports()), sum(any(map(_is_kev, i.reports())) for i in case.open)
    said = f"Ends {plural(count, 'finding')}"
    if not used:
        return said + "."
    if count == 1:
        return said + ", which real attackers use."
    return said + (", one of them is used by real attackers." if used == 1 else
                   f", {used} of them are used by real attackers.")


def moves(before: Grade, after: Grade, whose: str = "This device") -> str:
    """What the grade does."""
    if after.letter != before.letter:
        return f"{whose} goes from {before.letter} to {after.letter}."
    if after.points != before.points:
        return (f"{whose} stays at {before.letter}, with {after.points} instead of "
                f"{plural(before.points, 'point')}.")
    return f"On its own this does not change the grade of {whose[:1].lower() + whose[1:]}."


def found(case: Case) -> List[dict]:
    """What a scan reported, the worst first."""
    rows = [{"title": clean_text(str(f.get("title") or ""), 200), "kev": _is_kev(f),
             "severity": str(f.get("severity") or "info").lower()} for f in case.reports()]
    return sorted(rows, key=lambda r: (not r["kev"], -SEVERITY_RANK.get(r["severity"], 0),
                                       r["title"]))


def where(case: Case) -> List[str]:
    """Which program at which port has the faults: "Lab httpd 2.4.1 at port 80: 14 findings".
    The address is named where the device has several."""
    count: Counter = Counter()
    for place in (p for i in case.open for p in i.places.values()):
        port, seen = place.held.port, place.held.seen
        rec = seen.open.get(port) or {}
        name = " ".join(str(rec.get(k) or "") for k in ("product", "version")).strip() \
            or str(rec.get("service") or "")
        count[(clean_text(name, 80) or ("A service" if port else "The device"),
               f"at port {port[0]}{' (UDP)' if port[1] == 'udp' else ''}" if port else "",
               f"of {seen.ip}" if seen.beside else "")] += len(place.reports)
    return [f"{' '.join(filter(None, words))}: {plural(n, 'finding')}"
            for words, n in count.most_common()]


def known(device: Device) -> str:
    """What is known about the device itself, and that its model is not."""
    if device.key == SELF:
        return "This is the appliance itself."
    if device.key.startswith("wifi:"):
        return "This is your own Wi-Fi network. Its settings are in the router."
    who, kind = maker(device.vendor), describe(device.kind)
    made = f" made by {who}" if who else ""
    if kind.key == "unknown":
        made = f", only that it is{made}" if made else ""
        said = f"The scans could not tell what kind of device this is{made}."
    else:
        said = f"The scans take this for a device of the kind “{in_sentence(kind.label)}”{made}."
    if sort_of(device.kind) == "computers":
        system = clean_text(device.system, 80)
        return said + (f" Its system looks like {system}." if system else "")
    return said + (" Its exact model is not known here, so the steps name no menus. The model is "
                   "usually printed on the device, and its app shows it too.")


# --------------------------------------------------------------------------- #
# the verdict
# --------------------------------------------------------------------------- #
def _was(item: Item, answer: Answer) -> str:
    """How it was, for the left side of the proof."""
    if answer.facts.get("was"):
        return clean_text(str(answer.facts["was"]), 120)
    said = clean_text(str(item.sample.get("title") or ""), 120)
    port = answer.facts.get("port")
    return said if not port or str(port) in said else f"{said}, port {port}"


def changes(answers: Iterable[Tuple[Item, str, Answer]]) -> List[Change]:
    """Before and after, with one line for all faults that ended in the same way."""
    lines: Dict[Tuple[str, str, str], int] = {}
    for item, _place, answer in answers:
        now, why = _GONE.get(answer.why, ("not found any more", ""))
        key = (_was(item, answer), _fill(now, answer.facts), why)
        lines[key] = lines.get(key, 0) + 1
    return [Change(n, *key) for key, n in lines.items()]


def verdict(said: check.Verdict, case: Case) -> str:
    """One or two sentences for the verdict."""
    part = f"{said.gone} of {said.gone + said.left} findings are proven gone. " \
        if said.gone and said.left and said.value != check.BACK else ""
    if said.value == check.REPAIRED:
        return f"Proven gone on {day(said.at, True)}."
    if said.value == check.STILL:
        return part + f"The scan of {day(said.at, True)} found it again."
    if said.value == check.UNPROVEN:
        return part + why_not(said.why, said.facts)
    if said.value == check.BACK:
        times = "" if case.returns == 1 else f", for the {_nth(case.returns)} time"
        return f"It was proven gone, and it is back since {day(said.at)}{times}."
    if said.value == check.RUNNING:
        return "The check is running now."
    return part + f"Last found on {day(said.at)}. Nobody has checked it since."


def _nth(n: int) -> str:
    return {2: "second", 3: "third"}.get(n) or f"{n}th"


def left(accepted: Optional[Any]) -> str:
    """The decision to leave it, in words."""
    if accepted is None:
        return ""
    if accepted.state == "over":
        return f"You wanted to leave this until {day(accepted.until)}. That day has come."
    if accepted.state == "worse":
        return (f"You decided on {day(accepted.since)} to leave this, but it has become worse "
                "since.")
    until = f"until {day(accepted.until)}" if accepted.until else "until you change it"
    return f"Left as it is {until}."


def old(n: int) -> str:
    """The entries that no list shows, because their devices are long gone."""
    return "" if not n else (f"{plural(n, 'more thing')} to do {'is' if n == 1 else 'are'} on "
                             f"devices that no scan has seen for {OLD_DAYS} days.")


def headline(repaired: int, todo: int, accepted: int) -> str:
    return f"{repaired} repaired and proven, {todo} to do, {accepted} accepted"


def ports(case: Case) -> List[str]:
    return sorted({port_text(p.held.port) for i in case.open for p in i.places.values()} - {""})
