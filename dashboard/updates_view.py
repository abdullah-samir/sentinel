# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The Health page's sections "Downloaded data" and "Tools", in words.

core/tools.py and core/updates.py know what is installed, what is newer and how the last update
went; this says it for the page, which is dashboard/templates/_updates.html. The page shows it
once, and asks for that part again while something runs (GET /api/health/updates).
"""
from __future__ import annotations

from datetime import datetime
from typing import List, Optional, Sequence

from core import readiness, tools, updates
from core.schema import NO_TIME, moment

_JOB = {"running": ("running", "run"), "done": ("done", "ok"), "failed": ("failed", "bad"),
        "interrupted": ("cut short", "bad")}
_STEP = {**_JOB, "waiting": ("waiting", ""), "skipped": ("left out", "warn")}
DAILY_HOW = ("How to install it is described in deploy/README.md, \"Keeping the CVE, IDS and "
             "template data fresh\".")


def count(n: int, one: str, many: str = "") -> str:
    """"1 tool", "3 tools"."""
    return f"{n} {one if n == 1 else many or one + 's'}"


def listed(names: Sequence[str]) -> str:
    """"a", "a and b", "a, b and c"."""
    names = list(names)
    return " and ".join(filter(None, (", ".join(names[:-1]), *names[-1:])))


def when(stamp: str) -> Optional[dict]:
    """A time for the page: ``{iso, text}``, the text in the time of this Pi; None for none."""
    at = moment(stamp) if stamp else NO_TIME
    if at == NO_TIME:
        return None
    return {"iso": stamp, "text": f"{datetime.fromtimestamp(at).astimezone():%d %b %Y, %H:%M}"}


# --------------------------------------------------------------------------- #
# a job: what runs now, or how the last one ended
# --------------------------------------------------------------------------- #
def _step(step: dict) -> dict:
    label, level = _STEP.get(step["state"], (step["state"], ""))
    before, after = step.get("from") or "", step.get("to") or ""
    moved = bool(before and after and before != after)
    why = step.get("why") or ""
    return {"title": step["title"], "label": label, "level": level,
            "version": f"{before} → {after}" if moved else after or before,
            "why": "" if moved and why == "Updated." else why}


def job(seen: Optional[dict]) -> Optional[dict]:
    """What ``updates.view`` returns, for the page."""
    if seen is None:
        return None
    label, level = _JOB[seen["state"]]
    if seen["kind"] == "check" and seen["state"] == "failed":     # the sources that answered count
        label, level = "not complete", "warn"
    steps = [_step(s) for s in seen["steps"]]
    ended = seen["state"] != "running"
    return {"kind": seen["kind"], "title": seen["title"], "state": seen["state"],
            "label": label, "level": level, "message": seen["message"],
            "started": when(seen["started_at"]), "ended": when(seen["finished_at"]),
            "elapsed": None if seen["elapsed"] is None else round(seen["elapsed"]),
            # Afterwards the message says it all, unless each one has a reason of its own.
            "steps": [] if ended and (len(steps) == 1 or all(
                s["state"] == "done" for s in seen["steps"])) else steps,
            "output": seen["output"].strip()}


# --------------------------------------------------------------------------- #
# the tools
# --------------------------------------------------------------------------- #
def _lead(seen: dict, rows: List[dict]) -> str:
    """The first thing to know about the tools, in a few sentences."""
    if not rows:
        return ("The installed tools are being looked at. This takes a few seconds."
                if seen["reading"] else "The installed tools could not be looked at.")
    if not seen["checked_at"]:
        return "Nobody has looked for newer versions yet."
    by_hand = sum(r["newer"] and r["state"] == "manual" for r in rows)
    broken = sum(r["state"] in ("damaged", "missing") for r in rows)
    said = [f"{count(seen['updates'], 'tool has', 'tools have')} an update." if seen["updates"]
            else "Every tool is up to date." if not by_hand and all(
                r["state"] in ("current", "manual") for r in rows) else "No update is known."]
    if by_hand:
        said.append(f"{count(by_hand, 'tool has', 'tools have')} a newer version, but "
                    f"{'is' if by_hand == 1 else 'are'} updated by hand.")
    if broken:
        said.append(f"{count(broken, 'tool is', 'tools are')} damaged or not installed.")
    return " ".join(said)


def _summary(rows: List[dict]) -> str:
    """What is worth knowing about a group while it is folded."""
    said = [count(len(rows), "tool")]
    for state, words in (("update", "with an update"), ("damaged", "damaged"),
                         ("missing", "not installed")):
        n = sum(r["state"] == state for r in rows)
        if n:
            said.append(f"{n} {words}")
    by_hand = sum(r["newer"] and r["state"] == "manual" for r in rows)
    if by_hand:
        said.append(f"{by_hand} with a newer version, updated by hand")
    unknown = sum(r["state"] == "unchecked" for r in rows)
    if unknown:
        said.append(f"{unknown} not checked yet")
    if len(said) == 1:
        said.append("up to date" if all(r["state"] == "current" for r in rows) else
                    "nothing newer" if any(r["newest"] for r in rows) else "versions only")
    return ", ".join(said)


def _row(row: dict, permission: str) -> dict:
    """One tool. ``needs_permission``: only the permission that the page explains above the
    list is missing, so that it is not explained at every tool again."""
    wanted_root = bool(row["why_not"]) and row["why_not"] == permission
    notes = [row["note"], "" if wanted_root else row["why_not"]]
    if row["needed_by"]:
        notes.append(f"These parts of a scan go without it: {', '.join(row['needed_by'])}.")
    return {**row, "notes": [n for n in notes if n], "needs_permission": wanted_root,
            "button": "Repair" if row["state"] == "damaged" else "Update"}


def why_not(seen: dict, name: str) -> str:
    """Why tools.overview offers no update of this tool ("all": of any), as a sentence."""
    if name == "all":
        return "There is nothing to update."
    row = next((r for g in seen["groups"] for r in g["tools"] if r["name"] == name), None)
    if row is None or row["state"] == "missing":
        return "It is not installed, and nothing is installed from here."
    return row["why_not"] or (f"{row['title']} is updated by hand." if row["kind"] == "manual"
                              else f"No update of {row['title']} is known.")


def _system(system: dict) -> dict:
    """The other packages of the system: how many updates wait, and why there is no button."""
    if not system["known"]:
        return {"said": "How many of them have an update is known after a look for updates.",
                "names": [], "command": ""}
    waiting, kernel = system["waiting"], system["kernel"]
    if not waiting:
        return {"said": "All of them are up to date.", "names": [], "command": ""}
    said = f"{count(waiting, 'package has', 'packages have')} an update waiting"
    said += f", {kernel} of them for the kernel or the firmware." if kernel else \
        ", none of them for the kernel or the firmware."
    return {"said": f"{said} They are not updated here: a new kernel needs the Wi-Fi monitor "
                    "driver built again, and the Pi restarted. In the terminal, at a time that "
                    "suits you:", "names": system["names"], "command": system["command"]}


def tools_section(config) -> dict:
    seen = tools.overview(config)
    permission = "" if seen["permission"]["ready"] is not False else seen["permission"]["why"]
    groups = []
    for group in seen["groups"]:
        rows = [_row(r, permission) for r in group["tools"]]
        groups.append({**group, "tools": rows, "summary": _summary(rows) if rows else "",
                       "open": group["key"] == "scan" or any(
                           r["state"] in ("update", "damaged") for r in rows)})
    rows = [r for g in groups for r in g["tools"]]
    chosen = listed([r["title"] for r in rows if r["can_update"]])
    running = [kind for kind, now in seen["jobs"].items() if now and now["state"] == "running"]
    no_check = updates.refusal(config, "check")
    return {
        "lead": _lead(seen, rows), "groups": groups, "reading": seen["reading"],
        "checked": when(seen["checked_at"]), "permission": permission,
        "problems": [{**p, "last_good": when(p["last_good"])} for p in seen["problems"]],
        "chosen": chosen, "no_update": seen["refusal"], "no_check": no_check,
        # What runs in this section is shown by itself, and needs no sentence about it.
        "why": "" if running else no_check or seen["refusal"],
        "job": job(seen["jobs"]["update"]), "look": job(seen["jobs"]["check"]),
        "system": _system(seen["system"]), "libraries": seen["libraries"],
    }


# --------------------------------------------------------------------------- #
# the downloaded data
# --------------------------------------------------------------------------- #
def _feed(feed: dict) -> dict:
    """The age of one data set, as a line of the list."""
    age = feed["age_days"]
    label = "missing" if not feed["present"] else "age unknown" if age is None else \
        "today" if age == 0 else f"{count(age, 'day')} old"
    wrong = feed["old"] or not feed["present"]
    return {"name": feed["label"][0].upper() + feed["label"][1:], "label": label,
            "level": "warn" if wrong else "ok" if age is not None else "",
            "notes": [n for n in (f"from {feed['date']}." if feed["date"] else "",
                                  f"Update with: {feed['command']}" if wrong else "") if n]}


def _daily(now: dict) -> dict:
    if not now:
        return {"said": "Whether the daily update is switched on could not be read."}
    if not now["installed"]:
        return {"said": "There is no daily update on this Pi: the data is only as new as the last "
                        f"time somebody pressed the button. {DAILY_HOW}"}
    if not now["active"]:
        return {"said": "The daily update is installed, but switched off. To switch it on:",
                "command": f"sudo systemctl enable --now {updates.DAILY}"}
    return {"said": "Once a day the Pi refreshes by itself what is at least 6 days old, and looks "
                    "for newer tools.", "next": when(now["next"])}


def data_section(config, feeds: Optional[List[dict]] = None) -> dict:
    """``feeds``: readiness.feeds as dictionaries, when somebody has them already."""
    if feeds is None:
        feeds = [f.as_dict() for f in readiness.feeds(config)]
    now, no_update = job(updates.view(config, "data")), updates.refusal(config, "data")
    return {"feeds": [_feed(f) for f in feeds], "daily": _daily(updates.daily()), "job": now,
            "no_update": no_update, "why": "" if now and now["state"] == "running" else no_update}


def page(config, feeds: Optional[List[dict]] = None) -> dict:
    """Both sections, and ``busy``: "reading" or "job" while the page should soon look again."""
    data, seen = data_section(config, feeds), tools_section(config)
    running = any(j and j["state"] == "running" for j in (data["job"], seen["job"], seen["look"]))
    return {"data": data, "tools": seen,
            "busy": "job" if running else "reading" if seen["reading"] else ""}
