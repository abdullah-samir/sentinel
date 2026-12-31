# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The recordings, as the live picture offers them: the one that runs, the list of those that are
there, and the work that must not hold up the engine: writing one down, and having it studied.

A recording ends when its time is over, when somebody stops it, and when the picture itself
must end. What there is by then is kept. Writing happens on a worker. The study is a program of
its own with low priority (``air_study``), one at a time and never beside a scan; what is not
studied when the dashboard ends is studied after its next start.
"""
from __future__ import annotations

import errno
import logging
import os
from functools import partial
from typing import Any, Dict, List, Optional, Union

from core.radio import air_five_words, air_record, air_study, air_words, protocol
from core.radio.air_five_record import Tape
from core.radio.air_record import Recorder
from core.radio.parts import Answer

log = logging.getLogger("sentinel.radio")

MINUTES = (0, 1, 5, 10)                    # 0: until somebody stops it
ROOM = 30_000_000                          # bytes that must be free on the disk
FEWEST = 5                                 # looks that are worth keeping


class Shelf:
    def __init__(self, box) -> None:
        self.box = box
        self.tape: Union[Recorder, Tape, None] = None  # what is being recorded now
        self.items: List[Dict[str, Any]] = []          # the newest first
        self._read = False                             # is the list from the disk there?
        self._unsaved: Dict[str, dict] = {}            # id -> contents

    # --- a person ----------------------------------------------------------------
    def refuses(self, args: dict) -> str:
        """Why no recording can begin with these wishes, "" when one can."""
        mono, minutes = self.box.mono(), args.get("minutes")
        if self.tape:
            return air_words.recording_already(self.tape.left(mono))
        if type(minutes) is not int or minutes not in MINUTES \
                or not isinstance(args.get("adapter", False), bool) \
                or not isinstance(args.get("name") or "", str) \
                or args.get("band", "2.4") not in ("2.4", "5"):
            return air_words.DAMAGED
        channel = args.get("channel")
        if channel is not None and (type(channel) is not int or not 1 <= channel <= 13):
            return air_words.NO_CHANNEL
        if len(self.items) >= air_record.MOST:
            return air_words.SHELF_FULL
        try:
            disk = os.statvfs(self.box.config.root)
        except OSError:
            return ""
        return air_words.NOT_SAVED["disk"] if disk.f_bavail * disk.f_frsize < ROOM else ""

    def begin(self, args: dict, by: str, own_channel: Optional[int]) -> Union[Recorder, Tape]:
        """:meth:`refuses` has found nothing against it."""
        now, mono, minutes = self.box.now(), self.box.mono(), args["minutes"]
        common = {"most": 60.0 * minutes or None, "own_channel": own_channel,
                  "name": protocol.text(args.get("name"), air_record.NAME_MAX),
                  "by": protocol.text(by, 40)}
        if args.get("band") == "5":
            self.tape = Tape(air_record.new_id(now), now, mono, **common)
        else:
            channel = (args.get("channel") or own_channel) if args.get("adapter") else None
            self.tape = Recorder(air_record.new_id(now), now, mono, channel=channel, **common)
        return self.tape

    def finish(self, note: str = "", air: Optional[dict] = None) -> None:
        """The recording is over. It goes to the disk from here on."""
        tape, self.tape = self.tape, None
        contents = tape.contents(self.box.mono(), note, air)
        # a new list each time: the one before may just be on its way to a page
        self.items = [{
            "id": tape.id, "name": tape.name, "at": contents["at"],
            "seconds": round(contents["seconds"]), "state": "studying", "line": "",
            "level": "none", "adapter": air is not None, "band": tape.band, "bytes": 0},
            *self.items]
        if len(tape.rows) < FEWEST:
            nothing = (air_five_words if tape.band == "5" else air_words).NOTHING_HEARD
            self._spoil(tape.id, " ".join(filter(None, (nothing, note))))
        else:
            self._unsaved[tape.id] = contents

    def rename(self, id_: Any, name: Any) -> Answer:
        item = self._item(id_)
        if item is None or not isinstance(name, str):
            return Answer(False, air_words.NO_RECORDING)
        name = protocol.text(name, air_record.NAME_MAX)
        try:
            if id_ in self._unsaved:
                return Answer(False, air_words.STILL_SAVING)
            if not air_record.rename(self.box.config, id_, name):
                return Answer(False, air_words.NO_RECORDING)
        except OSError as e:
            return Answer(False, _why(e))
        self._change(id_, name=name)
        return Answer(True)

    def delete(self, id_: Any) -> Answer:
        if self._item(id_) is None:
            return Answer(False, air_words.NO_RECORDING)
        if id_ in self._unsaved:
            return Answer(False, air_words.STILL_SAVING)
        if not air_record.delete(self.box.config, id_) \
                and air_record.shown(self.box.config, id_) is not None:
            return Answer(False, air_words.NOT_DELETED)
        self.items = [x for x in self.items if x["id"] != id_]
        return Answer(True, air_words.RECORDING_DELETED)

    def _item(self, id_: Any) -> Optional[Dict[str, Any]]:
        """From the list, never by a path that somebody sends."""
        return next((x for x in self.items if x["id"] == id_), None)

    def _change(self, id_: str, **new: Any) -> None:
        self.items = [{**x, **new} if x["id"] == id_ else x for x in self.items]

    def _spoil(self, id_: str, line: str) -> None:
        self._change(id_, state="failed", line=line)

    # --- the engine ----------------------------------------------------------------
    def turn(self) -> None:
        config = self.box.config
        if not self._read:
            self._read = self.box.job("air-shelf", lambda: _all(config), self._have_all)
            return
        for id_, contents in list(self._unsaved.items())[:1]:
            self.box.job("air-save", lambda: air_record.save(config, contents),
                         partial(self._saved, id_))
        if self.box.scanning():
            return
        for x in reversed(self.items):
            if x["state"] == "studying" and x["id"] not in self._unsaved:
                self.box.job("air-study", partial(_study, config, x["id"], self.box.stopping),
                             partial(self._studied, x["id"]))
                return

    def _have_all(self, result: Any, error: Optional[Exception]) -> None:
        if error is not None:
            log.warning("the recordings of the air cannot be listed: %s", error)
        mine = {x["id"] for x in self.items}
        self.items = self.items + [x for x in result or () if x["id"] not in mine]

    def _saved(self, id_: str, size: Any, error: Optional[Exception]) -> None:
        self._unsaved.pop(id_, None)
        if error is None:
            self._change(id_, bytes=size)
            return
        log.warning("a recording of the air could not be saved: %s", error)
        self._spoil(id_, _why(error))

    def _studied(self, id_: str, result: Any, error: Optional[Exception]) -> None:
        if self._item(id_) is None:                    # deleted meanwhile
            air_record.forget_study(self.box.config, id_)
        elif error is not None:
            log.warning("a recording of the air could not be studied: %s", error)
            self._spoil(id_, air_words.NOT_STUDIED)
        elif result is None:                           # broken off: again later
            pass
        elif result["state"] == "ready":
            self._change(id_, **{k: result[k] for k in ("state", "line", "level")})
        else:
            self._spoil(id_, result["line"] or air_words.NOT_STUDIED)

    def stop(self) -> None:
        """The dashboard ends. What is not on the disk yet goes there now: by itself this takes
        a third of a second."""
        for id_, contents in list(self._unsaved.items()):
            self._unsaved.pop(id_)
            try:
                air_record.save(self.box.config, contents)
            except OSError as e:
                log.warning("a recording of the air could not be saved: %s", e)

    # --- what is shown --------------------------------------------------------------
    def view(self) -> Dict[str, Any]:
        tape, mono = self.tape, self.box.mono()
        return {"recordings": self.items, "recording": None if tape is None else {
            "id": tape.id, "since": round(tape.at, 1), "seconds": round(mono - tape.begun),
            "until": None if tape.until is None else round(tape.until),
            "band": tape.band, "adapter": tape.channel is not None,
            "channel": tape.channel, "by": tape.by}}


def _all(config) -> List[Dict[str, Any]]:
    air_record.tidy(config)
    return air_record.recordings(config)


def _study(config, id_: str, stopping) -> Optional[Dict[str, Any]]:
    """Its line for the list. None: it was broken off."""
    return air_record.shown(config, id_) if air_study.run(config, id_, stopping) else None


def _why(error: Exception) -> str:
    full = getattr(error, "errno", None) in (errno.ENOSPC, errno.EDQUOT)
    return air_words.NOT_SAVED["disk" if full else "file"]


__all__ = ["Shelf"]
