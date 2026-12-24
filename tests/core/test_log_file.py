"""The log file that the dashboard (a normal user) and a root run share."""
import logging
import os

import pytest
from _pytest.logging import LogCaptureHandler

from core import log as core_log
from core import state


@pytest.fixture
def fresh(monkeypatch):
    """The logger as at the start of a process, and as it was afterwards."""
    logger = logging.getLogger("sentinel")
    before = logger.handlers[:], logger.propagate, logger.level
    logger.handlers[:] = []
    monkeypatch.setattr(core_log, "_CONFIGURED", False)
    yield logger
    for handler in logger.handlers:
        handler.close()
    logger.handlers[:], logger.propagate, logger.level = before


@pytest.mark.parametrize("uid", [0, 1000])
def test_every_log_file_of_a_root_run_belongs_to_the_folder_s_owner(
        tmp_path, monkeypatch, fresh, uid):
    given = []
    monkeypatch.setattr(state.os, "geteuid", lambda: uid)
    monkeypatch.setattr(state.os, "chown", lambda path, *owner, **_: given.append(str(path)))
    monkeypatch.setattr(state.os, "fchown", lambda fd, *owner: given.append(
        os.readlink(f"/proc/self/fd/{fd}")))
    logs = tmp_path / "logs"
    core_log.setup_logging(logs_dir=logs)
    file = next(h for h in fresh.handlers if isinstance(h, core_log.RotatingFileHandler))
    fresh.info("first")
    file.doRollover()                                    # the next one is a new file again
    fresh.info("second")
    log = str(logs / "sentinel.log")
    assert given == ([str(logs), log, log] if uid == 0 else [])
    assert "second" in (logs / "sentinel.log").read_text()
    assert "first" in (logs / "sentinel.log.1").read_text()


def test_logging_goes_on_without_a_folder_to_write_to(tmp_path, fresh):
    (tmp_path / "file").write_text("")
    core_log.setup_logging(logs_dir=tmp_path / "file" / "logs")
    # (pytest hangs its own on a logger that does not propagate, as an earlier test may leave it)
    ours = [h for h in fresh.handlers if not isinstance(h, LogCaptureHandler)]
    assert len(ours) == 1                                # the console is enough
