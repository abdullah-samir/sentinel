# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The entry point, its exit codes, the unit file, and the preview."""
from __future__ import annotations

import configparser
import importlib.util
import re
import shutil
import signal
import sys
import threading
from pathlib import Path

import pytest

import core.hardware.gpio_buttons as gpio_buttons
import core.hardware.st7735 as st7735
from core.config import Config
from core.hardware.base import HardwareBusy, HardwareMissing
from display import __main__ as main_mod
from display import actions, facts, keys, preview
from display.app import STOP, App
from display.gfx import Image
from tests.display.fakes import NOW, FakeButtons, FakePanel

ROOT = Path(__file__).resolve().parents[2]
SIGNAL, RUN = signal.signal, App.run        # the real ones


@pytest.fixture
def machine(monkeypatch, config):
    """The entry point with stand-ins for the hardware; ``machine`` says what happened."""
    seen = {"closed": [], "handlers": {}}

    class Panel(FakePanel):
        def open(self):
            if "screen" in seen:
                raise seen["screen"]
            return self

        def close(self):
            seen["closed"].append("screen")

    class Buttons(FakeButtons):
        def open(self):
            if "buttons" in seen:
                raise seen["buttons"]
            return self

        def close(self):
            seen["closed"].append("buttons")
    monkeypatch.setattr(st7735, "ST7735", Panel)
    monkeypatch.setattr(gpio_buttons, "GpioButtons", Buttons)
    # its own folder: the project's data/state is the real one
    monkeypatch.setattr(Config, "from_env", classmethod(lambda cls: config))
    monkeypatch.setattr(facts, "SOURCES", ())
    monkeypatch.setattr(facts.Facts, "start", lambda self: None)
    monkeypatch.setattr(signal, "signal", lambda n, h: seen["handlers"].__setitem__(n, h))

    def run(app):
        """The loop: SIGTERM arrives at once."""
        seen["app"] = app
        assert app.config is config
        seen["handlers"][signal.SIGTERM](signal.SIGTERM, None)
        RUN(app)
    monkeypatch.setattr(App, "run", run)
    return seen


def test_sigterm_ends_it_cleanly_with_everything_let_go(machine, monkeypatch):
    monkeypatch.delenv(actions.READONLY_SETTING, raising=False)
    assert main_mod.main([]) == 0
    assert machine["closed"] == ["buttons", "screen"]
    assert set(machine["handlers"]) == {signal.SIGTERM, signal.SIGINT}
    assert machine["app"].readonly is False and machine["app"].buttons is not None


def test_a_real_signal_wakes_the_sleeping_loop_and_ends_it(machine, monkeypatch):
    """systemctl stop: no waiting until the next minute or the next press."""
    before = [(n, signal.getsignal(n)) for n in (signal.SIGTERM, signal.SIGINT)]
    monkeypatch.setattr(signal, "signal", SIGNAL)
    too_late = []

    def run(app):
        app.started -= 60                   # long after the start picture, and a whole
        app._now = lambda: NOW              # minute before the next one: nothing else wakes it
        rescue = threading.Timer(4, lambda: too_late.append(app.queue.put(STOP)))
        rescue.start()
        threading.Timer(.4, signal.pthread_kill,
                        (threading.main_thread().ident, signal.SIGTERM)).start()
        RUN(app)
        rescue.cancel()
    monkeypatch.setattr(App, "run", run)
    try:
        assert main_mod.main([]) == 0
    finally:
        for number, handler in before:
            SIGNAL(number, handler)
    assert not too_late and machine["closed"] == ["buttons", "screen"]


def test_read_only_comes_from_the_environment(machine, monkeypatch):
    monkeypatch.setenv(actions.READONLY_SETTING, "1")
    assert main_mod.main([]) == 0
    assert machine["app"].readonly is True


@pytest.mark.parametrize("error, code", [(HardwareMissing("no bus"), 69),
                                         (HardwareBusy("pins in use"), 75)])
def test_without_a_screen_it_says_why_and_ends(machine, caplog, error, code):
    machine["screen"] = error
    assert main_mod.main([]) == code
    assert str(error) in caplog.text and "app" not in machine


def test_buttons_that_another_program_holds_are_tried_again(machine, caplog):
    """The bench script is still open, say. To go on would mean no buttons for good."""
    machine["buttons"] = HardwareBusy("pins in use")
    assert main_mod.main([]) == 75
    assert "pins in use" in caplog.text and "app" not in machine
    assert machine["closed"] == ["buttons", "screen"]   # free for the next try


@pytest.mark.parametrize("module", ["core.config", "display.actions", "display.app",
                                    "display.facts"])
def test_a_missing_library_is_named_and_not_tried_again(machine, monkeypatch, caplog, module):
    """Python says ModuleNotFoundError while it loads one of ours: like yaml not installed."""
    monkeypatch.setitem(sys.modules, module, None)
    assert main_mod.main([]) == 69
    assert module in caplog.text and "pip install" in caplog.text and "app" not in machine


def test_an_import_that_fails_later_is_an_error_like_any_other(machine, monkeypatch):
    """Only at the start does it say that something is not installed."""
    def broken(app):
        raise ImportError("half-written file")
    monkeypatch.setattr(App, "run", broken)
    with pytest.raises(ImportError):
        main_mod.main([])
    assert machine["closed"] == ["buttons", "screen"]


@pytest.mark.parametrize("path", sorted((ROOT / "display").glob("[!_]*.py")),
                         ids=lambda p: p.stem)
def test_without_the_qr_library_everything_else_still_works(monkeypatch, path):
    """It draws one picture. No file may ask for it when it is loaded."""
    for name in ("segno", "segno.helpers"):
        monkeypatch.setitem(sys.modules, name, None)
    monkeypatch.setattr("display.pages.PAGES", {})      # page files enter themselves there
    monkeypatch.setattr("display.radio_parts.RADIO", {})                 # and radio files here
    spec = importlib.util.spec_from_file_location("display._again", path)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, "display._again", module)
    spec.loader.exec_module(module)


def test_without_buttons_it_still_shows_its_pages(machine, caplog):
    machine["buttons"] = HardwareMissing("no pins")
    assert main_mod.main([]) == 0
    assert machine["app"].buttons is None and "no button works" in caplog.text
    assert machine["closed"] == ["screen"]


def test_an_error_nobody_expected_still_darkens_the_screen(machine, monkeypatch):
    def broken(app):
        raise RuntimeError("unexpected")
    monkeypatch.setattr(App, "run", broken)
    with pytest.raises(RuntimeError):
        main_mod.main([])
    assert machine["closed"] == ["buttons", "screen"]


# --------------------------------------------------------------------------- #
# the unit file
# --------------------------------------------------------------------------- #
@pytest.fixture(scope="module")
def unit():
    parser = configparser.ConfigParser(strict=False, interpolation=None)
    parser.optionxform = str
    parser.read(ROOT / "deploy" / "systemd" / "sentinel-panel.service")
    return parser


def test_the_unit_fits_the_program(unit):
    service = unit["Service"]
    assert service["ExecStart"].endswith("venv/bin/python -m display")
    assert service["User"] == "sentinel"
    assert {"spi", "gpio"} <= set(service["SupplementaryGroups"].split())
    assert service["Restart"] == "on-failure"
    assert service["RestartPreventExitStatus"] == str(main_mod.EXIT_NO_HARDWARE)
    assert main_mod.EXIT_BUSY != main_mod.EXIT_NO_HARDWARE
    assert "MemoryMax" in service and int(service["Nice"]) > 0
    # stopping the panel must not end a scan that was started with it
    assert service["KillMode"] == "process"
    # the scan runs nmap with sudo, like every other scan
    assert "NoNewPrivileges" not in service


def test_the_panel_does_not_wait_for_the_network(unit):
    """It is what shows the way when there is none."""
    assert "network" not in " ".join(unit["Unit"].values()).lower().replace("sentinel-", "")


def test_the_readme_knows_the_settings_and_the_codes():
    text = (ROOT / "display" / "README.md").read_text(encoding="utf-8")
    for word in (actions.READONLY_SETTING, st7735.SPEED_SETTING, "front_panel.json", "69", "75",
                 "sentinel-panel.service"):
        assert word in text, word
    for path in (ROOT / "display").glob("*.py"):
        if path.name not in ("__init__.py", "__main__.py") and not path.name.startswith(
                ("page_", "facts_", "preview_")):
            assert f"`{path.name}`" in text, path.name


def test_the_file_that_the_readme_has_somebody_write_by_hand_is_accepted(config):
    text = (ROOT / "display" / "README.md").read_text(encoding="utf-8")
    keys.mapping_path(config).write_text(re.search(r'`(\{"version".*\})`', text)[1])
    assert set(keys.load_mapping(config)) == set(keys.KEYS)


def test_the_example_page_in_the_readme_works(tmp_path, monkeypatch):
    import display
    from display import pages
    from display.pages import Clock, compose
    from tests.display.fakes import MODEL, NOW
    text = (ROOT / "display" / "README.md").read_text(encoding="utf-8")
    (tmp_path / "page_uptime.py").write_text(re.search(r"```python\n(.*?)```", text, re.S)[1])
    monkeypatch.setattr(display, "__path__", [*display.__path__, str(tmp_path)])
    monkeypatch.setattr(pages, "PAGES", dict(pages.PAGES))
    try:
        page = pages.discover()[-1]
    finally:
        sys.modules.pop("display.page_uptime", None)
    frame = compose(page, MODEL, Clock(NOW, 0))
    assert page.name == "uptime" and "2 h 0 min" in str(frame.canvases[1].ink)


# --------------------------------------------------------------------------- #
# the preview
# --------------------------------------------------------------------------- #
def test_the_preview_writes_every_scene_without_touching_the_pi(tmp_path, monkeypatch, capsys):
    """No setting, no result and no command: the names and addresses in it are made up."""
    def refuse(*args, **kwargs):
        raise AssertionError("the preview must not read the Pi")
    for module, name in ((facts, "read_switches"), (facts, "read_scan"), (facts, "_ask"),
                         (actions, "switch"), (actions, "join_code")):
        monkeypatch.setattr(module, name, refuse)
    out = tmp_path / "new" / "folder"
    assert main_mod.main(["--preview", str(out)]) == 0
    files = sorted(p.name for p in out.iterdir())
    names = [name for name, _ in preview.scenes()]
    assert len(set(names)) == len(names) >= 40
    assert files == sorted([f"{i:02d}-{n}.png" for i, n in enumerate(names, 1)]
                           + ["contact-sheet.png"])
    with Image.open(out / f"{names.index('overview') + 1:02d}-overview.png") as picture:
        assert picture.size == (512, 640)
    assert str(len(files)) in capsys.readouterr().out
    shutil.rmtree(out)


@pytest.mark.parametrize("name, draw", preview.scenes(), ids=lambda v: v if isinstance(v, str)
                         else "")
def test_every_scene_is_drawn_inside_its_boxes(name, draw):
    frame = draw()
    assert not [p for canvas in frame.canvases for p in canvas.problems()]


def test_every_page_is_in_the_preview():
    from display.pages import discover
    names = " ".join(name for name, _ in preview.scenes())
    assert all(p.name in names for p in discover())
