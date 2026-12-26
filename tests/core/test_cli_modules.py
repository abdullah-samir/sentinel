"""`sentinel modules` renders grouped/labeled lines with phase + display.

What the status says is tested in test_readiness.py and test_cli_v5.py; here it is fixed,
so this test asks nothing of the machine it runs on."""
from __future__ import annotations

import re
from argparse import Namespace

import pytest

from core import cli, readiness, registry
from core.config import Config


@pytest.fixture(autouse=True)
def _nothing_real(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "_config", lambda: Config(root=tmp_path))
    monkeypatch.setattr(readiness, "probe_module",
                        lambda config, name, **kw: readiness.ProbeResult(name, True))


def test_modules_listing_shows_phase_and_display(capsys):
    rc = cli.cmd_modules(Namespace(category=None))
    assert rc == 0
    out = capsys.readouterr().out

    assert "Phase 1" in out
    # display names appear next to their (unchanged) name ids
    assert "red.recon_nmap — Recon (nmap)" in out
    assert "blue.capture_tshark — Capture (tshark)" in out

    # labeled line shape, with a bracketed status
    assert re.search(r"Phase 1 · red\.recon_nmap — Recon \(nmap\) \[available\]", out)


def test_modules_listing_can_be_limited_to_a_role(capsys, monkeypatch):
    assert cli.cmd_modules(Namespace(category="blue")) == 0
    out = capsys.readouterr().out
    assert "blue.vuln_match" in out and "red." not in out
    monkeypatch.setattr(registry, "by_category", lambda _category: {})
    assert cli.cmd_modules(Namespace(category="ml")) == 0
    assert "no modules found in category 'ml'" in capsys.readouterr().out
