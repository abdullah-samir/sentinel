# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The shared offensive gate: OPEN BY DEFAULT (this appliance is only used in an
isolated, authorized lab), closed only on an explicit opt-out — authorized_lab
False (SENTINEL_AUTHORIZED_LAB=0) or SENTINEL_AUTHORIZED=0."""
import types

from core.gating import offensive_gate_ok


def _cfg(authorized_lab):
    return types.SimpleNamespace(authorized_lab=authorized_lab)


def _ctx(authorized_lab, auto_auth):
    return types.SimpleNamespace(
        config=_cfg(authorized_lab),
        enrichment=types.SimpleNamespace(auto_authorize_in_scope=auto_auth))


def test_closed_without_authorized_lab(monkeypatch):
    # The one opt-out: authorized_lab False closes the whole offensive surface.
    monkeypatch.delenv("SENTINEL_AUTHORIZED", raising=False)
    assert offensive_gate_ok(_ctx(False, True)) is False


def test_open_by_default_no_flag_no_auto(monkeypatch):
    # Authorized-by-default: an authorized lab opens the gate with no per-run flag
    # and no profile auto-authorization. (This is what the old gate withheld.)
    monkeypatch.delenv("SENTINEL_AUTHORIZED", raising=False)
    assert offensive_gate_ok(_ctx(True, False)) is True


def test_open_via_auto_authorize_in_scope(monkeypatch):
    monkeypatch.delenv("SENTINEL_AUTHORIZED", raising=False)
    assert offensive_gate_ok(_ctx(True, True)) is True


def test_open_via_explicit_flag(monkeypatch):
    monkeypatch.setenv("SENTINEL_AUTHORIZED", "1")
    assert offensive_gate_ok(_ctx(True, False)) is True


def test_explicit_optout_env_closes_even_when_authorized(monkeypatch):
    # SENTINEL_AUTHORIZED=0 is the per-run opt-out; it wins over authorized_lab.
    monkeypatch.setenv("SENTINEL_AUTHORIZED", "0")
    assert offensive_gate_ok(_ctx(True, True)) is False


def test_bare_config_open_by_default(monkeypatch):
    # A bare Config (no .config / no enrichment): open by default when authorized,
    # closed on either opt-out.
    monkeypatch.delenv("SENTINEL_AUTHORIZED", raising=False)
    assert offensive_gate_ok(_cfg(True)) is True
    assert offensive_gate_ok(_cfg(False)) is False
    monkeypatch.setenv("SENTINEL_AUTHORIZED", "0")
    assert offensive_gate_ok(_cfg(True)) is False
