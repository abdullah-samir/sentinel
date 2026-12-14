# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The shared offensive gate: open via the explicit per-run flag OR via the
max/full_spectrum profile's in-scope auto-authorization — the fix for the
'gate closed' complaint where full_spectrum withheld all intrusive work."""
import types

from core.gating import offensive_gate_ok


def _cfg(authorized_lab):
    return types.SimpleNamespace(authorized_lab=authorized_lab)


def _ctx(authorized_lab, auto_auth):
    return types.SimpleNamespace(
        config=_cfg(authorized_lab),
        enrichment=types.SimpleNamespace(auto_authorize_in_scope=auto_auth))


def test_closed_without_authorized_lab(monkeypatch):
    monkeypatch.delenv("SENTINEL_AUTHORIZED", raising=False)
    assert offensive_gate_ok(_ctx(False, True)) is False


def test_open_via_auto_authorize_in_scope(monkeypatch):
    # The max/full_spectrum path: lab authorized + profile auto-authorizes in scope,
    # no SENTINEL_AUTHORIZED env needed. This is what 'gate closed' was blocking.
    monkeypatch.delenv("SENTINEL_AUTHORIZED", raising=False)
    assert offensive_gate_ok(_ctx(True, True)) is True


def test_closed_when_lab_auth_but_no_flag_and_no_auto(monkeypatch):
    monkeypatch.delenv("SENTINEL_AUTHORIZED", raising=False)
    assert offensive_gate_ok(_ctx(True, False)) is False


def test_open_via_explicit_flag(monkeypatch):
    monkeypatch.setenv("SENTINEL_AUTHORIZED", "1")
    assert offensive_gate_ok(_ctx(True, False)) is True


def test_bare_config_backward_compatible(monkeypatch):
    # A bare Config (no .config / no enrichment) behaves exactly as the old gate:
    # authorized_lab AND SENTINEL_AUTHORIZED, never auto-authorized.
    monkeypatch.delenv("SENTINEL_AUTHORIZED", raising=False)
    assert offensive_gate_ok(_cfg(True)) is False
    monkeypatch.setenv("SENTINEL_AUTHORIZED", "1")
    assert offensive_gate_ok(_cfg(True)) is True
    assert offensive_gate_ok(_cfg(False)) is False
