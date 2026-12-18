# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The master link: a deep/paranoid/max enrichment profile DERIVES recon -sV (and
-O when privileged) when the operator left those controls unset, so "Full spectrum"
actually fingerprints services instead of silently fast-scanning a /24 — which was
starving vuln_match -> cve_verify -> exploit_lookup -> os_fingerprint."""
from __future__ import annotations

import pathlib

import pytest

from core.config import Config
from core.enrichment import (profile_wants_fingerprint,
                             profile_wants_thorough_discovery,
                             profile_wants_wide_ports)
from dashboard import launcher
from plugins.red import recon_nmap as R


def _cfg(tmp_path, **opts):
    base = Config(root=tmp_path)
    o = {"nmap_privileged": True}
    o.update(opts)
    return launcher.config_from_options(base, o)


# --- the derivation --------------------------------------------------------
@pytest.mark.parametrize("profile", ["deep", "paranoid", "max"])
def test_deep_profiles_force_version_and_os(tmp_path, profile):
    cfg = _cfg(tmp_path, profile=profile, nmap_version="", nmap_os="")
    assert cfg.nmap_version is True and cfg.nmap_os is True


@pytest.mark.parametrize("profile", ["quick", "standard", ""])
def test_shallow_profiles_leave_version_unset(tmp_path, profile):
    cfg = _cfg(tmp_path, profile=profile, nmap_version="", nmap_os="")
    assert cfg.nmap_version is None and cfg.nmap_os is None


def test_explicit_off_wins_over_profile(tmp_path):
    cfg = _cfg(tmp_path, profile="max", nmap_version="off", nmap_os="off")
    assert cfg.nmap_version is False and cfg.nmap_os is False


def test_explicit_on_is_kept(tmp_path):
    cfg = _cfg(tmp_path, profile="standard", nmap_version="on")
    assert cfg.nmap_version is True


def test_os_not_forced_when_not_privileged(tmp_path):
    base = Config(root=tmp_path)
    cfg = launcher.config_from_options(
        base, {"profile": "max", "nmap_version": "", "nmap_os": "", "nmap_privileged": False})
    assert cfg.nmap_version is True          # -sV needs no privilege
    assert cfg.nmap_os is None               # -O needs raw sockets -> not forced


def test_profile_wants_fingerprint_unit():
    assert profile_wants_fingerprint("max") and profile_wants_fingerprint("DEEP")
    assert not profile_wants_fingerprint("standard")
    assert not profile_wants_fingerprint("")


# --- wide-port derivation: "Everything/max" means an all-TCP sweep ----------
@pytest.mark.parametrize("profile", ["paranoid", "max"])
def test_deepest_profiles_force_all_ports(tmp_path, profile):
    cfg = _cfg(tmp_path, profile=profile)
    assert cfg.nmap_all_ports is True


@pytest.mark.parametrize("profile", ["quick", "standard", "deep", ""])
def test_lighter_profiles_do_not_force_all_ports(tmp_path, profile):
    # deep fingerprints + thoroughly discovers, but does NOT sweep all 65535 ports.
    cfg = _cfg(tmp_path, profile=profile)
    assert cfg.nmap_all_ports is False


def test_explicit_top_ports_wins_over_wide_derivation(tmp_path):
    cfg = _cfg(tmp_path, profile="max", nmap_top_ports=200)
    assert cfg.nmap_all_ports is False and cfg.nmap_top_ports == 200


def test_explicit_port_spec_wins_over_wide_derivation(tmp_path):
    cfg = _cfg(tmp_path, profile="max", nmap_port_spec="22,80,443")
    assert cfg.nmap_all_ports is False


def test_settings_top_ports_wins_over_wide_derivation(tmp_path):
    # A Settings-level top-ports (on core_config) counts as explicit -> no -p-.
    base = Config(root=tmp_path)
    base.nmap_top_ports = 65535
    cfg = launcher.config_from_options(base, {"profile": "max", "nmap_privileged": True})
    assert cfg.nmap_all_ports is False and cfg.nmap_top_ports == 65535


def test_profile_wants_wide_ports_unit():
    assert profile_wants_wide_ports("max") and profile_wants_wide_ports("PARANOID")
    assert not profile_wants_wide_ports("deep")
    assert not profile_wants_wide_ports("")


# --- thorough-discovery derivation: find every host, every probe type -------
@pytest.mark.parametrize("profile", ["deep", "paranoid", "max"])
def test_deep_profiles_enable_thorough_discovery(tmp_path, profile):
    cfg = _cfg(tmp_path, profile=profile)
    assert cfg.nmap_thorough_discovery is True


@pytest.mark.parametrize("profile", ["quick", "standard", ""])
def test_shallow_profiles_leave_discovery_default(tmp_path, profile):
    cfg = _cfg(tmp_path, profile=profile)
    assert cfg.nmap_thorough_discovery is False


def test_explicit_discovery_off_wins_over_profile(tmp_path):
    cfg = _cfg(tmp_path, profile="max", nmap_thorough_discovery="off")
    assert cfg.nmap_thorough_discovery is False


def test_explicit_discovery_on_without_deep_profile(tmp_path):
    cfg = _cfg(tmp_path, profile="quick", nmap_thorough_discovery="on")
    assert cfg.nmap_thorough_discovery is True


def test_profile_wants_thorough_discovery_unit():
    assert profile_wants_thorough_discovery("deep")
    assert profile_wants_thorough_discovery("MAX")
    assert not profile_wants_thorough_discovery("standard")
    assert not profile_wants_thorough_discovery("")


# --- end-to-end: the derived flags make recon run -sV on open ports --------
def test_derived_version_makes_stage3_run_sv(tmp_path):
    cfg = _cfg(tmp_path, profile="max", nmap_version="", nmap_os="")
    plan = R._resolve_plan(cfg, "10.10.1.0/24", True)
    assert plan["version"] is True and plan["os"] is True
    stage3 = R.ReconNmap()._sv_args(plan, "22,80")
    assert "-sV" in stage3.split() and "-O" in stage3.split()


# --- defensive: an empty-string nmap_version must read as "unset", not "off" --
def test_empty_string_version_treated_as_unset(tmp_path):
    cfg = Config(root=tmp_path)
    cfg.nmap_version = ""          # a stray blank reaching the config directly
    cfg.nmap_fast = False          # full mode base => version on
    plan = R._resolve_plan(cfg, "10.0.0.5", True)
    assert plan["version"] is True   # base (full) wins; "" is NOT a hard off


# --- blank-input fallbacks -------------------------------------------------
def test_blank_passive_ids_scope_default_to_authorized_scope(tmp_path):
    base = Config(root=tmp_path)
    cfg = launcher.config_from_options(
        base, {"scope": ["10.10.1.0/24"], "passive_intel_scope": "", "ids_scope": ""})
    assert cfg.passive_intel_scope == "10.10.1.0/24"
    assert cfg.ids_scope == "10.10.1.0/24"


def test_blank_scope_falls_back_to_target(tmp_path):
    base = Config(root=tmp_path)
    cfg = launcher.config_from_options(
        base, {"scope": [], "passive_intel_scope": ""}, target="10.10.1.0/24")
    assert cfg.scope == ["10.10.1.0/24"]
    assert cfg.passive_intel_scope == "10.10.1.0/24"      # cascades to passive scope


def test_explicit_passive_scope_wins_over_default(tmp_path):
    base = Config(root=tmp_path)
    cfg = launcher.config_from_options(
        base, {"scope": ["10.10.1.0/24"], "passive_intel_scope": "192.168.0.0/24"})
    assert cfg.passive_intel_scope == "192.168.0.0/24"


def test_no_scope_no_target_leaves_passive_blank(tmp_path):
    base = Config(root=tmp_path)
    cfg = launcher.config_from_options(base, {"scope": [], "passive_intel_scope": ""})
    assert cfg.scope == [] and cfg.passive_intel_scope == ""   # nothing to infer from