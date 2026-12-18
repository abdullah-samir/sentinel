# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Scan Engine v4 — per-run enrichment options + scan profiles (E1 foundation).

Every enrichment knob is a PER-RUN option, not just a global config value. One
structured :class:`EnrichmentOptions` is resolved once per run (precedence:
launcher form > profile default > stored config > built-in default) and threaded
through the orchestrator via ``dataclasses.replace`` copies — the global Config
is never mutated.

Categories are tags that gate which trigger rules fire. A profile is a preset
bundle of {budgets + active categories}. ``quick`` chains almost nothing;
``paranoid`` turns everything on. Budgets (``max_depth``/``max_total_tasks``/
``wall_clock_seconds``) are the ABSOLUTE ceilings the fixpoint loop (E7) runs
under; adaptive depth only reallocates within them, never past them.

Pure + dependency-free; safe to import anywhere.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Dict, FrozenSet, Iterable, Optional

# --- category vocabulary ---------------------------------------------------
# Base (v2) categories — what fires today under the default profile.
BASE_CATEGORIES: FrozenSet[str] = frozenset({"detect", "cve_match"})
# v4 enrichment categories added by E2–E7.
ENRICH_CATEGORIES: FrozenSet[str] = frozenset({
    "passive_feed", "nse", "cert_discovery", "dns_discovery", "vhost",
    "cve_verify", "exploit_lookup", "device_enrich", "os_fingerprint",
    "fixpoint_loop", "adaptive_depth",
})
ALL_CATEGORIES: FrozenSet[str] = BASE_CATEGORIES | ENRICH_CATEGORIES

# NSE script categories a run may select (E3) — the FULL standard nmap set, with
# per-category descriptions + a danger/gated model in core.nse. Dangerous/gated
# categories (dos/exploit/brute/fuzzer/auth/external/intrusive) only actually run
# when the offensive (lab-authorization) gate is open. The non-"max" profiles keep
# a safe default set; the "max" profile (full_spectrum) enables them ALL.
from core.nse import ALL_NSE_CATEGORIES as NSE_CATEGORY_CHOICES  # noqa: E402
from core.nse import DEFAULT_ON_NSE_CATEGORIES  # noqa: E402

DEFAULT_PROFILE = "standard"

# Short per-category help (E9) for the launcher tooltips. One line each; every
# ALL_CATEGORIES member is covered so the panel never shows an unexplained knob.
CATEGORY_HELP: Dict[str, str] = {
    "detect": "Service-type detection templates (headers, exposed paths, TLS).",
    "cve_match": "Offline CVE matching on service product/version (EPSS/KEV).",
    "passive_feed": "Feed passively-observed hosts/versions into recon + CVE match.",
    "nse": "Nmap NSE deep enumeration per service type.",
    "cert_discovery": "Grab in-scope TLS certs (tlsx) + vhost targets from cert SAN/CN.",
    "dns_discovery": "Reverse-DNS in-scope hosts + vhost targets from DNS names.",
    "vhost": "Probe discovered virtual hosts with a Host header.",
    "cve_verify": "Actively verify a candidate CVE with a nuclei template (gated).",
    "exploit_lookup": "Look up public-exploit availability (offline searchsploit).",
    "device_enrich": "MAC -> vendor/device-type via offline OUI DB; rogue-device signal.",
    "os_fingerprint": "Surface OS guess (recon -O / p0f) for matching + correlation.",
    "fixpoint_loop": "Re-evaluate rules on new facts and iterate to a bounded fixpoint.",
    "adaptive_depth": "Spend more depth on high-signal (KEV/confirmed/critical) hosts.",
}


def profile_presets_public() -> Dict[str, dict]:
    """Profile -> {categories, nse_categories, budgets} for the launcher's
    'reset to profile defaults' control (JSON-serialisable, sorted)."""
    return {
        name: {
            "categories": sorted(p.categories),
            "nse_categories": sorted(p.nse_categories),
            "max_depth": p.max_depth,
            "max_total_tasks": p.max_total_tasks,
            "wall_clock_seconds": p.wall_clock_seconds,
        }
        for name, p in PROFILE_PRESETS.items()
    }


@dataclass(frozen=True)
class ProfilePreset:
    max_depth: int
    max_total_tasks: int
    wall_clock_seconds: int
    categories: FrozenSet[str]
    nse_categories: FrozenSet[str] = frozenset({"safe", "default"})
    # L6 "max" only: auto-authorize offensive/intrusive/exploit/credentialed work
    # within scope (no per-run prompt), and request credentialed checks. Default
    # False so every other profile (incl. paranoid) is unchanged.
    auto_authorize: bool = False
    credentialed: bool = False
    # max_depth/max_total_tasks/wall_clock_seconds == 0 mean UNCAPPED (L6): the
    # guardrails impose no ceiling and the loop terminates purely by convergence
    # + dedup on a finite scope.


# Ordered quick -> paranoid. ``standard`` reproduces today's budgets exactly
# (3 / 50 / 600) and today's firing (detect + cve_match) so the default path is
# byte-identical to pre-v4.
PROFILE_PRESETS: Dict[str, ProfilePreset] = {
    "quick": ProfilePreset(
        max_depth=1, max_total_tasks=10, wall_clock_seconds=120,
        categories=frozenset()),
    "standard": ProfilePreset(
        max_depth=3, max_total_tasks=50, wall_clock_seconds=600,
        categories=frozenset({"detect", "cve_match", "passive_feed"})),
    "deep": ProfilePreset(
        max_depth=4, max_total_tasks=120, wall_clock_seconds=1200,
        categories=frozenset({
            "detect", "cve_match", "passive_feed", "nse", "cert_discovery",
            "dns_discovery", "vhost", "cve_verify", "os_fingerprint",
            "device_enrich", "fixpoint_loop", "adaptive_depth"}),
        nse_categories=frozenset({"safe", "default", "discovery"})),
    "paranoid": ProfilePreset(
        max_depth=5, max_total_tasks=250, wall_clock_seconds=2400,
        categories=ALL_CATEGORIES,
        nse_categories=frozenset({"safe", "default", "discovery", "vuln"})),
    # L6 "max" — maximum strength, distinct from paranoid: ALL categories +
    # fixpoint_loop + adaptive_depth (already in ALL_CATEGORIES), UNCAPPED
    # depth/tasks/wall-clock (0 == no ceiling; convergence + dedup terminate it),
    # auto-authorized within scope (no gate prompt), and credentialed checks
    # requested. NSE = every NON-crashing category by default (safe/discovery/
    # version/broadcast/malware/vuln/auth/external/intrusive); the crash/compromise
    # tier (dos/exploit/brute/fuzzer) stays OFF until the operator ticks it, even
    # here. They still EXECUTE when ticked because "max" auto-authorizes the gate.
    "max": ProfilePreset(
        max_depth=0, max_total_tasks=0, wall_clock_seconds=0,
        categories=ALL_CATEGORIES,
        nse_categories=DEFAULT_ON_NSE_CATEGORIES,
        auto_authorize=True, credentialed=True),
}
PROFILES = tuple(PROFILE_PRESETS)   # ("quick","standard","deep","paranoid","max")

# Profiles that WANT service/OS fingerprinting. The enrichment profile and the nmap
# recon flags are otherwise disconnected, so picking a deep profile (e.g. "Full
# spectrum" -> max) could still run a fast, version-less recon on a /24 — which
# starves the ENTIRE version-dependent chain (vuln_match -> cve_verify ->
# exploit_lookup, plus os_fingerprint). A deep/paranoid/max run therefore derives
# -sV (and -O when privileged) ON unless the operator explicitly set them.
RECON_FINGERPRINT_PROFILES = frozenset({"deep", "paranoid", "max"})
# The deepest profiles mean "be thorough": sweep ALL TCP ports (not just the top-N,
# which misses high service ports like ESPHome 6053/8266), and probe host discovery
# every way (ICMP + TCP SYN/ACK + UDP), so ping-silent hosts are still found. Both are
# derived ONLY when the operator left the control at its default — an explicit value
# always wins, exactly like the -sV/-O derivation above.
RECON_WIDE_PORT_PROFILES = frozenset({"paranoid", "max"})
RECON_THOROUGH_DISCOVERY_PROFILES = frozenset({"deep", "paranoid", "max"})


def profile_wants_fingerprint(profile: str) -> bool:
    """True when the profile should default recon to service/OS fingerprinting."""
    return (profile or "").strip().lower() in RECON_FINGERPRINT_PROFILES


def profile_wants_wide_ports(profile: str) -> bool:
    """True when the profile should default recon to an all-TCP-port sweep."""
    return (profile or "").strip().lower() in RECON_WIDE_PORT_PROFILES


def profile_wants_thorough_discovery(profile: str) -> bool:
    """True when the profile should default recon to multi-probe host discovery."""
    return (profile or "").strip().lower() in RECON_THOROUGH_DISCOVERY_PROFILES


@dataclass
class EnrichmentOptions:
    """Resolved per-run enrichment knobs. Threaded read-only through the run."""
    profile: str = DEFAULT_PROFILE
    max_depth: int = 3
    max_total_tasks: int = 50
    wall_clock_seconds: int = 600
    enabled_categories: FrozenSet[str] = frozenset({"detect", "cve_match", "passive_feed"})
    nse_categories: FrozenSet[str] = frozenset({"safe", "default"})
    tool_flags: Dict[str, bool] = field(default_factory=dict)
    # L6 "max": auto-authorize offensive/intrusive/exploit/credentialed work
    # within scope (no per-run prompt) and request credentialed checks. Both
    # default False so every other profile behaves exactly as before.
    auto_authorize_in_scope: bool = False
    credentialed: bool = False
    # Legacy marker: set True only by ``legacy_options`` (no profile anywhere).
    # It does NOT widen gating — a legacy run fires exactly the pre-v4 rules via
    # ``enabled_categories`` = BASE_CATEGORIES + any untagged rule. The flag's
    # sole job is to tell the orchestrator to suppress stats["enrichment"], so a
    # no-profile run's result JSON stays byte-identical to pre-v4.
    all_categories: bool = False

    def category_on(self, category: str) -> bool:
        return category in self.enabled_categories

    def rule_allowed(self, category: Optional[str]) -> bool:
        """A rule with no category always fires (backward-compat for custom/
        pre-v4 rules); a tagged rule fires only when its category is active for
        this run. New v4-enrichment categories are OFF in a legacy run, so a
        no-profile workflow never gains v4 behavior."""
        if not category:
            return True
        return self.category_on(category)

    def as_dict(self) -> dict:
        """JSON-friendly snapshot for the result record / report."""
        d = {
            "profile": self.profile,
            "max_depth": self.max_depth,
            "max_total_tasks": self.max_total_tasks,
            "wall_clock_seconds": self.wall_clock_seconds,
            "enabled_categories": sorted(self.enabled_categories),
            "nse_categories": sorted(self.nse_categories),
            "tool_flags": dict(sorted(self.tool_flags.items())),
        }
        # Only surface the L6 flags when set, so every other profile's result
        # JSON / report stays byte-identical to before.
        if self.auto_authorize_in_scope:
            d["auto_authorize_in_scope"] = True
        if self.credentialed:
            d["credentialed"] = True
        return d


def options_for_profile(profile: str) -> EnrichmentOptions:
    """Build EnrichmentOptions from a profile preset (unknown -> default)."""
    name = profile if profile in PROFILE_PRESETS else DEFAULT_PROFILE
    p = PROFILE_PRESETS[name]
    return EnrichmentOptions(
        profile=name, max_depth=p.max_depth, max_total_tasks=p.max_total_tasks,
        wall_clock_seconds=p.wall_clock_seconds,
        enabled_categories=p.categories, nse_categories=p.nse_categories,
        auto_authorize_in_scope=p.auto_authorize, credentialed=p.credentialed)


def legacy_options(config=None) -> EnrichmentOptions:
    """Pre-v4 behavior: only the base (v2/v3) categories and untagged rules fire,
    with budgets from the stored config. Used when a run specifies no profile and
    the workflow declares none, so existing/synthetic flows stay byte-identical
    AND never pick up a v4-enrichment rule. ``all_categories=True`` marks the run
    legacy so the orchestrator omits stats["enrichment"] (byte-identical result)."""
    return EnrichmentOptions(
        profile="legacy",
        max_depth=int(getattr(config, "max_trigger_depth", 3) or 3),
        max_total_tasks=int(getattr(config, "max_triggered_tasks", 50) or 50),
        wall_clock_seconds=int(getattr(config, "chain_wall_clock_seconds", 600) or 600),
        enabled_categories=BASE_CATEGORIES, all_categories=True)


def _clean_categories(values: Iterable[str], universe: FrozenSet[str]) -> FrozenSet[str]:
    return frozenset(v for v in values if v in universe)


def resolve_options(
    *,
    profile: Optional[str] = None,
    workflow_profile: Optional[str] = None,
    overrides: Optional[dict] = None,
    config=None,
) -> EnrichmentOptions:
    """Resolve a run's EnrichmentOptions by precedence:
    form (``profile`` + ``overrides``) > workflow's declared profile >
    stored config ``default_profile`` > built-in DEFAULT_PROFILE.

    ``overrides`` is an optional dict of per-knob launcher values:
    ``max_depth``/``max_total_tasks``/``wall_clock_seconds`` (positive ints),
    ``enabled_categories``/``nse_categories`` (iterables of valid tags),
    ``tool_flags`` (dict). Invalid values are ignored here — the launcher
    validates and rejects them before calling this.
    """
    chosen = (profile or workflow_profile
              or getattr(config, "default_profile", None) or DEFAULT_PROFILE)
    opts = options_for_profile(chosen)
    ov = overrides or {}

    changes: dict = {}
    for key in ("max_depth", "max_total_tasks", "wall_clock_seconds"):
        if key in ov and ov[key] is not None:
            try:
                v = int(ov[key])
            except (TypeError, ValueError):
                continue
            if v > 0:
                changes[key] = v
    if "enabled_categories" in ov and ov["enabled_categories"] is not None:
        changes["enabled_categories"] = _clean_categories(ov["enabled_categories"], ALL_CATEGORIES)
    if "nse_categories" in ov and ov["nse_categories"] is not None:
        changes["nse_categories"] = _clean_categories(ov["nse_categories"], NSE_CATEGORY_CHOICES)
    if "tool_flags" in ov and isinstance(ov["tool_flags"], dict):
        changes["tool_flags"] = {str(k): bool(v) for k, v in ov["tool_flags"].items()}
    return replace(opts, **changes) if changes else opts
