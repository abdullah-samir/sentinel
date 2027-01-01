# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Scan Engine v4 — per-run enrichment options + scan profiles (E1 foundation).

Every enrichment knob is a PER-RUN option, not just a global config value. One
structured :class:`EnrichmentOptions` is resolved once per run (precedence:
launcher form > profile default > stored config > built-in default) and threaded
through the orchestrator via ``dataclasses.replace`` copies — the global Config
is never mutated.

Categories are tags that gate which trigger rules fire. Taking one away from the chosen
profile also leaves out the workflow steps that do nothing else (STEP_CATEGORIES). A
profile is a preset bundle of {budgets + active categories}. ``quick`` chains almost nothing;
``paranoid`` turns everything on. Budgets (``max_depth``/``max_total_tasks``/
``wall_clock_seconds``) are the ABSOLUTE ceilings the fixpoint loop (E7) runs
under; adaptive depth only reallocates within them, never past them.

Pure + dependency-free; safe to import anywhere.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Dict, FrozenSet, Iterable, List, Optional

# --- category vocabulary ---------------------------------------------------
# Base (v2) categories — what fires today under the default profile.
BASE_CATEGORIES: FrozenSet[str] = frozenset({"detect", "cve_match"})
# v4 enrichment categories added by E2–E7.
ENRICH_CATEGORIES: FrozenSet[str] = frozenset({
    "passive_feed", "nse", "cert_discovery", "dns_discovery", "vhost",
    "cve_verify", "exploit_lookup", "device_enrich",
    "fixpoint_loop", "adaptive_depth",
})
ALL_CATEGORIES: FrozenSet[str] = BASE_CATEGORIES | ENRICH_CATEGORIES
# Names that stored launches and schedules may still hold. They are accepted and do nothing.
RETIRED_CATEGORIES: FrozenSet[str] = frozenset({"os_fingerprint"})

# NSE script categories a run may select (E3) — the FULL standard nmap set, with
# per-category descriptions + a danger/gated model in core.nse. The gated ones
# (dos/exploit/brute/fuzzer/auth/intrusive) only actually run when the offensive
# (lab-authorization) gate is open; `external` runs only when somebody picks it by name. The non-"max" profiles
# keep a safe default set; "max" has all but the crash tier and what leaves the scope.
from core.nse import ALL_NSE_CATEGORIES as NSE_CATEGORY_CHOICES  # noqa: E402
from core.nse import DEFAULT_ON_NSE_CATEGORIES  # noqa: E402

DEFAULT_PROFILE = "standard"

# Short per-category help (E9) for the launcher tooltips. One line each; every
# ALL_CATEGORIES member is covered so the panel never shows an unexplained knob.
CATEGORY_HELP: Dict[str, str] = {
    "detect": "Checks web, TLS, file and database services for weak settings.",
    "cve_match": "Looks up known vulnerabilities (CVEs) for each product and version found. "
                 "Uses the data on this appliance.",
    "passive_feed": "Scans the hosts in scope that were only heard, and looks up CVEs for "
                    "the versions they announced.",
    "nse": "Runs nmap scripts that fit each service. The script categories are chosen below.",
    "cert_discovery": "Reads TLS certificates and collects the names in them.",
    "dns_discovery": "Asks the network's DNS for the names of the hosts.",
    "vhost": "Opens the websites that share an address, by the names found.",
    "cve_verify": "Tests with nuclei whether a matched CVE really applies.",
    "exploit_lookup": "Looks up whether a public exploit exists. Uses the Exploit-DB copy on "
                      "this appliance.",
    "device_enrich": "Reads the maker from the MAC address and points out devices that are "
                     "new or unusual.",
    "fixpoint_loop": "Repeats the follow-up checks as long as they turn up something new.",
    "adaptive_depth": "Spends more of the limits on the hosts with the most serious findings.",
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
    # L6 "max" only: auto-authorize offensive/intrusive/exploit work within scope (no
    # per-run prompt), and ask for checks that log in to a device: no module has any yet,
    # and the run says so. Default False so every other profile (incl. paranoid) is
    # unchanged.
    auto_authorize: bool = False
    credentialed: bool = False
    # max_depth/max_total_tasks/wall_clock_seconds == 0 mean UNCAPPED (L6): the
    # guardrails impose no ceiling and the loop terminates purely by convergence
    # + dedup on a finite scope. max_total_tasks counts checks on the network, not the
    # lookups on the appliance. wall_clock_seconds counts time spent IN the chain;
    # the workflow's own steps (recon, captures) never consume it.


# Ordered quick -> paranoid. ``standard`` reproduces today's budgets exactly
# (3 / 50 / 600) and today's firing (detect + cve_match) so the default path is
# byte-identical to pre-v4. The web scan is the last follow-up of all, so a task limit that
# is too small costs it first: 200 is enough for some 30 hosts, 500 for well over 100.
PROFILE_PRESETS: Dict[str, ProfilePreset] = {
    "quick": ProfilePreset(
        max_depth=1, max_total_tasks=10, wall_clock_seconds=120,
        categories=frozenset()),
    "standard": ProfilePreset(
        max_depth=3, max_total_tasks=50, wall_clock_seconds=600,
        categories=frozenset({"detect", "cve_match", "passive_feed"})),
    "deep": ProfilePreset(
        max_depth=4, max_total_tasks=200, wall_clock_seconds=1200,
        categories=frozenset({
            "detect", "cve_match", "passive_feed", "nse", "cert_discovery",
            "dns_discovery", "vhost", "cve_verify",
            "device_enrich", "fixpoint_loop", "adaptive_depth"}),
        nse_categories=frozenset({"safe", "default", "discovery"})),
    "paranoid": ProfilePreset(
        max_depth=5, max_total_tasks=500, wall_clock_seconds=2400,
        categories=ALL_CATEGORIES,
        nse_categories=frozenset({"safe", "default", "discovery", "vuln"})),
    # L6 "max" — maximum strength, distinct from paranoid: ALL categories +
    # fixpoint_loop + adaptive_depth (already in ALL_CATEGORIES; adaptive depth
    # shares out a finite budget, so it only bites when one is typed in), UNCAPPED
    # depth/tasks/wall-clock (0 == no ceiling; convergence + dedup terminate it),
    # auto-authorized within scope (no gate prompt). NSE = every category that neither
    # crashes a target nor reaches outside the scope (safe/default/discovery/version/
    # malware/vuln/auth/intrusive); the crash/compromise tier (dos/exploit/brute/fuzzer)
    # and broadcast stay OFF until the operator ticks them, even here. They still EXECUTE
    # when ticked because "max" auto-authorizes the gate.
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
# exploit_lookup). A deep/paranoid/max run therefore derives -sV (and -O when
# privileged) ON unless the operator explicitly set them.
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


def _taken_away(profile: str, enabled: Iterable[str]) -> FrozenSet[str]:
    preset = PROFILE_PRESETS.get(profile)
    return preset.categories - frozenset(enabled) if preset else frozenset()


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
    # L6 "max", see ProfilePreset. Both default False so every other profile behaves
    # exactly as before.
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

    @property
    def switched_off(self) -> FrozenSet[str]:
        """The categories the owner took away from the chosen profile. One that the profile
        never had is not among them: an untouched form switches nothing off."""
        return _taken_away(self.profile, self.enabled_categories)

    def rule_allowed(self, category: Optional[str]) -> bool:
        """A rule with no category always fires (backward-compat for custom/
        pre-v4 rules); a tagged rule fires only when its category is active for
        this run. New v4-enrichment categories are OFF in a legacy run."""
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
    ``max_depth``/``max_total_tasks``/``wall_clock_seconds`` (ints; 0 = no limit),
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
            if v >= 0:
                changes[key] = v
    if "enabled_categories" in ov and ov["enabled_categories"] is not None:
        changes["enabled_categories"] = _clean_categories(ov["enabled_categories"], ALL_CATEGORIES)
    if "nse_categories" in ov and ov["nse_categories"] is not None:
        changes["nse_categories"] = _clean_categories(ov["nse_categories"], NSE_CATEGORY_CHOICES)
    if "tool_flags" in ov and isinstance(ov["tool_flags"], dict):
        changes["tool_flags"] = {str(k): bool(v) for k, v in ov["tool_flags"].items()}
    return replace(opts, **changes) if changes else opts


# What a module does as a step of a workflow, in the words of the launch form.
# red.recon_nmap is missing on purpose: a rule of passive_feed starts it too, but as a step
# it finds the hosts that everything else works on.
STEP_CATEGORIES: Dict[str, FrozenSet[str]] = {
    "red.detect": frozenset({"detect"}),
    "red.pd_scan": frozenset({"detect"}),
    "red.nse_enum": frozenset({"nse"}),
    "red.name_discovery": frozenset({"cert_discovery", "dns_discovery"}),
    "red.vhost_enum": frozenset({"cert_discovery", "dns_discovery", "vhost"}),
    "red.cve_verify": frozenset({"cve_verify", "exploit_lookup"}),
    "blue.vuln_match": frozenset({"cve_match"}),
    "blue.device_enrich": frozenset({"device_enrich"}),
}
SWITCHED_OFF = "switched off for this run"
# The categories that are only a part of a step, for the record of the run.
_PART_NAMES = {
    "cert_discovery": "names from certificates",
    "dns_discovery": "names from DNS",
    "vhost": "opening the websites behind the names",
    "cve_verify": "CVE verification",
    "exploit_lookup": "exploit lookup",
}


def step_switched_off(options: Optional[EnrichmentOptions], module: str) -> bool:
    """Did the owner switch off everything this step of a workflow does?"""
    does = STEP_CATEGORIES.get(module)
    return bool(does) and options is not None and does <= options.switched_off


def parts_left_out(options: Optional[EnrichmentOptions], module: str) -> str:
    """What the owner switched off of a step that ran all the same ('' = nothing)."""
    does = STEP_CATEGORIES.get(module, frozenset())
    off = does & options.switched_off if options is not None else frozenset()
    names = ", ".join(name for c, name in _PART_NAMES.items() if c in off)
    return f"{names} {SWITCHED_OFF}" if names else ""


def recorded_parts_off(record: dict, module: str) -> FrozenSet[str]:
    """The categories of ``module`` that were switched off in a run, from what it stored
    (stats["enrichment"], {} when it has none)."""
    return STEP_CATEGORIES.get(module, frozenset()) & _taken_away(
        str(record.get("profile")), map(str, record.get("enabled_categories") or ()))


def part_wanted(ctx, category: str) -> bool:
    """May a module do the part of its work that ``category`` stands for? As a follow-up
    only when the run chose the category; as a step of the workflow unless the owner
    switched it off for this run."""
    options = getattr(ctx, "enrichment", None)
    if options is None:
        return True
    if getattr(ctx, "trigger", None):
        return options.category_on(category)
    return category not in options.switched_off


# Categories whose rules fire on facts another FOLLOW-UP produces: category -> (the
# category whose rule produces them, the module that does).
_SECOND_HOP = {
    "cve_verify": ("cve_match", "blue.vuln_match"),
    "exploit_lookup": ("cve_match", "blue.vuln_match"),
}


def option_notes(options: EnrichmentOptions, steps: Iterable[str] = ()) -> List[str]:
    """Selected options that cannot do anything in this combination, in plain words.
    ``steps``: the workflow's own modules (a step feeds the chain at the first hop)."""
    notes: List[str] = []
    have = set(steps)
    for category, (feeder, module) in _SECOND_HOP.items():
        if not options.category_on(category) or module in have:
            continue
        if not options.category_on(feeder):
            notes.append(f"{category} is selected without {feeder}: nothing in this run "
                         "produces the CVE candidates it works on")
        elif not options.category_on("fixpoint_loop"):
            notes.append(f"{category} is selected without fixpoint_loop: it works on what "
                         f"{feeder} finds, which a single-pass chain does not follow up")
    return notes
