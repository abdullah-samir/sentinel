"""Contract tests — run before shipping any module.

Asserts, after discovery, that every plugin obeys the naming/category contract,
subclasses Module correctly, and that every workflow step references a real
module. The second half keeps what is written down in step with the code: the core
imports no plugin, pyproject.toml lists what is imported, README.md the modules,
workflows and commands that exist, the documents only settings that exist, .gitignore what
must never be committed.
"""
from __future__ import annotations

import ast
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from core import registry
from core.config import Config
from core.module import Module
from core.workflows import load_workflows

REPO = Path(__file__).resolve().parents[2]
NAME_RE = re.compile(r"^(red|blue|ml)\.[A-Za-z0-9_]+$")


@pytest.fixture(scope="module")
def modules():
    return registry.discover(force=True)


def test_discovery_finds_core_modules(modules):
    for name in ("red.recon_nmap", "blue.capture_tshark"):
        assert name in modules, f"{name} was not discovered"


def test_names_unique(modules):
    # registry keys are unique by construction; assert nothing collapsed.
    manifest_names = [cls.manifest.name for cls in modules.values()]
    assert len(manifest_names) == len(set(manifest_names))
    assert set(manifest_names) == set(modules.keys())


def test_name_pattern_and_category_prefix(modules):
    for name, cls in modules.items():
        assert NAME_RE.match(name), f"{name!r} must match role.modulename"
        role = name.split(".", 1)[0]
        assert cls.manifest.category == role, (
            f"{name}: category {cls.manifest.category!r} != prefix {role!r}"
        )
        assert cls.manifest.name == name, "manifest.name must equal registry key"


def test_subclasses_implement_contract(modules):
    for name, cls in modules.items():
        assert issubclass(cls, Module), f"{name} is not a Module subclass"
        # abstractmethods are implemented (else instantiation would fail)
        assert not getattr(cls, "__abstractmethods__", set()), (
            f"{name} leaves abstract methods unimplemented"
        )
        inst = cls()
        assert callable(inst.is_available)
        assert callable(inst.run)


def test_workflow_steps_reference_registered_modules(modules):
    cfg = Config()
    wfs = load_workflows(cfg)
    assert wfs, "no workflows loaded"
    for wf_name, wf in wfs.items():
        steps = wf.get("steps", []) if isinstance(wf, dict) else []
        for step in steps:
            assert step in modules, (
                f"workflow {wf_name!r} references unknown module {step!r}"
            )


# --------------------------------------------------------------------------- #
# what is written down agrees with the code
# --------------------------------------------------------------------------- #
CODE = ("core", "plugins", "dashboard", "reporting", "display")


_IMPORT_RE = re.compile(r"^[ \t]*(?:from[ \t]+(\w+)|import[ \t]+([\w., \t]+))", re.MULTILINE)


def _candidates(*folders):
    """{top-level name: files with a line that looks like its import} (prose may too)."""
    found = {}
    for folder in folders:
        for path in sorted((REPO / folder).rglob("*.py")):
            for one, many in _IMPORT_RE.findall(path.read_text(encoding="utf-8")):
                for name in [one] if one else re.split(r"[ \t]*,[ \t]*", many):
                    found.setdefault(re.split(r"\W", name.strip())[0], {})[path] = True
    return found


def _really_imports(path, name):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        names = ([a.name for a in node.names] if isinstance(node, ast.Import)
                 else [node.module] if isinstance(node, ast.ImportFrom) and node.level == 0
                 else [])
        if any(n.split(".")[0] == name for n in names):
            return True
    return False


def test_the_core_does_not_depend_on_any_plugin():
    # The registry finds them; the command line is an entry point of its own.
    importers = {str(p.relative_to(REPO)) for p in _candidates("core").get("plugins", ())
                 if _really_imports(p, "plugins")}
    assert "core/registry.py" in importers               # the check does see such imports
    assert importers <= {"core/registry.py", "core/cli.py"}


def test_pyproject_lists_what_is_imported_and_nothing_else():
    project = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    dist = {"nmap": "python-nmap", "serial": "pyserial", "yaml": "pyyaml"}

    def names(requirements):
        return {re.split(r"[\[<>=!~ ]", r)[0].lower() for r in requirements}

    def third_party(*folders):
        return {dist.get(n, n).lower() for n, files in _candidates(*folders).items()
                if n and n not in sys.stdlib_module_names and n not in (*CODE, "tests")
                and any(_really_imports(f, n) for f in files)}
    declared = names(project["dependencies"])
    assert third_party(*CODE) == declared
    extras = project["optional-dependencies"]
    assert third_party("tests") <= declared | names(extras["dev"])
    # heavy and unused: only on request
    assert {"scikit-learn", "numpy", "pandas"} <= names(extras["ml"])


def _readme():
    return (REPO / "README.md").read_text(encoding="utf-8")


def _rows(heading):
    """The table under a README heading: [[cell, ...], ...] without its header."""
    section = _readme().split(f"### {heading}\n", 1)[1].split("\n## ", 1)[0].split("\n### ", 1)[0]
    table = section[section.index("|"):].split("\n\n", 1)[0]
    return [[c.strip() for c in line.strip("|").split("|")] for line in table.splitlines()[2:]]


def test_readme_lists_every_module_and_no_other(modules):
    listed = [row[0].strip("`") for row in _rows("Modules")]
    assert sorted(listed) == sorted(n for n in modules if ".fake" not in n)


def test_readme_lists_every_workflow_with_its_depth():
    listed = {name: row[1].strip("`") for row in _rows("Workflows")
              for name in re.findall(r"`(\w+)`", row[0])}
    actual = {name: wf.get("profile") or "—" for name, wf in load_workflows(Config()).items()}
    assert listed == actual


def test_readme_lists_the_steps_of_every_workflow():
    words = {"recon": "red.recon_nmap", "detect": "red.detect", "ProjectDiscovery": "red.pd_scan",
             "nmap scripts": "red.nse_enum", "virtual hosts": "red.vhost_enum",
             "vendors": "blue.device_enrich", "CVE match": "blue.vuln_match",
             "CVE tests": "red.cve_verify", "Wi-Fi": "red.wifi_scan", "Kismet": "blue.kismet_monitor",
             "Zeek": "blue.passive_intel", "Suricata": "blue.ids_monitor",
             "capture": "blue.capture_tshark", "ESP sensor": "blue.esp_sensor",
             "radio guard": "blue.radio_guard", "roll call": "blue.roll_call",
             "ear check": "blue.ear_check", "side doors": "blue.side_doors",
             "jamming check": "blue.jam_check", "reach test": "blue.reach_test",
             "air recogniser": "ml.air_recogniser", "Tripwire": "blue.tripwire"}
    actual = {name: wf["steps"] for name, wf in load_workflows(Config()).items()}
    for cell, _, listed in _rows("Workflows"):
        for name in re.findall(r"`(\w+)`", cell):
            if listed == "one sensor each":
                assert len(actual[name]) == 1
            else:
                assert [words[w] for w in listed.split(", ")] == actual[name], name


def test_every_module_says_of_which_phase_it_is():
    """The page Modules shows it, and a "?" there tells nobody anything."""
    import core.registry as registry
    registry.discover()
    assert [n for n, c in registry.all_modules().items() if not c.manifest.phase] == []


def test_readme_describes_the_depths_there_are():
    from core.enrichment import PROFILE_PRESETS
    section = _readme().split("The **depth** decides", 1)[1]
    rows = re.findall(r"^\| `(\w+)` \| (\d+) / (\d+) / (\d+)|^\| `(\w+)` \| no limits", section, re.M)
    listed = {r[0] or r[4]: tuple(int(n or 0) for n in r[1:4]) for r in rows}
    assert listed == {name: (p.max_depth, p.max_total_tasks, p.wall_clock_seconds // 60)
                      for name, p in PROFILE_PRESETS.items()}


def test_readme_names_the_commands_there_are():
    from core.cli import build_parser
    commands = set(build_parser()._subparsers._group_actions[0].choices)
    block = _readme().split("## Command line\n", 1)[1].split("```")[1]
    shown = set()
    for line in block.strip().splitlines():
        words = re.sub(r"\[.*?\]|<.*?>|#.*", " ", line).replace("|", " ").split()
        shown |= {w for w in words if w != "sentinel" and not w.startswith("-")}
    assert shown == commands


def _anchor(heading):
    """The #name GitHub gives a heading."""
    return re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")


DOCUMENTS = ["README.md", "display/README.md", "docs/settings.md", "docs/command-line.md",
             "deploy/esp-guard/README.md", "deploy/sentinel.env.example",
             *sorted(f"deploy/{p.name}" for p in (REPO / "deploy").glob("*.md"))]


# The kit for the board comes with a branch of its own. Until its folder is here, a link to its
# paper is no mistake, and there is nothing to look at.
ADDITION = ("esp-guard/README.md", "deploy/esp-guard/README.md", "../deploy/esp-guard/README.md")
if not (REPO / ADDITION[1]).parent.exists():
    DOCUMENTS.remove(ADDITION[1])


@pytest.fixture(scope="module")
def settings():
    """Every setting that a program reads, by the name it has in the environment."""
    code = [p for package in ("core", "plugins", "dashboard", "display", "reporting")
            for p in (REPO / package).rglob("*.py")]
    code += [REPO / "deploy" / name for name in ("backup.sh", "install.sh", "publish-backup.sh")]
    return {name for p in code
            for name in re.findall(r'["{](SENTINEL_[A-Z0-9_]+)\b', p.read_text(encoding="utf-8"))}


@pytest.mark.parametrize("document", DOCUMENTS)
def test_documents_name_only_settings_that_exist(document, settings):
    text = (REPO / document).read_text(encoding="utf-8")
    # `SENTINEL_X_ONE`, `_TWO` is short for two settings; SENTINEL_X_* stands for a group
    named = set(re.findall(r"SENTINEL_[A-Z0-9_]*[A-Z0-9](?![A-Z0-9_]*\*)", text))
    short = re.findall(r"`(_[A-Z0-9_]+)`", text)
    assert sorted(n for n in named if n not in settings) == []
    assert [n for n in short if not any(s.endswith(n) for s in settings)] == []


@pytest.mark.parametrize("document", DOCUMENTS)
def test_links_in_the_documents_lead_somewhere(document):
    here = REPO / document
    for target in re.findall(r"\]\(([^)\s]+)\)", here.read_text(encoding="utf-8")):
        if re.match(r"https?:", target):
            continue
        name, _, anchor = target.partition("#")
        there = (here.parent / name) if name else here
        if not there.exists() and target in ADDITION and not (REPO / ADDITION[1]).parent.exists():
            continue
        assert there.exists(), target
        if anchor:
            headings = re.findall(r"^#+ (.+)$", there.read_text(encoding="utf-8"), re.M)
            assert anchor in {_anchor(h) for h in headings}, target


@pytest.mark.parametrize("path, ignored", [
    ("data/results/new_run.json", True), ("data/reports/new_run.html", True),
    ("data/dashboard_sessions.json", True), ("data/anything/new.json", True),
    ("captures/x.pcapng", True), ("deploy/sentinel.env", True), ("sentinel.env.bak", True),
    ("2031-01-02-030405-some-words.txt", True), ("sentinel-backup-x-20310102-0304.tar.gz", True),
    ("deploy/sentinel.env.example", False), ("tests/fixtures/new/capture.pcap", False),
    ("tests/fixtures/kismet/new.kismet", False), ("core/new_module.py", False),
    ("deploy/systemd/sentinel-feeds.timer", False), ("workflows/new.yaml", False)])
def test_what_git_must_and_must_not_ignore(path, ignored):
    p = subprocess.run(["git", "check-ignore", "-q", "--no-index", path], cwd=REPO,
                       capture_output=True, timeout=30, check=False)
    assert p.returncode in (0, 1), p.stderr
    assert (p.returncode == 0) is ignored
