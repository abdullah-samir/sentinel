# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""core/nse.py — resolving an NSE category selection to EXPLICIT script ids.

A script carries several categories, so handing nmap a raw category also runs
scripts nobody asked for: ``safe`` pulls in ``vulners`` (sends the target's
versions to a third party), ``intrusive`` pulls in ``smb-flood``. These tests
drive ``resolve_scripts`` with a small synthetic script database shaped exactly
like ``script_db()``'s result; one test at the end reads the installed nmap
database and skips when there is none. Nothing here runs nmap.
"""
from __future__ import annotations

import fnmatch
import os
import random
import re

import pytest

from core import nse
from core.nse import (ALL_NSE_CATEGORIES, CRASH_TIER_NSE_CATEGORIES, DEFAULT_ON_NSE_CATEGORIES,
                      EXTERNAL_NSE_CATEGORIES, RECON_DENIED_SCRIPTS,
                      RECON_EXCLUDED_NSE_CATEGORIES, category_expression, permitted_categories,
                      resolve_scripts)


def _db(**scripts: str) -> dict:
    return {sid.replace("_", "-"): frozenset(cats.split()) for sid, cats in scripts.items()}


# {script id: categories} — the shape script_db() returns. The category sets are
# the ones nmap really ships for these scripts.
DB = _db(
    http_title="default discovery safe",
    http_headers="discovery safe",
    http_enum="discovery intrusive vuln",
    http_vuln_cve2017_5638="vuln",
    http_shellshock="exploit intrusive vuln",
    http_open_proxy="default discovery external safe",     # even -sC runs an external script
    ssl_cert="default discovery safe",
    banner="discovery safe",
    nbstat="default discovery safe",
    ftp_anon="auth default safe",
    smb_vuln_ms17_010="safe vuln",
    smb_double_pulsar_backdoor="malware safe vuln",
    smb_flood="dos intrusive",
    dns_fuzz="fuzzer intrusive",
    ssh_brute="brute intrusive",
    vulners="external safe vuln",
    whois_ip="discovery external safe",
    broadcast_ping="broadcast discovery safe",
    targets_sniffer="broadcast discovery safe",
    qscan="discovery safe",
    uncategorised="",
)
EXTERNAL = {sid for sid, cats in DB.items() if "external" in cats}
assert EXTERNAL == {"vulners", "whois-ip", "http-open-proxy"}


def _with(cat: str) -> set:
    return {sid for sid, cats in DB.items() if cat in cats}


# --------------------------------------------------------------------------- #
# categories -> explicit ids
# --------------------------------------------------------------------------- #
def test_a_category_expands_to_explicit_sorted_script_ids():
    got = resolve_scripts(["default"], db=DB)
    assert got == ["ftp-anon", "http-title", "nbstat", "ssl-cert"]
    assert isinstance(got, list) and got == sorted(set(got))
    assert not (set(got) & ALL_NSE_CATEGORIES)               # ids, never category words
    assert "http-open-proxy" not in got                      # "default" AND "external"


def test_several_categories_are_a_union():
    got = set(resolve_scripts(["default", "vuln"], db=DB))
    assert got == (_with("default") | _with("vuln")) - EXTERNAL
    assert resolve_scripts(["vuln", "default"], db=DB) == resolve_scripts(["default", "vuln"], db=DB)
    assert resolve_scripts(["default", "default"], db=DB) == resolve_scripts(["default"], db=DB)


def test_selection_tokens_are_trimmed_and_case_insensitive():
    want = resolve_scripts(["default", "safe"], db=DB)
    assert resolve_scripts([" Default ", "SAFE", "", "   "], db=DB) == want
    assert resolve_scripts(("default", "safe"), db=DB) == want
    assert resolve_scripts(iter(["safe", "default"]), db=DB) == want
    assert resolve_scripts(["HTTP-Title", "Banner.NSE"], db=DB) == ["banner", "http-title"]


def test_a_script_without_categories_is_only_selected_by_name_or_all():
    assert "uncategorised" not in resolve_scripts(sorted(ALL_NSE_CATEGORIES), db=DB)
    assert resolve_scripts(["uncategorised"], db=DB) == ["uncategorised"]
    assert "uncategorised" in resolve_scripts(["all"], db=DB)


# --------------------------------------------------------------------------- #
# exclusions + deny list
# --------------------------------------------------------------------------- #
def test_excluded_categories_remove_every_script_that_also_carries_them():
    got = set(resolve_scripts(["safe", "discovery"], exclude_categories=["intrusive", "broadcast"],
                              db=DB))
    assert got == (_with("safe") | _with("discovery")) - _with("intrusive") - _with("broadcast") - EXTERNAL
    assert "http-enum" not in got and "broadcast-ping" not in got and "qscan" in got
    # exclusions are case-insensitive and may be any iterable
    assert set(resolve_scripts(["safe", "discovery"], exclude_categories=("INTRUSIVE", "Broadcast"),
                               db=DB)) == got
    assert set(resolve_scripts(["safe", "discovery"],
                               exclude_categories=frozenset({"intrusive", "broadcast"}), db=DB)) == got


def test_a_requested_category_is_never_also_excluded():
    # asking for vuln runs vuln scripts even though the caller's standing exclusion
    # list names vuln — but the OTHER exclusions still apply to them
    got = resolve_scripts(["vuln"], exclude_categories=["vuln", "intrusive"], db=DB)
    assert got == ["http-vuln-cve2017-5638", "smb-double-pulsar-backdoor", "smb-vuln-ms17-010"]
    assert resolve_scripts(["vuln"], exclude_categories=["vuln"], db=DB) == sorted(
        _with("vuln") - EXTERNAL)


def test_asking_for_intrusive_does_not_pull_in_the_crash_tier():
    got = resolve_scripts(["intrusive"], exclude_categories=RECON_EXCLUDED_NSE_CATEGORIES, db=DB)
    assert got == ["http-enum"]                              # not smb-flood / dns-fuzz / ssh-brute
    for sid in got:
        assert not (DB[sid] & CRASH_TIER_NSE_CATEGORIES)
    # ... each crash category still runs when it is asked for by name
    assert resolve_scripts(["dos"], exclude_categories=RECON_EXCLUDED_NSE_CATEGORIES, db=DB) == []
    assert resolve_scripts(["dos", "intrusive"], exclude_categories=RECON_EXCLUDED_NSE_CATEGORIES,
                           db=DB) == ["http-enum", "smb-flood"]


def test_denied_ids_are_removed_exactly_and_by_wildcard():
    base = set(resolve_scripts(["safe"], db=DB))
    assert {"qscan", "banner", "broadcast-ping", "targets-sniffer"} <= base
    got = set(resolve_scripts(["safe"], deny=["qscan", "targets-*", "broadcast-*"], db=DB))
    assert got == base - {"qscan", "targets-sniffer", "broadcast-ping"}
    assert set(resolve_scripts(["safe"], deny=["QSCAN ", "", "  "], db=DB)) == base - {"qscan"}
    assert set(resolve_scripts(["safe"], deny=["bann?r"], db=DB)) == base - {"banner"}
    # an exact entry is exact: "http" denies nothing, "http-*" denies the family
    assert set(resolve_scripts(["safe"], deny=["http", "scan", "q"], db=DB)) == base
    assert not any(s.startswith("http-") for s in resolve_scripts(["safe"], deny=["http-*"], db=DB))
    assert resolve_scripts(["safe"], deny=["*"], db=DB) == []
    assert set(resolve_scripts(["safe"], deny=None, db=DB)) == base
    assert set(resolve_scripts(["safe"], deny=(), db=DB)) == base


def test_an_exclusion_holds_however_it_is_written():
    # regression: " intrusive " and a bare string (read letter by letter) excluded nothing,
    # so exactly what the caller meant to keep out was selected; None raised
    select = ["safe", "discovery"]
    want = resolve_scripts(select, exclude_categories=["intrusive", "broadcast"], deny=["qscan"], db=DB)
    assert "banner" in want and not {"http-enum", "broadcast-ping", "qscan"} & set(want)
    for exclude in ([" Intrusive ", "broadcast\n"], "intrusive,broadcast", " INTRUSIVE , broadcast ",
                    "intrusive broadcast", ["", None, 5, "broadcast", "intrusive"]):
        for deny in ([" QScan "], "qscan", "qscan,no-such-script", "q?can", ["", None, "qscan"]):
            assert resolve_scripts(select, exclude_categories=exclude, deny=deny, db=DB) == want, (
                exclude, deny)
        assert category_expression(select, exclude) == (
            "(discovery or safe) and not (broadcast or external or intrusive)"), exclude
    everything = resolve_scripts(select, db=DB)
    assert set(everything) == (_with("safe") | _with("discovery")) - EXTERNAL
    for nothing in (None, "", [], (), " , ", [None, "", 5]):
        assert resolve_scripts(select, exclude_categories=nothing, deny=nothing, db=DB) == everything
        assert category_expression(select, nothing) == "(discovery or safe) and not (external)"


def test_recon_policy_on_the_enrichment_selection():
    got = resolve_scripts(["default", "safe", "discovery"],
                          exclude_categories=RECON_EXCLUDED_NSE_CATEGORIES,
                          deny=RECON_DENIED_SCRIPTS, db=DB)
    assert got == ["banner", "ftp-anon", "http-headers", "http-title", "nbstat",
                   "smb-double-pulsar-backdoor", "smb-vuln-ms17-010", "ssl-cert"]
    for sid in got:
        assert not (DB[sid] & RECON_EXCLUDED_NSE_CATEGORIES), sid


# --------------------------------------------------------------------------- #
# naming a script outright
# --------------------------------------------------------------------------- #
def test_a_script_named_outright_bypasses_exclusions_and_the_deny_list():
    excl, deny = RECON_EXCLUDED_NSE_CATEGORIES, RECON_DENIED_SCRIPTS
    assert resolve_scripts(["smb-flood"], exclude_categories=excl, deny=deny, db=DB) == ["smb-flood"]
    assert resolve_scripts(["qscan"], exclude_categories=excl, deny=deny, db=DB) == ["qscan"]
    assert resolve_scripts(["broadcast-ping"], exclude_categories=excl, deny=deny, db=DB) \
        == ["broadcast-ping"]
    assert resolve_scripts(["SMB-Flood.nse", " dns-fuzz "], exclude_categories=excl, deny=deny,
                           db=DB) == ["dns-fuzz", "smb-flood"]
    # named scripts add to a category selection; the category part keeps its filters
    got = resolve_scripts(["default", "ssh-brute", "qscan"], exclude_categories=excl, deny=deny, db=DB)
    assert got == ["ftp-anon", "http-title", "nbstat", "qscan", "ssh-brute", "ssl-cert"]


def test_a_wildcard_is_not_an_explicit_choice():
    excl = ["intrusive", "dos"]
    assert resolve_scripts(["http-*"], db=DB) == [
        "http-enum", "http-headers", "http-shellshock", "http-title", "http-vuln-cve2017-5638"]
    assert resolve_scripts(["http-*"], exclude_categories=excl, db=DB) == [
        "http-headers", "http-title", "http-vuln-cve2017-5638"]
    assert resolve_scripts(["smb-*"], exclude_categories=excl, db=DB) == [
        "smb-double-pulsar-backdoor", "smb-vuln-ms17-010"]            # not smb-flood
    assert resolve_scripts(["http-*"], deny=["http-t*", "http-enum"], db=DB) == [
        "http-headers", "http-shellshock", "http-vuln-cve2017-5638"]
    assert resolve_scripts(["bann?r"], db=DB) == ["banner"]
    assert resolve_scripts(["*"], exclude_categories=RECON_EXCLUDED_NSE_CATEGORIES, db=DB) == sorted(
        sid for sid, cats in DB.items() if not (cats & RECON_EXCLUDED_NSE_CATEGORIES))


def test_all_selects_everything_that_is_not_forbidden_excluded_or_denied():
    assert resolve_scripts(["all"], db=DB) == sorted(set(DB) - EXTERNAL)
    got = resolve_scripts(["all"], exclude_categories=RECON_EXCLUDED_NSE_CATEGORIES,
                          deny=RECON_DENIED_SCRIPTS, db=DB)
    assert got == sorted(sid for sid, cats in DB.items()
                         if not (cats & RECON_EXCLUDED_NSE_CATEGORIES) and sid != "qscan")


# --------------------------------------------------------------------------- #
# the forbidden category
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("selection", [
    ["external"], ["EXTERNAL"], ["vulners"], ["vulners.nse"], ["Vulners"], ["whois-ip"],
    ["http-open-proxy"], ["all"], ["*"], ["vuln*"], ["whois-*"], ["http-open-*"], ["?ulners"],
    ["safe"], ["default"], ["vuln"], ["discovery"], sorted(ALL_NSE_CATEGORIES),
    ["external", "safe"], ["vulners", "external", "all", "vuln*", "safe"],
    ["external", "vulners", "whois-ip", "http-open-proxy"],
])
def test_a_script_tagged_external_is_never_selected_by_any_route(selection):
    for exclude in ((), ["external"], ["safe"], RECON_EXCLUDED_NSE_CATEGORIES):
        for deny in ((), ["banner"], RECON_DENIED_SCRIPTS):
            got = resolve_scripts(selection, exclude_categories=exclude, deny=deny, db=DB)
            assert not (set(got) & EXTERNAL), (selection, exclude, deny)


def test_only_forbidden_things_asked_for_means_nothing_runs():
    assert resolve_scripts(["external"], db=DB) == []
    assert resolve_scripts(["vulners", "whois-ip.nse", "http-open-proxy"], db=DB) == []
    # and the forbidden category does not poison the rest of a selection
    assert resolve_scripts(["external", "default"], db=DB) == resolve_scripts(["default"], db=DB)


# --------------------------------------------------------------------------- #
# unknown names, empty selections, no database
# --------------------------------------------------------------------------- #
def test_unknown_names_select_nothing_and_cost_nothing_else():
    assert resolve_scripts(["no-such-script"], db=DB) == []
    assert resolve_scripts(["no-such-script.nse", "nosuch*", "not a script", "../../etc/passwd",
                            "http-title; rm -rf /", "$(reboot)"], db=DB) == []
    assert resolve_scripts(["no-such-script", "banner"], db=DB) == ["banner"]
    assert resolve_scripts(["nonsense-category", "default"], db=DB) == resolve_scripts(["default"], db=DB)
    # whatever was asked for, only ids that exist in the database ever come back
    assert set(resolve_scripts(["http-title; rm -rf /", "*"], db=DB)) <= set(DB)


@pytest.mark.parametrize("selection", [[], (), None, [""], ["   ", ""], [None], {}, ""])
def test_an_empty_selection_selects_nothing(selection):
    assert resolve_scripts(selection, db=DB) == []
    assert resolve_scripts(selection, exclude_categories=RECON_EXCLUDED_NSE_CATEGORIES,
                           deny=RECON_DENIED_SCRIPTS, db=DB) == []


@pytest.mark.parametrize("selection", ["default", "default,safe", "all", "banner", "http-*", "*",
                                       "bann?r", "?", "safe *"])
def test_a_selection_given_as_one_string_fails_closed(selection):
    # the selection is a LIST of tokens; a bare string is not split on commas (the
    # recon module splits it first) — and must then select nothing, not something.
    # regression: read letter by letter, the "*" of "http-*" selected every script
    assert resolve_scripts(selection, db=DB) == []
    assert resolve_scripts(selection, exclude_categories=RECON_EXCLUDED_NSE_CATEGORIES,
                           deny=RECON_DENIED_SCRIPTS, db=DB) == []


def test_without_a_script_database_nothing_is_selected(monkeypatch):
    for selection in (["default"], ["all"], ["http-title"], ["*"], sorted(ALL_NSE_CATEGORIES)):
        assert resolve_scripts(selection, db={}) == []
    # db=None means "read nmap's own": when nmap's scripts are not installed the
    # answer is no scripts — the caller then falls back to a category expression
    monkeypatch.setattr(nse, "script_db", lambda path="": {})
    assert resolve_scripts(["default", "safe"], db=None) == []
    assert resolve_scripts(["default", "safe"]) == []
    monkeypatch.setattr(nse, "script_db", lambda path="": DB)
    assert resolve_scripts(["default"]) == ["ftp-anon", "http-title", "nbstat", "ssl-cert"]


# --------------------------------------------------------------------------- #
# the contract, checked over random selections
# --------------------------------------------------------------------------- #
def test_resolver_contract_holds_for_random_selections():
    rnd = random.Random(5)
    cats = sorted(ALL_NSE_CATEGORIES)
    names = sorted(DB) + ["no-such-script"]
    globs = ["http-*", "smb-*", "*-ping", "bann?r", "*", "zz*"]
    for _ in range(600):
        selection = rnd.sample(cats, rnd.randint(0, 4)) + rnd.sample(names, rnd.randint(0, 4)) \
            + rnd.sample(globs, rnd.randint(0, 2)) + (["all"] if rnd.random() < 0.1 else [])
        rnd.shuffle(selection)
        exclude = rnd.sample(cats, rnd.randint(0, 6))
        deny = rnd.sample(names + globs[:5], rnd.randint(0, 4))
        got = resolve_scripts(selection, exclude_categories=exclude, deny=deny, db=DB)
        ctx = (selection, exclude, deny)
        assert got == sorted(set(got)) and set(got) <= set(DB), ctx
        assert got == resolve_scripts(list(reversed(selection)), exclude_categories=set(exclude),
                                      deny=tuple(deny), db=dict(reversed(list(DB.items())))), ctx

        wanted = set(selection) & ALL_NSE_CATEGORIES
        named = {s for s in selection if s in DB}
        wild = [s for s in selection if "*" in s or "?" in s]
        barred = (set(exclude) - wanted) | EXTERNAL_NSE_CATEGORIES
        for sid, sc in DB.items():
            if "external" in sc:
                expected = False                             # never, however it was asked for
            elif sid in named:
                expected = True                              # an explicit choice
            elif sc & barred or any(fnmatch.fnmatchcase(sid, d) for d in deny):
                expected = False
            else:
                expected = bool(sc & wanted) or "all" in selection \
                    or any(fnmatch.fnmatchcase(sid, g) for g in wild)
            assert (sid in got) is expected, (sid, ctx)


# --------------------------------------------------------------------------- #
# category_expression(): the fallback when script.db cannot be read
# --------------------------------------------------------------------------- #
def test_category_expression_for_the_recon_selection():
    assert category_expression(["default", "safe", "discovery"], RECON_EXCLUDED_NSE_CATEGORIES) == (
        "(default or discovery or safe) and not "
        "(broadcast or brute or dos or exploit or external or fuzzer or intrusive)")


def test_category_expression_never_excludes_what_was_asked_for_but_always_external():
    assert category_expression(["vuln"], ["vuln", "dos"]) == "(vuln) and not (dos or external)"
    assert category_expression(["safe"], []) == "(safe) and not (external)"
    assert category_expression(["safe"], ()) == "(safe) and not (external)"
    assert category_expression([" Safe ", "DEFAULT", "safe"], ["DOS"]) \
        == "(default or safe) and not (dos or external)"
    # asked for by name or not, "external" stays on the forbidden side
    for selection in (["external"], ["external", "safe"], sorted(ALL_NSE_CATEGORIES)):
        expr = category_expression(selection, [])
        positive, _, negative = expr.partition(" and not ")
        assert "external" in negative.strip("()").split(" or "), expr


def test_category_expression_only_speaks_in_categories():
    # script names and unknown words are not categories: they are left out (the
    # caller appends vetted script names itself), and no categories means no expression
    assert category_expression(["http-title", "banner"], ["dos"]) == ""
    assert category_expression([], ["dos"]) == "" and category_expression(None, []) == ""
    assert category_expression(["", "  ", "nonsense"], []) == ""
    assert category_expression(["http-title", "safe", "x; reboot", "$(id)"], ["dos"]) \
        == "(safe) and not (dos or external)"


def test_category_expression_cannot_be_rewritten_through_the_exclusion_list():
    # an exclusion that is not a category must never reach nmap: at best it makes
    # the selector invalid, at worst it rewrites it (here: "... or all or ...")
    hostile = ["x) or all or (y", "nonsense", "all", "http-title", "", None, 5, "dos) or (external",
               " DOS ", "safe"]
    assert category_expression(["safe"], hostile) == "(safe) and not (dos or external)"
    assert category_expression(["safe"], None) == "(safe) and not (external)"
    assert category_expression(["safe", "x) or (all"], ["y) or (all"]) == "(safe) and not (external)"


def test_category_expression_is_made_of_words_nmap_can_parse():
    rnd = random.Random(9)
    cats = sorted(ALL_NSE_CATEGORIES)
    word = "(?:" + "|".join(cats) + ")"
    shape = re.compile(rf"\({word}(?: or {word})*\) and not \({word}(?: or {word})*\)")
    for _ in range(300):
        selection = rnd.sample(cats, rnd.randint(1, 6)) + rnd.sample(["http-title", "*", "a b"], 1)
        exclude = rnd.sample(cats, rnd.randint(0, 8))
        expr = category_expression(selection, exclude)
        assert shape.fullmatch(expr), expr
        positive, _, negative = expr.partition(" and not ")
        pos, neg = set(positive.strip("()").split(" or ")), set(negative.strip("()").split(" or "))
        assert pos == set(selection) & ALL_NSE_CATEGORIES
        assert neg == (set(exclude) - pos) | {"external"}
        assert len(expr) < 200                               # short: nmap's selector overflows


# --------------------------------------------------------------------------- #
# the policy constants
# --------------------------------------------------------------------------- #
def test_policy_category_sets_are_sane():
    assert EXTERNAL_NSE_CATEGORIES == {"external"}
    assert CRASH_TIER_NSE_CATEGORIES == {"dos", "fuzzer", "brute", "exploit"}
    for group in (EXTERNAL_NSE_CATEGORIES, CRASH_TIER_NSE_CATEGORIES, RECON_EXCLUDED_NSE_CATEGORIES):
        assert isinstance(group, frozenset) and group <= ALL_NSE_CATEGORIES
    # the per-host pass must never reach out, broadcast, or disturb the target
    assert EXTERNAL_NSE_CATEGORIES <= RECON_EXCLUDED_NSE_CATEGORIES
    assert CRASH_TIER_NSE_CATEGORIES <= RECON_EXCLUDED_NSE_CATEGORIES
    assert {"broadcast", "intrusive"} <= RECON_EXCLUDED_NSE_CATEGORIES
    # ... and must still be able to run what the scan profiles ask it for
    assert not ({"default", "safe", "discovery", "version", "vuln"} & RECON_EXCLUDED_NSE_CATEGORIES)
    # the crash tier is exactly what the launcher marks as dangerous + gated
    danger = {c for c, m in nse.NSE_CATEGORY_META.items() if m["danger"] == "danger"}
    assert danger == CRASH_TIER_NSE_CATEGORIES
    assert all(nse.NSE_CATEGORY_META[c]["gated"] for c in CRASH_TIER_NSE_CATEGORIES | EXTERNAL_NSE_CATEGORIES)
    assert not (CRASH_TIER_NSE_CATEGORIES & nse.DEFAULT_ON_NSE_CATEGORIES)
    assert not (EXTERNAL_NSE_CATEGORIES & nse.DEFAULT_ON_NSE_CATEGORIES)


def test_recon_denied_scripts_are_plain_ids_or_prefix_wildcards():
    denied = RECON_DENIED_SCRIPTS
    assert isinstance(denied, tuple) and len(denied) == len(set(denied)) > 10
    for entry in denied:
        assert entry == entry.strip().lower(), entry
        assert re.fullmatch(r"[a-z0-9][a-z0-9-]*(\*)?", entry), entry   # an id, or "prefix-*"
        assert entry not in ALL_NSE_CATEGORIES and entry != "all", entry
        assert len(entry.rstrip("*")) >= 4, entry             # never a pattern that eats everything
    assert {"targets-*", "broadcast-*", "qscan"} <= set(denied)
    # the deny list must not block the scripts the identity pass depends on
    from core.portsets import IDENTITY_SCRIPTS
    for sid in IDENTITY_SCRIPTS + ("http-title", "ssl-cert", "smb-os-discovery", "rdp-ntlm-info"):
        assert not any(fnmatch.fnmatchcase(sid, d) for d in denied), sid


# --------------------------------------------------------------------------- #
# script_db(): reading nmap's script.db
# --------------------------------------------------------------------------- #
SCRIPT_DB_TEXT = '''Entry { filename = "http-title.nse", categories = { "default", "discovery", "safe", } }
Entry { filename = "vulners.nse", categories = { "External", "SAFE", "vuln", } }
Entry{filename="tight.nse",categories={"safe"}}
Entry { filename = "nocats.nse", categories = { } }
Entry { filename = "smb-flood.nse", categories = { "dos", "intrusive", } }
this line is garbage
Entry { filename = "not-a-script.txt", categories = { "safe", } }
Entry { filename = "broken.nse", categories = { "safe",
'''


@pytest.fixture
def fresh_cache(monkeypatch):
    monkeypatch.setattr(nse, "_script_db_cache", {})


def test_script_db_parses_entries_and_lower_cases_categories(tmp_path, fresh_cache):
    path = tmp_path / "script.db"
    path.write_text(SCRIPT_DB_TEXT, encoding="utf-8")
    db = nse.script_db(str(path))
    assert db == {"http-title": {"default", "discovery", "safe"},
                  "vulners": {"external", "safe", "vuln"},
                  "tight": {"safe"}, "nocats": set(),
                  "smb-flood": {"dos", "intrusive"}}
    assert all(isinstance(cats, frozenset) for cats in db.values())
    # end to end: however the file spells it, an external script cannot be selected
    assert resolve_scripts(["safe"], db=db) == ["http-title", "tight"]
    assert resolve_scripts(["vulners", "all", "external"], db=db) == [
        "http-title", "nocats", "smb-flood", "tight"]


def test_script_db_is_cached_per_file_version(tmp_path, fresh_cache):
    path = tmp_path / "script.db"
    path.write_text(SCRIPT_DB_TEXT, encoding="utf-8")
    first = nse.script_db(str(path))
    assert nse.script_db(str(path)) is first                 # same file version: not re-read
    path.write_text('Entry { filename = "only.nse", categories = { "safe", } }\n', encoding="utf-8")
    stamp = os.path.getmtime(path) + 10
    os.utime(path, (stamp, stamp))                           # an nmap upgrade
    assert nse.script_db(str(path)) == {"only": {"safe"}}


def test_script_db_missing_or_unreadable_is_empty(tmp_path, fresh_cache):
    assert nse.script_db(str(tmp_path / "nope" / "script.db")) == {}
    assert nse.script_db(str(tmp_path)) == {}                # a directory, not a file
    empty = tmp_path / "empty.db"
    empty.write_text("", encoding="utf-8")
    assert nse.script_db(str(empty)) == {}
    binary = tmp_path / "binary.db"
    binary.write_bytes(b"\xff\xfe\x00garbage" * 50)
    assert nse.script_db(str(binary)) == {}
    for db in ({},):
        assert resolve_scripts(["default"], db=db) == []     # ... and that fails closed


# --------------------------------------------------------------------------- #
# the installed nmap script database (skipped when nmap's scripts are absent)
# --------------------------------------------------------------------------- #
def test_recon_policy_against_the_installed_script_database():
    db = nse.script_db()
    if not db:
        pytest.skip("nmap's script.db is not installed here")
    external = {sid for sid, cats in db.items() if "external" in cats}
    assert external, "a stock script.db always ships external scripts"

    ids = resolve_scripts(["default", "safe", "discovery"],
                          exclude_categories=RECON_EXCLUDED_NSE_CATEGORIES,
                          deny=RECON_DENIED_SCRIPTS, db=db)
    assert len(ids) > 50 and ids == sorted(set(ids)) and set(ids) <= set(db)
    for sid in ids:
        assert not (db[sid] & RECON_EXCLUDED_NSE_CATEGORIES), sid
        assert not any(fnmatch.fnmatchcase(sid, d) for d in RECON_DENIED_SCRIPTS), sid
    assert not [s for s in ids if s.startswith(("broadcast-", "targets-", "multicast-"))]

    # no route selects a third-party script from the real database either
    for selection in (["all"], ["external"], sorted(external), ["safe", "vuln", "default"], ["*"]):
        assert not (set(resolve_scripts(selection, db=db)) & external), selection
    assert set(resolve_scripts(["all"], db=db)) == set(db) - external

    # the identity pass runs these per host: they must exist and be harmless
    from core.portsets import IDENTITY_SCRIPTS
    for sid in IDENTITY_SCRIPTS:
        assert sid in db, f"{sid} is not an nmap script"
        assert not (db[sid] & RECON_EXCLUDED_NSE_CATEGORIES), (sid, sorted(db[sid]))

    # every exact deny entry names a real script (a typo would let the script run);
    # if an nmap upgrade retired one, drop it from RECON_DENIED_SCRIPTS
    stale = [d for d in RECON_DENIED_SCRIPTS if "*" not in d and d not in db]
    assert not stale, stale
    for pattern in (d for d in RECON_DENIED_SCRIPTS if "*" in d):
        assert fnmatch.filter(db, pattern), f"{pattern} matches no script"


def test_external_scripts_need_the_callers_word_as_well():
    got = resolve_scripts(["external"], db=DB, external=True,
                          exclude_categories=CRASH_TIER_NSE_CATEGORIES)
    assert "vulners" in got and set(got) <= EXTERNAL
    assert not any(DB[s] & CRASH_TIER_NSE_CATEGORIES for s in got)
    assert "external" in permitted_categories(["external"], gate_ok=True)
    assert permitted_categories(["external"], gate_ok=False) == []
    assert "external" not in DEFAULT_ON_NSE_CATEGORIES
