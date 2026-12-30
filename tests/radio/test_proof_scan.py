# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Wi-Fi alarms in a scan: what blue.esp_sensor makes of the frames that the board and Kismet
kept, what it writes down, and what the report says of it. No radio and no network; every
address, name and frame is invented."""
import json
import re
from dataclasses import replace

import pytest

from core.config import Config
from core.radio import files, known, proof_words, record, settings, verdicts
from core.radio.parts import Answer
from core.store import Store
from plugins.blue import esp_sensor as mod
from plugins.blue.esp_sensor import EspSensor
from reporting import report_engine
from reporting.radio import proof as block, sections
from tests.blue.test_esp_sensor import (HB, LAB_AP, begin, bridge, chains, clock,  # noqa: F401
                                        det, detections, make_ctx, of_type, on_lab_wifi, rf,
                                        seen_by_wifi_scan, serial)
from tests.radio import simboard as sim
from tests.radio.helpers import START, Lab, home
from tests.radio.proof_views import NOW, VIEWS

OWN_AP, OTHER_AP, ROUTER = LAB_AP["bssid"], sim.ROUTER_2, "00:00:5E:00:53:0A"
SIGNS = "10 of 32 do not continue its count, they arrived 17 dB louder"
TWO = "SSID advertised by 2 BSSIDs (thr 2)"
EVIL = "<img src=x onerror=alert(1)> mac=00:00:5E:00:53:66"


def row(verdict="own", checks=41, stretches=7, covered=7, source=OWN_AP, **more):
    return {"source": source, "alarms": 30, "checks": checks, "stretches": stretches,
            "covered": covered, "first": 0, "last": 0, "verdict": verdict,
            "words": SIGNS if verdict == "attack" else "", **more}


def case(view, **more):
    """A case as the engine tells it, from the views that all screens are tried with."""
    return {**VIEWS[view]["incidents"][0], **more}


@pytest.fixture
def engine(monkeypatch):
    """engine(rows=[..], cases=[..]): what the running feature answers; the questions."""
    asked = []

    def answers(ok=True, why="", **data):
        def ask(config, key, verb, args, by="", timeout=0):
            asked.append((key, verb, args, by, timeout))
            return Answer(ok, why, {"since": args["since"], "heard_s": 60, "addition": True,
                                    "rows": [], "cases": [], "others": {}, **data})
        monkeypatch.setattr(verdicts.client, "ask", ask)
        return asked
    return answers


@pytest.fixture
def scan(tmp_path, clock, bridge, on_lab_wifi):  # noqa: F811
    """scan(alarms.., frames={address: verdict}): a finished scan with the dashboard's bridge."""
    def run(*alarms, frames=None, scratch=None, prepare=lambda ctx: None, **config):
        ctx = make_ctx(tmp_path, kb=True, frames=frames, **config)
        b = bridge(ctx)
        begin(ctx, clock)
        prepare(ctx)
        for key, value in (scratch or {}).items():
            ctx.store.set(key, value)
        clock.advance(1)
        b.hear(*alarms, HB, gap=.1)
        EspSensor().run(ctx)
        assert not of_type(ctx, "module_error")
        return ctx
    return run


def kept(ctx):
    data = ctx.store.annotation("radio")["proof"]
    json.dumps(data, allow_nan=False)
    return data


KICK = det(mac=OWN_AP, severity="critical")
NAMELESS = det(type="deauth_flood_aggregate", mac="", severity="critical", channel=6)


# --------------------------------------------------------------------------- #
# whom do the frames speak for: the board, Kismet, or both
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("board, kismet, severity, tag, says, by", [
    (row("attack"), None, "critical", "forged", f"in the name of this access point: {SIGNS}.",
     "checks=41 covered=7/7 by=board"),
    (row("attack"), "own", "critical", "forged", SIGNS, "checks=41 covered=7/7 by=board"),
    (row("own"), "forged", "critical", "forged", "Kismet recorded in this scan look forged",
     "checks=41 covered=7/7 by=kismet"),
    (None, "forged", "critical", "forged", "look forged", "by=kismet"),
    (row("own"), None, "info", "own", "Checked 41 times during this scan: each time the access "
     "point had sent them itself.", "checks=41 covered=7/7 by=board"),
    (row("own"), "own", "info", "own", "Checked 41 times",
     "checks=41 covered=7/7 by=board,kismet"),
    (row("own", checks=1, stretches=1, covered=1), "unclear", "info", "own",
     "Checked once during this scan: the access point had sent them itself.",
     "checks=1 covered=1/1 by=board"),
    (row("own", covered=4), None, "low", "own", "Not checked in 3 of 7 ten-minute stretches.",
     "checks=41 covered=4/7 by=board"),
    (None, "own", "low", "own", "That is no attack: the frames Kismet recorded", "by=kismet"),
    (row("unclear", checks=0, covered=0), "own", "low", "own", "That is no attack", "by=kismet"),
    (row("unclear", checks=0, covered=0), None, "medium", "unclear", "no proof of an attack", ""),
    (row("own", checks=0, covered=0), None, "medium", "unclear", "no proof of an attack", ""),
    (None, None, "medium", "unclear", "no proof of an attack", "")])
def test_two_look_at_the_frames(scan, engine, board, kismet, severity, tag, says, by):
    engine(rows=[board] if board else [])
    ctx = scan(*[KICK] * 30, frames={OWN_AP: kismet} if kismet else None)
    (f,) = detections(ctx)
    assert (f.severity, says in f.detail) == (severity, True), f.detail
    assert [t for t in f.tags if t.startswith("deauth:")] == [f"deauth:{tag}"]
    assert re.match(r"30x type=deauth_flood_src mac=(\S+) ch=\d+(.*?);", f.evidence).groups() == (
        OWN_AP, f" {by}" if by else "")
    assert f.title == f"ESP: Deauth/disassoc flood (per-source) — {OWN_AP}"
    assert ("esp_wifi_active_attack" in chains(ctx)) is (tag == "forged")
    assert rf(ctx)["detections"][0]["verdict"] == {"forged": "attack"}.get(tag, tag)


def test_alarms_from_before_the_engine_ran_are_not_called_checked(scan, engine,
                                                                 clock):  # noqa: F811
    later = clock.wall + 1200
    engine(rows=[row()], since=later)
    (f,) = detections(scan(*[KICK] * 9))
    assert f.severity == "low"
    assert f"Nothing was checked before {mod.esp_link.iso_utc(later)}." in f.detail


def test_what_kismet_saw_is_only_a_part_of_the_scan(scan, engine, clock):  # noqa: F811
    engine(ok=False, why="Not running.")
    begun = clock.wall

    def an_hour_later(_ctx):
        clock.advance(68 * 60)
    ctx = scan(*[KICK] * 9, frames={OWN_AP: "own"}, prepare=an_hour_later,
               scratch={"wifi.recorded": {"from": begun + 5, "to": begun + 96}})
    assert "Kismet recorded for 91 s of 68 min." in detections(ctx)[0].detail
    assert kept(ctx)["recorded"] == {"from": round(begun + 5), "to": round(begun + 96)}


@pytest.mark.parametrize("junk", ["yes", {"from": 5}, {"from": 9, "to": 3},
                                  {"from": "a", "to": None}, {"from": float("nan"), "to": 5}])
def test_a_recording_that_does_not_say_when(scan, engine, junk):
    engine()
    ctx = scan(*[KICK] * 9, frames={OWN_AP: "own"}, scratch={"wifi.recorded": junk})
    assert "Kismet recorded for" not in detections(ctx)[0].detail and not kept(ctx)["recorded"]


@pytest.mark.parametrize("rows, frames, severity, tag, says", [
    ([row()], None, "low", "own", "so this one most likely did too"),
    ([row("attack")], None, "medium", "unclear", "no proof of an attack"),
    ([row()], {OTHER_AP: "forged"}, "medium", "unclear", "no proof of an attack"),
    ([], {OWN_AP: "own"}, "low", "own", "the frames Kismet recorded"),
    ([], None, "medium", "unclear", "no proof of an attack")])
def test_an_alarm_that_names_nobody_counts_all_together(scan, engine, rows, frames, severity, tag,
                                                        says):
    engine(rows=rows)
    ctx = scan(*[KICK] * 30, *[NAMELESS] * 9, frames=frames)
    f = of_type(ctx, "deauth_flood_aggregate")[0]
    assert (f.severity, f"deauth:{tag}" in f.tags, says in f.detail) == (severity, True, True)


def test_many_unknown_senders_do_not_clear_an_alarm_that_names_nobody(scan, engine):
    engine(rows=[row()])
    others = [det(mac=f"00:00:5E:00:53:{n:02X}") for n in range(0x60, 0x68)]
    ctx = scan(*[KICK] * 30, *others, *[NAMELESS] * 9)
    assert of_type(ctx, "deauth_flood_aggregate")[0].severity == "medium"


# --------------------------------------------------------------------------- #
# nothing changes for those who have none of it
# --------------------------------------------------------------------------- #
def _said(ctx):
    return [(f.type, f.severity, f.target, f.title, f.detail, f.evidence, f.tags)
            for f in ctx.store.findings()]


def test_switched_off_every_finding_is_as_before(tmp_path, serial, on_lab_wifi, clock,  # noqa: F811
                                                 monkeypatch):
    """SENTINEL_RADIO=0, with everything there that would change a word."""
    monkeypatch.setattr(verdicts.client, "ask", lambda *a, **k: pytest.fail("nobody is asked"))
    begun, found = clock.wall, {}
    for on in (False, True):
        clock.wall = begun
        ctx = make_ctx(tmp_path, frames={OWN_AP: "own"} if not on else None, radio_enabled=on)
        ctx.store.run.started_at = "2027-01-15T08:00:00Z"
        if not on:
            settings.save(ctx.config, mine=(OTHER_AP,))
            ctx.store.set("wifi.recorded", {"from": begun, "to": begun + 90})
        serial([KICK] * 9 + [NAMELESS] * 2 + [det(type="evil_twin", ssid="LabNet", mac=m,
                                                  evidence=TWO) for m in (OWN_AP, OTHER_AP)])
        EspSensor().run(ctx)
        found[on] = {f[0] + f[2]: f for f in _said(ctx)}
        assert bool(ctx.store.annotation("radio")) is on
        settings.path(ctx.config).unlink(missing_ok=True)
    kind, severity, target, title, detail, evidence, tags = found[False][
        f"deauth_flood_src{OWN_AP}"]
    at = mod.esp_link.iso_utc(begun)[:17]
    assert (kind, severity, title) == ("deauth_flood_src", "low", "ESP: Deauth/disassoc flood "
                                       f"(per-source) — {OWN_AP}")
    assert re.sub(rf"{at}\d\dZ", "T", detail) == (
        f"9 occurrence(s) collapsed within this run, from T to T. SSID=-, channel=6, offender "
        f"MAC={OWN_AP}. The address is the access point this appliance is connected to. That is "
        "no attack: the frames Kismet recorded in this scan show that the access point sends "
        "them itself, to devices it does not accept or that use another access point. The sensor "
        "rated it critical; lowered to low for that reason. Source addresses are easy to forge. "
        f"ESP evidence: {KICK['evidence'].replace('=', ':')}.")
    assert re.sub(rf"{at}\d\dZ", "T", evidence).startswith(
        f"9x type=deauth_flood_src mac={OWN_AP} ch=6; first=T last=T; esp_evidence=")
    assert tags == ["wireless", "esp", "detection", "deauth_flood_src", "lab_correlated",
                    "lab_match:bssid", "esp_severity:critical", "deauth:own", "channel:6"]
    # Switched on, but with nobody to ask and nothing known, the twins read the same.
    for mac in ("LabNet", OTHER_AP):
        assert found[False][f"evil_twin{mac}"][1:4] == found[True][f"evil_twin{mac}"][1:4]
        assert found[False][f"evil_twin{mac}"][4] == found[True][f"evil_twin{mac}"][4]


def test_without_the_dashboard_nobody_is_asked(tmp_path, serial, on_lab_wifi,  # noqa: F811
                                               monkeypatch):
    monkeypatch.setattr(verdicts.client, "ask", lambda *a, **k: pytest.fail("nobody is there"))
    ctx = make_ctx(tmp_path, frames=None)
    serial([KICK] * 9 + [HB])
    EspSensor().run(ctx)
    data = kept(ctx)
    assert data["why"] == mod._NOBODY_JUDGES and data["state"] == "ok"
    assert (data["alarms"], data["level"]) == (9, "note")
    assert [(r["source"], r["verdict"], r["by"]) for r in data["rows"]] == [
        (OWN_AP, "unclear", "")]


def test_the_question_is_about_the_time_of_the_scan(scan, engine, clock):  # noqa: F811
    asked, begun = engine(), clock.wall
    ctx = scan(KICK, esp_lookback_seconds=600)
    ((key, verb, args, by, timeout),) = asked
    assert (key, verb, by, timeout) == ("proof", "during", ctx.store.run.run_id, 4.0)
    assert abs(args["since"] - (begun - 600)) < 5 and args["until"] >= begun


# --------------------------------------------------------------------------- #
# access points with the own name
# --------------------------------------------------------------------------- #
def twins(*macs):
    return [det(type="evil_twin", ssid="LabNet", mac=m, severity="high", evidence=TWO)
            for m in macs]


def _remember(ctx, how="joined", lan=ROUTER):
    """What the radio features kept of earlier days."""
    files.write_json(known.points_path(ctx.config), {"points": {OTHER_AP: {
        "ssid": "LabNet", "channel": 1, "how": how, "at": mod._now(), "lan": lan}}}, durable=True)


def _behind_the_router(ctx):
    ctx.store.annotate("network", {"gateway": "192.0.2.1"})
    ctx.store.add_asset("192.0.2.1", mac=ROUTER, alive=True)


@pytest.mark.parametrize("seen", [False, True])
@pytest.mark.parametrize("lan, on, severities", [
    (ROUTER, True, {"info"}), ("00:00:5E:00:53:0B", True, {"medium", "high"}),
    (ROUTER, False, {"medium", "high"})])
def test_an_access_point_of_yesterday_is_no_impostor(scan, engine, lan, on, severities, seen):
    """The box was connected to it before, in this network. In another one that says nothing."""
    engine(ok=False, why="Not running.")

    def prepare(ctx):
        _behind_the_router(ctx)
        _remember(ctx, lan=lan)
        if seen:
            seen_by_wifi_scan(ctx, OTHER_AP, "LabNet", 1)
    ctx = scan(*twins(OWN_AP, OTHER_AP), prepare=prepare, radio_enabled=on)
    assert {f.severity for f in detections(ctx)} == severities
    if severities == {"info"}:
        assert "are yours" in detections(ctx)[0].detail and chains(ctx) == {}
        assert {r["verdict"] for r in rf(ctx)["detections"]} == {"own"}


def test_a_place_whose_router_is_not_known_proves_nothing(scan, engine):
    engine(ok=False)
    ctx = scan(*twins(OWN_AP, OTHER_AP), prepare=_remember)
    assert "high" in {f.severity for f in detections(ctx)}


def test_the_owner_has_the_last_word(scan, engine):
    engine(ok=False)
    ctx = scan(*twins(OWN_AP, OTHER_AP),
               prepare=lambda ctx: settings.is_mine(ctx.config, OTHER_AP, True))
    assert {f.severity for f in detections(ctx)} == {"info"}


def test_not_mine_is_not_mine_although_a_scanned_host_has_it(scan, engine):
    engine(ok=False)

    def prepare(ctx):
        ctx.store.add_asset("192.0.2.66", mac=OTHER_AP, alive=True)
        seen_by_wifi_scan(ctx, OTHER_AP, "LabNet", 6)
        settings.is_mine(ctx.config, OTHER_AP, False)
    ctx = scan(*twins(OWN_AP, OTHER_AP), prepare=prepare)
    f = next(f for f in detections(ctx) if f.target == OTHER_AP)
    assert f.severity == "high" and "an access point of host" not in f.detail


def test_a_damaged_memory_costs_nothing(scan, engine, monkeypatch):
    engine(ok=False)
    monkeypatch.setattr(mod.radio_known, "home", lambda *a, **k: 1 / 0)
    assert len(detections(scan(*twins(OWN_AP, OTHER_AP)))) == 2


def test_a_second_access_point_that_was_seen_through_is_not_lowered(scan, engine):
    """It is known to this run as an own one, but the board heard that it wants no password."""
    second = case("second_open", source=OTHER_AP)
    engine(cases=[second])
    ctx = scan(*twins(OWN_AP, OTHER_AP), prepare=lambda ctx: (
        _behind_the_router(ctx), _remember(ctx)))
    f = next(f for f in detections(ctx) if OTHER_AP in f.evidence)
    assert f.severity == "high" and second["words"] in f.detail
    assert "that is normal" not in f.detail and "so this is normal" not in f.detail
    copied = case("copied", source=OWN_AP)
    engine(cases=[copied])
    f = detections(scan(*twins(OWN_AP)))[-1]
    assert f.severity == "high" and copied["words"] in f.detail
    assert f"own_access_point={OWN_AP}" in f.evidence
    assert {r["verdict"] for r in rf(ctx)["detections"]} == {"own", "attack"}


# --------------------------------------------------------------------------- #
# what the scan writes down
# --------------------------------------------------------------------------- #
def test_the_record_of_an_ordinary_scan(scan, engine):
    engine(rows=[row(alarms=99)])
    lamp, stranger = det(mac=sim.LAMP), det(mac=sim.STRANGER)
    foreign = det(type="evil_twin", ssid="Next door", mac=sim.NEIGHBOUR)
    ctx = scan(*[KICK] * 30, NAMELESS, lamp, lamp, stranger, foreign, *twins(OWN_AP),
               prepare=lambda ctx: ctx.store.add_asset("192.0.2.30", mac=sim.LAMP, alive=True))
    data = kept(ctx)
    assert (data["state"], data["level"], data["why"]) == ("ok", "good", "")
    assert data["headline"] == "Your router sent them: normal"
    assert data["alarms"] == 31 and data["others"] == {"devices": 2, "networks": 2}
    assert [(r["source"], r["name"], r["alarms"], r["checks"], r["by"]) for r in data["rows"]] \
        == [(OWN_AP, "LabNet", 30, 41, "board"), ("", "", 1, 0, "board")]
    assert (data["channel"], data["own_channel"], data["addition"]) == (6, 6, True)
    assert 0 < data["heard_s"] <= data["until"] - data["since"] + 1
    text = json.dumps(data)
    assert sim.STRANGER not in text and sim.NEIGHBOUR not in text and sim.LAMP not in text


def test_today_s_firmware_never_proves_anything(scan, engine):
    engine(rows=[row("unclear", checks=0, covered=0)], addition=False)
    data = kept(scan(*[KICK] * 30))
    assert (data["level"], data["headline"]) == ("note", "Probably your router, not proven")
    assert data["why"] == proof_words.NEEDS_ADDITION


FORGED = {"verdict": "forged", "frames": 40, "compared": 32, "fitting": 22, "odd": 10,
          "broadcast": 10, "weaker": -17, "signs": ["numbers", "strength", "everybody"],
          "one_row": True, "strength_gap": 17, "receivers": {sim.PHONE: 3}, "reasons": {7: 3}}


@pytest.mark.parametrize("told", [False, True])
def test_a_forger_that_kismet_recorded_becomes_a_case(scan, engine, clock, told):  # noqa: F811
    """Also when the board with today's firmware knows nothing of it; but it is told once."""
    at = clock.wall - 40
    engine(addition=told, cases=[case("attack_over", source=OWN_AP)] if told else [])
    ctx = scan(*[KICK] * 30, scratch={"wifi.deauth": {
        OWN_AP: {**FORGED, "first": at, "last": at + 30.5, "odd_first": at + 2,
                 "odd_last": at + 12}, sim.STRANGER: {**FORGED, "first": at, "last": at}}})
    data = kept(ctx)
    (c,) = data["cases"]
    assert (c["kind"], c["verdict"], c["level"], c["source"]) == (
        "disconnect", "attack", "bad", OWN_AP)
    assert (data["headline"], data["level"]) == ("Probably an attack on your Wi-Fi", "bad")
    if not told:
        assert (c["first"], c["last"]) == (int(at + 2), int(at + 12)) and c["count"] == 30
        assert [s["short"] for s in c["signs"]] == ["Numbers: 22 of 32", "17 dB louder",
                                                    "Sent to all at once"]
    assert list(data["kismet"]) == [OWN_AP]                    # nobody else's address is kept
    assert "receivers" not in data["kismet"][OWN_AP] and sim.PHONE not in json.dumps(data)


@pytest.mark.parametrize("macs, cases, headline", [
    ((OWN_AP, OTHER_AP), [("second", "warn", OTHER_AP)], "Second Wi-Fi with your name"),
    ((OWN_AP,), [("second", "warn", "")], "Second Wi-Fi with your name"),
    ([f"00:00:5E:00:53:{n:02X}" for n in range(0x60, 0x65)], [("second", "note", "")],
     "Your Wi-Fi name is used by many")])
def test_without_the_dashboard_the_scan_puts_its_alarms_together_itself(scan, engine, macs, cases,
                                                                        headline):
    """It must not say "no alarm" beside a finding about an unknown access point."""
    engine(ok=False, why="Not running.")
    data = kept(scan(*twins(*macs)))
    assert [(c["kind"], c["level"], c["source"]) for c in data["cases"]] == cases
    assert data["headline"] == headline and data["cases"][0]["name"] == "LabNet"
    assert shown(data)[0]["rows"]


def test_the_cases_of_the_running_feature_are_not_made_twice(scan, engine):
    engine(cases=[case("second", source=OTHER_AP)])
    data = kept(scan(*twins(OWN_AP, OTHER_AP), det(type="beacon_flood", mac="")))
    assert [c["source"] for c in data["cases"]] == [OTHER_AP]


def test_the_own_pair_is_counted_apart(scan, engine):
    engine(ok=False, why="Not running.")
    ctx = scan(*twins(OWN_AP, OTHER_AP) * 5, det(type="beacon_flood", mac=""),
               prepare=lambda ctx: settings.is_mine(ctx.config, OTHER_AP, True))
    data = kept(ctx)
    assert (data["alarms"], data["twins"], data["others"]["networks"]) == (0, 10, 0)
    assert [c["kind"] for c in data["cases"]] == ["names"]


def test_the_record_stays_small(scan, engine):
    many = [f"00:00:5E:00:53:{n:02X}" for n in range(0x70, 0x90)]
    engine(rows=[row("attack", source=m) for m in many],
           cases=[case("long_names", id=n) for n in range(20)])
    ctx = scan(*[det(mac=m) for m in many], prepare=lambda ctx: [
        settings.is_mine(ctx.config, m, True) for m in many],
        scratch={"wifi.deauth": {m: {**FORGED, "first": 1.8e9, "last": 1.8e9} for m in many}})
    data = kept(ctx)
    assert len(json.dumps(data)) < 8192, len(json.dumps(data))
    assert {r["verdict"] for r in data["rows"]} == {"attack"}
    assert data["more"] == 2 * verdicts.CASES_MAX - len(data["cases"])      # both ears' cases
    assert f"{data['more']} more cases not listed here." in shown(data)[0]["notes"]


def test_the_live_feature_takes_the_verdict_from_the_record(tmp_path, scan, engine,
                                                            clock):  # noqa: F811
    """From Kismet's frames to the row "Your router" of all screens, through a saved run."""
    from core.radio.part_proof import ProofPart
    engine(ok=False)
    clock.wall = START - 600
    at = clock.wall + 1
    ctx = scan(*[KICK] * 30, scratch={"wifi.deauth": {sim.ROUTER: {
        **FORGED, "verdict": "own", "odd": 0, "fitting": 32, "signs": [], "weaker": 1,
        "first": at, "last": at + 9}}}, prepare=lambda ctx: settings.is_mine(
            ctx.config, sim.ROUTER, True))
    run = ctx.store.run
    run.finished_at = mod.esp_link.iso_utc(clock.wall)
    Store(run, ctx.config.results_dir / f"{run.run_id}.json").save()
    assert record.newest(ctx.config, "proof")[0] == run.run_id
    settings.path(ctx.config).unlink()

    lab = Lab(tmp_path, ProofPart, config=Config(root=tmp_path))
    lab.known = replace(lab.known, newest={"id": run.run_id, "at": at, "end": at + 60})
    lab.air.router_kicks()
    lab.run(90)
    router = lab.view("proof")["router"]
    assert router["verdict"] == "unclear" and router["when"].startswith("a scan checked it at")


def test_a_silent_board_leaves_no_record(tmp_path, serial):  # noqa: F811
    ctx = make_ctx(tmp_path)
    serial([])
    EspSensor().run(ctx)
    assert ctx.store.annotation("radio") is None


def test_the_board_heard_another_channel(scan, engine, monkeypatch):
    engine()
    monkeypatch.setattr(mod, "_wifi_links", lambda: [{**LAB_AP, "mhz": 2462}])
    data = kept(scan())
    assert (data["headline"], data["level"]) == ("Your Wi-Fi was not heard", "note")
    assert (data["channel"], data["own_channel"]) == (6, 11)


# --------------------------------------------------------------------------- #
# the real feature is asked
# --------------------------------------------------------------------------- #
@pytest.fixture
def lab(tmp_path, monkeypatch):
    from core.radio.part_proof import ProofPart
    lab = Lab(tmp_path, ProofPart, addition=True)
    monkeypatch.setattr(verdicts.client, "ask", lambda config, key, verb, args, by="", timeout=0:
                        lab.ask(key, verb, **args))
    return lab


def test_what_the_running_feature_tells_a_scan(lab):
    lab.air.router_kicks()
    lab.run(120)
    begun = lab.time
    calm = verdicts.during(lab.config, begun - 100, begun)
    assert (calm.why, calm.addition, calm.cases) == ("", True, ())
    assert calm.row(sim.ROUTER).verdict == "own" and calm.row(sim.ROUTER).checks
    lab.air.scene("attack")
    lab.run(30)
    window = verdicts.during(lab.config, begun, lab.time)
    (told,) = window.rows
    assert told.verdict == "attack" and "do not continue its count" in told.words
    assert window.attack("disconnect", sim.ROUTER)["name"] == sim.OWN_NAME
    assert window.attack("disconnect", sim.LAMP) is None and window.attack("disconnect", "") is None


def test_no_engine_says_why(tmp_path):
    window = verdicts.during(Config(root=tmp_path), 1.0, 2.0)
    assert window == verdicts.Window(why=verdicts.client.NOT_RUNNING)


@pytest.mark.parametrize("data", [
    {}, {"rows": None, "cases": "no", "others": [1], "since": "x", "heard_s": float("nan")},
    {"rows": [None, 3, {}, {"source": "me"}, {"source": 5, "verdict": []},
              {"source": OWN_AP, "verdict": "own", "checks": -4, "alarms": 1e300}],
     "cases": [None, [], {}, {"kind": "disconnect"},
               {"kind": 1, "verdict": 2, "title": 3, "words": 4},
               {"kind": "second", "verdict": "attack", "title": "x" * 9000, "words": "\x1b" * 9000,
                "signs": [None, {}, {"short": 5}] * 50, "facts": [1, ["Network", {}]],
                "first": "late", "level": "awful", "source": "nobody"}] * 40,
     "others": {"devices": -1, "networks": "many"}, "addition": "yes"}])
def test_an_old_an_empty_and_an_absurd_answer(scan, engine, data, monkeypatch):
    monkeypatch.setattr(verdicts.client, "ask", lambda *a, **k: Answer(True, "", data))
    window = verdicts.during(None, 5.0, 9.0)
    assert window.since == 5.0 and window.heard_s == 0 and window.addition is False
    assert all(r.verdict == "unclear" for r in window.rows)
    assert len(window.cases) <= verdicts.CASES_MAX
    assert all(len(c["title"]) <= 60 and c["level"] == "note" for c in window.cases)
    ctx = scan(*[KICK] * 9)
    assert detections(ctx)[0].severity == "medium" and len(json.dumps(kept(ctx))) < 8192


def test_the_two_languages(monkeypatch):
    assert [verdicts.tag(v) for v in ("own", "attack", "gone", "unclear", "")] == [
        "deauth:own", "deauth:forged", "deauth:unclear", "deauth:unclear", "deauth:unclear"]
    assert [verdicts.of_frames(v) for v in ("own", "forged", "unclear", None, [])] == [
        "own", "attack", "unclear", "unclear", "unclear"]


# --------------------------------------------------------------------------- #
# the end of a raw line on the ESP page
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("view, kind, mac, ssid, says", [
    ("quiet", "deauth_flood_src", sim.ROUTER, "", ("your router, normal", "none")),
    ("basic", "deauth_flood_src", sim.ROUTER, "", ("your router, not proven", "none")),
    ("attack_now", "deauth_flood_src", sim.ROUTER, "", ("attack, see Radio", "bad")),
    ("attack_now", "deauth_flood_aggregate", "", "", ("attack, see Radio", "bad")),
    ("attack_over", "deauth_flood_src", sim.ROUTER, "", ("your router, normal", "none")),
    ("quiet", "deauth_flood_aggregate", "", "", ("names nobody", "none")),
    ("quiet", "deauth_flood_src", sim.LAMP, "", ("not your router", "none")),
    ("quiet", "evil_twin", sim.ROUTER, sim.OWN_NAME, ("your router, normal", "none")),
    ("quiet", "evil_twin", sim.NEIGHBOUR, sim.NEIGHBOUR_NAME, ("not your network", "none")),
    ("quiet", "evil_twin", sim.TWIN, sim.OWN_NAME, ("", "")),
    ("second", "evil_twin", sim.TWIN, sim.OWN_NAME, ("unknown, uses your name", "warn")),
    ("second", "evil_twin", sim.ROUTER, sim.OWN_NAME, ("unknown, uses your name", "warn")),
    ("second", "evil_twin", sim.NEIGHBOUR, sim.NEIGHBOUR_NAME, ("not your network", "none")),
    ("second_open", "evil_twin", sim.TWIN, sim.OWN_NAME, ("attack, see Radio", "bad")),
    ("quiet", "beacon_flood", "", "", ("", "")), ("quiet", None, None, None, ("", "")),
    ("fault", "deauth_flood_src", sim.ROUTER, "", ("", ""))])
def test_what_a_raw_alarm_means(view, kind, mac, ssid, says):
    frame = {"t": "detection", "type": kind, "mac": mac, "ssid": ssid}
    assert verdicts.of(VIEWS[view], frame, home()) == says


def test_without_the_own_network_only_the_view_speaks():
    kick = {"type": "deauth_flood_src", "mac": sim.ROUTER}
    assert verdicts.of(VIEWS["quiet"], kick) == ("your router, normal", "none")
    assert verdicts.of(VIEWS["quiet"], {**kick, "mac": sim.LAMP}) == ("", "")
    for view in ({}, None, {"incidents": 5}, {"incidents": [None], "router": 7}):
        assert verdicts.of(view, kick) == ("", "")
    assert verdicts.of(VIEWS["quiet"], None) == ("", "")


# --------------------------------------------------------------------------- #
# the report
# --------------------------------------------------------------------------- #
def record_of(view="", rows=(), **more):
    found = VIEWS[view]["incidents"] if view else []
    return {"state": "ok", "why": "", "headline": "x", "level": "note", "since": NOW - 840,
            "until": NOW, "heard_s": 840, "channel": 6, "own_channel": 6, "addition": True,
            "recorded": None, "rows": list(rows), "cases": [mod._short_case(c) for c in
                                                            verdicts.cases(found)],
            "others": {"devices": 0, "networks": 0}, "kismet": {}, **more}


def shown(data):
    """(the block, HTML, Markdown) of the real report."""
    run = {"run_id": "2027-01-15_08-00_test_000001", "workflow": "wireless_survey",
           "started_at": "2027-01-15T08:00:00Z", "finished_at": "2027-01-15T08:14:00Z",
           "target": "", "findings": [], "assets": [], "stats": {"radio": {"proof": data}}}
    (s,) = sections(run)
    context = report_engine.build_context(run)
    html, text = report_engine.render_html(context), report_engine.render_markdown(context)
    assert "Wi-Fi alarms</h3>" in html and "Wi-Fi alarms" in text
    return s, html, text


ALARMS = row("own", alarms=1240, by="board")
UNSURE = row("unclear", checks=0, stretches=2, covered=0, alarms=1240, by="")


@pytest.mark.parametrize("data, lead", [
    (record_of("attack_over"), r"Probably somebody nearby threw devices off your Wi-Fi (at|on) .+ "
     r"for 4 minutes, in the name of your router\. 10 of 32 recorded messages do not fit it\. Who "
     r"or where it was, the box cannot say\."),
    (record_of("second"), r"An access point that is not known as yours uses the name of your "
     r"Wi-Fi\. If you did not set it up, look who did\."),
    (record_of("second_open"), r"An unknown access point uses the name of your Wi-Fi and wants "
     r"no password\. Look who set it up\."),
    (record_of("gone_over"), r"Your router was away and is back\. Its clock began anew.+ That was "
     r"at \d\d:\d\d, for 18 minutes\."),
    (record_of("gone"), r"Your router was not heard any more from \d\d:\d\d on\. .+"),
    (record_of("odd"), r"10 of 32 messages in the name of your router do not fit it\. .+ not "
     r"proven\."),
    (record_of(rows=[ALARMS]), r"The board raised 1,240 alarms during this scan\. The recorded "
     r"messages show that your own router sent them\. That is normal\."),
    (record_of(rows=[UNSURE]), r"The board raised 1,240 alarms in the name of your own router\. It "
     r"sends such messages itself, so this is probably normal, but it is not proven\."),
    (record_of(rows=[ALARMS, UNSURE]), r"The board raised 2,480 alarms in the name of your own "
     r"access points\. They send .+ not proven\."),
    (record_of(rows=[row("unclear", source="", alarms=1)]), r"The board raised 1 alarm without the "
     r"name of a sender\. It only counts such messages, so nobody can say who sent them\."),
    (record_of("names"), r"Many new Wi-Fi names at once, probably invented\."),
    (record_of("names", rows=[ALARMS]), r"The board raised 1,240 alarms .+ That is normal\."),
    (record_of(), r"No alarm in the name of your router was raised while this scan ran\. The board listened "
     r"for 14 minutes, on channel 6 only\."),
    (record_of(channel=None, heard_s=7500), r".+ listened for 2 hours 5 minutes\."),
    (record_of(own_channel=11), r"Nothing can be said about attacks: your Wi-Fi is on channel 11, "
     r"and the board listened only on channel 6\."),
    (record_of(heard_s=None), r"Nothing can be said about attacks: the sensor board was not "
     r"heard\."),
    (record_of(heard_s=0), r"Nothing can be said about attacks: .+")])
def test_the_first_sentences_of_the_report(data, lead):
    s, html, text = shown(data)
    assert re.fullmatch(lead, s["lead"]), s["lead"]
    assert s["lead"] in text.replace("\\", "")
    assert bool(s["rows"]) is bool(data["cases"])
    assert not re.search(r"attacker's address|offender|deauth|BSSID|evil twin",
                         json.dumps([s["lead"], s["facts"], s["rows"], s["notes"]]), re.I)


def test_facts_and_table():
    s, html, text = shown(record_of("several", rows=[{**ALARMS, "covered": 4}], level="bad",
                                    others={"devices": 28, "networks": 0}))
    assert s["level"] == "bad" and "gap warn" in html
    assert dict(s["facts"]) == {"Listened": "14 minutes, on channel 6", "Alarms": "1,240",
                                "Checked": "41 times, by the board",
                                "In the name of your devices": "28"}
    attack, second = (next(r for r in s["rows"] if r[1].startswith(t)) for t in (
        "Probably an attack", "Second"))
    assert attack[2] == sim.OWN_NAME and attack[4].startswith("no: numbers: 22 of 32; ")
    assert sim.TWIN in second[1] and "unknown address" in second[4]
    assert "In 3 of 7 ten-minute stretches with alarms the board checked none." in s["notes"]
    assert all(n in s["notes"] for n in block.NOTES)


def test_several_attacks_are_told_as_several():
    three = [case("attack_over", first=NOW - n * 1000, last=NOW - n * 1000 + 60) for n in (3, 1, 2)]
    lead = shown(record_of(cases=[mod._short_case(c) for c in verdicts.cases(three)]))[0]["lead"]
    assert re.search(r"Wi-Fi 3 times, the last time (at|on) .+ for 1 minute, in the name", lead)
    assert proof_words.stamp(NOW - 1000, NOW) in lead


def test_two_own_access_points_with_one_name_are_said_to_be_normal():
    s, _, _ = shown(record_of(twins=2970))
    assert s["lead"] == ("The only alarms about your Wi-Fi came because two access points of yours "
                         "share one name. That is normal. The board listened for 14 minutes, on "
                         "channel 6 only.")
    assert dict(s["facts"])["Two of yours share a name"] == "2,970 alarms"


def test_what_only_kismet_has_seen_is_called_a_part():
    kismet = {**ALARMS, "checks": 0, "by": "Kismet"}
    s, _, _ = shown(record_of(rows=[kismet], recorded={"from": NOW - 800, "to": NOW - 709},
                              kismet={OWN_AP: {"verdict": "own"}}, addition=False,
                              why=proof_words.NEEDS_ADDITION))
    assert dict(s["facts"])["Checked"] == "Kismet's recording, 91 s"
    assert "Kismet recorded only a part of the scan, 91 s. Alarms outside of it were not " \
        "checked." in s["notes"] and s["notes"][-1] == block.WITH_ADDITION
    assert dict(shown(record_of(rows=[UNSURE]))[0]["facts"])["Checked"] == "never"
    assert shown(record_of(why="The dashboard is not running."))[0]["notes"][-1] == \
        "The dashboard is not running."


def test_a_network_name_is_never_a_piece_of_the_page():
    evil = case("attack_over", name=EVIL, title=EVIL, words=EVIL)
    s, html, text = shown(record_of(cases=[mod._short_case(c) for c in verdicts.cases([evil])]))
    assert "<img src=x" not in html and "&lt;img src=x" in html and "<img src=x" not in text


@pytest.mark.parametrize("data", [
    {"state": "ok"}, {"rows": 5, "cases": 5, "others": 5, "kismet": 5, "recorded": 5},
    {"rows": [None, {}, {"alarms": 3}], "until": "x", "heard_s": "long", "channel": {}}])
def test_a_damaged_record_costs_only_words(data):
    assert shown(data)[0]["lead"]


def test_a_run_without_the_record_has_no_block():
    assert sections({"stats": {"radio": {}}}) == [] and sections({"stats": {}}) == []


def test_a_hostile_name_cannot_pass_for_an_address(scan, engine):
    """The rules read the address from the first "mac=" of the evidence."""
    engine(rows=[row("attack", words=EVIL)])
    kick = {**KICK, "ssid": EVIL, "evidence": EVIL}
    (f,) = detections(scan(*[kick] * 9))
    assert re.search(r"mac=([0-9A-Fa-f:]{17})", f.evidence)[1] == OWN_AP
    assert f.evidence.count("mac=") == 1


# --- the stick for 5 GHz ------------------------------------------------------------------------
def told(**data) -> dict:
    return block.view({"heard_s": 600, "channel": 6, "own_channel": 6, "level": "good",
                       "until": NOW, **data}, {})


def test_a_report_without_the_stick_says_what_it_always_said():
    v = told()
    assert "On 5 GHz" not in [k for k, value in v["facts"] if value]
    assert block.NOTES[1] in v["notes"] and v["lead"].endswith(
        "The board listened for 10 minutes, on channel 6 only.")


def test_how_long_the_stick_listened_and_what_it_found():
    v = told(far={"heard_s": 540, "channel": 36, "learning": False},
              cases=[case("attack_now", band="5")])
    assert dict(v["facts"])["On 5 GHz"] == "9 minutes, on channel 36"
    assert v["rows"][0][1].endswith(", on 5 GHz") and block.BOTH_EARS in v["notes"]
    v = told(far={"heard_s": 540, "channel": 36, "learning": True})
    assert "It still learns" in dict(v["facts"])["On 5 GHz"]
    assert dict(told(far={"heard_s": 0})["facts"])["On 5 GHz"] == "not listened"


def test_a_box_with_the_stick_alone_does_not_speak_of_the_board():
    v = told(channel=None, own_channel=None, far={"heard_s": 600, "channel": 36, "alone": True})
    assert v["lead"].endswith("The stick for 5 GHz listened for 10 minutes, on channel 36 only.")
    assert dict(v["facts"])["Listened"] == "10 minutes, on channel 36"


def test_the_answer_of_the_engine_is_read_without_trust():
    for odd in (None, 5, [], "x"):
        assert verdicts.far(odd) is None
    assert verdicts.far({"heard_s": "x", "channel": 37, "learning": 1}) == {
        "heard_s": 0.0, "channel": None, "learning": False, "alone": False}
