"""blue.kismet_monitor (S3): capability detection, wlan0/uplink refusal, claim +
release + managed-restore on success AND error, busy adapter, parse-only emit,
and corroboration of an ESP deauth via the existing esp_wifi chain. No radio."""
from __future__ import annotations

import logging
import shutil
from pathlib import Path
from types import SimpleNamespace

from core import registry
from core.config import Config
from core.correlate import evaluate, load_rules
from core.kb import Fact, KnowledgeBase, RunKB
from core.kismetdb import KismetResult
from core.schema import RunResult
from core.sensor import EngineRun
from core.state import get_interface_registry
from core.store import Store
from plugins.blue import kismet_monitor as km
from plugins.blue.kismet_monitor import KismetMonitor
from tests.core.iw_world import CHIP, NANO, STICK_24, World
from tests.red.test_wifi_scan import only

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "kismet" / "sample.kismet"
REPO = Path(__file__).resolve().parents[2]


def _ctx(tmp_path, cfg, run_id="r1"):
    run = RunResult(run_id=run_id, workflow="kismet_monitor", target="", started_at="t")
    store = Store(run, tmp_path / f"{run_id}.json")
    kbobj = KnowledgeBase(tmp_path / "kb.sqlite")
    ctx = SimpleNamespace(target="", workflow="kismet_monitor", config=cfg, store=store,
                          kb=RunKB(kbobj, run_id), trigger=None,
                          log=logging.getLogger("t.km"))
    return ctx, store, kbobj


def test_registered_manifest():
    mods = registry.discover()
    assert "blue.kismet_monitor" in mods
    m = mods["blue.kismet_monitor"].manifest
    assert m.category == "blue" and m.offensive is False
    assert "wifi_monitor" in m.requires_hw


def test_is_available_parse_only(tmp_path):
    cfg = Config(root=tmp_path); cfg.kismet_db = str(FIX)
    ctx, _, _ = _ctx(tmp_path, cfg)
    assert KismetMonitor().is_available(ctx)[0] is True


def test_is_available_skip_no_binary(tmp_path, monkeypatch):
    monkeypatch.setattr(km, "which", lambda _p: None)
    ctx, _, _ = _ctx(tmp_path, Config(root=tmp_path))
    ok, reason = KismetMonitor().is_available(ctx)
    assert ok is False and "kismet" in reason.lower()


def test_is_available_skip_no_adapter(tmp_path, monkeypatch):
    monkeypatch.setattr(km, "which", lambda _p: "/usr/bin/kismet")
    ctx, _, _ = _ctx(tmp_path, Config(root=tmp_path))
    ok, reason = KismetMonitor().is_available(ctx)
    assert ok is False and "adapter" in reason.lower()


def test_wlan0_uplink_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(km, "which", lambda _p: "/usr/bin/kismet")
    monkeypatch.setattr(km.listening, "order", only("wlan0"))
    # wlan0 carries the default route -> interface_safety_check refuses it
    monkeypatch.setattr("core.state.default_route_iface", lambda: "wlan0")
    monkeypatch.setattr("core.state.ssh_iface", lambda: "")
    ctx, store, _ = _ctx(tmp_path, Config(root=tmp_path))
    ok, reason = KismetMonitor().is_available(ctx)
    assert ok is False and "self-lockout" in reason.lower()
    monkeypatch.setattr("core.state.default_route_iface", lambda: "eth0")
    assert KismetMonitor().is_available(ctx) == (True, "")


def test_parse_only_run_emits(tmp_path):
    cfg = Config(root=tmp_path); cfg.kismet_db = str(FIX)
    ctx, store, kbobj = _ctx(tmp_path, cfg)
    KismetMonitor().run(ctx)
    aps = [a for a in store.assets() if a.kind == "wifi_ap"]
    assert any(a.ip == "AA:BB:CC:DD:EE:FF" and a.ssid == "CorpWiFi" for a in aps)
    assert any(f.type == "wireless_alert" and f.severity == "medium"
               for f in store.findings())
    wifi_facts = kbobj.get_facts("r1", "wifi_ap")
    assert any(f.attributes.get("bssid") == "AA:BB:CC:DD:EE:FF" for f in wifi_facts)


def test_clients_are_listed_as_clients(tmp_path):
    ctx, store, _ = _ctx(tmp_path, Config(root=tmp_path))
    ap, known = "02:00:00:00:00:01", "02:00:00:00:00:02"
    store.add_asset(known, kind="wifi_ap")                  # another scanner saw it beacon
    mac = "02:00:00:00:00:0"
    KismetMonitor()._emit(ctx, KismetResult(
        wifi_aps=[{"bssid": ap, "ssid": "LabNet", "encryption": "WPA2-PSK"}],
        clients=[{"mac": mac + "7", "type": "Wi-Fi Client", "bssid": ap},
                 {"mac": mac + "8", "type": "Wi-Fi Device", "bssid": "02:00:00:00:00:99"},
                 {"mac": mac + "9", "type": "Wi-Fi Bridged", "bssid": ap},
                 {"mac": known, "type": "Wi-Fi Device", "bssid": ""}]))
    kinds = {a.ip: a.kind for a in store.assets()}
    # The bridged (wired) machine is no Wi-Fi client, and a known AP stays one.
    assert kinds == {ap: "wifi_ap", known: "wifi_ap", mac + "7": "wifi_client",
                     mac + "8": "wifi_client"}
    extra = {a.ip: a.extra for a in store.assets()}
    assert extra[mac + "7"]["bssid"] == ap and "bssid" not in extra[mac + "8"]


def test_own_radios_and_guessed_channels(tmp_path, monkeypatch):
    monkeypatch.setattr("plugins.blue.kismet_monitor._own_macs", lambda: {"02:00:00:00:00:0A"})
    ctx, store, _ = _ctx(tmp_path, Config(root=tmp_path))
    ap, m = "02:00:00:00:00:01", "02:00:00:00:00:0"
    KismetMonitor()._emit(ctx, KismetResult(
        wifi_aps=[{"bssid": ap, "ssid": "LabNet", "channel": 6}],
        clients=[{"mac": m + "a", "type": "Wi-Fi Client", "bssid": ap},     # this appliance
                 {"mac": m + "7", "type": "Wi-Fi Client", "bssid": ap, "channel": "4"},
                 {"mac": m + "8", "type": "Wi-Fi Client", "bssid": "", "channel": "4"}]))
    assert {a.ip: a.channel for a in store.assets()} == {ap: "6", m + "7": "6", m + "8": "4"}


def test_a_scanned_host_on_wifi_is_that_host(tmp_path):
    """Listed once: the host gets a note on its Wi-Fi connection, no second record."""
    ctx, store, _ = _ctx(tmp_path, Config(root=tmp_path))
    ap, m = "02:00:00:00:00:01", "02:00:00:00:00:0"
    store.add_asset("10.0.0.1", mac=ap.lower(), alive=True)
    store.add_asset("10.0.0.7", mac=m + "7", alive=True, extra={"identity": {"names": []}})
    store.add_asset("10.0.0.8", mac=m + "8", alive=True)       # wired, heard through the AP
    store.add_asset("10.0.0.20", mac=m + "9", alive=True)      # a repeater answers for two
    store.add_asset("10.0.0.21", mac=m + "9", alive=True)
    KismetMonitor()._emit(ctx, KismetResult(
        wifi_aps=[{"bssid": ap, "ssid": "LabNet", "channel": 6, "signal": "-40"}],
        clients=[{"mac": m + "7", "type": "Wi-Fi Client", "bssid": ap, "signal": "-51"},
                 {"mac": m + "8", "type": "Wi-Fi Bridged", "bssid": ap},
                 {"mac": m + "9", "type": "Wi-Fi Client", "bssid": ap}]))
    by_ip = {a.ip: a for a in store.assets()}
    assert by_ip["10.0.0.7"].extra["wifi"] == {
        "role": "client", "ap": ap, "ssid": "LabNet", "channel": "6", "signal": "-51",
        "seen_by": "kismet"}
    assert "identity" in by_ip["10.0.0.7"].extra
    assert by_ip["10.0.0.1"].extra["wifi"]["role"] == "access point"
    assert not any("wifi" in (by_ip[ip].extra or {}) for ip in ("10.0.0.8", "10.0.0.20"))
    assert [a.ip for a in store.assets() if a.kind == "wifi_client"] == [m + "9"]


def _live_cfg(tmp_path):
    cfg = Config(root=tmp_path)
    cfg.kismet_duration_seconds = 1
    return cfg


def _mock_live(monkeypatch, *, run_cmd_calls):
    monkeypatch.setattr(km, "which", lambda _p: "/usr/bin/kismet")
    monkeypatch.setattr(km.listening, "order", only("wlan1mon"))
    monkeypatch.setattr(km, "interface_safety_check",
                        lambda iface, **_more: (True, ""))

    def fake_run_cmd(args, timeout=10):
        run_cmd_calls.append(args)
        return (0, "")
    monkeypatch.setattr(km, "_run_cmd", fake_run_cmd)


def test_live_run_claims_then_releases_and_restores(tmp_path, monkeypatch):
    calls = []
    _mock_live(monkeypatch, run_cmd_calls=calls)
    monkeypatch.setattr(km, "_run_kismet",
                        lambda args, logdir, **kw: shutil.copy(
                            FIX, Path(logdir) / "out.kismet") and None)
    cfg = _live_cfg(tmp_path)
    ctx, store, _ = _ctx(tmp_path, cfg)
    KismetMonitor().run(ctx)

    assert any(a.ip == "AA:BB:CC:DD:EE:FF" for a in store.assets())
    reg = get_interface_registry(cfg)
    assert reg.busy_reason("wlan1mon", "other") == ""     # released
    # managed mode restored (an `iw ... set type managed` call was issued)
    assert any("managed" in " ".join(c) for c in calls)


def test_live_run_restores_on_error(tmp_path, monkeypatch):
    calls = []
    _mock_live(monkeypatch, run_cmd_calls=calls)

    def boom(args, logdir, *, duration, should_stop=None):
        raise RuntimeError("kismet crashed")
    monkeypatch.setattr(km, "_run_kismet", boom)
    cfg = _live_cfg(tmp_path)
    ctx, store, _ = _ctx(tmp_path, cfg)
    KismetMonitor().run(ctx)

    assert any(f.type == "module_error" for f in store.findings())
    reg = get_interface_registry(cfg)
    assert reg.busy_reason("wlan1mon", "other") == ""     # released even on error
    assert any("managed" in " ".join(c) for c in calls)   # restored even on error


def test_kismet_failure_is_reported(tmp_path, monkeypatch):
    _mock_live(monkeypatch, run_cmd_calls=[])
    crash = EngineRun(returncode=1, ended_early=True, output="FATAL: no data sources")
    monkeypatch.setattr(km, "_run_kismet", lambda args, logdir, **kw: crash)
    ctx, store, _ = _ctx(tmp_path, _live_cfg(tmp_path))
    KismetMonitor().run(ctx)
    (err,) = [f for f in store.findings() if f.type == "module_error"]
    assert "exit code 1" in err.detail and "no data sources" in err.detail


def test_busy_adapter_no_leaked_claim(tmp_path, monkeypatch):
    _mock_live(monkeypatch, run_cmd_calls=[])
    monkeypatch.setattr(km, "_run_kismet",
                        lambda args, logdir, **kw: shutil.copy(
                            FIX, Path(logdir) / "out.kismet") and None)
    cfg = _live_cfg(tmp_path)
    reg = get_interface_registry(cfg)
    reg.claim("wlan1mon", "someone-else", label="other run")   # a live, different holder
    ctx, store, _ = _ctx(tmp_path, cfg, run_id="r2")
    KismetMonitor().run(ctx)

    assert any(f.type == "skipped" and "busy" in f.detail.lower()
               for f in store.findings())
    # the other holder's claim is intact; ours never took hold
    assert reg.reservations()["wlan1mon"]["run_id"] == "someone-else"


# --- both bands -----------------------------------------------------------------
def _five(tmp_path, monkeypatch, *plugged, networks=(), kismet=None):
    """A live run on an invented box. Returns (what Kismet was started with, the store)."""
    pi, started = World(tmp_path, monkeypatch), []
    pi.plug("wlan0", CHIP, linked=True)
    for i, model in enumerate(plugged, 1):
        pi.plug(f"wlan{i}", model)
    monkeypatch.setattr(km, "which", lambda _p: "/usr/bin/kismet")
    monkeypatch.setattr(km, "_run_cmd", lambda args, timeout=10: (0, ""))
    monkeypatch.setattr("core.state.default_route_iface", lambda: "wlan0")
    monkeypatch.setattr("core.state.ssh_iface", lambda: "")

    def run(args, logdir, *, duration, should_stop=None):
        started.append((args, duration))
        (Path(logdir) / "out.kismet").write_text("")
    monkeypatch.setattr(km, "_run_kismet", run)
    monkeypatch.setattr(km, "parse_kismetdb", lambda *a, **k: KismetResult(
        wifi_aps=[{"bssid": f"02:AA:00:00:00:{int(c):02X}", "ssid": "LabNet", "channel": c}
                  for c in networks], clients=[]))
    ctx, store, _ = _ctx(tmp_path, Config(root=tmp_path))
    assert KismetMonitor().is_available(ctx)[0] is bool(plugged)
    KismetMonitor().run(ctx)
    assert get_interface_registry(ctx.config).reservations() == {}
    return started, store


def _sources(args):
    return [args[i + 1] for i, word in enumerate(args) if word == "-c"]


def test_the_stick_of_today_is_started_as_before(tmp_path, monkeypatch):
    ((args, seconds),), store = _five(tmp_path, monkeypatch, STICK_24, networks=["6"])
    assert _sources(args) == ["wlan1"] and seconds == 90
    assert store.annotation("wifi")["bands"] == {"2.4": "listened", "5": "none"}


def test_two_adapters_one_for_each_band(tmp_path, monkeypatch):
    ((args, seconds),), store = _five(tmp_path, monkeypatch, STICK_24, NANO, networks=[6, "36"])
    low, high = _sources(args)
    assert low == "wlan1" and high.startswith('wlan2:channels="36,40,44,48,52,') and seconds == 90
    said = store.annotation("wifi")
    assert said["bands"] == {"2.4": "listened", "5": "listened"} and 149 in said["channels"]["5"]


def test_one_adapter_takes_turns_and_twice_as_long(tmp_path, monkeypatch):
    ((args, seconds),), store = _five(tmp_path, monkeypatch, NANO, networks=[36])
    (source,) = _sources(args)
    assert source.startswith('wlan1:channels="1,2,3,') and source.endswith(',161,165"')
    assert seconds == 180 and store.annotation("wifi")["bands"]["2.4"] == "listened"


def test_an_adapter_that_heard_nobody_proves_nothing(tmp_path, monkeypatch):
    _started, store = _five(tmp_path, monkeypatch, STICK_24, NANO, networks=[6])
    assert store.annotation("wifi")["bands"] == {"2.4": "listened", "5": "none"}


def test_without_an_adapter_it_says_why(tmp_path, monkeypatch):
    started, store = _five(tmp_path, monkeypatch)
    assert started == [] and store.annotation("wifi") is None
    assert "no second USB Wi-Fi adapter" in store.findings()[0].detail


def test_kismet_corroborates_esp_deauth_chain():
    rules = load_rules(Config(root=REPO))
    findings = [{"finding_id": "f", "module": "blue.esp_sensor", "type": "deauth_flood_src",
                 "target": "AA:BB:CC:DD:EE:FF", "severity": "high",
                 "title": "deauth", "evidence": "12x mac=AA:BB:CC:DD:EE:FF ch=6",
                 "tags": ["wireless", "esp", "deauth:forged"]}]
    facts = [Fact(run_id="r", kind="wifi_ap", key="AA:BB:CC:DD:EE:FF",
                  attributes={"bssid": "AA:BB:CC:DD:EE:FF", "ssid": "CorpWiFi"})]
    chains = [c for c in evaluate(rules, findings, facts)
              if c.rule_id == "esp_wifi_active_attack"]
    assert len(chains) == 1
    assert "CorpWiFi" in chains[0].narrative


def test_forged_messages_on_5_ghz_make_the_chain_a_neighbours_do_not(tmp_path, monkeypatch):
    """The board hears nothing on 5 GHz: there Kismet's word alone has to be enough."""
    ours, theirs = "02:00:00:00:00:05", "02:00:00:00:00:77"
    monkeypatch.setattr(km, "_own_points", lambda cfg: {ours: 36})
    ctx, store, kbobj = _ctx(tmp_path, Config(root=tmp_path))

    def alert(mac):
        return {"type": "wireless_alert", "severity": "high", "target": mac, "title": "DEAUTHFLOOD",
                "evidence": f"header=DEAUTHFLOOD devmac={mac} text",
                "tags": ["wireless", "kismet", "alert", "deauth:forged"]}
    KismetMonitor()._emit(ctx, KismetResult(
        wifi_aps=[{"bssid": ours, "ssid": "Lab-WiFi", "channel": 36},
                  {"bssid": theirs, "ssid": "Neighbour", "channel": 149}],
        findings=[alert(ours), alert(theirs)]))
    found = store.findings()
    assert ["ambient" in f.tags for f in found] == [False, True]
    chains = evaluate(load_rules(Config(root=REPO)), [vars(f) for f in found],
                      kbobj.get_facts("r1", "wifi_ap"))
    assert [(c.rule_id, c.target, c.severity) for c in chains] == [
        ("esp_wifi_active_attack", ours, "critical")]
    assert "Lab-WiFi" in chains[0].narrative
