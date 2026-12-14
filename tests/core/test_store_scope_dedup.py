# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Store scope gate (out-of-scope assets dropped) + exact-duplicate finding
suppression — the fixes for the 'out-of-range IPs' and 'duplicated info' report
complaints."""
from core.schema import RunResult, Severity
from core.store import Store


def _store(tmp_path, scope=None):
    run = RunResult(run_id="t", workflow="w", target="10.10.1.0/24",
                    started_at="2026-01-01T00:00:00Z")
    s = Store(run, tmp_path / "t.json")
    if scope is not None:
        s.set_scope(scope)
    return s


def test_out_of_scope_assets_dropped(tmp_path):
    s = _store(tmp_path, scope=["10.10.1.0/24"])
    s.add_asset(ip="10.10.1.5", open_ports=[80])      # in scope -> kept
    s.add_asset(ip="176.126.241.228", open_ports=[443])  # public -> dropped
    s.add_asset(ip="192.168.2.245")                   # other subnet -> dropped
    s.add_asset(ip="2606:4700:a0::1")                 # IPv6 -> dropped
    s.add_asset(ip="239.255.255.250")                 # multicast -> dropped
    s.add_asset(ip="00:E0:4C:AA:29:96")               # bogus MAC-as-ip -> dropped
    ips = [a.ip for a in s.assets()]
    assert ips == ["10.10.1.5"]


def test_non_host_assets_exempt_from_scope_gate(tmp_path):
    # Wi-Fi APs/clients (BSSID/MAC) and the ESP sensor (esp:<dev>) are not IP hosts;
    # the IP scope gate must NOT drop them (regression: full_audit lost them all).
    s = _store(tmp_path, scope=["10.10.1.0/24"])
    s.add_asset(ip="AA:BB:CC:DD:EE:FF", kind="wifi_ap", vendor="Acme")
    s.add_asset(ip="11:22:33:44:55:66", kind="wifi_client")
    s.add_asset(ip="esp:/dev/ttyACM0", kind="esp_sensor", alive=True)
    s.add_asset(ip="8.8.8.8")                         # out-of-scope IP host -> still dropped
    kept = {(a.ip, a.kind) for a in s.assets()}
    assert kept == {("AA:BB:CC:DD:EE:FF", "wifi_ap"),
                    ("11:22:33:44:55:66", "wifi_client"),
                    ("esp:/dev/ttyACM0", "esp_sensor")}


def test_no_scope_keeps_everything(tmp_path):
    # A wireless/passive run declares no boundary -> nothing is filtered.
    s = _store(tmp_path, scope=[])
    s.add_asset(ip="10.10.1.5")
    s.add_asset(ip="8.8.8.8")
    assert sorted(a.ip for a in s.assets()) == ["10.10.1.5", "8.8.8.8"]


def test_in_scope_merge_still_works(tmp_path):
    s = _store(tmp_path, scope=["10.10.1.0/24"])
    s.add_asset(ip="10.10.1.5", open_ports=[80])
    s.add_asset(ip="10.10.1.5", open_ports=[443], vendor="Acme")
    a = s.assets()[0]
    assert a.open_ports == [80, 443] and a.vendor == "Acme"


def test_duplicate_findings_suppressed(tmp_path):
    s = _store(tmp_path)
    kw = dict(module="blue.device_enrich", type="device_identified",
              severity=Severity.INFO, target="10.10.1.2",
              title="10.10.1.2 — Raspberry Pi Trading", detail="MAC -> Raspberry Pi")
    f1 = s.add_finding(**kw)
    f2 = s.add_finding(**kw)                 # exact duplicate (e.g. fixpoint re-run)
    assert len(s.findings()) == 1
    assert f1 is f2                          # returns the already-recorded finding
    # a genuinely different finding is still recorded
    s.add_finding(**{**kw, "target": "10.10.1.3"})
    assert len(s.findings()) == 2
    # ids stay sequential with no gaps from the suppressed duplicate
    assert [f.finding_id for f in s.findings()] == ["f-0001", "f-0002"]
