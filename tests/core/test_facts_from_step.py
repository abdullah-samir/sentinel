"""facts_from_step — the pure projection of a step's emitted Assets/Findings
into typed KB facts. Verifies correct kinds/attributes, that absent fields are
omitted (never fabricated), and that it reads real schema objects."""
from __future__ import annotations

from core.kb import KnowledgeBase, RunKB, StepOutput, facts_from_step
from core.schema import Asset, Finding


def _by_kind(facts):
    out = {}
    for f in facts:
        out.setdefault(f.kind, []).append(f)
    return out


# --- host + service -------------------------------------------------------
def test_host_asset_maps_to_host_and_service_facts():
    a = Asset(ip="10.0.0.5", alive=True, mac="AA:BB", vendor="Dell",
              hostname="box", os_guess="Linux", os_accuracy=96,
              open_ports=[22, 443],
              ports=[{"port": 22, "proto": "tcp", "service": "ssh", "product": "OpenSSH"},
                     {"port": 443, "proto": "tcp", "service": "https"}])
    facts = facts_from_step(StepOutput(module="red.recon_nmap", assets=[a]))
    by = _by_kind(facts)
    assert len(by["host"]) == 1
    h = by["host"][0]
    assert h.key == "10.0.0.5"
    assert h.attributes["ip"] == "10.0.0.5"
    assert h.attributes["os_guess"] == "Linux" and h.attributes["os_accuracy"] == 96
    assert h.attributes["alive"] is True
    assert h.source_module == "red.recon_nmap"
    # two services, keyed host|port|proto, with service name carried as `name`
    svc = {s.key: s for s in by["service"]}
    assert "10.0.0.5|22|tcp" in svc and svc["10.0.0.5|22|tcp"].attributes["name"] == "ssh"
    assert svc["10.0.0.5|22|tcp"].attributes["product"] == "OpenSSH"
    assert "10.0.0.5|443|tcp" in svc and svc["10.0.0.5|443|tcp"].attributes["name"] == "https"


def test_a_name_from_the_port_number_gives_way_to_what_the_service_says(tmp_path):
    """nmap calls port 8081 "blackice-icecap" because its table says so. Once a check has
    spoken HTTPS with it, the run must know it as a web server."""
    def scan(**port):
        return Asset(ip="10.0.0.5", alive=True, ports=[
            {"port": 8081, "proto": "tcp", "state": "open", **port}])

    kb = RunKB(KnowledgeBase(tmp_path / "kb.sqlite"), "r1")

    def store(module, asset):
        for f in facts_from_step(StepOutput(module=module, assets=[asset])):
            kb.add_fact(f.kind, f.attributes, key=f.key, source_module=f.source_module,
                        confidence=f.confidence)
        return kb.get_facts("service")[0].attributes
    guess = scan(service="blackice-icecap", method="table", conf=3)
    heard = scan(service="http", method="probed", conf=10, tunnel="ssl")
    assert store("red.recon_nmap", guess)["name"] == "blackice-icecap"
    known = store("red.detect", heard)
    assert (known["name"], known["method"], known["tunnel"]) == ("http", "probed", "ssl")
    # and a later look at the port table does not take it back
    assert store("red.recon_nmap", guess)["name"] == "http"


def test_bare_open_ports_become_minimal_services_without_fabricated_proto():
    a = Asset(ip="10.0.0.6", open_ports=[8080], ports=[])
    facts = facts_from_step(StepOutput(module="red.recon_nmap", assets=[a]))
    svc = [f for f in facts if f.kind == "service"]
    assert len(svc) == 1
    s = svc[0]
    assert s.attributes["port"] == 8080 and s.attributes["host"] == "10.0.0.6"
    # proto was unknown -> omitted, NOT fabricated
    assert "proto" not in s.attributes
    assert s.key == "10.0.0.6|8080|"


def test_absent_fields_are_omitted_never_fabricated():
    a = Asset(ip="10.0.0.7")                 # nothing but an address
    facts = facts_from_step(StepOutput(module="m", assets=[a]))
    host = [f for f in facts if f.kind == "host"][0]
    # only ip present; os_guess/mac/hostname/vendor all omitted (empty in schema)
    assert set(host.attributes) == {"ip"}
    assert not any(f.kind == "service" for f in facts)   # no ports -> no services


def test_asset_without_address_produces_no_fact():
    a = Asset(ip="")
    assert facts_from_step(StepOutput(module="m", assets=[a])) == []


# --- wifi -----------------------------------------------------------------
def test_wifi_ap_and_client_map_to_wifi_ap_kind():
    ap = Asset(ip="AA:BB:CC:DD:EE:FF", kind="wifi_ap", ssid="Net", channel="6",
               encryption="WPA2", signal="-40", vendor="Cisco")
    client = Asset(ip="11:22:33:44:55:66", kind="wifi_client")
    facts = facts_from_step(StepOutput(module="red.wifi_scan", assets=[ap, client]))
    wifi = {f.key: f for f in facts if f.kind == "wifi_ap"}
    assert len(wifi) == 2
    assert wifi["AA:BB:CC:DD:EE:FF"].attributes["ssid"] == "Net"
    assert wifi["AA:BB:CC:DD:EE:FF"].attributes["role"] == "ap"
    assert wifi["11:22:33:44:55:66"].attributes["role"] == "client"
    # no host/service facts from wifi assets
    assert not any(f.kind in ("host", "service") for f in facts)


# --- findings -> observations --------------------------------------------
def test_findings_map_to_observations():
    f = Finding(finding_id="f-0001", module="blue.esp_sensor", type="deauth_flood_src",
                severity="high", target="AA:BB", title="Deauth flood",
                evidence="100x", tags=["wireless", "esp"])
    facts = facts_from_step(StepOutput(module="blue.esp_sensor", findings=[f]))
    obs = [x for x in facts if x.kind == "observation"]
    assert len(obs) == 1
    o = obs[0]
    assert o.attributes["type"] == "deauth_flood_src"
    assert o.attributes["severity"] == "high" and o.attributes["target"] == "AA:BB"
    assert o.source_module == "blue.esp_sensor"
    assert o.key.startswith("blue.esp_sensor|deauth_flood_src|")


def test_identical_findings_share_an_observation_key():
    f1 = Finding(finding_id="f-0001", module="m", type="t", severity="low",
                 target="x", title="same", evidence="e")
    f2 = Finding(finding_id="f-0002", module="m", type="t", severity="low",
                 target="x", title="same", evidence="e")
    facts = facts_from_step(StepOutput(module="m", findings=[f1, f2]))
    keys = {f.key for f in facts if f.kind == "observation"}
    assert len(keys) == 1          # identical content -> one dedup key


def test_empty_step_output_yields_no_facts():
    assert facts_from_step(StepOutput(module="m")) == []


# --- how a port can be asked: the rules and the modules agree --------------
def _service(port, service="", **more):
    a = Asset(ip="10.0.0.8", open_ports=[port],
              ports=[{"port": port, "proto": "tcp", "service": service, **more}])
    (fact,) = [f for f in facts_from_step(StepOutput(module="red.recon_nmap", assets=[a]))
               if f.kind == "service"]
    return fact


def test_a_service_fact_says_what_is_behind_the_port():
    page = _service(8006, "http", tunnel="ssl", method="probed", conf=10).attributes
    assert (page["web"], page["tls"]) == ("https", True)
    assert (page["tunnel"], page["method"], page["conf"]) == ("ssl", "probed", 10)
    assert _service(631, "ipp", method="probed").attributes["web"] == "http"
    mail = _service(993, "imap", tunnel="ssl", method="probed").attributes
    assert mail["tls"] is True and "web" not in mail
    shell = _service(22, "ssh", method="probed").attributes
    assert not {"web", "tls", "tunnel"} & set(shell)


def test_udp_is_never_a_web_service():
    a = Asset(ip="10.0.0.8", ports=[{"port": 443, "proto": "udp", "service": "https"}])
    (fact,) = [f for f in facts_from_step(StepOutput(module="m", assets=[a]))
               if f.kind == "service"]
    assert not {"web", "tls"} & set(fact.attributes)


def _shipped_rules(category):
    from pathlib import Path

    from core import registry
    from core.config import Config
    from core.triggers import load_rules
    registry.discover()
    rules = load_rules(Config(root=Path(__file__).resolve().parents[2]), registry.all_modules())
    return [r for r in rules if r.category == category]


def test_the_shipped_rules_reach_tls_on_any_port():
    from core.triggers import rule_matches

    def modules(fact, category):
        return {r.run for r in _shipped_rules(category) if rule_matches(r, fact)}
    odd = _service(8006, "http", tunnel="ssl", method="probed")
    assert modules(odd, "detect") == {"red.detect", "red.pd_scan"}
    assert modules(odd, "cert_discovery") == {"red.name_discovery"}
    broker = _service(8884, "secure-mqtt", method="probed")
    assert modules(broker, "detect") == {"red.detect"}
    assert modules(broker, "cert_discovery") == {"red.name_discovery"}
    printer = _service(631, "ipp", method="probed")
    assert modules(printer, "detect") == {"red.detect", "red.pd_scan"}
    assert modules(printer, "cert_discovery") == set()
    assert modules(_service(22, "ssh", method="probed"), "detect") == set()


def test_what_is_not_on_the_network_becomes_no_host():
    sensor = Asset(ip="esp:usb", kind="esp_sensor", alive=True, open_ports=[80])
    assert facts_from_step(StepOutput(module="blue.esp_sensor", assets=[sensor])) == []
