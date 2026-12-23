# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""reporting.topology: the offline network-map SVG builder. Deterministic,
ASCII-only, WeasyPrint-safe; L3 scoping, gateway detection, radial/grid/single
modes, composition + exposure visuals, and a complete text fallback."""
import re

from reporting import topology as topo
from reporting.topology import build_network_map


def _host(ip, *, kind="host", grade="A", score=0, alive=True, has_asset=True,
          ports=None, device_type="", vendor="", hostname="", findings=None):
    ports = ports or []
    return {"target": ip, "kind": kind, "grade": grade, "score": score,
            "alive": alive, "has_asset": has_asset, "port_count": len(ports),
            "open_ports": ports, "ports": [], "device_type": device_type,
            "vendor": vendor, "hostname": hostname, "findings": findings or []}


def _hosts(n, base=2, **kw):
    return [_host(f"10.77.1.{base + i}", **kw) for i in range(n)]


# --- presence / scoping ---------------------------------------------------- #
def test_empty_run_absent():
    assert build_network_map([], "") is None
    assert build_network_map([], "10.77.1.0/24") is None


def test_wifi_esp_only_absent():
    hosts = [_host("AA:BB:CC:DD:EE:FF", kind="wifi_ap"),
             _host("11:22:33:44:55:66", kind="wifi_client"),
             _host("esp:/dev/ttyACM0", kind="esp_sensor")]
    assert build_network_map(hosts, "") is None


def test_mac_only_excluded():
    hosts = [_host("AA:BB:CC:DD:EE:01", kind="wifi_ap"),
             _host("AA:BB:CC:DD:EE:02", kind="wifi_ap"),
             *_hosts(3)]
    m = build_network_map(hosts, "10.77.1.0/24")
    assert m["host_count"] == 3
    assert m["maconly_count"] == 2
    assert m["topology_svg"].count("<title>") >= 3


def test_external_peers_summarized():
    hosts = [*_hosts(3), _host("8.8.8.8"), _host("1.1.1.1")]
    m = build_network_map(hosts, "10.77.1.0/24")
    assert m["external_peers"] == 2
    assert "8.8.8.8" not in m["topology_svg"]
    assert "+2 hosts in other subnets" in m["caption"]


# --- gateway --------------------------------------------------------------- #
def test_gateway_by_device_type():
    hosts = [_host("10.77.1.7", device_type="switch"),
             _host("10.77.1.1", device_type="Router / IoT gateway", vendor="TP-Link"),
             _host("10.77.1.9")]
    m = build_network_map(hosts, "10.77.1.0/24")
    assert m["gateway_ip"] == "10.77.1.1"
    assert m["gateway_assumed"] is False
    assert "10.77.1.1" in m["aria"] and "TP-Link" in m["aria"]
    assert "<polygon" in m["topology_svg"]           # hub diamond
    assert ">GW<" in m["topology_svg"]


def test_gateway_assumed_dot1():
    hosts = [_host("10.77.1.1"), _host("10.77.1.6"), _host("10.77.1.9")]
    m = build_network_map(hosts, "10.77.1.0/24")
    assert m["gateway_ip"] == "10.77.1.1"
    assert m["gateway_assumed"] is True
    assert "GW?" in m["topology_svg"]
    assert "inferred from the .1" in m["caption"]


def test_no_gateway_neutral_hub():
    hosts = [_host("10.77.1.6"), _host("10.77.1.9")]
    m = build_network_map(hosts, "10.77.1.0/24")
    assert m["gateway_ip"] is None
    assert "no gateway" in m["caption"]
    assert "stroke-dasharray" in m["topology_svg"]    # dashed neutral hub


# --- modes ----------------------------------------------------------------- #
def test_single_host_no_hub():
    m = build_network_map([_host("10.77.1.5", device_type="Computer")], "10.77.1.5")
    assert m["mode"] == "single"
    assert m["topology_svg"].count("<line") == 0
    assert "single host" in m["aria"]


def test_ring_tiers():
    def radii(svg):
        pts = re.findall(r'<line x1="380" y1="([0-9.]+)" x2="([0-9.]+)" y2="([0-9.]+)"',
                         svg)
        cy = float(pts[0][0])
        return len({round(((float(x) - 380) ** 2 + (float(y) - cy) ** 2) ** 0.5)
                    for _, x, y in pts})
    assert radii(build_network_map(_hosts(8), "10.77.1.0/24")["topology_svg"]) == 1
    assert radii(build_network_map(_hosts(20), "10.77.1.0/24")["topology_svg"]) == 2
    assert radii(build_network_map(_hosts(40), "10.77.1.0/24")["topology_svg"]) == 3


def test_grid_mode_threshold():
    m = build_network_map(_hosts(60), "10.77.1.0/24")
    assert m["mode"] == "grid"
    # a full /24 draws every host, gateway tile outlined, no exception
    full = [_host("10.77.1.1", device_type="Router")] + \
           [_host(f"10.77.1.{i}") for i in range(2, 255)]
    mf = build_network_map(full, "10.77.1.0/24")
    assert mf["mode"] == "grid"
    assert mf["topology_svg"].count("<rect") == 254
    assert 'stroke="#EAF0F8" stroke-width="2"' in mf["topology_svg"]   # gw tile


def test_grid_overflow_cap():
    hosts = [_host(f"10.77.{i // 254}.{1 + i % 254}") for i in range(300)]
    m = build_network_map(hosts, "10.77.0.0/23")
    assert m["topology_svg"].count("<rect") <= topo._GRID_CAP
    assert m["offscreen"] == 300 - topo._GRID_CAP
    assert len(m["fallback_rows"]) == 300


# --- node encoding --------------------------------------------------------- #
def test_grade_color_mapping():
    m = build_network_map([_host("10.77.1.5", grade="F", score=16),
                           _host("10.77.1.6", grade="A")], "10.77.1.0/24")
    assert topo.GRADE_COLOR["F"] in m["topology_svg"]
    assert topo.GRADE_COLOR["A"] in m["topology_svg"]


def test_node_size_by_ports():
    m = build_network_map([_host("10.77.1.5", ports=[]),
                           _host("10.77.1.6", ports=list(range(8))),
                           _host("10.77.1.7")], "10.77.1.0/24")
    assert 'r="18"' in m["topology_svg"]              # 0-port floors at base_r
    # measure the nodes themselves (titled circles), not decorative orbit rings
    # / orb sheens, which legitimately sit outside the node radius
    radii = [float(r) for r in
             re.findall(r'<circle[^>]*r="([0-9.]+)"[^>]*><title>', m["topology_svg"])]
    assert radii and max(radii) <= 25.0                # capped below slot/2


def test_risk_letter_on_non_a():
    m = build_network_map([_host("10.77.1.5", grade="C", score=4),
                           _host("10.77.1.6", grade="A")], "10.77.1.0/24")
    # a C node draws its grade letter; an A node adds none beyond identity
    assert re.search(r'font-weight="700" fill="#F2C94C"[^>]*>C<', m["topology_svg"])


def test_down_host_hollow():
    m = build_network_map([_host("10.77.1.5", alive=False, has_asset=True),
                           _host("10.77.1.6")], "10.77.1.0/24")
    assert 'fill="none"' in m["topology_svg"]


# --- composition + exposure ------------------------------------------------ #
def test_composition_families_and_palette():
    hosts = [_host("10.77.1.1", device_type="Router / IoT gateway"),
             _host("10.77.1.2", device_type="Windows workstation"),
             _host("10.77.1.3", device_type="NAS server")]
    m = build_network_map(hosts, "10.77.1.0/24")
    counts = {c["name"]: c["count"] for c in m["composition_legend"]}
    assert counts == {"Network equipment": 1, "Computers and servers": 2}
    cat = set(topo.FAMILY_COLOR.values())
    assert cat.isdisjoint(set(topo.GRADE_COLOR.values()))
    assert cat.isdisjoint(set(topo.SEVERITY_COLOR.values()))


def test_exposure_empty_and_risky():
    # zero scoped ports -> exposure omitted
    m0 = build_network_map(_hosts(3, ports=[]), "10.77.1.0/24")
    assert m0["exposure_svg"] is None and m0["exposure_rows"] == []
    # telnet with a critical finding -> a severity dot + a risk row
    telnet = _host("10.77.1.9", ports=[23], findings=[
        {"severity": "critical", "type": "open_service", "title": "telnet 23/tcp",
         "evidence": "23/tcp telnet", "tags": ["port:23"]}])
    m = build_network_map([telnet, _host("10.77.1.6", ports=[22])], "10.77.1.0/24")
    assert m["exposure_svg"] is not None
    risky = [r for r in m["exposure_rows"] if r["risk"] == "critical"]
    assert risky and topo.SEVERITY_COLOR["critical"] in m["exposure_svg"]


def test_exposure_ephemeral_bucketed():
    h = _host("10.77.1.5", ports=[38880, 44640])
    m = build_network_map([h, _host("10.77.1.6")], "10.77.1.0/24")
    keys = {r["service"] for r in m["exposure_rows"]}
    assert "ephemeral/other" in keys
    assert "38880/tcp" not in keys


def test_a_device_is_sorted_as_on_the_dashboard():
    """Its maker, a port or a made-up address says what it is when the scan did not."""
    esp = {**_host("10.77.1.5", ports=[6053], vendor="Espressif Inc."), "mac": "24:6f:28:00:00:01"}
    phone = {**_host("10.77.1.6"), "mac": "da:11:22:33:44:55"}
    m = build_network_map([_host("10.77.1.1"), esp, phone, _host("10.77.1.7"),
                           _host("10.77.1.8", ports=[9100])],
                          "10.77.1.0/24", gateway_ip="10.77.1.1",
                          scanner_ips=frozenset({"10.77.1.7"}))
    assert {c["name"]: c["count"] for c in m["composition_legend"]} == {
        "Network equipment": 2, "Smart home and IoT": 1, "Phones and tablets": 1,
        "Media and printers": 1}
    assert [r["device"] for r in m["fallback_rows"]] == [
        "Router", "Smart-home device", "Phone or tablet", "This appliance", "Printer"]
    assert set(topo.FAMILY_SHAPE) == set(topo.FAMILY_ORDER)
    assert len(set(topo.FAMILY_SHAPE.values())) == len(topo.FAMILY_ORDER)


def test_names_stand_under_the_nodes():
    def named(ip, name, **kw):
        return {**_host(ip, ports=[80]), "names": [{"name": name, "source": "", **kw}]}
    hosts = [_host("10.77.1.1", device_type="Router"),
             named("10.77.1.5", "files.local"),
             named("10.77.1.6", "Hall lamp.local", given=True),
             named("10.77.1.7", "<b>\u0645\u0637\u0628\u062e</b>"),
             named("10.77.1.8", "a-name-that-is-far-too-long-for-the-figure"),
             _host("10.77.1.9"), _host("10.77.1.10", vendor="ACME Widgets Ltd"),
             _host("10.77.1.11", device_type="Home-automation hub (Home Assistant)")]
    svg = build_network_map(hosts, "10.77.1.0/24")["topology_svg"]
    ink = dict((name, fill) for fill, name in re.findall(
        r'font-size="9" fill="(#[0-9A-F]{6})"[^>]*>([^<]*)<', svg))
    assert ink["files"] == topo.INK and ink["ACME Widgets"] == topo.MUTED    # no name of its own
    assert ink["Home Assistant"] == topo.MUTED and len(ink) == 6             # nothing under .9
    assert ">files<" in svg and ">Hall lamp.local<" in svg          # the owner's words stay
    assert "&lt;b&gt;&#1605;" in svg and all(ord(c) < 128 for c in svg)
    assert "a-name-that-is-fa" in svg and "too-long-for-the-figure<" not in svg.split("</title>")[-1]


def test_the_light_on_a_disc_stays_on_the_disc():
    def rims(device_type):
        hosts = [_host("10.77.1.1", device_type="Router"), _host("10.77.1.5", device_type=device_type)]
        return build_network_map(hosts, "10.77.1.0/24")["topology_svg"].count("<polyline")
    assert rims("") == 1 and rims("IP camera") == rims("Windows computer") == rims("Phone") == 0


def test_names_never_touch_their_neighbour():
    for n in (12, 13, 30, 31, 48):
        hosts = [{**_host(f"10.77.1.{i + 2}", ports=[80] * 8), "names": [{"name": "W" * 40}]}
                 for i in range(n)]
        svg = build_network_map(hosts, "10.77.1.0/24")["topology_svg"]
        chips = [tuple(map(float, c)) for c in re.findall(
            r'<rect x="([0-9.-]+)" y="([0-9.-]+)" width="([0-9.]+)" height="12"', svg)]
        assert len(chips) == n
        for i, (x, y, w) in enumerate(chips):
            for x2, y2, w2 in chips[i + 1:]:
                assert x + w <= x2 or x2 + w2 <= x or abs(y - y2) >= 12, (n, i)
        height = float(re.search(r'viewBox="0 0 760 ([0-9.]+)"', svg).group(1))
        assert all(x >= 0 and x + w <= 760 and y + 12 <= height for x, y, w in chips), n


# --- safety / determinism -------------------------------------------------- #
def test_determinism():
    hosts = [_host("10.77.1.1", device_type="Router"), *_hosts(10, base=2)]
    a = build_network_map(hosts, "10.77.1.0/24")
    b = build_network_map(hosts, "10.77.1.0/24")
    assert a["topology_svg"] == b["topology_svg"]
    assert a["composition_svg"] == b["composition_svg"]


def test_ascii_only_no_emoji():
    emoji = re.compile("[\U0001F000-\U0001FAFF☀-➿←-⇿⬀-⯿]")
    hosts = [_host("10.77.1.1", device_type="Router"), *_hosts(6)]
    m = build_network_map(hosts, "10.77.1.0/24")
    for key in ("topology_svg", "composition_svg", "exposure_svg", "caption", "aria"):
        s = m[key] or ""
        assert all(ord(c) < 128 for c in s), key
        assert not emoji.search(s), key


def test_pdf_safe_features():
    hosts = [_host("10.77.1.1", device_type="Router"), *_hosts(6, ports=[22])]
    m = build_network_map(hosts, "10.77.1.0/24")
    for key in ("topology_svg", "composition_svg", "exposure_svg"):
        s = m[key] or ""
        for banned in ("<filter", "foreignObject", "url(#", "<image", "xlink:href",
                       'class=', "@keyframes", "<script"):
            assert banned not in s, (key, banned)


def test_escaping():
    hosts = [_host("10.77.1.5", device_type="<script>x", vendor="<img src=x>"),
             _host("10.77.1.6")]
    m = build_network_map(hosts, "10.77.1.0/24")
    assert "<script>" not in m["topology_svg"]
    assert "<img src=x>" not in m["topology_svg"]
    assert "&lt;script&gt;" in m["topology_svg"]


def test_fallback_rows_complete():
    hosts = [_host(f"10.77.{i // 254}.{1 + i % 254}") for i in range(300)]
    m = build_network_map(hosts, "10.77.0.0/23")
    assert len(m["fallback_rows"]) == 300


def test_backward_compat_no_kind():
    # assets predating the 'kind' field still classify by IPv4 parse
    h = {"target": "10.77.1.5", "grade": "A", "score": 0, "alive": True,
         "has_asset": True, "port_count": 0, "open_ports": [], "device_type": "",
         "findings": []}
    m = build_network_map([h, {**h, "target": "10.77.1.6"}], "10.77.1.0/24")
    assert m is not None and m["host_count"] == 2


def test_scanner_mark_injected():
    hosts = [_host("10.77.1.1", device_type="Router"), _host("10.77.1.2")]
    none = build_network_map(hosts, "10.77.1.0/24")
    assert "scanner" not in none["topology_svg"]
    marked = build_network_map(hosts, "10.77.1.0/24",
                               scanner_ips=frozenset({"10.77.1.2"}))
    assert ">scanner<" in marked["topology_svg"]
    assert marked["appliance_ip"] == "10.77.1.2"
