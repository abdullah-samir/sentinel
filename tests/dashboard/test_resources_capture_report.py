# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Dashboard additions: live resource monitor endpoint, captured-traffic (pcap)
download, and the report's new Scan-options / Run-console / pcap sections."""
import json

from starlette.testclient import TestClient

from reporting import report_engine
from tests.dashboard.test_pass1 import make_env, login, seed_run


def test_resources_endpoint_requires_auth(tmp_path):
    cfg, dc, app = make_env(tmp_path)
    r = TestClient(app).get("/api/resources")
    assert r.status_code == 401


def test_resources_endpoint_returns_snapshot(tmp_path):
    cfg, dc, app = make_env(tmp_path)
    c = TestClient(app)
    login(c)
    d = c.get("/api/resources").json()
    # these are always readable from /proc + /sys on the Pi
    for k in ("cpu_count", "mem_percent", "load1"):
        assert k in d


def test_capture_download_404_without_pcap(tmp_path):
    cfg, dc, app = make_env(tmp_path)
    c = TestClient(app)
    login(c)
    seed_run(cfg, "2026-01-01_00-00_quick-recon_10-0-0-0-24_aaa111")
    r = c.get("/run/2026-01-01_00-00_quick-recon_10-0-0-0-24_aaa111/capture")
    assert r.status_code == 404


def test_capture_download_serves_pcap(tmp_path):
    cfg, dc, app = make_env(tmp_path)
    c = TestClient(app)
    login(c)
    run_id = "2026-01-01_00-00_quick-recon_10-0-0-0-24_bbb222"
    seed_run(cfg, run_id)
    cfg.captures_dir.mkdir(parents=True, exist_ok=True)
    (cfg.captures_dir / f"{run_id}.pcap").write_bytes(b"\xd4\xc3\xb2\xa1pcap-bytes")
    r = c.get(f"/run/{run_id}/capture")
    assert r.status_code == 200
    assert r.content.startswith(b"\xd4\xc3\xb2\xa1")
    assert f"{run_id}.pcap" in r.headers.get("content-disposition", "")


def test_report_includes_options_console_and_pcap(tmp_path):
    cfg, dc, app = make_env(tmp_path)
    run_id = "2026-01-01_00-00_quick-recon_10-0-0-0-24_ccc333"
    seed_run(cfg, run_id)
    # sidecars the dashboard writes
    (cfg.reports_dir / f"{run_id}.launch.json").write_text(json.dumps({
        "workflow": "quick_recon", "target": "10.0.0.0/24",
        "options": {"nmap_scan_type": "syn,udp", "nmap_top_ports": 200,
                    "nmap_traceroute": True, "profile": "max"}}), encoding="utf-8")
    (cfg.reports_dir / f"{run_id}.console.txt").write_text(
        "recon: scanning 10.0.0.5\nnse_enum: 1 target -> 2 finding(s)\n", encoding="utf-8")
    cfg.captures_dir.mkdir(parents=True, exist_ok=True)
    (cfg.captures_dir / f"{run_id}.pcap").write_bytes(b"\x00" * 2048)

    out, ctx = report_engine.generate_report(run_id, cfg)
    html = out["html"].read_text(encoding="utf-8")
    assert "Scan options" in html and "Scan technique(s)" in html and "syn,udp" in html
    assert "Run console" in html and "nse_enum: 1 target" in html
    assert "Captured traffic" in html and f"/run/{run_id}/capture" in html
    # context carries the structured extras too
    assert ctx["pcap"]["size_kb"] == 2 and ctx["console_lines"]


def test_report_includes_resource_graph(tmp_path):
    cfg, dc, app = make_env(tmp_path)
    run_id = "2026-01-01_00-00_quick-recon_10-0-0-0-24_ddd444"
    seed_run(cfg, run_id)
    # resources sidecar the sampler writes: two modules over time
    samples = []
    for i in range(12):
        step = "red.recon_nmap" if i < 6 else "blue.capture_tshark"
        samples.append({"t": round(i * 3.0, 1), "step": step,
                        "cpu": 10 + i * 2, "temp": 45 + i, "mem": 8 + i % 3,
                        "load": 0.2 + 0.05 * i})
    (cfg.reports_dir / f"{run_id}.resources.json").write_text(
        json.dumps({"run_id": run_id, "duration_s": samples[-1]["t"],
                    "samples": samples}), encoding="utf-8")

    out, ctx = report_engine.generate_report(run_id, cfg)
    html = out["html"].read_text(encoding="utf-8")
    assert "Resource usage over the run" in html
    assert "<svg" in html
    # both modules appear in the colour legend
    assert "red.recon_nmap" in html and "blue.capture_tshark" in html
    rg = ctx["resource_graph"]
    assert rg and len(rg["legend"]) == 2 and len(rg["metrics"]) == 4


def test_resource_graph_renderer_segments_by_module():
    from reporting.resource_graph import render_resource_svgs
    import re
    samples = [{"t": i * 2.0, "step": ("a" if i < 5 else "b"),
                "cpu": 10 + i, "temp": 40 + i, "mem": 5 + i, "load": 0.1 * i}
               for i in range(10)]
    out = render_resource_svgs({"duration_s": 18.0, "samples": samples})
    assert out is not None
    assert [l["step"] for l in out["legend"]] == ["a", "b"]
    cpu_svg = next(m["svg"] for m in out["metrics"] if m["key"] == "cpu")
    strokes = set(re.findall(r'stroke="(#[0-9A-Fa-f]{6})"', cpu_svg))
    # two module colours (plus the grid/border colour) => line is segmented
    assert len(strokes - {"#22304A"}) >= 2
    # too-few samples => nothing to draw
    assert render_resource_svgs({"samples": samples[:1]}) is None
    assert render_resource_svgs({}) is None


def test_index_regenerate_keeps_report_extras(tmp_path):
    # Regenerating the index must re-render each run's static HTML WITH its extras
    # (pcap / console / resources / options) — not a stripped copy. Regression for
    # the clicked-from-index report losing the new sections.
    cfg, dc, app = make_env(tmp_path)
    run_id = "2026-01-01_00-00_quick-recon_10-0-0-0-24_fff666"
    seed_run(cfg, run_id)
    (cfg.reports_dir / f"{run_id}.console.txt").write_text(
        "recon: scanning 10.0.0.5\n", encoding="utf-8")
    cfg.captures_dir.mkdir(parents=True, exist_ok=True)
    (cfg.captures_dir / f"{run_id}.pcap").write_bytes(b"\x00" * 4096)

    report_engine.generate_index(cfg, regenerate=True)
    html = (cfg.reports_dir / f"{run_id}.html").read_text(encoding="utf-8")
    assert "Run console" in html and "recon: scanning 10.0.0.5" in html
    assert "Captured traffic" in html and f"/run/{run_id}/capture" in html


def test_run_page_has_top_level_pcap_download(tmp_path):
    # The run page itself (outside the report iframe) must offer a reliable
    # download link — some mobile browsers refuse in-iframe downloads.
    cfg, dc, app = make_env(tmp_path)
    c = TestClient(app)
    login(c)
    run_id = "2026-01-01_00-00_quick-recon_10-0-0-0-24_ggg777"
    seed_run(cfg, run_id)
    cfg.captures_dir.mkdir(parents=True, exist_ok=True)
    (cfg.captures_dir / f"{run_id}.pcap").write_bytes(b"\x00" * 3072)
    html = c.get(f"/run/{run_id}").text
    assert f'download="{run_id}.pcap"' in html
    assert "Download captured traffic" in html and f"/run/{run_id}/capture" in html


def test_run_page_no_pcap_link_without_capture(tmp_path):
    cfg, dc, app = make_env(tmp_path)
    c = TestClient(app)
    login(c)
    run_id = "2026-01-01_00-00_quick-recon_10-0-0-0-24_hhh888"
    seed_run(cfg, run_id)
    html = c.get(f"/run/{run_id}").text
    assert "Download captured traffic" not in html


def test_resource_sampler_writes_samples(tmp_path, monkeypatch):
    from dashboard import run_sampler

    class _Live:
        current_step = ""

    live = _Live()
    cfg, dc, app = make_env(tmp_path)
    run_id = "2026-01-01_00-00_quick-recon_10-0-0-0-24_eee555"
    monkeypatch.setattr(run_sampler, "read_resources",
                        lambda **k: {"cpu_percent": 12.0, "temp_c": 50.0,
                                     "mem_percent": 9.0, "load1": 0.4})
    s = run_sampler.ResourceSampler(live, cfg, run_id, interval=1.0)
    # drive sampling deterministically (no thread timing) across two modules
    live.current_step = "red.recon_nmap"
    s._sample()
    s._sample()
    live.current_step = "blue.capture_tshark"
    s._sample()
    s._write()
    path = cfg.reports_dir / f"{run_id}.resources.json"
    assert path.is_file()
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["run_id"] == run_id and len(data["samples"]) == 3
    steps = [row["step"] for row in data["samples"]]
    assert steps == ["red.recon_nmap", "red.recon_nmap", "blue.capture_tshark"]
    assert data["samples"][0]["cpu"] == 12.0 and data["samples"][0]["temp"] == 50.0
