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
