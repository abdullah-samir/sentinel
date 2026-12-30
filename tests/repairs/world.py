# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""An invented home whose scans the tests write down as the engine does.

The hosts are described by what runs on them; ``scan`` turns them into a stored run with the
records that recon and the other modules leave. Nothing is sent anywhere."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from plugins.red.recon_nmap import _classify

START = datetime(2026, 3, 1, 12, 0, tzinfo=timezone.utc)
TV, TV_MAC = "192.0.2.20", "02:00:00:00:00:20"
PC, PC_MAC = "192.0.2.30", "02:00:00:00:00:30"
NEW_MAC = "02:00:00:00:00:99"
FULL = ("red.recon_nmap", "red.detect", "red.nse_enum", "blue.vuln_match", "red.cve_verify")

WEB = {"service": "http", "product": "Lab httpd", "version": "2.4.1",
       "cpe": "cpe:/a:lab:httpd:2.4.1"}
SSH = {"service": "ssh", "product": "Lab sshd", "version": "9.9"}
TELNET = {"service": "telnet", "product": "Lab telnetd"}
FTP = {"service": "ftp", "product": "Lab ftpd", "version": "3.0"}
MEDIA = {"service": "upnp", "product": "Lab upnp", "version": "1.2",
         "cpe": "cpe:/a:lab:upnp:1.2"}


def at(minutes: float) -> str:
    return (START + timedelta(minutes=minutes)).isoformat()


def host(ip=TV, mac=TV_MAC, ports=None, **over):
    """A scanned host with what answers on its ports: {port: service}."""
    records = [{"port": p, "proto": "tcp", "state": "open", "banner": "", "method": "probed",
                "product": "", "version": "", **s} for p, s in (ports or {}).items()]
    return {"ip": ip, "mac": mac, "alive": True, "kind": "host", "hostname": "",
            "open_ports": [r["port"] for r in records if r["proto"] == "tcp"], "ports": records,
            "device_type": "", "device_reasoning": "", "discovered_by": ["arp-sweep"],
            "vendor": "", **over}


def services(asset):
    """What recon says about the open ports of a host."""
    out = []
    for r in asset["ports"]:
        blob = " ".join(str(r.get(k) or "") for k in ("service", "product", "version")).lower()
        severity, reason = _classify(r["port"], r["service"], blob, tls=r.get("tunnel") == "ssl")
        out.append(finding("red.recon_nmap", "open_service", asset["ip"], severity.value,
                           f"{r['service']} ({r['port']}/{r['proto']}) open", detail=reason,
                           evidence=f"{r['port']}/{r['proto']} {blob}"))
    return out


def finding(module, kind, target, severity="medium", title="", detail="", evidence="", tags=()):
    return {"module": module, "type": kind, "target": target, "severity": severity,
            "title": title or kind, "detail": detail, "evidence": evidence, "tags": list(tags)}


def cve(name, port, target=TV, severity="high", program="lab:httpd:2.4.1", tags=()):
    return finding("blue.vuln_match", "vuln", target, severity, f"{name} — Lab ({port}/tcp)",
                   tags=["vuln", f"cve:{name}", f"port:{port}", f"cpe:{program}", *tags])


def check(name, port, target=TV, severity="low"):
    """A finding of red.detect."""
    return finding("red.detect", name, target, severity, f"{name} ({port}/tcp)",
                   tags=["detect", f"port:{port}"])


def scan(minutes, *hosts, found=(), workflow="full_audit", target="192.0.2.0/24",
         ports="all 65535 ports", steps=FULL, not_open=None, finished=True, cves=1000,
         vuln_data=None, **recon):
    """One stored run. `not_open`: {address: {"23/tcp": "closed" | "filtered"}}."""
    ips = [h["ip"] for h in hosts]
    findings = [f for h in hosts for f in services(h)] + list(found)
    for n, f in enumerate(findings):
        f = findings[n] = dict(f)
        f["finding_id"], f["timestamp"] = f"f-{n:04d}", at(minutes)
    stats = {
        "steps": [{"module": m, "status": "ran"} for m in steps],
        "discovery": {"rounds": [{"n": 1}], "hosts": len(ips)},
        "network": {"gateway": "", "scanner_ips": ["192.0.2.2"], "lans": ["192.0.2.0/24"]},
        "vuln_data": {"cves": cves, "complete": True, **(vuln_data or {})},
        "enrichment": {"profile": "deep", "enabled_categories": sorted(
            ("detect", "cve_match", "passive_feed", "nse", "cert_discovery", "dns_discovery",
             "vhost", "cve_verify", "device_enrich", "fixpoint_loop", "adaptive_depth")),
            "nse_categories": ["default", "safe"]},
        "recon": {"target": target, "ports": ports, "techniques": ["SYN"],
                  "hosts_alive": len(ips), "hosts_port_scanned": len(ips),
                  "services_requested": True, "not_port_scanned": [], "no_port_answer": [],
                  "timed_out": [], "not_open": not_open or {}, **recon}}
    if not finished:
        stats["status"] = "stopped"
    return {"run_id": f"20260301T{int(minutes):06d}_{workflow}", "workflow": workflow,
            "target": target, "started_at": at(minutes),
            "finished_at": at(minutes + 5), "assets": list(hosts), "findings": findings,
            "stats": stats}


def recheck(minutes, *hosts, asked="23,2323,80", ip=TV, closed=(), silent=(), **over):
    """A check after a repair, of one address and a few ports."""
    states = {**{f"{p}/tcp": "closed" for p in closed}, **{f"{p}/tcp": "filtered" for p in silent}}
    return scan(minutes, *hosts, workflow="recheck", target=ip, **{
        "ports": f"ports {asked}", "not_open": {ip: states} if states else {}, **over})
