# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The whole way with a real scan: a weak service is open, is found, is repaired, is checked.

Not a test of the suite (that one starts no nmap). It makes a network of its own that has only
localhost, so nothing leaves the machine, and removes everything when it ends:

    python tests/repairs/prove_on_localhost.py [web|telnet]

Two stories of about three minutes each. "web" is the one of deploy/REPAIRS.md: a server says
that it is nginx 1.18.0, and is "updated". "telnet": a Telnet service is closed. Each is also
checked while the "device" is silent, which must never count as a repair."""
from __future__ import annotations

import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
DEVICE = "127.0.0.20"
# The commands of deploy/REPAIRS.md, bound to the one address that plays the device.
WEB = ("import http.server as h; h.BaseHTTPRequestHandler.version_string=lambda s:'nginx/{}'; "
       "h.ThreadingHTTPServer(('" + DEVICE + "',{}),h.BaseHTTPRequestHandler).serve_forever()")
TELNET = ("import socketserver as s; s.ThreadingTCPServer.allow_reuse_address=True; "
          "s.ThreadingTCPServer(('" + DEVICE + "',2323),type('T',(s.BaseRequestHandler,),"
          "{'handle':lambda t:(t.request.sendall(bytes([255,253,24,255,253,32,255,253,35,255,"
          "253,39])),t.request.recv(99))})).serve_forever()")
_open, _folders = [], []


def serve(code: str) -> subprocess.Popen:
    service = subprocess.Popen([sys.executable, "-c", code], stderr=subprocess.DEVNULL)
    _open.append(service)
    time.sleep(0.8)
    return service


def stop(service: subprocess.Popen) -> None:
    service.terminate()
    service.wait()


def silent(yes: bool) -> None:
    """The device falls asleep: what is sent to it gets no answer, or it wakes up again."""
    rule = (f"table ip asleep {{\nchain in {{\ntype filter hook input priority 0\n"
            f"ip daddr {DEVICE} drop\n}}\n}}\n") if yes else "delete table ip asleep\n"
    subprocess.run(["nft", "-f", "-"], input=rule, text=True, check=True)


def known_holes(path: Path) -> None:
    """A list of known holes with the one that everybody knows."""
    from core.vuln.db import SCHEMA_SQL
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as db:
        db.executescript(SCHEMA_SQL)
        db.execute("INSERT INTO cve VALUES ('CVE-2023-44487','3.1',7.5,'HIGH','HTTP/2 reset')")
        db.executemany("INSERT INTO cpe_match (cve,vendor,product,version_end,ve_incl,part) "
                       "VALUES ('CVE-2023-44487',?,'nginx','1.25.2',1,'a')",
                       [("f5",), ("nginx",), ("igor_sysoev",)])
        db.execute("INSERT INTO kev VALUES ('CVE-2023-44487','2023-10-10',0)")
        db.execute("INSERT INTO epss VALUES ('CVE-2023-44487',0.94,0.99,'2026-01-01')")
        now = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        db.executemany("INSERT INTO meta VALUES (?,?,1,?)",
                       [(s, now, now[:10]) for s in ("nvd", "kev", "epss")])


class House:
    """The dashboard with a home of its own, used as a person uses it."""

    def __init__(self) -> None:
        from fastapi.testclient import TestClient
        from core.config import Config
        from dashboard.app import create_app
        from dashboard.auth import hash_password
        from dashboard.config import DashConfig
        folder = Path(tempfile.mkdtemp(prefix="repairs-"))
        _folders.append(folder)
        shutil.copytree(ROOT / "workflows", folder / "workflows")
        self.config = Config(root=folder, radio_enabled=False, nmap_pn=False)
        self.config.results_dir.mkdir(parents=True)
        known_holes(folder / self.config.vuln_db_path)
        self.web = TestClient(create_app(self.config, DashConfig(
            user="admin", password_hash=hash_password("only for this test"), readonly=False,
            secret="only-for-this-test-0123456789", path=folder / "data" / "dashboard.json")))
        page = self.web.get("/login").text
        self.csrf = re.search(r'name="csrf" value="([0-9a-f]+)"', page).group(1)
        self.web.post("/login", data={"username": "admin", "password": "only for this test",
                                      "csrf": self.csrf})

    def scan(self, ports: str) -> None:
        answer = self.web.post("/run/vuln_audit", data={
            "csrf": self.csrf, "target": DEVICE, "nmap_port_spec": ports, "profile": "standard",
            "nmap_scan_type": "connect"}, follow_redirects=False)
        assert answer.status_code == 303, answer.text[-600:]

    def thing(self, action: str):
        from reporting.repairs import cases
        story = cases.load(self.config)
        return next((c for c in story.cases if c.action.id == action), None)

    def check(self, action: str) -> str:
        """Press "Check again" and read what the page says."""
        case, began = self.thing(action), time.time()
        answer = self.web.post(f"/repairs/{case.id}/check", data={"csrf": self.csrf},
                               follow_redirects=False)
        assert answer.status_code == 303, answer.text[-600:]
        page = self.web.get(f"/repairs/{case.id}").text
        section = page.split('id="verdict"', 1)[1].split("</section>", 1)[0]
        text = " ".join(re.sub(r"<[^>]+>", " ", section).split())
        print(f"   {time.time() - began:5.1f} s  {text[:420]}")
        return text


def web() -> None:
    house = House()
    neighbour = serve(WEB.format("1.28.0", 8088))      # something else that answers there
    print("A web server that says it is nginx 1.18.0")
    server = serve(WEB.format("1.18.0", 8080))
    house.scan("8080,8088")
    assert house.thing("update"), "the scan did not find the old version"
    print("   nothing was done:")
    assert "Still there" in house.check("update")
    asleep(house, "update")
    stop(server)
    server = serve(WEB.format("1.28.0", 8080))
    print("   updated to 1.28.0:")
    assert "Repaired, proven" in house.check("update")
    end(server, neighbour)


def telnet() -> None:
    from reporting.repairs import cases, check
    house = House()
    neighbour = serve(WEB.format("1.28.0", 8088))
    print("Telnet")
    server = serve(TELNET)
    house.scan("2323,8088")
    assert house.thing("telnet"), "the scan did not recognise Telnet"
    asleep(house, "telnet")
    stop(server)
    print("   switched off:")
    assert "Repaired, proven" in house.check("telnet")
    server = serve(TELNET)
    print("   switched on again:")
    house.scan("2323,8088")
    assert check.verdict(house.thing("telnet"), cases.load(house.config)).value == check.BACK
    print("          it came back")
    end(server, neighbour)


def asleep(house: House, action: str) -> None:
    silent(True)
    print("   the device is asleep:")
    said = house.check(action)
    assert "Not proven" in said and "did not answer" in said
    silent(False)


def end(*services: subprocess.Popen) -> None:
    for service in services:
        stop(service)
    print("all as it has to be")


if __name__ == "__main__":
    if os.environ.get("REPAIRS_ALONE") != "1":
        os.execvpe("unshare", ["unshare", "-rn", "sh", "-c", 'ip link set lo up && exec "$@"',
                               "sh", sys.executable, __file__, *sys.argv[1:]],
                   {**os.environ, "REPAIRS_ALONE": "1"})
    try:
        for story in sys.argv[1:] or ("web", "telnet"):
            {"web": web, "telnet": telnet}[story]()
    finally:
        for process in _open:
            process.kill()
        for folder in _folders:
            shutil.rmtree(folder, ignore_errors=True)
