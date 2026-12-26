# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""The dashboard, signed in, with an engine that shows what the test wants::

    web = make_web(tmp_path, {"guard": {...}})
    web.engine.asked       # the verbs that were asked for
"""
from __future__ import annotations

import json
import re
import shutil
import time
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi.testclient import TestClient

import core
from core.config import Config
from core.radio.parts import Answer, complete
from dashboard.app import create_app
from dashboard.auth import hash_password
from dashboard.config import DashConfig
from tests.radio import helpers
from tests.radio import simboard as sim

EVIL = "<script>alert(1)</script>\"'`\u202eevil"
LAMP_KEY = sim.LAMP.lower()


class ShownEngine:
    """Shows views. A page that asks it for something shows in ``asked``."""
    running, turn, beat = True, 1, 1

    def __init__(self, parts: Dict[str, Any], addition: bool = True) -> None:
        self.parts, self.pulses, self.asked, self.on_event = parts, {}, [], []
        self.home, self.carried, self.answer = helpers.home(), False, Answer(True, "Done.")
        self.board = {"open": True, "talking": True, "channel": 6, "addition": addition}

    def live(self) -> dict:
        return {"at": time.time(), "slot": None, "board": self.board, "titles": {},
                "parts": {k: complete(v, 0.0) if isinstance(v, dict) else v
                          for k, v in self.parts.items()}, "carried": self.carried}

    def ask(self, key: str, verb: str, args: dict, by: str) -> Answer:
        self.asked.append((key, verb, args, by))
        return self.answer

    def watch(self, key: str) -> None:
        pass


def make_web(root: Path, parts: Optional[dict] = None, readonly: bool = False,
             sign_in: bool = True, **config: Any) -> TestClient:
    """``parts`` None: no engine runs, as in a dashboard whose features do not work."""
    config = Config(root=root, **config)
    config.results_dir.mkdir(parents=True, exist_ok=True)
    shutil.copytree(Path(core.__file__).parent.parent / "workflows", root / "workflows",
                    dirs_exist_ok=True)
    dash = DashConfig(user="admin", password_hash=hash_password("pw"), secret="s" * 32,
                      readonly=readonly, path=root / "data" / "dashboard.json")
    app = create_app(config, dash)
    web = TestClient(app)
    token = re.search(r'name="csrf" value="([^"]+)"', web.get("/login").text).group(1)
    if sign_in:
        web.post("/login", data={"username": "admin", "password": "pw", "csrf": token})
        token = web.cookies.get("sentinel_csrf") or token
    web.token, web.config, web.app_state, web.engine = token, config, app.state, None
    if parts is not None:
        web.engine = app.state.radio = ShownEngine(parts)
    return web


def save_run(config, run_id: str = "20261220T100000_quick_recon_aaaaaa", assets=(), findings=(),
             radio: Optional[dict] = None, **more: Any) -> dict:
    """A finished scan as it lies in the results folder."""
    run = {"schema_version": 1, "run_id": run_id, "workflow": "quick_recon",
           "started_at": "2026-12-20T10:00:00+00:00", "finished_at": "2026-12-20T10:05:00+00:00",
           "target": "192.0.2.0/24", "assets": list(assets), "findings": list(findings),
           "stats": {"status": "complete", "hosts_up": len(assets),
                     **({"radio": radio} if radio is not None else {})}, **more}
    (config.results_dir / f"{run_id}.json").write_text(json.dumps(run), encoding="utf-8")
    return run


def lamp(**more: Any) -> dict:
    return {"ip": "192.0.2.30", "mac": sim.LAMP, "vendor": "Espressif", "hostname": "lamp",
            "open_ports": [80], "os_guess": "", **more}


def plain(html: str) -> str:
    """The words of a page, without tags and scripts."""
    html = re.sub(r"<(script|style|template)\b.*?</\1>", " ", html, flags=re.S)
    return " ".join(re.sub(r"<[^>]*>", " ", html).split())
