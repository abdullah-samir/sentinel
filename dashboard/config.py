# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Dashboard auth configuration.

A small JSON file (``data/dashboard.json``, gitignored) holds the admin
username, the scrypt password hash, and a persisted session-signing secret.
Environment variables override the file. The secret is generated once and reused
across restarts — never regenerated per launch — so sessions survive restarts.
"""
from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from core.config import Config


def config_path(core_config: Optional[Config] = None) -> Path:
    core_config = core_config or Config()
    return core_config.root / "data" / "dashboard.json"


@dataclass
class DashConfig:
    user: str
    password_hash: str          # scrypt hash string, or "" when unset
    secret: str                 # session-signing secret (hex)
    readonly: bool
    path: Path
    # Web terminal (RCE). OFF by default — a deliberate opt-in, since it grants a
    # full shell as the `sentinel` user to anyone with a valid session. NEVER
    # enable while the dashboard is reachable from an untrusted network / the
    # public tunnel. Enable with SENTINEL_DASH_SHELL=1 (env wins) or the stored
    # flag. It additionally refuses to operate in read-only mode.
    shell_enabled: bool = False   # fail closed: the loader already defaults to off
    # Separate password gating the web terminal (RCE), independent of the login
    # password. "" = not set yet (the terminal prompts to set one on first use).
    # Scrypt hash, same scheme as the login password; never plaintext.
    terminal_password_hash: str = ""

    @property
    def configured(self) -> bool:
        return bool(self.password_hash)

    @property
    def terminal_password_set(self) -> bool:
        return bool(self.terminal_password_hash)


def _read_file(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8")) or {}
    except Exception:  # noqa: BLE001 — a corrupt file must not crash startup
        return {}


def save_dash_config(cfg: DashConfig) -> None:
    cfg.path.parent.mkdir(parents=True, exist_ok=True)
    data = {"user": cfg.user, "password_hash": cfg.password_hash,
            "secret": cfg.secret, "readonly": cfg.readonly,
            "shell_enabled": cfg.shell_enabled,
            "terminal_password_hash": cfg.terminal_password_hash}
    tmp = cfg.path.with_suffix(".tmp")
    # Create the temp file owner-only FROM THE START: a plain write_text() creates
    # it under the process umask (often group/world-readable), briefly exposing the
    # session-signing secret before the chmod below.
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(data, indent=2))
    os.replace(tmp, cfg.path)
    try:
        os.chmod(cfg.path, 0o600)       # secrets: owner read/write only
    except OSError:
        pass


def load_dash_config(core_config: Optional[Config] = None) -> DashConfig:
    """Load config, applying env overrides. Generates + persists a session
    secret on first use when none exists (and no env secret is set)."""
    path = config_path(core_config)
    data = _read_file(path)

    user = os.environ.get("SENTINEL_DASH_USER") or data.get("user") or "admin"
    password_hash = data.get("password_hash", "") or ""

    env_secret = os.environ.get("SENTINEL_DASH_SECRET")
    secret = env_secret or data.get("secret") or ""
    persist = False
    if not secret:
        secret = secrets.token_hex(32)
        persist = True                  # generate once, reuse across restarts

    readonly_env = os.environ.get("SENTINEL_DASH_READONLY")
    if readonly_env is not None:
        readonly = readonly_env == "1"
    else:
        readonly = bool(data.get("readonly", False))

    shell_env = os.environ.get("SENTINEL_DASH_SHELL")
    if shell_env is not None:
        shell_enabled = shell_env == "1"
    else:
        shell_enabled = bool(data.get("shell_enabled", False))

    terminal_password_hash = data.get("terminal_password_hash", "") or ""

    cfg = DashConfig(user=user, password_hash=password_hash, secret=secret,
                     readonly=readonly, path=path, shell_enabled=shell_enabled,
                     terminal_password_hash=terminal_password_hash)
    # Only persist a newly-generated FILE secret (never persist an env secret).
    if persist and not env_secret:
        save_dash_config(cfg)
    return cfg
