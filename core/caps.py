# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Linux file-capability detection for the passive-capture modules (v3 S1).

A ``setcap cap_net_raw`` binary lets an UNPRIVILEGED process capture packets —
but only if ``NoNewPrivileges`` is not in force at exec time (file capabilities
are ignored under no-new-privs). ``blue.passive_intel`` / ``blue.ids_monitor``
use these helpers in ``is_available()`` so the non-root dashboard reports them
available when the capability is actually usable, instead of gating purely on
euid.

Pure + dependency-free; every function is total (never raises).
"""
from __future__ import annotations

import errno
import os
import shutil
import subprocess
from typing import Optional

# cap_net_raw is capability number 13 in <linux/capability.h>.
CAP_NET_RAW = 13

# getxattr may report "not supported" with either of these on some filesystems.
_NOTSUP = {errno.ENOTSUP, getattr(errno, "EOPNOTSUPP", errno.ENOTSUP)}


def has_cap_net_raw(path: Optional[str]) -> bool:
    """True if the binary at ``path`` carries cap_net_raw in its *permitted* set.

    Reads the VFS file-capability xattr ``security.capability`` (readable by
    unprivileged users). Its layout is a 4-byte little-endian magic/version
    header followed by one or more ``(permitted, inheritable)`` u32 pairs, so
    bytes ``[4:8]`` are ``permitted[0]`` and cap_net_raw is bit 13. When the
    xattr read is unsupported on the filesystem, fall back to parsing
    ``getcap``. A missing capability (ENODATA), a missing binary, or any other
    error yields ``False``. Never raises.
    """
    if not path:
        return False
    real = shutil.which(path) or path
    try:
        data = os.getxattr(real, "security.capability")  # type: ignore[attr-defined]
    except OSError as exc:
        if exc.errno in _NOTSUP:
            return _getcap_fallback(real)
        return False            # ENODATA (no caps set), ENOENT, EACCES, ...
    except (AttributeError, ValueError):
        # os.getxattr absent (non-Linux) or rejected the name.
        return _getcap_fallback(real)
    if len(data) >= 8:
        permitted0 = int.from_bytes(data[4:8], "little")
        return bool(permitted0 & (1 << CAP_NET_RAW))
    return False


def _getcap_fallback(path: str) -> bool:
    """Parse ``getcap <path>`` for cap_net_raw when the xattr read is
    unsupported. Returns False when getcap is absent or errors."""
    gc = shutil.which("getcap")
    if not gc:
        return False
    try:
        out = subprocess.run([gc, path], capture_output=True, text=True,
                             timeout=5, check=False).stdout
    except Exception:  # noqa: BLE001
        return False
    return "cap_net_raw" in out.lower()


def no_new_privs() -> bool:
    """True if the current process runs under ``NoNewPrivs`` (file capabilities
    will NOT take effect at exec), read from ``/proc/self/status``. False when
    the flag is 0 or the status cannot be read."""
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("NoNewPrivs:"):
                    return line.split(":", 1)[1].strip() == "1"
    except OSError:
        return False
    return False
