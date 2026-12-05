# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Credentialed-check availability (Scan Engine L6).

Credentialed enumeration (e.g. authenticated SMB/SSH scripts) runs only when
credentials are available — either CONFIGURED (``config.scan_credentials``, from
the env, never stored in the result) or CAPTURED earlier in the run (a
credential fact/finding in the store's scratch). Absent -> the orchestrator
skips those checks with a reason; it never fabricates access.

Pure + absent-tolerant.
"""
from __future__ import annotations


def has_credentials(config, store=None) -> bool:
    """True when credentials are configured or were captured this run."""
    if (getattr(config, "scan_credentials", "") or "").strip():
        return True
    if store is not None:
        try:
            if store.get("credentials"):
                return True
        except Exception:  # noqa: BLE001
            pass
        try:
            for f in store.findings():
                tags = [str(t).lower() for t in (getattr(f, "tags", None) or [])]
                if "credential" in tags or "credentials" in tags \
                        or str(getattr(f, "type", "")).lower() == "credential":
                    return True
        except Exception:  # noqa: BLE001
            pass
    return False
