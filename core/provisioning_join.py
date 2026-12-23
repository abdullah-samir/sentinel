# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Join orchestration (Phase P1) — single-radio-safe, reversible, AP-fallback.

Runs inside the root service when the portal forwards a validated join. The one radio
can't be an AP and a client at once, so the flow is strictly:

    AP DOWN → nmcli connect → one of four outcomes → (success: stay / else: re-raise AP)

Outcomes (all PERSISTED for the portal to show once the AP is back):
  * wrong credentials (nmcli non-zero): delete ONLY the just-created profile (keep a
    pre-existing one), keep the SSID to pre-fill, re-raise the AP.
  * joined but no internet (exit 0, nothing answers the probe): KEEP the profile, so
    that the Pi joins by itself once that network has internet, and re-raise the AP. It
    replaces the client on the adapter. (`nmcli connection down` would do more than
    that: NetworkManager then never joins with that profile by itself until a reboot.)
  * joined but the network answers the probe with a page of its own, for a person to sign
    in: nobody can do that for the Pi, and a kept profile would take a Pi with one radio
    there after every reboot. Delete the just-created profile, re-raise the AP.
  * success (exit 0, probe passes): keep the profile, AP stays down, Pi is online.

Invariants enforced here: never the AP and a client up together; never delete a
pre-existing profile; always end online OR with the AP back up. Never raises.
"""
from __future__ import annotations

import logging
from typing import Callable, Optional

from core import provisioning_state as pstate
from core.provisioning_backend import NetworkBackend

log = logging.getLogger("sentinel.provisioning.join")


def attempt_join(backend: NetworkBackend, settings: dict, ssid: str, password: str,
                 config=None, *, hidden: bool = False,
                 raise_ap: Optional[Callable[[dict], bool]] = None) -> dict:
    """Execute the join state machine. Returns the persisted result dict
    (``{kind, ssid, message, ts}``). Fail-safe: on any error the AP is re-raised, with
    ``raise_ap(settings)`` where it takes more than ``backend.ap_up``. Whether that worked
    is for the caller to check (``backend.ap_is_up``)."""
    ifn = str(settings.get("ap_ifname", "wlan0"))
    timeout = int(settings.get("join_timeout", 30))
    # Did a profile for this SSID already exist? If so we must NEVER delete it.
    try:
        pre_existing = backend.profile_exists(ssid)
    except Exception:  # noqa: BLE001
        pre_existing = True                    # safest assumption: don't delete

    def forget(profile: str) -> None:
        """Delete the profile, if this attempt has made it."""
        if not pre_existing or profile not in ("", ssid):
            backend.delete_profile(profile or ssid)

    def fail(kind: str, message: str) -> dict:
        result = pstate.set_last_result(config, kind, ssid, message)
        _reraise_ap(raise_ap or backend.ap_up, settings, config)
        return result

    pstate.set_phase(config, "attempting", ssid)
    try:
        backend.ap_down()                      # single radio: AP must be down to attempt
        res = backend.join(ssid, password, ifn, timeout,
                           **({"hidden": True} if hidden else {}))

        if res.rc != 0:
            # WRONG CREDENTIALS / association failed / SSID gone / timeout
            forget(res.profile)
            return fail(pstate.WRONG_CRED, f"couldn't join {ssid} — "
                        f"{res.reason or 'authentication/association failed'}")

        # associated — is there REAL internet? The default route may still lead over another
        # link that has none, so ask through this adapter too, and then let it go first.
        if backend.probe() or (backend.probe(ifn) and backend.prefer(ifn)
                               and backend.probe()):
            # SUCCESS — keep the profile (auto-connects next boot); AP stays DOWN.
            pstate.set_phase(config, "online", ssid)
            return pstate.set_last_result(
                config, pstate.OK, ssid, f"connected to {ssid} — online")

        if backend.behind_sign_in_page(ifn):
            forget(res.profile)
            return fail(pstate.NO_INTERNET, f"{ssid} shows a page of its own instead of the "
                        "internet, usually to sign in. The Pi cannot do that, so it did not "
                        "keep this network — try another one")
        return fail(pstate.NO_INTERNET,
                    f"connected to {ssid} but no internet — try another network")

    except Exception as e:  # noqa: BLE001 — never crash the service on a join
        log.error("join state machine error for %r: %s", ssid, e)
        return fail(pstate.ERROR, f"join failed unexpectedly — {e}")


def _reraise_ap(raise_ap: Callable[[dict], bool], settings: dict, config) -> None:
    """Bring the AP back so the device is never left with neither internet nor AP."""
    try:
        if raise_ap(settings):
            pstate.set_phase(config, "ap_up", "re-raised after attempt",
                             str(settings.get("ap_ifname", "")))
        else:
            pstate.set_phase(config, "no_hotspot", "the hotspot did not come back; retrying")
            log.error("FAILSAFE: AP re-raise failed; monitor will retry")
    except Exception as e:  # noqa: BLE001
        log.error("FAILSAFE: AP re-raise raised: %s", e)
