# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Alerting (Scan Engine v3, Phase S6).

A TERMINAL pass after S5 (baseline). DEFAULT OFF: with no channel configured it
is a strict no-op and sends nothing. When ``alert_enabled`` and at least one
channel is configured AND an alert condition holds, it sends ONE summary per
configured channel — a generic HTTP webhook (httpx POST) and/or SMTP email.

Alert conditions (default): a NEW KEV exposure, a new CRITICAL chain, or a new
high/critical change (from the S5 baseline summary in the store scratch). If S5
was skipped/first-run, it degrades to KEV + critical-chain conditions evaluated
over the current run's findings.

SECRETS (SMTP password, webhook URL, tokens) come from ENV only and are NEVER
logged, committed, written to the KB/result, or echoed in the summary. The
summary carries only non-sensitive run facts. The transport layer (`_post_webhook`
/ `_send_email`) is module-level so tests mock it — the build performs NO real
send.
"""
from __future__ import annotations

import logging
import os
from typing import Dict, List, Optional, Tuple

from core.schema import Severity

log = logging.getLogger("sentinel.notify")


def _env_or(cfg, env: str, attr: str) -> str:
    return (os.environ.get(env) or getattr(cfg, attr, "") or "").strip()


def _webhook_url(cfg) -> str:
    # secret: prefer env; never logged
    return _env_or(cfg, "SENTINEL_ALERT_WEBHOOK_URL", "alert_webhook_url")


def _smtp_config(cfg) -> Dict[str, str]:
    return {
        "host": _env_or(cfg, "SENTINEL_ALERT_SMTP_HOST", "alert_smtp_host"),
        "port": str(os.environ.get("SENTINEL_ALERT_SMTP_PORT")
                    or getattr(cfg, "alert_smtp_port", 587) or 587),
        "user": _env_or(cfg, "SENTINEL_ALERT_SMTP_USER", "alert_smtp_user"),
        "password": (os.environ.get("SENTINEL_ALERT_SMTP_PASS") or "").strip(),  # env ONLY
        "from": _env_or(cfg, "SENTINEL_ALERT_SMTP_FROM", "alert_smtp_from"),
        "to": _env_or(cfg, "SENTINEL_ALERT_SMTP_TO", "alert_smtp_to"),
    }


def _channels(cfg) -> List[str]:
    chans: List[str] = []
    if _webhook_url(cfg):
        chans.append("webhook")
    smtp = _smtp_config(cfg)
    if smtp["host"] and smtp["to"]:
        chans.append("email")
    return chans


# --- transport (module-level; mocked in tests; NO real send in build) ------
def _post_webhook(url: str, payload: dict, *, timeout: int = 10) -> None:
    import httpx
    httpx.post(url, json=payload, timeout=timeout)


def _send_email(smtp: Dict[str, str], subject: str, body: str) -> None:
    import smtplib
    from email.message import EmailMessage

    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = smtp["from"] or smtp["user"]
    msg["To"] = smtp["to"]
    msg.set_content(body)
    with smtplib.SMTP(smtp["host"], int(smtp["port"]), timeout=15) as server:
        secure = False
        try:
            server.starttls()
            secure = True
        except Exception:  # noqa: BLE001 — server may not support STARTTLS
            pass
        if smtp["user"] and smtp["password"]:
            # Never send credentials over an unencrypted link: if STARTTLS failed,
            # refuse rather than AUTH in cleartext. The caller catches this and skips
            # the channel (logging only the exception type, never the secret).
            if not secure:
                raise RuntimeError("SMTP STARTTLS unavailable; refusing to send "
                                   "credentials over an unencrypted connection")
            server.login(smtp["user"], smtp["password"])
        server.send_message(msg)


# --- condition evaluation --------------------------------------------------
def _condition_group(kind: str) -> str:
    """Map an internal alert-item kind to the user-facing group kev/chain/change."""
    k = str(kind or "").lower()
    if "kev" in k:
        return "kev"
    if "chain" in k:
        return "chain"
    return "change"             # new-high-vuln / baseline changes


def _alert_items(ctx) -> List[dict]:
    """Alert-worthy items (deduped, deterministic). Prefers the S5 baseline
    summary; degrades to KEV + critical-chain over current findings."""
    items: List[dict] = []
    summary = None
    try:
        summary = ctx.store.get("baseline")
    except Exception:  # noqa: BLE001
        summary = None

    if summary and summary.get("has_previous"):
        for v in summary.get("new_kev", []):
            items.append({"kind": "new-kev", "severity": v.get("severity", "high"),
                          "target": v.get("target", ""), "title": v.get("title", "")})
        for c in summary.get("new_chains", []):
            if str(c.get("severity")) == "critical":
                items.append({"kind": "new-critical-chain", "severity": "critical",
                              "target": c.get("target", ""), "title": c.get("title", "")})
        for v in summary.get("new_vulns", []):
            if str(v.get("severity")) in ("high", "critical") and not v.get("kev"):
                items.append({"kind": "new-high-vuln", "severity": v.get("severity"),
                              "target": v.get("target", ""), "title": v.get("title", "")})
    else:
        # S5 skipped / first run: KEV + critical-chain over the current findings
        for f in ctx.store.findings():
            tags = f.tags or []
            if f.type == "vuln" and "kev" in tags:
                items.append({"kind": "kev", "severity": f.severity,
                              "target": f.target, "title": f.title})
            elif "chain" in tags and f.severity == "critical":
                items.append({"kind": "critical-chain", "severity": "critical",
                              "target": f.target, "title": f.title})

    seen = set()
    out = []
    for it in items:
        k = (it["kind"], it["target"], it["title"])
        if k in seen:
            continue
        seen.add(k)
        out.append(it)
    out.sort(key=lambda i: (i["kind"], str(i["target"]), str(i["title"])))
    return out


def _build_payload(ctx, items: List[dict]) -> dict:
    run = getattr(ctx.store, "run", None)
    findings = ctx.store.findings()
    grade = ""
    try:
        from reporting import risk
        grade = risk.grade_for_score(risk.score([_f_dict(f) for f in findings]))
    except Exception:  # noqa: BLE001
        grade = ""
    return {
        "source": "sentinel",
        "run_id": getattr(run, "run_id", ""),
        "workflow": getattr(run, "workflow", ""),
        "target": getattr(run, "target", ""),
        "grade": grade,
        "alert_count": len(items),
        "conditions": sorted({i["kind"] for i in items}),
        "items": items,
    }


def _f_dict(f) -> dict:
    return {"severity": getattr(f, "severity", "info"), "type": getattr(f, "type", ""),
            "tags": getattr(f, "tags", []) or []}


def run_alerts(ctx) -> None:
    """Terminal alerting pass. Strict no-op unless enabled + a channel configured
    + a condition holds. Never raises anything the caller cannot absorb."""
    cfg = ctx.config
    if not bool(getattr(cfg, "alert_enabled", False)):
        return
    channels = _channels(cfg)
    if not channels:
        return                              # configured nothing -> strict no-op
    items = _alert_items(ctx)
    # L5: honour a per-run condition selection (subset of kev/chain/change).
    # Empty/unset -> all (today's behaviour).
    selected = {str(c).strip().lower() for c in
                (getattr(cfg, "alert_conditions", None) or []) if str(c).strip()}
    if selected:
        items = [i for i in items if _condition_group(i["kind"]) in selected]
    if not items:
        ctx.log.info("notify: alerting enabled but no condition met — nothing sent")
        return

    payload = _build_payload(ctx, items)
    subject = (f"[Sentinel] {len(items)} alert(s) on {payload['target']} "
               f"(grade {payload['grade']})")
    body = _text_summary(payload)
    sent: List[str] = []
    for ch in channels:
        try:
            if ch == "webhook":
                _post_webhook(_webhook_url(cfg), payload)
            elif ch == "email":
                _send_email(_smtp_config(cfg), subject, body)
            sent.append(ch)
        except Exception as e:  # noqa: BLE001 — never leak a secret in the message
            ctx.log.error("notify: %s send failed: %s", ch, type(e).__name__)

    if sent:
        # non-secret record only: channel TYPES + condition kinds, never URL/creds
        ctx.store.add_finding(
            module="core.notify", type="alert_sent", severity=Severity.INFO,
            target=payload["target"] or "(run)",
            title=f"Alert sent via {', '.join(sent)}",
            detail=f"{len(items)} condition(s): {', '.join(payload['conditions'])}",
            tags=["alert", "notify"] + [f"channel:{c}" for c in sent])
        ctx.log.info("notify: alert sent via %s (%d item(s))", ",".join(sent), len(items))


def _text_summary(payload: dict) -> str:
    lines = [f"Sentinel alert — {payload['workflow']} on {payload['target']}",
             f"Run: {payload['run_id']}   Grade: {payload['grade']}",
             f"{payload['alert_count']} alert condition(s): {', '.join(payload['conditions'])}",
             ""]
    for it in payload["items"]:
        lines.append(f"  [{it['severity']}] {it['kind']}: {it['title']} ({it['target']})")
    return "\n".join(lines)
