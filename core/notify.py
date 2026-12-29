# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Alerting (Scan Engine v3, Phase S6).

A TERMINAL pass after S5 (baseline). DEFAULT OFF: with no channel configured it
is a strict no-op and sends nothing. When ``alert_enabled`` and at least one
channel is configured AND an alert condition holds, it sends ONE summary per
configured channel — a generic HTTP webhook (httpx POST) and/or SMTP email.

Alert conditions (default): a NEW KEV exposure, a new CRITICAL chain, or a new
high/critical change (from the S5 baseline summary in the store scratch). "New" is
whatever no earlier run has reported, also where none had looked before: nobody has been
told about it yet. If S5 was skipped, or found nothing to compare with (a first run, or
only runs that recorded nothing), it degrades to KEV + critical-chain conditions
evaluated over the current run's findings.

SECRETS (SMTP password, webhook URL, tokens) come from ENV only and are NEVER
logged, committed, written to the KB/result, or echoed in the summary. The
summary carries only non-sensitive run facts. The transport layer (`_post_webhook`
/ `_send_email`) is module-level so tests mock it — the build performs NO real
send.

A send that fails or is rejected is recorded with the run as a ``module_error`` finding
tagged ``alert-failed``; it never counts as sent.
"""
from __future__ import annotations

import dataclasses
import logging
import os
from typing import Dict, Iterable, List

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


def channels(cfg) -> List[str]:
    """The ways to send that are set up: "webhook", "email"."""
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
    # A 4xx/5xx (or an unfollowed redirect) is a rejection, not a delivery.
    httpx.post(url, json=payload, timeout=timeout).raise_for_status()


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
        refused = server.send_message(msg)
        if isinstance(refused, dict) and refused:    # some recipients did not get it
            raise smtplib.SMTPRecipientsRefused(refused)


def _why_failed(exc: Exception) -> str:
    """A send failure in words that carry no secret: the exception text can hold the
    webhook URL or an account name, so only a status code or the error's type is used."""
    code = getattr(getattr(exc, "response", None), "status_code", None)
    if isinstance(code, int):
        return f"the server rejected it (HTTP {code})"
    code = getattr(exc, "smtp_code", None)
    if isinstance(code, int):
        return f"the mail server rejected it (SMTP {code})"
    return type(exc).__name__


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
    summary; degrades to KEV + critical-chain over current findings when there was
    nothing to compare with."""
    items: List[dict] = []
    summary = None
    try:
        summary = ctx.store.get("baseline")
    except Exception:  # noqa: BLE001
        summary = None

    if summary and summary.get("has_previous") and not summary.get("nothing_before"):
        def reported_first(what: str) -> List[dict]:
            return [*summary.get(f"new_{what}", []), *summary.get(f"first_checked_{what}", [])]

        for v in summary.get("new_kev", []):
            items.append({"kind": "new-kev", "severity": v.get("severity", "high"),
                          "target": v.get("target", ""), "title": v.get("title", "")})
        for c in reported_first("chains"):
            if str(c.get("severity")) == "critical":
                items.append({"kind": "new-critical-chain", "severity": "critical",
                              "target": c.get("target", ""), "title": c.get("title", "")})
        for v in reported_first("vulns"):
            if str(v.get("severity")) in ("high", "critical") and not v.get("kev"):
                items.append({"kind": "new-high-vuln", "severity": v.get("severity"),
                              "target": v.get("target", ""), "title": v.get("title", "")})
    else:
        # nothing to compare with: KEV + critical-chain over the current findings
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
    grade = ""
    try:
        from reporting import risk                 # the grade the report will show
        grade = risk.grade_run(dataclasses.asdict(run), enabled=bool(
            getattr(ctx.config, "correlate_risk_escalation", True)))["grade"]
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


def run_alerts(ctx) -> None:
    """Terminal alerting pass. Strict no-op unless enabled + a channel configured
    + a condition holds. Never raises anything the caller cannot absorb."""
    cfg = ctx.config
    if not bool(getattr(cfg, "alert_enabled", False)):
        return
    ways = channels(cfg)
    if not ways:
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
    grade = _grade_text(payload["grade"])
    subject = (f"[Sentinel] {len(items)} alert(s) on {payload['target']} "
               f"({grade if grade == _NO_GRADE else 'grade ' + grade})")
    body = _text_summary(payload)
    sent: List[str] = []
    for ch in ways:
        try:
            if ch == "webhook":
                _post_webhook(_webhook_url(cfg), payload)
            elif ch == "email":
                _send_email(_smtp_config(cfg), subject, body)
            sent.append(ch)
        except Exception as e:  # noqa: BLE001 — never leak a secret in the message
            why = _why_failed(e)
            ctx.log.error("notify: %s send failed: %s", ch, why)
            # Saved with the run: whoever relies on alerts must be able to see that
            # one did not arrive.
            ctx.store.add_finding(
                module="core.notify", type="module_error", severity=Severity.LOW,
                target=payload["target"] or "(run)",
                title=f"Alert could not be delivered via {ch}",
                detail=f"{len(items)} alert condition(s) were met, but sending failed: "
                       f"{why}. Check the {ch} settings.",
                tags=["alert", "notify", "alert-failed", f"channel:{ch}"])

    if sent:
        # non-secret record only: channel TYPES + condition kinds, never URL/creds
        ctx.store.add_finding(
            module="core.notify", type="alert_sent", severity=Severity.INFO,
            target=payload["target"] or "(run)",
            title=f"Alert sent via {', '.join(sent)}",
            detail=f"{len(items)} condition(s): {', '.join(payload['conditions'])}",
            tags=["alert", "notify"] + [f"channel:{c}" for c in sent])
        ctx.log.info("notify: alert sent via %s (%d item(s))", ",".join(sent), len(items))


def send_event(cfg, title: str, detail: str, items: List[dict],
               only: Iterable[str] = ("webhook", "email"),
               workflow: str = "radio") -> Dict[str, str]:
    """Send one message that belongs to no run, on every channel that is set up (of ``only``).
    ``{channel: ""}``, or why it failed, in words without a secret. ``items`` as in the message
    of a run: kind, severity, target, title. Never raises."""
    payload = {"source": "sentinel", "run_id": "", "workflow": workflow, "target": "", "grade": "",
               "alert_count": len(items), "conditions": sorted({i["kind"] for i in items}),
               "items": items}
    out: Dict[str, str] = {}
    for ch in channels(cfg):
        if ch not in only:
            continue
        try:
            if ch == "webhook":
                _post_webhook(_webhook_url(cfg), {**payload, "title": title, "detail": detail})
            else:
                _send_email(_smtp_config(cfg), f"[Sentinel] {title}", detail)
            out[ch] = ""
        except Exception as e:  # noqa: BLE001 - never leak a secret in the message
            out[ch] = _why_failed(e)
            log.error("notify: %s send failed: %s", ch, out[ch])
    return out


_NO_GRADE = "not graded"


def _grade_text(grade: str) -> str:
    """For people: a run in which no host was assessed only has a dash for a grade."""
    return grade if grade.isalpha() else _NO_GRADE


def _text_summary(payload: dict) -> str:
    lines = [f"Sentinel alert — {payload['workflow']} on {payload['target']}",
             f"Run: {payload['run_id']}   Grade: {_grade_text(payload['grade'])}",
             f"{payload['alert_count']} alert condition(s): {', '.join(payload['conditions'])}",
             ""]
    for it in payload["items"]:
        lines.append(f"  [{it['severity']}] {it['kind']}: {it['title']} ({it['target']})")
    return "\n".join(lines)
