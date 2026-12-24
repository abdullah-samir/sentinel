# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""ProjectDiscovery tools: finding them, running them, reading their output (Scan Engine
v3, Phase S4).

httpx / tlsx / nuclei all emit JSONL. The parsers here are pure functions that turn that
JSONL into Sentinel-shaped records (web_app / tls_cert facts + findings, with CVEs carried
through from nuclei classifications). Fixture-driven + deterministic; no network.

:func:`find_tool` tells where a tool is, or why it cannot be used, and :func:`run_tool`
runs one so that neither a timeout nor the operator's stop loses what it had found. Shared
by the modules that start these tools (red.pd_scan, red.vhost_enum, red.name_discovery).

Also holds the nuclei template-cache helpers behind ``sentinel pd-update``.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import stat
import subprocess
import time
import zipfile
from pathlib import Path
from shutil import which
from typing import Callable, Dict, Iterable, List, Optional, Tuple

log = logging.getLogger("sentinel.pd")

# nuclei info.severity → Sentinel severity (identity map; "unknown"→info).
_NUCLEI_SEV = {"info": "info", "low": "low", "medium": "medium",
               "high": "high", "critical": "critical", "unknown": "info"}
# Deprecated TLS versions tlsx may report.
_DEPRECATED_TLS = {"ssl30", "tls10", "tls11", "sslv3", "tlsv1.0", "tlsv1.1"}


# --------------------------------------------------------------------------- #
# the tools
# --------------------------------------------------------------------------- #
TIMED_OUT, STOPPED = 124, 130        # run_tool's return codes for a tool that was ended
_COLOR = re.compile(r"\x1b\[[0-9;]*m")


class ToolRun(tuple):
    """``(rc, stdout)`` of a tool. ``said`` is what it wrote to stderr, ``error`` the last line
    of that."""
    said = error = ""

    @classmethod
    def of(cls, rc: int, out: str, err: str = "") -> "ToolRun":
        run = cls((rc, out or ""))
        run.said = _COLOR.sub("", err or "")
        last = ([line.strip() for line in run.said.splitlines() if line.strip()] or [""])[-1]
        run.error = re.sub(r"^\[[A-Z]{3}\]\s*", "", last)[:200]
        return run


def _is_python_script(path: str) -> bool:
    try:
        with open(path, "rb") as f:
            head = f.read(256)
    except OSError:
        return False
    return head.startswith(b"#!") and b"python" in head


def find_tool(config, tool: str) -> Tuple[str, str]:
    """``(path, "")`` for "httpx", "tlsx", "nuclei" or "naabu", else ``("", why not)``.

    A path in the settings (``<tool>_path``) is taken at its word. A bare name is looked up
    on PATH, past any Python script: the Python HTTP client brings a command "httpx" too,
    which an activated virtual environment puts first. Started in the scanner's place it
    prints an error and finds nothing, and that would read like a clean result."""
    name = (getattr(config, f"{tool}_path", "") or tool).strip() or tool
    if os.path.dirname(name):
        return (name, "") if which(name) else ("", f"{tool} not installed")
    hidden = False
    for folder in os.get_exec_path():
        found = which(name, path=folder)
        if found and not _is_python_script(found):
            return found, ""
        hidden = hidden or bool(found)
    return "", (f"{tool} not installed (the one on PATH is the Python client; set "
                f"SENTINEL_{tool.upper()}_PATH)" if hidden else f"{tool} not installed")


# One request is about ten packets, because these tools open a connection for each. The port
# scan keeps to 800 packets/s over Wi-Fi: more has pushed small devices off the network.
_REQUESTS, _WIFI_REQUESTS = 150, 60


def request_rate(config, host: str) -> int:
    """How many requests per second the tools may send to ``host``: pd_rate_limit, or when
    that is 0 what the way there can take."""
    chosen = int(getattr(config, "pd_rate_limit", 0) or 0)
    if chosen > 0:
        return chosen
    from core.hostdisc import route_is_wireless
    return _WIFI_REQUESTS if route_is_wireless(host) else _REQUESTS


def run_tool(args: List[str], *, timeout: float,
             should_stop: Optional[Callable[[], bool]] = None) -> ToolRun:
    """Run one of the tools, return (rc, stdout). A tool that runs out of time (rc
    TIMED_OUT) or is stopped by the operator (STOPPED) is ended, and everything it had
    printed until then is still returned. Never raises."""
    proc = None
    try:
        proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, errors="replace")
        deadline = time.monotonic() + timeout
        while True:
            left = deadline - time.monotonic()
            try:
                out, err = proc.communicate(timeout=max(0.05, min(1.0, left)))
                return ToolRun.of(proc.returncode, out, err)
            except subprocess.TimeoutExpired:
                rc = STOPPED if should_stop is not None and should_stop() else \
                    TIMED_OUT if left <= 1.0 else None
                if rc is None:
                    continue
            proc.terminate()
            try:
                out, err = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, err = proc.communicate(timeout=5)
            return ToolRun.of(rc, out, err)
    except Exception as e:  # noqa: BLE001
        log.debug("%s failed: %s", args[0] if args else "?", e)
        if proc is not None and proc.poll() is None:
            proc.kill()
        return ToolRun.of(1, "", str(e))


# --------------------------------------------------------------------------- #
# their output (pure)
# --------------------------------------------------------------------------- #
def load_jsonl(text: str) -> List[dict]:
    """Parse JSONL text into a list of dicts (malformed lines skipped)."""
    out: List[dict] = []
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


def _s(v) -> str:
    return "" if v is None else str(v)


def _scheme_port(rec: dict) -> str:
    return _s(rec.get("scheme") or rec.get("url", "").split(":", 1)[0])


def parse_httpx(records: Iterable[dict]) -> List[dict]:
    """httpx -json → web_app records: {host, port, scheme, path, status, title,
    server, tech[], location}."""
    out: List[dict] = []
    for r in records:
        if not isinstance(r, dict):
            continue
        host = _s(r.get("host") or r.get("input") or r.get("url"))
        # httpx 'host' can be an IP; prefer explicit fields
        host = _s(r.get("host")) or _s(r.get("input"))
        port = r.get("port") or ""
        if not host:
            continue
        tech = r.get("tech") or r.get("technologies") or []
        if isinstance(tech, str):
            tech = [tech]
        out.append({
            "host": host, "port": port, "scheme": _scheme_port(r), "path": "/",
            "status": r.get("status_code", r.get("status-code", "")),
            "title": _s(r.get("title"))[:256],
            "server": _s(r.get("webserver") or r.get("server"))[:256],
            "tech": [str(t) for t in tech][:20],
            "location": _s(r.get("location"))[:300],
        })
    return out


def parse_tlsx(records: Iterable[dict]) -> Dict[str, List[dict]]:
    """tlsx -json → {"certs": [tls_cert...], "findings": [finding...]}.
    Findings: expired / self-signed / deprecated-protocol (observed actively)."""
    certs: List[dict] = []
    findings: List[dict] = []
    for r in records:
        if not isinstance(r, dict):
            continue
        host = _s(r.get("host") or r.get("input"))
        port = r.get("port") or ""
        if not host:
            continue
        version = _s(r.get("tls_version") or r.get("version")).lower()
        cert = {
            "host": host, "port": port,
            "subject": _s(r.get("subject_cn") or r.get("subject_dn"))[:256],
            "issuer": _s(r.get("issuer_cn") or r.get("issuer_dn"))[:256],
            "not_after": _s(r.get("not_after")),
            "version": version, "cipher": _s(r.get("cipher"))[:128],
            "san": [str(n)[:253] for n in (r.get("subject_an") or [])
                    if n][:50] if isinstance(r.get("subject_an"), list) else [],
        }
        certs.append(cert)
        ev = f"tlsx host={host}:{port} ver={version} expired={r.get('expired')} " \
             f"self_signed={r.get('self_signed')} not_after={cert['not_after']}"
        if r.get("expired") is True:
            findings.append(_tls_finding("tls_expired", "high", host, port,
                                         "Expired certificate", ev))
        if r.get("self_signed") is True:
            findings.append(_tls_finding("tls_self_signed", "medium", host, port,
                                         "Self-signed certificate", ev))
        if version.replace(".", "").replace("v", "") in \
                {v.replace(".", "").replace("v", "") for v in _DEPRECATED_TLS}:
            findings.append(_tls_finding("tls_deprecated_protocol", "medium", host, port,
                                         f"Deprecated TLS version {version}", ev))
    return {"certs": certs, "findings": findings}


def _tls_finding(ftype, sev, host, port, label, ev) -> dict:
    return {"type": ftype, "severity": sev, "target": host,
            "title": f"{label} ({port}/tcp)" if port else label,
            "detail": "Observed by active TLS inspection (tlsx).",
            "evidence": ev[:1024],
            "tags": ["tls", "certificate", "pd", "active"]
                    + ([f"port:{port}"] if port else [])}


def parse_nuclei(records: Iterable[dict]) -> List[dict]:
    """nuclei -jsonl → finding records. Carries CVE id(s) from the template
    classification; a CVE-tagged result is marked as a vuln. ``matcher`` and ``extracted``
    say what it was that matched, e.g. which header or technology."""
    out: List[dict] = []
    for r in records:
        if not isinstance(r, dict):
            continue
        info = r.get("info") or {}
        tid = _s(r.get("template-id") or r.get("templateID") or r.get("template"))
        sev = _NUCLEI_SEV.get(_s(info.get("severity")).lower(), "info")
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",") if t.strip()]
        classification = info.get("classification") or {}
        cves = classification.get("cve-id") or classification.get("cve_id") or []
        if isinstance(cves, str):
            cves = [cves]
        cves = [str(c).upper() for c in cves if c]
        host = _s(r.get("host") or r.get("ip") or r.get("matched-at"))
        matched = _s(r.get("matched-at") or r.get("matched_at") or r.get("url"))
        port = _port_from(matched) or _port_from(host)
        out.append({
            "template_id": tid, "name": _s(info.get("name") or tid),
            "severity": sev, "tags": [str(t) for t in tags], "cves": cves,
            "host": _host_only(host), "port": port, "matched_at": matched[:256],
            "type": _s(r.get("type")),
            "matcher": _one_line(r.get("matcher-name") or r.get("matcher_name")),
            "extracted": [] if sev != "info" or _SECRET_TAGS & {str(t).lower() for t in tags}
            else _extracted(r.get("extracted-results") or r.get("extracted_results")),
        })
    return out


# What these templates extract may be a key or a password, and so may be what proves a
# weakness (a password hash, a file). Only what other info templates found gets in a report.
_SECRET_TAGS = frozenset({"token", "tokens", "exposure", "disclosure", "default-login"})
_MAX_EXTRACTED = 5


def _one_line(value, limit: int = 80) -> str:
    """Text a server may have a say in, as one short printable line."""
    text = "".join(c if c.isprintable() else " " for c in _s(value))
    return " ".join(text.split())[:limit]


def _extracted(values) -> List[str]:
    values = [values] if isinstance(values, str) else values if isinstance(values, list) else []
    return [t for t in map(_one_line, values[:_MAX_EXTRACTED]) if t]


def _host_only(h: str) -> str:
    h = _s(h)
    if "://" in h:
        h = h.split("://", 1)[1]
    h = h.split("/", 1)[0]
    if h.count(":") == 1:                      # host:port (not IPv6)
        h = h.split(":", 1)[0]
    return h


def _port_from(s: str) -> str:
    s = _s(s)
    if "://" in s:
        scheme, rest = s.split("://", 1)
        hostpart = rest.split("/", 1)[0]
        if hostpart.count(":") == 1:
            return hostpart.split(":", 1)[1]
        return "443" if scheme == "https" else "80" if scheme == "http" else ""
    if s.count(":") == 1:
        tail = s.split(":", 1)[1]
        return tail if tail.isdigit() else ""
    return ""


# --------------------------------------------------------------------------- #
# nuclei template cache (sentinel pd-update) — ONLINE, out-of-band
# --------------------------------------------------------------------------- #
def templates_dir(config) -> Path:
    d = Path(getattr(config, "pd_templates_dir", "data/state/nuclei-templates"))
    if not d.is_absolute():
        d = Path(getattr(config, "root", ".")) / d
    return d


def templates_present(config) -> bool:
    d = templates_dir(config)
    try:
        return d.is_dir() and any(d.rglob("*.yaml"))
    except OSError:
        return False


TEMPLATES_URL = ("https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/"
                 "{version}.zip")
_VERSION_RE = re.compile(r"v\d+(?:\.\d+){1,3}")
_MAX_UNPACKED = 1_000_000_000          # bytes; the real set is a tenth of that


def install_templates(config, version: str, fetch: Callable[[str], bytes]) -> int:
    """Download one release of the nuclei templates and put it in place of the cached one;
    returns how many templates it has. For a slow link: nuclei's own download gives up after
    half a minute. The cached set stays as it is unless the new one is complete. Raises
    ValueError or OSError with the reason, or whatever `fetch` raises."""
    if not _VERSION_RE.fullmatch(version):
        raise ValueError(f"not a version: {version[:40]!r}")
    dest = Path(os.path.realpath(templates_dir(config)))
    new, old = (dest.with_name(dest.name + end) for end in (".new", ".old"))
    if old.exists() and not dest.exists():               # a swap that was cut short
        old.rename(dest)
    had = sum(1 for _ in dest.rglob("*.yaml"))
    archive = dest.with_name(dest.name + ".zip")
    try:
        archive.write_bytes(fetch(TEMPLATES_URL.format(version=version)))
        shutil.rmtree(new, ignore_errors=True)
        try:
            count = _unpack(archive, new)
        except (zipfile.BadZipFile, EOFError, NotImplementedError, RuntimeError) as e:
            raise ValueError(f"damaged download: {e}") from e
        if count < max(1, had // 2):
            raise ValueError(f"the download has only {count} templates, the cached set {had}")
        shutil.rmtree(old, ignore_errors=True)
        if dest.exists():
            dest.rename(old)
        try:
            new.rename(dest)
        except OSError:
            if old.exists():
                old.rename(dest)
            raise
        shutil.rmtree(old, ignore_errors=True)
        return count
    finally:
        archive.unlink(missing_ok=True)
        shutil.rmtree(new, ignore_errors=True)


def _unpack(archive: Path, into: Path) -> int:
    """Unpack a GitHub source archive without its top folder; returns the number of
    templates. Refuses names that lead out of `into`, and leaves out links."""
    count = 0
    with zipfile.ZipFile(archive) as z:
        files = [i for i in z.infolist() if not i.is_dir()
                 and not stat.S_ISLNK(i.external_attr >> 16)]
        if sum(i.file_size for i in files) > _MAX_UNPACKED:
            raise ValueError("the download is far too large")
        for info in files:
            parts = info.filename.split("/")[1:]
            if not parts or any(p in ("", ".", "..") or "\\" in p for p in parts):
                raise ValueError(f"unexpected file name in the download: {info.filename[:80]!r}")
            target = into.joinpath(*parts)
            target.parent.mkdir(parents=True, exist_ok=True)
            with z.open(info) as src, target.open("wb") as out:
                shutil.copyfileobj(src, out)
            count += target.suffix == ".yaml"
    return count
