# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""Authentication primitives for the dashboard — all stdlib, no new deps.

* Passwords: hashed with ``hashlib.scrypt`` (a strong memory-hard KDF). The
  stored string encodes the parameters + salt, so it is self-describing and
  contains no plaintext. Never SHA-256, never plaintext.
* Sessions: a signed, tamper-proof token (HMAC-SHA256 over "user|issued.nonce").
  Logging out revokes the token server-side (``SessionRegistry``), so a copied
  cookie dies with it instead of living out its 12 hours. Cookies issued by the
  version before this one are accepted until they expire.
* CSRF: double-submit token (random cookie value echoed in a hidden form field;
  verified equal server-side).
* Guessing the dashboard password: ``PasswordGuard`` = the per-address lockout (N
  fails -> cooldown), which a browser that has signed in before survives when it was
  somebody else's doing, plus an optional brake on the total. Every attempt is
  logged, never with what was typed.
* The web terminal keeps its own password, unlock token and lockout (see app.py).
* Client identity: ``TrustedProxyMiddleware`` is the only place that believes a
  forwarded header, and only for a peer on this machine (where the tunnel ends).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import threading
import time
from collections import defaultdict
from pathlib import Path
from typing import Dict, Iterable, List, NamedTuple, Optional, Tuple

# scrypt cost — ~16 MB, sub-100ms on a Pi, solid against offline cracking.
_N, _R, _P = 2 ** 14, 8, 1
_MAXMEM = 64 * 1024 * 1024
_SESSION_MAX_AGE = 12 * 3600
# A terminal unlock is deliberately short-lived: the full-shell grant re-locks
# itself after inactivity, independent of the (longer) dashboard session.
TERMINAL_MAX_AGE = 30 * 60
# How long a browser that signed in once is recognised (for the lockout only: the
# cookie grants no access whatsoever).
DEVICE_MAX_AGE = 180 * 24 * 3600


# --- password hashing -----------------------------------------------------
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=_N, r=_R, p=_P,
                        dklen=32, maxmem=_MAXMEM)
    return "$".join(["scrypt", str(_N), str(_R), str(_P),
                     base64.b64encode(salt).decode(), base64.b64encode(dk).decode()])


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, dk_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=int(n), r=int(r),
                            p=int(p), dklen=len(expected), maxmem=_MAXMEM)
        return hmac.compare_digest(dk, expected)
    except Exception:  # noqa: BLE001 — any malformed hash -> not verified
        return False


# --- signed session tokens ------------------------------------------------
def _sign(payload: str, secret: str) -> str:
    return hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()


def derive_key(secret: str, *parts: str) -> str:
    """A signing key for one purpose, bound to `parts`. Binding the password hash
    in means a changed password invalidates every token signed before it, however
    it was changed (Settings, `sentinel dashboard-setpass`) and even when the base
    secret is pinned in the environment and so cannot be rotated."""
    return hmac.new(secret.encode(), "\x1f".join(parts).encode(), hashlib.sha256).hexdigest()


def _issued_stamp() -> str:
    # The nonce makes two tokens issued in the same second distinct, so revoking
    # one can never take the other with it.
    return f"{int(time.time())}.{secrets.token_hex(8)}"


def _issued_time(stamp: str) -> int:
    return int(stamp.split(".", 1)[0])


class Session(NamedTuple):
    user: str
    sid: str        # stable id of this one login (what a logout revokes)


def make_session(user: str, secret: str) -> str:
    payload = f"{user}|{_issued_stamp()}"
    token = f"{payload}|{_sign(payload, secret)}"
    return base64.urlsafe_b64encode(token.encode()).decode()


def open_session(token: str, secret: str, max_age: int = _SESSION_MAX_AGE) -> Optional[Session]:
    """Verify a session token. The id is taken from the SIGNED payload, not from the
    cookie text: base64 has several spellings of the same bytes, and a revoked
    session must stay revoked in all of them."""
    try:
        raw = base64.urlsafe_b64decode(token.encode()).decode()
        user, issued, mac = raw.rsplit("|", 2)
        payload = f"{user}|{issued}"
        if not hmac.compare_digest(mac, _sign(payload, secret)):
            return None
        if int(time.time()) - _issued_time(issued) > max_age:
            return None
        return Session(user, hashlib.sha256(payload.encode()).hexdigest()[:32])
    except Exception:  # noqa: BLE001
        return None


def read_session(token: str, secret: str, max_age: int = _SESSION_MAX_AGE) -> Optional[str]:
    sess = open_session(token, secret, max_age)
    return sess.user if sess else None


def open_old_session(token: str, secret: str, user: str,
                     max_age: int = _SESSION_MAX_AGE) -> Optional[Session]:
    """A session cookie as the version before this one made it: no nonce, and signed
    with the base secret itself. Accept it only while ``SessionRegistry`` says so.

    The name must be the configured one. The terminal unlock is signed with the same
    secret, and read as a session it would belong to a user called "term|..."."""
    sess = open_session(token, secret, max_age)
    return sess if sess is not None and sess.user == user else None


class SessionRegistry:
    """What the server has to remember about issued cookies, in one owner-only file.

    Sessions that were logged out before they expired: tokens are self-contained, so
    ending one early needs a record, and a restart must not bring a logged-out cookie
    back. An entry is dropped once the token would have expired anyway.

    The key that signs "this browser has signed in here before". It is its own
    random key, NOT derived from the password or the session secret, because those
    change exactly when the owner needs to be recognised: after a password change,
    every other browser of theirs has to sign in again.

    And until when cookies of the version before this one are still good, so that an
    update does not sign everybody out."""

    def __init__(self, path: Optional[Path] = None, clock=None,
                 logger: Optional["logging.Logger"] = None) -> None:
        self._path = Path(path) if path else None
        self._clock = clock or time.time
        self._log = logger or logging.getLogger("sentinel.dashboard.auth")
        self._lock = threading.Lock()
        self._revoked: Dict[str, float] = {}
        self._device_key = ""
        self._old: Dict[str, object] = {}      # {"until": time, "mark": password mark}
        self._load()

    def _load(self) -> None:
        if self._path is None or not self._path.exists():
            return
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            now = self._clock()
            self._revoked = {str(k): float(v) for k, v in (data.get("revoked") or {}).items()
                             if float(v) > now}
            key = data.get("device_key")
            self._device_key = key if isinstance(key, str) and len(key) >= 32 else ""
            old = data.get("old_cookies")
            if isinstance(old, dict) and isinstance(old.get("until"), (int, float)):
                self._old = {"until": old["until"], "mark": str(old.get("mark", ""))}
        except Exception as e:  # noqa: BLE001 — a corrupt file must not stop startup
            self._log.warning("revoked-session list unreadable (%s); starting empty", e)
            self._revoked = {}

    def _save(self) -> None:
        if self._path is None:
            return
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._path.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"revoked": self._revoked,
                                     "device_key": self._device_key,
                                     "old_cookies": self._old}))
            os.replace(tmp, self._path)
        except OSError as e:
            # Still revoked in memory; only a restart would forget it.
            self._log.warning("could not store the revoked-session list: %s", e)

    def revoke(self, sid: str, ttl: int = _SESSION_MAX_AGE) -> None:
        if not sid:
            return
        with self._lock:
            now = self._clock()
            self._revoked = {k: v for k, v in self._revoked.items() if v > now}
            self._revoked[sid] = now + ttl
            self._save()

    def is_revoked(self, sid: str) -> bool:
        with self._lock:
            until = self._revoked.get(sid)
            return until is not None and until > self._clock()

    def device_key(self) -> str:
        """Made on first use, then the same for good. (If it cannot be stored, browsers
        are simply forgotten at the next restart.)"""
        with self._lock:
            if not self._device_key:
                self._device_key = secrets.token_hex(32)
                self._save()
            return self._device_key

    def allow_old_cookies(self, mark: str) -> None:
        """Call at every start; only the first one of this version counts. `mark` stands
        for the password in force, i.e. the one those cookies were issued under."""
        with self._lock:
            if not self._old:
                self._old = {"until": self._clock() + _SESSION_MAX_AGE, "mark": mark}
                self._save()

    def old_cookies_ok(self, mark: str) -> bool:
        """Not for ever: by then every real one has expired, and a leaked base secret
        alone would be enough to make one. And not once the password has changed, by
        whatever route, also when the secret is pinned and comes back at a restart."""
        with self._lock:
            return (self._clock() < float(self._old.get("until", 0))
                    and hmac.compare_digest(str(self._old.get("mark", "")), mark))


# --- recognised browsers --------------------------------------------------
def make_device_token(user: str, secret: str) -> str:
    payload = f"dev|{user}|{_issued_stamp()}"
    token = f"{payload}|{_sign(payload, secret)}"
    return base64.urlsafe_b64encode(token.encode()).decode()


def read_device_token(token: Optional[str], secret: str,
                      max_age: int = DEVICE_MAX_AGE) -> str:
    """Id of a browser that has signed in here before, or "". It only softens the
    lockout (see ``PasswordGuard``); it never authenticates anything."""
    try:
        raw = base64.urlsafe_b64decode((token or "").encode()).decode()
        payload, mac = raw.rsplit("|", 1)
        if not hmac.compare_digest(mac, _sign(payload, secret)):
            return ""
        if not payload.startswith("dev|"):
            return ""
        if int(time.time()) - _issued_time(payload.rsplit("|", 1)[1]) > max_age:
            return ""
        return hashlib.sha256(payload.encode()).hexdigest()[:16]
    except Exception:  # noqa: BLE001
        return ""


# --- terminal unlock token ------------------------------------------------
# A SEPARATE signed token from the session, gating the web terminal (RCE) behind
# its own password. The "term|" payload prefix means a dashboard session cookie
# can never be replayed as a terminal unlock, and it carries its own short expiry.
def make_terminal_token(user: str, secret: str) -> str:
    payload = f"term|{user}|{int(time.time())}"
    token = f"{payload}|{_sign(payload, secret)}"
    return base64.urlsafe_b64encode(token.encode()).decode()


def read_terminal_token(token: str, secret: str, max_age: int = TERMINAL_MAX_AGE) -> Optional[str]:
    try:
        raw = base64.urlsafe_b64decode(token.encode()).decode()
        payload, mac = raw.rsplit("|", 1)
        if not hmac.compare_digest(mac, _sign(payload, secret)):
            return None
        if not payload.startswith("term|"):
            return None
        user, issued = payload[len("term|"):].rsplit("|", 1)
        if not user or int(time.time()) - int(issued) > max_age:
            return None
        return user
    except Exception:  # noqa: BLE001
        return None


# --- CSRF (double-submit token) ------------------------------------------
def new_csrf_token() -> str:
    return secrets.token_hex(16)


def csrf_ok(cookie_token: Optional[str], form_token: Optional[str]) -> bool:
    if not cookie_token or not form_token:
        return False
    return hmac.compare_digest(cookie_token, form_token)


# --- failed-login lockout (in-memory, per IP) -----------------------------
class RateLimiter:
    """Brute-force lockout. After `max_fails` failed logins within `window`, the
    IP is locked for `cooldown` seconds (optionally with exponential backoff on
    repeat lockouts). Every lockout is logged. In-memory, no dependencies.

    `clock` is injectable so tests can advance time deterministically.
    """

    MAX_KEYS = 4096      # past this, stale entries are swept (keys are attacker-chosen)

    def __init__(self, max_fails: int = 5, cooldown: int = 15 * 60,
                 window: int = 15 * 60, backoff: bool = False,
                 clock=None, logger: Optional["logging.Logger"] = None) -> None:
        self.max_fails = max_fails
        self.cooldown = cooldown
        self.window = window
        self.backoff = backoff
        self._clock = clock or time.time
        self._log = logger or logging.getLogger("sentinel.dashboard.auth")
        self._fails: Dict[str, List[float]] = defaultdict(list)
        self._locked_until: Dict[str, float] = {}
        self._lockouts: Dict[str, int] = defaultdict(int)

    def blocked(self, ip: str) -> bool:
        """True while `ip` is in its lockout cooldown. Clears the lock (and the
        failure history) once the cooldown has elapsed."""
        until = self._locked_until.get(ip)
        if until is None:
            return False
        if self._clock() < until:
            return True
        self._locked_until.pop(ip, None)
        self._fails.pop(ip, None)
        return False

    def record_failure(self, ip: str) -> None:
        now = self._clock()
        if len(self._fails) > self.MAX_KEYS:
            self._prune(now)
        fails = [t for t in self._fails[ip] if now - t < self.window]
        fails.append(now)
        self._fails[ip] = fails
        if len(fails) >= self.max_fails:
            self._lockouts[ip] += 1
            factor = (2 ** (self._lockouts[ip] - 1)) if self.backoff else 1
            duration = self.cooldown * factor
            self._locked_until[ip] = now + duration
            self._fails[ip] = []
            self._log.warning(
                "login lockout: ip=%s locked %ds after %d failed attempts (lockout #%d)",
                ip, int(duration), self.max_fails, self._lockouts[ip])

    def _prune(self, now: float) -> None:
        for key in [k for k, v in self._fails.items()
                    if not any(now - t < self.window for t in v)]:
            self._fails.pop(key, None)
        for key in [k for k, until in self._locked_until.items() if until <= now]:
            self._locked_until.pop(key, None)
            self._lockouts.pop(key, None)

    def locked_for(self, ip: str) -> int:
        """Seconds remaining on the lockout (0 if not locked)."""
        until = self._locked_until.get(ip)
        return max(0, int(until - self._clock())) if until else 0

    def reset(self, ip: str) -> None:
        """Clear failures + lockout for `ip` (called on a successful login)."""
        self._fails.pop(ip, None)
        self._locked_until.pop(ip, None)
        self._lockouts.pop(ip, None)


class AccountThrottle:
    """The brake a change of address cannot sidestep. OFF unless the dashboard has its
    second port (``dashboard.cli.direct_port``), for two reasons: it can make the owner
    wait on a device never used before, and without that port anybody on the hotspot can
    invent as many addresses as it takes to bring that about.

    A per-client lockout is only as good as the client's address, and addresses can be
    rotated. So wrong passwords also add up across all clients. Past ``free`` of them
    within ``window`` the brake is on, and then:

    * a client with fewer than ``fresh`` failures of its own is still served at once.
      Before the password is looked at, the owner on a new phone and an attacker on a
      new address look the same; refusing both would let anyone who keeps guessing
      shut the owner out.
    * all others share one attempt every ``every`` seconds.
    * past ``most`` failures that includes newcomers. It takes dozens of addresses
      within the window to get there, i.e. rotating them on purpose. Only then does
      somebody new have to compete with the attacker for a turn. Without this limit
      rotation would buy unlimited guesses.

    ``lane`` keeps groups apart that must not use up each other's attempts (see
    ``PasswordGuard``)."""

    def __init__(self, free: int = 10, fresh: int = 2, most: int = 100, every: int = 30,
                 window: int = 15 * 60, clock=None) -> None:
        self.free, self.fresh, self.most = free, fresh, most
        self.every, self.window = every, window
        self._clock = clock or time.time
        self._fails: Dict[str, List[Tuple[float, str]]] = {}   # lane -> (when, client)
        self._last_turn: Dict[str, float] = {}      # lanes the brake is on for

    def _recent(self, lane: str, now: float) -> List[Tuple[float, str]]:
        fails = [f for f in self._fails.get(lane, ()) if now - f[0] < self.window]
        self._fails[lane] = fails
        if len(fails) < self.free:
            self._last_turn.pop(lane, None)
        return fails

    def _served_at_once(self, fails: List[Tuple[float, str]], client: str) -> bool:
        return len(fails) < self.free or (
            len(fails) < self.most and sum(c == client for _, c in fails) < self.fresh)

    def wait(self, lane: str, client: str) -> int:
        """Seconds until this client's next attempt is let in (0 = now)."""
        now = self._clock()
        if self._served_at_once(self._recent(lane, now), client):
            return 0
        left = self._last_turn.get(lane, now) + self.every - now
        return int(left) + 1 if left > 0 else 0

    def record_failure(self, lane: str, client: str) -> bool:
        """Count one wrong password. True when it is the one that puts the brake on."""
        now = self._clock()
        fails = self._recent(lane, now)
        if not self._served_at_once(fails, client):
            self._last_turn[lane] = now
        fails.append((now, client))
        if len(fails) < self.free or lane in self._last_turn:
            return False
        self._last_turn[lane] = now
        return True


class PasswordGuard:
    """How the dashboard password is checked: at sign-in, and again before it is changed
    in Settings. (The web terminal has a password and a lockout of its own.)

    An attempt counts against ``client``, normally the address, with the lockout of
    ``RateLimiter``. ``device`` is the id of a browser that has signed in here before,
    else "". Such a browser gets an allowance of its own once its address is locked:
    everybody on the hotspot shares one address, and so does everybody behind one
    router, so other people's guesses must not shut the owner out.

    Whoever is refused by this would also have been refused by the address lockout
    alone, except by the optional ``throttle``. That one counts the wrong passwords of
    unknown browsers per ``lane`` (which way they came in: "tunnel" or "local"), so an
    attack on one side does not use up the attempts of the other."""

    def __init__(self, limiter: RateLimiter, throttle: Optional[AccountThrottle] = None,
                 logger: Optional["logging.Logger"] = None) -> None:
        self.limiter = limiter
        self.throttle = throttle
        self._log = logger or logging.getLogger("sentinel.dashboard.auth")

    def _bucket(self, client: str, device: str) -> str:
        return (f"{client} device:{device}" if device and self.limiter.blocked(client)
                else client)

    def _braked(self, device: str, lane: str) -> bool:
        return self.throttle is not None and bool(lane) and not device

    def wait(self, client: str, device: str = "", lane: str = "") -> int:
        """Seconds this client must wait before its next attempt (0 = go ahead)."""
        bucket = self._bucket(client, device)
        if self.limiter.blocked(bucket):
            return max(1, min(self.limiter.locked_for(b) for b in (client, bucket)))
        return self.throttle.wait(lane, _site(client)) if self._braked(device, lane) else 0

    def check(self, password: str, stored: str, *, client: str, device: str = "",
              lane: str = "", place: str = "sign-in", seen_from: str = "",
              user_ok: bool = True) -> bool:
        """Verify one password, count and log the outcome. Call `wait` first. The
        submitted text is never logged, and neither is a wrong username: people
        type their password into that field. `seen_from` is the address for the log
        when `client` is not one."""
        good = verify_password(password, stored) if stored else False
        bucket = self._bucket(client, device)
        where = f"dashboard password at {place} from {seen_from or client}"
        if good and user_ok:
            self.limiter.reset(bucket)
            self._log.warning("AUTH ok: %s", where)
            return True
        self.limiter.record_failure(bucket)
        self._log.warning("AUTH FAILED: %s%s", where, "" if user_ok else " (unknown username)")
        if self._braked(device, lane) and self.throttle.record_failure(lane, _site(client)):
            self._log.warning(
                "AUTH brake on: %d wrong passwords within %d min (%s side). Clients that keep "
                "failing now share one attempt every %d s; new ones still get %d at once",
                self.throttle.free, self.throttle.window // 60, lane,
                self.throttle.every, self.throttle.fresh)
        return False


# --- who is asking --------------------------------------------------------
def _parse_ip(value: str):
    text = (value or "").strip().strip('"')
    if text.startswith("["):                       # [v6]:port
        text = text[1:].split("]", 1)[0]
    elif text.count(":") == 1:                     # v4:port
        text = text.split(":", 1)[0]
    try:
        ip = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return None
    return getattr(ip, "ipv4_mapped", None) or ip


def client_bucket(host: Optional[str]) -> str:
    """The address a lockout counts against together with the brake. One IPv6 subscriber
    owns a whole /64 and can use a new address for every guess, so v6 is counted per
    /64. (That makes neighbours on one network share a lockout, as they do on IPv4.)"""
    ip = _parse_ip(host or "")
    if ip is None:
        return host or "?"
    if ip.version == 6 and not ip.is_loopback:
        return str(ipaddress.ip_network((ip, 64), strict=False))
    return str(ip)


def _site(client: str) -> str:
    """The address a newcomer is recognised by. One IPv6 customer often has a whole
    /48, i.e. 65536 different /64s to be "new" from."""
    try:
        net = ipaddress.ip_network(client)
    except ValueError:
        return client
    return str(net.supernet(new_prefix=48)) if net.version == 6 and net.prefixlen == 64 \
        else client


FORWARDED = "sentinel.forwarded"       # scope key: the client address came from a proxy


class TrustedProxyMiddleware:
    """Take the real client address and scheme from forwarded headers, but only
    where this deployment puts a proxy.

    The public tunnel (cloudflared or ngrok) runs on this machine and connects over
    loopback, appending the address it saw to X-Forwarded-For. So a header is
    believed only from a loopback peer, and only its LAST entry: everything before
    that is whatever the visitor sent. A client that reaches the dashboard directly
    keeps its socket address.

    The management hotspot is spliced to loopback too, by a forwarder that adds no
    headers. Its visitors all count as this machine; a header can only be a visitor's
    own invention there, but on a shared port it cannot be told from the tunnel's and
    is believed, as uvicorn always did. `direct_ports` names listening port(s) used by
    such forwarders alone; nothing is believed there. (The port is the socket's own, not
    a request header.)"""

    def __init__(self, app, direct_ports: Iterable[int] = ()) -> None:
        self.app = app
        self.direct_ports = {int(p) for p in direct_ports}

    async def __call__(self, scope, receive, send):
        if scope.get("type") in ("http", "websocket"):
            try:
                self._apply(scope)
            except Exception:  # noqa: BLE001 — a mangled header must not 500 the page
                pass
        await self.app(scope, receive, send)

    def _apply(self, scope) -> None:
        peer = _parse_ip((scope.get("client") or ("",))[0])
        if peer is None or not peer.is_loopback:
            return
        server = scope.get("server") or (None, None)
        if server[1] in self.direct_ports:
            return
        hops: List[str] = []
        proto = ""
        for name, value in scope.get("headers") or ():
            if name == b"x-forwarded-for":
                hops += value.decode("latin-1").split(",")
            elif name == b"x-forwarded-proto":
                proto = value.decode("latin-1").split(",")[-1].strip().lower()
        for hop in reversed(hops):
            ip = _parse_ip(hop)
            if ip is None:
                break                              # not an address: trust nothing left of it
            if ip.is_loopback:
                continue                           # a second proxy on this machine
            scope["client"] = (str(ip), 0)
            scope[FORWARDED] = True
            break
        if proto in ("http", "https"):
            secure = proto == "https"
            scope["scheme"] = (("wss" if secure else "ws") if scope["type"] == "websocket"
                               else proto)
