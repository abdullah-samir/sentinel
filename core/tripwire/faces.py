# Sentinel — © 2026 Abdullah Samir. All rights reserved.
"""What stands behind each false door: enough of the real thing until a login fails.

A face greets, reads a few hundred bytes, and always says no. There is no shell, no file and no
login behind it. What a visitor types is looked at for one question only, whether it was a name
or a password, and is then forgotten: it is not kept, logged or passed on, not even in the text
of an error.
"""
from __future__ import annotations

import asyncio
import re
import secrets
from typing import Awaitable, Callable, Dict, Tuple
from urllib.parse import parse_qs

from core.tripwire import limits, smb

Face = Callable[["Talk"], Awaitable[None]]
_WITH = ((b"nmap", "nmap"), (b"curl/", "curl"), (b"mozilla/", "browser"),
         *((w, "script") for w in (b"python", b"wget", b"go-http", b"masscan", b"zgrab",
                                   b"libssh", b"paramiko", b"hydra", b"medusa")))
WRONG_AFTER = 0.6                           # seconds before "wrong password", as a slow device


class Enough(Exception):
    """The visitor has said all we listen to, or has gone."""


class Talk:
    """One visit. ``tell(what, **more)`` hears what is worth knowing: "spoke" and "typed"."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                 tell: Callable[..., None]) -> None:
        self._reader, self._writer, self._tell = reader, writer, tell
        self._left, self._buffer = limits.TALK_BYTES, b""
        self._spoke = False

    async def _more(self) -> None:
        """Wait for something new. Ends the visit when nothing comes, or too much."""
        if self._left <= 0:
            raise Enough
        async with asyncio.timeout(limits.QUIET_SECONDS):
            new = await self._reader.read(min(1024, self._left))
        if not new:
            raise Enough
        self._left -= len(new)
        self._buffer += new
        if not self._spoke:
            self._spoke = True
            self._tell("spoke", with_=program(new))

    async def some(self) -> bytes:
        """Whatever comes next."""
        if not self._buffer:
            await self._more()
        out, self._buffer = self._buffer, b""
        return out

    async def exactly(self, n: int) -> bytes:
        while len(self._buffer) < n:
            await self._more()
        out, self._buffer = self._buffer[:n], self._buffer[n:]
        return out

    async def until(self, end: bytes) -> bytes:
        while end not in self._buffer:
            await self._more()
        out, _end, self._buffer = self._buffer.partition(end)
        return out

    async def say(self, data: bytes) -> None:
        self._writer.write(data)
        await self._writer.drain()

    def tried(self, name: bool = False, password: bool = False) -> None:
        """Only that it was tried, never what."""
        if name or password:
            self._tell("typed", name=name, password=password)


def program(said: bytes) -> str:
    """What the visitor's program calls itself, from a short list of our own; else ""."""
    said = said[:1024].lower()
    return next((name for sign, name in _WITH if sign in said), "")


# --------------------------------------------------------------------------- the faces
async def ftp(talk: Talk) -> None:
    await talk.say(b"220 FTP server ready.\r\n")
    while True:
        word, _, rest = (await talk.until(b"\n")).strip().partition(b" ")
        word, there = word.upper(), bool(rest.strip())
        if word == b"USER":
            talk.tried(name=there)
            answer = b"331 Password required."
        elif word == b"PASS":
            talk.tried(password=there)
            await asyncio.sleep(WRONG_AFTER)
            answer = b"530 Login incorrect."
        elif word == b"SYST":
            answer = b"215 UNIX Type: L8"
        elif word == b"QUIT":
            await talk.say(b"221 Goodbye.\r\n")
            return
        else:
            answer = b"530 Please login with USER and PASS."
        await talk.say(answer + b"\r\n")


_IAC = re.compile(rb"\xff(?:[\xfb-\xfe].|\xfa.*?\xff\xf0|[^\xfa-\xfe])", re.S)


async def telnet(talk: Talk) -> None:
    # The device echoes what is typed (1) and answers letter by letter (3), as they all do.
    await talk.say(b"\xff\xfb\x01\xff\xfb\x03\r\nNetwork camera\r\n\r\n")
    for _ in range(3):
        await talk.say(b"login: ")
        name = await _typed(talk, echo=True)
        await talk.say(b"\r\nPassword: ")
        talk.tried(name=name)
        password = await _typed(talk, echo=False)
        talk.tried(password=password)
        await asyncio.sleep(WRONG_AFTER)
        await talk.say(b"\r\nLogin incorrect\r\n\r\n")


async def _typed(talk: Talk, echo: bool) -> bool:
    """Read up to the end of the line. Was anything typed?"""
    anything = False
    while True:
        new = await talk.some()
        if new.endswith(b"\xff") or re.search(rb"\xff[\xfb-\xfe]$", new):
            new += await talk.some()                # a command of the protocol, cut in two
        new = _IAC.sub(b"", new).lstrip(b"\n\0")
        letters = re.split(rb"[\r\n]", new, maxsplit=1)
        anything = anything or bool(letters[0].strip())
        if echo and letters[0]:
            await talk.say(letters[0])
        if len(letters) > 1:
            return anything


PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Network camera</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>body{margin:0;font:15px Arial,Helvetica,sans-serif;background:#e6e9ec;color:#333}
.bar{background:#39424c;color:#fff;padding:12px 20px;font-size:17px}
form{max-width:290px;margin:60px auto;background:#fff;border:1px solid #c3c9cf;padding:22px}
h1{font-size:17px;margin:0 0 14px}label{display:block;margin:10px 0 4px}
input{width:100%;box-sizing:border-box;padding:8px;font-size:16px;border:1px solid #aab2ba}
button{margin-top:16px;width:100%;padding:9px;font-size:15px;background:#4a6785;color:#fff;border:0}
.no{color:#a11;margin:0 0 6px}</style></head><body><div class="bar">Network camera</div>
<form method="post" action="/login" autocomplete="off"><h1>Sign in to see the picture</h1><!--no-->
<label for="u">User name</label><input id="u" name="user" maxlength="60" autocapitalize="none">
<label for="p">Password</label><input id="p" name="pass" type="password" maxlength="60">
<button type="submit">Sign in</button></form></body></html>
"""
_STATUS = {200: "200 OK", 401: "401 Unauthorized", 404: "404 Not Found", 400: "400 Bad Request"}


async def _request(talk: Talk) -> Tuple[bytes, bytes, Dict[bytes, bytes]]:
    """(method, path, headers) of a request as HTTP and RTSP write it."""
    head = (await talk.until(b"\r\n\r\n")).split(b"\r\n")
    first = head[0].split(b" ")
    fields = (line.partition(b":") for line in head[1:40])
    return first[0].upper(), first[1] if len(first) > 1 else b"", \
        {name.strip().lower(): value.strip() for name, _, value in fields}


async def camera(talk: Talk) -> None:
    method, path, fields = await _request(talk)
    status, page = 200, PAGE
    path = path.partition(b"?")[0]
    if fields.get(b"authorization"):
        talk.tried(name=True, password=True)
        status = 401
    elif method == b"POST":
        size = fields.get(b"content-length", b"0")
        size = min(int(size), 1024) if size.isdigit() and len(size) < 8 else 0
        sent = parse_qs((await talk.exactly(size)).decode("latin-1"), max_num_fields=20)
        talk.tried(name=bool(sent.get("user")), password=bool(sent.get("pass")))
        status, page = 401, PAGE.replace(
            "<!--no-->", '<p class="no">Wrong user name or password.</p>')
        await asyncio.sleep(WRONG_AFTER)
    elif method not in (b"GET", b"HEAD"):
        status, page = 400, "Bad Request\n"
    elif path not in (b"/", b"/index.html", b"/login"):
        status, page = 404, "Not Found\n"
    body = page.encode()
    await talk.say((f"HTTP/1.1 {_STATUS[status]}\r\nServer: httpd\r\nContent-Type: text/html; "
                    f"charset=utf-8\r\nContent-Length: {len(body)}\r\nCache-Control: no-store\r\n"
                    "Connection: close\r\n\r\n").encode() + (b"" if method == b"HEAD" else body))


async def stream(talk: Talk) -> None:
    while True:
        method, _path, fields = await _request(talk)
        number = fields.get(b"cseq", b"")
        head = b"\r\nCSeq: " + (number if number.isdigit() and len(number) < 10 else b"1")
        if method == b"OPTIONS":
            await talk.say(b"RTSP/1.0 200 OK" + head
                           + b"\r\nPublic: OPTIONS, DESCRIBE, SETUP, PLAY, TEARDOWN\r\n\r\n")
        elif method in (b"DESCRIBE", b"SETUP", b"PLAY", b"TEARDOWN"):
            sent = bool(fields.get(b"authorization"))
            talk.tried(name=sent, password=sent)
            await talk.say(b"RTSP/1.0 401 Unauthorized" + head
                           + b'\r\nWWW-Authenticate: Basic realm="camera"\r\n\r\n')
        else:
            await talk.say(b"RTSP/1.0 400 Bad Request" + head + b"\r\n\r\n")
            return


async def files(talk: Talk) -> None:
    server = smb.Server()
    while True:
        head = await talk.exactly(4)
        size = int.from_bytes(head[1:], "big")
        if head[0] or not 32 <= size <= 3000:
            return
        answer = server.answer(await talk.exactly(size))
        talk.tried(name=server.name, password=server.password)
        if answer is None:
            return
        await talk.say(len(answer).to_bytes(4, "big") + answer)
        if server.over:
            return


async def desktop(talk: Talk) -> None:
    head = await talk.exactly(4)
    size = int.from_bytes(head[2:], "big")
    if head[0] != 3 or not 11 <= size <= 600:
        return
    asked = await talk.exactly(size - 4)
    if asked[1] != 0xe0:                            # not a request to connect
        return
    talk.tried(name=b"mstshash=" in asked)          # the program sends the name by itself
    if len(asked) >= 14 and asked[-8] == 1 and asked[-6:-4] == b"\x08\0":   # what it can encrypt
        kind = 2 if asked[-4] & 2 else asked[-4] & 1
        await talk.say(b"\x03\0\0\x13\x0e\xd0\0\0\x12\x34\0\x02\x1f\x08\0" + bytes([kind, 0, 0, 0]))
    else:
        await talk.say(b"\x03\0\0\x0b\x06\xd0\0\0\x12\x34\0")
    await talk.some()                               # the encryption begins: that is all we do


async def screen(talk: Talk) -> None:
    await talk.say(b"RFB 003.008\n")
    version = await talk.exactly(12)
    if not version.startswith(b"RFB 003."):
        return
    if version[8:11] == b"003":                     # the oldest programs are told, not asked
        await talk.say(b"\0\0\0\x02")
    else:
        await talk.say(b"\x01\x02")                 # one way to sign in: with a password
        if await talk.exactly(1) != b"\x02":
            return
    await talk.say(secrets.token_bytes(16))
    await talk.exactly(16)                          # the password, mixed with those 16
    talk.tried(password=True)
    await asyncio.sleep(WRONG_AFTER)
    why = b"Authentication failure"
    await talk.say(b"\0\0\0\x01" + (len(why).to_bytes(4, "big") + why
                                    if version[8:11] == b"008" else b""))


async def shell(talk: Talk) -> None:
    await talk.say(b"SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u1\r\n")
    await talk.until(b"\n")
    await talk.some()


FACES: Dict[str, Face] = {"camera": camera, "telnet": telnet, "ftp": ftp, "files": files,
                          "stream": stream, "desktop": desktop, "screen": screen, "shell": shell}
